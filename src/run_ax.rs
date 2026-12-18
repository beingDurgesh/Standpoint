//! Independent AT-SPI reader for Program proofs.
//!
//! The reader owns its connection, identity pins and runtime. It shares no reply with the
//! native capture bracket and starts no helper process. Every read is a complete walk charged
//! to the caller's deadline. Identity is proved before and after the tree, sibling queries are
//! pipelined, and a targeted read closes on the live target row, its ancestry and the focus.
//! Signals and the liveness round trip only wake or order a read. Proof comes from the read.

use super::{
    ACC, APP, APP_UNREGISTERED, AX_DEADLINE, COMPONENT, CONTROL_SUBSCRIBE_BUDGET, ClickTarget,
    ControlEvents, ControlRegistration, DB, DB_PATH, PROGRAM_POLL_INTERVAL, PROGRAM_TREE_DEPTH,
    ProgramAccess, REGISTRY, REGISTRY_PATH, ROOT, TEXT, TREE_INCOMPLETE, WINDOW_MISMATCH,
    ax_socket_identity, check_program_bus, contains, embedded_pane, program_bus_connect_error,
    program_reader_init, wait_for_control,
};
use crate::{
    Fault, Result,
    action::mono_ns,
    environment::FileIdentity,
    require,
    run_reactor::Watermark,
    run_reactor::{AppLiveness, Consumer, Owner, Probe, Source, Stamp, StepWindow, Transport},
    x11::{self, Witness},
};
use atspi_common::{CoordType, ObjectRefOwned, Role, State, StateSet};
use rustix::process::getuid;
use serde::Serialize;
use std::{
    collections::{HashMap, HashSet},
    future::{Future, poll_fn},
    path::PathBuf,
    pin::{Pin, pin},
    sync::atomic::{AtomicU32, Ordering},
    task::Poll,
    time::{Duration, Instant},
};
use tokio::{
    runtime::{Builder, Runtime},
    task::yield_now,
    time::{timeout, timeout_at},
};
use zbus::{
    Connection, Message,
    names::UniqueName,
    zvariant::{DynamicDeserialize, DynamicType, OwnedValue},
};

/// Window-relative `(x, y, width, height)`.
pub type Bounds = (i32, i32, i32, i32);

#[derive(Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ReadbackKind {
    Controls,
    Question,
    SaveAs,
}

#[derive(Default, Serialize)]
struct Chooser {
    entry: Option<(String, String)>,
    entry_box: Option<Bounds>,
    folder: Option<PathBuf>,
    documents_box: Option<Bounds>,
}

#[derive(Serialize)]
pub(crate) struct Readback {
    application: String,
    window: String,
    focus: Option<String>,
    values: Vec<(String, String)>,
    controls: Vec<(String, String, Bounds, u64)>,
    controls_complete: bool,
    question: bool,
    #[serde(flatten)]
    chooser: Chooser,
}

const NAME_HAS_NO_OWNER: &str = "org.freedesktop.DBus.Error.NameHasNoOwner";
const SENDER_MISMATCH: &str = "ax_sender_mismatch";
const BUS_MISMATCH: &str = "ax_bus_mismatch";
const REGISTRY_MISMATCH: &str = "ax_registry_mismatch";
const APP_CHANGED: &str = "ax_app_changed";
const ANCESTRY_CHANGED: &str = "ax_ancestry_changed";
const TARGET_AMBIGUOUS: &str = "ax_ambiguous_target";
const TARGET_MISSING: &str = "ax_target_missing";
const TARGET_CHANGED: &str = "ax_target_changed";
const FOCUS_CHANGED: &str = "ax_focus_changed";
const EFFECT_UNAVAILABLE: &str = "ax_effect_unavailable";
const VALUE_UNAVAILABLE: &str = "ax_value_unavailable";
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";
const CHILD_LIMIT: usize = 128;
const NODE_LIMIT: usize = 384;
/// The click receiver recheck's descent bound, shared by the cut readback.
const HIT_DEPTH: usize = 32;
const TEXT_LIMIT: usize = 4096;
/// Sibling queries in flight at once.
const PIPELINE: usize = 32;
const CALCULATOR_KEYS: [&str; 18] = [
    "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "+", "−", "×", "÷", "=", ".", "(", ")",
];

fn bit(state: State) -> u64 {
    StateSet::new(state).bits()
}

fn has(states: u64, flags: &[State]) -> bool {
    flags.iter().all(|flag| states & bit(*flag) != 0)
}

fn menu(role: u32) -> bool {
    matches!(
        Role::try_from(role),
        Ok(Role::MenuItem | Role::CheckMenuItem | Role::RadioMenuItem)
    )
}

/// Roles whose state the full reader publishes.
fn stateful(role: u32) -> bool {
    menu(role)
        || matches!(
            Role::try_from(role),
            Ok(Role::ListItem | Role::TreeItem | Role::TableRow | Role::ToggleButton)
        )
}

fn listed(role: u32) -> bool {
    stateful(role)
        || matches!(
            Role::try_from(role),
            Ok(Role::Button | Role::PushButtonMenu)
        )
}

/// Faults that leave the transport and its pins trusted. After a press they
/// describe a tree in flux, which is not yet proof.
fn pending(code: &str) -> bool {
    matches!(
        code,
        APP_UNREGISTERED
            | WINDOW_MISMATCH
            | TARGET_MISSING
            | TARGET_AMBIGUOUS
            | TARGET_CHANGED
            | ANCESTRY_CHANGED
            | FOCUS_CHANGED
    )
}

/// The native drawable and title that select one accessible window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scope {
    pub witness: Witness,
    pub title: String,
}

impl Scope {
    fn calculator(&self) -> bool {
        self.witness
            .executable
            .file_name()
            .is_some_and(|name| name == "gnome-calculator")
    }
}

/// An issued control. A read joins it by unique name and box over the whole inventory.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Target {
    pub object: String,
    pub role: u32,
    pub name: String,
    pub bounds: Bounds,
}

impl From<&ClickTarget> for Target {
    fn from(target: &ClickTarget) -> Self {
        Self {
            object: target.object.clone(),
            role: target.native_role,
            name: target.name.clone(),
            bounds: target.bounds,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Control {
    pub object: String,
    pub parent: String,
    pub role: u32,
    pub name: String,
    pub bounds: Bounds,
    pub states: u64,
}

impl Control {
    /// State that can prove an activation. Hover sets SELECTED on a menu role
    /// and can hold it on an inert item, so only CHECKED latches there.
    pub fn latched(&self) -> u64 {
        let checked = bit(State::Checked);
        self.states
            & if menu(self.role) {
                checked
            } else {
                checked | bit(State::Expanded) | bit(State::Selected)
            }
    }

    fn same(&self, other: &Self) -> bool {
        (
            &self.object,
            &self.parent,
            self.role,
            &self.name,
            self.bounds,
            self.latched(),
        ) == (
            &other.object,
            &other.parent,
            other.role,
            &other.name,
            other.bounds,
            other.latched(),
        )
    }
}

/// One complete walk of the joined window, in the full reader's order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Walk {
    pub registry: String,
    pub application: String,
    pub window: String,
    pub calculator: bool,
    pub focus: Vec<String>,
    pub values: Vec<(String, String)>,
    pub controls: Vec<Control>,
}

impl Walk {
    pub fn control(&self, target: &Target) -> Result<&Control> {
        let mut matched = self
            .controls
            .iter()
            .filter(|control| control.name == target.name && control.bounds == target.bounds);
        let control = matched
            .next()
            .ok_or_else(|| Fault::refuse(TARGET_MISSING))?;
        require(matched.next().is_none(), TARGET_AMBIGUOUS)?;
        require(
            control.object == target.object && control.role == target.role,
            TARGET_CHANGED,
        )?;
        Ok(control)
    }

    /// Refuse a target whose activation this lane cannot prove. A plain
    /// button outside the calculator needs another proof route.
    pub fn admit(&self, target: &Target) -> Result<&Control> {
        let control = self.control(target)?;
        if self.calculator {
            require(
                control.role == Role::Button as u32
                    && CALCULATOR_KEYS.contains(&control.name.as_str())
                    && self.values.len() == 1,
                VALUE_UNAVAILABLE,
            )?;
        } else {
            require(stateful(control.role), EFFECT_UNAVAILABLE)?;
        }
        Ok(control)
    }

    /// The `(node, name, box, state)` rows the full reader publishes for this scope.
    pub fn legacy(&self) -> Vec<(String, String, Bounds, u64)> {
        let mask = bit(State::Checked) | bit(State::Expanded) | bit(State::Selected);
        self.controls
            .iter()
            .filter(|control| !self.calculator && stateful(control.role))
            .map(|control| {
                let (node, name) = (control.object.clone(), control.name.clone());
                (node, name, control.bounds, control.states & mask)
            })
            .collect()
    }

    fn joined(&self, fresh: &Self) -> Result<()> {
        require(fresh.registry == self.registry, REGISTRY_MISMATCH)?;
        require(fresh.application == self.application, APP_CHANGED)
    }

    fn unchanged(&self, fresh: &Self) -> Result<()> {
        self.joined(fresh)?;
        require(fresh.window == self.window, WINDOW_MISMATCH)?;
        require(fresh.focus == self.focus, FOCUS_CHANGED)?;
        require(
            fresh.values == self.values
                && fresh.controls.len() == self.controls.len()
                && fresh
                    .controls
                    .iter()
                    .zip(&self.controls)
                    .all(|(fresh, issued)| fresh.same(issued)),
            TARGET_CHANGED,
        )
    }

    fn effect(&self, fresh: &Self, target: &Target) -> Result<Option<Effect>> {
        self.joined(fresh)?;
        if fresh.window != self.window {
            return Ok(None);
        }
        if self.calculator {
            let ([(node, before)], [(current, after)]) =
                (self.values.as_slice(), fresh.values.as_slice())
            else {
                return Ok(None);
            };
            return Ok((node == current && before != after).then(|| Effect::Value {
                object: node.clone(),
                before: before.clone(),
                after: after.clone(),
            }));
        }
        let (before, after) = (self.control(target)?, fresh.control(target)?);
        Ok(
            (before.latched() != after.latched()).then(|| Effect::State {
                object: after.object.clone(),
                before: before.latched(),
                after: after.latched(),
            }),
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub enum Effect {
    State {
        object: String,
        before: u64,
        after: u64,
    },
    Value {
        object: String,
        before: String,
        after: String,
    },
}

/// What released the read that produced a proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum Wake {
    Probe,
    Event,
    Fallback,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Proof {
    pub walk: Walk,
    /// Absent before the press. After it only a latched state or a changed value.
    pub effect: Option<Effect>,
    pub wake: Wake,
    pub completed_ns: u64,
}

/// Costs charged by this reader. `calls` counts every sender-checked call.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Trace {
    pub connects: u32,
    pub calls: u32,
    pub walks: u32,
    pub nodes: u32,
    pub event_wakes: u32,
    pub fallback_wakes: u32,
    pub walk_ns: u64,
}

struct Link {
    bus: Connection,
    events: Option<ControlRegistration>,
    serial: u32,
}

/// Socket inode and bus ID of the first authenticated transport. They stay
/// pinned for the reader's life, through every evicted link.
type Endpoint = Option<((u64, u64), String)>;

fn same_bus(pinned: &str, id: &str) -> Result<()> {
    require(id == pinned, BUS_MISMATCH)
}

#[derive(Default)]
struct Row {
    shown: bool,
    states: u64,
    role: u32,
    children: Vec<String>,
    listed: Option<(String, Bounds)>,
    /// Bounds of this embedded pane's forward parent and of the pane itself.
    pane: Option<(Bounds, Bounds)>,
    pointer_clip: Option<Bounds>,
    geometry_withheld: bool,
    text: Option<String>,
    /// A bounded Controls readback left this node's children out.
    cut: bool,
}

type Tree = HashMap<String, (String, Row)>;

#[derive(Clone, Copy)]
struct Session<'a> {
    bus: &'a Connection,
    calls: &'a AtomicU32,
    program_readback: bool,
}

pub(super) async fn pipelined<T, F: Future<Output = Result<T>>>(
    work: impl IntoIterator<Item = F>,
) -> Result<Vec<T>> {
    let mut work = work.into_iter();
    let mut output = Vec::new();
    loop {
        let mut jobs: Vec<(Pin<Box<F>>, Option<T>)> = work
            .by_ref()
            .take(PIPELINE)
            .map(|job| (Box::pin(job), None))
            .collect();
        if jobs.is_empty() {
            return Ok(output);
        }
        poll_fn(|cx| {
            let mut done = true;
            for (job, slot) in &mut jobs {
                if slot.is_none() {
                    match job.as_mut().poll(cx) {
                        Poll::Ready(Ok(value)) => *slot = Some(value),
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Pending => done = false,
                    }
                }
            }
            if done {
                Poll::Ready(Ok(()))
            } else {
                Poll::Pending
            }
        })
        .await?;
        output.extend(jobs.into_iter().filter_map(|(_, slot)| slot));
    }
}

fn until<T>(runtime: &Runtime, end: Instant, work: impl Future<Output = Result<T>>) -> Result<T> {
    require(Instant::now() < end, AX_DEADLINE)?;
    runtime
        .block_on(async { timeout_at(end.into(), work).await })
        .map_err(|_| Fault::refuse(AX_DEADLINE))?
}

/// Reuse the retained transport only while the pinned socket and bus identity hold.
async fn connect(
    service: &ProgramAccess,
    link: &mut Option<Link>,
    endpoint: &mut Endpoint,
    calls: &AtomicU32,
    trace: &mut Trace,
) -> Result<Connection> {
    check_program_bus(service)?;
    let socket = ax_socket_identity(&service.socket).map_err(program_bus_connect_error)?;
    // A rebound path is refused before any transport is used or opened.
    require(
        endpoint
            .as_ref()
            .is_none_or(|(pinned, _)| *pinned == socket),
        BUS_MISMATCH,
    )?;
    if let (Some(held), Some((_, pinned))) = (link.as_ref(), endpoint.as_ref())
        && !held.bus.is_closed()
    {
        let session = Session {
            bus: &held.bus,
            calls,
            program_readback: false,
        };
        match session.bus_id().await {
            Ok(id) => {
                same_bus(pinned, &id)?;
                return Ok(held.bus.clone());
            }
            Err(error) if error.code == SENDER_MISMATCH => return Err(error),
            // A failed call can precede zbus marking the socket closed.
            Err(_) => (),
        }
    }
    *link = None;
    let bus = service.connect().await?;
    let id = Session {
        bus: &bus,
        calls,
        program_readback: false,
    }
    .bus_id()
    .await?;
    require(
        ax_socket_identity(&service.socket).map_err(program_bus_connect_error)? == socket,
        BUS_MISMATCH,
    )?;
    let (_, pinned) = endpoint.get_or_insert_with(|| (socket, id.clone()));
    same_bus(pinned, &id)?;
    trace.connects += 1;
    *link = Some(Link {
        bus: bus.clone(),
        events: None,
        serial: trace.connects,
    });
    Ok(bus)
}

impl Session<'_> {
    /// Keep authenticated method errors typed until the caller interprets them.
    async fn request<B: Serialize + DynamicType>(
        self,
        owner: &str,
        path: &str,
        interface: &str,
        method: &str,
        body: &B,
    ) -> Result<zbus::Result<Message>> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let call = self
            .bus
            .call_method(Some(owner), path, Some(interface), method, body);
        let result = if self.program_readback {
            timeout(Duration::from_millis(500), call)
                .await
                .map_err(|_| Fault::refuse(AX_DEADLINE))?
        } else {
            call.await
        };
        if let Ok(reply) | Err(zbus::Error::MethodError(_, _, reply)) = &result {
            require(
                reply.header().sender().map(|name| name.as_str()) == Some(owner),
                SENDER_MISMATCH,
            )?;
        }
        Ok(result)
    }

    async fn call<T: for<'de> DynamicDeserialize<'de>, B: Serialize + DynamicType>(
        self,
        owner: &str,
        path: &str,
        interface: &str,
        method: &str,
        body: &B,
    ) -> Result<T> {
        let reply = self
            .request(owner, path, interface, method, body)
            .await?
            .map_err(Fault::runtime)?;
        let body = reply.body();
        require(
            !self.program_readback || body.len() <= 65536,
            TREE_INCOMPLETE,
        )?;
        body.deserialize().map_err(Fault::runtime)
    }

    async fn candidate_pid(self, app: &str) -> Result<Option<u32>> {
        match self
            .request(DB, DB_PATH, DB, "GetConnectionUnixProcessID", &app)
            .await?
        {
            Ok(reply) => reply.body().deserialize().map(Some).map_err(Fault::runtime),
            Err(zbus::Error::MethodError(name, _, _)) if name.as_str() == NAME_HAS_NO_OWNER => {
                Ok(None)
            }
            Err(error) => Err(Fault::runtime(error)),
        }
    }

    async fn subscribe(
        self,
        registration: &mut Option<ControlRegistration>,
        registry: &str,
        app: &str,
        node: &str,
        value: Option<&str>,
        pinned: &str,
    ) -> Result<ControlEvents> {
        ControlRegistration::ensure_with(
            registration,
            registry,
            app,
            value.is_some(),
            async |event, register| {
                if register {
                    self.call::<(), _>(
                        registry,
                        REGISTRY_PATH,
                        REGISTRY,
                        "RegisterEvent",
                        &(event, Vec::<String>::new(), app),
                    )
                    .await
                } else {
                    self.call::<(), _>(registry, REGISTRY_PATH, REGISTRY, "DeregisterEvent", &event)
                        .await
                }
            },
        )
        .await?;
        let barrier = self
            .request(DB, DB_PATH, DB, "GetId", &())
            .await?
            .map_err(Fault::runtime)?;
        let id: String = barrier.body().deserialize().map_err(Fault::runtime)?;
        same_bus(pinned, &id)?;
        ControlEvents::subscribe_after(self.bus, app, node, value, &barrier).await
    }

    async fn bus_id(self) -> Result<String> {
        self.call(DB, DB_PATH, DB, "GetId", &()).await
    }

    async fn owner(self, name: &str, pid: u32, code: &str) -> Result<()> {
        let owner: u32 = self
            .call(DB, DB_PATH, DB, "GetConnectionUnixProcessID", &name)
            .await?;
        let uid: u32 = self
            .call(DB, DB_PATH, DB, "GetConnectionUnixUser", &name)
            .await?;
        require(owner == pid && uid == getuid().as_raw(), code)
    }

    async fn states(self, app: &str, path: &str) -> Result<u64> {
        // Raw words keep a state this build does not name from failing the read.
        let words: Vec<u32> = self.call(app, path, ACC, "GetState", &()).await?;
        require(words.len() == 2, TREE_INCOMPLETE)?;
        Ok(u64::from(words[0]) | u64::from(words[1]) << 32)
    }

    async fn name(self, app: &str, path: &str) -> Result<String> {
        let value: OwnedValue = self
            .call(app, path, PROPERTIES, "Get", &(ACC, "Name"))
            .await?;
        String::try_from(value).map_err(Fault::runtime)
    }

    async fn gtk4_app(self, app: &str) -> Result<bool> {
        let text = |name| async move {
            match self
                .request(app, ROOT, PROPERTIES, "Get", &(APP, name))
                .await?
            {
                Ok(reply) => {
                    let value: OwnedValue = reply.body().deserialize().map_err(Fault::runtime)?;
                    String::try_from(value).map(Some).map_err(Fault::runtime)
                }
                Err(zbus::Error::MethodError(_, _, _)) => Ok(None),
                Err(error) => Err(Fault::runtime(error)),
            }
        };
        Ok(text("ToolkitName").await?.as_deref() == Some("GTK")
            && text("Version")
                .await?
                .is_some_and(|version| version.starts_with("4.")))
    }

    async fn extents(self, app: &str, path: &str, coords: CoordType) -> Result<Bounds> {
        self.call(app, path, COMPONENT, "GetExtents", &(coords as u32))
            .await
    }

    async fn children(self, app: &str, path: &str) -> Result<Vec<String>> {
        let rows: Vec<ObjectRefOwned> = self.call(app, path, ACC, "GetChildren", &()).await?;
        let limit = if self.program_readback {
            NODE_LIMIT
        } else {
            CHILD_LIMIT
        };
        require(
            rows.len() <= limit
                && rows
                    .iter()
                    .all(|row| row.name_as_str() == Some(app) && !row.is_null()),
            TREE_INCOMPLETE,
        )?;
        Ok(rows.iter().map(|row| row.path_as_str().into()).collect())
    }

    async fn parent(self, app: &str, path: &str) -> Result<String> {
        let value: OwnedValue = self
            .call(app, path, PROPERTIES, "Get", &(ACC, "Parent"))
            .await?;
        // A null or foreign parent is not the recorded edge.
        ObjectRefOwned::try_from(value)
            .ok()
            .filter(|parent| !parent.is_null() && parent.name_as_str() == Some(app))
            .map(|parent| parent.path_as_str().into())
            .ok_or_else(|| Fault::refuse(ANCESTRY_CHANGED))
    }

    /// Join the registry and the one application to their witnessed processes.
    async fn identify(
        self,
        service: &ProgramAccess,
        pinned: &str,
        witness: &Witness,
    ) -> Result<(String, String)> {
        check_program_bus(service)?;
        same_bus(pinned, &self.bus_id().await?)?;
        let registry: String = self
            .call(DB, DB_PATH, DB, "GetNameOwner", &REGISTRY)
            .await?;
        require(
            registry.starts_with(':') && UniqueName::try_from(registry.as_str()).is_ok(),
            REGISTRY_MISMATCH,
        )?;
        self.owner(&registry, service.registry.0, REGISTRY_MISMATCH)
            .await?;
        let (pid, birth) = service.registry;
        service.image.witness(pid, birth, REGISTRY_MISMATCH)?;
        require(
            x11::start(witness.pid)? == witness.start_time,
            "stale_process",
        )?;
        let apps: Vec<ObjectRefOwned> = self.call(&registry, ROOT, ACC, "GetChildren", &()).await?;
        require(apps.len() <= 128, TREE_INCOMPLETE)?;
        let names = apps
            .iter()
            .map(|app| {
                app.name_as_str()
                    .filter(|name| UniqueName::try_from(*name).is_ok())
                    .ok_or_else(|| Fault::refuse(TREE_INCOMPLETE))
            })
            .collect::<Result<Vec<_>>>()?;
        let pids = pipelined(names.iter().map(|name| self.candidate_pid(name))).await?;
        let mut matched = apps
            .iter()
            .zip(names)
            .zip(pids)
            .filter(|(_, pid)| *pid == Some(witness.pid));
        let ((app, name), _) = matched
            .next()
            .ok_or_else(|| Fault::refuse(APP_UNREGISTERED))?;
        require(
            matched.next().is_none() && app.path_as_str() == ROOT,
            "ax_ambiguous_app",
        )?;
        self.owner(name, witness.pid, "ax_owner_mismatch").await?;
        Ok((registry, name.to_owned()))
    }

    async fn window(self, app: &str, scope: &Scope, program_readback: bool) -> Result<String> {
        #[derive(PartialEq)]
        enum Join {
            None,
            Screen,
            Local,
        }

        let w = &scope.witness;
        let drawable: Bounds = (w.x.into(), w.y.into(), w.width.into(), w.height.into());
        let surface = (0, 0, drawable.2, drawable.3);
        let rows = self.children(app, ROOT).await?;
        let candidates = pipelined(rows.iter().map(|path| async move {
            let states = self.states(app, path).await?;
            if has(states, &[State::Defunct])
                || !has(states, &[State::Showing, State::Visible])
                || self.name(app, path).await? != scope.title
            {
                return Ok(Join::None);
            }
            // Program readback joins the native drawable by title and geometry.
            // GTK can expose a toplevel as a file chooser instead of a dialog.
            if !program_readback {
                let role: u32 = self.call(app, path, ACC, "GetRole", &()).await?;
                if !matches!(
                    Role::try_from(role),
                    Ok(Role::Frame | Role::Window | Role::Dialog)
                ) {
                    return Ok(Join::None);
                }
            }
            let screen = self.extents(app, path, CoordType::Screen).await?;
            Ok(if screen == drawable {
                Join::Screen
            } else if screen == surface && has(states, &[State::Active]) {
                Join::Local
            } else {
                Join::None
            })
        }))
        .await?;
        // GTK4 can report the window-local origin for screen coordinates.
        let local =
            program_readback || (candidates.contains(&Join::Local) && self.gtk4_app(app).await?);
        let mut matched = None;
        for (path, candidate) in rows.into_iter().zip(candidates) {
            let joined = match candidate {
                Join::None => false,
                Join::Screen => true,
                Join::Local => {
                    local && self.extents(app, &path, CoordType::Window).await? == surface
                }
            };
            if joined {
                require(matched.is_none(), "ax_ambiguous_window")?;
                matched = Some(path);
            }
        }
        matched.ok_or_else(|| Fault::refuse(WINDOW_MISMATCH))
    }

    async fn text(self, app: &str, path: &str) -> Result<String> {
        let range = (0i32, TEXT_LIMIT as i32 + 1);
        let value: String = self.call(app, path, TEXT, "GetText", &range).await?;
        require(value.chars().count() <= TEXT_LIMIT, TREE_INCOMPLETE)?;
        Ok(value)
    }

    async fn node(
        self,
        app: &str,
        (path, parent): (&str, &str),
        calculator: bool,
        readback: Option<ReadbackKind>,
        (surface, parent_row): (Bounds, Option<&Row>),
    ) -> Result<Row> {
        let states = self.states(app, path).await?;
        if has(states, &[State::Defunct]) || !has(states, &[State::Showing, State::Visible]) {
            return Ok(Row::default());
        }
        let role: u32 =
            if readback == Some(ReadbackKind::Question) || (readback.is_some() && calculator) {
                0
            } else {
                self.call(app, path, ACC, "GetRole", &()).await?
            };
        let mut geometry_withheld = parent_row.is_some_and(|row| row.geometry_withheld);
        let mut pointer_clip = parent_row.and_then(|row| row.pointer_clip);
        let mut pane = None;
        if !geometry_withheld && role == Role::RootPane as u32 {
            pane = self
                .pane_bounds(app, parent, path)
                .await
                .filter(|(parent, pane)| {
                    embedded_pane(pointer_clip.unwrap_or(surface), *parent, *pane)
                });
            if let Some((_, bounds)) = pane {
                pointer_clip = Some(bounds);
            } else {
                geometry_withheld = true;
            }
        } else if !geometry_withheld
            && let Some(clip) = pointer_clip
            && matches!(Role::try_from(role), Ok(Role::ScrollPane | Role::Viewport))
        {
            pointer_clip = self
                .extents(app, path, CoordType::Window)
                .await
                .ok()
                .filter(|bounds| contains(clip, *bounds));
            geometry_withheld = pointer_clip.is_none();
        }
        let mut text = None;
        if calculator && has(states, &[State::Editable]) {
            let interfaces: Vec<String> = self.call(app, path, ACC, "GetInterfaces", &()).await?;
            if interfaces.iter().any(|name| name == TEXT) {
                text = Some(self.text(app, path).await?);
            }
        }
        let listed = if !geometry_withheld
            && has(states, &[State::Sensitive])
            && match readback {
                None => listed(role),
                Some(ReadbackKind::Controls) => stateful(role),
                _ => false,
            } {
            let name = self.name(app, path).await?;
            let bounds = self.extents(app, path, CoordType::Window).await?;
            if pointer_clip.is_none_or(|clip| contains(clip, bounds)) {
                Some((name, bounds))
            } else {
                geometry_withheld = true;
                None
            }
        } else {
            None
        };
        // AXP1: the Controls readback of a large window reads a long child
        // list's count before the list and cuts it instead of failing. A node
        // without a readable count is listed under the ordinary limits.
        let (children, cut) = if readback == Some(ReadbackKind::Controls) && !calculator {
            let count: Option<OwnedValue> = self
                .call(app, path, PROPERTIES, "Get", &(ACC, "ChildCount"))
                .await
                .ok();
            match count.map(|count| i32::try_from(count).map(usize::try_from)) {
                None => (self.children(app, path).await?, false),
                Some(Ok(Ok(0))) => (Vec::new(), false),
                Some(Ok(Ok(count))) if count <= CHILD_LIMIT => {
                    (self.children(app, path).await?, false)
                }
                Some(_) => (Vec::new(), true),
            }
        } else {
            (self.children(app, path).await?, false)
        };
        Ok(Row {
            shown: true,
            states,
            role,
            children,
            listed,
            pane,
            pointer_clip,
            geometry_withheld,
            text,
            cut,
        })
    }

    async fn pane_bounds(self, app: &str, parent: &str, pane: &str) -> Option<(Bounds, Bounds)> {
        let parent = self.extents(app, parent, CoordType::Window).await.ok()?;
        let pane = self.extents(app, pane, CoordType::Window).await.ok()?;
        Some((parent, pane))
    }

    /// Follow the recorded forward edges, including any ancestors skipped by
    /// a hit reply. Rejoin each embedded pane to its live edge and geometry.
    async fn pointer_path(self, walk: &Walk, tree: &Tree, start: &str) -> Result<Vec<String>> {
        let app = walk.application.as_str();
        let mut path = start.to_owned();
        let mut chain = Vec::new();
        for _ in 0..=HIT_DEPTH {
            require(!chain.contains(&path), TARGET_CHANGED)?;
            chain.push(path.clone());
            if path == walk.window {
                chain.reverse();
                return Ok(chain);
            }
            if let Some((parent, row)) = tree.get(&path) {
                require(!row.geometry_withheld, TARGET_CHANGED)?;
                if let Some(bounds) = row.pane {
                    let count: OwnedValue = self
                        .call(app, parent, PROPERTIES, "Get", &(ACC, "ChildCount"))
                        .await?;
                    let count = i32::try_from(count).map_err(Fault::runtime)?;
                    require(
                        (1..=NODE_LIMIT as i32).contains(&count)
                            && self.children(app, parent).await?.contains(&path)
                            && self.call::<u32, _>(app, &path, ACC, "GetRole", &()).await?
                                == Role::RootPane as u32
                            && self.pane_bounds(app, parent, &path).await == Some(bounds),
                        TARGET_CHANGED,
                    )?;
                } else if row.pointer_clip.is_some() {
                    require(self.parent(app, &path).await? == *parent, TARGET_CHANGED)?;
                    if matches!(
                        Role::try_from(row.role),
                        Ok(Role::ScrollPane | Role::Viewport)
                    ) {
                        require(
                            self.extents(app, &path, CoordType::Window).await.ok()
                                == row.pointer_clip,
                            TARGET_CHANGED,
                        )?;
                    }
                }
                path = parent.clone();
            } else {
                let role: u32 = self.call(app, &path, ACC, "GetRole", &()).await?;
                require(role != Role::RootPane as u32, TARGET_CHANGED)?;
                path = self.parent(app, &path).await?;
            }
        }
        Err(Fault::refuse(TARGET_CHANGED))
    }

    /// Whether a click at a control's center lands on it, as the click
    /// receiver recheck resolves a point: the descent stops at an object
    /// without a Component interface, and the first interactive object at or
    /// above the deepest hit must be the control itself.
    async fn lands_on(self, walk: &Walk, tree: &Tree, control: &Control) -> Result<bool> {
        let app = walk.application.as_str();
        let (x, y, width, height) = control.bounds;
        let (Some(x), Some(y)) = (x.checked_add(width / 2), y.checked_add(height / 2)) else {
            return Ok(false);
        };
        if width <= 0 || height <= 0 {
            return Ok(false);
        }
        let point = (x, y, CoordType::Window as u32);
        let mut path = walk.window.clone();
        let mut hits = vec![path.clone()];
        for _ in 0..=HIT_DEPTH {
            let interfaces: Vec<String> = self.call(app, &path, ACC, "GetInterfaces", &()).await?;
            if !interfaces.iter().any(|name| name == COMPONENT) {
                break;
            }
            let hit: ObjectRefOwned = self
                .call(app, &path, COMPONENT, "GetAccessibleAtPoint", &point)
                .await?;
            if hit.is_null() {
                break;
            }
            if hit.name_as_str() != Some(app) {
                return Ok(false);
            }
            if hit.path_as_str() == path {
                break;
            }
            if hits.len() > HIT_DEPTH {
                return Ok(false);
            }
            path = hit.path_as_str().into();
            hits.push(path.clone());
        }
        for _ in 0..HIT_DEPTH {
            if path == walk.window {
                return Ok(false);
            }
            let role: u32 = self.call(app, &path, ACC, "GetRole", &()).await?;
            if listed(role) {
                if path != control.object || role != control.role {
                    return Ok(false);
                }
                let chain = self.pointer_path(walk, tree, hits.last().unwrap()).await?;
                let mut ancestors = chain.iter();
                return Ok(hits.iter().all(|hit| ancestors.any(|path| path == hit))
                    && chain.contains(&control.object)
                    && self.extents(app, &path, CoordType::Window).await? == control.bounds);
            }
            path = self.parent(app, &path).await?;
        }
        Ok(false)
    }

    async fn ancestry(self, walk: &Walk, tree: &Tree, object: &str) -> Result<()> {
        // Each recorded edge came from a parent's child list.
        let mut chain = Vec::new();
        let mut child = object;
        while let Some((parent, _)) = tree.get(child) {
            chain.push((child, parent.as_str()));
            child = parent;
        }
        require(child == walk.window, ANCESTRY_CHANGED)?;
        chain.push((walk.window.as_str(), ROOT));
        let parents = pipelined(
            chain
                .iter()
                .map(|(child, _)| self.parent(&walk.application, child)),
        )
        .await?;
        require(
            chain
                .iter()
                .zip(&parents)
                .all(|((_, recorded), live)| live == recorded),
            ANCESTRY_CHANGED,
        )
    }

    /// Reprove the joined target and the independent effect witnesses after the batched reads.
    async fn close(self, walk: &Walk, tree: &Tree, target: &Target) -> Result<()> {
        let app = walk.application.as_str();
        let control = walk.control(target)?;
        let object = control.object.as_str();
        self.ancestry(walk, tree, object).await?;
        if tree[object].1.pointer_clip.is_some() {
            self.pointer_path(walk, tree, object).await?;
        }
        let states = self.states(app, object).await?;
        let role: u32 = self.call(app, object, ACC, "GetRole", &()).await?;
        let name = self.name(app, object).await?;
        let bounds = self.extents(app, object, CoordType::Window).await?;
        require(
            (states, role, &name, bounds)
                == (control.states, control.role, &control.name, control.bounds),
            TARGET_CHANGED,
        )?;
        pipelined(
            walk.focus
                .iter()
                .filter(|focus| focus.as_str() != object)
                .map(|focus| async move {
                    self.ancestry(walk, tree, focus).await?;
                    let states = self.states(app, focus).await?;
                    require(
                        !has(states, &[State::Defunct])
                            && has(states, &[State::Showing, State::Visible, State::Focused]),
                        FOCUS_CHANGED,
                    )
                }),
        )
        .await?;
        if walk.calculator
            && let [(display, value)] = walk.values.as_slice()
        {
            self.ancestry(walk, tree, display).await?;
            let states = self.states(app, display).await?;
            require(
                !has(states, &[State::Defunct])
                    && has(states, &[State::Showing, State::Visible, State::Editable])
                    && self.text(app, display).await? == *value,
                TARGET_CHANGED,
            )?;
        }
        Ok(())
    }

    async fn walk(
        self,
        service: &ProgramAccess,
        pinned: &str,
        scope: &Scope,
        readback: Option<ReadbackKind>,
    ) -> Result<(Walk, Tree)> {
        let (registry, app) = self.identify(service, pinned, &scope.witness).await?;
        let window = self.window(&app, scope, readback.is_some()).await?;
        let calculator = scope.calculator();
        let bounded = readback == Some(ReadbackKind::Controls) && !calculator;
        let surface = (
            0,
            0,
            i32::from(scope.witness.width),
            i32::from(scope.witness.height),
        );
        let top = self.children(&app, &window).await?;
        let mut tree = Tree::new();
        let mut seen = HashSet::from([window.clone()]);
        let mut level: Vec<(String, String)> = top
            .iter()
            .map(|path| (path.clone(), window.clone()))
            .collect();
        let mut found = level.len();
        let mut depth = 1;
        // AXP1 r2: a bounded Controls walk lists a menu's children only after
        // every other level, so the hidden items of closed menus cannot crowd
        // visible tool bars out of the node limit. Each deferred list is read
        // in tree order while it fits and named as cut once it does not.
        let mut menus: Vec<(String, Vec<String>)> = Vec::new();
        loop {
            if level.is_empty() {
                for (path, children) in std::mem::take(&mut menus) {
                    let row = &mut tree.get_mut(&path).unwrap().1;
                    if found + children.len() > NODE_LIMIT {
                        row.cut = true;
                        continue;
                    }
                    found += children.len();
                    level.extend(children.iter().map(|child| (child.clone(), path.clone())));
                    row.children = children;
                }
                if level.is_empty() {
                    break;
                }
            }
            require(
                (readback.is_some() || depth <= PROGRAM_TREE_DEPTH)
                    && found <= NODE_LIMIT
                    && level.iter().all(|(path, _)| seen.insert(path.clone())),
                TREE_INCOMPLETE,
            )?;
            let mut next = Vec::new();
            let rows = pipelined(level.iter().map(|(path, parent)| {
                self.node(
                    &app,
                    (path, parent),
                    calculator,
                    readback,
                    (surface, tree.get(parent).map(|(_, row)| row)),
                )
            }))
            .await?;
            for ((path, parent), mut row) in level.into_iter().zip(rows) {
                if bounded && row.role == Role::Menu as u32 && !row.children.is_empty() {
                    menus.push((path.clone(), std::mem::take(&mut row.children)));
                }
                if bounded && found + row.children.len() > NODE_LIMIT {
                    // The walk keeps its breadth-first prefix and names the rest
                    // as cut. The same tree is always cut at the same node.
                    row.children.clear();
                    row.cut = true;
                }
                found += row.children.len();
                require(found <= NODE_LIMIT, TREE_INCOMPLETE)?;
                next.extend(
                    row.children
                        .iter()
                        .map(|child| (child.clone(), path.clone())),
                );
                tree.insert(path, (parent, row));
            }
            level = next;
            depth += 1;
        }
        // Publish in the full reader's depth-first order.
        let (mut focus, mut values, mut controls) = (Vec::new(), Vec::new(), Vec::new());
        let mut stack: Vec<&String> = top.iter().collect();
        while let Some(path) = stack.pop() {
            let (parent, row) = &tree[path];
            if !row.shown {
                continue;
            }
            if has(row.states, &[State::Focused]) {
                focus.push(path.clone());
            }
            if let Some(text) = &row.text {
                values.push((path.clone(), text.clone()));
            }
            if let Some((name, bounds)) = &row.listed {
                controls.push(Control {
                    object: path.clone(),
                    parent: parent.clone(),
                    role: row.role,
                    name: name.clone(),
                    bounds: *bounds,
                    states: row.states,
                });
            }
            stack.extend(&row.children);
        }
        focus.sort_unstable();
        let walk = Walk {
            registry,
            application: app,
            window,
            calculator,
            focus,
            values,
            controls,
        };
        Ok((walk, tree))
    }

    async fn check_walk(
        self,
        service: &ProgramAccess,
        pinned: &str,
        scope: &Scope,
        walk: &Walk,
        program_readback: bool,
    ) -> Result<()> {
        // Close on the identity after the last window probe.
        require(
            self.window(&walk.application, scope, program_readback)
                .await?
                == walk.window,
            WINDOW_MISMATCH,
        )?;
        let (registry, app) = self.identify(service, pinned, &scope.witness).await?;
        require(registry == walk.registry, REGISTRY_MISMATCH)?;
        require(app == walk.application, APP_CHANGED)?;
        Ok(())
    }

    async fn children_with_role(self, app: &str, path: &str, role: Role) -> Result<Vec<String>> {
        let children = self.children(app, path).await?;
        let roles = pipelined(children.iter().map(|child| async move {
            self.call::<u32, _>(app, child, ACC, "GetRole", &()).await
        }))
        .await?;
        Ok(children
            .into_iter()
            .zip(roles)
            .filter_map(|(child, actual)| (actual == role as u32).then_some(child))
            .collect())
    }

    async fn chooser_folder(self, app: &str, path: &str) -> Result<Option<PathBuf>> {
        let mut buttons = Vec::new();
        for panel in self.children_with_role(app, path, Role::Panel).await? {
            buttons.extend(
                self.children_with_role(app, &panel, Role::ToggleButton)
                    .await?,
            );
        }
        let states = pipelined(buttons.iter().map(|button| self.states(app, button))).await?;
        let checked: Vec<_> = states
            .iter()
            .enumerate()
            .filter_map(|(index, state)| has(*state, &[State::Checked]).then_some(index))
            .collect();
        let [checked] = checked.as_slice() else {
            return Ok(None);
        };
        let crumbs = pipelined(
            buttons[*checked..]
                .iter()
                .map(|button| self.name(app, button)),
        )
        .await?;
        Ok(match crumbs.split_last() {
            Some((root, parts))
                if root == "File System Root"
                    && parts.iter().all(|part| {
                        !matches!(part.as_str(), "" | "." | "..") && !part.contains('/')
                    }) =>
            {
                Some(
                    std::iter::once("/")
                        .chain(parts.iter().rev().map(String::as_str))
                        .collect(),
                )
            }
            _ => None,
        })
    }

    async fn chooser(self, walk: &Walk, tree: &Tree) -> Result<Chooser> {
        let app = &walk.application;
        let (mut entries, mut folders, mut documents) = (Vec::new(), Vec::new(), Vec::new());
        for (path, (_, row)) in tree.iter().filter(|(_, (_, row))| row.shown) {
            match Role::try_from(row.role) {
                Ok(Role::Text) if has(row.states, &[State::Editable, State::Sensitive]) => {
                    let range = (0i32, TEXT_LIMIT as i32 + 1);
                    let value: String = self.call(app, path, TEXT, "GetText", &range).await?;
                    if value.chars().count() <= TEXT_LIMIT {
                        let bounds = self.extents(app, path, CoordType::Window).await?;
                        entries.push(((path.clone(), value), bounds));
                    }
                }
                Ok(Role::Filler) if self.name(app, path).await? == "PathBar Layer" => {
                    folders.extend(self.chooser_folder(app, path).await?);
                }
                Ok(Role::TableCell) if self.name(app, path).await? == "documents" => {
                    documents.push(self.extents(app, path, CoordType::Window).await?);
                }
                _ => {}
            }
        }
        let (entry, entry_box) = match entries.pop() {
            Some((entry, bounds)) if entries.is_empty() => (Some(entry), Some(bounds)),
            _ => (None, None),
        };
        Ok(Chooser {
            entry,
            entry_box,
            folder: if folders.len() == 1 {
                folders.pop()
            } else {
                None
            },
            documents_box: if documents.len() == 1 {
                documents.pop()
            } else {
                None
            },
        })
    }
}

pub struct Reader {
    service: ProgramAccess,
    link: Option<Link>,
    endpoint: Endpoint,
    runtime: Runtime,
    calls: AtomicU32,
    trace: Trace,
    watches: u64,
}

impl Reader {
    /// `bus` and `registry` are the witnessed `(pid, start time)` of the
    /// private accessibility bus and its registry. `image` pins the registry executable.
    pub fn new(
        socket: PathBuf,
        bus: (u32, u64),
        registry: (u32, u64),
        image: FileIdentity,
    ) -> Result<Self> {
        let runtime = Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(program_reader_init)?;
        Ok(Self {
            service: ProgramAccess {
                socket,
                bus,
                registry,
                image,
            },
            link: None,
            endpoint: None,
            runtime,
            calls: AtomicU32::new(0),
            trace: Trace::default(),
            watches: 0,
        })
    }

    pub fn trace(&self) -> Trace {
        Trace {
            calls: self.calls.load(Ordering::Relaxed),
            ..self.trace
        }
    }

    fn session<T>(
        &mut self,
        end: Instant,
        work: impl AsyncFnOnce(Session<'_>, &ProgramAccess, &mut Option<Link>, &str) -> Result<T>,
    ) -> Result<T> {
        let Self {
            service,
            link,
            endpoint,
            runtime,
            calls,
            trace,
            ..
        } = self;
        let result = until(runtime, end, async {
            let bus = connect(service, link, endpoint, calls, trace).await?;
            let (socket, pinned) = endpoint
                .as_ref()
                .ok_or_else(|| Fault::refuse(BUS_MISMATCH))?;
            let session = Session {
                bus: &bus,
                calls,
                program_readback: false,
            };
            let output = work(session, service, link, pinned).await?;
            check_program_bus(service)?;
            require(
                ax_socket_identity(&service.socket).map_err(program_bus_connect_error)? == *socket,
                BUS_MISMATCH,
            )?;
            require(Instant::now() < end, AX_DEADLINE)?;
            Ok(output)
        });
        // Only a tree in flux keeps the transport. Any other fault must reauthenticate.
        if link.as_ref().is_some_and(|held| held.bus.is_closed())
            || result.as_ref().is_err_and(|error| !pending(&error.code))
        {
            *link = None;
        }
        result
    }

    /// Walk the joined window completely before `end`. With a target the read
    /// also joins it by unique name and box and reproves its row, ancestry and focus.
    pub fn read(&mut self, scope: &Scope, target: Option<&Target>, end: Instant) -> Result<Walk> {
        let started = Instant::now();
        let (walk, nodes) = self.session(end, async |session, service, _, pinned| {
            let (walk, tree) = session.walk(service, pinned, scope, None).await?;
            if let Some(target) = target {
                session.close(&walk, &tree, target).await?;
            }
            session
                .check_walk(service, pinned, scope, &walk, false)
                .await?;
            Ok((walk, tree.len()))
        })?;
        self.trace.walks += 1;
        self.trace.nodes = nodes as u32;
        self.trace.walk_ns = started.elapsed().as_nanos() as u64;
        Ok(walk)
    }

    pub(crate) fn readback(
        &mut self,
        scope: &Scope,
        kind: ReadbackKind,
        end: Instant,
    ) -> Result<Readback> {
        self.session(end, async |session, service, _, pinned| {
            let session = Session {
                program_readback: true,
                ..session
            };
            let (walk, tree) = session.walk(service, pinned, scope, Some(kind)).await?;
            let cut = tree.values().any(|(_, row)| row.cut);
            let geometry_withheld = tree.values().any(|(_, row)| row.geometry_withheld);
            let mut focused = walk
                .focus
                .iter()
                .filter(|path| has(tree[*path].1.states, &[State::Sensitive]));
            // A cut walk cannot prove the focus unique, so no key effect rests on it.
            let focus = focused
                .next()
                .filter(|_| focused.next().is_none() && !cut)
                .cloned();
            let chooser = if kind == ReadbackKind::SaveAs {
                session.chooser(&walk, &tree).await?
            } else {
                Chooser::default()
            };
            let question = kind == ReadbackKind::Question
                && session
                    .call::<u32, _>(&walk.application, &walk.window, ACC, "GetRole", &())
                    .await?
                    == Role::Dialog as u32;
            // Over a cut walk a control is published only where a click at its
            // center lands on it, so no duplicate in a cut subtree can receive it.
            let (walk_ref, tree_ref) = (&walk, &tree);
            let landed = pipelined(walk.controls.iter().map(|control| async move {
                let needs_hit =
                    cut || geometry_withheld || tree_ref[&control.object].1.pointer_clip.is_some();
                Ok(!needs_hit
                    || session
                        .lands_on(walk_ref, tree_ref, control)
                        .await
                        .unwrap_or(false))
            }))
            .await?;
            let landed: HashSet<_> = walk
                .controls
                .iter()
                .zip(landed)
                .filter_map(|(control, landed)| landed.then_some(control.object.as_str()))
                .collect();
            let controls_complete = kind == ReadbackKind::Controls
                && !cut
                && !geometry_withheld
                && landed.len() == walk.controls.len();
            session
                .check_walk(service, pinned, scope, &walk, true)
                .await?;
            let controls: Vec<_> = walk
                .legacy()
                .into_iter()
                .filter(|(node, ..)| landed.contains(node.as_str()))
                .collect();
            drop(landed);
            Ok(Readback {
                application: walk.application,
                window: walk.window,
                focus,
                values: walk.values,
                controls,
                controls_complete,
                question,
                chooser,
            })
        })
    }

    /// Bind an issued walk and target to one step. `Source` proves admission
    /// before the press and the effect after `AppLiveness::round_trip`.
    pub fn watch(
        &mut self,
        owner: &Owner,
        scope: Scope,
        target: Target,
        issued: Walk,
    ) -> Result<Watch<'_>> {
        issued.admit(&target)?;
        self.watches += 1;
        let stamp = Stamp {
            generation: self.watches,
            sequence: 0,
        };
        Ok(Watch {
            consumer: owner.consumer(Transport::Atspi, stamp)?,
            reader: self,
            scope,
            target,
            issued,
            events: None,
            armed: 0,
            stamp,
            pressed: false,
            fresh: false,
            hinted: false,
            #[cfg(test)]
            before_wait: None,
        })
    }

    /// One read answered by the joined application itself. A bus reply alone
    /// would not show that the application is serving requests.
    fn round_trip(&mut self, witness: &Witness, issued: &Walk, end: Instant) -> Result<()> {
        self.session(end, async |session, _, _, _| {
            require(
                x11::start(witness.pid)? == witness.start_time,
                "stale_process",
            )?;
            let app = issued.application.as_str();
            session.owner(app, witness.pid, "ax_owner_mismatch").await?;
            session.states(app, &issued.window).await?;
            require(
                x11::start(witness.pid)? == witness.start_time,
                "stale_process",
            )
        })
    }

    fn subscribe(
        &mut self,
        issued: &Walk,
        node: &str,
        value: Option<&str>,
        end: Instant,
    ) -> Result<Option<ControlEvents>> {
        self.session(end, async |session, _, link, pinned| {
            let Some(held) = link.as_mut() else {
                return Ok(None);
            };
            let (registry, app) = (issued.registry.as_str(), issued.application.as_str());
            let budget = end
                .saturating_duration_since(Instant::now())
                .saturating_sub(PROGRAM_POLL_INTERVAL)
                .min(CONTROL_SUBSCRIBE_BUDGET);
            if budget.is_zero() {
                return Ok(None);
            }
            let setup = timeout(
                budget,
                session.subscribe(&mut held.events, registry, app, node, value, pinned),
            )
            .await;
            match setup {
                Ok(Ok(events)) => Ok(Some(events)),
                failure => {
                    // Partial setup may have installed a match without returning a stream.
                    *link = None;
                    match failure {
                        Ok(Err(error))
                            if matches!(error.code.as_str(), SENDER_MISMATCH | BUS_MISMATCH) =>
                        {
                            Err(error)
                        }
                        _ => Ok(None),
                    }
                }
            }
        })
    }

    /// Take a buffered wake without waiting. Two turns let the socket reader
    /// and then the scoped drains run.
    fn hint(&self, events: Option<&ControlEvents>) -> bool {
        events.is_some_and(|events| {
            self.runtime.block_on(async {
                yield_now().await;
                yield_now().await;
                let mut ready = pin!(events.ready.notified());
                poll_fn(|cx| Poll::Ready(ready.as_mut().poll(cx).is_ready())).await
            })
        })
    }

    fn wait(&mut self, events: Option<&ControlEvents>, end: Instant) -> Wake {
        if self.runtime.block_on(wait_for_control(events, end)) {
            self.trace.event_wakes += 1;
            Wake::Event
        } else {
            self.trace.fallback_wakes += 1;
            Wake::Fallback
        }
    }

    /// Run the aborted drains so their match rules leave the bus.
    fn settle(&self) {
        self.runtime.block_on(async {
            for _ in 0..3 {
                yield_now().await;
            }
        });
    }

    fn serial(&self) -> Option<u32> {
        self.link.as_ref().map(|held| held.serial)
    }
}

/// One step's scoped wake and proof source. Create it once per step, outside
/// `arm`, and keep it through cleanup: dropping it retires its reactor consumer.
pub struct Watch<'a> {
    reader: &'a mut Reader,
    consumer: Consumer,
    scope: Scope,
    target: Target,
    issued: Walk,
    events: Option<ControlEvents>,
    armed: u32,
    stamp: Stamp,
    pressed: bool,
    fresh: bool,
    hinted: bool,
    #[cfg(test)]
    #[allow(dead_code)] // Used by the Lab overlay.
    pub(super) before_wait: Option<Box<dyn FnOnce()>>,
}

impl Watch<'_> {
    pub fn trace(&self) -> Trace {
        self.reader.trace()
    }

    #[cfg(test)]
    #[allow(dead_code)] // Used by the Lab overlay.
    pub(super) fn pressed_for_test(&self) -> bool {
        self.pressed
    }

    #[cfg(test)]
    #[allow(dead_code)] // Used by the Lab overlay.
    pub(super) fn take_signal_time_for_test(&self) -> Option<u64> {
        self.events.as_ref().and_then(|events| {
            let time = events.first_signal_ns.swap(0, Ordering::Relaxed);
            (time != 0).then_some(time)
        })
    }

    /// A replaced transport loses the subscription and any hint it carried.
    fn scoped(&self) -> Result<()> {
        require(
            self.events.is_none() || self.reader.serial() == Some(self.armed),
            "event_order",
        )
    }

    fn publish(&mut self) -> Result<()> {
        if self.reader.hint(self.events.as_ref()) {
            self.stamp.sequence += 1;
            self.consumer.event(self.stamp)?;
            self.hinted = true;
        }
        Ok(())
    }

    fn order(&mut self, window: &StepWindow<'_>) -> Result<()> {
        window.check()?;
        let ordered = self
            .reader
            .round_trip(&self.scope.witness, &self.issued, window.deadline());
        window.check()?;
        ordered?;
        self.scoped()
    }
}

impl Drop for Watch<'_> {
    fn drop(&mut self) {
        // The next step may reuse this link. Do not leave it a stale subscription.
        if self.events.take().is_some() {
            self.reader.settle();
        }
    }
}

impl Source for Watch<'_> {
    type Output = Proof;

    fn arm(&mut self, window: &StepWindow<'_>) -> Result<()> {
        window.check()?;
        if self.events.is_some() && self.reader.serial() == Some(self.armed) {
            return Ok(());
        }
        self.events = None;
        let value = self.issued.values.first().map(|(node, _)| node.as_str());
        let node = self.target.object.as_str();
        self.events = self
            .reader
            .subscribe(&self.issued, node, value, window.deadline())?;
        self.armed = self.reader.serial().unwrap_or_default();
        Ok(())
    }

    fn drain(&mut self, _: &StepWindow<'_>) -> Result<()> {
        self.publish()
    }

    /// The application's reply orders every signal it sent before it.
    fn fence(&mut self, window: &StepWindow<'_>) -> Result<()> {
        self.order(window)?;
        self.publish()?;
        self.fresh = true;
        Ok(())
    }

    fn probe(&mut self, _: &Watermark, window: &StepWindow<'_>) -> Result<Probe<Proof>> {
        window.check()?;
        let end = window.deadline();
        let (fresh, hinted) = (
            std::mem::take(&mut self.fresh),
            std::mem::take(&mut self.hinted),
        );
        let wake = if fresh {
            Wake::Probe
        } else if hinted {
            self.reader.trace.event_wakes += 1;
            Wake::Event
        } else {
            // An omitted signal still gets this bounded reread before the original end.
            #[cfg(test)]
            if let Some(before_wait) = self.before_wait.take() {
                before_wait();
            }
            let pause = end.min(Instant::now() + PROGRAM_POLL_INTERVAL);
            self.reader.wait(self.events.as_ref(), pause)
        };
        window.check()?;
        let walk = match self.reader.read(&self.scope, Some(&self.target), end) {
            Ok(walk) => walk,
            Err(error) if self.pressed && pending(&error.code) => {
                self.scoped()?;
                return Ok(Probe::At(Instant::now()));
            }
            Err(error) => return Err(error),
        };
        self.scoped()?;
        let effect = if self.pressed {
            match self.issued.effect(&walk, &self.target) {
                Ok(Some(effect)) => Some(effect),
                Ok(None) => return Ok(Probe::At(Instant::now())),
                Err(error) => return Err(error),
            }
        } else {
            self.issued.unchanged(&walk)?;
            None
        };
        Ok(Probe::Ready(Proof {
            walk,
            effect,
            wake,
            completed_ns: mono_ns(),
        }))
    }
}

impl AppLiveness for Watch<'_> {
    fn round_trip(&mut self, last_press: Instant, window: &StepWindow<'_>) -> Result<()> {
        // The request must leave after the press it vouches for.
        require(last_press <= Instant::now(), "ax_liveness_order")?;
        self.order(window)?;
        self.pressed = true;
        Ok(())
    }
}
