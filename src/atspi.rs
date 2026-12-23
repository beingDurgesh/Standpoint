//! Bound AT-SPI observations and one-shot GTK checkbox Action delivery.
use crate::{
    Fault, Result,
    action::{Proposal, mono_ns},
    ipc, require, token,
    x11::{self, Witness, X},
};
use atspi_common::{CoordType, ObjectRefOwned, Role, State, StateSet, events::EventBodyOwned};
use rustix::process::getuid;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    fs,
    future::{Future, poll_fn},
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::{Path, PathBuf},
    pin::Pin,
    sync::{Arc, Weak},
    time::{Duration, Instant},
};
use tokio::{
    net::UnixStream,
    runtime::{Builder, Runtime},
    sync::Notify,
    task::JoinHandle,
    time::{sleep, sleep_until, timeout, timeout_at},
};
use x11rb::protocol::{res, xproto::*};
use zbus::{
    AuthMechanism, Connection, MatchRule, Message, MessageStream,
    export::futures_core::Stream,
    message::Type,
    zvariant::{DynamicDeserialize, DynamicType, OwnedValue},
};

const DB: &str = "org.freedesktop.DBus";
const DB_PATH: &str = "/org/freedesktop/DBus";
const ACC: &str = "org.a11y.atspi.Accessible";
const APP: &str = "org.a11y.atspi.Application";
const ACT: &str = "org.a11y.atspi.Action";
const ROOT: &str = "/org/a11y/atspi/accessible/root";
const REGISTRY: &str = "org.a11y.atspi.Registry";
const REGISTRY_PATH: &str = "/org/a11y/atspi/registry";
const OBJECT_EVENT: &str = "org.a11y.atspi.Event.Object";
const STATE_EVENT: &str = "object:state-changed";
const TEXT_EVENT: &str = "object:text-changed";
const COMPONENT: &str = "org.a11y.atspi.Component";
const TEXT: &str = "org.a11y.atspi.Text";
pub(crate) const APP_UNREGISTERED: &str = "ax_app_unregistered";
pub(crate) const WINDOW_MISMATCH: &str = "ax_window_mismatch";
pub(crate) const EDITABLE_MISSING: &str = "ax_editable_missing";
pub(crate) const EDITABLE_UNAVAILABLE: &str = "ax_editable_unavailable";
pub(crate) const AX_DEADLINE: &str = "ax_deadline";
const TREE_INCOMPLETE: &str = "ax_tree_incomplete";
pub(crate) const PROGRAM_STARTUP_BUDGET: Duration = Duration::from_secs(5);
pub(crate) const PROGRAM_READ_BUDGET: Duration = Duration::from_millis(1500);
const CONTROL_SUBSCRIBE_BUDGET: Duration = Duration::from_millis(100);
const PROGRAM_POLL_INTERVAL: Duration = Duration::from_millis(25);
const PROGRAM_TREE_BUDGET: Duration = Duration::from_millis(400);
const LIMIT: i32 = 4096;
// Leave space for the frame, dispatch receipt and proposal/rejoin metadata.
const EDITABLE_JSON_TEXT_LIMIT: usize = 4096;
const CLICK_JSON_LIMIT: usize = 8192;
const PROGRAM_TREE_DEPTH: usize = 24;
// GTK4 nests header and path bar controls deeper than the Run reader's limit.
// The observation walk and its click receiver recheck share this bound.
pub(crate) const PROGRAM_WALK_DEPTH: usize = 32;
// AXP1: a large window is walked within node, probe and time budgets. A cut
// keeps the proved part of the walk and names each subtree it left out.
const PROGRAM_TREE_NODES: usize = 192;
const PROGRAM_TREE_PROBES: usize = 768;
const PROGRAM_TREE_CHILDREN: usize = 128;
const PROGRAM_CHROME_RESERVE: usize = 128;
// AXP1 r2: chrome lists at most this many probes ahead of the content, so a
// wide menu bar cannot starve the document (a Calc spreadsheet) of probes.
const PROGRAM_CHROME_PROBES: usize = 512;
// AXP1 r2: a recursive Collection query runs to its end in the application's
// main loop, even after the client stops waiting. It is never sent to a window
// whose walk met a virtual container (a Calc sheet reports 2^31 - 1 cells).
const PROGRAM_HINT_CHILDREN: i32 = 1 << 16;
const PROGRAM_CUT_VIEWS: usize = 8;
const PROGRAM_CUT_NAME: usize = 64;
const FOCUS_HINT_BUDGET: Duration = Duration::from_millis(60);
const COLLECTION: &str = "org.a11y.atspi.Collection";
pub(crate) const CUT_NODE_BUDGET: &str = "ax_node_budget";
pub(crate) const CUT_CHILD_LIMIT: &str = "ax_child_limit";
pub(crate) const CUT_DEPTH_LIMIT: &str = "ax_depth_limit";
pub(crate) const CUT_DEADLINE: &str = "ax_walk_deadline";
const CUT_VIEWPORT: &str = "ax_viewport_unproved";
pub(crate) const EDITABLE_OUTSIDE_WALK: &str = "ax_editable_outside_walk";

#[path = "run_ax.rs"]
pub mod run_ax;

type Rect = (i32, i32, i32, i32);

fn relative((x, y, width, height): Rect, drawable: Rect) -> Rect {
    (x - drawable.0, y - drawable.1, width, height)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ClickTarget {
    application: String,
    window: String,
    object: String,
    role: &'static str,
    native_role: u32,
    name: String,
    bounds: Rect,
    viewport: Rect,
    frames: Vec<EmbeddedFrame>,
    focused: bool,
}

impl ClickTarget {
    fn view(&self) -> Value {
        json!([self.role, self.name, self.bounds, self.focused])
    }

    pub(crate) fn point(&self) -> Result<(u16, u16)> {
        let (x, y, w, h) = self.bounds;
        let coordinate = |value| u16::try_from(value).map_err(Fault::runtime);
        Ok((coordinate(x + w / 2)?, coordinate(y + h / 2)?))
    }
}

pub(crate) type EditSnapshot = std::result::Result<Editable, String>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FocusedDocument {
    object: ObjectRefOwned,
    pub(crate) bounds: Rect,
}

pub(crate) struct ProgramSnapshot {
    pub(crate) editable: EditSnapshot,
    pub(crate) targets: Vec<ClickTarget>,
    pub(crate) click_budget_omitted_count: usize,
    pub(crate) geometry_withheld: bool,
    pub(crate) click_inventory_stable: bool,
    pub(crate) cut: TreeCut,
    pub(crate) walk_failure: Option<&'static str>,
}

impl ProgramSnapshot {
    pub(crate) fn click_views(&self) -> Value {
        Value::Array(self.targets.iter().map(ClickTarget::view).collect())
    }

    /// Whether the click inventory covers the whole joined window.
    pub(crate) fn inventory_complete(&self) -> bool {
        self.walk_failure.is_none()
            && self.click_inventory_stable
            && self.click_budget_omitted_count == 0
            && !self.geometry_withheld
            && self.cut.is_empty()
    }
}

/// Subtrees a bounded window walk left out, in the order it would have
/// visited them. Every published target was still read and proved.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct TreeCut {
    count: usize,
    reasons: BTreeSet<&'static str>,
    subtrees: Vec<CutSubtree>,
    focus_first: bool,
    pub(crate) document: Option<FocusedDocument>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CutSubtree {
    reason: &'static str,
    role: &'static str,
    name: String,
    bounds: Option<Rect>,
}

impl TreeCut {
    pub(crate) fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// The cut of a joined pair. A subtree either read left out stays named,
    /// and the larger count is a lower bound of what the pair left out.
    fn merge(&mut self, other: Self) {
        if other.is_empty() {
            return;
        }
        if self.is_empty() {
            *self = other;
            return;
        }
        self.count = self.count.max(other.count);
        self.reasons.extend(other.reasons);
        for subtree in other.subtrees {
            if self.subtrees.len() < PROGRAM_CUT_VIEWS && !self.subtrees.contains(&subtree) {
                self.subtrees.push(subtree);
            }
        }
        self.focus_first &= other.focus_first;
    }

    /// The witness view. `request` names how a client brings a cut subtree
    /// into the next walk: the walk descends the focused path first when the
    /// application answers an AT-SPI Collection focus query.
    pub(crate) fn view(&self) -> Value {
        let subtrees: Vec<Value> = self
            .subtrees
            .iter()
            .map(|cut| json!([cut.reason, cut.role, cut.name, cut.bounds]))
            .collect();
        json!({
            "count": self.count,
            "subtrees": subtrees,
            "request": if self.focus_first { "focus_then_observe" } else { "unavailable" },
        })
    }
}

/// The joined receiver identity: registry, application, window, the proved
/// focus set and the spreadsheet scope. A bounded walk's cut stays on the
/// snapshot, so two reads of one window compare equal however they were cut.
#[derive(PartialEq, Eq)]
pub(crate) struct ProgramReceiver {
    registry: String,
    app: String,
    window: String,
    focused: Option<Vec<String>>,
    spreadsheet: Option<String>,
}

impl ProgramReceiver {
    /// The window walk produced a focus sample, possibly with cut branches.
    pub(crate) fn tree_complete(&self) -> bool {
        self.focused.is_some()
    }

    pub(crate) fn spreadsheet(&self) -> bool {
        self.spreadsheet.is_some()
    }
}

pub(crate) struct ProgramSample {
    pub(crate) receiver: ProgramReceiver,
    pub(crate) snapshot: ProgramSnapshot,
    pub(crate) retained: bool,
    _control_wake: Option<Arc<ControlWake>>,
}

#[cfg(test)]
impl ProgramSample {
    /// The sample of a walk that refused the tree as malformed: no focus proof,
    /// no editable and no targets, as `ProgramWindow::limited` publishes it.
    pub(crate) fn refused_tree(mut self) -> Self {
        self.receiver.focused = None;
        self.snapshot = ProgramWindow::limited(&self.receiver.window, TREE_INCOMPLETE).snapshot;
        self
    }
}

impl ProgramSample {
    pub(crate) fn coverage_view(&self) -> Value {
        let scope = if self.receiver.spreadsheet() {
            "spreadsheet"
        } else {
            "window"
        };
        let cut = &self.snapshot.cut;
        if let Some(reason) = self.snapshot.walk_failure {
            json!({"scope": scope, "status": "unavailable", "reasons": [reason]})
        } else if cut.is_empty() {
            json!({"scope": scope, "status": "complete", "reasons": []})
        } else {
            json!({
                "scope": scope,
                "status": "partial",
                "reasons": cut.reasons,
                "omitted_subtrees": cut.count,
            })
        }
    }

    pub(crate) fn insert_candidate(&self, issued: &Editable) -> Result<Option<&Editable>> {
        require(
            self.receiver.app == issued.application
                && self.receiver.window == issued.window
                && self.receiver.focused.as_ref().is_none_or(|focus| {
                    focus.contains(&issued.object)
                        || focus.is_empty() && !self.snapshot.cut.is_empty()
                }),
            "ax_edit_receiver_changed",
        )?;
        Ok(self.snapshot.editable.as_ref().ok())
    }

    /// Join the two halves of one capture. The receiver identity and the
    /// editable must hold across both reads. A control is published only when
    /// both reads proved it unchanged, and a cut in either read stays named.
    pub(crate) fn join(before: Self, mut after: Self, expects_editor: bool) -> Result<Self> {
        let receiver_changed = before.receiver != after.receiver
            || before.snapshot.cut.document != after.snapshot.cut.document;
        if receiver_changed || before.snapshot.editable != after.snapshot.editable {
            let same_window = before.receiver.registry == after.receiver.registry
                && before.receiver.app == after.receiver.app
                && before.receiver.window == after.receiver.window;
            let reason = if same_window
                && [&before.snapshot.editable, &after.snapshot.editable]
                    .into_iter()
                    .any(|editable| editable.as_ref().is_err_and(|reason| reason == AX_DEADLINE))
            {
                AX_DEADLINE
            } else if receiver_changed {
                "ax_receiver_changed"
            } else {
                "ax_editable_changed"
            };
            return Err(Fault::refuse(reason));
        }
        if let Err(reason) = &after.snapshot.editable
            && expects_editor
            && matches!(reason.as_str(), EDITABLE_MISSING | EDITABLE_UNAVAILABLE)
        {
            return Err(Fault::refuse(reason));
        }
        let before_omitted = before.snapshot.click_budget_omitted_count;
        let after_omitted = after.snapshot.click_budget_omitted_count;
        let geometry_withheld =
            before.snapshot.geometry_withheld || after.snapshot.geometry_withheld;
        let complete =
            !geometry_withheld && before.snapshot.cut.is_empty() && after.snapshot.cut.is_empty();
        if (before_omitted > 0) != (after_omitted > 0)
            || complete && before.snapshot.targets != after.snapshot.targets
        {
            // A changed inventory cannot prove a control absent.
            after.snapshot.targets.clear();
            after.snapshot.click_inventory_stable = false;
        } else {
            // A control proved by only one read lay in the other read's cut.
            let held = &before.snapshot.targets;
            after
                .snapshot
                .targets
                .retain(|target| held.contains(target));
        }
        // The samples can omit the same controls. Their maximum is a lower bound.
        after.snapshot.click_budget_omitted_count = before_omitted.max(after_omitted);
        after.snapshot.click_inventory_stable &= before.snapshot.click_inventory_stable;
        after.snapshot.geometry_withheld = geometry_withheld;
        after.snapshot.cut.merge(before.snapshot.cut);
        Ok(after)
    }
}

#[derive(Clone, Copy)]
pub(crate) enum ProgramRead<'a> {
    Observe { expects_editor: bool },
    Recheck(Option<&'a ClickTarget>),
}

pub(crate) fn contains(outer: Rect, inner: Rect) -> bool {
    let end = |origin: i32, size: i32| i64::from(origin) + i64::from(size);
    inner.2 > 0
        && inner.3 > 0
        && outer.0 <= inner.0
        && outer.1 <= inner.1
        && end(inner.0, inner.2) <= end(outer.0, outer.2)
        && end(inner.1, inner.3) <= end(outer.1, outer.3)
}

/// An embedded pane must use its forward parent's window coordinate frame.
pub(crate) fn embedded_pane(clip: Rect, parent: Rect, pane: Rect) -> bool {
    contains(clip, parent) && contains(parent, pane)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct EmbeddedFrame {
    parent: String,
    pane: String,
    parent_bounds: Rect,
    bounds: Rect,
    index: Option<i32>,
}

async fn pane_bounds(
    bus: &Connection,
    app: &str,
    parent: &str,
    pane: &str,
) -> Option<(Rect, Rect)> {
    let parent = component_extents(bus, app, parent, CoordType::Window)
        .await
        .ok()?;
    let pane = component_extents(bus, app, pane, CoordType::Window)
        .await
        .ok()?;
    Some((parent, pane))
}

fn endpoint_in_view(bounds: Rect, (x, y, width, height): Rect) -> bool {
    // At a wrapped line the caret can be visible while the glyph's bottom is clipped.
    height > 0
        && y.checked_add(height / 2)
            .is_some_and(|middle| contains(bounds, (x, middle, width, 1)))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Editable {
    application: String,
    window: String,
    object: String,
    bounds: Rect,
    viewport: Rect,
    pub(crate) focused: bool,
    text: String,
    caret: i32,
    needs_insert_scope: bool,
    selection: Option<(i32, i32)>,
}

pub(crate) struct InsertScope<'a> {
    pub(crate) receiver: (&'a str, &'a str, &'a str, &'a str),
    pub(crate) value: (&'a str, usize),
}

impl InsertScope<'_> {
    fn matches(&self, registry: &str, edit: &Editable) -> bool {
        self.receiver == (registry, &edit.application, &edit.window, &edit.object)
            && self.value == (&edit.text, edit.caret as usize)
            && edit.insertable()
    }
}

impl Editable {
    pub(crate) fn object(&self) -> &str {
        &self.object
    }

    pub(crate) fn element_id(frame: &str) -> String {
        format!("edit-{frame}")
    }

    pub(crate) fn view(&self, frame: &str) -> Value {
        json!({"status":"available","frame_id":frame,"element_id":Self::element_id(frame),
            "bounds":self.bounds,"enabled":true,"visible":true,"focused":self.focused,
            "text":self.text,"caret":self.caret,"selection":self.selection})
    }

    pub(crate) fn insertable(&self) -> bool {
        self.focused && self.selection.is_none()
    }

    pub(crate) fn proves_insert(&self, after: &Self, text: &str) -> bool {
        self.check_insert(after, text)
            .is_ok_and(|complete| complete)
    }

    pub(crate) fn check_insert(&self, after: &Self, text: &str) -> Result<bool> {
        require(
            self.insertable()
                && after.insertable()
                && self.application == after.application
                && self.window == after.window
                && self.object == after.object,
            "ax_edit_receiver_changed",
        )?;
        // The two reads each bound the focused object in their own viewport.
        self.insert_progress(&after.text, after.caret as usize, text)
    }

    pub(crate) fn insert_progress(&self, after: &str, caret: usize, text: &str) -> Result<bool> {
        let at =
            usize::try_from(self.caret).map_err(|_| Fault::refuse("ax_edit_caret_mismatch"))?;
        let requested = text.chars().count();
        // The application can consume a checked XTEST burst across multiple polls.
        let inserted = after
            .chars()
            .count()
            .checked_sub(self.text.chars().count())
            .filter(|&count| count <= requested)
            .ok_or_else(|| Fault::refuse("ax_edit_value_mismatch"))?;
        require(
            self.text
                .chars()
                .take(at)
                .chain(text.chars().take(inserted))
                .chain(self.text.chars().skip(at))
                .eq(after.chars()),
            "ax_edit_value_mismatch",
        )?;
        require(caret == at + inserted, "ax_edit_caret_mismatch")?;
        Ok(inserted != 0 && inserted == requested)
    }
}

/// The accessibility registry and its transport are resident-owned children.
pub(crate) struct ProgramAccess {
    pub socket: PathBuf,
    pub bus: (u32, u64),
    pub registry: (u32, u64),
    pub image: crate::environment::FileIdentity,
}

impl ProgramAccess {
    pub(crate) fn wait_ready(&self) -> Result<()> {
        const UNAVAILABLE: &str = "ax_registry_unavailable";
        let rt = Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(program_reader_init)?;
        let limit = crate::authority::child_deadline(5.0, PROGRAM_STARTUP_BUDGET);
        let budget = limit.saturating_duration_since(Instant::now());
        require(!budget.is_zero(), UNAVAILABLE)?;
        bounded_for(&rt, budget, async {
            let bus = self.connect().await?;
            let id: String = call(&bus, DB, DB_PATH, DB, "GetId", &()).await?;
            let names = zbus::fdo::DBusProxy::new(&bus)
                .await
                .map_err(Fault::runtime)?;
            let name = zbus::names::BusName::try_from(REGISTRY).map_err(Fault::runtime)?;
            loop {
                self.image
                    .witness(self.registry.0, self.registry.1, UNAVAILABLE)?;
                match names.get_name_owner(name.clone()).await {
                    Ok(owner) => {
                        identity(&bus, &id, owner.as_str(), self.registry.0).await?;
                        check_program_registry(&bus, owner.as_str(), self).await?;
                        return Ok(());
                    }
                    Err(zbus::fdo::Error::NameHasNoOwner(_)) => sleep(PROGRAM_POLL_INTERVAL).await,
                    Err(error) => return Err(Fault::runtime(error)),
                }
            }
        })
        .map_err(|error| match error.code.as_str() {
            "ax_bus_unavailable" | "ax_bus_mismatch" | "ax_peer_mismatch" | "invalid_ax_socket" => {
                error
            }
            _ => Fault {
                code: UNAVAILABLE.into(),
                ..error
            },
        })
    }

    async fn connect(&self) -> Result<Connection> {
        check_program_bus(self)?;
        connect_peer(&self.socket, Some(self.bus.0))
            .await
            .map_err(program_bus_connect_error)
    }

    async fn probe_connection(
        &self,
        retained: &mut Option<ProgramConnection>,
    ) -> Result<(Connection, String)> {
        check_program_bus(self)?;
        let socket = ax_socket_identity(&self.socket).map_err(program_bus_connect_error)?;
        if let Some(connection) = retained {
            require(socket == connection.socket, "ax_bus_mismatch")?;
            // A failed call can precede zbus marking the socket closed.
            if !connection.bus.is_closed()
                && let Ok(id) = call(&connection.bus, DB, DB_PATH, DB, "GetId", &()).await
            {
                return Ok((connection.bus.clone(), id));
            }
        }
        *retained = None;
        let bus = self.connect().await?;
        let id = call(&bus, DB, DB_PATH, DB, "GetId", &()).await?;
        require(
            ax_socket_identity(&self.socket).map_err(program_bus_connect_error)? == socket,
            "ax_bus_mismatch",
        )?;
        *retained = Some(ProgramConnection {
            bus: bus.clone(),
            socket,
            events: None,
        });
        Ok((bus, id))
    }
}

fn program_bus_connect_error(error: Fault) -> Fault {
    if error.code == "runtime" {
        Fault {
            code: "ax_bus_unavailable".into(),
            ..error
        }
    } else {
        error
    }
}

fn program_reader_init(error: std::io::Error) -> Fault {
    Fault {
        detail: error.to_string(),
        ..Fault::refuse("ax_reader_init")
    }
}

struct ProgramConnection {
    bus: Connection,
    socket: (u64, u64),
    events: Option<ControlRegistration>,
}

struct ControlRegistration {
    registry: String,
    app: String,
    text: bool,
    complete: bool,
}

impl ControlRegistration {
    async fn ensure(
        bus: &Connection,
        registration: &mut Option<Self>,
        registry: &str,
        app: &str,
        text: bool,
    ) -> Result<()> {
        Self::ensure_with(
            registration,
            registry,
            app,
            text,
            async |event, register| {
                if register {
                    call::<(), _>(
                        bus,
                        registry,
                        REGISTRY_PATH,
                        REGISTRY,
                        "RegisterEvent",
                        &(event, Vec::<String>::new(), app),
                    )
                    .await
                } else {
                    call::<(), _>(
                        bus,
                        registry,
                        REGISTRY_PATH,
                        REGISTRY,
                        "DeregisterEvent",
                        &event,
                    )
                    .await
                }
            },
        )
        .await
    }

    async fn ensure_with(
        registration: &mut Option<Self>,
        registry: &str,
        app: &str,
        text: bool,
        mut update: impl AsyncFnMut(&str, bool) -> Result<()>,
    ) -> Result<()> {
        if let Some(old) = registration.as_ref()
            && old.registry == registry
        {
            if old.complete && old.app == app && old.text == text {
                return Ok(());
            }
            // Keep the old scope until deregistration finishes so interrupted setup can retry.
            for event in [STATE_EVENT, TEXT_EVENT]
                .into_iter()
                .take(1 + usize::from(old.text))
            {
                update(event, false).await?;
            }
        }
        // Record the scope before sending requests. A cancelled call may already have registered it.
        *registration = Some(Self {
            registry: registry.into(),
            app: app.into(),
            text,
            complete: false,
        });
        for event in [STATE_EVENT, TEXT_EVENT]
            .into_iter()
            .take(1 + usize::from(text))
        {
            update(event, true).await?;
        }
        registration
            .as_mut()
            .expect("control registration scope")
            .complete = true;
        Ok(())
    }
}

struct ControlWake {
    registry: String,
    connection: Option<zbus::names::OwnedUniqueName>,
    drawable: Witness,
    target: ClickTarget,
    expires: Instant,
    events: Option<ControlEvents>,
}

enum ControlWatch {
    Armed(Arc<ControlWake>),
    Capturing(Weak<ControlWake>),
    Published(Weak<ControlWake>),
}

fn control_event(message: &Message, app: &str, node: &str, value: Option<&str>) -> bool {
    let header = message.header();
    if header.sender().map(|name| name.as_str()) != Some(app)
        || header.interface().map(|name| name.as_str()) != Some(OBJECT_EVENT)
        || header.message_type() != Type::Signal
    {
        return false;
    }
    let path = header.path().map(|path| path.as_str());
    match header.member().map(|name| name.as_str()) {
        Some("StateChanged") if path == Some(node) => message
            .body()
            .deserialize::<EventBodyOwned>()
            .is_ok_and(|event| {
                matches!(event.kind.as_str(), "checked" | "expanded" | "selected")
                    && matches!(event.detail1, 0 | 1)
            }),
        Some("TextChanged") if value.is_some() && path == value => message
            .body()
            .deserialize::<EventBodyOwned>()
            .is_ok_and(|event| {
                matches!(
                    event.kind.as_str(),
                    "insert" | "delete" | "insert:system" | "delete:system"
                )
            }),
        _ => false,
    }
}

struct ControlEvents {
    ready: Arc<Notify>,
    drains: Vec<JoinHandle<()>>,
    #[cfg(test)]
    first_signal_ns: Arc<std::sync::atomic::AtomicU64>,
}

impl ControlEvents {
    async fn subscribe(
        bus: &Connection,
        app: &str,
        node: &str,
        value: Option<&str>,
    ) -> Result<Self> {
        // A retained connection can still have messages from a previous subscription.
        let barrier = bus
            .call_method(Some(DB), DB_PATH, Some(DB), "GetId", &())
            .await
            .map_err(Fault::runtime)?;
        Self::subscribe_after(bus, app, node, value, &barrier).await
    }

    async fn subscribe_after(
        bus: &Connection,
        app: &str,
        node: &str,
        value: Option<&str>,
        barrier: &Message,
    ) -> Result<Self> {
        let barrier = barrier.recv_position();
        let mut streams = Vec::new();
        for (member, path) in [("StateChanged", Some(node)), ("TextChanged", value)] {
            if let Some(path) = path {
                let rule = MatchRule::builder()
                    .msg_type(Type::Signal)
                    .sender(app)
                    .map_err(Fault::runtime)?
                    .interface(OBJECT_EVENT)
                    .map_err(Fault::runtime)?
                    .member(member)
                    .map_err(Fault::runtime)?
                    .path(path)
                    .map_err(Fault::runtime)?
                    .build();
                streams.push(
                    MessageStream::for_match_rule(rule, bus, Some(64))
                        .await
                        .map_err(Fault::runtime)?,
                );
            }
        }
        let ready = Arc::new(Notify::new());
        #[cfg(test)]
        let first_signal_ns = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let mut drains = Vec::new();
        for mut stream in streams {
            let (app, node, value) = (app.to_owned(), node.to_owned(), value.map(str::to_owned));
            let signal = ready.clone();
            #[cfg(test)]
            let received = first_signal_ns.clone();
            drains.push(tokio::spawn(async move {
                while let Some(message) = poll_fn(|cx| Pin::new(&mut stream).poll_next(cx)).await {
                    if let Ok(message) = message
                        && message.recv_position() > barrier
                        && control_event(&message, &app, &node, value.as_deref())
                    {
                        #[cfg(test)]
                        {
                            use std::sync::atomic::Ordering::Relaxed;
                            let _ = received.compare_exchange(0, mono_ns(), Relaxed, Relaxed);
                        }
                        signal.notify_one();
                    }
                }
            }));
        }
        Ok(Self {
            ready,
            drains,
            #[cfg(test)]
            first_signal_ns,
        })
    }
}

impl Drop for ControlEvents {
    fn drop(&mut self) {
        for drain in &self.drains {
            drain.abort();
        }
    }
}

async fn wait_for_control(events: Option<&ControlEvents>, end: Instant) -> bool {
    if let Some(events) = events {
        timeout_at(end.into(), events.ready.notified())
            .await
            .is_ok()
    } else {
        sleep_until(end.into()).await;
        false
    }
}

impl ControlWake {
    async fn wait(&self, end: Instant, initial: bool) {
        let span = if initial {
            "ax_control_probe"
        } else if wait_for_control(
            self.events.as_ref(),
            end.min(Instant::now() + PROGRAM_POLL_INTERVAL),
        )
        .await
        {
            "ax_control_event"
        } else {
            "ax_control_fallback"
        };
        crate::authority::timed(span, || ());
    }
}

pub(crate) struct ProgramReader {
    service: ProgramAccess,
    connection: Option<ProgramConnection>,
    bus_id: Option<String>,
    wake: Option<ControlWatch>,
    /// When each process was first read absent, or `None` once it has registered.
    absent: HashMap<(u32, u64), Option<Instant>>,
    runtime: Runtime,
    #[cfg(test)]
    startup_budget: Duration,
}

impl ProgramReader {
    pub(crate) fn new(service: ProgramAccess) -> Result<Self> {
        let runtime = Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(program_reader_init)?;
        Ok(Self {
            service,
            connection: None,
            bus_id: None,
            wake: None,
            absent: HashMap::new(),
            runtime,
            #[cfg(test)]
            startup_budget: PROGRAM_STARTUP_BUDGET,
        })
    }

    #[cfg(test)]
    pub(crate) fn with_startup_budget(
        service: ProgramAccess,
        startup_budget: Duration,
    ) -> Result<Self> {
        let mut reader = Self::new(service)?;
        reader.startup_budget = startup_budget;
        Ok(reader)
    }

    #[cfg(test)]
    pub(crate) fn read(
        &mut self,
        w: &Witness,
        title: &str,
        modal: bool,
        click: Option<&ClickTarget>,
    ) -> Result<ProgramSnapshot> {
        let startup = if !modal && click.is_none() {
            std::mem::take(&mut self.startup_budget)
        } else {
            Duration::ZERO
        };
        let (mode, budget) = if startup.is_zero() {
            (ProgramRead::Recheck(click), PROGRAM_READ_BUDGET)
        } else {
            (
                ProgramRead::Observe {
                    expects_editor: true,
                },
                startup,
            )
        };
        self.probe(w, title, modal, mode, budget)
            .map(|sample| sample.snapshot)
    }

    #[cfg(test)]
    pub(crate) fn probe(
        &mut self,
        w: &Witness,
        title: &str,
        modal: bool,
        mode: ProgramRead<'_>,
        budget: Duration,
    ) -> Result<ProgramSample> {
        self.probe_with_insert(w, || Ok(title.to_owned()), modal, mode, budget, None)
    }

    pub(crate) fn probe_with_insert(
        &mut self,
        w: &Witness,
        title: impl Fn() -> Result<String>,
        modal: bool,
        mode: ProgramRead<'_>,
        budget: Duration,
        insert: Option<InsertScope<'_>>,
    ) -> Result<ProgramSample> {
        let service = &self.service;
        let connection = &mut self.connection;
        let bus_id = &mut self.bus_id;
        let wake = &mut self.wake;
        let absent = &mut self.absent;
        let process = (w.pid, w.start_time);
        let observing = matches!(mode, ProgramRead::Observe { .. });
        let started = Instant::now();
        let end = started + budget;
        // A process already absent for the whole startup allowance is read once per
        // call. The registry reports a late registration to that read.
        let known_absent = absent
            .get(&process)
            .copied()
            .flatten()
            .is_some_and(|since| started - since >= PROGRAM_STARTUP_BUDGET);
        let (watch, initial) = match (mode, wake.take()) {
            (ProgramRead::Observe { .. }, Some(ControlWatch::Armed(watch))) => (Some(watch), true),
            (ProgramRead::Observe { .. }, Some(ControlWatch::Published(watch)))
            | (ProgramRead::Recheck(None), Some(ControlWatch::Capturing(watch))) => {
                (watch.upgrade(), false)
            }
            _ => (None, false),
        };
        let mut watch = watch.filter(|watch| watch.drawable == *w && watch.expires > started);
        let mut pending = None;
        // A process that registered before can do it again.
        let mut can_register = absent.get(&process) == Some(&None);
        let result = bounded_for(&self.runtime, budget, async {
            // Reauthenticate the retained transport and rediscover the receiver on every probe.
            let (bus, id) = service.probe_connection(connection).await?;
            service.image.witness(
                service.registry.0,
                service.registry.1,
                "ax_registry_mismatch",
            )?;
            require(bus_id.get_or_insert(id.clone()) == &id, "ax_bus_mismatch")?;
            let registry: String = call(&bus, DB, DB_PATH, DB, "GetNameOwner", &REGISTRY).await?;
            identity(&bus, &id, &registry, service.registry.0).await?;
            if let Some(active) = &watch {
                require(registry == active.registry, "ax_registry_mismatch")?;
                if bus.unique_name() != active.connection.as_ref() {
                    watch = None;
                } else if observing {
                    active.wait(end, initial).await;
                }
            }
            let app = loop {
                require(x11::start(w.pid)? == w.start_time, "stale_process")?;
                match editor_application(&bus, &registry, w.pid).await {
                    Ok(app) => break app,
                    Err(error) if observing && error.code == APP_UNREGISTERED => {
                        pending = Some((error, None));
                        // Without a bridge only this call stops waiting. The next one reads again.
                        can_register = can_register || maps_accessibility_bridge(w.pid);
                        if known_absent || !can_register {
                            return Err(Fault::refuse(AX_DEADLINE));
                        }
                        absent.entry(process).or_insert(Some(started));
                        sleep(PROGRAM_POLL_INTERVAL).await;
                        check_program_registry(&bus, &registry, service).await?;
                    }
                    Err(error) => return Err(error),
                }
            };
            identity(&bus, &id, &app, w.pid).await?;
            // A lost registration can come back, so it keeps the bounded wait.
            absent.insert(process, None);
            pending = None;
            loop {
                let mut window = match program_window(&bus, &app, w, &title()?, modal, end).await {
                    Ok(sample) => sample,
                    Err(error) if observing && error.code == WINDOW_MISMATCH => {
                        pending = Some((error, None));
                        sleep(PROGRAM_POLL_INTERVAL).await;
                        check_program_application(&bus, &id, &registry, service, &app, w).await?;
                        continue;
                    }
                    Err(error) => return Err(error),
                };
                if let Ok(edit) = &mut window.snapshot.editable
                    && edit.needs_insert_scope
                {
                    if insert
                        .as_ref()
                        .is_some_and(|scope| scope.matches(&registry, edit))
                    {
                        edit.needs_insert_scope = false;
                    } else {
                        window.snapshot.editable = Err("ax_text_not_visible".into());
                    }
                }
                if pending.as_ref().is_some_and(|(_, sample)| sample.is_some())
                    && window
                        .snapshot
                        .editable
                        .as_ref()
                        .is_err_and(|reason| reason == AX_DEADLINE)
                {
                    // Preserve the last complete startup read through the outer deadline.
                    sleep(end.saturating_duration_since(Instant::now())).await;
                    return Err(Fault::refuse(AX_DEADLINE));
                }
                watch = watch.filter(|watch| {
                    app == watch.target.application
                        && window.path == watch.target.window
                        && window.snapshot.targets.iter().any(|target| {
                            target.object == watch.target.object
                                && target.native_role == watch.target.native_role
                        })
                });
                if let ProgramRead::Recheck(Some(target)) = mode {
                    require(
                        window.snapshot.targets.contains(target),
                        "ax_target_changed",
                    )?;
                    let value = window
                        .snapshot
                        .editable
                        .as_ref()
                        .ok()
                        .filter(|_| {
                            w.executable
                                .file_name()
                                .is_some_and(|name| name == "gnome-calculator")
                        })
                        .map(|edit| edit.object.as_str());
                    // Optional setup is bounded independently of the fall-back probe interval.
                    let events = if let Some(retained) = connection.as_mut() {
                        let setup = timeout(
                            end.saturating_duration_since(Instant::now())
                                .saturating_sub(PROGRAM_POLL_INTERVAL)
                                .min(CONTROL_SUBSCRIBE_BUDGET),
                            async {
                                ControlRegistration::ensure(
                                    &bus,
                                    &mut retained.events,
                                    &registry,
                                    &app,
                                    value.is_some(),
                                )
                                .await?;
                                ControlEvents::subscribe(&bus, &app, &target.object, value).await
                            },
                        )
                        .await;
                        if setup.is_err() {
                            // An interrupted AddMatch may have reached D-Bus without creating a stream.
                            *connection = None;
                        }
                        setup.ok().and_then(Result::ok)
                    } else {
                        None
                    };
                    click_receiver(&bus, target).await?;
                    *wake = Some(ControlWatch::Armed(Arc::new(ControlWake {
                        registry: registry.clone(),
                        connection: bus.unique_name().cloned(),
                        drawable: w.clone(),
                        target: target.clone(),
                        expires: Instant::now() + PROGRAM_READ_BUDGET * 2,
                        events,
                    })));
                }
                check_program_application(&bus, &id, &registry, service, &app, w).await?;
                // Only the two halves of one capture can hand off a watch through a recheck.
                // A later probe can borrow it while the joined successor grant remains live.
                if let Some(watch) = &watch {
                    *wake = Some(if observing {
                        ControlWatch::Capturing(Arc::downgrade(watch))
                    } else {
                        ControlWatch::Published(Arc::downgrade(watch))
                    });
                }
                let sample = ProgramSample {
                    receiver: ProgramReceiver {
                        registry: registry.clone(),
                        app: app.clone(),
                        window: window.path,
                        focused: window.focused,
                        spreadsheet: window.spreadsheet,
                    },
                    snapshot: window.snapshot,
                    retained: false,
                    _control_wake: watch.clone(),
                };
                if !matches!(
                    mode,
                    ProgramRead::Observe {
                        expects_editor: true
                    }
                ) {
                    return Ok(sample);
                }
                let reason = match &sample.snapshot.editable {
                    Err(reason) if reason == EDITABLE_MISSING || reason == EDITABLE_UNAVAILABLE => {
                        reason
                    }
                    _ => return Ok(sample),
                };
                let error = Fault::refuse(reason);
                // Keep the last complete click inventory while the editable is pending.
                pending = Some((error, Some(sample)));
                sleep(PROGRAM_POLL_INTERVAL).await;
            }
        });
        if connection
            .as_ref()
            .is_some_and(|cached| cached.bus.is_closed())
        {
            pending = None;
            *connection = None;
        }
        if result.is_err() {
            *wake = None;
            *connection = None;
        }
        match result {
            Err(error) if observing && error.code == AX_DEADLINE => {
                let (mut error, snapshot) = pending.unwrap_or((error, None));
                error.detail = format!(
                    "{} (waited_ms={})",
                    error.code,
                    started.elapsed().as_millis()
                );
                let mut sample = snapshot.ok_or(error)?;
                sample.retained = true;
                Ok(sample)
            }
            result => result,
        }
    }
}

fn check_program_bus(service: &ProgramAccess) -> Result<()> {
    let start = x11::start(service.bus.0).map_err(|error| Fault {
        code: "ax_bus_unavailable".into(),
        ..error
    })?;
    require(start == service.bus.1, "ax_bus_mismatch")
}

async fn check_program_registry(
    bus: &Connection,
    registry: &str,
    service: &ProgramAccess,
) -> Result<()> {
    check_program_bus(service)?;
    let current: String = call(bus, DB, DB_PATH, DB, "GetNameOwner", &REGISTRY).await?;
    require(current == registry, "ax_registry_mismatch")?;
    service.image.witness(
        service.registry.0,
        service.registry.1,
        "ax_registry_mismatch",
    )
}

async fn check_program_application(
    bus: &Connection,
    id: &str,
    registry: &str,
    service: &ProgramAccess,
    app: &str,
    w: &Witness,
) -> Result<()> {
    require(
        editor_application(bus, registry, w.pid).await? == app,
        "ax_app_changed",
    )?;
    identity(bus, id, app, w.pid).await?;
    require(x11::start(w.pid)? == w.start_time, "stale_process")?;
    check_program_registry(bus, registry, service).await
}

/// GTK 3, LibreOffice, Electron and Java register through the ATK bridge, GTK 4 through
/// itself and up to seconds after its window. Qt 5 registers before its first window or
/// never. Unreadable maps prove nothing, so they keep the wait.
fn maps_accessibility_bridge(pid: u32) -> bool {
    std::fs::read(format!("/proc/{pid}/maps")).map_or(true, |maps| {
        let maps = String::from_utf8_lossy(&maps);
        maps.contains("/libatk-bridge-2.0.so") || maps.contains("/libgtk-4.so")
    })
}

async fn editor_application(bus: &Connection, registry: &str, pid: u32) -> Result<String> {
    let apps: Vec<ObjectRefOwned> = call(bus, registry, ROOT, ACC, "GetChildren", &()).await?;
    require(apps.len() <= 128, "ax_tree_incomplete")?;
    let mut matched = None;
    for app in apps {
        let name = app
            .name_as_str()
            .filter(|name| zbus::names::UniqueName::try_from(*name).is_ok())
            .ok_or_else(|| Fault::refuse("ax_tree_incomplete"))?;
        let owner: u32 = call(bus, DB, DB_PATH, DB, "GetConnectionUnixProcessID", &name).await?;
        if owner == pid {
            require(
                matched.is_none() && app.path_as_str() == ROOT,
                "ax_ambiguous_app",
            )?;
            matched = Some(name.to_owned());
        }
    }
    matched.ok_or_else(|| Fault::refuse(APP_UNREGISTERED))
}

async fn property(
    bus: &Connection,
    app: &str,
    path: &str,
    iface: &str,
    key: &str,
) -> Result<OwnedValue> {
    call(
        bus,
        app,
        path,
        "org.freedesktop.DBus.Properties",
        "Get",
        &(iface, key),
    )
    .await
}

async fn extents(bus: &Connection, app: &str, path: &str) -> Result<Rect> {
    component_extents(bus, app, path, CoordType::Screen).await
}

pub(crate) async fn component_extents(
    bus: &Connection,
    app: &str,
    path: &str,
    coords: CoordType,
) -> Result<Rect> {
    call(bus, app, path, COMPONENT, "GetExtents", &(coords as u32)).await
}

fn showing(states: StateSet) -> bool {
    states.contains(State::Showing) && states.contains(State::Visible)
}

fn check_text_extent(text: &str, count: i32) -> Result<()> {
    require(
        text.chars().count() == count as usize
            && serde_json::to_vec(text)?.len() <= EDITABLE_JSON_TEXT_LIMIT,
        "ax_text_extent",
    )
}

fn click_role(role: u32) -> Option<&'static str> {
    match Role::try_from(role).ok()? {
        Role::Button | Role::PushButtonMenu => Some("button"),
        Role::ToggleButton => Some("togglebutton"),
        Role::MenuItem | Role::CheckMenuItem | Role::RadioMenuItem => Some("menuitem"),
        Role::ListItem | Role::TreeItem | Role::TableRow => Some("row"),
        _ => None,
    }
}

async fn gtk4_app(bus: &Connection, app: &str) -> bool {
    let text = |name| async move {
        String::try_from(property(bus, app, ROOT, APP, name).await?).map_err(Fault::runtime)
    };
    text("ToolkitName").await.is_ok_and(|name| name == "GTK")
        && text("Version")
            .await
            .is_ok_and(|version| version.starts_with("4."))
}

async fn click_receiver(bus: &Connection, target: &ClickTarget) -> Result<()> {
    const CHANGED: &str = "ax_target_changed";
    let app = target.application.as_str();
    let (x, y) = target.point()?;
    let point = (i32::from(x), i32::from(y), CoordType::Window as u32);
    let mut path = target.window.clone();
    // GTK3 can return one child at a time. GTK4 can return a nested label.
    let mut converged = false;
    for _ in 0..=PROGRAM_WALK_DEPTH {
        let interfaces: Vec<String> = call(bus, app, &path, ACC, "GetInterfaces", &()).await?;
        if !interfaces.iter().any(|name| name == COMPONENT) {
            converged = true;
            break;
        }
        let hit: ObjectRefOwned =
            call(bus, app, &path, COMPONENT, "GetAccessibleAtPoint", &point).await?;
        if hit.is_null() {
            converged = true;
            break;
        }
        require(hit.name_as_str() == Some(app), CHANGED)?;
        if hit.path_as_str() == path {
            converged = true;
            break;
        }
        path = hit.path_as_str().into();
    }
    require(converged, CHANGED)?;
    for _ in 0..PROGRAM_WALK_DEPTH {
        require(path != target.window, CHANGED)?;
        let role: u32 = call(bus, app, &path, ACC, "GetRole", &()).await?;
        if click_role(role).is_some() {
            require(path == target.object && role == target.native_role, CHANGED)?;
            for frame in &target.frames {
                let edge = match frame.index {
                    Some(index) => call::<ObjectRefOwned, _>(
                        bus,
                        app,
                        &frame.parent,
                        ACC,
                        "GetChildAtIndex",
                        &index,
                    )
                    .await
                    .is_ok_and(|child| owned_path(&child, app, &frame.pane)),
                    None => bounded_children(bus, app, &frame.parent)
                        .await
                        .iter()
                        .any(|child| child.path_as_str() == frame.pane),
                };
                require(edge, CHANGED)?;
                require(
                    pane_bounds(bus, app, &frame.parent, &frame.pane).await
                        == Some((frame.parent_bounds, frame.bounds)),
                    CHANGED,
                )?;
            }
            require(
                component_extents(bus, app, &path, CoordType::Window)
                    .await
                    .ok()
                    == Some(target.bounds),
                CHANGED,
            )?;
            return Ok(());
        }
        let parent = ObjectRefOwned::try_from(property(bus, app, &path, ACC, "Parent").await?)
            .map_err(Fault::runtime)?;
        require(
            !parent.is_null() && parent.name_as_str() == Some(app),
            CHANGED,
        )?;
        path = parent.path_as_str().into();
    }
    Err(Fault::refuse(CHANGED))
}

struct ProgramWindow {
    path: String,
    focused: Option<Vec<String>>,
    spreadsheet: Option<String>,
    snapshot: ProgramSnapshot,
}

impl ProgramWindow {
    fn limited(path: &str, reason: &'static str) -> Self {
        Self {
            path: path.into(),
            focused: None,
            spreadsheet: None,
            snapshot: ProgramSnapshot {
                editable: Err(reason.into()),
                targets: Vec::new(),
                click_budget_omitted_count: 0,
                geometry_withheld: false,
                click_inventory_stable: false,
                cut: TreeCut::default(),
                walk_failure: Some(reason),
            },
        }
    }
}

async fn program_window(
    bus: &Connection,
    app: &str,
    w: &Witness,
    title: &str,
    modal: bool,
    end: Instant,
) -> Result<ProgramWindow> {
    let windows = children(bus, app, ROOT).await?;
    let gtk4 = gtk4_app(bus, app).await;
    let drawable = (w.x.into(), w.y.into(), w.width.into(), w.height.into());
    let surface = (0, 0, drawable.2, drawable.3);
    let mut matched = None;
    for window in &windows {
        let path = window.path_as_str();
        let role: u32 = call(bus, app, path, ACC, "GetRole", &()).await?;
        match Role::try_from(role) {
            Ok(Role::Frame | Role::Window | Role::Dialog) => (),
            Ok(Role::FileChooser) if modal => (),
            _ => continue,
        }
        let states: StateSet = call(bus, app, path, ACC, "GetState", &()).await?;
        if !showing(states) || states.contains(State::Defunct) {
            continue;
        }
        let name = String::try_from(property(bus, app, path, ACC, "Name").await?)
            .map_err(Fault::runtime)?;
        if name != title {
            continue;
        }
        let screen = extents(bus, app, path).await?;
        // GTK4 can report the window-local origin even when queried for
        // screen coordinates. In that case require the active AX window.
        if screen == drawable
            || gtk4
                && screen == surface
                && states.contains(State::Active)
                && component_extents(bus, app, path, CoordType::Window).await? == surface
        {
            require(matched.is_none(), "ax_ambiguous_window")?;
            matched = Some((window, role, screen == drawable));
        }
    }
    let (window, window_role, screen_joined) =
        matched.ok_or_else(|| Fault::refuse(WINDOW_MISMATCH))?;
    let editable_window = match Role::try_from(window_role) {
        _ if modal => Err("ax_modal_replacement"),
        _ if windows.len() != 1 => Err("ax_ambiguous_window"),
        Ok(Role::Dialog) => Err(WINDOW_MISMATCH),
        _ if !screen_joined => Err(WINDOW_MISMATCH),
        _ => Ok(drawable),
    };
    let path = window.path_as_str();
    // Reserve time to recheck the application and registry after the tree read.
    let tree_end = crate::authority::child_deadline(0.4, PROGRAM_TREE_BUDGET);
    let now = Instant::now();
    let tree_budget = end
        .saturating_duration_since(now)
        .saturating_sub(PROGRAM_POLL_INTERVAL)
        .min(tree_end.saturating_duration_since(now));
    // The walk stops at three quarters of its budget and names what it left
    // out. The rest reads the chosen editable and the cut subtree labels.
    let walk_end = now + tree_budget * 3 / 4;
    match timeout(
        tree_budget,
        program_tree(bus, app, window, surface, editable_window, gtk4, walk_end),
    )
    .await
    {
        Ok(Err(error)) if error.code == TREE_INCOMPLETE => {
            Ok(ProgramWindow::limited(path, TREE_INCOMPLETE))
        }
        Ok(sample) => sample,
        Err(_) => Ok(ProgramWindow::limited(path, AX_DEADLINE)),
    }
}

/// A clickable node's window extents and name.
type ClickRead = (Rect, String);

/// The state, role and child count read when a node's parent was listed,
/// with the window extents and name of a sensitive clickable role. A node
/// without a readable count has `children: None`.
#[derive(Clone)]
struct Probe {
    states: StateSet,
    role: u32,
    children: Option<i32>,
    click: Option<ClickRead>,
}

/// One walk entry. The window carries no probe.
struct Frontier {
    node: ObjectRefOwned,
    parent: Option<String>,
    index: Option<i32>,
    viewport: Rect,
    /// An absent frame proof withholds pointer geometry throughout the branch.
    frames: Option<Vec<EmbeddedFrame>>,
    depth: usize,
    probe: Option<Probe>,
    /// On the focused path, which is walked ahead of chrome and content.
    spine: bool,
}

impl Frontier {
    fn live(&self) -> bool {
        self.probe
            .as_ref()
            .is_none_or(|p| showing(p.states) && !p.states.contains(State::Defunct))
    }

    async fn prove_pane(&self, scope: &WalkScope<'_>) -> Option<EmbeddedFrame> {
        let clip = self
            .frames
            .as_ref()?
            .last()
            .map_or(scope.surface, |frame| frame.bounds);
        let parent = self.parent.as_ref()?;
        let path = self.node.path_as_str();
        let (parent_bounds, bounds) = pane_bounds(scope.bus, scope.app, parent, path).await?;
        (embedded_pane(clip, parent_bounds, bounds) && contains(self.viewport, bounds)).then(|| {
            EmbeddedFrame {
                parent: parent.clone(),
                pane: path.into(),
                parent_bounds,
                bounds,
                index: self.index,
            }
        })
    }
}

/// The answer to one AT-SPI Collection focus query. `answered` holds when the
/// application answers the query at all, even with no focused node. The spine
/// is the focused path keyed by parent path. It only orders the walk: each
/// edge it names is joined to a child list or a child index read from the
/// parent before the walk descends it.
#[derive(Default)]
struct FocusHint {
    answered: bool,
    spine: HashMap<String, ObjectRefOwned>,
}

async fn focus_hint(bus: &Connection, app: &str, window: &str, walk_end: Instant) -> FocusHint {
    const MATCH_ALL: i32 = 1;
    const SORT_CANONICAL: u32 = 1;
    let end = walk_end.min(Instant::now() + FOCUS_HINT_BUDGET);
    if Instant::now() >= end {
        return FocusHint::default();
    }
    let focused = StateSet::new(State::Focused).bits();
    let rule = (
        vec![focused as u32 as i32, (focused >> 32) as u32 as i32],
        MATCH_ALL,
        HashMap::<String, String>::new(),
        MATCH_ALL,
        vec![0i32; 4],
        MATCH_ALL,
        Vec::<String>::new(),
        MATCH_ALL,
        false,
    );
    let answered = std::cell::Cell::new(false);
    let walk = async {
        let found: Vec<ObjectRefOwned> = call(
            bus,
            app,
            window,
            COLLECTION,
            "GetMatches",
            &(rule, SORT_CANONICAL, 4i32, true),
        )
        .await
        .ok()?;
        if Instant::now() >= end {
            return None;
        }
        answered.set(true);
        // Some toolkits also mark an ancestor (LibreOffice: the root pane) as
        // focused. Canonical order puts the deepest last; the others must lie
        // on its path to the window.
        let (focused, ancestors) = found.split_last()?;
        if found.len() == 4 {
            return None;
        }
        let mut child = focused.clone();
        let mut spine = HashMap::new();
        for _ in 0..PROGRAM_WALK_DEPTH {
            if Instant::now() >= end || child.is_null() || child.name_as_str() != Some(app) {
                return None;
            }
            let value = property(bus, app, child.path_as_str(), ACC, "Parent").await;
            let parent = ObjectRefOwned::try_from(value.ok()?).ok()?;
            if parent.is_null() || parent.name_as_str() != Some(app) {
                return None;
            }
            let path = parent.path_as_str().to_owned();
            let top = path == window;
            spine.insert(path, child);
            if top {
                let on_path = |node: &ObjectRefOwned| spine.contains_key(node.path_as_str());
                return ancestors.iter().all(on_path).then_some(spine);
            }
            child = parent;
        }
        None
    };
    let spine = tokio::time::timeout_at(end.into(), walk)
        .await
        .ok()
        .flatten();
    FocusHint {
        answered: answered.get(),
        spine: spine.unwrap_or_default(),
    }
}

fn chrome_role(role: u32) -> bool {
    matches!(
        Role::try_from(role),
        Ok(Role::MenuBar | Role::ToolBar | Role::StatusBar)
    )
}

/// A node whose descendants a recursive Collection query cannot bound. Its
/// child count is unreadable as a size or exceeds what a query may traverse.
/// Managing descendants alone does not count: Writer's document text manages
/// its paragraphs yet reports a single child.
fn unbounded_probe(probe: &Probe) -> bool {
    probe
        .children
        .is_some_and(|count| !(0..=PROGRAM_HINT_CHILDREN).contains(&count))
}

/// The probes a node's listing costs: one for a cut or paged long list, none
/// at the depth bound.
fn listing_cost(entry: &Frontier, window_children: Option<i32>) -> (Option<usize>, usize) {
    // A negative count is no bound: the list is cut like a long one. An
    // unreadable count is listed and bounded once the list arrives.
    let children = entry
        .probe
        .as_ref()
        .map_or(window_children, |p| p.children)
        .map(|count| usize::try_from(count).unwrap_or(usize::MAX));
    let cost = match children {
        _ if entry.depth >= PROGRAM_WALK_DEPTH => 0,
        Some(count) if count > PROGRAM_TREE_CHILDREN => 1,
        Some(count) => count,
        None => 1,
    };
    (children, cost)
}

/// AXP1 r2: the sensitivity an editable receiver needs. Office document
/// paragraphs (LibreOffice Writer) report Enabled without Sensitive; any
/// other editable still needs Sensitive. The raster hit and its recheck use
/// the rule `read_editable` applies to an Enabled node.
pub(crate) fn editable_sensitive(states: StateSet, role: u32) -> bool {
    states.contains(State::Sensitive)
        || (role == Role::Paragraph as u32 && states.contains(State::Enabled))
}

async fn child_count(bus: &Connection, app: &str, path: &str) -> Result<i32> {
    i32::try_from(property(bus, app, path, ACC, "ChildCount").await?).map_err(Fault::runtime)
}

pub(crate) async fn bounded_children(
    bus: &Connection,
    app: &str,
    path: &str,
) -> Vec<ObjectRefOwned> {
    if child_count(bus, app, path)
        .await
        .is_ok_and(|count| (1..=PROGRAM_TREE_CHILDREN as i32).contains(&count))
    {
        children(bus, app, path).await.unwrap_or_default()
    } else {
        Vec::new()
    }
}

fn owned_path(node: &ObjectRefOwned, app: &str, path: &str) -> bool {
    !node.is_null() && node.name_as_str() == Some(app) && node.path_as_str() == path
}

/// Read each node's state, then the role and child count of each live node,
/// in pipelined batches. A large child list is known before it is listed, and
/// a sensitive clickable role's extents and name are read in the same batch.
async fn probe_nodes(bus: &Connection, app: &str, nodes: &[ObjectRefOwned]) -> Result<Vec<Probe>> {
    let states: Vec<StateSet> = run_ax::pipelined(
        nodes
            .iter()
            .map(|node| call(bus, app, node.path_as_str(), ACC, "GetState", &())),
    )
    .await?;
    let live: Vec<usize> = (0..nodes.len())
        .filter(|&i| showing(states[i]) && !states[i].contains(State::Defunct))
        .collect();
    let states = &states;
    let rows: Vec<(u32, Option<i32>, Option<ClickRead>)> =
        run_ax::pipelined(live.iter().map(|&i| async move {
            let path = nodes[i].path_as_str();
            let role: u32 = call(bus, app, path, ACC, "GetRole", &()).await?;
            let children = child_count(bus, app, path).await.ok();
            let click = if click_role(role).is_some() && states[i].contains(State::Sensitive) {
                let bounds = component_extents(bus, app, path, CoordType::Window).await;
                let name = property(bus, app, path, ACC, "Name").await;
                match (bounds, name.map(String::try_from)) {
                    (Ok(bounds), Ok(Ok(name))) => Some((bounds, name)),
                    _ => None,
                }
            } else {
                None
            };
            Ok((role, children, click))
        }))
        .await?;
    let mut probed: Vec<_> = states
        .iter()
        .map(|&states| Probe {
            states,
            role: 0,
            children: Some(0),
            click: None,
        })
        .collect();
    for (index, (role, children, click)) in live.into_iter().zip(rows) {
        probed[index].role = role;
        probed[index].children = children;
        probed[index].click = click;
    }
    Ok(probed)
}

/// Page an over-limit node to its focused child. The parent must return the
/// same object at the index the child reports.
async fn paged_child(
    bus: &Connection,
    app: &str,
    parent: &str,
    child: &ObjectRefOwned,
) -> Option<(i32, Probe)> {
    let index: i32 = call(bus, app, child.path_as_str(), ACC, "GetIndexInParent", &())
        .await
        .ok()?;
    if index < 0 || !owned_path(child, app, child.path_as_str()) {
        return None;
    }
    let at: ObjectRefOwned = call(bus, app, parent, ACC, "GetChildAtIndex", &index)
        .await
        .ok()?;
    if &at != child {
        return None;
    }
    let probe = probe_nodes(bus, app, std::slice::from_ref(child))
        .await
        .ok()?
        .pop()?;
    Some((index, probe))
}

async fn cut_view(scope: &WalkScope<'_>, (entry, reason): &(Frontier, &'static str)) -> CutSubtree {
    let (bus, app) = (scope.bus, scope.app);
    let path = entry.node.path_as_str();
    let role = entry
        .probe
        .as_ref()
        .and_then(|p| Role::try_from(p.role).ok());
    let name = match property(bus, app, path, ACC, "Name")
        .await
        .map(String::try_from)
    {
        Ok(Ok(name)) => name.chars().take(PROGRAM_CUT_NAME).collect(),
        _ => String::new(),
    };
    let mut bounds = None;
    if let Some(frames) = &entry.frames {
        let pane = frames.last();
        bounds = if role == Some(Role::RootPane) && pane.is_none_or(|frame| frame.pane != path) {
            entry.prove_pane(scope).await.map(|frame| frame.bounds)
        } else {
            component_extents(bus, app, path, CoordType::Window)
                .await
                .ok()
                .filter(|bounds| {
                    contains(entry.viewport, *bounds)
                        && pane.is_none_or(|frame| contains(frame.bounds, *bounds))
                })
        };
    }
    CutSubtree {
        reason,
        role: role.map_or("window", |role| role.name()),
        name,
        bounds,
    }
}

/// One window read: the borrowed bus, the window and its outer bounds.
struct WalkScope<'a> {
    bus: &'a Connection,
    app: &'a str,
    window: &'a ObjectRefOwned,
    surface: Rect,
    gtk4: bool,
    walk_end: Instant,
    window_children: Option<i32>,
}

/// What one bounded walk of a window read, before its cut is named.
struct Walk {
    focused: Vec<String>,
    documents: Vec<FocusedDocument>,
    candidates: Vec<(ObjectRefOwned, StateSet, Rect, u32)>,
    spreadsheet: Option<String>,
    targets: Vec<ClickTarget>,
    click_budget_omitted_count: usize,
    geometry_withheld: bool,
    cut: Vec<(Frontier, &'static str)>,
    seen: HashSet<ObjectRefOwned>,
    /// The walk met a node a recursive Collection query cannot bound.
    unbounded: bool,
    click_bytes: usize,
}

impl Walk {
    /// Join the focused path read after this cut walk. Each of its edges was
    /// paged from the parent, and what the cut walk left out stays named.
    fn join_spine(&mut self, spine: Self) -> Result<()> {
        self.geometry_withheld |= spine.geometry_withheld;
        if spine.spreadsheet.is_some() {
            let geometry_withheld = self.geometry_withheld;
            *self = spine;
            self.geometry_withheld = geometry_withheld;
            return Ok(());
        }
        for target in spine.targets {
            if self.targets.iter().any(|t| t.object == target.object) {
                continue;
            }
            let next_bytes = self.click_bytes
                + serde_json::to_vec(&target.view())?.len()
                + usize::from(!self.targets.is_empty());
            if next_bytes <= CLICK_JSON_LIMIT {
                self.click_bytes = next_bytes;
                self.targets.push(target);
            } else {
                self.click_budget_omitted_count += 1;
            }
        }
        for path in spine.focused {
            if !self.focused.contains(&path) {
                self.focused.push(path);
            }
        }
        for document in spine.documents {
            if !self.documents.contains(&document) {
                self.documents.push(document);
            }
        }
        for candidate in spine.candidates {
            if !self.candidates.iter().any(|c| c.0 == candidate.0) {
                self.candidates.push(candidate);
            }
        }
        self.cut.extend(spine.cut);
        let mut cut_nodes = HashSet::new();
        self.cut
            .retain(|(entry, _)| cut_nodes.insert(entry.node.clone()));
        self.seen.extend(spine.seen);
        self.unbounded |= spine.unbounded;
        Ok(())
    }
}

/// With `spine_only`, read the focused path alone: each node pages its
/// focused child by index and lists nothing else.
async fn walk_window(scope: &WalkScope<'_>, hint: &FocusHint, spine_only: bool) -> Result<Walk> {
    let &WalkScope {
        bus,
        app,
        window,
        surface,
        gtk4,
        walk_end,
        window_children,
    } = scope;
    let path = window.path_as_str();
    let mut stack = vec![Frontier {
        node: window.clone(),
        parent: None,
        index: None,
        viewport: surface,
        frames: Some(Vec::new()),
        depth: 0,
        probe: None,
        spine: true,
    }];
    let mut deferred: Vec<Frontier> = Vec::new();
    let mut seen = HashSet::new();
    let mut focused = Vec::new();
    let mut documents = Vec::new();
    let mut candidates = Vec::new();
    let mut spreadsheet = None;
    let mut targets = Vec::new();
    let mut click_bytes = 2;
    let mut click_budget_omitted_count = 0;
    let mut geometry_withheld = false;
    let mut cut: Vec<(Frontier, &'static str)> = Vec::new();
    let (mut visited, mut chrome_visited, mut probes, mut chrome_probes) = (0, 0, 0, 0);
    // Chrome goes first until its node or probe share would be passed; after
    // that the content goes first for the rest of the walk.
    let mut chrome_open = true;
    let mut unbounded =
        window_children.is_some_and(|count| !(0..=PROGRAM_HINT_CHILDREN).contains(&count));
    let mut exhausted = None;
    loop {
        if chrome_open && !deferred.is_empty() && !stack.last().is_some_and(|entry| entry.spine) {
            let next = deferred.last().unwrap();
            let cost = if next.live() {
                listing_cost(next, window_children).1
            } else {
                0
            };
            chrome_open = chrome_visited < PROGRAM_CHROME_RESERVE
                && chrome_probes + cost <= PROGRAM_CHROME_PROBES;
        }
        let chrome_turn =
            chrome_open && !deferred.is_empty() && !stack.last().is_some_and(|entry| entry.spine);
        let (entry, chrome) = if chrome_turn {
            (deferred.pop(), true)
        } else if let Some(entry) = stack.pop() {
            (Some(entry), false)
        } else {
            (deferred.pop(), true)
        };
        let Some(mut entry) = entry else {
            break;
        };
        if let Some(probe) = &entry.probe {
            require(!probe.states.contains(State::Defunct), "ax_defunct")?;
        }
        if !entry.live() {
            continue;
        }
        let (children, mut listing) = listing_cost(&entry, window_children);
        if spine_only {
            listing = listing.min(1);
        }
        let over_limit = children.is_some_and(|count| count > PROGRAM_TREE_CHILDREN);
        // The budgets are checked before a node is read, so a node is either
        // read in full or named in the cut, never both.
        if visited >= PROGRAM_TREE_NODES || probes + listing > PROGRAM_TREE_PROBES {
            exhausted = Some(CUT_NODE_BUDGET);
        } else if Instant::now() >= walk_end {
            exhausted = Some(CUT_DEADLINE);
        }
        if let Some(reason) = exhausted {
            cut.push((entry, reason));
            break;
        }
        visited += 1;
        chrome_visited += usize::from(chrome);
        unbounded |= entry.probe.as_ref().is_some_and(unbounded_probe);
        if entry
            .probe
            .as_ref()
            .is_some_and(|probe| probe.role == Role::RootPane as u32)
        {
            if let Some(frame) = entry.prove_pane(scope).await {
                entry.frames.as_mut().unwrap().push(frame);
            } else {
                entry.frames = None;
                geometry_withheld = true;
            }
        }
        let Frontier {
            node,
            parent,
            index,
            mut viewport,
            frames,
            depth,
            probe,
            spine,
        } = entry;
        require(seen.insert(node.clone()), TREE_INCOMPLETE)?;
        let node_path = node.path_as_str();
        let mut chrome_root = false;
        if let Some(Probe {
            states,
            role,
            ref click,
            ..
        }) = probe
        {
            if states.contains(State::Focused) {
                focused.push(node_path.to_owned());
                if role == Role::DocumentFrame as u32
                    && !states.contains(State::Editable)
                    && states.contains(State::Sensitive)
                    && let Ok(bounds) =
                        component_extents(bus, app, node_path, CoordType::Window).await
                    && contains(viewport, bounds)
                    && frames.as_ref().is_some_and(|frames| {
                        frames
                            .last()
                            .is_none_or(|frame| contains(frame.bounds, bounds))
                    })
                {
                    documents.push(FocusedDocument {
                        object: node.clone(),
                        bounds,
                    });
                }
            }
            if role == Role::DocumentSpreadsheet as u32 && spreadsheet.is_none() {
                // The in-cell editor is a child of the document. Its virtual
                // sheet is a sibling and can contain billions of cells.
                spreadsheet = Some(node_path.to_owned());
                stack.clear();
                deferred.clear();
                focused.clear();
                documents.clear();
                candidates.clear();
                targets.clear();
                click_bytes = 2;
                click_budget_omitted_count = 0;
                cut.clear();
            }
            if spreadsheet.is_some()
                && matches!(Role::try_from(role), Ok(Role::Table | Role::TreeTable))
            {
                continue;
            }
            chrome_root = chrome_role(role);
            if [Role::ScrollPane, Role::Viewport]
                .iter()
                .any(|r| *r as u32 == role)
            {
                if children == Some(0) {
                    continue;
                }
                if let Ok(clip) = component_extents(bus, app, node_path, CoordType::Window).await
                    && contains(viewport, clip)
                {
                    viewport = clip;
                } else {
                    cut.push((
                        Frontier {
                            node,
                            parent,
                            index,
                            viewport,
                            frames,
                            depth,
                            probe,
                            spine,
                        },
                        CUT_VIEWPORT,
                    ));
                    continue;
                }
            }
            if states.contains(State::Editable)
                && (spreadsheet.is_none() || states.contains(State::Focused))
                && [Role::Text, Role::Entry, Role::DocumentText, Role::Paragraph]
                    .iter()
                    .any(|r| *r as u32 == role)
            {
                candidates.push((node.clone(), states, viewport, role));
            }
            // GTK4 reports the effective enabled state as Sensitive alone.
            if spreadsheet.is_none()
                && let Some(public_role) = click_role(role)
                && states.contains(State::Sensitive)
                && (gtk4 || states.contains(State::Enabled))
                && let Some((bounds, name)) = click.clone()
                && contains(viewport, bounds)
            {
                if let Some(frames) = &frames
                    && frames
                        .last()
                        .is_none_or(|frame| contains(frame.bounds, bounds))
                {
                    let target = ClickTarget {
                        application: app.into(),
                        window: path.into(),
                        object: node_path.into(),
                        role: public_role,
                        native_role: role,
                        name,
                        bounds,
                        viewport,
                        frames: frames.clone(),
                        focused: states.contains(State::Focused),
                    };
                    let next_bytes = click_bytes
                        + serde_json::to_vec(&target.view())?.len()
                        + usize::from(!targets.is_empty());
                    if next_bytes <= CLICK_JSON_LIMIT {
                        click_bytes = next_bytes;
                        targets.push(target);
                    } else {
                        click_budget_omitted_count += 1;
                    }
                } else {
                    geometry_withheld = true;
                }
            }
        }
        if children == Some(0) {
            continue;
        }
        let frontier = Frontier {
            node: node.clone(),
            parent,
            index,
            viewport,
            frames: frames.clone(),
            depth,
            probe,
            spine,
        };
        if depth >= PROGRAM_WALK_DEPTH {
            cut.push((frontier, CUT_DEPTH_LIMIT));
            continue;
        }
        if spine_only {
            probes += 1;
            if let Some(child) = hint.spine.get(node_path)
                && let Some((index, probe)) = paged_child(bus, app, node_path, child).await
            {
                unbounded |= unbounded_probe(&probe);
                stack.push(Frontier {
                    node: child.clone(),
                    parent: (probe.role == Role::RootPane as u32).then(|| node_path.into()),
                    index: Some(index),
                    viewport,
                    frames,
                    depth: depth + 1,
                    probe: Some(probe),
                    spine: true,
                });
            }
            continue;
        }
        if over_limit {
            // A long list is cut before it is transferred. The focus spine
            // can read the omitted path by index in its own pass.
            probes += 1;
            chrome_probes += usize::from(chrome);
            cut.push((frontier, CUT_CHILD_LIMIT));
            continue;
        }
        let listed: Vec<ObjectRefOwned> =
            call(bus, app, node_path, ACC, "GetChildren", &()).await?;
        require(
            listed
                .iter()
                .all(|n| n.name_as_str() == Some(app) && !n.is_null()),
            TREE_INCOMPLETE,
        )?;
        if listed.len() > PROGRAM_TREE_CHILDREN {
            // The list grew after its count was read, or had no readable
            // count. The focus spine still requires a proved child index.
            cut.push((frontier, CUT_CHILD_LIMIT));
            continue;
        }
        if probes + listed.len() > PROGRAM_TREE_PROBES {
            // A list within the child limit that the probe budget cannot
            // read ends the walk like any other exhausted budget.
            exhausted = Some(CUT_NODE_BUDGET);
            cut.push((frontier, CUT_NODE_BUDGET));
            break;
        }
        probes += listed.len();
        chrome_probes += usize::from(chrome) * listed.len();
        let probed = probe_nodes(bus, app, &listed).await?;
        unbounded |= probed.iter().any(unbounded_probe);
        for (node, probe) in listed.into_iter().zip(probed) {
            let entry = Frontier {
                node,
                parent: (probe.role == Role::RootPane as u32).then(|| node_path.into()),
                index: None,
                viewport,
                frames: frames.clone(),
                depth: depth + 1,
                probe: Some(probe),
                spine: false,
            };
            if chrome || chrome_root || entry.probe.as_ref().is_some_and(|p| chrome_role(p.role)) {
                deferred.push(entry);
            } else {
                stack.push(entry);
            }
        }
    }
    if let Some(reason) = exhausted {
        // Name the unvisited frontier in the order the walk would have taken it.
        let rest = if chrome_open && chrome_visited < PROGRAM_CHROME_RESERVE {
            deferred
                .drain(..)
                .rev()
                .chain(stack.drain(..).rev())
                .collect::<Vec<_>>()
        } else {
            stack
                .drain(..)
                .rev()
                .chain(deferred.drain(..).rev())
                .collect()
        };
        cut.extend(
            rest.into_iter()
                .filter(|entry| entry.live() && !seen.contains(&entry.node))
                .map(|entry| (entry, reason)),
        );
    }
    Ok(Walk {
        focused,
        documents,
        candidates,
        spreadsheet,
        targets,
        click_budget_omitted_count,
        geometry_withheld,
        cut,
        seen,
        unbounded,
        click_bytes,
    })
}

/// Walk one window best first within count budgets, with `walk_end` as the
/// outer safety bound. The order depends only on the tree: the focused path
/// first, then menu, tool and status bars up to their reserved node and probe
/// shares, then the content, then any chrome left. Two reads of an unchanged
/// window that stop on a count stop at the same node.
///
/// AXP1 r2: the focus query is asked only after a walk without it was cut,
/// found no spreadsheet and met no virtual container. LibreOffice answers it
/// by traversing the whole window in its main loop, and a Calc sheet holds
/// 2^31 - 1 cells, so the query is never sent where that can happen. When the
/// first walk missed the focused path, that path alone is read and joined.
async fn program_tree(
    bus: &Connection,
    app: &str,
    window: &ObjectRefOwned,
    surface: Rect,
    editable_window: std::result::Result<Rect, &str>,
    gtk4: bool,
    walk_end: Instant,
) -> Result<ProgramWindow> {
    let path = window.path_as_str();
    let window_children = child_count(bus, app, path).await.ok();
    let scope = WalkScope {
        bus,
        app,
        window,
        surface,
        gtk4,
        walk_end,
        window_children,
    };
    let mut walk = walk_window(&scope, &FocusHint::default(), false).await?;
    let mut focus_first = false;
    if !walk.cut.is_empty()
        && walk.spreadsheet.is_none()
        && !walk.unbounded
        && Instant::now() < walk_end
        && !walk.cut.iter().any(|(_, reason)| *reason == CUT_DEADLINE)
    {
        let hint = focus_hint(bus, app, path, walk_end).await;
        focus_first = hint.answered;
        if Instant::now() < walk_end && hint.spine.values().any(|child| !walk.seen.contains(child))
        {
            let spine = walk_window(&scope, &hint, true).await?;
            walk.join_spine(spine)?;
        }
    }
    let Walk {
        mut focused,
        mut documents,
        candidates,
        spreadsheet,
        targets,
        click_budget_omitted_count,
        geometry_withheld,
        cut,
        ..
    } = walk;
    let mut subtrees = Vec::new();
    for entry in cut.iter().take(PROGRAM_CUT_VIEWS) {
        subtrees.push(cut_view(&scope, entry).await);
    }
    let mut cut = TreeCut {
        count: cut.len(),
        reasons: cut.iter().map(|(_, reason)| *reason).collect(),
        subtrees,
        focus_first,
        document: None,
    };
    // The focused editable owns typed input. Without one, a single editable stands.
    let focused_edits: Vec<_> = candidates
        .iter()
        .filter(|(_, states, ..)| states.contains(State::Focused))
        .collect();
    // A cut walk can hide the focused editable or a second one, so only a
    // focused editable stands there.
    let chosen = match (focused_edits.as_slice(), candidates.as_slice()) {
        ([one], _) => Ok(Some(*one)),
        ([], _) if !cut.is_empty() => Ok(None),
        ([], [one]) => Ok(Some(one)),
        ([], []) => Ok(None),
        _ => Err("ax_ambiguous_editable"),
    };
    if focused_edits.is_empty() && documents.len() == 1 {
        cut.document = documents.pop();
    }
    let editable = match (editable_window, chosen) {
        (Err(reason), _) | (_, Err(reason)) => Err(reason.into()),
        (_, Ok(None)) if !cut.is_empty() => Err(EDITABLE_OUTSIDE_WALK.into()),
        (_, Ok(None)) => Err(EDITABLE_MISSING.into()),
        (Ok(drawable), Ok(Some((node, states, viewport, role)))) => read_editable(
            bus,
            app,
            path,
            node.path_as_str(),
            (*states, *role, gtk4),
            (drawable, *viewport),
        )
        .await
        .map_err(|error| error.code),
    };
    focused.sort_unstable();
    Ok(ProgramWindow {
        path: path.into(),
        focused: Some(focused),
        spreadsheet,
        snapshot: ProgramSnapshot {
            editable,
            targets,
            click_budget_omitted_count,
            geometry_withheld,
            click_inventory_stable: true,
            cut,
            walk_failure: None,
        },
    })
}

async fn read_editable(
    bus: &Connection,
    app: &str,
    window: &str,
    object: &str,
    (states, role, gtk4): (StateSet, u32, bool),
    (drawable, viewport): (Rect, Rect),
) -> Result<Editable> {
    let interfaces: Vec<String> = call(bus, app, object, ACC, "GetInterfaces", &()).await?;
    // GTK4 reports the effective enabled state as Sensitive alone, and office
    // document paragraphs (LibreOffice) report Enabled without Sensitive. The
    // Text interface still carries the readback that proves an insertion.
    require(
        (states.contains(State::Enabled) || gtk4)
            && editable_sensitive(states, role)
            && states.contains(State::Focusable)
            && interfaces.iter().any(|i| i == TEXT),
        EDITABLE_UNAVAILABLE,
    )?;
    let bounds = extents(bus, app, object).await?;
    require(
        contains(drawable, bounds) && contains(viewport, relative(bounds, drawable)),
        "ax_editable_geometry",
    )?;
    let number = |name| async move {
        i32::try_from(property(bus, app, object, TEXT, name).await?).map_err(Fault::runtime)
    };
    let count = number("CharacterCount").await?;
    let caret = number("CaretOffset").await?;
    require(
        (0..=LIMIT).contains(&count) && (0..=count).contains(&caret),
        "ax_text_extent",
    )?;
    // The last inserted character can stay in view when the rest of the buffer scrolls.
    let visible_endpoint = if caret > 0 {
        let extent: Result<Rect> = call(
            bus,
            app,
            object,
            TEXT,
            "GetCharacterExtents",
            &(caret - 1, CoordType::Screen as u32),
        )
        .await;
        extent.is_ok_and(|extent| endpoint_in_view(bounds, extent))
    } else {
        false
    };
    let text_visible = if count == 0 || visible_endpoint {
        true
    } else {
        let extent: Rect = call(
            bus,
            app,
            object,
            TEXT,
            "GetRangeExtents",
            &(0, count, CoordType::Screen as u32),
        )
        .await
        .map_err(|_| Fault::refuse("ax_text_extents_unavailable"))?;
        contains(bounds, extent)
    };
    let text: String = call(bus, app, object, TEXT, "GetText", &(0, count)).await?;
    check_text_extent(&text, count)?;
    let selections: i32 = call(bus, app, object, TEXT, "GetNSelections", &()).await?;
    let selection = match selections {
        0 => None,
        1 => {
            let (start, end): (i32, i32) =
                call(bus, app, object, TEXT, "GetSelection", &0i32).await?;
            require(
                0 <= start && start < end && end <= count,
                "ax_selection_extent",
            )?;
            Some((start, end))
        }
        _ => return Err(Fault::refuse("ax_selection_extent")),
    };
    Ok(Editable {
        application: app.into(),
        window: window.into(),
        object: object.into(),
        bounds: relative(bounds, drawable),
        viewport,
        focused: states.contains(State::Focused),
        text,
        caret,
        needs_insert_scope: !text_visible,
        selection,
    })
}

#[cfg(test)]
mod editable_tests {
    use super::*;

    #[test]
    fn control_event_accepts_system_text_only_from_the_issued_value() {
        let (app, control, value) = (":1.2", "/button", "/value");
        let event = |sender, path, kind: &str| {
            let mut body = EventBodyOwned::default();
            body.kind = kind.into();
            Message::signal(path, OBJECT_EVENT, "TextChanged")
                .unwrap()
                .sender(sender)
                .unwrap()
                .build(&body)
                .unwrap()
        };
        for kind in ["insert", "delete", "insert:system", "delete:system"] {
            assert!(control_event(
                &event(app, value, kind),
                app,
                control,
                Some(value)
            ));
        }
        for (sender, path, kind) in [
            (":1.3", value, "insert:system"),
            (app, control, "delete:system"),
            (app, value, "insert:foreign"),
        ] {
            assert!(!control_event(
                &event(sender, path, kind),
                app,
                control,
                Some(value)
            ));
        }
        assert!(!control_event(
            &event(app, value, "insert:system"),
            app,
            control,
            None
        ));
    }

    #[test]
    fn program_editable_text_bounds_serialized_utf8_and_escapes() {
        for text in [String::new(), "Quartz 742".into(), "\"".repeat(2047)] {
            check_text_extent(&text, text.chars().count() as i32).unwrap();
        }
        for text in ["é".repeat(2048), "\"".repeat(2048), "\u{1}".repeat(683)] {
            assert!(text.chars().count() <= LIMIT as usize);
            assert_eq!(
                check_text_extent(&text, text.chars().count() as i32)
                    .unwrap_err()
                    .code,
                "ax_text_extent"
            );
        }
        assert_eq!(check_text_extent("", 1).unwrap_err().code, "ax_text_extent");
    }

    #[test]
    fn program_edit_settles_when_horizontal_scroll_resizes_editable() {
        let mut before = Editable {
            application: ":1.2".into(),
            window: "/window".into(),
            object: "/edit".into(),
            bounds: (5, 51, 900, 674),
            viewport: (0, 51, 910, 674),
            focused: true,
            text: String::new(),
            caret: 0,
            needs_insert_scope: false,
            selection: None,
        };
        let text = "abcdefghijkl";
        for insert in 1..=50 {
            let mut after = before.clone();
            after.text.push_str(text);
            after.caret += 12;
            if insert == 8 {
                after.bounds.3 = 661;
                after.viewport.3 = 661;
                let full_text_extent = (-56, 51, 960, 22);
                assert!(!contains(after.bounds, full_text_extent));
                assert!(
                    endpoint_in_view(after.bounds, (894, 51, 10, 22)),
                    "the resized viewport still shows the endpoint"
                );
            } else if insert == 9 {
                after.needs_insert_scope = true;
            }
            assert!(
                before.proves_insert(&after, text),
                "insert {insert}: viewport_changed={}, clipped={}",
                before.viewport != after.viewport,
                after.needs_insert_scope
            );
            before = after;
        }
    }

    #[test]
    fn program_insert_join_reports_deadline_and_checks_focus() {
        let issued = Editable {
            application: ":1.2".into(),
            window: "/window".into(),
            object: "/edit".into(),
            bounds: (0, 0, 500, 300),
            viewport: (0, 0, 500, 300),
            focused: true,
            text: String::new(),
            caret: 0,
            needs_insert_scope: false,
            selection: None,
        };
        let read = |window: &str, focus: Option<&str>| {
            let mut window = ProgramWindow::limited(window, AX_DEADLINE);
            if let Some(path) = focus {
                window.focused = Some(vec![path.into()]);
                window.snapshot.editable = Ok(Editable {
                    window: window.path.clone(),
                    focused: path == issued.object,
                    ..issued.clone()
                });
            }
            ProgramSample {
                receiver: ProgramReceiver {
                    registry: ":1.1".into(),
                    app: issued.application.clone(),
                    window: window.path,
                    focused: window.focused,
                    spreadsheet: window.spreadsheet,
                },
                snapshot: window.snapshot,
                retained: false,
                _control_wake: None,
            }
        };
        let focused = || read(&issued.window, Some(&issued.object));
        let deadline = || read(&issued.window, None);
        let other_window = || read("/other-window", None);
        let moved = || read(&issued.window, Some("/other"));
        for expects_editor in [false, true] {
            let joined = ProgramSample::join(deadline(), deadline(), expects_editor).unwrap();
            assert!(!joined.receiver.tree_complete());
            assert_eq!(joined.snapshot.editable, Err(AX_DEADLINE.into()));
            assert!(joined.insert_candidate(&issued).unwrap().is_none());
        }
        let joined = ProgramSample::join(focused(), focused(), true).unwrap();
        assert_eq!(joined.insert_candidate(&issued).unwrap(), Some(&issued));

        let mut other_registry = deadline();
        other_registry.receiver.registry = ":1.3".into();
        let mut other_app = deadline();
        other_app.receiver.app = ":1.4".into();
        let mut changed_editable = focused();
        changed_editable
            .snapshot
            .editable
            .as_mut()
            .unwrap()
            .text
            .push('x');
        for (before, after, reason) in [
            (focused(), deadline(), AX_DEADLINE),
            (deadline(), focused(), AX_DEADLINE),
            (deadline(), deadline().refused_tree(), AX_DEADLINE),
            (deadline().refused_tree(), deadline(), AX_DEADLINE),
            (focused(), other_window(), "ax_receiver_changed"),
            (deadline(), other_window(), "ax_receiver_changed"),
            (deadline(), other_registry, "ax_receiver_changed"),
            (deadline(), other_app, "ax_receiver_changed"),
            (focused(), moved(), "ax_receiver_changed"),
            (focused(), changed_editable, "ax_editable_changed"),
        ] {
            let error = ProgramSample::join(before, after, false).err().unwrap();
            assert_eq!(error.code, reason);
        }

        for (before, after) in [(moved(), moved()), (other_window(), other_window())] {
            let joined = ProgramSample::join(before, after, false).unwrap();
            assert_eq!(
                joined.insert_candidate(&issued).unwrap_err().code,
                "ax_edit_receiver_changed"
            );
        }
    }

    #[test]
    fn program_edit_endpoint_at_a_wrapped_viewport_edge() {
        let bounds = (5, 51, 474, 128);
        assert!(endpoint_in_view(bounds, (203, 165, 10, 19)));
        assert!(!endpoint_in_view(bounds, (203, 175, 10, 19)));
        assert!(!endpoint_in_view(bounds, (475, 165, 10, 19)));
        assert!(!endpoint_in_view(bounds, (203, 165, 10, 0)));
    }

    #[test]
    fn program_edit_requires_exact_visible_text_on_the_same_focused_target() {
        let before = Editable {
            application: ":1.2".into(),
            window: "/window".into(),
            object: "/edit".into(),
            bounds: (6, 12, 500, 300),
            viewport: (4, 10, 510, 310),
            focused: true,
            text: "é!".into(),
            caret: 1,
            needs_insert_scope: false,
            selection: None,
        };
        let mut after = before.clone();
        after.text = "éQuartz 742!".into();
        after.caret = 11;
        assert!(before.proves_insert(&after, "Quartz 742"));
        for altered in [
            Editable {
                focused: false,
                ..after.clone()
            },
            Editable {
                application: ":1.3".into(),
                ..after.clone()
            },
            Editable {
                window: "/dialog".into(),
                ..after.clone()
            },
            Editable {
                object: "/unrelated".into(),
                ..after.clone()
            },
            Editable {
                caret: 12,
                ..after.clone()
            },
            Editable {
                selection: Some((0, 1)),
                ..after.clone()
            },
            Editable {
                text: before.text.clone(),
                ..after.clone()
            },
            Editable {
                text: "éQuartz 742!?".into(),
                ..after.clone()
            },
        ] {
            assert!(!before.proves_insert(&altered, "Quartz 742"));
        }
        assert!(!before.check_insert(&before, "Quartz 742").unwrap());
        let progress = Editable {
            text: "éQua!".into(),
            caret: 4,
            ..after.clone()
        };
        assert!(!before.check_insert(&progress, "Quartz 742").unwrap());
        assert_eq!(
            before
                .check_insert(
                    &Editable {
                        caret: 3,
                        ..progress.clone()
                    },
                    "Quartz 742"
                )
                .unwrap_err()
                .code,
            "ax_edit_caret_mismatch"
        );
        assert_eq!(
            before
                .check_insert(
                    &Editable {
                        text: "éQuo!".into(),
                        ..progress
                    },
                    "Quartz 742"
                )
                .unwrap_err()
                .code,
            "ax_edit_value_mismatch"
        );
        assert!(
            !Editable {
                selection: Some((0, 1)),
                ..before.clone()
            }
            .proves_insert(&after, "Quartz 742")
        );
        assert!(!contains((0, 0, 600, 400), (-1, 0, 20, 20)));
        assert!(!contains((0, 0, 600, 400), (590, 390, 20, 20)));
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registration {
    pub run: String,
    socket: PathBuf,
    bus_id: String,
    app: String,
    title: String,
    name: String,
    actionable: bool,
    sentinel: u32,
}

pub(crate) struct Checkbox {
    pub registration: Registration,
    runtime: Runtime,
    connection: Option<Connection>,
    events: Option<ControlRegistration>,
    grant: Option<Grant>,
}

struct Grant {
    frame: String,
    target: String,
    node: Node,
    epoch: (u64, u64),
}

#[derive(PartialEq, Serialize)]
struct Node {
    window: String,
    path: String,
    checked: bool,
    action: Option<i32>,
}

pub(crate) fn bounded_for<T>(
    rt: &Runtime,
    limit: Duration,
    work: impl Future<Output = Result<T>>,
) -> Result<T> {
    rt.block_on(async { timeout(limit, work).await })
        .map_err(|_| Fault::refuse(AX_DEADLINE))?
}

pub(crate) fn bounded<T>(rt: &Runtime, work: impl Future<Output = Result<T>>) -> Result<T> {
    bounded_for(rt, Duration::from_secs(3), work)
}

pub(crate) async fn connect(socket: &Path) -> Result<Connection> {
    connect_peer(socket, None).await
}

fn ax_socket_identity(socket: &Path) -> Result<(u64, u64)> {
    ipc::endpoint(socket)?;
    let m = fs::symlink_metadata(socket)?;
    require(
        m.file_type().is_socket() && m.uid() == getuid().as_raw(),
        "invalid_ax_socket",
    )?;
    Ok((m.dev(), m.ino()))
}

async fn connect_peer(socket: &Path, pid: Option<u32>) -> Result<Connection> {
    ax_socket_identity(socket)?;
    let stream = UnixStream::connect(socket).await?;
    let peer = stream.peer_cred()?;
    require(
        peer.uid() == getuid().as_raw()
            && pid.is_none_or(|pid| peer.pid().and_then(|p| u32::try_from(p).ok()) == Some(pid)),
        "ax_peer_mismatch",
    )?;
    zbus::connection::Builder::unix_stream(stream)
        .auth_mechanism(AuthMechanism::External)
        .build()
        .await
        .map_err(Fault::runtime)
}

pub(crate) async fn call<T: for<'de> DynamicDeserialize<'de>, B: Serialize + DynamicType>(
    bus: &Connection,
    owner: &str,
    path: &str,
    interface: &str,
    method: &str,
    body: &B,
) -> Result<T> {
    bus.call_method(Some(owner), path, Some(interface), method, body)
        .await
        .and_then(|reply| reply.body().deserialize())
        .map_err(Fault::runtime)
}

pub(crate) async fn identity(bus: &Connection, bus_id: &str, app: &str, pid: u32) -> Result<()> {
    let id: String = call(bus, DB, DB_PATH, DB, "GetId", &()).await?;
    require(id == bus_id, "ax_bus_mismatch")?;
    let app_pid: u32 = call(bus, DB, DB_PATH, DB, "GetConnectionUnixProcessID", &app).await?;
    let uid: u32 = call(bus, DB, DB_PATH, DB, "GetConnectionUnixUser", &app).await?;
    require(
        app_pid == pid && uid == getuid().as_raw(),
        "ax_owner_mismatch",
    )
}

pub(crate) async fn children(
    bus: &Connection,
    app: &str,
    path: &str,
) -> Result<Vec<ObjectRefOwned>> {
    let nodes: Vec<ObjectRefOwned> = call(bus, app, path, ACC, "GetChildren", &()).await?;
    require(
        nodes.len() <= PROGRAM_TREE_CHILDREN
            && nodes
                .iter()
                .all(|n| n.name_as_str() == Some(app) && !n.is_null()),
        TREE_INCOMPLETE,
    )?;
    Ok(nodes)
}

impl Registration {
    async fn name(&self, bus: &Connection, path: &str) -> Result<String> {
        let v: OwnedValue = call(
            bus,
            &self.app,
            path,
            "org.freedesktop.DBus.Properties",
            "Get",
            &(ACC, "Name"),
        )
        .await?;
        let name = String::try_from(v).map_err(Fault::runtime)?;
        require(name.len() <= 4096, "ax_tree_incomplete")?;
        Ok(name)
    }

    async fn snapshot(&self, bus: &Connection, pid: u32) -> Result<Node> {
        identity(bus, &self.bus_id, &self.app, pid).await?;
        let apps: Vec<ObjectRefOwned> = call(
            bus,
            "org.a11y.atspi.Registry",
            ROOT,
            ACC,
            "GetChildren",
            &(),
        )
        .await?;
        require(apps.len() <= 128, "ax_tree_incomplete")?;
        let mut matched = false;
        for app in apps {
            let owner = app
                .name_as_str()
                .ok_or_else(|| Fault::refuse("ax_tree_incomplete"))?;
            if owner == self.app {
                require(!matched && app.path_as_str() == ROOT, "ax_ambiguous_app")?;
                matched = true;
            } else {
                let other: u32 =
                    call(bus, DB, DB_PATH, DB, "GetConnectionUnixProcessID", &owner).await?;
                require(other != pid, "ax_ambiguous_app")?;
            }
        }
        require(matched, "ax_app_unregistered")?;
        let windows = children(bus, &self.app, ROOT).await?;
        let [window] = windows.as_slice() else {
            return Err(Fault::refuse("ax_ambiguous_window"));
        };
        require(
            self.name(bus, window.path_as_str()).await? == self.title,
            "ax_window_mismatch",
        )?;
        let mut stack = vec![(window.clone(), 0)];
        let mut seen = HashSet::new();
        let mut found = None;
        let mut window_showing = false;
        while let Some((node, depth)) = stack.pop() {
            let path = node.path_as_str();
            require(
                seen.len() < 128 && depth <= 16 && seen.insert(node.clone()),
                "ax_tree_incomplete",
            )?;
            let states: StateSet = call(bus, &self.app, path, ACC, "GetState", &()).await?;
            require(!states.contains(State::Defunct), "ax_defunct")?;
            let role: u32 = call(bus, &self.app, path, ACC, "GetRole", &()).await?;
            let showing = states.contains(State::Visible) && states.contains(State::Showing);
            if depth == 0 {
                require(
                    [Role::Frame, Role::Window, Role::Dialog]
                        .iter()
                        .any(|r| *r as u32 == role),
                    "ax_window_mismatch",
                )?;
                window_showing = showing;
            }
            if role == Role::CheckBox as u32 && self.name(bus, path).await? == self.name {
                require(
                    found.is_none() && !states.contains(State::Indeterminate),
                    "ax_ambiguous_checkbox",
                )?;
                let interfaces: Vec<String> =
                    call(bus, &self.app, path, ACC, "GetInterfaces", &()).await?;
                let mut action = None;
                if self.actionable
                    && window_showing
                    && showing
                    && states.contains(State::Enabled)
                    && states.contains(State::Sensitive)
                    && interfaces.iter().any(|i| i == ACT)
                {
                    let actions: Vec<(String, String, String)> =
                        call(bus, &self.app, path, ACT, "GetActions", &()).await?;
                    require(actions.len() <= 32, "ax_action_limit")?;
                    for (i, _) in actions.iter().enumerate().filter(|(_, a)| a.0 == "Click") {
                        require(action.replace(i as i32).is_none(), "ax_ambiguous_action")?;
                    }
                }
                found = Some(Node {
                    window: window.path_as_str().into(),
                    path: path.into(),
                    checked: states.contains(State::Checked),
                    action,
                });
            }
            let children = children(bus, &self.app, path).await?;
            require(
                seen.len() + stack.len() + children.len() <= 128,
                "ax_tree_incomplete",
            )?;
            stack.extend(children.into_iter().map(|n| (n, depth + 1)));
        }
        found.ok_or_else(|| Fault::refuse("ax_checkbox_missing"))
    }

    // One visible X toplevel owned by the registered process and one AX window
    // with its exact title. Shared app names or PIDs alone cannot bind a window.
    pub(crate) fn window(&self, x: &X, w: &Witness) -> Result<()> {
        require(
            w.parent == x11::root(x)
                && self.sentinel != w.xid
                && self.sentinel > 1
                && self.sentinel != w.parent,
            "ax_window_mismatch",
        )?;
        require(
            x11::focus(x, self.sentinel)? == self.sentinel,
            "ax_focus_changed",
        )?;
        let name = x.intern_atom(true, b"_NET_WM_NAME")?.reply()?.atom;
        let utf8 = x.intern_atom(true, b"UTF8_STRING")?.reply()?.atom;
        require(
            name != u32::from(AtomEnum::NONE) && utf8 != u32::from(AtomEnum::NONE),
            "ax_window_mismatch",
        )?;
        let title = x
            .get_property(false, w.xid, name, utf8, 0, 256)?
            .reply()
            .map_err(|e| x11::target_error(w.xid, e))?;
        require(
            title.bytes_after == 0 && title.value == self.title.as_bytes(),
            "ax_window_mismatch",
        )?;
        let windows = x.query_tree(w.parent)?.reply()?.children;
        require(windows.len() <= 256, "ax_window_limit")?;
        for id in windows.into_iter().filter(|id| *id != w.xid) {
            if x11::sibling_reply(id, x.get_window_attributes(id)?.reply())?.is_some_and(|a| {
                a.map_state == MapState::VIEWABLE && a.class == WindowClass::INPUT_OUTPUT
            }) {
                let Some(ids) = x11::xres_sibling_reply(
                    x,
                    id,
                    res::query_client_ids(
                        x,
                        &[res::ClientIdSpec {
                            client: id,
                            mask: res::ClientIdMask::LOCAL_CLIENT_PID,
                        }],
                    )?
                    .reply(),
                )?
                else {
                    continue;
                };
                require(
                    ids.ids.iter().all(|i| i.value != [w.pid]),
                    "ax_ambiguous_window",
                )?;
            }
        }
        Ok(())
    }
}

impl Checkbox {
    pub(crate) fn new(r: Registration, x: &X, w: &Witness) -> Result<Self> {
        require(
            crate::action::valid_id(&r.run)
                && zbus::names::UniqueName::try_from(r.app.as_str()).is_ok()
                && r.bus_id.len() == 32
                && r.bus_id.bytes().all(|b| b.is_ascii_hexdigit())
                && [&r.name, &r.title]
                    .iter()
                    .all(|s| !s.is_empty() && s.len() <= 256),
            "invalid_ax_registration",
        )?;
        r.window(x, w)?;
        x.change_window_attributes(
            r.sentinel,
            &ChangeWindowAttributesAux::new().event_mask(EventMask::FOCUS_CHANGE),
        )?
        .check()?;
        Ok(Self {
            registration: r,
            runtime: Builder::new_current_thread().enable_all().build()?,
            connection: None,
            events: None,
            grant: None,
        })
    }

    pub(crate) fn revoke(&mut self) {
        self.grant = None;
    }

    fn close_connection(&self, bus: Option<Connection>) {
        if let Some(bus) = bus {
            let _ = self
                .runtime
                .block_on(async { timeout(Duration::from_millis(200), bus.close()).await });
        }
    }

    pub(crate) fn observe(&mut self, x: &X, w: &Witness, epoch: (u64, u64)) -> Result<Value> {
        self.revoke();
        let r = &self.registration;
        let mut slot = self.connection.take();
        let result = (|| {
            r.window(x, w)?;
            let node = bounded(&self.runtime, async {
                let bus = match slot.as_ref() {
                    Some(bus) => bus,
                    None => slot.insert(connect(&r.socket).await?),
                };
                r.snapshot(bus, w.pid).await
            })?;
            r.window(x, w)?;
            Ok(node)
        })();
        let node = match result {
            Ok(node) => node,
            Err(error) => {
                self.events = None;
                self.close_connection(slot);
                return Err(error);
            }
        };
        self.connection = slot;
        let frame = token()?;
        let mut view = json!({"frame":frame,"role":"checkbox","name":r.name,"node":node,"target":null,"element_id":null});
        if !node.checked && node.action.is_some() {
            let target = token()?;
            view["target"] = json!(target);
            view["element_id"] = json!("checkbox");
            self.grant = Some(Grant {
                frame,
                target,
                node,
                epoch,
            });
        }
        Ok(view)
    }

    pub(crate) fn execute(
        &mut self,
        p: &Proposal,
        record: &mut Value,
        pid: u32,
        mut guard: impl FnMut(&Registration) -> Result<(u64, u64)>,
    ) -> Result<()> {
        let g = self
            .grant
            .take()
            .ok_or_else(|| Fault::refuse("target_not_issued"))?;
        require(
            g.frame == p.frame
                && g.target == p.target
                && p.decision.action.element_id.as_deref() == Some("checkbox"),
            "invalid_target",
        )?;
        let r = &self.registration;
        let bus = self
            .connection
            .take()
            .ok_or_else(|| Fault::refuse("ax_disconnected"))?;
        let registration = &mut self.events;
        let mut interrupted = false;
        let result = bounded(&self.runtime, async {
            let registry_owner =
                || call::<String, _>(&bus, DB, DB_PATH, DB, "GetNameOwner", &REGISTRY);
            let registry = registry_owner().await?;
            let before = r.snapshot(&bus, pid).await?;
            let index = before
                .action
                .ok_or_else(|| Fault::refuse("ax_action_disabled"))?;
            require(before == g.node, "ax_target_changed")?;
            let setup = timeout(CONTROL_SUBSCRIBE_BUDGET, async {
                ControlRegistration::ensure(&bus, registration, &registry, &r.app, false).await?;
                ControlEvents::subscribe(&bus, &r.app, &before.path, None).await
            })
            .await;
            interrupted = setup.is_err();
            let events = setup.ok().and_then(Result::ok);
            require(r.snapshot(&bus, pid).await? == before, "ax_target_changed")?;
            require(registry_owner().await? == registry, "ax_registry_mismatch")?;
            identity(&bus, &r.bus_id, &r.app, pid).await?;
            require(guard(r)? == g.epoch, "ax_stale_grant")?;
            record["before"] = json!(before);
            record["dispatch_begin_mono_ns"] = json!(mono_ns());
            record["dispatch_count"] = Value::Null;
            let ack: bool = call(&bus, &r.app, &before.path, ACT, "DoAction", &index).await?;
            record["dispatch_count"] = json!(1);
            record["dispatch_end_mono_ns"] = json!(mono_ns());
            record["ack"] = json!(ack);
            require(ack, "ax_action_unconfirmed")?;
            let until = std::time::Instant::now() + Duration::from_millis(400);
            let mut polls = 0;
            let after = loop {
                let after = r.snapshot(&bus, pid).await?;
                polls += 1;
                require(
                    after.window == before.window && after.path == before.path,
                    "ax_target_changed",
                )?;
                if after.checked {
                    break after;
                }
                require(std::time::Instant::now() < until, "ax_effect_missing")?;
                let next_probe = until.min(Instant::now() + Duration::from_millis(20));
                if wait_for_control(events.as_ref(), next_probe).await {
                    crate::authority::timed("ax_control_event", || ());
                }
            };
            require(registry_owner().await? == registry, "ax_registry_mismatch")?;
            require(guard(r)? == g.epoch, "ax_stale_grant")?;
            record["effect"] = json!({"node":after,"polls":polls,"name":r.name,"app":r.app,"bus_id":r.bus_id,"focus":r.sentinel,"verified_mono_ns":mono_ns()});
            Ok(())
        });
        if let Err(error) = result {
            self.events = None;
            self.close_connection(Some(bus));
            return Err(error);
        }
        if interrupted {
            self.events = None;
            self.close_connection(Some(bus));
        } else {
            self.connection = Some(bus);
        }
        Ok(())
    }
}
