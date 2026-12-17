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
    collections::HashSet,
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

pub(crate) struct ProgramSnapshot {
    pub(crate) editable: EditSnapshot,
    pub(crate) targets: Vec<ClickTarget>,
    pub(crate) click_budget_omitted_count: usize,
}

impl ProgramSnapshot {
    pub(crate) fn click_views(&self) -> Value {
        Value::Array(self.targets.iter().map(ClickTarget::view).collect())
    }
}

#[derive(PartialEq, Eq)]
pub(crate) struct ProgramReceiver {
    registry: String,
    app: String,
    window: String,
    focused: Option<Vec<String>>,
    spreadsheet: Option<String>,
}

impl ProgramReceiver {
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
    _control_wake: Option<Arc<ControlWake>>,
}

#[derive(Clone, Copy)]
pub(crate) enum ProgramRead<'a> {
    Observe { expects_editor: bool },
    Recheck(Option<&'a ClickTarget>),
}

fn contains(outer: Rect, inner: Rect) -> bool {
    let end = |origin: i32, size: i32| i64::from(origin) + i64::from(size);
    inner.2 > 0
        && inner.3 > 0
        && outer.0 <= inner.0
        && outer.1 <= inner.1
        && end(inner.0, inner.2) <= end(outer.0, outer.2)
        && end(inner.1, inner.3) <= end(outer.1, outer.3)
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
    visible_endpoint: bool,
    selection: Option<(i32, i32)>,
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
        let Ok(caret) = usize::try_from(self.caret) else {
            return false;
        };
        if text.is_empty()
            || !self.insertable()
            || !after.insertable()
            || !after.visible_endpoint
            || self.application != after.application
            || self.window != after.window
            || self.object != after.object
            || self.viewport != after.viewport
            || usize::try_from(after.caret).ok() != Some(caret + text.chars().count())
        {
            return false;
        }
        self.text
            .chars()
            .take(caret)
            .chain(text.chars())
            .chain(self.text.chars().skip(caret))
            .eq(after.text.chars())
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

    pub(crate) fn probe(
        &mut self,
        w: &Witness,
        title: &str,
        modal: bool,
        mode: ProgramRead<'_>,
        budget: Duration,
    ) -> Result<ProgramSample> {
        let service = &self.service;
        let connection = &mut self.connection;
        let bus_id = &mut self.bus_id;
        let wake = &mut self.wake;
        let observing = matches!(mode, ProgramRead::Observe { .. });
        let started = Instant::now();
        let end = started + budget;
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
                        sleep(PROGRAM_POLL_INTERVAL).await;
                        check_program_registry(&bus, &registry, service).await?;
                    }
                    Err(error) => return Err(error),
                }
            };
            identity(&bus, &id, &app, w.pid).await?;
            pending = None;
            loop {
                let window = match program_window(&bus, &app, w, title, modal, end).await {
                    Ok(sample) => sample,
                    Err(error) if observing && error.code == WINDOW_MISMATCH => {
                        pending = Some((error, None));
                        sleep(PROGRAM_POLL_INTERVAL).await;
                        check_program_application(&bus, &id, &registry, service, &app, w).await?;
                        continue;
                    }
                    Err(error) => return Err(error),
                };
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
                    Ok(edit) if !edit.focused => EDITABLE_UNAVAILABLE,
                    Err(reason) if reason == EDITABLE_MISSING || reason == EDITABLE_UNAVAILABLE => {
                        reason
                    }
                    _ => return Ok(sample),
                };
                let error = Fault::refuse(reason);
                // A joined unfocused editable or click inventory remains observable.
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
                snapshot.ok_or(error)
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

async fn component_extents(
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
    for _ in 0..PROGRAM_TREE_DEPTH {
        let interfaces: Vec<String> = call(bus, app, &path, ACC, "GetInterfaces", &()).await?;
        if !interfaces.iter().any(|name| name == COMPONENT) {
            break;
        }
        let hit: ObjectRefOwned =
            call(bus, app, &path, COMPONENT, "GetAccessibleAtPoint", &point).await?;
        if hit.is_null() || hit.path_as_str() == path {
            break;
        }
        require(hit.name_as_str() == Some(app), CHANGED)?;
        path = hit.path_as_str().into();
    }
    for _ in 0..PROGRAM_TREE_DEPTH {
        require(path != target.window, CHANGED)?;
        let role: u32 = call(bus, app, &path, ACC, "GetRole", &()).await?;
        if click_role(role).is_some() {
            return require(path == target.object && role == target.native_role, CHANGED);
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
    fn limited(path: &str, reason: &str) -> Self {
        Self {
            path: path.into(),
            focused: None,
            spreadsheet: None,
            snapshot: ProgramSnapshot {
                editable: Err(reason.into()),
                targets: Vec::new(),
                click_budget_omitted_count: 0,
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
    let tree_budget = end
        .saturating_duration_since(Instant::now())
        .saturating_sub(PROGRAM_POLL_INTERVAL)
        .min(PROGRAM_TREE_BUDGET);
    match timeout(
        tree_budget,
        program_tree(bus, app, window, surface, editable_window, gtk4),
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

async fn program_tree(
    bus: &Connection,
    app: &str,
    window: &ObjectRefOwned,
    surface: Rect,
    editable_window: std::result::Result<Rect, &str>,
    gtk4: bool,
) -> Result<ProgramWindow> {
    let path = window.path_as_str();
    let mut stack = vec![(window.clone(), surface, 0)];
    let mut deferred = Vec::new();
    let mut seen = HashSet::new();
    let mut focused = Vec::new();
    let mut candidate = None;
    let mut ambiguous_edit = false;
    let mut spreadsheet = None;
    let mut targets = Vec::new();
    let mut click_bytes = 2;
    let mut click_budget_omitted_count = 0;
    while let Some((node, mut viewport, depth)) = stack.pop().or_else(|| deferred.pop()) {
        require(
            seen.len() < 384 && depth <= PROGRAM_TREE_DEPTH,
            TREE_INCOMPLETE,
        )?;
        require(seen.insert(node.clone()), TREE_INCOMPLETE)?;
        let node_path = node.path_as_str();
        let mut chrome = false;
        if depth != 0 {
            let states: StateSet = call(bus, app, node_path, ACC, "GetState", &()).await?;
            require(!states.contains(State::Defunct), "ax_defunct")?;
            if !showing(states) {
                continue;
            }
            if states.contains(State::Focused) {
                focused.push(node_path.to_owned());
            }
            let role: u32 = call(bus, app, node_path, ACC, "GetRole", &()).await?;
            if role == Role::DocumentSpreadsheet as u32 && spreadsheet.is_none() {
                // The in-cell editor is a child of the document. Its virtual
                // sheet is a sibling and can contain billions of cells.
                spreadsheet = Some(node_path.to_owned());
                stack.clear();
                deferred.clear();
                focused.clear();
                candidate = None;
                ambiguous_edit = false;
                targets.clear();
                click_bytes = 2;
                click_budget_omitted_count = 0;
            }
            if matches!(Role::try_from(role), Ok(Role::Table | Role::TreeTable)) {
                if spreadsheet.is_some() {
                    continue;
                }
                let count = i32::try_from(property(bus, app, node_path, ACC, "ChildCount").await?)
                    .map_err(Fault::runtime)?;
                require((0..=128).contains(&count), TREE_INCOMPLETE)?;
            }
            chrome = matches!(
                Role::try_from(role),
                Ok(Role::MenuBar | Role::ToolBar | Role::StatusBar)
            );
            if [Role::ScrollPane, Role::Viewport]
                .iter()
                .any(|r| *r as u32 == role)
            {
                let clip = component_extents(bus, app, node_path, CoordType::Window).await?;
                if contains(viewport, clip) {
                    viewport = clip;
                } else {
                    // This subtree lacks a positively bounded viewport.
                    continue;
                }
            }
            if states.contains(State::Editable)
                && (spreadsheet.is_none() || states.contains(State::Focused))
                && [Role::Text, Role::Entry, Role::DocumentText, Role::Paragraph]
                    .iter()
                    .any(|r| *r as u32 == role)
            {
                ambiguous_edit |= candidate
                    .replace((node.clone(), states, viewport))
                    .is_some();
            }
            // GTK4 reports the effective enabled state as Sensitive alone.
            if spreadsheet.is_none()
                && let Some(public_role) = click_role(role)
                && states.contains(State::Sensitive)
                && (gtk4 || states.contains(State::Enabled))
                && let Ok(bounds) = component_extents(bus, app, node_path, CoordType::Window).await
                && contains(viewport, bounds)
                && let Ok(value) = property(bus, app, node_path, ACC, "Name").await
                && let Ok(name) = String::try_from(value)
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
            }
        }
        let children = children(bus, app, node_path).await?;
        require(
            seen.len() + stack.len() + deferred.len() + children.len() <= 384,
            TREE_INCOMPLETE,
        )?;
        let next = if chrome { &mut deferred } else { &mut stack };
        next.extend(children.into_iter().map(|node| (node, viewport, depth + 1)));
    }
    let editable = match (editable_window, ambiguous_edit, candidate) {
        (Err(reason), ..) => Err(reason.into()),
        (_, true, _) => Err("ax_ambiguous_editable".into()),
        (_, _, None) => Err(EDITABLE_MISSING.into()),
        (Ok(drawable), _, Some((node, states, viewport))) => read_editable(
            bus,
            app,
            path,
            node.path_as_str(),
            states,
            (drawable, viewport),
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
        },
    })
}

async fn read_editable(
    bus: &Connection,
    app: &str,
    window: &str,
    object: &str,
    states: StateSet,
    (drawable, viewport): (Rect, Rect),
) -> Result<Editable> {
    let interfaces: Vec<String> = call(bus, app, object, ACC, "GetInterfaces", &()).await?;
    require(
        states.contains(State::Enabled)
            && states.contains(State::Sensitive)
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
    if count > 0 && !visible_endpoint {
        // Keep fully visible snapshots available for actions that do not prove an insertion.
        let extent: Rect = call(
            bus,
            app,
            object,
            TEXT,
            "GetRangeExtents",
            &(0, count, CoordType::Screen as u32),
        )
        .await?;
        require(contains(bounds, extent), "ax_text_not_visible")?;
    }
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
        visible_endpoint,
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
            visible_endpoint: false,
            selection: None,
        };
        let text = "abcdefghijkl";
        for insert in 1..=50 {
            let mut after = before.clone();
            after.text.push_str(text);
            after.caret += 12;
            after.visible_endpoint = true;
            if insert == 8 {
                after.bounds.3 = 661;
                let full_text_extent = (-56, 51, 960, 22);
                assert!(!contains(after.bounds, full_text_extent));
                after.visible_endpoint = endpoint_in_view(after.bounds, (894, 51, 10, 22));
            }
            assert!(before.proves_insert(&after, text), "insert {insert}");
            before = after;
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
            visible_endpoint: true,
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
                visible_endpoint: false,
                ..after.clone()
            },
            Editable {
                viewport: (4, 10, 490, 300),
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
        nodes.len() <= 128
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
