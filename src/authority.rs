#[path = "custody.rs"]
pub mod custody;
use crate::{
    Fault, Result,
    action::{Action, FocusProgram, History, Ledger, PointerAction, Proposal},
    atspi::{
        APP_UNREGISTERED, Checkbox, ClickTarget, EDITABLE_MISSING, EDITABLE_UNAVAILABLE,
        EditSnapshot, Editable, PROGRAM_READ_BUDGET, PROGRAM_STARTUP_BUDGET, ProgramRead,
        ProgramReader, ProgramSample, ProgramSnapshot, Registration as AxRegistration,
        WINDOW_MISMATCH,
    },
    budget::{Kind, RequestBudget},
    cdp::{
        Browser, BrowserField, BrowserInput, BrowserRasterReadback, JavaScriptDialog,
        OwnedDocument, ProfilePort, Registration,
    },
    effect::Document,
    environment::{self, Owned},
    frame::{self, Frame, ns},
    provider::{Agreement, Capability, Surface},
    require, token,
    x11::{self, Witness, X},
};
use custody::Holder;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    cell::{Cell, RefCell},
    collections::{HashMap, HashSet, VecDeque},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, TryLockError, Weak},
    time::{Duration, Instant},
};
use x11rb::{
    connection::Connection,
    protocol::{Event, xproto::*},
};

// Keep time for restoring watches and recording a terminal after the last child.
const COMPLETION_RESERVE_SECONDS: f64 = 0.25;
const PROGRAM_POST_PROBE_RESERVE: Duration = Duration::from_millis(100);
const CHILD_DEADLINE: &str = "child_deadline";

#[derive(Clone, Copy)]
struct AuthorityDeadline {
    budget: RequestBudget,
    work_end: Instant,
    child_end: Option<Instant>,
    scale_children: bool,
}

thread_local! {
    static DEADLINE: Cell<Option<AuthorityDeadline>> = const { Cell::new(None) };
    static TIMING: RefCell<Option<NativeTiming>> = const { RefCell::new(None) };
}

#[derive(Default, Serialize)]
struct NativeTiming {
    begin_ns: u64,
    end_ns: u64,
    // One row per stage in first-occurrence order: name, first start, exclusive duration.
    stages: Vec<(&'static str, u64, u64)>,
    #[serde(skip)]
    active: Option<(&'static str, u64)>,
}

impl NativeTiming {
    fn pause(&mut self, now: u64) {
        if let Some((name, start)) = self.active.take()
            && now > start
        {
            if self.stages.is_empty() {
                self.begin_ns = start;
            } else if self.end_ns < start {
                self.record("dispatch", self.end_ns, start);
            }
            self.record(name, start, now);
            self.end_ns = now;
        }
    }

    fn record(&mut self, name: &'static str, start: u64, end: u64) {
        if let Some(row) = self.stages.iter_mut().find(|row| row.0 == name) {
            row.2 += end - start;
        } else {
            self.stages.push((name, start, end - start));
        }
    }
}

pub(crate) struct TimingRequest;

impl TimingRequest {
    pub(crate) fn start() -> Self {
        TIMING.replace(Some(NativeTiming::default()));
        Self
    }
}

impl Drop for TimingRequest {
    fn drop(&mut self) {
        TIMING.replace(None);
    }
}

struct TimingStage(Option<&'static str>);

impl Drop for TimingStage {
    fn drop(&mut self) {
        TIMING.with_borrow_mut(|current| {
            if let Some(timing) = current {
                let now = crate::action::mono_ns();
                timing.pause(now);
                timing.active = self.0.map(|name| (name, now));
            }
        });
    }
}

pub(crate) fn timed<T>(name: &'static str, work: impl FnOnce() -> T) -> T {
    let _stage = TIMING.with_borrow_mut(|current| {
        current.as_mut().map(|timing| {
            let now = crate::action::mono_ns();
            let parent = timing.active.map(|(name, _)| name);
            timing.pause(now);
            timing.active = Some((name, now));
            TimingStage(parent)
        })
    });
    work()
}

pub(crate) fn native_timing() -> Option<Value> {
    TIMING.with_borrow(|current| {
        current
            .as_ref()
            .filter(|timing| !timing.stages.is_empty())
            .map(|timing| json!(timing))
    })
}

struct DeadlineGuard(Option<AuthorityDeadline>);

impl Drop for DeadlineGuard {
    fn drop(&mut self) {
        DEADLINE.set(self.0);
    }
}

impl AuthorityDeadline {
    fn new(budget: RequestBudget, scale_children: bool) -> Self {
        Self {
            budget,
            work_end: Self::before_completion(budget, budget.operation_deadline()),
            child_end: None,
            scale_children,
        }
    }

    fn before_completion(budget: RequestBudget, end: Instant) -> Instant {
        end.checked_sub(budget.scaled(COMPLETION_RESERVE_SECONDS))
            .unwrap_or(end.min(Instant::now()))
    }

    fn admit(kind: Kind) -> Self {
        // The legacy call sites can still have an earlier X11 cutoff. Keep their
        // child caps until the caller passes the budget that governs that cutoff.
        DEADLINE
            .get()
            .unwrap_or_else(|| Self::new(RequestBudget::current(kind), false))
    }

    fn limit(self, end: Instant) -> Self {
        Self {
            work_end: self.work_end.min(end),
            ..self
        }
    }

    fn end(self) -> Instant {
        self.child_end
            .map_or(self.work_end, |end| end.min(self.work_end))
    }

    fn limit_child(self, end: Instant) -> Self {
        Self {
            child_end: Some(self.end().min(end)),
            ..self
        }
    }

    fn enter(self) -> DeadlineGuard {
        DeadlineGuard(DEADLINE.replace(Some(self)))
    }
}

/// Run authority work with the budget already admitted by its caller.
/// The transport still owns its X11, reply and response deadlines.
pub fn with_request_budget<T>(budget: RequestBudget, work: impl FnOnce() -> T) -> T {
    let end = budget.operation_deadline();
    let _scope = DEADLINE
        .get()
        .map_or_else(
            || AuthorityDeadline::new(budget, true),
            |parent| parent.limit(AuthorityDeadline::before_completion(parent.budget, end)),
        )
        .enter();
    work()
}

fn authority_live() -> Result<()> {
    if let Some(deadline) = DEADLINE.get() {
        let now = Instant::now();
        require(now < deadline.work_end, "deadline")?;
        require(now < deadline.end(), CHILD_DEADLINE)?;
    }
    Ok(())
}

pub(crate) fn child_deadline(seconds: f64, original: Duration) -> Instant {
    let now = Instant::now();
    DEADLINE.get().map_or(now + original, |d| {
        let cap = if d.scale_children {
            d.budget.scaled(seconds)
        } else {
            original
        };
        (now + cap).min(d.end())
    })
}

pub(crate) fn browser_click_focus_deadline() -> Instant {
    let now = Instant::now();
    DEADLINE.get().map_or(now + Duration::from_secs(1), |d| {
        (now + d.budget.scaled(1.0)).min(d.end())
    })
}

#[cfg(test)]
pub(crate) fn before_browser_click_document_recheck() {
    tests::interpose(&tests::BEFORE_SETTLE);
}

fn with_child_deadline<T>(end: Instant, work: impl FnOnce() -> T) -> T {
    let _scope = DEADLINE.get().map(|parent| parent.limit_child(end).enter());
    work()
}

fn require_child_room(duration: Duration) -> Result<()> {
    require(
        DEADLINE
            .get()
            .is_none_or(|d| Instant::now() + duration <= d.work_end),
        "deadline",
    )?;
    authority_live()
}

fn authority_sleep(duration: Duration) -> Result<()> {
    require_child_room(duration)?;
    require(
        DEADLINE
            .get()
            .is_none_or(|d| Instant::now() + duration <= d.end()),
        CHILD_DEADLINE,
    )?;
    timed("settle_wait", || std::thread::sleep(duration));
    authority_live()
}

fn viewer_observe_cap(registration: &crate::vm::Registration) -> Duration {
    // Widget lookup and the optional bridge check each have a three-second timeout.
    Duration::from_secs(if registration.bridge.is_some() { 6 } else { 3 })
}

fn cleanup_failed_open(owned: &mut Owned, x: &X, w: &Witness, error: &Fault) -> Result<Value> {
    cleanup_failed_open_with(owned, x, w, error, || {})
}

fn cleanup_failed_open_with(
    owned: &mut Owned,
    x: &X,
    w: &Witness,
    error: &Fault,
    release_cdp: impl FnOnce(),
) -> Result<Value> {
    if error.code == "deadline" || authority_live().is_err() {
        let _scope = DeadlineGuard(DEADLINE.replace(None));
        release_cdp();
        owned.rollback()
    } else {
        owned.finish_with(x, w, release_cdp)
    }
}

fn deadline_lock<T>(lock: &Mutex<T>) -> Result<MutexGuard<'_, T>> {
    let Some(deadline) = DEADLINE.get() else {
        return lock.lock().map_err(Fault::runtime);
    };
    loop {
        authority_live()?;
        match lock.try_lock() {
            Ok(guard) => {
                authority_live()?;
                return Ok(guard);
            }
            Err(TryLockError::WouldBlock) => {
                if !retry_named_poll(deadline.end(), "queue_wait") {
                    authority_live()?;
                }
            }
            Err(error) => return Err(Fault::runtime(error)),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(
    tag = "op",
    content = "args",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum Operation {
    Profiles {
        app: Option<String>,
        user_data_dir: Option<PathBuf>,
    },
    ProfileOpen(Box<crate::profile::Open>),
    Open {
        display: String,
        seed: String,
    },
    OpenAct {
        run: String,
        display: String,
        seed: String,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        visual: bool,
    },
    OpenFixture {
        run: String,
        display: String,
        url: String,
        title: String,
    },
    OpenProgram(Box<ProgramOpen>),
    OpenOwnedBrowser(Box<OwnedBrowserOpen>),
    BrowserObserve {
        session: String,
        frame: String,
    },
    BrowserInput {
        session: String,
        frame: String,
        input: BrowserInput,
    },
    FocusProgram {
        session: String,
        host: String,
        control_epoch: u64,
    },
    ProgramWindow {
        session: String,
        frame: String,
    },
    ProgramEditable {
        session: String,
        frame: String,
    },
    Issue {
        session: String,
        frame: String,
    },
    Propose {
        proposal: Box<Proposal>,
    },
    Rejoin {
        proposal: Box<Proposal>,
    },
    Attach {
        display: String,
        xauthority: PathBuf,
        xid: u32,
        pid: u32,
        start_time: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        browser: Option<Box<Registration>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ax: Option<Box<AxRegistration>>,
    },
    ProviderAttach(Box<crate::provider::Registration>),
    CaptureGuest {
        session: String,
    },
    ObserveViewerWidget {
        session: String,
    },
    ObserveCheckbox {
        session: String,
    },
    ObserveProfile {
        session: String,
    },
    ObserveLink {
        session: String,
    },
    Capture {
        session: String,
    },
    GroundPublication {
        session: String,
        frame: String,
    },
    Elements {
        session: String,
        frame: u64,
        text_of: Option<String>,
        text_container: Option<String>,
    },
    Storage {
        session: String,
        frame: u64,
        key: String,
    },
    ViewStatus {
        session: String,
    },
    ViewCapture {
        session: String,
    },
    HumanControl {
        session: String,
        host: String,
        geometry: u64,
        epoch: u64,
    },
    HumanInput {
        epoch: u64,
        input: custody::Input,
    },
    Type {
        session: String,
        frame: String,
        text: String,
    },
    Key {
        session: String,
        frame: String,
        chord: String,
    },
    Close {
        session: String,
    },
    Detach {
        session: String,
    },
    Cancel {
        session: String,
        frame: String,
    },
    Release {
        session: String,
        frame: String,
    },
}
#[derive(Clone, PartialEq)]
pub(crate) enum Observation {
    Frame,
    View,
    Link,
    Checkbox,
    ViewerWidget,
    Guest,
    Profile,
    GroundPublication(String),
    OwnedBrowser(String),
    Fixture(u64, FixtureRead),
}
/// A fixture read scoped to one visual publication sequence.
#[derive(Clone, PartialEq)]
pub(crate) enum FixtureRead {
    Elements {
        text_of: Option<String>,
        text_container: Option<String>,
    },
    Storage {
        key: String,
    },
}
impl Operation {
    pub(crate) fn observation_kind(&self) -> Option<(String, Observation)> {
        let (session, kind) = match self {
            Self::ViewCapture { session } => (session, Observation::View),
            Self::Capture { session } => (session, Observation::Frame),
            Self::GroundPublication { session, frame } => {
                (session, Observation::GroundPublication(frame.clone()))
            }
            Self::ObserveProfile { session } => (session, Observation::Profile),
            Self::BrowserObserve { session, frame } => {
                (session, Observation::OwnedBrowser(frame.clone()))
            }
            Self::ObserveLink { session } => (session, Observation::Link),
            Self::CaptureGuest { session } => (session, Observation::Guest),
            Self::ObserveViewerWidget { session } => (session, Observation::ViewerWidget),
            Self::ObserveCheckbox { session } => (session, Observation::Checkbox),
            Self::Elements {
                session,
                frame,
                text_of,
                text_container,
            } => (
                session,
                Observation::Fixture(
                    *frame,
                    FixtureRead::Elements {
                        text_of: text_of.clone(),
                        text_container: text_container.clone(),
                    },
                ),
            ),
            Self::Storage {
                session,
                frame,
                key,
            } => (
                session,
                Observation::Fixture(*frame, FixtureRead::Storage { key: key.clone() }),
            ),
            _ => return None,
        };
        Some((session.clone(), kind))
    }
}
/// Open an owned X11 program on a new private display or beside a live program.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProgramOpen {
    pub run: String,
    pub placement: Placement,
    pub launch: environment::Launch,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable_identity: Option<environment::FileIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seeds: Option<environment::SeedRef>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnedBrowserOpen {
    pub run: String,
    pub placement: Placement,
    pub executable_identity: environment::FileIdentity,
    pub browser_family: String,
    pub profile_mode: String,
    pub source_profile_identity: Option<String>,
    /// The session bus a clone of a real profile may reach the keyring on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secrets_bus: Option<String>,
    /// `Some(false)` keeps a clone of a real profile from the keyring.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secrets_access: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_data_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_label: Option<String>,
    pub initial_url: String,
    pub requested_capabilities: Vec<String>,
}

impl OwnedBrowserOpen {
    pub(crate) fn display(&self) -> &str {
        match &self.placement {
            Placement::New { display, .. } | Placement::Join { display, .. } => display,
        }
    }
}
#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Placement {
    New {
        display: String,
        screen: String,
    },
    Join {
        display: String,
        host: String,
        session: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        screen: Option<String>,
    },
}
impl ProgramOpen {
    pub(crate) fn display(&self) -> &str {
        match &self.placement {
            Placement::New { display, .. } | Placement::Join { display, .. } => display,
        }
    }
}
pub type Output = (Value, Vec<u8>);
#[derive(Default)]
struct ProfileView {
    // A borrowed session cannot keep its owner's connection alive.
    owner: Option<Arc<Mutex<ProfilePort>>>,
    reader: Option<Weak<Mutex<ProfilePort>>>,
}
impl ProfileView {
    fn own(port: ProfilePort) -> Self {
        let owner = Arc::new(Mutex::new(port));
        Self {
            reader: Some(Arc::downgrade(&owner)),
            owner: Some(owner),
        }
    }
    fn port(&self) -> Result<Arc<Mutex<ProfilePort>>> {
        self.reader
            .as_ref()
            .and_then(Weak::upgrade)
            .ok_or_else(|| Fault::refuse("missing_endpoint"))
    }
    fn read(&self, p: &crate::profile::Candidate, x: &X, w: &Witness) -> Result<Value> {
        let port = self.port()?;
        let mut port = deadline_lock(&port)?;
        require_child_room(Duration::from_secs(2))?;
        port.read(p, x, w)
    }
    fn invalidate(&self) {
        if let Some(port) = self.reader.as_ref().and_then(Weak::upgrade) {
            port.lock().unwrap_or_else(|e| e.into_inner()).invalidate();
        }
    }
}
/// A launched program's custody link. Its binding's `w` is the active drawable: the main
/// window or the currently selected owned top-level and its transient chain.
struct Program {
    display: environment::Display,
    group: rustix::process::Pid,
    process_root: Option<(u32, u64)>,
    main: Witness,
    /// The last observed display revision and explicit focus stamp.
    focus: (u64, u64),
    path: x11::FocusPath,
}
type Watch = (u32, EventMask);
type Owners = HashMap<u32, (u64, PathBuf)>;

#[derive(PartialEq, Eq)]
enum TransientValue {
    Parent(Option<u32>),
    Malformed,
}

fn transient_value(x: &X, id: u32) -> Result<TransientValue> {
    match x11::transient(x, id) {
        Ok(parent) => Ok(TransientValue::Parent(parent)),
        Err(e) if e.code == "invalid_transient" => Ok(TransientValue::Malformed),
        Err(e) => Err(e),
    }
}

struct WindowState {
    geometry: (i16, i16, u16, u16, u16),
    transient_for: TransientValue,
}

#[derive(Default)]
struct WatchedWindows {
    main_lost: bool,
    transient: Option<Watch>,
    observed: HashMap<u32, WindowState>,
    program: Option<ProgramWindows>,
    /// Active Program drawable and deferred normal departures into its descendants.
    child_focus: Option<(u32, u8)>,
}

struct ProgramWindows {
    excluded: HashSet<u32>,
    live: HashMap<u32, (u32, Witness)>,
    next: u32,
    active: Vec<u32>,
}

impl ProgramWindows {
    fn start(x: &X, main: &Witness) -> Result<Self> {
        x11::grabbed(x, || {
            let root = x11::root(x);
            set_watch(
                x,
                root,
                event_mask(x, root)? | EventMask::SUBSTRUCTURE_NOTIFY,
            )?;
            let excluded = x
                .query_tree(root)?
                .reply()?
                .children
                .into_iter()
                .filter(|&id| id != main.xid)
                .collect();
            Ok(Self {
                excluded,
                live: HashMap::from([(main.xid, (0, main.clone()))]),
                next: 1,
                active: vec![main.xid],
            })
        })
    }

    fn base(&self, x: &X, mut id: u32) -> Result<Option<&Witness>> {
        for _ in 0..8 {
            let Some((_, window)) = self.live.get(&id) else {
                return Ok(None);
            };
            match transient_value(x, id)? {
                TransientValue::Parent(None) => return Ok(Some(window)),
                TransientValue::Parent(Some(parent)) => id = parent,
                TransientValue::Malformed => return Ok(None),
            }
        }
        Ok(None)
    }

    fn index(&self, index: u32) -> Option<u32> {
        self.live
            .iter()
            .find_map(|(&id, (i, _))| (*i == index).then_some(id))
    }
}

impl WatchedWindows {
    fn affects_active(&self, id: u32, main: u32) -> bool {
        self.program
            .as_ref()
            .is_none_or(|p| id == main || p.active.contains(&id))
    }

    fn enroll(&mut self, x: &X, id: u32) -> Result<()> {
        if let std::collections::hash_map::Entry::Vacant(slot) = self.observed.entry(id) {
            let g = x
                .get_geometry(id)?
                .reply()
                .map_err(|e| x11::target_error(id, e))?;
            slot.insert(WindowState {
                geometry: (g.x, g.y, g.width, g.height, g.border_width),
                transient_for: transient_value(x, id)?,
            });
        }
        Ok(())
    }

    fn retain_active(&mut self, main: u32) {
        if self.program.is_some() {
            return;
        }
        self.observed
            .retain(|&id, _| id == main || self.transient.is_some_and(|(active, _)| id == active));
    }

    /// Root events invalidate a mapped generation before a reused XID can be enrolled.
    fn program_event(&mut self, event: &Event, root: u32, main: u32) -> bool {
        let Some(program) = &mut self.program else {
            return false;
        };
        let (id, destroyed) = match event {
            Event::DestroyNotify(e) if e.event == root => (e.window, true),
            Event::UnmapNotify(e) if e.event == root => (e.window, false),
            Event::ReparentNotify(e) if e.event == root => (e.window, false),
            _ => return false,
        };
        if destroyed {
            program.excluded.remove(&id);
        }
        program.live.remove(&id).is_some() && (id == main || program.active.contains(&id))
    }

    /// Called within the X server grab after draining topology events.
    fn sync_program(&mut self, x: &X, owners: &Owners) -> Result<()> {
        let program = self.program.as_mut().unwrap();
        let children = x.query_tree(x11::root(x))?.reply()?.children;
        let mut present = HashSet::new();
        let mut added = Vec::new();
        for id in children {
            if program.excluded.contains(&id) {
                continue;
            }
            let w = match owned_drawable(x, id, owners) {
                Ok(w) => w,
                Err(e)
                    if matches!(
                        e.code.as_str(),
                        "foreign_transient"
                            | "stale_target"
                            | "target_mismatch"
                            | "window_not_viewable"
                    ) =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            };
            present.insert(id);
            if program
                .live
                .get(&id)
                .is_some_and(|(_, known)| same_target(&w, known).is_ok())
            {
                continue;
            }
            let index = program.next;
            program.next = index
                .checked_add(1)
                .ok_or_else(|| Fault::refuse("epoch_exhausted"))?;
            watch(x, id)?;
            program.live.insert(id, (index, w));
            added.push(id);
        }
        program.live.retain(|id, _| present.contains(id));
        self.observed.retain(|id, _| present.contains(id));
        for id in added {
            self.observed.remove(&id);
            self.enroll(x, id)?;
        }
        Ok(())
    }
}

fn owners(x: &X, member: impl Fn(u32) -> bool) -> Result<Owners> {
    let mut owners = HashMap::new();
    for pid in x11::client_pids(x, 0)?.filter(|&pid| member(pid)) {
        match x11::process_identity(pid) {
            Ok(identity) => {
                owners.insert(pid, identity);
            }
            Err(e) if e.code == "stale_process" => (),
            Err(e) => return Err(e),
        }
    }
    Ok(owners)
}

impl Program {
    fn owned(&self, pid: u32) -> bool {
        environment::member(pid, self.group)
            && self
                .process_root
                .is_none_or(|root| x11::descends_from(pid, root))
    }
    fn focused(&self, x: &X, owned: impl Fn(u32) -> bool) -> Result<()> {
        require(
            x11::owned_focus(x, self.main.xid, owned)? == self.path,
            "stale_focus",
        )
    }
    fn focus_path(&self, x: &X, owned: impl Fn(u32) -> bool) -> Result<x11::FocusPath> {
        match x11::owned_focus(x, self.main.xid, owned) {
            Err(e) if matches!(e.code.as_str(), "focus_mismatch" | "foreign_focus") => Ok(vec![]),
            result => result,
        }
    }
    fn pixels(&self, x: &X, w: &Witness, owned: impl Fn(u32) -> bool) -> Result<()> {
        self.focused(x, &owned)?;
        x11::live(x, w, true)?;
        x11::owned_pixels(x, w.xid, owned)
    }
    fn owners(&self, x: &X, w: &Witness) -> Result<Owners> {
        let owners = owners(x, |pid| self.owned(pid))?;
        require(
            [&self.main, w].into_iter().all(|t| {
                owners
                    .get(&t.pid)
                    .is_some_and(|(birth, exe)| *birth == t.start_time && *exe == t.executable)
            }),
            "stale_process",
        )?;
        Ok(owners)
    }

    fn refresh_focus(
        &mut self,
        x: &X,
        (before, after): (&Witness, &Witness),
        (path, stamp): (x11::FocusPath, (u64, u64)),
        (departures, activated): (u8, bool),
        (geometry, control, published): (&mut u64, &mut u64, bool),
    ) {
        let same_window = before.xid == after.xid && same_target(after, before).is_ok();
        let path_changed = self.path != path && (published || !self.path.is_empty());
        let stamp_changed = self.focus.1 != stamp.1 && !(self.path.is_empty() && path.is_empty());
        let child_moved = same_window
            && path_changed
            && (!stamp_changed || activated)
            && self.same_child_movement(x, after, &path, departures);
        *control += u64::from(
            !same_window || !child_moved && (path_changed || stamp_changed || departures > 0),
        );
        *geometry += u64::from(same_window && (before != after || child_moved && departures == 0));
        self.focus = stamp;
        self.path = path;
    }

    fn same_child_movement(
        &self,
        x: &X,
        w: &Witness,
        path: &x11::FocusPath,
        departures: u8,
    ) -> bool {
        // owned_focus appends the exact receiver only when it is below the top-level.
        let split = |path: &x11::FocusPath| {
            path.last()
                .filter(|entry| entry.0 != self.main.xid)
                .map(|entry| entry.0)
        };
        let (old_child, new_child) = (split(&self.path), split(path));
        let old_chain = &self.path[..self.path.len() - usize::from(old_child.is_some())];
        let new_chain = &path[..path.len() - usize::from(new_child.is_some())];
        old_chain.first().is_some_and(|entry| entry.0 == w.xid)
            && old_chain == new_chain
            && old_child != new_child
            // A normal Inferior departure from the drawable is proved by a single
            // observed top-level-to-child transition. Other histories are ambiguous.
            && (departures == 0 || departures == 1 && old_child.is_none() && new_child.is_some())
            && [old_child, new_child].into_iter().flatten().all(|mut id| {
                for _ in 0..32 {
                    if id == w.xid {
                        return true;
                    }
                    if x11::client_pid(x, id).ok().flatten() != Some(w.pid) {
                        return false;
                    }
                    let Some(tree) = x.query_tree(id).ok().and_then(|q| q.reply().ok()) else {
                        return false;
                    };
                    id = tree.parent;
                }
                false
            })
    }
}
/// A program's active drawable. Focus outside the instance leaves the main window active.
fn active(x: &X, p: &Program) -> Result<(Witness, x11::FocusPath)> {
    let main = &p.main;
    require(p.owned(main.pid), "foreign_transient")?;
    require(x11::start(main.pid)? == main.start_time, "stale_process")?;
    let path = p.focus_path(x, |pid| p.owned(pid))?;
    let &(id, pid, _) = path.first().unwrap_or(&(main.xid, main.pid, None));
    let since = if id == main.xid {
        main.start_time
    } else {
        x11::start(pid)?
    };
    Ok((x11::witness_with(x, id, pid, since, false)?, path))
}
fn same_target(w: &Witness, known: &Witness) -> Result<()> {
    require(
        w.pid == known.pid
            && w.start_time == known.start_time
            && w.class == known.class
            && w.parent == known.parent
            && w.executable == known.executable,
        "target_mismatch",
    )
}
fn joined(before: &Frame, after: &Frame, ack: &Value) -> bool {
    let drawable = |f: &Frame| (f.xid, f.pid, f.start_time, f.width, f.height);
    before.host == after.host
        && before.session == after.session
        && ack["frame_id"].as_str() == Some(&before.frame_id)
        && ack["control_epoch"].as_u64() == Some(after.control_epoch)
        && before.control_epoch.checked_add(1) == Some(after.control_epoch)
        && after.sequence > before.sequence
        && after.geometry_epoch == before.geometry_epoch
        && drawable(before) == drawable(after)
}
struct Binding {
    program: Option<Program>,
    program_edit: Option<ProgramEdit>,
    activation: Option<Activation>,
    view: ProfileView,
    profile: Option<crate::profile::Candidate>,
    retired: bool,
    editor: Option<Editor>,
    visual: Option<Visual>,
    fixture: Option<Fixture>,
    owned_browser: Option<OwnedBrowser>,
    browser: Option<Browser>,
    ax: Option<Checkbox>,
    viewer: Option<crate::vm::Viewer>,
    provider: Option<Agreement>,
    x: X,
    w: Witness,
    owned: Option<Owned>,
    geometry: u64,
    control: u64,
    sequence: u64,
    grant: Option<(String, (u64, u64))>,
    clipboard: Option<ProgramClipboard>,
    holder: Holder,
    human_return: Option<(u64, u64)>,
    view_sequence: u64,
    view_credit: Option<String>,
    view_bytes: usize,
    view_peak: usize,
    view_releases: u64,
    credits: HashSet<String>,
    uncertain: bool,
    dead: WatchedWindows,
}

struct ProgramClipboard {
    text: String,
    drawable: u32,
    geometry: u64,
    generation: u64,
}

struct ProgramEditHistory {
    receiver: raster_ax::Receiver,
    before: String,
    after: String,
}

impl ProgramEditHistory {
    fn from_edit(
        receiver: raster_ax::Receiver,
        before: &Editable,
        after: &Editable,
    ) -> Option<Self> {
        let before = before.view("");
        let after = after.view("");
        let (before, after) = (before["text"].as_str()?, after["text"].as_str()?);
        (before != after).then(|| Self {
            receiver,
            before: before.to_owned(),
            after: after.to_owned(),
        })
    }
}

struct ProgramPublication {
    frame: String,
    drawable: Witness,
    ax: ProgramAx,
}

enum ProgramAx {
    Pending(Fault),
    Joined(Box<ProgramSample>),
    Unavailable(Fault),
}

impl ProgramAx {
    fn failed(error: Fault) -> Self {
        match error.code.as_str() {
            APP_UNREGISTERED
            | WINDOW_MISMATCH
            | EDITABLE_MISSING
            | EDITABLE_UNAVAILABLE
            | "ax_deadline"
            | "ax_receiver_changed"
            | "ax_editable_changed" => Self::Pending(error),
            _ => Self::Unavailable(error),
        }
    }

    fn sample(&self) -> Result<&ProgramSample> {
        match self {
            Self::Joined(sample) => Ok(sample),
            Self::Pending(error) | Self::Unavailable(error) => Err(error.clone()),
        }
    }

    fn project(&self, reply: &mut Value) {
        let readiness = match self {
            Self::Pending(error) => {
                reply["reason"] = json!(error.code);
                reply["next_action"] = json!("observe");
                "pending"
            }
            Self::Unavailable(error) => {
                reply["reason"] = json!(error.code);
                "unavailable"
            }
            Self::Joined(sample)
                if sample.receiver.tree_complete()
                    && (!sample.receiver.spreadsheet() || sample.snapshot.editable.is_ok()) =>
            {
                "ready"
            }
            Self::Joined(_) => "unavailable",
        };
        reply["ax_readiness"] = json!(readiness);
    }
}

impl ProgramPublication {
    fn snapshot(&self) -> Result<&ProgramSnapshot> {
        Ok(&self.ax.sample()?.snapshot)
    }

    fn unregistered_non_editor(&self, main: u32) -> bool {
        !ProgramEdit::expects_editor(&self.drawable, main)
            && matches!(&self.ax, ProgramAx::Pending(error) if error.code == APP_UNREGISTERED)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ProgramTarget<'a> {
    Editable(&'a Editable),
    Click(&'a ClickTarget),
}

struct ProgramEdit {
    reader: Result<ProgramReader>,
    startup_read: bool,
    raster_access: Option<raster_ax::Access>,
    publication: Option<ProgramPublication>,
    history: Option<ProgramEditHistory>,
}

impl ProgramEdit {
    fn opening(&self) -> ProgramAx {
        match &self.reader {
            Ok(_) => ProgramAx::Pending(Fault::refuse("ax_registration_pending")),
            Err(error) => ProgramAx::Unavailable(error.clone()),
        }
    }

    fn raster_target<'a>(
        snapshot: &'a ProgramSnapshot,
        gesture: &Gesture,
    ) -> Result<Option<ProgramTarget<'a>>> {
        let hits = |bounds: &Value, focused: bool| match *gesture {
            Gesture::Click(x, y) | Gesture::Pointer(PointerAction::DoubleClick((x, y))) => {
                RasterTargetView::covers(bounds, x, y)
            }
            Gesture::Pointer(_) => false,
            _ => focused,
        };
        let views = snapshot.click_views();
        let controls = snapshot
            .targets
            .iter()
            .enumerate()
            .filter_map(|(index, target)| {
                let row = &views[index];
                hits(&row[2], row[3] == true).then_some(ProgramTarget::Click(target))
            });
        let editable = snapshot
            .editable
            .as_ref()
            .ok()
            .filter(|edit| {
                let view = edit.view("");
                let bounds = &view["bounds"];
                match *gesture {
                    Gesture::Pointer(PointerAction::Drag((x, y), (a, b))) => {
                        RasterTargetView::covers(bounds, x, y)
                            && RasterTargetView::covers(bounds, a, b)
                    }
                    _ => hits(bounds, edit.focused),
                }
            })
            .map(ProgramTarget::Editable);
        let mut receivers = controls.chain(editable);
        let receiver = receivers.next();
        require(receivers.next().is_none(), "ax_ambiguous_target")?;
        Ok(receiver)
    }

    fn probe(
        &mut self,
        w: &Witness,
        title: Option<&str>,
        main: u32,
        multiple: bool,
        mode: ProgramRead<'_>,
    ) -> Result<ProgramSample> {
        let modal = w.xid != main;
        let reader = self.reader.as_mut().map_err(|error| error.clone())?;
        let title = title.ok_or_else(|| Fault::refuse(WINDOW_MISMATCH))?;
        let startup = !modal && matches!(mode, ProgramRead::Observe { .. }) && self.startup_read;
        let mut end = if startup {
            child_deadline(5.0, PROGRAM_STARTUP_BUDGET)
        } else {
            child_deadline(1.5, PROGRAM_READ_BUDGET)
        };
        if let Some(parent) = DEADLINE.get() {
            // Leave room to capture pixels, publish a pending result or refuse input.
            let parent_end = parent.end();
            let reserved = parent_end
                .checked_sub(PROGRAM_POST_PROBE_RESERVE)
                .unwrap_or_else(|| parent_end.min(Instant::now()));
            end = end.min(reserved);
        }
        let budget = end.saturating_duration_since(Instant::now());
        require(!budget.is_zero(), "ax_deadline")?;
        if startup {
            self.startup_read = false;
        }
        let mut sample = timed("atspi", || reader.probe(w, title, modal, mode, budget))?;
        // A successful window join can still lack a single-document editable witness.
        if multiple
            && !modal
            && sample
                .snapshot
                .editable
                .as_ref()
                .is_err_and(|reason| reason == "ax_ambiguous_window")
        {
            sample.snapshot.editable = Err("ax_multiple_program_windows".into());
        }
        Ok(sample)
    }

    fn expects_editor(w: &Witness, main: u32) -> bool {
        w.xid == main && w.executable.file_name().is_some_and(|name| name == "gedit")
    }

    fn join(
        before: ProgramSample,
        mut after: ProgramSample,
        expects_editor: bool,
    ) -> Result<ProgramSample> {
        require(before.receiver == after.receiver, "ax_receiver_changed")?;
        require(
            before.snapshot.editable == after.snapshot.editable,
            "ax_editable_changed",
        )?;
        if let Err(reason) = &after.snapshot.editable
            && expects_editor
            && matches!(reason.as_str(), EDITABLE_MISSING | EDITABLE_UNAVAILABLE)
        {
            return Err(Fault::refuse(reason));
        }
        if before.snapshot.targets != after.snapshot.targets {
            after.snapshot.targets.clear();
        }
        Ok(after)
    }

    fn published(&self, frame: &str) -> Option<&EditSnapshot> {
        let view = self
            .publication
            .as_ref()
            .filter(|view| view.frame == frame)?;
        Some(&view.snapshot().ok()?.editable)
    }

    fn click(&self, frame: &str, w: &Witness, id: &str) -> Option<&ClickTarget> {
        let view = self.publication.as_ref()?;
        if view.frame != frame || &view.drawable != w {
            return None;
        }
        let (issued, index) = id.strip_prefix("click-")?.rsplit_once('-')?;
        let target = index.parse::<usize>().ok()?;
        if issued != frame || index != target.to_string() {
            return None;
        }
        view.snapshot().ok()?.targets.get(target)
    }

    fn view(&self, frame: &str) -> Option<Value> {
        let view = self
            .publication
            .as_ref()
            .filter(|view| view.frame == frame)?;
        let mut reply = json!({"status":"unavailable","frame_id":frame});
        if let Ok(snapshot) = view.snapshot() {
            match &snapshot.editable {
                Ok(edit) => reply = edit.view(frame),
                Err(reason) => reply["reason"] = json!(reason),
            }
            if !snapshot.targets.is_empty() {
                reply["click_targets"] = snapshot.click_views();
            }
        }
        if let ProgramAx::Joined(sample) = &view.ax {
            if sample.receiver.spreadsheet() {
                reply["ax_scope"] = json!("spreadsheet");
            } else if !sample.receiver.tree_complete() {
                reply["ax_scope"] = json!("window");
            }
        }
        view.ax.project(&mut reply);
        Some(reply)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FocusCut {
    Source,
    Unmapped,
    Reverting,
    Root,
    Leaving,
    Entering,
    Destination,
}

struct DeliveryOutcome {
    dispatch_end: Instant,
    dispatch_end_mono_ns: u64,
    proved: bool,
}

struct Activation {
    direction: FocusProgram,
    main: Witness,
    source: Witness,
    root: u32,
    stamp: (u64, u64),
    revert: InputFocus,
    cut: FocusCut,
    root_watch: Option<Watch>,
    dialog_watch: Option<Watch>,
    delivery: Option<DeliveryOutcome>,
    dialog_owner: Option<(u32, u64, PathBuf)>,
    dialog_destroyed: bool,
    created: HashSet<u32>,
    mapped: HashSet<u32>,
    input_only: HashSet<u32>,
    destination: Option<Witness>,
    restack: bool,
    pointer_in: bool,
    pointer_out: bool,
    probing: bool,
    invalid: bool,
}

impl Activation {
    fn new(
        x: &X,
        p: &Program,
        source: &Witness,
        direction: FocusProgram,
        owners: &Owners,
    ) -> Result<Self> {
        let root = x11::root(x);
        let focus = x.get_input_focus()?.reply()?;
        let opening = direction == FocusProgram::Dialog;
        require(focus.focus == source.xid, "stale_focus")?;
        let main = x11::drawable(
            x,
            p.main.xid,
            (p.main.pid, p.main.start_time, p.main.executable.clone()),
            !p.main.class.is_empty(),
            true,
        )?;
        same_target(&main, &p.main)?;
        let dialog = x11::direct_modal(x, p.main.xid, |pid| owners.contains_key(&pid))?;
        require(
            if opening {
                source.xid == p.main.xid && dialog.is_none()
            } else {
                dialog == Some(source.xid)
                    && source.parent == root
                    && focus.revert_to == InputFocus::PARENT
            },
            "unjoined_effect",
        )?;
        Ok(Self {
            direction,
            main,
            source: source.clone(),
            root,
            stamp: p.focus,
            revert: focus.revert_to,
            cut: FocusCut::Source,
            root_watch: None,
            dialog_watch: None,
            delivery: None,
            dialog_owner: None,
            dialog_destroyed: false,
            created: HashSet::new(),
            mapped: HashSet::new(),
            input_only: HashSet::new(),
            destination: None,
            restack: false,
            pointer_in: false,
            pointer_out: false,
            probing: false,
            invalid: false,
        })
    }

    fn arm(&mut self, x: &X) -> Result<()> {
        add_watch(
            x,
            self.root,
            EventMask::SUBSTRUCTURE_NOTIFY | EventMask::FOCUS_CHANGE,
            &mut self.root_watch,
        )?;
        if !self.opening() {
            add_watch(x, self.source.xid, window_events(), &mut self.dialog_watch)?;
        }
        Ok(())
    }

    fn opening(&self) -> bool {
        self.direction == FocusProgram::Dialog
    }

    fn dialog(&self) -> Option<u32> {
        if self.opening() {
            self.dialog_watch.map(|(id, _)| id)
        } else {
            Some(self.source.xid)
        }
    }

    fn source_focus(&self) -> u32 {
        if self.opening() {
            self.main.xid
        } else {
            self.root
        }
    }

    fn focus_event(&mut self, enter: bool, id: u32, mode: NotifyMode, detail: NotifyDetail) {
        use FocusCut::*;
        if mode != NotifyMode::NORMAL {
            self.invalid = true;
            return;
        }
        let main = self.main.xid;
        let next = match (self.cut, enter, detail) {
            (Unmapped, false, NotifyDetail::ANCESTOR) if self.dialog() == Some(id) => Reverting,
            (Reverting, true, NotifyDetail::INFERIOR) if id == self.root => Root,
            (Leaving, false, NotifyDetail::NONLINEAR) if self.opening() && id == main => Entering,
            (Leaving, false, NotifyDetail::INFERIOR) if !self.opening() && id == self.root => {
                Entering
            }
            (Entering, true, NotifyDetail::NONLINEAR)
                if self.opening() && self.dialog() == Some(id) =>
            {
                Destination
            }
            (Entering, true, NotifyDetail::ANCESTOR) if !self.opening() && id == main => {
                Destination
            }
            (Root, true, NotifyDetail::POINTER)
                if !self.opening() && id == main && !self.pointer_in =>
            {
                self.pointer_in = true;
                Root
            }
            (Leaving, false, NotifyDetail::POINTER)
                if !self.opening() && id == main && !self.pointer_out =>
            {
                self.pointer_out = true;
                Leaving
            }
            _ => {
                self.invalid = true;
                return;
            }
        };
        self.cut = next;
    }

    fn observe(&mut self, event: &Event) {
        let dialog = self.dialog();
        let main = self.main.xid;
        let protected = |id| id == main || dialog == Some(id);
        match event {
            Event::FocusIn(e) => self.focus_event(true, e.event, e.mode, e.detail),
            Event::FocusOut(e) => self.focus_event(false, e.event, e.mode, e.detail),
            Event::CreateNotify(e) if e.parent == self.root => {
                self.invalid |= protected(e.window) || self.mapped.contains(&e.window);
                if self.opening() && !e.override_redirect {
                    self.invalid |= !self.created.insert(e.window);
                }
            }
            Event::MapNotify(e) if e.event == self.root => {
                if e.override_redirect {
                    self.created.remove(&e.window);
                }
                self.invalid |= !self.mapped.insert(e.window)
                    || e.window == main
                    || dialog == Some(e.window)
                        && (e.override_redirect || !self.opening() || self.cut != FocusCut::Source);
            }
            Event::UnmapNotify(e) if e.event == self.root => {
                self.created.remove(&e.window);
                self.mapped.remove(&e.window);
                let input_only = self.input_only.remove(&e.window);
                if dialog == Some(e.window)
                    && !self.opening()
                    && self.cut == FocusCut::Source
                    && !e.from_configure
                {
                    self.cut = FocusCut::Unmapped;
                } else {
                    self.invalid |= protected(e.window) || !input_only;
                }
            }
            Event::DestroyNotify(e) if e.event == self.root || e.event == e.window => {
                if dialog == Some(e.window) {
                    self.dialog_destroyed = true;
                    self.invalid |= self.opening()
                        || matches!(
                            self.cut,
                            FocusCut::Source | FocusCut::Unmapped | FocusCut::Reverting
                        );
                } else {
                    self.created.remove(&e.window);
                    self.input_only.remove(&e.window);
                    self.invalid |= e.window == main || self.mapped.remove(&e.window);
                }
            }
            Event::ReparentNotify(e) if e.event == self.root || e.event == e.window => {
                self.created.remove(&e.window);
                self.input_only.remove(&e.window);
                self.invalid |= protected(e.window) || self.mapped.remove(&e.window);
            }
            Event::PropertyNotify(e)
                if protected(e.window) && e.atom == u32::from(AtomEnum::WM_TRANSIENT_FOR) =>
            {
                self.invalid = true;
            }
            Event::CirculateNotify(e) if protected(e.window) => self.invalid = true,
            Event::ConfigureNotify(e) if e.event == e.window && protected(e.window) => {
                if self.opening() && dialog == Some(e.window) && !self.mapped.contains(&e.window) {
                    // The client may finish laying out its unmapped window before the map cut.
                    return;
                }
                let expected = self.restack
                    && self.destination.as_ref().is_some_and(|w| {
                        w.xid == e.window
                            && w.width == e.width
                            && w.height == e.height
                            && i32::from(w.x) == i32::from(e.x) + i32::from(e.border_width)
                            && i32::from(w.y) == i32::from(e.y) + i32::from(e.border_width)
                    });
                self.restack = false;
                self.invalid |= !expected;
            }
            _ => (),
        }
    }

    fn valid(&self) -> Result<()> {
        require(!self.invalid, "unjoined_effect")
    }

    fn check_competitors(&mut self, x: &X, expected: Option<u32>) -> Result<()> {
        for &id in &self.mapped {
            if Some(id) != expected {
                let a = x
                    .get_window_attributes(id)?
                    .reply()
                    .map_err(|e| x11::target_error(id, e))?;
                // Window class cannot change during a generation. A vanished mapping
                // or a mutable transient hint cannot prove this exclusion.
                require(a.class == WindowClass::INPUT_ONLY, "unjoined_effect")?;
                self.input_only.insert(id);
            }
        }
        self.mapped.retain(|&id| Some(id) == expected);
        Ok(())
    }

    fn ready(
        &mut self,
        x: &X,
        owners: &Owners,
        windows: &mut WatchedWindows,
    ) -> Result<Option<Witness>> {
        self.valid()?;
        x11::live(x, &self.main, true)?;
        let focus = x.get_input_focus()?.reply()?;
        let owned = |pid| owners.contains_key(&pid);
        let modal = x11::direct_modal(x, self.main.xid, owned)?;
        self.check_competitors(x, if self.opening() { modal } else { None })?;
        if !self.opening() {
            if self.cut == FocusCut::Source {
                require(
                    focus.focus == self.source.xid
                        && focus.revert_to == self.revert
                        && modal == Some(self.source.xid)
                        && owners.get(&self.source.pid).is_some_and(|(birth, exe)| {
                            *birth == self.source.start_time && *exe == self.source.executable
                        }),
                    "unjoined_effect",
                )?;
                x11::live(x, &self.source, true)?;
                return Ok(None);
            }
            require(
                self.cut == FocusCut::Root
                    && focus.focus == self.root
                    && focus.revert_to == InputFocus::NONE
                    && modal.is_none(),
                "unjoined_effect",
            )?;
            let id = self.source.xid;
            let a = x11::sibling_reply(id, x.get_window_attributes(id)?.reply())?;
            require(
                if self.dialog_destroyed {
                    a.is_none()
                } else {
                    a.is_some_and(|a| a.map_state == MapState::UNMAPPED)
                        && x11::transient(x, id)? == Some(self.main.xid)
                },
                "unjoined_effect",
            )?;
            return Ok(Some(self.main.clone()));
        }

        require(
            focus.focus == self.main.xid && focus.revert_to == self.revert,
            "unjoined_effect",
        )?;
        if self.dialog_watch.is_none() {
            let mut candidate = modal;
            for &id in &self.created {
                if self.mapped.contains(&id) {
                    continue;
                }
                let Some(a) = x11::sibling_reply(id, x.get_window_attributes(id)?.reply())? else {
                    continue;
                };
                if a.class == WindowClass::INPUT_OUTPUT
                    && !a.override_redirect
                    && x11::client_pid(x, id)?.is_some_and(owned)
                    && x11::transient(x, id)? == Some(self.main.xid)
                {
                    require(candidate.replace(id).is_none(), "unjoined_effect")?;
                }
            }
            if let Some(id) = candidate {
                require(
                    self.created.contains(&id) && x11::top(x, id)? == id,
                    "unjoined_effect",
                )?;
                let pid =
                    x11::client_pid(x, id)?.ok_or_else(|| Fault::refuse("foreign_transient"))?;
                let (birth, executable) = owners
                    .get(&pid)
                    .ok_or_else(|| Fault::refuse("foreign_transient"))?;
                self.dialog_owner = Some((pid, *birth, executable.clone()));
                windows.enroll(x, id)?;
                add_watch(x, id, window_events(), &mut self.dialog_watch)?;
            }
        }
        let Some((id, _)) = self.dialog_watch else {
            return Ok(None);
        };
        let (pid, birth, exe) = self.dialog_owner.as_ref().unwrap();
        require(
            owners
                .get(pid)
                .is_some_and(|(since, path)| since == birth && path == exe),
            "stale_process",
        )?;
        require(
            x11::client_pid(x, id)? == Some(*pid) && x11::transient(x, id)? == Some(self.main.xid),
            "unjoined_effect",
        )?;
        if modal.is_none() {
            require(
                self.created.contains(&id) && !self.mapped.contains(&id),
                "unjoined_effect",
            )?;
            return Ok(None);
        }
        require(
            modal == Some(id) && self.mapped.contains(&id),
            "unjoined_effect",
        )?;
        Ok(Some(x11::drawable(
            x,
            id,
            (*pid, *birth, exe.clone()),
            false,
            true,
        )?))
    }

    fn receipt(&self, after: &Frame) -> Value {
        let endpoint =
            |w: &Witness| json!({"xid":w.xid,"rect":[w.x,w.y,w.width,w.height],"parent":w.parent});
        let target = self.destination.as_ref().unwrap();
        json!({
            "operation":"FocusProgram","trigger":if self.opening() {"map"} else {"unmap"},
            "root":self.root,"main":self.main.xid,"from_focus":self.source_focus(),"to_focus":target.xid,
            "before":endpoint(&self.source),"after":endpoint(target),"revision_before":self.stamp.0,
            "revision_after":self.stamp.0 + 1,"control_epoch":after.control_epoch
        })
    }
}

/// Drain watched events. Structure changes of `main` keep their meaning; those of another
/// watched window (a program transient) only advance control.
fn drain(
    x: &X,
    main: u32,
    geometry: &mut u64,
    control: &mut u64,
    windows: &mut WatchedWindows,
) -> Result<()> {
    drain_events(x, main, (geometry, control, windows), None)
}

fn drain_events(
    x: &X,
    main: u32,
    epochs: (&mut u64, &mut u64, &mut WatchedWindows),
    mut activation: Option<&mut Activation>,
) -> Result<()> {
    drain_observing(x, main, epochs, |event| {
        if let Some(a) = activation.as_deref_mut() {
            // The input availability probes run under our server grab, between drains.
            if a.probing
                && match event {
                    Event::FocusIn(e) | Event::FocusOut(e) => {
                        matches!(e.mode, NotifyMode::GRAB | NotifyMode::UNGRAB)
                            && matches!(e.detail, NotifyDetail::NONLINEAR | NotifyDetail::POINTER)
                    }
                    _ => false,
                }
            {
                return false;
            }
            a.observe(event);
        }
        true
    })
}

fn drain_observing(
    x: &X,
    main: u32,
    (geometry, control, windows): (&mut u64, &mut u64, &mut WatchedWindows),
    mut observe: impl FnMut(&Event) -> bool,
) -> Result<()> {
    if windows.program.is_none() && !windows.main_lost {
        windows.enroll(x, main)?;
    }
    while let Some(event) = x.poll_for_event()? {
        if event.raw_response_type() & 0x80 != 0 || !observe(&event) {
            continue;
        }
        *control += u64::from(windows.program_event(&event, x11::root(x), main));
        let window = match event {
            Event::DestroyNotify(e) if e.event == e.window => {
                if windows.observed.remove(&e.window).is_some() {
                    windows.main_lost |= windows.program.is_none() && e.window == main;
                    *control +=
                        u64::from(e.window != main && windows.affects_active(e.window, main));
                    if windows.transient.is_some_and(|(id, _)| id == e.window) {
                        windows.transient = None;
                    }
                }
                continue;
            }
            Event::ReparentNotify(e) if e.event == e.window => e.window,
            Event::UnmapNotify(e) if e.event == e.window => e.window,
            Event::ConfigureNotify(e) if e.event == e.window => {
                let active = windows.affects_active(e.window, main);
                if let Some(state) = windows.observed.get_mut(&e.window) {
                    let next = (e.x, e.y, e.width, e.height, e.border_width);
                    *geometry += u64::from(active && next != state.geometry);
                    state.geometry = next;
                }
                continue;
            }
            Event::PropertyNotify(e) if e.atom == u32::from(AtomEnum::WM_TRANSIENT_FOR) => {
                let active = windows.affects_active(e.window, main);
                if let Some(state) = windows.observed.get_mut(&e.window) {
                    // PropertyNotify carries the deletion, but a write requires reading the value.
                    let next = if e.state == Property::DELETE {
                        Ok(TransientValue::Parent(None))
                    } else {
                        transient_value(x, e.window)
                    };
                    match next {
                        Ok(next) => {
                            *control += u64::from(active && next != state.transient_for);
                            state.transient_for = next;
                        }
                        Err(e) if e.code == "stale_target" => (), // The destroy event accounts for loss.
                        Err(e) => return Err(e),
                    }
                }
                continue;
            }
            Event::FocusOut(e)
                if windows.observed.contains_key(&e.event)
                    && windows.affects_active(e.event, main)
                    && matches!(
                        e.mode,
                        NotifyMode::NORMAL
                            | NotifyMode::WHILE_GRABBED
                            | NotifyMode::GRAB
                            | NotifyMode::UNGRAB
                    )
                    && matches!(
                        e.detail,
                        NotifyDetail::ANCESTOR
                            | NotifyDetail::NONLINEAR
                            | NotifyDetail::INFERIOR
                            | NotifyDetail::NONLINEAR_VIRTUAL
                            | NotifyDetail::VIRTUAL
                    ) =>
            {
                if e.mode == NotifyMode::NORMAL
                    && e.detail == NotifyDetail::INFERIOR
                    && let Some((id, departures)) = &mut windows.child_focus
                    && *id == e.event
                {
                    // Stale grants immediately. Refresh will determine whether the
                    // receiver stayed inside the same client-owned drawable.
                    *geometry += 1;
                    *departures = departures.saturating_add(1);
                    continue;
                }
                // Count direct departures and focus leaving a watched window's descendants.
                *control += 1;
                continue;
            }
            _ => continue,
        };
        if windows.observed.contains_key(&window) {
            windows.main_lost |= windows.program.is_none() && window == main;
            *control += u64::from(window != main && windows.affects_active(window, main));
        }
    }
    require(!windows.main_lost, "stale_target")
}
fn same_publication(before: (u64, u64), after: (u64, u64)) -> Result<()> {
    require(before == after, "late_frame")
}
fn release(credits: &mut HashSet<String>, frame: &str) -> Result<()> {
    require(credits.remove(frame), "already_released")
}
fn set_watch(x: &X, xid: u32, mask: EventMask) -> Result<()> {
    let attributes = ChangeWindowAttributesAux::new().event_mask(mask);
    x.change_window_attributes(xid, &attributes)?
        .check()
        .map_err(|e| x11::target_error(xid, e))
}
fn event_mask(x: &X, xid: u32) -> Result<EventMask> {
    Ok(x.get_window_attributes(xid)?
        .reply()
        .map_err(|e| x11::target_error(xid, e))?
        .your_event_mask)
}
fn restore_watch(x: &X, (xid, mask): Watch) -> Result<()> {
    set_watch(x, xid, mask)?;
    require(event_mask(x, xid)? == mask, "watch_restore_failed")
}
fn window_events() -> EventMask {
    EventMask::STRUCTURE_NOTIFY | EventMask::FOCUS_CHANGE | EventMask::PROPERTY_CHANGE
}

fn add_watch(x: &X, xid: u32, watched: EventMask, saved: &mut Option<Watch>) -> Result<()> {
    let prior = event_mask(x, xid)?;
    *saved = Some((xid, prior));
    set_watch(x, xid, prior | watched)
}
fn watch(x: &X, xid: u32) -> Result<EventMask> {
    let mut saved = None;
    add_watch(x, xid, window_events(), &mut saved)?;
    Ok(saved.unwrap().1)
}
struct WatchRollback<'a> {
    x: &'a X,
    outgoing: Option<Watch>,
    incoming: Option<Watch>,
}
impl Drop for WatchRollback<'_> {
    fn drop(&mut self) {
        let incoming = self
            .incoming
            .map(|mask| restore_watch(self.x, mask))
            .transpose();
        let outgoing = self
            .outgoing
            .map(|mask| restore_watch(self.x, mask))
            .transpose();
        if incoming.and(outgoing).is_err() {
            x11::disconnect(self.x);
        }
    }
}

fn switch_watch<T>(
    x: &X,
    previous: Option<Watch>,
    next: Option<u32>,
    transfer: impl FnOnce() -> Result<T>,
) -> Result<(Option<Watch>, T)> {
    if previous.map(|(id, _)| id) == next {
        return Ok((previous, transfer()?));
    }
    let outgoing = previous
        .map(|(id, _)| event_mask(x, id).map(|mask| (id, mask)))
        .transpose()
        .inspect_err(|_| x11::disconnect(x))?;
    let mut rollback = WatchRollback {
        x,
        outgoing,
        incoming: None,
    };
    if let Some(id) = next {
        add_watch(x, id, window_events(), &mut rollback.incoming)?;
    }
    #[cfg(test)]
    if rollback.incoming.is_some() && tests::LOSE_WATCH_CONNECTION.replace(false) {
        x11::disconnect(x);
    }
    let result = transfer()?;
    if let Some(previous) = previous {
        restore_watch(x, previous)?;
    }
    if x11::disconnected(x) {
        return Err(Fault::refuse("watch_restore_failed"));
    }
    rollback.outgoing = None;
    Ok((rollback.incoming.take(), result))
}
fn owned_drawable(x: &X, id: u32, owners: &Owners) -> Result<Witness> {
    let pid = x11::client_pid(x, id)?.ok_or_else(|| Fault::refuse("foreign_transient"))?;
    let (birth, executable) = owners
        .get(&pid)
        .ok_or_else(|| Fault::refuse("foreign_transient"))?;
    x11::drawable(x, id, (pid, *birth, executable.clone()), false, true)
}

fn checked_focus_program(
    x: &X,
    w: &Witness,
    d: &mut environment::DisplayCustody,
    members: &Owners,
) -> Result<(u16, u16)> {
    x11::overlapped(x, w, |id| {
        Ok(x11::client_pid(x, id)?.is_some_and(|pid| members.contains_key(&pid)))
    })?;
    authority_live()?;
    d.activate()?;
    let above = ConfigureWindowAux::new().stack_mode(StackMode::ABOVE);
    let raise = x.configure_window(w.xid, &above)?;
    let raise_sequence = raise.sequence_number() as u16;
    raise.check().map_err(|e| x11::target_error(w.xid, e))?;
    #[cfg(test)]
    require(!tests::FAIL_PROGRAM_RAISE.replace(false), "stale_focus")?;
    authority_live()?;
    let set = x.set_input_focus(InputFocus::PARENT, w.xid, x11rb::CURRENT_TIME)?;
    let set_sequence = set.sequence_number() as u16;
    set.check().map_err(|e| x11::target_error(w.xid, e))?;
    x11::live(x, w, true)?;
    x11::unobscured(x, w)?;
    let focus = x.get_input_focus()?.reply()?;
    require(
        focus.focus == w.xid && focus.revert_to == InputFocus::PARENT,
        "stale_focus",
    )?;
    Ok((raise_sequence, set_sequence))
}
impl Binding {
    fn holder_name(&self) -> &'static str {
        if self.uncertain {
            "fenced"
        } else {
            self.holder.name()
        }
    }

    fn new(x: X, w: Witness, owned: Option<Owned>) -> Self {
        Self {
            program: None,
            program_edit: None,
            activation: None,
            view: ProfileView::default(),
            profile: None,
            retired: false,
            editor: None,
            visual: None,
            fixture: None,
            owned_browser: None,
            browser: None,
            ax: None,
            viewer: None,
            provider: None,
            x,
            w,
            owned,
            geometry: 1,
            control: 1,
            sequence: 0,
            grant: None,
            clipboard: None,
            holder: Holder::default(),
            human_return: None,
            view_sequence: 0,
            view_credit: None,
            view_bytes: 0,
            view_peak: 0,
            view_releases: 0,
            credits: HashSet::new(),
            uncertain: false,
            dead: WatchedWindows::default(),
        }
    }
    fn retire(&mut self) {
        self.retired = true;
        if self.view.owner.is_some() {
            self.view.invalidate();
        }
        if let Some(f) = &mut self.fixture {
            f.port.invalidate();
        }
        self.owned_browser.take();
        self.browser.take();
        self.ax.take();
        self.viewer.take();
        self.revoke();
    }
    fn revoke(&mut self) {
        self.grant = None;
        self.clipboard = None;
        if let Some(editor) = &mut self.program_edit {
            editor.publication = None;
            editor.history = None;
        }
        if let Some(viewer) = &mut self.viewer {
            viewer.revoke();
        }
        if let Some(ax) = &mut self.ax {
            ax.revoke();
        }
        if let Some(browser) = &mut self.browser {
            browser.grant = None;
        }
        if let Some(editor) = &mut self.editor {
            editor.targets = None;
        }
        if let Some(browser) = &mut self.owned_browser {
            browser.port.clear_clipboard();
            if self.uncertain {
                browser.port.clear_owned_world();
            }
            browser.publication = None;
            if let Some(visual) = &mut self.visual {
                visual.publication = None;
            }
        }
    }
    fn main(&self) -> u32 {
        self.program.as_ref().map_or(self.w.xid, |p| p.main.xid)
    }
    /// Release display-wide HUMAN input that this lease holds.
    fn release_input(&self, lease: &str) {
        if let Some(p) = &self.program
            && let Ok(mut d) = p.display.lock()
        {
            d.give(lease);
        }
    }
    fn drain(&mut self) -> Result<()> {
        let epoch = (self.geometry, self.control);
        let result = drain_events(
            &self.x,
            self.main(),
            (&mut self.geometry, &mut self.control, &mut self.dead),
            self.activation.as_mut(),
        );
        if self.program.is_some() && (result.is_err() || epoch != (self.geometry, self.control)) {
            self.revoke();
        }
        result
    }
    fn refresh(&mut self) -> Result<()> {
        let before = self
            .program
            .as_ref()
            .map(|p| (p.focus, self.geometry, self.control));
        let result = self.refresh_target();
        let after = self
            .program
            .as_ref()
            .map(|p| (p.focus, self.geometry, self.control));
        if before.is_some() && x11::disconnected(&self.x) {
            self.retire();
        } else if before.is_some() && (before != after || result.is_err()) {
            self.revoke();
        }
        result
    }
    fn refresh_target(&mut self) -> Result<()> {
        require(!self.retired, "retired_session")?;
        if self.program.is_some() {
            self.dead.child_focus.get_or_insert((self.w.xid, 0));
        }
        self.drain()?;
        if self.dead.program.is_some() {
            return self.refresh_program_windows(None);
        }
        let Some(p) = &mut self.program else {
            let w = x11::witness(&self.x, self.w.xid, self.w.pid, self.w.start_time)?;
            same_target(&w, &self.w)?;
            self.geometry += u64::from(w != self.w);
            self.w = w;
            if let Some(p) = &self.profile {
                p.witness(&self.x, &self.w, self.view.reader.is_some())?;
            }
            if let Some(f) = &self.fixture {
                f.profile.witness(&self.x, &self.w, true)?;
            }
            if let Some(b) = &self.owned_browser {
                b.profile.witness(&self.x, &self.w, true)?;
            }
            return self.drain();
        };
        let display = p.display.clone();
        let stamp = {
            let d = deadline_lock(&display)?;
            (d.revision, d.focus)
        };
        require(stamp.0 != u64::MAX, "epoch_exhausted")?;
        let (w, path) = active(&self.x, p)?;
        let main = p.main.xid;
        if w.xid == main {
            same_target(&w, &p.main)?;
        } else if w.xid == self.w.xid {
            same_target(&w, &self.w)?;
        }
        let owners = p.owners(&self.x, &w)?;
        let d = deadline_lock(&display)?;
        require((d.revision, d.focus) == stamp, "stale_focus")?;
        let x = &self.x;
        let next = (w.xid != main).then_some(w.xid);
        x11::grabbed(x, || {
            let at = x.get_input_focus()?.reply()?.focus;
            drain_events(
                x,
                main,
                (&mut self.geometry, &mut self.control, &mut self.dead),
                self.activation.as_mut(),
            )?;
            x11::live(x, &w, true)?;
            let actual = p.focus_path(x, |pid| owners.contains_key(&pid))?;
            require(
                actual == path && x.get_input_focus()?.reply()?.focus == at,
                "stale_focus",
            )?;
            if self.activation.is_none() {
                (self.dead.transient, ()) = switch_watch(x, self.dead.transient, next, || {
                    if let Some(id) = next {
                        self.dead.enroll(x, id)?;
                    }
                    Ok(())
                })
                .inspect_err(|_| self.dead.retain_active(main))?;
                self.dead.retain_active(main);
            }
            let departures = self
                .dead
                .child_focus
                .replace((w.xid, 0))
                .map_or(0, |(_, n)| n);
            p.refresh_focus(
                x,
                (&self.w, &w),
                (path, stamp),
                (departures, false),
                (&mut self.geometry, &mut self.control, self.sequence != 0),
            );
            self.w = w;
            Ok(())
        })
    }

    fn refresh_program_windows(&mut self, select: Option<(u32, &str)>) -> Result<()> {
        let x = &self.x;
        let p = self.program.as_mut().unwrap();
        let owned = owners(x, |pid| p.owned(pid))?;
        let owns = |pid| owned.contains_key(&pid);
        let display = p.display.clone();
        let mut d = deadline_lock(&display)?;
        let root = x11::root(x);
        x11::grabbed(x, || {
            drain_events(
                x,
                p.main.xid,
                (&mut self.geometry, &mut self.control, &mut self.dead),
                None,
            )?;
            self.dead.sync_program(x, &owned)?;
            let windows = self.dead.program.as_mut().unwrap();
            let focus = x.get_input_focus()?.reply()?.focus;
            let top = if focus > 1 && focus != root {
                Some(x11::top(x, focus)?)
            } else {
                None
            };
            let focused = if let Some(id) = top
                && (focus == id || x11::client_pid(x, focus)?.is_some_and(owns))
            {
                windows.base(x, id)?
            } else {
                None
            };
            let rehome = select.is_none()
                && top.is_none()
                && !windows.live.contains_key(&self.w.xid)
                && matches!(self.holder, Holder::Ai)
                && !self.uncertain;
            let (target, base, with_focus) = if let Some((index, frame)) = select {
                let target = windows
                    .index(index)
                    .ok_or_else(|| Fault::refuse("stale_window"))?;
                let base = windows
                    .base(x, target)?
                    .ok_or_else(|| Fault::refuse("stale_window"))?;
                require(
                    self.grant.as_ref().is_some_and(|(id, epochs)| {
                        id == frame && *epochs == (self.geometry, self.control)
                    }) && (d.revision, d.focus) == p.focus,
                    "stale_frame",
                )?;
                require(top.is_none() || focused.is_some(), "foreign_focus")?;
                require(p.focus_path(x, owns)? == p.path, "stale_focus")?;
                d.idle()?;
                require(
                    x11::owned_modal(x, base.xid, owns)? == target,
                    "modal_blocks_window",
                )?;
                (target, base, true)
            } else if let Some(base) = focused {
                (top.unwrap(), base, true)
            } else {
                let mut roots = windows.live.values().collect::<Vec<_>>();
                roots.sort_unstable_by_key(|(index, w)| (w.xid != p.main.xid, *index));
                let base = roots
                    .into_iter()
                    .find_map(|(_, w)| windows.base(x, w.xid).transpose())
                    .transpose()?
                    .ok_or_else(|| Fault::refuse("stale_target"))?;
                let target = if rehome {
                    x11::owned_modal(x, base.xid, owns)?
                } else {
                    base.xid
                };
                (target, base, rehome)
            };
            let w = owned_drawable(x, target, &owned)?;
            let (_, known) = windows
                .live
                .get(&target)
                .ok_or_else(|| Fault::refuse("stale_window"))?;
            same_target(&w, known)?;
            let base = owned_drawable(x, base.xid, &owned)?;
            same_target(&base, &windows.live[&base.xid].1)?;
            if rehome || select.is_some() {
                d.idle()?;
                x11::owned_pixels(x, target, owns)?;
                x11::overlapped(x, &w, |id| Ok(windows.live.contains_key(&id)))?;
                checked_focus_program(x, &w, &mut d, &owned)?;
            }
            let path = if with_focus {
                let path = x11::owned_focus(x, base.xid, owns)?;
                require(
                    path.first().is_some_and(|entry| entry.0 == target),
                    "stale_focus",
                )?;
                path
            } else {
                vec![]
            };
            let stamp = (d.revision, d.focus);
            windows.active = path.iter().map(|(id, _, _)| *id).collect();
            let departures = self
                .dead
                .child_focus
                .replace((w.xid, 0))
                .map_or(0, |(_, n)| n);
            p.refresh_focus(
                x,
                (&self.w, &w),
                (path, stamp),
                (departures, rehome || select.is_some()),
                (&mut self.geometry, &mut self.control, self.sequence != 0),
            );
            p.main = base;
            self.w = w;
            Ok(())
        })
    }

    fn select_program_window(&mut self, frame: &str, index: u32) -> Result<Output> {
        require(!self.retired, "retired_session")?;
        require(self.dead.program.is_some(), "not_program")?;
        self.holder.ai()?;
        require(!self.uncertain, "delivery_uncertain")?;
        let result = self.refresh_program_windows(Some((index, frame)));
        let drained = self.drain();
        self.revoke();
        result?;
        drained?;
        Ok((
            json!({"index":index,"focus":self.w.xid,"frame_id":frame,"control_epoch":self.control}),
            vec![],
        ))
    }

    fn window_status(&mut self) -> Result<Value> {
        let p = self.program.as_ref().unwrap();
        let x = &self.x;
        let owned = owners(x, |pid| p.owned(pid))?;
        x11::grabbed(x, || {
            drain_events(
                x,
                p.main.xid,
                (&mut self.geometry, &mut self.control, &mut self.dead),
                None,
            )?;
            let windows = self.dead.program.as_ref().unwrap();
            let focused = p.focused(x, |pid| owned.contains_key(&pid)).is_ok();
            let mut rows = Vec::new();
            for (&id, (index, known)) in &windows.live {
                if windows.base(x, id)?.is_none() {
                    continue;
                }
                let Ok(window) = owned_drawable(x, id, &owned) else {
                    continue;
                };
                if same_target(&window, known).is_err() {
                    continue;
                }
                rows.push((*index, json!({
                    "index":index,"title":x11::title(x, id)?.chars().take(80).collect::<String>(),
                    "focused":focused && p.path.first().is_some_and(|entry| entry.0 == id),
                })));
            }
            rows.sort_unstable_by_key(|(index, _)| *index);
            Ok(json!({
                "windows":rows.into_iter().map(|(_, row)| row).collect::<Vec<_>>(),
                "root":{"xid":p.main.xid,"pid":p.main.pid,"start_time":p.main.start_time},
            }))
        })
    }
    fn viewer_guard(&mut self) -> Result<Value> {
        self.refresh()?;
        let viewer = self
            .viewer
            .as_ref()
            .ok_or_else(|| Fault::refuse("viewer_required"))?;
        require(
            viewer.epoch == (self.geometry, self.control),
            "viewer_geometry_changed",
        )?;
        require_child_room(viewer_observe_cap(&viewer.registration))?;
        viewer.observe(&self.x, &self.w)
    }
    fn project(&self) -> Result<Value> {
        self.view.read(
            self.profile
                .as_ref()
                .ok_or_else(|| Fault::refuse("profile_required"))?,
            &self.x,
            &self.w,
        )
    }

    fn browser_publication(&mut self, id: &str) -> Result<()> {
        require(!self.retired, "retired_session")?;
        require(self.owned_browser.is_some(), "owned_browser_required")?;
        self.holder.ai()?;
        require(!self.uncertain, "delivery_uncertain")?;
        self.owned.as_ref().unwrap().check_profile_roots()?;
        self.refresh()?;
        require(
            self.grant.as_ref().is_some_and(|(frame, epoch)| {
                frame == id && *epoch == (self.geometry, self.control)
            }) && self.credits.contains(id),
            "stale_frame",
        )
    }

    fn browser_observe(&mut self, id: &str) -> Result<Value> {
        self.browser_publication(id)?;
        let b = self.owned_browser.as_mut().unwrap();
        let at = b
            .publication
            .as_mut()
            .filter(|at| at.frame == id)
            .ok_or_else(|| Fault::refuse("stale_frame"))?;
        owned_cdp_deadline(&mut b.port)?;
        let surface = (&b.profile, &self.x, &self.w);
        if let Some(dialog) = &at.dialog {
            require(
                b.port.check_owned_dialog(surface, &at.document)?.as_ref() == Some(dialog),
                "stale_browser_target",
            )?;
            let projection = json!({
                "publication":id,"sequence":self.sequence,"document_id":at.document_id,
                "modal":true,"limitations":["js_dialog_open"],
                "targets":[{
                    "id":dialog.target(id),"role":"dialog","name":dialog.kind(),
                    "box":[0,0,self.w.width,self.w.height],"enabled":true,
                    "focused":true,"editable":false,"actions":if b.key { vec!["key"] } else { vec![] }
                }]
            });
            at.dialog_observed = true;
            self.browser_publication(id)?;
            authority_live()?;
            return Ok(projection);
        }
        b.port
            .check_owned_document(&b.profile, &self.x, &self.w, &at.document)?;
        let fields = if at.document.tab_selected {
            b.port
                .owned_fields(&at.document, &self.w, id, self.sequence)?
        } else {
            Vec::new()
        };
        b.port
            .check_owned_document(&b.profile, &self.x, &self.w, &at.document)?;
        require(
            at.fields.as_ref().is_none_or(|old| old == &fields),
            "stale_browser_target",
        )?;
        let targets = fields
            .iter()
            .map(|field| {
                let mut row = field.row.clone();
                let covered = at
                    .popups
                    .iter()
                    .any(|&rect| x11::covers(rect, field.center()));
                row["actions"] = json!(browser_actions(
                    b.click && !covered,
                    b.type_text,
                    b.key,
                    field
                ));
                row
            })
            .collect::<Vec<_>>();
        at.fields = Some(fields);
        let document_id = at.document_id.clone();
        let handoff = at.document.handoff_eligible()
            && at.world_revision == b.port.owned_world_revision()
            && at.popups.is_empty()
            && x11::grabbed(&self.x, || x11::browser_surface(&self.x, &self.w))
                .is_ok_and(|popups| popups.is_empty());
        let mut projection = b.port.tab_projection(&at.document, b.key, b.type_text);
        self.browser_publication(id)?;
        authority_live()?;
        // Join the existing credit without offering another credit on this reply.
        projection["publication"] = json!(id);
        projection["sequence"] = json!(self.sequence);
        projection["document_id"] = json!(document_id);
        projection["targets"] = json!(targets);
        projection["handoff"] = json!(handoff);
        Ok(projection)
    }

    fn browser_input(&mut self, id: &str, input: BrowserInput) -> Result<Output> {
        self.browser_publication(id)?;
        self.owned.as_mut().unwrap().sample_source_access();
        let b = self.owned_browser.as_ref().unwrap();
        let at = b
            .publication
            .as_ref()
            .filter(|at| at.frame == id)
            .ok_or_else(|| Fault::refuse("stale_frame"))?;
        let tab = matches!(
            input,
            BrowserInput::TabKey { .. } | BrowserInput::TabUrl { .. }
        );
        let modal_key = if let Some(dialog) = &at.dialog {
            require(
                at.dialog_observed && dialog.target(id) == input.target(),
                "stale_browser_target",
            )?;
            require(b.key, "unsupported_capability")?;
            Some(match &input {
                BrowserInput::Key { keysym, .. }
                    if keysym.eq_ignore_ascii_case("return")
                        || keysym.eq_ignore_ascii_case("enter") =>
                {
                    true
                }
                BrowserInput::Key { keysym, .. } if keysym.eq_ignore_ascii_case("escape") => false,
                _ => return Err(Fault::refuse("unsupported_capability")),
            })
        } else {
            None
        };
        let field = if tab || modal_key.is_some() {
            None
        } else {
            Some(at.field(input.target())?)
        };
        let room = modal_key.map_or_else(|| browser_input_cap(&input, field), |_| Duration::ZERO);
        require_child_room(room)?;
        let epoch = (self.geometry, self.control);
        let next = self
            .control
            .checked_add(1)
            .ok_or_else(|| Fault::refuse("epoch_exhausted"))?;
        self.grant.take();
        let mut attempted = false;
        let result = timed("cdp", || {
            let b = self.owned_browser.as_mut().unwrap();
            let at = b
                .publication
                .take()
                .filter(|at| at.frame == id)
                .ok_or_else(|| Fault::refuse("stale_frame"))?;
            owned_cdp_deadline(&mut b.port)?;
            let surface = (&b.profile, &self.x, &self.w);
            let (mut effect, successor) = if let Some(accept) = modal_key {
                let effect = b.port.owned_dialog_input(
                    surface,
                    &at.document,
                    at.dialog.as_ref().expect("published dialog"),
                    accept,
                    &mut attempted,
                )?;
                (effect, None)
            } else if tab {
                require(input.target() == at.document_id, "stale_target")?;
                require(
                    match input {
                        BrowserInput::TabKey { .. } => b.key,
                        BrowserInput::TabUrl { .. } => b.type_text,
                        _ => unreachable!(),
                    },
                    "unsupported_capability",
                )?;
                let (effect, successor) =
                    b.port
                        .owned_tab_input(surface, &at.document, &input, &mut attempted)?;
                (effect, Some(successor))
            } else {
                b.port
                    .check_owned_document(surface.0, surface.1, surface.2, &at.document)?;
                require(at.document.tab_selected, "unsupported_capability")?;
                let field = at.field(input.target())?;
                require(
                    input.kind() != "click"
                        || !at
                            .popups
                            .iter()
                            .any(|&rect| x11::covers(rect, field.center())),
                    "stale_browser_target",
                )?;
                require(
                    browser_actions(b.click, b.type_text, b.key, field).contains(&input.kind())
                        || b.key
                            && field.editable()
                            && field.row["focused"] == true
                            && matches!(input.kind(), "key" | "copy" | "paste"),
                    "unsupported_capability",
                )?;
                let current = b
                    .port
                    .owned_fields(&at.document, &self.w, id, self.sequence)?;
                require(current.iter().any(|f| f == field), "stale_browser_target")?;
                if matches!(input, BrowserInput::Click { .. }) {
                    x11::grabbed(&self.x, || {
                        require(
                            !x11::browser_surface(&self.x, &self.w)?
                                .iter()
                                .any(|&rect| x11::covers(rect, field.center())),
                            "stale_browser_target",
                        )
                    })?;
                    b.port.hover_control(&at.document, &self.w, field)?;
                    owned_cdp_deadline(&mut b.port)?;
                    let after = b
                        .port
                        .owned_fields(&at.document, &self.w, id, self.sequence)?;
                    require(after.iter().any(|f| f == field), "stale_browser_target")?;
                }
                match b
                    .port
                    .owned_input(surface, &at.document, field, &input, next, &mut attempted)
                {
                    Err(error) if attempted && error.code == "js_dialog_open" => {
                        (b.port.dialog_opened(&at.document)?, None)
                    }
                    result => result?,
                }
            };
            if let Some(successor) = successor {
                let after_id = b.document_id(&successor)?;
                require(after_id != at.document_id, "rotated_document")?;
                effect["before_document_id"] = json!(at.document_id);
                effect["after_document_id"] = json!(after_id);
            }
            self.refresh()?;
            require((self.geometry, self.control) == epoch, "stale_frame")?;
            authority_live()?;
            self.control = next;
            Ok((
                json!({"frame_id":id,"sequence":self.sequence,"target":input.target(),
                       "control_epoch":next,"effect":effect}),
                vec![],
            ))
        });
        if attempted && result.is_err() {
            self.uncertain = true;
            self.revoke();
            return Err(Fault::refuse("delivery_uncertain"));
        }
        result
    }
    /// Read the fixture entry for the current visual publication; it issues no credit or grant.
    fn fixture_read(&mut self, frame: u64, read: &FixtureRead) -> Result<Value> {
        require_child_room(Duration::from_secs(2))?;
        require(!self.retired, "retired_session")?;
        require(!self.uncertain, "delivery_uncertain")?;
        self.refresh()?;
        let epoch = (self.geometry, self.control);
        let Binding {
            x,
            w,
            visual,
            fixture,
            ..
        } = &mut *self;
        let f = fixture
            .as_mut()
            .ok_or_else(|| Fault::refuse("fixture_required"))?;
        let published = visual
            .as_ref()
            .and_then(|v| v.publication.as_ref())
            .map(|(p, _, _)| (p.sequence, (p.geometry_epoch, p.control_epoch)));
        require(
            published.is_some_and(|(sequence, _)| sequence == frame) && f.document.is_some(),
            "stale_frame",
        )?;
        require(
            published.is_some_and(|(_, at)| at == epoch),
            "geometry_changed",
        )?;
        let (proof, out) = match read {
            FixtureRead::Elements {
                text_of,
                text_container,
            } => f.port.elements(
                &f.profile,
                x,
                w,
                &f.entry,
                frame,
                (text_of.as_deref(), text_container.as_deref()),
            )?,
            FixtureRead::Storage { key } => {
                f.port
                    .storage(&f.profile, x, w, (&f.entry, &f.origin), frame, key)?
            }
        };
        require(f.document == Some(loaded(&proof)), "rotated_document")?;
        self.refresh()?;
        require((self.geometry, self.control) == epoch, "geometry_changed")?;
        Ok(out)
    }
    fn capture(&mut self, session: &str, host: &str) -> Result<Output> {
        self.capture_frame(session, host, true)
    }
    fn capture_frame(
        &mut self,
        session: &str,
        host: &str,
        read_program_ax: bool,
    ) -> Result<Output> {
        require(self.credits.len() < 2, "frame_credit_exhausted")?;
        // A settlement poll without room for AX leaves the last joined frame intact.
        if read_program_ax && self.visual.is_none() && self.program_edit.is_some() {
            require(
                DEADLINE.get().is_none_or(|parent| {
                    parent.end().saturating_duration_since(Instant::now())
                        > PROGRAM_POST_PROBE_RESERVE
                }),
                CHILD_DEADLINE,
            )?;
        }
        let out = self.sample_with_ax(session, host, false, read_program_ax)?;
        self.credits
            .insert(out.0["frame_id"].as_str().unwrap().into());
        Ok(out)
    }
    /// Read the current owned publication without taking a frame credit or an input grant.
    fn ground_publication(&mut self, id: &str) -> Result<Value> {
        require(self.owned.is_some(), "borrowed_read_only")?;
        require(!self.retired, "retired_session")?;
        require(!self.uncertain, "delivery_uncertain")?;
        self.refresh()?;
        let epoch = (self.geometry, self.control);
        let (run, frame) = self
            .visual
            .as_ref()
            .and_then(|v| v.publication.as_ref().map(|(f, _, _)| (&v.run, f)))
            .or_else(|| {
                let e = self.editor.as_ref()?;
                Some((&e.run, e.publication.as_ref()?))
            })
            .ok_or_else(|| Fault::refuse("stale_frame"))?;
        require(
            id == frame.frame_id
                && frame.sequence == self.sequence
                && frame.xid == self.w.xid
                && (frame.geometry_epoch, frame.control_epoch) == epoch
                && self
                    .grant
                    .as_ref()
                    .is_some_and(|(f, at)| f == id && *at == epoch),
            "stale_frame",
        )?;
        x11::unobscured(&self.x, &self.w)?;
        let seq = frame.sequence;
        let mut publication = json!({"run":run,"frame":frame,"targets":[],"choices":[]});
        if self.fixture.is_some() {
            let snapshot = self.fixture_read(
                seq,
                &FixtureRead::Elements {
                    text_of: None,
                    text_container: None,
                },
            )?;
            require(
                snapshot["truncated"] == false && snapshot["skipped_frames"] == 0,
                "incomplete_ground_targets",
            )?;
            let rows = crate::planner::fixture_targets(&snapshot)?;
            // Read a unique combobox in the bounded fixture path. The CDP text read
            // checks editability and sensitivity before returning a label.
            let mut choices = rows.iter().filter(|row| {
                row["purpose"] == "form-choice"
                    && row["states"]["expanded"] != true
                    && row["states"]["enabled"] == true
                    && row["actionable"] == true
            });
            if let (Some(target), None) = (choices.next(), choices.next()) {
                let choice_id = target["id"].as_str().expect("projected element id");
                match self.fixture_read(
                    seq,
                    &FixtureRead::Elements {
                        text_of: Some(choice_id.into()),
                        text_container: None,
                    },
                ) {
                    Ok(readback) => {
                        require(
                            readback["elements"] == snapshot["elements"],
                            "changed_ground_publication",
                        )?;
                        let text = &readback["editable_text"];
                        if let Some(label) = text["text"].as_str().filter(|s| !s.trim().is_empty())
                            && text["id"] == choice_id
                            && text["truncated"] == false
                            && text["length_unit"] == "unicode_code_points"
                            && text["bytes"].as_u64() == Some(label.len() as u64)
                            && text["value_len"].as_u64() == Some(label.chars().count() as u64)
                            && text["value_len"] == target["value_len"]
                        {
                            publication["choices"] =
                                json!([{"element_id":choice_id,"label":label}]);
                        }
                    }
                    Err(e) if matches!(e.code.as_str(), "invalid_selector" | "sensitive_text") => {}
                    Err(e) => return Err(e),
                }
            }
            publication["targets"] = Value::Array(rows);
        }
        require(
            serde_json::to_vec(&publication)?.len() <= crate::ipc::result_room(),
            "ground_publication_limit",
        )?;
        Ok(publication)
    }
    fn sample(&mut self, session: &str, host: &str, passive: bool) -> Result<Output> {
        self.sample_with_ax(session, host, passive, !passive)
    }
    fn sample_with_ax(
        &mut self,
        session: &str,
        host: &str,
        passive: bool,
        read_program_ax: bool,
    ) -> Result<Output> {
        let result = self.sample_frame(session, host, passive, read_program_ax);
        if (self.program.is_some() || self.owned_browser.is_some()) && result.is_err() {
            self.revoke();
        }
        result
    }
    fn sample_frame(
        &mut self,
        session: &str,
        host: &str,
        passive: bool,
        read_program_ax: bool,
    ) -> Result<Output> {
        authority_live()?;
        if self.owned_browser.is_some()
            && let Some(owned) = &mut self.owned
        {
            owned.sample_source_access();
        }
        if self.activation.is_none() {
            self.refresh()?;
        }
        let w = self.w.clone();
        let main = self.main();
        let multiple = self.dead.program.as_ref().is_some_and(|p| p.live.len() > 1);
        let expects_editor = ProgramEdit::expects_editor(&w, main);
        let edit_before = if read_program_ax && let Some(editor) = &mut self.program_edit {
            let title = x11::title(&self.x, w.xid)?;
            // Settlement already polls for a successor frame with Visual taken.
            let mode = if self.visual.is_some() {
                ProgramRead::Observe { expects_editor }
            } else {
                ProgramRead::Recheck(None)
            };
            let result = editor.probe(&w, Some(&title), main, multiple, mode);
            authority_live()?;
            Some(result)
        } else {
            None
        };
        let (g, c) = (self.geometry, self.control);
        let owners = self
            .program
            .as_ref()
            .map(|p| p.owners(&self.x, &w))
            .transpose()?;
        let display = self.program.as_ref().map(|p| p.display.clone());
        let d = display.as_deref().map(deadline_lock).transpose()?;
        let mut window = None;
        let capture = || {
            x11::unobscured(&self.x, &w)?;
            x11::captured(&self.x, &w)
        };
        let pixels = || {
            if let (Some(p), Some(d), Some(owners)) = (&self.program, &d, &owners) {
                require(d.revision == p.focus.0, "late_frame")?;
                if !passive {
                    d.idle()?;
                }
                x11::grabbed(&self.x, || {
                    let owned = |pid| owners.contains_key(&pid);
                    p.pixels(&self.x, &w, owned)?;
                    let mut covered = false;
                    x11::overlapped(&self.x, &w, |id| {
                        let modal = x11::modal_above(&self.x, p.main.xid, w.xid, id, owned)?;
                        covered |= modal;
                        Ok(modal)
                    })?;
                    require(!covered, "unjoined_effect")?;
                    let result = x11::captured(&self.x, &w)?;
                    let title = x11::title(&self.x, w.xid)?;
                    window = Some((p.focus.0, p.main.xid, title, p.path[0].2));
                    Ok(result)
                })
            } else if self.owned.is_some() && self.profile.is_none() {
                x11::grabbed(&self.x, || {
                    x11::focus(&self.x, w.xid)?;
                    capture()
                })
            } else {
                let result = capture()?;
                x11::unobscured(&self.x, &w)?;
                Ok(result)
            }
        };
        let mut document = None;
        let mut owned_document = None;
        let mut browser_dialog = None;
        let mut browser_popups = Vec::new();
        let result = match (&self.profile, &mut self.fixture) {
            (Some(p), _) if self.view.reader.is_some() => {
                let port = self.view.port()?;
                let mut port = deadline_lock(&port)?;
                require_child_room(Duration::from_secs(2))?;
                port.during_capture(p, &self.x, &w, pixels)
                    .map(|(_, frame)| frame)
            }
            // Settle polls inside `Visual::execute` run with `visual` taken and bind no document.
            (None, Some(f)) if !passive && self.visual.is_some() => {
                require_child_room(Duration::from_secs(2))?;
                f.port
                    .during_capture(&f.profile, &self.x, &w, pixels)
                    .map(|(proof, frame)| {
                        document = Some(loaded(&proof));
                        frame
                    })
            }
            _ => match &mut self.owned_browser {
                Some(b) if !passive => {
                    b.publication = None;
                    if self.visual.is_none() {
                        // Visual settlement has already spent the grant and
                        // retains its minimum budget for the successor proof.
                        require_child_room(Duration::from_secs(2))?;
                    }
                    owned_cdp_deadline(&mut b.port)?;
                    let surface = (&b.profile, &self.x, &w);
                    let (before, dialog) = timed("cdp", || {
                        let before = b
                            .port
                            .capture_document(surface, b.current_document.as_ref())?;
                        let dialog = b.port.check_owned_dialog(surface, &before)?;
                        Ok::<_, Fault>((before, dialog))
                    })?;
                    let world_revision = b.port.owned_world_revision();
                    let result = timed("observe_capture", || {
                        x11::capture_browser(&self.x, &w, &mut browser_popups)
                    })?;
                    #[cfg(test)]
                    if tests::ROTATE_BROWSER_AFTER_PIXELS.replace(false) {
                        b.port
                            .evaluate_browser_fixture("history.pushState(null, '', '/rotated')")?;
                    }
                    timed("cdp", || {
                        if let Some(dialog) = dialog {
                            require(
                                b.port.check_owned_dialog(surface, &before)?.as_ref()
                                    == Some(&dialog),
                                "stale_browser_target",
                            )?;
                            browser_dialog = Some(dialog);
                        } else {
                            b.port
                                .check_owned_document(surface.0, surface.1, surface.2, &before)?;
                        }
                        Ok::<_, Fault>(())
                    })?;
                    owned_document = Some((before, world_revision));
                    Ok(result)
                }
                Some(_) => timed("observe_capture", || {
                    x11::capture_browser(&self.x, &w, &mut browser_popups)
                }),
                _ => timed("observe_capture", pixels),
            },
        };
        if d.is_some() {
            self.x.get_input_focus()?.reply()?;
            self.drain()?;
        } else if result.is_ok() {
            self.refresh()?;
        }
        let (rgb, bpp, capture_ns, normalize_ns) = result?;
        same_publication((g, c), (self.geometry, self.control))?;
        drop(d);
        let program_ax = if let Some(before) = edit_before {
            let joined = before.and_then(|before| {
                let title = window.as_ref().map(|(_, _, title, _)| title.as_str());
                let after = self.program_edit.as_mut().unwrap().probe(
                    &w,
                    title,
                    main,
                    multiple,
                    ProgramRead::Recheck(None),
                )?;
                ProgramEdit::join(before, after, expects_editor)
            });
            authority_live()?;
            Some(joined.map_or_else(ProgramAx::failed, |sample| {
                ProgramAx::Joined(Box::new(sample))
            }))
        } else {
            None
        };
        let t = Instant::now();
        let sha256 = frame::digest(&rgb);
        let hash_ns = ns(t);
        let visual_rgb = (!passive
            && self.visual.is_some()
            && browser_dialog.is_none()
            && (self.owned_browser.is_none() || owned_document.is_some()))
        .then(|| rgb.clone());
        #[cfg(test)]
        tests::interpose(&tests::BEFORE_PROGRAM_PUBLICATION);
        let t = Instant::now();
        let id = token()?;
        let mut owners = owners;
        if let (Some(p), Some(owners)) = (&self.program, &mut owners) {
            let current = p.owners(&self.x, &w)?;
            owners.retain(|pid, birth| current.get(pid) == Some(birth));
        }
        let d = display.as_deref().map(deadline_lock).transpose()?;
        if let (Some(p), Some(d), Some(owners)) = (&mut self.program, &d, &owners) {
            require((d.revision, d.focus) == p.focus, "late_frame")?;
            if !passive {
                d.idle()?;
            }
            let x = &self.x;
            x11::grabbed(x, || {
                let focus = x.get_input_focus()?.reply()?.focus;
                drain_events(
                    x,
                    p.main.xid,
                    (&mut self.geometry, &mut self.control, &mut self.dead),
                    self.activation.as_mut(),
                )?;
                same_publication((g, c), (self.geometry, self.control))?;
                if let Some(a) = &self.activation {
                    a.valid()?;
                    require(
                        a.cut == FocusCut::Destination && focus == w.xid,
                        "unjoined_effect",
                    )?;
                }
                let owned = |pid| owners.contains_key(&pid);
                p.pixels(x, &w, owned)?;
                x11::unobscured(x, &w)?;
                if matches!(program_ax, Some(ProgramAx::Joined(_))) {
                    require(
                        window.as_ref().is_some_and(|(_, _, title, _)| {
                            x11::title(x, w.xid).is_ok_and(|current| current == *title)
                        }),
                        "late_frame",
                    )?;
                }
                require(x.get_input_focus()?.reply()?.focus == focus, "late_frame")
            })?;
        }
        authority_live()?;
        let sequence = if passive {
            &mut self.view_sequence
        } else {
            &mut self.sequence
        };
        *sequence = sequence
            .checked_add(1)
            .ok_or_else(|| Fault::refuse("sequence_exhausted"))?;
        if !passive
            && !self.uncertain
            && self.activation.is_none()
            && self.profile.is_none()
            && self.provider.is_none()
        {
            self.grant = Some((id.clone(), (g, c)));
        }

        let f = Frame {
            session: session.into(),
            host: host.into(),
            pid: w.pid,
            start_time: w.start_time,
            frame_id: id,
            sequence: *sequence,
            geometry_epoch: g,
            control_epoch: c,
            xid: w.xid,
            width: w.width,
            height: w.height,
            stride: usize::from(w.width) * 3,
            depth: if self.owned_browser.is_some() {
                self.x.setup().roots[0].root_depth
            } else {
                w.depth
            },
            bpp,
            source: "x11.GetImage".into(),
            guest: None,
            sha256,
            capture_ns,
            normalize_ns,
            hash_ns,
            publish_ns: ns(t),
        };
        let metadata = serde_json::to_value(&f)?;
        if let (Some(b), Some((document, world_revision))) =
            (&mut self.owned_browser, owned_document)
        {
            let document_id = b.document_id(&document)?;
            b.publication = Some(BrowserPublication {
                frame: f.frame_id.clone(),
                document,
                dialog: browser_dialog,
                dialog_observed: false,
                document_id,
                world_revision,
                popups: browser_popups,
                fields: None,
            });
        }
        if let Some(ax) = program_ax {
            self.program_edit.as_mut().unwrap().publication = Some(ProgramPublication {
                frame: f.frame_id.clone(),
                drawable: w.clone(),
                ax,
            });
        }
        if !passive && let Some(editor) = &mut self.editor {
            editor.publication = Some(f);
            editor.targets = None;
        } else if let (Some(visual), Some(rgb)) = (&mut self.visual, visual_rgb) {
            let window = window.map(|(revision, main, title, parent)| (revision, json!({
                "frame_id":f.frame_id,"active":w.xid,"main":main,"title":title,"parent":parent,
                "root_origin":[w.x,w.y],"size":[w.width,w.height],"dialog":w.xid != main
            })));
            visual.publication = Some((f, rgb, window));
            if let Some(fixture) = &mut self.fixture {
                fixture.document = document;
            }
        }
        Ok((metadata, rgb))
    }
    fn act(&mut self, frame: &str, g: &Gesture) -> Result<Output> {
        self.dispatch(frame, g, None, None, None)
    }
    fn dispatch(
        &mut self,
        frame: &str,
        g: &Gesture,
        focus: Option<FocusProgram>,
        program_target: Option<ProgramTarget<'_>>,
        raster: Option<&RasterProof>,
    ) -> Result<Output> {
        authority_live()?;
        self.holder.ai()?;
        require(self.owned.is_some(), "borrowed_read_only")?;
        require(self.profile.is_none(), "observation_only")?;
        require(
            self.owned_browser.is_none() || raster.is_some(),
            "owned_browser_target_required",
        )?;
        require(!self.uncertain, "delivery_uncertain")?;
        let issued = self
            .grant
            .as_ref()
            .filter(|(id, _)| id == frame)
            .map(|(_, epoch)| *epoch)
            .ok_or_else(|| Fault::refuse("invalid_grant"))?;
        self.refresh()?;
        let mut transfer = None;
        let mut browser_insert = None;
        let strokes = match g {
            Gesture::Text(text) => x11::strokes(&self.x, Some(text))?,
            Gesture::VisualText(text)
                if self.owned_browser.is_some()
                    && !text.is_ascii()
                    && crate::action::valid_text(text, false) =>
            {
                browser_insert = Some(text.as_str());
                vec![]
            }
            Gesture::VisualText(text) => match x11::text(&self.x, text) {
                Err(e)
                    if e.code == "unsupported_key"
                        && !text.is_ascii()
                        && crate::action::valid_text(text, false) =>
                {
                    transfer = Some(text.as_str());
                    vec![x11::chord(&self.x, &[0xffe3, 0x76])?]
                }
                result => result?,
            },
            Gesture::Save => x11::strokes(&self.x, None)?,
            Gesture::Chord(keysyms) => {
                let stroke = x11::chord(&self.x, keysyms).or_else(|error| {
                    // The private X keymap can put operators on a shifted level
                    // and keypad digits on a Num Lock level. Use the physical
                    // keypad key in its current state, without toggling Num Lock.
                    let keypad = match (keysyms.split_last(), error.code.as_str()) {
                        (Some((&0x2b, _)), "unsupported_key") => 0xffab,
                        (Some((&0x2a, _)), "unsupported_key") => 0xffaa,
                        (Some((&0xffae, _)), "unsupported_key") => 0xff9f,
                        (Some((key @ 0xffb0..=0xffb9, _)), "unsupported_key") => {
                            const NAVIGATION: [u32; 10] = [
                                0xff9e, 0xff9c, 0xff99, 0xff9b, 0xff96, 0xff9d, 0xff98, 0xff95,
                                0xff97, 0xff9a,
                            ];
                            NAVIGATION[(key - 0xffb0) as usize]
                        }
                        _ => return Err(error),
                    };
                    let mut keys = keysyms.clone();
                    *keys.last_mut().expect("keypad chord") = keypad;
                    x11::chord(&self.x, &keys)
                })?;
                vec![stroke]
            }
            Gesture::Paste(text) => {
                transfer = Some(text.as_str());
                vec![x11::chord(&self.x, &[0xffe3, 0x76])?]
            }
            Gesture::Click(..) | Gesture::Pointer(_) | Gesture::Copy => vec![],
        };
        let owners = self
            .program
            .as_ref()
            .map(|p| p.owners(&self.x, &self.w))
            .transpose()?;
        let display = self.program.as_ref().map(|p| p.display.clone());
        #[cfg(test)]
        tests::interpose(&tests::BEFORE_DISPATCH_CUSTODY);
        let d = display.as_deref().map(deadline_lock).transpose()?;
        if let (Some(d), Some(p)) = (&d, &self.program) {
            d.idle()?;
            if (d.revision, d.focus) != p.focus {
                self.revoke();
            }
            require(self.grant.is_some(), "invalid_grant")?;
        }
        require(self.geometry == issued.0, "stale_geometry")?;
        require(self.control == issued.1, "stale_focus")?;
        require(issued.1 != u64::MAX, "epoch_exhausted")?;
        let mut bound_text_region = false;
        if let (Some(browser), Some(proof)) = (&mut self.owned_browser, raster) {
            require(
                match g {
                    Gesture::Click(..) | Gesture::Pointer(_) => browser.click,
                    Gesture::VisualText(_) => browser.type_text,
                    Gesture::Chord(_) => browser.key,
                    _ => false,
                },
                "unsupported_capability",
            )?;
            let at = browser
                .publication
                .as_ref()
                .filter(|at| at.frame == frame)
                .ok_or_else(|| Fault::refuse("stale_frame"))?;
            if !matches!(g, Gesture::VisualText(_)) {
                check_browser_raster_surface(&at.popups, g, proof.region)?;
            }
            let owned = self.owned.as_mut().expect("owned browser");
            owned.check_profile_roots()?;
            owned.sample_source_access();
            // CDP can need the browser's own X connection. Finish this check
            // before grabbing X, then validate the live receiver and pixels.
            owned_cdp_deadline(&mut browser.port)?;
            browser
                .port
                .check_owned_document(&browser.profile, &self.x, &self.w, &at.document)?;
            require(at.document.tab_selected, "unsupported_capability")?;
            let readback = browser
                .port
                .owned_fields(&at.document, &self.w, frame, self.sequence)
                .and_then(|fields| {
                    browser.port.prepare_raster_readback(
                        &at.document,
                        &self.w,
                        &fields,
                        at.fields.as_deref(),
                        g,
                        proof.region,
                    )
                });
            browser
                .port
                .check_owned_document(&browser.profile, &self.x, &self.w, &at.document)?;
            let readback = readback?;
            if matches!(g, Gesture::VisualText(_)) {
                if let Some(field) = readback
                    .as_ref()
                    .and_then(BrowserRasterReadback::text_field)
                {
                    check_observed_browser_text_surface(&at.popups, field, proof.region)?;
                    if at
                        .fields
                        .as_ref()
                        .is_some_and(|issued| issued.contains(field))
                    {
                        // A caret repaint can change the pixels of a published field
                        // without invalidating its document-bound text receiver.
                        let [left, top, right, bottom] = field.bounds();
                        let (x, y, w, h) = proof.region;
                        let [x, y, w, h] = [x, y, w, h].map(i64::from);
                        bound_text_region =
                            left <= x && top <= y && x + w <= right && y + h <= bottom;
                    }
                } else {
                    check_browser_raster_surface(&at.popups, g, proof.region)?;
                }
            }
            proof.browser_readback.replace(readback);
            require(
                browser_insert.is_none() || proof.browser_readback.borrow().is_some(),
                "unproved_browser_field",
            )?;
        }
        if program_target.is_some() || raster.is_some() && self.program_edit.is_some() {
            let end = child_deadline(1.5, PROGRAM_READ_BUDGET);
            let _scope = DEADLINE.get().map(|parent| parent.limit_child(end).enter());
            let main = self.main();
            let multiple = self.dead.program.as_ref().is_some_and(|p| p.live.len() > 1);
            let title = x11::title(&self.x, self.w.xid)?;
            let reader = self.program_edit.as_mut().expect("issued Program target");
            let click = match (raster, program_target) {
                (None, Some(ProgramTarget::Click(target))) => Some(target),
                _ => None,
            };
            let current = reader.probe(
                &self.w,
                Some(&title),
                main,
                multiple,
                ProgramRead::Recheck(click),
            );
            let issued = reader
                .publication
                .as_ref()
                .filter(|view| view.frame == frame && view.drawable == self.w)
                .ok_or_else(|| Fault::refuse("ax_target_not_issued"))?;
            let current = if raster.is_some()
                && program_target.is_none()
                && !matches!(g, Gesture::Copy | Gesture::Paste(_))
                && issued.unregistered_non_editor(main)
            {
                match current {
                    Err(error) if error.code == APP_UNREGISTERED => None,
                    Err(error) => return Err(error),
                    Ok(_) => return Err(Fault::refuse("ax_receiver_changed")),
                }
            } else {
                let current = current?;
                let issued = issued.ax.sample()?;
                require(current.receiver == issued.receiver, "ax_receiver_changed")?;
                if let Some(ProgramTarget::Editable(edit)) = program_target {
                    require(
                        current.snapshot.editable.as_ref() == Ok(edit),
                        "ax_editable_changed",
                    )?;
                }
                if !current.receiver.tree_complete() {
                    require(
                        current.snapshot.editable == issued.snapshot.editable,
                        "ax_receiver_changed",
                    )?;
                }
                Some(current)
            };
            if let (Some(proof), Some(current)) = (raster, &current) {
                let spreadsheet = current.receiver.spreadsheet();
                let current = &current.snapshot;
                require(
                    ProgramEdit::raster_target(current, g)? == program_target,
                    "ax_target_changed",
                )?;
                if spreadsheet
                    && matches!(g, Gesture::Chord(keys) if matches!(keys.as_slice(), [0xff09 | 0xff0d]))
                {
                    // Calc commits the editor and transfers focus on Tab or Return.
                    // The pinned editable was rechecked above. Settle the transition on pixels.
                    proof
                        .ax_fallback
                        .set(Some("ax_spreadsheet_focus_transition"));
                } else if let Some(target) = program_target {
                    let view = RasterTargetView::from(target, current)?;
                    let editable_path = match target {
                        ProgramTarget::Editable(edit) => Some(edit.object()),
                        ProgramTarget::Click(_) => None,
                    };
                    let receiver = reader
                        .raster_access
                        .as_ref()
                        .ok_or_else(|| Fault::refuse("ax_target_changed"))?
                        .receiver(&self.w, &title, &view, editable_path, g)?;
                    if let Gesture::Chord(keys) = g
                        && let [0xffe3, key @ (0x79 | 0x7a)] = keys.as_slice()
                    {
                        let ProgramTarget::Editable(edit) = target else {
                            return Err(Fault::refuse("ax_edit_history_unproved"));
                        };
                        let history = reader
                            .history
                            .as_ref()
                            .filter(|h| h.receiver.same_object(&receiver))
                            .ok_or_else(|| Fault::refuse("ax_edit_history_unproved"))?;
                        let current = if *key == 0x7a {
                            &history.after
                        } else {
                            &history.before
                        };
                        require(
                            edit.view("")["text"].as_str() == Some(current),
                            "ax_edit_history_unproved",
                        )?;
                    }
                    if !matches!(g, Gesture::Chord(keys)
                        if !RasterEditable::has_key_readback(target, keys))
                    {
                        proof.receiver.replace(Some(receiver));
                    }
                } else if current
                    .editable
                    .as_ref()
                    .is_err_and(|reason| reason.starts_with("ax_ambiguous"))
                {
                    return Err(Fault::refuse("ax_ambiguous_target"));
                } else if let Err(reason) = current.editable.as_ref() {
                    match reason.as_str() {
                        "ax_deadline" => proof.ax_fallback.set(Some("ax_deadline")),
                        "ax_tree_incomplete" => proof.ax_fallback.set(Some("ax_tree_incomplete")),
                        _ if spreadsheet => proof
                            .ax_fallback
                            .set(Some("ax_spreadsheet_editor_unavailable")),
                        _ => {}
                    }
                }
            }
            authority_live()?;
        }
        if self.program.is_some()
            && matches!(g, Gesture::Chord(_))
            && let Some(proof) = raster
            && proof.receiver.borrow().is_none()
            && proof.ax_fallback.get().is_none()
        {
            proof.ax_fallback.set(Some("ax_key_effect_unavailable"));
        }
        // The observer must round-trip on its own X connection before the server grab.
        let mut recording = focus
            .zip(d.as_ref())
            .map(|(_, d)| x11::InputRecord::start(|| d.observe_display()));
        let copied = if matches!(g, Gesture::Copy) {
            let Some(ProgramTarget::Editable(edit)) = program_target else {
                return Err(Fault::refuse("clipboard_source_unproved"));
            };
            let state: RasterEditable = serde_json::from_value(edit.view(""))?;
            Some(state.selected_text()?)
        } else {
            None
        };
        let selection = transfer
            .map(|_| {
                require(
                    matches!(program_target, Some(ProgramTarget::Editable(_))),
                    "clipboard_receiver_unproved",
                )?;
                let display = d
                    .as_ref()
                    .ok_or_else(|| Fault::refuse("clipboard_display_unproved"))?;
                x11::Selection::offer(display.observe_display()?)
            })
            .transpose()?;
        let mut attempted = false;
        let mut pointer_events = None;
        let (main, target) = (self.main(), self.w.xid);
        let stage_click = focus.is_none()
            && matches!(g, Gesture::Click(..))
            && raster.is_some_and(|proof| {
                proof.receiver.borrow().is_none() && proof.browser_readback.borrow().is_none()
            });
        let mut dispatch_grabbed = |browser: Option<&OwnedBrowser>, positioned| {
            let owned = |pid| {
                owners
                    .as_ref()
                    .map_or(pid == self.w.pid, |set| set.contains_key(&pid))
            };
            if let Some(p) = &self.program {
                p.pixels(&self.x, &self.w, owned)?;
                x11::unobscured(&self.x, &self.w)?;
            } else if let (Some(_), Some(proof)) = (browser, raster) {
                let popups = x11::browser_surface(&self.x, &self.w)?;
                let readback = proof.browser_readback.borrow();
                if let Some(field) = readback
                    .as_ref()
                    .and_then(BrowserRasterReadback::text_field)
                {
                    check_browser_text_surface(&self.x, &self.w, &popups, field, proof.region)?;
                } else {
                    check_browser_raster_surface(&popups, g, proof.region)?;
                }
            } else {
                x11::live(&self.x, &self.w, false)?;
                x11::unobscured(&self.x, &self.w)?;
                x11::focus(&self.x, target)?;
            }
            let owned_hit = match *g {
                Gesture::Click(px, py) if self.program.is_some() || browser.is_some() => {
                    Some(x11::program_hit(&self.x, &self.w, px, py, owned)?)
                }
                _ => None,
            };
            let hit = match (g, &owned_hit) {
                (_, Some(hit)) => Some(hit.point),
                (Gesture::Click(px, py), None) => {
                    Some(x11::hit(&self.x, &self.w, *px, *py, owned)?)
                }
                _ => None,
            };
            let pointer_input = match *g {
                Gesture::Pointer(action) => {
                    Some(x11::PointerInput::prepare(&self.x, &self.w, action, owned)?)
                }
                _ => None,
            };
            if let Some(proof) = raster {
                drain(
                    &self.x,
                    main,
                    &mut self.geometry,
                    &mut self.control,
                    &mut self.dead,
                )?;
                let focused = x11::focus(&self.x, target)?;
                if browser.is_some() {
                    require(
                        x11::client_pid(&self.x, focused)? == Some(self.w.pid),
                        "foreign_receiver",
                    )?;
                }
                let probe = x11::input_idle(&self.x, focused)?;
                drain_observing(
                    &self.x,
                    main,
                    (&mut self.geometry, &mut self.control, &mut self.dead),
                    |event| {
                        // A probe's own focus notifications must not consume the grant.
                        !matches!(event, Event::FocusIn(e) | Event::FocusOut(e)
                        if matches!(e.mode, NotifyMode::GRAB | NotifyMode::UNGRAB)
                            && probe.contains(&e.sequence))
                    },
                )?;
                require(x11::focus(&self.x, target)? == focused, "stale_focus")?;
                let pointer = self.x.query_pointer(x11::root(&self.x))?.reply()?;
                if let Gesture::Pointer(action) = *g
                    && proof.receiver.borrow().is_none()
                {
                    let (x, y) = action.destination();
                    let local = (
                        i32::from(pointer.root_x) - i32::from(self.w.x),
                        i32::from(pointer.root_y) - i32::from(self.w.y),
                    );
                    proof
                        .gesture_endpoints
                        .set(Some([local, (i32::from(x), i32::from(y))]));
                }
                require(
                    pointer.same_screen
                        && u16::from(pointer.mask) == 0
                        && self.x.query_keymap()?.reply()?.keys == [0; 32],
                    "input_state_changed",
                )?;
                require(
                    x11::process_identity(self.w.pid)?
                        == (self.w.start_time, self.w.executable.clone()),
                    "stale_process",
                )?;
                let pixels = x11::captured_region(&self.x, &self.w, proof.region)?;
                if let Some(pos) = positioned {
                    require(
                        hit == Some(pos) && (pointer.root_x, pointer.root_y) == pos,
                        "input_state_changed",
                    )?;
                    proof.pre_input_rgb.replace(Some(pixels));
                } else if !bound_text_region && frame::digest(&pixels) != proof.before_sha256 {
                    if self.program.is_some()
                        && matches!(g, Gesture::Chord(_) | Gesture::VisualText(_))
                        && proof.caret_changed(&pixels)
                    {
                        // Keep both samples: toggling back to the original caret
                        // state cannot become the action's visible effect.
                        proof.pre_input_rgb.replace(Some(pixels));
                    } else {
                        self.grant.take();
                        return Err(Fault::refuse("stale_region"));
                    }
                }
            }
            if let Some(direction) = focus {
                let p = self
                    .program
                    .as_ref()
                    .ok_or_else(|| Fault::refuse("not_program"))?;
                self.activation
                    .insert(Activation::new(
                        &self.x,
                        p,
                        &self.w,
                        direction,
                        owners.as_ref().unwrap(),
                    )?)
                    .arm(&self.x)?;
            }
            let focus = self.x.get_input_focus()?.reply()?;
            drain_events(
                &self.x,
                main,
                (&mut self.geometry, &mut self.control, &mut self.dead),
                self.activation.as_mut(),
            )?;
            if let Some(a) = &mut self.activation {
                a.valid()?;
                require(
                    focus.focus == target && focus.revert_to == a.revert,
                    "stale_focus",
                )?;
                a.probing = true;
                let idle = x11::input_idle(&self.x, target);
                let events = drain_events(
                    &self.x,
                    main,
                    (&mut self.geometry, &mut self.control, &mut self.dead),
                    Some(a),
                );
                a.probing = false;
                idle.and(events)?;
                a.valid()?;
            }
            require(self.geometry == issued.0, "stale_geometry")?;
            require(self.control == issued.1, "stale_focus")?;
            if let Some(selection) = &selection {
                selection.check(&self.x)?;
                require(
                    x11::client_pid(&self.x, focus.focus)? == Some(self.w.pid),
                    "foreign_receiver",
                )?;
            }
            if copied.is_some() {
                require(
                    x11::focus(&self.x, target)? == focus.focus
                        && x11::client_pid(&self.x, focus.focus)? == Some(self.w.pid),
                    "foreign_receiver",
                )?;
                x11::clipboard_vacant(&self.x)?;
            }
            authority_live()?;
            if stage_click && positioned.is_none() {
                let pos = hit.expect("witnessed raster click");
                x11::inject(&self.x, MOTION_NOTIFY_EVENT, 0, pos)?;
                return Ok((None, Some(pos)));
            }
            let delivery = recording
                .take()
                .map(|record| record?.begin(&self.x, &self.w, owned_hit.as_ref(), &strokes, owned))
                .transpose()?;
            authority_live()?;
            self.grant.take();
            attempted = browser_insert.is_none();
            if browser_insert.is_some() {
                return Ok((None, None));
            } else if let Some(pointer) = pointer_input {
                pointer_events = Some(pointer.event_count());
                pointer.deliver(&self.x)?;
            } else if positioned.is_some() {
                let press = x11::inject(&self.x, BUTTON_PRESS_EVENT, 1, (0, 0));
                press.and(x11::inject(&self.x, BUTTON_RELEASE_EVENT, 1, (0, 0)))?;
            } else if let Some(pos) = hit {
                x11::click_at(&self.x, pos)?;
            } else {
                x11::deliver(&self.x, &strokes)?;
            }
            #[cfg(test)]
            require(!tests::FAIL_XTEST_ACK.replace(false), "delivery_uncertain")?;
            let delivery = delivery.and_then(|delivery| delivery.end(&self.x).ok());
            if d.is_none() {
                x11::focus(&self.x, target)?;
            }
            Ok((delivery, None))
        };
        let mut dispatch = |positioned: Option<(i16, i16)>| {
            if positioned.is_some()
                && let Some(browser) = &mut self.owned_browser
            {
                let at = browser
                    .publication
                    .as_ref()
                    .filter(|at| at.frame == frame)
                    .ok_or_else(|| Fault::refuse("stale_frame"))?;
                owned_cdp_deadline(&mut browser.port)?;
                browser.port.check_owned_document(
                    &browser.profile,
                    &self.x,
                    &self.w,
                    &at.document,
                )?;
            }
            if raster.is_some()
                && let Some(browser) = &mut self.owned_browser
            {
                browser.port.clear_download_triggered();
            }
            x11::grabbed(&self.x, || {
                dispatch_grabbed(self.owned_browser.as_ref(), positioned)
            })
        };
        let outcome = dispatch(None).and_then(|(delivery, position)| {
            if let Some(position) = position {
                // GetImage omits the server cursor. Let the client repaint
                // after motion so its own cursor is in the pre-button sample.
                authority_sleep(RASTER_STABILITY)?;
                #[cfg(test)]
                tests::interpose(&tests::AFTER_RASTER_HOVER);
                dispatch(Some(position)).map(|(delivery, _)| delivery)
            } else {
                Ok(delivery)
            }
        });
        let outcome = outcome.and_then(|outcome| {
            if let Some(text) = browser_insert {
                authority_live()?;
                let browser = self.owned_browser.as_mut().expect("owned browser");
                let readback = raster.expect("raster browser").browser_readback.borrow();
                browser.port.insert_raster_text(
                    (&browser.profile, &self.x, &self.w),
                    readback.as_ref().expect("checked browser readback"),
                    text,
                    &mut attempted,
                )?;
            }
            Ok(outcome)
        });
        let outcome = if let Some(selection) = selection {
            let delivered = outcome.and_then(|outcome| {
                selection.transfer(&self.w, transfer.expect("selection text"))?;
                Ok(outcome)
            });
            let cleared = selection.clear();
            delivered.and_then(|outcome| cleared.map(|()| outcome))
        } else {
            outcome
        };
        let result = outcome.and_then(|delivery| {
            if d.is_none() {
                self.refresh()?;
                require(
                    (self.geometry, self.control, self.w.xid) == (issued.0, issued.1, target),
                    "delivery_uncertain",
                )?;
            }
            Ok(delivery)
        });
        if attempted && result.is_err() {
            self.uncertain = true;
            self.revoke();
            return Err(Fault::refuse("delivery_uncertain"));
        }
        let delivery = result?;
        self.control = issued.1 + 1;
        let mut ack = json!({"frame_id":frame,"control_epoch":self.control,"native":"checked_xtest","strokes":strokes.len()});
        if browser_insert.is_some() {
            ack["native"] = json!("checked_cdp");
        }
        if let Some(text) = copied {
            ack["native"] = json!("checked_private_clipboard");
            let sha256 = frame::digest(text.as_bytes());
            self.clipboard = Some(ProgramClipboard {
                text,
                drawable: target,
                geometry: issued.0,
                generation: self.control,
            });
            ack["clipboard_sha256"] = json!(sha256);
            ack["clipboard_generation"] = json!(self.control);
        }
        if transfer.is_some() {
            ack["selection_cleared"] = json!(true);
        }
        if let Some(proof) = raster {
            proof.dispatched.set(true);
            ack["events"] = json!(match g {
                Gesture::Click(..) => 3,
                Gesture::Pointer(_) => pointer_events.expect("pointer event count"),
                _ if browser_insert.is_some() => 1,
                _ => strokes.iter().map(x11::Stroke::event_count).sum::<usize>(),
            });
            if matches!(g, Gesture::Pointer(_)) {
                ack["buttons_released"] = json!(true);
            }
        }
        if let Some(a) = self.activation.as_mut() {
            let dispatch_end = Instant::now();
            let dispatch_end_mono_ns = crate::action::mono_ns();
            // Prove after ungrabbing X, with display custody still held.
            #[cfg(test)]
            tests::interpose(&tests::BEFORE_DELIVERY_PROOF);
            let proved = delivery.is_some_and(|delivery| delivery.prove().is_ok());
            a.delivery = Some(DeliveryOutcome {
                dispatch_end,
                dispatch_end_mono_ns,
                proved,
            });
        }
        Ok((ack, vec![]))
    }

    fn advance_activation(&mut self) -> Result<bool> {
        self.holder.ai()?;
        let p = self.program.as_mut().unwrap();
        let a = self.activation.as_mut().unwrap();
        let mut d = deadline_lock(&p.display)?;
        d.idle()?;
        require((d.revision, d.focus) == a.stamp, "unjoined_effect")?;
        let x = &self.x;
        let members = owners(x, |pid| p.owned(pid) || d.owns(pid))?;
        let mut owned = members.clone();
        owned.retain(|pid, _| p.owned(*pid));
        require(
            owned.get(&a.main.pid) == Some(&(a.main.start_time, a.main.executable.clone())),
            "stale_process",
        )?;
        let mut drain = |a: &mut Activation, windows: &mut WatchedWindows| {
            drain_events(
                x,
                p.main.xid,
                (&mut self.geometry, &mut self.control, windows),
                Some(a),
            )
        };
        let next = x11::grabbed(x, || {
            x.get_input_focus()?.reply()?;
            drain(a, &mut self.dead)?;
            let Some(w) = a.ready(x, &owned, &mut self.dead)? else {
                return Ok(None);
            };
            let from = a.source_focus();
            require(
                x.get_input_focus()?.reply()?.focus == from,
                "unjoined_effect",
            )?;
            a.probing = true;
            let idle = x11::input_idle(x, from);
            let events = drain(a, &mut self.dead);
            a.probing = false;
            idle.and(events)?;
            a.valid()?;
            x11::owned_pixels(x, w.xid, |pid| owned.contains_key(&pid))?;
            a.destination = Some(w.clone());
            a.cut = FocusCut::Leaving;
            a.restack = true;
            checked_focus_program(x, &w, &mut d, &members)?;
            drain(a, &mut self.dead)?;
            a.restack = false;
            a.valid()?;
            require(a.cut == FocusCut::Destination, "unjoined_effect")?;
            let path = x11::owned_focus(x, p.main.xid, |pid| owned.contains_key(&pid))?;
            require(
                path.first().is_some_and(|entry| entry.0 == w.xid)
                    && x.get_input_focus()?.reply()?.focus == w.xid,
                "unjoined_effect",
            )?;
            Ok(Some((w, path)))
        })?;
        let Some((w, path)) = next else {
            return Ok(false);
        };
        self.control += 1 + u64::from(w.xid != self.w.xid || p.path != path);
        p.focus = (d.revision, d.focus);
        p.path = path;
        self.dead.child_focus = Some((w.xid, 0));
        self.w = w;
        Ok(true)
    }

    fn finish_activation(&mut self, after: Option<&Frame>) -> Result<Option<Value>> {
        if self.activation.is_none() {
            return Ok(None);
        }
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.restore_activation(after)
        }));
        let proof = match result {
            Ok(Ok(proof)) => proof,
            Ok(Err(e)) => {
                x11::disconnect(&self.x);
                self.retire();
                self.activation.take();
                return Err(e);
            }
            Err(panic) => {
                x11::disconnect(&self.x);
                self.retire();
                Err(panic)
            }
        };
        self.activation.take();
        match proof {
            Ok(result) => result,
            Err(panic) => {
                self.uncertain = true;
                self.revoke();
                std::panic::resume_unwind(panic);
            }
        }
    }

    fn restore_activation(
        &mut self,
        after: Option<&Frame>,
    ) -> Result<std::thread::Result<Result<Option<Value>>>> {
        let a = self.activation.as_mut().unwrap();
        let p = self.program.as_ref().unwrap();
        let x = &self.x;
        let w = &self.w;
        let owned = after.map(|_| p.owners(x, w)).transpose();
        let custody = p.display.lock().map_err(Fault::runtime)?;
        x11::grabbed(x, || {
            let focus = x.get_input_focus()?.reply()?;
            let drained = match drain_events(
                x,
                p.main.xid,
                (&mut self.geometry, &mut self.control, &mut self.dead),
                Some(a),
            ) {
                Err(e) if e.code != "stale_target" => return Err(e),
                result => result,
            };
            let proof = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let Some(f) = after else {
                    return Ok(None);
                };
                #[cfg(test)]
                tests::interpose(&tests::BEFORE_ACTIVATION_RESTORE);
                drained?;
                a.valid()?;
                self.holder.ai()?;
                custody.idle()?;
                require(
                    (custody.revision, custody.focus) == p.focus
                        && custody.revision == a.stamp.0 + 1
                        && a.cut == FocusCut::Destination
                        && focus.focus == w.xid
                        && focus.revert_to == InputFocus::PARENT
                        && a.destination.as_ref() == Some(w)
                        && f.xid == w.xid
                        && (f.geometry_epoch, f.control_epoch) == (self.geometry, self.control),
                    "unjoined_effect",
                )?;
                let owners = owned?.unwrap();
                let owned = |pid| owners.contains_key(&pid);
                p.pixels(x, w, owned)?;
                let expected_dialog = a.opening().then_some(w.xid);
                a.check_competitors(x, expected_dialog)?;
                require(
                    x11::direct_modal(x, p.main.xid, owned)? == expected_dialog,
                    "unjoined_effect",
                )?;
                x11::unobscured(x, w)?;
                require(
                    x.get_input_focus()?.reply()?.focus == focus.focus,
                    "unjoined_effect",
                )?;
                Ok(Some(a.receipt(f)))
            }));

            let dialog = match a.dialog_watch {
                Some(mask) if !a.dialog_destroyed => restore_watch(x, mask),
                _ => Ok(()),
            };
            let root = match a.root_watch {
                Some(mask) => restore_watch(x, mask),
                None => Ok(()),
            };
            dialog.and(root)?;
            if matches!(proof, Ok(Ok(Some(_)))) {
                let next = (w.xid != p.main.xid).then_some(w.xid);
                match switch_watch(x, self.dead.transient, next, || Ok(())) {
                    Ok((watch, ())) => self.dead.transient = watch,
                    Err(e) if x11::disconnected(x) => return Err(e),
                    Err(e) => {
                        self.dead.retain_active(p.main.xid);
                        return Ok(Ok(Err(e)));
                    }
                }
            }
            self.dead.retain_active(p.main.xid);
            Ok(proof)
        })
    }
    /// Give display focus back to this program: its deepest live modal first, raised only
    /// across windows of the display's members. Foreign focus or overlap refuses.
    fn focus_program(&mut self, epoch: u64) -> Result<Output> {
        require(self.program.is_some(), "not_program")?;
        self.holder.ai()?;
        require(!self.uncertain, "delivery_uncertain")?;
        let result = self.focus_program_at(epoch);
        if x11::disconnected(&self.x) {
            self.retire();
        } else {
            self.revoke();
        }
        result
    }

    fn focus_program_at(&mut self, epoch: u64) -> Result<Output> {
        self.refresh()?;
        require(self.control == epoch, "stale_focus")?;
        let (x, p) = (&self.x, self.program.as_mut().unwrap());
        let display = p.display.clone();
        let mut d = deadline_lock(&display)?;
        d.idle()?;
        require((d.revision, d.focus) == p.focus, "stale_focus")?;
        let root = x11::root(x);
        let members = owners(x, |pid| p.owned(pid) || d.owns(pid))?;
        let mut owned = members.clone();
        owned.retain(|pid, _| p.owned(*pid));
        let member = |id| -> Result<bool> {
            Ok(x11::client_pid(x, id)?.is_some_and(|pid| members.contains_key(&pid)))
        };
        let main = p.main.xid;
        let geometry = self.geometry;
        let (stamp, settled) = x11::grabbed(x, || {
            let focus = x.get_input_focus()?.reply()?.focus;
            drain_events(
                x,
                main,
                (&mut self.geometry, &mut self.control, &mut self.dead),
                None,
            )?;
            require(
                (self.geometry, self.control) == (geometry, epoch),
                "stale_focus",
            )?;
            require(
                p.focus_path(x, |pid| owned.contains_key(&pid))? == p.path,
                "stale_focus",
            )?;
            let target = x11::owned_modal(x, main, |pid| owned.contains_key(&pid))?;
            if let Some(windows) = &self.dead.program {
                require(windows.live.contains_key(&target), "stale_window")?;
            }
            let w = owned_drawable(x, target, &owned)?;
            if target == main {
                same_target(&w, &p.main)?;
            } else if target == self.w.xid {
                same_target(&w, &self.w)?;
            }
            // Focus may leave only the root or a window of the display's members.
            require(
                focus <= 1 || focus == root || member(x11::top(x, focus)?)? && member(focus)?,
                "foreign_focus",
            )?;
            x11::owned_pixels(x, target, |pid| owned.contains_key(&pid))?;
            let (watch, path) = switch_watch(
                x,
                self.dead.transient,
                (target != main).then_some(target),
                || {
                    self.dead.enroll(x, target)?;
                    let (raised, set) = checked_focus_program(x, &w, &mut d, &members)?;
                    let mut expected = true;
                    drain_observing(
                        x,
                        main,
                        (&mut self.geometry, &mut self.control, &mut self.dead),
                        |event| {
                            expected &= match event {
                                Event::FocusIn(e) | Event::FocusOut(e) => {
                                    e.mode == NotifyMode::NORMAL
                                        && (e.sequence == set || e.sequence == raised)
                                }
                                Event::ConfigureNotify(e) => {
                                    e.window == target
                                        && e.sequence == raised
                                        && e.width == w.width
                                        && e.height == w.height
                                        && i32::from(e.x) + i32::from(e.border_width)
                                            == i32::from(w.x)
                                        && i32::from(e.y) + i32::from(e.border_width)
                                            == i32::from(w.y)
                                }
                                Event::PropertyNotify(e) => {
                                    e.atom != u32::from(AtomEnum::WM_TRANSIENT_FOR)
                                }
                                Event::MapNotify(_)
                                | Event::UnmapNotify(_)
                                | Event::DestroyNotify(_)
                                | Event::ReparentNotify(_)
                                | Event::CirculateNotify(_) => false,
                                _ => true,
                            };
                            true
                        },
                    )?;
                    require(expected, "stale_focus")?;
                    let path = x11::owned_focus(x, main, |pid| owned.contains_key(&pid))?;
                    require(
                        path.first().is_some_and(|entry| entry.0 == target),
                        "stale_focus",
                    )?;
                    Ok(path)
                },
            )
            .inspect_err(|_| self.dead.retain_active(main))?;
            self.dead.transient = watch;
            self.dead.retain_active(main);
            let stamp = (d.revision, d.focus);
            let departures = self
                .dead
                .child_focus
                .replace((w.xid, 0))
                .map_or(0, |(_, n)| n);
            p.refresh_focus(
                x,
                (&self.w, &w),
                (path, stamp),
                (departures, true),
                (&mut self.geometry, &mut self.control, self.sequence != 0),
            );
            if let Some(windows) = &mut self.dead.program {
                windows.active = p.path.iter().map(|(id, _, _)| *id).collect();
            }
            self.w = w;
            Ok((stamp, (self.geometry, self.control)))
        })?;
        drop(d);
        #[cfg(test)]
        tests::interpose(&tests::AFTER_PROGRAM_FOCUS);
        let p = self.program.as_mut().unwrap();
        let w = &self.w;
        let after = p.owners(&self.x, w)?;
        let d = deadline_lock(&display)?;
        d.idle()?;
        let x = &self.x;
        x11::grabbed(x, || {
            let focus = x.get_input_focus()?.reply()?;
            drain_events(
                x,
                p.main.xid,
                (&mut self.geometry, &mut self.control, &mut self.dead),
                None,
            )?;
            require(
                focus.focus == w.xid
                    && focus.revert_to == InputFocus::PARENT
                    && p.focus == stamp
                    && (d.revision, d.focus) == stamp
                    && (self.geometry, self.control) == settled,
                "stale_focus",
            )?;
            let owned = |pid| {
                after
                    .get(&pid)
                    .is_some_and(|identity| members.get(&pid) == Some(identity))
            };
            p.pixels(x, w, owned)?;
            x11::unobscured(x, w)
        })?;
        Ok((json!({"focus":w.xid,"control_epoch":self.control}), vec![]))
    }
    /// Describe the drawable this binding's latest frame shows.
    fn program_window(&mut self, frame: &str) -> Result<Output> {
        self.refresh()?;
        let p = self
            .program
            .as_ref()
            .ok_or_else(|| Fault::refuse("not_program"))?;
        let d = deadline_lock(&p.display)?;
        let at = (self.geometry, self.control, self.w.xid);
        let (_, _, window) = self
            .visual
            .as_ref()
            .and_then(|v| v.publication.as_ref())
            .filter(|(f, _, _)| {
                f.frame_id == frame && (f.geometry_epoch, f.control_epoch, f.xid) == at
            })
            .ok_or_else(|| Fault::refuse("stale_frame"))?;
        let (_, projection) = window
            .as_ref()
            .filter(|(revision, _)| *revision == d.revision)
            .ok_or_else(|| Fault::refuse("stale_frame"))?;
        Ok((projection.clone(), vec![]))
    }

    fn program_editable(&mut self, frame: &str) -> Result<Output> {
        self.holder.ai()?;
        self.program_window(frame)?;
        require(
            self.grant.as_ref().is_some_and(|(id, _)| id == frame),
            "stale_frame",
        )?;
        x11::unobscured(&self.x, &self.w)?;
        let view = self
            .program_edit
            .as_ref()
            .and_then(|edit| edit.view(frame))
            .unwrap_or_else(|| {
                json!({"status":"unavailable","frame_id":frame,
                "ax_readiness":"unavailable","reason":"ax_bridge_unavailable"})
            });
        Ok((view, vec![]))
    }
}
struct Live {
    display: u16,
    pid: u32,
    start_time: u64,
    xid: u32,
    provider: bool,
    owned: bool,
    private_display: bool,
    group: Option<rustix::process::Pid>,
    binding: Arc<Mutex<Binding>>,
}

struct Pending {
    close_epoch: Option<u64>,
    env: Owned,
    remove_staging: bool,
}

struct Retired {
    session: String,
    owned: bool,
    close_epoch: Option<u64>,
    receipt: Result<Value>,
}

pub struct Service {
    work: PathBuf,
    pub incarnation: String,
    ledger: Arc<Ledger>,
    live: HashMap<String, Live>,
    retired: VecDeque<Retired>,
    pending: HashMap<String, Pending>,
}
impl Service {
    pub fn new(work: &Path) -> Result<Self> {
        Ok(Self {
            work: work.into(),
            ledger: Arc::new(Ledger::new(work)?),
            incarnation: token()?,
            live: HashMap::new(),
            retired: VecDeque::new(),
            pending: HashMap::new(),
        })
    }
    fn publish(&mut self, display: u16, b: Binding, mut info: Value, id: String) -> Output {
        let mode = if b.owned.is_some() {
            "owned"
        } else {
            "borrowed"
        };
        info["binding"] = json!(b.w);
        info["mode"] = json!(mode);
        info["session"] = json!(id);
        info["host"] = json!(self.incarnation);
        self.live.insert(
            id,
            Live {
                display,
                pid: b.w.pid,
                start_time: b.w.start_time,
                xid: b.w.xid,
                provider: b.provider.is_some(),
                owned: b.owned.is_some(),
                private_display: b
                    .owned
                    .as_ref()
                    .is_some_and(|env| env.owns_display(display)),
                group: b.program.as_ref().map(|p| p.group),
                binding: Arc::new(Mutex::new(b)),
            },
        );
        (info, vec![])
    }
    fn start_run(&self, run: &str, id: &str) -> Result<()> {
        require(crate::action::valid_id(run), "invalid_run")?;
        self.ledger.write(
            &History {
                run: run.into(),
                session: id.into(),
                host: self.incarnation.clone(),
                entries: vec![],
            },
            true,
        )
    }
    fn profile_open(&mut self, q: crate::profile::Open) -> Result<Output> {
        require(!q.proof_page, "invalid_arguments")?;
        let mut p =
            crate::profile::select(&q.app, q.profile_id.as_deref(), q.user_data_dir.as_deref())?;
        require(q.viewer == "none", "viewer_unavailable")?;
        let cdp = q.route == "cdp";
        require(cdp || q.route == "observe", "route_unavailable")?;
        if cdp {
            p.portable()?;
        }
        let mut view = ProfileView::default();
        let n = x11::display_number(&q.display)?;
        require(
            !self.pending.values().any(|p| p.env.owns_display(n)),
            "cleanup_pending",
        )?;
        let private = self
            .live
            .values()
            .any(|entry| entry.display == n && entry.private_display);
        let desktop = match (q.placement.as_deref(), q.mode.as_str()) {
            (Some("desktop"), _) if !private => true,
            (Some("private"), _) | (None, "launch") => false,
            _ => return Err(Fault::refuse("placement_unavailable")),
        };
        require(self.live.len() < 8, "session_limit")?;
        let id = token()?;
        let (x, w, mut info, owned) = match q.mode.as_str() {
            "attach" => {
                require(desktop || private, "placement_unavailable")?;
                let (Some(a), Some(xid), Some(pid), Some(start)) =
                    (&q.xauthority, q.xid, q.pid, q.start_time)
                else {
                    return Err(Fault::refuse("missing_witness"));
                };
                let (x, w) = environment::attach(n, a, xid, pid, start)?;
                self.admit_attachment(n, &w, false, false)?;
                watch(&x, xid)?;
                let mut known = false;
                for entry in self.live.values().filter(|e| {
                    e.owned && (e.display, e.xid, e.pid, e.start_time) == (n, xid, pid, start)
                }) {
                    let mut b = entry
                        .binding
                        .try_lock()
                        .map_err(|_| Fault::refuse("session_busy"))?;
                    if let Some(candidate) = &b.profile {
                        candidate.recheck()?;
                        require(candidate.same_profile(&p), "window_profile_unproved")?;
                        p = candidate.clone();
                        b.refresh()?;
                        if cdp {
                            view.reader = b.view.reader.clone();
                        }
                        known = true;
                        break;
                    }
                }
                let mut info = json!({"display":q.display});
                if !known {
                    let clients = environment::profile_clients(&x, pid, start)?;
                    require(clients.len() <= 1, "ambiguous_window")?;
                    require(clients.first() == Some(&w), "window_profile_unproved")?;
                    let seal = p.native_seal(&w)?;
                    require_child_room(Duration::from_secs(2))?;
                    let mut port = ProfilePort::connect(&p, &w).map_err(|e| {
                        if !cdp
                            && matches!(
                                e.code.as_str(),
                                "missing_endpoint" | "chrome_debugging_policy"
                            )
                        {
                            Fault::refuse("window_profile_unproved")
                        } else {
                            e
                        }
                    })?;
                    require_child_room(Duration::from_secs(2))?;
                    let proof = port.read(&p, &x, &w)?;
                    if cdp {
                        info["cdp"] = proof;
                        view = ProfileView::own(port);
                    }
                    p.seal(seal);
                } else if cdp {
                    info["cdp"] = view.read(&p, &x, &w)?;
                }
                p.confirm(&x, &w, !known || cdp)?;
                authority_live()?;
                (x, w, info, None)
            }
            "launch" => {
                require(
                    q.xid.is_none()
                        && q.pid.is_none()
                        && q.start_time.is_none()
                        && desktop == q.xauthority.is_some(),
                    "invalid_launch",
                )?;
                require(!private, "display_occupied")?;
                self.admit_owned()?;
                let lease = if desktop {
                    Some(p.lease()?)
                } else {
                    p.clone_allowed(&self.work)?;
                    None
                };
                p.prepare()?;
                let mut owned = Owned::new(&self.work, n)?;
                let mut port = None;
                let outcome = match owned.open_profile(
                    &mut p,
                    lease,
                    q.xauthority.as_deref(),
                    cdp,
                    &mut port,
                    None,
                ) {
                    Err(e) => {
                        drop(port.take());
                        Err((e, owned.rollback()))
                    }
                    Ok((x, w, mut info)) => {
                        let check = (|| {
                            watch(&x, w.xid)?;
                            if let Some(port) = port {
                                view = ProfileView::own(port);
                                info["cdp"] = view.read(&p, &x, &w)?;
                            }
                            p.confirm(&x, &w, cdp)?;
                            authority_live()
                        })();
                        match check {
                            Ok(()) => Ok((x, w, info)),
                            Err(e) => {
                                let view_owner = view.owner.take();
                                let cleanup =
                                    cleanup_failed_open_with(&mut owned, &x, &w, &e, || {
                                        drop(view_owner);
                                    });
                                Err((e, cleanup))
                            }
                        }
                    }
                };
                match outcome {
                    Ok((x, w, info)) => (x, w, info, Some(owned)),
                    Err((e, Ok(_))) => return Err(e),
                    Err((e, Err(clean))) => {
                        self.keep_custody(id, owned, true, None);
                        return Err(Fault::cleanup(format!("{e}; {clean}")));
                    }
                }
            }
            _ => return Err(Fault::refuse("invalid_mode")),
        };
        info["profile_id"] = json!(p.id);
        info["placement"] = json!(if desktop { "desktop" } else { "private" });
        info["viewer"] = json!(q.viewer);
        info["route"] = json!(q.route);
        let mut binding = Binding::new(x, w, owned);
        binding.profile = Some(p);
        binding.view = view;
        Ok(self.publish(n, binding, info, id))
    }
    fn open_owned_browser(&mut self, q: OwnedBrowserOpen) -> Result<Output> {
        require(crate::action::valid_id(&q.run), "invalid_run")?;
        require(q.browser_family == "chrome", "unsupported_browser_family")?;
        crate::cdp::browser_url(&q.initial_url)?;
        require(
            crate::profile::browser_identity("google-chrome")? == q.executable_identity,
            "executable_replaced",
        )?;
        let caps: HashSet<_> = q
            .requested_capabilities
            .iter()
            .map(String::as_str)
            .collect();
        require(
            caps.len() == q.requested_capabilities.len()
                && caps.contains("observe")
                && caps
                    .iter()
                    .all(|cap| matches!(*cap, "observe" | "click" | "type" | "key")),
            "unsupported_capability",
        )?;
        let Placement::New { display, screen } = &q.placement else {
            return Err(Fault::refuse("placement_unavailable"));
        };
        let n = x11::display_number(display)?;
        let screen = environment::screen(screen)?;
        require(n > 0, "invalid_display")?;
        require(
            !self.pending.values().any(|p| p.env.owns_display(n)),
            "cleanup_pending",
        )?;
        require(
            !self.live.values().any(|e| e.display == n),
            "display_occupied",
        )?;
        let (mode, id, root, label) = (
            q.profile_mode.as_str(),
            q.source_profile_identity.as_deref(),
            q.user_data_dir.as_deref(),
            q.profile_label.as_deref(),
        );
        let (source, seeded) = match (mode, id, root, label) {
            ("fresh", None, None, None) => Ok((None, false)),
            // The handle names a profile seeded at an explicit root, which is not one of the
            // account's own: its clone is never given the account's keyring.
            ("private_clone", Some(handle), None, None) => {
                crate::profile::Candidate::owned_source(handle, &self.work)
                    .map(|source| (Some(source), true))
            }
            // A named root clones the profile its label selects, or the one an identity selects.
            ("private_clone", _, Some(root), label) if id.is_some() || label.is_some() => {
                crate::profile::Candidate::owned_profile(id, root, label, &self.work)
                    .map(|source| (Some(source), false))
            }
            _ => Err(Fault::refuse("invalid_arguments")),
        }
        .map_err(|e| environment::browser_open_stage(e, "profile_source", None))?;
        self.admit_owned()?;
        require(self.live.len() < 8, "session_limit")?;
        let id = token()?;
        let mut owned = Owned::new(&self.work, n)?;
        let mut port = None;
        let outcome = match timed("launch", || {
            owned.open_owned_browser(
                source,
                &q.initial_url,
                &screen,
                &q.executable_identity,
                &mut port,
                q.secrets_access.unwrap_or(true),
                // The session bus a caller named is not passed on for a seeded profile.
                q.secrets_bus.filter(|_| !seeded),
                seeded,
            )
        }) {
            Err(e) => {
                drop(port.take());
                Err((e, owned.rollback()))
            }
            Ok((x, w, profile, mut info, mut clone)) => {
                let check = (|| {
                    watch(&x, w.xid)?;
                    require_child_room(Duration::from_secs(3))?;
                    x.set_input_focus(InputFocus::PARENT, w.xid, x11rb::CURRENT_TIME)?
                        .check()?;
                    let mut port = port.ok_or_else(|| Fault::runtime("missing CDP pipe"))?;
                    timed("cdp", || port.owned_ready(&profile, &x, &w, &q.initial_url))?;
                    authority_live()?;
                    Ok(port)
                })();
                match check {
                    Ok(port) => {
                        info["cdp"] = json!({"status":"verified"});
                        info["profile_id"] = json!(profile.id);
                        info["profile_mode"] = json!(q.profile_mode);
                        // The caller receives the copy's receipt.
                        if let Some(copy) = &mut clone {
                            owned.confirm_clone_argv();
                            if let Some(sample) = owned.sample_source_access() {
                                for (key, value) in sample.as_object().unwrap() {
                                    copy["source_access"][key] = value.clone();
                                }
                            }
                            info["clone"] = copy.clone();
                        }
                        info["secrets"] = owned.secrets_receipt();
                        Ok((
                            x,
                            w,
                            info,
                            OwnedBrowser {
                                profile,
                                port,
                                publication: None,
                                _clone_receipt: clone,
                                click: caps.contains("click"),
                                type_text: caps.contains("type"),
                                key: caps.contains("key"),
                                identity: id.clone(),
                                serial: 0,
                                current_document: None,
                            },
                        ))
                    }
                    Err(e) => {
                        let cleanup = cleanup_failed_open(&mut owned, &x, &w, &e);
                        Err((
                            environment::browser_open_stage(e, "cdp_attach", None),
                            cleanup,
                        ))
                    }
                }
            }
        };
        let (x, w, info, browser) = match outcome {
            Ok(opened) => opened,
            Err((mut e, Ok(_))) => {
                if let Ok(mut attempt) = serde_json::from_str::<Value>(&e.detail)
                    && attempt.is_object()
                {
                    attempt["rollback_proved"] = json!(true);
                    e.detail = attempt.to_string();
                }
                return Err(e);
            }
            Err((e, Err(clean))) => {
                self.keep_custody(id, owned, true, None);
                let mut fault = Fault::cleanup(format!("{e}; {clean}"));
                if let Ok(mut attempt) = serde_json::from_str::<Value>(&e.detail)
                    && attempt.is_object()
                {
                    attempt["cleanup_reason"] = json!(clean.code);
                    fault.detail = attempt.to_string();
                }
                return Err(fault);
            }
        };
        let mut binding = Binding::new(x, w, Some(owned));
        binding.owned_browser = Some(browser);
        binding.visual = Some(Visual {
            run: q.run,
            publication: None,
        });
        Ok(self.publish(n, binding, info, id))
    }

    fn open_program(&mut self, q: ProgramOpen) -> Result<Output> {
        require(crate::action::valid_id(&q.run), "invalid_run")?;
        require(
            q.executable_identity.is_none()
                || (matches!(&q.placement, Placement::New { .. }) && q.seeds.is_none()),
            "invalid_arguments",
        )?;
        let n = x11::display_number(q.display())?;
        require(
            !self.pending.values().any(|p| p.env.owns_display(n)),
            "cleanup_pending",
        )?;
        let seat = match &q.placement {
            Placement::New { screen, .. } => {
                require(
                    !self.live.values().any(|e| e.display == n),
                    "display_occupied",
                )?;
                environment::Seat::New(environment::screen(screen)?)
            }
            Placement::Join {
                host,
                session,
                screen,
                ..
            } => {
                require(host == &self.incarnation, "foreign_host")?;
                let b = self
                    .live
                    .get(session)
                    .filter(|e| e.display == n && e.owned)
                    .ok_or_else(|| Fault::refuse("not_program"))?
                    .binding
                    .try_lock()
                    .map_err(|_| Fault::refuse("session_busy"))?;
                let p = b
                    .program
                    .as_ref()
                    .ok_or_else(|| Fault::refuse("not_program"))?;
                environment::Seat::Join(p.display.clone(), screen.as_deref())
            }
        };
        self.admit_owned()?;
        let id = token()?;
        let mut owned = Owned::new(&self.work, n)?;
        let opened = timed("launch", || {
            owned
                .open_program(
                    seat,
                    &q.launch,
                    q.seeds.as_ref(),
                    q.executable_identity.as_ref(),
                )
                .and_then(|opened| {
                    let (x, main, _, group, info) = &opened;
                    let mut dead = WatchedWindows::default();
                    let mut process_root = None;
                    watch(x, main.xid).map_err(|error| {
                        if q.executable_identity.is_some() && error.code == "stale_target" {
                            Fault::refuse("window_unproved")
                        } else {
                            error
                        }
                    })?;
                    if q.executable_identity.is_some() {
                        let pid = group.as_raw_pid() as u32;
                        let birth = x11::start(pid)?;
                        require(
                            info["app"]["pid"] == pid
                                && info["app"]["start_time"] == birth
                                && x11::descends_from(main.pid, (pid, birth)),
                            "stale_process",
                        )?;
                        process_root = Some((pid, birth));
                        dead.program = Some(ProgramWindows::start(x, main)?);
                        dead.enroll(x, main.xid)?;
                    }
                    authority_live()?;
                    Ok((opened, dead, process_root))
                })
        });
        let ((x, main, display, group, mut info), dead, process_root) = match opened {
            Ok(opened) => opened,
            Err(e) => {
                return match owned.rollback() {
                    Ok(_) => Err(e),
                    Err(clean) => {
                        self.keep_custody(id, owned, true, None);
                        Err(Fault::cleanup(format!("{e}; {clean}")))
                    }
                };
            }
        };
        let program_edit = q.executable_identity.is_some().then(|| {
            let access = owned.take_program_access();
            let raster_access = access
                .as_ref()
                .and_then(|service| raster_ax::Access::new(service).ok());
            let reader = access.map_or_else(
                || {
                    Err(Fault::refuse(
                        info["accessibility"]["reason"]
                            .as_str()
                            .unwrap_or("ax_bridge_unavailable"),
                    ))
                },
                ProgramReader::new,
            );
            let edit = ProgramEdit {
                reader,
                startup_read: true,
                raster_access,
                publication: None,
                history: None,
            };
            edit.opening().project(&mut info);
            edit
        });
        let mut b = Binding::new(x, main.clone(), Some(owned));
        b.dead = dead;
        b.program_edit = program_edit;
        let focus = {
            let d = display.lock().map_err(Fault::runtime)?;
            (d.revision, d.focus)
        };
        b.program = Some(Program {
            display,
            group,
            process_root,
            main,
            focus,
            path: vec![],
        });
        b.visual = Some(Visual {
            run: q.run.clone(),
            publication: None,
        });
        let mut out = self.publish(n, b, info, id.clone());
        out.0["instance"] = json!(id);
        if let Err(e) = authority_live().and_then(|()| self.start_run(&q.run, &id)) {
            self.close(&id, true, None).map_err(Fault::cleanup)?;
            return Err(e);
        }
        Ok(out)
    }
    fn admit_attachment(
        &self,
        display: u16,
        w: &Witness,
        provider: bool,
        receiver: bool,
    ) -> Result<()> {
        let process = self
            .live
            .values()
            .filter(|e| (e.pid, e.start_time) == (w.pid, w.start_time));
        for e in process.clone() {
            let same_surface = (e.display, e.xid) == (display, w.xid);
            require(
                !((same_surface && (provider || e.provider)) || (e.owned && receiver)),
                "target_already_bound",
            )?;
        }
        // Every window of an owned program, dialogs included, belongs to its instance.
        require(
            !receiver
                || !self
                    .live
                    .values()
                    .any(|e| e.group.is_some_and(|g| environment::member(w.pid, g))),
            "target_already_bound",
        )?;
        if receiver {
            for e in process {
                e.binding
                    .try_lock()
                    .map_err(|_| Fault::refuse("session_busy"))?
                    .holder
                    .ai()?;
            }
        }
        Ok(())
    }
    fn attach(
        &mut self,
        surface: Surface,
        browser: Option<Box<Registration>>,
        ax: Option<Box<AxRegistration>>,
        provider: Option<Agreement>,
        viewer: Option<crate::vm::Registration>,
    ) -> Result<Output> {
        let Surface {
            display,
            xauthority,
            xid,
            pid,
            start_time,
        } = surface;
        require(browser.is_none() || ax.is_none(), "ambiguous_receiver")?;
        if let Some(registration) = &browser {
            self.ledger.check_unused(&registration.run)?;
        }
        require(self.live.len() < 8, "session_limit")?;
        let n = if browser.is_some() {
            x11::local_display(&display)?
        } else {
            x11::display_number(&display)?
        };
        if let Some(r) = &viewer {
            r.validate_pin()?;
        }
        let (x, w) = environment::attach(n, &xauthority, xid, pid, start_time)?;
        let receiver = browser.is_some() || ax.is_some() || viewer.is_some();
        self.admit_attachment(n, &w, provider.is_some(), receiver)?;
        let id = token()?;
        let mut ax = ax
            .map(|r| {
                require_child_room(Duration::from_secs(3))?;
                Checkbox::new(*r, &x, &w)
            })
            .transpose()?;
        let (browser, mut info) = if let Some(registration) = browser {
            require_child_room(Duration::from_secs(3))?;
            let browser = Browser::open(*registration, &x, &w)?;
            authority_live()?;
            self.start_run(&browser.run, &id)?;
            (
                Some(browser),
                json!({"display":display,"receiver":"browser"}),
            )
        } else {
            watch(&x, w.xid)?;
            if ax.is_some() {
                (None, json!({"display":display,"receiver":"atspi"}))
            } else {
                (None, json!({"display":display}))
            }
        };
        let mut b = Binding::new(x, w, None);
        let mut provider = provider;
        if let Some(viewer) = viewer {
            b.refresh()?;
            let epoch = (b.geometry, b.control);
            require_child_room(viewer_observe_cap(&viewer))?;
            let viewer = crate::vm::Viewer::new(viewer, &b.x, &b.w, epoch)?;
            b.refresh()?;
            same_publication(epoch, (b.geometry, b.control))?;
            authority_live()?;
            self.start_run(&viewer.registration.run, &id)?;
            b.viewer = Some(viewer);
            info["receiver"] = json!("remote_viewer");
        }
        if let Some(ax) = &mut ax {
            if let Some(agreement) = &mut provider {
                b.refresh()?;
                let epoch = (b.geometry, b.control);
                require_child_room(Duration::from_secs(3))?;
                let proof = ax.observe(&b.x, &b.w, epoch)?;
                ax.revoke();
                b.refresh()?;
                same_publication(epoch, (b.geometry, b.control))?;
                agreement.check_action(proof["node"]["action"].is_number())?;
            }
            authority_live()?;
            self.start_run(&ax.registration.run, &id)?;
        }
        if let Some(agreement) = provider {
            info["provider"] = json!(agreement);
            b.provider = Some(agreement);
        }
        b.browser = browser;
        b.ax = ax;
        Ok(self.publish(n, b, info, id))
    }
    pub fn request(&mut self, op: Operation) -> Result<Output> {
        use Operation::*;
        let _deadline = match &op {
            Close { session } => return self.close(session, true, None),
            Detach { session } => return self.close(session, false, None),
            OpenOwnedBrowser(_) => AuthorityDeadline::admit(Kind::OwnedOpen).enter(),
            _ => AuthorityDeadline::admit(Kind::Ordinary).enter(),
        };
        authority_live()?;
        match op {
            Profiles { app, user_data_dir } => Ok((
                crate::profile::discover(app.as_deref(), user_data_dir.as_deref())?,
                vec![],
            )),
            ProfileOpen(q) => self.profile_open(*q),
            OpenOwnedBrowser(q) => self.open_owned_browser(*q),
            BrowserInput {
                session,
                frame,
                input,
            } => self.binding(&session)?.browser_input(&frame, input),
            OpenAct {
                run,
                display,
                seed,
                visual,
            } => {
                require(crate::action::valid_id(&run), "invalid_run")?;
                let (info, body) = self.request(Open {
                    display,
                    seed: seed.clone(),
                })?;
                let id = info["session"]
                    .as_str()
                    .ok_or_else(|| Fault::runtime("missing session"))?;
                let setup = (|| -> Result<()> {
                    authority_live()?;
                    if visual {
                        self.start_run(&run, id)?;
                        self.binding(id)?.visual = Some(Visual {
                            run,
                            publication: None,
                        });
                        return Ok(());
                    }
                    let doc = Document::new(
                        Path::new(
                            info["output_path"]
                                .as_str()
                                .ok_or_else(|| Fault::refuse("invalid_document"))?,
                        ),
                        &seed,
                    )?;
                    self.start_run(&run, id)?;
                    self.binding(id)?.editor = Some(Editor {
                        run,
                        doc,
                        disk: seed,
                        publication: None,
                        projection: None,
                        targets: None,
                    });
                    Ok(())
                })();
                if let Err(e) = setup {
                    self.close(id, true, None).map_err(Fault::cleanup)?;
                    return Err(e);
                }
                Ok((info, body))
            }
            OpenFixture {
                run,
                display,
                url,
                title,
            } => {
                require(crate::action::valid_id(&run), "invalid_run")?;
                let origin = fixture_origin(&url)?;
                require(!title.is_empty(), "invalid_arguments")?;
                self.admit_owned()?;
                require(self.live.len() < 8, "session_limit")?;
                let id = token()?;
                let n = x11::display_number(&display)?;
                let mut owned = Owned::new(&self.work, n)?;
                let mut port = None;
                let outcome = match owned.open_fixture(&url, &mut port) {
                    Err(e) => {
                        drop(port.take());
                        Err((e, owned.rollback()))
                    }
                    Ok((x, w, profile, mut info)) => {
                        let check = (|| {
                            watch(&x, w.xid)?;
                            let mut port =
                                port.ok_or_else(|| Fault::runtime("missing CDP pipe"))?;
                            require_child_room(Duration::from_secs(3))?;
                            info["cdp"] = port.ready(&profile, &x, &w, &url, &title)?;
                            profile.confirm(&x, &w, true)?;
                            authority_live()?;
                            Ok(port)
                        })();
                        match check {
                            Ok(port) => Ok((x, w, info, profile, port)),
                            Err(e) => {
                                let cleanup = cleanup_failed_open(&mut owned, &x, &w, &e);
                                Err((e, cleanup))
                            }
                        }
                    }
                };
                let (x, w, info, profile, port) = match outcome {
                    Ok(opened) => opened,
                    Err((e, Ok(_))) => return Err(e),
                    Err((e, Err(clean))) => {
                        self.keep_custody(id, owned, true, None);
                        return Err(Fault::cleanup(format!("{e}; {clean}")));
                    }
                };
                let mut b = Binding::new(x, w, Some(owned));
                b.visual = Some(Visual {
                    run: run.clone(),
                    publication: None,
                });
                b.fixture = Some(Fixture {
                    origin,
                    entry: url,
                    profile,
                    port,
                    document: None,
                });
                let out = self.publish(n, b, info, id.clone());
                if let Err(e) = authority_live().and_then(|()| self.start_run(&run, &id)) {
                    self.close(&id, true, None).map_err(Fault::cleanup)?;
                    return Err(e);
                }
                Ok(out)
            }
            OpenProgram(q) => self.open_program(*q),
            FocusProgram {
                session,
                host,
                control_epoch,
            } => {
                require(host == self.incarnation, "foreign_host")?;
                self.binding(&session)?.focus_program(control_epoch)
            }
            ProgramWindow { session, frame } => self.binding(&session)?.program_window(&frame),
            ProgramEditable { session, frame } => self.binding(&session)?.program_editable(&frame),
            Issue { session, frame } => self.binding(&session)?.issue(&frame),
            Propose { .. } | Rejoin { .. } => Err(Fault::refuse("proposal_requires_journal")),
            Open { display, seed } => {
                self.admit_owned()?;
                require(self.live.len() < 8, "session_limit")?;
                require(seed.len() <= 4096, "invalid_seed")?;
                let id = token()?;
                let n = x11::display_number(&display)?;
                let mut owned = Owned::new(&self.work, n)?;
                match owned.open(&seed).and_then(|(x, w, v)| {
                    watch(&x, w.xid)?;
                    authority_live()?;
                    Ok((x, w, v))
                }) {
                    Ok((x, w, info)) => {
                        Ok(self.publish(n, Binding::new(x, w, Some(owned)), info, id))
                    }
                    Err(e) => match owned.rollback() {
                        Ok(receipt) => {
                            let mut e = e;
                            e.detail = receipt.to_string();
                            Err(e)
                        }
                        Err(clean) => {
                            self.keep_custody(id, owned, true, None);
                            Err(Fault::cleanup(clean))
                        }
                    },
                }
            }
            Attach {
                display,
                xauthority,
                xid,
                pid,
                start_time,
                browser,
                ax,
            } => self.attach(
                Surface {
                    display,
                    xauthority,
                    xid,
                    pid,
                    start_time,
                },
                browser,
                ax,
                None,
                None,
            ),
            ProviderAttach(registration) => {
                use crate::provider::{Adapter, Registration::*};
                match *registration {
                    X11Atspi {
                        surface,
                        ax,
                        required,
                    } => self.attach(
                        surface,
                        None,
                        Some(Box::new(ax)),
                        Some(Agreement::new(Adapter::X11Atspi, required, false)?),
                        None,
                    ),
                    RemoteViewer {
                        surface,
                        viewer,
                        required,
                    } => self.attach(
                        surface,
                        None,
                        None,
                        Some(Agreement::new(
                            Adapter::RemoteViewer,
                            required,
                            viewer.bridge.is_some(),
                        )?),
                        Some(viewer),
                    ),
                }
            }
            ViewStatus { session } => {
                let mut b = self.binding(&session)?;
                // A program reports the epoch after the focus moves its display has seen; a
                // refusal here returns on its next operation.
                if b.program.is_some() {
                    let _ = b.refresh();
                }
                let windows = b
                    .dead
                    .program
                    .is_some()
                    .then(|| b.window_status())
                    .transpose()?;
                let mut status = json!({"host":self.incarnation,"session":session,"holder":b.holder_name(),"control_epoch":b.control,
                 "frames":b.view_releases+u64::from(b.view_credit.is_some()),"charged_bytes":b.view_bytes,
                 "peak_charged_bytes":b.view_peak,"released":b.view_releases});
                if b.uncertain && matches!(b.holder, Holder::Ai) {
                    status["input_fenced"] = json!(true);
                }
                if let Holder::Human { epoch, .. } = &b.holder {
                    status["human_take_epoch"] = json!(epoch);
                }
                if let Some((take, returned)) = b.human_return {
                    status["human_return"] = json!({"take_epoch":take,"control_epoch":returned});
                }
                if let Some(provider) = &b.provider {
                    status["provider"] = json!(provider);
                }
                if let Some(windows) = windows {
                    status["program_windows"] = windows;
                }
                Ok((status, vec![]))
            }
            HumanControl { .. } | HumanInput { .. } => {
                Err(Fault::refuse("invalid_control_channel"))
            }
            ViewCapture { .. }
            | Capture { .. }
            | ObserveProfile { .. }
            | BrowserObserve { .. }
            | ObserveLink { .. }
            | CaptureGuest { .. }
            | ObserveViewerWidget { .. }
            | ObserveCheckbox { .. }
            | GroundPublication { .. }
            | Elements { .. }
            | Storage { .. } => {
                let (session, kind) = op.observation_kind().unwrap();
                self.observation(session, kind)?(None)
            }
            Type {
                session,
                frame,
                text,
            } => self.input(&session, &frame, Gesture::Text(text)),
            Key {
                session,
                frame,
                chord,
            } => {
                // Session.key also carries Program window selection over the existing binding.
                if let Some(index) = chord.strip_prefix("select_window:") {
                    let index = index
                        .parse()
                        .map_err(|_| Fault::refuse("invalid_window_index"))?;
                    return self.binding(&session)?.select_program_window(&frame, index);
                }
                if matches!(chord.as_str(), "ctrl+n" | "ctrl+shift+n") {
                    let mut b = self.binding(&session)?;
                    require(b.dead.program.is_some(), "unsupported_chord")?;
                    let keys = if chord == "ctrl+n" {
                        vec![0xffe3, 0x6e]
                    } else {
                        vec![0xffe3, 0xffe1, 0x6e]
                    };
                    let (mut ack, bytes) = b.act(&frame, &Gesture::Chord(keys))?;
                    ack["xid"] = json!(b.w.xid);
                    return Ok((ack, bytes));
                }
                require(chord == "ctrl+s", "unsupported_chord")?;
                self.input(&session, &frame, Gesture::Save)
            }
            Close { .. } | Detach { .. } => unreachable!(),
            Cancel { session, frame } => {
                let mut b = self.binding(&session)?;
                require(
                    b.grant.as_ref().is_some_and(|(id, _)| id == &frame),
                    "already_terminal",
                )?;
                b.revoke();
                Ok((json!({"cancelled":frame}), vec![]))
            }
            Release { .. } => Err(Fault::refuse("invalid_credit_channel")),
        }
    }
    pub(crate) fn observation(
        &self,
        session: String,
        kind: Observation,
    ) -> Result<impl FnOnce(Option<Instant>) -> Result<Output> + use<>> {
        let binding = self
            .live
            .get(&session)
            .map(|e| e.binding.clone())
            .ok_or_else(|| Fault::refuse("retired_session"))?;
        let host = self.incarnation.clone();
        let deadline = AuthorityDeadline::admit(Kind::Ordinary);
        Ok(move |end: Option<Instant>| {
            let deadline = end.map_or(deadline, |end| {
                deadline.limit(AuthorityDeadline::before_completion(deadline.budget, end))
            });
            let _scope = deadline.enter();
            let mut b = if kind == Observation::View {
                binding.try_lock().map_err(|error| match error {
                    TryLockError::WouldBlock => Fault::refuse("session_busy"),
                    error => Fault::runtime(error),
                })?
            } else {
                deadline_lock(&binding)?
            };
            authority_live()?;
            if let Some(provider) = &b.provider {
                let capability = match kind {
                    Observation::View | Observation::Frame => Capability::PackedRgb,
                    Observation::Checkbox => Capability::ObserveCheckbox,
                    Observation::Guest => Capability::GuestFrame,
                    Observation::ViewerWidget => Capability::ObserveViewerWidget,
                    _ => return Err(Fault::refuse("unsupported_capability")),
                };
                require(provider.allows(capability), "unsupported_capability")?;
                b.revoke();
            }
            if kind == Observation::View {
                require(b.view_credit.is_none(), "view_credit_exhausted")?;
                let out = b.sample(&session, &host, true)?;
                b.view_bytes = out.1.len();
                b.view_peak = b.view_peak.max(b.view_bytes);
                b.view_credit = Some(out.0["frame_id"].as_str().unwrap().into());
                return Ok(out);
            }
            b.holder.ai()?;
            if let Observation::GroundPublication(id) = &kind {
                return b.ground_publication(id).map(|v| (v, vec![]));
            }
            if let Observation::Fixture(frame, read) = &kind {
                let view = b.fixture_read(*frame, read)?;
                authority_live()?;
                return Ok((view, vec![]));
            }
            if let Observation::OwnedBrowser(frame) = &kind {
                return b.browser_observe(frame).map(|v| (v, vec![]));
            }
            if kind == Observation::Frame {
                if let Some(ax) = &mut b.ax {
                    ax.revoke();
                }
                if b.profile.is_some() {
                    return b.capture(&session, &host);
                }
                return b.observe(&session, &host);
            }
            if matches!(kind, Observation::ViewerWidget | Observation::Guest) {
                require(!b.retired, "retired_session")?;
                require(!b.uncertain, "delivery_uncertain")?;
                let viewer = b
                    .viewer
                    .as_ref()
                    .ok_or_else(|| Fault::refuse("viewer_required"))?;
                if kind == Observation::Guest {
                    require(b.credits.len() < 2, "frame_credit_exhausted")?;
                }
                require_child_room(viewer_observe_cap(&viewer.registration))?;
                let mut published_sequence = None;
                let result: Result<Output> = (|| {
                    let widget = b.viewer_guard()?;
                    let Binding {
                        w,
                        viewer,
                        sequence,
                        provider,
                        ..
                    } = &mut *b;
                    let viewer = viewer
                        .as_mut()
                        .ok_or_else(|| Fault::refuse("viewer_required"))?;
                    let out = if kind == Observation::Guest {
                        let next = sequence
                            .checked_add(1)
                            .ok_or_else(|| Fault::refuse("sequence_exhausted"))?;
                        require_child_room(Duration::from_secs(3))?;
                        let out = viewer.publish(
                            &session,
                            &host,
                            w,
                            next,
                            provider
                                .as_ref()
                                .is_some_and(|p| p.allows(Capability::GuestGesture)),
                        )?;
                        published_sequence = Some(next);
                        out
                    } else {
                        (widget, vec![])
                    };
                    b.viewer_guard()?;
                    authority_live()?;
                    if let Some(next) = published_sequence {
                        b.sequence = next;
                        b.credits.insert(out.0["frame_id"].as_str().unwrap().into());
                    }
                    Ok(out)
                })();
                if let Err(e) = &result {
                    if e.code != "deadline" {
                        b.retire();
                    } else if published_sequence.is_some() {
                        b.viewer.as_mut().unwrap().revoke();
                    }
                }
                return result;
            }
            require(!b.uncertain && !b.retired, "delivery_uncertain")?;
            if kind == Observation::Profile {
                b.refresh()?;
                let before = (b.geometry, b.control);
                let projection = b.project()?;
                b.refresh()?;
                same_publication(before, (b.geometry, b.control))?;
                authority_live()?;
                return Ok((projection, vec![]));
            }
            if kind == Observation::Checkbox {
                b.refresh()?;
                let epoch = (b.geometry, b.control);
                require_child_room(Duration::from_secs(3))?;
                let Binding { x, w, ax, .. } = &mut *b;
                let mut view = ax
                    .as_mut()
                    .ok_or_else(|| Fault::refuse("ax_required"))?
                    .observe(x, w, epoch)?;
                b.refresh()?;
                if let Err(e) =
                    same_publication(epoch, (b.geometry, b.control)).and_then(|()| authority_live())
                {
                    b.revoke();
                    return Err(e);
                }
                if b.provider
                    .as_ref()
                    .is_some_and(|p| !p.allows(Capability::ToggleWithEffect))
                {
                    b.revoke();
                    view["target"] = Value::Null;
                    view["element_id"] = Value::Null;
                }
                b.grant = view["target"]
                    .as_str()
                    .map(|_| (view["frame"].as_str().unwrap().into(), epoch));
                return Ok((view, vec![]));
            }
            require(b.profile.is_none(), "observation_only")?;
            let Binding { x, w, browser, .. } = &mut *b;
            let browser = browser
                .as_mut()
                .ok_or_else(|| Fault::refuse("browser_required"))?;
            require_child_room(Duration::from_secs(2))?;
            let view = browser.observe(x, w)?;
            authority_live()?;
            Ok((view, vec![]))
        })
    }
    pub(crate) fn release_credit(
        &self,
        id: &str,
        frame: String,
    ) -> Result<impl FnOnce() -> Result<Output> + use<>> {
        let binding = self
            .live
            .get(id)
            .map(|e| e.binding.clone())
            .ok_or_else(|| Fault::refuse("retired_session"))?;
        Ok(move || {
            let mut b = binding.lock().map_err(Fault::runtime)?;
            if b.view_credit.as_ref() == Some(&frame) {
                b.view_credit = None;
                b.view_bytes = 0;
                b.view_releases += 1;
            } else {
                release(&mut b.credits, &frame)?;
            }
            if b.provider.is_some() {
                b.revoke();
            }
            Ok((json!({"released":frame}), vec![]))
        })
    }
    fn binding(&self, id: &str) -> Result<MutexGuard<'_, Binding>> {
        self.live
            .get(id)
            .ok_or_else(|| Fault::refuse("retired_session"))?
            .binding
            .try_lock()
            .map_err(|_| Fault::refuse("session_busy"))
    }
    pub(crate) fn job(&self, p: &Proposal) -> Job {
        Job {
            ledger: self.ledger.clone(),
            binding: self.live.get(&p.session).map(|e| e.binding.clone()),
            host: self.incarnation.clone(),
            deadline: AuthorityDeadline::admit(Kind::Ordinary),
        }
    }
    fn input(&mut self, s: &str, f: &str, g: Gesture) -> Result<Output> {
        let mut b = self.binding(s)?;
        require(
            b.editor.is_none() && (b.visual.is_none() || b.owned_browser.is_some()),
            "act_requires_proposal",
        )?;
        b.act(f, &g)
    }
    pub fn uncertain(&mut self, session: &str) {
        if let Some(binding) = self.live.get(session) {
            let mut b = binding
                .binding
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            b.uncertain = true;
            b.revoke();
        }
    }
    fn check_close(&self, id: &str, owned: bool, epoch: u64) -> Result<()> {
        if let Some(entry) = self.live.get(id) {
            require(entry.owned == owned, "wrong_custody")?;
            let b = self.binding(id)?;
            return require(
                (b.holder_name() == "ai" || (!owned && b.holder_name() == "fenced"))
                    && b.control == epoch,
                "stale_lease",
            );
        }
        if let Some(pending) = self.pending.get(id) {
            require(owned, "wrong_custody")?;
            return require(pending.close_epoch == Some(epoch), "stale_lease");
        }
        let retired = self
            .retired
            .iter()
            .find(|item| item.session == id)
            .ok_or_else(|| Fault::refuse("retired_session"))?;
        require(retired.owned == owned, "wrong_custody")?;
        let epoch_at_close = retired
            .close_epoch
            .or_else(|| {
                retired
                    .receipt
                    .as_ref()
                    .ok()?
                    .get("control_epoch")?
                    .as_u64()
            })
            .ok_or_else(|| Fault::refuse("retired_session"))?;
        require(epoch_at_close == epoch, "stale_lease")
    }
    pub(crate) fn close(&mut self, s: &str, owned: bool, epoch: Option<u64>) -> Result<Output> {
        // Custody recovery and a checked close outlive an ordinary work cutoff.
        // In that case avoid graceful profile notification on the expiring X11 lane.
        let expired = authority_live().is_err();
        let _scope = DeadlineGuard(DEADLINE.replace(None));
        if let Some(epoch) = epoch {
            self.check_close(s, owned, epoch)?;
        }
        if let Some(retired) = self.retired.iter().find(|item| item.session == s) {
            require(retired.owned == owned, "wrong_custody")?;
            return retired.receipt.clone().map(|v| (v, vec![]));
        }
        if self.pending.contains_key(s) {
            require(owned, "wrong_custody")?;
            let mut pending = self.pending.remove(s).unwrap();
            let receipt = if pending.remove_staging {
                pending.env.rollback()
            } else {
                pending.env.close()
            }
            .map_err(Fault::cleanup);
            if receipt.is_err()
                && self.keep_custody(
                    s.into(),
                    pending.env,
                    pending.remove_staging,
                    pending.close_epoch,
                )
            {
                return receipt.map(|v| (v, vec![]));
            }
            return self.remember_close(s, true, pending.close_epoch, receipt);
        }
        let mut b = self.binding(s)?;
        require(b.owned.is_some() == owned, "wrong_custody")?;
        // Keep CDP through live sampling and window notification. EOF then gives
        // Chrome a chance to exit before waiting for profile idle and draining the group.
        let owned_browser = b.owned_browser.take();
        b.retire();
        let fixture = b.fixture.take();
        let view_owner = b.view.owner.take();
        let release_cdp = move || {
            drop(owned_browser);
            drop(fixture);
            drop(view_owner);
        };
        let result = if let Some(mut env) = b.owned.take() {
            let result = if expired && env.is_profile() {
                release_cdp();
                env.rollback()
            } else {
                env.finish_with(&b.x, &b.w, release_cdp)
            };
            result.map_err(|e| (env, e))
        } else {
            release_cdp();
            Ok(json!({"detached":b.w, "control_epoch":b.control}))
        };
        drop(b);
        self.live.remove(s);
        match result {
            Ok(receipt) => self.remember_close(s, owned, epoch, Ok(receipt)),
            Err((env, e)) => {
                let remove_staging = env.is_profile() || env.is_program();
                let fault = Fault::cleanup(e);
                if self.keep_custody(s.into(), env, remove_staging, epoch) {
                    return Err(fault);
                }
                self.remember_close(s, owned, epoch, Err(fault))
            }
        }
    }

    fn keep_custody(
        &mut self,
        id: String,
        env: Owned,
        remove_staging: bool,
        close_epoch: Option<u64>,
    ) -> bool {
        if env.has_custody(remove_staging) {
            self.pending.insert(
                id,
                Pending {
                    close_epoch,
                    env,
                    remove_staging,
                },
            );
            return true;
        }
        false
    }

    fn remember_close(
        &mut self,
        s: &str,
        owned: bool,
        close_epoch: Option<u64>,
        receipt: Result<Value>,
    ) -> Result<Output> {
        if self.retired.len() == 128 {
            self.retired.pop_front();
        }
        self.retired.push_back(Retired {
            session: s.into(),
            owned,
            close_epoch,
            receipt: receipt.clone(),
        });
        receipt.map(|v| (v, vec![]))
    }

    fn admit_owned(&mut self) -> Result<()> {
        authority_live()?;
        if self.live.len() + self.pending.len() >= 8 {
            let _ = self.retry_rollback();
        }
        authority_live()?;
        require(self.live.len() + self.pending.len() < 8, "session_limit")
    }

    fn retry_rollback(&mut self) -> Result<()> {
        let mut first = None;
        for id in self.pending.keys().cloned().collect::<Vec<_>>() {
            if let Err(e) = self.close(&id, true, None) {
                first.get_or_insert(e);
            }
        }
        first.map_or(Ok(()), Err)
    }
    pub fn shutdown(&mut self) -> Result<()> {
        let mut first = None;
        let retry = self.retry_rollback();
        for id in self.live.keys().cloned().collect::<Vec<_>>() {
            if let Err(e) = self.close(&id, self.live[&id].owned, None) {
                first.get_or_insert(e);
            }
        }
        first.map_or(retry, Err)
    }
}

pub(crate) enum Gesture {
    /// Editor typing: Ctrl+End, then the text appended at end of document.
    Text(String),
    /// Visual typing at the guest's caret, without moving it first.
    VisualText(String),
    Save,
    Chord(Vec<u32>),
    Click(u16, u16),
    Pointer(PointerAction),
    Copy,
    Paste(String),
}
struct Editor {
    run: String,
    doc: Document,
    disk: String,
    publication: Option<Frame>,
    projection: Option<Value>,
    targets: Option<Value>,
}
impl Binding {
    fn observe(&mut self, session: &str, host: &str) -> Result<Output> {
        self.observe_with(session, host, Document::buffer)
    }
    fn observe_with(
        &mut self,
        session: &str,
        host: &str,
        mut buffer: impl FnMut(&Frame, &[u8], &str) -> Result<Value>,
    ) -> Result<Output> {
        require(!self.retired, "retired_session")?;
        require(self.browser.is_none(), "structured_observation_required")?;
        if self.editor.is_none() {
            return self.capture(session, host);
        }
        let until = child_deadline(4.0, Duration::from_secs(2));
        let out = with_child_deadline(until, || {
            loop {
                authority_live()?;
                let out = self.capture(session, host)?;
                let editor = self.editor.as_mut().expect("owned editor");
                let f = editor
                    .publication
                    .as_ref()
                    .expect("captured editor publication");
                if let Some(proof) = &mut editor.projection
                    && proof["sha256"] == f.sha256
                    && proof["geometry_epoch"] == f.geometry_epoch
                    && proof["text"] == editor.doc.expected.trim_end_matches('\n')
                {
                    proof["frame_id"] = json!(f.frame_id);
                    proof["sequence"] = json!(f.sequence);
                    return Ok(out);
                }
                match buffer(f, &out.1, &editor.doc.expected) {
                    Ok(proof) => {
                        editor.projection = Some(proof);
                        return Ok(out);
                    }
                    Err(e) => {
                        release(&mut self.credits, &f.frame_id)?;
                        self.grant.take();
                        if e.code != "buffer_mismatch" || !retry_poll(until) {
                            return Err(e);
                        }
                    }
                }
            }
        });
        out.map_err(|error| {
            if error.code == CHILD_DEADLINE {
                Fault::refuse("buffer_mismatch")
            } else {
                error
            }
        })
    }
    fn issue(&mut self, frame: &str) -> Result<Output> {
        self.holder.ai()?;
        require(self.editor.is_some(), "act_owned_only")?;
        self.refresh()?;
        x11::focus(&self.x, self.w.xid)?;
        let editor = self
            .editor
            .as_mut()
            .ok_or_else(|| Fault::refuse("act_owned_only"))?;
        require(
            self.grant.as_ref() == Some(&(frame.into(), (self.geometry, self.control)))
                && !self.uncertain,
            "invalid_grant",
        )?;
        let proof = editor
            .projection
            .as_ref()
            .filter(|v| v["frame_id"] == frame)
            .ok_or_else(|| Fault::refuse("missing_projection"))?;
        let mut table = json!({});
        for kind in ["type", "key", "wait", "done"] {
            table[kind] = json!({"target":token()?,"element_id":match kind {"type"=>Some("editor.text"),"key"=>Some("editor.save"),_=>None}});
        }
        editor.targets = Some(table.clone());
        Ok((json!({"targets":table,"observation":proof}), vec![]))
    }
}
pub(crate) struct Job {
    ledger: Arc<Ledger>,
    binding: Option<Arc<Mutex<Binding>>>,
    host: String,
    deadline: AuthorityDeadline,
}

fn bound_editable_reply(reply: &mut Value) -> Result<()> {
    if reply["terminal"]["effect"].get("editable").is_some()
        && serde_json::to_vec(reply)?.len() > crate::ipc::result_room()
    {
        let count = reply["terminal"]["dispatch_count"].take();
        reply["terminal"] =
            json!({"status":"unknown","dispatch_count":count,"reason":"ax_text_extent"});
    }
    Ok(())
}

impl Job {
    fn proposal_history(
        &self,
        p: &Proposal,
        browser: Option<bool>,
        rejoin: bool,
    ) -> Result<(History, bool)> {
        if p.decision.action.raster() && browser != Some(false) {
            // Browser callers can reuse a run ID across sessions. Include the
            // session so rejoin can find the receipt even after close.
            let key = format!(
                "browser-{}",
                frame::digest(format!("{}:{}", p.run, p.session).as_bytes())
            );
            match self.ledger.read(&key) {
                Ok(history) => return Ok((history, false)),
                Err(e) if e.code == "journal_unavailable" => {}
                Err(e) => return Err(e),
            }
            if browser == Some(true) {
                require(!rejoin, "unknown_proposal")?;
                self.ledger.check_unused(&key)?;
                return Ok((
                    History {
                        run: key,
                        session: p.session.clone(),
                        host: self.host.clone(),
                        entries: vec![],
                    },
                    true,
                ));
            }
        }
        Ok((self.ledger.read(&p.run)?, false))
    }

    pub(crate) fn run(self, mut p: Proposal, rejoin: bool) -> Result<Output> {
        let _scope = self.deadline.enter();
        authority_live()?;
        let click = p.decision.action.kind == "click";
        let raster = p.decision.action.raster();
        let mut guard = self.binding.as_deref().map(deadline_lock).transpose()?;
        let browser = guard.as_ref().map(|b| b.owned_browser.is_some());
        require(
            raster || browser != Some(true),
            "owned_browser_target_required",
        )?;
        let visual = guard.as_ref().map(|b| b.visual.is_some());
        let digest = if p.focus_program.is_some() || visual == Some(true) {
            p.normalize_visual()?
        } else {
            let normalized = if click {
                p.normalize_browser_click()
            } else {
                p.normalize()
            };
            match normalized {
                // Without a binding only a replay can answer; every route canonicalizes alike.
                Err(e) if visual.is_none() => p.normalize_visual().map_err(|_| e)?,
                digest => digest?,
            }
        };
        let (mut h, create) = self.proposal_history(&p, browser, rejoin)?;
        let answer = |terminal: Value| -> Result<Value> {
            let mut reply = json!({"run":p.run,"proposal_id":p.proposal_id,"body_sha256":digest,"original_host":p.host,"reply_host":self.host,"terminal":terminal});
            bound_editable_reply(&mut reply)?;
            Ok(reply)
        };
        if let Some(t) = h.lookup(&p.proposal_id, &digest)? {
            return Ok((answer(t)?, vec![]));
        }
        require(!rejoin, "unknown_proposal")?;
        authority_live()?;
        require(
            h.host == p.host && p.host == self.host && h.session == p.session,
            "foreign_proposal",
        )?;
        let binding = guard
            .as_mut()
            .ok_or_else(|| Fault::refuse("retired_session"))?;
        require(!binding.retired, "retired_session")?;
        require(binding.profile.is_none(), "observation_only")?;
        require(
            p.focus_program.is_none() || binding.program.is_some() && visual == Some(true),
            "unsupported_action",
        )?;
        require(
            !raster
                || (binding.program.is_some() || binding.owned_browser.is_some())
                    && visual == Some(true),
            "unsupported_action",
        )?;
        let guest = matches!(p.decision.action.kind.as_str(), "guest_click" | "guest_key");
        if let Some(viewer) = &binding.viewer {
            require(viewer.registration.run == p.run, "foreign_run")?;
            require(guest, "unsupported_action")?;
            require(
                binding
                    .provider
                    .as_ref()
                    .is_some_and(|v| v.allows(Capability::GuestGesture)),
                "unsupported_capability",
            )?;
        } else {
            require(!guest, "viewer_required")?;
            require(
                binding.editor.as_ref().is_some_and(|e| e.run == p.run)
                    || binding.visual.as_ref().is_some_and(|v| v.run == p.run)
                    || binding.browser.as_ref().is_some_and(|b| b.run == p.run)
                    || binding
                        .ax
                        .as_ref()
                        .is_some_and(|a| a.registration.run == p.run),
                "foreign_run",
            )?;
            require(
                binding.visual.is_some()
                    || click == (binding.browser.is_some() || binding.ax.is_some()),
                "unsupported_action",
            )?;
            if let Some(provider) = &binding.provider {
                require(
                    provider.allows(Capability::ToggleWithEffect),
                    "unsupported_capability",
                )?;
            }
        }
        binding.holder.ai()?;
        let guest_intent = if guest {
            h.settled()?;
            require(!binding.uncertain, "delivery_uncertain")?;
            let result = binding.viewer_guard().and_then(|_| {
                require_child_room(Duration::from_secs(3))?;
                let w = binding.w.clone();
                binding.viewer.as_mut().unwrap().prepare(&p, &w)
            });
            if result.as_ref().is_err_and(|e| e.code != "deadline") {
                binding.retire();
            }
            Some(result?)
        } else {
            None
        };
        h.admit(&p, &digest)?;
        require(!binding.uncertain, "delivery_uncertain")?;
        authority_live()?;
        let start = Instant::now();
        self.ledger.write(&h, create)?;
        let sync_ns = ns(start);
        let mut observation = json!({"dispatch_count":0,"journal_sync_ns":sync_ns,"admitted_mono_ns":crate::action::mono_ns()});
        let result = if let Err(expired) = authority_live() {
            Err(expired)
        } else if let Some(intent) = guest_intent {
            let w = binding.w.clone();
            let result = binding
                .viewer_guard()
                .and_then(|_| {
                    // Gesture has three seconds, followed by a two-second poll
                    // window whose last raster call can run for three seconds.
                    require_child_room(Duration::from_secs(8))?;
                    binding
                        .viewer
                        .as_ref()
                        .unwrap()
                        .deliver(&p, &w, intent, &mut observation)
                })
                .and_then(|_| binding.viewer_guard().map(drop));
            if result.as_ref().is_err_and(|e| e.code != "deadline") {
                binding.retire();
            }
            result
        } else if let Some(mut visual) = binding.visual.take() {
            let result = visual.execute(binding, &p, &mut observation);
            binding.visual = Some(visual);
            result
        } else if let Some(mut editor) = binding.editor.take() {
            let result = editor.execute(binding, &p, &mut observation);
            binding.editor = Some(editor);
            result
        } else if binding.ax.is_some() {
            require_child_room(Duration::from_secs(3)).and_then(|()| {
                let mut ax = binding.ax.take().unwrap();
                binding.grant = None;
                let result = ax.execute(&p, &mut observation, binding.w.pid, |r| {
                    binding.refresh()?;
                    r.window(&binding.x, &binding.w)?;
                    authority_live()?;
                    Ok((binding.geometry, binding.control))
                });
                binding.ax = Some(ax);
                result
            })
        } else {
            let Binding { x, w, browser, .. } = &mut **binding;
            require_child_room(Duration::from_secs(3)).and_then(|()| {
                browser
                    .as_mut()
                    .ok_or_else(|| Fault::refuse("browser_required"))?
                    .execute(x, w, &p, &mut observation)
            })
        };
        match result.and_then(|()| authority_live()) {
            Ok(()) if observation["status"] == "unproved" => {}
            Ok(()) => observation["status"] = json!("settled"),
            Err(e) => {
                observation["status"] = json!(if observation["dispatch_count"] == 0 {
                    "refused"
                } else {
                    "unknown"
                });
                observation["reason"] = json!(e.code);
            }
        }
        let mut reply = answer(observation)?;
        if let Some(timing) = native_timing() {
            reply["terminal"]["_native_timing"] = timing;
            if serde_json::to_vec(&reply)?.len() > crate::ipc::result_room() {
                reply["terminal"]
                    .as_object_mut()
                    .unwrap()
                    .remove("_native_timing");
            }
        }
        let terminal = &reply["terminal"];
        if terminal["status"] == "unknown" {
            binding.uncertain = true;
            binding.revoke();
        }
        h.entries.last_mut().expect("admitted entry").terminal = Some(terminal.clone());
        if let Err(e) = self.ledger.write(&h, false) {
            binding.uncertain = true;
            binding.revoke();
            return Err(e);
        }
        Ok((reply, vec![]))
    }
}
pub(crate) fn retry_poll(until: Instant) -> bool {
    retry_named_poll(until, "poll_wait")
}

fn retry_named_poll(until: Instant, stage: &'static str) -> bool {
    let until = DEADLINE.get().map_or(until, |d| until.min(d.end()));
    let Some(remaining) = until.checked_duration_since(Instant::now()) else {
        return false;
    };
    timed(stage, || {
        std::thread::sleep(remaining.min(Duration::from_millis(25)))
    });
    Instant::now() < until
}

fn settle_retry(until: Instant) -> Result<bool> {
    let retry = retry_poll(until);
    if !retry {
        match authority_live() {
            Err(error) if error.code != CHILD_DEADLINE => return Err(error),
            _ => {}
        }
    }
    Ok(retry)
}

impl Editor {
    fn execute(&mut self, b: &mut Binding, p: &Proposal, record: &mut Value) -> Result<()> {
        let a = &p.decision.action;
        let table = self
            .targets
            .as_ref()
            .ok_or_else(|| Fault::refuse("target_not_issued"))?;
        let grant = &table[&a.kind];
        require(
            grant["target"] == p.target && grant["element_id"].as_str() == a.element_id.as_deref(),
            "invalid_target",
        )?;
        let before = self
            .publication
            .as_ref()
            .ok_or_else(|| Fault::refuse("missing_publication"))?;
        b.refresh()?;
        x11::focus(&b.x, b.w.xid)?;
        require(
            b.grant.as_ref() == Some(&(p.frame.clone(), (b.geometry, b.control)))
                && before.host == p.host
                && before.session == p.session
                && before.frame_id == p.frame
                && before.sequence == b.sequence
                && before.geometry_epoch == b.geometry
                && before.control_epoch == b.control,
            "stale_target",
        )?;
        p.check_extent(before.width, before.height)?;
        record["before"] = json!(before);
        match a.kind.as_str() {
            "wait" | "done" => {
                if a.kind == "wait" {
                    authority_sleep(Duration::from_millis(a.ms.unwrap_or(0).into()))?;
                } else {
                    let (bytes, proof) = self.doc.read()?;
                    require(
                        bytes == self.doc.expected.as_bytes()
                            && self.doc.saved.as_ref() == Some(&proof),
                        "goal_unproved",
                    )?;
                    record["effect"] = proof;
                }
                b.grant.take();
                self.targets = None;
                return Ok(());
            }
            _ => (),
        }
        let old = self.doc.expected.clone();
        let wanted = if let Some(text) = &a.text {
            let expected = format!("{old}{text}");
            require(
                expected.len() <= 8192
                    && expected.trim_end_matches('\n') != old.trim_end_matches('\n'),
                "unobservable_edit",
            )?;
            record["prior_effect"] = self
                .projection
                .as_ref()
                .filter(|v| v["frame_id"] == before.frame_id)
                .ok_or_else(|| Fault::refuse("missing_projection"))?
                .clone();
            expected
        } else {
            let (bytes, proof) = self.doc.read()?;
            require(
                bytes == self.disk.as_bytes() && bytes != old.as_bytes(),
                "save_precondition",
            )?;
            record["prior_effect"] = proof;
            old.clone()
        };
        let dispatch = Instant::now();
        let ack = b.act(
            &p.frame,
            &a.text.clone().map_or(Gesture::Save, Gesture::Text),
        );
        if b.grant.is_none() {
            self.targets = None;
        }
        record["dispatch_ns"] = json!(ns(dispatch));
        record["dispatch_end_mono_ns"] = json!(crate::action::mono_ns());
        if ack.is_ok() || b.uncertain {
            record["dispatch_count"] = json!(1);
        }
        record["ack"] = ack?.0;
        let start = Instant::now();
        let until = child_deadline(4.0, Duration::from_secs(2));
        let mut polls = 0;
        let mut last_probe_failure = None;
        let effect = with_child_deadline(until, || -> Result<Value> {
            loop {
                authority_live()?;
                polls += 1;
                let (meta, bytes) = b.capture(&p.session, &p.host)?;
                b.grant.take();
                let f: Frame = serde_json::from_value(meta)?;
                release(&mut b.credits, &f.frame_id)?;
                require(
                    f.sequence > before.sequence
                        && f.geometry_epoch == before.geometry_epoch
                        && f.control_epoch == before.control_epoch + 1
                        && f.xid == before.xid
                        && f.pid == before.pid
                        && f.start_time == before.start_time,
                    "unjoined_effect",
                )?;
                let probe = if a.kind == "type" {
                    Document::buffer(&f, &bytes, &wanted)
                } else {
                    self.doc.read().and_then(|(disk, proof)| {
                        require(disk == wanted.as_bytes(), "saved_bytes_missing")?;
                        Ok(proof)
                    })
                };
                match probe {
                    Ok(v) => {
                        b.refresh()?;
                        x11::focus(&b.x, b.w.xid)?;
                        authority_live()?;
                        require(
                            b.geometry == f.geometry_epoch && b.control == f.control_epoch,
                            "unjoined_effect",
                        )?;
                        record["after"] = json!(f);
                        break Ok(v);
                    }
                    Err(e)
                        if matches!(
                            e.code.as_str(),
                            "buffer_mismatch" | "saved_bytes_missing" | "unstable_document"
                        ) && settle_retry(until)? =>
                    {
                        last_probe_failure = Some(e);
                    }
                    Err(e) => break Err(e),
                }
            }
        });
        record["effect_wait_ns"] = json!(ns(start));
        record["settle_end_mono_ns"] = json!(crate::action::mono_ns());
        record["polls"] = json!(polls);
        let proof = effect.map_err(|error| {
            if error.code == CHILD_DEADLINE {
                last_probe_failure.unwrap_or_else(|| Fault::refuse("deadline"))
            } else {
                error
            }
        })?;
        self.doc.expected = wanted;
        self.doc.saved = if a.kind == "key" {
            self.disk = self.doc.expected.clone();
            Some(proof.clone())
        } else {
            None
        };
        record["effect"] = proof;
        Ok(())
    }
}
/// The owned Chrome fixture: its admitted origin and entry, launch candidate and CDP pipe.
struct Fixture {
    origin: String,
    entry: String,
    profile: crate::profile::Candidate,
    port: ProfilePort,
    // The entry document the current visual publication was captured on.
    document: Option<Value>,
}
struct OwnedBrowser {
    profile: crate::profile::Candidate,
    port: ProfilePort,
    publication: Option<BrowserPublication>,
    _clone_receipt: Option<Value>,
    click: bool,
    type_text: bool,
    key: bool,
    identity: String,
    serial: u64,
    current_document: Option<OwnedDocument>,
}

fn owned_cdp_deadline(port: &mut ProfilePort) -> Result<()> {
    authority_live()?;
    port.owned_deadline();
    Ok(())
}

impl OwnedBrowser {
    fn proves_raster(
        &mut self,
        x: &X,
        w: &Witness,
        frame: &str,
        proof: &BrowserRasterReadback,
    ) -> Result<bool> {
        let at = self
            .publication
            .as_ref()
            .filter(|at| at.frame == frame)
            .ok_or_else(|| Fault::refuse("unjoined_effect"))?;
        self.port
            .prove_raster_readback((&self.profile, x, w), &at.document, proof)
    }

    fn document_id(&mut self, document: &OwnedDocument) -> Result<String> {
        if self.current_document.as_ref() != Some(document) {
            self.port.clear_clipboard();
            self.serial = self
                .serial
                .checked_add(1)
                .ok_or_else(|| Fault::refuse("epoch_exhausted"))?;
            self.current_document = Some(document.clone());
        }
        Ok(frame::digest(
            format!("{}:{}", self.identity, self.serial).as_bytes(),
        ))
    }
}

struct BrowserPublication {
    frame: String,
    document: OwnedDocument,
    dialog: Option<JavaScriptDialog>,
    dialog_observed: bool,
    document_id: String,
    world_revision: u64,
    popups: Vec<x11::SurfaceRect>,
    fields: Option<Vec<BrowserField>>,
}

impl BrowserPublication {
    fn field(&self, id: &str) -> Result<&BrowserField> {
        self.fields
            .as_ref()
            .and_then(|fields| fields.iter().find(|field| field.row["id"] == id))
            .ok_or_else(|| Fault::refuse("stale_browser_target"))
    }
}

fn browser_input_cap(input: &BrowserInput, field: Option<&BrowserField>) -> Duration {
    // Reserve room for the dispatch and its successor proof before spending
    // the publication. Each phase separately clamps its CDP calls.
    let seconds = match input {
        BrowserInput::TabKey { .. } | BrowserInput::TabUrl { .. } => 6,
        BrowserInput::Click { .. } if field.is_some_and(|field| !field.editable()) => 9,
        BrowserInput::Key { keysym, .. }
            if field.is_some_and(BrowserField::enters)
                && (keysym.eq_ignore_ascii_case("enter")
                    || keysym.eq_ignore_ascii_case("return")) =>
        {
            9
        }
        _ => 4,
    };
    Duration::from_secs(seconds)
}

fn check_browser_raster_surface(
    popups: &[x11::SurfaceRect],
    gesture: &Gesture,
    (x, y, w, h): (u16, u16, u16, u16),
) -> Result<()> {
    let (left, top, right, bottom) = (
        i64::from(x),
        i64::from(y),
        i64::from(x) + i64::from(w),
        i64::from(y) + i64::from(h),
    );
    require(
        !popups.iter().any(|&rect| match *gesture {
            Gesture::Click(x, y) | Gesture::Pointer(PointerAction::DoubleClick((x, y))) => {
                let [l, t, r, b] = rect;
                x11::covers(rect, [x.into(), y.into()])
                    || (l < right && r > left && t < bottom && b > top)
            }
            _ => true,
        }),
        "unproved_browser_popup",
    )
}

fn check_observed_browser_text_surface(
    popups: &[x11::SurfaceRect],
    field: &BrowserField,
    (x, y, w, h): (u16, u16, u16, u16),
) -> Result<()> {
    let [x, y, w, h] = [x, y, w, h].map(i64::from);
    let protected = [field.bounds(), [x, y, x + w, y + h]];
    require(
        !popups.iter().any(|&[l, t, r, b]| {
            protected
                .iter()
                .any(|&[left, top, right, bottom]| l < right && r > left && t < bottom && b > top)
        }),
        "unproved_browser_popup",
    )
}

fn check_browser_text_surface(
    x: &X,
    w: &Witness,
    popups: &[x11::SurfaceRect],
    field: &BrowserField,
    (x0, y0, width, height): (u16, u16, u16, u16),
) -> Result<()> {
    let [x0, y0, width, height] = [x0, y0, width, height].map(i64::from);
    crate::cdp::check_browser_text_surface(
        x,
        w,
        popups,
        &[field.bounds(), [x0, y0, x0 + width, y0 + height]],
    )
}

fn browser_actions(
    click: bool,
    type_text: bool,
    key: bool,
    field: &BrowserField,
) -> Vec<&'static str> {
    if field.editable() && field.row["focused"] == true {
        [
            type_text.then_some("type"),
            (key && field.enters()).then_some("key"),
        ]
        .into_iter()
        .flatten()
        .collect()
    } else {
        click.then_some("click").into_iter().collect()
    }
}

fn loaded(proof: &Value) -> Value {
    json!([proof["target_id"], proof["document"], proof["loader"]])
}
/// The loopback origin of an entry URL without userinfo, query or fragment.
fn fixture_origin(url: &str) -> Result<String> {
    let rest = url.strip_prefix("http://127.0.0.1:").unwrap_or_default();
    let (port, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    require(
        url.len() <= 2048
            && (1..=5).contains(&port.len())
            && port.bytes().all(|c| c.is_ascii_digit())
            && !port.starts_with('0')
            && port.parse::<u16>().is_ok()
            && path.starts_with('/')
            && path
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"/._-~".contains(&c)),
        "invalid_arguments",
    )?;
    Ok(format!("http://127.0.0.1:{port}"))
}
type VisualPublication = (Frame, Vec<u8>, Option<(u64, Value)>);
/// The owned visual executor: one gesture on the granted frame, joined by the next capture.
struct Visual {
    run: String,
    publication: Option<VisualPublication>,
}
fn crop(rgb: &[u8], width: u16, (x, y, w, h): (u16, u16, u16, u16)) -> impl Iterator<Item = &[u8]> {
    let stride = usize::from(width) * 3;
    (usize::from(y)..usize::from(y) + usize::from(h)).map(move |row| {
        let start = row * stride + usize::from(x) * 3;
        &rgb[start..start + usize::from(w) * 3]
    })
}
#[derive(Clone, PartialEq, Eq)]
struct RasterTargetView {
    role: String,
    name: Option<String>,
    bounds: (i32, i32, i32, i32),
    focused: bool,
}

impl RasterTargetView {
    fn covers(bounds: &Value, x: u16, y: u16) -> bool {
        serde_json::from_value::<(i32, i32, i32, i32)>(bounds.clone()).is_ok_and(
            |(left, top, w, h)| {
                let (left, top) = (i64::from(left), i64::from(top));
                x11::covers(
                    [left, top, left + i64::from(w), top + i64::from(h)],
                    [x.into(), y.into()],
                )
            },
        )
    }

    fn from(target: ProgramTarget<'_>, snapshot: &ProgramSnapshot) -> Result<Self> {
        match target {
            ProgramTarget::Click(control) => {
                let index = snapshot
                    .targets
                    .iter()
                    .position(|row| row == control)
                    .ok_or_else(|| Fault::refuse("ax_target_changed"))?;
                Self::control(&snapshot.click_views()[index])
            }
            ProgramTarget::Editable(edit) => {
                let view = edit.view("");
                Ok(Self {
                    role: "editable".into(),
                    name: None,
                    bounds: serde_json::from_value(view["bounds"].clone())?,
                    focused: edit.focused,
                })
            }
        }
    }

    fn control(row: &Value) -> Result<Self> {
        let (role, name, bounds, focused) = serde_json::from_value(row.clone())?;
        Ok(Self {
            role,
            name: Some(name),
            bounds,
            focused,
        })
    }

    fn same_widget(&self, after: &Self) -> bool {
        self.role == after.role && self.name == after.name && self.bounds == after.bounds
    }
}

// Read the actual accessible receiver for the raster path. ProgramReader's
// semantic-ID hit check uses the center of the issued control.
mod raster_ax {
    use super::{Fault, RasterTargetView, Result, Witness, require, x11};
    use crate::{
        atspi::{self, ProgramAccess, call},
        ipc,
    };
    use atspi_common::{CoordType, ObjectRefOwned, Role, State, StateSet};
    use std::path::PathBuf;
    use tokio::{
        net::UnixStream,
        runtime::{Builder, Runtime},
    };
    use zbus::{AuthMechanism, Connection, zvariant::OwnedValue};

    const DB: &str = "org.freedesktop.DBus";
    const DB_PATH: &str = "/org/freedesktop/DBus";
    const ROOT: &str = "/org/a11y/atspi/accessible/root";
    const REGISTRY: &str = "org.a11y.atspi.Registry";
    const ACC: &str = "org.a11y.atspi.Accessible";
    const COMPONENT: &str = "org.a11y.atspi.Component";
    const CHANGED: &str = "ax_target_changed";

    pub(super) struct Access {
        runtime: Runtime,
        socket: PathBuf,
        bus: (u32, u64),
        registry: (u32, u64),
        image: crate::environment::FileIdentity,
    }

    #[derive(PartialEq, Eq, Clone)]
    struct Identity {
        bus: String,
        registry: String,
        app: String,
        window: String,
        path: String,
        role: Role,
    }

    #[derive(Clone)]
    pub(super) struct Receiver {
        identity: Identity,
        states: StateSet,
        pub(super) view: RasterTargetView,
    }

    impl Receiver {
        pub(super) fn same_object(&self, after: &Self) -> bool {
            self.identity == after.identity && self.view.same_widget(&after.view)
        }

        pub(super) fn proves_activation(&self, after: &Self) -> bool {
            (!self.view.focused && after.view.focused)
                || [
                    State::Checked,
                    State::Pressed,
                    State::Selected,
                    State::Expanded,
                ]
                .into_iter()
                .any(|state| self.states.contains(state) != after.states.contains(state))
        }
    }

    async fn property(bus: &Connection, app: &str, path: &str, key: &str) -> Result<OwnedValue> {
        call(
            bus,
            app,
            path,
            "org.freedesktop.DBus.Properties",
            "Get",
            &(ACC, key),
        )
        .await
    }

    async fn title(bus: &Connection, app: &str, path: &str) -> Result<String> {
        String::try_from(property(bus, app, path, "Name").await?).map_err(Fault::runtime)
    }

    fn visible(states: StateSet) -> bool {
        states.contains(State::Showing)
            && states.contains(State::Visible)
            && !states.contains(State::Defunct)
    }

    fn control_role(role: Role) -> Option<&'static str> {
        match role {
            Role::Button | Role::PushButtonMenu => Some("button"),
            Role::ToggleButton => Some("togglebutton"),
            Role::MenuItem | Role::CheckMenuItem | Role::RadioMenuItem => Some("menuitem"),
            Role::ListItem | Role::TreeItem | Role::TableRow => Some("row"),
            _ => None,
        }
    }

    // The first interactive ancestor wins. A descendant editable is never
    // treated as part of its containing button or row.
    async fn hit(
        bus: &Connection,
        app: &str,
        window: &str,
        point: (i32, i32),
    ) -> Result<(String, Role, StateSet, &'static str)> {
        let coords = (point.0, point.1, CoordType::Window as u32);
        let mut path = window.to_owned();
        let mut descended = false;
        for _ in 0..24 {
            let interfaces: Vec<String> = call(bus, app, &path, ACC, "GetInterfaces", &()).await?;
            if !interfaces.iter().any(|name| name == COMPONENT) {
                descended = true;
                break;
            }
            let node: ObjectRefOwned =
                call(bus, app, &path, COMPONENT, "GetAccessibleAtPoint", &coords).await?;
            if node.is_null() || node.path_as_str() == path {
                descended = true;
                break;
            }
            require(node.name_as_str() == Some(app), CHANGED)?;
            path = node.path_as_str().into();
        }
        require(descended, CHANGED)?;
        let mut receiver = None;
        for _ in 0..24 {
            if path == window {
                return receiver.ok_or_else(|| Fault::refuse(CHANGED));
            }
            if receiver.is_none() {
                let raw: u32 = call(bus, app, &path, ACC, "GetRole", &()).await?;
                let role = Role::try_from(raw).map_err(Fault::runtime)?;
                let states: StateSet = call(bus, app, &path, ACC, "GetState", &()).await?;
                require(visible(states), CHANGED)?;
                let kind = if states.contains(State::Editable) {
                    Some("editable")
                } else {
                    control_role(role)
                };
                if let Some(kind) = kind {
                    require(states.contains(State::Sensitive), CHANGED)?;
                    receiver = Some((path.clone(), role, states, kind));
                }
            }
            let parent = ObjectRefOwned::try_from(property(bus, app, &path, "Parent").await?)
                .map_err(Fault::runtime)?;
            require(
                !parent.is_null() && parent.name_as_str() == Some(app),
                CHANGED,
            )?;
            path = parent.path_as_str().into();
        }
        Err(Fault::refuse(CHANGED))
    }

    async fn verify_editable(
        bus: &Connection,
        app: &str,
        window: &str,
        path: &str,
    ) -> Result<(String, Role, StateSet, &'static str)> {
        require(path != window, CHANGED)?;
        let raw: u32 = call(bus, app, path, ACC, "GetRole", &()).await?;
        let role = Role::try_from(raw).map_err(Fault::runtime)?;
        let states: StateSet = call(bus, app, path, ACC, "GetState", &()).await?;
        require(
            visible(states)
                && states.contains(State::Editable)
                && states.contains(State::Sensitive),
            CHANGED,
        )?;
        let mut cursor = path.to_owned();
        for _ in 0..24 {
            if cursor == window {
                return Ok((path.to_owned(), role, states, "editable"));
            }
            let parent = ObjectRefOwned::try_from(property(bus, app, &cursor, "Parent").await?)
                .map_err(Fault::runtime)?;
            require(
                !parent.is_null() && parent.name_as_str() == Some(app),
                CHANGED,
            )?;
            cursor = parent.path_as_str().into();
        }
        Err(Fault::refuse(CHANGED))
    }

    impl Access {
        pub(super) fn new(service: &ProgramAccess) -> Result<Self> {
            Ok(Self {
                runtime: Builder::new_current_thread().enable_all().build()?,
                socket: service.socket.clone(),
                bus: service.bus,
                registry: service.registry,
                image: service.image.clone(),
            })
        }

        pub(super) fn receiver(
            &self,
            w: &Witness,
            window_title: &str,
            target: &RasterTargetView,
            editable_path: Option<&str>,
            gesture: &super::Gesture,
        ) -> Result<Receiver> {
            let point = match *gesture {
                super::Gesture::Click(x, y)
                | super::Gesture::Pointer(
                    super::PointerAction::DoubleClick((x, y))
                    | super::PointerAction::Drag((x, y), _),
                ) => Some((x.into(), y.into())),
                _ => None,
            };
            let until = super::child_deadline(1.5, super::PROGRAM_READ_BUDGET);
            let left = until.saturating_duration_since(std::time::Instant::now());
            require(!left.is_zero(), "deadline")?;
            atspi::bounded_for(&self.runtime, left, async {
                require(x11::start(self.bus.0)? == self.bus.1, CHANGED)?;
                self.image
                    .witness(self.registry.0, self.registry.1, CHANGED)?;
                ipc::endpoint(&self.socket)?;
                let stream = UnixStream::connect(&self.socket).await?;
                let peer = stream.peer_cred()?;
                require(
                    peer.uid() == rustix::process::getuid().as_raw()
                        && peer.pid().and_then(|pid| u32::try_from(pid).ok()) == Some(self.bus.0),
                    CHANGED,
                )?;
                let bus = zbus::connection::Builder::unix_stream(stream)
                    .auth_mechanism(AuthMechanism::External)
                    .build()
                    .await
                    .map_err(Fault::runtime)?;
                let id: String = call(&bus, DB, DB_PATH, DB, "GetId", &()).await?;
                let registry: String =
                    call(&bus, DB, DB_PATH, DB, "GetNameOwner", &REGISTRY).await?;
                atspi::identity(&bus, &id, &registry, self.registry.0).await?;
                let apps: Vec<ObjectRefOwned> =
                    call(&bus, &registry, ROOT, ACC, "GetChildren", &()).await?;
                require(apps.len() <= 128, CHANGED)?;
                let mut app = None;
                for node in &apps {
                    let owner = node.name_as_str().ok_or_else(|| Fault::refuse(CHANGED))?;
                    let pid: u32 =
                        call(&bus, DB, DB_PATH, DB, "GetConnectionUnixProcessID", &owner).await?;
                    if pid == w.pid {
                        require(
                            app.is_none()
                                && node.path_as_str() == ROOT
                                && zbus::names::UniqueName::try_from(owner).is_ok(),
                            CHANGED,
                        )?;
                        app = Some(owner);
                    }
                }
                let app = app.ok_or_else(|| Fault::refuse(CHANGED))?;
                atspi::identity(&bus, &id, app, w.pid).await?;
                let window = Self::window(&bus, app, w, window_title).await?;
                let (path, role, states, kind) = match (point, editable_path) {
                    (None, Some(path)) => verify_editable(&bus, app, &window, path).await?,
                    (point, _) => {
                        let (left, top, width, height) = target.bounds;
                        let point = point.unwrap_or((left + width / 2, top + height / 2));
                        hit(&bus, app, &window, point).await?
                    }
                };
                let coord_type = if kind == "editable" {
                    CoordType::Screen
                } else {
                    CoordType::Window
                };
                let (x, y, width, height): (i32, i32, i32, i32) = call(
                    &bus,
                    app,
                    &path,
                    COMPONENT,
                    "GetExtents",
                    &(coord_type as u32),
                )
                .await?;
                let bounds = if kind == "editable" {
                    (
                        x.checked_sub(i32::from(w.x))
                            .ok_or_else(|| Fault::refuse(CHANGED))?,
                        y.checked_sub(i32::from(w.y))
                            .ok_or_else(|| Fault::refuse(CHANGED))?,
                        width,
                        height,
                    )
                } else {
                    (x, y, width, height)
                };
                let view = RasterTargetView {
                    role: kind.into(),
                    name: if kind == "editable" {
                        None
                    } else {
                        Some(title(&bus, app, &path).await?)
                    },
                    bounds,
                    focused: states.contains(State::Focused),
                };
                require(view == *target, CHANGED)?;
                atspi::identity(&bus, &id, app, w.pid).await?;
                require(x11::start(w.pid)? == w.start_time, CHANGED)?;
                let current_registry: String =
                    call(&bus, DB, DB_PATH, DB, "GetNameOwner", &REGISTRY).await?;
                require(
                    current_registry == registry && x11::start(self.bus.0)? == self.bus.1,
                    CHANGED,
                )?;
                self.image
                    .witness(self.registry.0, self.registry.1, CHANGED)?;
                Ok(Receiver {
                    identity: Identity {
                        bus: id,
                        registry,
                        app: app.into(),
                        window,
                        path,
                        role,
                    },
                    states,
                    view,
                })
            })
            .map_err(|_| Fault::refuse(CHANGED))
        }

        async fn window(
            bus: &Connection,
            app: &str,
            w: &Witness,
            expected: &str,
        ) -> Result<String> {
            let surface = (0, 0, i32::from(w.width), i32::from(w.height));
            let drawable = (w.x.into(), w.y.into(), surface.2, surface.3);
            let mut found = None;
            for window in atspi::children(bus, app, ROOT).await? {
                let path = window.path_as_str();
                let role: u32 = call(bus, app, path, ACC, "GetRole", &()).await?;
                if !matches!(
                    Role::try_from(role),
                    Ok(Role::Frame | Role::Window | Role::Dialog | Role::FileChooser)
                ) {
                    continue;
                }
                let states: StateSet = call(bus, app, path, ACC, "GetState", &()).await?;
                if !visible(states) || title(bus, app, path).await? != expected {
                    continue;
                }
                let screen: (i32, i32, i32, i32) = call(
                    bus,
                    app,
                    path,
                    COMPONENT,
                    "GetExtents",
                    &(CoordType::Screen as u32),
                )
                .await?;
                let local: (i32, i32, i32, i32) = call(
                    bus,
                    app,
                    path,
                    COMPONENT,
                    "GetExtents",
                    &(CoordType::Window as u32),
                )
                .await?;
                if screen == drawable
                    || (screen == surface && local == surface && states.contains(State::Active))
                {
                    require(found.is_none(), CHANGED)?;
                    found = Some(path.to_owned());
                }
            }
            found.ok_or_else(|| Fault::refuse(CHANGED))
        }
    }
}

const RASTER_STABILITY: Duration = Duration::from_millis(450);

#[derive(Clone, Copy)]
struct CaretRegion {
    left: usize,
    top: usize,
    right: usize,
    bottom: usize,
}

impl CaretRegion {
    fn bounded(self) -> bool {
        let w = self.right - self.left;
        let h = self.bottom - self.top;
        w <= 16 && w <= h && h <= 40
    }

    fn difference(before: &[u8], after: &[u8], width: usize) -> Option<Self> {
        let mut delta = Self {
            left: width,
            top: before.len() / (width * 3),
            right: 0,
            bottom: 0,
        };
        let mut count = 0;
        for (index, (a, b)) in before
            .as_chunks::<3>()
            .0
            .iter()
            .zip(after.as_chunks::<3>().0)
            .enumerate()
        {
            if a != b {
                let (x, y) = (index % width, index / width);
                delta.left = delta.left.min(x);
                delta.top = delta.top.min(y);
                delta.right = delta.right.max(x + 1);
                delta.bottom = delta.bottom.max(y + 1);
                count += 1;
            }
        }
        (count > 0
            && delta.bounded()
            && count == (delta.right - delta.left) * (delta.bottom - delta.top))
            .then_some(delta)
    }

    fn union(self, other: Self) -> Self {
        Self {
            left: self.left.min(other.left),
            top: self.top.min(other.top),
            right: self.right.max(other.right),
            bottom: self.bottom.max(other.bottom),
        }
    }

    fn contains(self, col: usize, row: usize) -> bool {
        (self.left..self.right).contains(&col) && (self.top..self.bottom).contains(&row)
    }

    fn witness(self, rgb: &[u8], width: usize) -> Value {
        let mut content = rgb.to_vec();
        for row in self.top..self.bottom {
            content[(row * width + self.left) * 3..(row * width + self.right) * 3].fill(0);
        }
        json!({
            "box": [self.left, self.top, self.right - self.left, self.bottom - self.top],
            "content_sha256": frame::digest(&content),
        })
    }
}

struct RasterCandidate {
    rgb: Vec<u8>,
    sha256: String,
    frame_id: String,
    since: Instant,
    caret: Option<CaretRegion>,
}

impl RasterCandidate {
    fn matches(&mut self, rgb: &[u8], sha256: &str, width: usize, allow_caret: bool) -> bool {
        if self.sha256 == sha256 {
            return true;
        }
        if !allow_caret {
            return false;
        }
        let Some(delta) = CaretRegion::difference(&self.rgb, rgb, width) else {
            return false;
        };
        let caret = self.caret.map_or(delta, |old| old.union(delta));
        if !caret.bounded() {
            return false;
        }
        self.caret = Some(caret);
        true
    }
}

struct RasterProof {
    region: (u16, u16, u16, u16),
    before_rgb: Vec<u8>,
    before_sha256: String,
    dispatched: std::cell::Cell<bool>,
    gesture_endpoints: std::cell::Cell<Option<[(i32, i32); 2]>>,
    pre_input_rgb: std::cell::RefCell<Option<Vec<u8>>>,
    receiver: std::cell::RefCell<Option<raster_ax::Receiver>>,
    ax_fallback: std::cell::Cell<Option<&'static str>>,
    browser_readback: std::cell::RefCell<Option<BrowserRasterReadback>>,
}

impl RasterProof {
    fn new(p: &Proposal, before: &Frame, pixels: &[u8]) -> Result<Self> {
        let region = p.raster_region()?;
        let before_rgb: Vec<_> = crop(pixels, before.width, region)
            .flatten()
            .copied()
            .collect();
        let before_sha256 = frame::digest(&before_rgb);
        Ok(Self {
            region,
            before_rgb,
            before_sha256,
            dispatched: std::cell::Cell::new(false),
            gesture_endpoints: std::cell::Cell::new(None),
            pre_input_rgb: std::cell::RefCell::new(None),
            receiver: std::cell::RefCell::new(None),
            ax_fallback: std::cell::Cell::new(None),
            browser_readback: std::cell::RefCell::new(None),
        })
    }

    fn caret_changed(&self, pixels: &[u8]) -> bool {
        CaretRegion::difference(&self.before_rgb, pixels, usize::from(self.region.2)).is_some()
    }

    fn changed(&self, after: &[u8], gesture: &Gesture, caret: Option<CaretRegion>) -> bool {
        if !self.dispatched.get() {
            return false;
        }
        let (x, y, w, h) = self.region;
        let width = usize::from(w);
        let endpoints = self.gesture_endpoints.get();
        let pre_input = self.pre_input_rgb.borrow();
        let live_before = pre_input.as_deref().unwrap_or(&self.before_rgb);
        let (mut left, mut top, mut right, mut bottom) = (width, usize::from(h), 0, 0);
        let mut count = 0;
        for (index, ((before, live_before), after)) in self
            .before_rgb
            .as_chunks::<3>()
            .0
            .iter()
            .zip(live_before.as_chunks::<3>().0)
            .zip(after.as_chunks::<3>().0)
            .enumerate()
        {
            if before == after || live_before == after {
                continue;
            }
            let (col, row) = (index % width, index / width);
            if caret.is_some_and(|caret| caret.contains(col, row)) {
                continue;
            }
            // Multi-event pointer gestures still exclude their endpoints.
            if endpoints.is_some_and(|endpoints| {
                let px = i32::from(x) + col as i32;
                let py = i32::from(y) + row as i32;
                endpoints
                    .iter()
                    .any(|&(x, y)| px.abs_diff(x) < 24 && py.abs_diff(y) < 24)
            }) {
                continue;
            }
            left = left.min(col);
            top = top.min(row);
            right = right.max(col + 1);
            bottom = bottom.max(row + 1);
            count += 1;
        }
        let (width, height) = (right.saturating_sub(left), bottom.saturating_sub(top));
        // A thin mark or a single solid caret-sized block is ambiguous, even
        // if it persists. A square painted under a raster-only click with
        // a pre-button sample can prove a dot.
        let click_dot = pre_input.is_some()
            && width == height
            && matches!(*gesture, Gesture::Click(px, py)
                if (usize::from(x) + left..usize::from(x) + right).contains(&usize::from(px))
                    && (usize::from(y) + top..usize::from(y) + bottom).contains(&usize::from(py)));
        count >= 9
            && width >= 3
            && height >= 3
            && (click_dot || !(width <= 16 && height <= 40 && count == width * height))
    }
}

#[derive(Deserialize)]
struct RasterEditable {
    text: String,
    caret: usize,
    selection: Option<(usize, usize)>,
}

impl RasterEditable {
    fn has_key_readback(target: ProgramTarget<'_>, keys: &[u32]) -> bool {
        let traversal = matches!(keys, [0xff09] | [0xffe1, 0xff09]);
        traversal
            || match target {
                ProgramTarget::Click(_) => keys == [0xff0d],
                ProgramTarget::Editable(_) => matches!(
                    keys,
                    [0xff08 | 0xffff | 0xff0d | 0x61 | 0x6f | 0x73 | 0xff50..=0xff54 | 0xff57]
                        | [0xffe3, 0x61 | 0x79 | 0x7a]
                        | [0xffe3, 0xffe1, 0xff50]
                ),
            }
    }

    fn selected_text(&self) -> Result<String> {
        let (start, end) = self
            .selection
            .ok_or_else(|| Fault::refuse("clipboard_selection_missing"))?;
        require(
            start < end && end <= self.text.chars().count(),
            "clipboard_selection_missing",
        )?;
        let text: String = self.text.chars().skip(start).take(end - start).collect();
        require(
            crate::action::valid_text(&text, false),
            "invalid_clipboard_text",
        )?;
        Ok(text)
    }

    fn proves_replacement(&self, after: &Self, text: &str) -> bool {
        let (start, end) = self.selection.unwrap_or((self.caret, self.caret));
        start <= end
            && end <= self.text.chars().count()
            && after.selection.is_none()
            && after.caret == start + text.chars().count()
            && (self.text != after.text || self.selection != after.selection)
            && self
                .text
                .chars()
                .take(start)
                .chain(text.chars())
                .chain(self.text.chars().skip(end))
                .eq(after.text.chars())
    }

    fn proves_key(&self, after: &Self, keys: &[u32]) -> bool {
        let chars: Vec<_> = self.text.chars().collect();
        let length = chars.len();
        let selection = self.selection;
        let (start, end) = selection.unwrap_or((self.caret, self.caret));
        let replace = |start: usize, end: usize, inserted: &str| {
            (start != end || !inserted.is_empty())
                && after.selection.is_none()
                && after.caret == start + inserted.chars().count()
                && chars[..start]
                    .iter()
                    .copied()
                    .chain(inserted.chars())
                    .chain(chars[end..].iter().copied())
                    .eq(after.text.chars())
        };
        let move_to = |offset| {
            self.text == after.text
                && after.selection.is_none()
                && after.caret == offset
                && (self.caret != offset || selection.is_some())
        };
        if start > end || end > length || self.caret > length {
            return false;
        }
        match keys {
            [0xff08] if start != end => replace(start, end, ""),
            [0xff08] if start > 0 => replace(start - 1, end, ""),
            [0xffff] if start != end => replace(start, end, ""),
            [0xffff] if end < length => replace(start, end + 1, ""),
            [0xff0d] => replace(start, end, "\n"),
            [0x61 | 0x6f | 0x73] => {
                replace(start, end, &char::from_u32(keys[0]).unwrap().to_string())
            }
            [0xff50] => move_to(
                chars[..self.caret]
                    .iter()
                    .rposition(|&c| c == '\n')
                    .map_or(0, |i| i + 1),
            ),
            [0xff57] => move_to(
                chars[self.caret..]
                    .iter()
                    .position(|&c| c == '\n')
                    .map_or(length, |i| self.caret + i),
            ),
            [0xff51] => move_to(if selection.is_some() {
                start
            } else {
                start.saturating_sub(1)
            }),
            [0xff53] => move_to(if selection.is_some() {
                end
            } else {
                (end + 1).min(length)
            }),
            [0xffe3, 0x61] => {
                self.text == after.text
                    && after.selection == Some((0, length))
                    && selection != after.selection
            }
            [0xff52 | 0xff54] if after.caret <= length && after.selection.is_none() => {
                let line = |caret| chars[..caret].iter().filter(|&&c| c == '\n').count();
                self.text == after.text
                    && if keys == [0xff52] {
                        line(after.caret) < line(self.caret)
                    } else {
                        line(after.caret) > line(self.caret)
                    }
            }
            [0xffe3, 0xffe1, 0xff50] => {
                self.text == after.text
                    && after.selection == Some((0, self.caret))
                    && after.selection != self.selection
            }
            _ => false,
        }
    }
}

fn raster_readback(
    b: &Binding,
    frame: &Frame,
    proof: &RasterProof,
    gesture: &Gesture,
    before: Option<&Editable>,
) -> bool {
    let receiver = proof.receiver.borrow();
    let Some(issued) = receiver.as_ref() else {
        return true;
    };
    let Some(edit) = &b.program_edit else {
        return false;
    };
    let Some(publication) = edit
        .publication
        .as_ref()
        .filter(|v| v.frame == frame.frame_id && v.drawable == b.w)
    else {
        return false;
    };
    let Some(access) = &edit.raster_access else {
        return false;
    };
    let Ok(title) = x11::title(&b.x, b.w.xid) else {
        return false;
    };
    let Ok(snapshot) = publication.snapshot() else {
        return false;
    };
    let (observed, after_edit) = if let Some(before) = before {
        let Ok(after) = &snapshot.editable else {
            return false;
        };
        let Ok(view) = RasterTargetView::from(ProgramTarget::Editable(after), snapshot) else {
            return false;
        };
        (view, Some((before, after)))
    } else {
        let views = snapshot.click_views();
        let Some(rows) = views.as_array() else {
            return false;
        };
        let mut matching = rows
            .iter()
            .filter_map(|row| RasterTargetView::control(row).ok())
            .filter(|view| issued.view.same_widget(view));
        let Some(view) = matching.next() else {
            return false;
        };
        if matching.next().is_some() {
            return false;
        }
        (view, None)
    };
    let Ok(after) = access.receiver(
        &b.w,
        &title,
        &observed,
        after_edit.map(|(_, edit)| edit.object()),
        gesture,
    ) else {
        return false;
    };
    if !issued.same_object(&after) {
        return false;
    }
    if matches!(gesture, Gesture::Chord(keys) if matches!(keys.as_slice(), [0xff09] | [0xffe1, 0xff09]))
    {
        let next = snapshot.click_views();
        let focused_controls = next
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|row| RasterTargetView::control(row).ok())
            .filter(|view| view.focused)
            .map(|view| (view, None));
        let focused_edit = snapshot
            .editable
            .as_ref()
            .ok()
            .filter(|edit| edit.focused)
            .and_then(|edit| {
                RasterTargetView::from(ProgramTarget::Editable(edit), snapshot)
                    .ok()
                    .map(|view| (view, Some(edit.object())))
            });
        let mut focused = focused_controls.chain(focused_edit);
        return issued.view.focused
            && !after.view.focused
            && focused.next().is_some_and(|(view, editable_path)| {
                access
                    .receiver(&b.w, &title, &view, editable_path, gesture)
                    .is_ok_and(|receiver| !issued.same_object(&receiver))
            })
            && focused.next().is_none();
    }
    let Some((before, editable)) = after_edit else {
        return match gesture {
            Gesture::Click(..) | Gesture::Pointer(PointerAction::DoubleClick(_)) => {
                issued.proves_activation(&after)
            }
            Gesture::Chord(keys) if keys.as_slice() == [0xff0d] => issued.proves_activation(&after),
            _ => false,
        };
    };
    if !editable.focused {
        return false;
    }
    let (Ok(before), Ok(editable)) = (
        serde_json::from_value::<RasterEditable>(before.view("")),
        serde_json::from_value::<RasterEditable>(editable.view("")),
    ) else {
        return false;
    };
    match gesture {
        Gesture::Chord(keys) if let [0xffe3, key @ (0x79 | 0x7a)] = keys.as_slice() => edit
            .history
            .as_ref()
            .filter(|h| h.receiver.same_object(issued))
            .is_some_and(|h| {
                let (current, wanted) = if *key == 0x7a {
                    (&h.after, &h.before)
                } else {
                    (&h.before, &h.after)
                };
                before.text == *current
                    && editable.text == *wanted
                    && editable.caret <= editable.text.chars().count()
            }),
        Gesture::Chord(keys) => before.proves_key(&editable, keys),
        Gesture::VisualText(text) | Gesture::Paste(text) => {
            before.proves_replacement(&editable, text)
        }
        Gesture::Click(..) | Gesture::Pointer(PointerAction::DoubleClick(_)) => {
            before.text == editable.text
                && (issued.proves_activation(&after)
                    || before.caret != editable.caret
                    || before.selection != editable.selection)
        }
        Gesture::Pointer(PointerAction::Drag(..)) => {
            before.text == editable.text
                && editable.selection.is_some()
                && before.selection != editable.selection
        }
        _ => false,
    }
}

/// The one input a visual click, key or type delivers; typing lands at the caret.
fn visual_gesture(a: &Action) -> Result<Gesture> {
    Ok(match a.kind.as_str() {
        "click" | "click_at" => {
            let (x, y) = a
                .point()
                .ok_or_else(|| Fault::refuse("invalid_visual_click"))?;
            Gesture::Click(x, y)
        }
        "key" | "key_visible" => match a.chord()?.as_slice() {
            [0xffe3, 0x63] if a.kind == "key" => Gesture::Copy,
            [0xffe3, 0x63] => return Err(Fault::refuse("invalid_clipboard_action")),
            [0xffe3, 0x76] => Gesture::Paste(String::new()),
            keys => Gesture::Chord(keys.to_vec()),
        },
        "type" | "type_visible" => Gesture::VisualText(a.text.clone().unwrap_or_default()),
        "scroll" | "drag" | "right_click" | "double_click" => Gesture::Pointer(a.pointer_action()?),
        "copy" => Gesture::Copy,
        "paste" => Gesture::Paste(String::new()),
        _ => return Err(Fault::refuse("unsupported_action")),
    })
}
impl Visual {
    fn execute(&mut self, b: &mut Binding, p: &Proposal, record: &mut Value) -> Result<()> {
        let focus = p.focus_program.or_else(|| save_as_focus(b, p));
        if focus.is_none() {
            let result = self.execute_visual(b, p, record, focus);
            if p.decision.action.program_click_id().is_some()
                && let Err(error) = &result
            {
                record["error_detail"] = json!({"stage":"program_input","reason":error.code});
            }
            return result;
        }
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.execute_visual(b, p, record, focus)
        }));
        let cleanup = b.finish_activation(None);
        match result {
            Ok(result) => result.and(cleanup.map(drop)),
            Err(panic) => {
                b.uncertain = true;
                b.revoke();
                std::panic::resume_unwind(panic);
            }
        }
    }

    fn execute_visual(
        &mut self,
        b: &mut Binding,
        p: &Proposal,
        record: &mut Value,
        focus: Option<FocusProgram>,
    ) -> Result<()> {
        let a = &p.decision.action;
        let (before, pixels, _) = self
            .publication
            .as_ref()
            .ok_or_else(|| Fault::refuse("missing_publication"))?;
        b.refresh()?;
        x11::focus(&b.x, b.w.xid)?;
        require(
            p.target == p.frame
                && b.grant.as_ref() == Some(&(p.frame.clone(), (b.geometry, b.control)))
                && before.host == p.host
                && before.session == p.session
                && before.frame_id == p.frame
                && before.sequence == b.sequence
                && before.geometry_epoch == b.geometry
                && before.control_epoch == b.control,
            "stale_target",
        )?;
        p.check_extent(before.width, before.height)?;
        let raster = a
            .raster()
            .then(|| RasterProof::new(p, before, pixels))
            .transpose()?;
        let before_document = b
            .owned_browser
            .as_ref()
            .map(|browser| {
                browser
                    .publication
                    .as_ref()
                    .filter(|at| at.frame == before.frame_id)
                    .map(|at| at.document_id.clone())
                    .ok_or_else(|| Fault::refuse("stale_frame"))
            })
            .transpose()?;
        let (source, revision) = (b.w.clone(), b.program.as_ref().map(|p| p.focus.0));
        record["before"] = json!(before);
        let save = focus.is_none() && a.kind == "key" && a.keysym.as_deref() == Some("ctrl+s");
        require(
            a.kind == "type"
                || save
                || !a
                    .element_id
                    .as_deref()
                    .is_some_and(|id| id.starts_with("edit-"))
                || b.program_edit.is_none(),
            "invalid_editable_target",
        )?;
        let mut editable = if (a.kind == "type"
            || save
                && a.element_id
                    .as_deref()
                    .is_some_and(|id| id.starts_with("edit-")))
            && let Some(editor) = &b.program_edit
        {
            if a.kind == "type" && a.text.as_ref().is_some_and(|text| text.contains('\n')) {
                let reason = "multiline_text_use_one_key_visible_per_call";
                record["error_detail"] =
                    json!({"stage":"program_input","reason":reason,"path":"/action/text"});
                return Err(Fault::refuse(reason));
            }
            require(
                a.element_id.as_deref() == Some(&Editable::element_id(&p.frame)) && focus.is_none(),
                "invalid_editable_target",
            )?;
            let publication = editor
                .publication
                .as_ref()
                .filter(|view| view.frame == p.frame && view.drawable == source)
                .ok_or_else(|| Fault::refuse("ax_target_not_issued"))?;
            let issued = publication
                .snapshot()?
                .editable
                .as_ref()
                .ok()
                .filter(|target| {
                    if save {
                        target.focused
                    } else {
                        target.insertable()
                    }
                })
                .cloned()
                .ok_or_else(|| Fault::refuse("ax_editable_unavailable"))?;
            Some(issued)
        } else {
            None
        };
        let mut click = a
            .program_click_id()
            .map(|id| {
                b.program_edit
                    .as_ref()
                    .and_then(|editor| editor.click(&p.frame, &b.w, id))
                    .cloned()
                    .ok_or_else(|| Fault::refuse("ax_target_not_issued"))
            })
            .transpose()?;
        let mut gesture = if let Some(target) = &click {
            let (x, y) = target.point()?;
            Gesture::Click(x, y)
        } else {
            match a.kind.as_str() {
                "wait" | "done" => {
                    if a.kind == "wait" {
                        authority_sleep(Duration::from_millis(a.ms.unwrap_or(0).into()))?;
                    } else {
                        record["effect"] = json!({});
                    }
                    b.grant.take();
                    return Ok(());
                }
                _ => visual_gesture(a)?,
            }
        };
        let clipboard = matches!(gesture, Gesture::Copy | Gesture::Paste(_));
        if clipboard {
            x11::clipboard_vacant(&b.x)?;
            if let Gesture::Paste(text) = &mut gesture {
                let clip = b
                    .clipboard
                    .as_ref()
                    .filter(|clip| {
                        clip.drawable == b.w.xid
                            && clip.geometry == b.geometry
                            && clip.generation <= b.control
                    })
                    .ok_or_else(|| Fault::refuse("clipboard_source_unproved"))?;
                text.clone_from(&clip.text);
            }
        }
        if (raster.is_some() || clipboard)
            && let Some(view) = b
                .program_edit
                .as_ref()
                .and_then(|edit| edit.publication.as_ref())
        {
            require(
                view.frame == p.frame && view.drawable == source,
                "ax_target_not_issued",
            )?;
            if clipboard
                || click.is_some()
                || editable.is_some()
                || !view.unregistered_non_editor(b.main())
            {
                match ProgramEdit::raster_target(view.snapshot()?, &gesture)? {
                    Some(ProgramTarget::Click(target)) => click = Some(target.clone()),
                    Some(ProgramTarget::Editable(target)) => editable = Some(target.clone()),
                    None => {}
                }
            }
        }
        if matches!(gesture, Gesture::VisualText(_))
            && ProgramEdit::expects_editor(&source, b.main())
            && b.program_edit.is_some()
        {
            require(
                editable.as_ref().is_some_and(|edit| edit.focused),
                "ax_editable_unavailable",
            )?;
        }
        let dispatch = Instant::now();
        let program_target = click
            .as_ref()
            .map(ProgramTarget::Click)
            .or_else(|| editable.as_ref().map(ProgramTarget::Editable));
        let semantic_receiver = || {
            let edit = b
                .program_edit
                .as_ref()
                .ok_or_else(|| Fault::refuse("clipboard_receiver_unproved"))?;
            let target =
                program_target.ok_or_else(|| Fault::refuse("clipboard_receiver_unproved"))?;
            let publication = edit
                .publication
                .as_ref()
                .filter(|view| view.frame == p.frame && view.drawable == b.w)
                .ok_or_else(|| Fault::refuse("ax_target_not_issued"))?;
            let view = RasterTargetView::from(target, publication.snapshot()?)?;
            let editable_path = match target {
                ProgramTarget::Editable(edit) => Some(edit.object()),
                ProgramTarget::Click(_) => None,
            };
            let access = edit
                .raster_access
                .as_ref()
                .ok_or_else(|| Fault::refuse("clipboard_receiver_unproved"))?;
            access.receiver(
                &b.w,
                &x11::title(&b.x, b.w.xid)?,
                &view,
                editable_path,
                &gesture,
            )
        };
        let semantic_edit = if raster.is_none() {
            match gesture {
                Gesture::Paste(_) => Some(semantic_receiver()?),
                Gesture::VisualText(_) if editable.is_some() => semantic_receiver().ok(),
                _ => None,
            }
        } else {
            None
        };
        let ack = timed("dispatch_input", || {
            b.dispatch(&p.frame, &gesture, focus, program_target, raster.as_ref())
        });
        let delivery = b.activation.as_mut().and_then(|a| a.delivery.take());
        let (dispatch_ns, dispatch_end_mono_ns) = delivery.as_ref().map_or_else(
            || (ns(dispatch), crate::action::mono_ns()),
            |d| {
                (
                    d.dispatch_end.duration_since(dispatch).as_nanos() as u64,
                    d.dispatch_end_mono_ns,
                )
            },
        );
        record["dispatch_ns"] = json!(dispatch_ns);
        record["dispatch_end_mono_ns"] = json!(dispatch_end_mono_ns);
        if ack.is_ok() || b.uncertain {
            record["dispatch_count"] = json!(1);
        }
        record["ack"] = ack?.0;
        if matches!(gesture, Gesture::Copy) {
            record["effect"] = json!({"kind":"private-clipboard-copy",
                "sha256":record["ack"]["clipboard_sha256"],
                "generation":record["ack"]["clipboard_generation"]});
            return Ok(());
        }
        if click.is_some() && raster.is_none() {
            return Ok(());
        }
        if raster.is_none()
            && editable.is_some()
            && !save
            && let Some(edit) = b.program_edit.as_mut()
        {
            edit.history = None;
        }
        if focus.is_some() && !delivery.is_some_and(|d| d.proved) {
            b.uncertain = true;
            b.revoke();
            return Err(Fault::refuse("delivery_uncertain"));
        }
        #[cfg(test)]
        tests::interpose(&tests::BEFORE_SETTLE);
        let expected = p.expected_change(before.width, before.height);
        let region = expected.unwrap_or((0, 0, before.width, before.height));
        let start = Instant::now();
        let legacy_cap = if b.owned_browser.is_some() { 4 } else { 2 };
        let until = child_deadline(4.0, Duration::from_secs(legacy_cap));
        let mut polls = 0;
        let mut candidate: Option<RasterCandidate> = None;
        let allow_caret = b.program.is_some() && matches!(gesture, Gesture::Chord(_));
        let ax_fallback = raster.as_ref().and_then(|proof| proof.ax_fallback.get());
        let download_triggered = |b: &Binding| {
            b.owned_browser
                .as_ref()
                .is_some_and(|browser| browser.port.download_triggered())
        };
        let settle = || -> Result<Option<Frame>> {
            let modal = focus.is_some();
            let mut active = false;
            loop {
                authority_live()?;
                polls += 1;
                if modal && !active {
                    active = b.advance_activation().map_err(|error| {
                        if matches!(error.code.as_str(), "deadline" | CHILD_DEADLINE) {
                            error
                        } else {
                            Fault::refuse("unjoined_effect")
                        }
                    })?;
                    if !active {
                        require(settle_retry(until)?, "unjoined_effect")?;
                        continue;
                    }
                }
                #[cfg(not(test))]
                let capture = b.capture_frame(&p.session, &p.host, ax_fallback.is_none());
                #[cfg(test)]
                let capture = if tests::DROP_SETTLE_FRAME.replace(false) {
                    Err(Fault::refuse("window_not_viewable"))
                } else {
                    b.capture_frame(&p.session, &p.host, ax_fallback.is_none())
                };
                let (meta, bytes) = match capture {
                    Ok(frame) => frame,
                    Err(e) if matches!(e.code.as_str(), "deadline" | CHILD_DEADLINE) => {
                        return Err(e);
                    }
                    Err(e) => {
                        if e.code == "stale_target"
                            && !b.dead.main_lost
                            && b.program.is_some()
                            && b.dead.program.is_none()
                        {
                            let main = b.main();
                            if let Ok(attributes) = b.x.get_window_attributes(main)
                                && matches!(x11::sibling_reply(main, attributes.reply()), Ok(None))
                            {
                                b.dead.main_lost = true;
                            }
                        }
                        let browser_transition = b.owned_browser.is_some()
                            && matches!(
                                e.code.as_str(),
                                "rotated_document" | "foreign_or_failed_reply"
                            );
                        if browser_transition {
                            candidate = None;
                        }
                        let pending = browser_transition
                            || matches!(
                                e.code.as_str(),
                                "unjoined_effect" | "late_frame" | "window_not_viewable"
                            );
                        if b.program.is_some() && !pending {
                            return Err(e);
                        }
                        let coherent = if let Some(a) = &b.activation {
                            a.valid().is_ok()
                                && a.cut == FocusCut::Destination
                                && b.program.as_ref().unwrap().focus.0 == a.stamp.0 + 1
                        } else {
                            b.w == source
                                && b.geometry == before.geometry_epoch
                                && record["ack"]["control_epoch"].as_u64() == Some(b.control)
                        };
                        let custody = if let Some(q) = &b.program {
                            let d = deadline_lock(&q.display)?;
                            d.idle().is_ok()
                                && (d.revision, d.focus) == q.focus
                                && (modal || revision == Some(d.revision))
                        } else {
                            true
                        };
                        if coherent
                            && custody
                            && !b.dead.main_lost
                            && pending
                            && settle_retry(until)?
                        {
                            continue;
                        }
                        return Err(
                            if b.program.is_some() || b.dead.main_lost || !coherent || !custody {
                                Fault::refuse("unjoined_effect")
                            } else {
                                e
                            },
                        );
                    }
                };
                b.grant.take();
                release(&mut b.credits, meta["frame_id"].as_str().unwrap())?;
                let f: Frame = serde_json::from_value(meta)?;
                if modal {
                    return Ok(Some(f));
                }
                let same_drawable = source == b.w;
                let joined = same_drawable
                    && revision == b.program.as_ref().map(|p| p.focus.0)
                    && joined(before, &f, &record["ack"]);
                if let Some(proof) = &raster {
                    require(
                        joined
                            && (record["ack"]["native"] == "checked_xtest"
                                || record["ack"]["native"] == "checked_cdp"
                                    && matches!(gesture, Gesture::VisualText(_))
                                    && b.owned_browser.is_some())
                            && record["dispatch_count"] == 1,
                        "unjoined_effect",
                    )?;
                    let after_document = if let Some(browser) = &b.owned_browser {
                        let at = browser
                            .publication
                            .as_ref()
                            .filter(|at| at.frame == f.frame_id)
                            .ok_or_else(|| Fault::refuse("unjoined_effect"))?;
                        let readback = proof.browser_readback.borrow();
                        if let Some(field) = readback
                            .as_ref()
                            .and_then(BrowserRasterReadback::text_field)
                        {
                            if !at.popups.is_empty() {
                                check_observed_browser_text_surface(
                                    &at.popups,
                                    field,
                                    proof.region,
                                )?;
                                #[cfg(test)]
                                tests::interpose(&tests::BEFORE_BROWSER_POPUP_RECHECK);
                                let same_popups = x11::grabbed(&b.x, || {
                                    let live = x11::browser_surface(&b.x, &b.w)?;
                                    check_browser_text_surface(
                                        &b.x,
                                        &b.w,
                                        &live,
                                        field,
                                        proof.region,
                                    )?;
                                    Ok(live == at.popups)
                                })?;
                                if !same_popups {
                                    candidate = None;
                                    if !settle_retry(until)? {
                                        break;
                                    }
                                    continue;
                                }
                            }
                        } else {
                            check_browser_raster_surface(&at.popups, &gesture, proof.region)?;
                        }
                        Some(at.document_id.clone())
                    } else {
                        None
                    };
                    let rgb: Vec<_> = crop(&bytes, f.width, proof.region)
                        .flatten()
                        .copied()
                        .collect();
                    let sha256 = frame::digest(&rgb);
                    let (x, y, w, h) = proof.region;
                    record["effect"] = json!({"after":f,"region":{"x":x,"y":y,"w":w,"h":h},
                        "before_region_sha256":proof.before_sha256,"region_changed":false});
                    if let Some(reason) = ax_fallback {
                        record["effect"]["ax_fallback"] = json!(reason);
                    }
                    if download_triggered(b) {
                        authority_live()?;
                        return Ok(None);
                    }
                    if proof.changed(&rgb, &gesture, None) {
                        let stable_for = if proof.receiver.borrow().is_some() {
                            Duration::from_millis(100)
                        } else {
                            RASTER_STABILITY
                        };
                        let stable = candidate.as_mut().and_then(|sample| {
                            (sample.matches(&rgb, &sha256, usize::from(w), allow_caret)
                                && (sample.caret.is_none()
                                    || proof.changed(&rgb, &gesture, sample.caret)))
                            .then_some(sample)
                        });
                        match stable {
                            Some(sample) => {
                                let readback = proof.browser_readback.borrow();
                                let proved = sample.since.elapsed() >= stable_for
                                    && raster_readback(b, &f, proof, &gesture, editable.as_ref())
                                    && readback.as_ref().map_or(Ok(true), |readback| {
                                        b.owned_browser
                                            .as_mut()
                                            .expect("browser readback")
                                            .proves_raster(&b.x, &b.w, &f.frame_id, readback)
                                    })?;
                                if download_triggered(b) {
                                    authority_live()?;
                                    return Ok(None);
                                }
                                if proved {
                                    authority_live()?;
                                    if let (Some(before), Some(after)) =
                                        (&before_document, after_document)
                                    {
                                        record["effect"]["kind"] = json!("browser-region-change");
                                        record["effect"]["before_document_id"] = json!(before);
                                        record["effect"]["after_document_id"] = json!(after);
                                        if readback
                                            .as_ref()
                                            .is_some_and(BrowserRasterReadback::reports_semantic)
                                        {
                                            record["effect"]["semantic_readback"] = json!("cdp");
                                        }
                                        if let Some(digest) = readback
                                            .as_ref()
                                            .and_then(BrowserRasterReadback::text_value_sha256)
                                        {
                                            record["effect"]["field_value_sha256"] = json!(digest);
                                        }
                                    } else {
                                        record["effect"]["kind"] = json!("program-region-change");
                                    }
                                    record["effect"]["region_changed"] = json!(true);
                                    record["effect"]["after_region_sha256"] = json!(sample.sha256);
                                    record["effect"]["after_region_frame_id"] =
                                        json!(sample.frame_id);
                                    record["effect"]["recapture_region_sha256"] = json!(sha256);
                                    if let Some(caret) = sample.caret {
                                        record["effect"]["caret"] =
                                            caret.witness(&rgb, usize::from(w));
                                    }
                                    if proof.receiver.borrow().is_some() {
                                        record["effect"]["semantic_readback"] = json!("atspi");
                                    }
                                    let undo_redo = matches!(&gesture, Gesture::Chord(keys)
                                        if matches!(keys.as_slice(), [0xffe3, 0x79 | 0x7a]));
                                    if !undo_redo
                                        && let Some(issued) = editable.as_ref()
                                        && let Some(receiver) = proof.receiver.borrow().as_ref()
                                        && let Some(edit) = b.program_edit.as_mut()
                                        && let Some(Ok(after)) = edit.published(&f.frame_id)
                                    {
                                        let before = issued.view("")["text"]
                                            .as_str()
                                            .unwrap_or_default()
                                            .to_owned();
                                        let after = after.view("")["text"]
                                            .as_str()
                                            .unwrap_or_default()
                                            .to_owned();
                                        if before != after {
                                            edit.history = Some(ProgramEditHistory {
                                                receiver: receiver.clone(),
                                                before,
                                                after,
                                            });
                                        }
                                    }
                                    return Ok(None);
                                }
                            }
                            _ => {
                                candidate =
                                    raster_readback(b, &f, proof, &gesture, editable.as_ref()).then(
                                        || RasterCandidate {
                                            rgb,
                                            sha256,
                                            frame_id: f.frame_id,
                                            since: Instant::now(),
                                            caret: None,
                                        },
                                    )
                            }
                        }
                    } else {
                        candidate = None;
                    }
                    if !settle_retry(until)? {
                        break;
                    }
                    continue;
                }
                let changed = same_drawable
                    && !crop(pixels, before.width, region).eq(crop(&bytes, f.width, region));
                record["effect"] = json!({"after":f});
                if same_drawable {
                    record["effect"]["region_changed"] = json!(changed);
                }
                require(joined, "unjoined_effect")?;
                if let (Gesture::Paste(text), Some(issued), Some(receiver)) =
                    (&gesture, editable.as_ref(), semantic_edit.as_ref())
                {
                    if let Some(edit) = b.program_edit.as_mut()
                        && let Some(view) = edit
                            .publication
                            .as_ref()
                            .filter(|view| view.frame == f.frame_id)
                        && let Ok(snapshot) = view.snapshot()
                        && let Ok(after) = &snapshot.editable
                        && after.focused
                        && let Some(access) = &edit.raster_access
                        && let Ok(target) =
                            RasterTargetView::from(ProgramTarget::Editable(after), snapshot)
                        && let Ok(current) = access.receiver(
                            &b.w,
                            &x11::title(&b.x, b.w.xid)?,
                            &target,
                            Some(after.object()),
                            &gesture,
                        )
                        && receiver.same_object(&current)
                        && serde_json::from_value::<RasterEditable>(issued.view(""))?
                            .proves_replacement(&serde_json::from_value(after.view(""))?, text)
                    {
                        authority_live()?;
                        edit.history = ProgramEditHistory::from_edit(current, issued, after);
                        record["effect"]["kind"] = json!("private-clipboard-paste");
                        record["effect"]["sha256"] = json!(frame::digest(text.as_bytes()));
                        return Ok(None);
                    }
                    require(settle_retry(until)?, "ax_edit_unproved")?;
                    continue;
                }
                if let Some(issued) = editable.as_ref().filter(|_| !save) {
                    if let Some(edit) = b.program_edit.as_mut()
                        && let Some(view) = edit
                            .publication
                            .as_ref()
                            .filter(|view| view.frame == f.frame_id && view.drawable == b.w)
                        && let Ok(snapshot) = view.snapshot()
                        && let Ok(after) = &snapshot.editable
                        && issued.proves_insert(after, a.text.as_deref().unwrap_or_default())
                    {
                        record["effect"]["kind"] = json!("visible-buffer-insert");
                        record["effect"]["editable"] = after.view(&f.frame_id);
                        edit.history = semantic_edit.as_ref().and_then(|prior| {
                            let access = edit.raster_access.as_ref()?;
                            let title = x11::title(&b.x, b.w.xid).ok()?;
                            let target =
                                RasterTargetView::from(ProgramTarget::Editable(after), snapshot)
                                    .ok()?;
                            let receiver = access
                                .receiver(&b.w, &title, &target, Some(after.object()), &gesture)
                                .ok()?;
                            if !prior.same_object(&receiver) {
                                return None;
                            }
                            ProgramEditHistory::from_edit(receiver, issued, after)
                        });
                        authority_live()?;
                        return Ok(None);
                    }
                    require(settle_retry(until)?, "ax_edit_unproved")?;
                    continue;
                }
                if changed || expected.is_none() || !settle_retry(until)? {
                    return Ok(None);
                }
            }
            record["status"] = json!("unproved");
            record["reason"] = json!("region_change_unproved");
            Ok(None)
        };
        let effect = timed("settle_probe", || with_child_deadline(until, settle));
        let effect = match effect {
            Err(error) if error.code == CHILD_DEADLINE => {
                if raster.is_some() {
                    record["status"] = json!("unproved");
                    record["reason"] = json!("region_change_unproved");
                    Ok(None)
                } else if focus.is_some() {
                    Err(Fault::refuse("unjoined_effect"))
                } else if clipboard || editable.is_some() && !save {
                    Err(Fault::refuse("ax_edit_unproved"))
                } else if record["effect"]["after"].is_object() {
                    // The last joined frame is still the result of an ordinary change poll.
                    Ok(None)
                } else {
                    Err(Fault::refuse("unjoined_effect"))
                }
            }
            other => other,
        };
        if raster.is_some() && matches!(effect, Ok(None)) && download_triggered(b) {
            record["status"] = json!("unproved");
            record["reason"] = json!("download_unproved");
        }
        let effect = if focus.is_some() {
            let receipt = b.finish_activation(effect.as_ref().ok().and_then(Option::as_ref));
            effect.and_then(|frame| {
                let activation = receipt
                    .map_err(|_| Fault::refuse("unjoined_effect"))?
                    .ok_or_else(|| Fault::refuse("unjoined_effect"))?;
                record["effect"] = json!({"after":frame,"activation":activation});
                Ok(())
            })
        } else {
            effect.map(drop)
        };
        record["effect_wait_ns"] = json!(ns(start));
        record["settle_end_mono_ns"] = json!(crate::action::mono_ns());
        record["polls"] = json!(polls);
        effect
    }
}

fn save_as_focus(b: &Binding, p: &Proposal) -> Option<FocusProgram> {
    let action = &p.decision.action;
    if b.program_edit.is_none()
        || b.program.is_none()
        || b.w.executable.file_name()?.to_str()? != "gedit"
        || action.kind != "key"
        || action.element_id.is_some()
        || !p.expects_state_change()
    {
        return None;
    }
    let title = x11::title(&b.x, b.w.xid).ok()?;
    match (action.keysym.as_deref(), b.w.xid == b.main()) {
        (Some("ctrl+shift+s"), true) => Some(FocusProgram::Dialog),
        (Some("ctrl+s"), true)
            if title
                .trim_start_matches('*')
                .starts_with("Untitled Document ") =>
        {
            Some(FocusProgram::Dialog)
        }
        (Some("return" | "escape"), false) if title == "Save As" => Some(FocusProgram::Main),
        _ => None,
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        cell::{Cell, RefCell},
        thread::LocalKey,
    };
    use x11::tests::{TestDisplay, XMESSAGE, require_xmessage, window};
    use x11rb::wrapper::ConnectionExt as _;

    type Interposition = RefCell<Option<Box<dyn FnOnce()>>>;
    thread_local! {
        pub(super) static BEFORE_PROGRAM_PUBLICATION: Interposition = const { RefCell::new(None) };
        pub(super) static AFTER_PROGRAM_FOCUS: Interposition = const { RefCell::new(None) };
        pub(super) static BEFORE_DISPATCH_CUSTODY: Interposition = const { RefCell::new(None) };
        pub(super) static BEFORE_DELIVERY_PROOF: Interposition = const { RefCell::new(None) };
        pub(super) static AFTER_RASTER_HOVER: Interposition = const { RefCell::new(None) };
        pub(super) static BEFORE_SETTLE: Interposition = const { RefCell::new(None) };
        pub(super) static BEFORE_BROWSER_POPUP_RECHECK: Interposition = const { RefCell::new(None) };
        pub(super) static ROTATE_BROWSER_AFTER_PIXELS: Cell<bool> = const { Cell::new(false) };
        pub(super) static BEFORE_ACTIVATION_RESTORE: Interposition = const { RefCell::new(None) };
        pub(super) static LOSE_WATCH_CONNECTION: Cell<bool> = const { Cell::new(false) };
        pub(super) static FAIL_XTEST_ACK: Cell<bool> = const { Cell::new(false) };
        pub(super) static FAIL_PROGRAM_RAISE: Cell<bool> = const { Cell::new(false) };
        pub(super) static DROP_SETTLE_FRAME: Cell<bool> = const { Cell::new(false) };
    }

    pub(super) fn interpose(hook: &'static LocalKey<Interposition>) {
        if let Some(after) = hook.take() {
            after();
        }
    }

    #[test]
    fn perf3_native_wait_is_exclusive_to_its_stage() {
        {
            let _request = TimingRequest::start();
            timed("dispatch_input", || {
                authority_sleep(Duration::from_millis(300)).unwrap();
            });
            let timing = native_timing().unwrap();
            let rows = timing["stages"].as_array().unwrap();
            let duration = |name| {
                rows.iter()
                    .filter(|row| row[0] == name)
                    .map(|row| row[2].as_u64().unwrap())
                    .sum::<u64>()
            };
            assert!(duration("settle_wait") >= 300_000_000);
            assert!(duration("dispatch_input") < 100_000_000);
        }
        assert!(native_timing().is_none());
    }

    #[test]
    fn perf3_long_trace_conserves_exclusive_waits_and_work() {
        let mut timing = NativeTiming::default();
        let start = 1_000_000;
        let mut now = start;
        for (name, ms) in [("atspi", 30), ("poll_wait", 25)]
            .into_iter()
            .cycle()
            .take(64)
            .chain([("queue_wait", 2), ("settle_wait", 25)])
        {
            timing.active = Some((name, now));
            now += ms * 1_000_000;
            timing.pause(now);
            if name == "atspi" {
                now += 1_000_000;
            }
        }
        assert_eq!(timing.begin_ns, start);
        assert_eq!(timing.end_ns, now);
        assert_eq!(
            timing.stages,
            [
                ("atspi", start, 960_000_000),
                ("dispatch", start + 30_000_000, 32_000_000),
                ("poll_wait", start + 31_000_000, 800_000_000),
                ("queue_wait", now - 27_000_000, 2_000_000),
                ("settle_wait", now - 25_000_000, 25_000_000),
            ]
        );
        assert_eq!(
            timing.stages.iter().map(|row| row.2).sum::<u64>(),
            now - start
        );
    }

    #[test]
    fn dmok_caret_stability_requires_persistent_content_change() {
        let proof = RasterProof {
            region: (0, 0, 32, 24),
            before_rgb: vec![0; 32 * 24 * 3],
            before_sha256: String::new(),
            dispatched: Cell::new(true),
            gesture_endpoints: Cell::new(None),
            pre_input_rgb: RefCell::new(None),
            receiver: RefCell::new(None),
            ax_fallback: Cell::new(None),
            browser_readback: RefCell::new(None),
        };
        let gesture = Gesture::Chord(vec![0xffc9]);
        let mut blink = proof.before_rgb.clone();
        for row in blink.chunks_exact_mut(32 * 3).take(16) {
            row[..3].fill(200);
        }
        assert!(proof.caret_changed(&blink));
        assert!(!proof.changed(&blink, &gesture, None));
        proof.pre_input_rgb.replace(Some(blink.clone()));
        assert!(!proof.changed(&proof.before_rgb, &gesture, None));

        let mut content = proof.before_rgb.clone();
        for row in content.chunks_exact_mut(32 * 3).skip(18).take(4) {
            row[8 * 3..28 * 3].fill(200);
        }
        let mut fading = content.clone();
        for row in fading.chunks_exact_mut(32 * 3).take(16) {
            row[..3].fill(100);
        }
        let mut candidate = RasterCandidate {
            sha256: frame::digest(&content),
            rgb: content,
            frame_id: "first".into(),
            since: Instant::now(),
            caret: None,
        };
        assert!(candidate.matches(&fading, &frame::digest(&fading), 32, true));
        assert!(proof.changed(&fading, &gesture, candidate.caret));
        fading[31 * 3] = 100;
        assert!(!candidate.matches(&fading, &frame::digest(&fading), 32, true));
    }

    fn action(kind: &str, fields: Value) -> Action {
        let mut action = json!({"kind":kind,"x":null,"y":null,"keysym":null,"text":null,"ms":null,"element_id":null,"mark_id":null});
        for (k, v) in fields.as_object().unwrap() {
            action[k] = v.clone();
        }
        let body = json!({"run":"run-1","proposal_id":"step-1","host":"h","session":"s","frame":"f","target":"f",
            "decision":{"schema":"cu.action/v1","observation":"o","action":action,
                "expectation":{"kind":"state_change","region":null},"confidence":0.5,"need_reasoning":null}});
        Proposal::decode(&body.to_string()).unwrap().decision.action
    }

    #[test]
    fn program_editable_oversized_terminal_keeps_the_dispatch_count() {
        let reply = |text| {
            json!({"run":"r","proposal_id":"p","body_sha256":"d","original_host":"h","reply_host":"h",
                "terminal":{"status":"settled","dispatch_count":1,"before":{"frame_id":"f"},
                    "ack":{"control_epoch":2},"effect":{"after":{"frame_id":"next"},
                        "kind":"visible-buffer-insert","editable":{"text":text}}}})
        };
        let short = reply("Quartz 742".to_owned());
        let mut bounded = short.clone();
        bound_editable_reply(&mut bounded).unwrap();
        assert_eq!(bounded, short);

        let room = crate::ipc::result_room();
        let mut oversized = reply("\"".repeat(room / 2));
        assert!(serde_json::to_vec(&oversized).unwrap().len() > room);
        bound_editable_reply(&mut oversized).unwrap();
        assert!(serde_json::to_vec(&oversized).unwrap().len() <= room);
        assert_eq!(
            oversized["terminal"],
            json!({"status":"unknown","dispatch_count":1,"reason":"ax_text_extent"})
        );
    }

    #[test]
    fn visual_type_stays_at_the_caret() {
        let typed = visual_gesture(&action("type", json!({"text":"Approved\n"}))).unwrap();
        assert!(matches!(typed, Gesture::VisualText(ref t) if t == "Approved\n"));
        let click = visual_gesture(&action("click", json!({"x":3,"y":4}))).unwrap();
        assert!(matches!(click, Gesture::Click(3, 4)));
        let key = visual_gesture(&action("key", json!({"keysym":"ctrl+a"}))).unwrap();
        assert!(matches!(key, Gesture::Chord(ref k) if k.len() == 2));
        let refused = visual_gesture(&action("click", json!({"element_id":"e3"})));
        assert_eq!(refused.err().unwrap().code, "invalid_visual_click");
    }

    #[test]
    fn program_modal_frame_and_epoch() {
        let display = TestDisplay::new();
        let actor = display.connect();
        let mut b = program_fixture(&display, &actor);
        let before: Frame = serde_json::from_value(b.capture("s", "h").unwrap().0).unwrap();
        let id = &before.frame_id;
        let ack = b.act(id, &Gesture::Click(12, 12)).unwrap().0;
        let after = b.capture("s", "h").unwrap().0;
        let check = |field: &str, value: Value| {
            let mut f = after.clone();
            f[field] = value;
            joined(&before, &serde_json::from_value(f).unwrap(), &ack)
        };
        assert!(check("sequence", json!(before.sequence + 1)));
        for (field, value) in [
            ("sequence", json!(before.sequence)),
            ("control_epoch", json!(before.control_epoch + 2)),
            ("geometry_epoch", json!(before.geometry_epoch + 1)),
            ("xid", json!(before.xid + 1)),
            ("pid", json!(before.pid + 1)),
            ("start_time", json!(before.start_time + 1)),
            ("width", json!(before.width + 1)),
            ("host", json!("foreign-h")),
            ("session", json!("foreign-s")),
        ] {
            assert!(!check(field, value), "{field}");
        }
        let after = serde_json::from_value(after).unwrap();
        assert!(!joined(&before, &after, &Value::Null));
        assert!(!joined(
            &before,
            &after,
            &json!({"frame_id":"wrong","control_epoch":before.control_epoch + 1})
        ));
        release(&mut b.credits, id).unwrap();
        release(&mut b.credits, &after.frame_id).unwrap();
        for (kind, fields, expect, region) in [
            ("click", json!({"x":12,"y":12}), "state_change", Value::Null),
            (
                "click",
                json!({"x":12,"y":12}),
                "changed_region",
                json!({"x":0,"y":0,"w":8,"h":8}),
            ),
            ("wait", json!({"ms":0}), "none", Value::Null),
            ("done", json!({}), "none", Value::Null),
        ] {
            let before = b.capture("s", "h").unwrap().0;
            let id = before["frame_id"].as_str().unwrap();
            let body = json!({"run":"run-1","proposal_id":"ordinary","host":"h","session":"s","frame":id,"target":id,
                "decision":{"schema":"cu.action/v1","observation":"o","action":action(kind,fields),
                    "expectation":{"kind":expect,"region":region},"confidence":0.5,"need_reasoning":null}});
            let p = Proposal::decode(&body.to_string()).unwrap();
            let mut visual = b.visual.take().unwrap();
            let mut record = json!({"dispatch_count":0});
            let credits = b.credits.len();
            visual.execute(&mut b, &p, &mut record).unwrap();
            b.visual = Some(visual);
            assert_eq!(record["dispatch_count"], u8::from(kind == "click"));
            if kind == "click" {
                assert!(record["polls"].as_u64().unwrap() > 1);
                assert_eq!(record["effect"]["region_changed"], false);
                assert_eq!(b.credits.len(), credits);
            } else {
                assert!(record.get("ack").is_none());
            }
            release(&mut b.credits, id).unwrap();
        }
        observation_uses_original_deadline(&display, b);
    }

    fn observation_uses_original_deadline(display: &TestDisplay, binding: Binding) {
        use std::{sync::mpsc, thread};

        let mut service = Service::new(&display.work).unwrap();
        let session = "s".to_owned();
        service.publish(display.identity().0, binding, json!({}), session.clone());
        let binding = &service.live[&session].binding;
        let observe = |kind| service.observation(session.clone(), kind).unwrap();
        let state = |b: &Binding| {
            let publication = b.visual.as_ref().unwrap().publication.as_ref();
            (
                b.sequence,
                b.credits.clone(),
                b.grant.clone(),
                publication.map(|(frame, _, _)| frame.frame_id.clone()),
            )
        };
        let held = binding.lock().unwrap();
        let before = state(&held);
        assert_eq!(
            observe(Observation::View)(Some(Instant::now() + Duration::from_secs(2)))
                .unwrap_err()
                .code,
            "session_busy",
        );
        let (started, waiting) = mpsc::sync_channel(0);
        let (outcome, result) = mpsc::channel();
        let expired = observe(Observation::Frame);
        let worker = thread::spawn(move || {
            let end = Instant::now() + Duration::from_millis(100);
            x11::deadline(end);
            started.send(()).unwrap();
            outcome.send(expired(Some(end))).unwrap();
        });
        waiting.recv_timeout(Duration::from_secs(2)).unwrap();
        let while_held = result.recv_timeout(Duration::from_secs(1));
        drop(held);
        worker.join().unwrap();
        assert_eq!(
            while_held
                .expect("observation waited past its deadline with the binding held")
                .unwrap_err()
                .code,
            "deadline",
        );
        assert_eq!(state(&binding.lock().unwrap()), before);
        assert_eq!(
            observe(Observation::Frame)(Some(Instant::now()))
                .unwrap_err()
                .code,
            "deadline",
        );
        assert_eq!(state(&binding.lock().unwrap()), before);

        let held = binding.lock().unwrap();
        let (started, waiting) = mpsc::sync_channel(0);
        let fresh = observe(Observation::Frame);
        let worker = thread::spawn(move || {
            let end = Instant::now() + Duration::from_secs(2);
            x11::deadline(end);
            started.send(()).unwrap();
            fresh(Some(end))
        });
        waiting.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(state(&held), before);
        drop(held);
        let (captured, pixels) = worker.join().unwrap().unwrap();
        assert!(!pixels.is_empty());
        assert_eq!(captured["sequence"], before.0 + 1);
        let credit = captured["frame_id"].as_str().unwrap();
        assert!(binding.lock().unwrap().credits.contains(credit));
        service.release_credit(&session, credit.to_owned()).unwrap()().unwrap();
        assert_eq!(binding.lock().unwrap().credits, before.1);
    }

    #[test]
    fn authority_queue_expiry_refuses_without_delivery_and_replays() {
        use crate::budget::{Calibration, Kind, RequestBudget};
        use std::{sync::mpsc, thread};

        let display = TestDisplay::new();
        let actor = display.connect();
        let mut service = Service::new(&display.work).unwrap();
        service.incarnation = "h".into();
        service.start_run("run-1", "s").unwrap();
        let mut b = program_fixture(&display, &actor);
        actor
            .change_window_attributes(
                b.w.xid,
                &ChangeWindowAttributesAux::new()
                    .event_mask(EventMask::BUTTON_PRESS | EventMask::BUTTON_RELEASE),
            )
            .unwrap()
            .check()
            .unwrap();
        let frame = b.capture("s", "h").unwrap().0;
        service.publish(display.identity().0, b, json!({}), "s".into());
        let binding = &service.live["s"].binding;
        let held = binding.lock().unwrap();
        let mut body = modal_proposal(&frame, "queued", "");
        body["decision"]["expectation"] = json!({"kind":"none","region":null});
        let proposal = *Proposal::decode(&body.to_string()).unwrap();
        let budget = RequestBudget::start(Calibration::process(), Kind::Ordinary)
            .limit(Duration::from_millis(650));
        let job = with_request_budget(budget, || service.job(&proposal));
        let queued = proposal.clone();
        let (send, receive) = mpsc::channel();
        let worker = thread::spawn(move || {
            x11::deadline(budget.operation_deadline());
            send.send(job.run(queued, false)).unwrap();
        });
        let expired = receive.recv_timeout(Duration::from_secs(2));
        drop(held);
        worker.join().unwrap();
        assert_eq!(
            expired
                .expect("budget must bound the binding queue")
                .unwrap_err()
                .code,
            "deadline"
        );
        assert!(service.ledger.read("run-1").unwrap().entries.is_empty());
        assert_eq!(
            binding.lock().unwrap().grant.as_ref().unwrap().0,
            frame["frame_id"]
        );
        assert!(raster_events(&actor).is_empty());

        let mut delayed = proposal.clone();
        delayed.proposal_id = "delayed-after-admission".into();
        let budget = RequestBudget::current(Kind::Ordinary).limit(Duration::from_secs(1));
        let job = with_request_budget(budget, || service.job(&delayed));
        let work_end = job.deadline.work_end;
        BEFORE_DISPATCH_CUSTODY.set(Some(Box::new(move || {
            thread::sleep(work_end.saturating_duration_since(Instant::now()));
        })));
        let refused = job.run(delayed.clone(), false).unwrap().0;
        assert_eq!(refused["terminal"]["status"], "refused");
        assert_eq!(refused["terminal"]["reason"], "deadline");
        assert_eq!(refused["terminal"]["dispatch_count"], 0);
        assert!(raster_events(&actor).is_empty());
        assert_eq!(service.job(&delayed).run(delayed, true).unwrap().0, refused);
        let first = service
            .job(&proposal)
            .run(proposal.clone(), false)
            .unwrap()
            .0;
        assert_eq!(first["terminal"]["status"], "settled", "{first}");
        assert_eq!(first["terminal"]["dispatch_count"], 1);
        assert_eq!(raster_events(&actor).len(), 2);
        let replay = service.job(&proposal).run(proposal, true).unwrap().0;
        assert_eq!(replay, first);
    }

    #[test]
    fn authority_child_clamps_retries_and_rejects_zero_reference() {
        use crate::budget::{Calibration, PROBE_VERSION, ProbeRound, SAMPLE_COUNT};

        let valid = ProbeRound {
            version: PROBE_VERSION,
            sample_count: SAMPLE_COUNT,
            raster_hash_p50_ns: Some(1.0),
            wakeup_p50_ns: Some(1.0),
            wakeup_p90_ns: Some(1.0),
            rtt_p50_ns: Some(1.0),
        };
        let zero = ProbeRound {
            rtt_p50_ns: Some(0.0),
            ..valid
        };
        let cpu = Calibration::process().cpu;
        let calibrated = Calibration::from_load(Some(valid), Some(valid), cpu);
        let uncalibrated = Calibration::from_load(Some(zero), Some(valid), cpu);
        assert_eq!(uncalibrated.status, "uncalibrated");
        assert_eq!(uncalibrated.reason, Some("invalid_load_reference"));
        assert!(uncalibrated.scale() > calibrated.scale());

        let queued = Duration::from_millis(150);
        let started = Instant::now() - queued;
        let budget = RequestBudget::at(started, 0, uncalibrated, Kind::Ordinary)
            .limit(Duration::from_secs(1));
        let parent_end = budget.operation_deadline();
        let reserved = budget.scaled(COMPLETION_RESERVE_SECONDS);
        with_request_budget(budget, || {
            let end = child_deadline(4.0, Duration::from_secs(2));
            assert_eq!(end, parent_end - reserved);
            assert!(
                end.saturating_duration_since(Instant::now())
                    <= Duration::from_secs(1) - queued - reserved
            );
            let short = child_deadline(0.025, Duration::from_secs(2));
            assert!(short < end);
            with_child_deadline(short, || {
                assert_eq!(child_deadline(4.0, Duration::from_secs(2)), short);
            });
            let mut attempts = 0;
            while retry_poll(parent_end) {
                attempts += 1;
                assert_eq!(child_deadline(4.0, Duration::from_secs(2)), end);
            }
            assert!(attempts > 0);
            assert!(Instant::now() < parent_end);
            assert_eq!(authority_live().unwrap_err().code, "deadline");
        });
        assert!(authority_live().is_ok());
    }

    #[test]
    fn authority_teardown_retains_custody_until_removal_is_proved() {
        use std::fs;

        let display = TestDisplay::new();
        let mut service = Service::new(&display.work).unwrap();
        let staging = display.work.join("owned");
        fs::create_dir(&staging).unwrap();
        let env = Owned::new(&staging, display.identity().0).unwrap();
        let path = fs::read_dir(&staging)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let original = staging.join("held");
        fs::rename(&path, &original).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(service.keep_custody("lost".into(), env, true, Some(7)));
        let expired = RequestBudget::current(Kind::Ordinary).limit(Duration::ZERO);
        with_request_budget(expired, || {
            assert_eq!(authority_live().unwrap_err().code, "deadline");
            let failure = service.close("lost", true, Some(7)).unwrap_err();
            assert_eq!(failure.code, "cleanup_unproved");
            assert!(service.pending.contains_key("lost") && service.retired.is_empty());
            assert!(path.is_dir() && original.is_dir());
            fs::remove_dir(&path).unwrap();
            fs::rename(&original, &path).unwrap();
            let receipt = service.close("lost", true, Some(7)).unwrap().0;
            assert_eq!(receipt["display_clean"], true);
            assert!(!path.exists() && service.pending.is_empty());
            assert_eq!(service.close("lost", true, Some(7)).unwrap().0, receipt);
            assert_eq!(authority_live().unwrap_err().code, "deadline");
        });
    }

    #[test]
    fn program_ax_pending_does_not_issue_targets_and_reader_fault_survives() {
        let f = RasterFixture::new();
        let init = Fault {
            detail: "runtime initialization failed".into(),
            ..Fault::refuse("ax_reader_init")
        };
        let mut editor = ProgramEdit {
            reader: Err(init.clone()),
            publication: None,
            raster_access: None,
            history: None,
            startup_read: true,
        };
        let mut opening = json!({});
        editor.opening().project(&mut opening);
        assert_eq!(
            opening,
            json!({"ax_readiness":"unavailable","reason":init.code})
        );
        assert_eq!(editor.reader.as_ref().err().unwrap().detail, init.detail);
        let drawable = f.binding.lock().unwrap().w.clone();
        for reason in [APP_UNREGISTERED, EDITABLE_MISSING] {
            editor.publication = Some(ProgramPublication {
                frame: "issued".into(),
                drawable: drawable.clone(),
                ax: ProgramAx::failed(Fault::refuse(reason)),
            });
            let view = editor.view("issued").unwrap();
            assert_eq!(
                view,
                json!({"frame_id":"issued","status":"unavailable",
                "ax_readiness":"pending","reason":reason,"next_action":"observe"})
            );
            assert!(editor.published("issued").is_none());
            assert!(
                editor
                    .click("issued", &drawable, "click-issued-0")
                    .is_none()
            );
        }
        f.binding.lock().unwrap().program_edit = Some(editor);
        let frame = f.frame();
        let id = frame["frame_id"].as_str().unwrap();
        let observed = f.binding.lock().unwrap().program_editable(id).unwrap().0;
        assert_eq!(observed["ax_readiness"], "unavailable");
        assert_eq!(observed["reason"], init.code);
    }

    #[test]
    fn program_ax_missing_bus_preserves_cause_and_refuses_unwitnessed_edit() {
        let f = RasterFixture::new();
        let (image, _) = environment::FileIdentity::open(
            Path::new("/usr/bin/Xvfb"),
            Path::new("/usr"),
            "fixture_image",
        )
        .unwrap();
        let pid = std::process::id();
        f.binding.lock().unwrap().program_edit = Some(ProgramEdit {
            reader: ProgramReader::new(crate::atspi::ProgramAccess {
                socket: f._display.work.join("missing-accessibility-socket"),
                bus: (pid, x11::start(pid).unwrap()),
                registry: f._display.identity().2,
                image,
            }),
            publication: None,
            raster_access: None,
            history: None,
            startup_read: true,
        });
        let frame = f.frame();
        let id = frame["frame_id"].as_str().unwrap();
        let view = f.binding.lock().unwrap().program_editable(id).unwrap().0;
        let mut proposal = modal_proposal(&frame, "unwitnessed", "");
        proposal["decision"]["action"] = json!(action(
            "type",
            json!({"element_id":Editable::element_id(id),"text":"never delivered"}),
        ));
        let reply = f.run(&proposal, false).unwrap();
        assert_eq!(reply["terminal"]["status"], "refused", "{reply}");
        assert_eq!(reply["terminal"]["dispatch_count"], 0, "{reply}");
        assert!(raster_events(&f.actor).is_empty());
        assert_eq!(view["ax_readiness"], "unavailable", "{view}");
        assert_eq!(view["reason"], "ax_bus_unavailable", "{view}");
        let frame = f.frame();
        let reply = f
            .run(&f.click(&frame, "missing-bus-raster"), false)
            .unwrap();
        assert_eq!(reply["terminal"]["reason"], "ax_bus_unavailable", "{reply}");
        assert_eq!(reply["terminal"]["dispatch_count"], 0, "{reply}");
        assert!(raster_events(&f.actor).is_empty());
    }

    #[test]
    fn authority_program_read_refuses_before_raster_delivery_or_publication() {
        let f = RasterFixture::new();
        let frame = f.frame();
        let (image, _) = environment::FileIdentity::open(
            Path::new("/usr/bin/Xvfb"),
            Path::new("/usr"),
            "fixture_image",
        )
        .unwrap();
        f.binding.lock().unwrap().program_edit = Some(ProgramEdit {
            reader: ProgramReader::new(crate::atspi::ProgramAccess {
                socket: f._display.work.join("missing-accessibility-socket"),
                bus: (0, 0),
                registry: (0, 0),
                image,
            }),
            publication: None,
            raster_access: None,
            history: None,
            startup_read: true,
        });
        let before = frame["sequence"].as_u64().unwrap();
        let budget = RequestBudget::current(Kind::Ordinary).limit(Duration::ZERO);
        let proposal = f.click(&frame, "short-program");
        let failure = with_request_budget(budget, || f.run(&proposal, false)).unwrap_err();
        assert_eq!(failure.code, "deadline");
        assert!(raster_events(&f.actor).is_empty());
        with_request_budget(budget, || {
            let mut b = f.binding.lock().unwrap();
            let failure = b
                .capture("s", "h")
                .err()
                .expect("capture exceeded parent room");
            assert_eq!(failure.code, "deadline");
            assert_eq!(b.sequence, before);
            assert!(b.program_edit.as_ref().unwrap().startup_read);
        });
        let budget = RequestBudget::current(Kind::Ordinary).limit(Duration::from_secs(2));
        let pending = with_request_budget(budget, || {
            with_child_deadline(Instant::now() + Duration::from_millis(80), || {
                authority_live().unwrap();
                f.frame()
            })
        });
        let id = pending["frame_id"].as_str().unwrap();
        {
            let mut b = f.binding.lock().unwrap();
            let view = b.program_editable(id).unwrap().0;
            assert_eq!(
                view,
                json!({"frame_id":id,"status":"unavailable","ax_readiness":"pending",
                       "reason":"ax_deadline","next_action":"observe"})
            );
            let editor = b.program_edit.as_ref().unwrap();
            assert!(editor.startup_read);
            assert!(editor.published(id).is_none());
        }
        with_request_budget(budget, || {
            with_child_deadline(Instant::now() + Duration::from_millis(80), || {
                let mut b = f.binding.lock().unwrap();
                let visual = b.visual.take();
                let capture = b.capture("s", "h");
                b.visual = visual;
                assert_eq!(capture.unwrap_err().code, CHILD_DEADLINE);
                assert_eq!(b.sequence, pending["sequence"].as_u64().unwrap());
                assert_eq!(
                    b.program_edit
                        .as_ref()
                        .unwrap()
                        .publication
                        .as_ref()
                        .unwrap()
                        .frame,
                    id
                );
            });
        });
        let reply = f.run(&f.click(&pending, "ax-reserve"), false).unwrap();
        assert_eq!(reply["terminal"]["reason"], "ax_deadline", "{reply}");
        assert_eq!(reply["terminal"]["dispatch_count"], 0, "{reply}");
        assert!(raster_events(&f.actor).is_empty());
    }

    #[test]
    #[ignore = "requires system PyGObject, GTK3 and the private AT-SPI registry"]
    fn program_ax_late_registration_and_dispatch_rechecks() {
        let display = TestDisplay::raster();
        let control = display.work.join("ax-control");
        let code = r#"
import ctypes
import os
import pathlib
import sys
os.environ["NO_AT_BRIDGE"] = "1"
import gi
gi.require_version("Gtk", "3.0")
from gi.repository import GLib, Gtk

control = pathlib.Path(sys.argv[1])
window = Gtk.Window(title="Program readiness fixture")
window.set_default_size(360, 240)
box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
window.add(box)
button = Gtk.Button(label="Before")
button.connect("clicked", lambda b: b.set_label("After"))
box.pack_start(button, True, True, 0)
window.show_all()

entry = Gtk.Entry(text="before")
last = None
def update():
    global last
    if not control.exists():
        return True
    command = control.read_text()
    if command == last:
        return True
    if command == "register":
        del os.environ["NO_AT_BRIDGE"]
        bridge = ctypes.CDLL("libatk-bridge-2.0.so.0")
        bridge.atk_bridge_adaptor_init(None, None)
    elif command == "edit":
        box.pack_start(entry, False, False, 0)
        entry.show()
        entry.grab_focus()
        entry.set_position(-1)
    elif command == "change-text":
        entry.set_text("changed")
        entry.set_position(-1)
    elif command == "change-focus":
        button.grab_focus()
    else:
        return True
    last = command
    control.with_suffix(".ack").write_text(last)
    return True

GLib.timeout_add(20, update)
window.connect("destroy", Gtk.main_quit)
Gtk.main()
"#;
        let argv = vec![
            "/usr/bin/python3".into(),
            "-IBc".into(),
            code.into(),
            control.to_str().unwrap().into(),
        ];
        let fixture = AxTestProgram::open(&display, argv);
        let service = &fixture.service;
        let opened = &fixture.opened;
        assert_eq!(opened["ax_readiness"], "pending", "{opened}");
        assert_eq!(opened["reason"], "ax_registration_pending", "{opened}");
        let session = opened["session"].as_str().unwrap();
        let frame = || {
            x11::deadline(Instant::now() + Duration::from_secs(8));
            let budget = RequestBudget::current(Kind::Ordinary).limit(Duration::from_secs(2));
            with_request_budget(budget, || {
                with_child_deadline(Instant::now() + Duration::from_millis(350), || {
                    let mut b = service.binding(session).unwrap();
                    let (frame, _) = b.capture(session, &service.incarnation).unwrap();
                    authority_live().unwrap();
                    let id = frame["frame_id"].as_str().unwrap();
                    release(&mut b.credits, id).unwrap();
                    let view = b.program_editable(id).unwrap().0;
                    (frame, view)
                })
            })
        };
        let command = |name| {
            std::fs::write(&control, name).unwrap();
            let end = Instant::now() + Duration::from_secs(3);
            while std::fs::read_to_string(control.with_extension("ack"))
                .as_deref()
                .ok()
                != Some(name)
            {
                assert!(retry_poll(end), "fixture did not acknowledge {name}");
            }
        };
        let (pending, view) = frame();
        assert_eq!(view["ax_readiness"], "pending", "{view}");
        assert_eq!(view["reason"], APP_UNREGISTERED, "{view}");
        assert_eq!(view["next_action"], "observe", "{view}");
        assert!(view.get("click_targets").is_none());
        assert!(
            !service
                .binding(session)
                .unwrap()
                .program_edit
                .as_ref()
                .unwrap()
                .startup_read
        );
        let click = |before: &Value, id| {
            run_ax_test_action(
                service,
                session,
                before,
                id,
                "click_at",
                json!({"x":before["width"].as_u64().unwrap() / 2,
                       "y":before["height"].as_u64().unwrap() / 2}),
            )
        };
        let terminal = click(&pending, "unregistered-visual");
        assert_eq!(terminal["status"], "settled", "{terminal}");
        assert_eq!(terminal["dispatch_count"], 1, "{terminal}");

        let pid = std::process::id();
        let birth = x11::start(pid).unwrap();
        for (bus, reason) in [
            ((pid, birth), "ax_bus_unavailable"),
            ((pid, birth + 1), "ax_bus_mismatch"),
        ] {
            let (pending, view) = frame();
            assert_eq!(view["reason"], APP_UNREGISTERED, "{view}");
            let (image, _) = environment::FileIdentity::open(
                Path::new("/usr/bin/Xvfb"),
                Path::new("/usr"),
                "fixture_image",
            )
            .unwrap();
            let replacement = ProgramReader::new(crate::atspi::ProgramAccess {
                socket: display.work.join("missing-accessibility-socket"),
                bus,
                registry: display.identity().2,
                image,
            });
            let original = {
                let mut b = service.binding(session).unwrap();
                std::mem::replace(&mut b.program_edit.as_mut().unwrap().reader, replacement)
            };
            let terminal = click(&pending, reason);
            service
                .binding(session)
                .unwrap()
                .program_edit
                .as_mut()
                .unwrap()
                .reader = original;
            assert_eq!(terminal["reason"], reason, "{terminal}");
            assert_eq!(terminal["dispatch_count"], 0, "{terminal}");
        }

        let (pending, view) = frame();
        assert_eq!(view["reason"], APP_UNREGISTERED, "{view}");
        command("register");
        {
            let mut b = service.binding(session).unwrap();
            let w = b.w.clone();
            let limit = Instant::now() + Duration::from_secs(3);
            let title = x11::title(&b.x, w.xid).unwrap();
            let editor = b.program_edit.as_mut().unwrap();
            loop {
                if editor
                    .probe(&w, Some(&title), w.xid, false, ProgramRead::Recheck(None))
                    .is_ok()
                {
                    break;
                }
                assert!(retry_poll(limit), "app did not register");
            }
        }
        let terminal = click(&pending, "registration-changed");
        assert_eq!(terminal["reason"], "ax_receiver_changed", "{terminal}");
        assert_eq!(terminal["dispatch_count"], 0, "{terminal}");
        let (_, ready) = frame();
        assert_eq!(ready["ax_readiness"], "ready", "{ready}");
        assert_eq!(ready["status"], "unavailable", "{ready}");
        assert_eq!(ready["reason"], EDITABLE_MISSING, "{ready}");
        assert!(ready.get("next_action").is_none());

        command("edit");
        for (mutation, reason) in [
            ("change-text", "ax_editable_changed"),
            ("change-focus", "ax_receiver_changed"),
        ] {
            let (before, editable) = frame();
            assert_eq!(editable["ax_readiness"], "ready", "{editable}");
            assert_eq!(editable["status"], "available", "{editable}");
            assert_eq!(editable["focused"], true, "{editable}");
            assert!(editable["selection"].is_null(), "{editable}");
            command(mutation);
            let terminal = run_ax_test_action(
                service,
                session,
                &before,
                mutation,
                "type",
                json!({"text":"never delivered","element_id":Editable::element_id(before["frame_id"].as_str().unwrap())}),
            );
            assert_eq!(terminal["reason"], reason, "{terminal}");
            assert_eq!(terminal["dispatch_count"], 0, "{terminal}");
        }
        let (_, editable) = frame();
        assert_eq!(editable["text"], "changed", "{editable}");
        assert_eq!(editable["focused"], false, "{editable}");
    }

    #[test]
    #[ignore = "requires gedit and the private AT-SPI registry"]
    fn program_ax_gedit_requires_an_editable_witness_for_both_type_routes() {
        let display = TestDisplay::raster();
        let fixture = AxTestProgram::open(&display, vec!["gedit".into()]);
        let service = &fixture.service;
        let opened = &fixture.opened;
        let session = opened["session"].as_str().unwrap();
        let frame = |pending| {
            x11::deadline(Instant::now() + Duration::from_secs(8));
            let mut b = service.binding(session).unwrap();
            assert!(ProgramEdit::expects_editor(&b.w, b.main()));
            let (frame, _) = b.capture(session, &service.incarnation).unwrap();
            let id = frame["frame_id"].as_str().unwrap();
            release(&mut b.credits, id).unwrap();
            if let Some(reason) = pending {
                b.program_edit
                    .as_mut()
                    .unwrap()
                    .publication
                    .as_mut()
                    .unwrap()
                    .ax = ProgramAx::failed(Fault::refuse(reason));
            }
            let view = b.program_editable(id).unwrap().0;
            (frame, view)
        };
        for reason in [APP_UNREGISTERED, EDITABLE_MISSING] {
            for kind in ["type", "type_visible"] {
                let (before, pending) = frame(Some(reason));
                assert_eq!(pending["ax_readiness"], "pending", "{pending}");
                assert_eq!(pending["reason"], reason, "{pending}");
                assert!(pending.get("element_id").is_none());
                let fields = if kind == "type" {
                    json!({"text":"never delivered","element_id":Editable::element_id(before["frame_id"].as_str().unwrap())})
                } else {
                    json!({"text":"never delivered"})
                };
                let terminal = run_ax_test_action(
                    service,
                    session,
                    &before,
                    &format!("{reason}-{kind}"),
                    kind,
                    fields,
                );
                assert_eq!(terminal["reason"], reason, "{terminal}");
                assert_eq!(terminal["dispatch_count"], 0, "{terminal}");
            }
        }
        let (before, ready) = frame(None);
        assert_eq!(ready["ax_readiness"], "ready", "{ready}");
        assert_eq!(ready["status"], "available", "{ready}");
        assert_eq!(ready["text"], "", "{ready}");
        let terminal = run_ax_test_action(
            service,
            session,
            &before,
            "witnessed-edit",
            "type",
            json!({"text":"witnessed","element_id":ready["element_id"]}),
        );
        assert_eq!(terminal["status"], "settled", "{terminal}");
        assert_eq!(terminal["dispatch_count"], 1, "{terminal}");
        assert_eq!(frame(None).1["text"], "witnessed");
    }

    struct AxTestProgram {
        service: Service,
        opened: Value,
    }

    impl AxTestProgram {
        fn open(display: &TestDisplay, argv: Vec<String>) -> Self {
            let number = (150..=155).find(|&n| !x11::xsocket(n).exists()).unwrap();
            x11::deadline(Instant::now() + Duration::from_secs(15));
            let image = environment::resolve_program(&argv).unwrap();
            let mut service = Service::new(&display.work).unwrap();
            let (opened, _) = service
                .open_program(ProgramOpen {
                    run: "run-1".into(),
                    placement: Placement::New {
                        display: format!(":{number}"),
                        screen: "1280x900x24".into(),
                    },
                    launch: environment::Launch::Argv { argv },
                    executable_identity: Some(image),
                    seeds: None,
                })
                .unwrap();
            Self { service, opened }
        }
    }

    impl Drop for AxTestProgram {
        fn drop(&mut self) {
            x11::deadline(Instant::now() + Duration::from_secs(8));
            let session = self.opened["session"].as_str().unwrap();
            let receipt = self.service.close(session, true, None);
            if !std::thread::panicking() {
                assert_eq!(receipt.unwrap().0["display_clean"], true);
            }
        }
    }

    fn run_ax_test_action(
        service: &Service,
        session: &str,
        before: &Value,
        id: &str,
        kind: &str,
        fields: Value,
    ) -> Value {
        let mut body = modal_proposal(before, id, "");
        body["host"] = json!(service.incarnation);
        body["session"] = json!(session);
        body["decision"]["action"] = json!(action(kind, fields));
        if matches!(kind, "click_at" | "type_visible") {
            body["decision"]["expectation"] = json!({"kind":"changed_region","region":{
                "x":0,"y":0,"w":before["width"],"h":before["height"]
            }});
        }
        x11::deadline(Instant::now() + Duration::from_secs(8));
        let job = Job {
            ledger: service.ledger.clone(),
            binding: Some(service.live[session].binding.clone()),
            host: service.incarnation.clone(),
            deadline: AuthorityDeadline::admit(Kind::Ordinary),
        };
        job.run(*Proposal::decode(&body.to_string()).unwrap(), false)
            .unwrap()
            .0["terminal"]
            .clone()
    }

    #[test]
    fn authority_child_poll_cutoff_preserves_parent_adapter_room() {
        let parent = RequestBudget::current(Kind::Ordinary).limit(Duration::from_secs(5));
        with_request_budget(parent, || {
            let until = Instant::now() + Duration::from_millis(100);
            with_child_deadline(until, || {
                assert!(require_child_room(Duration::from_secs(2)).is_ok());
                assert_eq!(
                    require_child_room(Duration::from_secs(5)).unwrap_err().code,
                    "deadline",
                );
                while retry_poll(parent.operation_deadline()) {}
                assert_eq!(authority_live().unwrap_err().code, CHILD_DEADLINE);
            });
            assert!(authority_live().is_ok());
        });
    }

    #[test]
    fn authority_viewer_attach_checks_room_before_native_setup() {
        use std::os::unix::fs::PermissionsExt;

        let display = TestDisplay::new();
        let auth = display.work.join("auth");
        std::fs::set_permissions(&auth, std::fs::Permissions::from_mode(0o600)).unwrap();
        let actor = display.connect();
        let xid = window(&actor, x11::root(&actor), 10, WindowClass::INPUT_OUTPUT);
        actor
            .change_property8(
                PropMode::REPLACE,
                xid,
                AtomEnum::WM_CLASS,
                AtomEnum::STRING,
                b"fixture\0Fixture\0",
            )
            .unwrap()
            .check()
            .unwrap();
        let mut service = Service::new(&display.work).unwrap();
        let mut attach = || {
            service
                .attach(
                    Surface {
                        display: format!(":{}", display.identity().0),
                        xauthority: auth.clone(),
                        xid,
                        pid: std::process::id(),
                        start_time: x11::start(std::process::id()).unwrap(),
                    },
                    None,
                    None,
                    None,
                    Some(
                        serde_json::from_value(json!({
                            "run": "viewer",
                            "socket": display.work.join("missing-widget-bus"),
                            "bus_id": "0".repeat(32),
                            "app": ":1.1",
                            "executable_sha256": "0".repeat(64),
                            "protocol": "vnc",
                        }))
                        .unwrap(),
                    ),
                )
                .err()
                .unwrap()
                .code
        };
        let budget = RequestBudget::current(Kind::Ordinary).limit(Duration::from_secs(2));
        assert_eq!(with_request_budget(budget, &mut attach), "deadline");
        assert_eq!(attach(), "viewer_identity_mismatch");
        assert!(service.live.is_empty());
    }

    #[test]
    #[ignore = "requires installed Google Chrome and private Xvfb"]
    fn authority_visual_parent_room_failure_fences_delivered_input() {
        let f = BrowserRasterFixture::new();
        let p = Proposal::decode(&f.proposal().to_string()).unwrap();
        let queued = Duration::from_secs(2);
        let budget = RequestBudget::at(
            Instant::now() - queued,
            0,
            crate::budget::Calibration::process(),
            Kind::Ordinary,
        )
        .limit(Duration::from_secs(8));
        let job = with_request_budget(budget, || f.service.job(&p));
        let work_end = job.deadline.work_end;
        x11::deadline(budget.operation_deadline());
        BEFORE_SETTLE.set(Some(Box::new(move || {
            std::thread::sleep(
                (work_end - Duration::from_millis(900)).saturating_duration_since(Instant::now()),
            );
        })));
        let reply = job.run(*p.clone(), false).unwrap().0;
        let terminal = &reply["terminal"];
        assert_eq!(terminal["status"], "unknown", "{terminal}");
        assert_eq!(terminal["reason"], "deadline", "{terminal}");
        assert_eq!(terminal["dispatch_count"], 1, "{terminal}");
        assert!(
            terminal.get("effect").is_none_or(Value::is_null),
            "{terminal}"
        );
        assert!(Instant::now() < work_end);
        assert!(f.service.binding(&f.session).unwrap().uncertain);
        assert_eq!(f.service.job(&p).run(*p, true).unwrap().0, reply);
    }

    #[test]
    #[ignore = "requires installed Google Chrome and private Xvfb"]
    fn authority_browser_navigation_room_preserves_publication() {
        let mut f = BrowserRasterFixture::new();
        f.script(
            r#"document.body.insertAdjacentHTML('beforeend',
            '<a href="/navigated">Navigate</a><input aria-label="Editor" value="ab">')"#,
        );
        f.recapture();
        let targets = f.targets();
        let link = targets
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["editable"] == false)
            .unwrap();
        let frame = f.frame["frame_id"].as_str().unwrap();
        let click = BrowserInput::Click {
            target: link["id"].as_str().unwrap().into(),
        };
        let budget = RequestBudget::current(Kind::Ordinary).limit(Duration::from_secs(6));
        with_request_budget(budget, || {
            let mut b = f.service.binding(&f.session).unwrap();
            let failure = b
                .browser_input(frame, click)
                .err()
                .expect("navigation exceeded parent room");
            assert_eq!(failure.code, "deadline");
            assert_eq!(b.grant.as_ref().unwrap().0, frame);
            assert_eq!(
                b.owned_browser
                    .as_ref()
                    .unwrap()
                    .publication
                    .as_ref()
                    .unwrap()
                    .frame,
                frame
            );
        });
        assert_eq!(f.script("location.pathname"), "/canvas");

        f.script("document.querySelector('input').focus(); document.activeElement.setSelectionRange(2, 2)");
        f.recapture();
        let targets = f.targets();
        let field = targets
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["editable"] == true)
            .unwrap();
        let frame = f.frame["frame_id"].as_str().unwrap();
        let key = BrowserInput::Key {
            target: field["id"].as_str().unwrap().into(),
            keysym: "BackSpace".into(),
        };
        let budget = RequestBudget::current(Kind::Ordinary).limit(Duration::from_secs(6));
        with_request_budget(budget, || {
            f.service
                .binding(&f.session)
                .unwrap()
                .browser_input(frame, key)
                .unwrap();
        });
        assert_eq!(f.script("document.activeElement.value"), "a");
    }

    #[test]
    #[ignore = "requires installed Google Chrome and private Xvfb"]
    fn authority_expired_profile_rollback_bypasses_the_x11_lane() {
        let f = BrowserRasterFixture::new();
        let receipt = {
            let mut binding = f.service.binding(&f.session).unwrap();
            let mut owned = binding.owned.take().unwrap();
            let budget = RequestBudget::current(Kind::Ordinary).limit(Duration::ZERO);
            x11::deadline(budget.operation_deadline());
            let receipt = with_request_budget(budget, || {
                let receipt = cleanup_failed_open(
                    &mut owned,
                    &binding.x,
                    &binding.w,
                    &Fault::refuse("deadline"),
                );
                assert_eq!(authority_live().unwrap_err().code, "deadline");
                receipt
            });
            binding.owned = Some(owned);
            receipt.unwrap()
        };
        assert_eq!(receipt["display_clean"], true, "{receipt}");
        assert!(!x11::xsocket(f.display).exists());
    }

    fn program_fixture(display: &TestDisplay, actor: &X) -> Binding {
        let main = window(actor, x11::root(actor), 10, WindowClass::INPUT_OUTPUT);
        actor
            .set_input_focus(InputFocus::PARENT, main, 0u32)
            .unwrap()
            .check()
            .unwrap();
        let pid = std::process::id();
        let x = display.connect();
        let initial = x11::witness_with(&x, main, pid, x11::start(pid).unwrap(), false).unwrap();
        watch(&x, main).unwrap();
        let env = Owned::new(&display.work, 200).unwrap();
        let mut b = Binding::new(x, initial.clone(), Some(env));
        b.program = Some(Program {
            display: environment::tests::authenticated_custody(display),
            group: rustix::process::getpgrp(),
            process_root: None,
            main: initial,
            focus: (0, 0),
            path: vec![],
        });
        b.visual = Some(Visual {
            run: "run-1".into(),
            publication: None,
        });
        b
    }

    #[test]
    fn mw1_filters_preopen_windows_and_retires_unmapped_indices() {
        let display = TestDisplay::new();
        let actor = display.connect();
        let root = x11::root(&actor);
        let mut b = program_fixture(&display, &actor);
        let first = b.w.clone();
        let preopen = window(&actor, root, 150, WindowClass::INPUT_OUTPUT);
        actor.unmap_window(preopen).unwrap().check().unwrap();
        b.dead.program = Some(ProgramWindows::start(&b.x, &first).unwrap());
        b.dead.enroll(&b.x, first.xid).unwrap();
        actor.map_window(preopen).unwrap().check().unwrap();
        let second = window(&actor, root, 300, WindowClass::INPUT_OUTPUT);
        b.refresh().unwrap();
        let windows = b.dead.program.as_ref().unwrap();
        assert_eq!(windows.index(0), Some(first.xid));
        assert_eq!(windows.index(1), Some(second));
        assert!(!windows.live.contains_key(&preopen));
        let (frame, _) = b.capture("s", "h").unwrap();
        let id = frame["frame_id"].as_str().unwrap();
        let (chosen, _) = b.select_program_window(id, 1).unwrap();
        assert_eq!(chosen["focus"], second);
        assert_eq!(
            actor.get_input_focus().unwrap().reply().unwrap().focus,
            second
        );
        release(&mut b.credits, id).unwrap();
        let (frame, _) = b.capture("s", "h").unwrap();
        let id = frame["frame_id"].as_str().unwrap();
        let (target, _) = b.program_window(id).unwrap();
        assert_eq!(target["active"], second);
        assert_eq!(target["dialog"], false);
        assert_eq!(
            b.select_program_window(id, 9).unwrap_err().code,
            "stale_window"
        );
        assert_eq!(
            actor.get_input_focus().unwrap().reply().unwrap().focus,
            second
        );
        release(&mut b.credits, id).unwrap();

        actor.unmap_window(second).unwrap().check().unwrap();
        actor.map_window(second).unwrap().check().unwrap();
        focus_window(&actor, first.xid);
        b.refresh().unwrap();
        assert_eq!(b.dead.program.as_ref().unwrap().index(1), None);
        assert_eq!(b.dead.program.as_ref().unwrap().index(2), Some(second));
        actor.destroy_window(first.xid).unwrap().check().unwrap();
        focus_window(&actor, second);
        b.refresh().unwrap();
        assert_eq!(b.w.xid, second);
        assert_eq!(b.dead.program.as_ref().unwrap().index(0), None);
    }

    fn mw1_binding(display: &TestDisplay, actor: &X) -> Binding {
        let mut b = program_fixture(display, actor);
        b.dead.program = Some(ProgramWindows::start(&b.x, &b.w).unwrap());
        b.dead.enroll(&b.x, b.w.xid).unwrap();
        b
    }

    #[test]
    fn keyx_child_focus_preserves_control_and_spends_frame() {
        for managed in [false, true] {
            let display = TestDisplay::new();
            let actor = display.connect();
            let mut b = if managed {
                mw1_binding(&display, &actor)
            } else {
                program_fixture(&display, &actor)
            };
            let main = b.main();
            let first = window(&actor, main, 0, WindowClass::INPUT_OUTPUT);
            let second = window(&actor, main, 10, WindowClass::INPUT_OUTPUT);
            let (frame, _) = b.capture("s", "h").unwrap();
            let id = frame["frame_id"].as_str().unwrap();
            let (geometry, control) = (b.geometry, b.control);
            focus_window(&actor, first);
            b.refresh().unwrap();
            assert_eq!(
                (b.geometry, b.control),
                (geometry + 1, control),
                "managed={managed}"
            );
            assert_eq!(
                b.dispatch(id, &Gesture::Chord(vec![0xff0d]), None, None, None)
                    .unwrap_err()
                    .code,
                "invalid_grant"
            );
            release(&mut b.credits, id).unwrap();
            focus_window(&actor, second);
            b.refresh().unwrap();
            assert_eq!((b.geometry, b.control), (geometry + 2, control));
            assert_eq!(b.focus_program_at(control).unwrap().0["focus"], main);
            assert_eq!((b.geometry, b.control), (geometry + 3, control));
        }
    }

    #[test]
    fn keyx_focus_loss_invalidates_control_and_empty_focus_is_stable() {
        for managed in [false, true] {
            let display = TestDisplay::new();
            let actor = display.connect();
            let mut service = Service::new(&display.work).unwrap();
            let session = "s".to_owned();
            let mut b = if managed {
                mw1_binding(&display, &actor)
            } else {
                program_fixture(&display, &actor)
            };
            let (frame, _) = b.capture(&session, &service.incarnation).unwrap();
            let id = frame["frame_id"].as_str().unwrap();
            let control = b.control;
            service.publish(display.identity().0, b, json!({}), session.clone());
            let status_epoch = |service: &mut Service| {
                let (status, _) = service
                    .request(Operation::ViewStatus {
                        session: session.clone(),
                    })
                    .unwrap();
                status["control_epoch"].as_u64().unwrap()
            };
            focus_window(&actor, x11::root(&actor));
            let lost = status_epoch(&mut service);
            assert!(lost > control, "managed={managed}");
            {
                let mut b = service.binding(&session).unwrap();
                assert!(b.program.as_ref().unwrap().path.is_empty());
                assert_eq!(
                    b.dispatch(id, &Gesture::Chord(vec![0xff0d]), None, None, None)
                        .unwrap_err()
                        .code,
                    "invalid_grant"
                );
            }
            assert_eq!(status_epoch(&mut service), lost);
            assert_eq!(status_epoch(&mut service), lost);
        }
    }

    #[test]
    fn mw1_select_focused_behind_owned_sibling() {
        let display = TestDisplay::new();
        let actor = display.connect();
        let mut b = mw1_binding(&display, &actor);
        let (frame, _) = b.capture("s", "h").unwrap();
        let id = frame["frame_id"].as_str().unwrap();
        let first = b.w.clone();
        let sibling = window(&actor, x11::root(&actor), 30, WindowClass::INPUT_OUTPUT);
        assert_eq!(
            actor.get_input_focus().unwrap().reply().unwrap().focus,
            first.xid
        );
        assert_eq!(
            x11::unobscured(&actor, &first).unwrap_err().code,
            "drawable_obscured"
        );

        assert_eq!(
            b.select_program_window(id, 0).unwrap().0["focus"],
            first.xid
        );
        assert!(b.dead.program.as_ref().unwrap().live.contains_key(&sibling));
        release(&mut b.credits, id).unwrap();
        assert_eq!(b.capture("s", "h").unwrap().0["xid"], first.xid);
    }

    #[test]
    fn mw1_select_focused_with_foreign_overlap() {
        use std::{os::unix::process::CommandExt, process::Command};

        if !require_xmessage("mw1_select_focused_with_foreign_overlap") {
            return;
        }
        let display = TestDisplay::new();
        let actor = display.connect();
        let mut b = mw1_binding(&display, &actor);
        let (frame, _) = b.capture("s", "h").unwrap();
        let id = frame["frame_id"].as_str().unwrap();
        let first = b.w.clone();
        let mut foreign = Command::new(XMESSAGE)
            .env_clear()
            .env("DISPLAY", format!(":{}", display.identity().0))
            .env("XAUTHORITY", display.work.join("auth"))
            .env("HOME", &display.work)
            .args([
                "-geometry",
                "120x120+30+30",
                "-timeout",
                "8",
                "Foreign overlap",
            ])
            .process_group(0)
            .spawn()
            .unwrap();
        let until = Instant::now() + Duration::from_secs(3);
        let cover = loop {
            let children = actor
                .query_tree(x11::root(&actor))
                .unwrap()
                .reply()
                .unwrap()
                .children;
            if let Some(id) = children.into_iter().find(|&id| {
                x11::client_pid(&actor, id).ok().flatten() == Some(foreign.id())
                    && actor
                        .get_window_attributes(id)
                        .unwrap()
                        .reply()
                        .is_ok_and(|attrs| attrs.map_state == MapState::VIEWABLE)
            }) {
                break Some(id);
            }
            if !retry_poll(until) {
                break None;
            }
        };
        let covering = x11::unobscured(&actor, &first);
        let selected = b.select_program_window(id, 0);
        let focus = actor.get_input_focus().unwrap().reply().unwrap().focus;
        let _ = foreign.kill();
        foreign.wait().unwrap();

        let cover = cover.expect("foreign window did not map");
        assert!(!b.dead.program.as_ref().unwrap().live.contains_key(&cover));
        assert_eq!(covering.unwrap_err().code, "drawable_obscured");
        assert_eq!(selected.unwrap_err().code, "drawable_obscured");
        assert_eq!(focus, first.xid);
    }

    #[test]
    fn mw1_focus_tracks_modal_before_refresh() {
        let display = TestDisplay::new();
        let actor = display.connect();
        let mut b = mw1_binding(&display, &actor);
        let main = b.w.xid;
        let unrelated = window(&actor, x11::root(&actor), 300, WindowClass::INPUT_OUTPUT);
        let modal = modal_candidate(&actor, main, 30).unwrap();
        actor.map_window(modal).unwrap().check().unwrap();
        b.refresh().unwrap();
        assert!(!b.dead.affects_active(modal, main));

        assert_eq!(b.focus_program_at(b.control).unwrap().0["focus"], modal);
        assert_eq!(b.program.as_ref().unwrap().path[0].0, modal);
        assert!(b.dead.affects_active(modal, main));
        assert!(!b.dead.affects_active(unrelated, main));
    }

    struct RasterFixture {
        actor: Arc<X>,
        binding: Arc<Mutex<Binding>>,
        ledger: Arc<Ledger>,
        drawable: u32,
        _display: TestDisplay,
    }

    impl RasterFixture {
        fn new() -> Self {
            let display = TestDisplay::raster();
            let actor = Arc::new(display.connect());
            let binding = program_fixture(&display, &actor);
            let drawable = binding.main();
            actor
                .change_window_attributes(
                    drawable,
                    &ChangeWindowAttributesAux::new().event_mask(
                        EventMask::BUTTON_PRESS
                            | EventMask::BUTTON_RELEASE
                            | EventMask::KEY_PRESS
                            | EventMask::KEY_RELEASE,
                    ),
                )
                .unwrap()
                .check()
                .unwrap();
            Self {
                actor,
                binding: Arc::new(Mutex::new(binding)),
                ledger: modal_ledger(&display),
                drawable,
                _display: display,
            }
        }

        fn frame(&self) -> Value {
            let mut b = self.binding.lock().unwrap();
            let (f, _) = b.capture("s", "h").unwrap();
            release(&mut b.credits, f["frame_id"].as_str().unwrap()).unwrap();
            f
        }

        fn proposal(&self, frame: &Value, id: &str, kind: &str, fields: Value) -> Value {
            let mut p = modal_proposal(frame, id, "");
            p["decision"]["action"] = json!(action(kind, fields));
            p["decision"]["expectation"] =
                json!({"kind":"changed_region","region":{"x":8,"y":8,"w":32,"h":32}});
            p
        }

        fn run(&self, proposal: &Value, rejoin: bool) -> Result<Value> {
            let job = modal_job(&self.ledger, (!rejoin).then_some(&self.binding));
            Ok(job
                .run(*Proposal::decode(&proposal.to_string()).unwrap(), rejoin)?
                .0)
        }

        fn click(&self, frame: &Value, id: &str) -> Value {
            self.proposal(frame, id, "click_at", json!({"x":12,"y":12}))
        }
    }

    fn raster_paint(x: &X, drawable: u32, rect: Rectangle, color: u32) {
        let gc = x.generate_id().unwrap();
        x.create_gc(gc, drawable, &CreateGCAux::new().foreground(color))
            .unwrap()
            .check()
            .unwrap();
        x.poly_fill_rectangle(drawable, gc, &[rect])
            .unwrap()
            .check()
            .unwrap();
        x.free_gc(gc).unwrap().check().unwrap();
    }

    fn raster_events(x: &X) -> Vec<Event> {
        x.get_input_focus().unwrap().reply().unwrap();
        std::iter::from_fn(|| x.poll_for_event().unwrap())
            .filter(|e| {
                matches!(
                    e,
                    Event::ButtonPress(_)
                        | Event::ButtonRelease(_)
                        | Event::KeyPress(_)
                        | Event::KeyRelease(_)
                )
            })
            .collect()
    }

    struct BrowserRasterFixture {
        service: Service,
        session: String,
        display: u16,
        auth: PathBuf,
        url: String,
        actor: X,
        witness: Witness,
        frame: Value,
        point: (u16, u16),
        page: std::sync::mpsc::Sender<()>,
        server: Option<std::thread::JoinHandle<()>>,
    }

    impl BrowserRasterFixture {
        fn open(service: &mut Service, display: u16, url: &str, screen: &str) -> Value {
            x11::deadline(Instant::now() + Duration::from_secs(20));
            service
                .request(Operation::OpenOwnedBrowser(Box::new(OwnedBrowserOpen {
                    run: "run-1".into(),
                    placement: Placement::New {
                        display: format!(":{display}"),
                        screen: screen.into(),
                    },
                    executable_identity: crate::profile::browser_identity("google-chrome").unwrap(),
                    browser_family: "chrome".into(),
                    profile_mode: "fresh".into(),
                    source_profile_identity: None,
                    secrets_bus: None,
                    secrets_access: Some(false),
                    user_data_dir: None,
                    profile_label: None,
                    initial_url: url.into(),
                    requested_capabilities: ["observe", "click", "type", "key"]
                        .map(str::to_owned)
                        .into(),
                })))
                .unwrap()
                .0
        }

        fn new() -> Self {
            let html = br##"<!doctype html><title>Canvas fixture</title>
<style>body{margin:0}</style><canvas width="400" height="250"></canvas>
<script>
const canvas = document.querySelector("canvas");
const paint = canvas.getContext("2d");
function fill(color) { paint.fillStyle = color; paint.fillRect(0, 0, canvas.width, canvas.height); }
window.clicks = 0;
fill(location.pathname === "/navigated" ? "#653412" : "#123456");
canvas.addEventListener("click", () => { window.clicks++; fill("#653412"); });
</script>"##;
            Self::with_page(html, true)
        }

        fn with_page(html: &'static [u8], canvas: bool) -> Self {
            use std::{
                io::Write,
                net::TcpListener,
                os::unix::fs::{DirBuilderExt, PermissionsExt},
                sync::mpsc,
            };

            // The resident reaps Chrome's adopted helpers during owned teardown.
            rustix::process::set_child_subreaper(Some(rustix::process::Pid::INIT)).unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let url = format!("http://{}/canvas", listener.local_addr().unwrap());
            let (page, stop) = mpsc::channel();
            let server = std::thread::spawn(move || {
                while let Err(mpsc::RecvTimeoutError::Timeout) =
                    stop.recv_timeout(Duration::from_millis(5))
                {
                    if let Ok((mut stream, _)) = listener.accept() {
                        use std::io::Read;
                        stream
                            .set_read_timeout(Some(Duration::from_secs(1)))
                            .unwrap();
                        stream
                            .set_write_timeout(Some(Duration::from_secs(1)))
                            .unwrap();
                        let mut request = [0; 4096];
                        if stream.read(&mut request).is_ok_and(|n| n > 0) {
                            let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", html.len())
                                .and_then(|_| stream.write_all(html));
                        }
                    }
                }
            });
            let work = std::env::temp_dir().join(format!("sp-browser-raster-{}", token().unwrap()));
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&work)
                .unwrap();
            let display = (156..=159)
                .find(|&n| {
                    !x11::xsocket(n).exists() && !Path::new(&format!("/tmp/.X{n}-lock")).exists()
                })
                .expect("free private display");
            let mut service = Service::new(&work).unwrap();
            let screen = if canvas { "800x600x24" } else { "1280x900x24" };
            let opened = Self::open(&mut service, display, &url, screen);
            let session = opened["session"].as_str().unwrap().to_owned();
            let auth = PathBuf::from(opened["xauthority"].as_str().unwrap());
            let attached = (|| {
                std::fs::set_permissions(&auth, std::fs::Permissions::from_mode(0o600))?;
                let b = service.binding(&session).unwrap();
                environment::attach(display, &auth, b.w.xid, b.w.pid, b.w.start_time)
            })();
            let (actor, witness) = match attached {
                Ok(attached) => attached,
                Err(error) => {
                    service.close(&session, true, None).unwrap();
                    std::fs::remove_dir_all(&work).unwrap();
                    panic!("{error}");
                }
            };
            let mut fixture = Self {
                service,
                session,
                display,
                auth,
                url,
                actor,
                witness,
                frame: Value::Null,
                point: (0, 0),
                page,
                server: Some(server),
            };
            let until = Instant::now() + Duration::from_secs(4);
            loop {
                let (frame, rgb) = fixture
                    .service
                    .request(Operation::Capture {
                        session: fixture.session.clone(),
                    })
                    .unwrap();
                if !canvas {
                    fixture.frame = frame;
                    break;
                }
                if let Some(index) = rgb.chunks_exact(3).position(|p| p == [0x12, 0x34, 0x56]) {
                    let width = usize::from(fixture.witness.width);
                    fixture.point = ((index % width) as u16 + 64, (index / width) as u16 + 64);
                    fixture.frame = frame;
                    break;
                }
                fixture
                    .service
                    .release_credit(&fixture.session, frame["frame_id"].as_str().unwrap().into())
                    .unwrap()()
                .unwrap();
                assert!(retry_poll(until), "canvas did not paint");
            }
            fixture
        }

        fn script(&self, script: &str) -> Value {
            self.service
                .binding(&self.session)
                .unwrap()
                .owned_browser
                .as_mut()
                .unwrap()
                .port
                .evaluate_browser_fixture(script)
                .unwrap()
        }

        fn proposal(&self) -> Value {
            let (x, y) = self.point;
            let mut body = modal_proposal(&self.frame, "canvas-click", "");
            body["host"] = self.frame["host"].clone();
            body["session"] = self.frame["session"].clone();
            body["decision"]["action"] = json!(action("click_at", json!({"x":x,"y":y})));
            body["decision"]["expectation"] =
                json!({"kind":"changed_region","region":{"x":x-32,"y":y-32,"w":64,"h":64}});
            body
        }

        fn run(&self, body: &Value, rejoin: bool) -> Value {
            let p = Proposal::decode(&body.to_string()).unwrap();
            self.service.job(&p).run(*p, rejoin).unwrap().0["terminal"].clone()
        }

        fn recapture(&mut self) {
            let frame = self.frame["frame_id"].as_str().unwrap();
            self.service
                .release_credit(&self.session, frame.into())
                .unwrap()()
            .unwrap();
            self.frame = self
                .service
                .request(Operation::Capture {
                    session: self.session.clone(),
                })
                .unwrap()
                .0;
        }

        fn targets(&mut self) -> Value {
            self.service
                .request(Operation::BrowserObserve {
                    session: self.session.clone(),
                    frame: self.frame["frame_id"].as_str().unwrap().into(),
                })
                .unwrap()
                .0["targets"]
                .clone()
        }

        fn pixels(&self) -> Vec<u8> {
            let (x, y) = self.point;
            x11::captured_region(&self.actor, &self.witness, (x - 32, y - 32, 64, 64)).unwrap()
        }

        fn cover(&self, class: WindowClass, redirect: u32) -> u32 {
            let x = &self.actor;
            let id = x.generate_id().unwrap();
            x.create_window(
                x11rb::COPY_DEPTH_FROM_PARENT,
                id,
                x11::root(x),
                self.witness.x + self.point.0 as i16 - 16,
                self.witness.y + self.point.1 as i16 - 16,
                32,
                32,
                0,
                class,
                0,
                &CreateWindowAux::new()
                    .override_redirect(redirect)
                    .event_mask(EventMask::BUTTON_PRESS),
            )
            .unwrap()
            .check()
            .unwrap();
            x.map_window(id).unwrap().check().unwrap();
            id
        }

        fn refuses_cover(&self, class: WindowClass, reason: &str) {
            let original = frame::digest(&self.pixels());
            let popup = self.cover(class, u32::from(class == WindowClass::INPUT_ONLY));
            let terminal = self.run(&self.proposal(), false);
            assert_eq!(terminal["status"], "refused", "{terminal}");
            assert_eq!(terminal["reason"], reason, "{terminal}");
            assert_eq!(terminal["dispatch_count"], 0, "{terminal}");
            assert!(raster_events(&self.actor).is_empty());
            self.actor.destroy_window(popup).unwrap().check().unwrap();
            assert_eq!(self.script("window.clicks"), 0);
            let until = Instant::now() + Duration::from_secs(2);
            while frame::digest(&self.pixels()) != original {
                assert!(retry_poll(until), "canvas did not repaint after uncover");
            }
        }
    }

    impl Drop for BrowserRasterFixture {
        fn drop(&mut self) {
            x11::deadline(Instant::now() + Duration::from_secs(8));
            let closed = self.service.close(&self.session, true, None);
            let _ = self.page.send(());
            self.server.take().unwrap().join().unwrap();
            if !std::thread::panicking() {
                let receipt = closed.unwrap().0;
                assert_eq!(receipt["outcome"], "closed", "{receipt}");
                assert_eq!(receipt["display_clean"], true, "{receipt}");
            }
            if self.service.pending.is_empty() {
                std::fs::remove_dir_all(&self.service.work).unwrap();
            }
        }
    }

    #[test]
    #[ignore = "requires installed Google Chrome and private Xvfb"]
    fn browser_close_releases_sibling_cdp_before_group_teardown() {
        use rustix::process::{Pid, test_kill_process_group};

        let mut fixture = BrowserRasterFixture::new();
        let pipe_child = {
            let mut binding = fixture.service.binding(&fixture.session).unwrap();
            let (port, pid) =
                environment::tests::hold_cdp_until_eof(binding.owned.as_mut().unwrap());
            binding.view = ProfileView::own(port);
            pid
        };
        x11::deadline(Instant::now() + Duration::from_secs(8));
        let began = Instant::now();
        let (receipt, _) = fixture.service.close(&fixture.session, true, None).unwrap();
        let elapsed = began.elapsed();
        assert_eq!(receipt["outcome"], "closed", "{receipt}");
        assert_eq!(receipt["display_clean"], true, "{receipt}");
        assert!(
            receipt["reaped"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| row["pid"] == pipe_child)
        );
        let group = Pid::from_raw(i32::try_from(pipe_child).unwrap()).unwrap();
        assert_eq!(test_kill_process_group(group), Err(rustix::io::Errno::SRCH));
        eprintln!("CDP close elapsed: {elapsed:?}");
        assert!(
            elapsed < Duration::from_secs(2),
            "CDP close took {elapsed:?}"
        );
    }

    #[test]
    #[ignore = "requires installed Google Chrome and private Xvfb"]
    fn owned_browser_cold_click_survives_pointer_entry_relayout() {
        // A scrollbar changes the visual viewport but not the screen origin.
        // On direct press Chrome hits the field on down and the body on up.
        let html = br#"<!doctype html><meta charset="utf-8"><title>Standpoint smoke</title>
<style>body { height: 200vh; margin: 60px; font: 28px sans-serif } input { font: inherit }</style>
<label>Smoke field <input id="field" autocomplete="off"></label>
<script>
window.trace = [];
const field = document.getElementById("field");
field.addEventListener("pointerover", () => {
    field.hidden = true;
    setTimeout(() => field.hidden = false, 150);
}, {once:true});
for (const type of ["pointerdown", "mousedown", "click"]) {
    addEventListener(type, e => trace.push([type, e.target.id, e.screenX, e.screenY]), true);
}
</script>"#;
        let mut f = BrowserRasterFixture::with_page(html, false);
        let targets = f.targets();
        let field = targets
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["name"] == "Smoke field")
            .unwrap();
        let frame = f.frame["frame_id"].as_str().unwrap();
        let reply = f.service.request(Operation::BrowserInput {
            session: f.session.clone(),
            frame: frame.into(),
            input: BrowserInput::Click {
                target: field["id"].as_str().unwrap().into(),
            },
        });
        let trace = f.script("window.trace");
        assert_eq!(
            reply.unwrap().0["effect"]["kind"],
            "focused_control",
            "{trace}"
        );
        let b = &field["box"];
        let x = i64::from(f.witness.x) + b[0].as_i64().unwrap() + b[2].as_i64().unwrap() / 2;
        let y = i64::from(f.witness.y) + b[1].as_i64().unwrap() + b[3].as_i64().unwrap() / 2;
        assert_eq!(
            trace,
            json!([
                ["pointerdown", "field", x, y],
                ["mousedown", "field", x, y],
                ["click", "field", x, y]
            ])
        );
    }

    #[test]
    #[ignore = "requires installed Google Chrome and private Xvfb"]
    fn owned_browser_click_requires_a_timely_effect_after_delivery() {
        let mut f = BrowserRasterFixture::new();
        let calibration = crate::budget::Calibration::from_load(
            None,
            None,
            crate::budget::Calibration::process().cpu,
        );
        for (delay, recheck_delay, expected) in [
            (1200, 0, "focused_control"),
            (1200, 1200, "focused_control"),
            (3000, 0, "unproved"),
            (0, 0, "unproved"),
        ] {
            f.script(&format!(
                r#"(() => {{
                   document.querySelector('input')?.remove();
                   const field = document.createElement('input');
                   field.setAttribute('aria-label', 'Deferred focus');
                   document.body.prepend(field);
                   window.clicks = 0;
                   field.onmousedown = event => event.preventDefault();
                   field.onclick = () => {{
                       window.clicks++;
                       if ({delay}) setTimeout(() => field.focus(), {delay});
                   }};
                }})()"#
            ));
            f.recapture();
            let targets = f.targets();
            let field = targets
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["name"] == "Deferred focus")
                .unwrap();
            let frame = f.frame["frame_id"].as_str().unwrap();
            let input = BrowserInput::Click {
                target: field["id"].as_str().unwrap().into(),
            };
            let budget = RequestBudget::start(calibration, Kind::Ordinary);
            x11::deadline(budget.operation_deadline());
            let _scope = AuthorityDeadline::new(budget, false).enter();
            if recheck_delay != 0 {
                BEFORE_SETTLE.set(Some(Box::new(move || {
                    std::thread::sleep(Duration::from_millis(recheck_delay));
                })));
            }
            let reply = f
                .service
                .request(Operation::BrowserInput {
                    session: f.session.clone(),
                    frame: frame.into(),
                    input,
                })
                .unwrap()
                .0;
            assert_eq!(reply["effect"]["kind"], expected, "{reply}");
            assert_eq!(
                reply["control_epoch"],
                f.frame["control_epoch"].as_u64().unwrap() + 1
            );
            assert_eq!(f.script("window.clicks"), 1);
            if delay == 3000 {
                let until = Instant::now() + Duration::from_secs(3);
                while f.script("document.activeElement?.matches('input')") != true {
                    assert!(retry_poll(until), "late focus did not occur");
                }
            } else {
                assert_eq!(
                    f.script("document.activeElement?.matches('input')"),
                    delay != 0
                );
            }
        }

        f.recapture();
        let mut click = f.proposal();
        click["decision"]["action"] = json!(action("click_at", json!({"x":760,"y":440})));
        click["decision"]["expectation"] =
            json!({"kind":"changed_region","region":{"x":745,"y":425,"w":30,"h":30}});
        let result = f.run(&click, false);
        assert_eq!(result["status"], "unproved", "{result}");
        assert_eq!(result["dispatch_count"], 1, "{result}");
        assert_eq!(f.script("window.clicks"), 1);
    }

    #[test]
    #[ignore = "requires installed Google Chrome and private Xvfb"]
    fn owned_browser_javascript_dialogs_settle_on_the_same_session() {
        let mut f = BrowserRasterFixture::new();
        f.script(
            r#"document.body.insertAdjacentHTML('afterbegin',
                '<button id="dialog">Open dialog</button>');
                window.results = [];
                document.querySelector('#dialog').onclick = () => {
                    switch (window.results.length) {
                    case 0: alert('alert'); window.results.push('alert closed'); break;
                    case 1: window.results.push(confirm('confirm')); break;
                    case 2: window.results.push(confirm('confirm')); break;
                    case 3: window.results.push(prompt('prompt', 'default')); break;
                    case 4: window.results.push(prompt('prompt', 'dismissed')); break;
                    default: alert('dismiss alert'); window.results.push('alert dismissed');
                    }
                }"#,
        );
        let mut longest = Duration::ZERO;
        for (kind, keysym) in [
            ("alert", "Return"),
            ("confirm", "Escape"),
            ("confirm", "Enter"),
            ("prompt", "Return"),
            ("prompt", "Escape"),
            ("alert", "Escape"),
        ] {
            f.recapture();
            let page = f.frame["frame_id"].as_str().unwrap().to_owned();
            let targets = f.targets();
            let button = targets
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["name"] == "Open dialog")
                .unwrap()["id"]
                .as_str()
                .unwrap()
                .to_owned();
            let mut dispatch = |f: &BrowserRasterFixture, frame: &str, input| {
                let budget = RequestBudget::current(Kind::Ordinary);
                let started = Instant::now();
                let result = with_request_budget(budget, || {
                    f.service
                        .binding(&f.session)
                        .unwrap()
                        .browser_input(frame, input)
                });
                let elapsed = started.elapsed();
                longest = longest.max(elapsed);
                assert!(elapsed < budget.scaled(4.0));
                result
            };
            let click = || BrowserInput::Click {
                target: button.clone(),
            };
            let opened = dispatch(&f, &page, click()).unwrap().0;
            assert_eq!(opened["effect"]["kind"], "modal_opened", "{opened}");
            assert_eq!(opened["effect"]["dialog"], kind);
            assert_eq!(
                opened["control_epoch"],
                f.frame["control_epoch"].as_u64().unwrap() + 1
            );
            assert_eq!(
                dispatch(&f, &page, click()).unwrap_err().code,
                "stale_frame"
            );

            f.recapture();
            let targets = f.targets();
            let targets = targets.as_array().unwrap();
            assert_eq!(targets.len(), 1);
            let target = &targets[0];
            assert_eq!(target["role"], "dialog");
            assert_eq!(target["focused"], true);
            assert_eq!(target["actions"], json!(["key"]));
            let frame = f.frame["frame_id"].as_str().unwrap();
            let key = |target: &str| BrowserInput::Key {
                target: target.into(),
                keysym: keysym.into(),
            };
            let expired = RequestBudget::current(Kind::Ordinary).limit(Duration::ZERO);
            with_request_budget(expired, || {
                let mut b = f.service.binding(&f.session).unwrap();
                let failure = b.browser_input(frame, key(target["id"].as_str().unwrap()));
                assert_eq!(failure.unwrap_err().code, "deadline");
                assert_eq!(b.grant.as_ref().unwrap().0, frame);
            });
            assert_eq!(
                dispatch(&f, frame, key(&button)).unwrap_err().code,
                "stale_browser_target"
            );
            assert_eq!(
                dispatch(&f, frame, click()).unwrap_err().code,
                "stale_browser_target"
            );
            let closed = dispatch(&f, frame, key(target["id"].as_str().unwrap()))
                .unwrap()
                .0;
            assert_eq!(closed["effect"]["kind"], "modal_closed", "{closed}");
            assert_eq!(closed["effect"]["accepted"], keysym != "Escape");
            assert_eq!(
                closed["control_epoch"],
                opened["control_epoch"].as_u64().unwrap() + 1
            );
        }
        assert_eq!(
            f.script("window.results"),
            json!([
                "alert closed",
                false,
                true,
                "default",
                null,
                "alert dismissed"
            ])
        );
        f.recapture();
        assert!(
            f.targets()
                .as_array()
                .unwrap()
                .iter()
                .any(|row| row["name"] == "Open dialog")
        );
        eprintln!("Longest dialog input request: {longest:?}");
    }

    #[test]
    #[ignore = "requires installed Google Chrome and private Xvfb"]
    fn browser_raster_canvas_settles_with_one_native_dispatch() {
        let mut fixture = BrowserRasterFixture::new();
        assert_eq!(fixture.targets(), json!([]));
        let before = frame::digest(&fixture.pixels());
        let body = fixture.proposal();
        let mut semantic = body.clone();
        semantic["decision"]["action"] = json!(action("click", json!({"element_id":"unissued"})));
        semantic["decision"]["expectation"] = json!({"kind":"state_change","region":null});
        let p = Proposal::decode(&semantic.to_string()).unwrap();
        assert_eq!(
            fixture.service.job(&p).run(*p, false).unwrap_err().code,
            "owned_browser_target_required"
        );
        let terminal = fixture.run(&body, false);
        let after = frame::digest(&fixture.pixels());
        assert_eq!(terminal["status"], "settled", "{terminal}");
        assert_eq!(terminal["dispatch_count"], 1, "{terminal}");
        assert_eq!(terminal["ack"]["native"], "checked_xtest");
        assert_eq!(terminal["effect"]["region_changed"], true);
        assert_eq!(terminal["effect"]["before_region_sha256"], before);
        assert_eq!(terminal["effect"]["after_region_sha256"], after);
        assert_ne!(before, after);
        assert_eq!(fixture.run(&body, true), terminal);
        assert_eq!(fixture.script("window.clicks"), 1);
        let closed = fixture
            .service
            .close(&fixture.session, true, None)
            .unwrap()
            .0;
        assert_eq!(closed["display_clean"], true);
        let next = BrowserRasterFixture::open(
            &mut fixture.service,
            fixture.display,
            &fixture.url,
            "800x600x24",
        );
        assert_ne!(next["session"], fixture.session);
        fixture.session = next["session"].as_str().unwrap().into();
        assert_eq!(fixture.run(&body, true), terminal);
        let until = Instant::now() + Duration::from_secs(2);
        while fixture.script("window.clicks") != 0 {
            assert!(retry_poll(until), "reopened canvas did not initialize");
        }
    }

    #[test]
    #[ignore = "requires installed Google Chrome and private Xvfb"]
    fn browser_raster_canvas_settles_after_cdp_deadline_expires_during_hover() {
        let fixture = BrowserRasterFixture::new();
        let before = frame::digest(&fixture.pixels());
        // Force the initial two-second CDP budget to expire before button dispatch.
        AFTER_RASTER_HOVER.set(Some(Box::new(|| {
            std::thread::sleep(Duration::from_secs(2))
        })));
        let terminal = fixture.run(&fixture.proposal(), false);
        assert_eq!(terminal["status"], "settled", "{terminal}");
        assert_eq!(terminal["dispatch_count"], 1, "{terminal}");
        assert_eq!(terminal["ack"]["native"], "checked_xtest");
        let after = frame::digest(&fixture.pixels());
        assert_ne!(before, after);
        assert_eq!(terminal["effect"]["after_region_sha256"], after);
        assert_eq!(fixture.script("window.clicks"), 1);
    }

    #[test]
    #[ignore = "requires installed Google Chrome and private Xvfb"]
    fn browser_raster_refuses_document_rotated_during_hover() {
        let fixture = BrowserRasterFixture::new();
        let before = fixture.pixels();
        fixture.script("canvas.addEventListener('pointermove', () => location.replace('/rotated'), {once:true})");
        AFTER_RASTER_HOVER.set(Some(Box::new(|| {
            std::thread::sleep(Duration::from_secs(2))
        })));
        let terminal = fixture.run(&fixture.proposal(), false);
        assert_eq!(terminal["status"], "refused", "{terminal}");
        assert_eq!(terminal["reason"], "rotated_document", "{terminal}");
        assert_eq!(terminal["dispatch_count"], 0, "{terminal}");
        assert_eq!(fixture.script("location.pathname"), "/rotated");
        assert_eq!(fixture.script("window.clicks"), 0);
        assert_eq!(fixture.pixels(), before);
    }

    #[test]
    #[ignore = "requires installed Google Chrome and private Xvfb"]
    fn perf5_browser_refuses_rotation_between_capture_brackets() {
        let mut fixture = BrowserRasterFixture::new();
        ROTATE_BROWSER_AFTER_PIXELS.set(true);
        assert_eq!(
            fixture
                .service
                .request(Operation::Capture {
                    session: fixture.session.clone()
                })
                .unwrap_err()
                .code,
            "rotated_document"
        );
        assert_eq!(fixture.script("location.pathname"), "/rotated");
        assert_eq!(
            fixture
                .service
                .request(Operation::BrowserObserve {
                    session: fixture.session.clone(),
                    frame: fixture.frame["frame_id"].as_str().unwrap().into(),
                })
                .unwrap_err()
                .code,
            "stale_frame"
        );
        assert_eq!(fixture.script("window.clicks"), 0);
    }

    #[test]
    #[ignore = "requires installed Google Chrome and private Xvfb"]
    fn browser_raster_refuses_rotated_document_with_identical_pixels() {
        let fixture = BrowserRasterFixture::new();
        let before = fixture.pixels();
        fixture.script("location.replace('/rotated')");
        let until = Instant::now() + Duration::from_secs(2);
        while fixture.script("location.pathname === '/rotated' && window.clicks === 0") != true
            || fixture.pixels() != before
        {
            assert!(retry_poll(until), "replacement canvas did not paint");
        }
        let terminal = fixture.run(&fixture.proposal(), false);
        assert_eq!(terminal["status"], "refused", "{terminal}");
        assert_eq!(terminal["reason"], "rotated_document", "{terminal}");
        assert_eq!(terminal["dispatch_count"], 0, "{terminal}");
        assert_eq!(fixture.script("window.clicks"), 0);
        assert_eq!(fixture.pixels(), before);
    }

    #[test]
    #[ignore = "requires installed Google Chrome and private Xvfb"]
    fn browser_raster_refuses_foreign_cover() {
        BrowserRasterFixture::new().refuses_cover(WindowClass::INPUT_OUTPUT, "drawable_obscured");
    }

    #[test]
    #[ignore = "requires installed Google Chrome and private Xvfb"]
    fn browser_raster_refuses_popup_without_owned_hit() {
        BrowserRasterFixture::new().refuses_cover(WindowClass::INPUT_ONLY, "foreign_receiver");
    }

    #[test]
    #[ignore = "requires installed Google Chrome and private Xvfb"]
    fn browser_raster_excludes_owned_tooltip_pixels() {
        let mut fixture = BrowserRasterFixture::new();
        fixture.script("document.querySelector('canvas').title = 'Browser raster tooltip'");
        x11::position(
            &fixture.actor,
            &fixture.witness,
            fixture.point.0,
            fixture.point.1,
        )
        .unwrap();
        let until = Instant::now() + Duration::from_secs(3);
        let point = loop {
            let popups = x11::grabbed(&fixture.actor, || {
                x11::browser_surface(&fixture.actor, &fixture.witness)
            })
            .unwrap();
            if let Some([l, t, r, b]) = popups.first() {
                break (((l + r) / 2) as u16, ((t + b) / 2) as u16);
            }
            assert!(retry_poll(until), "Chrome tooltip did not appear");
        };
        fixture.recapture();
        fixture.point = point;
        let outcome = fixture.run(&fixture.proposal(), false);
        assert_eq!(outcome["status"], "refused", "{outcome}");
        assert_eq!(outcome["reason"], "unproved_browser_popup", "{outcome}");
        assert_eq!(outcome["dispatch_count"], 0);
        assert_eq!(fixture.script("window.clicks"), 0);
    }

    #[test]
    #[ignore = "requires installed Google Chrome and private Xvfb"]
    fn browser_raster_typing_retries_when_tooltip_dismisses_after_capture() {
        let mut f = BrowserRasterFixture::new();
        f.script(
            r#"(() => {
                document.querySelector('canvas').title = 'Browser raster tooltip';
                const field = document.body.appendChild(document.createElement('input'));
                field.style = 'position: absolute; left: 16px; top: 16px; caret-color: transparent';
                field.oninput = () => fill('green');
                field.focus();
            })()"#,
        );
        f.recapture();
        let mut body = f.proposal();
        body["proposal_id"] = json!("text-tooltip-transition");
        body["decision"]["action"] = json!(action("type_visible", json!({"text":"query"})));

        let (actor, witness) = environment::attach(
            f.display,
            &f.auth,
            f.witness.xid,
            f.witness.pid,
            f.witness.start_time,
        )
        .unwrap();
        let (x, y) = f.point;
        BEFORE_SETTLE.set(Some(Box::new(move || {
            x11::position(&actor, &witness, x + 200, y + 100).unwrap();
            let until = Instant::now() + Duration::from_secs(3);
            loop {
                let popups =
                    x11::grabbed(&actor, || x11::browser_surface(&actor, &witness)).unwrap();
                if !popups.is_empty() {
                    break;
                }
                assert!(retry_poll(until), "Chrome tooltip did not appear");
            }
            BEFORE_BROWSER_POPUP_RECHECK.set(Some(Box::new(move || {
                x11::position(&actor, &witness, x + 400, y + 200).unwrap();
                let until = Instant::now() + Duration::from_secs(1);
                loop {
                    let popups =
                        x11::grabbed(&actor, || x11::browser_surface(&actor, &witness)).unwrap();
                    if popups.is_empty() {
                        break;
                    }
                    assert!(retry_poll(until), "Chrome tooltip did not dismiss");
                }
            })));
        })));
        let terminal = f.run(&body, false);
        assert!(BEFORE_BROWSER_POPUP_RECHECK.take().is_none());
        assert_eq!(terminal["status"], "settled", "{terminal}");
        assert_eq!(terminal["dispatch_count"], 1, "{terminal}");
        assert_eq!(
            terminal["effect"]["field_value_sha256"],
            frame::digest(b"query")
        );
        assert_eq!(f.script("document.activeElement.value"), "query");
    }

    #[test]
    #[ignore = "requires installed Google Chrome and private Xvfb"]
    fn browser_raster_refuses_rotated_document_after_observe() {
        let mut fixture = BrowserRasterFixture::new();
        fixture.script("document.body.appendChild(document.createElement('input')).focus()");
        fixture.recapture();
        assert_eq!(fixture.targets()[0]["focused"], true);
        fixture.script("location.replace('/rotated')");
        let until = Instant::now() + Duration::from_secs(2);
        while fixture.script("location.pathname === '/rotated' && window.clicks === 0") != true {
            assert!(retry_poll(until), "replacement canvas did not paint");
        }
        let mut body = fixture.proposal();
        body["decision"]["action"] = json!(action("type_visible", json!({"text":"a"})));
        let terminal = fixture.run(&body, false);
        assert_eq!(terminal["status"], "refused", "{terminal}");
        assert_eq!(terminal["reason"], "rotated_document", "{terminal}");
        assert_eq!(terminal["dispatch_count"], 0, "{terminal}");
        assert_eq!(
            fixture.script("document.querySelector('input')"),
            Value::Null
        );
        assert_eq!(fixture.script("window.clicks"), 0);
    }

    #[test]
    #[ignore = "requires installed Google Chrome and private Xvfb"]
    fn browser_raster_refuses_replaced_observed_target() {
        let mut fixture = BrowserRasterFixture::new();
        fixture.script(
            r#"document.body.insertAdjacentHTML('beforeend',
                '<input aria-label="Observed target" style="position:absolute;left:116px;top:52px">')"#,
        );
        fixture.recapture();
        let target = &fixture.targets()[0];
        assert_eq!(target["editable"], true);
        let [x, y, w, h]: [u16; 4] = serde_json::from_value(target["box"].clone()).unwrap();
        fixture.script(
            r#"(() => {
                const old = document.querySelector('input');
                const replacement = old.cloneNode();
                replacement.onclick = () => { window.clicks++; fill('orange'); };
                old.replaceWith(replacement);
            })()"#,
        );
        let before = frame::digest(&fixture.pixels());
        let mut body = fixture.proposal();
        body["decision"]["action"] = json!(action("click_at", json!({"x":x+w/2,"y":y+h/2})));
        let outcome = fixture.run(&body, false);
        assert_eq!(outcome["status"], "refused", "{outcome}");
        assert_eq!(outcome["reason"], "stale_browser_target");
        assert_eq!(outcome["dispatch_count"], 0);
        assert_eq!(fixture.script("window.clicks"), 0);
        assert_eq!(frame::digest(&fixture.pixels()), before);
    }

    #[test]
    #[ignore = "requires installed Google Chrome and private Xvfb"]
    fn browser_raster_script_button_settles_without_navigation() {
        let mut fixture = BrowserRasterFixture::new();
        fixture.script(
            r#"document.body.insertAdjacentHTML('beforeend',
                '<button type="button" style="position:absolute;left:116px;top:52px">Paint</button>');
                document.querySelector('button').onclick = () => { window.clicks++; fill('green'); }"#,
        );
        fixture.recapture();
        let target = &fixture.targets()[0];
        assert_eq!(target["editable"], false);
        let [x, y, w, h]: [u16; 4] = serde_json::from_value(target["box"].clone()).unwrap();
        let mut body = fixture.proposal();
        body["decision"]["action"] = json!(action("click_at", json!({"x":x+w/2,"y":y+h/2})));
        let before = frame::digest(&fixture.pixels());
        let outcome = fixture.run(&body, false);
        assert_eq!(outcome["status"], "settled", "{outcome}");
        assert_eq!(outcome["dispatch_count"], 1);
        assert_eq!(outcome["effect"]["kind"], "browser-region-change");
        assert_eq!(
            outcome["effect"]["before_document_id"],
            outcome["effect"]["after_document_id"]
        );
        assert_ne!(frame::digest(&fixture.pixels()), before);
        assert_eq!(fixture.script("window.clicks"), 1);
    }

    #[test]
    #[ignore = "requires installed Google Chrome and private Xvfb"]
    fn browser_raster_link_joins_successor_document() {
        let mut fixture = BrowserRasterFixture::new();
        let [x, y]: [u16; 2] = serde_json::from_value(fixture.script(
            r#"(() => {
                document.body.insertAdjacentHTML('beforeend',
                    '<a href="/navigated" style="position:absolute;left:116px;top:52px">Navigate</a>');
                const link = document.querySelector('a').getBoundingClientRect();
                return [Math.floor(link.x + link.width / 2), Math.floor(link.y + link.height / 2)];
            })()"#,
        ))
        .unwrap();
        fixture.recapture();
        let (canvas_x, canvas_y) = fixture.point;
        let mut body = fixture.proposal();
        body["decision"]["action"] = json!(action(
            "click_at",
            json!({"x":canvas_x-64+x,"y":canvas_y-64+y})
        ));
        let before = frame::digest(&fixture.pixels());
        let outcome = fixture.run(&body, false);
        assert_eq!(outcome["status"], "settled", "{outcome}");
        assert_eq!(outcome["dispatch_count"], 1);
        assert_eq!(outcome["effect"]["semantic_readback"], "cdp");
        assert_ne!(
            outcome["effect"]["before_document_id"],
            outcome["effect"]["after_document_id"]
        );
        assert_ne!(frame::digest(&fixture.pixels()), before);
        assert_eq!(fixture.script("location.pathname"), "/navigated");
    }

    #[test]
    #[ignore = "requires installed Google Chrome and private Xvfb"]
    fn browser_raster_disabled_field_is_unproved_after_dispatch() {
        let mut fixture = BrowserRasterFixture::new();
        fixture.script(
            r#"(() => {
                const field = document.body.appendChild(document.createElement('input'));
                field.oninput = () => { field.disabled = true; fill('orange'); };
                field.focus();
            })()"#,
        );
        fixture.recapture();
        assert_eq!(fixture.targets()[0]["focused"], true);
        let mut body = fixture.proposal();
        body["decision"]["action"] = json!(action("type_visible", json!({"text":"a"})));
        let outcome = fixture.run(&body, false);
        assert_eq!(outcome["status"], "unproved", "{outcome}");
        assert_eq!(outcome["reason"], "region_change_unproved");
        assert_eq!(outcome["dispatch_count"], 1);
        assert_eq!(
            fixture.script("document.querySelector('input').disabled"),
            true
        );
        assert!(!fixture.service.binding(&fixture.session).unwrap().uncertain);
    }

    #[test]
    #[ignore = "requires installed Google Chrome and private Xvfb"]
    fn browser_raster_typing_joins_cdp_readback_without_observe() {
        let mut fixture = BrowserRasterFixture::new();
        fixture.script(
            r#"(() => {
            const field = document.body.appendChild(document.createElement('input'));
            field.setAttribute('aria-label', 'Raster readback');
            field.addEventListener('input', () => {
                if (field.value === 'ab') { field.value = 'a'; fill('orange'); }
                else { fill('green'); }
            });
            field.focus();
        })()"#,
        );
        for (text, status) in [("a", "settled"), ("b", "unproved")] {
            fixture.recapture();
            let before = frame::digest(&fixture.pixels());
            let mut action_body = fixture.proposal();
            action_body["proposal_id"] = json!(format!("text-{text}"));
            action_body["decision"]["action"] = json!(action("type_visible", json!({"text":text})));
            let outcome = fixture.run(&action_body, false);
            assert_eq!(outcome["status"], status, "{outcome}");
            assert_eq!(outcome["dispatch_count"], 1);
            if status == "settled" {
                assert_eq!(outcome["effect"]["semantic_readback"], "cdp");
            } else {
                assert_eq!(outcome["reason"], "region_change_unproved");
            }
            assert_ne!(frame::digest(&fixture.pixels()), before);
            assert_eq!(fixture.script("document.querySelector('input').value"), "a");
        }
        fixture.recapture();
        let targets = fixture.targets();
        let field = targets
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["focused"] == true)
            .unwrap();
        let (reply, _) = fixture
            .service
            .request(Operation::BrowserInput {
                session: fixture.session.clone(),
                frame: fixture.frame["frame_id"].as_str().unwrap().into(),
                input: BrowserInput::Type {
                    target: field["id"].as_str().unwrap().into(),
                    text: "c".into(),
                },
            })
            .unwrap();
        assert_eq!(reply["effect"]["kind"], "field_value");
        assert_eq!(
            fixture.script("document.querySelector('input').value"),
            "ac"
        );
    }

    fn assert_clipboard_empty(x: &X) {
        let atom = x
            .intern_atom(false, b"CLIPBOARD")
            .unwrap()
            .reply()
            .unwrap()
            .atom;
        assert_eq!(
            x.get_selection_owner(atom).unwrap().reply().unwrap().owner,
            0
        );
    }

    #[test]
    #[ignore = "requires installed Google Chrome and private Xvfb"]
    fn n4_browser_pointer_gestures_change_independent_capture() {
        let mut f = BrowserRasterFixture::new();
        f.script(r#"(() => {
            document.body.style.height = "1600px";
            canvas.addEventListener("click", e => e.stopImmediatePropagation(), true);
            canvas.addEventListener("pointerdown", e => {
                if (e.button === 0) {
                    paint.beginPath();
                    paint.moveTo(e.offsetX, e.offsetY);
                }
            });
            canvas.addEventListener("pointermove", e => {
                if (e.buttons === 1) {
                    paint.strokeStyle = "lime";
                    paint.lineWidth = 9;
                    paint.lineTo(e.offsetX, e.offsetY);
                    paint.stroke();
                }
            });
            window.menuOpened = 0;
            canvas.addEventListener("contextmenu", e => {
                e.preventDefault();
                const menu = document.createElement("div");
                menu.setAttribute("role", "menu");
                menu.style = "background:yellow;position:absolute;left:92px;top:50px;width:115px;height:80px";
                canvas.after(menu);
                window.menuOpened++;
            });
            window.doubleClicks = 0;
            canvas.addEventListener("dblclick", () => {
                fill("navy");
                window.doubleClicks++;
            });
        })()"#);
        let (x, y) = f.point;
        let region = (x - 35, y - 45, 205, 155);
        for (kind, fields) in [
            (
                "drag",
                json!({"from":{"x":x,"y":y},"to":{"x":x+80,"y":y+60}}),
            ),
            ("double_click", json!({"x":x,"y":y})),
            ("right_click", json!({"x":x,"y":y})),
            ("scroll", json!({"x":x,"y":y,"dx":0,"dy":1})),
        ] {
            f.recapture();
            let capture =
                || frame::digest(&x11::captured_region(&f.actor, &f.witness, region).unwrap());
            let before = capture();
            let mut body = f.proposal();
            body["proposal_id"] = json!(kind);
            body["decision"]["action"] = json!(action(kind, fields));
            let (x, y, w, h) = region;
            body["decision"]["expectation"]["region"] = json!({"x":x,"y":y,"w":w,"h":h});
            let terminal = f.run(&body, false);
            assert_eq!(terminal["status"], "settled", "{kind}: {terminal}");
            assert_eq!(terminal["dispatch_count"], 1);
            assert_eq!(terminal["effect"]["after_region_sha256"], capture());
            assert_ne!(before, capture());
            eprintln!("n4-browser-{kind} settled crop_sha256={}", capture());
            match kind {
                "drag" => assert_eq!(
                    f.script(
                        r#"(() => {
                    const pixels = paint.getImageData(70, 70, 70, 60).data;
                    let green = 0;
                    for (let i = 0; i < pixels.length; i += 4) {
                        if (pixels[i] === 0 && pixels[i+1] === 255) green++;
                    }
                    return green > 50;
                })()"#
                    ),
                    true
                ),
                "double_click" => assert_eq!(f.script("window.doubleClicks"), 1),
                "right_click" => assert_eq!(f.script("window.menuOpened"), 1),
                "scroll" => {
                    assert!(f.script("window.scrollY").as_u64().unwrap() > 0);
                    assert_eq!(terminal["effect"]["semantic_readback"], "cdp");
                }
                _ => unreachable!(),
            }
        }
    }

    #[test]
    #[ignore = "requires installed Google Chrome and private Xvfb"]
    fn n4_browser_unicode_and_private_clipboard_join_utf16_readback() {
        let mut f = BrowserRasterFixture::new();
        f.script(
            r#"(() => {
            const field = document.body.appendChild(document.createElement("input"));
            field.value = "🙂replace";
            field.setAttribute("aria-label", "Private field");
            field.focus();
            field.setSelectionRange(2, 9);
        })()"#,
        );
        for (kind, expected, cursor) in [
            ("type", "🙂niño", [6, 6]),
            ("copy", "🙂niño", [2, 6]),
            ("paste", "niño", [4, 4]),
        ] {
            f.recapture();
            let fields = f.targets();
            let target = fields
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["focused"] == true)
                .unwrap()["id"]
                .as_str()
                .unwrap()
                .to_owned();
            let input = match kind {
                "type" => BrowserInput::Type {
                    target,
                    text: "niño".into(),
                },
                "copy" => BrowserInput::Key {
                    target,
                    keysym: "Ctrl+C".into(),
                },
                "paste" => BrowserInput::Key {
                    target,
                    keysym: "Ctrl+V".into(),
                },
                _ => unreachable!(),
            };
            let (reply, _) = f
                .service
                .request(Operation::BrowserInput {
                    session: f.session.clone(),
                    frame: f.frame["frame_id"].as_str().unwrap().into(),
                    input,
                })
                .unwrap();
            assert_eq!(f.script("document.querySelector('input').value"), expected);
            assert_eq!(
                f.script(
                    "[document.activeElement.selectionStart,document.activeElement.selectionEnd]"
                ),
                json!(cursor)
            );
            eprintln!("n4-browser-{kind} effect={}", reply["effect"]);
            assert_eq!(
                reply["effect"]["sha256"],
                frame::digest(if kind == "copy" { "niño" } else { expected }.as_bytes())
            );
            assert_clipboard_empty(&f.actor);
            if kind == "type" {
                f.script("document.activeElement.setSelectionRange(2,6)");
            } else if kind == "copy" {
                f.script("document.activeElement.select()");
            }
        }
        f.script("document.activeElement.oninput = () => fill('purple')");
        f.recapture();
        let mut body = f.proposal();
        body["proposal_id"] = json!("raster-unicode");
        body["decision"]["action"] = json!(action("type_visible", json!({"text":"e\u{301}"})));
        let terminal = f.run(&body, false);
        assert_eq!(terminal["status"], "settled", "{terminal}");
        assert_eq!(terminal["ack"]["native"], "checked_cdp");
        assert_eq!(terminal["effect"]["semantic_readback"], "cdp");
        assert_eq!(f.script("document.activeElement.value"), "niñoe\u{301}");
        eprintln!(
            "n4-browser-raster-unicode settled crop_sha256={}",
            terminal["effect"]["after_region_sha256"]
        );
        f.script(
            r#"(() => {
                document.body.insertAdjacentHTML('beforeend',
                    '<input aria-label="Next field"><div role="dialog">Dismiss me</div>');
                document.addEventListener('keydown', e => {
                    if (e.key === 'Escape') document.querySelector('[role=dialog]').remove();
                });
            })()"#,
        );
        for (key, proof) in [
            ("escape", "modal_closed"),
            ("tab", "field_key"),
            ("shift+tab", "field_key"),
        ] {
            f.recapture();
            let fields = f.targets();
            let field = fields
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["focused"] == true)
                .unwrap();
            let (reply, _) = f
                .service
                .request(Operation::BrowserInput {
                    session: f.session.clone(),
                    frame: f.frame["frame_id"].as_str().unwrap().into(),
                    input: BrowserInput::Key {
                        target: field["id"].as_str().unwrap().into(),
                        keysym: key.into(),
                    },
                })
                .unwrap();
            assert_eq!(reply["effect"]["kind"], proof);
            match key {
                "escape" => assert_eq!(
                    f.script("document.querySelector('[role=dialog]')"),
                    Value::Null
                ),
                "tab" => assert_eq!(
                    f.script("document.activeElement.getAttribute('aria-label')"),
                    "Next field"
                ),
                "shift+tab" => assert_eq!(
                    f.script("document.activeElement.getAttribute('aria-label')"),
                    "Private field"
                ),
                _ => unreachable!(),
            }
        }
    }

    #[test]
    #[ignore = "requires installed Google Chrome and private Xvfb"]
    fn n4_browser_return_uses_the_field_specific_proof() {
        let mut f = BrowserRasterFixture::new();
        f.script(
            r#"(() => {
                document.body.insertAdjacentHTML('beforeend', `
                    <input aria-label="Script field">
                    <textarea aria-label="Multiline field"></textarea>
                    <form target="_blank"><input aria-label="Foreign form"></form>`);
                window.returns = 0;
                window.paintReturn = true;
                for (const field of document.querySelectorAll('input,textarea')) {
                    field.value = '🙂ab';
                    field.addEventListener('keydown', e => {
                        if (e.key === 'Enter' && ++window.returns && window.paintReturn)
                            fill(['green', 'orange', 'purple', 'red'][window.returns - 1]);
                        if (field.form) e.preventDefault();
                    });
                }
            })()"#,
        );
        for (index, focus, status, dispatches, value) in [
            (
                0,
                "document.querySelector('input').focus()",
                "settled",
                1,
                "🙂ab",
            ),
            (1, "window.paintReturn = false", "unproved", 1, "🙂ab"),
            (
                2,
                "window.paintReturn = true; document.querySelector('textarea').focus()",
                "settled",
                1,
                "🙂ab\n",
            ),
            (
                3,
                "document.querySelector('form input').focus()",
                "refused",
                0,
                "🙂ab",
            ),
        ] {
            f.script(focus);
            f.recapture();
            let before = frame::digest(&f.pixels());
            let mut body = f.proposal();
            body["proposal_id"] = json!(format!("return-{index}"));
            body["decision"]["action"] = json!(action("key_visible", json!({"keysym":"return"})));
            let terminal = f.run(&body, false);
            assert_eq!(terminal["status"], status, "{index}: {terminal}");
            assert_eq!(terminal["dispatch_count"], dispatches, "{terminal}");
            assert_eq!(f.script("document.activeElement.value"), value);
            assert_eq!(f.script("window.returns"), (index + 1).min(3));
            let after = frame::digest(&f.pixels());
            if status == "settled" {
                assert_ne!(before, after);
                assert_eq!(terminal["effect"]["after_region_sha256"], after);
                if index == 2 {
                    assert_eq!(terminal["effect"]["semantic_readback"], "cdp");
                    assert_eq!(f.script("document.activeElement.selectionStart"), 5);
                } else {
                    assert!(terminal["effect"].get("semantic_readback").is_none());
                }
            } else {
                assert_eq!(before, after);
                assert_eq!(
                    terminal["reason"],
                    if dispatches == 0 {
                        "unsupported_capability"
                    } else {
                        "region_change_unproved"
                    }
                );
            }
        }
    }

    #[test]
    #[ignore = "requires installed Google Chrome and private Xvfb"]
    fn n4_browser_control_shift_home_joins_utf16_selection_and_crop() {
        let mut f = BrowserRasterFixture::new();
        f.script(
            r#"(() => {
                const field = document.body.appendChild(document.createElement('textarea'));
                field.setAttribute('aria-label', 'Selection field');
                field.value = '🙂ab';
                field.focus();
                field.setSelectionRange(4, 4);
                window.blockHome = false;
                window.paintHome = false;
                let count = 0;
                field.addEventListener('keydown', e => {
                    if (e.key !== 'Home' || !e.ctrlKey || !e.shiftKey) return;
                    if (window.paintHome) fill(['orange', 'purple'][count++]);
                    if (window.blockHome) e.preventDefault();
                });
            })()"#,
        );
        f.recapture();
        let fields = f.targets();
        let field = fields
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["focused"] == true)
            .unwrap();
        let (reply, _) = f
            .service
            .request(Operation::BrowserInput {
                session: f.session.clone(),
                frame: f.frame["frame_id"].as_str().unwrap().into(),
                input: BrowserInput::Key {
                    target: field["id"].as_str().unwrap().into(),
                    keysym: "Ctrl+Shift+Home".into(),
                },
            })
            .unwrap();
        assert_eq!(reply["effect"]["selection"], json!([0, 4]), "{reply}");
        assert_eq!(
            f.script("Array.from(paint.getImageData(0, 0, 1, 1).data)"),
            json!([0x12, 0x34, 0x56, 0xff]),
            "semantic selection must leave the raster test's canvas unchanged"
        );
        f.script("window.paintHome = true");
        for (blocked, range, status, expected) in [
            (true, "4,4", "unproved", [4, 4]),
            (false, "2,4,'backward'", "settled", [0, 4]),
        ] {
            f.script(&format!(
                "window.blockHome = {blocked}; document.activeElement.setSelectionRange({range})"
            ));
            f.recapture();
            let before = frame::digest(&f.pixels());
            let mut body = f.proposal();
            body["proposal_id"] = json!(format!("select-home-{blocked}"));
            body["decision"]["action"] =
                json!(action("key_visible", json!({"keysym":"ctrl+shift+home"})));
            let terminal = f.run(&body, false);
            assert_eq!(terminal["status"], status, "{terminal}");
            assert_eq!(terminal["dispatch_count"], 1);
            assert_ne!(frame::digest(&f.pixels()), before);
            assert_eq!(
                f.script(
                    "[document.activeElement.selectionStart,document.activeElement.selectionEnd]"
                ),
                json!(expected)
            );
            assert_eq!(f.script("document.activeElement.value"), "🙂ab");
            if !blocked {
                assert_eq!(terminal["effect"]["semantic_readback"], "cdp");
            }
        }
    }

    #[test]
    #[ignore = "requires installed Google Chrome and private Xvfb"]
    fn n4_browser_raster_history_tracks_backspace() {
        let mut f = BrowserRasterFixture::new();
        f.script(
            r#"(() => {
                const field = document.body.appendChild(document.createElement('textarea'));
                field.setAttribute('aria-label', 'History field');
                field.value = '🙂ab';
                field.focus();
                field.setSelectionRange(4, 4);
                let count = 0;
                let before, after;
                const changed = () => fill(['green', 'orange', 'purple', 'red'][count++]);
                field.addEventListener('beforeinput', () => { before = field.value; });
                field.addEventListener('input', () => { after = field.value; changed(); });
                field.addEventListener('keydown', e => {
                    if (!e.ctrlKey || !['z', 'y'].includes(e.key)) return;
                    e.preventDefault();
                    field.value = e.key === 'z' ? before : after;
                    changed();
                });
            })()"#,
        );
        for (id, kind, fields, status, dispatches, expected) in [
            (
                "type",
                "type_visible",
                json!({"text":"Z"}),
                "settled",
                1,
                "🙂abZ",
            ),
            (
                "delete",
                "key_visible",
                json!({"keysym":"backspace"}),
                "settled",
                1,
                "🙂ab",
            ),
            (
                "stale-redo",
                "key_visible",
                json!({"keysym":"ctrl+y"}),
                "refused",
                0,
                "🙂ab",
            ),
            (
                "undo",
                "key_visible",
                json!({"keysym":"ctrl+z"}),
                "settled",
                1,
                "🙂abZ",
            ),
            (
                "redo",
                "key_visible",
                json!({"keysym":"ctrl+y"}),
                "settled",
                1,
                "🙂ab",
            ),
        ] {
            f.recapture();
            let mut body = f.proposal();
            body["proposal_id"] = json!(id);
            body["decision"]["action"] = json!(action(kind, fields));
            let terminal = f.run(&body, false);
            assert_eq!(terminal["status"], status, "{id}: {terminal}");
            assert_eq!(terminal["dispatch_count"], dispatches, "{terminal}");
            assert_eq!(f.script("document.activeElement.value"), expected);
            if dispatches == 1 {
                assert_eq!(terminal["effect"]["semantic_readback"], "cdp");
            } else {
                assert_eq!(terminal["reason"], "browser_edit_history_unproved");
            }
        }
        f.script("document.activeElement.value = 'external'");
        f.recapture();
        let mut body = f.proposal();
        body["proposal_id"] = json!("external-edit");
        body["decision"]["action"] = json!(action("key_visible", json!({"keysym":"ctrl+z"})));
        let terminal = f.run(&body, false);
        assert_eq!(terminal["status"], "refused", "{terminal}");
        assert_eq!(terminal["reason"], "browser_edit_history_unproved");
        assert_eq!(terminal["dispatch_count"], 0);
        assert_eq!(f.script("document.activeElement.value"), "external");
    }

    #[test]
    fn n4_noop_scroll_spends_delivery_without_proving_effect() {
        let f = RasterFixture::new();
        let before = f.frame();
        let body = f.proposal(
            &before,
            "scroll-noop",
            "scroll",
            json!({"x":12,"y":12,"dx":0,"dy":1}),
        );
        let terminal = &f.run(&body, false).unwrap()["terminal"];
        assert_eq!(terminal["status"], "unproved", "{terminal}");
        assert_eq!(terminal["dispatch_count"], 1);
        assert_eq!(terminal["effect"]["region_changed"], false);
        let events = raster_events(&f.actor);
        assert!(
            matches!(&events[..], [Event::ButtonPress(p), Event::ButtonRelease(r)]
            if p.detail == 5 && r.detail == 5)
        );
        assert_eq!(f.frame()["sha256"], before["sha256"]);
        eprintln!("n4-noop-scroll unproved frame_sha256={}", before["sha256"]);
    }

    #[test]
    fn n4_partial_drag_releases_button_and_fences_input() {
        let f = RasterFixture::new();
        x11::tests::fail_next_drag_move();
        let body = f.proposal(
            &f.frame(),
            "drag-partial",
            "drag",
            json!({"from":{"x":12,"y":12},"to":{"x":36,"y":36}}),
        );
        let terminal = &f.run(&body, false).unwrap()["terminal"];
        assert_eq!(terminal["status"], "unknown", "{terminal}");
        assert_eq!(terminal["reason"], "delivery_uncertain", "{terminal}");
        assert_eq!(terminal["dispatch_count"], 1);
        let events = raster_events(&f.actor);
        assert!(
            matches!(&events[..], [Event::ButtonPress(p), Event::ButtonRelease(r)]
            if p.detail == 1 && r.detail == 1)
        );
        let b = f.binding.lock().unwrap();
        assert!(b.uncertain);
        assert!(b.grant.is_none());
        eprintln!("n4-partial-drag unknown delivery_uncertain hook=after-button-press");
    }

    #[test]
    fn n4_foreign_clipboard_owner_is_untouched() {
        let f = RasterFixture::new();
        let foreign = f._display.connect();
        let owner = window(&foreign, x11::root(&foreign), 500, WindowClass::INPUT_ONLY);
        let atom = foreign
            .intern_atom(false, b"CLIPBOARD")
            .unwrap()
            .reply()
            .unwrap()
            .atom;
        foreign
            .set_selection_owner(owner, atom, 0u32)
            .unwrap()
            .check()
            .unwrap();
        let body = f.proposal(
            &f.frame(),
            "paste-foreign",
            "key_visible",
            json!({"keysym":"ctrl+v"}),
        );
        let terminal = &f.run(&body, false).unwrap()["terminal"];
        assert_eq!(terminal["reason"], "foreign_clipboard_owner", "{terminal}");
        assert_eq!(terminal["dispatch_count"], 0);
        assert!(raster_events(&f.actor).is_empty());
        assert_eq!(
            foreign
                .get_selection_owner(atom)
                .unwrap()
                .reply()
                .unwrap()
                .owner,
            owner
        );
        eprintln!("n4-foreign-clipboard refused foreign_clipboard_owner dispatch_count=0");
    }

    #[test]
    fn program_raster_click_proves_paint_under_pointer() {
        let mut outcomes = Vec::new();
        for case in [
            "dot-1",
            "dot-2",
            "dot-3",
            "dot-4",
            "no-paint",
            "software-cursor",
            "cursor-shape",
        ] {
            let f = RasterFixture::new();
            let region = (8, 8, 32, 32);
            let x = 16 + outcomes.len() as i16;
            let y = 20;
            let color = u32::from_str_radix(&token().unwrap()[..6], 16).unwrap() | 0x800000;
            let dot = case.starts_with("dot-");
            let cursor = matches!(case, "software-cursor" | "cursor-shape");
            let mut paint = vec![Rectangle {
                x: x - 1,
                y: y - 1,
                width: 4,
                height: 4,
            }];
            if case == "cursor-shape" {
                paint = vec![
                    Rectangle {
                        x,
                        y,
                        width: 15,
                        height: 6,
                    },
                    Rectangle {
                        x,
                        y,
                        width: 6,
                        height: 20,
                    },
                ];
            }
            let capture =
                || x11::captured_region(&f.actor, &f.binding.lock().unwrap().w, region).unwrap();
            let before = capture();
            f.actor
                .change_window_attributes(
                    f.drawable,
                    &ChangeWindowAttributesAux::new().event_mask(
                        EventMask::POINTER_MOTION
                            | EventMask::BUTTON_PRESS
                            | EventMask::BUTTON_RELEASE,
                    ),
                )
                .unwrap()
                .check()
                .unwrap();
            let frame = f.frame();
            let proposal = f.proposal(&frame, case, "click_at", json!({"x":x,"y":y}));
            let actor = f.actor.clone();
            let drawable = f.drawable;
            let app_paint = paint.clone();
            let app = std::thread::spawn(move || {
                x11::deadline(Instant::now() + Duration::from_secs(5));
                let mut pressed = false;
                loop {
                    let event = actor.wait_for_event().unwrap();
                    let paint = match event {
                        Event::MotionNotify(m) if cursor => {
                            assert_eq!((m.event_x, m.event_y), (x, y));
                            true
                        }
                        Event::ButtonPress(p) => {
                            assert_eq!((p.event_x, p.event_y), (x, y));
                            assert!(!pressed);
                            pressed = true;
                            false
                        }
                        Event::ButtonRelease(r) => {
                            assert_eq!((r.event_x, r.event_y), (x, y));
                            assert!(pressed);
                            if !dot {
                                break;
                            }
                            true
                        }
                        _ => false,
                    };
                    if paint {
                        for rect in &app_paint {
                            raster_paint(&actor, drawable, *rect, color);
                        }
                    }
                    if matches!(event, Event::ButtonRelease(_)) {
                        break;
                    }
                }
            });
            let reply = f.run(&proposal, false).unwrap();
            app.join().unwrap();
            let after = capture();
            let mut expected = before.clone();
            if case != "no-paint" {
                for rect in paint {
                    for row in rect.y..(rect.y + rect.height as i16) {
                        for col in rect.x..(rect.x + rect.width as i16) {
                            let offset = ((row - 8) * 32 + col - 8) as usize * 3;
                            expected[offset..offset + 3].copy_from_slice(&color.to_be_bytes()[1..]);
                        }
                    }
                }
            }
            assert_eq!(after, expected, "{case} independent drawable readback");
            let terminal = &reply["terminal"];
            assert_eq!(terminal["dispatch_count"], 1, "{case} {terminal}");
            assert_eq!(terminal["ack"]["native"], "checked_xtest");
            assert_eq!(f.run(&proposal, true).unwrap(), reply);
            assert!(raster_events(&f.actor).is_empty());
            if terminal["status"] == "settled" {
                assert_eq!(
                    terminal["effect"]["after_region_sha256"],
                    frame::digest(&after)
                );
            }
            eprintln!(
                "{case} {} before={} after={}",
                terminal["status"],
                frame::digest(&before),
                frame::digest(&after)
            );
            outcomes.push(terminal["status"].as_str().unwrap().to_owned());
        }
        assert_eq!(
            outcomes,
            [
                "settled", "settled", "settled", "settled", "unproved", "unproved", "unproved"
            ]
        );
    }

    #[test]
    fn program_raster_native_click_type_key_and_replay() {
        let f = RasterFixture::new();
        let initial = f.frame();
        let mut frame = initial.clone();
        let buffer = Arc::new(Mutex::new(String::new()));
        let capture_region = || {
            x11::captured_region(&f.actor, &f.binding.lock().unwrap().w, (8, 8, 32, 56)).unwrap()
        };
        let mut last_region_sha256 = frame::digest(&capture_region());
        for (id, kind, fields, event_count, expected_text) in [
            ("click", "click_at", json!({"x":12,"y":12}), 2, ""),
            ("type", "type_visible", json!({"text":"so"}), 4, "so"),
            (
                "delete",
                "key_visible",
                json!({"keysym":"backspace"}),
                2,
                "s",
            ),
            ("ignored", "type_visible", json!({"text":"o"}), 2, "s"),
        ] {
            let mut body = f.proposal(&frame, id, kind, fields);
            body["decision"]["expectation"]["region"]["h"] = json!(56);
            let actor = f.actor.clone();
            let drawable = f.drawable;
            let edit = buffer.clone();
            BEFORE_SETTLE.with(|h| {
                h.replace(Some(Box::new(move || {
                    let events = raster_events(&actor);
                    assert_eq!(events.len(), event_count);
                    let key_s = x11::tests::key_for(&actor, b's');
                    let key_o = x11::tests::key_for(&actor, b'o');
                    let backspace = x11::tests::key_for(&actor, 0xff08u32);
                    let mut keys = Vec::new();
                    for event in &events {
                        if let Event::KeyPress(press) = event {
                            assert_eq!(press.event, drawable);
                            keys.push(press.detail);
                        }
                    }
                    if id == "click" {
                        assert!(matches!(events.as_slice(), [Event::ButtonPress(p), Event::ButtonRelease(r)]
                            if p.event == drawable && r.event == drawable && (p.event_x,p.event_y) == (12,12)));
                        raster_paint(&actor, drawable, Rectangle {x: 10, y: 48, width: 26, height: 10}, 0xeeee00);
                        return;
                    }
                    let mut content = edit.lock().unwrap();
                    let before = content.clone();
                    match id {
                        "type" => assert_eq!(keys, [key_s, key_o]),
                        "delete" => assert_eq!(keys, [backspace]),
                        "ignored" => assert_eq!(keys, [key_o]),
                        _ => unreachable!(),
                    }
                    for key in keys.into_iter().filter(|_| id != "ignored") {
                        if key == backspace {
                            content.pop();
                        } else {
                            content.push(if key == key_s { 's' } else { 'o' });
                        }
                    }
                    if *content != before {
                        // Keep both glyphs inside the old mask around the stationary click.
                        actor.clear_area(false, drawable, 8, 12, 32, 16).unwrap().check().unwrap();
                        let x = 10 + (2 - content.len()) as i16 * 3;
                        for (index, ch) in content.chars().enumerate() {
                            let rows = match ch {
                                's' => [0b11111, 0b10000, 0b11111, 0b00001, 0b11111],
                                'o' => [0b11111, 0b10001, 0b10001, 0b10001, 0b11111],
                                _ => unreachable!(),
                            };
                            for (row, bits) in rows.into_iter().enumerate() {
                                for col in 0..5 {
                                    if bits & (1 << (4 - col)) != 0 {
                                        raster_paint(&actor, drawable, Rectangle {
                                            x: x + index as i16 * 12 + col * 2,
                                            y: 12 + row as i16 * 3,
                                            width: 2,
                                            height: 3,
                                        }, 0xffffff);
                                    }
                                }
                            }
                        }
                    }
                })))
            });
            let reply = f.run(&body, false).unwrap();
            let terminal = &reply["terminal"];
            assert_eq!(terminal["dispatch_count"], 1);
            assert_eq!(terminal["ack"]["frame_id"], frame["frame_id"]);
            assert_eq!(terminal["ack"]["native"], "checked_xtest");
            assert_eq!(*buffer.lock().unwrap(), expected_text);
            assert_eq!(f.run(&body, false).unwrap(), reply);
            assert_eq!(f.run(&body, true).unwrap(), reply);
            assert!(raster_events(&f.actor).is_empty());
            if id == "ignored" {
                assert_eq!(terminal["status"], "unproved", "{terminal}");
                assert_eq!(terminal["reason"], "region_change_unproved");
                assert_eq!(terminal["effect"]["region_changed"], false);
                assert_eq!(frame::digest(&capture_region()), last_region_sha256);
                continue;
            }
            assert_eq!(terminal["status"], "settled", "{terminal}");
            let effect = &terminal["effect"];
            assert_eq!(effect["region_changed"], true);
            assert_ne!(
                effect["before_region_sha256"],
                effect["after_region_sha256"]
            );
            assert_eq!(
                effect["after_region_sha256"],
                effect["recapture_region_sha256"]
            );
            assert_eq!(effect["after"]["xid"], f.drawable);
            assert_ne!(effect["after"]["frame_id"], effect["after_region_frame_id"]);
            last_region_sha256 = frame::digest(&capture_region());
            assert_eq!(effect["after_region_sha256"], last_region_sha256);
            assert_eq!(f.run(&body, true).unwrap(), reply);
            assert!(raster_events(&f.actor).is_empty());
            frame = f.frame();
        }
        let refused = f.run(&f.click(&initial, "spent"), false).unwrap();
        assert_eq!(refused["terminal"]["status"], "refused");
        assert_eq!(refused["terminal"]["dispatch_count"], 0);
        assert!(raster_events(&f.actor).is_empty());
    }

    #[test]
    #[ignore = "requires system PyGObject, GTK3 and the private AT-SPI registry"]
    fn program_raster_gtk_receiver_and_semantic_effect() {
        let display = TestDisplay::raster();
        let number = (150..=155).find(|&n| !x11::xsocket(n).exists()).unwrap();
        x11::deadline(Instant::now() + Duration::from_secs(15));
        let stderr = display.work.join("gtk-fixture.stderr");
        let code = r#"
import sys
sys.stderr = open(sys.argv[1], "w", buffering=1)
import gi
gi.require_version("Atk", "1.0")
gi.require_version("Gdk", "3.0")
gi.require_version("Gtk", "3.0")
from gi.repository import Atk, Gdk, Gtk

settings = Gtk.Settings.get_default()
settings.set_property("gtk-cursor-blink", False)
settings.set_property("gtk-enable-animations", False)
window = Gtk.Window(title="Raster semantic fixture")
window.set_default_size(360, 240)
box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12, margin=18)
window.add(box)
rows = Gtk.ListBox()
row = Gtk.ListBoxRow()
entry = Gtk.Entry(text="so")
row.add(entry)
rows.add(row)
box.pack_start(rows, False, False, 0)
button = Gtk.Button(label="Confirm")
box.pack_start(button, False, False, 0)
compact = Gtk.Button(label="Go", halign=Gtk.Align.START)
style = Gtk.CssProvider()
style.load_from_data(b"button { min-width: 0; min-height: 0; padding: 0; }")
compact.get_style_context().add_provider(style, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
compact.set_size_request(44, 30)
box.pack_start(compact, False, False, 0)
paint = Gtk.Label(label="A")
box.pack_start(paint, False, False, 0)
current = entry.get_text()
history = None
def changed(widget):
    global current, history
    text = widget.get_text()
    if current != text:
        history = (current, text)
        current = text
def key(widget, event):
    global current, history
    if event.state & Gdk.ModifierType.CONTROL_MASK and event.keyval in (Gdk.KEY_z, Gdk.KEY_y):
        if history:
            latest = history
            widget.set_text(latest[0 if event.keyval == Gdk.KEY_z else 1])
            widget.set_position(-1)
            current, history = widget.get_text(), latest
        return True
    if event.keyval == Gdk.KEY_BackSpace and widget.get_text() == "s":
        paint.set_markup('<span size="xx-large" background="yellow">Unrelated paint</span>')
        return True
    return False
def activate(_):
    paint.set_markup('<span size="xx-large" background="cyan">Confirmed</span>')
    # Keep the entry in place while dropping the overlapping semantic row.
    row.get_accessible().set_role(Atk.Role.PANEL)
    entry.set_text("")
entry.connect("key-press-event", key)
entry.connect("changed", changed)
button.connect("clicked", activate)
window.connect("destroy", Gtk.main_quit)
window.show_all()
entry.grab_focus()
entry.set_position(-1)
Gtk.main()
"#;
        let argv = vec![
            "/usr/bin/python3".into(),
            "-IBc".into(),
            code.into(),
            stderr.to_str().unwrap().into(),
        ];
        let image = environment::resolve_program(&argv).unwrap();
        let mut service = Service::new(&display.work).unwrap();
        let (opened, _) = service
            .open_program(ProgramOpen {
                run: "run-1".into(),
                placement: Placement::New {
                    display: format!(":{number}"),
                    screen: "640x480x24".into(),
                },
                launch: environment::Launch::Argv { argv },
                executable_identity: Some(image),
                seeds: None,
            })
            .unwrap_or_else(|err| {
                panic!(
                    "{err}: {}",
                    std::fs::read_to_string(stderr).unwrap_or_default()
                )
            });
        let session = opened["session"].as_str().unwrap();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let frame = || {
                x11::deadline(Instant::now() + Duration::from_secs(8));
                let mut binding = service.binding(session).unwrap();
                let (frame, _) = binding.capture(session, &service.incarnation).unwrap();
                release(&mut binding.credits, frame["frame_id"].as_str().unwrap()).unwrap();
                frame
            };
            let run_region =
                |before: &Value, id: &str, kind: &str, fields: Value, region: Value| {
                    let mut body = modal_proposal(before, id, "");
                    body["host"] = json!(service.incarnation);
                    body["session"] = json!(session);
                    body["decision"]["action"] = json!(action(kind, fields));
                    body["decision"]["expectation"] = if region.is_null() {
                        json!({"kind":"state_change","region":null})
                    } else {
                        json!({"kind":"changed_region","region":region})
                    };
                    let job = Job {
                        ledger: service.ledger.clone(),
                        binding: Some(service.live[session].binding.clone()),
                        host: service.incarnation.clone(),
                        deadline: AuthorityDeadline::admit(Kind::Ordinary),
                    };
                    job.run(*Proposal::decode(&body.to_string()).unwrap(), false)
                        .unwrap()
                        .0["terminal"]
                        .clone()
                };
            let run = |before: &Value, id: &str, kind: &str, fields: Value| {
                run_region(
                    before,
                    id,
                    kind,
                    fields,
                    json!({"x":0,"y":0,"w":before["width"],"h":before["height"]}),
                )
            };
            let snapshot = || {
                let binding = service.binding(session).unwrap();
                let Some(publication) = binding.program_edit.as_ref().unwrap().publication.as_ref()
                else {
                    return (Err("missing_publication".into()), json!([]));
                };
                match publication.snapshot() {
                    Ok(snapshot) => (
                        snapshot
                            .editable
                            .as_ref()
                            .map(|edit| edit.view(""))
                            .map_err(Clone::clone),
                        snapshot.click_views(),
                    ),
                    Err(error) => (Err(error.code), json!([])),
                }
            };
            let ready = Instant::now() + Duration::from_secs(3);
            let mut last_digest = Value::Null;
            let initial = loop {
                let before = frame();
                let (edit, rows) = snapshot();
                if before["sha256"] == last_digest
                    && edit.as_ref().is_ok_and(|edit| edit["focused"] == true)
                    && rows.as_array().unwrap().iter().any(|r| r[0] == "row")
                {
                    break before;
                }
                last_digest = before["sha256"].clone();
                assert!(retry_poll(ready), "{opened} {edit:?} {rows}");
            };
            let (edit, _) = snapshot();
            let edit = edit.unwrap();
            assert_eq!(edit["text"], "so");
            let terminal = run(
                &initial,
                "nested",
                "click_at",
                json!({
                    "x":edit["bounds"][0].as_i64().unwrap() + 6, "y":edit["bounds"][1].as_i64().unwrap() + 6
                }),
            );
            assert_eq!(terminal["status"], "refused", "{terminal}");
            assert_eq!(terminal["reason"], "ax_ambiguous_target", "{terminal}");
            assert_eq!(terminal["dispatch_count"], 0);

            let terminal = run(
                &frame(),
                "erase",
                "key_visible",
                json!({"keysym":"backspace"}),
            );
            assert_eq!(terminal["status"], "settled", "{terminal}");
            assert_eq!(terminal["dispatch_count"], 1);
            assert_eq!(terminal["ack"]["native"], "checked_xtest");
            assert_eq!(terminal["effect"]["semantic_readback"], "atspi");
            assert_eq!(snapshot().0.unwrap()["text"], "s");

            let before = frame();
            let terminal = run(
                &before,
                "ignored",
                "key_visible",
                json!({"keysym":"backspace"}),
            );
            assert_eq!(terminal["status"], "unproved", "{terminal}");
            assert_eq!(terminal["reason"], "region_change_unproved");
            assert_eq!(terminal["dispatch_count"], 1);
            assert_eq!(terminal["ack"]["native"], "checked_xtest");
            assert_ne!(before["sha256"], terminal["effect"]["after"]["sha256"]);
            assert!(terminal["effect"].get("semantic_readback").is_none());
            let before = frame();
            assert_eq!(snapshot().0.unwrap()["text"], "s");

            let terminal = run(&before, "insert", "type_visible", json!({"text":"o"}));
            assert_eq!(terminal["status"], "settled", "{terminal}");
            assert_eq!(terminal["dispatch_count"], 1);
            assert_eq!(terminal["effect"]["semantic_readback"], "atspi");
            assert_eq!(snapshot().0.unwrap()["text"], "so");

            let before = frame();
            let (_, rows) = snapshot();
            let button = rows
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r[1] == "Confirm")
                .unwrap();
            assert_eq!(button[3], false);
            let terminal = run(
                &before,
                "off-center",
                "click_at",
                json!({
                    "x":button[2][0].as_i64().unwrap() + 14, "y":button[2][1].as_i64().unwrap() + 10
                }),
            );
            assert_eq!(terminal["status"], "settled", "{terminal}");
            assert_eq!(terminal["dispatch_count"], 1);
            assert_eq!(terminal["effect"]["semantic_readback"], "atspi");
            assert!(
                snapshot()
                    .1
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|r| r[1] == "Confirm" && r[3] == true)
            );

            let before = frame();
            let unfocused = snapshot().0.unwrap();
            assert_eq!(unfocused["focused"], false);
            assert_eq!(unfocused["text"], "");
            let [x, y, _, h]: [u16; 4] =
                serde_json::from_value(unfocused["bounds"].clone()).unwrap();
            let point = json!({"x":x + 12,"y":y + h / 2});
            let terminal = run(&before, "focus-entry", "click_at", point);
            assert_eq!(terminal["status"], "settled", "{terminal}");
            assert_eq!(terminal["dispatch_count"], 1);
            assert_eq!(terminal["ack"]["native"], "checked_xtest");
            assert_eq!(terminal["effect"]["semantic_readback"], "atspi");
            assert_eq!(snapshot().0.unwrap()["focused"], true);

            let assert_region = |terminal: &Value, (x, y, w, h)| {
                assert_eq!(terminal["status"], "settled", "{terminal}");
                assert_eq!(terminal["dispatch_count"], 1);
                assert_eq!(terminal["ack"]["native"], "checked_xtest");
                let effect = &terminal["effect"];
                assert_eq!(effect["semantic_readback"], "atspi");
                assert_eq!(effect["region"], json!({"x":x,"y":y,"w":w,"h":h}));
                assert_eq!(effect["region_changed"], true);
                assert_ne!(
                    effect["before_region_sha256"],
                    effect["after_region_sha256"]
                );
                assert_eq!(
                    effect["after_region_sha256"],
                    effect["recapture_region_sha256"]
                );
                let binding = service.binding(session).unwrap();
                let current = x11::captured_region(&binding.x, &binding.w, (x, y, w, h)).unwrap();
                assert_eq!(effect["after_region_sha256"], frame::digest(&current));
            };
            for (id, kind, fields, expected) in [
                ("near-insert", "type_visible", json!({"text":"m"}), "m"),
                (
                    "near-delete",
                    "key_visible",
                    json!({"keysym":"backspace"}),
                    "",
                ),
            ] {
                let terminal = run_region(
                    &frame(),
                    id,
                    kind,
                    fields,
                    json!({"x":x,"y":y,"w":27,"h":h}),
                );
                assert_eq!(snapshot().0.unwrap()["text"], expected);
                assert_region(&terminal, (x, y, 27, h));
            }
            let unicode = run_region(
                &frame(),
                "n4-unicode",
                "type_visible",
                json!({"text":"niño"}),
                json!({"x":x,"y":y,"w":70,"h":h}),
            );
            assert_region(&unicode, (x, y, 70, h));
            assert_eq!(unicode["ack"]["selection_cleared"], true);
            let edited = snapshot().0.unwrap();
            assert_eq!(edited["text"], "niño");
            assert_eq!(edited["caret"], 4);
            eprintln!(
                "n4-program-unicode settled crop_sha256={}",
                unicode["effect"]["after_region_sha256"]
            );
            let region = json!({"x":x,"y":y,"w":70,"h":h});
            let selected = run_region(
                &frame(),
                "n4-select",
                "key_visible",
                json!({"keysym":"ctrl+a"}),
                region.clone(),
            );
            assert_region(&selected, (x, y, 70, h));
            let copied = run_region(&frame(), "n4-copy", "copy", json!({}), Value::Null);
            assert_eq!(copied["status"], "settled", "{copied}");
            assert_eq!(copied["effect"]["sha256"], frame::digest("niño".as_bytes()));
            let deleted = run_region(
                &frame(),
                "n4-clear",
                "key_visible",
                json!({"keysym":"backspace"}),
                region,
            );
            assert_region(&deleted, (x, y, 70, h));
            assert_eq!(snapshot().0.unwrap()["text"], "");
            let pasted = run_region(&frame(), "n4-paste", "paste", json!({}), Value::Null);
            assert_eq!(pasted["status"], "settled", "{pasted}");
            assert_eq!(pasted["effect"]["sha256"], copied["effect"]["sha256"]);
            assert_eq!(snapshot().0.unwrap()["text"], "niño");
            eprintln!(
                "n4-program-copy-paste settled clipboard_sha256={}",
                pasted["effect"]["sha256"]
            );
            {
                let binding = service.binding(session).unwrap();
                assert_clipboard_empty(&binding.x);
            }

            for (id, key, status, dispatches, expected) in [
                ("paste-stale-redo", "ctrl+y", "refused", 0, "niño"),
                ("paste-undo", "ctrl+z", "settled", 1, ""),
                ("paste-redo", "ctrl+y", "settled", 1, "niño"),
            ] {
                let terminal = run(&frame(), id, "key_visible", json!({"keysym":key}));
                assert_eq!(terminal["status"], status, "{id}: {terminal}");
                assert_eq!(terminal["dispatch_count"], dispatches, "{terminal}");
                assert_eq!(snapshot().0.unwrap()["text"], expected);
                if dispatches == 0 {
                    assert_eq!(terminal["reason"], "ax_edit_history_unproved");
                } else {
                    assert_eq!(terminal["effect"]["semantic_readback"], "atspi");
                }
            }
            let before = frame();
            let issued = Editable::element_id(before["frame_id"].as_str().unwrap());
            let typed = run_region(
                &before,
                "semantic-type",
                "type",
                json!({"text":"x","element_id":issued}),
                Value::Null,
            );
            assert_eq!(typed["status"], "settled", "{typed}");
            assert_eq!(typed["effect"]["kind"], "visible-buffer-insert");
            assert_eq!(snapshot().0.unwrap()["text"], "niñox");
            for (id, key, expected) in [
                ("type-undo", "ctrl+z", "niño"),
                ("type-redo", "ctrl+y", "niñox"),
            ] {
                let terminal = run(&frame(), id, "key_visible", json!({"keysym":key}));
                assert_eq!(terminal["status"], "settled", "{id}: {terminal}");
                assert_eq!(terminal["dispatch_count"], 1, "{terminal}");
                assert_eq!(terminal["effect"]["semantic_readback"], "atspi");
                assert_eq!(snapshot().0.unwrap()["text"], expected);
            }
            let region = json!({"x":x,"y":y,"w":70,"h":h});
            let selected = run_region(
                &frame(),
                "alias-select",
                "key_visible",
                json!({"keysym":"ctrl+a"}),
                region.clone(),
            );
            assert_region(&selected, (x, y, 70, h));
            let copied = run_region(
                &frame(),
                "alias-copy",
                "key",
                json!({"keysym":"Ctrl+C"}),
                Value::Null,
            );
            assert_eq!(copied["status"], "settled", "{copied}");
            assert_eq!(copied["effect"]["kind"], "private-clipboard-copy");
            let cleared = run_region(
                &frame(),
                "alias-clear",
                "key_visible",
                json!({"keysym":"backspace"}),
                region.clone(),
            );
            assert_region(&cleared, (x, y, 70, h));
            let pasted = run_region(
                &frame(),
                "alias-paste",
                "key",
                json!({"keysym":"Ctrl+V"}),
                Value::Null,
            );
            assert_eq!(pasted["status"], "settled", "{pasted}");
            assert_eq!(pasted["effect"]["kind"], "private-clipboard-paste");
            assert_eq!(pasted["effect"]["sha256"], copied["effect"]["sha256"]);
            assert_eq!(snapshot().0.unwrap()["text"], "niñox");
            let pasted = run_region(
                &frame(),
                "visible-paste",
                "key_visible",
                json!({"keysym":"Ctrl+V"}),
                region,
            );
            assert_region(&pasted, (x, y, 70, h));
            assert_eq!(snapshot().0.unwrap()["text"], "niñoxniñox");
            assert_clipboard_empty(&service.binding(session).unwrap().x);

            let before = frame();
            let (_, rows) = snapshot();
            let button = rows
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r[1] == "Go")
                .unwrap();
            assert_eq!(button[3], false);
            let [x, y, w, h]: [u16; 4] = serde_json::from_value(button[2].clone()).unwrap();
            assert!(w <= 46 && h <= 30, "{button}");
            let terminal = run_region(
                &before,
                "compact",
                "click_at",
                json!({"x":x + w / 2,"y":y + h / 2}),
                json!({"x":x,"y":y,"w":w,"h":h}),
            );
            assert_region(&terminal, (x, y, w, h));
            assert!(
                snapshot()
                    .1
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|r| r[1] == "Go" && r[3] == true)
            );
        }));
        x11::deadline(Instant::now() + Duration::from_secs(8));
        service.close(session, true, None).unwrap();
        if let Err(failure) = result {
            std::panic::resume_unwind(failure);
        }
    }

    #[test]
    fn program_raster_refuses_invalid_or_unowned_input_before_dispatch() {
        let has_xmessage =
            require_xmessage("program_raster_refuses_invalid_or_unowned_input_before_dispatch");
        let f = RasterFixture::new();
        let first = f.frame();
        let frame = f.frame();
        let refused = |body: Value, reason: &str| {
            let reply = f.run(&body, false).unwrap();
            assert_eq!(reply["terminal"]["dispatch_count"], 0);
            assert_eq!(reply["terminal"]["reason"], reason, "{reply}");
            assert!(raster_events(&f.actor).is_empty());
        };
        refused(f.click(&first, "stale"), "stale_target");
        let mut off_frame = f.click(&frame, "off-frame");
        off_frame["decision"]["action"]["x"] = frame["width"].clone();
        refused(off_frame, "outside_viewport");
        let mut off_region = f.click(&frame, "off-region");
        off_region["decision"]["expectation"]["region"]["w"] = frame["width"].clone();
        refused(off_region, "invalid_expectation_region");
        let mut partial = f.click(&frame, "partial");
        partial["decision"]["action"]["y"] = Value::Null;
        assert_eq!(
            f.run(&partial, false).unwrap_err().code,
            "invalid_visual_click"
        );
        let owners = f.binding.lock().unwrap().owned.take().unwrap();
        refused(f.click(&frame, "borrowed"), "borrowed_read_only");
        f.binding.lock().unwrap().owned = Some(owners);
        if has_xmessage {
            with_foreign_window(&f._display, &f.actor, |id| {
                cover_main(&f.actor, id);
                let reply = f.run(&f.click(&frame, "foreign"), false).unwrap();
                assert_eq!(reply["terminal"]["status"], "refused");
                assert_eq!(reply["terminal"]["dispatch_count"], 0);
                assert!(raster_events(&f.actor).is_empty());
            });
        }
        let frame = f.frame();
        let actor = f.actor.clone();
        let drawable = f.drawable;
        BEFORE_DISPATCH_CUSTODY.with(|h| {
            h.replace(Some(Box::new(move || {
                raster_paint(
                    &actor,
                    drawable,
                    Rectangle {
                        x: 8,
                        y: 8,
                        width: 20,
                        height: 20,
                    },
                    0xffffff,
                );
            })))
        });
        refused(f.click(&frame, "redraw"), "stale_region");
        refused(f.click(&frame, "after-redraw"), "stale_target");
        let frame = f.frame();
        let custody = f
            .binding
            .lock()
            .unwrap()
            .program
            .as_ref()
            .unwrap()
            .display
            .clone();
        BEFORE_DISPATCH_CUSTODY.with(|h| {
            h.replace(Some(Box::new(move || {
                custody.lock().unwrap().take("human").unwrap();
            })))
        });
        refused(f.click(&frame, "human"), "custody_unavailable");
    }

    #[test]
    fn program_raster_unproved_effect_and_lost_ack_do_not_replay() {
        use std::{sync::mpsc, thread};

        for case in [
            "unchanged",
            "outside",
            "unstable",
            "caret",
            "block-caret",
            "static-block",
            "lost-ack",
        ] {
            let f = RasterFixture::new();
            let frame = f.frame();
            let mut proposal = f.click(&frame, case);
            if matches!(case, "block-caret" | "static-block") {
                proposal["decision"]["expectation"]["region"]["w"] = json!(48);
            }
            if case == "unstable" {
                proposal["decision"]["expectation"]["region"]["h"] = json!(56);
            }
            let actor = f.actor.clone();
            let drawable = f.drawable;
            let baseline = (case == "block-caret").then(|| {
                x11::captured_region(&f.actor, &f.binding.lock().unwrap().w, (8, 8, 48, 32))
                    .unwrap()
            });
            let animation = match case {
                "lost-ack" => {
                    FAIL_XTEST_ACK.set(true);
                    None
                }
                "caret" => {
                    BEFORE_SETTLE.with(|h| {
                        h.replace(Some(Box::new(move || {
                            raster_paint(
                                &actor,
                                drawable,
                                Rectangle {
                                    x: 37,
                                    y: 12,
                                    width: 2,
                                    height: 20,
                                },
                                0xffffff,
                            );
                        })))
                    });
                    None
                }
                "block-caret" | "static-block" => {
                    let (painted, ready) = mpsc::sync_channel(0);
                    let (start, go) = mpsc::sync_channel(0);
                    let (stop, running) = mpsc::channel::<()>();
                    let worker = thread::spawn(move || {
                        x11::deadline(Instant::now() + Duration::from_secs(8));
                        go.recv().unwrap();
                        let rect = Rectangle {
                            x: 40,
                            y: 16,
                            width: 8,
                            height: 16,
                        };
                        raster_paint(&actor, drawable, rect, 0xffffff);
                        painted.send(()).unwrap();
                        if case == "block-caret" {
                            thread::sleep(Duration::from_millis(350));
                            actor
                                .clear_area(
                                    false,
                                    drawable,
                                    rect.x,
                                    rect.y,
                                    rect.width,
                                    rect.height,
                                )
                                .unwrap()
                                .check()
                                .unwrap();
                        }
                        let _ = running.recv();
                    });
                    BEFORE_SETTLE.with(|h| {
                        h.replace(Some(Box::new(move || {
                            start.send(()).unwrap();
                            ready.recv().unwrap();
                        })))
                    });
                    Some((stop, worker))
                }
                "outside" | "unstable" => {
                    let (x, y) = if case == "outside" {
                        (50, 50)
                    } else {
                        (12, 44)
                    };
                    let rect = Rectangle {
                        x,
                        y,
                        width: 20,
                        height: 16,
                    };
                    let (painted, ready) = mpsc::sync_channel(0);
                    let (start, go) = mpsc::sync_channel(0);
                    let (stop, running) = mpsc::channel::<()>();
                    let worker = thread::spawn(move || {
                        x11::deadline(Instant::now() + Duration::from_secs(8));
                        go.recv().unwrap();
                        raster_paint(&actor, drawable, rect, 0xffffff);
                        painted.send(()).unwrap();
                        let mut color = 0xff0000;
                        while running.recv_timeout(Duration::from_millis(20))
                            == Err(mpsc::RecvTimeoutError::Timeout)
                        {
                            raster_paint(&actor, drawable, rect, color);
                            color += 1;
                        }
                    });
                    BEFORE_SETTLE.with(|h| {
                        h.replace(Some(Box::new(move || {
                            start.send(()).unwrap();
                            ready.recv().unwrap();
                        })))
                    });
                    Some((stop, worker))
                }
                _ => None,
            };
            let reply = f.run(&proposal, false).unwrap();
            if let Some((stop, worker)) = animation {
                drop(stop);
                worker.join().unwrap();
            }
            if let Some(baseline) = baseline {
                let restored =
                    x11::captured_region(&f.actor, &f.binding.lock().unwrap().w, (8, 8, 48, 32))
                        .unwrap();
                assert_eq!(baseline, restored);
            }
            let terminal = &reply["terminal"];
            assert_eq!(terminal["dispatch_count"], 1, "{case} {terminal}");
            if case == "lost-ack" {
                assert_eq!(terminal["status"], "unknown");
                assert_eq!(terminal["reason"], "delivery_uncertain");
                assert!(terminal.get("ack").is_none());
            } else {
                assert_eq!(terminal["status"], "unproved", "{terminal}");
                assert_eq!(terminal["ack"]["native"], "checked_xtest");
                assert_ne!(terminal["effect"]["region_changed"], true);
            }
            let events = raster_events(&f.actor);
            assert!(matches!(
                events.as_slice(),
                [Event::ButtonPress(_), Event::ButtonRelease(_)]
            ));
            assert_eq!(f.run(&proposal, false).unwrap(), reply);
            assert_eq!(f.run(&proposal, true).unwrap(), reply);
            assert!(raster_events(&f.actor).is_empty());
        }
    }

    #[test]
    fn program_human_blocks_sibling() {
        let display = TestDisplay::new();
        let actor = display.connect();
        let mut b = program_fixture(&display, &actor);
        let frame = b.capture("s", "h").unwrap().0;
        let id = frame["frame_id"].as_str().unwrap();
        let d = b.program.as_ref().unwrap().display.clone();
        d.lock().unwrap().take("human").unwrap();
        assert_eq!(
            b.act(id, &Gesture::Click(12, 12)).unwrap_err().code,
            "custody_unavailable"
        );
        d.lock().unwrap().give("human");
        assert!(b.act(id, &Gesture::Click(12, 12)).is_err());
        assert_eq!(b.control, frame["control_epoch"].as_u64().unwrap());
        let new = b.capture("s", "h").unwrap().0;
        let fresh = new["frame_id"].as_str().unwrap();
        let cover = window(&actor, x11::root(&actor), 10, WindowClass::INPUT_ONLY);
        assert_eq!(
            b.act(fresh, &Gesture::Click(12, 12)).unwrap_err().code,
            "foreign_receiver"
        );
        assert_eq!(b.control, frame["control_epoch"].as_u64().unwrap());
        actor.destroy_window(cover).unwrap().check().unwrap();
        b.act(fresh, &Gesture::Click(12, 12)).unwrap();
        release(&mut b.credits, id).unwrap();
        let frame = b.capture("s", "h").unwrap().0;
        let id = frame["frame_id"].as_str().unwrap();
        let mut custody = d.lock().unwrap();
        custody.advance();
        custody.advance();
        drop(custody);
        assert_eq!(
            b.act(id, &Gesture::Click(12, 12)).unwrap_err().code,
            "invalid_grant",
        );
        assert_eq!(b.control, frame["control_epoch"].as_u64().unwrap());
    }

    #[test]
    fn view_status_witnesses_input_fence_only_for_ai_custody() {
        let display = TestDisplay::new();
        let actor = display.connect();
        let mut service = Service::new(&display.work).unwrap();
        let session = "s".to_owned();
        let main = window(&actor, x11::root(&actor), 10, WindowClass::INPUT_OUTPUT);
        let pid = std::process::id();
        let target = x11::witness_with(&actor, main, pid, x11::start(pid).unwrap(), false).unwrap();
        let binding = Binding::new(display.connect(), target.clone(), None);
        service.publish(display.identity().0, binding, json!({}), session.clone());
        let human = Holder::Human {
            lease: "lease".into(),
            geometry: 1,
            epoch: 1,
            target,
            keys: HashSet::new(),
            buttons: HashSet::new(),
        };
        for (holder, uncertain, name, input_fenced) in [
            (Holder::Ai, false, "ai", None),
            (Holder::Ai, true, "fenced", Some(json!(true))),
            (Holder::Fenced, false, "fenced", None),
            (Holder::Fenced, true, "fenced", None),
            (Holder::Taking("lease".into()), true, "fenced", None),
            (human, true, "fenced", None),
        ] {
            {
                let mut b = service.binding(&session).unwrap();
                b.holder = holder;
                b.uncertain = uncertain;
            }
            let (status, _) = service
                .request(Operation::ViewStatus {
                    session: session.clone(),
                })
                .unwrap();
            assert_eq!(status["holder"], name);
            assert_eq!(
                status.get("input_fenced"),
                input_fenced.as_ref(),
                "{status}"
            );
        }
    }

    #[test]
    fn program_human_return_witness_requires_matching_native_lease() {
        let display = TestDisplay::new();
        let actor = display.connect();
        let mut service = Service::new(&display.work).unwrap();
        let session = "s".to_owned();
        let host = service.incarnation.clone();
        let mut binding = program_fixture(&display, &actor);
        let frame = binding.capture(&session, &host).unwrap().0;
        service.publish(display.identity().0, binding, json!({}), session.clone());
        let status = |service: &mut Service| {
            service
                .request(Operation::ViewStatus {
                    session: session.clone(),
                })
                .unwrap()
                .0
        };
        assert!(status(&mut service).get("human_return").is_none());
        let reservation = service.reserve(&session, &host).unwrap();
        let (lease, take) = reservation
            .acquire(
                frame["geometry_epoch"].as_u64().unwrap(),
                frame["control_epoch"].as_u64().unwrap(),
            )
            .unwrap();
        assert_eq!(status(&mut service)["holder"], "human");
        assert_eq!(status(&mut service)["human_take_epoch"], take);
        assert!(service.binding(&session).unwrap().grant.is_none());
        assert!(
            !lease
                .reply(take - 1, super::custody::Input::Return, |reply| {
                    assert_eq!(reply.unwrap_err().code, "stale_lease");
                    Ok(())
                })
                .unwrap()
        );
        assert!(status(&mut service).get("human_return").is_none());
        assert!(
            lease
                .reply(take, super::custody::Input::Return, |reply| {
                    assert_eq!(reply.unwrap().0["holder"], "ai");
                    Ok(())
                })
                .unwrap()
        );
        let returned = status(&mut service);
        assert_eq!(returned["holder"], "ai");
        assert_eq!(returned["control_epoch"], take + 1);
        assert_eq!(
            returned["human_return"],
            json!({"take_epoch": take, "control_epoch": take + 1})
        );
    }

    #[test]
    fn program_modal_transition_reply() {
        modal_reply(false, false);
        modal_reply(true, false);
        modal_reply(false, true);
    }

    fn modal_proposal(frame: &Value, id: &str, focus: &str) -> Value {
        let frame = &frame["frame_id"];
        let mut body = json!({"run":"run-1","proposal_id":id,"host":"h","session":"s","frame":frame,"target":frame,
            "decision":{"schema":"cu.action/v1","observation":"o",
                "action":action("click", json!({"x":12,"y":12})),
                "expectation":{"kind":"state_change","region":null},"confidence":0.5,"need_reasoning":null}});
        if !focus.is_empty() {
            body["focus_program"] = json!(focus);
        }
        body
    }

    fn modal_ledger(display: &TestDisplay) -> Arc<Ledger> {
        let ledger = Arc::new(Ledger::new(&display.work).unwrap());
        ledger
            .write(
                &History {
                    run: "run-1".into(),
                    session: "s".into(),
                    host: "h".into(),
                    entries: vec![],
                },
                true,
            )
            .unwrap();
        ledger
    }

    fn modal_job(ledger: &Arc<Ledger>, binding: Option<&Arc<Mutex<Binding>>>) -> Job {
        Job {
            ledger: ledger.clone(),
            binding: binding.cloned(),
            host: "h".into(),
            deadline: AuthorityDeadline::admit(Kind::Ordinary),
        }
    }

    fn ordinary(ledger: &Arc<Ledger>, b: &Arc<Mutex<Binding>>, frame: &Value, id: &str) -> Value {
        let body = modal_proposal(frame, id, "");
        let terminal = modal_job(ledger, Some(b))
            .run(*Proposal::decode(&body.to_string()).unwrap(), false)
            .unwrap()
            .0["terminal"]
            .take();
        release(
            &mut b.lock().unwrap().credits,
            frame["frame_id"].as_str().unwrap(),
        )
        .unwrap();
        terminal
    }

    fn focus_window(x: &X, id: u32) {
        x.set_input_focus(InputFocus::PARENT, id, 0u32)
            .unwrap()
            .check()
            .unwrap();
    }

    fn with_foreign_window<T>(display: &TestDisplay, x: &X, test: impl FnOnce(u32) -> T) -> T {
        // Keep this test-owned child in the host group for the escape census.
        let mut child = std::process::Command::new(XMESSAGE)
            .env_clear()
            .env("DISPLAY", format!(":{}", display.identity().0))
            .env("XAUTHORITY", display.work.join("auth"))
            .env("HOME", &display.work)
            .args([
                "-geometry",
                "100x100+350+350",
                "-timeout",
                "8",
                "Foreign client",
            ])
            .spawn()
            .unwrap();
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let until = Instant::now() + Duration::from_secs(2);
            loop {
                for id in x
                    .query_tree(x11::root(x))
                    .unwrap()
                    .reply()
                    .unwrap()
                    .children
                {
                    if x11::client_pid(x, id).ok().flatten() == Some(child.id())
                        && x.get_window_attributes(id)
                            .unwrap()
                            .reply()
                            .unwrap()
                            .map_state
                            == MapState::VIEWABLE
                    {
                        return test(id);
                    }
                }
                assert!(retry_poll(until), "foreign window did not map");
            }
        }));
        let _ = child.kill();
        child.wait().unwrap();
        match outcome {
            Ok(result) => result,
            Err(panic) => std::panic::resume_unwind(panic),
        }
    }

    fn cover_main(x: &X, cover: u32) {
        x.configure_window(cover, &ConfigureWindowAux::new().x(10).y(10))
            .unwrap()
            .check()
            .unwrap();
    }

    #[test]
    fn program_epochs_track_owned_changes() {
        let has_xmessage = require_xmessage("program_epochs_track_owned_changes");
        let display = TestDisplay::new();
        let actor = display.connect();
        let mut b = program_fixture(&display, &actor);
        let main = b.main();
        let root = x11::root(&actor);
        let synchronize = |b: &mut Binding| {
            b.x.get_input_focus().unwrap().reply().unwrap();
            b.drain().unwrap();
        };
        focus_window(&actor, root);
        actor
            .warp_pointer(0u32, main, 0, 0, 0, 0, 12, 12)
            .unwrap()
            .check()
            .unwrap();
        synchronize(&mut b);
        let control = b.control;
        focus_window(&actor, main); // The main receives FocusOut(Pointer) and FocusIn(Ancestor).
        synchronize(&mut b);
        let pointer_bumps = b.control - control;

        if has_xmessage {
            let control = b.control;
            with_foreign_window(&display, &actor, |foreign| {
                set_watch(&b.x, foreign, EventMask::PROPERTY_CHANGE).unwrap();
                set_parent(&actor, foreign, main).unwrap();
                synchronize(&mut b);
            });
            assert_eq!(b.control, control, "foreign transient change");
        }

        let control = b.control;
        set_parent(&actor, main, root).unwrap();
        synchronize(&mut b);
        assert_eq!(b.control, control + 1, "owned transient change");
        set_parent(&actor, main, root).unwrap();
        synchronize(&mut b);
        let property_bumps = b.control - (control + 1);
        assert_eq!((pointer_bumps, property_bumps), (0, 0));
        actor
            .delete_property(main, AtomEnum::WM_TRANSIENT_FOR.into())
            .unwrap()
            .check()
            .unwrap();

        let frame = b.capture("s", "h").unwrap().0;
        let before = b.geometry;
        actor
            .configure_window(main, &ConfigureWindowAux::new().width(128))
            .unwrap()
            .check()
            .unwrap();
        synchronize(&mut b);
        assert_eq!(b.geometry, before + 1, "real resize");
        let b = Arc::new(Mutex::new(b));
        let ledger = modal_ledger(&display);
        let terminal = ordinary(&ledger, &b, &frame, "resized");
        assert_eq!(terminal["status"], "refused", "{terminal}");
        assert_eq!(terminal["reason"], "stale_target", "{terminal}");
        assert_eq!(terminal["dispatch_count"], 0, "{terminal}");

        let capture = || b.lock().unwrap().capture("s", "h").unwrap().0;
        let mut contrasts = Vec::new();
        let mut check = |frame: &Value, id| {
            // A broken contrast can dispatch and spend the full settle deadline.
            x11::deadline(Instant::now() + Duration::from_secs(8));
            let control = {
                let mut b = b.lock().unwrap();
                synchronize(&mut b);
                b.control
            };
            let bumps = control - frame["control_epoch"].as_u64().unwrap();
            let terminal = ordinary(&ledger, &b, frame, id);
            contrasts.push(json!({
                "id": id,
                "bumps": bumps,
                "status": terminal["status"],
                "reason": terminal["reason"],
                "dispatch_count": terminal["dispatch_count"],
            }));
        };
        let grabber = display.connect();
        let grab = |id| {
            let reply = grabber
                .grab_keyboard(
                    false,
                    id,
                    x11rb::CURRENT_TIME,
                    GrabMode::ASYNC,
                    GrabMode::ASYNC,
                )
                .unwrap()
                .reply()
                .unwrap();
            assert_eq!(reply.status, GrabStatus::SUCCESS);
        };
        let ungrab = || {
            grabber
                .ungrab_keyboard(x11rb::CURRENT_TIME)
                .unwrap()
                .check()
                .unwrap();
        };
        let child = window(&actor, main, 40, WindowClass::INPUT_OUTPUT);
        if has_xmessage {
            with_foreign_window(&display, &actor, |foreign| {
                let frame = capture();
                grab(foreign);
                ungrab();
                check(&frame, "keyboard-grab");

                focus_window(&actor, child);
                let frame = capture();
                focus_window(&actor, foreign);
                focus_window(&actor, child);
                check(&frame, "child-to-foreign");
            });
        }
        focus_window(&actor, child);
        let frame = capture();
        focus_window(&actor, root);
        focus_window(&actor, child);
        check(&frame, "child-to-root");

        grab(main);
        let frame = capture();
        ungrab();
        check(&frame, "keyboard-ungrab");

        assert!(
            contrasts.iter().all(|case| {
                case["bumps"] == 1
                    && case["status"] == "refused"
                    && case["reason"] == "stale_target"
                    && case["dispatch_count"] == 0
            }),
            "{contrasts:?}"
        );
    }

    #[test]
    fn program_ordinary_capture_retains_refusal() {
        if !require_xmessage("program_ordinary_capture_retains_refusal") {
            return;
        }
        let display = TestDisplay::new();
        let actor = display.connect();
        let b = Arc::new(Mutex::new(program_fixture(&display, &actor)));
        let ledger = modal_ledger(&display);
        let terminal = with_foreign_window(&display, &actor, |cover| {
            let frame = b.lock().unwrap().capture("s", "h").unwrap().0;
            let mover = display.connect();
            BEFORE_SETTLE.set(Some(Box::new(move || cover_main(&mover, cover))));
            ordinary(&ledger, &b, &frame, "covered-in-settlement")
        });
        assert_eq!(terminal["status"], "unknown", "{terminal}");
        assert_eq!(terminal["dispatch_count"], 1, "{terminal}");
        assert_eq!(terminal["reason"], "drawable_obscured", "{terminal}");
    }

    fn modal_candidate(x: &X, main: u32, at: i16) -> Result<u32> {
        let id = x.generate_id().map_err(Fault::runtime)?;
        x.create_window(
            0,
            id,
            x11::root(x),
            at,
            at,
            120,
            120,
            0,
            WindowClass::INPUT_OUTPUT,
            0,
            &CreateWindowAux::new().background_pixel(0x446622),
        )?
        .check()?;
        set_parent(x, id, main)?;
        Ok(id)
    }

    fn wait_for_modal_click(x: &X, target: u32) {
        x11::deadline(Instant::now() + Duration::from_secs(8));
        while !matches!(x.wait_for_event().expect("modal fixture button release"),
            Event::ButtonRelease(e) if e.event == target && e.detail == 1)
        {}
    }

    fn modal_fixture_ready() -> impl FnOnce() + Send {
        let (ready, wait) = std::sync::mpsc::channel();
        BEFORE_SETTLE.with(|hook| {
            assert!(hook.borrow().is_none());
            hook.replace(Some(Box::new(move || {
                wait.recv_timeout(Duration::from_secs(8))
                    .expect("modal fixture state before settlement");
                x11::deadline(Instant::now() + Duration::from_secs(8));
            })));
        });
        move || ready.send(()).unwrap()
    }

    fn modal_step<T: Send>(
        x: &X,
        b: &Arc<Mutex<Binding>>,
        ledger: &Arc<Ledger>,
        id: &str,
        focus: &str,
        app: impl FnOnce() -> T + Send,
    ) -> (Value, Value, T) {
        let frame = b.lock().unwrap().capture("s", "h").unwrap().0;
        let target = frame["xid"].as_u64().unwrap() as u32;
        x.change_window_attributes(
            target,
            &ChangeWindowAttributesAux::new()
                .event_mask(EventMask::BUTTON_PRESS | EventMask::BUTTON_RELEASE),
        )
        .unwrap()
        .check()
        .unwrap();
        let body = modal_proposal(&frame, id, focus);
        let proposal = Proposal::decode(&body.to_string()).unwrap();
        let (reply, result) = std::thread::scope(|s| {
            let app = s.spawn(|| {
                wait_for_modal_click(x, target);
                app()
            });
            let reply = modal_job(ledger, Some(b)).run(*proposal, false);
            BEFORE_SETTLE.take();
            let reply = reply.unwrap().0;
            assert_eq!(reply["terminal"]["dispatch_count"], 1, "{reply}");
            (reply, app.join().unwrap())
        });
        release(
            &mut b.lock().unwrap().credits,
            frame["frame_id"].as_str().unwrap(),
        )
        .unwrap();
        (body, reply, result)
    }

    #[test]
    fn program_modal_explicit_open_and_dismiss() {
        let has_xmessage = require_xmessage("program_modal_explicit_open_and_dismiss");
        for pre_map in [false, true] {
            let display = TestDisplay::new();
            let actor = display.connect();
            let b = Arc::new(Mutex::new(program_fixture(&display, &actor)));
            let ledger = modal_ledger(&display);
            let (main, root) = (b.lock().unwrap().main(), x11::root(&actor));
            let create = || modal_candidate(&actor, main, 80);
            DROP_SETTLE_FRAME.set(true);
            let ready = modal_fixture_ready();
            let (open, opened, dialog) = modal_step(&actor, &b, &ledger, "open", "dialog", || {
                let helper = modal_candidate(&actor, root, 350).unwrap();
                actor.destroy_window(helper).unwrap().check().unwrap();
                if pre_map {
                    let id = create().unwrap();
                    ready();
                    let until = Instant::now() + Duration::from_secs(8);
                    while !actor
                        .get_window_attributes(id)
                        .unwrap()
                        .reply()
                        .unwrap()
                        .all_event_masks
                        .contains(EventMask::PROPERTY_CHANGE)
                    {
                        assert!(retry_poll(until), "dialog was not watched before map");
                    }
                    for width in [124, 120] {
                        actor
                            .configure_window(id, &ConfigureWindowAux::new().width(width))
                            .unwrap()
                            .check()
                            .unwrap();
                    }
                    actor.map_window(id).unwrap().check().unwrap();
                    id
                } else {
                    let id = x11::grabbed(&actor, || {
                        let id = create()?;
                        actor.map_window(id)?.check()?;
                        Ok(id)
                    })
                    .unwrap();
                    ready();
                    id
                }
            });
            let ready = modal_fixture_ready();
            let (close, closed, _) = modal_step(&actor, &b, &ledger, "close", "main", || {
                x11::grabbed(&actor, || {
                    actor.unmap_window(dialog)?.check()?;
                    assert_eq!(actor.get_input_focus()?.reply()?.focus, root);
                    if !pre_map {
                        actor.destroy_window(dialog)?.check()?;
                    }
                    Ok(())
                })
                .unwrap();
                ready();
            });
            assert!(opened["terminal"]["polls"].as_u64().unwrap() > 1);
            let endpoint = |xid, at| json!({"xid":xid,"rect":[at,at,120,120],"parent":root});
            for (reply, trigger, from, to, before, after, revision) in [
                (
                    &opened,
                    "map",
                    main,
                    dialog,
                    endpoint(main, 10),
                    endpoint(dialog, 80),
                    0,
                ),
                (
                    &closed,
                    "unmap",
                    root,
                    main,
                    endpoint(dialog, 80),
                    endpoint(main, 10),
                    1,
                ),
            ] {
                let t = &reply["terminal"];
                assert_eq!(t["status"], "settled", "{t}");
                assert_eq!(t["dispatch_count"], 1);
                assert_eq!(t["ack"]["frame_id"], t["before"]["frame_id"]);
                assert_eq!(t["ack"]["native"], "checked_xtest");
                assert_eq!(
                    t["ack"]["control_epoch"],
                    t["before"]["control_epoch"].as_u64().unwrap() + 1
                );
                assert_eq!(t["effect"]["after"]["xid"], to);
                assert_eq!(t["before"]["xid"], before["xid"]);
                assert_eq!(
                    t["effect"],
                    json!({"after":t["effect"]["after"],
                    "activation":{"operation":"FocusProgram","trigger":trigger,"root":root,"main":main,
                        "from_focus":from,"to_focus":to,"before":before,"after":after,
                        "revision_before":revision,"revision_after":revision+1,
                        "control_epoch":t["effect"]["after"]["control_epoch"]}})
                );
            }
            let guard = b.lock().unwrap();
            assert!(guard.credits.is_empty());
            if pre_map {
                assert_eq!(
                    guard
                        .x
                        .get_window_attributes(dialog)
                        .unwrap()
                        .reply()
                        .unwrap()
                        .your_event_mask,
                    EventMask::NO_EVENT
                );
            }
            assert_eq!(
                guard
                    .x
                    .get_window_attributes(root)
                    .unwrap()
                    .reply()
                    .unwrap()
                    .your_event_mask,
                EventMask::NO_EVENT
            );
            assert_eq!(
                guard
                    .x
                    .get_window_attributes(main)
                    .unwrap()
                    .reply()
                    .unwrap()
                    .your_event_mask,
                EventMask::STRUCTURE_NOTIFY | EventMask::FOCUS_CHANGE | EventMask::PROPERTY_CHANGE
            );
            drop(guard);
            let frame = b.lock().unwrap().capture("s", "h").unwrap().0;
            let sibling = window(&actor, root, 350, WindowClass::INPUT_OUTPUT);
            focus_window(&actor, sibling);
            focus_window(&actor, main);
            let stale = ordinary(&ledger, &b, &frame, "stale-after-dismiss");
            assert_eq!(stale["status"], "refused", "{stale}");
            assert_eq!(stale["reason"], "stale_target", "{stale}");
            assert_eq!(stale["dispatch_count"], 0, "{stale}");
            assert_eq!(
                b.lock().unwrap().control,
                frame["control_epoch"].as_u64().unwrap() + 1,
                "one real focus loss"
            );

            let frame = b.lock().unwrap().capture("s", "h").unwrap().0;
            let restack = display.connect();
            BEFORE_SETTLE.set(Some(Box::new(move || {
                restack
                    .configure_window(
                        main,
                        &ConfigureWindowAux::new().stack_mode(StackMode::ABOVE),
                    )
                    .unwrap()
                    .check()
                    .unwrap();
            })));
            let next = ordinary(&ledger, &b, &frame, "ordinary-after-dismiss");
            assert_eq!(next["status"], "settled", "{next}");
            assert_eq!(next["dispatch_count"], 1, "{next}");
            let after = &next["effect"]["after"];
            assert_eq!(after["xid"], main);
            assert_eq!(after["geometry_epoch"], frame["geometry_epoch"]);
            assert_eq!(
                after["control_epoch"],
                frame["control_epoch"].as_u64().unwrap() + 1
            );

            if has_xmessage {
                let frame = b.lock().unwrap().capture("s", "h").unwrap().0;
                let covered = with_foreign_window(&display, &actor, |cover| {
                    cover_main(&actor, cover);
                    ordinary(&ledger, &b, &frame, "covered-after-dismiss")
                });
                assert_eq!(covered["status"], "refused", "{covered}");
                assert_eq!(covered["reason"], "drawable_obscured", "{covered}");
                assert_eq!(covered["dispatch_count"], 0, "{covered}");
            }

            let frame = b.lock().unwrap().capture("s", "h").unwrap().0;
            let display_custody = b.lock().unwrap().program.as_ref().unwrap().display.clone();
            let take = display_custody.clone();
            BEFORE_DISPATCH_CUSTODY.set(Some(Box::new(move || {
                take.lock().unwrap().take("human").unwrap();
            })));
            let held = ordinary(&ledger, &b, &frame, "held-after-dismiss");
            display_custody.lock().unwrap().give("human");
            assert_eq!(held["status"], "refused", "{held}");
            assert_eq!(held["reason"], "custody_unavailable", "{held}");
            assert_eq!(held["dispatch_count"], 0, "{held}");
            for (body, reply) in [(open, opened), (close, closed)] {
                let p = Proposal::decode(&body.to_string()).unwrap();
                assert_eq!(modal_job(&ledger, None).run(*p, true).unwrap().0, reply);
            }
        }
    }

    #[test]
    fn program_modal_rejects_focus_and_parent_aba() {
        for case in [
            "child",
            "other",
            "repaint",
            "hint",
            "resize",
            "early_dismiss",
            "root_detour",
            "synthetic",
            "reuse",
            "existing",
            "revision",
            "raise",
            "main_lost",
            "dismiss_competitor",
            "dismiss_existing_competitor",
            "open_competitor",
            "preexisting_competitor",
        ] {
            let display = TestDisplay::new();
            let actor = display.connect();
            let b = Arc::new(Mutex::new(program_fixture(&display, &actor)));
            let ledger = modal_ledger(&display);
            let (main, custody) = {
                let b = b.lock().unwrap();
                (b.main(), b.program.as_ref().unwrap().display.clone())
            };
            let root = x11::root(&actor);
            let existing =
                (case == "existing").then(|| window(&actor, root, 350, WindowClass::INPUT_OUTPUT));
            let dismiss = [
                "hint",
                "early_dismiss",
                "root_detour",
                "synthetic",
                "reuse",
                "dismiss_competitor",
                "dismiss_existing_competitor",
            ]
            .contains(&case);
            let preexisting = match case {
                "preexisting_competitor" => Some(modal_candidate(&actor, main, 350).unwrap()),
                "dismiss_existing_competitor" => {
                    Some(window(&actor, root, 350, WindowClass::INPUT_OUTPUT))
                }
                _ => None,
            };
            let focus = |id| {
                actor
                    .set_input_focus(InputFocus::PARENT, id, 0u32)?
                    .check()
                    .map_err(Fault::from)
            };
            let source = if dismiss {
                let d = window(&actor, root, 80, WindowClass::INPUT_OUTPUT);
                set_parent(&actor, d, main).unwrap();
                focus(d).unwrap();
                d
            } else {
                main
            };
            if case == "raise" {
                FAIL_PROGRAM_RAISE.set(true);
            }
            let (_, reply, ()) = modal_step(
                &actor,
                &b,
                &ledger,
                "reject",
                if dismiss { "main" } else { "dialog" },
                || {
                    if case == "revision" {
                        let mut d = custody.lock().unwrap();
                        d.take("human").unwrap();
                        d.give("human");
                    }
                    x11::grabbed(&actor, || {
                        match case {
                            "child" => {
                                let child = window(&actor, main, 50, WindowClass::INPUT_OUTPUT);
                                focus(child)?;
                                focus(main)?;
                            }
                            "other" | "early_dismiss" => {
                                focus(window(&actor, root, 330, WindowClass::INPUT_OUTPUT))?
                            }
                            "repaint" => {
                                actor
                                    .change_window_attributes(
                                        main,
                                        &ChangeWindowAttributesAux::new()
                                            .background_pixel(0x332255),
                                    )?
                                    .check()?;
                                actor.clear_area(false, main, 0, 0, 0, 0)?.check()?;
                                return Ok(());
                            }
                            "hint" => {
                                set_parent(&actor, source, root)?;
                                set_parent(&actor, source, main)?;
                            }
                            "resize" => {
                                for width in [130, 120] {
                                    actor
                                        .configure_window(
                                            main,
                                            &ConfigureWindowAux::new().width(width),
                                        )?
                                        .check()?;
                                }
                            }
                            "synthetic" => {
                                actor
                                    .send_event(
                                        false,
                                        root,
                                        EventMask::SUBSTRUCTURE_NOTIFY,
                                        UnmapNotifyEvent {
                                            response_type: UNMAP_NOTIFY_EVENT,
                                            sequence: 0,
                                            event: root,
                                            window: source,
                                            from_configure: false,
                                        },
                                    )?
                                    .check()?;
                                return Ok(());
                            }
                            "main_lost" => {
                                actor.destroy_window(main)?.check()?;
                                return Ok(());
                            }
                            "dismiss_existing_competitor" => {
                                let id = preexisting.unwrap();
                                set_parent(&actor, id, main)?;
                                actor.unmap_window(id)?.check()?;
                                actor.destroy_window(id)?.check()?;
                            }
                            "dismiss_competitor" | "open_competitor" | "preexisting_competitor" => {
                                let id = preexisting
                                    .map_or_else(|| modal_candidate(&actor, main, 350), Ok)?;
                                actor.map_window(id)?.check()?;
                                actor.unmap_window(id)?.check()?;
                                actor.destroy_window(id)?.check()?;
                            }
                            _ => (),
                        }
                        if dismiss {
                            actor.unmap_window(source)?.check()?;
                            if case == "root_detour" {
                                focus(main)?;
                                focus(root)?;
                            } else if case == "early_dismiss" {
                                focus(root)?;
                            } else if case == "reuse" {
                                actor.destroy_window(source)?.check()?;
                                actor
                                    .create_window(
                                        0,
                                        source,
                                        root,
                                        80,
                                        80,
                                        120,
                                        120,
                                        0,
                                        WindowClass::INPUT_OUTPUT,
                                        0,
                                        &CreateWindowAux::new(),
                                    )?
                                    .check()?;
                                set_parent(&actor, source, main)?;
                            }
                        } else {
                            let dialog = existing.unwrap_or_else(|| {
                                window(&actor, root, 80, WindowClass::INPUT_OUTPUT)
                            });
                            set_parent(&actor, dialog, main)?;
                            if case == "other" {
                                focus(dialog)?;
                            }
                        }
                        Ok(())
                    })
                    .unwrap();
                },
            );
            let t = &reply["terminal"];
            assert_eq!(t["status"], "unknown", "{case}: {t}");
            assert_eq!(t["reason"], "unjoined_effect", "{case}: {t}");
            assert_eq!(t["dispatch_count"], 1);
            assert_eq!(t["ack"]["native"], "checked_xtest");
            assert!(t["effect"].get("activation").is_none());
            let b = b.lock().unwrap();
            assert!(b.uncertain && b.grant.is_none());
            if case == "reuse" {
                assert_eq!(
                    b.x.get_window_attributes(source)
                        .unwrap()
                        .reply()
                        .unwrap()
                        .your_event_mask,
                    EventMask::NO_EVENT
                );
            }
            assert_eq!(
                b.x.get_window_attributes(root)
                    .unwrap()
                    .reply()
                    .unwrap()
                    .your_event_mask,
                EventMask::NO_EVENT
            );
        }
    }

    #[test]
    fn program_dialog_owner_executable_is_pinned_before_map() {
        let display = TestDisplay::new();
        let actor = display.connect();
        let mut b = program_fixture(&display, &actor);
        let main = b.main();
        let p = b.program.as_ref().unwrap();
        let mut owners = p.owners(&b.x, &b.w).unwrap();
        let mut a = Activation::new(&b.x, p, &b.w, FocusProgram::Dialog, &owners).unwrap();
        a.arm(&b.x).unwrap();
        let dialog = modal_candidate(&actor, main, 80).unwrap();
        b.activation = Some(a);
        b.x.get_input_focus().unwrap().reply().unwrap();
        b.drain().unwrap();
        let a = b.activation.as_mut().unwrap();
        assert!(a.ready(&b.x, &owners, &mut b.dead).unwrap().is_none());
        assert_eq!(a.dialog(), Some(dialog));
        actor.map_window(dialog).unwrap().check().unwrap();
        b.x.get_input_focus().unwrap().reply().unwrap();
        b.drain().unwrap();
        let identity = owners.get_mut(&b.w.pid).unwrap();
        identity.1 = identity.1.with_extension("replaced");
        assert_eq!(
            b.activation
                .as_mut()
                .unwrap()
                .ready(&b.x, &owners, &mut b.dead)
                .unwrap_err()
                .code,
            "stale_process"
        );
        b.finish_activation(None).unwrap();
    }

    #[test]
    fn program_focus_after_replay() {
        let display = TestDisplay::new();
        let ledger = modal_ledger(&display);
        let frame = json!({"frame_id":"f"});
        let absent = modal_proposal(&frame, "historic", "");
        let mut historic = *Proposal::decode(&absent.to_string()).unwrap();
        let original = historic.normalize_visual().unwrap();
        let old_body = concat!(
            r#"{"run":"run-1","proposal_id":"historic","host":"h","session":"s","frame":"f","target":"f","#,
            r#""decision":{"schema":"cu.action/v1","observation":"o","action":{"kind":"click","x":12,"y":12,"#,
            r#""keysym":null,"text":null,"ms":null,"element_id":null,"mark_id":null},"#,
            r#""expectation":{"kind":"state_change","region":null},"confidence":0.5,"need_reasoning":null}}"#,
        );
        assert_eq!(original, frame::digest(old_body.as_bytes()));
        assert!(
            serde_json::to_value(&historic)
                .unwrap()
                .get("focus_program")
                .is_none()
        );
        let mut dialog =
            *Proposal::decode(&modal_proposal(&frame, "focus", "dialog").to_string()).unwrap();
        assert!(dialog.clone().normalize().is_err());
        let digest = dialog.normalize_visual().unwrap();
        assert_ne!(original, digest);
        for invalid in [Value::Null, json!("none"), json!(1)] {
            let mut body = modal_proposal(&frame, "focus", "dialog");
            body["focus_program"] = invalid;
            assert!(Proposal::decode(&body.to_string()).is_err());
        }
        let mut history = ledger.read("run-1").unwrap();
        history.admit(&historic, &original).unwrap();
        history.entries.last_mut().unwrap().terminal = Some(json!({"status":"settled"}));
        history.admit(&dialog, &digest).unwrap();
        let mut corrupt = serde_json::to_value(&history).unwrap();
        corrupt["entries"][1]["proposal"]["focus_program"] = Value::Null;
        assert!(serde_json::from_value::<History>(corrupt).is_err());
        let duplicate = modal_proposal(&frame, "focus", "dialog")
            .to_string()
            .replace(
                r#""focus_program":"dialog""#,
                r#""focus_program":"dialog","focus_program":"main""#,
            );
        assert!(Proposal::decode(&duplicate).is_err());
        ledger.write(&history, false).unwrap();
        assert_eq!(
            modal_job(&ledger, None).run(historic, true).unwrap().0["body_sha256"],
            original
        );
        assert_eq!(
            modal_job(&ledger, None).run(dialog, true).unwrap().0["terminal"],
            json!({"status":"unknown","reason":"intent_without_terminal","dispatch_count":null})
        );
        let changed =
            *Proposal::decode(&modal_proposal(&frame, "focus", "main").to_string()).unwrap();
        assert_eq!(
            modal_job(&ledger, None)
                .run(changed, true)
                .unwrap_err()
                .code,
            "proposal_body_changed"
        );
    }

    #[test]
    fn program_focus_delivery_uncertain() {
        let display = TestDisplay::new();
        let actor = display.connect();
        let mut b = program_fixture(&display, &actor);
        let frame = b.capture("s", "h").unwrap().0;
        let epoch = b.control;
        let binding = Arc::new(Mutex::new(b));
        let ledger = modal_ledger(&display);
        let body = modal_proposal(&frame, "uncertain", "dialog");
        let proposal = *Proposal::decode(&body.to_string()).unwrap();
        FAIL_XTEST_ACK.set(true);
        let reply = modal_job(&ledger, Some(&binding))
            .run(proposal.clone(), false)
            .unwrap()
            .0;
        let t = &reply["terminal"];
        assert_eq!(t["status"], "unknown");
        assert_eq!(t["reason"], "delivery_uncertain");
        assert_eq!(t["dispatch_count"], 1);
        assert!(t.get("ack").is_none());
        {
            let b = binding.lock().unwrap();
            assert!(b.uncertain && b.grant.is_none());
            assert_eq!(b.control, epoch);
            assert_eq!(
                b.x.get_window_attributes(x11::root(&actor))
                    .unwrap()
                    .reply()
                    .unwrap()
                    .your_event_mask,
                EventMask::NO_EVENT
            );
        }
        assert_eq!(
            modal_job(&ledger, None).run(proposal, true).unwrap().0,
            reply
        );
    }

    #[test]
    fn program_focus_pre_dispatch_input_state() {
        pre_dispatch_record_refusal(&TestDisplay::new(), "input_state_changed");
    }

    #[test]
    fn program_focus_pre_dispatch_record_unavailable() {
        pre_dispatch_record_refusal(&TestDisplay::without_record(), "record_unavailable");
    }

    fn pre_dispatch_record_refusal(display: &TestDisplay, reason: &str) {
        let actor = display.connect();
        let mut b = program_fixture(display, &actor);
        let (root, main) = (x11::root(&actor), b.main());
        let dialog = modal_candidate(&actor, main, 80).unwrap();
        actor.map_window(dialog).unwrap().check().unwrap();
        actor
            .set_input_focus(InputFocus::PARENT, dialog, 0u32)
            .unwrap()
            .check()
            .unwrap();
        let frame = b.capture("s", "h").unwrap().0;
        assert_eq!(frame["xid"], dialog);
        let epochs = (b.geometry, b.control);
        let permanent_dialog_mask = event_mask(&b.x, dialog).unwrap();
        let masks = [
            (root, EventMask::EXPOSURE),
            (
                dialog,
                EventMask::STRUCTURE_NOTIFY | EventMask::FOCUS_CHANGE | EventMask::EXPOSURE,
            ),
        ];
        for &(id, mask) in &masks {
            set_watch(&b.x, id, mask).unwrap();
        }
        set_watch(
            &actor,
            dialog,
            EventMask::BUTTON_PRESS | EventMask::BUTTON_RELEASE,
        )
        .unwrap();
        let held = (reason == "input_state_changed").then(|| x11::tests::key_for(&actor, b'a'));
        if let Some(key) = held {
            x11::inject(&actor, KEY_PRESS_EVENT, key, (0, 0)).unwrap();
        }
        let binding = Arc::new(Mutex::new(b));
        let ledger = modal_ledger(display);
        let body = modal_proposal(&frame, "preflight-refused", "main");
        let proposal = *Proposal::decode(&body.to_string()).unwrap();
        let reply = modal_job(&ledger, Some(&binding))
            .run(proposal.clone(), false)
            .unwrap()
            .0;
        if let Some(key) = held {
            x11::inject(&actor, KEY_RELEASE_EVENT, key, (0, 0)).unwrap();
        }
        let t = &reply["terminal"];
        assert_eq!(t["status"], "refused", "{t}");
        assert_eq!(t["reason"], reason, "{t}");
        assert_eq!(t["dispatch_count"], 0);
        assert!(t.get("ack").is_none());
        assert!(t["effect"].get("activation").is_none());
        assert_eq!(
            actor.get_input_focus().unwrap().reply().unwrap().focus,
            dialog
        );
        assert!(
            std::iter::from_fn(|| actor.poll_for_event().unwrap())
                .all(|e| !matches!(e, Event::ButtonPress(_) | Event::ButtonRelease(_)))
        );
        {
            let mut b = binding.lock().unwrap();
            assert!(!b.uncertain && b.activation.is_none());
            assert_eq!((b.geometry, b.control), epochs);
            for &(id, mask) in &masks {
                assert_eq!(event_mask(&b.x, id).unwrap(), mask);
            }
            set_watch(&b.x, dialog, permanent_dialog_mask).unwrap();
            release(&mut b.credits, frame["frame_id"].as_str().unwrap()).unwrap();
        }
        assert_eq!(
            modal_job(&ledger, None).run(proposal, true).unwrap().0,
            reply
        );
        if held.is_some() {
            let (_, retry, ()) =
                modal_step(&actor, &binding, &ledger, "after-key-up", "main", || {
                    actor.unmap_window(dialog).unwrap().check().unwrap();
                });
            let t = &retry["terminal"];
            assert_eq!(t["status"], "settled", "{t}");
            assert_eq!(t["ack"]["native"], "checked_xtest");
            assert_eq!(t["effect"]["activation"]["trigger"], "unmap");
            assert_eq!(t["effect"]["after"]["xid"], main);
        }
    }

    #[test]
    fn program_focus_sibling_recording_custody() {
        use std::{
            rc::Rc,
            sync::{TryLockError, mpsc::sync_channel},
        };

        fn sibling_chord(b: &mut Binding, symbol: u8, stamp: (u64, u64)) {
            let frame = b.capture("s", "h").unwrap().0;
            let frame = frame["frame_id"].as_str().unwrap();
            let issued = b.control;
            let (ack, _) = b
                .act(frame, &Gesture::Chord(vec![u32::from(symbol)]))
                .unwrap();
            assert_eq!(ack["native"], "checked_xtest");
            assert_eq!(ack["frame_id"], frame);
            assert_eq!(ack["control_epoch"], issued + 1);
            assert_eq!(ack["strokes"], 1);
            release(&mut b.credits, frame).unwrap();
            let p = b.program.as_ref().unwrap();
            let d = p.display.lock().unwrap();
            assert_eq!((d.revision, d.focus), stamp);
        }

        let display = TestDisplay::new();
        let actor = Arc::new(display.connect());
        let mut primary = program_fixture(&display, &actor);
        let (root, main) = (x11::root(&actor), primary.main());
        let p = primary.program.as_ref().unwrap();
        let (custody, stamp) = (p.display.clone(), p.focus);
        let mut sibling = Binding::new(
            display.connect(),
            p.main.clone(),
            Some(Owned::new(&display.work, 200).unwrap()),
        );
        watch(&sibling.x, main).unwrap();
        sibling.program = Some(Program {
            display: custody.clone(),
            group: p.group,
            process_root: None,
            main: p.main.clone(),
            focus: stamp,
            path: vec![],
        });
        let sibling = Arc::new(Mutex::new(sibling));
        let probe = display.connect();
        let (first_key, last_key) = (
            x11::tests::key_for(&actor, b'a'),
            x11::tests::key_for(&actor, b'b'),
        );
        set_watch(
            &actor,
            main,
            EventMask::KEY_PRESS
                | EventMask::KEY_RELEASE
                | EventMask::BUTTON_PRESS
                | EventMask::BUTTON_RELEASE,
        )
        .unwrap();
        let frame = primary.capture("s", "h").unwrap().0;
        let binding = Arc::new(Mutex::new(primary));
        let ledger = modal_ledger(&display);
        let body = modal_proposal(&frame, "sibling-input", "dialog");
        let proposal = *Proposal::decode(&body.to_string()).unwrap();
        let timeout = Duration::from_secs(3);
        let proof_cut = Rc::new(Cell::new(None));
        let dialog = Rc::new(Cell::new(None));
        let reply = std::thread::scope(|s| {
            let (start_trailing, wait_to_start) = sync_channel(1);
            let (trailing_done, wait_for_trailing) = sync_channel(1);
            let trailing = sibling.clone();
            s.spawn(move || {
                if wait_to_start.recv_timeout(timeout).is_ok() {
                    x11::deadline(Instant::now() + timeout);
                    sibling_chord(&mut trailing.lock().unwrap(), b'b', stamp);
                    trailing_done.send(()).unwrap();
                }
            });
            BEFORE_DISPATCH_CUSTODY.set(Some(Box::new(move || {
                sibling_chord(&mut sibling.lock().unwrap(), b'a', stamp);
            })));
            let cut = proof_cut.clone();
            BEFORE_DELIVERY_PROOF.set(Some(Box::new(move || {
                let locked = matches!(custody.try_lock(), Err(TryLockError::WouldBlock));
                assert_eq!(
                    probe.get_input_focus().unwrap().reply().unwrap().focus,
                    main
                );
                cut.set(Some((locked, crate::action::mono_ns())));
                start_trailing.send(()).unwrap();
            })));
            let actor = actor.clone();
            let opened = dialog.clone();
            BEFORE_SETTLE.set(Some(Box::new(move || {
                wait_for_trailing.recv_timeout(timeout).unwrap();
                assert_eq!(
                    actor.get_input_focus().unwrap().reply().unwrap().focus,
                    main
                );
                let received: Vec<_> = std::iter::from_fn(|| actor.poll_for_event().unwrap())
                    .filter_map(|event| match event {
                        Event::KeyPress(e) | Event::KeyRelease(e) => {
                            Some((e.response_type, e.detail))
                        }
                        Event::ButtonPress(e) | Event::ButtonRelease(e) => {
                            Some((e.response_type, e.detail))
                        }
                        _ => None,
                    })
                    .collect();
                assert_eq!(
                    received,
                    [
                        (KEY_PRESS_EVENT, first_key),
                        (KEY_RELEASE_EVENT, first_key),
                        (BUTTON_PRESS_EVENT, 1),
                        (BUTTON_RELEASE_EVENT, 1),
                        (KEY_PRESS_EVENT, last_key),
                        (KEY_RELEASE_EVENT, last_key),
                    ]
                );
                opened.set(Some(
                    x11::grabbed(&actor, || {
                        let id = modal_candidate(&actor, main, 80)?;
                        actor.map_window(id)?.check()?;
                        Ok(id)
                    })
                    .unwrap(),
                ));
            })));
            modal_job(&ledger, Some(&binding))
                .run(proposal.clone(), false)
                .unwrap()
                .0
        });
        let t = &reply["terminal"];
        assert_eq!(t["status"], "settled", "{t}");
        let (locked, proof_mono_ns) = proof_cut.get().unwrap();
        assert!(locked, "delivery proof must hold display custody");
        assert!(t["dispatch_end_mono_ns"].as_u64().unwrap() <= proof_mono_ns);
        assert_eq!(t["dispatch_count"], 1);
        assert_eq!(t["ack"]["native"], "checked_xtest");
        let dialog = dialog.get().unwrap();
        let after: Frame = serde_json::from_value(t["effect"]["after"].clone()).unwrap();
        assert_eq!(after.xid, dialog);
        assert_eq!(
            t["effect"]["activation"],
            json!({
                "operation":"FocusProgram","trigger":"map","root":root,"main":main,
                "before":{"xid":main,"rect":[10,10,120,120],"parent":root},
                "after":{"xid":dialog,"rect":[80,80,120,120],"parent":root},
                "from_focus":main,"to_focus":dialog,"revision_before":stamp.0,
                "revision_after":stamp.0+1,"control_epoch":after.control_epoch
            })
        );
        drop(binding);
        assert_eq!(
            modal_job(&ledger, None).run(proposal, true).unwrap().0,
            reply
        );
    }

    #[test]
    fn program_focus_passive_button_grab() {
        let display = TestDisplay::new();
        let actor = display.connect();
        let grabber = display.connect();
        let b = Arc::new(Mutex::new(program_fixture(&display, &actor)));
        let main = b.lock().unwrap().main();
        grabber
            .grab_button(
                false,
                main,
                EventMask::BUTTON_PRESS | EventMask::BUTTON_RELEASE,
                GrabMode::ASYNC,
                GrabMode::ASYNC,
                x11rb::NONE,
                x11rb::NONE,
                ButtonIndex::M1,
                ModMask::ANY,
            )
            .unwrap()
            .check()
            .unwrap();
        let ledger = modal_ledger(&display);
        let frame = b.lock().unwrap().capture("s", "h").unwrap().0;
        set_watch(
            &actor,
            main,
            EventMask::BUTTON_PRESS | EventMask::BUTTON_RELEASE,
        )
        .unwrap();
        let body = modal_proposal(&frame, "grab", "dialog");
        let proposal = *Proposal::decode(&body.to_string()).unwrap();
        let reply = std::thread::scope(|s| {
            let app = s.spawn(|| {
                x11::deadline(Instant::now() + Duration::from_secs(5));
                while !matches!(grabber.wait_for_event().unwrap(), Event::ButtonRelease(_)) {}
                x11::grabbed(&actor, || {
                    assert_eq!(actor.get_input_focus()?.reply()?.focus, main);
                    let dialog = modal_candidate(&actor, main, 80)?;
                    actor.map_window(dialog)?.check()?;
                    Ok(())
                })
                .unwrap();
            });
            let reply = modal_job(&ledger, Some(&b))
                .run(proposal.clone(), false)
                .unwrap()
                .0;
            app.join().unwrap();
            reply
        });
        let t = &reply["terminal"];
        assert_eq!(t["status"], "unknown", "{t}");
        assert_eq!(t["reason"], "delivery_uncertain", "{t}");
        assert_eq!(t["dispatch_count"], 1);
        assert_eq!(t["ack"]["native"], "checked_xtest");
        assert!(t["effect"].get("activation").is_none());
        assert_eq!(
            actor.get_input_focus().unwrap().reply().unwrap().focus,
            main
        );
        let b = b.lock().unwrap();
        assert!(b.uncertain && b.grant.is_none());
        assert_eq!(
            modal_job(&ledger, None).run(proposal, true).unwrap().0,
            reply
        );
    }

    #[test]
    fn program_focus_terminal_persistence() {
        let display = TestDisplay::new();
        let actor = display.connect();
        let mut b = program_fixture(&display, &actor);
        let main = b.main();
        let frame = b.capture("s", "h").unwrap().0;
        actor
            .change_window_attributes(
                main,
                &ChangeWindowAttributesAux::new()
                    .event_mask(EventMask::BUTTON_PRESS | EventMask::BUTTON_RELEASE),
            )
            .unwrap()
            .check()
            .unwrap();
        let binding = Arc::new(Mutex::new(b));
        let ledger = modal_ledger(&display);
        let proposal =
            *Proposal::decode(&modal_proposal(&frame, "lost", "dialog").to_string()).unwrap();
        let path = display
            .work
            .join(format!("act-{}.json", frame::digest(b"run-1")));
        let intent = display.work.join("admitted");
        // Settlement may poll between a map and a later WM_TRANSIENT_FOR, then rightly refuse
        // the bare window as a competitor. Hint before map and settle once the dialog is open.
        let end = Instant::now() + Duration::from_secs(5);
        let (opened, wait_for_dialog) = std::sync::mpsc::channel();
        BEFORE_SETTLE.set(Some(Box::new(move || {
            wait_for_dialog
                .recv_timeout(end.saturating_duration_since(Instant::now()))
                .expect("dialog opened before the actor deadline");
        })));
        let (reply, dialog) = std::thread::scope(|s| {
            let app = s.spawn(|| {
                x11::deadline(end);
                while !matches!(actor.wait_for_event().unwrap(),
                    Event::ButtonRelease(e) if e.detail == 1 && e.event == main)
                {}
                std::fs::rename(&path, &intent).unwrap();
                std::fs::create_dir(&path).unwrap();
                let dialog = modal_candidate(&actor, main, 80).unwrap();
                actor.map_window(dialog).unwrap().check().unwrap();
                let _ = opened.send(());
                dialog
            });
            let reply = modal_job(&ledger, Some(&binding)).run(proposal.clone(), false);
            BEFORE_SETTLE.take();
            (reply, app.join().unwrap())
        });
        let error = reply.unwrap_err();
        assert_eq!(error.code, "runtime", "{error:?}");
        {
            let b = binding.lock().unwrap();
            assert!(b.uncertain && b.grant.is_none());
            assert_eq!((b.w.xid, b.program.as_ref().unwrap().focus.0), (dialog, 1));
        }
        std::fs::remove_dir(&path).unwrap();
        std::fs::rename(&intent, &path).unwrap();
        let digest = proposal.clone().normalize_visual().unwrap();
        let h = ledger.read(&proposal.run).unwrap();
        assert!(matches!(&h.entries[..], [e]
            if e.proposal.proposal_id == proposal.proposal_id
                && e.digest == digest
                && e.terminal.is_none()));
        assert_eq!(
            modal_job(&ledger, None)
                .run(proposal.clone(), true)
                .unwrap(),
            (
                json!({"run":proposal.run,"proposal_id":proposal.proposal_id,"body_sha256":digest,
                    "original_host":proposal.host,"reply_host":"h",
                    "terminal":{"status":"unknown","reason":"intent_without_terminal","dispatch_count":null}}),
                vec![]
            )
        );
    }

    #[test]
    fn program_modal_watch_rollback() {
        let display = TestDisplay::new();
        let actor = display.connect();
        let mut b = program_fixture(&display, &actor);
        let root = x11::root(&actor);
        let dialog = window(&actor, root, 80, WindowClass::INPUT_OUTPUT);
        set_parent(&actor, dialog, b.main()).unwrap();
        actor
            .set_input_focus(InputFocus::PARENT, dialog, 0u32)
            .unwrap()
            .check()
            .unwrap();
        b.capture("s", "h").unwrap();
        set_watch(&b.x, root, EventMask::EXPOSURE).unwrap();
        let p = b.program.as_ref().unwrap();
        let owners = p.owners(&b.x, &b.w).unwrap();
        let a = x11::grabbed(&b.x, || {
            Activation::new(&b.x, p, &b.w, FocusProgram::Main, &owners)
        })
        .unwrap();
        actor.destroy_window(dialog).unwrap().check().unwrap();
        let a = b.activation.insert(a);
        assert_eq!(
            x11::grabbed(&b.x, || a.arm(&b.x)).unwrap_err().code,
            "stale_target"
        );
        assert!(b.finish_activation(None).unwrap().is_none());
        assert_eq!(
            b.x.get_window_attributes(root)
                .unwrap()
                .reply()
                .unwrap()
                .your_event_mask,
            EventMask::EXPOSURE
        );
        assert!(b.dead.transient.is_none());
    }

    #[test]
    fn program_watch_finish_panic_restores_masks() {
        let display = TestDisplay::new();
        let actor = display.connect();
        let mut b = program_fixture(&display, &actor);
        let root = x11::root(&actor);
        let dialog = modal_candidate(&actor, b.main(), 80).unwrap();
        actor.map_window(dialog).unwrap().check().unwrap();
        actor
            .set_input_focus(InputFocus::PARENT, dialog, 0u32)
            .unwrap()
            .check()
            .unwrap();
        set_watch(&b.x, root, EventMask::EXPOSURE).unwrap();
        set_watch(&b.x, dialog, EventMask::EXPOSURE).unwrap();
        let f: Frame = serde_json::from_value(b.capture("s", "h").unwrap().0).unwrap();
        let mask = |x: &X, id| {
            x.get_window_attributes(id)
                .unwrap()
                .reply()
                .unwrap()
                .your_event_mask
        };
        let dialog_mask = mask(&b.x, dialog);
        let p = b.program.as_ref().unwrap();
        let owners = p.owners(&b.x, &b.w).unwrap();
        let mut a = Activation::new(&b.x, p, &b.w, FocusProgram::Main, &owners).unwrap();
        a.arm(&b.x).unwrap();
        assert!(mask(&b.x, root).contains(EventMask::SUBSTRUCTURE_NOTIFY));
        b.activation = Some(a);
        BEFORE_ACTIVATION_RESTORE.set(Some(Box::new(|| panic!("proof interposition"))));
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                b.finish_activation(Some(&f))
            }))
            .is_err()
        );
        assert!(b.activation.is_none() && !b.retired && b.grant.is_none());
        assert_eq!(mask(&b.x, root), EventMask::EXPOSURE);
        assert_eq!(mask(&b.x, dialog), dialog_mask);
    }

    #[test]
    fn program_watch_unprovable_handoff_retires() {
        let display = TestDisplay::new();
        let actor = display.connect();
        let mut b = program_fixture(&display, &actor);
        b.capture("s", "h").unwrap();
        let dialog = modal_candidate(&actor, b.main(), 80).unwrap();
        actor.map_window(dialog).unwrap().check().unwrap();
        actor
            .set_input_focus(InputFocus::PARENT, dialog, 0u32)
            .unwrap()
            .check()
            .unwrap();
        LOSE_WATCH_CONNECTION.set(true);
        assert!(b.refresh().is_err());
        assert!(b.retired && b.grant.is_none());
        assert_eq!(b.refresh().unwrap_err().code, "retired_session");
    }

    #[test]
    fn program_capture_revoke_and_progress() {
        let display = TestDisplay::new();
        let actor = display.connect();
        let mut b = program_fixture(&display, &actor);
        let display_custody = b.program.as_ref().unwrap().display.clone();
        let stale = b.capture("s", "h").unwrap().0;
        let custody = display_custody.clone();
        BEFORE_PROGRAM_PUBLICATION.set(Some(Box::new(move || {
            let mut d = custody.try_lock().expect("display was held during hashing");
            d.take("human").unwrap();
            d.give("human");
        })));
        assert_eq!(b.capture("s", "h").unwrap_err().code, "late_frame");
        assert!(b.grant.is_none());
        let id = stale["frame_id"].as_str().unwrap();
        assert_eq!(b.program_window(id).unwrap_err().code, "stale_frame");
        release(&mut b.credits, id).unwrap();

        let mut sibling = program_fixture(&display, &actor);
        let (root, main) = (x11::root(&actor), b.main());
        actor
            .configure_window(sibling.main(), &ConfigureWindowAux::new().x(400))
            .unwrap()
            .check()
            .unwrap();
        actor
            .set_input_focus(InputFocus::PARENT, main, 0u32)
            .unwrap()
            .check()
            .unwrap();
        sibling.program.as_mut().unwrap().display = display_custody;
        let binding = Arc::new(Mutex::new(b));
        let ledger = modal_ledger(&display);
        let (_, reply, ()) = modal_step(&actor, &binding, &ledger, "open", "dialog", || {
            sibling.refresh().unwrap();
            set_parent(
                &actor,
                window(&actor, root, 80, WindowClass::INPUT_OUTPUT),
                main,
            )
            .unwrap();
        });
        assert_eq!(reply["terminal"]["status"], "settled", "{reply}");
        assert!(binding.lock().unwrap().credits.is_empty());
    }

    #[test]
    fn program_window_not_program() {
        let display = TestDisplay::new();
        let actor = display.connect();
        let id = window(&actor, x11::root(&actor), 10, WindowClass::INPUT_OUTPUT);
        let (class, string) = (AtomEnum::WM_CLASS, AtomEnum::STRING);
        let set = actor.change_property8(PropMode::REPLACE, id, class, string, b"t\0T\0");
        set.unwrap().check().unwrap();
        let (x, pid) = (display.connect(), std::process::id());
        let w = x11::witness(&x, id, pid, x11::start(pid).unwrap()).unwrap();
        let mut b = Binding::new(x, w, None);
        assert_eq!(b.program_window("f").unwrap_err().code, "not_program");
    }

    #[test]
    fn program_focus_program_races() {
        let display = TestDisplay::new();
        let actor = display.connect();
        let mut b = program_fixture(&display, &actor);
        let main = b.main();
        let child = window(&actor, main, 30, WindowClass::INPUT_OUTPUT);
        let unrelated = display.connect();
        let root = x11::root(&actor);
        window(&unrelated, root, 360, WindowClass::INPUT_OUTPUT);
        b.capture("s", "h").unwrap();
        AFTER_PROGRAM_FOCUS.set(Some(Box::new(move || {
            drop(unrelated);
        })));
        assert_eq!(b.focus_program(b.control).unwrap().0["focus"], main);
        let focus = b.x.get_input_focus().unwrap().reply().unwrap();
        assert_eq!((focus.focus, focus.revert_to), (main, InputFocus::PARENT));
        for drift in [
            vec![(InputFocus::PARENT, child)],
            vec![(InputFocus::NONE, main)],
            vec![(InputFocus::PARENT, child), (InputFocus::PARENT, main)],
        ] {
            let setter = display.connect();
            AFTER_PROGRAM_FOCUS.set(Some(Box::new(move || {
                for (revert, id) in drift {
                    setter
                        .set_input_focus(revert, id, 0u32)
                        .unwrap()
                        .check()
                        .unwrap();
                }
            })));
            assert_eq!(b.focus_program(b.control).unwrap_err().code, "stale_focus");
            assert!(b.grant.is_none());
            actor
                .set_input_focus(InputFocus::PARENT, main, 0u32)
                .unwrap()
                .check()
                .unwrap();
            b.refresh().unwrap();
        }
        let other = window(&actor, root, 350, WindowClass::INPUT_OUTPUT);
        let setter = display.connect();
        AFTER_PROGRAM_FOCUS.set(Some(Box::new(move || {
            setter
                .set_input_focus(InputFocus::PARENT, other, 0u32)
                .unwrap()
                .check()
                .unwrap();
        })));
        assert_eq!(b.focus_program(b.control).unwrap_err().code, "stale_focus");
        assert!(b.grant.is_none());
        actor
            .set_input_focus(InputFocus::PARENT, main, 0u32)
            .unwrap()
            .check()
            .unwrap();
        b.refresh().unwrap();
        let blocker = Arc::new(display.connect());
        let new_client = blocker.clone();
        AFTER_PROGRAM_FOCUS.set(Some(Box::new(move || {
            window(&new_client, root, 20, WindowClass::INPUT_OUTPUT);
        })));
        assert_eq!(
            b.focus_program(b.control).unwrap_err().code,
            "drawable_obscured"
        );
        drop(blocker);
        let setter = display.connect();
        AFTER_PROGRAM_FOCUS.set(Some(Box::new(move || {
            setter.destroy_window(main).unwrap().check().unwrap();
        })));
        assert_eq!(b.focus_program(b.control).unwrap_err().code, "stale_target");
    }

    #[test]
    fn program_state_change_settle() {
        let display = TestDisplay::new();
        let actor = display.connect();
        let b = Arc::new(Mutex::new(program_fixture(&display, &actor)));
        let ledger = modal_ledger(&display);
        let main = b.lock().unwrap().main();
        DROP_SETTLE_FRAME.set(true);
        let (_, reply, ()) = modal_step(&actor, &b, &ledger, "repaint", "", || {
            actor
                .change_window_attributes(
                    main,
                    &ChangeWindowAttributesAux::new().background_pixel(0x664422),
                )
                .unwrap()
                .check()
                .unwrap();
            actor
                .clear_area(false, main, 0, 0, 0, 0)
                .unwrap()
                .check()
                .unwrap();
        });
        let t = &reply["terminal"];
        assert_eq!(t["status"], "settled", "{t}");
        assert_eq!(t["effect"]["region_changed"], true);
        assert!((2..12).contains(&t["polls"].as_u64().unwrap()), "{t}");
        assert!(b.lock().unwrap().credits.is_empty());
    }

    fn set_parent(x: &X, dialog: u32, main: u32) -> Result<()> {
        x.change_property32(
            PropMode::REPLACE,
            dialog,
            AtomEnum::WM_TRANSIENT_FOR,
            AtomEnum::WINDOW,
            &[main],
        )?
        .check()?;
        Ok(())
    }

    fn modal_reply(dismiss: bool, destroy_main: bool) {
        let display = TestDisplay::new();
        let actor = display.connect();
        let mut b = program_fixture(&display, &actor);
        let main = b.main();
        let initial_modal = dismiss.then(|| {
            let xid = window(&actor, x11::root(&actor), 80, WindowClass::INPUT_OUTPUT);
            set_parent(&actor, xid, main).unwrap();
            set_watch(&b.x, xid, EventMask::EXPOSURE).unwrap();
            actor
                .set_input_focus(InputFocus::PARENT, xid, 0u32)
                .unwrap()
                .check()
                .unwrap();
            xid
        });
        actor
            .change_window_attributes(
                initial_modal.unwrap_or(main),
                &ChangeWindowAttributesAux::new().event_mask(EventMask::BUTTON_RELEASE),
            )
            .unwrap()
            .check()
            .unwrap();
        let host = token().unwrap();
        let frame = b.capture("s", &host).unwrap().0;
        let id = frame["frame_id"].as_str().unwrap();
        let body = json!({"run":"run-1","proposal_id":"step-1","host":host,"session":"s","frame":id,"target":id,
            "decision":{"schema":"cu.action/v1","observation":"o",
                "action":action("click", json!({"x":12,"y":12})),
                "expectation":{"kind":"state_change","region":null},"confidence":0.5,"need_reasoning":null}});
        let p = *Proposal::decode(&body.to_string()).unwrap();
        let ledger = Arc::new(Ledger::new(&display.work).unwrap());
        ledger
            .write(
                &History {
                    run: p.run.clone(),
                    session: "s".into(),
                    host: host.clone(),
                    entries: vec![],
                },
                true,
            )
            .unwrap();
        let binding = Arc::new(Mutex::new(b));
        let ready = modal_fixture_ready();
        let app = std::thread::spawn(move || {
            wait_for_modal_click(&actor, initial_modal.unwrap_or(main));
            let after = x11::grabbed(&actor, || {
                if destroy_main {
                    actor.destroy_window(main)?.check()?;
                    return Ok(None);
                }
                if let Some(dialog) = initial_modal {
                    actor
                        .configure_window(dialog, &ConfigureWindowAux::new().width(128))?
                        .check()?;
                    actor
                        .set_input_focus(InputFocus::PARENT, main, 0u32)?
                        .check()?;
                    actor.unmap_window(dialog)?.check()?;
                    return Ok(Some(main));
                }
                actor
                    .change_window_attributes(
                        main,
                        &ChangeWindowAttributesAux::new().background_pixel(0x664422),
                    )?
                    .check()?;
                actor.clear_area(false, main, 0, 0, 0, 0)?.check()?;
                for width in [130, 120] {
                    actor
                        .configure_window(main, &ConfigureWindowAux::new().width(width))?
                        .check()?;
                }
                let dialog = window(&actor, x11::root(&actor), 80, WindowClass::INPUT_OUTPUT);
                set_parent(&actor, dialog, main)?;
                let detour = window(&actor, x11::root(&actor), 300, WindowClass::INPUT_OUTPUT);
                actor
                    .set_input_focus(InputFocus::PARENT, detour, 0u32)?
                    .check()?;
                for width in [126, 128] {
                    actor
                        .configure_window(dialog, &ConfigureWindowAux::new().width(width))?
                        .check()?;
                }
                actor
                    .set_input_focus(InputFocus::PARENT, dialog, 0u32)?
                    .check()?;
                Ok(Some(dialog))
            })
            .unwrap();
            ready();
            (actor, after)
        });
        let run = |binding, rejoin| {
            Job {
                ledger: ledger.clone(),
                binding,
                host: host.clone(),
                deadline: AuthorityDeadline::admit(Kind::Ordinary),
            }
            .run(p.clone(), rejoin)
            .unwrap()
            .0
        };
        let first = run(Some(binding.clone()), false);
        BEFORE_SETTLE.take();
        let (_actor, after) = app.join().unwrap();
        let terminal = &first["terminal"];
        {
            let b = binding.lock().unwrap();
            assert_eq!(b.credits.len(), 1);
            if let Some(dialog) = initial_modal {
                let attr = b.x.get_window_attributes(dialog).unwrap().reply().unwrap();
                assert_eq!(attr.your_event_mask, EventMask::EXPOSURE, "{terminal}");
            }
        }
        assert_eq!(terminal["status"], "unknown");
        assert_eq!(
            terminal["reason"],
            if destroy_main {
                "stale_target"
            } else {
                "unjoined_effect"
            },
            "{terminal}"
        );
        assert!(terminal["effect"].get("transition").is_none());
        assert!(terminal["effect"].get("activation").is_none());
        assert_eq!(terminal["polls"], 1, "{terminal}");
        assert_eq!(terminal["dispatch_count"], 1);
        assert_eq!(
            terminal["ack"]["control_epoch"],
            frame["control_epoch"].as_u64().unwrap() + 1
        );
        {
            let b = binding.lock().unwrap();
            let before: Frame = serde_json::from_value(frame.clone()).unwrap();
            let verify = |value: &Value| -> Result<()> {
                let f: Frame = serde_json::from_value(value.clone())?;
                f.verify(&before.session, frame::extent(f.width, f.height)?)?;
                require(
                    !destroy_main
                        && Some(f.xid) == after
                        && f.host == before.host
                        && (f.pid, f.start_time) == (before.pid, before.start_time)
                        && (f.xid, f.width, f.height) == (b.w.xid, b.w.width, b.w.height)
                        && (f.geometry_epoch, f.control_epoch, f.sequence)
                            == (b.geometry, b.control, b.sequence)
                        && f.sequence > before.sequence,
                    "invalid_frame",
                )
            };
            if let Some(value) = terminal["effect"].get("after") {
                verify(value).unwrap();
                assert!(verify(&Value::Null).is_err());
                let mut malformed = value.clone();
                malformed.as_object_mut().unwrap().remove("xid");
                assert!(verify(&malformed).is_err());
                malformed["xid"] = json!(b.w.xid.to_string());
                assert!(verify(&malformed).is_err());
                malformed["xid"] = json!(x11::root(&b.x));
                assert!(verify(&malformed).is_err());
            } else {
                assert!(destroy_main && after.is_none());
                assert_eq!(b.sequence, before.sequence);
                assert!(
                    x11::sibling_reply(main, b.x.get_window_attributes(main).unwrap().reply())
                        .unwrap()
                        .is_none()
                );
            }
        }
        drop(binding);
        assert_eq!(first, run(None, true));
    }

    #[test]
    fn program_watch_vanished_target() {
        let display = TestDisplay::new();
        let x = display.connect();
        let previous = window(&x, x11::root(&x), 10, WindowClass::INPUT_OUTPUT);
        set_watch(&x, previous, EventMask::EXPOSURE).unwrap();
        let prior = watch(&x, previous).unwrap();
        let mask = || {
            x.get_window_attributes(previous)
                .unwrap()
                .reply()
                .unwrap()
                .your_event_mask
        };
        let watched = mask();
        let target = window(&x, x11::root(&x), 10, WindowClass::INPUT_OUTPUT);
        x.destroy_window(target).unwrap().check().unwrap();
        assert_eq!(
            switch_watch(&x, Some((previous, prior)), Some(target), || Ok(()))
                .unwrap_err()
                .code,
            "stale_target",
        );
        assert_eq!(mask(), watched);
        switch_watch(&x, Some((previous, prior)), None, || Ok(())).unwrap();
        assert_eq!(mask(), EventMask::EXPOSURE);
    }

    #[test]
    fn browser_publication_reports_retirement_before_binding_kind() {
        let display = TestDisplay::new();
        let actor = display.connect();
        let mut binding = program_fixture(&display, &actor);
        assert_eq!(
            binding.browser_publication("unused").unwrap_err().code,
            "owned_browser_required"
        );
        binding.retire();
        assert_eq!(
            binding.browser_publication("unused").unwrap_err().code,
            "retired_session"
        );
    }

    #[test]
    fn program_watch_destroy_consumed_by_human_drain() {
        let display = TestDisplay::new();
        let actor = display.connect();
        let mut b = program_fixture(&display, &actor);
        let main = b.main();
        let root = x11::root(&actor);
        let dialog = modal_candidate(&actor, main, 80).unwrap();
        actor.map_window(dialog).unwrap().check().unwrap();
        actor
            .set_input_focus(InputFocus::PARENT, dialog, 0u32)
            .unwrap()
            .check()
            .unwrap();
        set_watch(&b.x, dialog, EventMask::EXPOSURE).unwrap();
        b.refresh().unwrap();
        assert_eq!(b.w.xid, dialog);
        actor.destroy_window(dialog).unwrap().check().unwrap();
        x11::grabbed(&b.x, || {
            b.x.get_input_focus()?.reply()?;
            drain(&b.x, main, &mut b.geometry, &mut b.control, &mut b.dead)
        })
        .unwrap();
        actor
            .create_window(
                0,
                dialog,
                root,
                80,
                80,
                120,
                120,
                0,
                WindowClass::INPUT_OUTPUT,
                0,
                &CreateWindowAux::new(),
            )
            .unwrap()
            .check()
            .unwrap();
        b.refresh().unwrap();
        assert_eq!(b.w.xid, main);
        let mask =
            b.x.get_window_attributes(dialog)
                .unwrap()
                .reply()
                .unwrap()
                .your_event_mask;
        assert_eq!(mask, EventMask::NO_EVENT);
    }
}
