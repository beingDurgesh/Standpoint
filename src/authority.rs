#[path = "custody.rs"]
pub mod custody;
#[path = "run_executor.rs"]
pub mod run_executor;

/// Only the owner of a prepared line console can offer this policy. In
/// particular a graphical VM frame cannot admit a session locator.
pub(crate) fn serial_run_policy() -> crate::run_protocol::Capabilities {
    use crate::run_protocol::{Capabilities, Route};
    Capabilities {
        min_room_ms: [(Route::Serial, 100)].into(),
        evidence_policy: "v1".into(),
    }
}

#[path = "run_grounding.rs"]
mod run_grounding;
use crate::{
    Fault, Result,
    action::{Action, FocusProgram, History, Ledger, PointerAction, Proposal},
    atspi::{
        APP_UNREGISTERED, Checkbox, ClickTarget, EDITABLE_MISSING, EDITABLE_UNAVAILABLE,
        EditSnapshot, Editable, PROGRAM_READ_BUDGET, PROGRAM_STARTUP_BUDGET, ProgramRead,
        ProgramReader, ProgramSample, ProgramSnapshot, Registration as AxRegistration,
        WINDOW_MISMATCH, run_ax,
    },
    budget::{Kind, RequestBudget},
    cdp::{
        Browser, BrowserField, BrowserInput, BrowserRasterReadback, JavaScriptDialog,
        OwnedDocument, PaintReadiness, ProfilePort, Registration, click_fault,
    },
    effect::Document,
    environment::{self, Owned},
    frame::{self, Frame, ns},
    provider::{Agreement, Capability, Surface},
    require,
    run_reactor::{HoverQualifier, Stamp, StepWindow},
    token,
    x11::{self, Witness, X},
};
use custody::Holder;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    cell::{Cell, RefCell},
    collections::{HashMap, HashSet, VecDeque},
    ops::{Deref, DerefMut},
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, LockResult, Mutex as StdMutex, MutexGuard, PoisonError, TryLockError,
        TryLockResult, Weak,
    },
    time::{Duration, Instant},
};
use x11rb::{
    connection::{Connection, RequestConnection},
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
    startup_cleanup_end: Option<Instant>,
    cleanup_grace_end: Option<Instant>,
}

thread_local! {
    static DEADLINE: Cell<Option<AuthorityDeadline>> = const { Cell::new(None) };
    static TIMING: RefCell<Option<NativeTiming>> = const { RefCell::new(None) };
}

#[cfg(test)]
type StartupBrowserBarrier = RefCell<Option<Box<dyn FnOnce()>>>;

#[cfg(test)]
thread_local! {
    pub(crate) static AUDISS39_OPEN_CUTOFF: Cell<Option<Instant>> = const { Cell::new(None) };
    pub(crate) static AUDISS39_BROWSER_READY: StartupBrowserBarrier = const { RefCell::new(None) };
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

fn timed_proposal_hover<T>(proposal: bool, hover: impl FnOnce() -> T) -> T {
    // The Run timing seal uses the public stage inventory.
    if proposal {
        timed("hover", hover)
    } else {
        hover()
    }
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

struct OpenDeadlineGuard {
    _authority: DeadlineGuard,
    previous_x11_end: Instant,
}

impl Drop for OpenDeadlineGuard {
    fn drop(&mut self) {
        x11::deadline(self.previous_x11_end);
    }
}

impl AuthorityDeadline {
    fn new(budget: RequestBudget, scale_children: bool) -> Self {
        Self {
            budget,
            work_end: Self::before_completion(budget, budget.operation_deadline()),
            child_end: None,
            scale_children,
            startup_cleanup_end: None,
            cleanup_grace_end: None,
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

    fn enter_open(self, previous_x11_end: Instant) -> OpenDeadlineGuard {
        x11::deadline(self.end());
        OpenDeadlineGuard {
            _authority: self.enter(),
            previous_x11_end,
        }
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

pub(crate) fn with_open_budget<T>(
    budget: RequestBudget,
    kind: Kind,
    work: impl FnOnce() -> T,
) -> T {
    let parent = AuthorityDeadline::new(budget, true);
    // Leave room inside the operation for rollback. Browser rollback can drain
    // the browser and its helpers as well as the display. The IPC reserve still
    // belongs to the reply.
    let rollback = Duration::from_secs(if kind == Kind::OwnedOpen { 5 } else { 2 });
    let cutoff = parent
        .work_end
        .checked_sub(rollback)
        .unwrap_or(parent.work_end.min(Instant::now()));
    let _scope = AuthorityDeadline {
        startup_cleanup_end: Some(parent.work_end),
        ..parent.limit(cutoff)
    }
    .enter_open(budget.operation_deadline());
    #[cfg(test)]
    AUDISS39_OPEN_CUTOFF.set(open_deadline());
    work()
}

pub(crate) fn open_deadline() -> Option<Instant> {
    let deadline = DEADLINE.get()?;
    deadline.startup_cleanup_end.map(|_| deadline.end())
}

fn open_fault(error: Fault) -> Fault {
    if error.rc != 3 && open_deadline().is_some_and(|end| Instant::now() >= end) {
        Fault {
            detail: error.detail,
            ..Fault::refuse("deadline")
        }
    } else {
        error
    }
}

fn open_cleanup_scope() -> Option<OpenDeadlineGuard> {
    let current = DEADLINE.get()?;
    let end = current.startup_cleanup_end?;
    // Share one grace period across notification, TERM and all owned groups.
    // Leave the rest of the reserve for forced exits, reaping and removal proof.
    let grace_end = current.work_end + end.saturating_duration_since(current.work_end) / 2;
    Some(
        AuthorityDeadline {
            work_end: end,
            child_end: None,
            startup_cleanup_end: None,
            cleanup_grace_end: Some(grace_end),
            ..current
        }
        .enter_open(current.end()),
    )
}

pub(crate) fn open_cleanup_end() -> Option<Instant> {
    let current = DEADLINE.get()?;
    current.cleanup_grace_end.map(|_| current.end())
}

pub(crate) fn open_cleanup_grace(until: Instant) -> Instant {
    DEADLINE
        .get()
        .and_then(|current| current.cleanup_grace_end)
        .or_else(open_deadline)
        .map_or(until, |end| until.min(end))
}

pub(crate) fn with_open_cleanup_grace<T>(work: impl FnOnce() -> T) -> T {
    let _scope = DEADLINE.get().and_then(|current| {
        let end = current.cleanup_grace_end?;
        Some(current.limit_child(end).enter_open(current.end()))
    });
    work()
}

pub(crate) fn authority_live() -> Result<()> {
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
    let skip_notify = error.code == "deadline" || authority_live().is_err();
    let cleanup = open_cleanup_scope();
    if skip_notify {
        let _legacy_scope = cleanup
            .is_none()
            .then(|| DeadlineGuard(DEADLINE.replace(None)));
        release_cdp();
        owned.rollback()
    } else {
        owned.finish_with(x, w, release_cdp)
    }
}

// The custody submodule imports the same binding lock through its parent.
use AuthorityLock as Mutex;

struct AuthorityLock<T> {
    data: StdMutex<T>,
    handoff: StdMutex<()>,
    released: Condvar,
}

impl<T> AuthorityLock<T> {
    fn new(data: T) -> Self {
        Self {
            data: StdMutex::new(data),
            handoff: StdMutex::new(()),
            released: Condvar::new(),
        }
    }

    fn guard<'a>(&'a self, data: MutexGuard<'a, T>) -> AuthorityGuard<'a, T> {
        AuthorityGuard {
            lock: self,
            data: Some(data),
        }
    }

    fn wrap<'a>(
        &'a self,
        result: LockResult<MutexGuard<'a, T>>,
    ) -> LockResult<AuthorityGuard<'a, T>> {
        match result {
            Ok(data) => Ok(self.guard(data)),
            Err(error) => Err(PoisonError::new(self.guard(error.into_inner()))),
        }
    }

    fn lock(&self) -> LockResult<AuthorityGuard<'_, T>> {
        self.wrap(self.data.lock())
    }

    fn try_lock(&self) -> TryLockResult<AuthorityGuard<'_, T>> {
        match self.data.try_lock() {
            Ok(data) => Ok(self.guard(data)),
            Err(TryLockError::Poisoned(error)) => {
                Err(PoisonError::new(self.guard(error.into_inner())).into())
            }
            Err(TryLockError::WouldBlock) => Err(TryLockError::WouldBlock),
        }
    }
}

struct AuthorityGuard<'a, T> {
    lock: &'a AuthorityLock<T>,
    data: Option<MutexGuard<'a, T>>,
}

impl<T> Deref for AuthorityGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        self.data.as_deref().unwrap()
    }
}

impl<T> DerefMut for AuthorityGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        self.data.as_deref_mut().unwrap()
    }
}

impl<T> Drop for AuthorityGuard<'_, T> {
    fn drop(&mut self) {
        drop(self.data.take());
        // Pair release with the waiter's last try_lock before it sleeps.
        let _handoff = self
            .lock
            .handoff
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.lock.released.notify_all();
    }
}

fn deadline_lock<T>(lock: &AuthorityLock<T>) -> Result<AuthorityGuard<'_, T>> {
    let Some(deadline) = DEADLINE.get() else {
        return lock.lock().map_err(Fault::runtime);
    };
    authority_live()?;
    let attempt = match lock.try_lock() {
        Err(TryLockError::WouldBlock) => timed("queue_wait", || {
            let mut handoff = lock.handoff.lock().map_err(Fault::runtime)?;
            loop {
                authority_live()?;
                match lock.try_lock() {
                    Err(TryLockError::WouldBlock) => {
                        #[cfg(test)]
                        tests::interpose(&tests::BEFORE_AUTHORITY_WAIT);
                        let left = deadline.end().saturating_duration_since(Instant::now());
                        (handoff, _) = lock
                            .released
                            .wait_timeout(handoff, left)
                            .map_err(Fault::runtime)?;
                    }
                    // Convert the result after releasing the handoff so dropping an
                    // acquired (including poisoned) guard can notify other waiters.
                    attempt => return Ok::<_, Fault>(attempt),
                }
            }
        })?,
        attempt => attempt,
    };
    let guard = attempt.map_err(Fault::runtime)?;
    authority_live()?;
    Ok(guard)
}

fn try_lock_fault<T>(error: TryLockError<T>) -> Fault {
    match error {
        TryLockError::WouldBlock => Fault::refuse("session_busy"),
        TryLockError::Poisoned(error) => Fault::runtime(error),
    }
}

// Display custody is also locked by environment's launch and teardown code.
pub(crate) fn deadline_display_lock(
    lock: &StdMutex<environment::DisplayCustody>,
) -> Result<MutexGuard<'_, environment::DisplayCustody>> {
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
    ProgramReadback(String),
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
            Self::ProgramWindow { session, frame } => (
                session,
                Observation::ProgramReadback(frame.strip_prefix(PROGRAM_READBACK_PREFIX)?.into()),
            ),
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

const PROGRAM_READBACK_PREFIX: &str = "readback:";
// Covers the aggregate of the legacy walk's node and per-reply bounds.
const PROGRAM_READBACK_LIMIT: usize = 64 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(untagged)]
enum ProgramReadbackQuery {
    Read(ProgramReadbackRequest),
    Page(ProgramReadbackPage),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProgramReadbackRequest {
    drawable: (u32, u32, u64),
    main: u32,
    title: String,
    root_origin: (i16, i16),
    size: (u16, u16),
    parent: Option<u32>,
    kind: run_ax::ReadbackKind,
    deadline_ns: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProgramReadbackPage {
    token: String,
    offset: usize,
}

struct ProgramReadbackSnapshot {
    token: String,
    window: Value,
    end: Instant,
    payload: String,
    next: usize,
}

impl ProgramReadbackSnapshot {
    fn page(&mut self) -> Value {
        // The serialized payload only needs its quotes and backslashes escaped again.
        // Leave room for that expansion and for the page metadata.
        let room = (crate::ipc::result_room() - 256) / 2;
        let start = self.next;
        let mut stop = self.payload.len().min(start + room);
        while !self.payload.is_char_boundary(stop) {
            stop -= 1;
        }
        self.next = stop;
        json!({"readback_page": {
            "token": self.token, "offset": start, "total": self.payload.len(),
            "data": &self.payload[start..stop],
        }})
    }
}

fn json_output(value: Value) -> Output {
    (value, Vec::new())
}

#[derive(Default)]
struct ProfileView {
    // A borrowed session cannot keep its owner's connection alive.
    owner: Option<Arc<AuthorityLock<ProfilePort>>>,
    reader: Option<Weak<AuthorityLock<ProfilePort>>>,
}
impl ProfileView {
    fn own(port: ProfilePort) -> Self {
        let owner = Arc::new(AuthorityLock::new(port));
        Self {
            reader: Some(Arc::downgrade(&owner)),
            owner: Some(owner),
        }
    }
    fn port(&self) -> Result<Arc<AuthorityLock<ProfilePort>>> {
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
    /// Also observe events consumed by refresh and publication during settlement.
    raster: Option<RasterFence>,
    // Private to one grounded step. Loss of evidence drops only the observer.
    raster_trial: Option<Box<RasterTrial>>,
    #[cfg(test)]
    raster_extra: Option<RasterObservation>,
    #[cfg(test)]
    canvas: Option<Box<x11::canvas::Canvas>>,
    #[cfg(test)]
    canvas_step: Option<(String, u8)>,
    // Lab opt-in for one admitted plan digest, the detached dispatch of one
    // overlapped ordinal and the lane's ordered whole-drawable evidence.
    #[cfg(test)]
    overlap_select: Option<(String, u8)>,
    #[cfg(test)]
    overlap: Option<Box<overlap::Detach>>,
    #[cfg(test)]
    overlap_damage: Option<run_grounding::SearchDamage>,
    // Lab opt-in of one admitted plan digest for the H2 schedule, and the
    // single-use staged move of the next ordinal between its two calls.
    #[cfg(test)]
    h2_select: Option<String>,
    #[cfg(test)]
    h2: Option<h2::Slot>,
    // Lab opt-in of one admitted plan digest for H0, the lane's record of
    // each decision and the one ordered rest tracker on this reader.
    #[cfg(test)]
    h0_select: Option<String>,
    #[cfg(test)]
    h0: Option<h0::Lane>,
    #[cfg(test)]
    rest: Option<Box<x11::rest::Rest>>,
    search: Option<run_grounding::SearchDamage>,
    run_region: Option<run_executor::RegionCheck>,
}

struct ProgramWindows {
    excluded: HashSet<u32>,
    live: HashMap<u32, (u32, Witness)>,
    next: u32,
    active: Vec<u32>,
    /// Independent roots seen during open require an explicit selection.
    unselected: HashSet<u32>,
}

impl ProgramWindows {
    #[cfg(test)]
    #[allow(dead_code)] // Used by the Lab's private pre-open inventory test.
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
                unselected: HashSet::new(),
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
    fn lose_raster_coverage(&mut self) {
        self.raster_trial = None;
        #[cfg(test)]
        {
            self.raster_extra = None;
        }
    }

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

    fn start_program(&mut self, x: &X, p: &Program) -> Result<(u64, u64)> {
        let main = &p.main;
        let owned = p.owners(x, main)?;
        let owns = |pid| owned.contains_key(&pid);
        let mut d = deadline_display_lock(&p.display)?;
        x11::grabbed(x, || {
            let root = x11::root(x);
            set_watch(
                x,
                root,
                event_mask(x, root)? | EventMask::SUBSTRUCTURE_NOTIFY,
            )?;
            let mut excluded = HashSet::new();
            for id in x.query_tree(root)?.reply()?.children {
                if id != main.xid && !x11::client_pid(x, id)?.is_some_and(owns) {
                    excluded.insert(id);
                }
            }
            self.program = Some(ProgramWindows {
                excluded,
                live: HashMap::from([(main.xid, (0, main.clone()))]),
                next: 1,
                active: vec![main.xid],
                unselected: HashSet::new(),
            });
            self.enroll(x, main.xid)?;
            self.sync_program(x, &owned)?;
            let windows = self.program.as_mut().unwrap();
            require(
                windows
                    .live
                    .get(&main.xid)
                    .is_some_and(|(index, _)| *index == 0),
                "window_unproved",
            )?;
            for &id in windows.live.keys() {
                if id != main.xid && windows.base(x, id)?.is_some_and(|base| base.xid == id) {
                    windows.unselected.insert(id);
                }
            }
            // Make the initial frame available across proved siblings while preserving modal focus.
            if !windows.unselected.is_empty()
                && p.focus_path(x, owns)?
                    .first()
                    .is_some_and(|entry| entry.0 == main.xid)
                && x11::owned_modal(x, main.xid, owns)? == main.xid
            {
                let current = owned_drawable(x, main.xid, &owned)?;
                same_target(&current, main)?;
                let mut covered = false;
                let overlap = x11::overlapped(x, &current, |id| {
                    let sibling = windows.unselected.contains(&id);
                    covered |= sibling;
                    Ok(sibling)
                });
                match overlap {
                    Ok(()) if covered => {
                        d.idle()?;
                        x11::owned_pixels(x, main.xid, owns)?;
                        checked_focus_program(x, &current, &mut d, &owned)?;
                    }
                    // A foreign cover stays in place. Capture will refuse it.
                    Err(error) if error.code == "drawable_obscured" => (),
                    other => other?,
                }
            }
            Ok((d.revision, d.focus))
        })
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
            program.unselected.remove(&id);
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
            // A transient watch may predate enrollment. Keep the enrollment mask
            // when switching focus away from this window later.
            if let Some((transient, prior)) = &mut self.transient
                && *transient == id
            {
                *prior |= window_events();
            }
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
    joined_after(before, after, ack, 0)
}

// `later` counts only this writer's own acknowledged inputs after `ack`.
// Any other advance of the control epoch still breaks the join.
fn joined_after(before: &Frame, after: &Frame, ack: &Value, later: u64) -> bool {
    let own = before.control_epoch.checked_add(1);
    let drawable = |f: &Frame| (f.xid, f.pid, f.start_time, f.width, f.height);
    before.host == after.host
        && before.session == after.session
        && before.frame_id != after.frame_id
        && before.source == after.source
        && before.stride == after.stride
        && before.depth == after.depth
        && before.bpp == after.bpp
        && ack["frame_id"].as_str() == Some(&before.frame_id)
        && ack["control_epoch"].as_u64() == own
        && own.and_then(|own| own.checked_add(later)) == Some(after.control_epoch)
        && after.sequence > before.sequence
        && after.geometry_epoch == before.geometry_epoch
        && drawable(before) == drawable(after)
}
struct Binding {
    receiver: Option<Box<custody::Receiver>>,
    raster_history: RasterHistory,
    // Passive facts of the legacy semantic Program click being dispatched.
    click_feedback: Option<crate::cdp::ClickFeedback>,
    program: Option<Program>,
    program_edit: Option<ProgramEdit>,
    program_readback: Option<ProgramReadbackSnapshot>,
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
    // The raster watch borrows the same connection across mutable captures.
    // The binding's writer remains its only reader.
    x: Arc<X>,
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

    fn raster_snapshot(
        &self,
        main: u32,
        allow_unregistered: bool,
    ) -> Result<Option<&ProgramSnapshot>> {
        if allow_unregistered && self.unregistered_non_editor(main) {
            return Ok(None);
        }
        self.snapshot().map(Some)
    }

    fn raster_input(&self, main: u32) -> Value {
        let (pointer, key, text) = match self.raster_snapshot(main, true) {
            Ok(None) => (true, true, true),
            Ok(Some(snapshot)) => ProgramEdit::joined_raster_input(snapshot, &self.drawable, main),
            Err(_) => (false, false, false),
        };
        json!({"pointer": pointer, "key": key, "text": text})
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ProgramTarget<'a> {
    Editable(&'a Editable),
    Click(&'a ClickTarget),
}

struct ProgramInsertReceiver {
    drawable: Witness,
    control_epoch: u64,
    receiver: raster_ax::Receiver,
    editable: RasterEditable,
}

struct ProgramEdit {
    reader: Result<ProgramReader>,
    startup_read: bool,
    raster_access: Option<raster_ax::Access>,
    publication: Option<ProgramPublication>,
    history: Option<ProgramEditHistory>,
    last_insert: Option<ProgramInsertReceiver>,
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
        // A clipped buffer is publishable only if the live read repeats the
        // exact focused value and caret from the acknowledged insert.
        let insert = self
            .last_insert
            .as_ref()
            .filter(|insert| &insert.drawable == w)
            .map(|insert| insert.receiver.insert_scope(&insert.editable));
        let mut sample = timed("atspi", || {
            reader.probe_with_insert(w, title, modal, mode, budget, insert)
        })?;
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

    fn capture_probe(
        &mut self,
        w: &Witness,
        title: &str,
        main: u32,
        multiple: bool,
        mode: ProgramRead<'_>,
    ) -> Result<ProgramSample> {
        let sample = self.probe(w, Some(title), main, multiple, mode)?;
        #[cfg(test)]
        if let Some(after) = tests::AFTER_PROGRAM_PRE_PROBE.take() {
            after(&sample);
        }
        if sample.retained {
            // A poll's retained sample predates this capture. Pair two live reads.
            self.probe(w, Some(title), main, multiple, ProgramRead::Recheck(None))
        } else {
            Ok(sample)
        }
    }

    fn expects_editor(w: &Witness, main: u32) -> bool {
        w.xid == main && w.executable.file_name().is_some_and(|name| name == "gedit")
    }

    fn raster_text_receiver(w: &Witness, main: u32, editable: Option<&Editable>) -> bool {
        !Self::expects_editor(w, main) || editable.is_some_and(|edit| edit.focused)
    }

    fn joined_raster_input(
        snapshot: &ProgramSnapshot,
        drawable: &Witness,
        main: u32,
    ) -> (bool, bool, bool) {
        let pointer = !Self::ambiguous_editable(snapshot);
        // Key and text gestures both resolve the focused target.
        let target = Self::raster_target(snapshot, &Gesture::VisualText(String::new()));
        let key = target
            .as_ref()
            .is_ok_and(|target| target.is_some() || pointer);
        let editable = match target {
            Ok(Some(ProgramTarget::Editable(edit))) => Some(edit),
            _ => None,
        };
        let text = key && Self::raster_text_receiver(drawable, main, editable);
        (pointer, key, text)
    }

    fn ambiguous_editable(snapshot: &ProgramSnapshot) -> bool {
        snapshot
            .editable
            .as_ref()
            .is_err_and(|reason| reason.starts_with("ax_ambiguous"))
    }

    fn join(
        before: ProgramSample,
        after: ProgramSample,
        expects_editor: bool,
    ) -> Result<ProgramSample> {
        ProgramSample::join(before, after, expects_editor)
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

    fn view(&self, frame: &str, drawable: &Witness, main: u32) -> Option<Value> {
        let view = self
            .publication
            .as_ref()
            .filter(|view| view.frame == frame && &view.drawable == drawable)?;
        let mut reply = json!({"status":"unavailable","frame_id":frame});
        if let Ok(snapshot) = view.snapshot() {
            match &snapshot.editable {
                Ok(edit) => reply = edit.view(frame),
                Err(reason) => reply["reason"] = json!(reason),
            }
            if !snapshot.targets.is_empty() {
                reply["click_targets"] = snapshot.click_views();
            }
            if snapshot.click_budget_omitted_count > 0 {
                reply["click_budget_omitted"] = json!(true);
                reply["click_budget_omitted_count"] = json!(snapshot.click_budget_omitted_count);
            }
            if snapshot.walk_failure.is_none() && !snapshot.click_inventory_stable {
                reply["click_inventory_changed"] = json!(true);
            }
            if !snapshot.cut.is_empty() {
                reply["ax_tree_cut"] = snapshot.cut.view();
            }
        }
        if let ProgramAx::Joined(sample) = &view.ax {
            reply["ax_coverage"] = sample.coverage_view();
            if sample.receiver.spreadsheet() {
                reply["ax_scope"] = json!("spreadsheet");
            } else if !sample.receiver.tree_complete() {
                reply["ax_scope"] = json!("window");
            }
        }
        view.ax.project(&mut reply);
        reply["raster_input"] = view.raster_input(main);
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
    epochs: (&mut u64, &mut u64, &mut WatchedWindows),
    observe: impl FnMut(&Event) -> bool,
) -> Result<()> {
    drain_pending(x, main, epochs, Vec::new(), observe)
}

fn drain_pending(
    x: &X,
    main: u32,
    (geometry, control, windows): (&mut u64, &mut u64, &mut WatchedWindows),
    pending: Vec<Event>,
    mut observe: impl FnMut(&Event) -> bool,
) -> Result<()> {
    if windows.program.is_none() && !windows.main_lost {
        windows.enroll(x, main)?;
    }
    let mut pending = pending.into_iter();
    #[cfg(test)]
    let mut drained = 0;
    loop {
        let event = match pending.next() {
            Some(event) => event,
            None => match x.poll_for_event()? {
                Some(event) => event,
                None => break,
            },
        };
        // The limit bounds a drain. An exact-limit replay over an empty queue
        // is complete; only a further event loses ordered coverage.
        #[cfg(test)]
        if drained >= RASTER_PENDING_LIMIT
            && let Some(canvas) = &mut windows.canvas
        {
            canvas.invalidate("overflow");
            return Err(Fault::refuse("event_overflow"));
        }
        #[cfg(test)]
        {
            drained += 1;
            if event.raw_response_type() & 0x80 != 0
                && let Some(canvas) = &mut windows.canvas
            {
                canvas.invalidate("synthetic");
            }
            if let Some(rest) = &mut windows.rest {
                // One drain is a bounded, ordered read. A flood or a
                // synthetic event is not accounted for.
                if drained > RASTER_PENDING_LIMIT {
                    rest.invalidate("overflow");
                }
                if event.raw_response_type() & 0x80 != 0 {
                    rest.invalidate("synthetic");
                }
            }
        }
        if event.raw_response_type() & 0x80 != 0 || !observe(&event) {
            continue;
        }
        #[cfg(test)]
        if let Some(canvas) = &mut windows.canvas {
            canvas.note(&event);
        }
        #[cfg(test)]
        if let Some(rest) = &mut windows.rest {
            rest.note(&event);
        }
        if let Some(fence) = &mut windows.raster {
            let hit = fence.note(&event);
            if let Some(trial) = &windows.raster_trial
                && (!fence.known_extent(&event, trial.mask.size())
                    || hit && trial.first.is_some() && !trial.mask.excludes_damage(fence, &event))
            {
                windows.lose_raster_coverage();
            }
        }
        if let Some(search) = &mut windows.search {
            search.note(&event);
        }
        #[cfg(test)]
        if let Some(lane) = &mut windows.overlap_damage {
            lane.note(&event);
        }
        *control += u64::from(windows.program_event(&event, x11::root(x), main));
        let window = match event {
            Event::DestroyNotify(e) if e.event == e.window || e.event == x11::root(x) => {
                if windows.transient.is_some_and(|(id, _)| id == e.window) {
                    windows.transient = None;
                }
                if windows.observed.remove(&e.window).is_some() {
                    windows.main_lost |= windows.program.is_none() && e.window == main;
                    *control +=
                        u64::from(e.window != main && windows.affects_active(e.window, main));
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
            raster_history: RasterHistory::default(),
            click_feedback: None,
            receiver: None,
            program: None,
            program_edit: None,
            program_readback: None,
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
            x: Arc::new(x),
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
        self.receiver.take();
        self.revoke();
    }
    fn revoke(&mut self) {
        self.clipboard = None;
        if let Some(browser) = &mut self.owned_browser {
            browser.port.clear_clipboard();
            if self.uncertain {
                browser.port.clear_owned_world();
            }
        }
        self.revoke_publication();
    }

    fn revoke_publication(&mut self) {
        self.raster_history = RasterHistory::default();
        // A final poll may expire after the Lab has completed F/G/J.
        // Invalidate only the active collection here. A gap during
        // observation also discards the completed comparison.
        self.dead.raster_trial = None;
        self.grant = None;
        self.program_readback = None;
        if let Some(editor) = &mut self.program_edit {
            editor.publication = None;
            editor.history = None;
        }
        if let Some(viewer) = &mut self.viewer {
            viewer.revoke();
        }
        if let Some(receiver) = &mut self.receiver {
            receiver.revoke();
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
            let d = deadline_display_lock(&display)?;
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
        let d = deadline_display_lock(&display)?;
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
        let mut d = deadline_display_lock(&display)?;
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
            let unselected_focus =
                focused.is_some_and(|base| windows.unselected.contains(&base.xid));
            let rehome = select.is_none()
                && (unselected_focus || top.is_none() && !windows.live.contains_key(&self.w.xid))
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
            } else if let Some(base) = focused.filter(|_| !unselected_focus) {
                (top.unwrap(), base, true)
            } else {
                let mut roots = windows.live.values().collect::<Vec<_>>();
                roots.sort_unstable_by_key(|(index, w)| (w.xid != p.main.xid, *index));
                let base = roots
                    .into_iter()
                    .find_map(|(_, w)| {
                        windows
                            .base(x, w.xid)
                            .map(|base| base.filter(|base| !windows.unselected.contains(&base.xid)))
                            .transpose()
                    })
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
            if select.is_some() {
                windows.unselected.remove(&base.xid);
            }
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
        Ok(json_output(
            json!({"index":index,"focus":self.w.xid,"frame_id":frame,"control_epoch":self.control}),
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
        let surface = (&b.profile, self.x.as_ref(), &self.w);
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
        let mut focused = fields.iter().filter(|field| field.row["focused"] == true);
        let text_receiver = focused
            .next()
            .filter(|field| {
                b.type_text
                    && focused.next().is_none()
                    && !at
                        .popups
                        .iter()
                        .any(|&rect| x11::covers(rect, field.center()))
            })
            .and_then(BrowserField::text_receiver);
        at.fields = Some(fields);
        let document_id = at.document_id.clone();
        let clear_surface = at.popups.is_empty()
            && x11::grabbed(&self.x, || x11::browser_surface(&self.x, &self.w))
                .is_ok_and(|popups| popups.is_empty());
        let clipboard_receiver = b.key && clear_surface && text_receiver.is_some();
        let handoff = at.document.handoff_eligible()
            && at.world_revision == b.port.owned_world_revision()
            && clear_surface;
        // Layout boxes can precede document or canvas paint. Visual readiness
        // follows the captured frame independently of the semantic inventory.
        let current = at.world_revision == b.port.owned_world_revision();
        let paint_pending = current && at.paint_pending;
        let first_paint_pending = current && targets.is_empty() && at.first_paint_pending;
        let (mut projection, offer) = b.port.tab_projection(
            &at.document,
            b.key && clear_surface,
            b.type_text && clear_surface,
        );
        require(
            at.tab_offer.as_ref().is_none_or(|old| old == &offer),
            "rotated_document",
        )?;
        at.tab_offer = Some(offer);
        self.browser_publication(id)?;
        authority_live()?;
        // Join the existing credit without offering another credit on this reply.
        projection["publication"] = json!(id);
        projection["sequence"] = json!(self.sequence);
        projection["document_id"] = json!(document_id);
        projection["targets"] = json!(targets);
        if let Some(receiver) = text_receiver {
            projection["text_receiver"] = json!(receiver);
        }
        if clipboard_receiver {
            projection["clipboard_receiver"] = json!(true);
        }
        projection["handoff"] = json!(handoff);
        if first_paint_pending {
            projection["first_paint_pending"] = json!(true);
        }
        if paint_pending {
            projection["paint_pending"] = json!(true);
        }
        Ok(projection)
    }

    fn browser_input(&mut self, id: &str, input: BrowserInput) -> Result<Output> {
        self.browser_input_checked(id, input, None)
    }

    fn browser_input_checked(
        &mut self,
        id: &str,
        input: BrowserInput,
        mut press: Option<run_executor::BrowserPress<'_, '_>>,
    ) -> Result<Output> {
        let entry = Instant::now();
        self.raster_history = RasterHistory::default();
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
        let click = matches!(input, BrowserInput::Click { .. });
        let clipboard = input.clipboard_action();
        let mut phase = "pre_doc";
        let mut reresolved = false;
        // Passive facts of a legacy click for the private V1 observer. The
        // run's checked press proves its own visible effect.
        let mut feedback = None;
        let result = timed("cdp", || -> Result<Output> {
            let b = self.owned_browser.as_mut().unwrap();
            let at = b
                .publication
                .take()
                .filter(|at| at.frame == id)
                .ok_or_else(|| Fault::refuse("stale_frame"))?;
            if click {
                let child = DEADLINE.get().and_then(|deadline| deadline.child_end);
                b.port.start_click_trace(entry, child, press.is_none());
            }
            owned_cdp_deadline(&mut b.port)?;
            b.port.trace_click_cutoff();
            let surface = (&b.profile, self.x.as_ref(), &self.w);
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
                let offer = at
                    .tab_offer
                    .as_ref()
                    .ok_or_else(|| Fault::refuse("unsupported_capability"))?;
                let (effect, successor) =
                    b.port
                        .owned_tab_input(surface, &at.document, offer, &input, &mut attempted)?;
                (effect, Some(successor))
            } else {
                b.port
                    .check_owned_document(surface.0, surface.1, surface.2, &at.document)?;
                b.port.trace_click_phase("document_ms");
                phase = "pre_project";
                require(at.document.tab_selected, "unsupported_capability")?;
                let (can_click, can_type, can_key) = (b.click, b.type_text, b.key);
                let admit = |field: &BrowserField| {
                    if clipboard.is_some() {
                        return require(
                            can_key
                                && at.popups.is_empty()
                                && field.text_receiver().is_some()
                                && field.row["focused"] == true,
                            "clipboard_receiver_unproved",
                        );
                    }
                    require(
                        input.kind() != "click"
                            || !at
                                .popups
                                .iter()
                                .any(|&rect| x11::covers(rect, field.center())),
                        "stale_browser_target",
                    )?;
                    require(
                        browser_actions(can_click, can_type, can_key, field)
                            .contains(&input.kind())
                            || can_key
                                && field.editable()
                                && field.row["focused"] == true
                                && input.kind() == "key",
                        "unsupported_capability",
                    )
                };
                admit(at.field(input.target())?)?;
                // A page can re-render the published node on focus, input or an
                // unrelated mutation. Bind its current stable-identity node, then
                // re-prove that node below before anything is sent.
                let (field, replaced) = b.port.current_field(
                    &at.document,
                    &self.w,
                    id,
                    self.sequence,
                    at.field(input.target())?,
                )?;
                require(clipboard.is_none() || !replaced, "stale_browser_target")?;
                admit(&field)?;
                let field = &field;
                reresolved = replaced;
                b.port.trace_click_phase("projection_ms");
                if click {
                    x11::grabbed(&self.x, || {
                        let popups = x11::browser_surface(&self.x, &self.w)?;
                        require(
                            !popups.iter().any(|&rect| x11::covers(rect, field.center())),
                            "stale_browser_target",
                        )?;
                        if press.is_none() {
                            feedback = crate::cdp::ClickFeedback::for_field(
                                &self.x, &self.w, field, &popups,
                            );
                        }
                        Ok(())
                    })?;
                    b.port.trace_click_phase("surface_ms");
                    phase = "pre_hover";
                    // OwnedBrowser is admitted only by open_owned_browser with Placement::New.
                    b.port.trace_click_phase("hover_ms");
                    timed_proposal_hover(press.is_none(), || {
                        b.port.hover_control(&at.document, &self.w, field, || {
                            if let Some(press) = &mut press {
                                press.check()?;
                            }
                            let motion = hover_browser_field(&self.x, &self.w, field)?;
                            if let Some(press) = &mut press {
                                press.moved();
                            }
                            Ok(motion)
                        })
                    })?;
                    phase = "pre_reproject";
                    owned_cdp_deadline(&mut b.port)?;
                    let after = b
                        .port
                        .owned_fields(&at.document, &self.w, id, self.sequence)?;
                    require(
                        crate::cdp::hovered_control(field, &after),
                        "stale_browser_target",
                    )?;
                }
                phase = "pre_input";
                if let Some(press) = &mut press {
                    press.before_send(&self.x, &self.w)?;
                }
                let delivered = match &mut feedback {
                    Some(feedback) => b.port.owned_click_observed(
                        surface,
                        &at.document,
                        field,
                        &input,
                        next,
                        &mut attempted,
                        feedback,
                    ),
                    None => b.port.owned_input(
                        surface,
                        &at.document,
                        field,
                        &input,
                        next,
                        &mut attempted,
                    ),
                };
                match delivered {
                    Err(error) if attempted && error.code == "js_dialog_open" => {
                        phase = "post_dialog";
                        (b.port.dialog_opened(&at.document)?, None)
                    }
                    result => result?,
                }
            };
            phase = "post_epoch";
            if reresolved && effect.is_object() {
                effect["reresolved"] = json!(true);
            }
            if let Some(successor) = successor {
                let after_id = b.document_id(&successor)?;
                require(after_id != at.document_id, "rotated_document")?;
                effect["before_document_id"] = json!(at.document_id);
                effect["after_document_id"] = json!(after_id);
            }
            if clipboard.is_some() {
                effect["document_id"] = json!(at.document_id);
            }
            self.refresh()?;
            require((self.geometry, self.control) == epoch, "stale_frame")?;
            authority_live()?;
            self.control = next;
            // Only the issued node newly focused by this acknowledged click
            // carries the local facts. They ride beside the effect and never
            // change it.
            let facts = (effect == json!({"kind":"focused_control"}))
                .then(|| feedback.as_ref()?.evidence())
                .flatten();
            let mut reply = json!({"frame_id":id,"sequence":self.sequence,"target":input.target(),
                       "control_epoch":next,"effect":effect});
            if let Some(facts) = facts {
                reply["feedback"] = facts;
                bound_click_feedback(&mut reply);
            }
            Ok(json_output(reply))
        });
        if click {
            self.owned_browser
                .as_mut()
                .unwrap()
                .port
                .finish_click_trace();
        }
        self.finish_browser_input(result, attempted, click, phase)
    }

    fn finish_browser_input(
        &mut self,
        result: Result<Output>,
        attempted: bool,
        click: bool,
        phase: &str,
    ) -> Result<Output> {
        if attempted && let Err(error) = &result {
            self.uncertain = true;
            self.revoke();
            let mut fault = Fault::refuse("delivery_uncertain");
            if click {
                fault.detail.clone_from(&error.code);
                // Dispatch sets the press/release phase itself. A bare RPC
                // failure after an attempted input can never be pre-press.
                let phase = if phase.starts_with("pre_") {
                    "post_input"
                } else {
                    phase
                };
                let traced = click_fault(phase, error.clone()).detail;
                if traced.len() <= 64 && !traced.starts_with(&format!("{}_pre_", error.code)) {
                    fault.detail = traced;
                }
            }
            return Err(fault);
        }
        result.map_err(|mut fault| {
            if fault.rc == 2
                && matches!(
                    fault.code.as_str(),
                    "unproved_browser_popup" | "browser_tooltip_overlap" | "js_dialog_open"
                )
            {
                fault.detail = format!("{}_pre_input", fault.code);
                fault
            } else if click {
                click_fault(phase, fault)
            } else {
                fault
            }
        })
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
            let rows = fixture_targets(&snapshot)?;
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
        if (self.program.is_some() || self.owned_browser.is_some())
            && let Err(error) = &result
        {
            if error.code == CHILD_DEADLINE {
                self.revoke_publication();
            } else {
                self.revoke();
            }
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
        let started = Instant::now();
        authority_live()?;
        if self.owned_browser.is_some()
            && let Some(owned) = &mut self.owned
        {
            owned.sample_source_access();
        }
        if self.activation.is_none() {
            self.refresh()?;
            #[cfg(test)]
            tests::interpose(&tests::AFTER_CAPTURE_REFRESH);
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
            let result = editor.capture_probe(&w, &title, main, multiple, mode);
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
        let d = display.as_deref().map(deadline_display_lock).transpose()?;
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
                    let surface = (&b.profile, self.x.as_ref(), &w);
                    let (before, dialog) = timed("cdp", || {
                        let before = b
                            .port
                            .capture_document(surface, b.current_document.as_ref())?;
                        let dialog = b.port.check_owned_dialog(surface, &before)?;
                        Ok::<_, Fault>((before, dialog))
                    })?;
                    let world_revision = b.port.owned_world_revision();
                    let paint_before = if dialog.is_none() {
                        timed("cdp", || b.port.first_paint_pending(&before, &w))
                    } else {
                        PaintReadiness::default()
                    };
                    let mut paint = (false, false);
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
                            let paint_after = b.port.first_paint_pending(&before, &w);
                            let (before_held, after_held) =
                                (paint_before.document_pending, paint_after.document_pending);
                            paint = (
                                before_held && after_held,
                                before_held
                                    || after_held
                                    || paint_before.canvas_pending(&result.0, w.width)
                                    || paint_after.canvas_pending(&result.0, w.width),
                            );
                            b.port
                                .check_owned_document(surface.0, surface.1, surface.2, &before)?;
                        }
                        Ok::<_, Fault>(())
                    })?;
                    owned_document = Some((before, world_revision, paint));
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
        let d = display.as_deref().map(deadline_display_lock).transpose()?;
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
        if let (Some(b), Some((document, world_revision, (first_paint_pending, paint_pending)))) =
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
                first_paint_pending,
                paint_pending,
                popups: browser_popups,
                fields: None,
                tab_offer: None,
            });
        }
        if let Some(ax) = program_ax {
            self.program_edit.as_mut().unwrap().publication = Some(ProgramPublication {
                frame: f.frame_id.clone(),
                drawable: w.clone(),
                ax,
            });
        }
        let source = visual_rgb
            .as_ref()
            .and_then(|_| RasterSource::read(self, &f));
        if !passive && let Some(editor) = &mut self.editor {
            editor.publication = Some(f);
            editor.targets = None;
        } else if let (Some(visual), Some(rgb)) = (&mut self.visual, visual_rgb) {
            let window = window.map(|(revision, main, title, parent)| (revision, json!({
                "frame_id":f.frame_id,"active":w.xid,"main":main,"title":title,"parent":parent,
                "root_origin":[w.x,w.y],"size":[w.width,w.height],"dialog":w.xid != main
            })));
            self.raster_history
                .published(visual.publication.take(), &f, source, started);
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
        input: Option<RasterDispatch<'_, '_>>,
    ) -> Result<Output> {
        self.dispatch_checked(frame, g, focus, program_target, input, None)
    }

    fn dispatch_checked(
        &mut self,
        frame: &str,
        g: &Gesture,
        focus: Option<FocusProgram>,
        program_target: Option<ProgramTarget<'_>>,
        input: Option<RasterDispatch<'_, '_>>,
        mut press: Option<run_executor::ProgramPress<'_, '_>>,
    ) -> Result<Output> {
        // Even a refused hover can have moved the pointer without a new epoch.
        self.raster_history = RasterHistory::default();
        let (raster, mut wake, run_hover, guard, mut browser_press) = match input {
            Some(input) => {
                require(
                    std::ptr::eq(input.wake.x, self.x.as_ref()),
                    "display_peer_mismatch",
                )?;
                (
                    Some(input.proof),
                    Some(input.wake),
                    input.hover,
                    input.guard,
                    Some(input.browser_press),
                )
            }
            None => (None, None, None, None, None),
        };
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
                if self.owned_browser.is_some() && (!text.is_ascii() || text.contains('\t')) =>
            {
                browser_insert = Some(text.as_str());
                vec![]
            }
            Gesture::VisualText(text) if text.contains('\t') => {
                require(raster.is_some(), "literal_tab_unsupported")?;
                transfer = Some(text.as_str());
                vec![x11::chord(&self.x, &[0xffe3, 0x76])?]
            }
            Gesture::VisualText(text) => match x11::text(&self.x, text) {
                Err(e)
                    if e.code == "unsupported_key"
                        && !text.is_ascii()
                        && (crate::action::valid_text(text, false)
                            || raster.is_some() && crate::action::valid_visual_text(text)) =>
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
        let d = display.as_deref().map(deadline_display_lock).transpose()?;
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
            with_child_deadline(end, || {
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
                        if let Gesture::VisualText(text) = g
                            && text.contains('\n')
                        {
                            require(
                                receiver.text_receiver() != Some("single_line"),
                                "multiline_text_unsupported",
                            )?;
                        }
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
                            // Bind a named click receiver to the inventory it was
                            // issued from. Only a control new to this inventory
                            // can later stand in for a receiver that disappears.
                            let named = matches!(target, ProgramTarget::Click(_))
                                && matches!(g, Gesture::Click(..))
                                && receiver.view.name.as_deref().is_some_and(|n| !n.is_empty());
                            // The observed and the rechecked inventories both count:
                            // a control either already held is never a successor.
                            proof.successor_basis.replace(named.then(|| {
                                let observed = issued.ax.sample().ok().map(|s| &s.snapshot);
                                SuccessorBasis::new(
                                    observed.into_iter().chain(std::iter::once(current)),
                                    observed.is_some(),
                                )
                            }));
                            proof.receiver.replace(Some(receiver));
                        }
                    } else if ProgramEdit::ambiguous_editable(current) {
                        return Err(Fault::refuse("ax_ambiguous_target"));
                    } else if let Err(reason) = current.editable.as_ref() {
                        match reason.as_str() {
                            "ax_deadline" => proof.ax_fallback.set(Some("ax_deadline")),
                            "ax_tree_incomplete" => proof.ax_fallback.set(Some("ax_tree_incomplete")),
                            _ if spreadsheet => proof
                                .ax_fallback
                                .set(Some("ax_spreadsheet_editor_unavailable")),
                            // A bounded walk holds no AX witness for a cut subtree.
                            _ if !current.cut.is_empty() => {
                                proof.ax_fallback.set(Some("ax_tree_incomplete"))
                            }
                            _ => {}
                        }
                    } else if !current.cut.is_empty() {
                        proof.ax_fallback.set(Some("ax_tree_incomplete"));
                    }
                }
                authority_live()
            })
            .map_err(|error| match error.code.as_str() {
                CHILD_DEADLINE => Fault::refuse(crate::atspi::AX_DEADLINE),
                _ => error,
            })?;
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
                if matches!(g, Gesture::VisualText(text) if text.contains(['\n', '\t'])) {
                    require(
                        raster.is_some_and(|proof| {
                            proof.receiver.borrow().as_ref().is_some_and(|receiver| {
                                receiver.text_receiver() == Some("multiline")
                            })
                        }),
                        "multiline_text_receiver_unproved",
                    )?;
                }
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
        let program_click = self.program.as_ref().and_then(|_| raster?.program_click(g));
        let unbound_raster_click = raster.is_some_and(|proof| proof.unbound_click(g));
        let browser_path = self
            .owned_browser
            .as_ref()
            .and_then(|_| raster?.unbound_pointer_path(g));
        let raster_pixels = |region| {
            if browser_path.is_some() {
                ScopedBrowserPress::capture(&self.x, &self.w, region)
            } else {
                x11::captured_region(&self.x, &self.w, region)
            }
        };
        let browser_drag = focus.is_none()
            && browser_path.is_some()
            && matches!(g, Gesture::Pointer(PointerAction::Drag(..)));
        let stage_click =
            focus.is_none() && (program_click.is_some() || unbound_raster_click || browser_drag);
        let measure_hover = self.owned_browser.is_some() && run_hover.is_none();
        let mut pending = Vec::new();
        let mut hover_events = Some(&mut pending);
        let moved = Cell::new(false);
        // H0 (Lab only): a pure raster left click of a run whose plan opted
        // in, on an owned Program display that can host the strict observer.
        #[cfg(test)]
        let h0 = self.dead.h0.is_some()
            && stage_click
            && unbound_raster_click
            && matches!(g, Gesture::Click(..))
            && run_hover.is_some()
            && guard.is_some()
            && self.owned_browser.is_none()
            && d.is_some();
        // Like the activation recorder, it round-trips before the server grab.
        #[cfg(test)]
        let mut rest_recording = (h0 && self.dead.rest.is_some()).then(|| {
            x11::InputRecord::start_rest(|| d.as_ref().expect("display custody").observe_display())
        });
        #[cfg(test)]
        let mut rest_pixels = None;
        #[cfg(test)]
        let mut rested: Option<x11::rest::Certificate> = None;
        #[cfg(test)]
        let mut rest_markers = None;
        let mut dispatch_grabbed = |browser: Option<&OwnedBrowser>,
                                    mut staged: Option<_>,
                                    geometry: &mut u64,
                                    control: &mut u64,
                                    dead: &mut WatchedWindows| {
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
                require(guard.is_none() || popups.is_empty(), "stale_browser_target")?;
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
            let click_point = program_click.or(match *g {
                Gesture::Click(px, py) if self.program.is_some() || browser.is_some() => {
                    Some((px, py))
                }
                Gesture::Pointer(PointerAction::Drag(from, _)) if browser_drag => Some(from),
                _ => None,
            });
            let owned_hit = click_point
                .map(|(px, py)| x11::program_hit(&self.x, &self.w, px, py, owned))
                .transpose()?;
            let hit = match (g, &owned_hit) {
                (_, Some(hit)) => Some(hit.point),
                (Gesture::Click(px, py), None) => {
                    Some(x11::hit(&self.x, &self.w, *px, *py, owned)?)
                }
                _ => None,
            };
            let staged_right =
                stage_click && matches!(g, Gesture::Pointer(PointerAction::RightClick(_)));
            let pointer_input = match *g {
                Gesture::Pointer(action) if !staged_right => {
                    Some(x11::PointerInput::prepare(&self.x, &self.w, action, owned)?)
                }
                _ => None,
            };
            if let Some(proof) = raster {
                drain(&self.x, main, geometry, control, dead)?;
                let focused = x11::focus(&self.x, target)?;
                if browser.is_some() {
                    require(
                        x11::client_pid(&self.x, focused)? == Some(self.w.pid),
                        "foreign_receiver",
                    )?;
                }
                let probe = x11::input_idle(&self.x, focused)?;
                #[cfg(test)]
                let canvas_active = dead.canvas.is_some() || dead.rest.is_some();
                drain_observing(&self.x, main, (geometry, control, dead), |event| {
                    #[cfg(test)]
                    if canvas_active && canvas::own_crossing(event, &probe) {
                        return false;
                    }
                    // A probe's own focus notifications must not consume the grant.
                    !matches!(event, Event::FocusIn(e) | Event::FocusOut(e)
                        if matches!(e.mode, NotifyMode::GRAB | NotifyMode::UNGRAB)
                            && probe.contains(&e.sequence))
                })?;
                require(x11::focus(&self.x, target)? == focused, "stale_focus")?;
                let pointer = self.x.query_pointer(x11::root(&self.x))?.reply()?;
                if let Gesture::Pointer(action) = *g
                    && proof.receiver.borrow().is_none()
                    && !staged_right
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
                if let Some(guard) = guard {
                    use run_grounding::GuardPhase;
                    // This grab covers both the new search and the motion or
                    // press. No CDP or AX round trip may occur inside it.
                    let phase = match (staged.is_some(), g) {
                        (true, _) => GuardPhase::AfterHover,
                        (_, Gesture::Chord(_) | Gesture::VisualText(_)) => GuardPhase::Text,
                        _ => GuardPhase::BeforeMotion,
                    };
                    guard.recheck(&self.x, &self.w, browser.is_some(), focused, owned, phase)?;
                }
                let pixels = raster_pixels(proof.region)?;
                #[cfg(test)]
                if h0 && staged.is_none() {
                    rest_pixels = Some(pixels.clone());
                }
                if let Some(stage) = &mut staged {
                    let stage: &mut StagedRasterClick<'_> = stage;
                    require(
                        hit == Some(stage.point) && (pointer.root_x, pointer.root_y) == stage.point,
                        "input_state_changed",
                    )?;
                    require(owned_hit == stage.receiver, "stale_hover_receiver")?;
                    require(
                        owned_hit
                            .as_ref()
                            .map(|hit| hit.geometry(&self.x))
                            .transpose()?
                            == stage.geometry,
                        "stale_geometry",
                    )?;
                    let wait_remainder = stage.early
                        && (pixels != proof.before_rgb || !stage.baseline_matches(run_hover)?);
                    #[cfg(test)]
                    let wait_remainder = if let Some(canvas) = &mut dead.canvas {
                        let eligible = canvas.final_check(&self.x, &self.w, *geometry)?;
                        let expired = stage.until.is_none_or(|end| Instant::now() >= end);
                        wait_remainder || stage.early && (!eligible || expired)
                    } else {
                        wait_remainder
                    };
                    // The Run hover witness owns its subscription. Replace it
                    // under this grab before pressing, without another motion.
                    if stage.probe.take().is_some()
                        && let Some(hit) = owned_hit.as_ref()
                    {
                        let wake = wake.as_deref_mut().expect("staged raster wake");
                        wake.arm(hit);
                        #[cfg(test)]
                        if let Some(canvas) = &mut dead.canvas {
                            canvas.replace_probe(wake.damage.as_ref());
                        }
                    }
                    if wait_remainder {
                        stage.early = false;
                        return Ok((None, staged));
                    }
                    #[cfg(test)]
                    if let Some(lane) = &mut dead.overlap {
                        // Erratum 2. The whole pre-button R against the
                        // pre-hover baseline, under the grab of this press.
                        let clean = pixels == proof.before_rgb;
                        lane.hover_clean = Some(clean);
                        if lane.strict && !clean {
                            self.grant.take();
                            return Err(Fault::refuse(overlap::UNQUALIFIED));
                        }
                    }
                    #[cfg(test)]
                    if let Some(h2::Slot::Resume(held)) = &dead.h2
                        && pixels != held.baseline
                    {
                        // Erratum 2 on the staged successor: its real
                        // pre-button R against the baseline bound under the
                        // grab that authorized its own early motion.
                        self.grant.take();
                        return Err(Fault::refuse(overlap::UNQUALIFIED));
                    }
                    let mut positioned_click = program_click;
                    if let (Some(press), Some(path)) = (browser_press.as_deref_mut(), browser_path)
                    {
                        if !browser_drag {
                            press.point = run_grounding::BrowserRegion::press(
                                &self.x, &self.w, proof, path[0], &pixels,
                            )?;
                            if press.point.is_some() {
                                positioned_click = Some(path[0]);
                            }
                        }
                        press.scoped =
                            ScopedBrowserPress::arm(&self.x, &self.w, proof, path, &pixels)?;
                    }
                    proof.pre_input_rgb.replace(Some(pixels));
                    proof.positioned_program_click.set(positioned_click);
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
                (geometry, control, dead),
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
                let events = drain_events(&self.x, main, (geometry, control, dead), Some(a));
                a.probing = false;
                idle.and(events)?;
                a.valid()?;
            }
            require(*geometry == issued.0, "stale_geometry")?;
            require(*control == issued.1, "stale_focus")?;
            if let Some(run) = run_hover {
                run.window.check()?;
                require(
                    self.credits.contains(frame)
                        && self
                            .grant
                            .as_ref()
                            .is_some_and(|(id, at)| id == frame && *at == issued),
                    "stale_frame",
                )?;
            }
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
            // Validate before hover motion and resolve again under the second grab.
            let positioned_button = if staged_right {
                let mapping = self.x.get_pointer_mapping()?.reply()?.map;
                let button = mapping
                    .iter()
                    .position(|&logical| logical == 3)
                    .and_then(|i| u8::try_from(i + 1).ok())
                    .ok_or_else(|| Fault::refuse("unsupported_button"))?;
                Some(button)
            } else {
                staged.as_ref().map(|_| 1)
            };
            if run_hover.is_some()
                && let Some(condition) = &dead.run_region
            {
                condition.check(&self.x, &self.w)?;
            }
            #[cfg(test)]
            if dead.h2.is_some() && staged.is_none() {
                // Only a staged left click can stop at its motion or adopt one.
                require(
                    stage_click && !staged_right && run_hover.is_some(),
                    "unsupported_action",
                )?;
            }
            #[cfg(test)]
            let mut rest_delivery = None;
            #[cfg(test)]
            if h0 && staged.is_none() {
                let proof = raster.expect("staged raster proof");
                let pixels = rest_pixels.take().expect("pre-button region");
                let why = dead.rest.as_ref().and_then(|rest| rest.audit.invalid);
                // The bracket opens first: the server records everything
                // from here to the release. Then the tracker's own round
                // trips, every event their replies buffered, and the seal.
                let opened = (|| {
                    require(dead.rest.is_some(), "rest_unarmed")?;
                    let record = rest_recording
                        .take()
                        .ok_or_else(|| Fault::refuse("record_unavailable"))??;
                    let delivery =
                        record.begin(&self.x, &self.w, owned_hit.as_ref(), &strokes, owned)?;
                    require(pixels == proof.before_rgb, "rest_pixels")?;
                    dead.rest.as_mut().expect("armed rest").check(
                        &self.x,
                        &self.w,
                        owned_hit.as_ref(),
                        click_point.ok_or_else(|| Fault::refuse("rest_binding"))?,
                        proof.region,
                        *geometry,
                    )?;
                    Ok(delivery)
                })();
                let sealed = match opened {
                    Ok(delivery) => {
                        drain(&self.x, main, geometry, control, dead)?;
                        require(*geometry == issued.0, "stale_geometry")?;
                        require(*control == issued.1, "stale_focus")?;
                        let rest = dead.rest.as_mut().expect("armed rest");
                        rest.seal(&pixels)
                            .map(|certificate| (delivery, certificate))
                    }
                    Err(error) => Err(error),
                };
                match sealed {
                    Ok((delivery, certificate)) => {
                        // The whole pre-button R of this grab is the observed
                        // frame and the tracker's baseline at once.
                        proof.pre_input_rgb.replace(Some(pixels));
                        proof.positioned_program_click.set(program_click);
                        // No motion armed the settle wake. Arm it under this
                        // grab, before the press, as a staged click does: the
                        // F-to-G dwell and the last G readback keep their
                        // DAMAGE fence and wake on this reader.
                        if let Some(hit) = owned_hit.as_ref() {
                            wake.as_deref_mut().expect("staged raster wake").arm(hit);
                        }
                        rest_delivery = Some(delivery);
                        rested = Some(certificate);
                    }
                    Err(error) => {
                        // Withheld. The tracker ends here and the click takes
                        // the ordinary full staged hover below, if admissible.
                        let why = dead
                            .rest
                            .as_ref()
                            .and_then(|rest| rest.audit.invalid)
                            .or(why);
                        let audit = dead.rest.take().map(|mut rest| rest.retire(&self.x));
                        if let Some(lane) = dead.h0.as_mut() {
                            lane.record(json!({"credited":false,"withheld":error.code,
                                "why":why,"audit":audit}));
                        }
                    }
                }
            }
            #[cfg(test)]
            let positioned_button = if rested.is_some() {
                Some(1)
            } else {
                positioned_button
            };
            #[cfg(test)]
            let stage_click = stage_click && rested.is_none();
            if stage_click && staged.is_none() {
                let proof = raster.expect("staged raster proof");
                let (left, top, width, height) = proof.region;
                let pixel = click_point.filter(|&(px, py)| {
                    px.checked_sub(left).is_some_and(|x| x < width)
                        && py.checked_sub(top).is_some_and(|y| y < height)
                });
                #[cfg(test)]
                if let Some(h2::Slot::Resume(held)) = dead.h2.as_mut() {
                    // H2: adopt the one recorded move instead of moving. It
                    // stays bound to its receiver, point, geometry, region,
                    // grant generation and motion stamp, and is spent here
                    // whatever this guard finds.
                    let used = std::mem::replace(&mut held.used, true);
                    require(!used, "already_dispatched")?;
                    let run = run_hover.ok_or_else(|| Fault::refuse("stale_probe"))?;
                    run.window.check()?;
                    require(
                        run.motion == held.motion && issued == held.issued,
                        "stale_frame",
                    )?;
                    require(proof.region == held.region, "stale_target")?;
                    let pointer = self.x.query_pointer(x11::root(&self.x))?.reply()?;
                    require(
                        hit == Some(held.point) && (pointer.root_x, pointer.root_y) == held.point,
                        "input_state_changed",
                    )?;
                    require(owned_hit == held.receiver, "stale_hover_receiver")?;
                    let geometry = owned_hit
                        .as_ref()
                        .map(|hit| hit.geometry(&self.x))
                        .transpose()?;
                    require(geometry == held.geometry, "stale_geometry")?;
                    if pixel.is_some()
                        && let Some(hit) = owned_hit.as_ref()
                    {
                        wake.as_deref_mut().expect("staged raster wake").arm(hit);
                    }
                    // The hover window still starts at the real motion.
                    return Ok((
                        None,
                        Some(StagedRasterClick {
                            point: held.point,
                            receiver: owned_hit,
                            geometry,
                            probe: None,
                            until: Some(held.at + RASTER_STABILITY),
                            pending: Vec::new(),
                            early: false,
                        }),
                    ));
                }
                let probe = if let (Some(run), Some(pixel)) =
                    (run_hover, pixel.filter(|_| unbound_raster_click))
                {
                    x11::HoverQualification::arm(
                        &self.x,
                        &self.w,
                        pixel,
                        owned,
                        hover_events
                            .take()
                            .ok_or_else(|| Fault::refuse("already_dispatched"))?,
                        run.window,
                    )?
                } else {
                    None
                };
                let wake = wake.as_deref_mut().expect("staged raster wake");
                if probe.is_none()
                    && pixel.is_some()
                    && let Some(hit) = owned_hit.as_ref()
                {
                    wake.arm(hit);
                }
                #[cfg(test)]
                let probe = if let Some(canvas) = &mut dead.canvas {
                    let mut probe = probe.ok_or_else(|| Fault::refuse("canvas_coverage"))?;
                    canvas.bind(
                        &mut probe,
                        run_hover
                            .ok_or_else(|| Fault::refuse("stale_probe"))?
                            .motion,
                        *geometry,
                    )?;
                    Some(probe)
                } else {
                    probe
                };
                let stage = timed_proposal_hover(measure_hover, || {
                    StagedRasterClick::start(
                        wake,
                        hit.expect("witnessed raster click"),
                        owned_hit,
                        probe,
                        run_hover,
                        &moved,
                    )
                })?;
                #[cfg(test)]
                if let (Some(canvas), Some(probe)) = (&mut dead.canvas, &stage.probe) {
                    canvas.actual(probe);
                }
                #[cfg(test)]
                if matches!(dead.h2, Some(h2::Slot::Stage)) {
                    // H2: stop at the checked motion. Hand back what the
                    // hover witness had read and record the single-use move
                    // with the pre-hover R this grab just compared.
                    let mut stage = stage;
                    let run = run_hover.ok_or_else(|| Fault::refuse("stale_probe"))?;
                    let mut events = std::mem::take(&mut stage.pending);
                    if let Some(mut probe) = stage.probe.take() {
                        events.append(&mut probe.take_pending());
                    }
                    drain_pending(
                        &self.x,
                        main,
                        (&mut *geometry, &mut *control, &mut *dead),
                        events,
                        |_| true,
                    )?;
                    dead.h2 = Some(h2::Slot::Staged(Box::new(h2::Move {
                        point: stage.point,
                        receiver: stage.receiver.take(),
                        geometry: stage.geometry.take(),
                        issued,
                        region: proof.region,
                        baseline: proof.before_rgb.clone(),
                        motion: run.motion,
                        at: Instant::now(),
                        at_ns: crate::action::mono_ns(),
                        used: false,
                    })));
                    return Err(Fault::refuse(h2::STAGED));
                }
                return Ok((None, Some(stage)));
            }
            let delivery = recording
                .take()
                .map(|record| record?.begin(&self.x, &self.w, owned_hit.as_ref(), &strokes, owned))
                .transpose()?;
            #[cfg(test)]
            let delivery = rest_delivery.or(delivery);
            if let Some(press) = &mut press {
                require(self.credits.contains(frame), "stale_frame")?;
                press.check(&self.x, &self.w)?;
            }
            authority_live()?;
            if let Some(run) = run_hover {
                run.window.check()?;
            }
            #[cfg(test)]
            if let Some(canvas) = &mut dead.canvas {
                let stage = staged
                    .as_ref()
                    .ok_or_else(|| Fault::refuse("stale_probe"))?;
                require(positioned_button == Some(1), "unsupported_button")?;
                canvas.press(stage.early)?;
            }
            #[cfg(test)]
            if h0
                && staged.is_some()
                && dead.rest.is_none()
                && positioned_button == Some(1)
                && let (Some(hit), Some(pixel), Some(proof)) =
                    (owned_hit.as_ref(), click_point, raster)
            {
                // Arm under the grab of this staged press, before the press
                // and before any baseline: the guard above has just validated
                // the pointer on this hit.
                let armed =
                    x11::rest::Rest::arm(&self.x, &self.w, hit, pixel, proof.region, *geometry);
                let entry = match armed {
                    Ok(mut rest) => {
                        rest.pressed(1);
                        let generation = rest.audit.generation;
                        dead.rest = Some(Box::new(rest));
                        json!({"armed":true,"generation":generation})
                    }
                    Err(error) => json!({"armed":false,"reason":error.code}),
                };
                if let Some(lane) = dead.h0.as_mut() {
                    lane.record(entry);
                }
            }
            if guard.is_some() {
                // The private writer owns this credit. Leave room for proof
                // probes even when another caller still owns a frame.
                release(&mut self.credits, frame)?;
            }
            if browser_insert.is_some() {
                self.grant.take();
                return Ok((None, None));
            }
            if let Some(feedback) = self.click_feedback.as_mut() {
                // The passive crop of a legacy semantic click, under the grab
                // of its motion and press.
                feedback.guarded(&self.x, &self.w, true);
            }
            crate::ipc::proposal_input(|| {
                self.grant.take();
                attempted = true;
                #[cfg(test)]
                if rested.is_some() {
                    // H0: the pointer already rests on the hit. One checked
                    // press, one checked release and no motion.
                    dead.rest.as_mut().expect("armed rest").pressed(1);
                    pointer_events = Some(2);
                    let point = hit.expect("witnessed raster click");
                    rest_markers = Some(x11::rest::press_release(&self.x, 1, point)?);
                    return Ok(());
                }
                if let Some(pointer) = pointer_input {
                    // The staged approach is hover qualification. Count the committed gesture.
                    pointer_events = Some(pointer.event_count());
                    pointer.deliver(&self.x)?;
                } else if let Some(button) = positioned_button {
                    let press = x11::inject(&self.x, BUTTON_PRESS_EVENT, button, (0, 0));
                    press.and(x11::inject(&self.x, BUTTON_RELEASE_EVENT, button, (0, 0)))?;
                    if staged_right {
                        let pointer = self.x.query_pointer(x11::root(&self.x))?.reply()?;
                        require(u16::from(pointer.mask) == 0, "pointer_release_unproved")?;
                        pointer_events = Some(3);
                    }
                } else if let Some(pos) = hit {
                    x11::click_at(&self.x, pos)?;
                } else {
                    x11::deliver(&self.x, &strokes)?;
                }
                Ok(())
            })?;
            #[cfg(test)]
            {
                tests::interpose(&tests::BEFORE_XTEST_ACK);
                require(!tests::FAIL_XTEST_ACK.replace(false), "delivery_uncertain")?;
            }
            #[cfg(test)]
            let delivery = if rested.is_some() {
                // A bracket that cannot close leaves this press unproved.
                let delivery = delivery.ok_or_else(|| Fault::refuse("invalid_input_record"))?;
                Some(delivery.end(&self.x)?)
            } else {
                delivery.and_then(|delivery| delivery.end(&self.x).ok())
            };
            #[cfg(not(test))]
            let delivery = delivery.and_then(|delivery| delivery.end(&self.x).ok());
            if d.is_none() {
                x11::focus(&self.x, target)?;
            }
            Ok((delivery, None))
        };
        let mut dispatch = |mut staged: Option<_>| {
            if let Some(stage) = &mut staged {
                let stage: &mut StagedRasterClick<'_> = stage;
                let proof = raster.expect("staged raster proof");
                let waited = timed_proposal_hover(measure_hover, || {
                    stage.wait(
                        run_hover,
                        Some((proof, &mut || raster_pixels(proof.region))),
                    )
                });
                #[cfg(test)]
                if waited.is_ok()
                    && stage.early
                    && let Some(canvas) = &mut self.dead.canvas
                {
                    canvas.qualified();
                }
                // Replay events consumed by the hover witness even when the wait failed.
                drain_pending(
                    &self.x,
                    main,
                    (&mut self.geometry, &mut self.control, &mut self.dead),
                    std::mem::take(&mut stage.pending),
                    |_| true,
                )?;
                waited?;
                #[cfg(test)]
                tests::interpose(&tests::AFTER_RASTER_HOVER);
            }
            if raster.is_some()
                && let Some(browser) = &mut self.owned_browser
            {
                browser.port.clear_download_triggered();
                if staged.is_some() {
                    let at = browser
                        .publication
                        .as_ref()
                        .filter(|at| at.frame == frame)
                        .ok_or_else(|| Fault::refuse("stale_frame"))?;
                    #[cfg(test)]
                    tests::check_hover_document(staged.as_ref().is_some_and(|stage| stage.early))?;
                    // CDP may need Chrome's own X connection to complete.
                    owned_cdp_deadline(&mut browser.port)?;
                    browser.port.check_owned_document(
                        &browser.profile,
                        &self.x,
                        &self.w,
                        &at.document,
                    )?;
                    // Lab only. Observe the unbound proposal after hover, before
                    // the final grabbed baseline. Never offer this as readback.
                    #[cfg(test)]
                    if run_hover.is_none()
                        && focus.is_none()
                        && self.dead.overlap.is_none()
                        && let (Some(proof), Gesture::Click(x, y)) = (raster, g)
                        && proof.browser_readback.borrow().is_none()
                        && tests::CANVAS_VOTE.with_borrow(Option::is_some)
                    {
                        proof.canvas_probe.replace(crate::cdp::CanvasProbe::arm(
                            &mut browser.port,
                            &at.document,
                            &self.w,
                            (*x, *y),
                            proof.region,
                            &proof.before_rgb,
                        ));
                        // Even a withheld probe may have crossed a rotation.
                        owned_cdp_deadline(&mut browser.port)?;
                        browser.port.check_owned_document(
                            &browser.profile,
                            &self.x,
                            &self.w,
                            &at.document,
                        )?;
                    }
                    if guard.is_some() {
                        // Re-prove scale and the full applicable field policy
                        // after trusted motion, outside the final X grab.
                        let fields = browser.port.owned_fields(
                            &at.document,
                            &self.w,
                            frame,
                            self.sequence,
                        )?;
                        require(at.fields.as_ref() == Some(&fields), "stale_browser_target")?;
                        browser.port.check_owned_document(
                            &browser.profile,
                            &self.x,
                            &self.w,
                            &at.document,
                        )?;
                    }
                }
            }
            x11::grabbed(&self.x, || {
                dispatch_grabbed(
                    self.owned_browser.as_ref(),
                    staged,
                    &mut self.geometry,
                    &mut self.control,
                    &mut self.dead,
                )
            })
        };
        let outcome = dispatch(None).and_then(|(mut delivery, mut staged)| {
            while let Some(stage) = staged {
                (delivery, staged) = dispatch(Some(stage))?;
            }
            Ok(delivery)
        });
        if run_hover.is_some()
            && let Some(wake) = &mut wake
        {
            let sent = attempted && matches!(g, Gesture::Click(..) | Gesture::Pointer(_));
            // H0 requests no motion with its press. An uncertain delivery
            // reports one only when its own bracket saw or cannot exclude it.
            #[cfg(test)]
            let sent = sent && (rested.is_none() || outcome.as_ref().is_err_and(h0::moved));
            wake.run_motion = moved.get() || sent;
        }
        if moved.get() && outcome.is_err() {
            // A failed hover may have consumed authority events or changed the
            // visible receiver. Require a new publication before another action.
            self.grant.take();
        }
        #[cfg(test)]
        if let Some(h2::Slot::Staged(held)) = &mut self.dead.h2 {
            // As the ordinary dwell does: count from after UngrabServer.
            held.at = Instant::now();
        }
        let outcome = outcome.and_then(|outcome| {
            if let Some(text) = browser_insert {
                authority_live()?;
                let browser = self.owned_browser.as_mut().expect("owned browser");
                let readback = raster.expect("raster browser").browser_readback.borrow();
                crate::ipc::proposal_input(|| {
                    browser.port.insert_raster_text(
                        (&browser.profile, &self.x, &self.w),
                        readback.as_ref().expect("checked browser readback"),
                        text,
                        &mut attempted,
                    )
                })?;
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
        #[cfg(test)]
        if let (Some(certificate), Err(error)) = (&rested, &result) {
            // The sealed credit was not turned into a known click.
            if attempted && let Some(rest) = self.dead.rest.as_mut() {
                rest.invalidate("delivery");
            }
            if let Some(lane) = self.dead.h0.as_mut() {
                let outcome = if attempted { "uncertain" } else { "unsent" };
                lane.record(json!({"credited":false,outcome:error.code,"certificate":certificate}));
            }
        }
        #[cfg(test)]
        if result.is_err()
            && let Some(proof) = raster
        {
            proof.stop_canvas(self);
        }
        if attempted && result.is_err() {
            self.uncertain = true;
            self.revoke();
            return Err(Fault::refuse("delivery_uncertain"));
        }
        let delivery = result?;
        // H0: prove the bracket after ungrabbing X. Exactly this client's
        // checked press and release, the scoped receiver and source, and no
        // motion requested, delivered or raw. Anything less is not a known
        // click.
        #[cfg(test)]
        let (delivery, rest_proof) = match rested.take() {
            Some(certificate) => {
                let proved = delivery
                    .zip(rest_markers)
                    .ok_or_else(|| Fault::refuse("invalid_input_record"))
                    .and_then(|(delivery, markers)| delivery.prove_rest(markers));
                match proved {
                    Ok(record) => (None, Some((certificate, record))),
                    Err(error) => {
                        self.uncertain = true;
                        self.revoke();
                        if let Some(rest) = self.dead.rest.as_mut() {
                            rest.invalidate("delivery");
                        }
                        if h0::moved(&error)
                            && let Some(wake) = &mut wake
                        {
                            wake.run_motion = true;
                        }
                        if let Some(lane) = self.dead.h0.as_mut() {
                            lane.record(json!({"credited":false,"uncertain":error.code,
                                "certificate":certificate}));
                        }
                        return Err(Fault::refuse("delivery_uncertain"));
                    }
                }
            }
            None => (delivery, None),
        };
        self.control = issued.1 + 1;
        if let Some(feedback) = self.click_feedback.as_mut() {
            feedback.acknowledged();
        }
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
        if let Gesture::Paste(text) = g
            && let Some(source) = &self.clipboard
        {
            ack["clipboard_sha256"] = json!(frame::digest(text.as_bytes()));
            ack["clipboard_generation"] = json!(source.generation);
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
            #[cfg(test)]
            if let Some((certificate, record)) = &rest_proof {
                // The actual native events of this path, as the server
                // recorded them, and the rest witness that licensed it.
                ack["events"] = json!(record.requests);
                ack["rest"] = json!({"certificate":certificate,"record":record,"motion":false,
                    "released":true,"frame_id":frame,"issued":[issued.0, issued.1]});
                if let Some(wake) = &mut wake {
                    wake.run_motion = false;
                }
                if let Some(lane) = self.dead.h0.as_mut() {
                    lane.record(json!({"credited":true,"certificate":certificate,"record":record}));
                }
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
        Ok(json_output(ack))
    }

    fn advance_activation(&mut self) -> Result<bool> {
        self.holder.ai()?;
        let p = self.program.as_mut().unwrap();
        let a = self.activation.as_mut().unwrap();
        let mut d = deadline_display_lock(&p.display)?;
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
        let mut d = deadline_display_lock(&display)?;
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
        let d = deadline_display_lock(&display)?;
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
        Ok(json_output(
            json!({"focus":w.xid,"control_epoch":self.control}),
        ))
    }
    /// Describe the drawable this binding's latest frame shows.
    fn program_window(&mut self, frame: &str) -> Result<Output> {
        self.refresh()?;
        let p = self
            .program
            .as_ref()
            .ok_or_else(|| Fault::refuse("not_program"))?;
        let d = deadline_display_lock(&p.display)?;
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
        Ok(json_output(projection.clone()))
    }

    fn program_readback(&mut self, body: &str) -> Result<Output> {
        require(
            body.len() + PROGRAM_READBACK_PREFIX.len() <= crate::ipc::result_room(),
            "invalid_program_readback",
        )?;
        let query = match serde_json::from_str(body)? {
            ProgramReadbackQuery::Read(query) => query,
            ProgramReadbackQuery::Page(page) => return self.program_readback_page(page),
        };
        self.program_readback = None;
        let now = Instant::now();
        let remaining = query.deadline_ns.saturating_sub(crate::action::mono_ns());
        require(remaining > 0, CHILD_DEADLINE)?;
        let deadline = AuthorityDeadline::admit(Kind::Ordinary);
        let end = deadline.end().min(
            now + deadline
                .budget
                .scaled(5.0)
                .min(Duration::from_nanos(remaining)),
        );
        let _scope = deadline.limit_child(end).enter();
        authority_live()?;
        let frame = self
            .visual
            .as_ref()
            .and_then(|v| v.publication.as_ref())
            .map(|(f, _, _)| f.frame_id.clone())
            .ok_or_else(|| Fault::refuse("stale_frame"))?;
        let (window, _) = self.program_window(&frame)?;
        let w = &self.w;
        require(
            query.drawable == (w.xid, w.pid, w.start_time)
                && query.root_origin == (w.x, w.y)
                && query.size == (w.width, w.height)
                && window["main"] == query.main
                && window["parent"] == json!(query.parent)
                && window["title"] == query.title
                && x11::title(&self.x, w.xid)? == query.title,
            "stale_window",
        )?;
        let scope = run_ax::Scope {
            witness: w.clone(),
            title: query.title,
        };
        let access = self
            .program_edit
            .as_mut()
            .and_then(|edit| edit.raster_access.as_mut())
            .ok_or_else(|| Fault::refuse("ax_bridge_unavailable"))?;
        let readback = access.readback(&scope, query.kind, end)?;
        authority_live()?;
        require(
            self.program_window(&frame)?.0 == window
                && x11::title(&self.x, scope.witness.xid)? == scope.title,
            "stale_window",
        )?;
        let readback = serde_json::to_value(readback)?;
        let payload = serde_json::to_string(&readback)?;
        authority_live()?;
        if payload.len() <= crate::ipc::result_room() {
            return Ok(json_output(readback));
        }
        require(
            payload.len() <= PROGRAM_READBACK_LIMIT,
            "program_readback_extent",
        )?;
        let mut snapshot = ProgramReadbackSnapshot {
            token: token()?,
            window,
            end,
            payload,
            next: 0,
        };
        let page = snapshot.page();
        authority_live()?;
        self.program_readback = Some(snapshot);
        Ok(json_output(page))
    }

    fn program_readback_page(&mut self, page: ProgramReadbackPage) -> Result<Output> {
        require(
            self.program_readback.as_ref().is_some_and(|snapshot| {
                (snapshot.token.as_str(), snapshot.next) == (page.token.as_str(), page.offset)
            }),
            "stale_program_readback",
        )?;
        let mut snapshot = self.program_readback.take().unwrap();
        let deadline = AuthorityDeadline::admit(Kind::Ordinary).limit_child(snapshot.end);
        let _scope = deadline.enter();
        authority_live()?;
        let frame = snapshot.window["frame_id"].as_str().unwrap();
        let (window, _) = self.program_window(frame)?;
        require(
            window == snapshot.window && window["title"] == x11::title(&self.x, self.w.xid)?,
            "stale_window",
        )?;
        let result = snapshot.page();
        authority_live()?;
        if snapshot.next < snapshot.payload.len() {
            self.program_readback = Some(snapshot);
        }
        Ok(json_output(result))
    }

    fn program_editable(&mut self, frame: &str) -> Result<Output> {
        self.holder.ai()?;
        let (window, _) = self.program_window(frame)?;
        require(
            self.grant.as_ref().is_some_and(|(id, _)| id == frame),
            "stale_frame",
        )?;
        x11::unobscured(&self.x, &self.w)?;
        let mut view = self
            .program_edit
            .as_ref()
            .and_then(|edit| edit.view(frame, &self.w, self.main()))
            .unwrap_or_else(|| {
                let raster = self.program_edit.is_none();
                json!({"status":"unavailable","frame_id":frame,
                "ax_readiness":"unavailable","reason":"ax_bridge_unavailable",
                "raster_input":{"pointer":raster,"key":raster,"text":raster}})
            });
        if view["raster_input"]["text"] == true
            && let Some(edit) = &self.program_edit
            && let Some((publication, access)) =
                edit.publication.as_ref().zip(edit.raster_access.as_ref())
            && let Ok(snapshot) = publication.snapshot()
            && let Ok(editable) = &snapshot.editable
            && editable.focused
        {
            let gesture = Gesture::VisualText(String::new());
            let target = RasterTargetView::from(ProgramTarget::Editable(editable), snapshot)?;
            let title = x11::title(&self.x, self.w.xid)?;
            if let Ok(receiver) =
                access.receiver(&self.w, &title, &target, Some(editable.object()), &gesture)
                && let Some(kind) = receiver.text_receiver()
            {
                require(
                    self.program_window(frame)?.0 == window
                        && x11::title(&self.x, self.w.xid)? == title,
                    "stale_frame",
                )?;
                view["text_receiver"] = json!(kind);
            }
        }
        if let Some(edit) = &self.program_edit
            && let Some(insert) = &edit.last_insert
            && insert.drawable == self.w
            && insert.control_epoch == self.control
            && let Some(access) = &edit.raster_access
        {
            let title = x11::title(&self.x, self.w.xid)?;
            let readback = access.insert_readback(&self.w, &title, &insert.receiver);
            let witness =
                raster_ax::insert_witness(frame, Some(&insert.receiver), readback.as_ref());
            require(
                self.program_window(frame)?.0 == window
                    && self.grant.as_ref().is_some_and(|(id, _)| id == frame)
                    && x11::title(&self.x, self.w.xid)? == title,
                "stale_frame",
            )?;
            x11::unobscured(&self.x, &self.w)?;
            authority_live()?;
            view["insert_readback"] = witness;
            if serde_json::to_vec(&view)?.len() > crate::ipc::result_room() {
                view.as_object_mut().unwrap().remove("insert_readback");
            }
        }
        Ok(json_output(view))
    }

    fn recheck_program_insert(
        &mut self,
        source: &Witness,
        epochs: (u64, u64),
        revision: Option<u64>,
    ) -> Result<()> {
        self.refresh()?;
        self.holder.ai()?;
        require(
            &self.w == source
                && (self.geometry, self.control) == epochs
                && revision == self.program.as_ref().map(|p| p.focus.0),
            "unjoined_effect",
        )?;
        x11::unobscured(&self.x, &self.w)
    }
}
struct Live {
    run_owner: crate::run_reactor::Owner,
    display: u16,
    pid: u32,
    start_time: u64,
    xid: u32,
    provider: bool,
    owned: bool,
    private_display: bool,
    group: Option<rustix::process::Pid>,
    binding: Arc<AuthorityLock<Binding>>,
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
                run_owner: crate::run_reactor::Owner::default(),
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
                binding: Arc::new(AuthorityLock::new(b)),
            },
        );
        json_output(info)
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
    fn require_display_available(&self, n: u16) -> Result<()> {
        require(
            !self
                .pending
                .values()
                .any(|p| p.env.blocks_display(n, p.remove_staging)),
            "cleanup_pending",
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
        self.require_display_available(n)?;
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
                    let mut b = entry.binding.try_lock().map_err(try_lock_fault)?;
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
                        let e = open_fault(e);
                        let _cleanup = open_cleanup_scope();
                        Err((e, owned.rollback(), "browser_launch"))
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
                                let e = open_fault(e);
                                let view_owner = view.owner.take();
                                let cleanup =
                                    cleanup_failed_open_with(&mut owned, &x, &w, &e, || {
                                        drop(view_owner);
                                    });
                                Err((e, cleanup, "cdp_attach"))
                            }
                        }
                    }
                };
                match outcome {
                    Ok((x, w, info)) => (x, w, info, Some(owned)),
                    Err((mut e, Ok(_), stage)) => {
                        if e.code == "deadline" {
                            e.detail = json!({
                                "stage": stage,
                                "reason": e.code,
                                "exit_status": null,
                                "rollback_proved": true,
                            })
                            .to_string();
                        }
                        return Err(e);
                    }
                    Err((e, Err(clean), _)) => {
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
        let local = q.initial_url.starts_with("file:");
        if local {
            require(q.profile_mode == "fresh", "unsupported_browser_url")?;
        } else {
            crate::cdp::browser_url(&q.initial_url)?;
        }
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
        self.require_display_available(n)?;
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
        let local_document = local
            .then(|| crate::cdp::LocalDocument::open(&q.initial_url))
            .transpose()?;
        let initial_url = if local { "about:blank" } else { &q.initial_url };
        let id = token()?;
        let mut owned = Owned::new(&self.work, n)?;
        let mut port = None;
        let outcome = match timed("launch", || {
            owned.open_owned_browser(
                source,
                initial_url,
                &screen,
                &q.executable_identity,
                &mut port,
                q.secrets_access.unwrap_or(true),
                // The session bus a caller named is not passed on for a seeded profile.
                q.secrets_bus.filter(|_| !seeded),
                seeded,
            )
        })
        .map_err(open_fault)
        {
            Err(e) => {
                drop(port.take());
                let _cleanup = open_cleanup_scope();
                Err((e, owned.rollback()))
            }
            Ok((x, w, profile, mut info, mut clone)) => {
                let check = (|| {
                    watch(&x, w.xid)?;
                    require_child_room(crate::cdp::OWNED_READY_ROOM)?;
                    x.set_input_focus(InputFocus::PARENT, w.xid, x11rb::CURRENT_TIME)?
                        .check()?;
                    let mut port = port.ok_or_else(|| Fault::runtime("missing CDP pipe"))?;
                    timed("cdp", || {
                        port.owned_ready(&profile, &x, &w, initial_url)?;
                        if let Some(document) = local_document {
                            port.open_local_document((&profile, &x, &w), document)?;
                        }
                        Ok::<_, Fault>(())
                    })?;
                    authority_live()?;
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
                    #[cfg(test)]
                    if let Some(ready) = AUDISS39_BROWSER_READY.take() {
                        ready();
                    }
                    if open_deadline().is_some() {
                        authority_live()?;
                    }
                    Ok(port)
                })()
                .map_err(open_fault);
                match check {
                    Ok(port) => Ok((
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
                    )),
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
        let _scope = AuthorityDeadline::admit(Kind::Ordinary).enter();
        require(crate::action::valid_id(&q.run), "invalid_run")?;
        require(
            q.executable_identity.is_none()
                || (matches!(&q.placement, Placement::New { .. }) && q.seeds.is_none()),
            "invalid_arguments",
        )?;
        let n = x11::display_number(q.display())?;
        self.require_display_available(n)?;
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
                    .map_err(try_lock_fault)?;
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
                    watch(x, main.xid).map_err(|error| {
                        if q.executable_identity.is_some() && error.code == "stale_target" {
                            Fault::refuse("window_unproved")
                        } else {
                            error
                        }
                    })?;
                    let process_root = if q.executable_identity.is_some() {
                        let pid = group.as_raw_pid() as u32;
                        let birth = x11::start(pid)?;
                        require(
                            info["app"]["pid"] == pid
                                && info["app"]["start_time"] == birth
                                && x11::descends_from(main.pid, (pid, birth)),
                            "stale_process",
                        )?;
                        Some((pid, birth))
                    } else {
                        None
                    };
                    let (x, main, display, group, info) = opened;
                    let mut program = Program {
                        display,
                        group,
                        process_root,
                        main,
                        focus: (0, 0),
                        path: vec![],
                    };
                    program.focus = if process_root.is_some() {
                        dead.start_program(&x, &program)?
                    } else {
                        let d = deadline_display_lock(&program.display)?;
                        (d.revision, d.focus)
                    };
                    authority_live()?;
                    Ok((x, program, dead, info))
                })
        })
        .map_err(open_fault);
        let (x, program, dead, mut info) = match opened {
            Ok(opened) => opened,
            Err(e) => {
                let _cleanup = open_cleanup_scope();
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
                last_insert: None,
            };
            edit.opening().project(&mut info);
            edit
        });
        let mut b = Binding::new(x, program.main.clone(), Some(owned));
        b.dead = dead;
        b.program_edit = program_edit;
        b.program = Some(program);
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
                e.binding.try_lock().map_err(try_lock_fault)?.holder.ai()?;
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
        if browser.is_none() && ax.is_none() && b.provider.is_none() && b.viewer.is_none() {
            b.receiver = custody::Receiver::take(&format!(":{n}"), &xauthority, &b)?;
        }
        b.browser = browser;
        b.ax = ax;
        Ok(self.publish(n, b, info, id))
    }
    #[cfg(test)]
    pub(crate) fn browser_fixture<T>(
        &self,
        id: &str,
        work: impl FnOnce(&mut ProfilePort) -> T,
    ) -> Result<(T, bool, bool)> {
        let mut b = self.binding(id)?;
        let port = &mut b
            .owned_browser
            .as_mut()
            .expect("owned browser fixture")
            .port;
        Ok((work(port), b.uncertain, b.grant.is_some()))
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
            Profiles { app, user_data_dir } => Ok(json_output(crate::profile::discover(
                app.as_deref(),
                user_data_dir.as_deref(),
            )?)),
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
                let n = x11::display_number(&display)?;
                self.require_display_available(n)?;
                self.admit_owned()?;
                require(self.live.len() < 8, "session_limit")?;
                let id = token()?;
                let mut owned = Owned::new(&self.work, n)?;
                let mut port = None;
                let outcome = match owned.open_fixture(&url, &mut port) {
                    Err(e) => {
                        drop(port.take());
                        let e = open_fault(e);
                        let _cleanup = open_cleanup_scope();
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
                                let e = open_fault(e);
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
                let n = x11::display_number(&display)?;
                self.require_display_available(n)?;
                self.admit_owned()?;
                require(self.live.len() < 8, "session_limit")?;
                require(seed.len() <= 4096, "invalid_seed")?;
                let id = token()?;
                let mut owned = Owned::new(&self.work, n)?;
                let opened = owned
                    .open(&seed)
                    .and_then(|(x, w, v)| {
                        watch(&x, w.xid)?;
                        authority_live()?;
                        Ok((x, w, v))
                    })
                    .map_err(open_fault);
                match opened {
                    Ok((x, w, info)) => {
                        Ok(self.publish(n, Binding::new(x, w, Some(owned)), info, id))
                    }
                    Err(e) => {
                        let _cleanup = open_cleanup_scope();
                        match owned.rollback() {
                            Ok(receipt) => Err(Fault {
                                detail: receipt.to_string(),
                                ..e
                            }),
                            Err(clean) => {
                                self.keep_custody(id, owned, true, None);
                                Err(Fault::cleanup(clean))
                            }
                        }
                    }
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
                if b.receiver.is_some() {
                    status["receiver"] = b.receiver_status().inspect_err(|_| b.uncertain = true)?;
                }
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
                Ok(json_output(status))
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
                if matches!(chord.as_str(), "Up" | "Down") {
                    let mut b = self.binding(&session)?;
                    require(b.receiver.is_some(), "unsupported_chord")?;
                    return b.receiver_key(&frame, chord == "Down");
                }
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
                if let Some(receiver) = &mut b.receiver {
                    return receiver.cancel(&frame);
                }
                require(
                    b.grant.as_ref().is_some_and(|(id, _)| id == &frame),
                    "already_terminal",
                )?;
                // Ending one observation does not revoke the session's copied selection.
                b.revoke_publication();
                Ok(json_output(json!({"cancelled":frame})))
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
                binding.try_lock().map_err(try_lock_fault)?
            } else {
                deadline_lock(&binding)?
            };
            authority_live()?;
            if let Observation::ProgramReadback(body) = &kind {
                // The tagged frame string retains the existing ProgramWindow transport.
                return b.program_readback(body);
            }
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
                return b.ground_publication(id).map(json_output);
            }
            if let Observation::Fixture(frame, read) = &kind {
                let view = b.fixture_read(*frame, read)?;
                authority_live()?;
                return Ok(json_output(view));
            }
            if let Observation::OwnedBrowser(frame) = &kind {
                return b.browser_observe(frame).map(json_output);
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
                        json_output(widget)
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
            require(!b.retired, "retired_session")?;
            require(!b.uncertain, "delivery_uncertain")?;
            if kind == Observation::Profile {
                b.refresh()?;
                let before = (b.geometry, b.control);
                let projection = b.project()?;
                b.refresh()?;
                same_publication(before, (b.geometry, b.control))?;
                authority_live()?;
                return Ok(json_output(projection));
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
                return Ok(json_output(view));
            }
            require(b.profile.is_none(), "observation_only")?;
            let Binding { x, w, browser, .. } = &mut *b;
            let browser = browser
                .as_mut()
                .ok_or_else(|| Fault::refuse("browser_required"))?;
            require_child_room(Duration::from_secs(2))?;
            let view = browser.observe(x, w)?;
            authority_live()?;
            Ok(json_output(view))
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
            Ok(json_output(json!({"released":frame})))
        })
    }
    fn binding(&self, id: &str) -> Result<AuthorityGuard<'_, Binding>> {
        self.live
            .get(id)
            .ok_or_else(|| Fault::refuse("retired_session"))?
            .binding
            .try_lock()
            .map_err(try_lock_fault)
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
        if let Some(binding) = self.live.get(session)
            && let Ok(mut b) = binding.binding.lock()
        {
            b.uncertain = true;
            b.revoke();
        }
    }
    pub(crate) fn close(&mut self, s: &str, owned: bool, epoch: Option<u64>) -> Result<Output> {
        // Custody recovery and a checked close outlive an ordinary work cutoff.
        // In that case avoid graceful profile notification on the expiring X11 lane.
        let expired = authority_live().is_err();
        let failed_open = open_cleanup_scope();
        let _scope = failed_open
            .is_none()
            .then(|| DeadlineGuard(DEADLINE.replace(None)));
        if let Some(retired) = self.retired.iter().find(|item| item.session == s) {
            require(retired.owned == owned, "wrong_custody")?;
            if let Some(epoch) = epoch {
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
                require(epoch_at_close == epoch, "stale_lease")?;
            }
            return retired.receipt.clone().map(json_output);
        }
        if let Some(pending) = self.pending.get(s) {
            require(owned, "wrong_custody")?;
            if epoch.is_some() {
                require(pending.close_epoch == epoch, "stale_lease")?;
            }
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
                return receipt.map(json_output);
            }
            return self.remember_close(s, true, pending.close_epoch, receipt);
        }
        let entry = self
            .live
            .get(s)
            .ok_or_else(|| Fault::refuse("retired_session"))?;
        require(entry.owned == owned, "wrong_custody")?;
        // Teardown can recover custody from a poisoned binding without reopening it to input.
        let (mut b, poisoned) = match entry.binding.try_lock() {
            Ok(b) => (b, false),
            Err(TryLockError::Poisoned(error)) => (error.into_inner(), true),
            Err(TryLockError::WouldBlock) => return Err(Fault::refuse("session_busy")),
        };
        require(b.owned.is_some() == owned, "wrong_custody")?;
        if let Some(epoch) = epoch {
            let holder = b.holder_name();
            require(
                (holder == "ai" || (!owned && holder == "fenced")) && b.control == epoch,
                "stale_lease",
            )?;
        }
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
            let result = if failed_open.is_some() || poisoned || (expired && env.is_profile()) {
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
                let remove_staging = failed_open.is_some() || env.is_profile() || env.is_program();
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
        receipt.map(json_output)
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
        Ok(json_output(json!({"targets":table,"observation":proof})))
    }
}
pub(crate) struct Job {
    ledger: Arc<Ledger>,
    binding: Option<Arc<AuthorityLock<Binding>>>,
    host: String,
    deadline: AuthorityDeadline,
}

fn bound_click_feedback(reply: &mut Value) {
    // IPC attaches Browser timing after the CDP stage finishes. Reserve space
    // for the aggregated stages. Program timing is already in the terminal.
    const BROWSER_TIMING_ROOM: usize = 4096;
    let browser = reply.get("feedback").is_some();
    if !browser && reply["terminal"].get("feedback").is_none() {
        return;
    }
    let reserve = if browser { BROWSER_TIMING_ROOM } else { 0 };
    let room = crate::ipc::result_room().saturating_sub(reserve);
    if serde_json::to_vec(reply).is_ok_and(|bytes| bytes.len() <= room) {
        return;
    }
    let record = if browser {
        reply
    } else {
        &mut reply["terminal"]
    };
    record.as_object_mut().unwrap().remove("feedback");
}

fn bound_editable_reply(reply: &mut Value) -> Result<()> {
    if reply["terminal"]["effect"].get("editable").is_some()
        && serde_json::to_vec(reply)?.len() > crate::ipc::result_room()
    {
        let effect = reply["terminal"]["effect"].as_object_mut().unwrap();
        if effect.contains_key("insert_readback") {
            effect.remove("editable");
            if serde_json::to_vec(reply)?.len() <= crate::ipc::result_room() {
                return Ok(());
            }
        }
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
        #[cfg(test)]
        tests::interpose(&tests::AFTER_JOB_LOCK);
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
            return Ok(json_output(answer(t)?));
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
        if crate::ipc::has_proposal_control() {
            require(raster, "unsupported_action")?;
        }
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
        }
        bound_click_feedback(&mut reply);
        if reply["terminal"].get("_native_timing").is_some()
            && serde_json::to_vec(&reply)?.len() > crate::ipc::result_room()
        {
            reply["terminal"]
                .as_object_mut()
                .unwrap()
                .remove("_native_timing");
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
        Ok(json_output(reply))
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
/// Native target producers supply a stable per-surface id, a rectangle in full-frame
/// pixels (top-left origin), explicit booleans for actionability, visibility and
/// enabled state, and bounded display text. A CDP box exists only for a visible node.
fn fixture_targets(snapshot: &Value) -> Result<Vec<Value>> {
    let rows = snapshot["elements"]
        .as_array()
        .ok_or_else(|| Fault::refuse("invalid_ground_targets"))?;
    rows.iter()
        .map(|row| {
            let invalid = || Fault::refuse("invalid_ground_targets");
            let id = row["id"].as_str().ok_or_else(invalid)?;
            let role = row["role"].as_str().ok_or_else(invalid)?;
            let name = row["name"].as_str().ok_or_else(invalid)?;
            let states = row["states"].as_object().ok_or_else(invalid)?;
            // In CDP an absent disabled property reports null.
            Ok(json!({
                "id": id, "role": role, "name": name.trim(), "bbox": row["box"],
                "actionable": row["actionable"] == true || role == "switch",
                "states": {
                    "enabled": states.get("enabled") != Some(&Value::Bool(false)),
                    "visible": true, "focused": row["focused"] == true,
                    "checked": states.get("checked"), "expanded": states.get("expanded"),
                    "selected": states.get("selected"),
                },
                "value_len": row["value_len"],
                "purpose": (role == "combobox").then_some("form-choice"),
            }))
        })
        .collect()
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
    // Held before and after the pixel capture.
    first_paint_pending: bool,
    // Held before or after the pixel capture.
    paint_pending: bool,
    popups: Vec<x11::SurfaceRect>,
    fields: Option<Vec<BrowserField>>,
    tab_offer: Option<crate::cdp::TabOffer>,
}

impl BrowserPublication {
    fn field(&self, id: &str) -> Result<&BrowserField> {
        self.fields
            .as_ref()
            .and_then(|fields| fields.iter().find(|field| field.row["id"] == id))
            .ok_or_else(|| Fault::refuse("stale_browser_target"))
    }
}

fn hover_browser_field(x: &X, w: &Witness, field: &BrowserField) -> Result<x11::HoverMotion> {
    let center = field.center();
    let motion = x11::owned_hover_motion(x, w, center, authority_live)?;
    if motion == x11::HoverMotion::X11
        || x.extension_information(x11rb::protocol::xtest::X11_EXTENSION_NAME)?
            .is_none()
    {
        return Ok(motion);
    }

    // XTEST needs a position change to wake the armed pointer listener.
    // Stay inside the field and clear of any owned popup on the way back.
    let [cx, cy] = center;
    let adjacent = x11::grabbed(x, || {
        let popups = x11::browser_surface(x, w)?;
        Ok([[cx + 1, cy], [cx - 1, cy], [cx, cy + 1], [cx, cy - 1]]
            .into_iter()
            .find(|&point| {
                x11::covers(field.bounds(), point)
                    && !popups.iter().any(|&popup| x11::covers(popup, point))
            }))
    })?;
    if let Some(point) = adjacent {
        x11::owned_hover_motion(x, w, point, authority_live)?;
        x11::owned_hover_motion(x, w, center, authority_live)
    } else {
        Ok(motion)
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
/// The issued publication's crop of one semantic click target's exact extent.
/// An extent that is clipped, unbounded or no longer issued yields no facts.
fn program_click_feedback(
    b: &Binding,
    target: ProgramTarget<'_>,
    before: &Frame,
    pixels: &[u8],
) -> Option<crate::cdp::ClickFeedback> {
    let publication = b
        .program_edit
        .as_ref()?
        .publication
        .as_ref()
        .filter(|view| view.frame == before.frame_id && view.drawable == b.w)?;
    let (x, y, w, h) = RasterTargetView::from(target, publication.snapshot().ok()?)
        .ok()?
        .bounds;
    let edge = |value: i32| u16::try_from(value).ok();
    let region = (edge(x)?, edge(y)?, edge(w)?, edge(h)?);
    let (width, height) = (usize::from(region.2), usize::from(region.3));
    let inside = region.0.checked_add(region.2)? <= before.width
        && region.1.checked_add(region.3)? <= before.height
        && pixels.len() == usize::from(before.width) * usize::from(before.height) * 3;
    if !inside || width * height == 0 || width * height > crate::cdp::ClickFeedback::PIXELS {
        return None;
    }
    let cold = crop(pixels, before.width, region)
        .flatten()
        .copied()
        .collect();
    crate::cdp::ClickFeedback::new(region, cold, None)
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
    use super::{Fault, Instant, RasterTargetView, Result, Witness, require, x11};
    use crate::{
        atspi::{self, ProgramAccess, call},
        ipc,
    };
    use atspi_common::{CoordType, ObjectRefOwned, Role, State, StateSet};
    use serde_json::{Value, json};
    use std::{
        collections::{HashMap, VecDeque},
        path::PathBuf,
    };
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
    const NULL: &str = "/org/a11y/atspi/null";

    pub(super) struct Access {
        runtime: Runtime,
        socket: PathBuf,
        bus: (u32, u64),
        registry: (u32, u64),
        image: crate::environment::FileIdentity,
        readback: Option<atspi::run_ax::Reader>,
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

    pub(super) struct InsertReadback {
        pub(super) editable: super::RasterEditable,
        bounds: atspi::run_ax::Bounds,
    }

    impl InsertReadback {
        pub(super) fn editable_view(&self, frame: &str) -> Value {
            json!({"status":"available","frame_id":frame,"element_id":super::Editable::element_id(frame),
                "bounds":self.bounds,"enabled":true,"visible":true,"focused":true,
                "text":self.editable.text,"caret":self.editable.caret,"selection":null})
        }
    }

    impl Receiver {
        pub(super) fn text_receiver(&self) -> Option<&'static str> {
            if !self.view.focused || !self.states.contains(State::Editable) {
                return None;
            }
            match (
                self.states.contains(State::SingleLine),
                self.states.contains(State::MultiLine),
            ) {
                (true, false) => Some("single_line"),
                (false, true) => Some("multiline"),
                _ => None,
            }
        }

        pub(super) fn insert_scope<'a>(
            &'a self,
            edit: &'a super::RasterEditable,
        ) -> atspi::InsertScope<'a> {
            let id = &self.identity;
            atspi::InsertScope {
                receiver: (&id.registry, &id.app, &id.window, &id.path),
                value: (&edit.text, edit.caret),
            }
        }

        pub(super) fn same_object(&self, after: &Self) -> bool {
            self.identity == after.identity && self.view.same_widget(&after.view)
        }

        /// A different live object in the same application window and bus.
        pub(super) fn succeeds(&self, issued: &Self) -> bool {
            let (a, b) = (&self.identity, &issued.identity);
            (&a.bus, &a.registry, &a.app, &a.window) == (&b.bus, &b.registry, &b.app, &b.window)
                && a.path != b.path
                && !issued.view.same_widget(&self.view)
        }

        pub(super) fn path(&self) -> &str {
            &self.identity.path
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

    pub(super) fn insert_receiver_changed(code: &str) -> bool {
        matches!(
            code,
            CHANGED
                | "ax_bus_mismatch"
                | "ax_owner_mismatch"
                | "ax_peer_mismatch"
                | "ax_registry_mismatch"
                | "ax_ambiguous_window"
                | "stale_process"
        )
    }

    pub(super) fn insert_witness(
        frame_id: &str,
        receiver: Option<&Receiver>,
        sample: std::result::Result<&InsertReadback, &Fault>,
    ) -> Value {
        match (receiver, sample) {
            (Some(receiver), Ok(sample)) => {
                let id = &receiver.identity;
                let identity = json!([
                    id.bus,
                    id.registry,
                    id.app,
                    id.window,
                    id.path,
                    id.role as u32
                ]);
                json!({"frame_id":frame_id,
                    "receiver_sha256":super::frame::digest(identity.to_string().as_bytes()),
                    "value_sha256":super::frame::digest(sample.editable.text.as_bytes()),
                    "caret":sample.editable.caret})
            }
            (_, Err(error)) if insert_receiver_changed(&error.code) => {
                json!({"frame_id":frame_id,"reason":"ax_edit_receiver_changed"})
            }
            _ => json!({"frame_id":frame_id,"reason":"ax_edit_readback_unavailable"}),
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

    pub(super) fn control_role(role: Role) -> Option<&'static str> {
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
        surface: (i32, i32, i32, i32),
    ) -> Result<(String, Role, StateSet, &'static str)> {
        let coords = (point.0, point.1, CoordType::Window as u32);
        let mut hits = vec![window.to_owned()];
        loop {
            let path = hits.last().unwrap();
            let interfaces: Vec<String> = call(bus, app, path, ACC, "GetInterfaces", &()).await?;
            if !interfaces.iter().any(|name| name == COMPONENT) {
                break;
            }
            let node: ObjectRefOwned =
                call(bus, app, path, COMPONENT, "GetAccessibleAtPoint", &coords).await?;
            if node.is_null() || node.path_as_str() == NULL {
                break;
            }
            require(node.name_as_str() == Some(app), CHANGED)?;
            if node.path_as_str() == path {
                break;
            }
            require(
                hits.len() <= atspi::PROGRAM_WALK_DEPTH
                    && !hits.iter().any(|path| path == node.path_as_str()),
                CHANGED,
            )?;
            hits.push(node.path_as_str().into());
        }
        let route = in_window(bus, app, window, hits.last().unwrap())
            .await
            .ok_or_else(|| Fault::refuse(CHANGED))?;
        // A provider can skip ancestors in a hit reply. The whole owned
        // route must still contain the observed hits in order.
        let mut ancestors = route.iter();
        require(
            hits.iter().all(|hit| ancestors.any(|path| path == hit)),
            CHANGED,
        )?;
        let mut clip = surface;
        let mut roles = Vec::new();
        for pair in route.windows(2) {
            let (parent, path) = (&pair[0], &pair[1]);
            let raw: u32 = call(bus, app, path, ACC, "GetRole", &()).await?;
            if raw == Role::RootPane as u32 {
                require(
                    atspi::bounded_children(bus, app, parent)
                        .await
                        .iter()
                        .any(|child| child.path_as_str() == path),
                    CHANGED,
                )?;
                let parent = atspi::component_extents(bus, app, parent, CoordType::Window)
                    .await
                    .map_err(|_| Fault::refuse(CHANGED))?;
                let pane = atspi::component_extents(bus, app, path, CoordType::Window)
                    .await
                    .map_err(|_| Fault::refuse(CHANGED))?;
                require(atspi::embedded_pane(clip, parent, pane), CHANGED)?;
                require(atspi::contains(pane, (point.0, point.1, 1, 1)), CHANGED)?;
                clip = pane;
            }
            roles.push((path, raw));
        }
        for (path, raw) in roles.into_iter().rev() {
            let role = Role::try_from(raw).map_err(Fault::runtime)?;
            let states: StateSet = call(bus, app, path, ACC, "GetState", &()).await?;
            require(visible(states), CHANGED)?;
            let kind = if states.contains(State::Editable) {
                Some("editable")
            } else {
                control_role(role)
            };
            if let Some(kind) = kind {
                // AXP1 r2: an editable follows the observation's rule; a
                // control still needs Sensitive.
                let sensitive = if kind == "editable" {
                    atspi::editable_sensitive(states, raw)
                } else {
                    states.contains(State::Sensitive)
                };
                require(sensitive, CHANGED)?;
                return Ok((path.clone(), role, states, kind));
            }
        }
        Err(Fault::refuse(CHANGED))
    }

    /// The Parent of `path` in the same application, if it names a live object.
    async fn parent_of(bus: &Connection, app: &str, path: &str) -> Option<String> {
        let parent =
            ObjectRefOwned::try_from(property(bus, app, path, "Parent").await.ok()?).ok()?;
        (!parent.is_null() && parent.path_as_str() != NULL && parent.name_as_str() == Some(app))
            .then(|| parent.path_as_str().to_owned())
    }

    /// The bounded route to `start`, even when a toolkit reports an orphaned
    /// duplicate of an ancestor and only its forward edge joins the window.
    async fn in_window(
        bus: &Connection,
        app: &str,
        window: &str,
        start: &str,
    ) -> Option<Vec<String>> {
        const LEVELS: usize = 4;
        const LISTS: usize = 64;
        let mut chain = vec![start.to_owned()];
        for distance in 0..=atspi::PROGRAM_WALK_DEPTH {
            let cursor = chain.last().unwrap();
            if cursor == window {
                chain.reverse();
                return Some(chain);
            }
            if distance == atspi::PROGRAM_WALK_DEPTH {
                break;
            }
            match parent_of(bus, app, cursor).await {
                Some(parent) if !chain.contains(&parent) => chain.push(parent),
                _ => break,
            }
        }
        let mut queue = VecDeque::from([(window.to_owned(), 0)]);
        let mut parents = HashMap::from([(window.to_owned(), None)]);
        for _ in 0..LISTS {
            let (node, depth) = queue.pop_front()?;
            for child in atspi::bounded_children(bus, app, &node).await {
                let child = child.path_as_str();
                if child == NULL || parents.contains_key(child) {
                    continue;
                }
                parents.insert(child.to_owned(), Some(node.clone()));
                if let Some(up) = chain.iter().position(|ancestor| ancestor == child)
                    && depth + 1 + up <= atspi::PROGRAM_WALK_DEPTH
                {
                    let mut route = vec![child.to_owned()];
                    let mut current = child;
                    while let Some(parent) = parents[current].as_deref() {
                        route.push(parent.to_owned());
                        current = parent;
                    }
                    if route.iter().all(|prefix| !chain[..up].contains(prefix)) {
                        route.reverse();
                        route.extend(chain[..up].iter().rev().cloned());
                        return Some(route);
                    }
                }
                if depth + 1 < LEVELS {
                    queue.push_back((child.to_owned(), depth + 1));
                }
            }
        }
        None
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
                && atspi::editable_sensitive(states, raw),
            CHANGED,
        )?;
        require(in_window(bus, app, window, path).await.is_some(), CHANGED)?;
        Ok((path.to_owned(), role, states, "editable"))
    }

    impl Access {
        pub(super) fn new(service: &ProgramAccess) -> Result<Self> {
            Ok(Self {
                runtime: Builder::new_current_thread().enable_all().build()?,
                socket: service.socket.clone(),
                bus: service.bus,
                registry: service.registry,
                image: service.image.clone(),
                readback: None,
            })
        }

        pub(super) fn readback(
            &mut self,
            scope: &atspi::run_ax::Scope,
            kind: atspi::run_ax::ReadbackKind,
            end: Instant,
        ) -> Result<atspi::run_ax::Readback> {
            if self.readback.is_none() {
                self.readback = Some(self.run_reader()?);
            }
            self.readback.as_mut().unwrap().readback(scope, kind, end)
        }

        /// Read the issued gedit Text object even when the last glyph is off-screen.
        pub(super) fn insert_readback(
            &self,
            w: &Witness,
            window_title: &str,
            receiver: &Receiver,
        ) -> Result<InsertReadback> {
            const TEXT: &str = "org.a11y.atspi.Text";
            const LIMIT: i32 = 4096;
            let end = super::child_deadline(1.5, super::PROGRAM_READ_BUDGET);
            atspi::bounded_for(
                &self.runtime,
                end.saturating_duration_since(Instant::now()),
                async {
                    let (bus, id, registry) = self.connection().await?;
                    let issued = &receiver.identity;
                    let (app, path) = (issued.app.as_str(), issued.path.as_str());
                    require(id == issued.bus && registry == issued.registry, CHANGED)?;
                    atspi::identity(&bus, &id, app, w.pid).await?;
                    require(
                        Self::window(&bus, app, w, window_title).await? == issued.window,
                        CHANGED,
                    )?;
                    let check_receiver = || async {
                        let (_, role, states, _) =
                            verify_editable(&bus, app, &issued.window, path).await?;
                        require(
                            role == issued.role && states.contains(State::Focused),
                            CHANGED,
                        )
                    };
                    let connection = &bus;
                    let number = |name| async move {
                        let value: OwnedValue = call(
                            connection,
                            app,
                            path,
                            "org.freedesktop.DBus.Properties",
                            "Get",
                            &(TEXT, name),
                        )
                        .await?;
                        i32::try_from(value).map_err(Fault::runtime)
                    };
                    let position = || async {
                        let selections: i32 =
                            call(&bus, app, path, TEXT, "GetNSelections", &()).await?;
                        Ok::<_, Fault>((
                            number("CharacterCount").await?,
                            number("CaretOffset").await?,
                            selections,
                        ))
                    };
                    check_receiver().await?;
                    let (count, caret, selections) = position().await?;
                    require(selections == 0, CHANGED)?;
                    require(
                        (0..=LIMIT).contains(&count) && (0..=count).contains(&caret),
                        "ax_edit_readback_unavailable",
                    )?;
                    let text: String = call(&bus, app, path, TEXT, "GetText", &(0, count)).await?;
                    require(
                        text.len() <= count as usize * 4
                            && text.chars().count() == count as usize
                            && position().await? == (count, caret, selections),
                        "ax_edit_readback_unavailable",
                    )?;
                    check_receiver().await?;
                    let (x, y, width, height) =
                        atspi::component_extents(&bus, app, path, CoordType::Screen).await?;
                    let x = x
                        .checked_sub(i32::from(w.x))
                        .ok_or_else(|| Fault::refuse(CHANGED))?;
                    let y = y
                        .checked_sub(i32::from(w.y))
                        .ok_or_else(|| Fault::refuse(CHANGED))?;
                    require(
                        x >= 0
                            && y >= 0
                            && width > 0
                            && height > 0
                            && width <= i32::from(w.width) - x
                            && height <= i32::from(w.height) - y,
                        CHANGED,
                    )?;
                    atspi::identity(&bus, &id, app, w.pid).await?;
                    let owner: String =
                        call(&bus, DB, DB_PATH, DB, "GetNameOwner", &REGISTRY).await?;
                    require(
                        owner == registry
                            && x11::start(w.pid)? == w.start_time
                            && x11::start(self.bus.0)? == self.bus.1,
                        CHANGED,
                    )?;
                    self.image
                        .witness(self.registry.0, self.registry.1, CHANGED)?;
                    Ok(InsertReadback {
                        editable: super::RasterEditable {
                            text,
                            caret: caret as usize,
                            selection: None,
                        },
                        bounds: (x, y, width, height),
                    })
                },
            )
        }

        async fn connection(&self) -> Result<(Connection, String, String)> {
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
            let registry: String = call(&bus, DB, DB_PATH, DB, "GetNameOwner", &REGISTRY).await?;
            atspi::identity(&bus, &id, &registry, self.registry.0).await?;
            Ok((bus, id, registry))
        }

        pub(super) fn run_reader(&self) -> Result<atspi::run_ax::Reader> {
            atspi::run_ax::Reader::new(
                self.socket.clone(),
                self.bus,
                self.registry,
                self.image.clone(),
            )
        }

        pub(super) fn run_edges(
            &self,
            w: &Witness,
            walk: &atspi::run_ax::Walk,
            end: std::time::Instant,
        ) -> Result<Vec<super::run_grounding::AxEdge>> {
            use atspi_common::RelationType::{ControlledBy, ControllerFor, LabelFor, LabelledBy};
            let left = end.saturating_duration_since(std::time::Instant::now());
            require(!left.is_zero(), "deadline")?;
            atspi::bounded_for(&self.runtime, left, async {
                let (bus, id, registry) = self.connection().await?;
                require(registry == walk.registry, "ax_registry_mismatch")?;
                let app = walk.application.as_str();
                atspi::identity(&bus, &id, app, w.pid).await?;
                let mut edges = Vec::new();
                // Both directions are defined. An application can expose only
                // the reverse link, so every actionable object participates.
                for c in &walk.controls {
                    let reply = bus
                        .call_method(
                            Some(app),
                            c.object.as_str(),
                            Some(ACC),
                            "GetRelationSet",
                            &(),
                        )
                        .await
                        .map_err(Fault::runtime)?;
                    require(
                        reply.header().sender().is_some_and(|s| s.as_str() == app),
                        "ax_sender_mismatch",
                    )?;
                    let entries: Vec<(u32, Vec<ObjectRefOwned>)> =
                        reply.body().deserialize().map_err(Fault::runtime)?;
                    require(entries.len() <= 128, "ax_tree_incomplete")?;
                    for (n, refs) in entries {
                        let Some(kind) = [ControllerFor, ControlledBy, LabelFor, LabelledBy]
                            .into_iter()
                            .find(|k| *k as u32 == n)
                        else {
                            continue;
                        };
                        require(
                            refs.len() <= 128 && edges.len() + refs.len() <= 4096,
                            "ax_tree_incomplete",
                        )?;
                        for other in refs {
                            require(
                                !other.is_null() && other.name_as_str() == Some(app),
                                "ax_app_changed",
                            )?;
                            edges.push(super::run_grounding::AxEdge {
                                object: c.object.clone(),
                                kind,
                                application: app.into(),
                                other: other.path_as_str().into(),
                            });
                        }
                    }
                }
                atspi::identity(&bus, &id, app, w.pid).await?;
                self.image
                    .witness(self.registry.0, self.registry.1, CHANGED)?;
                require(
                    x11::start(w.pid)? == w.start_time && x11::start(self.bus.0)? == self.bus.1,
                    CHANGED,
                )?;
                Ok(edges)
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
            self.resolve(w, window_title, Some(target), editable_path, gesture)
        }

        /// Read whichever owned control now receives the gesture's point.
        pub(super) fn successor(
            &self,
            w: &Witness,
            window_title: &str,
            gesture: &super::Gesture,
        ) -> Result<Receiver> {
            require(matches!(gesture, super::Gesture::Click(..)), CHANGED)?;
            self.resolve(w, window_title, None, None, gesture)
        }

        fn resolve(
            &self,
            w: &Witness,
            window_title: &str,
            target: Option<&RasterTargetView>,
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
            super::authority_live()?;
            let until = super::child_deadline(1.5, super::PROGRAM_READ_BUDGET);
            let left = until.saturating_duration_since(std::time::Instant::now());
            require(!left.is_zero(), atspi::AX_DEADLINE)?;
            atspi::bounded_for(&self.runtime, left, async {
                let (bus, id, registry) = self.connection().await?;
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
                        let point = match (point, target) {
                            (Some(point), _) => point,
                            (None, Some(target)) => {
                                let (left, top, width, height) = target.bounds;
                                (left + width / 2, top + height / 2)
                            }
                            (None, None) => return Err(Fault::refuse(CHANGED)),
                        };
                        let surface = (0, 0, i32::from(w.width), i32::from(w.height));
                        hit(&bus, app, &window, point, surface).await?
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
                require(target.is_none_or(|target| view == *target), CHANGED)?;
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
            .map_err(|error| match error.code.as_str() {
                "deadline" | atspi::AX_DEADLINE | super::CHILD_DEADLINE | "runtime" => error,
                _ => Fault::refuse(CHANGED),
            })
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
const RASTER_CLICK_RADIUS: usize = 48;

type HoverTerminal<'a> = dyn Fn(Stamp, &StepWindow<'_>) -> Result<bool> + 'a;
type HoverCapture<'a> = dyn FnMut() -> Result<Vec<u8>> + 'a;

#[derive(Clone, Copy)]
struct RunHover<'a> {
    window: &'a StepWindow<'a>,
    motion: Stamp,
    terminal: &'a HoverTerminal<'a>,
}

struct RasterDispatch<'a, 'x> {
    proof: &'a RasterProof,
    wake: &'a mut RasterWake<'x>,
    hover: Option<RunHover<'a>>,
    guard: Option<&'a run_grounding::VisualGuard<'a>>,
    browser_press: &'a mut BrowserPress,
}

#[derive(Default)]
struct BrowserPress {
    point: Option<run_grounding::BrowserRegion>,
    scoped: Option<ScopedBrowserPress>,
}

/// A guarded Browser press can witness prompt paint adjacent to a click or
/// along a drag. Retain the perimeter through the ordinary settlement frames.
struct ScopedBrowserPress {
    outer: RasterBox,
    scope: [u16; 4],
    path: [(u16, u16); 2],
    baseline: Vec<u8>,
    pressed_ns: u64,
}

struct ScopedBrowserPaint {
    outer: RasterBox,
    rgb: Vec<u8>,
    perimeter_sha256: String,
    pressed_ns: u64,
    paint_ns: u64,
}

impl ScopedBrowserPress {
    // Sample the same X11 root composite as the owned Browser publication.
    fn capture(x: &X, w: &Witness, (left, top, width, height): RasterBox) -> Result<Vec<u8>> {
        let setup = x.setup();
        let screen = &setup.roots[0];
        let origin = |base, offset| {
            i16::try_from(i32::from(base) + i32::from(offset))
                .map_err(|_| Fault::refuse("outside_frame"))
        };
        let reply = x
            .get_image(
                ImageFormat::Z_PIXMAP,
                screen.root,
                origin(w.x, left)?,
                origin(w.y, top)?,
                width,
                height,
                u32::MAX,
            )?
            .reply()?;
        require(
            (reply.depth, reply.visual) == (screen.root_depth, screen.root_visual),
            "visual_mismatch",
        )?;
        let format = setup
            .pixmap_formats
            .iter()
            .find(|f| f.depth == reply.depth)
            .ok_or_else(|| Fault::refuse("unsupported_layout"))?;
        let visual = screen
            .allowed_depths
            .iter()
            .filter(|d| d.depth == reply.depth)
            .flat_map(|d| &d.visuals)
            .find(|v| v.visual_id == reply.visual)
            .ok_or_else(|| Fault::refuse("unsupported_visual"))?;
        frame::normalize(
            width,
            height,
            *format,
            *visual,
            setup.image_byte_order,
            &reply.data,
        )
    }

    fn arm(
        x: &X,
        w: &Witness,
        proof: &RasterProof,
        path: [(u16, u16); 2],
        pixels: &[u8],
    ) -> Result<Option<Self>> {
        let (left, top, width, height) = proof.region;
        let (right, bottom) = (left + width, top + height);
        if pixels != proof.before_rgb
            || !proof.hover_clean(Some(pixels))
            || !path
                .iter()
                .all(|&(x, y)| (left..right).contains(&x) && (top..bottom).contains(&y))
        {
            return Ok(None);
        }
        let (l, t) = (left.saturating_sub(1), top.saturating_sub(1));
        let outer = (
            l,
            t,
            right.saturating_add(1).min(w.width) - l,
            bottom.saturating_add(1).min(w.height) - t,
        );
        if outer == proof.region {
            return Ok(None);
        }
        let baseline = timed("observe_capture", || Self::capture(x, w, outer))?;
        if !crop(&baseline, outer.2, (left - l, top - t, width, height))
            .flatten()
            .eq(pixels)
        {
            return Ok(None);
        }
        let [(x, y), (end_x, end_y)] = path;
        let padding = RASTER_CLICK_RADIUS as u16 - 1;
        let scope = [
            left.max(x.min(end_x).saturating_sub(padding)),
            top.max(y.min(end_y).saturating_sub(padding)),
            right.min(x.max(end_x).saturating_add(padding + 1)),
            bottom.min(y.max(end_y).saturating_add(padding + 1)),
        ];
        Ok(Some(Self {
            outer,
            scope,
            path,
            baseline,
            pressed_ns: crate::action::mono_ns(),
        }))
    }

    fn point(&self, index: usize) -> (u16, u16) {
        let (x, y, width, _) = self.outer;
        let width = usize::from(width);
        (x + (index % width) as u16, y + (index / width) as u16)
    }

    /// Outer changes veto the witness. At least one changed pixel must also
    /// lie adjacent to the pressed pixel or the swept drag segment.
    fn qualifies(&self, rgb: &[u8]) -> Option<bool> {
        let [left, top, right, bottom] = self.scope;
        let [(x0, y0), (x1, y1)] = self.path.map(|(x, y)| (i64::from(x), i64::from(y)));
        let (dx, dy) = (x1 - x0, y1 - y0);
        let span = dx.abs() + dy.abs();
        let near_x = x0.min(x1) - 4..=x0.max(x1) + 4;
        let near_y = y0.min(y1) - 4..=y0.max(y1) + 4;
        let mut adjacent = false;
        let mut changed = 0;
        for (i, (a, b)) in self
            .baseline
            .as_chunks::<3>()
            .0
            .iter()
            .zip(rgb.as_chunks::<3>().0)
            .enumerate()
        {
            if a == b {
                continue;
            }
            let (x, y) = self.point(i);
            let (px, py) = (i64::from(x), i64::from(y));
            // Together with the endpoints' bounds, the cross product gives
            // the segment padded by a square, including diagonal drags.
            let cross = (dx * (py - y0) - dy * (px - x0)).abs();
            if !(left..right).contains(&x)
                || !(top..bottom).contains(&y)
                || cross > span * (RASTER_CLICK_RADIUS as i64 - 1)
            {
                return None;
            }
            adjacent |= cross <= span * 4 && near_x.contains(&px) && near_y.contains(&py);
            changed += 1;
        }
        Some(changed >= 4 && adjacent)
    }

    fn paint(
        self,
        b: &mut Binding,
        region: RasterBox,
        window: std::ops::Range<Instant>,
        witness: (&Witness, u64, u64),
        hover: Option<RunHover<'_>>,
    ) -> Result<Option<ScopedBrowserPaint>> {
        let drag = self.path[0] != self.path[1];
        let prompt = Duration::from_millis(if drag { 150 } else { 75 });
        let cutoff = (window.start + prompt).min(window.end);
        let (source, geometry, control) = witness;
        let check_window = || {
            if let Some(run) = hover {
                run.window.check()?;
            }
            authority_live()
        };
        let mut candidate = None;
        while Instant::now() < cutoff {
            check_window()?;
            let rgb = (|| {
                b.refresh()?;
                if b.w != *source || (b.geometry, b.control) != (geometry, control) {
                    return Ok(None);
                }
                x11::grabbed(&b.x, || {
                    if !x11::browser_surface(&b.x, &b.w)?.is_empty() {
                        return Ok(None);
                    }
                    timed("observe_capture", || Self::capture(&b.x, &b.w, self.outer)).map(Some)
                })
            })();
            let rgb = match rgb {
                Ok(Some(rgb)) => rgb,
                Err(error) if matches!(error.code.as_str(), "deadline" | CHILD_DEADLINE) => {
                    return Err(error);
                }
                _ => return Ok(None),
            };
            check_window()?;
            let Some(qualifies) = self.qualifies(&rgb) else {
                return Ok(None);
            };
            if Instant::now() >= cutoff {
                break;
            }
            candidate = qualifies.then(|| (rgb, crate::action::mono_ns()));
            // A drag can paint on both movement and release. Keep sampling
            // inside the prompt window before pinning the frame for dwell.
            if (!drag && candidate.is_some()) || !settle_retry(cutoff)? {
                break;
            }
        }
        let Some((rgb, paint_ns)) = candidate else {
            return Ok(None);
        };
        let (x, y, w, h) = region;
        let perimeter: Vec<_> = rgb
            .as_chunks::<3>()
            .0
            .iter()
            .enumerate()
            .filter(|(i, _)| {
                let (px, py) = self.point(*i);
                !(x..x + w).contains(&px) || !(y..y + h).contains(&py)
            })
            .flat_map(|(_, pixel)| pixel.iter().copied())
            .collect();
        check_window()?;
        Ok((Instant::now() < window.end).then(|| ScopedBrowserPaint {
            outer: self.outer,
            rgb,
            perimeter_sha256: frame::digest(&perimeter),
            pressed_ns: self.pressed_ns,
            paint_ns,
        }))
    }
}

/// A capture can drain a paint queued after GetImage, before the next
/// wait sees it. Latch it on the existing reader. This is only a veto.
#[derive(Clone, Copy)]
struct RasterFence {
    drawable: u32,
    region: (u16, u16, u16, u16),
    damage: Option<u8>,
    dirty: bool,
}

impl RasterFence {
    // A child's damage coordinates, a different report level or a short
    // event cannot establish coverage of the subscribing drawable.
    fn known_extent(&self, event: &Event, size: (u16, u16)) -> bool {
        let Event::Unknown(raw) = event else {
            return true;
        };
        let Some(&opcode) = raw.first() else {
            return false;
        };
        if Some(opcode) != self.damage {
            return true;
        }
        let word = |at: usize| u16::from_ne_bytes([raw[at], raw[at + 1]]);
        let bounded = |at, limit| {
            let start = word(at);
            let span = word(at + 4);
            i16::try_from(start).is_ok()
                && span > 0
                && start.checked_add(span).is_some_and(|end| end <= limit)
        };
        raw.len() == 32
            && raw[1] & 0x7f == 0
            && raw[4..8] == self.drawable.to_ne_bytes()
            && raw[8..12] != [0; 4]
            && (word(28), word(30)) == size
            && bounded(16, size.0)
            && bounded(18, size.1)
    }

    // The hover wait consumes off-point damage. After F (or on a replacement
    // subscription without a motion sequence), observe all of R on the same
    // reader with bounded backoff, retaining the ordered prefix.
    // No X event here can qualify a hover or establish a settled frame.
    fn wait_region(
        mut self,
        until: Instant,
        pending: &mut Vec<Event>,
        mut poll: impl FnMut() -> Result<Option<Event>>,
    ) -> Result<bool> {
        let mut pause = Duration::from_millis(1);
        if self.dirty {
            return Ok(true);
        }
        while pending.len() < RASTER_PENDING_LIMIT && Instant::now() < until {
            if let Some(event) = poll()? {
                if event.raw_response_type() & 0x80 == 0 {
                    self.note(&event);
                }
                // Consume just the waking DAMAGE. Its full pixel recheck
                // decides whether to restart. Replay every structural event
                // and latch any further paint (including a fast reversion).
                if self.dirty && matches!(event, Event::Unknown(_)) {
                    // H0's tracker still owes this paint its place in order.
                    #[cfg(test)]
                    h0::WOKE.with_borrow_mut(|woke| woke.push(event));
                    return Ok(true);
                }
                pending.push(event);
                if self.dirty {
                    return Ok(true);
                }
            } else {
                std::thread::sleep(pause.min(until.saturating_duration_since(Instant::now())));
                pause = (pause * 2).min(Duration::from_millis(8));
            }
        }
        Ok(false)
    }

    fn note(&mut self, event: &Event) -> bool {
        let hit = match event {
            Event::UnmapNotify(e) => e.window == self.drawable || e.event == self.drawable,
            Event::MapNotify(e) => e.window == self.drawable || e.event == self.drawable,
            Event::ReparentNotify(e) => e.window == self.drawable || e.event == self.drawable,
            Event::DestroyNotify(e) => e.window == self.drawable || e.event == self.drawable,
            Event::ConfigureNotify(e) => e.window == self.drawable || e.event == self.drawable,
            Event::VisibilityNotify(e) => e.window == self.drawable,
            Event::Unknown(raw)
                if raw.len() == 32 && Some(raw[0]) == self.damage && raw[1] & 0x7f == 0 =>
            {
                // DAMAGE RawRectangles is relative to the subscribed drawable.
                // Child coordinates cannot be excluded using the parent's R.
                let area = |i| [raw[i], raw[i + 1]];
                let x = i32::from(i16::from_ne_bytes(area(16)));
                let y = i32::from(i16::from_ne_bytes(area(18)));
                let (left, top, width, height) = self.region;
                raw[4..8] != self.drawable.to_ne_bytes()
                    || (x < i32::from(left) + i32::from(width)
                        && y < i32::from(top) + i32::from(height)
                        && x + i32::from(u16::from_ne_bytes(area(20))) > i32::from(left)
                        && y + i32::from(u16::from_ne_bytes(area(22))) > i32::from(top))
            }
            _ => false,
        };
        self.dirty |= hit;
        hit
    }
}

/// Reuse the checked motion's DAMAGE subscription after the button. A hit
/// wakes a full capture; silence never licenses skipping an intervening tick.
struct RasterWake<'x> {
    run_motion: bool,
    x: &'x X,
    damage: Option<x11::HoverDamage<'x>>,
    moved: bool,
}

// Matches HoverDamage's replay cap on the shared X reader.
const RASTER_PENDING_LIMIT: usize = 128;

#[derive(Debug, PartialEq, Eq)]
enum RasterSignal {
    Hint,
    Timer,
    Lost,
}

impl RasterWake<'_> {
    fn arm(&mut self, hit: &x11::Hit) {
        // Optional hint only. The checked motion and full wait work even
        // when this X server cannot provide a DAMAGE subscription.
        self.damage = x11::HoverDamage::arm(self.x, hit).ok().flatten();
    }

    fn replay(&self, b: &mut Binding, pending: Vec<Event>) -> Result<()> {
        let epoch = (b.geometry, b.control);
        let replay = drain_pending(
            &b.x,
            b.main(),
            (&mut b.geometry, &mut b.control, &mut b.dead),
            pending,
            |_| true,
        );
        if replay.is_err() || epoch != (b.geometry, b.control) {
            b.revoke();
            replay?;
            return Err(Fault::refuse("unjoined_effect"));
        }
        Ok(())
    }

    fn retry(&mut self, b: &mut Binding, dwell: &mut RasterDwell, until: Instant) -> Result<bool> {
        let until = DEADLINE.get().map_or(until, |d| until.min(d.end()));
        let now = Instant::now();
        let wake = dwell.next_poll(now, until);
        if wake > now {
            if let Some(watch) = &self.damage {
                let fence = b.dead.raster;
                let region = !self.moved || dwell.first.is_some();
                let size = b.dead.raster_trial.as_ref().map(|t| t.mask.size());
                #[cfg(test)]
                let canvas = b.dead.canvas.is_some();
                let mut covered = true;
                let signal = dwell.wait_damage(
                    wake,
                    |end, events| {
                        #[cfg(test)]
                        if canvas {
                            return x11::canvas::wait(self.x, end, events);
                        }
                        match fence {
                            Some(fence) if region => fence.wait_region(end, events, || {
                                let event = self.x.poll_for_event()?;
                                if let (Some(size), Some(e)) = (size, &event) {
                                    covered &= fence.known_extent(e, size);
                                }
                                Ok(event)
                            }),
                            _ => {
                                // HoverDamage consumes off-point paint without
                                // exposing its extent to the region observer.
                                covered = false;
                                watch.wait(end, events)
                            }
                        }
                    },
                    |pending| self.replay(b, pending),
                );
                #[cfg(test)]
                for event in h0::WOKE.take() {
                    if let Some(rest) = &mut b.dead.rest {
                        rest.note(&event);
                    }
                }
                let signal = signal?;
                if !covered || signal == RasterSignal::Lost {
                    b.dead.lose_raster_coverage();
                }
                if signal == RasterSignal::Lost {
                    #[cfg(test)]
                    if let Some(canvas) = &mut b.dead.canvas {
                        canvas.invalidate("lost_coverage");
                    }
                    self.damage = None;
                }
            } else {
                timed("poll_wait", || {
                    std::thread::sleep(wake.saturating_duration_since(Instant::now()))
                });
            }
        }
        match authority_live() {
            Err(error) if error.code == CHILD_DEADLINE => Ok(false),
            other => other.map(|()| Instant::now() < until),
        }
    }
}

/// Private, active Run adapter. The ordinary visual executor retains the
/// grant, XTEST pair, ACK, F/G/J and journal. The extra observer can veto a
/// proof, never manufacture one. Its lifetime also bounds the generation.
#[cfg(test)]
mod canvas {
    use super::*;
    use run_grounding::{Grounding, GuardPhase, VisualGuard};
    use x11::canvas::{Canvas, OBSERVE, PAIRS};

    // Keep the full serial hover and F-to-G stability windows, plus room for
    // motion, press, capture and the independent final join.
    const SERIAL_RESERVE: Duration = Duration::from_millis(1200);

    fn probe_room(end: Instant, legs: usize) -> bool {
        Instant::now() + OBSERVE * (legs as u32) < end
    }

    pub(super) fn own_crossing(event: &Event, requests: &[u16; 4]) -> bool {
        matches!(event, Event::EnterNotify(e) | Event::LeaveNotify(e)
            if matches!(e.mode, NotifyMode::GRAB | NotifyMode::UNGRAB) && requests[2..].contains(&e.sequence))
    }

    fn state(b: &mut Binding) -> &mut Canvas {
        b.dead.canvas.as_deref_mut().unwrap()
    }

    // A revoked canvas cannot arm. Without a taint the ordinary executor
    // still owes the step its full serial dwell inside the original deadline.
    fn disarmed(b: &mut Binding) -> Result<bool> {
        if state(b).audit.taint.is_some() {
            Err(Fault::refuse("canvas_coverage"))
        } else {
            Ok(false)
        }
    }

    // One writer and reader throughout. Never sleep while holding the server
    // grab. Every interval starts *after* checked motion, landing and capture.
    fn calibrate(
        b: &mut Binding,
        guard: &VisualGuard<'_>,
        p: &Proposal,
        hover: RunHover<'_>,
        watch: &mut x11::HoverDamage<'_>,
        probe_end: Instant,
    ) -> Result<bool> {
        let x = Arc::clone(&b.x);
        let window = hover.window;
        let Some(points) = state(b).points(&x)? else {
            return Ok(false);
        };
        let display = b.program.as_ref().unwrap().display.clone();
        for (i, (enter, point)) in points
            .into_iter()
            .flat_map(|(a, b)| [(true, a), (false, b)])
            .enumerate()
        {
            window.check()?;
            let legs = PAIRS * 2 - i;
            if !probe_room(probe_end, legs) {
                return disarmed(b);
            }
            // The initial refresh joins the frame. Before each motion the
            // queued events and the checked grab rejoin that same generation.
            b.drain()?;
            let lock_end = probe_end - OBSERVE * legs as u32;
            let d = match with_child_deadline(lock_end, || deadline_display_lock(&display)) {
                Err(error) if error.code == CHILD_DEADLINE => return disarmed(b),
                result => result?,
            };
            let armed = x11::grabbed(&x, || {
                d.idle()?;
                b.holder.ai()?;
                let program = b
                    .program
                    .as_ref()
                    .ok_or_else(|| Fault::refuse("not_program"))?;
                require((d.revision, d.focus) == program.focus, "stale_focus")?;
                let owners = program.owners(&x, &b.w)?;
                let owned = |pid| owners.contains_key(&pid);
                program.pixels(&x, &b.w, owned)?;
                x11::unobscured(&x, &b.w)?;
                let main = b.main();
                let probe = x11::input_idle(&x, main)?;
                drain_observing(
                    &x,
                    main,
                    (&mut b.geometry, &mut b.control, &mut b.dead),
                    |e| {
                        !own_crossing(e, &probe)
                            && !matches!(e, Event::FocusIn(f) | Event::FocusOut(f)
                        if matches!(f.mode, NotifyMode::GRAB | NotifyMode::UNGRAB) && probe.contains(&f.sequence))
                    },
                )?;
                let pointer = x.query_pointer(x11::root(&x))?.reply()?;
                require(
                    pointer.same_screen
                        && u16::from(pointer.mask) == 0
                        && pointer.child == if enter { 0 } else { main }
                        && x.query_keymap()?.reply()?.keys == [0; 32],
                    "input_state_changed",
                )?;
                let canvas = b.dead.canvas.as_mut().unwrap();
                match canvas.identity(&x, &b.w, b.geometry) {
                    Err(error) if error.code == "canvas_coverage" => return Ok(false),
                    result => result?,
                }
                canvas.sample(&x)?;
                if !canvas.available() {
                    // The previous leg ended on paint or changed pixels.
                    return Ok(false);
                }
                require(
                    b.credits.contains(&p.frame)
                        && b.grant.as_ref().is_some_and(|(id, epoch)| {
                            *id == p.frame && *epoch == (b.geometry, b.control)
                        })
                        && !b.retired
                        && !b.uncertain,
                    "invalid_grant",
                )?;
                guard.recheck(&x, &b.w, false, main, owned, GuardPhase::BeforeMotion)?;
                if let Some(condition) = &b.dead.run_region {
                    condition.check(&x, &b.w)?;
                }
                authority_live()?;
                if !probe_room(probe_end, legs) {
                    return Ok(false);
                }
                canvas.probe(watch, point, enter, window)?;
                Ok(true)
            })?;
            drop(d);
            if !armed {
                return disarmed(b);
            }
            tests::interpose(&tests::AFTER_CANVAS_MOTION);
            b.drain()?;
            if !probe_room(probe_end, legs) {
                return disarmed(b);
            }
            state(b).start_leg(&x)?;
            let end = Instant::now() + OBSERVE;
            if end + OBSERVE * (legs - 1) as u32 >= probe_end {
                return disarmed(b);
            }
            loop {
                window.check()?;
                authority_live()?;
                if !state(b).available() {
                    return disarmed(b);
                }
                let now = Instant::now();
                if now >= end {
                    break;
                }
                authority_sleep((end - now).min(Duration::from_millis(10)))?;
                state(b).sample(&x)?;
                b.drain()?;
            }
            window.check()?;
            tests::interpose(&tests::CANVAS_LEG_END);
            state(b).sample(&x)?;
            b.drain()?;
            if !state(b).available() {
                return disarmed(b);
            }
            state(b).end_leg(&x)?;
        }
        Ok(probe_room(probe_end, 0) && state(b).seal())
    }

    pub(super) fn execute(
        run: &mut Grounding<'_>,
        guard: VisualGuard<'_>,
        p: &Proposal,
        record: &mut Value,
        hover: RunHover<'_>,
    ) -> Result<()> {
        let b = &mut run.binding;
        let window = hover.window;
        let (px, py) = guard.point;
        let region = p.raster_region()?;
        let deadline = DEADLINE
            .get()
            .map_or(window.deadline(), |d| d.end().min(window.deadline()));
        let Some(probe_end) = deadline.checked_sub(SERIAL_RESERVE) else {
            return run.execute_visual(guard, p, record, hover);
        };
        if b.owned.is_none()
            || b.profile.is_some()
            || b.owned_browser.is_some()
            || b.browser.is_some()
            || b.program_edit.is_some()
            || b.program.as_ref().is_none_or(|program| program.main != b.w)
            || !px.checked_sub(region.0).is_some_and(|v| v < region.2)
            || !py.checked_sub(region.1).is_some_and(|v| v < region.3)
            || !probe_room(probe_end, 2 * PAIRS)
        {
            return run.execute_visual(guard, p, record, hover);
        }
        window.check()?;
        b.refresh()?;
        let frame = run.frame()?;
        require(
            frame.frame_id == p.frame
                && frame.control_epoch == hover.motion.generation
                && frame.sequence == hover.motion.sequence
                && p.decision.action.point() == Some(guard.point)
                && p.decision.action.kind == "click_at",
            "stale_frame",
        )?;
        let b = &mut run.binding;
        let x = Arc::clone(&b.x);
        let root = x11::root(&x);
        let mut masks = WatchRollback {
            x: &x,
            outgoing: None,
            incoming: None,
        };
        let watch = x11::grabbed(&x, || {
            let hit = x11::program_hit(&x, &b.w, px, py, |pid| pid == b.w.pid)?;
            if x.query_tree(root)?.reply()?.children != [b.w.xid]
                || !x.query_tree(b.w.xid)?.reply()?.children.is_empty()
            {
                return Ok(None);
            }
            add_watch(&x, root, x11::canvas::root_mask(), &mut masks.outgoing)?;
            add_watch(&x, b.w.xid, x11::canvas::mask(), &mut masks.incoming)?;
            let Some(watch) = x11::HoverDamage::arm(&x, &hit)? else {
                return Ok(None);
            };
            let canvas = match Canvas::new(
                &x,
                &watch,
                &b.w,
                b.geometry,
                hover.motion,
                region,
                hit.point,
            ) {
                Err(error) if error.code == "canvas_coverage" => return Ok(None),
                result => result?,
            };
            b.dead.canvas = Some(Box::new(canvas));
            Ok(Some(watch))
        })?;
        let Some(mut watch) = watch else {
            drop(masks);
            return run.execute_visual(guard, p, record, hover);
        };
        let calibration = b
            .drain()
            .and_then(|_| calibrate(b, &guard, p, hover, &mut watch, probe_end))
            .and_then(|armed| {
                if armed {
                    tests::interpose(&tests::AFTER_CALIBRATION);
                    if !probe_room(probe_end, 0) {
                        b.drain()?;
                        return disarmed(b);
                    }
                }
                Ok(armed)
            });
        let moved = state(b).moved;
        let result = match calibration {
            Ok(true) => {
                let terminal = |stamp, step: &StepWindow<'_>| {
                    step.check()?;
                    Ok(stamp == hover.motion && step.deadline() == window.deadline())
                };
                run.execute_visual(
                    guard,
                    p,
                    record,
                    RunHover {
                        terminal: &terminal,
                        ..hover
                    },
                )
                .and_then(|_| {
                    x11::grabbed(&x, || {
                        window.check()?;
                        let b = &mut run.binding;
                        // The extra observer vetoes only an accelerated proof.
                        // A step that kept the serial dwell is the ordinary
                        // executor's own result.
                        if state(b).audit.early {
                            b.dead
                                .canvas
                                .as_mut()
                                .unwrap()
                                .identity(&b.x, &b.w, b.geometry)?;
                            b.drain()?;
                            require(state(b).audit.taint.is_none(), "canvas_tainted")?;
                        }
                        Ok(())
                    })
                })
            }
            Ok(false) => {
                let mut canvas = b.dead.canvas.take().unwrap();
                canvas.revoke("uncalibrated");
                let safe = canvas.audit.taint.is_none();
                tests::CANVAS_AUDIT.set(Some(canvas.audit));
                drop(watch);
                drop(masks);
                let outcome = if safe {
                    run.execute_visual(guard, p, record, hover)
                } else {
                    Err(Fault::refuse("canvas_coverage"))
                };
                if moved {
                    record["motion"] = json!(true);
                }
                return outcome;
            }
            Err(error) => Err(error),
        };
        let mut canvas = run.binding.dead.canvas.take().unwrap();
        if result.is_err() {
            canvas.revoke("interrupted");
        }
        tests::CANVAS_AUDIT.set(Some(canvas.audit));
        if moved {
            record["motion"] = json!(true);
        }
        result
    }
}

/// Isolated Lab builds only: H0 stays off in release. A pure raster left
/// click whose pointer already rests on the same owned hit, with a sealed
/// rest certificate, sends one checked press and one checked release and no
/// motion. The ordinary final guard, grant, intent, ACK, F, G, J and journal
/// stay as they are. A withheld credit takes the ordinary full staged hover.
#[cfg(test)]
mod h0 {
    use super::*;

    thread_local! {
        /// Paint a region wait consumed as its wake, for the rest tracker.
        pub(super) static WOKE: RefCell<Vec<Event>> = const { RefCell::new(Vec::new()) };
    }

    #[derive(Default)]
    pub(super) struct Lane {
        /// The ordinal the executor is attempting.
        pub(super) step: Option<u8>,
        /// Every decision: armed, credited, withheld, unsent or uncertain.
        pub(super) log: Vec<Value>,
    }

    impl Lane {
        pub(super) fn record(&mut self, mut entry: Value) {
            entry["index"] = json!(self.step);
            entry["at_ns"] = json!(crate::action::mono_ns());
            self.log.push(entry);
        }
    }

    /// Whether a failed no-motion delivery leaves a motion on record: the
    /// bracket reported one, or held more than the checked press and release.
    /// A lost ACK, a held button or an unclosed bracket sent none.
    pub(super) fn moved(error: &Fault) -> bool {
        matches!(error.code.as_str(), x11::rest::MOTION | x11::rest::REQUESTS)
    }
}

/// Isolated Lab builds only: H2 stays off in release. After the checked ACK
/// and validated F of one ordinal, the next may take its single checked
/// motion while that proof is still open. Its press waits for the earlier
/// terminal and then re-enters the ordinary wait and final guard with this
/// recorded move. Nothing here presses, settles or shortens a window.
#[cfg(test)]
mod h2 {
    use super::*;

    /// The motion-only half answers with this once the move is recorded.
    pub(super) const STAGED: &str = "h2_staged";
    /// Beyond the hover window itself, inside the step's own deadline.
    pub(super) const ROOM: Duration = Duration::from_millis(150);

    /// One real checked motion and what it stays bound to.
    pub(super) struct Move {
        pub(super) point: (i16, i16),
        pub(super) receiver: Option<x11::Hit>,
        pub(super) geometry: Option<Vec<[i32; 5]>>,
        /// Geometry and control epochs of the grant that authorized it.
        pub(super) issued: (u64, u64),
        pub(super) region: RasterBox,
        /// The whole R before the motion, as compared under that grab.
        pub(super) baseline: Vec<u8>,
        pub(super) motion: Stamp,
        /// Taken after UngrabServer: the hover window starts here.
        pub(super) at: Instant,
        pub(super) at_ns: u64,
        pub(super) used: bool,
    }

    pub(super) enum Slot {
        /// Stop after the checked motion and record it.
        Stage,
        Staged(Box<Move>),
        /// Resume at the wait and final guard without another motion.
        Resume(Box<Move>),
    }
}

/// Isolated Lab builds only: S1 stays off in release. A later press may cross
/// once every open predecessor has a validated F, while their proofs are
/// still open. Each ordinal keeps its own ACK, both baselines, F, G and J.
/// This window can withhold or taint a proof. It never supplies one.
#[cfg(test)]
mod overlap {
    use super::*;
    use crate::{action::mono_ns, run_reactor::AppLiveness};

    pub(super) const UNQUALIFIED: &str = "overlap_hover_unqualified";
    pub(super) const TAINTED: &str = "overlap_tainted";
    /// Between two click points, on at least one axis.
    pub(super) const POINT_GAP: u32 = 96;
    const TICK: Duration = Duration::from_millis(25);

    /// The armed proof of one checked press, taken at the split point.
    pub(super) struct Sent {
        pub(super) proof: RasterProof,
        pub(super) gesture: Gesture,
        pub(super) before: Frame,
        pub(super) source: Witness,
        pub(super) revision: Option<u64>,
    }

    #[derive(Default)]
    pub(super) struct Detach {
        /// A predecessor is still open: refuse the press unless erratum 2 holds.
        pub(super) strict: bool,
        pub(super) hover_clean: Option<bool>,
        pub(super) sent: Option<Sent>,
    }

    struct Matured {
        f_frame: String,
        f_sha256: String,
        sha256: String,
        frame: String,
        sequence: u64,
    }

    pub(super) struct Proof {
        pub(super) effect: Value,
        /// The independent J, later than G and than the joined reply.
        pub(super) frame: String,
        pub(super) frame_sha256: String,
        pub(super) sequence: u64,
        pub(super) visible: String,
        pub(super) proved_ns: u64,
    }

    pub(super) enum Verdict {
        Open,
        Settled(Box<Proof>),
        Unproved(&'static str),
    }

    #[derive(Clone, Default, Serialize)]
    pub(super) struct Marks {
        pub(super) f_ns: Option<u64>,
        pub(super) g_ns: Option<u64>,
        pub(super) j_ns: Option<u64>,
        pub(super) probes: u32,
        pub(super) resets: u32,
    }

    pub(super) struct Ordinal {
        pub(super) index: u8,
        pub(super) end: Instant,
        pub(super) region: RasterBox,
        pub(super) hover_clean: bool,
        pub(super) taint: Option<&'static str>,
        pub(super) marks: Marks,
        sent: Sent,
        ack: Value,
        // This ordinal's place among the lane's acknowledged presses, and
        // the number of input attempts the lane had made by then.
        own: u64,
        inputs: u64,
        dwell: RasterDwell,
        f: Option<(String, Instant)>,
        g: Option<Matured>,
        proof: Option<Box<Proof>>,
        fault: Option<&'static str>,
    }

    #[derive(Default, Serialize)]
    pub(super) struct Measure {
        pub(super) probes: u32,
        pub(super) capture_ns: u64,
        pub(super) diff_ns: u64,
        pub(super) diff_ns_max: u64,
        pub(super) pings: u32,
        pub(super) ping_ns: u64,
        pub(super) ping_ns_max: u64,
        pub(super) withheld: u32,
        pub(super) lost_samples: u32,
        pub(super) resets: u32,
    }

    pub(super) struct Lane {
        open: Vec<Ordinal>,
        presses: u64,
        inputs: u64,
        last_press: Option<Instant>,
        base: Option<Vec<u8>>,
        closed: Option<&'static str>,
        // The press frontier a joined application reply answered, and when.
        live: Option<(u64, Instant)>,
        // H2: the staged moves of later ordinals, and the latest of them.
        moves: u64,
        last_move: Option<Instant>,
        due: Instant,
        pub(super) log: Vec<Value>,
        pub(super) measure: Measure,
    }

    fn intersects(a: RasterBox, b: RasterBox) -> bool {
        let wide = |v: u16| u32::from(v);
        wide(a.0) < wide(b.0) + wide(b.2)
            && wide(b.0) < wide(a.0) + wide(a.2)
            && wide(a.1) < wide(b.1) + wide(b.3)
            && wide(b.1) < wide(a.1) + wide(a.3)
    }

    fn inside(outer: RasterBox, inner: RasterBox) -> bool {
        let wide = |v: u16| u32::from(v);
        outer.0 <= inner.0
            && outer.1 <= inner.1
            && wide(inner.0) + wide(inner.2) <= wide(outer.0) + wide(outer.2)
            && wide(inner.1) + wide(inner.3) <= wide(outer.1) + wide(outer.3)
    }

    /// Whether any byte outside every open region differs between two
    /// whole-window samples of the same layout.
    pub(super) fn strayed(before: &[u8], after: &[u8], width: u16, open: &[RasterBox]) -> bool {
        let stride = usize::from(width) * 3;
        if before.len() != after.len() || stride == 0 || !before.len().is_multiple_of(stride) {
            return true;
        }
        let rows = before.chunks_exact(stride).zip(after.chunks_exact(stride));
        for (y, (old, new)) in rows.enumerate() {
            if old == new {
                continue;
            }
            let mut spans: Vec<_> = open
                .iter()
                .filter(|r| (usize::from(r.1)..usize::from(r.1) + usize::from(r.3)).contains(&y))
                .map(|r| {
                    let start = usize::from(r.0) * 3;
                    (
                        start.min(stride),
                        (start + usize::from(r.2) * 3).min(stride),
                    )
                })
                .collect();
            spans.sort_unstable();
            let mut at = 0;
            for (start, end) in spans {
                if start > at && old[at..start] != new[at..start] {
                    return true;
                }
                at = at.max(end);
            }
            if old[at..] != new[at..] {
                return true;
            }
        }
        false
    }

    impl Lane {
        /// Pure Program raster on its own main window, with ordered
        /// whole-drawable DAMAGE on the authority reader. None is serial.
        pub(super) fn arm(b: &mut Binding) -> Result<Option<Self>> {
            if b.owned.is_none()
                || b.profile.is_some()
                || b.owned_browser.is_some()
                || b.browser.is_some()
                || b.fixture.is_some()
                || b.program_edit.is_some()
                || b.program.as_ref().is_none_or(|p| p.main != b.w)
            {
                return Ok(None);
            }
            let Some(damage) = run_grounding::SearchDamage::lane(&b.x, b.w.xid)? else {
                return Ok(None);
            };
            b.dead.overlap_damage = Some(damage);
            // Whatever the server reports for the subscription itself is
            // ordered before any lane input. Read it now, on this reader.
            b.x.get_input_focus()?.reply()?;
            b.drain()?;
            if Self::ordered(b).is_none() {
                Self::disarm(b);
                return Ok(None);
            }
            Ok(Some(Self {
                open: Vec::new(),
                presses: 0,
                inputs: 0,
                last_press: None,
                base: None,
                closed: None,
                live: None,
                moves: 0,
                last_move: None,
                due: Instant::now(),
                log: Vec::new(),
                measure: Measure::default(),
            }))
        }

        pub(super) fn disarm(b: &mut Binding) {
            if b.dead.overlap_damage.take().is_some() {
                b.dead.raster = None;
            }
            b.dead.overlap = None;
            // A staged move never outlives the run that made it.
            b.dead.h2 = None;
        }

        pub(super) fn mark(&mut self, event: &str, index: u8, detail: Value) {
            let mut row = json!({"event":event,"index":index,"mono_ns":mono_ns()});
            if let (Some(row), Some(detail)) = (row.as_object_mut(), detail.as_object()) {
                row.extend(detail.clone());
            }
            self.log.push(row);
        }

        // Admission closes once. The lane's own log says when and why,
        // whichever sample found it.
        fn close(&mut self, reason: &'static str, mut detail: Value) {
            if self.closed.is_none() {
                self.closed = Some(reason);
                detail["reason"] = json!(reason);
                self.mark("closed", u8::MAX, detail);
            }
        }

        pub(super) fn is_empty(&self) -> bool {
            self.open.is_empty()
        }

        pub(super) fn oldest(&self) -> Option<u8> {
            self.open.first().map(|o| o.index)
        }

        pub(super) fn closed(&self) -> Option<&'static str> {
            self.closed
        }

        /// A validated F that still stands, on a step that entered the
        /// window with erratum 2 evidence.
        pub(super) fn anchored(&self, index: u8) -> bool {
            self.open.iter().any(|o| {
                o.index == index
                    && o.hover_clean
                    && o.taint.is_none()
                    && o.fault.is_none()
                    && (o.f.is_some() || o.proof.is_some())
            })
        }

        pub(super) fn end(&self, index: u8) -> Option<Instant> {
            self.open.iter().find(|o| o.index == index).map(|o| o.end)
        }

        /// Call before the motion of a later ordinal. A reset observed after
        /// this point can no longer be attributed to the earlier input alone.
        pub(super) fn input(&mut self) {
            self.inputs += 1;
        }

        /// H2: a later ordinal's staged move happened at this instant. No
        /// application reply from before it may close an open proof: the
        /// next one is asked after both the latest press and this move.
        pub(super) fn moved(&mut self, at: Instant) {
            self.moves += 1;
            self.last_move = Some(at);
            self.live = None;
        }

        /// With no proof open there is no union to defend: whatever the
        /// serial route or a finished window painted is ordered before the
        /// next lane input. Read it now and start from the next publication.
        pub(super) fn rejoin(&mut self, b: &mut Binding) -> Result<()> {
            if self.open.is_empty() {
                b.x.get_input_focus()?.reply()?;
                b.drain()?;
                if Self::ordered(b).is_none() {
                    self.close("overlap_lost_sample", json!({"at":"rejoin"}));
                }
                self.base = None;
            }
            Ok(())
        }

        /// The publication that grounds the next input is also a
        /// whole-window sample for the union of open regions. Paint outside
        /// that union closes admission before the input it would ground:
        /// check closed() and send nothing. The refused publication never
        /// becomes the baseline of a later sample.
        pub(super) fn ground(&mut self, f: &Frame, rgb: &[u8]) {
            let regions: Vec<_> = self.open.iter().map(|o| o.region).collect();
            if self
                .base
                .as_ref()
                .is_some_and(|base| strayed(base, rgb, f.width, &regions))
            {
                self.close(
                    "overlap_outside_union",
                    json!({"pixels":true,"at":"ground"}),
                );
                return;
            }
            self.base = Some(rgb.to_vec());
        }

        pub(super) fn pressed(
            &mut self,
            b: &mut Binding,
            index: u8,
            end: Instant,
            hover_clean: bool,
            sent: Sent,
            ack: Value,
        ) {
            self.presses += 1;
            self.last_press = Some(Instant::now());
            self.due = Instant::now();
            b.dead.raster.get_or_insert(RasterFence {
                drawable: b.w.xid,
                region: (0, 0, b.w.width, b.w.height),
                damage: None,
                dirty: false,
            });
            self.open.push(Ordinal {
                index,
                end,
                region: sent.proof.region,
                hover_clean,
                taint: None,
                marks: Marks::default(),
                sent,
                ack,
                own: self.presses,
                inputs: self.inputs,
                dwell: RasterDwell::new(RASTER_STABILITY),
                f: None,
                g: None,
                proof: None,
                fault: None,
            });
        }

        pub(super) fn retire(&mut self, b: &mut Binding, index: u8) -> Option<Ordinal> {
            let at = self.open.iter().position(|o| o.index == index)?;
            let ordinal = self.open.remove(at);
            if self.open.is_empty() {
                b.dead.raster = None;
            }
            Some(ordinal)
        }

        pub(super) fn verdict(&mut self, index: u8) -> Verdict {
            let Some(o) = self.open.iter_mut().find(|o| o.index == index) else {
                return Verdict::Unproved("unjoined_effect");
            };
            if o.taint.is_some() {
                Verdict::Unproved(TAINTED)
            } else if let Some(reason) = o.fault {
                Verdict::Unproved(reason)
            } else if Instant::now() >= o.end {
                // Its original deadline: a proof in hand no longer settles.
                o.proof = None;
                Verdict::Unproved("region_change_unproved")
            } else if let Some(proof) = o.proof.take() {
                Verdict::Settled(proof)
            } else {
                Verdict::Open
            }
        }

        /// Stop every proof at once. Delivery stays known, the effect unproved.
        pub(super) fn abandon(&mut self, reason: &'static str) {
            for o in &mut self.open {
                if o.proof.is_none() {
                    o.fault.get_or_insert(reason);
                }
            }
        }

        pub(super) fn pause(&self, window: &StepWindow<'_>) -> Result<()> {
            while let Some(left) = self.due.checked_duration_since(Instant::now()) {
                window.check()?;
                authority_sleep(left.min(Duration::from_millis(10)))?;
            }
            window.check()
        }

        // A missing sample or lost order supplies no time. After a later
        // input it also cannot be attributed.
        fn lost(&mut self, reason: &'static str) {
            self.measure.lost_samples += 1;
            self.close(reason, json!({"at":"probe"}));
            let inputs = self.inputs;
            for o in &mut self.open {
                if o.proof.is_some() {
                    continue;
                }
                o.dwell.reset();
                (o.f, o.g) = (None, None);
                if inputs > o.inputs {
                    o.taint.get_or_insert(reason);
                }
            }
            self.due = Instant::now() + TICK;
        }

        fn ordered(b: &mut Binding) -> Option<Vec<RasterBox>> {
            b.dead.overlap_damage.as_mut()?.ordered()
        }

        /// One whole-window sample for every open ordinal. True asks for the
        /// next sample at once: a joined reply now precedes a possible J.
        pub(super) fn probe(
            &mut self,
            b: &mut Binding,
            session: &str,
            host: &str,
            liveness: &mut dyn AppLiveness,
            window: &StepWindow<'_>,
        ) -> Result<bool> {
            window.check()?;
            if self.open.iter().all(|o| o.proof.is_some()) {
                return Ok(false);
            }
            b.dead.raster.get_or_insert(RasterFence {
                drawable: b.w.xid,
                region: (0, 0, b.w.width, b.w.height),
                damage: None,
                dirty: false,
            });
            // Paint ordered before this sample, the sample, and then whatever
            // the sample's own drains read: that last set may postdate its pixels.
            let drained = b.drain();
            let before = Self::ordered(b);
            let started = Instant::now();
            let visual = b.visual.take();
            let capture = drained.and_then(|()| b.capture_frame(session, host, false));
            // No settlement sample, successful or otherwise, exports a grant.
            b.grant.take();
            b.visual = visual;
            // The sample's private credit goes back before anything can end
            // this probe: cancellation, a deadline or a takeover included.
            let released = match &capture {
                Ok((meta, _)) => release(
                    &mut b.credits,
                    meta["frame_id"].as_str().unwrap_or_default(),
                ),
                Err(_) => Ok(()),
            };
            let around = Self::ordered(b);
            let structural = b
                .dead
                .raster
                .as_mut()
                .is_some_and(|f| std::mem::take(&mut f.dirty));
            self.measure.probes += 1;
            self.measure.capture_ns += ns(started);
            window.check()?;
            released?;
            let sample = match capture {
                Ok((meta, bytes)) => Some((serde_json::from_value::<Frame>(meta)?, bytes)),
                Err(e) if matches!(e.code.as_str(), "deadline" | CHILD_DEADLINE) => return Err(e),
                Err(_) => None,
            };
            let (Some((f, bytes)), Some(before), Some(around)) = (sample, before, around) else {
                self.lost("overlap_lost_sample");
                return Ok(false);
            };
            if structural {
                self.lost("overlap_structural");
                return Ok(false);
            }
            let regions: Vec<_> = self.open.iter().map(|o| o.region).collect();
            let diff = Instant::now();
            let pixels = self
                .base
                .as_ref()
                .is_some_and(|base| strayed(base, &bytes, f.width, &regions));
            let stray: Vec<_> = before
                .iter()
                .chain(&around)
                .filter(|r| !regions.iter().any(|open| inside(*open, **r)))
                .collect();
            let diff = ns(diff);
            self.measure.diff_ns += diff;
            self.measure.diff_ns_max = self.measure.diff_ns_max.max(diff);
            if pixels || !stray.is_empty() {
                self.close(
                    "overlap_outside_union",
                    json!({"pixels":pixels,"ordered":stray}),
                );
            }
            let program = b.program.as_ref().map(|p| p.focus.0);
            let (presses, inputs, live) = (self.presses, self.inputs, self.live);
            let held = tests::OVERLAP_HOLD
                .get()
                .filter(|(_, until)| Instant::now() < *until)
                .map(|(index, _)| index);
            let mut wants_reply = false;
            let mut events = Vec::new();
            let mut resets = 0;
            for o in &mut self.open {
                if o.proof.is_some() || o.fault.is_some() || o.taint.is_some() {
                    continue;
                }
                if started >= o.end || Instant::now() >= o.end {
                    // Its original deadline, whoever's window took this
                    // sample. Nothing from here on is its F, G or J.
                    o.fault = Some("region_change_unproved");
                    events.push(("expired", o.index, json!({})));
                    continue;
                }
                o.marks.probes += 1;
                if o.sent.source != b.w
                    || o.sent.revision != program
                    || !joined_after(&o.sent.before, &f, &o.ack, presses - o.own)
                {
                    // Identity drift ends this ordinal's window.
                    o.fault = Some("unjoined_effect");
                    continue;
                }
                let rgb = RasterProof::crop(&f, &bytes, o.region)?;
                let sha256 = frame::digest(&rgb);
                let painted = |set: &[RasterBox]| set.iter().any(|r| intersects(*r, o.region));
                let stood = o.f.is_some();
                // Ordered paint into R after its F, even with equal pixels.
                let mut reset = stood && (painted(&before) || painted(&around));
                if let Some(g) = o.g.take() {
                    let same = !reset && sha256 == g.sha256;
                    if same
                        && held != Some(Some(o.index))
                        && f.frame_id != g.frame
                        && f.sequence > g.sequence
                        && live.is_some_and(|(frontier, replied)| {
                            frontier == presses && replied <= started
                        })
                    {
                        let (x, y, w, h) = o.region;
                        let proved_ns = mono_ns();
                        o.marks.j_ns = Some(proved_ns);
                        events.push((
                            "j",
                            o.index,
                            json!({"frame":f.frame_id,"own_later_inputs":presses - o.own}),
                        ));
                        o.proof = Some(Box::new(Proof {
                            effect: json!({"kind":"program-region-change",
                                "region":{"x":x,"y":y,"w":w,"h":h},
                                "before_region_sha256":o.sent.proof.before_sha256,
                                "region_changed":true,
                                "after_region_sha256":g.f_sha256,
                                "after_region_frame_id":g.f_frame,
                                "recapture_region_sha256":g.sha256,
                                "recapture_frame_id":g.frame,
                                "own_later_inputs":presses - o.own}),
                            frame: f.frame_id.clone(),
                            frame_sha256: f.sha256.clone(),
                            sequence: f.sequence,
                            visible: sha256,
                            proved_ns,
                        }));
                        continue;
                    }
                    if same {
                        // Only the application reply is missing or stale.
                        o.g = Some(g);
                        wants_reply = true;
                        continue;
                    }
                    reset = true;
                }
                if reset {
                    o.dwell.reset();
                    o.f = None;
                }
                let matured = o.dwell.observe(
                    &o.sent.proof,
                    &o.sent.gesture,
                    false,
                    RasterProbe {
                        started,
                        sequence: f.sequence,
                        frame_id: &f.frame_id,
                        document: None,
                        rgb: &rgb,
                        sha256: &sha256,
                    },
                    || Some(Instant::now()),
                )?;
                if let Some(first) = matured {
                    o.marks.g_ns = Some(mono_ns());
                    events.push(("g", o.index, json!({"frame":f.frame_id})));
                    o.g = Some(Matured {
                        f_frame: first.frame_id,
                        f_sha256: first.sha256,
                        sha256,
                        frame: f.frame_id.clone(),
                        sequence: f.sequence,
                    });
                    wants_reply = true;
                } else {
                    match o.dwell.first.as_ref() {
                        Some(anchor) if anchor.image.frame_id == f.frame_id => {
                            reset |= stood;
                            if painted(&around) {
                                // Its own drains read paint into R: wait for
                                // a sample that certainly follows it.
                                o.dwell.reset();
                                o.f = None;
                            } else {
                                o.f = Some((f.frame_id.clone(), anchor.image.since));
                                o.marks.f_ns = Some(mono_ns());
                                events.push(("f", o.index, json!({"frame":f.frame_id})));
                            }
                        }
                        Some(_) => {}
                        None => {
                            reset |= stood;
                            o.f = None;
                        }
                    }
                }
                if reset {
                    resets += 1;
                    o.marks.resets += 1;
                    if inputs > o.inputs {
                        o.taint = Some("overlap_reset");
                        events.push(("taint", o.index, json!({"reason":"overlap_reset"})));
                    }
                }
            }
            self.measure.resets += resets;
            for (event, index, detail) in events {
                self.mark(event, index, detail);
            }
            self.base = Some(bytes);
            let mut again = false;
            if wants_reply {
                if held == Some(None) {
                    // Nothing is asked or counted while the Lab holds it.
                    self.measure.withheld += 1;
                } else if self.live.is_some_and(|(frontier, _)| frontier == presses) {
                    again = true;
                } else if let Some(pressed) = self.last_press {
                    // The frontier is the latest outstanding press. A reply
                    // for an older frontier no longer counts.
                    let asked = Instant::now();
                    let frontier = self.last_move.map_or(pressed, |moved| moved.max(pressed));
                    let reply = liveness.round_trip(frontier, window);
                    let spent = ns(asked);
                    self.measure.pings += 1;
                    self.measure.ping_ns += spent;
                    self.measure.ping_ns_max = self.measure.ping_ns_max.max(spent);
                    match reply {
                        Ok(()) => {
                            self.live = Some((presses, Instant::now()));
                            self.mark(
                                "reply",
                                u8::MAX,
                                json!({"frontier":presses,"moves":self.moves,"ns":spent}),
                            );
                            again = true;
                        }
                        Err(error) => {
                            window.check()?;
                            self.measure.withheld += 1;
                            self.mark(
                                "reply_withheld",
                                u8::MAX,
                                json!({"frontier":presses,"reason":error.code,"ns":spent}),
                            );
                        }
                    }
                }
            }
            // The next sample is due at the earliest maturity or original
            // deadline still pending, so that an expiry is seen promptly.
            let now = Instant::now();
            let pending =
                |o: &&Ordinal| o.proof.is_none() && o.fault.is_none() && o.taint.is_none();
            self.due = self
                .open
                .iter()
                .filter(|o| o.proof.is_none() && o.g.is_none())
                .filter_map(|o| o.dwell.maturity())
                .chain(self.open.iter().filter(pending).map(|o| o.end))
                .fold(now + TICK, Instant::min)
                .max(now);
            Ok(again)
        }
    }
}

struct StagedRasterClick<'a> {
    point: (i16, i16),
    receiver: Option<x11::Hit>,
    geometry: Option<Vec<[i32; 5]>>,
    probe: Option<x11::HoverQualification<'a>>,
    until: Option<Instant>,
    pending: Vec<Event>,
    early: bool,
}

impl<'a> StagedRasterClick<'a> {
    fn start(
        wake: &mut RasterWake<'_>,
        point: (i16, i16),
        receiver: Option<x11::Hit>,
        mut probe: Option<x11::HoverQualification<'a>>,
        run: Option<RunHover<'a>>,
        moved: &Cell<bool>,
    ) -> Result<Self> {
        let geometry = receiver
            .as_ref()
            .map(|hit| hit.geometry(wake.x))
            .transpose()?;
        authority_live()?;
        if let Some(run) = run {
            run.window.check()?;
        }
        if let Some(hover) = &mut probe {
            let run = run.ok_or_else(|| Fault::refuse("stale_probe"))?;
            moved.set(true);
            hover.move_pointer(run.motion, run.window)?;
        } else {
            require_child_room(RASTER_STABILITY)?;
            if let Some(run) = run {
                require(
                    Instant::now() + RASTER_STABILITY <= run.window.deadline(),
                    "deadline",
                )?;
            }
            crate::ipc::proposal_input(|| {
                moved.set(true);
                if let Some(watch) = &mut wake.damage {
                    watch.move_pointer(point)?;
                    wake.moved = true;
                } else {
                    x11::inject(wake.x, MOTION_NOTIFY_EVENT, 0, point)?;
                }
                Ok(())
            })?;
        }
        Ok(Self {
            point,
            receiver,
            geometry,
            probe,
            until: None,
            pending: Vec::new(),
            early: false,
        })
    }

    fn wait(
        &mut self,
        run: Option<RunHover<'a>>,
        tail: Option<(&RasterProof, &mut HoverCapture<'_>)>,
    ) -> Result<()> {
        const TAIL_GAP: Duration = Duration::from_millis(25);
        let first = self.until.is_none();
        let controlled = crate::ipc::has_proposal_control();
        let full_dwell = first && run.is_none() && !self.early && !controlled;
        if full_dwell {
            require_child_room(RASTER_STABILITY)?;
            require(
                DEADLINE
                    .get()
                    .is_none_or(|d| Instant::now() + RASTER_STABILITY <= d.end()),
                CHILD_DEADLINE,
            )?;
        }
        // Start the dwell after UngrabServer and flush. The nominal boundary
        // also applies when an early qualification needs a fallback.
        let until = *self
            .until
            .get_or_insert_with(|| Instant::now() + RASTER_STABILITY);
        if let Some(run) = run {
            run.window.check()?;
            if first && self.probe.is_some() {
                self.early = timed("settle_wait", || {
                    self.qualify_hover(run.terminal, run.motion, run.window)
                })?;
            }
        }
        let sleep_until = |cutoff: Instant| -> Result<()> {
            if let Some(run) = run {
                run.window.check()?;
                require(cutoff <= run.window.deadline(), "deadline")?;
            }
            require_child_room(cutoff.saturating_duration_since(Instant::now()))?;
            require(
                DEADLINE.get().is_none_or(|d| cutoff <= d.end()),
                CHILD_DEADLINE,
            )?;
            while Instant::now() < cutoff {
                let mut remaining = cutoff.saturating_duration_since(Instant::now());
                if let Some(run) = run {
                    run.window.check()?;
                }
                if controlled {
                    crate::ipc::proposal_input(|| Ok(()))?;
                }
                if run.is_some() || controlled {
                    remaining = remaining.min(Duration::from_millis(10));
                }
                authority_sleep(remaining)?;
            }
            Ok(())
        };
        if !self.early {
            if let Some((proof, capture)) = tail.filter(|(proof, _)| {
                matches!(*proof.hover_tail.borrow(), RasterHoverTail::NotRequired)
            }) {
                proof.hover_tail.replace(RasterHoverTail::Unavailable);
                if full_dwell {
                    // Charge the full dwell as waiting time, excluding GetImage.
                    authority_sleep(RASTER_STABILITY - TAIL_GAP)?;
                } else {
                    sleep_until(until - TAIL_GAP)?;
                }
                let sample = capture();
                if full_dwell {
                    authority_sleep(TAIL_GAP)?;
                } else {
                    sleep_until(until.max(Instant::now() + TAIL_GAP))?;
                }
                if let Ok(rgb) = sample {
                    proof.hover_tail.replace(RasterHoverTail::Sample(rgb));
                }
            } else if full_dwell {
                authority_sleep(RASTER_STABILITY)?;
            } else {
                sleep_until(until)?;
            }
        }
        #[cfg(test)]
        if let Some((event, outcome)) = tests::HOVER_WAIT_RESULT.take() {
            self.pending.push(event);
            return outcome;
        }
        if let Some(run) = run {
            run.window.check()?;
        }
        crate::ipc::proposal_input(|| Ok(()))?;
        authority_live()
    }

    fn baseline_matches(&self, run: Option<RunHover<'_>>) -> Result<bool> {
        match (&self.probe, run) {
            (Some(probe), Some(run)) => probe.baseline_matches(run.window),
            _ => Ok(false),
        }
    }
}

impl<'a> HoverQualifier for StagedRasterClick<'a> {
    type Target = HoverTerminal<'a>;

    fn qualify_hover(
        &mut self,
        terminal: &Self::Target,
        motion: Stamp,
        window: &StepWindow<'_>,
    ) -> Result<bool> {
        window.check()?;
        let Some(probe) = &mut self.probe else {
            return Ok(false);
        };
        let result = probe.qualify_hover(terminal, motion, window);
        self.pending.append(&mut probe.take_pending());
        // The terminal check may itself span off-point paint. Rejoin the
        // entire drawable here and again with the proof crop under the grab.
        Ok(result?
            && probe.baseline_matches(window)?
            && self.until.is_none_or(|until| Instant::now() < until))
    }
}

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
        let stride = width.checked_mul(3)?;
        if stride == 0 || before.len() != after.len() || !before.len().is_multiple_of(stride) {
            return None;
        }
        let mut delta = Self {
            left: width,
            top: before.len() / stride,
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

/// One comparison policy for both qualifying a change and comparing samples.
/// The live proof always uses the unmasked default. A shadow comparison can
/// exclude pixels, but cannot change the crop, its digests or its coverage.
#[derive(Clone, Copy, Default)]
pub struct RasterComparator<'a> {
    mask: Option<(usize, &'a [bool])>,
}

impl<'a> RasterComparator<'a> {
    pub fn masked(width: u16, height: u16, excluded: &'a [bool]) -> Result<Self> {
        let pixels = frame::extent(width, height)? / 3;
        require(
            excluded.len() == pixels && excluded.iter().filter(|&&v| v).count() <= pixels / 2,
            "invalid_raster_mask",
        )?;
        Ok(Self {
            mask: Some((usize::from(width), excluded)),
        })
    }

    fn covers(self, width: usize, len: usize) -> bool {
        len > 0
            && width
                .checked_mul(3)
                .is_some_and(|stride| stride > 0 && len.is_multiple_of(stride))
            && self
                .mask
                .is_none_or(|(w, mask)| w == width && mask.len() == len / 3)
    }

    /// Compare complete packed RGB crops. Exclusions apply to both samples.
    pub fn same_pixels(self, width: usize, a: &[u8], b: &[u8]) -> bool {
        if a.len() != b.len() || !self.covers(width, a.len()) {
            return false;
        }
        let Some((_, mask)) = self.mask else {
            return a == b;
        };
        mask.iter()
            .zip(a.as_chunks::<3>().0.iter().zip(b.as_chunks::<3>().0))
            .all(|(&excluded, (a, b))| excluded || a == b)
    }
}

// A native publication is the only source of training data. A viewer frame,
// a hover baseline and a settlement probe never enter this history.
type RasterBox = (u16, u16, u16, u16);

#[derive(Clone, PartialEq, Eq)]
struct RasterSource {
    session: String,
    host: String,
    drawable: Witness,
    geometry: u64,
    format: (u8, u8),
    program: Option<(u64, u64)>,
    document: Option<(String, u64)>,
}

impl RasterSource {
    fn read(b: &Binding, f: &Frame) -> Option<Self> {
        if b.owned.is_none()
            || b.retired
            || b.uncertain
            || b.activation.is_some()
            || b.provider.is_some()
            || b.profile.is_some()
            || b.holder.ai().is_err()
            || f.guest.is_some()
            || f.source != "x11.GetImage"
            || (f.geometry_epoch, f.control_epoch, f.sequence)
                != (b.geometry, b.control, b.sequence)
            || (f.xid, f.pid, f.start_time, f.width, f.height)
                != (b.w.xid, b.w.pid, b.w.start_time, b.w.width, b.w.height)
        {
            return None;
        }
        let document = if let Some(browser) = &b.owned_browser {
            let at = browser.publication.as_ref()?;
            if at.frame != f.frame_id
                || at.world_revision != browser.port.owned_world_revision()
                || at.dialog.is_some()
                || !at.popups.is_empty()
                || !at.document.handoff_eligible()
            {
                return None;
            }
            Some((at.document_id.clone(), at.world_revision))
        } else {
            b.program.as_ref()?;
            None
        };
        Some(Self {
            session: f.session.clone(),
            host: f.host.clone(),
            drawable: b.w.clone(),
            geometry: f.geometry_epoch,
            format: (f.depth, f.bpp),
            program: b.program.as_ref().map(|p| p.focus),
            document,
        })
    }

    fn accepts(&self, f: &Frame, size: usize) -> bool {
        let w = &self.drawable;
        f.verify(&self.session, size).is_ok()
            && f.guest.is_none()
            && f.host == self.host
            && f.geometry_epoch == self.geometry
            && (f.depth, f.bpp) == self.format
            && (f.xid, f.pid, f.start_time, f.width, f.height)
                == (w.xid, w.pid, w.start_time, w.width, w.height)
    }
}

#[derive(Clone)]
struct RasterMark {
    id: String,
    sequence: u64,
    started: Instant,
    validated: Instant,
}

impl RasterMark {
    fn precedes(&self, next: &Self) -> bool {
        self.id != next.id
            && self.sequence.checked_add(1) == Some(next.sequence)
            && self.started <= self.validated
            && self.validated <= next.started
            && next.started <= next.validated
    }
}

#[derive(Default)]
struct RasterHistory {
    // Move at most two displaced RGB planes. The third is still published.
    // No clone of a full framebuffer, and no grant, lease or credit here.
    previous: VecDeque<(Frame, Vec<u8>, RasterMark)>,
    latest: Option<(RasterSource, RasterMark)>,
}

impl RasterHistory {
    fn published(
        &mut self,
        old: Option<VisualPublication>,
        f: &Frame,
        source: Option<RasterSource>,
        started: Instant,
    ) {
        let Some(source) = source else {
            *self = Self::default();
            return;
        };
        let mark = RasterMark {
            id: f.frame_id.clone(),
            sequence: f.sequence,
            started,
            validated: Instant::now(),
        };
        if let (Some((prior, pixels, _)), Some((origin, previous))) = (old, self.latest.take())
            && origin == source
            && prior.frame_id == previous.id
            && prior.sequence == previous.sequence
            && prior.control_epoch == f.control_epoch
            && previous.precedes(&mark)
        {
            if self.previous.len() == 2 {
                self.previous.pop_front();
            }
            self.previous.push_back((prior, pixels, previous));
        } else {
            self.previous.clear();
        }
        self.latest = Some((source, mark));
    }

    fn train(&self, current: &VisualPublication, region: RasterBox) -> Option<RasterMask> {
        #[cfg(test)]
        let started = Instant::now();
        let (source, last) = self.latest.as_ref()?;
        let (f, pixels, _) = current;
        let (a, a_rgb, first) = self.previous.front()?;
        let (b, b_rgb, middle) = self.previous.back()?;
        if self.previous.len() != 2
            || !first.precedes(middle)
            || !middle.precedes(last)
            || first.id == last.id
            || last.started.checked_duration_since(first.validated)? < RASTER_STABILITY
        {
            return None;
        }
        for (frame, rgb, mark) in [(a, a_rgb, first), (b, b_rgb, middle), (f, pixels, last)] {
            if frame.control_epoch != f.control_epoch
                || !source.accepts(frame, rgb.len())
                || frame.frame_id != mark.id
                || frame.sequence != mark.sequence
            {
                return None;
            }
        }
        // Walk only R. Even for a full-window effect, training needs no
        // temporary RGB copies of the three publications.
        let rows = RasterProof::rows(a, a_rgb, region)
            .ok()?
            .zip(RasterProof::rows(b, b_rgb, region).ok()?)
            .zip(RasterProof::rows(f, pixels, region).ok()?);
        let mut excluded = Vec::with_capacity(frame::extent(region.2, region.3).ok()? / 3);
        for ((first, second), third) in rows {
            excluded.extend(
                first
                    .as_chunks::<3>()
                    .0
                    .iter()
                    .zip(second.as_chunks::<3>().0)
                    .zip(third.as_chunks::<3>().0)
                    .map(|((a, b), c)| a != b || b != c),
            );
        }
        RasterComparator::masked(region.2, region.3, &excluded).ok()?;
        #[cfg(test)]
        {
            let elapsed = ns(started);
            tests::RASTER_LEARNED.set(Some((excluded.iter().filter(|&&v| v).count(), elapsed)));
        }
        Some(RasterMask {
            source: source.clone(),
            region,
            excluded,
            control: f.control_epoch,
            trained: f.sequence,
            published: f.frame_id.clone(),
            until: last.validated,
        })
    }
}

// Frozen before the guard can move the pointer. Neither the pre-button
// baseline nor any later pixel may expand the exclusions.
struct RasterMask {
    source: RasterSource,
    region: RasterBox,
    excluded: Vec<bool>,
    control: u64,
    trained: u64,
    published: String,
    until: Instant,
}

impl RasterMask {
    fn size(&self) -> (u16, u16) {
        let w = &self.source.drawable;
        (w.width, w.height)
    }

    // A racing paint never qualifies a frame. Preserve the observer's prior
    // comparisons only when every possibly obscured pixel was excluded before
    // motion. Even a single unaccounted pixel breaks coverage. The native
    // fence remains dirty and the live dwell still restarts.
    fn excludes_damage(&self, fence: &RasterFence, event: &Event) -> bool {
        let Event::Unknown(raw) = event else {
            return false;
        };
        if self.region != fence.region
            || self.source.drawable.xid != fence.drawable
            || !fence.known_extent(event, self.size())
            || raw.first().copied() != fence.damage
        {
            return false;
        }
        let (x, y, w, h) = self.region;
        let left = i32::from(i16::from_ne_bytes([raw[16], raw[17]])) - i32::from(x);
        let top = i32::from(i16::from_ne_bytes([raw[18], raw[19]])) - i32::from(y);
        let right = left + i32::from(u16::from_ne_bytes([raw[20], raw[21]]));
        let bottom = top + i32::from(u16::from_ne_bytes([raw[22], raw[23]]));
        left >= 0
            && top >= 0
            && right <= i32::from(w)
            && bottom <= i32::from(h)
            && (top..bottom).all(|row| {
                let offset = row as usize * usize::from(w);
                self.excluded
                    .get(offset + left as usize..offset + right as usize)
                    .is_some_and(|row| !row.contains(&false))
            })
    }
}

struct RasterTrial {
    mask: RasterMask,
    input: String,
    last: RasterMark,
    last_digest: String,
    first: Option<(RasterMark, Vec<u8>, bool)>,
    stable: bool,
}

// By the time the journal syncs only these joined facts are needed.
struct RasterObservation {
    input: String,
    successor: Option<String>,
    digest: String,
    changed: bool,
    stable: bool,
}

impl RasterTrial {
    fn arm(mask: RasterMask, b: &Binding, p: &Proposal) -> Option<Box<Self>> {
        let (f, rgb, _) = b.visual.as_ref()?.publication.as_ref()?;
        let (source, mark) = b.raster_history.latest.as_ref()?;
        if mask.source != *source
            || RasterSource::read(b, f).as_ref() != Some(source)
            || !source.accepts(f, rgb.len())
            || mask.control != f.control_epoch
            || mask.region != p.raster_region().ok()?
            || f.frame_id != p.frame
            || mark.id != f.frame_id
            || mark.sequence != f.sequence
            || mask.trained.checked_add(1) != Some(mark.sequence)
            || mask.published == f.frame_id
            || mask.until > mark.started
        {
            return None;
        }
        Some(Box::new(Self {
            mask,
            input: f.frame_id.clone(),
            last: mark.clone(),
            last_digest: String::new(),
            first: None,
            stable: true,
        }))
    }

    // An interrupted capture cannot start or confirm a dwell. It can still
    // disprove an existing effect, even when only masked paint raced it.
    fn interrupted(&mut self, f: &Frame, pixels: &[u8], started: Instant) -> Option<()> {
        let discarded = RasterMark {
            id: f.frame_id.clone(),
            sequence: f.sequence,
            started,
            validated: Instant::now(),
        };
        if !self.last.precedes(&discarded)
            || f.frame_id == self.input
            || f.frame_id == self.mask.published
            || self
                .first
                .as_ref()
                .is_some_and(|(first, _, _)| first.id == f.frame_id)
        {
            return None;
        }
        if let Some((_, rgb, true)) = &self.first {
            let (_, _, w, h) = self.mask.region;
            let crop = RasterProof::crop(f, pixels, self.mask.region).ok()?;
            let cmp = RasterComparator::masked(w, h, &self.mask.excluded).ok()?;
            self.stable &= cmp.same_pixels(usize::from(w), rgb, &crop);
        }
        self.last = discarded;
        Some(())
    }

    // Called only for a complete, released, post-ACK native probe. Reuse
    // the live readback and its validation clock, never request another.
    fn observe(
        &mut self,
        proof: &RasterProof,
        gesture: &Gesture,
        probe: RasterProbe<'_>,
        validated: Option<Instant>,
    ) -> Option<()> {
        let mask = &self.mask;
        let (_, _, w, h) = mask.region;
        if !proof.dispatched.get()
            || proof.region != mask.region
            || probe.document != mask.source.document.as_ref().map(|(id, _)| id.as_str())
            || frame::extent(w, h).ok()? != probe.rgb.len()
            || probe.frame_id == self.input
            || probe.frame_id == mask.published
            || proof.before_rgb.len() != probe.rgb.len()
            || proof
                .pre_input_rgb
                .borrow()
                .as_ref()
                .is_some_and(|p| p.len() != probe.rgb.len())
            || (proof.positioned_program_click.get().is_some() || proof.unbound_click(gesture))
                && proof.pre_input_rgb.borrow().is_none()
        {
            return None;
        }
        let cmp = RasterComparator::masked(w, h, &mask.excluded).ok()?;
        // Both baselines and the mask are immutable. If the observable
        // pixels match F, its locality and shape verdict still applies.
        let same = self.first.as_ref().and_then(|(_, rgb, qualified)| {
            cmp.same_pixels(usize::from(w), rgb, probe.rgb)
                .then_some(*qualified)
        });
        let changed = same.unwrap_or_else(|| cmp.changed(proof, probe.rgb, gesture, None));
        // An unchanged raw crop has no semantic validation. It can supply
        // a negative comparison, never the beginning of a positive dwell.
        if validated.is_none()
            && (changed
                || proof.receiver.borrow().is_some()
                || proof.browser_readback.borrow().is_some())
        {
            return None;
        }
        let mark = RasterMark {
            id: probe.frame_id.into(),
            sequence: probe.sequence,
            started: probe.started,
            validated: validated.unwrap_or_else(Instant::now),
        };
        if !self.last.precedes(&mark) {
            return None;
        }
        if let Some((first, rgb, qualified)) = &self.first {
            if mark.id == first.id {
                return None;
            }
            // Only a quiet prefix can be replaced by a later F. Never forget
            // a new phase or a reversion, even if the pixels return before G.
            if !qualified && changed {
                let baseline = proof.pre_input_rgb.borrow();
                self.stable &= cmp.same_pixels(
                    usize::from(w),
                    rgb,
                    baseline.as_deref().unwrap_or(&proof.before_rgb),
                );
            } else {
                self.stable &= same.is_some();
            }
        }
        if self
            .first
            .as_ref()
            .is_none_or(|(_, _, qualified)| !qualified && changed)
        {
            self.first = Some((mark.clone(), probe.rgb.to_vec(), changed));
        }
        self.last = mark;
        probe.sha256.clone_into(&mut self.last_digest);
        Some(())
    }

    // Called only after Grounding has independently captured, confirmed
    // and revalidated J, including the receiver, document and original pin.
    fn successor(self, b: &Binding) -> Option<RasterObservation> {
        let (j, pixels, _) = b.visual.as_ref()?.publication.as_ref()?;
        let (source, mark) = b.raster_history.latest.as_ref()?;
        if *source != self.mask.source || mark.id != j.frame_id || mark.sequence != j.sequence {
            return None;
        }
        self.finish(j, pixels, mark.started, true)
    }

    fn finish(
        &self,
        j: &Frame,
        pixels: &[u8],
        started: Instant,
        native: bool,
    ) -> Option<RasterObservation> {
        let (first, rgb, changed) = self.first.as_ref()?;
        let g = &self.last;
        let mask = &self.mask;
        if g.started.checked_duration_since(first.validated)? < RASTER_STABILITY
            || g.sequence <= first.sequence
            || g.id == first.id
            || started <= g.validated
            || j.sequence != g.sequence.checked_add(1)?
            || j.frame_id == g.id
            || j.frame_id == first.id
            || j.frame_id == self.input
            || j.frame_id == mask.published
            || j.control_epoch != mask.control.checked_add(1)?
            || !mask.source.accepts(j, pixels.len())
        {
            return None;
        }
        let (_, _, w, h) = mask.region;
        let crop = RasterProof::crop(j, pixels, mask.region).ok()?;
        let cmp = RasterComparator::masked(w, h, &mask.excluded).ok()?;
        #[cfg(test)]
        if let Some(record) = tests::RASTER_JOIN.take() {
            record(self, j, started);
        }
        Some(RasterObservation {
            input: self.input.clone(),
            successor: native.then(|| j.frame_id.clone()),
            digest: self.last_digest.clone(),
            changed: *changed,
            stable: self.stable && cmp.same_pixels(usize::from(w), rgb, &crop),
        })
    }

    #[cfg(test)]
    fn sample_extra(&self, b: &mut Binding, proof: &RasterProof) {
        // The extra observation is for the Lab's pure Program canvas only.
        // A missing AX or browser readback cannot be supplied by a pixel.
        if self.mask.source.document.is_some() || proof.receiver.borrow().is_some() {
            return;
        }
        if let Some(extra) = &mut b.dead.raster_extra {
            extra.stable &= self.stable;
        } else if self
            .first
            .as_ref()
            .is_some_and(|(f, _, _)| self.last.started >= f.validated + RASTER_STABILITY)
            && let Some(capture) = tests::RASTER_FINAL.take()
        {
            let started = Instant::now();
            if let Some((j, rgb)) = capture(b) {
                b.dead.raster_extra = self.finish(&j, &rgb, started, false);
            }
        }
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
            return RasterComparator::default().same_pixels(width, &self.rgb, rgb);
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

#[derive(Clone, Copy)]
struct RasterProbe<'a> {
    started: Instant,
    sequence: u64,
    frame_id: &'a str,
    document: Option<&'a str>,
    rgb: &'a [u8],
    sha256: &'a str,
}

struct RasterAnchor {
    image: RasterCandidate,
    sequence: u64,
    document: Option<String>,
    /// HV016: the successor F read for a disappearing receiver. G must read
    /// the same one; a surviving receiver anchors `None`.
    successor: Option<ReceiverSuccessor>,
}

/// A wake never creates a sample. Keep the ordinary cadence even with
/// DAMAGE, which cannot cover every child, overlay and authority transition.
struct RasterDwell {
    stable_for: Duration,
    first: Option<RasterAnchor>,
    scoped_paint: Option<ScopedBrowserPaint>,
}

impl RasterDwell {
    fn new(stable_for: Duration) -> Self {
        Self {
            stable_for,
            first: None,
            scoped_paint: None,
        }
    }

    fn reset(&mut self) {
        self.first = None;
    }

    fn interrupted(&mut self, windows: &mut WatchedWindows) -> bool {
        if windows
            .raster
            .as_mut()
            .is_some_and(|f| std::mem::take(&mut f.dirty))
        {
            self.reset();
            return true;
        }
        false
    }

    fn reset_on_error<T>(&mut self, result: Result<T>) -> Result<T> {
        // Recovery can supply a new frame, never time across a missing sample.
        result.inspect_err(|_| self.reset())
    }

    fn wait_damage(
        &mut self,
        wake: Instant,
        wait: impl FnOnce(Instant, &mut Vec<Event>) -> Result<bool>,
        replay: impl FnOnce(Vec<Event>) -> Result<()>,
    ) -> Result<RasterSignal> {
        let mut pending = Vec::new();
        let result = timed("poll_wait", || wait(wake, &mut pending));
        #[cfg(test)]
        if matches!(result, Ok(true)) {
            tests::RASTER_WAKE.set(Some(Instant::now()));
        }
        // HoverDamage::wait reports both its bounded replay cap and timeout
        // as false. Never carry an anchor through a truncated wait.
        let full = pending.len() >= RASTER_PENDING_LIMIT;
        let early = Instant::now() < wake;
        self.reset_on_error(replay(pending))?;
        let hit = self.reset_on_error(result)?;
        if full || (!hit && early) {
            self.reset();
            return Ok(RasterSignal::Lost);
        }
        Ok(if hit {
            RasterSignal::Hint
        } else {
            RasterSignal::Timer
        })
    }

    fn maturity(&self) -> Option<Instant> {
        self.first.as_ref().map(|f| f.image.since + self.stable_for)
    }

    fn next_poll(&self, now: Instant, until: Instant) -> Instant {
        let tick = (now + Duration::from_millis(25)).min(until);
        self.maturity().map_or(tick, |due| due.min(tick))
    }

    /// Validate before dating F. Even a long capture that finishes after
    /// maturity is ineligible as G if it started before the cut.
    #[cfg(test)]
    fn observe(
        &mut self,
        proof: &RasterProof,
        gesture: &Gesture,
        allow_caret: bool,
        probe: RasterProbe<'_>,
        validate: impl FnOnce() -> Option<Instant>,
    ) -> Result<Option<RasterCandidate>> {
        Ok(self
            .observe_joined(proof, gesture, allow_caret, probe, || {
                validate().map(|at| (at, None))
            })?
            .map(|(image, _)| image))
    }

    /// As `observe`, with the readback's successor witness bound to the
    /// anchor. A change of regime (surviving receiver, one successor, another)
    /// re-anchors, so each successor must itself dwell the full period.
    fn observe_joined(
        &mut self,
        proof: &RasterProof,
        gesture: &Gesture,
        allow_caret: bool,
        probe: RasterProbe<'_>,
        validate: impl FnOnce() -> Option<(Instant, Option<ReceiverSuccessor>)>,
    ) -> Result<Option<(RasterCandidate, Option<ReceiverSuccessor>)>> {
        let scoped_delivery = self.scoped_paint.is_some() && proof.dispatched.get();
        if !scoped_delivery && !proof.changed(probe.rgb, gesture, None) {
            self.reset();
            return Ok(None);
        }
        let pixels = if let Some(first) = &mut self.first {
            let image = &mut first.image;
            require(
                probe.frame_id != image.frame_id && probe.sequence > first.sequence,
                "unjoined_effect",
            )?;
            first.document.as_deref() == probe.document
                && image.matches(
                    probe.rgb,
                    probe.sha256,
                    usize::from(proof.region.2),
                    allow_caret,
                )
                && (image.caret.is_none() || proof.changed(probe.rgb, gesture, image.caret))
        } else {
            false
        };
        let Some((validated, successor)) = validate() else {
            self.reset();
            return Ok(None);
        };
        let matches = pixels
            && self
                .first
                .as_ref()
                .is_some_and(|first| first.successor == successor);
        if matches {
            if self.maturity().is_some_and(|due| probe.started >= due) {
                return Ok(self.first.take().map(|f| (f.image, f.successor)));
            }
            return Ok(None);
        }
        self.first = Some(RasterAnchor {
            image: RasterCandidate {
                rgb: probe.rgb.to_vec(),
                sha256: probe.sha256.to_owned(),
                frame_id: probe.frame_id.to_owned(),
                since: validated,
                caret: None,
            },
            sequence: probe.sequence,
            document: probe.document.map(str::to_owned),
            successor,
        });
        Ok(None)
    }
}

enum RasterHoverTail {
    NotRequired,
    Unavailable,
    Sample(Vec<u8>),
}

struct RasterProof {
    region: (u16, u16, u16, u16),
    before_rgb: Vec<u8>,
    before_sha256: String,
    dispatched: std::cell::Cell<bool>,
    gesture_endpoints: std::cell::Cell<Option<[(i32, i32); 2]>>,
    // Both Program and unbound Browser clicks can use this checked point.
    positioned_program_click: std::cell::Cell<Option<(u16, u16)>>,
    pre_input_rgb: std::cell::RefCell<Option<Vec<u8>>>,
    hover_tail: std::cell::RefCell<RasterHoverTail>,
    receiver: std::cell::RefCell<Option<raster_ax::Receiver>>,
    successor_basis: std::cell::RefCell<Option<SuccessorBasis>>,
    ax_fallback: std::cell::Cell<Option<&'static str>>,
    browser_readback: std::cell::RefCell<Option<BrowserRasterReadback>>,
    #[cfg(test)]
    canvas_probe: std::cell::RefCell<Option<crate::cdp::CanvasProbe>>,
}

/// The pre-click inventories (observed and rechecked before dispatch) a named
/// click receiver was issued from. A successor must be an AT-SPI object, and
/// a control view, that neither inventory already contained.
struct SuccessorBasis {
    objects: std::collections::HashSet<String>,
    views: Vec<RasterTargetView>,
    complete: bool,
}

impl SuccessorBasis {
    fn new<'a>(snapshots: impl Iterator<Item = &'a ProgramSnapshot>, observed: bool) -> Self {
        let mut basis = Self {
            objects: Default::default(),
            views: Vec::new(),
            complete: observed,
        };
        for snapshot in snapshots {
            basis.complete &= snapshot.inventory_complete();
            basis.objects.extend(
                snapshot
                    .targets
                    .iter()
                    .map(|target| run_ax::Target::from(target).object),
            );
            basis.views.extend(
                snapshot
                    .click_views()
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|row| RasterTargetView::control(row).ok()),
            );
        }
        basis
    }
}

/// The owned control that replaced a disappearing named receiver at the click
/// point, with the full published inventory it was read from. A dwell anchor
/// carries it, so first and maturing samples must read the same successor.
#[derive(Clone, PartialEq)]
struct ReceiverSuccessor {
    path: String,
    view: RasterTargetView,
    inventory: Vec<Value>,
}

impl RasterProof {
    #[cfg(test)]
    fn stop_canvas(&self, b: &mut Binding) {
        if let Some(probe) = self.canvas_probe.take()
            && let Some(browser) = b.owned_browser.as_mut()
        {
            probe.stop(&mut browser.port);
        }
    }

    fn rows<'a>(
        frame: &Frame,
        pixels: &'a [u8],
        region: RasterBox,
    ) -> Result<impl Iterator<Item = &'a [u8]> + use<'a>> {
        let (x, y, w, h) = region;
        require(
            frame::extent(frame.width, frame.height)? == pixels.len()
                && frame.stride == usize::from(frame.width) * 3
                && w > 0
                && h > 0
                && x.checked_add(w).is_some_and(|r| r <= frame.width)
                && y.checked_add(h).is_some_and(|b| b <= frame.height),
            "invalid_extent",
        )?;
        Ok(crop(pixels, frame.width, region))
    }

    fn crop(frame: &Frame, pixels: &[u8], region: RasterBox) -> Result<Vec<u8>> {
        Ok(Self::rows(frame, pixels, region)?
            .flatten()
            .copied()
            .collect())
    }

    fn new(p: &Proposal, before: &Frame, pixels: &[u8]) -> Result<Self> {
        let region = p.raster_region()?;
        let before_rgb = Self::crop(before, pixels, region)?;
        let before_sha256 = frame::digest(&before_rgb);
        Ok(Self {
            region,
            before_rgb,
            before_sha256,
            dispatched: std::cell::Cell::new(false),
            gesture_endpoints: std::cell::Cell::new(None),
            positioned_program_click: std::cell::Cell::new(None),
            pre_input_rgb: std::cell::RefCell::new(None),
            hover_tail: std::cell::RefCell::new(RasterHoverTail::NotRequired),
            receiver: std::cell::RefCell::new(None),
            successor_basis: std::cell::RefCell::new(None),
            ax_fallback: std::cell::Cell::new(None),
            browser_readback: std::cell::RefCell::new(None),
            #[cfg(test)]
            canvas_probe: std::cell::RefCell::new(None),
        })
    }

    fn caret_changed(&self, pixels: &[u8]) -> bool {
        CaretRegion::difference(&self.before_rgb, pixels, usize::from(self.region.2)).is_some()
    }

    fn unbound_click(&self, gesture: &Gesture) -> bool {
        matches!(gesture, Gesture::Click(..)) && self.unbound_pointer_path(gesture).is_some()
    }

    fn unbound_pointer_path(&self, gesture: &Gesture) -> Option<[(u16, u16); 2]> {
        if self.receiver.borrow().is_some() || self.browser_readback.borrow().is_some() {
            return None;
        }
        match *gesture {
            Gesture::Click(x, y) => Some([(x, y); 2]),
            Gesture::Pointer(PointerAction::Drag(from, to)) => Some([from, to]),
            _ => None,
        }
    }

    fn program_click(&self, gesture: &Gesture) -> Option<(u16, u16)> {
        let point = match *gesture {
            Gesture::Click(x, y) | Gesture::Pointer(PointerAction::RightClick((x, y))) => (x, y),
            _ => return None,
        };
        // An unnamed button can identify the receiver at dispatch, while exposing
        // no semantic readback for the value painted by a canvas or game tile.
        self.receiver
            .borrow()
            .as_ref()
            .is_none_or(|r| r.view.role == "button" && r.view.name.as_deref() == Some(""))
            .then_some(point)
    }

    fn hover_clean(&self, pre_input: Option<&[u8]>) -> bool {
        match &*self.hover_tail.borrow() {
            RasterHoverTail::NotRequired => true,
            RasterHoverTail::Sample(rgb) => pre_input == Some(rgb),
            RasterHoverTail::Unavailable => false,
        }
    }

    fn changed(&self, after: &[u8], gesture: &Gesture, caret: Option<CaretRegion>) -> bool {
        self.hover_clean(self.pre_input_rgb.borrow().as_deref())
            && RasterComparator::default().changed(self, after, gesture, caret)
    }
}

impl RasterComparator<'_> {
    fn changed(
        self,
        proof: &RasterProof,
        after: &[u8],
        gesture: &Gesture,
        caret: Option<CaretRegion>,
    ) -> bool {
        if !proof.dispatched.get() {
            return false;
        }
        let (x, y, w, h) = proof.region;
        let width = usize::from(w);
        let endpoints = proof.gesture_endpoints.get();
        let positioned_click = proof.positioned_program_click.get();
        let pre_input = proof.pre_input_rgb.borrow();
        let live_before = pre_input.as_deref().unwrap_or(&proof.before_rgb);
        if frame::extent(w, h).ok() != Some(after.len())
            || !self.covers(width, after.len())
            || proof.before_rgb.len() != after.len()
            || live_before.len() != after.len()
        {
            return false;
        }
        let (mut left, mut top, mut right, mut bottom) = (width, usize::from(h), 0, 0);
        let mut count = 0;
        for (index, ((before, live_before), after)) in proof
            .before_rgb
            .as_chunks::<3>()
            .0
            .iter()
            .zip(live_before.as_chunks::<3>().0)
            .zip(after.as_chunks::<3>().0)
            .enumerate()
        {
            if before == after
                || live_before == after
                || self.mask.is_some_and(|(_, mask)| mask[index])
            {
                continue;
            }
            let (col, row) = (index % width, index / width);
            let (px, py) = (usize::from(x) + col, usize::from(y) + row);
            // Require action-local evidence within the caller's region. The
            // full region still has to stabilize and match the recapture.
            if positioned_click.is_some_and(|(x, y)| {
                px.abs_diff(usize::from(x)) >= RASTER_CLICK_RADIUS
                    || py.abs_diff(usize::from(y)) >= RASTER_CLICK_RADIUS
            }) {
                continue;
            }
            if caret.is_some_and(|caret| caret.contains(col, row)) {
                continue;
            }
            // Multi-event pointer gestures still exclude their endpoints.
            if endpoints.is_some_and(|endpoints| {
                endpoints
                    .iter()
                    .any(|&(x, y)| (px as i32).abs_diff(x) < 24 && (py as i32).abs_diff(y) < 24)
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
        // A small solid change is ambiguous unless it is painted under the
        // checked pointer and differs from the pre-button sample.
        let painted_at = |px, py| {
            (usize::from(x) + left..usize::from(x) + right).contains(&usize::from(px))
                && (usize::from(y) + top..usize::from(y) + bottom).contains(&usize::from(py))
        };
        let click_dot = pre_input.is_some()
            && (positioned_click.is_some_and(|(px, py)| painted_at(px, py))
                || width == height
                    && matches!(*gesture, Gesture::Click(px, py) if painted_at(px, py)));
        if count < 9 || width < 3 || height < 3 {
            return false;
        }
        if click_dot || width > 16 || height > 40 {
            return true;
        }
        // Excluding pixels cannot supply the hole that disambiguates a
        // small solid rectangle. Only a visible gap counts.
        let excluded = self.mask.map_or(0, |(stride, mask)| {
            (top..bottom)
                .map(|y| {
                    mask[y * stride + left..y * stride + right]
                        .iter()
                        .filter(|&&v| v)
                        .count()
                })
                .sum()
        });
        count + excluded != width * height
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

/// `None` when the sample fails readback. `Some(None)` when the issued
/// receiver (if any) proved its own effect, `Some(Some(successor))` when a
/// disappearing named receiver joined its owned successor (HV016).
fn raster_readback(
    b: &Binding,
    frame: &Frame,
    proof: &RasterProof,
    gesture: &Gesture,
    before: Option<&Editable>,
) -> Option<Option<ReceiverSuccessor>> {
    let mut successor = None;
    raster_readback_into(b, frame, proof, gesture, before, &mut successor).then_some(successor)
}

fn raster_readback_into(
    b: &Binding,
    frame: &Frame,
    proof: &RasterProof,
    gesture: &Gesture,
    before: Option<&Editable>,
    joined: &mut Option<ReceiverSuccessor>,
) -> bool {
    if proof.positioned_program_click.get().is_some() {
        return true;
    }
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
            *joined = receiver_successor(b, proof, issued, access, &title, snapshot, rows, gesture);
            return joined.is_some();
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

/// HV016: a named click receiver left the published inventory. Join it only
/// to an owned control that is new since dispatch and now receives the same
/// point in the same application window. Disappearance alone proves nothing.
/// The dwell anchor carries the result, so the join must also be stable.
#[allow(clippy::too_many_arguments)]
fn receiver_successor(
    b: &Binding,
    proof: &RasterProof,
    issued: &raster_ax::Receiver,
    access: &raster_ax::Access,
    title: &str,
    snapshot: &ProgramSnapshot,
    rows: &[Value],
    gesture: &Gesture,
) -> Option<ReceiverSuccessor> {
    let basis = proof.successor_basis.borrow();
    let basis = basis.as_ref()?;
    let Gesture::Click(x, y) = *gesture else {
        return None;
    };
    let holds = |(left, top, width, height): (i64, i64, i64, i64)| {
        left <= i64::from(x)
            && i64::from(x) < left + width
            && top <= i64::from(y)
            && i64::from(y) < top + height
    };
    let widen = |(left, top, width, height): (i32, i32, i32, i32)| {
        (left.into(), top.into(), width.into(), height.into())
    };
    let (rx, ry, rw, rh) = proof.region;
    if issued.view.name.as_deref().is_none_or(str::is_empty)
        || !basis.complete
        || !snapshot.inventory_complete()
        || rows.len() != snapshot.targets.len()
        || !holds((rx.into(), ry.into(), rw.into(), rh.into()))
    {
        return None;
    }
    let published = snapshot
        .targets
        .iter()
        .zip(rows)
        .map(|(target, row)| {
            RasterTargetView::control(row)
                .ok()
                .map(|view| (run_ax::Target::from(target).object, view))
        })
        .collect::<Option<Vec<_>>>()?;
    // A receiver that moved, or merely changed state, did not disappear.
    if published.iter().any(|(object, view)| {
        object == issued.path() || (view.role == issued.view.role && view.name == issued.view.name)
    }) {
        return None;
    }
    let successor = access.successor(&b.w, title, gesture).ok()?;
    let mut same = published
        .iter()
        .filter(|(_, view)| successor.view.same_widget(view));
    let published_once = same
        .next()
        .is_some_and(|(object, _)| object == successor.path())
        && same.next().is_none();
    // Uncovering, or reflowing, a control either pre-click inventory already
    // held is not a successor: its object or its view was there before.
    (successor.succeeds(issued)
        && holds(widen(successor.view.bounds))
        && published_once
        && !basis.objects.contains(successor.path())
        && !basis
            .views
            .iter()
            .any(|view| successor.view.same_widget(view)))
    .then(|| ReceiverSuccessor {
        path: successor.path().to_owned(),
        view: successor.view.clone(),
        inventory: rows.to_vec(),
    })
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
            let result = self.execute_visual(b, p, record, focus, None);
            if p.decision.action.program_click_id().is_some()
                && let Err(error) = &result
            {
                record["error_detail"] = json!({"stage":"program_input","reason":error.code});
            }
            return result;
        }
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.execute_visual(b, p, record, focus, None)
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
        // Ordinary proposals have no eligible terminal witness.
        hover: Option<RunHover<'_>>,
    ) -> Result<()> {
        self.execute_grounded(b, p, record, focus, hover, None)
    }

    fn execute_grounded(
        &mut self,
        b: &mut Binding,
        p: &Proposal,
        record: &mut Value,
        focus: Option<FocusProgram>,
        hover: Option<RunHover<'_>>,
        guard: Option<&run_grounding::VisualGuard<'_>>,
    ) -> Result<()> {
        if let Some(run) = hover {
            run.window.check()?;
            require(b.credits.contains(&p.frame), "stale_frame")?;
        }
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
            require(b.program.is_some(), "clipboard_display_unproved")?;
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
            let allow_unregistered = !clipboard && click.is_none() && editable.is_none();
            if let Some(snapshot) = view.raster_snapshot(b.main(), allow_unregistered)? {
                match ProgramEdit::raster_target(snapshot, &gesture)? {
                    Some(ProgramTarget::Click(target)) => click = Some(target.clone()),
                    Some(ProgramTarget::Editable(target)) => editable = Some(target.clone()),
                    None => {}
                }
            }
        }
        if matches!(gesture, Gesture::VisualText(_)) && b.program_edit.is_some() {
            require(
                ProgramEdit::raster_text_receiver(&source, b.main(), editable.as_ref()),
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
                Gesture::Copy | Gesture::Paste(_) => Some(semantic_receiver()?),
                Gesture::VisualText(_) if editable.is_some() => semantic_receiver().ok(),
                _ => None,
            }
        } else {
            None
        };
        let gedit_insert = a.kind == "type" && ProgramEdit::expects_editor(&source, b.main());
        let x = Arc::clone(&b.x);
        let mut wake = RasterWake {
            run_motion: false,
            x: &x,
            damage: None,
            moved: false,
        };
        // Passive facts of a legacy semantic click for the private V1
        // observer: the issued publication's crop of the exact control. A run
        // step proves its own visible effect.
        b.click_feedback = match (&click, &raster, hover, guard, program_target) {
            (Some(_), None, None, None, Some(target)) => {
                program_click_feedback(b, target, before, pixels)
            }
            _ => None,
        };
        let mut browser_press = BrowserPress::default();
        let ack = timed("dispatch_input", || {
            b.dispatch(
                &p.frame,
                &gesture,
                focus,
                program_target,
                raster.as_ref().map(|proof| RasterDispatch {
                    proof,
                    wake: &mut wake,
                    hover,
                    guard,
                    browser_press: &mut browser_press,
                }),
            )
        });
        let feedback = b.click_feedback.take();
        if hover.is_some() {
            record["motion"] = json!(wake.run_motion);
        }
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
        let acknowledged = Instant::now();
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
            if let Some(facts) = feedback
                .as_ref()
                .and_then(crate::cdp::ClickFeedback::evidence)
            {
                record["feedback"] = facts;
            }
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
        // The Lab lane takes the armed proof at this split point. Its window
        // settles this ordinal while a later press crosses.
        #[cfg(test)]
        if let Some(lane) = b.dead.overlap.as_mut() {
            lane.sent = Some(overlap::Sent {
                proof: raster.ok_or_else(|| Fault::refuse("unjoined_effect"))?,
                gesture,
                before: serde_json::from_value(json!(before))?,
                source,
                revision,
            });
            return Ok(());
        }
        let expected = p.expected_change(before.width, before.height);
        let region = expected.unwrap_or((0, 0, before.width, before.height));
        let start = Instant::now();
        let legacy_cap = if b.owned_browser.is_some() { 4 } else { 2 };
        let until = child_deadline(4.0, Duration::from_secs(legacy_cap));
        let until = hover.map_or(until, |run| until.min(run.window.deadline()));
        let mut polls = 0;
        let mut insert_unproved = None;
        let program_caret = b.program.is_some() && matches!(gesture, Gesture::Chord(_));
        let ax_fallback = raster.as_ref().and_then(|proof| proof.ax_fallback.get());
        let positioned_click = raster
            .as_ref()
            .is_some_and(|proof| proof.positioned_program_click.get().is_some());
        let unbound_browser_pointer = before_document.is_some()
            && raster
                .as_ref()
                .is_some_and(|proof| proof.unbound_pointer_path(&gesture).is_some());
        let until = if let Some(run) = hover.filter(|_| unbound_browser_pointer) {
            // Leave room for the final Run window check and the effect receipt.
            let budget = AuthorityDeadline::admit(Kind::Ordinary).budget;
            until.min(AuthorityDeadline::before_completion(
                budget,
                run.window.deadline(),
            ))
        } else {
            until
        };
        let mut dwell = RasterDwell::new(
            if !positioned_click
                && raster
                    .as_ref()
                    .is_some_and(|proof| proof.receiver.borrow().is_some())
            {
                Duration::from_millis(100)
            } else {
                RASTER_STABILITY
            },
        );
        let settle_program_ax = ax_fallback.is_none() && !positioned_click;
        let download_triggered = |b: &Binding| {
            b.owned_browser
                .as_ref()
                .is_some_and(|browser| browser.port.download_triggered())
        };
        let settle = || -> Result<Option<Frame>> {
            let modal = focus.is_some();
            let mut active = false;
            if let Some(run) = hover {
                run.window.check()?;
            }
            let (click_paint, scoped_paint) = if let (Some(proof), Some(control)) =
                (&raster, record["ack"]["control_epoch"].as_u64())
            {
                let witness = (&source, before.geometry_epoch, control);
                let scoped = browser_press
                    .scoped
                    .map(|press| press.paint(b, proof.region, acknowledged..until, witness, hover))
                    .transpose()?
                    .flatten();
                let click = if let (None, Some(press)) = (&scoped, browser_press.point) {
                    press.paint(b, proof, &gesture, acknowledged..until, witness, hover)?
                } else {
                    None
                };
                (click, scoped)
            } else {
                (None, None)
            };
            let prompt_browser_paint = click_paint.is_some() || scoped_paint.is_some();
            dwell.scoped_paint = scoped_paint;
            if let Some(proof) = &raster {
                b.dead.raster = Some(RasterFence {
                    drawable: b.w.xid,
                    region: proof.region,
                    damage: if wake.damage.is_some() {
                        b.x.extension_information("DAMAGE")?.map(|e| e.first_event)
                    } else {
                        None
                    },
                    dirty: false,
                });
            }
            loop {
                if let Some(run) = hover {
                    run.window.check()?;
                }
                authority_live()?;
                if raster.is_some() && Instant::now() >= until {
                    break;
                }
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
                // Changes replayed by the wait invalidate the old anchor, but
                // the following capture can still establish a fresh one.
                dwell.interrupted(&mut b.dead);
                let capture_started = Instant::now();
                if unbound_browser_pointer
                    && !prompt_browser_paint
                    && dwell.first.is_none()
                    && record["effect"]["after"].is_object()
                    && until.saturating_duration_since(capture_started) <= RASTER_STABILITY
                {
                    // Keep the joined frame when another capture has no room to dwell.
                    break;
                }
                #[cfg(not(test))]
                let capture = b.capture_frame(&p.session, &p.host, settle_program_ax);
                #[cfg(test)]
                let capture = if tests::DROP_SETTLE_FRAME.replace(false) {
                    Err(Fault::refuse("window_not_viewable"))
                } else {
                    b.capture_frame(&p.session, &p.host, settle_program_ax)
                };
                // A publication can fail after minting its input grant. No
                // settlement probe, successful or otherwise, may export it.
                b.grant.take();
                let (meta, bytes) = match dwell.reset_on_error(capture) {
                    Ok(frame) => frame,
                    Err(e) if matches!(e.code.as_str(), "deadline" | CHILD_DEADLINE) => {
                        return Err(e);
                    }
                    Err(e) => {
                        b.dead.lose_raster_coverage();
                        #[cfg(test)]
                        if let Some(canvas) = &mut b.dead.canvas {
                            canvas.invalidate("lost_capture");
                        }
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
                            let d = deadline_display_lock(&q.display)?;
                            d.idle().is_ok()
                                && (d.revision, d.focus) == q.focus
                                && (modal || revision == Some(d.revision))
                        } else {
                            true
                        };
                        if unbound_browser_pointer
                            && coherent
                            && custody
                            && !b.dead.main_lost
                            && record["effect"]["after"].is_object()
                            && matches!(e.code.as_str(), "cdp_send_failed" | "cdp_read_failed")
                        {
                            // A CDP capture can reach the child cutoff with delivery already joined.
                            authority_live()?;
                        }
                        if coherent
                            && custody
                            && !b.dead.main_lost
                            && pending
                            && if raster.is_some() {
                                wake.retry(b, &mut dwell, until)?
                            } else {
                                settle_retry(until)?
                            }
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
                    if dwell.interrupted(&mut b.dead) {
                        if let Some(mut trial) = b.dead.raster_trial.take() {
                            if RasterSource::read(b, &f).as_ref() == Some(&trial.mask.source)
                                && trial.interrupted(&f, &bytes, capture_started).is_some()
                            {
                                #[cfg(test)]
                                if let Some(extra) = &mut b.dead.raster_extra {
                                    extra.stable &= trial.stable;
                                }
                                b.dead.raster_trial = Some(trial);
                            } else {
                                b.dead.lose_raster_coverage();
                            }
                        }
                        continue;
                    }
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
                                    b.dead.lose_raster_coverage();
                                    dwell.reset();
                                    if !wake.retry(b, &mut dwell, until)? {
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
                    let rgb = RasterProof::crop(&f, &bytes, proof.region)?;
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
                    if let Some(paint) = &click_paint
                        && (after_document != before_document
                            || !paint.confirms(&f, &bytes, &rgb)?)
                    {
                        break;
                    }
                    if let Some(paint) = &dwell.scoped_paint
                        && (after_document != before_document
                            || !RasterProof::rows(&f, &bytes, paint.outer)?
                                .flatten()
                                .eq(&paint.rgb))
                    {
                        break;
                    }
                    let probe = RasterProbe {
                        started: capture_started,
                        sequence: f.sequence,
                        frame_id: &f.frame_id,
                        document: after_document.as_deref(),
                        rgb: &rgb,
                        sha256: &sha256,
                    };
                    // A caret can blink during a document-bound CDP edit or focus change.
                    let browser_caret = after_document.is_some()
                        && after_document == before_document
                        && proof
                            .browser_readback
                            .borrow()
                            .as_ref()
                            .is_some_and(|readback| {
                                matches!(gesture, Gesture::Click(..))
                                    || readback.text_field().is_some()
                            });
                    let mut validated = None;
                    let mature = dwell.observe_joined(
                        proof,
                        &gesture,
                        program_caret || browser_caret,
                        probe,
                        || {
                            let successor =
                                raster_readback(b, &f, proof, &gesture, editable.as_ref())?;
                            validated = Some(Instant::now());
                            validated.map(|at| (at, successor))
                        },
                    )?;
                    if let Some(mut trial) = b.dead.raster_trial.take() {
                        #[cfg(test)]
                        let evaluation = Instant::now();
                        if RasterSource::read(b, &f).as_ref() == Some(&trial.mask.source)
                            && trial.observe(proof, &gesture, probe, validated).is_some()
                        {
                            #[cfg(test)]
                            {
                                tests::RASTER_EVAL_NS
                                    .set(tests::RASTER_EVAL_NS.get() + ns(evaluation));
                                trial.sample_extra(b, proof);
                            }
                            b.dead.raster_trial = Some(trial);
                        } else {
                            b.dead.lose_raster_coverage();
                        }
                    }
                    // F is the first changed capture. The capture has joined
                    // the events queued ahead of its pixels, so paint noted
                    // from here on is later than F.
                    #[cfg(test)]
                    if let Some(canvas) = &mut b.dead.canvas
                        && dwell.first.is_some()
                    {
                        canvas.anchored = true;
                    }
                    // H0: once this reader's own press is accounted for, give
                    // the tracker a baseline of R. Later paint in R ends it
                    // and the next pass takes another.
                    #[cfg(test)]
                    if let Some(rest) = b.dead.rest.as_mut()
                        && rest.wants_anchor()
                        && rest.anchor(&b.x).is_err()
                    {
                        rest.invalidate("capture");
                    }
                    #[cfg(test)]
                    tests::RASTER_PROBE.with_borrow_mut(|observer| {
                        if let Some(observer) = observer {
                            let anchor = dwell
                                .first
                                .as_ref()
                                .filter(|first| first.image.frame_id == f.frame_id)
                                .map(|first| first.image.since);
                            observer(&f.frame_id, capture_started, anchor);
                        }
                    });
                    if let Some((sample, successor)) = mature {
                        let readback = proof.browser_readback.borrow();
                        let proved = readback.as_ref().map_or(Ok(true), |readback| {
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
                            // Fence through the last readback on the same connection.
                            // Never promote G if a drain raced its pixels.
                            b.x.get_input_focus()?.reply()?;
                            wake.replay(b, Vec::new())?;
                            if dwell.interrupted(&mut b.dead) {
                                continue;
                            }
                            if let Some(run) = hover {
                                run.window.check()?;
                            }
                            authority_live()?;
                            if Instant::now() >= until {
                                break;
                            }
                            if unbound_browser_pointer && !prompt_browser_paint {
                                // Leave the probe armed across interrupted dwell retries.
                                // Only the ordinary, fenced F/G pair may cast a shadow vote.
                                #[cfg(test)]
                                if let Some(probe) = proof.canvas_probe.take() {
                                    let browser = b.owned_browser.as_mut().expect("owned browser");
                                    let vote = (|| {
                                        let at = browser.publication.as_ref()?;
                                        if proof.pre_input_rgb.borrow().as_ref()
                                            != Some(&proof.before_rgb)
                                            || before_document != after_document
                                            || sample.rgb != rgb
                                        {
                                            return None;
                                        }
                                        owned_cdp_deadline(&mut browser.port).ok()?;
                                        let vote = probe.finish(
                                            &mut browser.port,
                                            &at.document,
                                            &b.w,
                                            &rgb,
                                        )?;
                                        browser
                                            .port
                                            .check_owned_document(
                                                &browser.profile,
                                                &b.x,
                                                &b.w,
                                                &at.document,
                                            )
                                            .ok()?;
                                        authority_live().ok()?;
                                        (Instant::now() < until
                                            && !browser.port.download_triggered())
                                        .then_some(vote)
                                    })();
                                    if let Some(vote) = vote {
                                        if let Some(report) = tests::CANVAS_VOTE.take() {
                                            report(vote);
                                        }
                                    } else {
                                        probe.stop(&mut browser.port);
                                    }
                                }
                                break;
                            }
                            if let (Some(before), Some(after)) = (&before_document, after_document)
                            {
                                record["effect"]["kind"] = json!("browser-region-change");
                                record["effect"]["before_document_id"] = json!(before);
                                record["effect"]["after_document_id"] = json!(after);
                                if let Some(paint) = &click_paint {
                                    paint.record(
                                        &mut record["effect"],
                                        &after,
                                        &proof.before_sha256,
                                    );
                                }
                                if let Some(paint) = &dwell.scoped_paint {
                                    record["effect"]["document_id"] = json!(after);
                                    record["effect"]["pressed_region_sha256"] =
                                        json!(proof.before_sha256);
                                    record["effect"]["perimeter_sha256"] =
                                        json!(paint.perimeter_sha256);
                                    record["effect"]["pressed_mono_ns"] = json!(paint.pressed_ns);
                                    record["effect"]["paint_mono_ns"] = json!(paint.paint_ns);
                                }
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
                            record["effect"]["after_region_frame_id"] = json!(sample.frame_id);
                            record["effect"]["recapture_region_sha256"] = json!(sha256);
                            if let Some(caret) = sample.caret {
                                record["effect"]["caret"] = caret.witness(&rgb, usize::from(w));
                                if let Some(guard) = guard {
                                    guard.caret.set(Some(caret));
                                }
                            }
                            if !positioned_click && proof.receiver.borrow().is_some() {
                                record["effect"]["semantic_readback"] = json!("atspi");
                                // Only the successor the matured anchor and G both read.
                                if let (Some(issued), Some(successor)) =
                                    (proof.receiver.borrow().as_ref(), successor.as_ref())
                                {
                                    let view = |v: &RasterTargetView| json!({"role":v.role,"name":v.name,"bounds":v.bounds});
                                    record["effect"]["receiver_successor"] = json!({
                                        "issued": view(&issued.view),
                                        "successor": view(&successor.view),
                                    });
                                }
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
                    if !wake.retry(b, &mut dwell, until)? {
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
                        && let after_value =
                            serde_json::from_value::<RasterEditable>(after.view(""))?
                        && serde_json::from_value::<RasterEditable>(issued.view(""))?
                            .proves_replacement(&after_value, text)
                    {
                        authority_live()?;
                        edit.history = ProgramEditHistory::from_edit(current, issued, after);
                        record["effect"]["kind"] = json!("private-clipboard-paste");
                        record["effect"]["sha256"] = json!(frame::digest(text.as_bytes()));
                        record["effect"]["value_sha256"] =
                            json!(frame::digest(after_value.text.as_bytes()));
                        return Ok(None);
                    }
                    require(settle_retry(until)?, "ax_edit_unproved")?;
                    continue;
                }
                if let Some(issued) = editable.as_ref().filter(|_| !save) {
                    let text = a.text.as_deref().unwrap_or_default();
                    let epochs = (f.geometry_epoch, f.control_epoch);
                    let mut proved = false;
                    let mut insert_receiver = None;
                    if gedit_insert {
                        let title = x11::title(&b.x, b.w.xid)?;
                        let readback = match (
                            b.program_edit
                                .as_ref()
                                .and_then(|edit| edit.raster_access.as_ref()),
                            semantic_edit.as_ref(),
                        ) {
                            (Some(access), Some(receiver)) => {
                                access.insert_readback(&b.w, &title, receiver)
                            }
                            _ => Err(Fault::refuse("ax_edit_readback_unavailable")),
                        };
                        b.recheck_program_insert(&source, epochs, revision)?;
                        let readback = if x11::title(&b.x, b.w.xid)? == title {
                            readback
                        } else {
                            Err(Fault::refuse("ax_edit_readback_unavailable"))
                        };
                        if let Err(error) = &readback
                            && raster_ax::insert_receiver_changed(&error.code)
                        {
                            return Err(Fault::refuse("ax_edit_receiver_changed"));
                        }
                        if let (Ok(after), Some(receiver)) = (readback, semantic_edit.as_ref())
                            && issued.insert_progress(
                                &after.editable.text,
                                after.editable.caret,
                                text,
                            )?
                        {
                            record["effect"]["insert_readback"] =
                                raster_ax::insert_witness(&f.frame_id, Some(receiver), Ok(&after));
                            record["effect"]["editable"] = after.editable_view(&f.frame_id);
                            insert_receiver = Some(ProgramInsertReceiver {
                                drawable: b.w.clone(),
                                control_epoch: b.control,
                                receiver: receiver.clone(),
                                editable: after.editable,
                            });
                            proved = true;
                        }
                    }
                    if let Some(edit) = b.program_edit.as_mut()
                        && let Some(view) = edit
                            .publication
                            .as_ref()
                            .filter(|view| view.frame == f.frame_id && view.drawable == b.w)
                    {
                        match view.ax.sample() {
                            Ok(sample) => {
                                if let Some(after) = sample.insert_candidate(issued)?
                                    && issued.check_insert(after, text)?
                                    && (!gedit_insert || proved)
                                {
                                    record["effect"]["editable"] = after.view(&f.frame_id);
                                    edit.history = semantic_edit.as_ref().and_then(|prior| {
                                        let access = edit.raster_access.as_ref()?;
                                        let title = x11::title(&b.x, b.w.xid).ok()?;
                                        let target = RasterTargetView::from(
                                            ProgramTarget::Editable(after),
                                            &sample.snapshot,
                                        )
                                        .ok()?;
                                        let receiver = access
                                            .receiver(
                                                &b.w,
                                                &title,
                                                &target,
                                                Some(after.object()),
                                                &gesture,
                                            )
                                            .ok()?;
                                        if !prior.same_object(&receiver) {
                                            return None;
                                        }
                                        ProgramEditHistory::from_edit(receiver, issued, after)
                                    });
                                    proved = true;
                                }
                            }
                            Err(error) if raster_ax::insert_receiver_changed(&error.code) => {
                                return Err(Fault::refuse("ax_edit_receiver_changed"));
                            }
                            _ => {}
                        }
                    }
                    if proved {
                        b.recheck_program_insert(&source, epochs, revision)?;
                        authority_live()?;
                        if let Some(receiver) = insert_receiver {
                            b.program_edit.as_mut().unwrap().last_insert = Some(receiver);
                        }
                        record["effect"]["kind"] = json!("visible-buffer-insert");
                        return Ok(None);
                    }
                    // This is the Program adapter's joined delivery with an
                    // unverified effect. Preserve it across the child cutoff.
                    record["effect"]["kind"] = json!("program-insert-readback");
                    record["effect"]["insert_readback"] =
                        json!({"frame_id":f.frame_id,"reason":"ax_edit_readback_unavailable"});
                    insert_unproved = Some((epochs, record["effect"].clone()));
                    require(settle_retry(until)?, CHILD_DEADLINE)?;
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
        b.dead.raster = None;
        #[cfg(test)]
        if let Some(proof) = &raster {
            proof.stop_canvas(b);
        }
        let effect = match hover {
            Some(run) => run.window.check().and(effect),
            None => effect,
        };
        let effect = match effect {
            Err(error)
                if matches!(gesture, Gesture::Paste(_))
                    && raster.is_none()
                    && !b.uncertain
                    && b.w == source
                    && (b.geometry, b.control)
                        == (before.geometry_epoch, before.control_epoch + 1) =>
            {
                record["status"] = json!("unproved");
                record["reason"] = json!(error.code);
                Ok(None)
            }
            Err(error) if error.code == CHILD_DEADLINE => {
                if let Some((epochs, abstention)) = insert_unproved {
                    b.recheck_program_insert(&source, epochs, revision)?;
                    record["effect"] = abstention;
                    Ok(None)
                } else if raster.is_some() {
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
    use x11::tests::{TestDisplay, window};
    use x11rb::wrapper::ConnectionExt as _;

    type Interposition = RefCell<Option<Box<dyn FnOnce()>>>;
    type CanvasVote = RefCell<Option<Box<dyn FnOnce(bool)>>>;
    type HoverDocumentCheck = RefCell<Option<Box<dyn FnMut(bool) -> Result<()>>>>;
    type ProbeObserver = RefCell<Option<Box<dyn FnMut(&str, Instant, Option<Instant>)>>>;
    type ProgramPreProbe = RefCell<Option<Box<dyn FnOnce(&ProgramSample)>>>;
    type FinalCapture = RefCell<Option<Box<dyn FnOnce(&Binding) -> Option<(Frame, Vec<u8>)>>>>;
    type RasterJoin = RefCell<Option<Box<dyn FnOnce(&RasterTrial, &Frame, Instant)>>>;
    thread_local! {
        pub(super) static CANVAS_VOTE: CanvasVote = const { RefCell::new(None) };
        pub(super) static CANVAS_AUDIT: RefCell<Option<x11::canvas::Audit>> = const { RefCell::new(None) };
        pub(super) static AFTER_CALIBRATION: Interposition = const { RefCell::new(None) };
        pub(super) static AFTER_CANVAS_MOTION: Interposition = const { RefCell::new(None) };
        pub(super) static CANVAS_LEG_END: Interposition = const { RefCell::new(None) };
        pub(super) static AFTER_CAPTURE_REFRESH: Interposition = const { RefCell::new(None) };
        pub(super) static AFTER_PROGRAM_PRE_PROBE: ProgramPreProbe = const { RefCell::new(None) };
        pub(super) static RASTER_LEARNED: Cell<Option<(usize, u64)>> = const { Cell::new(None) };
        pub(super) static RASTER_EVAL_NS: Cell<u64> = const { Cell::new(0) };
        pub(super) static RASTER_JOIN: RasterJoin = const { RefCell::new(None) };
        pub(super) static RASTER_FINAL: FinalCapture = const { RefCell::new(None) };
        pub(super) static RASTER_PROBE: ProbeObserver = const { RefCell::new(None) };
        pub(super) static RASTER_WAKE: Cell<Option<Instant>> = const { Cell::new(None) };
        pub(super) static BEFORE_AUTHORITY_WAIT: Interposition = const { RefCell::new(None) };
        pub(super) static AFTER_JOB_LOCK: Interposition = const { RefCell::new(None) };
        pub(super) static BEFORE_PROGRAM_PUBLICATION: Interposition = const { RefCell::new(None) };
        pub(super) static BEFORE_RUN_FINAL: Interposition = const { RefCell::new(None) };
        pub(super) static AFTER_PROGRAM_FOCUS: Interposition = const { RefCell::new(None) };
        pub(super) static BEFORE_DISPATCH_CUSTODY: Interposition = const { RefCell::new(None) };
        pub(super) static BEFORE_DELIVERY_PROOF: Interposition = const { RefCell::new(None) };
        pub(super) static AFTER_RASTER_HOVER: Interposition = const { RefCell::new(None) };
        // A Lab veto for the overlapped lane: withhold the application reply
        // (None) or one ordinal's final join until an instant. It can only
        // keep a proof open, never supply one.
        pub(super) static OVERLAP_HOLD: Cell<Option<(Option<u8>, Instant)>> = const { Cell::new(None) };
        pub(super) static HOVER_DOCUMENT_CHECK: HoverDocumentCheck = const { RefCell::new(None) };
        pub(super) static HOVER_WAIT_RESULT: RefCell<Option<(Event, Result<()>)>> = const { RefCell::new(None) };
        pub(super) static BEFORE_SETTLE: Interposition = const { RefCell::new(None) };
        pub(super) static BEFORE_BROWSER_POPUP_RECHECK: Interposition = const { RefCell::new(None) };
        pub(super) static ROTATE_BROWSER_AFTER_PIXELS: Cell<bool> = const { Cell::new(false) };
        pub(super) static BEFORE_ACTIVATION_RESTORE: Interposition = const { RefCell::new(None) };
        pub(super) static LOSE_WATCH_CONNECTION: Cell<bool> = const { Cell::new(false) };
        pub(super) static BEFORE_XTEST_ACK: Interposition = const { RefCell::new(None) };
        pub(super) static FAIL_XTEST_ACK: Cell<bool> = const { Cell::new(false) };
        pub(super) static FAIL_PROGRAM_RAISE: Cell<bool> = const { Cell::new(false) };
        pub(super) static DROP_SETTLE_FRAME: Cell<bool> = const { Cell::new(false) };
    }

    pub(super) fn interpose(hook: &'static LocalKey<Interposition>) {
        if let Some(after) = hook.take() {
            after();
        }
    }

    pub(super) fn check_hover_document(early: bool) -> Result<()> {
        HOVER_DOCUMENT_CHECK.with_borrow_mut(|hook| match hook {
            Some(check) => check(early),
            None => Ok(()),
        })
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
            positioned_program_click: Cell::new(None),
            pre_input_rgb: RefCell::new(None),
            hover_tail: RefCell::new(RasterHoverTail::NotRequired),
            receiver: RefCell::new(None),
            successor_basis: RefCell::new(None),
            ax_fallback: Cell::new(None),
            browser_readback: RefCell::new(None),
            canvas_probe: RefCell::new(None),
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

    pub(super) fn action(kind: &str, fields: Value) -> Action {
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
    fn pv1_click_feedback_yields_to_timing_and_terminal_identity() {
        let room = crate::ipc::result_room();
        let timing = json!({"stages":[["cdp", 10, 20]], "begin_ns":10, "end_ns":30});
        for program in [false, true] {
            let mut reply = if program {
                json!({"terminal":{"status":"settled","dispatch_count":1}})
            } else {
                json!({"effect":{"kind":"focused_control"},"control_epoch":2})
            };
            let path = if program { "/terminal" } else { "" };
            reply.pointer_mut(path).unwrap()["feedback"] = json!({"ack_ns":30});
            let small = reply.clone();
            bound_click_feedback(&mut reply);
            assert_eq!(reply, small);

            // With timing the reply is one byte over budget. Only feedback may go.
            reply.pointer_mut(path).unwrap()["_native_timing"] = timing.clone();
            reply["padding"] = json!("");
            reply["padding"] =
                json!("x".repeat(room + 1 - serde_json::to_vec(&reply).unwrap().len()));
            let mut expected = reply.clone();
            expected
                .pointer_mut(path)
                .unwrap()
                .as_object_mut()
                .unwrap()
                .remove("feedback");
            if !program {
                reply.as_object_mut().unwrap().remove("_native_timing");
            }
            bound_click_feedback(&mut reply);
            if !program {
                reply["_native_timing"] = timing.clone();
            }
            assert_eq!(reply, expected);
            assert!(serde_json::to_vec(&reply).unwrap().len() <= room);
        }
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
        let mut scoped = oversized.clone();
        let witness = json!({"frame_id":"next","receiver_sha256":"a".repeat(64),
                             "value_sha256":"b".repeat(64),"caret":42});
        scoped["terminal"]["effect"]["insert_readback"] = witness.clone();
        bound_editable_reply(&mut scoped).unwrap();
        assert!(serde_json::to_vec(&scoped).unwrap().len() <= room);
        assert_eq!(scoped["terminal"]["effect"]["insert_readback"], witness);
        assert!(scoped["terminal"]["effect"].get("editable").is_none());
        assert_eq!(scoped["terminal"]["dispatch_count"], 1);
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
        // Both identical requests queue behind the same binding and must share one terminal.
        let held = binding.lock().unwrap();
        let first = thread::scope(|scope| {
            let mut flights = Vec::new();
            for _ in 0..2 {
                let job = service.job(&proposal);
                let proposal = proposal.clone();
                let (ready, waiting) = mpsc::channel();
                flights.push(scope.spawn(move || {
                    BEFORE_AUTHORITY_WAIT.set(Some(Box::new(move || ready.send(()).unwrap())));
                    x11::deadline(Instant::now() + Duration::from_secs(8));
                    job.run(proposal, false).unwrap().0
                }));
                waiting.recv_timeout(Duration::from_secs(2)).unwrap();
            }
            drop(held);
            let mut replies = flights.into_iter().map(|flight| flight.join().unwrap());
            let first = replies.next().unwrap();
            assert_eq!(replies.next().unwrap(), first);
            first
        });
        assert_eq!(first["terminal"]["status"], "settled", "{first}");
        assert_eq!(first["terminal"]["dispatch_count"], 1);
        assert_eq!(raster_events(&actor).len(), 2);
        let replay = service.job(&proposal).run(proposal, true).unwrap().0;
        assert_eq!(replay, first);

        let mut held = binding.lock().unwrap();
        let frame = held.capture("s", "h").unwrap().0;
        let mut body = modal_proposal(&frame, "revoked-before-release", "");
        body["decision"]["expectation"] = json!({"kind":"none","region":null});
        let proposal = *Proposal::decode(&body.to_string()).unwrap();
        let job = service.job(&proposal);
        let (ready, waiting) = mpsc::channel();
        let worker = thread::spawn(move || {
            BEFORE_AUTHORITY_WAIT.set(Some(Box::new(move || ready.send(()).unwrap())));
            x11::deadline(Instant::now() + Duration::from_secs(8));
            job.run(proposal, false).unwrap().0
        });
        waiting.recv_timeout(Duration::from_secs(2)).unwrap();
        held.revoke();
        drop(held);
        let refused = worker.join().unwrap();
        assert_eq!(refused["terminal"]["status"], "refused");
        assert_eq!(refused["terminal"]["reason"], "stale_target");
        assert_eq!(refused["terminal"]["dispatch_count"], 0);
        assert!(raster_events(&actor).is_empty());
    }

    #[test]
    fn authority_queue_rejects_poison_on_release() {
        use std::{sync::mpsc, thread};

        let lock = Arc::new(AuthorityLock::new(()));
        let owner = lock.clone();
        let (held, locked) = mpsc::channel();
        let (waiting, wait) = mpsc::channel();
        let worker = thread::spawn(move || {
            let _guard = owner.lock().unwrap();
            held.send(()).unwrap();
            wait.recv_timeout(Duration::from_secs(2)).unwrap();
            panic!("poison authority");
        });
        locked.recv_timeout(Duration::from_secs(2)).unwrap();
        BEFORE_AUTHORITY_WAIT.set(Some(Box::new(move || waiting.send(()).unwrap())));
        let _scope = AuthorityDeadline::admit(Kind::Ordinary)
            .limit_child(Instant::now() + Duration::from_secs(1))
            .enter();
        let fault = deadline_lock(&lock).err().unwrap();
        assert_eq!(fault.code, "runtime");
        assert!(fault.detail.contains("poisoned"));
        assert!(worker.join().is_err());
    }

    #[test]
    #[ignore = "GB10 A/A and AB/BA timing fixture"]
    fn perf14_authority_timing() {
        use crate::action::mono_ns;
        use std::{rc::Rc, sync::mpsc, thread};

        let display = TestDisplay::new();
        let actor = display.connect();
        let mut service = Service::new(&display.work).unwrap();
        service.incarnation = "h".into();
        service.start_run("run-1", "s").unwrap();
        let mut binding = program_fixture(&display, &actor);
        actor
            .change_window_attributes(
                binding.w.xid,
                &ChangeWindowAttributesAux::new()
                    .event_mask(EventMask::BUTTON_PRESS | EventMask::BUTTON_RELEASE),
            )
            .unwrap()
            .check()
            .unwrap();
        let frame = binding.capture("s", "h").unwrap().0;
        service.publish(display.identity().0, binding, json!({}), "s".into());
        let binding = &service.live["s"].binding;
        let mut body = modal_proposal(&frame, "perf14-replay", "");
        body["decision"]["expectation"] = json!({"kind":"none","region":null});
        let proposal = *Proposal::decode(&body.to_string()).unwrap();
        let terminal = service
            .job(&proposal)
            .run(proposal.clone(), false)
            .unwrap()
            .0;
        assert_eq!(terminal["terminal"]["status"], "settled");
        assert_eq!(terminal["terminal"]["dispatch_count"], 1);
        assert_eq!(raster_events(&actor).len(), 2);

        let measure = |job: Job, proposal: Proposal| {
            let acquire = Rc::new(Cell::new(0));
            let stamp = acquire.clone();
            AFTER_JOB_LOCK.set(Some(Box::new(move || stamp.set(mono_ns()))));
            let _timing = TimingRequest::start();
            let start = mono_ns();
            let reply = job.run(proposal, false).unwrap().0;
            let wall = mono_ns() - start;
            assert_eq!(reply, terminal);
            let queue = native_timing().and_then(|timing| {
                timing["stages"]
                    .as_array()?
                    .iter()
                    .find(|row| row[0] == "queue_wait")?[2]
                    .as_u64()
            });
            (acquire.get(), queue, wall)
        };
        for sample in 0..20 {
            let held = binding.lock().unwrap();
            let job = service.job(&proposal);
            let queued = proposal.clone();
            let (ready, waiting) = mpsc::channel();
            let (wait, release, (acquire, queue, wall)) = thread::scope(|scope| {
                let flight = scope.spawn(|| {
                    BEFORE_AUTHORITY_WAIT
                        .set(Some(Box::new(move || ready.send(mono_ns()).unwrap())));
                    measure(job, queued)
                });
                let wait = waiting.recv_timeout(Duration::from_secs(2)).unwrap();
                thread::sleep(Duration::from_millis(5));
                let release = mono_ns();
                drop(held);
                (wait, release, flight.join().unwrap())
            });
            println!(
                "PERF14 {}",
                json!({
                    "sample":sample, "route":"contended", "wait_ns":wait, "release_ns":release,
                    "acquire_ns":acquire, "queue_wait_ns":queue, "wall_ns":wall,
                })
            );
            let (_, queue, wall) = measure(service.job(&proposal), proposal.clone());
            assert!(queue.is_none());
            println!(
                "PERF14 {}",
                json!({
                    "sample":sample, "route":"sequential", "queue_wait_ns":queue, "wall_ns":wall,
                })
            );
        }
        assert!(raster_events(&actor).is_empty());
        assert_eq!(service.ledger.read("run-1").unwrap().entries.len(), 1);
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
    fn authority_open_fault_preserves_staged_and_cleanup_detail() {
        let budget = RequestBudget::current(Kind::OwnedOpen).limit(Duration::from_millis(500));
        x11::deadline(budget.operation_deadline());
        with_open_budget(budget, Kind::OwnedOpen, || {
            let staged = environment::browser_open_stage(
                Fault::refuse("profile_clone_timeout"),
                "profile_clone",
                None,
            );
            let detail = staged.detail.clone();
            let expired = open_fault(staged);
            assert_eq!((expired.rc, expired.code.as_str()), (2, "deadline"));
            assert_eq!(expired.detail, detail);

            let cleanup = Fault::cleanup("owned group still running");
            let expired = open_fault(cleanup.clone());
            assert_eq!(
                (expired.rc, expired.code, expired.detail),
                (cleanup.rc, cleanup.code, cleanup.detail)
            );
        });
    }

    #[test]
    fn authority_open_child_budget_uses_admitted_scale() {
        let calibration = crate::budget::Calibration::from_load(
            None,
            None,
            crate::budget::CpuCapacity {
                affinity_cpus: None,
                quota_cpus: None,
                effective_cpus: None,
            },
        );
        let budget = RequestBudget::start(calibration, Kind::Ordinary);
        with_open_budget(budget, Kind::Ordinary, || {
            let original = Duration::from_millis(500);
            let scaled = budget.scaled(0.5);
            assert!(scaled > original);
            let before = Instant::now();
            let end = child_deadline(0.5, original);
            assert!(end >= before + scaled && end <= Instant::now() + scaled);
        });
    }

    #[test]
    fn authority_open_cleanup_restores_x11_and_authority_deadlines() {
        let display = TestDisplay::new();
        let actor = display.connect();
        let Binding { x, w, owned, .. } = program_fixture(&display, &actor);
        let mut owned = owned.unwrap();
        let short = RequestBudget::current(Kind::Ordinary).limit(Duration::from_millis(500));
        let startup_probe = display.connect();
        x11::deadline(short.operation_deadline());
        with_open_budget(short, Kind::Ordinary, || {
            assert!(open_deadline().unwrap() <= Instant::now());
            assert!(
                startup_probe.sync().is_err(),
                "X11 must use the expired startup cutoff"
            );
        });

        let budget = RequestBudget::current(Kind::OwnedOpen).limit(Duration::from_secs(7));
        let operation_end = budget.operation_deadline();
        let cleanup_end = operation_end - budget.scaled(COMPLETION_RESERVE_SECONDS);
        x11::deadline(operation_end);

        with_open_budget(budget, Kind::OwnedOpen, || {
            let cutoff = open_deadline().unwrap();
            assert!(Instant::now() < cutoff);
            let receipt = cleanup_failed_open_with(
                &mut owned,
                &x,
                &w,
                &Fault::refuse("wrong_document"),
                || {
                    // Enter finish_with while startup is still live, then exercise X11
                    // during cleanup after the startup deadline has passed.
                    std::thread::sleep(cutoff.saturating_duration_since(Instant::now()));
                    actor.sync().expect("X11 must use the cleanup reserve");
                    assert_eq!(DEADLINE.get().unwrap().end(), cleanup_end);
                    authority_live().unwrap();
                },
            )
            .unwrap();
            assert_eq!(receipt["display_clean"], true);
            assert_eq!(open_deadline(), Some(cutoff));
            assert_eq!(authority_live().unwrap_err().code, "deadline");
            assert!(x.sync().is_err(), "X11 must restore the startup cutoff");
        });
        assert!(DEADLINE.get().is_none());
        actor.sync().unwrap();

        let unwind = std::panic::catch_unwind(|| {
            with_open_budget(budget, Kind::OwnedOpen, || {
                std::panic::resume_unwind(Box::new("test unwind"))
            })
        });
        assert!(unwind.is_err());
        assert!(DEADLINE.get().is_none());
        actor
            .sync()
            .expect("X11 must restore the IPC deadline on unwind");
    }

    #[test]
    fn authority_teardown_retains_custody_until_removal_is_proved() {
        use std::fs;

        let display = TestDisplay::new();
        let mut service = Service::new(&display.work).unwrap();
        let staging = display.work.join("owned");
        fs::create_dir(&staging).unwrap();
        let mut env = Owned::new(&staging, display.identity().0).unwrap();
        let path = fs::read_dir(&staging)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        // A stalled rollback must not remove the tree after its own allowance.
        let budget = RequestBudget::current(Kind::Ordinary);
        let budget =
            budget.limit(budget.scaled(COMPLETION_RESERVE_SECONDS) + Duration::from_millis(50));
        with_open_budget(budget, Kind::Ordinary, || {
            let _cleanup = open_cleanup_scope().unwrap();
            let end = open_cleanup_end().unwrap();
            std::thread::sleep(end.saturating_duration_since(Instant::now()));
            assert_eq!(env.rollback().unwrap_err().code, "cleanup_unproved");
            assert!(env.has_custody(true) && path.is_dir());
        });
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
            assert_eq!(
                service
                    .require_display_available(display.identity().0)
                    .unwrap_err()
                    .code,
                "cleanup_pending"
            );
            fs::remove_dir(&path).unwrap();
            fs::rename(&original, &path).unwrap();
            let receipt = service.close("lost", true, Some(7)).unwrap().0;
            assert_eq!(receipt["display_clean"], true);
            assert!(!path.exists() && service.pending.is_empty());
            service
                .require_display_available(display.identity().0)
                .unwrap();
            assert_eq!(service.close("lost", true, Some(7)).unwrap().0, receipt);
            assert_eq!(authority_live().unwrap_err().code, "deadline");
        });
    }

    #[test]
    fn program_ax_joined_raster_without_focused_receiver() {
        let mut drawable = Witness {
            xid: 2,
            pid: 3,
            start_time: 4,
            executable: "gedit".into(),
            class: String::new(),
            parent: 1,
            x: 0,
            y: 0,
            width: 100,
            height: 100,
            depth: 24,
            visual: 5,
        };
        for (reason, editor, expected) in [
            ("ax_ambiguous_editable", true, (false, false, false)),
            ("ax_ambiguous_editable", false, (false, false, false)),
            ("ax_tree_incomplete", true, (true, true, false)),
            ("ax_tree_incomplete", false, (true, true, true)),
        ] {
            drawable
                .executable
                .set_file_name(if editor { "gedit" } else { "fixture" });
            let snapshot = ProgramSnapshot {
                editable: Err(reason.into()),
                targets: Vec::new(),
                click_budget_omitted_count: 0,
                geometry_withheld: false,
                click_inventory_stable: true,
                cut: Default::default(),
                walk_failure: None,
            };
            assert_eq!(
                ProgramEdit::joined_raster_input(&snapshot, &drawable, drawable.xid),
                expected,
                "{reason}, editor={editor}"
            );
        }
    }

    #[test]
    fn program_insert_join_classifies_receiver_loss() {
        for (reason, changed) in [
            (crate::atspi::AX_DEADLINE, false),
            ("ax_receiver_changed", false),
            ("ax_target_changed", true),
        ] {
            let ax = ProgramAx::failed(Fault::refuse(reason));
            let error = ax.sample().err().unwrap();
            assert_eq!(
                raster_ax::insert_receiver_changed(&error.code),
                changed,
                "{reason}"
            );
        }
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
            last_insert: None,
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
            let view = editor.view("issued", &drawable, drawable.xid).unwrap();
            assert_eq!(
                view,
                json!({"frame_id":"issued","status":"unavailable",
                "ax_readiness":"pending","reason":reason,"next_action":"observe",
                "raster_input":{"pointer":reason == APP_UNREGISTERED,
                                "key":reason == APP_UNREGISTERED,
                                "text":reason == APP_UNREGISTERED}})
            );
            let mut gedit = drawable.clone();
            gedit.executable.set_file_name("gedit");
            let mut editor_view = editor.publication.take().unwrap();
            editor_view.drawable = gedit.clone();
            editor.publication = Some(editor_view);
            assert_eq!(
                editor.view("issued", &gedit, gedit.xid).unwrap()["raster_input"],
                json!({"pointer":false,"key":false,"text":false})
            );
            assert!(editor.view("other-frame", &gedit, gedit.xid).is_none());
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

        let mut b = f.binding.lock().unwrap();
        let mut other = b.w.clone();
        other.parent = other.parent.wrapping_add(1);
        b.program_edit.as_mut().unwrap().publication = Some(ProgramPublication {
            frame: id.into(),
            drawable: other,
            ax: ProgramAx::Pending(Fault::refuse(APP_UNREGISTERED)),
        });
        let blocked = b.program_editable(id).unwrap().0;
        assert_eq!(blocked["reason"], "ax_bridge_unavailable");
        assert_eq!(
            blocked["raster_input"],
            json!({"pointer":false,"key":false,"text":false})
        );
        b.program_edit = None;
        let fallback = b.program_editable(id).unwrap().0;
        assert_eq!(fallback["reason"], "ax_bridge_unavailable");
        assert_eq!(
            fallback["raster_input"],
            json!({"pointer":true,"key":true,"text":true})
        );
    }

    #[test]
    #[ignore = "requires GTK 3, PyGObject and AT-SPI on a private display"]
    fn program_ax_joined_raster_offers_follow_receivers() {
        use std::fs;
        use std::os::linux::net::SocketAddrExt;
        use std::os::unix::{fs::DirBuilderExt, net::UnixListener};
        use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};

        let (display, _reservation) = (140..160)
            .find_map(|n| {
                let addr = std::os::unix::net::SocketAddr::from_abstract_name(format!(
                    "standpoint-display-{n}"
                ))
                .unwrap();
                let reservation = UnixListener::bind_addr(&addr).ok()?;
                (!x11::xsocket(n).exists() && !Path::new(&format!("/tmp/.X{n}-lock")).exists())
                    .then_some((n, reservation))
            })
            .expect("free private display");
        let work = std::env::temp_dir().join(format!("sp-joined-{}", token().unwrap()));
        fs::DirBuilder::new().mode(0o700).create(&work).unwrap();
        let mut owned = Owned::new(&work, display).unwrap();
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            let python = fs::canonicalize("/usr/bin/python3").unwrap();
            let (image, _) =
                environment::FileIdentity::open(&python, Path::new("/usr"), "fixture_image")
                    .unwrap();
            let expand = work.join("expand");
            let edit = work.join("edit");
            let launch = environment::Launch::Argv {
                argv: vec![
                    python.to_str().unwrap().into(),
                    "-c".into(),
                    r#"import gi, sys
from pathlib import Path
gi.require_version("Gtk", "3.0")
from gi.repository import GLib, Gtk
window = Gtk.Window(title="joined raster fixture")
window.set_default_size(360, 180)
panel = Gtk.Fixed()
window.add(panel)
entry = Gtk.Entry()
panel.put(entry, 20, 20)
button = Gtk.Button(label="Focus")
panel.put(button, 20, 70)
window.show_all()
button.grab_focus()

def expand():
    edit = Path(sys.argv[2])
    if edit.exists():
        entry.set_text("updated while polling")
        edit.unlink()
    if not Path(sys.argv[1]).exists():
        return True
    for _ in range(400):
        label = Gtk.Label(label="child")
        panel.put(label, 0, 0)
        label.show()
    return False

GLib.timeout_add(25, expand)
Gtk.main()
"#
                    .into(),
                    expand.to_str().unwrap().into(),
                    edit.to_str().unwrap().into(),
                ],
            };
            let kind = Kind::Ordinary;
            let (_, drawable, _, _, launch_info) =
                with_open_budget(RequestBudget::current(kind), kind, || {
                    owned.open_program(
                        environment::Seat::New("640x480x24".into()),
                        &launch,
                        None,
                        Some(&image),
                    )
                })
                .unwrap();
            let access = owned
                .take_program_access()
                .unwrap_or_else(|| panic!("{launch_info}"));
            let reader = ProgramReader::new(access).unwrap();
            let title = "joined raster fixture";
            let mut editor = ProgramEdit {
                reader: Ok(reader),
                startup_read: false,
                raster_access: None,
                publication: None,
                history: None,
                last_insert: None,
            };
            let until = Instant::now() + PROGRAM_STARTUP_BUDGET;
            let old = loop {
                if let Ok(sample) = editor.probe(
                    &drawable,
                    Some(title),
                    drawable.xid,
                    false,
                    ProgramRead::Recheck(None),
                ) && sample
                    .snapshot
                    .editable
                    .as_ref()
                    .is_ok_and(|edit| !edit.focused)
                {
                    break sample;
                }
                assert!(retry_poll(until), "registered unfocused editor");
            };
            AFTER_PROGRAM_PRE_PROBE.set(Some(Box::new(move |sample| {
                assert!(
                    sample.retained,
                    "expected poll retention, walk failure={:?}, editable error={:?}",
                    sample.snapshot.walk_failure,
                    sample.snapshot.editable.as_ref().err()
                );
                assert!(sample.snapshot.walk_failure.is_none() && sample.snapshot.editable.is_ok());
                eprintln!(
                    "AXOBS1 Observe: retained, walk_failure=None, editable=Ok, budget_cap_ms={}",
                    PROGRAM_READ_BUDGET.as_millis()
                );
                fs::write(&edit, []).unwrap();
                let until = Instant::now() + PROGRAM_READ_BUDGET;
                while edit.exists() {
                    assert!(retry_poll(until), "fixture edit completed");
                }
            })));
            let before = editor
                .capture_probe(
                    &drawable,
                    title,
                    drawable.xid,
                    false,
                    ProgramRead::Observe {
                        expects_editor: true,
                    },
                )
                .unwrap();
            let after = editor
                .probe(
                    &drawable,
                    Some(title),
                    drawable.xid,
                    false,
                    ProgramRead::Recheck(None),
                )
                .unwrap();
            assert!(!before.retained && !after.retained);
            assert!(
                before.snapshot.walk_failure.is_none() && after.snapshot.walk_failure.is_none()
            );
            assert!(before.snapshot.editable.is_ok() && after.snapshot.editable.is_ok());
            assert!(old.receiver == before.receiver && before.receiver == after.receiver);
            let editable =
                |sample: &ProgramSample| sample.snapshot.editable.as_ref().unwrap().view("");
            let (old_view, new_view) = (editable(&old), editable(&before));
            let changed: Vec<_> = old_view
                .as_object()
                .unwrap()
                .iter()
                .filter_map(|(name, value)| (new_view[name] != *value).then_some(name.as_str()))
                .collect();
            assert_eq!(changed, ["text"]);
            assert!(
                ProgramEdit::join(before, after, true).is_ok(),
                "poll expiry must refresh the editable before capture"
            );
            let fresh = editor
                .probe(
                    &drawable,
                    Some(title),
                    drawable.xid,
                    false,
                    ProgramRead::Recheck(None),
                )
                .unwrap();
            assert_eq!(
                ProgramEdit::join(old, fresh, true).err().unwrap().code,
                "ax_editable_changed"
            );
            eprintln!(
                "AXOBS1 Recheck: direct/direct, walk_failure=None/None, editable=Ok/Ok, receiver equal, stale field changes={changed:?}, refreshed pair joined"
            );
            let mut reader = editor.reader.unwrap();
            let mut probe = |check: fn(&ProgramSample) -> bool| {
                let until = Instant::now() + PROGRAM_STARTUP_BUDGET;
                loop {
                    let result = reader.probe(
                        &drawable,
                        "joined raster fixture",
                        false,
                        ProgramRead::Recheck(None),
                        PROGRAM_READ_BUDGET,
                    );
                    match result {
                        Ok(sample) if check(&sample) => break sample,
                        other => assert!(
                            retry_poll(until),
                            "joined fixture not ready: {:?}",
                            other.err()
                        ),
                    }
                }
            };
            let mut sample = probe(|sample| {
                sample
                    .snapshot
                    .editable
                    .as_ref()
                    .is_ok_and(|edit| !edit.focused)
                    && sample
                        .snapshot
                        .click_views()
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|row| row[3] == true)
            });
            let mut gedit = drawable.clone();
            gedit.executable.set_file_name("gedit");
            let mut editor = ProgramEdit {
                reader: Err(Fault::refuse("test_reader_unused")),
                startup_read: false,
                raster_access: None,
                publication: None,
                history: None,
                last_insert: None,
            };
            let mut view = |sample, drawable: &Witness| {
                editor.publication = Some(ProgramPublication {
                    frame: "issued".into(),
                    drawable: drawable.clone(),
                    ax: ProgramAx::Joined(Box::new(sample)),
                });
                assert!(editor.view("other-frame", drawable, drawable.xid).is_none());
                editor.view("issued", drawable, drawable.xid).unwrap()
            };
            let ready = |sample: &ProgramSample| {
                sample.snapshot.editable.is_ok() && !sample.snapshot.targets.is_empty()
            };
            for (omitted_before, omitted_after) in [(2, 0), (0, 3), (2, 3)] {
                let mut before = probe(ready);
                let mut after = probe(ready);
                assert_eq!(before.snapshot.targets, after.snapshot.targets);
                before.snapshot.click_budget_omitted_count = omitted_before;
                after.snapshot.click_budget_omitted_count = omitted_after;
                let joined = view(ProgramEdit::join(before, after, false).unwrap(), &drawable);
                assert_eq!(joined["status"], "available");
                assert_eq!(joined["click_budget_omitted"], true);
                assert_eq!(
                    joined["click_budget_omitted_count"],
                    omitted_before.max(omitted_after)
                );
                assert_eq!(
                    joined.get("click_targets").is_some(),
                    omitted_before > 0 && omitted_after > 0
                );
            }
            let targets = std::mem::take(&mut sample.snapshot.targets);
            sample.snapshot.editable.as_mut().unwrap().focused = true;
            let focused = view(sample, &gedit);
            assert_eq!(focused["ax_readiness"], "ready");
            assert_eq!(
                focused["ax_coverage"],
                json!({"scope":"window","status":"complete","reasons":[]})
            );
            assert_eq!(
                focused["raster_input"],
                json!({"pointer":true,"key":true,"text":true})
            );

            let mut sample = probe(|sample| {
                sample
                    .snapshot
                    .editable
                    .as_ref()
                    .is_ok_and(|edit| !edit.focused)
            });
            let unfocused = view(sample, &gedit);
            assert_eq!(unfocused["ax_readiness"], "ready");
            assert_eq!(
                unfocused["raster_input"],
                json!({"pointer":true,"key":true,"text":false})
            );

            for (witness, focused_control, expected) in [
                (
                    &gedit,
                    false,
                    json!({"pointer":false,"key":false,"text":false}),
                ),
                (
                    &gedit,
                    true,
                    json!({"pointer":false,"key":true,"text":false}),
                ),
                (
                    &drawable,
                    true,
                    json!({"pointer":false,"key":true,"text":true}),
                ),
            ] {
                sample = probe(|sample| sample.receiver.tree_complete());
                sample.snapshot.editable = Err("ax_ambiguous_editable".into());
                sample.snapshot.targets = if focused_control {
                    targets.clone()
                } else {
                    Vec::new()
                };
                assert_eq!(view(sample, witness)["raster_input"], expected);
            }

            fs::write(expand, b"").unwrap();
            for (witness, text) in [(&gedit, false), (&drawable, true)] {
                // AXP1: 400 children exceed the child list bound. The walk cuts the
                // panel by name instead of refusing the window, keeps the focused
                // control it pages in, and names why no editable is offered.
                let sample = probe(|sample| {
                    sample
                        .snapshot
                        .editable
                        .as_ref()
                        .is_err_and(|reason| reason == crate::atspi::EDITABLE_OUTSIDE_WALK)
                });
                let cut = view(sample, witness);
                assert_eq!(cut["reason"], "ax_editable_outside_walk", "{cut}");
                assert_eq!(cut["ax_readiness"], "ready", "{cut}");
                assert!(cut.get("ax_scope").is_none(), "{cut}");
                assert_eq!(
                    cut["ax_coverage"],
                    json!({"scope":"window","status":"partial","reasons":["ax_child_limit"],
                        "omitted_subtrees":1})
                );
                assert_eq!(
                    cut["ax_tree_cut"]["subtrees"][0][0], "ax_child_limit",
                    "{cut}"
                );
                assert_eq!(
                    cut["raster_input"],
                    json!({"pointer":true,"key":true,"text":text})
                );
                // A malformed tree (a repeated or cyclic child edge) still refuses
                // the window: no focus proof, no editable and the window scope.
                let sample = probe(|sample| sample.receiver.tree_complete()).refused_tree();
                let incomplete = view(sample, witness);
                assert_eq!(incomplete["reason"], "ax_tree_incomplete");
                assert_eq!(incomplete["ax_readiness"], "unavailable");
                assert_eq!(incomplete["ax_scope"], "window");
                assert_eq!(
                    incomplete["ax_coverage"],
                    json!({"scope":"window","status":"unavailable","reasons":["ax_tree_incomplete"]})
                );
                assert!(incomplete.get("ax_tree_cut").is_none());
                assert_eq!(
                    incomplete["raster_input"],
                    json!({"pointer":true,"key":true,"text":text})
                );
            }
        }));
        owned.rollback().unwrap();
        fs::remove_dir_all(work).unwrap();
        if let Err(panic) = outcome {
            resume_unwind(panic);
        }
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
            last_insert: None,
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
        assert_eq!(
            view["raster_input"],
            json!({"pointer":false,"key":false,"text":false})
        );
        let frame = f.frame();
        let reply = f
            .run(&f.click(&frame, "missing-bus-raster"), false)
            .unwrap();
        assert_eq!(reply["terminal"]["reason"], "ax_bus_unavailable", "{reply}");
        assert_eq!(reply["terminal"]["dispatch_count"], 0, "{reply}");
        assert!(raster_events(&f.actor).is_empty());
    }

    #[test]
    fn program_ax_unregistered_raster_requires_a_matching_recheck() {
        let f = RasterFixture::new();
        let frame = f.frame();
        let id = frame["frame_id"].as_str().unwrap();
        let unregistered = Fault::refuse(APP_UNREGISTERED);
        {
            let mut b = f.binding.lock().unwrap();
            b.program_edit = Some(ProgramEdit {
                reader: Err(unregistered.clone()),
                startup_read: false,
                raster_access: None,
                publication: Some(ProgramPublication {
                    frame: id.into(),
                    drawable: b.w.clone(),
                    ax: ProgramAx::Pending(unregistered),
                }),
                history: None,
                last_insert: None,
            });
        }
        let mut copy = f.proposal(&frame, "unregistered-copy", "copy", json!({}));
        copy["decision"]["expectation"] = json!({"kind":"state_change","region":null});
        let refused = f.run(&copy, false).unwrap();
        assert_eq!(refused["terminal"]["reason"], APP_UNREGISTERED, "{refused}");
        assert_eq!(refused["terminal"]["dispatch_count"], 0, "{refused}");
        assert!(raster_events(&f.actor).is_empty());

        {
            let mut b = f.binding.lock().unwrap();
            b.program_edit.as_mut().unwrap().reader = Err(Fault::refuse("ax_bus_unavailable"));
        }
        let changed = f.run(&f.click(&frame, "changed-reader"), false).unwrap();
        assert_eq!(
            changed["terminal"]["reason"], "ax_bus_unavailable",
            "{changed}"
        );
        assert_eq!(changed["terminal"]["dispatch_count"], 0, "{changed}");
        assert!(raster_events(&f.actor).is_empty());

        f.binding
            .lock()
            .unwrap()
            .program_edit
            .as_mut()
            .unwrap()
            .reader = Err(Fault::refuse(APP_UNREGISTERED));
        let clicked = f
            .run(&f.click(&frame, "unregistered-click"), false)
            .unwrap();
        assert_eq!(clicked["terminal"]["status"], "unproved", "{clicked}");
        assert_eq!(clicked["terminal"]["dispatch_count"], 1, "{clicked}");
        assert!(matches!(
            raster_events(&f.actor).as_slice(),
            [Event::ButtonPress(_), Event::ButtonRelease(_)]
        ));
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
            last_insert: None,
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
                       "reason":"ax_deadline","next_action":"observe",
                       "raster_input":{"pointer":false,"key":false,"text":false}})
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

        let superseded = f.frame();
        let current = f.frame();
        assert_ne!(superseded["frame_id"], current["frame_id"]);
        let reply = f
            .run(&f.click(&superseded, "superseded-program-raster"), false)
            .unwrap();
        assert_eq!(reply["terminal"]["reason"], "stale_target", "{reply}");
        assert_eq!(reply["terminal"]["dispatch_count"], 0, "{reply}");
        assert!(raster_events(&f.actor).is_empty());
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

    pub(super) fn program_fixture(display: &TestDisplay, actor: &X) -> Binding {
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
    fn gtcx_browser_pre_input_faults_keep_provenance_only_before_dispatch() {
        for (code, click) in [
            ("unproved_browser_popup", false),
            ("browser_tooltip_overlap", false),
            ("js_dialog_open", true),
        ] {
            let display = TestDisplay::new();
            let actor = display.connect();
            let mut binding = program_fixture(&display, &actor);
            let fault = binding
                .finish_browser_input(Err(Fault::refuse(code)), false, click, "pre_doc")
                .unwrap_err();
            assert_eq!(fault.code, code);
            assert_eq!(fault.detail, format!("{code}_pre_input"));
            assert!(!binding.uncertain);

            let fault = binding
                .finish_browser_input(Err(Fault::refuse(code)), true, false, "pre_doc")
                .unwrap_err();
            assert_eq!(fault.code, "delivery_uncertain");
            assert!(binding.uncertain);
        }
    }

    #[test]
    fn x86c_only_an_attempted_click_fault_revokes_with_click_provenance() {
        let display = TestDisplay::new();
        let actor = display.connect();
        let mut binding = program_fixture(&display, &actor);
        let mut lost = Fault::refuse("cdp_read_failed");
        lost.detail = "rpc_mouse_move_ack_timeout_t250_b250".into();
        let before = binding
            .finish_browser_input(Err(lost.clone()), false, true, "pre_hover")
            .unwrap_err();
        assert_eq!(before.code, "cdp_read_failed");
        assert_eq!(
            before.detail,
            "cdp_read_failed_pre_hover_mouse_move_ack_timeout_t250_b250"
        );
        assert!(!binding.uncertain);

        binding.grant = Some(("frame".into(), (binding.geometry, binding.control)));
        let mut lost_press = Fault::refuse("cdp_read_failed");
        lost_press.detail = "cdp_read_failed_press_mouse_press_ack_timeout".into();
        let after = binding
            .finish_browser_input(Err(lost_press.clone()), true, true, "pre_input")
            .unwrap_err();
        assert_eq!(after.code, "delivery_uncertain");
        assert_eq!(after.detail, lost_press.detail);
        assert!(binding.uncertain);
        assert!(binding.grant.is_none());

        let mut lost_release = Fault::refuse("cdp_read_failed");
        lost_release.detail = "cdp_read_failed_release_mouse_release_ack_timeout".into();
        let after = binding
            .finish_browser_input(Err(lost_release.clone()), true, true, "pre_input")
            .unwrap_err();
        assert_eq!(after.code, "delivery_uncertain");
        assert_eq!(after.detail, lost_release.detail);

        let misleading = binding
            .finish_browser_input(Err(before), true, true, "pre_hover")
            .unwrap_err();
        assert_eq!(misleading.code, "delivery_uncertain");
        assert_eq!(misleading.detail, "cdp_read_failed");
        let other = binding
            .finish_browser_input(Err(lost), true, false, "pre_input")
            .unwrap_err();
        assert_eq!(other.code, "delivery_uncertain");
        assert_eq!(other.detail, "delivery_uncertain");
    }

    pub(super) fn mw1_binding(display: &TestDisplay, actor: &X) -> Binding {
        let mut b = program_fixture(display, actor);
        let p = b.program.as_mut().unwrap();
        p.focus = b.dead.start_program(&b.x, p).unwrap();
        b
    }

    #[test]
    fn mu18_foreign_cover_cannot_enter_the_initial_window_set() {
        use std::{os::unix::process::CommandExt, process::Command};
        use x11::tests::{XMESSAGE, require_xmessage};

        if !require_xmessage("mu18_foreign_cover_cannot_enter_the_initial_window_set") {
            return;
        }
        let display = TestDisplay::new();
        let actor = display.connect();
        let mut b = program_fixture(&display, &actor);
        let main = b.main();
        window(&actor, x11::root(&actor), 45, WindowClass::INPUT_OUTPUT);
        let (number, _, _) = display.identity();
        let mut foreign = ["100x80+30+30", "90x70+250+30"].map(|geometry| {
            Command::new(XMESSAGE)
                .env_clear()
                .env("HOME", &display.work)
                .env("DISPLAY", format!(":{number}"))
                .env("XAUTHORITY", display.work.join("auth"))
                .args(["-timeout", "8", "-geometry", geometry, "foreign"])
                .process_group(0)
                .spawn()
                .unwrap()
        });
        let until = Instant::now() + Duration::from_secs(3);
        loop {
            let children = actor
                .query_tree(x11::root(&actor))
                .unwrap()
                .reply()
                .unwrap()
                .children;
            if foreign.iter().all(|process| {
                children.iter().copied().any(|id| {
                    x11::client_pid(&actor, id).ok().flatten() == Some(process.id())
                        && x11::primary(&actor, id).unwrap()
                        && actor
                            .get_window_attributes(id)
                            .unwrap()
                            .reply()
                            .unwrap()
                            .map_state
                            == MapState::VIEWABLE
                })
            }) {
                break;
            }
            assert!(retry_poll(until), "foreign cover never mapped");
        }
        let p = b.program.as_mut().unwrap();
        p.focus = b.dead.start_program(&b.x, p).unwrap();
        b.refresh().unwrap();
        let windows = b.window_status().unwrap();
        let capture = b.capture("s", "h");
        let selected = b.select_program_window("missing", 2);
        let focus = actor.get_input_focus().unwrap().reply().unwrap().focus;
        for process in &mut foreign {
            process.kill().unwrap();
            assert!(!process.wait().unwrap().success());
        }

        assert_eq!(
            windows["windows"],
            json!([
                {"index":0,"title":"","focused":true},
                {"index":1,"title":"","focused":false},
            ])
        );
        assert_eq!(capture.err().unwrap().code, "drawable_obscured");
        assert_eq!(selected.unwrap_err().code, "stale_window");
        assert_eq!(focus, main);
    }

    #[test]
    fn mu18_initial_owned_sibling_requires_selection() {
        let display = TestDisplay::new();
        let actor = display.connect();
        let mut b = program_fixture(&display, &actor);
        let main = b.main();
        let sibling = window(&actor, x11::root(&actor), 45, WindowClass::INPUT_OUTPUT);
        let p = b.program.as_mut().unwrap();
        p.focus = b.dead.start_program(&b.x, p).unwrap();
        b.refresh().unwrap();

        let windows = b.window_status().unwrap();
        assert_eq!(
            windows["windows"],
            json!([
                {"index":0,"title":"","focused":true},
                {"index":1,"title":"","focused":false},
            ])
        );
        focus_window(&actor, sibling);
        let (frame, _) = b.capture("s", "h").unwrap();
        assert_eq!(
            actor.get_input_focus().unwrap().reply().unwrap().focus,
            main
        );
        let frame = frame["frame_id"].as_str().unwrap();
        assert_eq!(
            b.select_program_window(frame, 1).unwrap().0["focus"],
            sibling
        );
        assert_eq!(
            actor.get_input_focus().unwrap().reply().unwrap().focus,
            sibling
        );
        release(&mut b.credits, frame).unwrap();
    }

    #[test]
    fn mu18_primary_loss_does_not_select_an_unselected_sibling() {
        let display = TestDisplay::new();
        let actor = display.connect();
        let mut b = program_fixture(&display, &actor);
        let main = b.main();
        let sibling = window(&actor, x11::root(&actor), 45, WindowClass::INPUT_OUTPUT);
        let p = b.program.as_mut().unwrap();
        p.focus = b.dead.start_program(&b.x, p).unwrap();
        actor.destroy_window(main).unwrap().check().unwrap();

        assert_eq!(b.capture("s", "h").err().unwrap().code, "stale_target");
        assert_ne!(
            actor.get_input_focus().unwrap().reply().unwrap().focus,
            sibling
        );
        let windows = b.window_status().unwrap();
        assert_eq!(
            windows["windows"],
            json!([{"index":1,"title":"","focused":false}])
        );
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

    pub(super) struct RasterFixture {
        pub(super) actor: Arc<X>,
        pub(super) binding: Arc<AuthorityLock<Binding>>,
        ledger: Arc<Ledger>,
        pub(super) drawable: u32,
        pub(super) _display: TestDisplay,
    }

    impl RasterFixture {
        pub(super) fn new() -> Self {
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
                binding: Arc::new(AuthorityLock::new(binding)),
                ledger: modal_ledger(&display),
                drawable,
                _display: display,
            }
        }

        pub(super) fn frame(&self) -> Value {
            let mut b = self.binding.lock().unwrap();
            let (f, _) = b.capture("s", "h").unwrap();
            release(&mut b.credits, f["frame_id"].as_str().unwrap()).unwrap();
            f
        }

        pub(super) fn proposal(&self, frame: &Value, id: &str, kind: &str, fields: Value) -> Value {
            let mut p = modal_proposal(frame, id, "");
            p["decision"]["action"] = json!(action(kind, fields));
            p["decision"]["expectation"] =
                json!({"kind":"changed_region","region":{"x":8,"y":8,"w":32,"h":32}});
            p
        }

        pub(super) fn run(&self, proposal: &Value, rejoin: bool) -> Result<Value> {
            let job = modal_job(&self.ledger, (!rejoin).then_some(&self.binding));
            Ok(job
                .run(*Proposal::decode(&proposal.to_string()).unwrap(), rejoin)?
                .0)
        }

        pub(super) fn click(&self, frame: &Value, id: &str) -> Value {
            self.proposal(frame, id, "click_at", json!({"x":12,"y":12}))
        }
    }

    pub(super) fn raster_events(x: &X) -> Vec<Event> {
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

    pub(super) fn assert_clipboard_empty(x: &X) {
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
    fn program_raster_unproved_effect_and_lost_ack_do_not_replay() {
        for lost_ack in [false, true] {
            let f = RasterFixture::new();
            let proposal = f.click(&f.frame(), if lost_ack { "lost-ack" } else { "unchanged" });
            FAIL_XTEST_ACK.set(lost_ack);
            let reply = f.run(&proposal, false).unwrap();
            let terminal = &reply["terminal"];
            assert_eq!(terminal["dispatch_count"], 1, "{terminal}");
            if lost_ack {
                assert_eq!(terminal["status"], "unknown", "{terminal}");
                assert_eq!(terminal["reason"], "delivery_uncertain", "{terminal}");
                assert!(terminal.get("ack").is_none());
            } else {
                assert_eq!(terminal["status"], "unproved", "{terminal}");
                assert_eq!(terminal["ack"]["native"], "checked_xtest");
                assert_ne!(terminal["effect"]["region_changed"], true);
            }
            assert!(matches!(
                raster_events(&f.actor).as_slice(),
                [Event::ButtonPress(_), Event::ButtonRelease(_)]
            ));
            assert_eq!(f.run(&proposal, false).unwrap(), reply);
            assert_eq!(f.run(&proposal, true).unwrap(), reply);
            assert!(raster_events(&f.actor).is_empty());
        }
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

    pub(super) fn modal_proposal(frame: &Value, id: &str, focus: &str) -> Value {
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

    pub(super) fn modal_ledger(display: &TestDisplay) -> Arc<Ledger> {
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

    pub(super) fn modal_job(
        ledger: &Arc<Ledger>,
        binding: Option<&Arc<AuthorityLock<Binding>>>,
    ) -> Job {
        Job {
            ledger: ledger.clone(),
            binding: binding.cloned(),
            host: "h".into(),
            deadline: AuthorityDeadline::admit(Kind::Ordinary),
        }
    }

    pub(super) fn focus_window(x: &X, id: u32) {
        x.set_input_focus(InputFocus::PARENT, id, 0u32)
            .unwrap()
            .check()
            .unwrap();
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

    pub(super) fn set_parent(x: &X, dialog: u32, main: u32) -> Result<()> {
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
}

pub mod grounding {
    //! Retained decisions from an authenticated resident frame publication.
    pub use json::{Json, parse_json};

    use crate::{Fault, Result, frame, require};
    use serde::{Deserialize, Serialize};
    use std::collections::HashSet;

    pub const MAX_METADATA: usize = 4 * 1024 * 1024;
    const MAX_REPLY: usize = 256 * 1024;

    #[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
    #[serde(deny_unknown_fields)]
    pub struct Binding {
        pub run_id: String,
        pub surface_id: String,
        pub window_id: String,
        pub generation: u64,
        pub control_epoch: u64,
        pub capsule_generation: String,
    }

    impl Binding {
        fn admits(&self, publication: &Self) -> bool {
            self.generation > 0
                && self.generation <= publication.generation
                && self.control_epoch > 0
                && self.control_epoch == publication.control_epoch
                && self.run_id == publication.run_id
                && self.surface_id == publication.surface_id
                && self.window_id == publication.window_id
                && self.capsule_generation == publication.capsule_generation
                && [
                    &self.run_id,
                    &self.surface_id,
                    &self.window_id,
                    &self.capsule_generation,
                ]
                .into_iter()
                .all(|id| valid_id(id))
        }
    }

    #[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
    #[serde(deny_unknown_fields)]
    pub struct FrameIdentity {
        pub binding: Binding,
        pub frame_id: String,
        pub seq: u64,
        pub sha256_rgb24: String,
        pub width: u16,
        pub height: u16,
        pub stride: usize,
    }

    #[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
    #[serde(deny_unknown_fields)]
    pub struct Identity {
        pub attempt_id: String,
        pub observation_id: String,
        pub lease_id: String,
        pub publication: Binding,
        pub frame: FrameIdentity,
    }

    #[derive(Clone, Debug, Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    pub struct Choice {
        pub element_id: String,
        pub label: String,
    }

    #[derive(Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    struct Observation {
        task: String,
        identity: Identity,
        view_publication: Binding,
        describe: Json,
        targets: Vec<Json>,
        #[serde(default)]
        trace_steps: Vec<Json>,
        #[serde(default)]
        marks: Vec<Json>,
        #[serde(default = "empty_object")]
        lane_status: Json,
        feedback: Option<Json>,
    }

    fn empty_object() -> Json {
        Json::Object(Vec::new())
    }

    fn valid_id(id: &str) -> bool {
        !id.is_empty()
            && id.len() <= 256
            && id.chars().all(|c| !c.is_control())
            && !id.trim().is_empty()
    }

    pub fn prepare_retained(
        task: String,
        identity: Identity,
        describe: Json,
        rgb: &[u8],
        targets: Vec<Json>,
        choices: Vec<Choice>,
    ) -> Result<Retained> {
        let metadata = serde_json::to_vec(&Observation {
            task,
            view_publication: identity.publication.clone(),
            identity: identity.clone(),
            describe,
            targets,
            trace_steps: vec![],
            marks: vec![],
            lane_status: empty_object(),
            feedback: None,
        })?;

        require(metadata.len() <= MAX_METADATA, "metadata_limit")?;
        let mut observation: Observation =
            serde_json::from_slice(&metadata).map_err(|_| Fault::refuse("invalid_observation"))?;
        let id = &observation.identity;
        let f = &id.frame;
        require(
            id == &identity
                && [
                    &id.attempt_id,
                    &id.observation_id,
                    &id.lease_id,
                    &f.frame_id,
                ]
                .into_iter()
                .all(|id| valid_id(id))
                && f.seq > 0
                && f.binding.admits(&id.publication)
                && observation.view_publication == id.publication,
            "unbound_observation",
        )?;
        require(
            f.stride == usize::from(f.width) * 3 && frame::extent(f.width, f.height)? == rgb.len(),
            "unbound_rgb_extent",
        )?;
        require(frame::digest(rgb) == f.sha256_rgb24, "unbound_rgb_digest")?;
        require(
            observation.describe.string("schema") == Some("ve.cu_describe/v1")
                && observation.describe.get("width").and_then(Json::u64)
                    == Some(u64::from(f.width))
                && observation.describe.get("height").and_then(Json::u64)
                    == Some(u64::from(f.height))
                && observation.describe.string("frame_sha256") == Some(f.sha256_rgb24.as_str())
                && observation
                    .describe
                    .get("sha256_rgb24")
                    .is_none_or(|v| v.text() == Some(&f.sha256_rgb24)),
            "unbound_describe",
        )?;
        let mut choice_ids = HashSet::new();
        require(
            choices
                .iter()
                .all(|c| valid_id(&c.element_id) && choice_ids.insert(&c.element_id)),
            "invalid_verified_choices",
        )?;
        drop(observation.describe.take("timing_us"));
        let targets = targets::targets(&observation.targets, (f.width, f.height))?;
        let fitted = inventory::build(&observation, &targets, &choices)?;
        check_output_size(observation, &fitted)?;
        let (inventory, published_ids) = inventory::public_records(&fitted.elements, &targets)?;
        let sha256 = frame::digest(&serde_json::to_vec(&inventory)?);
        Ok(Retained {
            identity,
            targets,
            inventory,
            published_ids,
            sha256,
        })
    }

    fn check_output_size(observation: Observation, inventory: &inventory::Inventory) -> Result<()> {
        // The former text lane capped the encoded request at 2 MiB. Keep its exact
        // fixed framing cost, including the schema and text suffix, and count the
        // escaped JSON without retaining a model prompt.
        const FRAMING_BYTES: usize = 2255;
        const MAX_OUTPUT: usize = 2 * 1024 * 1024;

        struct Size(usize);
        impl std::io::Write for Size {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0 += bytes.len() + 3 * bytes.iter().filter(|&&b| b == b'@').count();
                if self.0 > MAX_OUTPUT {
                    return Err(std::io::Error::other("prompt_limit"));
                }
                Ok(bytes.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let view = Json::object([
            ("describe", privacy::project(observation.describe)),
            (
                "elements",
                privacy::project(Json::Array(inventory.elements.clone())),
            ),
            ("trace_steps", Json::Array(vec![])),
            ("lane_status", empty_object()),
            ("element_table", inventory.table.clone()),
        ]);
        let mut goal = vec![("goal".into(), observation.task.into())];
        if !inventory.recency.is_empty() {
            goal.push((
                "top_candidates".into(),
                Json::Array(inventory.recency.clone()),
            ));
        }
        let mut size = Size(FRAMING_BYTES);
        json::dump(&view, &mut size, false, false)
            .and_then(|_| {
                json::dump(
                    &privacy::project(Json::Object(goal)),
                    &mut size,
                    false,
                    false,
                )
            })
            .map_err(|_| Fault::refuse("prompt_limit"))
    }

    /// Public inventory and the frame-bound authority that can decode its decisions.
    pub struct Retained {
        identity: Identity,
        targets: Vec<targets::Target>,
        inventory: serde_json::Value,
        published_ids: HashSet<String>,
        sha256: String,
    }

    impl Retained {
        pub fn identity(&self) -> &Identity {
            &self.identity
        }

        pub fn inventory(&self) -> &serde_json::Value {
            &self.inventory
        }

        pub fn inventory_sha256(&self) -> &str {
            &self.sha256
        }

        pub fn decode_live(&self, reply: &[u8]) -> Result<Json> {
            decision::decode(self, reply)
        }
    }

    mod targets {
        use super::{Json, valid_id};
        use crate::{Fault, Result, require};

        pub(super) const FLAGS: [&str; 12] = [
            "busy", "checked", "current", "disabled", "expanded", "hidden", "pressed", "selected",
            "visible", "focused", "read", "acked",
        ];
        const AX_FLAGS: [&str; 13] = [
            "busy",
            "checked",
            "current",
            "disabled",
            "expanded",
            "hidden",
            "pressed",
            "selected",
            "focused",
            "actionable",
            "visible",
            "enabled",
            "value_nonempty",
        ];
        const DISABLED: usize = 3;
        const HIDDEN: usize = 5;
        const VISIBLE: usize = 8;

        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub(super) struct Rect(pub i64, pub i64, pub i64, pub i64);

        impl Rect {
            pub fn parse(value: &Json, extent: (u16, u16)) -> Result<Self> {
                let invalid = || Fault::refuse("invalid_bounds");
                let v = ["x", "y", "w", "h"].map(|key| value.get(key).and_then(Json::i64));
                let [Some(x), Some(y), Some(w), Some(h)] = v else {
                    return Err(invalid());
                };
                Self::checked(x, y, w, h, extent)
            }

            fn from_box(value: &Json, extent: (u16, u16)) -> Result<Self> {
                if let Some([x, y, w, h]) = value.array()
                    && let (Some(x), Some(y), Some(w), Some(h)) =
                        (x.i64(), y.i64(), w.i64(), h.i64())
                {
                    return Self::checked(x, y, w, h, extent);
                }
                Self::parse(value, extent)
            }

            fn checked(
                x: i64,
                y: i64,
                w: i64,
                h: i64,
                (width, height): (u16, u16),
            ) -> Result<Self> {
                require(
                    x >= 0
                        && y >= 0
                        && x < i64::from(width)
                        && y < i64::from(height)
                        && w > 0
                        && h > 0
                        && w <= i64::from(width) - x
                        && h <= i64::from(height) - y,
                    "invalid_bounds",
                )?;
                Ok(Self(x, y, w, h))
            }

            pub fn center(self) -> (i64, i64) {
                (self.0 + self.2 / 2, self.1 + self.3 / 2)
            }

            pub fn area(self) -> i64 {
                self.2 * self.3
            }

            pub fn intersection(self, other: Self) -> i64 {
                let width = (self.0 + self.2).min(other.0 + other.2) - self.0.max(other.0);
                let height = (self.1 + self.3).min(other.1 + other.3) - self.1.max(other.1);
                width.max(0) * height.max(0)
            }

            pub fn json(self) -> Json {
                Json::object([
                    ("x", self.0.into()),
                    ("y", self.1.into()),
                    ("w", self.2.into()),
                    ("h", self.3.into()),
                ])
            }
        }

        #[derive(Debug)]
        pub(super) struct Target {
            pub id: String,
            pub name: String,
            pub rect: Option<Rect>,
            pub actionable: bool,
            pub flags: [Option<bool>; FLAGS.len()],
        }

        impl Target {
            pub fn eligible(&self) -> bool {
                self.actionable
                    && self.flags[VISIBLE] == Some(true)
                    && self.flags[DISABLED] != Some(true)
                    && self.flags[HIDDEN] != Some(true)
            }
        }

        fn bool_flag(value: &Json) -> Option<bool> {
            match value {
                Json::Bool(value) => Some(*value),
                _ => None,
            }
        }

        fn flag(value: Option<&Json>) -> Option<bool> {
            match value? {
                Json::String(value) if value == "false" => Some(false),
                Json::String(value) if matches!(value.as_str(), "true" | "mixed") => Some(true),
                value => bool_flag(value),
            }
        }

        pub(super) fn lane_flags(states: Option<&Json>) -> [Option<bool>; FLAGS.len()] {
            FLAGS.map(|key| {
                states
                    .and_then(|v| v.get(key))
                    .map_or_else(|| (key == "visible").then_some(true), bool_flag)
            })
        }

        fn state(source: &Json) -> Result<[Option<bool>; FLAGS.len()]> {
            let container = |key| -> Result<Option<&Json>> {
                let value = source.get(key).filter(|v| **v != Json::Null);
                require(
                    value.is_none_or(|v| v.fields().is_some()),
                    "invalid_target_states",
                )?;
                Ok(value)
            };
            let states = container("states")?;
            let flags = container("state_flags")?;
            let props = container("props")?;
            let layout = if props.is_some() {
                &AX_FLAGS[..]
            } else {
                &FLAGS[..]
            };
            let word = source
                .get("state_word")
                .map(|w| {
                    w.u64()
                        .filter(|w| *w < (1 << layout.len()))
                        .ok_or_else(|| Fault::refuse("invalid_state_word"))
                })
                .transpose()?;
            let bit = |key| {
                word.zip(layout.iter().position(|k| *k == key))
                    .map(|(w, i)| w & (1 << i) != 0)
            };
            let reports = |key| {
                [Some(source), flags, states, props]
                    .into_iter()
                    .map(move |record| flag(record.and_then(|v| v.get(key))))
                    .chain(std::iter::once(bit(key)))
            };
            let mut projected = FLAGS.map(|key| {
                if let Some(value) = source.get(key).and_then(bool_flag) {
                    return Some(value);
                }
                if let Some(value) = flags
                    .and_then(|v| v.get(key))
                    .or_else(|| states.and_then(|v| v.get(key)))
                {
                    return bool_flag(value);
                }
                bit(key)
                    .or_else(|| {
                        props
                            .and_then(|v| v.get(key))
                            .map(|v| flag(Some(v)) == Some(true))
                    })
                    .or_else(|| (key == "visible" && source.get(key).is_none()).then_some(true))
            });
            if reports("enabled").any(|v| v == Some(false))
                || reports("disabled").any(|v| v == Some(true))
            {
                projected[DISABLED] = Some(true);
            }
            if reports("hidden").any(|v| v == Some(true)) {
                projected[HIDDEN] = Some(true);
            }
            if reports("visible").any(|v| v == Some(false)) {
                projected[VISIBLE] = Some(false);
            }
            Ok(projected)
        }

        fn target_name(value: &Json) -> &str {
            match value.get("accessible_name") {
                Some(Json::Null) => "",
                accessible => accessible
                    .and_then(Json::text)
                    .or_else(|| value.string("name"))
                    .unwrap_or(""),
            }
        }

        pub(super) fn targets(values: &[Json], extent: (u16, u16)) -> Result<Vec<Target>> {
            values
                .iter()
                .map(|value| {
                    let id = value
                        .string("id")
                        .filter(|id| valid_id(id))
                        .ok_or_else(|| Fault::refuse("invalid_target"))?;
                    let mut rect = None;
                    for key in ["bbox_px", "bbox", "box"] {
                        if let Some(v) = value.get(key).filter(|v| **v != Json::Null) {
                            let found = Rect::from_box(v, extent)?;
                            require(
                                rect.is_none_or(|previous| previous == found),
                                "inconsistent_target_bounds",
                            )?;
                            rect = Some(found);
                        }
                    }
                    if ["x", "y", "w", "h"]
                        .into_iter()
                        .any(|key| value.get(key).is_some())
                    {
                        let found = Rect::parse(value, extent)?;
                        require(
                            rect.is_none_or(|previous| previous == found),
                            "inconsistent_target_bounds",
                        )?;
                        rect = Some(found);
                    }
                    let actionable = match value.get("actionable") {
                        None | Some(Json::Bool(true)) => true,
                        Some(Json::Bool(false)) => false,
                        _ => return Err(Fault::refuse("invalid_target")),
                    };
                    Ok(Target {
                        id: id.into(),
                        name: target_name(value).into(),
                        rect,
                        actionable,
                        flags: state(value)?,
                    })
                })
                .collect()
        }
    }

    mod decision {
        use super::{Json, MAX_REPLY, Retained, parse_json, targets::Rect};
        use crate::{Fault, Result, require};
        use std::sync::OnceLock;

        pub(super) fn schema() -> &'static Json {
            static SCHEMA: OnceLock<Json> = OnceLock::new();
            SCHEMA.get_or_init(|| {
                parse_json(include_bytes!("../contracts/cu_action.schema.json"))
                    .expect("valid shipped C3 schema")
            })
        }

        fn type_matches(value: &Json, kind: &str) -> bool {
            match kind {
                "object" => value.fields().is_some(),
                "string" => value.text().is_some(),
                "integer" => value.i64().is_some() || value.u64().is_some(),
                "number" => value.number().is_some_and(f64::is_finite),
                "boolean" => matches!(value, Json::Bool(_)),
                "null" => *value == Json::Null,
                _ => false,
            }
        }

        fn check(value: &Json, rule: &Json) -> Result<()> {
            for (name, argument) in rule.fields().expect("C3 schema object") {
                let ok = match name.as_str() {
                    "$schema" | "title" | "properties" => true,
                    "type" => match argument {
                        Json::String(kind) => type_matches(value, kind),
                        Json::Array(kinds) => kinds
                            .iter()
                            .any(|k| k.text().is_some_and(|k| type_matches(value, k))),
                        _ => false,
                    },
                    "const" => value == argument,
                    "enum" => argument.array().unwrap().contains(value),
                    "minimum" => {
                        *value == Json::Null
                            || value
                                .number()
                                .zip(argument.number())
                                .is_some_and(|(x, n)| x >= n)
                    }
                    "maximum" => {
                        *value == Json::Null
                            || value
                                .number()
                                .zip(argument.number())
                                .is_some_and(|(x, n)| x <= n)
                    }
                    "minLength" => {
                        *value == Json::Null
                            || value.text().is_some_and(|s| {
                                s.chars().count() as u64 >= argument.u64().unwrap()
                            })
                    }
                    "required" => {
                        *value == Json::Null
                            || argument
                                .array()
                                .unwrap()
                                .iter()
                                .all(|k| value.get(k.text().unwrap()).is_some())
                    }
                    "additionalProperties" => {
                        *value == Json::Null
                            || *argument != Json::Bool(false)
                            || value.fields().is_some_and(|fields| {
                                fields.iter().all(|(key, _)| {
                                    rule.get("properties").and_then(|p| p.get(key)).is_some()
                                })
                            })
                    }
                    _ => false,
                };
                require(ok, "invalid_c3_schema")?;
            }
            if let Some(fields) = value.fields()
                && let Some(properties) = rule.get("properties")
            {
                for (key, value) in fields {
                    if let Some(property) = properties.get(key) {
                        check(value, property)?;
                    }
                }
            }
            Ok(())
        }

        pub(super) fn decode(prepared: &Retained, bytes: &[u8]) -> Result<Json> {
            require(bytes.len() <= MAX_REPLY, "reply_limit")?;
            let mut reply = parse_json(bytes)?;
            require(
                reply.string("observation") == Some(&prepared.identity.observation_id),
                "unbound_observation",
            )?;
            let allowed: &[&str] = match reply.get("action").and_then(|a| a.string("kind")) {
                Some("click") => &["x", "y", "element_id", "mark_id"],
                Some("key") => &["keysym"],
                Some("type") => &["text"],
                Some("wait") => &["ms"],
                Some("done") => &[],
                _ => return Err(Fault::refuse("invalid_c3_kind")),
            };
            check(&reply, schema())?;

            let fields = match &mut reply {
                Json::Object(fields) => fields,
                _ => unreachable!(),
            };
            fields.retain(|(_, v)| *v != Json::Null);
            let extent = (
                prepared.identity.frame.width,
                prepared.identity.frame.height,
            );
            for (key, value) in fields {
                let kind = value.string("kind").unwrap_or("");
                match key.as_str() {
                    "action" => {
                        let point = match kind {
                            "click" => Some(resolve_click(prepared, value)?),
                            "key" | "type" | "wait" => {
                                require(kind != "wait", "action_outside_capabilities")?;
                                require(
                                    value.get(allowed[0]).is_some_and(|v| *v != Json::Null),
                                    "missing_c3_payload",
                                )?;
                                None
                            }
                            _ => None,
                        };
                        let Json::Object(slots) = value else {
                            unreachable!()
                        };
                        slots.retain(|(_, v)| *v != Json::Null);
                        require(
                            slots
                                .iter()
                                .all(|(key, _)| key == "kind" || allowed.contains(&key.as_str())),
                            "unrelated_c3_payload",
                        )?;
                        if let Some((x, y)) = point {
                            slots.extend([("x".into(), x.into()), ("y".into(), y.into())]);
                        }
                    }
                    "expectation" => {
                        if let Some(region) = value.get("region").filter(|v| **v != Json::Null) {
                            Rect::parse(region, extent)?;
                        } else {
                            require(kind != "changed_region", "missing_changed_region")?;
                            value.take("region");
                        }
                    }
                    _ => {}
                }
            }
            Ok(reply)
        }

        fn resolve_click(prepared: &Retained, action: &Json) -> Result<(i64, i64)> {
            let get = |key| action.get(key).filter(|v| **v != Json::Null);
            let (x, y, element, mark) = (get("x"), get("y"), get("element_id"), get("mark_id"));
            require(
                x.is_some() == y.is_some() && [x, element, mark].into_iter().flatten().count() == 1,
                "invalid_click_grounding",
            )?;
            let id = element
                .and_then(Json::text)
                .ok_or_else(|| Fault::refuse("live_click_requires_element"))?;
            let mut matches = prepared.targets.iter().filter(|target| target.id == id);
            let target = matches
                .next()
                .ok_or_else(|| Fault::refuse("unknown_element"))?;
            require(matches.next().is_none(), "ambiguous_element")?;
            require(target.eligible(), "ineligible_element")?;
            let rect = target
                .rect
                .ok_or_else(|| Fault::refuse("unbound_element"))?;
            require(prepared.published_ids.contains(id), "unpublished_element")?;
            Ok(rect.center())
        }
    }

    mod inventory {
        use super::{
            Choice, Json, Observation,
            json::dump,
            privacy,
            targets::{FLAGS, Rect, Target, lane_flags},
            unicode,
        };
        use crate::{Fault, Result, frame, require};
        use std::collections::{BTreeMap, HashMap, HashSet};

        const SCHEMA: &str = "vqa.element-table/v1";
        const MAX_ROWS: usize = 30;
        const MAX_BYTES: usize = 1200;
        const MAX_SEB_TARGETS: usize = 19;
        const MAX_RECENCY: usize = 15;
        const ABSTAIN: &str = "No safely grounded visible option; hand off for reasoning.";
        const INPUTS: &[&str] = &[
            "textbox",
            "searchbox",
            "combobox",
            "input",
            "textarea",
            "password",
        ];
        const ACTIONS: &[&str] = &[
            "click", "type", "key", "scroll", "select", "toggle", "focus",
        ];
        const BLOCKED: &[&str] = &[
            "upgrade",
            "mejorar",
            "plan",
            "billing",
            "facturacion",
            "facturación",
            "try pro",
            "subscribe",
            "suscribirse",
            "account",
            "cuenta",
            "settings",
            "ajustes",
            "configuracion",
            "configuración",
            "logout",
            "log out",
            "cerrar sesion",
            "cerrar sesión",
        ];

        pub(super) struct Inventory {
            pub elements: Vec<Json>,
            pub table: Json,
            pub recency: Vec<Json>,
        }

        /// Project the fitted lane to records with exactly one eligible, bounded target.
        /// The legacy table and its receipt retain their original encoding.
        pub(super) fn public_records(
            elements: &[Json],
            targets: &[Target],
        ) -> Result<(serde_json::Value, HashSet<String>)> {
            let mut counts = HashMap::new();
            for target in targets {
                *counts.entry(target.id.as_str()).or_insert(0) += 1;
            }
            let publishable: HashSet<_> = targets
                .iter()
                .filter(|t| t.rect.is_some() && t.eligible() && counts[t.id.as_str()] == 1)
                .map(|t| t.id.as_str())
                .collect();
            let mut ids = HashSet::new();
            let records = elements
                .iter()
                .filter_map(|row| {
                    let id = row.string("id").filter(|id| publishable.contains(id))?;
                    ids.insert(id.to_owned()).then(|| row.clone())
                })
                .collect();
            let mut records = serde_json::to_value(privacy::project(Json::Array(records)))?;
            records.sort_all_objects();
            Ok((records, ids))
        }

        struct Row {
            option: String,
            stable: String,
            target: usize,
            role: String,
            name: String,
            canon: String,
            region: usize,
            scope: Option<String>,
            header: Option<Json>,
            anchor: Option<String>,
            flags: [Option<bool>; FLAGS.len()],
            value_len: Option<usize>,
            actions: String,
            rect: Option<Rect>,
            change: Option<Json>,
            priority: usize,
            ordinal: Option<(usize, usize)>,
            line: String,
            tail: Option<usize>,
        }

        impl Row {
            fn key(&self) -> (usize, i64, i64, &str, &str) {
                (
                    self.region,
                    self.rect.map_or(i64::MAX, |r| r.1),
                    self.rect.map_or(i64::MAX, |r| r.0),
                    &self.stable,
                    &self.option,
                )
            }

            fn location(&self) -> String {
                self.rect.map_or_else(
                    || " absent".into(),
                    |r| {
                        let (x, y) = r.center();
                        format!(" @({x},{y})")
                    },
                )
            }

            fn render(&mut self) {
                use std::fmt::Write as _;
                let mut line = format!("{}: ", self.option);
                let name = if self.name.is_empty() {
                    "absent"
                } else {
                    &self.name
                };
                write!(
                    &mut line,
                    "{} {}",
                    self.role,
                    encoded(&Json::from(name), false, false)
                )
                .unwrap();
                if let Some((k, n)) = self.ordinal {
                    write!(&mut line, " [{k}-of-{n}]").unwrap();
                    if let Some(scope) = &self.scope
                        && !scope.is_empty()
                    {
                        write!(&mut line, " scope={scope}").unwrap();
                    }
                    if let Some(header) = &self.header
                        && let Some(fields) = header.fields()
                    {
                        for (key, value) in fields {
                            write!(
                                &mut line,
                                " {key}={}",
                                value
                                    .text()
                                    .map_or_else(|| encoded(value, false, false), str::to_owned)
                            )
                            .unwrap();
                        }
                    }
                    for (i, flag) in self.flags.iter().enumerate() {
                        if *flag == Some(true) && FLAGS[i] != "visible" {
                            write!(&mut line, " [{}]", FLAGS[i]).unwrap();
                        }
                    }
                    let wl = Json::Array(vec![
                        self.role.clone().into(),
                        self.canon.clone().into(),
                        self.scope.clone().map_or(Json::Null, Json::from),
                        self.header.clone().unwrap_or(Json::Null),
                        k.into(),
                    ]);
                    let digest = frame::digest(encoded(&wl, false, true).as_bytes());
                    write!(&mut line, " wl={}", &digest[..8]).unwrap();
                }
                write!(&mut line, " {}", self.actions).unwrap();
                line.push_str(&self.location());
                let head_len = line.len();
                if let Some(Rect(x, y, w, h)) = self.rect {
                    write!(&mut line, " [bbox={x},{y},{w},{h}]").unwrap();
                }
                if let Some(change) = &self.change
                    && change.fields().is_some_and(|fields| !fields.is_empty())
                {
                    write!(&mut line, " {}", encoded(change, true, true)).unwrap();
                }
                self.tail = (head_len != line.len()).then_some(head_len);
                self.line = line;
            }
        }

        fn encoded(value: &Json, compact: bool, ascii: bool) -> String {
            let mut bytes = Vec::new();
            dump(value, &mut bytes, compact, ascii).expect("write to vector");
            String::from_utf8(bytes).unwrap()
        }

        fn rank(region: &str) -> usize {
            match region {
                "composer" => 0,
                "answer:last" => 1,
                "main" => 2,
                "dialog" => 3,
                "menu" => 4,
                "toolbar" => 6,
                "nav" | "navigation" => 7,
                "sidebar" => 8,
                "footer" => 9,
                _ => 5,
            }
        }

        fn reject_blend(value: &Json) -> Result<()> {
            match value {
                Json::Object(fields) => {
                    require(
                        !matches!(value.get("confidence"), Some(Json::Number(n)) if n.is_f64()),
                        "blended_confidence_prohibited",
                    )?;
                    for (key, v) in fields {
                        if !matches!(key.as_str(), "raw_ax" | "value") {
                            reject_blend(v)?;
                        }
                    }
                }
                Json::Array(values) => {
                    for value in values {
                        reject_blend(value)?;
                    }
                }
                _ => {}
            }
            Ok(())
        }

        fn sort_object(mut value: Json) -> Json {
            match &mut value {
                Json::Object(fields) => {
                    fields.sort_by(|a, b| a.0.cmp(&b.0));
                    for (_, v) in fields {
                        *v = sort_object(std::mem::replace(v, Json::Null));
                    }
                }
                Json::Array(values) => {
                    for v in values {
                        *v = sort_object(std::mem::replace(v, Json::Null));
                    }
                }
                _ => {}
            }
            value
        }

        fn no_float(value: &Json) -> bool {
            match value {
                Json::Number(n) => !n.is_f64(),
                Json::Object(fields) => fields.iter().all(|(_, v)| no_float(v)),
                Json::Array(v) => v.iter().all(no_float),
                _ => true,
            }
        }

        fn richer_fields(source: &Json) -> Result<(Option<String>, Option<Json>, Option<Json>)> {
            let scope = source
                .string("container_scope")
                .map(privacy::clean)
                .or_else(|| {
                    source
                        .get("container")
                        .and_then(|v| v.get("ordinal"))
                        .and_then(Json::i64)
                        .map(|i| format!("container:{i}_actions"))
                });
            let header = source
                .get("row_col_header")
                .filter(|v| **v != Json::Null)
                .map(|v| {
                    let fields = v
                        .fields()
                        .ok_or_else(|| Fault::refuse("invalid_row_header"))?;
                    Ok::<_, Fault>(sort_object(Json::Object(
                        fields
                            .iter()
                            .filter(|(k, _)| {
                                matches!(k.as_str(), "row" | "col" | "row_key" | "header")
                            })
                            .map(|(key, value)| {
                                let value = if value.i64().is_some() {
                                    value.clone()
                                } else {
                                    privacy::clean(
                                        value.text().unwrap_or(&encoded(value, false, false)),
                                    )
                                    .into()
                                };
                                (key.clone(), value)
                            })
                            .collect(),
                    )))
                })
                .transpose()?;
            let change = source
                .get("change_tag")
                .filter(|v| **v != Json::Null)
                .map(|v| {
                    require(no_float(v), "invalid_change_tag")?;
                    let fields = v
                        .fields()
                        .ok_or_else(|| Fault::refuse("invalid_change_tag"))?;
                    Ok::<_, Fault>(sort_object(Json::Object(
                        fields
                            .iter()
                            .filter(|(k, _)| {
                                matches!(k.as_str(), "cls" | "kind" | "mv" | "edge_ppm" | "novelty")
                            })
                            .map(|(k, v)| {
                                (
                                    k.clone(),
                                    v.text().map_or_else(
                                        || privacy::project(v.clone()),
                                        |s| privacy::clean(s).into(),
                                    ),
                                )
                            })
                            .collect(),
                    )))
                })
                .transpose()?;
            Ok((scope, header, change))
        }

        fn canonical_name(name: &str) -> String {
            let mut canon = unicode::fold(name);
            let label = "investigando";
            let mut from = 0;
            while let Some(relative) = canon[from..].find(label) {
                let i = from + relative;
                from = i + label.len();
                if canon[..i].chars().next_back().is_some_and(unicode::word) {
                    continue;
                }
                let tail = &canon[from..];
                let number = tail.trim_start_matches(unicode::space);
                let end = number.find(|c| !unicode::digit(c)).unwrap_or(number.len());
                let Some(suffix) = number[end..]
                    .trim_start_matches(unicode::space)
                    .strip_prefix('s')
                else {
                    continue;
                };
                if number.len() == tail.len()
                    || end == 0
                    || suffix.chars().next().is_some_and(unicode::word)
                {
                    continue;
                }
                let stop = canon.len() - suffix.len();
                canon.replace_range(from..stop, " <n>");
                from += " <n>".len();
            }
            canon
        }

        fn semantic_rows<'a>(
            sources: impl IntoIterator<Item = (&'a Json, &'a Target)>,
            stripped: bool,
            goal_words: &HashSet<&str>,
        ) -> Result<(Vec<Row>, usize, usize)> {
            let mut rows = Vec::new();
            let mut hidden = 0;
            let mut blocked = 0;
            for (index, (source, target)) in sources.into_iter().enumerate() {
                reject_blend(source)?;
                let name = if stripped {
                    source.string("name").unwrap_or("").to_owned()
                } else {
                    privacy::clean(&target.name)
                };
                let region = privacy::clean(
                    source
                        .string("region_landmark")
                        .or_else(|| source.string("region"))
                        .unwrap_or("main"),
                );
                let folded = unicode::fold(&name);
                if matches!(region.as_str(), "navigation" | "sidebar" | "nav")
                    && !matches!(folded.as_str(), "nuevo" | "new" | "new thread" | "new chat")
                {
                    hidden += 1;
                    continue;
                }
                if BLOCKED
                    .iter()
                    .any(|label| unicode::whole_word(&folded, label))
                {
                    blocked += 1;
                    continue;
                }
                if !target.eligible()
                    || privacy::project(target.id.as_str().into()).text() != Some(&target.id)
                {
                    continue;
                }
                let mut flags = if stripped {
                    lane_flags(source.get("states"))
                } else {
                    target.flags
                };
                let role = source
                    .string("role")
                    .filter(|s| !s.is_empty())
                    .unwrap_or("visual_unknown");
                let role = privacy::project(role.into()).text().unwrap().to_owned();
                let canon = canonical_name(&name);
                if canon.contains("investigando <n>") {
                    flags[0] = Some(true);
                }
                let ordinal = source
                    .get("ordinal")
                    .map_or(Some(0), Json::u64)
                    .ok_or_else(|| Fault::refuse("invalid_ordinal"))?;
                let original_id = source
                    .string("stable_id")
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&target.id);
                let stable = if original_id.len() == 16
                    && original_id.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    original_id.to_owned()
                } else {
                    frame::digest(format!("{role}\0{canon}\0{ordinal}").as_bytes())[..16].into()
                };
                let input = INPUTS.contains(&role.as_str());
                let mut actions = match source
                    .get("action_kind")
                    .and_then(Json::array)
                    .filter(|a| !a.is_empty())
                {
                    Some(a) => a
                        .iter()
                        .filter_map(Json::text)
                        .filter(|k| ACTIONS.contains(k))
                        .collect::<Vec<_>>(),
                    None if input => vec!["type", "focus"],
                    None => vec!["click"],
                };
                actions.sort_unstable();
                actions.dedup();
                let length = source
                    .get("value_len")
                    .filter(|v| **v != Json::Null)
                    .map(|v| {
                        v.u64()
                            .and_then(|n| usize::try_from(n).ok())
                            .ok_or_else(|| Fault::refuse("invalid_value_len"))
                    })
                    .transpose()?;
                let value_len = if input {
                    length.or_else(|| {
                        source.get("value").filter(|v| **v != Json::Null).map(|v| {
                            v.text().map_or_else(
                                || encoded(v, false, false).encode_utf16().count(),
                                |s| s.encode_utf16().count(),
                            )
                        })
                    })
                } else {
                    None
                };
                let (scope, header, change) = richer_fields(source)?;
                let priority = if matches!(region.as_str(), "composer" | "answer:last")
                    || unicode::words(&canon).any(|word| goal_words.contains(word))
                {
                    0
                } else if region == "main" {
                    1
                } else {
                    2
                };
                rows.push(Row {
                    option: privacy::clean(&target.id),
                    stable,
                    target: index,
                    role,
                    name,
                    canon,
                    region: rank(&region),
                    scope,
                    header,
                    anchor: source.string("anchor_id").map(str::to_owned),
                    flags,
                    value_len,
                    actions: actions.join("/"),
                    rect: target.rect,
                    change,
                    priority,
                    ordinal: None,
                    line: String::new(),
                    tail: None,
                });
            }
            rows.sort_by(|a, b| a.key().cmp(&b.key()));
            for (index, row) in rows.iter_mut().enumerate() {
                row.option = format!("e{index}");
            }
            Ok((rows, hidden, blocked))
        }

        fn root(parents: &mut [usize], mut i: usize) -> usize {
            while parents[i] != i {
                parents[i] = parents[parents[i]];
                i = parents[i];
            }
            i
        }

        fn prefix_collision(rows: &[Row], group: &[usize]) -> bool {
            [48, 8].into_iter().any(|limit| {
                let mut seen = HashSet::new();
                group.iter().any(|i| {
                    let head = head(&rows[*i]).as_bytes();
                    !seen.insert(&head[..limit.min(head.len())])
                })
            })
        }

        fn head(row: &Row) -> &str {
            row.line.split_once(": ").map_or("", |(_, head)| head)
        }

        fn render_rows(rows: &mut [Row]) -> bool {
            let mut parents: Vec<_> = (0..rows.len()).collect();
            let mut labels = HashMap::new();
            for (i, a) in rows.iter().enumerate().filter(|(_, a)| !a.canon.is_empty()) {
                if let Some(previous) = labels.insert((&a.role, &a.canon), i) {
                    let p = root(&mut parents, i);
                    parents[p] = root(&mut parents, previous);
                }
                for (j, b) in rows[..i]
                    .iter()
                    .enumerate()
                    .filter(|(_, b)| !b.canon.is_empty())
                {
                    let nested_anchor =
                        a.anchor
                            .as_ref()
                            .zip(b.anchor.as_ref())
                            .is_some_and(|(x, y)| {
                                x.strip_prefix(y).is_some_and(|s| s.starts_with('.'))
                                    || y.strip_prefix(x).is_some_and(|s| s.starts_with('.'))
                            });
                    let nested_bounds = a.rect.zip(b.rect).is_some_and(|(x, y)| {
                        let smaller = x.area().min(y.area());
                        x.area().max(y.area()) >= 2 * smaller
                            && x.intersection(y) * 1000 >= 850 * smaller
                            && (a.canon.contains(&b.canon) || b.canon.contains(&a.canon))
                    });
                    if nested_anchor || nested_bounds {
                        let p = root(&mut parents, i);
                        parents[p] = root(&mut parents, j);
                    }
                }
            }
            let mut groups = BTreeMap::<_, Vec<usize>>::new();
            for i in 0..rows.len() {
                groups.entry(root(&mut parents, i)).or_default().push(i);
            }
            groups.retain(|_, group| {
                group.len() > 1 || {
                    let row = &rows[group[0]];
                    row.role == "gridcell"
                        && !row.canon.is_empty()
                        && row.canon.chars().all(unicode::digit)
                }
            });
            for group in groups.values_mut() {
                group.sort_by(|&a, &b| rows[a].key().cmp(&rows[b].key()));
                for (index, &i) in group.iter().enumerate() {
                    rows[i].ordinal = Some((index + 1, group.len()));
                }
            }
            for row in rows.iter_mut() {
                row.render();
            }
            let mut unresolved = false;
            for group in groups.values() {
                if prefix_collision(rows, group) {
                    for &i in group {
                        let row = &mut rows[i];
                        let (k, n) = row.ordinal.unwrap();
                        let ordinal = format!("[{k}-of-{n}] ");
                        row.line.insert_str(row.option.len() + 2, &ordinal);
                        if let Some(tail) = &mut row.tail {
                            *tail += ordinal.len();
                        }
                    }
                }
                unresolved |= prefix_collision(rows, group);
            }
            unresolved
        }

        fn line_cost(rows: &[Row]) -> usize {
            rows.iter().map(|r| r.line.len()).sum::<usize>() + rows.len().saturating_sub(1)
        }

        fn lane(row: &Row, target: &Target, source: &Json, choices: &[Choice]) -> Json {
            let mut fields = vec![
                ("id".into(), target.id.clone().into()),
                ("role".into(), row.role.clone().into()),
                (
                    "name".into(),
                    if row.name.is_empty() {
                        Json::Null
                    } else {
                        row.name.clone().into()
                    },
                ),
            ];
            if let Some(rect) = row.rect {
                fields.push(("bbox".into(), rect.json()));
            }
            if let Some(length) = row.value_len {
                fields.push(("value_len".into(), length.into()));
            }
            let input_states = source.get("states");
            if input_states.is_some()
                || (row.role == "combobox" && source.string("purpose") == Some("form-choice"))
            {
                let mut states: Vec<(String, Json)> = input_states
                    .and_then(Json::fields)
                    .unwrap_or_default()
                    .iter()
                    .filter(|(k, _)| k != "choice_label")
                    .cloned()
                    .collect();
                if row.role == "combobox" && source.string("purpose") == Some("form-choice") {
                    let label = choices
                        .iter()
                        .find(|c| c.element_id == target.id)
                        .map_or("unverified", |c| &c.label);
                    states.push(("choice_label".into(), label.into()));
                }
                fields.push(("states".into(), Json::Object(states)));
            }
            for key in ["actionable", "parent"] {
                if let Some(v) = source.get(key) {
                    fields.push((key.into(), v.clone()));
                }
            }
            Json::Object(fields)
        }

        pub(super) fn build(
            observation: &Observation,
            targets: &[Target],
            choices: &[Choice],
        ) -> Result<Inventory> {
            let goal = unicode::fold(&privacy::clean(&observation.task));
            let goal_words = unicode::words(&goal).collect::<HashSet<_>>();
            let (mut rows, hidden, blocked) =
                semantic_rows(observation.targets.iter().zip(targets), false, &goal_words)?;
            let eligible = rows.len();
            let (unresolved, cost, downgraded) = render_and_fit(&mut rows);
            let mut canonical: Vec<_> = rows.iter().collect();
            canonical.sort_by(|a, b| a.key().cmp(&b.key()));
            let mut selected: Vec<_> = rows.iter().take(MAX_SEB_TARGETS).collect();
            selected.sort_by(|a, b| a.key().cmp(&b.key()));
            if unresolved {
                selected.clear();
            }
            let mut seb: Vec<_> = selected
                .iter()
                .enumerate()
                .map(|(i, r)| (char::from(b'A' + i as u8).to_string(), head(r).into()))
                .collect();
            seb.push((
                char::from(b'A' + selected.len() as u8).to_string(),
                ABSTAIN.into(),
            ));
            let canonical_targets = canonical
                .iter()
                .map(|r| {
                    let target =
                        Json::object([("element_id", targets[r.target].id.clone().into())]);
                    (r.option.clone(), target)
                })
                .collect();
            let options = canonical.iter().map(|r| r.line.clone().into()).collect();
            let receipt = Json::object([
                ("total_nodes", targets.len().into()),
                ("eligible_nodes", eligible.into()),
                ("retained_options", rows.len().into()),
                ("omitted_count", (eligible - rows.len()).into()),
                ("marks_count", 0_usize.into()),
                ("unmatched_marks", 0_usize.into()),
                ("sidebar_hidden", hidden.into()),
                ("blocked_control_present", blocked.into()),
                ("tokenizer_id", "byte_bound_v1".into()),
                ("head_tokens", cost.into()),
                ("truncated", (rows.len() < eligible).into()),
                ("downgraded_count", downgraded.into()),
                ("collision_unresolved", unresolved.into()),
                ("seb_omitted_count", (rows.len() - selected.len()).into()),
            ]);
            let table = privacy::project(Json::object([
                ("schema", SCHEMA.into()),
                ("targets", Json::Object(canonical_targets)),
                ("options", Json::Array(options)),
                ("seb_options", Json::Object(seb)),
                ("inventory_receipt", receipt),
                ("image_worthy", false.into()),
            ]));
            let recency = rows
                .iter()
                .filter(|r| r.priority == 0)
                .take(MAX_RECENCY)
                .map(|r| r.line.clone().into())
                .collect();

            // Wender renders the stripped lane with its own order and row budget.
            // Reuse the same table mechanics against its safe projected fields.
            let retained_by_index: HashMap<_, _> =
                canonical.iter().map(|r| (r.target, r)).collect();
            let mut lane_sources: Vec<_> = targets
                .iter()
                .enumerate()
                .filter_map(|(i, target)| {
                    retained_by_index
                        .get(&i)
                        .map(|row| (lane(row, target, &observation.targets[i], choices), target))
                })
                .collect();
            let (mut render_rows_lane, _, _) = semantic_rows(
                lane_sources
                    .iter()
                    .map(|(source, target)| (source, *target)),
                true,
                &goal_words,
            )?;
            render_and_fit(&mut render_rows_lane);
            render_rows_lane.sort_by(|a, b| a.key().cmp(&b.key()));
            let elements = render_rows_lane
                .iter()
                .map(|r| std::mem::replace(&mut lane_sources[r.target].0, Json::Null))
                .collect();
            Ok(Inventory {
                elements,
                table,
                recency,
            })
        }

        fn render_and_fit(rows: &mut Vec<Row>) -> (bool, usize, usize) {
            let unresolved = render_rows(rows);
            rows.sort_by(|a, b| {
                a.priority
                    .cmp(&b.priority)
                    .then_with(|| a.key().cmp(&b.key()))
            });
            rows.truncate(MAX_ROWS);
            let mut cost = line_cost(rows);
            for row in rows.iter_mut().rev() {
                if cost <= MAX_BYTES {
                    break;
                }
                if let Some(index) = row.tail {
                    cost -= row.line.len() - index;
                    row.line.truncate(index);
                }
            }
            while cost > MAX_BYTES {
                cost -= rows.pop().expect("positive row cost").line.len()
                    + usize::from(!rows.is_empty());
            }
            let downgraded = rows
                .iter()
                .filter(|row| row.tail == Some(row.line.len()))
                .count();
            (unresolved, cost, downgraded)
        }
    }

    mod json {
        use crate::{Fault, Result};
        use serde::de::{Error, MapAccess, SeqAccess, Visitor};
        use serde::ser::{SerializeMap, SerializeSeq};
        use serde::{Deserialize, Deserializer, Serialize, Serializer};
        use serde_json::Number;
        use std::{collections::HashSet, fmt, io::Write};

        /// An ordered JSON value. Duplicates are refused even in otherwise unused objects.
        #[derive(Clone, Debug, PartialEq)]
        pub enum Json {
            Null,
            Bool(bool),
            Number(Number),
            String(String),
            Array(Vec<Json>),
            Object(Vec<(String, Json)>),
        }

        impl Json {
            pub fn object<const N: usize>(entries: [(&str, Self); N]) -> Self {
                Self::Object(entries.into_iter().map(|(k, v)| (k.into(), v)).collect())
            }

            pub fn fields(&self) -> Option<&[(String, Self)]> {
                match self {
                    Self::Object(fields) => Some(fields),
                    _ => None,
                }
            }

            pub fn get(&self, key: &str) -> Option<&Self> {
                self.fields()?
                    .iter()
                    .find(|(k, _)| k == key)
                    .map(|(_, v)| v)
            }

            pub(super) fn take(&mut self, key: &str) -> Option<Self> {
                let Self::Object(fields) = self else {
                    return None;
                };
                let index = fields.iter().position(|(k, _)| k == key)?;
                Some(fields.remove(index).1)
            }

            pub fn text(&self) -> Option<&str> {
                match self {
                    Self::String(value) => Some(value),
                    _ => None,
                }
            }

            pub fn string(&self, key: &str) -> Option<&str> {
                self.get(key)?.text()
            }

            pub fn array(&self) -> Option<&[Self]> {
                match self {
                    Self::Array(values) => Some(values),
                    _ => None,
                }
            }

            pub fn i64(&self) -> Option<i64> {
                match self {
                    Self::Number(n) => n.as_i64(),
                    _ => None,
                }
            }

            pub fn u64(&self) -> Option<u64> {
                match self {
                    Self::Number(n) => n.as_u64(),
                    _ => None,
                }
            }

            pub fn number(&self) -> Option<f64> {
                match self {
                    Self::Number(n) => n.as_f64(),
                    _ => None,
                }
            }
        }

        impl From<&str> for Json {
            fn from(value: &str) -> Self {
                Self::String(value.into())
            }
        }
        impl From<String> for Json {
            fn from(value: String) -> Self {
                Self::String(value)
            }
        }
        impl From<bool> for Json {
            fn from(value: bool) -> Self {
                Self::Bool(value)
            }
        }
        impl From<usize> for Json {
            fn from(value: usize) -> Self {
                Self::Number(value.into())
            }
        }
        impl From<i64> for Json {
            fn from(value: i64) -> Self {
                Self::Number(value.into())
            }
        }

        impl<'de> Deserialize<'de> for Json {
            fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
                struct Ordered;
                impl<'de> Visitor<'de> for Ordered {
                    type Value = Json;
                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        f.write_str("finite JSON with unique keys")
                    }
                    fn visit_unit<E: Error>(self) -> std::result::Result<Json, E> {
                        Ok(Json::Null)
                    }
                    fn visit_bool<E: Error>(self, v: bool) -> std::result::Result<Json, E> {
                        Ok(v.into())
                    }
                    fn visit_i64<E: Error>(self, v: i64) -> std::result::Result<Json, E> {
                        Ok(v.into())
                    }
                    fn visit_u64<E: Error>(self, v: u64) -> std::result::Result<Json, E> {
                        Ok(Json::Number(v.into()))
                    }
                    fn visit_f64<E: Error>(self, v: f64) -> std::result::Result<Json, E> {
                        Number::from_f64(v)
                            .map(Json::Number)
                            .ok_or_else(|| E::custom("nonfinite JSON number"))
                    }
                    fn visit_str<E: Error>(self, v: &str) -> std::result::Result<Json, E> {
                        Ok(v.into())
                    }
                    fn visit_string<E: Error>(self, v: String) -> std::result::Result<Json, E> {
                        Ok(v.into())
                    }
                    fn visit_seq<A: SeqAccess<'de>>(
                        self,
                        mut a: A,
                    ) -> std::result::Result<Json, A::Error> {
                        let mut values = Vec::new();
                        while let Some(value) = a.next_element()? {
                            values.push(value);
                        }
                        Ok(Json::Array(values))
                    }
                    fn visit_map<A: MapAccess<'de>>(
                        self,
                        mut a: A,
                    ) -> std::result::Result<Json, A::Error> {
                        let mut seen = HashSet::new();
                        let mut fields = Vec::new();
                        while let Some(key) = a.next_key::<String>()? {
                            if !seen.insert(key.clone()) {
                                return Err(A::Error::custom("duplicate JSON field"));
                            }
                            fields.push((key, a.next_value()?));
                        }
                        Ok(Json::Object(fields))
                    }
                }
                d.deserialize_any(Ordered)
            }
        }

        impl Serialize for Json {
            fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
                match self {
                    Self::Null => s.serialize_unit(),
                    Self::Bool(v) => s.serialize_bool(*v),
                    Self::Number(v) => v.serialize(s),
                    Self::String(v) => s.serialize_str(v),
                    Self::Array(values) => {
                        let mut seq = s.serialize_seq(Some(values.len()))?;
                        for value in values {
                            seq.serialize_element(value)?;
                        }
                        seq.end()
                    }
                    Self::Object(fields) => {
                        let mut map = s.serialize_map(Some(fields.len()))?;
                        for (key, value) in fields {
                            map.serialize_entry(key, value)?;
                        }
                        map.end()
                    }
                }
            }
        }

        pub fn parse_json(bytes: &[u8]) -> Result<Json> {
            std::str::from_utf8(bytes).map_err(|_| Fault::refuse("invalid_utf8"))?;
            serde_json::from_slice(bytes).map_err(|_| Fault::refuse("invalid_json"))
        }

        pub(super) fn dump(
            value: &Json,
            output: &mut impl Write,
            compact: bool,
            ascii: bool,
        ) -> std::io::Result<()> {
            match value {
                Json::Null => output.write_all(b"null"),
                Json::Bool(v) => output.write_all(if *v { b"true" } else { b"false" }),
                Json::Number(v) if v.is_f64() => {
                    let text = format!("{:?}", v.as_f64().expect("finite JSON float"));
                    if let Some((mantissa, exponent)) = text.split_once('e') {
                        write!(
                            output,
                            "{mantissa}e{:+03}",
                            exponent.parse::<i32>().expect("float exponent")
                        )
                    } else {
                        output.write_all(text.as_bytes())
                    }
                }
                Json::Number(v) => write!(output, "{v}"),
                Json::String(v) => quoted(v, output, ascii),
                Json::Array(values) => {
                    output.write_all(b"[")?;
                    for (i, v) in values.iter().enumerate() {
                        if i > 0 {
                            output.write_all(if compact { b"," } else { b", " })?;
                        }
                        dump(v, output, compact, ascii)?;
                    }
                    output.write_all(b"]")
                }
                Json::Object(fields) => {
                    output.write_all(b"{")?;
                    for (i, (k, v)) in fields.iter().enumerate() {
                        if i > 0 {
                            output.write_all(if compact { b"," } else { b", " })?;
                        }
                        quoted(k, output, ascii)?;
                        output.write_all(if compact { b":" } else { b": " })?;
                        dump(v, output, compact, ascii)?;
                    }
                    output.write_all(b"}")
                }
            }
        }

        fn quoted(value: &str, output: &mut impl Write, ascii: bool) -> std::io::Result<()> {
            if !ascii {
                return serde_json::to_writer(output, value).map_err(std::io::Error::other);
            }
            output.write_all(b"\"")?;
            let mut start = 0;
            for (index, c) in value
                .char_indices()
                .filter(|(_, c)| !matches!(c, ' '..='!' | '#'..='[' | ']'..='~'))
            {
                output.write_all(&value.as_bytes()[start..index])?;
                match c {
                    '"' => output.write_all(b"\\\"")?,
                    '\\' => output.write_all(b"\\\\")?,
                    '\x08' => output.write_all(b"\\b")?,
                    '\x0c' => output.write_all(b"\\f")?,
                    '\n' => output.write_all(b"\\n")?,
                    '\r' => output.write_all(b"\\r")?,
                    '\t' => output.write_all(b"\\t")?,
                    _ => {
                        for unit in c.encode_utf16(&mut [0; 2]) {
                            write!(output, "\\u{unit:04x}")?;
                        }
                    }
                }
                start = index + c.len_utf8();
            }
            output.write_all(&value.as_bytes()[start..])?;
            output.write_all(b"\"")
        }
    }

    mod privacy {
        use super::{Json, unicode};

        const UNPUBLISHED: &[&str] = &[
            "raw_ax",
            "html",
            "value",
            "url",
            "href",
            "backend_id",
            "backendDOMNodeId",
            "image_b64",
            "base64",
            "pixels",
            "rgb",
            "rgb24",
        ];

        fn private_key(key: &str) -> bool {
            let lower = key.to_ascii_lowercase();
            let bare: String = lower
                .chars()
                .filter(|c| !matches!(c, '_' | '-' | '.'))
                .collect();
            matches!(
                bare.as_str(),
                "secret"
                    | "token"
                    | "password"
                    | "authorization"
                    | "cookie"
                    | "apikey"
                    | "accesstoken"
                    | "refreshtoken"
                    | "authtoken"
                    | "sessiontoken"
                    | "credentials"
                    | "privatekey"
            ) || (lower.starts_with("api") && lower.ends_with("key") && lower.chars().count() == 7)
        }

        pub(super) fn project(value: Json) -> Json {
            match value {
                Json::Object(fields) => {
                    let typed = fields
                        .iter()
                        .any(|(k, v)| k == "kind" && v.text() == Some("type"));
                    Json::Object(
                        fields
                            .into_iter()
                            .filter(|(k, _)| {
                                !UNPUBLISHED.contains(&k.as_str())
                                    && !private_key(k)
                                    && !(typed && k == "text")
                            })
                            .map(|(key, value)| (key, project(value)))
                            .collect(),
                    )
                }
                Json::Array(values) => Json::Array(values.into_iter().map(project).collect()),
                Json::String(text) => {
                    redact(&text.replace("\r\n", "\n").replace('\r', "\n"), false).into()
                }
                other => other,
            }
        }

        pub(super) fn clean(text: &str) -> String {
            let safe = redact(text, true);
            let normalized = unicode::nfc(&safe);
            normalized
                .split(unicode::space)
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(" ")
                .chars()
                .take(120)
                .collect()
        }

        fn strip_prefix<'a>(text: &'a str, word: &str) -> Option<&'a str> {
            text.get(..word.len())
                .filter(|p| p.eq_ignore_ascii_case(word))
                .map(|_| &text[word.len()..])
        }

        fn skip_space(text: &str) -> usize {
            text.len() - text.trim_start_matches(unicode::space).len()
        }

        fn secret_start(text: &str) -> Option<(usize, bool)> {
            if let Some(tail) = strip_prefix(text, "bearer") {
                let space = skip_space(tail);
                if space > 0 {
                    return Some((6 + space, false));
                }
            }
            for keyword in [
                "token",
                "secret",
                "password",
                "api_key",
                "api-key",
                "apikey",
                "authorization",
            ] {
                let Some(tail) = strip_prefix(text, keyword) else {
                    continue;
                };
                let separator = keyword.len() + skip_space(tail);
                if text[separator..].starts_with(['=', ':']) {
                    let tail = &text[separator + 1..];
                    let authorization = keyword == "authorization";
                    let space = if authorization {
                        until(tail, |c| !matches!(c, ' ' | '\t'))
                    } else {
                        skip_space(tail)
                    };
                    return Some((separator + 1 + space, authorization));
                }
            }
            None
        }

        fn until(text: &str, delimiter: impl FnMut(char) -> bool) -> usize {
            text.find(delimiter).unwrap_or(text.len())
        }

        fn authorization_len(text: &str) -> usize {
            let mut end = until(text, |c| matches!(c, '\r' | '\n'));
            while let Some(tail) = text[end..]
                .strip_prefix("\r\n")
                .or_else(|| text[end..].strip_prefix(['\r', '\n']))
                .filter(|line| line.starts_with([' ', '\t']))
            {
                end = text.len() - tail.len() + until(tail, |c| matches!(c, '\r' | '\n'));
            }
            end
        }

        fn redact(text: &str, name: bool) -> String {
            let mut out = String::with_capacity(text.len());
            let mut i = 0;
            let mut word_before = false;
            while i < text.len() {
                let rest = &text[i..];
                let url = strip_prefix(rest, "https://").or_else(|| strip_prefix(rest, "http://"));
                let image = strip_prefix(rest, "data:image/");
                let hidden = if let Some(tail) = url {
                    let len = until(tail, unicode::space);
                    let replacement = if name { "[REDACTED]" } else { "[REDACTED URL]" };
                    (len > 0).then_some((rest.len() - tail.len() + len, replacement, 0))
                } else if let Some(tail) = image {
                    let len = until(tail, |c| unicode::space(c) || c == '"');
                    (len > 0).then_some((rest.len() - tail.len() + len, "[REDACTED IMAGE]", 0))
                } else if !word_before && rest.starts_with("sk-") {
                    let len = until(&rest[3..], |c| {
                        !(c == '-'
                            || c == '_'
                            || if name {
                                unicode::word(c)
                            } else {
                                c.is_ascii_alphanumeric()
                            })
                    });
                    (len > 0).then_some((3 + len, "[REDACTED]", 0))
                } else if !word_before && let Some((start, authorization)) = secret_start(rest) {
                    let tail = &rest[start..];
                    let len = if authorization {
                        authorization_len(tail)
                    } else {
                        until(tail, |c| unicode::space(c) || matches!(c, ',' | ';'))
                    };
                    (len > 0).then_some((start + len, "[REDACTED]", if name { 0 } else { start }))
                } else {
                    None
                };
                if let Some((len, replacement, keep)) = hidden {
                    out.push_str(&rest[..keep]);
                    out.push_str(replacement);
                    word_before = rest[..len].chars().next_back().is_some_and(unicode::word);
                    i += len;
                } else {
                    let c = rest.chars().next().unwrap();
                    out.push(c);
                    i += c.len_utf8();
                    word_before = unicode::word(c);
                }
            }
            out
        }
    }

    mod unicode {
        use std::io::Read;
        use std::sync::OnceLock;

        // CPython 3.12 unicodedata (Unicode 15.0.0) as varint columns, raw deflate and base64:
        // single-step canonical decompositions with a composition flag, case folds, combining
        // classes, and isalnum/isdigit ranges. The lab generator uses its Unicode DB.
        const DATA: &str = concat!(
            "7XwJQFRHtmidU3W3Xu5tGmjZpHFXXDAuaDQK0YnJZDMxk+VlXmKSmSyTkdbkzWgmM29EVAREMYqK",
            "uBMX3EANrlFxC0lQwV2jIC6EQRMFlxCjRn/dXqBBUMwy/7//rNO36tSpU6dOVZ2qW9VV3RMsW4Ho",
            "zuVXI1jt1ZtSTfM4JLe7ahqtzsGq4/VlqU8Id82ImYTUoUHdDLSh3HVKEGvFk5FLilBcROBCA130",
            "QJey7QlQrrLBbnMhTchvuS66GPQqH2sVkOmMzgCwHGIStnDT/0w0As9hc85xFpBHIrsT8vcRIi/+",
            "n4RM0IsuRYUxZlKAgOzjRIeU+AN3tC3PAZsE8v+qA/ariRYb6MY7mMsdefX2bAz/vbaAO8Dbxkad",
            "MVQrAarRBUiJg1hDCenGsAkEIYINDMRtaqLT57ZDOrubpDdZpVUYoMYhgG5LLrAp5gaTdH3oqEmU",
            "3HdefQE1vc4bjPwSrYP/Nu37uyylli2Cq7vdblc4qHFAZjJygc8k14HcEBdWuhV8wenn7mb3zeC+",
            "a3iC+1/s3JM1/CqNgG5Xg6GT2iCjN9t99+t3fi34WWJux2p8byIhXkXf8+jT32Y/x9Tvu/9fFjV3",
            "dQ3PL/db775r2MW5N/P6klHmj8FpLyY9ZmkwhQyNjuLQ2+lHRffhEOWGemhYHentTtL9B71wV1gj",
            "ROfsrWfU0eeju0a/HR3B/a7RBeBOHxo9RsBtQvRmjO7BoUrAt9fSQvmR6Aeis4BLCo4+r+fu4X66",
            "ugvUn/48+cXopzj9NEQ/HL0Lo2+KuEyKnmjAlv6z4bpyDPYbPzFuMvJdu0nu93pAgMxYyxYBRpNs",
            "JfFAaGBbavOPFggd0IPa3sDNEP0EF9s9Og9xLHXXtWv0QcTvMfo5p7a6iusl0u/hAdOwTfPlikXs",
            "jWgwoFVeieQJDIpHU380hK7nTf0EnoR3EGLxEqi8pa/yLd8ivmsU9gt+BoOh+xu8w3A09HNGluLW",
            "9ow7eRBjKI4a4m7BfIj+DKtbsojPDTiTcixews+kWp3VJ3o3RH+Objx1BB4aUd0PHi5nk2dxNfAH",
            "6u7CvSPwow+cDAUUDRj3F5z9gVc/RkWXUT7vLGG1+rSPl1G0CBBZMruuM2z39OiN4bh5OIITNg7H",
            "dX/z1MWVPGsElvzN3ZPVxJUj8Ku/uPMAThc46Qqrjq8Q3GyVJjInxkkqiSEXXNjiGLJWx76PIfEO",
            "Hu6IIftdKVMcJMNRhzvbQba4aJdjSJyT30H26+E4B5nmSjniKHcQMtdBslzxCge56cEUq+bnY/MN",
            "CzJbJEPpkDpzd/M68TfqxK/rkn50KIakYV8OI8Tf9sx8U9rff3D4WOcMOzUsMDQ4ZC8njx9Gmv/X",
            "oOavE9K0/D1CLg4jpu7NiWx6gpCOrS8aNxq/NK3/x9cOg3Js2Ir3WvXq2u2scdZ/4yfvfWq+AtNG",
            "A2MfyPQNg9iZdVKZODUBvkiANvMTgO1OAAxCkYPKn0gTslewLUZzvRZ1xyN+Rf6sxomMqUR0w5+y",
            "IKTBtMn6S8o27TwungrL58Jo+fyIzXFQZruQhWTqDIw9DVMuQpxW1Lzs2fUtrwRVCTdYVuiMdFht",
            "uqEmmbY8fKzbxObFK7DMd86rWSELnjk9eOZoXPv4zhez1DXpMOcfEwOXLIT0ZosCF9gWjEgZi6fl",
            "Arb70TkB10KyfHNaJgUsh0Wh8a2uWaYZjk+FMrrdsj+g6qGqjvuePv855Aes/+smy7qeewMrB55r",
            "u/kqpKqnIydq59jWnpNY5msXJ+CltVC8Eezz5sNOtSwg4fGz7U9lQFnI1dGQeBmKIg9bzj21X1qV",
            "CF9Mh+8XwMGodQNufri46cFXNy+Etda8Dyd13x5Y8vdvU6AwGaa0LhiZ+N9Jj55PhyrDVqh8efez",
            "k2x5za4Ff3Id0oXTfpf8Vwdfanu0Zfz716zHLI6vV+LhZ05bD6fA8R2w3nQScgyTw3fLseY4/4OW",
            "KuVCr4q25zoUmL4eg2mYI08bdmXwXmlbNhxlyWpZ2Lx+H7WYPxmWhhX5LpJ2KsufvoCnOxzFokfH",
            "+C6AeXRGBuZlQvJrCX4rjsCa32YqmR0yIKfVfp80e7nPlV6xnTIeSiyF3Vvgy4lY+lwlzPJfKxzz",
            "nycsMOVbZ8Wcmolx/VP3wYwZWNQ1o3/sWNi8BS6Ji4JPdrw5HjZ8hLul5c2KWlexHOGaZXvIeimr",
            "9fJWLQ+3WO732USsitnwbtnwScadj+zvV26bpKQUQXnAxmc2hCyFUuHjNnvkm+9mX4Jv98H3O+DN",
            "LV2OWeLfmT8WVg84EDgxA4qD43qO7lqxFBZGxlpzDDk9lw1KGwtb1VLlN+rvJo7IfvemcWngbt9Y",
            "/yRaag96Kc26rOvqJh/NwktsN1wVIo9BmrIfdsJKaS9cVf12WzLpk1/ARvMiPIHlUqlvHk5iaco1",
            "vCCd8DmGNrCY1NewFOPgJiuXw4edZotwr5SGZJN0yZqMh4VhOeK7RYYxeDhoPftgfAlcStSWjVbP",
            "FMIcdQYUSknS8InCW3mGFEiAyVCprIYMDJvFkulBVZ2HCXCYfQvjIRl/vwDHwDxxJQxJYJtYHsrD",
            "8yxxMFHMEe1ZcJXOEy4FnPG/AlUwUViK7+6k7DA277IcfNPEfGkOq8KtdDWmChNpunkjpqqTpCQI",
            "28/e/48hQrM0yIAbwkn5CitgG2mypQDKIAkfC3gty5hqLcowGTM6VZzUqnz6zfvCMjE8PgHm3lSn",
            "wdky1sWHbD0kkYv8ca9ImdNjyFxYO8nPem6pzPzSEJfKpFQg5CbFq+adJwVU9dVDjj7qAX+cYFKs",
            "23eZR39ungVBE6ES+s6CiFPD1uepXx0wq2Gt8wvMn21Ti95/8kaB+V8F5qBs41aj9WCs9cAtn5DP",
            "/7L+r7aXDDv+WjqcRXawYfM/Wqxd/Pir89gx8/dlpl3vhyecMFcUm03hK3EXhEX/JRO6xUNYPxLe",
            "0hKaKcxlGWw8HfCVT0FwLnuyy2gsQN6IlZXmMxVmQ2hbSywkf2ceA9cvm18NmA2zsGIChKRNgiEk",
            "9Zo58ao5PDQg/4Z51Q2zmm4+Zdo2GbZMgZAF8GbWWHVbnJoXp1aMUoXm+YBfT4NZ0+GF8JcmpMH2",
            "BdqEBVp5Gohi20lTrIsnW8smqaRkjHnzeCBrZsDpf2k7N0FFosWakg4X0uEtv99MwgmzoXflbIid",
            "oc5IU+NQZvQ/2z4WbHu1rdzNNgYyYcBVuDpHnT1XHQVHIXI7pM/TIxugx3cLoSoTwvs+MTUT8pZB",
            "r01L1T2Z6lJWjCXLoXIFfJQFjxa9LB5+/nPIeGfxZbiRDLLpQ/+Tq9TLp7TTq+EspNO39marm7PV",
            "YjhHz6+B/LWwHSbCDazKVlOy1bGfwuRNkLxWXbhGHb8JvtgEL0figk/V0cNPjDiyUS3apv6Qq4bs",
            "ghP4zPt/fiY0aPUW9UCuWkX/+R0fZXkgpW5Vs3eo54STueprKblqGXQXEvOhPB/eMg6p3GfKLTRt",
            "2qlO2KHO+UIdm6cGRVYWqCkFavjW/eoW+sl+tfnmA3DpAHx1AMicwxAe3jYJig/D5KOwoEitOK5m",
            "Fqs7itQTK82zs8wZZWqnNEzZZgk4ehxu/kuFp7stKVeRvDC/CBYUQ2IxzIOJBZbZFeo/YmFfCcQf",
            "ssy9rCZ8p77wzRV1PXx/GjJKwc9w7IZ6mJGLN9UjZ2B/meXLW6q4owxWn7Ucv6meKYdJZ0HplZyk",
            "fZag7TgLyd/A8HiY/y2UX7f0PX7dEnvTsnmClpCi7Zuo5YNt6RRtMoydok2aqlWkaid2mads0TZe",
            "5kOy4jKUXYGP0qH0E0vIjr1gXZNnFnMiv16Ou6+CseWBXLiRC8xv0PL52or52rBkSIUpmIO/Ownj",
            "2AVgYTnz+StqGR6Y45N8C9iA8o3arg3apMXa7MU+8rwlPtvZnhU++aMxwMZi4eFkfDEL50M8RBbH",
            "Y2oCRqckYEEiignrtblrNXVfEiaNxx/3YlmKtRIL832sq1MwHTbiNLpom/ZDrtYhB9ZDZZ52qIhe",
            "LDc2fafoG+OUcuMXkHNMi1x1SNsI0RuPaguPahvZFsR1cE3omV+iFX+lfZONO1dibIk2f6J14yc4",
            "vxROfw07y7Wl9Mgcq+XgGjxYqWUvtH6x2Dr1kkYeSq/SFl/Witfit+vwBkR+ULIed262fhprKWLX",
            "sHgr9r2yDQsmWJYVWtP3WiezeFyWYvnyM8zLQ4Pqpz6eNNMSK44S48TRYoKYJC4WXbGE6nC0WJPu",
            "oY0Sf0qeBHEMh3gOmRxGOelx4jgOyW7wpOs0nUen6Twe2mIOcU65o2vJGuek6qm6VD3Uc3rjHu7x",
            "HOryePLqcU/oXUISBz2fXlKcGxKcOT26z3RDch3QJeh8Oh7LYYwXeHh0qTXxUc62jXWGHkjh8BGH",
            "xoaL3KDL87Sap1Q97sFH1QMJ7prdHtN70tWLuobxTqhN0cuPd4Oe0xN6QC8zoQ54aHr7emgHTAc5",
            "HHL6Omyy1gdbfI/4bnKBXw0ctm2xHbFt4nCkyRYOR5ocDjgUeCjwcOB27m8J2hJ0JCg/uDA4P7gk",
            "eJ3dA2vsl0KvhMbadfCmZoWtiawPFooLnS35MYdVHDy24InrLb6Cg6cndXwlB48de3pC59drrPNn",
            "cdB5PO3tkaWHOr+O63K8y/Iu05OW4OypGgsa5wZvOd75vcFb1gIOuj7ecvVRofN45Os0b1meuD5C",
            "PLJWOeeIJDdXIgePjeu4LlHnrkvTW8rDr8fry6PjH7uhsXLvxO+pmXe5U8TU6tpu53CneEP43fL9",
            "HLmpTvzu8mJrwWe/MsRzO3Nh292xWDfuobm0cOnuSt9ejXlT9XrUpKRW614jY/2vBjNevzOk1/Pc",
            "He6cK8e4zrjNuN35rDOuN266B9hgzHXCxvnM9VmcoX+2LGJHFrGNS9jKJWzzEpa9TP+sXM2+zpD4",
            "50KGVJEhVWZIFzOkS06Ki+ii888148MNfjP6suGO90NI2J1OAgFqHwXdfobkPh8C1+0CJ0Jd50mE",
            "ZyfOkyNCpVpnVeh1uFNzttSA07MiuE+cqiAcqCy68zVYJ8J8TE49aumKxOnds+tcVyXljqdqdarY",
            "yDPXxmmSZmvc0biw1HVLKc7HQ5Lu6ZrIVvxlD6t/wgmg4tZGdvqGWjFPiO6W9lAt934hxnOcSatR",
            "wW0johfFgy1BSsSOdaT4rhYbLGGles/G5qqW8+qW/BNuOcjA9lxqIM23VmycO6R3FmhwGzXjTU1r",
            "9yp4nwTrqChAyDXxFz7b2TrH3fr6oQ1JlBtk/ExppMSExpwqz4J6Jpbad+vIOfO9V+d8k7swxC67",
            "m3rzvrt7BX769Y/GJPxaVz1+llz6k5L+J7v/cTduXIf8v4raSCm94+2kRjjqatQalFIXwkMX4pV2",
            "/ybSv9ly9E64f8/sri66wXdCgXGP8Y4vjel4rKE3Swr1vqFdKpxp4PL/ZbjCRcxgm6T5lKTTGTSN",
            "kul0Fl+64xSOM5nOpQsowyVc2mq6inqelZRkU5JDP6HEdfB9m+QJ4iS+8t8Bg96vp9ixGF+9hj6Y",
            "CQcy4XOctgz2ZMI4Oomx8U5xZfA16P5MfbUSCaS9T4Mt4d9GfcLgZ+7kRYoxNZHiQLOM5QUtqHsf",
            "e/BdXsd97mGFEBL80xZKrzaK62MY834jBRa+5wzGv45WRkDtXDBOGHv43m5lx0X8cgvB4g9sDB+4",
            "OeLUiKMf3GNWn0bwjHXwN8hkhxelwmOEmmd1Xic+rE7cdMthFOHGUDIayKihpguO6w5fFa7oMn90",
            "SCDA8mFkHZCLDlAY5AwjhUD2QzH8yyGbochBGDnrOMB2mC/BzlFQd5nYtEuDmne4x9Z4pWIxZAwZ",
            "NWTvYl7BDZnQtz9uyQRyiz+xS/7v37hMzGRJmS4z25cq7E/1nmkSpwr+sp/wx4jwcxnCZs/u6vWF",
            "qcK0IZfcmeaX/NK/HJgy3vnKD4ByvoWy+scfaXg7bfkFi21EV3S5d6lRP1OrRjTuJsNMZafhFFbg",
            "DziO9ppszDQsMmQYNirkDJ7BRHqGU8/gWJwQkxLzUcyUmKkx02NmxMyMqRvfE1MYsy/mQMyhmCMx",
            "X8Ucvz3uKHTscxxwHHIccXzlOO6oGz/vsAQV8wFmsXznYLazcBYYO4UXUdfsPJzizw9cG13H41yb",
            "H/gzdqi93QScgHY7EU1EJCZE1tRHM6dLsb/wvvZunTvF+T5LvKcvrFw3tB/z+jqhXhN90/v3QOjU",
            "pEXoHbab1aoqAaT2ry+deHtCHnKTwn9KZR+y6G/Tty2d+1gcHEY6LBJ50xJDLP+IIc4fNw5xBU+S",
            "YIAeBATnVz+60L7DgAwq5PEciYTOBsMuSOH040Ae9fN8xdP5jnq8qbX2oJGkl5H0T4M6TO4IEynJ",
            "+7lT495aaybmvYa42UT/zeVrdxGw1DX2/kQOfuP1C8cw8gxJxVbT4fZ1w4OEtBpsqnDewScCgW5V",
            "sHIOjKprynuk0zDVWbvJZmjLVVsIZLNewGjKZZMBNZwP6F/IQDv1QfKIbl19n1TeJauBM1kCXAzO",
            "Su0B2uQP5DqQfw4n/zUBSRwSNguesz67kMbxnnuWL/5WTHeW19uVa4NCls+AvHbVEqq/6XPbv26e",
            "qTzHp8ENGBR66M6UP3ps9nvUV143dJkn3ZN2jCsog8ZCORS5oRyOVuNFkM+hPrw2OJ0nUld0JX+8",
            "U2pjrli5OzwL5zh4/MYoXnQbdqKODt6K1vCdgFLuG4wms6pZfKy+vn7+tiYBgXqytW4Zofaw4JCm",
            "3G/WvHYFasQVQYs76+dha1lWSw2PWh6/htn7qU9oETS+d71LKWowveguMotu8z05eeuU1alUTTZJ",
            "8dB1TFJ04J/f/Z4H3L39tvJn7oYPVz7kzqPHURgFcTCGPx7QBSgu6TyjpwBdQhnvyhPVraI0bCH1",
            "2UJRvToX1aN9DSjOGrjwegXqOHhGRf2a1MTPwWHn4Cr7xaCcN0gpl3nMOaJqjAWqOapRcCfePnyV",
            "n6vFMa5DOe+Ykxxk+c68zl5srB0rknJ7eypKUFmDw77hLnYZTNEdR0NRrX51W5lSbQGK06Il56fB",
            "+kn64zJ890fx+ABeHeMCUeQD4KhOP+1EXFBUT53K6qnZvw/KnRN3WYN68eHzjdDZYn9MQoq0iX0P",
            "DTTygS1QJgIFv+cmwyJoIw4N7Rxlxj9ossUCvf6gdhWEQIUzawG2P/S0SmaDr0JtEhUtZhTNkqxH",
            "EMOYZLQ6UcmqCVajCw1F0eADMhWRL4KFZv6hMm1iDWIo+EiMowbJjoKBZwu3CNTsa/ALULBVUGez",
            "1hlBCACDAQXF2MJul/uO6GtRRCqLAaC1FrD9HhT4zrad0EwPtAeFZ2z2F+XzzCf0KZ/QMLvZ5wVG",
            "Nbs2WGwuDHyknRZhj7AP1myvRBm6hD8bZeqidWjPRCbcgukotZFk3qth3SVKFUHxoX+jBst7DA1U",
            "/1sBZpJlSBETYbyQqJwD0YC88L4Wu+RyLxyiwZoo/56+LLd/zTwwoo3cqXMB3upauAIiUjCib9hw",
            "wzu/QQixUNZCe/ipZjJgRESLxy1CYBQ1aoG0C6UiBDAfVZL4p73vSC37xaCcfhWYAlYFDGYBEJPh",
            "Bj78ykhhBljsLX/PC21lCvJFS0Q89Pztd2CPDu3QPMLOC54LWps2EVFGTUL+/CaXbybE8Kck6MAw",
            "IKxjT1+x5eDe/n0YbW23R8nN/KKa2Du/MDLqwe7ZaI8YGBEWGhXR/OlQan7Sbu1iRrmVqY9qZKHW",
            "9tESMM0S5efuWVMGDJDVsP4oZ8OLbfobI3pIURFaLsyFVxWUsTWoA5VICDF08jdGWwtR6a41mwAS",
            "9lI0ETtKudgMzH0Ga1G3pJEptqFb5S32W4/mMrs2UIuI0gxS4HYhFwb2exJDbkXcUioeYRKuwqZM",
            "Nab4D9W07A72kXPh+Ue54TITSA8LshTCBCodwsBAuxuUVWrLJCyESNm8jbd1CbVXCBJDLQ96Ps7m",
            "ib3pwI57gQUjgoGByPQv2d3f7PItl8QYGPypcJBV+KfIt/ZgblgJpHQsHHRLK2ytBAbq6zy0hX5J",
            "jXyVyvTTWyS+g5JgIbQibYNouAJvEP2XR01fIuFA/PlyL8DQRGjXnW9hFE0Cf1FfZQIaBSLwiF42",
            "0RuNo1weKERn4SigIhIBqX4CikZiktCm6RsmTuWowhlAARn5ihkVq+DTRCaiEgGiAoQ1IbpPFEp8",
            "pRYs3CBQLs1ElFZ8k7QbKVegLQ3TA7Un7eerPS98wyyBjxt8rD4m7KqrqbzEmpFHQtuw9oEGWzdF",
            "IZ0kpWmPFkpnORypACQXpqLQStAXtaHdRIIiFUwogmAw8dzOTTo1UEYe7O3ftJRPKIQX3IPYRLcj",
            "KDP2PP4HDX+F2jVFUhU1t2vyCuiYjMGdQgfKb0Vx7TWkNqHrAwrfOLSyhXQysIC2KCk2vgnQmwn5",
            "lCAIohhufl/5+EVb5/P4J5FX2KS3yp/PYVR3I4sH3lcvcS40BlpBNX/YoSeEdA5q0bRV0xYSmw1K",
            "ixZtuhpUEfRnLfpLQjtZIO2B2EJbyVYIC+zh24liiBxql4JZd/+gQPGxLl3aKaHtoI0/9Qm2dWsK",
            "pEOA0kIhpDmJoAbi6xMAepsqnRR3FxLWjSoYAUTpRCOIEk6UIKPYfpDEu5hvuRRJ3/+1IaQjeUxu",
            "SUKaityAFAHsRLESUzOF+M2QHDvgtWxZyGPrWajytNI0giqin/WFx4kJyPcRhxQ+pUKG/ncodDx9",
            "1yQrvr4BvxvALYYaiRhNJTGY94J4AAMCQt0gPRAq9OkgKqRpeyWYT6Wg7gS5P1F6Ie2g0iC+c1Hc",
            "W0OsPmmmIuUmakFmMSkle3BDWDGM6riy12yW37ok7LnOo0BcZEyBQlhIR3rcn0YOnIsDjwpVcsQa",
            "TIRs4JPD4BTQ5srUWCL5+r5uUKqYokz9EbKFiEKwD55L5y6CFONcY4WQjRepbyI8MgPmYgmOvIVD",
            "h2bTobf4PD0wm6ZM0+X8eBQuWrPpLVoiZ2sV/tzalduczB+DCyWCIssy39ZxvzqdKl6RGveA4sz3",
            "fwA=",
        );
        static TABLES: OnceLock<Tables> = OnceLock::new();
        const HANGUL: u32 = 0xac00;
        const L_BASE: u32 = 0x1100;
        const V_BASE: u32 = 0x1161;
        const T_BASE: u32 = 0x11a7;
        const T_COUNT: u32 = 28;
        const SYLLABLE_BLOCK: u32 = 21 * T_COUNT;

        struct Tables {
            decompose: Vec<(u32, String)>,
            fold: Vec<(u32, String)>,
            combining: Vec<(u32, u32)>,
            compose: Vec<((u32, u32), u32)>,
            alnum: Vec<(u32, u32)>,
            digit: Vec<(u32, u32)>,
        }

        struct Reader(std::vec::IntoIter<u8>);

        impl Reader {
            fn int(&mut self) -> u32 {
                let mut n = 0;
                for shift in (0..).step_by(7) {
                    let b = self.0.next().unwrap();
                    n |= u32::from(b & 0x7f) << shift;
                    if b < 0x80 {
                        break;
                    }
                }
                n
            }

            fn ints(&mut self, n: usize) -> Vec<u32> {
                (0..n).map(|_| self.int()).collect()
            }

            fn signed(&mut self) -> i64 {
                let v = self.int();
                i64::from(v >> 1) ^ -i64::from(v & 1)
            }

            fn keys(&mut self) -> Vec<u32> {
                let mut key = u32::MAX;
                (0..self.int())
                    .map(|_| {
                        key = key.wrapping_add(self.int() + 1);
                        key
                    })
                    .collect()
            }

            fn ranges(&mut self) -> Vec<(u32, u32)> {
                let starts = self.keys();
                starts.into_iter().map(|s| (s, s + self.int())).collect()
            }
        }

        fn expand(c: u32, single: &[(u32, Vec<u32>)], out: &mut String) {
            match single.binary_search_by_key(&c, |e| e.0) {
                Ok(i) => single[i].1.iter().for_each(|&x| expand(x, single, out)),
                Err(_) => out.push(char_from(c)),
            }
        }

        fn load() -> Tables {
            const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let (mut packed, mut acc, mut bits) = (Vec::new(), 0u32, 0);
            for v in DATA
                .bytes()
                .filter_map(|b| B64.iter().position(|&x| x == b))
            {
                acc = acc << 6 | v as u32;
                bits += 6;
                if bits >= 8 {
                    bits -= 8;
                    packed.push((acc >> bits) as u8);
                }
            }
            let mut data = Vec::new();
            flate2::read::DeflateDecoder::new(&packed[..])
                .read_to_end(&mut data)
                .unwrap();
            let r = &mut Reader(data.into_iter());

            let keys = r.keys();
            let tags = r.ints(keys.len());
            let mut first = 0;
            let firsts: Vec<i64> = keys
                .iter()
                .map(|_| {
                    first += r.signed();
                    first
                })
                .collect();
            let single: Vec<_> = keys
                .iter()
                .zip(&tags)
                .zip(firsts)
                .map(|((&c, &tag), first)| {
                    let mut v = vec![first as u32];
                    v.extend((tag > 0).then(|| r.int()));
                    (c, v)
                })
                .collect();
            let decompose = keys
                .iter()
                .map(|&c| {
                    let mut out = String::new();
                    expand(c, &single, &mut out);
                    (c, out)
                })
                .collect();
            let mut compose: Vec<_> = single
                .iter()
                .zip(&tags)
                .filter(|(_, tag)| **tag == 1)
                .map(|((c, v), _)| ((v[0], v[1]), *c))
                .collect();
            compose.sort_unstable();

            let keys = r.keys();
            let lens = r.ints(keys.len());
            let mut offset = 0;
            let firsts: Vec<i64> = keys
                .iter()
                .map(|&c| {
                    offset += r.signed();
                    i64::from(c) + offset
                })
                .collect();
            let fold = keys
                .into_iter()
                .zip(lens)
                .zip(firsts)
                .map(|((c, len), first)| {
                    let rest = (1..len).map(|_| first + r.signed());
                    (
                        c,
                        std::iter::once(first)
                            .chain(rest)
                            .map(|x| char_from(x as u32))
                            .collect(),
                    )
                })
                .collect();

            let keys = r.keys();
            let classes = r.ints(keys.len());
            Tables {
                decompose,
                fold,
                combining: keys.into_iter().zip(classes).collect(),
                compose,
                alnum: r.ranges(),
                digit: r.ranges(),
            }
        }

        fn tables() -> &'static Tables {
            TABLES.get_or_init(load)
        }

        fn mapped(c: char, rows: &'static [(u32, String)]) -> Option<&'static str> {
            let i = rows.binary_search_by_key(&(c as u32), |r| r.0).ok()?;
            Some(&rows[i].1)
        }

        fn char_from(c: u32) -> char {
            char::from_u32(c).unwrap()
        }

        fn class(c: char) -> u32 {
            let rows = &tables().combining;
            rows.binary_search_by_key(&(c as u32), |r| r.0)
                .map_or(0, |i| rows[i].1)
        }

        fn compose(a: char, b: char) -> Option<char> {
            let (a, b) = (a as u32, b as u32);
            if (L_BASE..L_BASE + 19).contains(&a) && (V_BASE..V_BASE + 21).contains(&b) {
                return Some(char_from(
                    HANGUL + (a - L_BASE) * SYLLABLE_BLOCK + (b - V_BASE) * T_COUNT,
                ));
            }
            if (HANGUL..=0xd7a3).contains(&a)
                && (a - HANGUL).is_multiple_of(T_COUNT)
                && (T_BASE + 1..T_BASE + T_COUNT).contains(&b)
            {
                return Some(char_from(a + b - T_BASE));
            }
            let rows = &tables().compose;
            let index = rows.binary_search_by_key(&(a, b), |r| r.0).ok()?;
            Some(char_from(rows[index].1))
        }

        pub fn nfc(text: &str) -> String {
            if text.is_ascii() {
                return text.into();
            }
            let mut decomposed = Vec::new();
            for c in text.chars() {
                if (HANGUL..=0xd7a3).contains(&(c as u32)) {
                    let syllable = c as u32 - HANGUL;
                    for x in [
                        L_BASE + syllable / SYLLABLE_BLOCK,
                        V_BASE + (syllable % SYLLABLE_BLOCK) / T_COUNT,
                    ] {
                        decomposed.push((char_from(x), 0));
                    }
                    if !syllable.is_multiple_of(T_COUNT) {
                        decomposed.push((char_from(T_BASE + syllable % T_COUNT), 0));
                    }
                } else if let Some(decomposition) = mapped(c, &tables().decompose) {
                    decomposed.extend(decomposition.chars().map(|x| (x, class(x))));
                } else {
                    decomposed.push((c, class(c)));
                }
            }
            for run in decomposed.chunk_by_mut(|_, next| next.1 != 0) {
                run.sort_by_key(|(_, class)| *class);
            }
            let mut out = Vec::with_capacity(decomposed.len());
            let mut starter = None;
            let mut previous_class = 0;
            for (c, class) in decomposed {
                if (previous_class == 0 || previous_class < class)
                    && let Some(i) = starter
                    && let Some(composed) = compose(out[i], c)
                {
                    out[i] = composed;
                    continue;
                }
                if class == 0 {
                    starter = Some(out.len());
                }
                out.push(c);
                previous_class = class;
            }
            out.into_iter().collect()
        }

        pub fn fold(text: &str) -> String {
            if text.is_ascii() {
                return text.to_ascii_lowercase();
            }
            let mut out = String::new();
            for c in text.chars() {
                if let Some(expansion) = mapped(c, &tables().fold) {
                    out.push_str(expansion);
                } else {
                    out.push(c);
                }
            }
            out
        }

        fn in_ranges(c: char, rows: &[(u32, u32)]) -> bool {
            let c = c as u32;
            let index = rows.partition_point(|r| r.0 <= c);
            index > 0 && c <= rows[index - 1].1
        }

        pub fn word(c: char) -> bool {
            c == '_' || in_ranges(c, &tables().alnum)
        }

        pub fn digit(c: char) -> bool {
            in_ranges(c, &tables().digit)
        }

        pub fn space(c: char) -> bool {
            c.is_whitespace() || ('\x1c'..='\x1f').contains(&c)
        }

        pub fn words(text: &str) -> impl Iterator<Item = &str> {
            text.split(|c| !word(c)).filter(|word| !word.is_empty())
        }

        pub fn whole_word(text: &str, phrase: &str) -> bool {
            !phrase.is_empty()
                && text.match_indices(phrase).any(|(i, part)| {
                    !text[..i].chars().next_back().is_some_and(word)
                        && !text[i + part.len()..].chars().next().is_some_and(word)
                })
        }
    }
}
