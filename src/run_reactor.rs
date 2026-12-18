//! One owner per binding incarnation. Clone the owner for the control reader,
//! never the writer or a transport consumer. Only handoff and wake state live
//! under the mutex. Probes, transport setup, reply waits and cleanup run outside it.
use crate::{
    Fault, Result,
    authority::timed,
    budget::RequestBudget,
    require,
    run_protocol::{Action, Expect, Plan, Receipt, Step, Timing},
};
use serde::Serialize;
use std::{
    cell::RefCell,
    collections::{BTreeMap, VecDeque},
    sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock},
    thread::{self, ThreadId},
    time::{Duration, Instant},
};

/// Absolute cuts, from the request's original monotonic origin. The caller
/// reserves time for cleanup and the reply once, before joining the FIFO.
#[derive(Debug)]
pub struct RunClock {
    ingress: Instant,
    work: Instant,
    cleanup: Instant,
    response: Instant,
}

impl RunClock {
    pub fn new(
        parent: RequestBudget,
        timeout_ms: u32,
        lease: Instant,
        cleanup_reserve: Duration,
        response_reserve: Duration,
    ) -> Result<Self> {
        let response = parent
            .response_deadline(Some(timeout_ms))?
            .min(parent.response_deadline(None)?);
        let cleanup = response
            .min(parent.ipc_deadline())
            .checked_sub(response_reserve)
            .ok_or_else(|| Fault::refuse("deadline"))?
            .min(parent.operation_deadline());
        let work = cleanup
            .checked_sub(cleanup_reserve)
            .ok_or_else(|| Fault::refuse("deadline"))?
            .min(lease);
        require(Instant::now() < work, "deadline")?;
        Ok(Self {
            ingress: parent.ingress(),
            work,
            cleanup,
            response,
        })
    }

    pub fn work_end(&self) -> Instant {
        self.work
    }
    pub fn cleanup_end(&self) -> Instant {
        self.cleanup
    }
    pub fn response_end(&self) -> Instant {
        self.response
    }
}

/// Selected by the native receiver after resolving the target. Browser room
/// includes successor proof, matching authority::browser_input_cap.
#[derive(Clone, Copy, Debug)]
pub enum Input {
    Direct,
    Browser,
    Tab,
    Navigation,
}

impl Input {
    pub fn room(self) -> Duration {
        Duration::from_secs(match self {
            Self::Direct => 0,
            Self::Browser => 4,
            Self::Tab => 6,
            Self::Navigation => 9,
        })
    }
}

#[derive(Serialize)]
pub(crate) struct InputCheck {
    handoff: bool,
    remaining_room_ns: u64,
    route_room_ns: u64,
    reason: Option<String>,
}

thread_local! {
    static INPUT_CHECKS: RefCell<Option<Vec<InputCheck>>> = const { RefCell::new(None) };
}

pub(crate) fn record_input_checks<T>(work: impl FnOnce() -> T) -> (T, Vec<InputCheck>) {
    struct Restore(Option<Vec<InputCheck>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            INPUT_CHECKS.replace(self.0.take());
        }
    }

    let _scope = Restore(INPUT_CHECKS.replace(Some(Vec::new())));
    let result = work();
    (result, INPUT_CHECKS.take().unwrap_or_default())
}

/// Includes the active writer. No unbounded queue of events or control work.
const MAX_PENDING: usize = 16;
type Stop = Arc<OnceLock<&'static str>>;

struct Entry {
    stop: Stop,
    end: Instant,
    held: bool,
}

// Only the writer can enter a callback. Control and transport readers must
// remain able to publish changes while the callback runs outside the lock.
#[derive(Default)]
enum Phase {
    #[default]
    Idle,
    Arming {
        thread: ThreadId,
        expected: u64,
    },
    Sending,
}

#[derive(Default)]
struct State {
    queue: VecDeque<Entry>,
    stopped: Option<&'static str>,
    sources: BTreeMap<Transport, Stamp>,
    revision: u64,
    topology: u64,
    phase: Phase,
}

impl State {
    fn live(&self) -> Result<()> {
        self.stopped.map_or(Ok(()), |code| Err(Fault::refuse(code)))
    }

    // A ticket might still be held by the ingress reader. Only the writer
    // retains custody through expiry or cancellation, until its cleanup ends.
    fn prune(&mut self, now: Instant) {
        self.queue
            .retain(|entry| entry.held || (entry.stop.get().is_none() && now < entry.end));
    }
}

#[derive(Default)]
struct Shared {
    state: Mutex<State>,
    changed: Condvar,
}

/// Store one of these on the owned binding. All runs, control callbacks and
/// transport readers for that incarnation share it. A fence is irreversible.
#[derive(Clone, Default)]
pub struct Owner(Arc<Shared>);

// An executor can catch a callback panic without dropping the writer.
struct OnUnwind<'a>(&'a Owner);

impl Drop for OnUnwind<'_> {
    fn drop(&mut self) {
        if thread::panicking() {
            let mut state = self.0.lock();
            self.0.stop(&mut state, "event_order");
            state.phase = Phase::Idle;
        }
    }
}

impl Owner {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.0.state.lock().unwrap_or_else(|poisoned| {
            let mut state = poisoned.into_inner();
            self.stop(&mut state, "event_order");
            state
        })
    }

    fn stop(&self, state: &mut State, code: &'static str) -> Fault {
        let code = if matches!(state.phase, Phase::Sending) {
            "input_uncertain"
        } else {
            code
        };
        let reason = *state.stopped.get_or_insert(code);
        self.0.changed.notify_all();
        Fault::refuse(reason)
    }

    pub fn takeover(&self) {
        self.stop(&mut self.lock(), "takeover");
    }

    pub fn close(&self) {
        self.stop(&mut self.lock(), "closed");
    }

    pub fn input_uncertain(&self) {
        self.stop(&mut self.lock(), "input_uncertain");
    }

    pub fn queue(&self, clock: RunClock) -> Result<Ticket> {
        let queued = Instant::now();
        let mut state = self.lock();
        state.live()?;
        state.prune(Instant::now());
        require(Instant::now() < clock.work, "deadline")?;
        // Capacity rejects only this request, even while a write awaits its reply.
        require(state.queue.len() < MAX_PENDING, "queue_overflow")?;
        let stop = Stop::default();
        state.queue.push_back(Entry {
            stop: stop.clone(),
            end: clock.work,
            held: false,
        });
        Ok(Ticket {
            control: Control {
                owner: self.clone(),
                stop,
            },
            clock,
            queued,
        })
    }
}

/// Request-scoped. A delayed cancellation cannot revoke a successor.
#[derive(Clone)]
pub struct Control {
    owner: Owner,
    stop: Stop,
}

impl Control {
    fn interrupt(&self, reason: &'static str) {
        let _guard = self.owner.lock();
        let _ = self.stop.set(reason);
        self.owner.0.changed.notify_all();
    }

    pub fn cancel(&self) {
        self.interrupt("cancelled");
    }
    pub fn disconnect(&self) {
        self.interrupt("disconnected");
    }

    fn check(&self, state: &State, end: Instant) -> Result<()> {
        state.live()?;
        if let Some(reason) = self.stop.get() {
            return Err(Fault::refuse(reason));
        }
        require(Instant::now() < end, "deadline")
    }

    // Test the predicate and park under the same lock as release, revoke and
    // notification. Spurious wakeups never reset either absolute deadline.
    fn wait(
        &self,
        end: Instant,
        sleep_until: impl Fn(&mut State, Instant) -> Option<Instant>,
    ) -> Result<MutexGuard<'_, State>> {
        let mut state = self.owner.lock();
        loop {
            self.check(&state, end)?;
            let Some(timer) = sleep_until(&mut state, Instant::now()) else {
                self.check(&state, end)?;
                return Ok(state);
            };
            let left = timer.min(end).saturating_duration_since(Instant::now());
            (state, _) = self
                .owner
                .0
                .changed
                .wait_timeout(state, left)
                .map_err(|error| self.owner.stop(&mut error.into_inner().0, "event_order"))?;
        }
    }
}

/// The ticket stays at the head until its writer drops, including cleanup.
pub struct Ticket {
    control: Control,
    clock: RunClock,
    queued: Instant,
}

impl Ticket {
    pub fn control(&self) -> Control {
        self.control.clone()
    }

    pub fn acquire(self) -> Result<Writer> {
        let end = self.clock.work;
        let mut guard = timed("queue_wait", || {
            self.control.wait(end, |state, now| {
                state.prune(now);
                let head = state.queue.front()?;
                (!Arc::ptr_eq(&head.stop, &self.control.stop)).then_some(if head.held {
                    end
                } else {
                    head.end
                })
            })
        })?;
        let acquired = Instant::now();
        require(acquired < end, "deadline")?;
        let Some(head) = guard
            .queue
            .front_mut()
            .filter(|head| Arc::ptr_eq(&head.stop, &self.control.stop))
        else {
            return Err(self.control.owner.stop(&mut guard, "event_order"));
        };
        head.held = true;
        drop(guard);
        Ok(Writer {
            ticket: self,
            acquired,
        })
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        let owner = &self.control.owner;
        let mut state = owner.lock();
        if std::thread::panicking() {
            owner.stop(&mut state, "event_order");
        }
        state
            .queue
            .retain(|entry| !Arc::ptr_eq(&entry.stop, &self.control.stop));
        owner.0.changed.notify_all();
    }
}

pub struct Writer {
    ticket: Ticket,
    acquired: Instant,
}

impl Writer {
    pub fn clock(&self) -> &RunClock {
        &self.ticket.clock
    }
    pub fn queue_wait(&self) -> Duration {
        self.acquired - self.ticket.queued
    }

    pub fn timing(&self) -> Timing {
        let ms = |d: Duration| u32::try_from(d.as_millis()).unwrap_or(u32::MAX);
        Timing {
            elapsed_ms: ms(self.clock().ingress.elapsed()),
            queue_ms: ms(self.queue_wait()),
        }
    }

    /// The local clock starts once, before resolving the step. All subcalls,
    /// retries and proof probes receive this same or an earlier cutoff.
    pub fn step(
        &mut self,
        step: &Step,
        observation: Instant,
        provider: Instant,
    ) -> Result<StepWindow<'_>> {
        require((1..=15_000).contains(&step.timeout_ms), "invalid_timeout")?;
        let local = Instant::now() + Duration::from_millis(u64::from(step.timeout_ms));
        let end = local.min(self.clock().work).min(observation).min(provider);
        let control = &self.ticket.control;
        control.check(&control.owner.lock(), end)?;
        Ok(StepWindow {
            control,
            end,
            read: step.is_read(),
            browser_click: matches!(step.action, Action::Click {})
                && matches!(step.expect, Some(Expect::State {}))
                && step.wait_until.is_none(),
            browser_checked: false,
            ready: None,
            dispatched: false,
        })
    }
}

/// A reader owns the transport for its lifetime, across individual probes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Transport {
    X11,
    Cdp,
    Atspi,
    Serial,
    Process,
}

/// Contiguous *local* delivery order, not a wrapping wire sequence number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stamp {
    pub generation: u64,
    pub sequence: u64,
}

pub struct Consumer {
    owner: Owner,
    transport: Transport,
}

impl Owner {
    fn topology_changed(&self, state: &mut State) -> Result<()> {
        state.topology = state
            .topology
            .checked_add(1)
            .ok_or_else(|| self.stop(state, "event_overflow"))?;
        self.0.changed.notify_all();
        Ok(())
    }

    pub fn consumer(&self, transport: Transport, initial: Stamp) -> Result<Consumer> {
        let mut state = self.lock();
        state.live()?;
        require(!state.sources.contains_key(&transport), "consumer_busy")?;
        self.topology_changed(&mut state)?;
        // Credit only synchronous registrations made by this arm callback.
        // A drop or a registration on another thread advances topology alone.
        if let Phase::Arming { thread, expected } = &mut state.phase
            && *thread == thread::current().id()
        {
            // Bounded by the just-checked topology increment.
            *expected += 1;
        }
        state.sources.insert(transport, initial);
        Ok(Consumer {
            owner: self.clone(),
            transport,
        })
    }
}

impl Consumer {
    /// Coalesce only wake hints. The reader retains the authoritative events
    /// and must report lost scope, gaps or overflow before allowing more input.
    pub fn event(&mut self, stamp: Stamp) -> Result<()> {
        let mut state = self.owner.lock();
        state.live()?;
        if !state.sources.get(&self.transport).is_some_and(|last| {
            stamp.generation == last.generation
                && last.sequence.checked_add(1) == Some(stamp.sequence)
        }) {
            return Err(self.owner.stop(&mut state, "event_order"));
        }
        state.revision = state
            .revision
            .checked_add(1)
            .ok_or_else(|| self.owner.stop(&mut state, "event_overflow"))?;
        state.sources.insert(self.transport, stamp);
        self.owner.0.changed.notify_all();
        Ok(())
    }

    pub fn overflow(&mut self) {
        self.owner.stop(&mut self.owner.lock(), "event_overflow");
    }
}

impl Drop for Consumer {
    fn drop(&mut self) {
        let mut state = self.owner.lock();
        state.sources.remove(&self.transport);
        let _ = self.owner.topology_changed(&mut state);
    }
}

pub struct Watermark(BTreeMap<Transport, Stamp>);

impl Watermark {
    pub fn stamp(&self, transport: Transport) -> Option<Stamp> {
        self.0.get(&transport).copied()
    }
}

pub enum Probe<T> {
    Ready(T),
    At(Instant),
    Silent,
}

/// The source may group several transports. Register readers before observe
/// or synchronously in arm, which verifies subscriptions. Fence must order
/// every source. Only a fresh probe can establish a result.
/// Keep callbacks nonblocking or check the window between bounded operations.
/// Report ambiguous or lost delivery as event_order or event_overflow.
pub trait Source {
    type Output;
    fn arm(&mut self, window: &StepWindow<'_>) -> Result<()>;
    fn drain(&mut self, window: &StepWindow<'_>) -> Result<()>;
    fn fence(&mut self, window: &StepWindow<'_>) -> Result<()>;
    fn probe(
        &mut self,
        baseline: &Watermark,
        window: &StepWindow<'_>,
    ) -> Result<Probe<Self::Output>>;
}

pub struct StepWindow<'a> {
    control: &'a Control,
    end: Instant,
    read: bool,
    browser_click: bool,
    browser_checked: bool,
    ready: Option<(u64, u64)>,
    dispatched: bool,
}

impl<'writer> StepWindow<'writer> {
    pub fn deadline(&self) -> Instant {
        self.end
    }

    fn live(&self) -> Result<MutexGuard<'_, State>> {
        let state = self.control.owner.lock();
        self.control.check(&state, self.end)?;
        Ok(state)
    }

    pub fn check(&self) -> Result<()> {
        self.live().map(drop)
    }

    fn callback_status<T>(&self, state: &mut State, outcome: &Result<T>) -> Result<()> {
        // A concurrent cancellation wins this request's result, but cannot
        // erase a transport fault that also denies the next writer.
        let owner = &self.control.owner;
        let status = self.control.check(state, self.end);
        if let Err(error) = outcome {
            match error.code.as_str() {
                "event_order" => {
                    owner.stop(state, "event_order");
                }
                "event_overflow" => {
                    owner.stop(state, "event_overflow");
                }
                _ => (),
            }
        }
        status
    }

    fn checked<T>(&self, outcome: Result<T>) -> Result<T> {
        let status = self.callback_status(&mut self.control.owner.lock(), &outcome);
        // Discarding an interrupted result may unregister a reader.
        status.and(outcome)
    }

    fn arm<S: Source + ?Sized>(&self, source: &mut S) -> Result<u64> {
        let owner = &self.control.owner;
        let mut state = self.live()?;
        state.phase = Phase::Arming {
            thread: thread::current().id(),
            expected: state.topology,
        };
        drop(state);

        let guard = OnUnwind(owner);
        let result = source.arm(self);
        drop(guard);
        let mut state = owner.lock();
        let armed = self.callback_status(&mut state, &result).and(result);
        let phase = std::mem::take(&mut state.phase);
        if !matches!(phase, Phase::Arming { expected, .. } if expected == state.topology) {
            return armed.and(Err(owner.stop(&mut state, "event_order")));
        }
        armed.map(|()| state.topology)
    }

    pub fn observe<S: Source + ?Sized>(&mut self, source: &mut S) -> Result<S::Output> {
        self.ready = None;
        self.browser_checked = false;
        let topology = self.arm(source)?;
        self.observe_armed(source, topology).inspect_err(|_| {
            // An interruption can skip the watermark checks. Preserve its
            // reason for this request, but fence successors on reader churn.
            let owner = &self.control.owner;
            let mut state = owner.lock();
            if state.topology != topology {
                owner.stop(&mut state, "event_order");
            }
        })
    }

    fn observe_armed<S: Source + ?Sized>(
        &mut self,
        source: &mut S,
        topology: u64,
    ) -> Result<S::Output> {
        self.checked(source.drain(self))?;
        self.checked(source.fence(self))?;
        // Events already in the watermark must not wake the first probe.
        let (baseline, mut seen) = {
            let mut state = self.live()?;
            if state.topology != topology {
                return Err(self.control.owner.stop(&mut state, "event_order"));
            }
            (Watermark(state.sources.clone()), state.revision)
        };
        let mut retry_ms = 1;
        loop {
            self.check()?;
            let outcome = self.checked(source.probe(&baseline, self))?;
            let timer = match outcome {
                Probe::Ready(_) => Instant::now(),
                Probe::At(at) => at,
                Probe::Silent => {
                    let delay = Duration::from_millis(retry_ms);
                    retry_ms = (2 * retry_ms).min(25);
                    Instant::now() + delay
                }
            };
            // A synchronous probe can itself buffer an invalidation, even
            // when it returns Ready. Publish it before accepting or parking.
            self.checked(source.drain(self))?;
            let mut state = self.control.wait(self.end, |state, now| {
                (state.revision == seen && state.topology == topology && now < timer)
                    .then_some(timer)
            })?;
            if state.topology != topology {
                return Err(self.control.owner.stop(&mut state, "event_order"));
            }
            // Also covers hints received between the snapshot and the first probe.
            if seen != state.revision {
                seen = state.revision;
                continue;
            }
            if let Probe::Ready(value) = outcome {
                drop(state);
                self.ready = Some((topology, seen));
                return Ok(value);
            }
        }
    }

    fn check_input(&self, state: &mut State, room: Duration, handoff: bool) -> Result<()> {
        let mut remaining = None;
        let result = self.input_ready(state).and_then(|()| {
            let now = Instant::now();
            let available = self.end.saturating_duration_since(now);
            remaining = Some(available);
            require(now < self.end && available >= room, "deadline")
        });
        INPUT_CHECKS.with_borrow_mut(|checks| {
            if let Some(checks) = checks {
                let remaining =
                    remaining.unwrap_or_else(|| self.end.saturating_duration_since(Instant::now()));
                checks.push(InputCheck {
                    handoff,
                    remaining_room_ns: remaining.as_nanos() as u64,
                    route_room_ns: room.as_nanos() as u64,
                    reason: result.as_ref().err().map(|error| error.code.clone()),
                });
            }
        });
        result
    }

    fn input_ready(&self, state: &mut State) -> Result<()> {
        let status = self.control.check(state, self.end);
        if let Some((topology, _)) = self.ready
            && state.topology != topology
        {
            // A cancelled writer must still report a gap to its successor.
            return status.and(Err(self.control.owner.stop(state, "event_order")));
        }
        status?;
        require(!self.read, "invalid_read_step")?;
        require(!self.dispatched, "already_dispatched")?;
        require(
            self.ready == Some((state.topology, state.revision)),
            "stale_probe",
        )
    }

    /// Reserve this step for a transport without authorizing a write.
    /// Sending rechecks the observation and time remaining after setup.
    pub fn prepare_input(&mut self, kind: Input) -> Result<PendingInput<'_, 'writer>> {
        // HV042 measured the warm CDP focus click through successor proof.
        // Admit at full room, then allow up to 500 ms of that budget for
        // hover setup on this probe. Each pending write keeps its own floor.
        let click = self.browser_click && matches!(kind, Input::Browser);
        let room = if click && self.browser_checked {
            Duration::from_millis(3500)
        } else {
            kind.room()
        };
        self.check_input(&mut self.control.owner.lock(), room, false)?;
        self.browser_checked = click;
        Ok(PendingInput { window: self, room })
    }

    /// A plain closure is the immediate, nonblocking write. Use
    /// [`InputTransport`] for setup, reply waits or cleanup that needs the owner.
    pub fn dispatch<T>(&mut self, kind: Input, transport: impl InputTransport<T>) -> Result<T> {
        self.prepare_input(kind)?.handoff(transport)
    }
}

/// Only the irreversible handoff is serialized with control and reader
/// publication. The reactor borrows `Prepared` for the write and releases
/// its resources outside the owner lock.
pub trait InputTransport<T> {
    type Prepared;
    type Sent;

    /// May wait for readiness up to the deadline. Must not deliver input.
    fn prepare(self, deadline: Instant) -> Result<Self::Prepared>;

    /// One immediate, nonblocking write or enqueue. No waits or owner re-entry,
    /// including from destructors. A plain closure implements this step alone.
    fn write(ready: &mut Self::Prepared, deadline: Instant) -> Result<Self::Sent>;

    /// Resolve the reply unlocked, within the original deadline. Return known
    /// outcomes (including proved non-delivery) as values. Errors fence input.
    fn finish(ready: Self::Prepared, sent: Self::Sent) -> Result<T>;
}

impl<T, F: FnOnce(Instant) -> Result<T>> InputTransport<T> for F {
    type Prepared = Option<F>;
    type Sent = T;

    fn prepare(self, _: Instant) -> Result<Option<F>> {
        Ok(Some(self))
    }

    fn write(ready: &mut Option<F>, deadline: Instant) -> Result<T> {
        let write = ready
            .take()
            .ok_or_else(|| Fault::refuse("already_dispatched"))?;
        write(deadline)
    }

    fn finish(_: Option<F>, sent: T) -> Result<T> {
        Ok(sent)
    }
}

/// Exclusive borrow of the original observation and absolute step deadline.
pub struct PendingInput<'step, 'writer> {
    window: &'step mut StepWindow<'writer>,
    room: Duration,
}

impl PendingInput<'_, '_> {
    /// Preparation reserves neither freshness nor time. Only an attempted
    /// write makes later interruptions uncertain for the binding.
    pub fn send<T>(self, transport: impl InputTransport<T>) -> Result<T> {
        // Unlike dispatch, the caller may have held this step since preparation.
        self.window
            .check_input(&mut self.window.control.owner.lock(), self.room, false)?;
        self.handoff(transport)
    }

    fn handoff<T, S: InputTransport<T>>(self, transport: S) -> Result<T> {
        use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};

        let window = self.window;
        let owner = &window.control.owner;
        let guard = OnUnwind(owner);
        let prepared = transport.prepare(window.end);
        // Lock after setup so refused transport resources drop unlocked.
        let mut state = owner.lock();
        let status = window.callback_status(&mut state, &prepared);
        // Check reader continuity even if cancellation won during setup.
        status.and(window.check_input(&mut state, self.room, true))?;
        let mut ready = prepared?;
        window.dispatched = true;
        state.phase = Phase::Sending;
        // Keep the lock through the write. Resume a panic outside it so
        // OnUnwind fences the binding without poisoning cleanup or readers.
        let sent = catch_unwind(AssertUnwindSafe(|| S::write(&mut ready, window.end)));
        drop(state);
        let result = match sent {
            Ok(sent) => sent.and_then(|outcome| S::finish(ready, outcome)),
            Err(payload) => resume_unwind(payload),
        };
        drop(guard);

        let mut state = owner.lock();
        let interrupted = window.control.check(&state, window.end).is_err()
            || window.ready != Some((state.topology, state.revision));
        if interrupted || result.is_err() {
            owner.stop(&mut state, "input_uncertain");
        }
        state.phase = Phase::Idle;
        // A discarded reply can itself own a transport reader.
        drop(state);
        if interrupted {
            return Err(Fault::refuse("input_uncertain"));
        }
        result
    }
}

/// The serial executor returns a committed receipt. A scheduler with an
/// outstanding proof can select its own pending result type instead.
pub trait StepExecutor<Output = Receipt> {
    fn execute(&mut self, index: u8, step: &Step, window: &mut StepWindow<'_>) -> Result<Output>;
}

pub trait HoverQualifier {
    type Target: ?Sized;
    /// False retains the full hover wait. An error refuses the press.
    fn qualify_hover(
        &mut self,
        target: &Self::Target,
        motion: Stamp,
        window: &StepWindow<'_>,
    ) -> Result<bool>;
}

pub trait AppLiveness {
    /// Require an application round trip ordered after the last press.
    fn round_trip(&mut self, last_press: Instant, window: &StepWindow<'_>) -> Result<()>;
}

pub trait SettlementScheduler<Output = Receipt> {
    fn run(
        &mut self,
        writer: &mut Writer,
        plan: &Plan,
        executor: &mut dyn StepExecutor<Output>,
    ) -> Result<Vec<Receipt>>;
}
