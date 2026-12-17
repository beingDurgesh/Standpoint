//! Resident GUI runs. A job snapshots the authenticated binding, then waits
//! and executes without holding the service lock. Only the journal can turn
//! a step into a returned success or a successor into input authority.
use super::*;
use crate::{
    action::{
        mono_ns,
        run_journal::{JournalTiming, Run, RunAdmission, RunScope},
    },
    atspi::run_ax as ax,
    cdp::RunField,
    run_protocol::{
        self, Action as Command, Admission, Custody, Expect, Locator, Observation, Plan, Predicate,
        PropertyValue, Receipt, Rect, Reply, Request, Route, Step, StepStatus,
    },
    run_reactor::{
        AppLiveness, Control, Input, Owner, Probe, RunClock, SettlementScheduler, Source,
        StepExecutor, Transport, Watermark, Writer,
    },
};
use StepStatus::{
    CancelledBeforeInput, Deviated, InputUncertain, Passed, Refused, Settled, Unproved,
};
use run_grounding::{Grounding, SemanticGuard, VisualGuard};

/// All fields come from the resident's retained observation and lease, never
/// from the request. The context names this exact frame on this binding.
pub struct Published<'a> {
    pub frame_id: &'a str,
    pub observed: Observation<'a>,
    pub observation_end: Instant,
    pub provider_end: Instant,
    pub lease_end: Instant,
}

/// Measurement at the executor boundary, on CLOCK_MONOTONIC. In particular
/// CDP acknowledges an edit to this caller *after* its field readback. The
/// later effect mark includes independent recapture. These are milestones,
/// not additive spans in the transport's timing vocabulary.
#[derive(Debug, Serialize)]
pub struct StepTrace {
    pub index: u8,
    pub route: Route,
    pub input_ns: Option<u64>,
    pub ack_ns: Option<u64>,
    pub effect_ns: Option<u64>,
    pub commit_ns: Option<u64>,
    pub visible_sha256: Option<String>,
    pub frame_id: Option<String>,
    pub successor_id: Option<String>,
}

#[cfg(test)]
#[derive(Debug)]
pub(super) struct Evidence {
    pub frame_sha256: String,
    pub proof: Value,
    pub wait: Option<Value>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Profile {
    H1,
    C1,
    V1,
    G1,
}

#[derive(Debug, Serialize)]
pub struct Shadow {
    pub index: u8,
    pub profile: Profile,
    pub would_settle: bool,
}

#[derive(Debug)]
pub struct Report {
    pub reply: Reply,
    pub trace: Vec<StepTrace>,
    pub journal: Vec<JournalTiming>,
    pub shadow: Vec<Shadow>,
}

impl RasterObservation {
    pub(super) fn evaluate(&self, step: &StepTrace) -> Option<bool> {
        let (ack, commit) = (step.ack_ns?, step.commit_ns?);
        if step.route != Route::Visual
            || step.input_ns? > ack
            || ack >= commit
            || step.frame_id.as_ref() != Some(&self.input)
            || step.successor_id != self.successor
        {
            return None;
        }
        match (&self.successor, step.effect_ns) {
            (Some(_), Some(effect))
                if ack <= effect
                    && effect < commit
                    && step.visible_sha256.as_ref() == Some(&self.digest) => {}
            // An independent Lab J never becomes a native successor.
            #[cfg(test)]
            (None, None) if step.visible_sha256.is_none() => {}
            _ => return None,
        }
        Some(self.changed && self.stable)
    }
}

impl Report {
    fn replay(reply: Reply) -> Self {
        Self {
            reply,
            trace: Vec::new(),
            journal: Vec::new(),
            shadow: Vec::new(),
        }
    }

    /// Passive profiles see only immutable observations after the terminal
    /// barriers. None means no verdict. In particular there is no comparison
    /// against the default verdict and no path back to a writer or receipt.
    pub fn record_shadow(
        &mut self,
        profile: Profile,
        evaluate: impl Fn(&StepTrace) -> Option<bool>,
    ) {
        for step in &self.trace {
            if let Some(would_settle) = evaluate(step)
                && !self
                    .shadow
                    .iter()
                    .any(|v| v.index == step.index && v.profile == profile)
            {
                self.shadow.push(Shadow {
                    index: step.index,
                    profile,
                    would_settle,
                });
            }
        }
    }
}

/// One FIFO and one irreversible uncertainty fence per live incarnation.
/// A retired binding still has a read path to its original scoped records.
pub struct RunJob {
    ledger: Arc<Ledger>,
    live: Option<(Owner, Arc<AuthorityLock<Binding>>)>,
    principal: String,
    incarnation: String,
    session: String,
    budget: RequestBudget,
}

impl Service {
    pub fn run_job(&self, principal: &str, session: &str, budget: RequestBudget) -> RunJob {
        RunJob {
            ledger: self.ledger.clone(),
            live: self
                .live
                .get(session)
                .map(|l| (l.run_owner.clone(), l.binding.clone())),
            principal: principal.to_owned(),
            incarnation: self.incarnation.clone(),
            session: session.to_owned(),
            budget,
        }
    }
}

impl RunJob {
    fn scope(&self) -> RunScope<'_> {
        RunScope {
            principal: &self.principal,
            incarnation: &self.incarnation,
            session: &self.session,
        }
    }

    fn lookup(&self, bytes: &[u8]) -> Result<Reply> {
        match self.ledger.admit_run(self.scope(), bytes, None)? {
            RunAdmission::Rejoin(reply) => Ok(reply),
            RunAdmission::Execute(_) => Err(Fault::refuse("invalid_context")),
        }
    }

    /// The control reader retains this handle independently of the writer.
    pub fn owner(&self) -> Result<Owner> {
        self.live
            .as_ref()
            .map(|(owner, _)| owner.clone())
            .ok_or_else(|| Fault::refuse("retired_session"))
    }

    pub fn execute(
        &self,
        bytes: &[u8],
        published: Option<Published<'_>>,
        queued: impl FnOnce(Control),
    ) -> Result<Report> {
        // A retry never needs an unspent frame, queue slot, or a live writer.
        match self.lookup(bytes) {
            Ok(reply) => return Ok(Report::replay(reply)),
            Err(e) if e.code == "invalid_context" && published.is_some() => (),
            Err(e) => return Err(e),
        }
        let live = published.ok_or_else(|| Fault::refuse("invalid_context"))?;
        let key = frame::digest(&serde_json::to_vec(&[
            &self.principal,
            &self.incarnation,
            &self.session,
        ])?);
        let Admission::Execute {
            request: Request::Execute(plan),
            claim,
        } = run_protocol::admit(bytes, &key, None, Some(&live.observed))?
        else {
            return Err(Fault::refuse("unknown_run"));
        };
        let (owner, binding) = self
            .live
            .as_ref()
            .ok_or_else(|| Fault::refuse("retired_session"))?;
        let clock = RunClock::new(
            self.budget,
            plan.timeout_ms,
            live.lease_end
                .min(live.observation_end)
                .min(live.provider_end),
            self.budget.scaled(COMPLETION_RESERVE_SECONDS),
            self.budget.scaled(0.05),
        )?;
        let ticket = owner.queue(clock)?;
        queued(ticket.control());
        let mut writer = ticket.acquire()?;
        // Never replace an earlier caller deadline with a new per-call budget.
        let _scope = DEADLINE
            .get()
            .unwrap_or_else(|| AuthorityDeadline::new(self.budget, true))
            .limit(writer.clock().work_end())
            .enter();
        let mut b = deadline_lock(binding)?;
        // Another writer may have won while this caller waited.
        match self.lookup(bytes) {
            Ok(reply) => return Ok(Report::replay(reply)),
            Err(e) if e.code == "invalid_context" => (),
            Err(e) => return Err(e),
        }
        let initial = b
            .visual
            .as_ref()
            .and_then(|v| v.publication.as_ref())
            .ok_or_else(|| Fault::refuse("stale_frame"))?;
        let f = &initial.0;
        require(
            f.frame_id == live.frame_id
                && f.session == self.session
                && f.host == self.incarnation
                && u32::from(f.width) == live.observed.width
                && u32::from(f.height) == live.observed.height,
            "stale_frame",
        )?;
        require(
            match live.observed.route {
                Route::Atspi => b.program_edit.is_some(),
                Route::Cdp => b.owned_browser.is_some(),
                Route::Visual => true,
                Route::Serial => false,
            },
            "unsupported_target",
        )?;
        let first = writer.step(&plan.steps[0], live.observation_end, live.provider_end)?;
        let mut scheduler = SerialScheduler {
            claim: &claim,
            observation_end: live.observation_end,
            provider_end: live.provider_end,
            first_end: first.deadline(),
        };
        let subjects = Subject::issued(&b, &plan);
        let grounding = with_child_deadline(first.deadline(), || {
            Grounding::begin(&mut b, live.frame_id, &first)
        })?;
        let journal = match self
            .ledger
            .admit_run(self.scope(), bytes, Some(&live.observed))?
        {
            RunAdmission::Rejoin(reply) => return Ok(Report::replay(reply)),
            RunAdmission::Execute(run) => run,
        };
        #[cfg(test)]
        RUN_EVIDENCE.with_borrow_mut(|evidence| evidence.clear());
        let mut executor = GuiExecutor {
            owner,
            grounding,
            journal,
            subjects,
            route: live.observed.route,
            slots: Vec::new(),
            trace: Vec::with_capacity(plan.steps.len()),
            raster: HashMap::new(),
            stop: None,
            failed_barrier: false,
        };
        if let Err(fault) = scheduler.run(&mut writer, &plan, &mut executor)
            && !executor.failed_barrier
        {
            // Cancellation/deadline between steps cannot leave a permanent
            // PENDING prefix. Commit an explicit no-send at the next ordinal.
            let i = executor.trace.len();
            if let Some(step) = plan.steps.get(i) {
                executor.stop_before(i as u8, step, fault)?;
            } else {
                return Err(fault);
            }
        }
        let failed = executor.failed_barrier;
        let trace = std::mem::take(&mut executor.trace);
        let raster = std::mem::take(&mut executor.raster);
        let journal = executor
            .journal
            .timing()
            .iter()
            .map(|t| JournalTiming {
                barrier: t.barrier,
                index: t.index,
                journal_sync_ns: t.journal_sync_ns,
            })
            .collect();
        drop(executor);
        let mut reply = self.lookup(bytes)?;
        if failed {
            // Only a sealed unresolved intent can report the failed step.
            require(
                reply
                    .receipts
                    .iter()
                    .any(|r| r.reason == "intent_without_terminal" && r.custody == Custody::Fenced),
                "journal_unavailable",
            )?;
        }
        reply.timing = writer.timing();
        reply.encode(&claim)?;
        let mut report = Report {
            reply,
            trace,
            journal,
            shadow: Vec::new(),
        };
        report.record_shadow(Profile::V1, |step| {
            (step.route != Route::Visual && step.ack_ns.is_some())
                .then_some(step.visible_sha256.is_some())
        });
        report.record_shadow(Profile::G1, |step| raster.get(&step.index)?.evaluate(step));
        Ok(report)
    }
}

/// Serial is the only schedule selected by the resident. An executor returns
/// only after the terminal barrier and the disposition of its private frame.
pub struct SerialScheduler<'a> {
    pub claim: &'a run_protocol::Claim,
    pub observation_end: Instant,
    pub provider_end: Instant,
    pub first_end: Instant,
}

impl SettlementScheduler for SerialScheduler<'_> {
    fn run(
        &mut self,
        writer: &mut Writer,
        plan: &Plan,
        executor: &mut dyn StepExecutor,
    ) -> Result<Vec<Receipt>> {
        // Check the whole admitted body before even the first executor
        // call. Step digests alone do not bind timeouts or the projection.
        let mut request = serde_json::to_value(plan)?;
        request["mode"] = json!("execute");
        run_protocol::admit(
            &serde_json::to_vec(&request)?,
            &self.claim.binding,
            Some(self.claim),
            None,
        )?;
        let mut out: Vec<Receipt> = Vec::with_capacity(plan.steps.len());
        for (i, step) in plan.steps.iter().enumerate() {
            let end = if i == 0 {
                self.first_end.min(self.provider_end)
            } else {
                self.provider_end
            };
            let mut window = writer.step(step, self.observation_end, end)?;
            let receipt = executor.execute(i as u8, step, &mut window)?;
            receipt.encode()?;
            require(
                usize::from(receipt.index) == i
                    && receipt.plan_digest == self.claim.plan_digest
                    && receipt.action_digest == step.action_digest()?
                    && receipt.expectation_digest == step.expectation_digest()?
                    && receipt.evidence_policy == plan.evidence_policy,
                "receipt_mismatch",
            )?;
            let success = matches!(receipt.status, Settled | Passed);
            if success {
                require(
                    (receipt.status == Passed) == step.is_read()
                        && out.last().is_none_or(|prior| {
                            prior.epoch[1] == receipt.epoch[0]
                                && prior.sequence[1] <= receipt.sequence[0]
                        })
                        && receipt.proposal_id.as_ref().is_none_or(|id| {
                            !out.iter().any(|r| r.proposal_id.as_ref() == Some(id))
                        })
                        && (step.wait_until.is_none()
                            || receipt.wait_outcome.as_deref() == Some("verified")),
                    "receipt_mismatch",
                )?;
            }
            out.push(receipt);
            if !success {
                break;
            }
        }
        Ok(out)
    }
}

struct GuiExecutor<'a, 'b> {
    owner: &'a Owner,
    grounding: Grounding<'b>,
    journal: Run<'a>,
    subjects: HashMap<String, Subject>,
    route: Route,
    // Region predicates have no locator. Grounding's slots name only
    // committed targets, the journal names every instruction.
    slots: Vec<u8>,
    trace: Vec<StepTrace>,
    raster: HashMap<u8, RasterObservation>,
    stop: Option<Fault>,
    failed_barrier: bool,
}

impl StepTrace {
    fn new(index: u8, route: Route) -> Self {
        Self {
            index,
            route,
            input_ns: None,
            ack_ns: None,
            effect_ns: None,
            commit_ns: None,
            visible_sha256: None,
            frame_id: None,
            successor_id: None,
        }
    }

    fn acknowledged(&mut self, r: &mut Receipt) {
        self.ack_ns = Some(mono_ns());
        r.dispatch_count = Some(1);
        r.ack = Some(true);
    }
}

fn stamp(b: &Binding, r: &mut Receipt) {
    r.epoch[1] = b.control;
    r.sequence[1] = b.sequence;
}

fn duration_ms(duration: Duration) -> u32 {
    u32::try_from(duration.as_millis()).unwrap_or(u32::MAX)
}

// Both producers rejoin the native paint proof to a separately captured
// successor. Measure that bracket without estimating the provider's dwell.
fn joined_stability_ms(proved_ns: u64) -> u32 {
    duration_ms(Duration::from_nanos(mono_ns().saturating_sub(proved_ns)))
}

fn reason(fault: &Fault) -> String {
    if fault.code.len() <= 48 && crate::action::valid_id(&fault.code) {
        fault.code.clone()
    } else {
        "native_failure".into()
    }
}

fn stop(r: &mut Receipt, fault: &Fault, uncertain: bool) {
    r.custody = Custody::Released;
    r.reason = reason(fault);
    r.status = if uncertain {
        r.custody = Custody::Fenced;
        r.reason = "delivery_uncertain".into();
        InputUncertain
    } else if r.dispatch_count == Some(0)
        && r.wait_outcome.is_none()
        && matches!(fault.code.as_str(), "cancelled" | "disconnected")
    {
        CancelledBeforeInput
    } else if r.proposal_id.is_none() || r.wait_outcome.as_deref() == Some("unmet") {
        Deviated
    } else if r.dispatch_count == Some(1) {
        Unproved
    } else {
        Refused
    };
}

fn reserve(r: &Receipt) -> Result<()> {
    // Check the escaped policy as well as the largest terminal fields before
    // motion. A recovery intent is substantially smaller than its receipt.
    let mut bound = serde_json::to_value(r)?;
    bound["reason"] = json!("x".repeat(48));
    bound["status"] = json!(CancelledBeforeInput);
    bound["epoch"][1] = json!(u64::MAX);
    bound["sequence"][1] = json!(u64::MAX);
    bound["elapsed_ms"] = json!(u32::MAX);
    bound["stability_ms"] = json!(u32::MAX);
    bound["stability_policy"] = json!("semantic-visible");
    bound["evidence_digest"] = json!(r.plan_digest);
    bound["native_outcome"] = json!("verified");
    bound["wait_outcome"] = json!("verified");
    bound["custody"] = json!(Custody::Released);
    bound["dispatch_count"] = Value::Null;
    require(
        serde_json::to_vec(&bound)?.len() <= run_protocol::MAX_RECEIPT_BYTES,
        "receipt_too_large",
    )
}

enum Ready<'s> {
    Visual(Box<VisualGuard<'s>>, Box<Proposal>, Option<Box<RasterMask>>),
    Semantic(Box<SemanticGuard<'s>>),
    Region,
}

impl GuiExecutor<'_, '_> {
    fn project(&self, index: u8, step: &Step) -> Result<Option<Step>> {
        use run_protocol::{Anchor, Locator, Relation};
        if self.slots.len() == usize::from(index) {
            return Ok(None);
        }
        // Keep the journal plan and predicates in the caller's coordinate
        // system. Only the locator resolved by Grounding needs a local anchor.
        let mut local: Step = serde_json::from_slice(&serde_json::to_vec(step)?)?;
        let target = if local.is_read() {
            let mut state = local.wait_until.as_mut();
            if let Some(Predicate::Event { state: proof, .. }) = state {
                state = Some(proof);
            }
            match state {
                Some(Predicate::Node { target, .. } | Predicate::Text { target, .. }) => {
                    Some(target)
                }
                _ => None,
            }
        } else {
            local.target.as_mut()
        };
        let Some(Locator::Relation { relation }) = target else {
            return Ok(None);
        };
        if matches!(relation, Relation::FocusSuccessor { .. }) {
            require(
                self.slots.last().copied() == index.checked_sub(1),
                "relation_unproved",
            )?;
        }
        let anchor = match relation {
            Relation::Child { anchor, .. }
            | Relation::ControlledBy { anchor }
            | Relation::LabelledBy { anchor }
            | Relation::FocusSuccessor { anchor } => anchor,
        };
        let Anchor::Step(ordinal) = anchor else {
            return Ok(None);
        };
        *ordinal = self
            .slots
            .iter()
            .position(|v| v == ordinal)
            .ok_or_else(|| Fault::refuse("invalid_anchor"))? as u8;
        Ok(Some(local))
    }

    fn fence(&mut self) {
        self.owner.input_uncertain();
        self.grounding.binding.uncertain = true;
        self.grounding.binding.revoke();
    }

    fn stop_before(&mut self, index: u8, step: &Step, fault: Fault) -> Result<()> {
        let proposal = (!step.is_read()).then(token).transpose()?;
        let b = &self.grounding.binding;
        let mut trace = StepTrace::new(index, self.route);
        if let Err(error) =
            self.journal
                .step(index, proposal.as_deref(), b.control, b.sequence, |_, r| {
                    r.dispatch_count = Some(0);
                    stop(r, &fault, false);
                    Ok(())
                })
        {
            self.fence();
            return Err(error);
        }
        trace.commit_ns = Some(mono_ns());
        self.trace.push(trace);
        Ok(())
    }

    fn prepare<'s>(
        &mut self,
        step: &'s Step,
        proposal: Option<&str>,
        window: &StepWindow<'_>,
    ) -> Result<Ready<'s>> {
        if let Some(error) = self.stop.take() {
            return Err(error);
        }
        let run = &mut self.grounding;
        if let Some(Expect::Region { r#box: area }) = step.expect {
            // Grounding may retire the publication. Freeze its no-input
            // history now, then bind it to the actual resolved box at input.
            let training = run
                .binding
                .visual
                .as_ref()
                .and_then(|v| v.publication.as_ref())
                .and_then(|p| run.binding.raster_history.train(p, rect(area).ok()?))
                .map(Box::new);
            let guard = run.visual(step, window)?;
            let frame = run.frame()?;
            let visual = run
                .binding
                .visual
                .as_ref()
                .ok_or_else(|| Fault::refuse("stale_target"))?;
            let proposal = visual_proposal(
                step,
                &guard,
                frame,
                &visual.run,
                proposal.ok_or_else(|| Fault::refuse("invalid_proposal"))?,
            )?;
            Ok(Ready::Visual(Box::new(guard), proposal, training))
        } else if step.is_read()
            && matches!(
                step.wait_until.as_ref().map(predicate_state),
                Some(Predicate::Region { .. })
            )
        {
            Ok(Ready::Region)
        } else {
            Ok(Ready::Semantic(Box::new(run.semantic(step, window)?)))
        }
    }
}

impl StepExecutor for GuiExecutor<'_, '_> {
    fn execute(&mut self, index: u8, step: &Step, window: &mut StepWindow<'_>) -> Result<Receipt> {
        let start = Instant::now();
        #[cfg(test)]
        let altered = REWRITE_EXECUTOR_STEP
            .take()
            .map(|rewrite| -> Result<Step> {
                let mut altered = serde_json::from_slice(&serde_json::to_vec(step)?)?;
                rewrite(&mut altered);
                Ok(altered)
            })
            .transpose()?;
        #[cfg(test)]
        let step = altered.as_ref().unwrap_or(step);
        let admitted = self
            .journal
            .plan()
            .steps
            .get(usize::from(index))
            .ok_or_else(|| Fault::refuse("invalid_step_index"))?;
        require(
            serde_json::to_vec(step)? == serde_json::to_vec(admitted)?,
            "run_body_changed",
        )?;
        let proposal = (!step.is_read()).then(token).transpose()?;
        let local = self.project(index, step);
        let keep_value = match (&step.action, &step.target) {
            (Command::Type { .. }, Some(Locator::Id { id })) => self.journal.plan().steps
                [usize::from(index) + 1..]
                .iter()
                .flat_map(|s| s.precondition.iter().chain(&s.wait_until))
                .any(|p| matches!(text_target(p), Some(Locator::Id { id: later }) if later == id)),
            _ => false,
        };
        let mut replacement = None;
        let mut raster = None;
        let ready = with_child_deadline(window.deadline(), || match local.as_ref() {
            Ok(mapped) => {
                self.prepare(mapped.as_ref().unwrap_or(step), proposal.as_deref(), window)
            }
            Err(error) => Err(error.clone()),
        });
        let visual = matches!(step.expect, Some(Expect::Region { .. }));
        let region_read = matches!(ready, Ok(Ready::Region));
        let mut trace = StepTrace::new(
            index,
            if visual || region_read {
                Route::Visual
            } else {
                self.route
            },
        );
        let run = &mut self.grounding;
        let (epoch, seq) = (run.binding.control, run.binding.sequence);
        trace.frame_id = run.binding.grant.as_ref().map(|g| g.0.clone());
        let committed = self
            .journal
            .step(index, proposal.as_deref(), epoch, seq, |_, r| {
                r.dispatch_count = Some(0);
                let mut action = Attempt {
                    r,
                    trace: &mut trace,
                    window,
                    owner: self.owner,
                    subjects: &self.subjects,
                    raster: &mut raster,
                    document_frame: None,
                };
                let result = with_child_deadline(action.window.deadline(), || {
                    reserve(action.r)?;
                    action.window.check()?;
                    action.perform(run, step, ready?, keep_value)
                });
                if let Some(id) = action.document_frame.take() {
                    // A new document has no transferable old target set.
                    let b = &mut run.binding;
                    if b.grant.as_ref().is_some_and(|(issued, _)| id == *issued) {
                        b.grant.take();
                    }
                    b.credits.remove(&id);
                    if let Some(v) = b.visual.as_mut()
                        && v.publication.as_ref().is_some_and(|p| p.0.frame_id == id)
                    {
                        v.publication.take();
                    }
                }
                stamp(run.binding, r);
                r.elapsed_ms = duration_ms(start.elapsed());
                match result {
                    Ok(value) => {
                        replacement = value;
                        r.status = if step.is_read() { Passed } else { Settled };
                        r.custody = Custody::Released;
                        r.reason = "verified".into();
                    }
                    Err(fault) => {
                        stop(
                            r,
                            &fault,
                            run.binding.uncertain || r.dispatch_count.is_none(),
                        );
                    }
                }
                if r.dispatch_count == Some(0) && !r.motion {
                    trace.input_ns = None;
                }
                Ok(())
            });
        if committed.is_ok() {
            trace.commit_ns = Some(mono_ns());
        }
        self.trace.push(trace);
        let receipt = match committed {
            Err(error) => {
                self.failed_barrier = true;
                let _ = run.committed(Err(error.clone()), window);
                self.fence();
                return Err(error);
            }
            Ok(r) => Receipt::decode(&r.encode()?)?,
        };
        if receipt.status == InputUncertain {
            self.fence();
        }
        if let Some(evidence) = raster
            && receipt.dispatch_count == Some(1)
            && receipt.ack == Some(true)
            && receipt.custody == Custody::Released
            && (receipt.status == Settled
                || cfg!(test)
                    && receipt.status == Unproved
                    && receipt.reason == "region_change_unproved"
                    && step.wait_until.is_none())
        {
            self.raster.insert(index, evidence);
        }
        if matches!(step.expect, Some(Expect::Document {})) && receipt.status == Settled {
            self.stop = Some(Fault::refuse("rotated_document"));
        } else if !region_read && matches!(receipt.status, Settled | Passed) {
            // Cancellation after a sync cannot erase its durable result.
            // Retire J and stop the next ordinal without touching its target.
            // Only project after Run::step has checked and sealed the
            // original ordinal and both digests. No local ID is persisted.
            let mut projected;
            let slot = if self.slots.len() == usize::from(index) {
                &receipt
            } else {
                projected = Receipt::decode(&receipt.encode()?)?;
                projected.index = self.slots.len() as u8;
                if let Ok(Some(mapped)) = &local {
                    projected.action_digest = mapped.action_digest()?;
                    projected.expectation_digest = mapped.expectation_digest()?;
                }
                &projected
            };
            #[cfg(test)]
            if let Some(interpose) = BEFORE_HANDOFF.take() {
                interpose(self.grounding.binding);
            }
            match self.grounding.committed(Ok(slot), window) {
                Ok(()) => {
                    self.slots.push(index);
                    // This is an expected replacement, never an observation.
                    // Publish it privately only after the terminal sync and
                    // the target handoff. A new input retires the old one.
                    if let Some(Locator::Id { id }) = &step.target
                        && let Some(Subject::Field { value, .. }) = self.subjects.get_mut(id)
                    {
                        *value = replacement;
                    }
                }
                Err(error) => self.stop = Some(error),
            }
        }
        #[cfg(test)]
        tests::interpose(&AFTER_STEP);
        Ok(receipt)
    }
}

fn visual_proposal(
    step: &Step,
    guard: &VisualGuard<'_>,
    f: &Frame,
    run: &str,
    proposal: &str,
) -> Result<Box<Proposal>> {
    let (x, y) = guard.point;
    let mut action = json!({"x":null,"y":null,"keysym":null,"text":null,"ms":null,"element_id":null,"mark_id":null});
    let (kind, point) = match &step.action {
        Command::ClickAt {} => ("click_at", true),
        Command::RightClick {} => ("right_click", true),
        Command::Scroll { dx, dy } => {
            action["dx"] = json!(dx);
            action["dy"] = json!(dy);
            ("scroll", true)
        }
        Command::Type { text } => {
            action["text"] = json!(text);
            ("type_visible", false)
        }
        Command::Key { keysym } => {
            action["keysym"] = json!(keysym);
            ("key_visible", false)
        }
        _ => return Err(Fault::refuse("unsupported_action")),
    };
    action["kind"] = json!(kind);
    if point {
        action["x"] = json!(x);
        action["y"] = json!(y);
    }
    let body = json!({"run":run,"host":f.host,"session":f.session,"frame":f.frame_id,"target":f.frame_id,
        "proposal_id":proposal,"decision":{"schema":"cu.action/v1","observation":f.frame_id,"action":action,
        "expectation":{"kind":"changed_region","region":guard.region},"confidence":1.0,"need_reasoning":null}});
    let mut proposal = Proposal::decode(&body.to_string())?;
    proposal.normalize_visual()?;
    Ok(proposal)
}

struct Attempt<'a, 'w> {
    r: &'a mut Receipt,
    trace: &'a mut StepTrace,
    window: &'a mut StepWindow<'w>,
    owner: &'a Owner,
    subjects: &'a HashMap<String, Subject>,
    raster: &'a mut Option<RasterObservation>,
    document_frame: Option<String>,
}

impl Attempt<'_, '_> {
    fn perform(
        &mut self,
        run: &mut Grounding<'_>,
        step: &Step,
        ready: Ready<'_>,
        keep_value: bool,
    ) -> Result<Option<Box<BrowserRasterReadback>>> {
        let r = &mut *self.r;
        let trace = &mut *self.trace;
        let window = &mut *self.window;
        let mut subject = None;
        let mut feedback = None;
        let mut signalled = false;
        let proposal = r.proposal_id.clone();
        let proof = match ready {
            Ready::Region => {
                let state = step
                    .wait_until
                    .as_ref()
                    .ok_or_else(|| Fault::refuse("invalid_read_step"))?;
                let proof = wait(
                    run.binding,
                    state,
                    None,
                    self.owner,
                    window,
                    matches!(step.action, Command::Assert {}),
                )?;
                r.wait_outcome = Some("verified".into());
                proof
            }
            Ready::Visual(guard, proposal, training) => {
                precondition(run.binding, step, None, self.subjects, window)?;
                run.binding.dead.run_region = RegionCheck::from_step(step);
                let mut record = json!({"dispatch_count":0});
                let hover = RunHover {
                    motion: Stamp {
                        generation: r.epoch[0],
                        sequence: r.sequence[0],
                    },
                    window,
                    // A hint does not certify the end of hover painting.
                    terminal: &|_, _| Ok(false),
                };
                run.binding.dead.raster_trial =
                    training.and_then(|m| RasterTrial::arm(*m, run.binding, &proposal));
                trace.input_ns = Some(mono_ns());
                #[cfg(test)]
                let result = if run
                    .binding
                    .dead
                    .canvas_step
                    .as_ref()
                    .is_some_and(|(digest, index)| *digest == r.plan_digest && *index == r.index)
                    && matches!(step.action, Command::ClickAt {})
                    && matches!(step.target, Some(Locator::Point { .. }))
                {
                    run.binding.dead.canvas_step = None;
                    canvas::execute(run, *guard, &proposal, &mut record, hover)
                } else {
                    run.execute_visual(*guard, &proposal, &mut record, hover)
                };
                #[cfg(not(test))]
                let result = run.execute_visual(*guard, &proposal, &mut record, hover);
                let trial = run.binding.dead.raster_trial.take();
                #[cfg(test)]
                let extra = run.binding.dead.raster_extra.take();
                run.binding.dead.run_region = None;
                r.motion = record["motion"] == true;
                #[cfg(test)]
                if let Some(rewrite) = REWRITE_VISUAL_ACK.take() {
                    rewrite(&mut record["ack"]);
                }
                if run.binding.uncertain {
                    r.dispatch_count = None;
                } else if record["dispatch_count"] == 1 {
                    r.dispatch_count = Some(1);
                    let ack = &record["ack"];
                    if ack["frame_id"] == proposal.frame
                        && ack["control_epoch"].as_u64() == r.epoch[0].checked_add(1)
                        && ack["events"].as_u64().is_some_and(|n| n > 0)
                        && matches!(
                            ack["native"].as_str(),
                            Some("checked_xtest" | "checked_cdp")
                        )
                    {
                        trace.ack_ns = record["dispatch_end_mono_ns"].as_u64();
                        r.ack = Some(true);
                    } else {
                        run.binding.uncertain = true;
                        return Err(Fault::refuse("delivery_uncertain"));
                    }
                }
                if r.ack == Some(true) && result.is_ok() {
                    *self.raster = trial.and_then(|t| t.successor(run.binding));
                }
                #[cfg(test)]
                if record["status"] == "unproved" && record["reason"] == "region_change_unproved" {
                    *self.raster = extra;
                }
                result?;
                let effect = record["effect"].take();
                require(
                    r.ack == Some(true) && effect["region_changed"] == true,
                    "unjoined_effect",
                )?;
                let proved_ns = record["settle_end_mono_ns"]
                    .as_u64()
                    .ok_or_else(|| Fault::refuse("unjoined_effect"))?;
                r.stability_policy = Some("full-region".into());
                r.stability_ms = Some(joined_stability_ms(proved_ns));
                trace.visible_sha256 = effect["recapture_region_sha256"]
                    .as_str()
                    .map(str::to_owned);
                effect
            }
            Ready::Semantic(guard) => {
                let owner = self.owner;
                let id = guard.id().to_owned();
                let target = Subject::from_binding(run.binding, &id)?;
                subject = Some(target);
                let result =
                    run.execute_semantic(*guard, proposal.as_deref(), window, |b, current, w| {
                        require(id == current, "stale_target")?;
                        let target = subject.as_ref();
                        if step.is_read() {
                            let state = step
                                .wait_until
                                .as_ref()
                                .ok_or_else(|| Fault::refuse("invalid_read_step"))?;
                            let selected = predicate_target(step, state, target, self.subjects)?;
                            let value = wait(
                                b,
                                state,
                                selected,
                                owner,
                                w,
                                matches!(step.action, Command::Assert {}),
                            )?;
                            r.wait_outcome = Some("verified".into());
                            return Ok(value);
                        }
                        precondition(b, step, target, self.subjects, w)?;
                        if let Some(selected) = subject.as_mut() {
                            selected.arm_value_wait(b, step, keep_value)?;
                        }
                        let mut delivery = Delivery {
                            b,
                            window: w,
                            r,
                            trace,
                        };
                        let (proof, local) = if delivery.b.owned_browser.is_some() {
                            delivery.browser(step, current)?
                        } else {
                            delivery.program(step, current, owner)?
                        };
                        feedback = Some(local);
                        Ok(proof)
                    });
                let (proof, local) = match (feedback, result) {
                    // Grounding quite deliberately refuses to transfer any
                    // target across a document change. Only a declared,
                    // acknowledged navigation can take a *new* observation.
                    (Some(Feedback::Navigation(nav)), Err(e))
                        if e.code == "rotated_document"
                            && matches!(step.expect, Some(Expect::Document {})) =>
                    {
                        let (proof, local) =
                            nav.recapture(run.binding, window, &mut self.document_frame)?;
                        (proof, Some(Feedback::Stable(local)))
                    }
                    (_, Err(e)) => return Err(e),
                    (Some(Feedback::Navigation(_)), Ok(_)) => {
                        return Err(Fault::refuse("unjoined_effect"));
                    }
                    (local, Ok(proof)) => (proof, local),
                };
                if !step.is_read() {
                    let stability = match local {
                        Some(Feedback::Stable(local)) => {
                            local.join(run.binding, window)?;
                            signalled = matches!(
                                local.witnessed,
                                Witnessed::Control {
                                    signalled: true,
                                    ..
                                }
                            );
                            trace.visible_sha256 = Some(local.digest);
                            duration_ms(local.stability)
                        }
                        Some(Feedback::JoinedSince(proved_ns)) => {
                            trace.visible_sha256 =
                                proof["visible_sha256"].as_str().map(str::to_owned);
                            joined_stability_ms(proved_ns)
                        }
                        _ => return Err(Fault::refuse("unjoined_effect")),
                    };
                    require(trace.visible_sha256.is_some(), "visible_effect_unproved")?;
                    r.stability_policy = Some("semantic-visible".into());
                    r.stability_ms = Some(stability);
                }
                proof
            }
        };
        window.check()?;
        let b = &mut *run.binding;
        b.holder.ai()?;
        b.refresh()?;
        require(!b.uncertain && b.activation.is_none(), "delivery_uncertain")?;
        let frame = current(b)?;
        trace.successor_id = Some(frame.frame_id.clone());
        if !step.is_read() {
            require(
                r.dispatch_count == Some(1)
                    && r.ack == Some(true)
                    && r.epoch[0].checked_add(1) == Some(frame.control_epoch)
                    && frame.sequence > r.sequence[0]
                    && trace.frame_id.as_deref() != Some(&frame.frame_id),
                "unjoined_effect",
            )?;
            r.native_outcome = Some("verified".into());
        }
        trace.effect_ns = Some(mono_ns());
        r.evidence_digest = Some(frame::digest(&serde_json::to_vec(&(
            &r.proposal_id,
            &r.action_digest,
            &r.expectation_digest,
            &frame.frame_id,
            &frame.sha256,
            &proof,
        ))?));
        #[cfg(test)]
        RUN_EVIDENCE.with_borrow_mut(|evidence| {
            evidence.insert(
                trace.index,
                Evidence {
                    frame_sha256: frame.sha256.clone(),
                    proof,
                    wait: None,
                },
            );
        });
        if !step.is_read()
            && let Some(predicate) = &step.wait_until
        {
            let verified = (|| {
                let selected = predicate_target(step, predicate, subject.as_ref(), self.subjects)?;
                let same = selected
                    .zip(subject.as_ref())
                    .is_some_and(|(a, b)| std::ptr::eq(a, b));
                let state = if signalled && same && scoped_change(predicate) {
                    predicate_state(predicate)
                } else {
                    predicate
                };
                wait(b, state, selected, self.owner, window, false)
            })();
            match verified {
                Ok(state) => {
                    r.wait_outcome = Some("verified".into());
                    r.evidence_digest = Some(frame::digest(&serde_json::to_vec(&(
                        &r.evidence_digest,
                        &state,
                    ))?));
                    #[cfg(test)]
                    RUN_EVIDENCE.with_borrow_mut(|evidence| {
                        evidence.get_mut(&trace.index).unwrap().wait = Some(state);
                    });
                }
                Err(error) => {
                    if matches!(error.code.as_str(), "wait_unmet" | "assertion_failed") {
                        r.wait_outcome = Some("unmet".into());
                    }
                    return Err(error);
                }
            }
        }
        window.check()?;
        b.refresh()?;
        require(
            Some(&current(b)?.frame_id) == trace.successor_id.as_ref(),
            "stale_frame",
        )?;
        window.check()?;
        Ok(match subject {
            Some(Subject::Field { value, .. }) if keep_value => value,
            _ => None,
        })
    }
}

fn current(b: &Binding) -> Result<&Frame> {
    b.holder.ai()?;
    let f = &b
        .visual
        .as_ref()
        .and_then(|v| v.publication.as_ref())
        .ok_or_else(|| Fault::refuse("stale_frame"))?
        .0;
    require(
        !b.retired
            && !b.uncertain
            && b.owned.is_some()
            && b.credits.contains(&f.frame_id)
            && b.grant
                .as_ref()
                .is_some_and(|(id, at)| *id == f.frame_id && *at == (b.geometry, b.control))
            && (b.sequence, b.geometry, b.control)
                == (f.sequence, f.geometry_epoch, f.control_epoch),
        "stale_frame",
    )?;
    Ok(f)
}

fn rect(r: Rect) -> Result<(u16, u16, u16, u16)> {
    let n = |v| u16::try_from(v).map_err(|_| Fault::refuse("outside_frame"));
    Ok((n(r.x)?, n(r.y)?, n(r.w)?, n(r.h)?))
}

pub(super) struct RegionCheck(Rect, String);

impl RegionCheck {
    fn from_step(step: &Step) -> Option<Self> {
        if let Some(Predicate::Region {
            r#box: area,
            sha256,
        }) = &step.precondition
        {
            Some(Self(*area, sha256.clone()))
        } else {
            None
        }
    }

    pub(super) fn check(&self, x: &X, w: &Witness) -> Result<()> {
        require(
            frame::digest(&x11::captured_region(x, w, rect(self.0)?)?) == self.1,
            "precondition_failed",
        )
    }
}

fn predicate_state(mut p: &Predicate) -> &Predicate {
    if let Predicate::Event { state, .. } = p {
        p = state;
    }
    p
}

fn scoped_change(p: &Predicate) -> bool {
    matches!(p,Predicate::Event{source,r#type:kind,scope,..} if source=="app" && kind=="changed" && scope=="owned")
}

fn text_target(p: &Predicate) -> Option<&Locator> {
    match p {
        Predicate::Text { target, .. } => Some(target),
        Predicate::Node {
            target,
            property,
            equals: PropertyValue::Text(_),
        } if matches!(property.as_str(), "text" | "value") => Some(target),
        _ => None,
    }
}

fn predicate_target<'a>(
    step: &Step,
    p: &Predicate,
    selected: Option<&'a Subject>,
    issued: &'a HashMap<String, Subject>,
) -> Result<Option<&'a Subject>> {
    match predicate_state(p) {
        Predicate::Region { .. } => Ok(None),
        Predicate::Text { target, .. } | Predicate::Node { target, .. } => {
            let resolved = if step.is_read()
                || serde_json::to_vec(&step.target)? == serde_json::to_vec(target)?
            {
                selected
            } else if let Locator::Id { id } = target {
                issued.get(id)
            } else {
                None
            };
            // A read or precondition can refer to an earlier committed edit.
            // Recheck the original salted backend and current document, then
            // compare the live value and both offsets in sample(). An edit's
            // own postcondition always uses its new replacement first.
            if matches!(resolved, Some(Subject::Field { value: None, .. }))
                && let Some(Locator::Id { id }) = text_target(p)
                && let Some(prior @ Subject::Field { value: Some(_), .. }) = issued.get(id)
            {
                return Ok(Some(prior));
            }
            resolved
                .map(Some)
                .ok_or_else(|| Fault::refuse("unsupported_target"))
        }
        _ => Err(Fault::refuse("invalid_event")),
    }
}

fn precondition(
    b: &mut Binding,
    step: &Step,
    selected: Option<&Subject>,
    issued: &HashMap<String, Subject>,
    w: &StepWindow<'_>,
) -> Result<()> {
    if let Some(predicate) = &step.precondition {
        let target = predicate_target(step, predicate, selected, issued)?;
        require(sample(b, predicate, target, w)?, "precondition_failed")?;
    }
    w.check()
}

enum Subject {
    Field {
        frame: String,
        id: String,
        row: Value,
        value: Option<Box<BrowserRasterReadback>>,
    },
    Control(ax::Target),
    Editor(String),
}

impl Subject {
    /// Keep only identities actually named by predicates, never a copy of
    /// the editor contents. A foreign ID cannot be rebound to a later row.
    fn issued(b: &Binding, plan: &Plan) -> HashMap<String, Subject> {
        plan.steps
            .iter()
            .flat_map(|s| s.precondition.iter().chain(&s.wait_until))
            .filter_map(|p| match predicate_state(p) {
                Predicate::Node {
                    target: Locator::Id { id },
                    ..
                }
                | Predicate::Text {
                    target: Locator::Id { id },
                    ..
                } => Self::from_binding(b, id).ok().map(|s| (id.clone(), s)),
                _ => None,
            })
            .collect()
    }

    fn from_binding(b: &Binding, id: &str) -> Result<Self> {
        let frame = &current(b)?.frame_id;
        if let Some(browser) = &b.owned_browser {
            let field = browser
                .publication
                .as_ref()
                .filter(|at| at.frame == *frame)
                .ok_or_else(|| Fault::refuse("stale_frame"))?
                .field(id)?;
            return Ok(Self::Field {
                frame: frame.clone(),
                id: id.into(),
                row: field.row.clone(),
                value: None,
            });
        }
        let edit = b
            .program_edit
            .as_ref()
            .ok_or_else(|| Fault::refuse("ax_target_missing"))?;
        if let Some(control) = edit.click(frame, &b.w, id) {
            return Ok(Self::Control(control.into()));
        }
        let e = edit
            .published(frame)
            .and_then(|r| r.as_ref().ok())
            .filter(|_| id == Editable::element_id(frame))
            .ok_or_else(|| Fault::refuse("ax_target_missing"))?;
        Ok(Self::Editor(e.object().into()))
    }

    // CDP rows intentionally expose a length, never the editable value.
    // Keep a native replacement oracle only for requested comparisons on
    // this field. It never leaves this run or enters the durable reply.
    fn arm_value_wait(&mut self, b: &mut Binding, step: &Step, keep_value: bool) -> Result<()> {
        let (
            Self::Field {
                frame, id, value, ..
            },
            Command::Type { text },
        ) = (self, &step.action)
        else {
            return Ok(());
        };
        if !keep_value {
            let Some(target) = step.wait_until.as_ref().and_then(text_target) else {
                return Ok(());
            };
            if serde_json::to_vec(target)? != serde_json::to_vec(&step.target)? {
                return Ok(());
            }
        }
        let browser = b
            .owned_browser
            .as_mut()
            .ok_or_else(|| Fault::refuse("stale_browser_target"))?;
        let at = browser
            .publication
            .as_ref()
            .filter(|at| at.frame == *frame)
            .ok_or_else(|| Fault::refuse("stale_frame"))?;
        let field = at.field(id)?;
        let fields = at
            .fields
            .as_deref()
            .ok_or_else(|| Fault::refuse("stale_browser_target"))?;
        owned_cdp_deadline(&mut browser.port)?;
        let proof = browser
            .port
            .prepare_raster_readback(
                &at.document,
                &b.w,
                fields,
                Some(fields),
                &Gesture::VisualText(text.clone()),
                rect(field_area(field)?)?,
            )?
            .ok_or_else(|| Fault::refuse("unsupported_expectation"))?;
        require(proof.text_field() == Some(field), "stale_browser_target")?;
        *value = Some(Box::new(proof));
        Ok(())
    }
}

fn field_area(field: &BrowserField) -> Result<Rect> {
    let [x, y, w, h] = serde_json::from_value::<[u32; 4]>(field.row["box"].clone())?;
    Ok(Rect { x, y, w, h })
}

fn ax_scope(b: &Binding) -> Result<ax::Scope> {
    Ok(ax::Scope {
        witness: b.w.clone(),
        title: x11::title(&b.x, b.w.xid)?,
    })
}

fn reader(b: &Binding) -> Result<ax::Reader> {
    b.program_edit
        .as_ref()
        .and_then(|edit| edit.raster_access.as_ref())
        .ok_or_else(|| Fault::refuse("ax_target_missing"))?
        .run_reader()
}

fn editable(b: &mut Binding) -> Result<Editable> {
    let main = b.main();
    let multiple = b.dead.program.as_ref().is_some_and(|p| p.live.len() > 1);
    let title = x11::title(&b.x, b.w.xid)?;
    let edit = b
        .program_edit
        .as_mut()
        .ok_or_else(|| Fault::refuse("ax_target_missing"))?;
    edit.probe(
        &b.w,
        Some(&title),
        main,
        multiple,
        ProgramRead::Recheck(None),
    )?
    .snapshot
    .editable
    .map_err(|reason| Fault::refuse(&reason))
}

// A region can remain byte-identical across navigation. Bracket the X
// capture with the same document pin as the semantic reader, outside grabs.
fn check_document(b: &mut Binding) -> Result<()> {
    if b.owned_browser.is_some() {
        let id = current(b)?.frame_id.clone();
        b.browser_publication(&id)?;
        let browser = b.owned_browser.as_mut().expect("checked above");
        let at = browser
            .publication
            .as_ref()
            .filter(|at| at.frame == id)
            .ok_or_else(|| Fault::refuse("stale_frame"))?;
        owned_cdp_deadline(&mut browser.port)?;
        browser
            .port
            .check_owned_document(&browser.profile, &b.x, &b.w, &at.document)?;
    }
    Ok(())
}

#[cfg(test)]
type PredicateHook = Box<dyn FnOnce(&mut Binding)>;

#[cfg(test)]
thread_local! {
    // Test readback for the latest fresh run on this thread. Replay leaves it intact.
    pub(super) static RUN_EVIDENCE: RefCell<std::collections::BTreeMap<u8, Evidence>> = const { RefCell::new(std::collections::BTreeMap::new()) };
    pub(super) static AFTER_STEP: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
    pub(super) static AFTER_BROWSER_EDIT_PROOF: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
    pub(super) static AFTER_BROWSER_TRANSITION_ACK: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
    pub(super) static BEFORE_HANDOFF: RefCell<Option<PredicateHook>> = const { RefCell::new(None) };
    pub(super) static REWRITE_EXECUTOR_STEP: RefCell<Option<StepHook>> = const { RefCell::new(None) };
    pub(super) static BEFORE_PREDICATE: RefCell<Option<PredicateHook>> = const { RefCell::new(None) };
    pub(super) static REWRITE_VISUAL_ACK: RefCell<Option<AckHook>> = const { RefCell::new(None) };
    pub(super) static AFTER_REGION_SAMPLE: RefCell<Option<PredicateHook>> = const { RefCell::new(None) };
    pub(super) static BEFORE_VISIBLE_RECAPTURE: RefCell<Option<PredicateHook>> = const { RefCell::new(None) };
}
#[cfg(test)]
type AckHook = Box<dyn FnOnce(&mut Value)>;
#[cfg(test)]
type StepHook = Box<dyn FnOnce(&mut Step)>;

fn sample(
    b: &mut Binding,
    p: &Predicate,
    selected: Option<&Subject>,
    w: &StepWindow<'_>,
) -> Result<bool> {
    w.check()?;
    #[cfg(test)]
    if let Some(interpose) = BEFORE_PREDICATE.take() {
        interpose(b);
    }
    b.refresh()?;
    current(b)?;
    let (property, expected) = match p {
        Predicate::Region {
            r#box: area,
            sha256,
        } => {
            check_document(b)?;
            let bytes = capture(b, *area)?;
            #[cfg(test)]
            if let Some(interpose) = AFTER_REGION_SAMPLE.take() {
                interpose(b);
            }
            check_document(b)?;
            w.check()?;
            return Ok(frame::digest(&bytes) == *sha256);
        }
        Predicate::Node {
            property, equals, ..
        } => {
            let value = match equals {
                PropertyValue::Flag(v) => json!(v),
                PropertyValue::Text(v) => json!(v),
            };
            (property.as_str(), value)
        }
        Predicate::Text { exact, .. } => ("text", json!(exact)),
        Predicate::Event { .. } => return Ok(false),
    };
    let value = match selected.ok_or_else(|| Fault::refuse("unsupported_target"))? {
        Subject::Control(t) => {
            use atspi_common::{State, StateSet};
            let scope = ax_scope(b)?;
            let walk = reader(b)?.read(&scope, Some(t), w.deadline())?;
            let row = walk.control(t)?;
            let flag = |state| json!(row.states & StateSet::new(state).bits() != 0);
            match property {
                "name" | "text" => json!(row.name),
                "checked" => flag(State::Checked),
                "selected" => flag(State::Selected),
                "expanded" => flag(State::Expanded),
                "focused" => flag(State::Focused),
                "enabled" => flag(State::Enabled),
                _ => Value::Null,
            }
        }
        Subject::Editor(object) => {
            let e = editable(b)?;
            require(e.object() == object, "ax_target_changed")?;
            e.view("")[property].clone()
        }
        Subject::Field {
            frame,
            id,
            row,
            value,
        } => {
            let browser = b
                .owned_browser
                .as_mut()
                .ok_or_else(|| Fault::refuse("stale_browser_target"))?;
            let at = browser
                .publication
                .as_ref()
                .ok_or_else(|| Fault::refuse("stale_frame"))?;
            owned_cdp_deadline(&mut browser.port)?;
            browser
                .port
                .check_owned_document(&browser.profile, &b.x, &b.w, &at.document)?;
            let rows = browser
                .port
                .owned_fields(&at.document, &b.w, frame, b.sequence)?;
            let field = rows
                .iter()
                .find(|f| f.row["id"] == *id)
                .ok_or_else(|| Fault::refuse("stale_browser_target"))?;
            require(
                ["name", "role", "editable", "box"]
                    .iter()
                    .all(|key| row[*key] == field.row[*key]),
                "stale_browser_target",
            )?;
            browser
                .port
                .check_owned_document(&browser.profile, &b.x, &b.w, &at.document)?;
            match property {
                "name" | "role" | "focused" | "editable" | "enabled" => field.row[property].clone(),
                "text" if !field.editable() => field.row["name"].clone(),
                "text" | "value" if field.editable() => {
                    let proof = value
                        .as_ref()
                        .ok_or_else(|| Fault::refuse("invalid_property"))?;
                    let exact = expected
                        .as_str()
                        .ok_or_else(|| Fault::refuse("invalid_property"))?;
                    let wanted = proof
                        .text_value_sha256()
                        .ok_or_else(|| Fault::refuse("unjoined_effect"))?;
                    let id = at.frame.clone();
                    let live = browser.proves_raster(&b.x, &b.w, &id, proof)?;
                    w.check()?;
                    return Ok(live && wanted == frame::digest(exact.as_bytes()));
                }
                "checked" | "selected" | "expanded" => field.row["states"][property].clone(),
                _ => Value::Null,
            }
        }
    };
    w.check()?;
    require(
        !value.is_null() && (value.is_string() == expected.is_string()),
        "invalid_property",
    )?;
    Ok(value == expected)
}

struct PredicateProbe<'a> {
    b: &'a mut Binding,
    predicate: &'a Predicate,
    selected: Option<&'a Subject>,
    once: bool,
    last_read: Duration,
}

impl Source for PredicateProbe<'_> {
    type Output = Value;
    fn arm(&mut self, w: &StepWindow<'_>) -> Result<()> {
        w.check()
    }
    fn drain(&mut self, w: &StepWindow<'_>) -> Result<()> {
        w.check()
    }
    fn fence(&mut self, w: &StepWindow<'_>) -> Result<()> {
        w.check()
    }
    fn probe(&mut self, _: &Watermark, w: &StepWindow<'_>) -> Result<Probe<Value>> {
        // Avoid starting a multi-RPC inventory with less room than its
        // preceding round trip. A timed-out partial CDP batch loses the
        // attachment, even though no more input is being attempted.
        let start = Instant::now();
        if self.b.owned_browser.is_some()
            && w.deadline().saturating_duration_since(start) <= self.last_read.saturating_mul(2)
        {
            return Ok(Probe::At(w.deadline()));
        }
        let hit = sample(self.b, self.predicate, self.selected, w)?;
        self.last_read = self.last_read.max(start.elapsed());
        if hit {
            Ok(Probe::Ready(
                json!({"predicate":frame::digest(&serde_json::to_vec(self.predicate)?)}),
            ))
        } else if self.once {
            Err(Fault::refuse("assertion_failed"))
        } else {
            Ok(Probe::Silent)
        }
    }
}

// Observe the reader's authenticated event sequence without treating a
// signal as a native effect. A wait has no press for Watch::round_trip.
struct EventMark<'a, 'r> {
    watch: &'a mut ax::Watch<'r>,
    armed: bool,
}

impl Source for EventMark<'_, '_> {
    type Output = Stamp;
    fn arm(&mut self, w: &StepWindow<'_>) -> Result<()> {
        if !self.armed {
            self.watch.arm(w)?;
            self.armed = true;
        }
        w.check()
    }
    fn drain(&mut self, w: &StepWindow<'_>) -> Result<()> {
        self.watch.drain(w)
    }
    fn fence(&mut self, w: &StepWindow<'_>) -> Result<()> {
        self.watch.fence(w)
    }
    fn probe(&mut self, baseline: &Watermark, _: &StepWindow<'_>) -> Result<Probe<Stamp>> {
        baseline
            .stamp(Transport::Atspi)
            .map(Probe::Ready)
            .ok_or_else(|| Fault::refuse("event_order"))
    }
}

fn changed(
    b: &mut Binding,
    target: &ax::Target,
    owner: &Owner,
    w: &mut StepWindow<'_>,
    once: bool,
) -> Result<Value> {
    let mut independent = reader(b)?;
    let scope = ax_scope(b)?;
    let issued = independent.read(&scope, Some(target), w.deadline())?;
    let mut watch = independent.watch(owner, scope, target.clone(), issued)?;
    let mut source = EventMark {
        watch: &mut watch,
        armed: false,
    };
    let before = w.observe(&mut source)?;
    #[cfg(test)]
    if let Some(interpose) = BEFORE_PREDICATE.take() {
        interpose(b);
    }
    loop {
        let after = w.observe(&mut source)?;
        require(
            before.generation == after.generation && after.sequence >= before.sequence,
            "event_order",
        )?;
        if after.sequence > before.sequence {
            return Ok(json!([before.generation, before.sequence, after.sequence]));
        }
        require(!once, "assertion_failed")?;
        require(retry_poll(w.deadline()), "wait_unmet")?;
    }
}

fn wait(
    b: &mut Binding,
    predicate: &Predicate,
    selected: Option<&Subject>,
    owner: &Owner,
    window: &mut StepWindow<'_>,
    once: bool,
) -> Result<Value> {
    let result = (|| {
        let (predicate, event) = if let Some(Subject::Control(target)) = selected
            && scoped_change(predicate)
        {
            let stamp = changed(b, target, owner, window, once)?;
            (predicate_state(predicate), Some(stamp))
        } else {
            (predicate, None)
        };
        let mut proof = window.observe(&mut PredicateProbe {
            b,
            predicate,
            selected,
            once,
            last_read: Duration::ZERO,
        })?;
        if let Some(mark) = event {
            proof["event"] = mark;
        }
        Ok(proof)
    })();
    result.map_err(|e: Fault| {
        if matches!(
            e.code.as_str(),
            "deadline" | "child_deadline" | "ax_deadline"
        ) {
            Fault::refuse("wait_unmet")
        } else {
            e
        }
    })
}

fn capture(b: &Binding, area: Rect) -> Result<Vec<u8>> {
    b.holder.ai()?;
    require(!b.retired && !b.uncertain, "custody_unavailable")?;
    let area = rect(area)?;
    x11::grabbed(&b.x, || {
        x11::live(&b.x, &b.w, true)?;
        x11::focus(&b.x, b.w.xid)?;
        if b.owned_browser.is_some() {
            require(
                x11::browser_surface(&b.x, &b.w)?.is_empty(),
                "stale_browser_target",
            )?;
        } else {
            x11::unobscured(&b.x, &b.w)?;
        }
        timed("observe_capture", || x11::captured_region(&b.x, &b.w, area))
    })
}

/// The last pre-press check is inside the existing receiver's X grab. Never
/// call a semantic provider here. Its reply can itself require the X server.
pub(super) struct ProgramPress<'a, 'w> {
    window: &'a mut StepWindow<'w>,
    area: Rect,
    pixels: &'a [u8],
    condition: Option<&'a Predicate>,
}

impl ProgramPress<'_, '_> {
    pub(super) fn check(&mut self, x: &X, w: &Witness) -> Result<()> {
        require(
            x11::captured_region(x, w, rect(self.area)?)? == self.pixels,
            "stale_region",
        )?;
        if let Some(Predicate::Region {
            r#box: area,
            sha256,
        }) = self.condition
        {
            require(
                frame::digest(&x11::captured_region(x, w, rect(*area)?)?) == *sha256,
                "precondition_failed",
            )?;
        }
        self.window.prepare_input(Input::Direct)?;
        Ok(())
    }
}

fn program_area(bounds: ax::Bounds) -> Result<Rect> {
    let (x, y, w, h) = bounds;
    let n = |v| u32::try_from(v).map_err(|_| Fault::refuse("outside_frame"));
    require(w > 0 && h > 0, "outside_frame")?;
    Ok(Rect {
        x: n(x)?,
        y: n(y)?,
        w: n(w)?,
        h: n(h)?,
    })
}

enum Witnessed {
    Control {
        target: ax::Target,
        walk: Box<ax::Walk>,
        signalled: bool,
    },
    Editor(Box<Editable>),
    Browser(Box<BrowserRasterReadback>),
}

enum Feedback {
    Stable(Visible),
    Navigation(Box<Navigation>),
    JoinedSince(u64),
}

struct Visible {
    area: Rect,
    digest: String,
    witnessed: Witnessed,
    stability: Duration,
}

impl Visible {
    /// Local feedback must be new at the receiver and survive a second
    /// independent sample. A moved pointer or a window-wide delta is not a
    /// control-state transition.
    fn verify(
        b: &Binding,
        area: Rect,
        cold: &[u8],
        before: &[u8],
        witnessed: Witnessed,
        window: &StepWindow<'_>,
    ) -> Result<Self> {
        let (_, _, w, h) = rect(area)?;
        require(
            w > 0
                && h > 0
                && cold.len() == usize::from(w) * usize::from(h) * 3
                && cold.len() == before.len(),
            "invalid_expectation_region",
        )?;
        let end = window
            .deadline()
            .min(Instant::now() + Duration::from_millis(450));
        // Calculator can paint an intermediate button shade for a full
        // poll interval after the value has changed. Require the same
        // changed patch across three intervals before taking the successor.
        let dwell = match &witnessed {
            Witnessed::Control { walk, .. } if walk.calculator => Duration::from_millis(75),
            _ => Duration::from_millis(17),
        };
        let mut candidate = None;
        loop {
            window.check()?;
            let start = Instant::now();
            let after = capture(b, area)?;
            if start >= end || Instant::now() >= end {
                break;
            }
            require(
                after.len() == before.len() && !after.is_empty(),
                "invalid_expectation_region",
            )?;
            if after == before || after == cold {
                candidate = None;
            } else {
                let digest = frame::digest(&after);
                match &candidate {
                    Some((previous, since)) if *previous == digest => {
                        let stability = start.saturating_duration_since(*since);
                        if stability >= dwell {
                            return Ok(Self {
                                area,
                                digest,
                                witnessed,
                                stability,
                            });
                        }
                    }
                    _ => {
                        // Only pixels stable across motion count. As on the
                        // CDP edit lane, exclude isolated noise and a caret.
                        let width = usize::from(w);
                        let mut bounds = (width, 0, usize::from(h), 0);
                        let mut count = 0;
                        for (i, ((a, b), c)) in cold
                            .as_chunks::<3>()
                            .0
                            .iter()
                            .zip(before.as_chunks::<3>().0)
                            .zip(after.as_chunks::<3>().0)
                            .enumerate()
                        {
                            if a == b && b != c {
                                bounds.0 = bounds.0.min(i % width);
                                bounds.1 = bounds.1.max(i % width);
                                bounds.2 = bounds.2.min(i / width);
                                bounds.3 = bounds.3.max(i / width);
                                count += 1;
                            }
                        }
                        candidate =
                            (count >= 6 && bounds.1 >= bounds.0 + 2 && bounds.3 >= bounds.2 + 2)
                                .then_some((digest, Instant::now()));
                    }
                }
            }
            if !retry_poll(end) {
                break;
            }
        }
        Err(Fault::refuse("visible_effect_unproved"))
    }

    /// Rejoin the native transition after the independent successor J.
    fn join(&self, b: &mut Binding, w: &StepWindow<'_>) -> Result<()> {
        w.check()?;
        let f = current(b)?;
        let (_, pixels, _) = b
            .visual
            .as_ref()
            .and_then(|v| v.publication.as_ref())
            .ok_or_else(|| Fault::refuse("stale_frame"))?;
        let patch = RasterProof::crop(f, pixels, rect(self.area)?)?;
        require(
            frame::digest(&patch) == self.digest,
            "visible_effect_unproved",
        )?;
        match &self.witnessed {
            Witnessed::Control { target, walk, .. } => {
                let live = reader(b)?.read(&ax_scope(b)?, Some(target), w.deadline())?;
                let (prior, after) = (walk.control(target)?, live.control(target)?);
                require(
                    live.registry == walk.registry
                        && live.application == walk.application
                        && live.window == walk.window
                        && live.calculator == walk.calculator
                        && live.values == walk.values
                        && prior.parent == after.parent
                        && prior.latched() == after.latched(),
                    "ax_target_changed",
                )?;
            }
            Witnessed::Editor(after) => require(editable(b)? == **after, "ax_editable_changed")?,
            Witnessed::Browser(readback) => {
                let id = f.frame_id.clone();
                let browser = b
                    .owned_browser
                    .as_mut()
                    .ok_or_else(|| Fault::refuse("stale_browser_target"))?;
                let at = browser
                    .publication
                    .as_ref()
                    .filter(|at| at.frame == id)
                    .ok_or_else(|| Fault::refuse("stale_frame"))?;
                browser
                    .port
                    .check_owned_document(&browser.profile, &b.x, &b.w, &at.document)?;
                require(
                    browser.proves_raster(&b.x, &b.w, &id, readback)?,
                    "unjoined_effect",
                )?;
            }
        }
        #[cfg(test)]
        if let Some(interpose) = BEFORE_VISIBLE_RECAPTURE.take() {
            interpose(b);
        }
        require(
            frame::digest(&capture(b, self.area)?) == self.digest,
            "visible_effect_unproved",
        )?;
        w.check()
    }
}

struct Delivery<'a, 'w> {
    b: &'a mut Binding,
    window: &'a mut StepWindow<'w>,
    r: &'a mut Receipt,
    trace: &'a mut StepTrace,
}

// Before a click's press attempt, the only mouse RPC in run_edit is
// mouseMoved. A read failure follows its send, even without a hover ACK.
pub(super) fn browser_motion(click: bool, attempted: bool, result: &Result<Value>) -> bool {
    if !click || attempted {
        return click;
    }
    let Err(fault) = result else {
        return false;
    };
    let phase = fault.detail.strip_prefix(&fault.code);
    matches!(
        phase,
        Some("_pre_hover_motion_timeout" | "_pre_hover_point" | "_pre_hover_stability")
    ) || (fault.code == "cdp_read_failed"
        && (fault.detail == "Input.dispatchMouseEvent: cdp_read_failed"
            || phase.is_some_and(|s| s.starts_with("_pre_hover_mouse_move_ack_timeout"))))
}

impl Delivery<'_, '_> {
    fn browser(&mut self, step: &Step, id: &str) -> Result<(Value, Feedback)> {
        let input = match &step.action {
            Command::Click {} => BrowserInput::Click {
                target: id.to_owned(),
            },
            Command::Type { text } => BrowserInput::Type {
                target: id.to_owned(),
                text: text.clone(),
            },
            Command::Key { keysym } => BrowserInput::Key {
                target: id.to_owned(),
                keysym: keysym.clone(),
            },
            _ => return Err(Fault::refuse("unsupported_action")),
        };
        if matches!(input, BrowserInput::Key { .. })
            || matches!(step.expect, Some(Expect::Document {}))
        {
            return self.browser_transition(step, input);
        }
        let b = &mut *self.b;
        let frame = current(b)?.frame_id.clone();
        b.browser_publication(&frame)?;
        b.owned
            .as_mut()
            .ok_or_else(|| Fault::refuse("owned_browser_required"))?
            .sample_source_access();
        let epoch = (b.geometry, b.control);
        let next = b
            .control
            .checked_add(1)
            .ok_or_else(|| Fault::refuse("invalid_epoch"))?;
        let browser = b
            .owned_browser
            .as_mut()
            .ok_or_else(|| Fault::refuse("stale_browser_target"))?;
        let at = browser
            .publication
            .take()
            .filter(|at| at.frame == frame)
            .ok_or_else(|| Fault::refuse("stale_frame"))?;
        let field = at.field(id)?;
        require(
            browser_actions(browser.click, browser.type_text, browser.key, field)
                .contains(&input.kind()),
            "unsupported_capability",
        )?;
        let click = matches!(input, BrowserInput::Click { .. });
        require(
            !click || !at.popups.iter().any(|&p| x11::covers(p, field.center())),
            "stale_browser_target",
        )?;
        let issued = RunField {
            document: &at.document,
            field,
            frame_id: &frame,
            sequence: b.sequence,
        };
        self.window.check()?;
        b.grant.take();
        self.trace.input_ns = Some(mono_ns());
        let mut attempted = false;
        let result = browser.port.run_edit(
            (&browser.profile, &b.x, &b.w),
            issued,
            &input,
            self.window,
            &mut attempted,
        );
        self.r.motion = browser_motion(click, attempted, &result);
        let effect = match result {
            Err(_) if attempted => {
                b.uncertain = true;
                b.revoke();
                self.r.dispatch_count = None;
                return Err(Fault::refuse("delivery_uncertain"));
            }
            other => other?,
        };
        require(attempted, "unjoined_effect")?;
        self.trace.acknowledged(self.r);
        b.refresh()?;
        require((b.geometry, b.control) == epoch, "stale_frame")?;
        b.control = next;
        if effect["kind"] == "unproved" {
            return Err(Fault::refuse(
                effect["reason"].as_str().unwrap_or("unjoined_effect"),
            ));
        }
        let expected = if click {
            "focused_control"
        } else {
            "field_value"
        };
        require(
            effect["kind"] == expected && effect["visible_sha256"].is_string(),
            "unjoined_effect",
        )?;
        let proved_ns = mono_ns();
        #[cfg(test)]
        if let Some(interpose) = AFTER_BROWSER_EDIT_PROOF.take() {
            interpose();
        }
        Ok((effect, Feedback::JoinedSince(proved_ns)))
    }

    fn send_program(
        &mut self,
        step: &Step,
        gesture: &Gesture,
        target: ProgramTarget<'_>,
        area: Rect,
    ) -> Result<Vec<u8>> {
        let b = &mut *self.b;
        let frame = current(b)?.frame_id.clone();
        let baseline = capture(b, area)?;
        let press = ProgramPress {
            window: self.window,
            area,
            pixels: &baseline,
            condition: step.precondition.as_ref(),
        };
        self.trace.input_ns = Some(mono_ns());
        let result = timed("dispatch_input", || {
            b.dispatch_checked(&frame, gesture, None, Some(target), None, Some(press))
        });
        if b.uncertain {
            self.r.dispatch_count = None;
        }
        self.r.motion = matches!(gesture, Gesture::Click(..)) && (result.is_ok() || b.uncertain);
        let (ack, _) = result?;
        if ack["frame_id"] != frame
            || ack["native"] != "checked_xtest"
            || ack["control_epoch"].as_u64() != self.r.epoch[0].checked_add(1)
        {
            b.uncertain = true;
            self.r.dispatch_count = None;
            return Err(Fault::refuse("delivery_uncertain"));
        }
        self.trace.acknowledged(self.r);
        // The checked write has acknowledged, but the delivery window may have closed.
        if self.window.check().is_err() {
            b.uncertain = true;
            return Err(Fault::refuse("delivery_uncertain"));
        }
        Ok(baseline)
    }

    fn program(&mut self, step: &Step, id: &str, owner: &Owner) -> Result<(Value, Feedback)> {
        let frame = &current(self.b)?.frame_id;
        let edit = self
            .b
            .program_edit
            .as_ref()
            .ok_or_else(|| Fault::refuse("ax_target_missing"))?;
        let (area, baseline, proof, witnessed) = if let Some(control) =
            edit.click(frame, &self.b.w, id).cloned()
        {
            let target = ax::Target::from(&control);
            let area = program_area(target.bounds)?;
            let mut independent = reader(self.b)?;
            let scope = ax_scope(self.b)?;
            let issued = independent.read(&scope, Some(&target), self.window.deadline())?;
            issued.admit(&target)?;
            let gesture = match &step.action {
                Command::Click {} => {
                    let (x, y) = control.point()?;
                    Gesture::Click(x, y)
                }
                Command::Key { keysym } => {
                    let keys = key(keysym)?;
                    require(
                        issued.focus.as_slice() == [target.object.as_str()] && keys == [0xff0d],
                        "ax_focus_changed",
                    )?;
                    Gesture::Chord(keys)
                }
                _ => return Err(Fault::refuse("unsupported_action")),
            };
            let mut watch = independent.watch(owner, scope, target.clone(), issued)?;
            let mut observed = ControlProbe(&mut watch);
            let (before, base) = self.window.observe(&mut observed)?;
            require(before.effect.is_none(), "unjoined_effect")?;
            let baseline =
                self.send_program(step, &gesture, ProgramTarget::Click(&control), area)?;
            observed.0.round_trip(Instant::now(), self.window)?;
            let (proof, post) = self.window.observe(&mut observed)?;
            require(
                base.generation == post.generation && post.sequence >= base.sequence,
                "event_order",
            )?;
            let signalled = post.sequence > base.sequence || proof.wake == ax::Wake::Event;
            let effect = proof
                .effect
                .ok_or_else(|| Fault::refuse("ax_effect_unavailable"))?;
            (
                area,
                baseline,
                json!({"kind":"control_state","effect":effect,"signalled":signalled}),
                Witnessed::Control {
                    target,
                    walk: Box::new(proof.walk),
                    signalled,
                },
            )
        } else {
            let before = edit
                .published(frame)
                .and_then(|r| r.as_ref().ok())
                .filter(|_| id == Editable::element_id(frame))
                .ok_or_else(|| Fault::refuse("ax_target_missing"))?
                .clone();
            let view = before.view("");
            let area = program_area(serde_json::from_value(view["bounds"].clone())?)?;
            let target = ProgramTarget::Editable(&before);
            let gesture = match &step.action {
                Command::Type { text }
                    if before.insertable() && crate::action::valid_text(text, false) =>
                {
                    Gesture::VisualText(text.clone())
                }
                Command::Key { keysym } => {
                    let keys = key(keysym)?;
                    require(
                        RasterEditable::has_key_readback(target, &keys),
                        "ax_effect_unavailable",
                    )?;
                    Gesture::Chord(keys)
                }
                _ => return Err(Fault::refuse("unsupported_action")),
            };
            let baseline = self.send_program(step, &gesture, target, area)?;
            let after = loop {
                self.window.check()?;
                let after = editable(self.b)?;
                require(before.object() == after.object(), "ax_editable_changed")?;
                let changed = match &gesture {
                    Gesture::VisualText(text) => before.proves_insert(&after, text),
                    Gesture::Chord(keys) => serde_json::from_value::<RasterEditable>(view.clone())?
                        .proves_key(&serde_json::from_value(after.view(""))?, keys),
                    _ => false,
                };
                if changed {
                    break after;
                }
                require(retry_poll(self.window.deadline()), "ax_value_unavailable")?;
            };
            let proof = json!({"kind":"editable","value_sha256":frame::digest(&serde_json::to_vec(&after.view(""))?)});
            (area, baseline, proof, Witnessed::Editor(Box::new(after)))
        };
        let local = Visible::verify(self.b, area, &baseline, &baseline, witnessed, self.window)?;
        Ok((proof, Feedback::Stable(local)))
    }
}

fn key(keysym: &str) -> Result<Vec<u32>> {
    serde_json::from_value::<Action>(json!({"kind":"key","keysym":keysym,"text":null,
        "x":null,"y":null,"ms":null,"element_id":null,"mark_id":null}))?
    .chord()
}

/// Navigation and keys retain the existing owned-browser dispatch, including
/// its hover checks and both button replies. The run imposes an additional
/// absolute deadline and takes a fresh local baseline after that hover.
pub(super) struct BrowserPress<'a, 'w> {
    window: &'a mut StepWindow<'w>,
    kind: Input,
    area: Rect,
    pressed: &'a mut Vec<u8>,
    moved: &'a mut bool,
    condition: Option<&'a Predicate>,
}

impl BrowserPress<'_, '_> {
    pub(super) fn check(&mut self) -> Result<()> {
        self.window.prepare_input(self.kind)?;
        Ok(())
    }

    pub(super) fn moved(&mut self) {
        *self.moved = true;
    }

    pub(super) fn before_send(&mut self, x: &X, w: &Witness) -> Result<()> {
        self.check()?;
        *self.pressed = x11::grabbed(x, || {
            require(
                x11::browser_surface(x, w)?.is_empty(),
                "stale_browser_target",
            )?;
            x11::focus(x, w.xid)?;
            if let Some(Predicate::Region {
                r#box: area,
                sha256,
            }) = self.condition
            {
                require(
                    frame::digest(&x11::captured_region(x, w, rect(*area)?)?) == *sha256,
                    "precondition_failed",
                )?;
            }
            x11::captured_region(x, w, rect(self.area)?)
        })?;
        self.check()
    }
}

struct Navigation {
    session: String,
    host: String,
    before: Witness,
    geometry: u64,
    effect: Value,
    area: Rect,
    cold: Vec<u8>,
    pressed: Vec<u8>,
    readback: BrowserRasterReadback,
}

impl Navigation {
    fn recapture(
        self,
        b: &mut Binding,
        window: &StepWindow<'_>,
        held: &mut Option<String>,
    ) -> Result<(Value, Visible)> {
        window.check()?;
        b.holder.ai()?;
        let expected = &self.effect["after_document_id"];
        require(
            b.grant.is_none() && !b.uncertain && b.w == self.before && b.geometry == self.geometry,
            "rotated_document",
        )?;
        // The native ACK can precede the compositor's first new page.
        // Start V1 only after grounding has actually seen the destination,
        // and bracket the proof with a second full, independent publication.
        let browser = b
            .owned_browser
            .as_mut()
            .ok_or_else(|| Fault::refuse("stale_browser_target"))?;
        let at = browser
            .publication
            .as_ref()
            .ok_or_else(|| Fault::refuse("stale_frame"))?;
        require(
            at.document_id == *expected
                && at.dialog.is_none()
                && at.popups.is_empty()
                && at.document.handoff_eligible(),
            "rotated_document",
        )?;
        owned_cdp_deadline(&mut browser.port)?;
        browser
            .port
            .check_owned_document(&browser.profile, &b.x, &b.w, &at.document)?;
        let local = Visible::verify(
            b,
            self.area,
            &self.cold,
            &self.pressed,
            Witnessed::Browser(Box::new(self.readback)),
            window,
        )?;
        let previous = b.sequence;
        let (meta, rgb) = b.capture(&self.session, &self.host).inspect_err(|_| {
            b.grant.take();
        })?;
        let id = meta["frame_id"]
            .as_str()
            .ok_or_else(|| Fault::refuse("invalid_frame"))?;
        *held = Some(id.to_owned());
        let f = current(b)?;
        require(
            f.session == self.session
                && f.host == self.host
                && f.frame_id == id
                && f.sequence > previous
                && b.w == self.before
                && b.geometry == self.geometry
                && f.sha256 == frame::digest(&rgb),
            "unjoined_effect",
        )?;
        let at = b
            .owned_browser
            .as_ref()
            .and_then(|v| v.publication.as_ref())
            .ok_or_else(|| Fault::refuse("stale_frame"))?;
        require(
            at.frame == id
                && at.document_id == *expected
                && at.dialog.is_none()
                && at.popups.is_empty()
                && at.document.handoff_eligible(),
            "rotated_document",
        )?;
        window.check()?;
        Ok((self.effect, local))
    }
}

impl Delivery<'_, '_> {
    fn browser_transition(
        &mut self,
        step: &Step,
        input: BrowserInput,
    ) -> Result<(Value, Feedback)> {
        let b = &mut *self.b;
        let issued = current(b)?;
        let (id, session, host) = (
            issued.frame_id.clone(),
            issued.session.clone(),
            issued.host.clone(),
        );
        let witness = b.w.clone();
        let geometry = b.geometry;
        b.browser_publication(&id)?;
        let browser = b
            .owned_browser
            .as_mut()
            .ok_or_else(|| Fault::refuse("stale_browser_target"))?;
        let at = browser
            .publication
            .as_ref()
            .filter(|v| v.frame == id)
            .ok_or_else(|| Fault::refuse("stale_frame"))?;
        let before_doc = at.document_id.clone();
        let field = at.field(input.target())?;
        let navigation = browser_input_cap(&input, Some(field)) == Input::Navigation.room();
        require(
            navigation == matches!(step.expect, Some(Expect::Document {})),
            "unsupported_expectation",
        )?;
        let kind = if navigation {
            Input::Navigation
        } else {
            Input::Browser
        };
        self.window.prepare_input(kind)?;
        let gesture = match &input {
            BrowserInput::Key { keysym, .. } => {
                let keys = key(keysym)?;
                require(
                    !matches!(keys.as_slice(), [0xffe3, 0x63 | 0x76]),
                    "unsupported_capability",
                )?;
                Gesture::Chord(keys)
            }
            BrowserInput::Click { .. } => {
                let [x, y] = field.center();
                Gesture::Click(
                    u16::try_from(x).map_err(Fault::runtime)?,
                    u16::try_from(y).map_err(Fault::runtime)?,
                )
            }
            _ => return Err(Fault::refuse("unsupported_action")),
        };
        let area = field_area(field)?;
        let fields = at
            .fields
            .as_deref()
            .ok_or_else(|| Fault::refuse("stale_browser_target"))?;
        owned_cdp_deadline(&mut browser.port)?;
        let readback = browser
            .port
            .prepare_raster_readback(
                &at.document,
                &b.w,
                fields,
                Some(fields),
                &gesture,
                rect(area)?,
            )?
            .ok_or_else(|| Fault::refuse("unsupported_expectation"))?;
        let cold = capture(b, area)?;
        let mut pressed = Vec::new();
        let press = BrowserPress {
            window: self.window,
            kind,
            area,
            pressed: &mut pressed,
            moved: &mut self.r.motion,
            condition: step.precondition.as_ref(),
        };
        self.trace.input_ns = Some(mono_ns());
        let result = b.browser_input_checked(&id, input, Some(press));
        if b.uncertain {
            self.r.dispatch_count = None;
        }
        let (ack, _) = result?;
        if ack["frame_id"] != id
            || ack["control_epoch"].as_u64() != self.r.epoch[0].checked_add(1)
            || ack["sequence"] != self.r.sequence[0]
        {
            self.r.dispatch_count = None;
            b.uncertain = true;
            return Err(Fault::refuse("delivery_uncertain"));
        }
        self.trace.acknowledged(self.r);
        #[cfg(test)]
        if let Some(interpose) = AFTER_BROWSER_TRANSITION_ACK.take() {
            interpose();
        }
        if self.window.check().is_err() {
            b.uncertain = true;
            return Err(Fault::refuse("delivery_uncertain"));
        }
        let effect = ack["effect"].clone();
        if effect["kind"] == "unproved" {
            return Err(Fault::refuse(
                effect["reason"].as_str().unwrap_or("unjoined_effect"),
            ));
        }
        if navigation {
            require(
                effect["kind"] == "document_changed"
                    && effect["before_document_id"] == before_doc
                    && effect["after_document_id"].is_string()
                    && effect["after_document_id"] != before_doc,
                "unjoined_effect",
            )?;
            let nav = Navigation {
                session,
                host,
                geometry,
                before: witness,
                effect: effect.clone(),
                area,
                cold,
                pressed,
                readback,
            };
            return Ok((effect, Feedback::Navigation(Box::new(nav))));
        }
        require(
            matches!(effect["kind"].as_str(), Some("field_key" | "modal_closed")),
            "unjoined_effect",
        )?;
        let witness = Witnessed::Browser(Box::new(readback));
        let proof = Visible::verify(b, area, &cold, &pressed, witness, self.window)?;
        Ok((effect, Feedback::Stable(proof)))
    }
}

/// Retain the reader's pre-input watermark as well as the independently
/// verified state. A scoped signal may have arrived before the post-ACK
/// probe was armed. A successful silent fallback alone proves no event.
struct ControlProbe<'w, 'a>(&'w mut ax::Watch<'a>);

impl Source for ControlProbe<'_, '_> {
    type Output = (ax::Proof, Stamp);
    fn arm(&mut self, w: &StepWindow<'_>) -> Result<()> {
        self.0.arm(w)
    }
    fn drain(&mut self, w: &StepWindow<'_>) -> Result<()> {
        self.0.drain(w)
    }
    fn fence(&mut self, w: &StepWindow<'_>) -> Result<()> {
        self.0.fence(w)
    }
    fn probe(&mut self, baseline: &Watermark, w: &StepWindow<'_>) -> Result<Probe<Self::Output>> {
        let at = baseline
            .stamp(Transport::Atspi)
            .ok_or_else(|| Fault::refuse("event_order"))?;
        Ok(match self.0.probe(baseline, w)? {
            Probe::Ready(proof) => Probe::Ready((proof, at)),
            Probe::Silent => Probe::Silent,
            Probe::At(end) => Probe::At(end),
        })
    }
}
