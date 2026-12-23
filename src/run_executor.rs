//! Resident GUI runs. A job snapshots the authenticated binding, then waits
//! and executes without holding the service lock. Only the journal can turn
//! a step into a returned success or a successor into input authority.
use super::*;
#[cfg(test)]
use crate::action::run_journal::{InFlight, overlap::Overlap};
use crate::{
    action::{
        mono_ns,
        run_journal::{JournalTiming, Run, RunAdmission, RunScope},
    },
    atspi::run_ax as ax,
    cdp::{
        RunField, browser_edit_key,
        page_wait::{Anchor, Progress, Want},
    },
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
use run_protocol::skills::{Invocation, Review, Scope as SkillScope};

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

    // ID-only replay validates the sealed step identities in this job's
    // principal, incarnation and session. A pending snapshot may contain
    // only successful receipts, so matching its prefix alone is insufficient.
    fn check_predecessor(&self, chain: &run_protocol::Chain) -> Result<()> {
        let query = Request::Rejoin {
            schema: run_protocol::RequestSchema::V1,
            run_id: chain.run_id.clone(),
        };
        let predecessor = self.lookup(&query.encode()?)?;
        require(
            predecessor.status == run_protocol::RunStatus::Completed
                && predecessor.stop_index.is_none()
                && predecessor.receipts.len() == usize::from(predecessor.verified_prefix)
                && predecessor.receipts.iter().all(|r| {
                    matches!(r.status, Settled | Passed) && r.custody == Custody::Released
                }),
            "incomplete_predecessor",
        )?;
        require(
            predecessor.verified_prefix == chain.verified_prefix,
            "invalid_prefix",
        )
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
        self.execute_inner(
            bytes,
            published,
            queued,
            None,
            #[cfg(test)]
            None,
        )
    }

    /// The resident supplies the review and authenticated current scope.
    /// No trigger, page, or untrusted wire field can provide either one.
    pub fn execute_skill(
        &self,
        bytes: &[u8],
        published: Option<Published<'_>>,
        review: &Review,
        scope: &SkillScope,
        queued: impl FnOnce(Control),
    ) -> Result<Report> {
        let call = Invocation::decode(bytes)?;
        let prior = match self.lookup(&call.rejoin()?) {
            Ok(reply) => Some(reply),
            Err(e) if e.code == "unknown_run" => None,
            Err(e) => return Err(e),
        };
        let original = call.context().to_owned();
        let (body, context) = review.expand(call).map_err(|e| {
            if prior.is_some() {
                Fault::refuse("run_body_changed")
            } else {
                e
            }
        })?;
        if prior.is_some() {
            // The journal compares the full normalized expansion, even after
            // withdrawal. Neither a grant nor renewed trust is needed to read.
            return self.lookup(&body).map(Report::replay);
        }
        let mut live = published.ok_or_else(|| Fault::refuse("holder_required"))?;
        require(
            original == live.observed.context && original == live.frame_id,
            "invalid_context",
        )?;
        review.qualification(scope)?;
        live.observed.context = &context;
        self.execute_inner(
            &body,
            Some(live),
            queued,
            Some((review, scope)),
            #[cfg(test)]
            None,
        )
    }

    fn execute_inner(
        &self,
        bytes: &[u8],
        published: Option<Published<'_>>,
        queued: impl FnOnce(Control),
        skill: Option<(&Review, &SkillScope)>,
        #[cfg(test)] trigger: Option<&standing::Gate<'_>>,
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
        let skill_control = skill.map(|_| ticket.control());
        #[cfg(test)]
        let trigger_control = trigger.map(|_| ticket.control());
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
        #[cfg(test)]
        let _consent = trigger
            .zip(trigger_control)
            .map(|(gate, c)| gate.attach(c))
            .transpose()?;
        let _registration = skill
            .zip(skill_control)
            .map(|((review, scope), control)| review.attach(scope, control))
            .transpose()?;
        let review = skill.map(|(review, _)| review);
        // Only a new claim depends on the predecessor. Its terminal is
        // immutable and conveys no grant or observation to this writer.
        if let Some(chain) = &plan.chain {
            self.check_predecessor(chain)?;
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
        // The Lab's one-shot opt-in names one admitted body. The reader and
        // custody for its liveness observer outlive the executor below.
        #[cfg(test)]
        let (selected, reader, receiver, custody) = (
            b.dead.overlap_select.take(),
            Arc::clone(&b.x),
            b.w.clone(),
            b.program.as_ref().map(|p| p.display.clone()),
        );
        // H2 is its own one-shot opt-in. Its Lab record holds the open
        // predecessor and the staged successor: two intents.
        #[cfg(test)]
        let (selected, h2) = match b.dead.h2_select.take() {
            Some(digest) => (Some((digest, H2_DEPTH)), true),
            None => (selected, false),
        };
        // H0 is a one-shot opt-in on the ordinary serial schedule, never
        // beside the overlap or H2 lane. Its lane and rest tracker end with
        // this call on every exit.
        #[cfg(test)]
        let mut b = H0Scope::enter(&mut b, selected.is_none(), &claim.plan_digest);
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
        #[cfg(test)]
        if let Some(gate) = trigger {
            gate.reserve(&claim)?;
            if let Some(interrupt) = standing::AFTER_RESERVE.take() {
                interrupt()?;
            }
            first.check()?;
            gate.check()?;
        }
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
            #[cfg(test)]
            trigger,
            review,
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
            #[cfg(test)]
            lab: None,
            #[cfg(test)]
            presses: LATER_PRESSES.take(),
        };
        #[cfg(test)]
        if let Some((digest, depth)) = selected
            && digest == claim.plan_digest
        {
            let liveness = x11::WmPing::new(&reader, &receiver, move || {
                let display = custody
                    .as_deref()
                    .ok_or_else(|| Fault::refuse("ping_unavailable"))?;
                deadline_display_lock(display)?.observe_display()
            });
            executor.lab = Lab::open(
                &self.ledger,
                self.scope(),
                &plan,
                &claim.plan_digest,
                depth,
                executor.grounding.binding,
                Box::new(liveness),
            )?;
            if let Some(lab) = &mut executor.lab {
                lab.h2 = h2;
            }
        }
        #[cfg(test)]
        let mut lane = executor.lab.as_ref().map(|lab| OverlapScheduler {
            claim: &claim,
            observation_end: live.observation_end,
            provider_end: live.provider_end,
            first_end: scheduler.first_end,
            max_in_flight: lab.record.max_in_flight(),
            h2: lab.h2,
            decisions: Vec::new(),
        });
        #[cfg(test)]
        let outcome = match &mut lane {
            Some(lane) => lane.run(&mut writer, &plan, &mut executor),
            None => scheduler.run(&mut writer, &plan, &mut executor),
        };
        #[cfg(not(test))]
        let outcome = scheduler.run(&mut writer, &plan, &mut executor);
        if let Err(fault) = outcome
            && !executor.failed_barrier
        {
            // Cancellation/deadline between steps cannot leave a permanent
            // PENDING prefix. Commit an explicit no-send at the next ordinal.
            #[cfg(not(test))]
            let (i, stopped) = (executor.trace.len(), false);
            // Every lane ordinal already sent keeps its own factual terminal.
            #[cfg(test)]
            let (i, stopped) = executor
                .abort_lane(&fault)?
                .unwrap_or((executor.trace.len(), false));
            if stopped {
                // The lane's own stop is already the public one.
            } else if let Some(step) = plan.steps.get(i) {
                executor.stop_before(i as u8, step, fault)?;
            } else {
                return Err(fault);
            }
        }
        #[cfg(test)]
        let lab = executor.lab_report(lane.map(|lane| lane.decisions));
        let failed = executor.failed_barrier;
        if failed && let Some(review) = review {
            review.quarantine();
        }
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
        #[cfg(test)]
        b.end();
        #[cfg(test)]
        if let Some(mut report) = lab {
            // Read back what a later rejoin will read: the durable facts.
            report["journal"] = json!(self.ledger.overlap_evidence(self.scope(), &plan.run_id)?);
            OVERLAP_REPORT.set(Some(report));
        }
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
            let success = receipt.goes_on();
            if success {
                require(
                    (receipt.status == Passed) == step.is_read()
                        && receipt.proved() != matches!(step.expect, Some(Expect::Delivery {}))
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
    #[cfg(test)]
    trigger: Option<&'a standing::Gate<'a>>,
    review: Option<&'a Review>,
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
    #[cfg(test)]
    lab: Option<Box<Lab<'a>>>,
    #[cfg(test)]
    presses: bool,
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
    // A read that stops after its match reports no match.
    r.matched = None;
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
    } else if !r.delivered()
        && (r.proposal_id.is_none() || r.wait_outcome.as_deref() == Some("unmet"))
    {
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
    bound["native_outcome"] = json!("delivered");
    bound["wait_outcome"] = json!("verified");
    bound["custody"] = json!(Custody::Released);
    bound["dispatch_count"] = Value::Null;
    require(
        serde_json::to_vec(&bound)?.len() <= run_protocol::MAX_RECEIPT_BYTES,
        "receipt_too_large",
    )
}

/// The inputs a Run may send to a screen that nobody has looked at yet: focus
/// a text field, type into it or use an editing key, each read back. Every
/// other input is a press. It can send, pay, delete or overwrite, so it is only
/// sent as the first step. A form can take Enter as its submit, even in a text
/// area, and a letter can be a shortcut where no named field receives it.
fn edits_text(step: &Step) -> bool {
    match (&step.action, &step.expect) {
        (Command::Click {}, Some(Expect::State {}))
        | (Command::Type { .. }, Some(Expect::Value {})) => true,
        (Command::Key { keysym }, Some(Expect::State {})) => browser_edit_key(keysym),
        _ => false,
    }
}

/// Whether the live target is a text field. A drop-down or slider is not: a
/// page can submit when its value changes.
fn holds_text(b: &Binding, id: &str) -> bool {
    match &b.owned_browser {
        Some(browser) => browser
            .publication
            .as_ref()
            .and_then(|at| at.field(id).ok())
            .is_some_and(|field| field.text_receiver().is_some()),
        None => matches!(Subject::from_binding(b, id), Ok(Subject::Editor(_))),
    }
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

    /// `later` marks a step behind the first one, which may not be a press.
    fn prepare<'s>(
        &mut self,
        step: &'s Step,
        proposal: Option<&str>,
        window: &StepWindow<'_>,
        later: bool,
    ) -> Result<Ready<'s>> {
        if let Some(error) = self.stop.take() {
            return Err(error);
        }
        let later = later && !step.is_read() && !matches!(step.action, Command::Scroll { .. });
        require(!later || edits_text(step), "look_first")?;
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
                Some(
                    Predicate::Region { .. }
                        | Predicate::Appears { .. }
                        | Predicate::TextStable { .. }
                )
            )
        {
            Ok(Ready::Region)
        } else {
            // `standpoint_propose` refuses LF on the AT-SPI editable. Refuse it
            // before the live guards so caret paint cannot change the reason.
            require(
                self.route != Route::Atspi
                    || !matches!(&step.action, Command::Type { text } if text.contains('\n')),
                "multiline_text_use_one_key_visible_per_call",
            )?;
            let guard = run.semantic(step, window)?;
            require(!later || holds_text(run.binding, guard.id()), "look_first")?;
            Ok(Ready::Semantic(Box::new(guard)))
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
        let later = index > 0;
        #[cfg(test)]
        let later = later && !self.presses;
        let mut replacement = None;
        let mut raster = None;
        let mut handover = None;
        let last = usize::from(index) + 1 == self.journal.plan().steps.len();
        let ready = with_child_deadline(window.deadline(), || match local.as_ref() {
            Ok(mapped) => {
                let step = mapped.as_ref().unwrap_or(step);
                self.prepare(step, proposal.as_deref(), window, later)
            }
            Err(error) => Err(error.clone()),
        });
        let visual = matches!(step.expect, Some(Expect::Region { .. }));
        let region_read = matches!(ready, Ok(Ready::Region));
        let page_read = page_wait(step).is_some();
        let mut trace = StepTrace::new(
            index,
            if visual || region_read && !page_read {
                Route::Visual
            } else {
                self.route
            },
        );
        let run = &mut self.grounding;
        let (epoch, seq) = (run.binding.control, run.binding.sequence);
        trace.frame_id = run.binding.grant.as_ref().map(|g| g.0.clone());
        let review = self.review;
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
                    handover: &mut handover,
                    last,
                };
                let result = with_child_deadline(action.window.deadline(), || {
                    reserve(action.r)?;
                    action.window.check()?;
                    #[cfg(test)]
                    if let Some(gate) = self.trigger {
                        gate.check()?;
                    }
                    let _send = review.map(Review::handoff).transpose()?;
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
                        r.custody = Custody::Released;
                        (r.status, r.reason) = if r.delivered() {
                            (Unproved, "effect_unproved".into())
                        } else if step.is_read() {
                            (Passed, "verified".into())
                        } else {
                            (Settled, "verified".into())
                        };
                    }
                    Err(fault) => {
                        stop(
                            r,
                            &fault,
                            run.binding.uncertain || r.dispatch_count.is_none(),
                        );
                    }
                }
                if let Some(review) = review
                    && (matches!(r.status, Unproved | Deviated | InputUncertain)
                        || matches!(
                            r.reason.as_str(),
                            "ambiguous_target"
                                | "stale_target"
                                | "stale_browser_target"
                                | "rotated_document"
                                | "stale_region"
                        ))
                {
                    review.quarantine();
                }
                if r.dispatch_count == Some(0) && !r.motion {
                    trace.input_ns = None;
                }
                Ok(())
            });
        if committed.is_err()
            && let Some(review) = review
        {
            review.quarantine();
        }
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
        } else if !region_read && receipt.goes_on() {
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
                Err(error) => self.stop = Some(handover.unwrap_or(error)),
            }
        }
        #[cfg(test)]
        tests::interpose(&AFTER_STEP);
        Ok(receipt)
    }
}

// ---------------------------------------------------------------------
// Isolated Lab builds only. S1 stays off in release: the request fields
// remain `unsupported` there and none of this is compiled. A Lab test opts
// one admitted plan digest into an overlapped lane of depth 2 to 4.
// ---------------------------------------------------------------------

/// What a lane ordinal is waiting for. The serial executor never returns one.
#[cfg(test)]
pub enum Overlapped {
    /// Checked press and ACK. `anchored` is a validated F that still stands
    /// on a step that entered the window with erratum 2 evidence.
    Pending {
        anchored: bool,
        closed: Option<&'static str>,
        end: Instant,
    },
    /// Its own terminal is durable. The public record waits for its turn.
    Sealed,
    /// Returned once, in ordinal order. `public` is false beyond a stop.
    Terminal { receipt: Box<Receipt>, public: bool },
    /// Nothing was sent: a proved no-send or no input at all. Only the
    /// ordinary serial route may attempt this ordinal again.
    Withdrawn,
    /// H2: this ordinal's one checked motion is recorded and nothing is
    /// pressed. Its press waits for the predecessor's public terminal,
    /// inside this original deadline.
    Staged { end: Instant },
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Admit {
    Lane,
    Serial,
    Wait(&'static str),
    /// H2: motion only, next to the one open predecessor.
    Stage,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug)]
pub(super) struct InLane {
    pub index: usize,
    /// False for an ordinal whose own terminal is already durable.
    pub open: bool,
    pub anchored: bool,
    pub end: Option<Instant>,
}

/// An independent raster click on a declared point with a region proof and
/// no dependency on any other result.
#[cfg(test)]
pub(super) fn overlap_shape(step: &Step) -> Option<((u32, u32), Rect)> {
    match (&step.action, &step.target, &step.expect) {
        (Command::ClickAt {}, Some(Locator::Point { x, y }), Some(Expect::Region { r#box }))
            if step.independent == Some(true)
                && step.precondition.is_none()
                && step.wait_until.is_none() =>
        {
            Some(((*x, *y), *r#box))
        }
        _ => None,
    }
}

/// Lane admission for the next ordinal, in the order the brief names the
/// conditions. Reads and dependent steps are barriers: they wait for an
/// empty lane and then run on the serial route.
#[cfg(test)]
pub(super) fn admit(
    plan: &Plan,
    next: usize,
    lane: &[InLane],
    max_in_flight: u8,
    serial: bool,
    closed: Option<&'static str>,
) -> Admit {
    let shape = (!serial && closed.is_none())
        .then(|| overlap_shape(&plan.steps[next]))
        .flatten();
    if lane.is_empty() {
        return if shape.is_some() {
            Admit::Lane
        } else {
            Admit::Serial
        };
    }
    let Some((point, region)) = shape else {
        return Admit::Wait(if closed.is_some() {
            "overlap_closed"
        } else {
            "overlap_barrier"
        });
    };
    let depth = usize::from(max_in_flight);
    let open = || lane.iter().filter(|o| o.open);
    if open().any(|o| !o.anchored) {
        return Admit::Wait("overlap_unanchored");
    }
    if open().count() >= depth {
        return Admit::Wait("overlap_occupancy");
    }
    // A newer completed slot frees capacity, never distance.
    if open()
        .next()
        .is_some_and(|oldest| next - oldest.index >= depth)
    {
        return Admit::Wait("overlap_distance");
    }
    for other in open() {
        let Some((at, held)) = overlap_shape(&plan.steps[other.index]) else {
            return Admit::Wait("overlap_barrier");
        };
        if region.x < held.x + held.w
            && held.x < region.x + region.w
            && region.y < held.y + held.h
            && held.y < region.y + region.h
        {
            return Admit::Wait("overlap_region");
        }
        if point.0.abs_diff(at.0) < overlap::POINT_GAP
            && point.1.abs_diff(at.1) < overlap::POINT_GAP
        {
            return Admit::Wait("overlap_point_gap");
        }
    }
    Admit::Lane
}

/// The Lab record's depth under H2: the open predecessor and the staged
/// successor. No second press is ever in flight.
#[cfg(test)]
pub(super) const H2_DEPTH: u8 = 2;

/// H2 admission for the next ordinal. With nothing open the head takes the
/// ordinary guarded dispatch. Next to one open predecessor whose validated F
/// stands, an independent raster click may take its motion and nothing
/// else. Everything else waits for the predecessor's public terminal.
#[cfg(test)]
pub(super) fn h2_admit(
    plan: &Plan,
    next: usize,
    head: Option<InLane>,
    serial: bool,
    closed: Option<&'static str>,
) -> Admit {
    let shape = (!serial && closed.is_none())
        .then(|| overlap_shape(&plan.steps[next]))
        .flatten();
    let Some(head) = head else {
        return if shape.is_some() {
            Admit::Lane
        } else {
            Admit::Serial
        };
    };
    let Some((point, region)) = shape else {
        return Admit::Wait(if closed.is_some() {
            "overlap_closed"
        } else {
            "overlap_barrier"
        });
    };
    if !head.open || next != head.index + 1 {
        return Admit::Wait("h2_predecessor");
    }
    if !head.anchored {
        return Admit::Wait("overlap_unanchored");
    }
    let Some((at, held)) = overlap_shape(&plan.steps[head.index]) else {
        return Admit::Wait("overlap_barrier");
    };
    if region.x < held.x + held.w
        && held.x < region.x + region.w
        && region.y < held.y + held.h
        && held.y < region.y + region.h
    {
        return Admit::Wait("overlap_region");
    }
    if point.0.abs_diff(at.0) < overlap::POINT_GAP && point.1.abs_diff(at.1) < overlap::POINT_GAP {
        return Admit::Wait("overlap_point_gap");
    }
    Admit::Stage
}

#[cfg(test)]
pub(super) struct OverlapScheduler<'a> {
    pub claim: &'a run_protocol::Claim,
    pub observation_end: Instant,
    pub provider_end: Instant,
    pub first_end: Instant,
    pub max_in_flight: u8,
    /// The H2-only schedule: one press in flight, one staged motion.
    pub h2: bool,
    /// Every change of the admission decision, witnessed in order.
    pub decisions: Vec<Value>,
}

#[cfg(test)]
impl OverlapScheduler<'_> {
    // The window in which an ordinal is dispatched, as the serial schedule
    // cuts it.
    fn dispatch_cut(&self, index: usize) -> Instant {
        if index == 0 {
            self.first_end.min(self.provider_end)
        } else {
            self.provider_end
        }
    }

    // A later window for an ordinal already sent. Keep its original deadline
    // while that is ahead. At or past it the executor still needs one live
    // window to seal the factual outcome. That window carries a fresh local
    // timeout, so lane_poll never samples, asks the application or settles
    // in it: see the ordinal's own deadline there.
    fn poll_cut(&self, end: Option<Instant>) -> Instant {
        match end {
            Some(end) if Instant::now() + Duration::from_millis(20) < end => {
                self.provider_end.min(end)
            }
            _ => self.provider_end,
        }
    }

    fn note(&mut self, next: usize, decision: Admit, lane: &[InLane]) {
        let decision = match decision {
            Admit::Lane => "lane",
            Admit::Serial => "serial",
            Admit::Wait(reason) => reason,
            Admit::Stage => "stage",
        };
        if self
            .decisions
            .last()
            .is_some_and(|last| last["index"] == next && last["decision"] == decision)
        {
            return;
        }
        let open: Vec<_> = lane.iter().filter(|o| o.open).map(|o| o.index).collect();
        let sealed: Vec<_> = lane.iter().filter(|o| !o.open).map(|o| o.index).collect();
        self.decisions
            .push(json!({"event":"admit","index":next,"decision":decision,
            "open":open,"sealed":sealed,"max_in_flight":self.max_in_flight,"mono_ns":mono_ns()}));
    }

    fn accept(
        &self,
        plan: &Plan,
        index: usize,
        receipt: Receipt,
        out: &mut Vec<Receipt>,
    ) -> Result<bool> {
        let step = &plan.steps[index];
        receipt.encode()?;
        require(
            usize::from(receipt.index) == index
                && index == out.len()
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
                    && receipt
                        .proposal_id
                        .as_ref()
                        .is_none_or(|id| !out.iter().any(|r| r.proposal_id.as_ref() == Some(id)))
                    && (step.wait_until.is_none()
                        || receipt.wait_outcome.as_deref() == Some("verified")),
                "receipt_mismatch",
            )?;
        }
        out.push(receipt);
        Ok(success)
    }
}

#[cfg(test)]
impl SettlementScheduler<Overlapped> for OverlapScheduler<'_> {
    fn run(
        &mut self,
        writer: &mut Writer,
        plan: &Plan,
        executor: &mut dyn StepExecutor<Overlapped>,
    ) -> Result<Vec<Receipt>> {
        let mut request = serde_json::to_value(plan)?;
        request["mode"] = json!("execute");
        run_protocol::admit(
            &serde_json::to_vec(&request)?,
            &self.claim.binding,
            Some(self.claim),
            None,
        )?;
        if self.h2 {
            return self.run_h2(writer, plan, executor);
        }
        let steps = &plan.steps;
        let mut out: Vec<Receipt> = Vec::with_capacity(steps.len());
        let mut lane: Vec<InLane> = Vec::new();
        let mut serial = HashSet::new();
        let (mut next, mut stopped, mut closed) = (0, false, None);
        loop {
            // One pass over the lane in ordinal order. The oldest open
            // ordinal takes the shared whole-window sample. Only the front
            // can reach the public record.
            let mut at = 0;
            while at < lane.len() {
                let slot = lane[at];
                let step = &steps[slot.index];
                let mut window =
                    writer.step(step, self.observation_end, self.poll_cut(slot.end))?;
                match executor.execute(slot.index as u8, step, &mut window)? {
                    Overlapped::Pending {
                        anchored,
                        closed: reason,
                        end,
                    } => {
                        lane[at] = InLane {
                            anchored,
                            end: Some(end),
                            ..slot
                        };
                        closed = closed.or(reason);
                        at += 1;
                    }
                    Overlapped::Sealed => {
                        lane[at].open = false;
                        at += 1;
                    }
                    Overlapped::Terminal { receipt, public } => {
                        require(at == 0, "event_order")?;
                        lane.remove(0);
                        if public {
                            stopped |= !self.accept(plan, slot.index, *receipt, &mut out)?;
                        }
                    }
                    Overlapped::Withdrawn | Overlapped::Staged { .. } => {
                        return Err(Fault::refuse("event_order"));
                    }
                }
            }
            // A stop closes admission at once. What was sent still drains.
            if stopped || next == steps.len() {
                if lane.is_empty() {
                    break;
                }
                continue;
            }
            let decision = admit(
                plan,
                next,
                &lane,
                self.max_in_flight,
                serial.contains(&next),
                closed,
            );
            self.note(next, decision, &lane);
            if let Admit::Wait(_) = decision {
                continue;
            }
            let step = &steps[next];
            let mut window = writer.step(step, self.observation_end, self.dispatch_cut(next))?;
            match executor.execute(next as u8, step, &mut window)? {
                Overlapped::Pending {
                    anchored,
                    closed: reason,
                    end,
                } => {
                    lane.push(InLane {
                        index: next,
                        open: true,
                        anchored,
                        end: Some(end),
                    });
                    closed = closed.or(reason);
                    next += 1;
                }
                Overlapped::Sealed => {
                    lane.push(InLane {
                        index: next,
                        open: false,
                        anchored: false,
                        end: None,
                    });
                    next += 1;
                }
                Overlapped::Terminal { receipt, public } => {
                    require(public && lane.is_empty(), "event_order")?;
                    stopped |= !self.accept(plan, next, *receipt, &mut out)?;
                    next += 1;
                }
                Overlapped::Withdrawn => require(serial.insert(next), "event_order")?,
                Overlapped::Staged { .. } => return Err(Fault::refuse("event_order")),
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
impl OverlapScheduler<'_> {
    /// H2 only. One ordinal's proof is open at a time. Once its validated F
    /// stands the next ordinal may take its motion, and that is all it
    /// takes: the executor presses it only after the predecessor's verified
    /// terminal is in the public record, or retires the move.
    fn run_h2(
        &mut self,
        writer: &mut Writer,
        plan: &Plan,
        executor: &mut dyn StepExecutor<Overlapped>,
    ) -> Result<Vec<Receipt>> {
        let steps = &plan.steps;
        let mut out: Vec<Receipt> = Vec::with_capacity(steps.len());
        let mut head: Option<InLane> = None;
        let mut staged: Option<(usize, Instant)> = None;
        let mut serial = HashSet::new();
        let (mut next, mut stopped, mut closed) = (0, false, None);
        loop {
            if let Some(slot) = head {
                let step = &steps[slot.index];
                let mut window =
                    writer.step(step, self.observation_end, self.poll_cut(slot.end))?;
                match executor.execute(slot.index as u8, step, &mut window)? {
                    Overlapped::Pending {
                        anchored,
                        closed: reason,
                        end,
                    } => {
                        head = Some(InLane {
                            anchored,
                            end: Some(end),
                            ..slot
                        });
                        closed = closed.or(reason);
                    }
                    Overlapped::Terminal { receipt, public } => {
                        head = None;
                        if public {
                            stopped |= !self.accept(plan, slot.index, *receipt, &mut out)?;
                        }
                    }
                    _ => return Err(Fault::refuse("event_order")),
                }
            }
            if let Some((index, end)) = staged {
                // Its original deadline stays the cut of every later window.
                let step = &steps[index];
                let mut window =
                    writer.step(step, self.observation_end, self.poll_cut(Some(end)))?;
                match executor.execute(index as u8, step, &mut window)? {
                    Overlapped::Staged { .. } => continue,
                    Overlapped::Pending {
                        anchored,
                        closed: reason,
                        end,
                    } => {
                        require(head.is_none(), "event_order")?;
                        head = Some(InLane {
                            index,
                            open: true,
                            anchored,
                            end: Some(end),
                        });
                        closed = closed.or(reason);
                        next = index + 1;
                    }
                    Overlapped::Terminal { receipt, public } => {
                        require(public && head.is_none(), "event_order")?;
                        stopped |= !self.accept(plan, index, *receipt, &mut out)?;
                        next = index + 1;
                    }
                    // Retired unsent. Only the serial route may attempt it.
                    Overlapped::Withdrawn => require(serial.insert(index), "event_order")?,
                    Overlapped::Sealed => return Err(Fault::refuse("event_order")),
                }
                staged = None;
                continue;
            }
            if stopped || next == steps.len() {
                if head.is_none() {
                    break;
                }
                continue;
            }
            let decision = h2_admit(plan, next, head, serial.contains(&next), closed);
            self.note(next, decision, head.as_slice());
            if let Admit::Wait(_) = decision {
                continue;
            }
            let step = &steps[next];
            let mut window = writer.step(step, self.observation_end, self.dispatch_cut(next))?;
            match executor.execute(next as u8, step, &mut window)? {
                Overlapped::Staged { end } => {
                    require(decision == Admit::Stage, "event_order")?;
                    staged = Some((next, end));
                }
                Overlapped::Pending {
                    anchored,
                    closed: reason,
                    end,
                } => {
                    require(head.is_none(), "event_order")?;
                    head = Some(InLane {
                        index: next,
                        open: true,
                        anchored,
                        end: Some(end),
                    });
                    closed = closed.or(reason);
                    next += 1;
                }
                Overlapped::Terminal { receipt, public } => {
                    require(public && head.is_none(), "event_order")?;
                    stopped |= !self.accept(plan, next, *receipt, &mut out)?;
                    next += 1;
                }
                Overlapped::Withdrawn => require(serial.insert(next), "event_order")?,
                Overlapped::Sealed => return Err(Fault::refuse("event_order")),
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
struct Sent<'a> {
    index: u8,
    proposal: String,
    region: Rect,
    receipt: Receipt,
    trace: StepTrace,
    start: Instant,
    // The public record's intent, when this ordinal opened it before input.
    flight: Option<InFlight<'a>>,
    sealed: bool,
}

/// One writer and one Lab record for the whole run. `sent` holds every lane
/// ordinal that is pressed or sealed, in ordinal order.
#[cfg(test)]
struct Lab<'a> {
    lane: overlap::Lane,
    record: Overlap<'a>,
    liveness: Box<dyn AppLiveness + 'a>,
    session: String,
    host: String,
    sent: Vec<Sent<'a>>,
    serial: HashSet<u8>,
    // Receipts in the public record, and whether one of them is its stop.
    public: usize,
    stopped: bool,
    outside: Vec<Value>,
    // A lane input spent the grounding publication.
    stale: bool,
    // The H2-only schedule, and its one staged successor.
    h2: bool,
    staged: Option<Staged<'a>>,
}

/// H2: an ordinal whose single checked motion is real and whose press has
/// not been attempted. `entry` holds its exact issued intent and the
/// provisional receipt of the Lab record. `held` is spent by one resume.
#[cfg(test)]
struct Staged<'a> {
    entry: Sent<'a>,
    /// The deadline of the window that authorized the motion.
    end: Instant,
    held: Box<h2::Move>,
}

#[cfg(test)]
impl<'a> Lab<'a> {
    #[allow(clippy::too_many_arguments)]
    fn open(
        ledger: &'a Ledger,
        scope: RunScope<'_>,
        plan: &Plan,
        plan_digest: &str,
        depth: u8,
        b: &mut Binding,
        liveness: Box<dyn AppLiveness + 'a>,
    ) -> Result<Option<Box<Self>>> {
        // None of these refusals is a fault: the plan stays on the serial
        // schedule, as it does without any opt-in.
        if !overlap_depths().contains(&depth) {
            return Ok(None);
        }
        let Some(lane) = overlap::Lane::arm(b)? else {
            return Ok(None);
        };
        let Some(record) = ledger.admit_overlap(scope, plan, plan_digest, depth)? else {
            overlap::Lane::disarm(b);
            return Ok(None);
        };
        Ok(Some(Box::new(Self {
            lane,
            record,
            liveness,
            session: scope.session.to_owned(),
            host: scope.incarnation.to_owned(),
            sent: Vec::new(),
            serial: HashSet::new(),
            public: 0,
            stopped: false,
            outside: Vec::new(),
            stale: false,
            h2: false,
            staged: None,
        })))
    }
}

#[cfg(test)]
fn overlap_depths() -> std::ops::RangeInclusive<u8> {
    crate::action::run_journal::overlap::DEPTHS
}

#[cfg(test)]
impl<'a> GuiExecutor<'a, '_> {
    fn lab(&mut self) -> Result<&mut Lab<'a>> {
        self.lab
            .as_deref_mut()
            .ok_or_else(|| Fault::refuse("unsupported"))
    }

    fn barrier_failed(&mut self, error: Fault) -> Fault {
        self.failed_barrier = true;
        self.fence();
        error
    }

    /// Dispatch one lane ordinal: fresh grounding after the previous ACK,
    /// both intents synced before any motion, the same guards under the
    /// grab, then the checked ACK. Its proof stays open in the window.
    fn lane_dispatch(
        &mut self,
        index: u8,
        step: &Step,
        window: &mut StepWindow<'_>,
    ) -> Result<Overlapped> {
        let start = Instant::now();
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
        overlap_cut("ground", index);
        if self.lab()?.stale {
            if self.grounding.reground(window).is_err() {
                // Nothing was journaled or sent. The serial route grounds
                // again and reports whatever it then finds.
                window.check()?;
                self.lab()?.serial.insert(index);
                return Ok(Overlapped::Withdrawn);
            }
            self.lab()?.stale = false;
        }
        let proposal = token()?;
        let ready = with_child_deadline(window.deadline(), || {
            self.prepare(step, Some(&proposal), window, false)
        });
        let Ok(Ready::Visual(guard, p, _)) = ready else {
            // Nothing was journaled or sent. Stale grounding is not a stop.
            window.check()?;
            let lab = self.lab()?;
            lab.stale = true;
            lab.serial.insert(index);
            return Ok(Overlapped::Withdrawn);
        };
        let Some((_, region)) = overlap_shape(step) else {
            return Err(Fault::refuse("unsupported_action"));
        };
        // With no proof open the lane starts over from this publication,
        // before anything is journaled. A lane that lost its ordered
        // evidence takes no input at all: the serial route runs this step.
        let lab = self
            .lab
            .as_deref_mut()
            .ok_or_else(|| Fault::refuse("unsupported"))?;
        let rejoined = with_child_deadline(window.deadline(), || {
            lab.lane.rejoin(self.grounding.binding)
        });
        if rejoined.is_err() || lab.lane.closed().is_some() {
            window.check()?;
            lab.stale = true;
            lab.serial.insert(index);
            return Ok(Overlapped::Withdrawn);
        }
        let b = &*self.grounding.binding;
        let (epoch, sequence) = (b.control, b.sequence);
        let frame_id = b.grant.as_ref().map(|g| g.0.clone());
        let head = self.lab()?.sent.is_empty();
        // The public record stays single-intent: only the head opens it
        // before input. A later ordinal's durable intent is the Lab's.
        let flight = if head {
            match self.journal.begin(index, Some(&proposal), epoch, sequence) {
                Ok((_, flight)) => Some(flight),
                Err(error) => return Err(self.barrier_failed(error)),
            }
        } else {
            None
        };
        if let Err(error) = self.lab()?.record.intent(index, &proposal, epoch, sequence) {
            return Err(self.barrier_failed(error));
        }
        let lab = self
            .lab
            .as_deref_mut()
            .ok_or_else(|| Fault::refuse("unsupported"))?;
        let mut r = lab.record.provisional(index)?;
        r.dispatch_count = Some(0);
        let run = &mut self.grounding;
        let mut trace = StepTrace::new(index, Route::Visual);
        trace.frame_id = frame_id;
        let strict = !lab.lane.is_empty();
        let mut record = json!({"dispatch_count":0});
        lab.lane.mark(
            "intent",
            index,
            json!({"proposal_id":proposal,"strict":strict}),
        );
        overlap_cut("intent", index);
        let sent = with_child_deadline(window.deadline(), || {
            reserve(&r)?;
            window.check()?;
            let (f, rgb) = run.sample()?;
            lab.lane.ground(f, rgb);
            if let Some(reason) = lab.lane.closed() {
                // This very publication shows paint outside the union of
                // open regions. No motion or press enters a closed window:
                // the step is withdrawn unsent and runs after the drain.
                return Err(Fault::refuse(reason));
            }
            lab.lane.input();
            trace.input_ns = Some(mono_ns());
            let hover = RunHover {
                motion: Stamp {
                    generation: epoch,
                    sequence,
                },
                window,
                // No hover witness shortens this wait in the lane.
                terminal: &|_, _| Ok(false),
            };
            run.dispatch_visual(&guard, &p, &mut record, hover, strict)
        });
        let end = window.deadline();
        let entry = Sent {
            index,
            proposal,
            region,
            receipt: r,
            trace,
            start,
            flight,
            sealed: false,
        };
        self.lane_outcome(entry, record, &p.frame, epoch, false, sent, end)
    }

    /// Account for one press attempt. A checked ACK opens this ordinal's
    /// proof in the lane. Anything else is a proved no-send left to the
    /// serial route, or this ordinal's own factual terminal. `moved` is a
    /// real motion this attempt had already made before the call.
    #[allow(clippy::too_many_arguments)]
    fn lane_outcome(
        &mut self,
        mut entry: Sent<'a>,
        mut record: Value,
        frame: &str,
        epoch: u64,
        moved: bool,
        sent: Result<(overlap::Sent, bool)>,
        end: Instant,
    ) -> Result<Overlapped> {
        let lab = self
            .lab
            .as_deref_mut()
            .ok_or_else(|| Fault::refuse("unsupported"))?;
        let (index, start, head) = (entry.index, entry.start, entry.flight.is_some());
        lab.stale = true;
        let r = &mut entry.receipt;
        r.motion = moved || record["motion"] == true;
        let b = &mut *self.grounding.binding;
        if b.uncertain {
            r.dispatch_count = None;
        } else if record["dispatch_count"] == 1 {
            r.dispatch_count = Some(1);
            let ack = &record["ack"];
            if ack["frame_id"] == frame
                && ack["control_epoch"].as_u64() == epoch.checked_add(1)
                && ack["events"].as_u64().is_some_and(|n| n > 0)
                && ack["native"] == "checked_xtest"
            {
                entry.trace.ack_ns = record["dispatch_end_mono_ns"].as_u64();
                r.ack = Some(true);
            } else {
                b.uncertain = true;
                r.dispatch_count = None;
            }
        }
        if r.dispatch_count == Some(0) && !r.motion {
            entry.trace.input_ns = None;
        }
        match sent {
            Ok((sent, clean)) if entry.receipt.ack == Some(true) => {
                lab.lane.mark(
                    "ack",
                    index,
                    json!({"ack_ns":entry.trace.ack_ns,"input_ns":entry.trace.input_ns,
                        "hover_clean":clean,"proposal_id":entry.proposal}),
                );
                lab.lane
                    .pressed(b, index, end, clean, sent, record["ack"].take());
                lab.sent.push(entry);
                Ok(Overlapped::Pending {
                    anchored: false,
                    closed: lab.lane.closed(),
                    end,
                })
            }
            outcome => {
                let fault = outcome
                    .err()
                    .unwrap_or_else(|| Fault::refuse("delivery_uncertain"));
                let sent = entry.receipt.dispatch_count != Some(0);
                if !sent && !head {
                    // A proved no-send with predecessors open. Record it and
                    // leave this ordinal to the serial route after the drain.
                    let withdrawn = lab.record.withdraw(
                        index,
                        &entry.proposal,
                        entry.receipt.motion,
                        &reason(&fault),
                    );
                    // The public trace has one row per public receipt. This
                    // attempt's own milestones stay with the Lab's.
                    lab.lane.mark(
                        "withdrawn",
                        index,
                        json!({"reason":reason(&fault),"motion":entry.receipt.motion,
                            "trace":entry.trace}),
                    );
                    lab.serial.insert(index);
                    return match withdrawn {
                        Ok(()) => Ok(Overlapped::Withdrawn),
                        Err(error) => Err(self.barrier_failed(error)),
                    };
                }
                // Its own factual terminal: a known refusal for the head, or
                // possible delivery under the binding's fence.
                let uncertain = b.uncertain || entry.receipt.dispatch_count.is_none();
                stamp(b, &mut entry.receipt);
                entry.receipt.elapsed_ms = duration_ms(start.elapsed());
                stop(&mut entry.receipt, &fault, uncertain);
                if uncertain {
                    lab.lane.abandon("delivery_uncertain");
                }
                lab.sent.push(entry);
                let at = lab.sent.len() - 1;
                self.seal_written(at, None)?;
                if at == 0 {
                    self.publish()
                } else {
                    Ok(Overlapped::Sealed)
                }
            }
        }
    }

    /// H2: one checked motion for the next ordinal while the validated F of
    /// its predecessor stands and that proof is still open. It grounds on a
    /// fresh publication after the predecessor's ACK and syncs the Lab's
    /// intent first. The same guards run under the grab, and the move is
    /// then recorded instead of waited on. Nothing is pressed here.
    fn lane_stage(
        &mut self,
        index: u8,
        step: &Step,
        window: &mut StepWindow<'_>,
    ) -> Result<Overlapped> {
        let start = Instant::now();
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
        overlap_cut("ground", index);
        let lab = self.lab()?;
        // Exactly one open predecessor, anchored now, and room in this
        // step's own window for the whole hover window from the motion.
        let eligible = index
            .checked_sub(1)
            .is_some_and(|before| lab.lane.oldest() == Some(before) && lab.lane.anchored(before))
            && lab.sent.len() == 1
            && lab.staged.is_none()
            && window.deadline().saturating_duration_since(start) >= RASTER_STABILITY + h2::ROOM;
        if !eligible {
            // Nothing was journaled or sent. It runs after the drain.
            window.check()?;
            lab.lane.mark("unstaged", index, json!({}));
            lab.serial.insert(index);
            return Ok(Overlapped::Withdrawn);
        }
        if lab.stale {
            if self.grounding.reground(window).is_err() {
                window.check()?;
                self.lab()?.serial.insert(index);
                return Ok(Overlapped::Withdrawn);
            }
            self.lab()?.stale = false;
        }
        let proposal = token()?;
        let ready = with_child_deadline(window.deadline(), || {
            self.prepare(step, Some(&proposal), window, false)
        });
        let Ok(Ready::Visual(guard, p, _)) = ready else {
            window.check()?;
            let lab = self.lab()?;
            lab.stale = true;
            lab.serial.insert(index);
            return Ok(Overlapped::Withdrawn);
        };
        let Some((_, region)) = overlap_shape(step) else {
            return Err(Fault::refuse("unsupported_action"));
        };
        if self.lab()?.lane.closed().is_some() {
            window.check()?;
            let lab = self.lab()?;
            lab.stale = true;
            lab.serial.insert(index);
            return Ok(Overlapped::Withdrawn);
        }
        let b = &*self.grounding.binding;
        let (epoch, sequence) = (b.control, b.sequence);
        let frame_id = b.grant.as_ref().map(|g| g.0.clone());
        // The durable intent of this ordinal, before its motion. The public
        // record still holds the predecessor's open intent.
        if let Err(error) = self.lab()?.record.intent(index, &proposal, epoch, sequence) {
            return Err(self.barrier_failed(error));
        }
        let lab = self
            .lab
            .as_deref_mut()
            .ok_or_else(|| Fault::refuse("unsupported"))?;
        let mut r = lab.record.provisional(index)?;
        r.dispatch_count = Some(0);
        let run = &mut self.grounding;
        let mut trace = StepTrace::new(index, Route::Visual);
        trace.frame_id = frame_id;
        let mut record = json!({"dispatch_count":0});
        lab.lane.mark(
            "intent",
            index,
            json!({"proposal_id":proposal,"strict":true,"h2":true}),
        );
        overlap_cut("intent", index);
        let sent = with_child_deadline(window.deadline(), || {
            reserve(&r)?;
            window.check()?;
            let (f, rgb) = run.sample()?;
            lab.lane.ground(f, rgb);
            if let Some(reason) = lab.lane.closed() {
                return Err(Fault::refuse(reason));
            }
            // From here a reset of the open proof is no longer its own.
            lab.lane.input();
            trace.input_ns = Some(mono_ns());
            run.binding.dead.h2 = Some(h2::Slot::Stage);
            let hover = RunHover {
                motion: Stamp {
                    generation: epoch,
                    sequence,
                },
                window,
                terminal: &|_, _| Ok(false),
            };
            let moved = run.dispatch_visual(&guard, &p, &mut record, hover, true);
            if matches!(&moved, Err(fault) if fault.code == h2::STAGED) {
                // The move is staged only in a window that outlived its motion.
                overlap_cut("staging", index);
                window.check()?;
            }
            moved
        });
        let slot = run.binding.dead.h2.take();
        let end = window.deadline();
        let mut entry = Sent {
            index,
            proposal,
            region,
            receipt: r,
            trace,
            start,
            flight: None,
            sealed: false,
        };
        match (sent, slot) {
            (Err(fault), Some(h2::Slot::Staged(held)))
                if fault.code == h2::STAGED
                    && record["motion"] == true
                    && record["dispatch_count"] == 0
                    && !run.binding.uncertain =>
            {
                lab.stale = true;
                entry.receipt.motion = true;
                lab.lane.moved(held.at);
                lab.lane.mark(
                    "motion",
                    index,
                    json!({"proposal_id":entry.proposal,"at_ns":held.at_ns}),
                );
                lab.staged = Some(Staged { entry, end, held });
                overlap_cut("motion", index);
                Ok(Overlapped::Staged { end })
            }
            // No recorded move: a proved no-send beside the open predecessor.
            (sent, _) => {
                if record["motion"] == true {
                    // The pointer may still have moved before the fault. As
                    // after a staged move, no application reply from before
                    // it may close the open proof.
                    lab.lane.moved(Instant::now());
                }
                self.lane_outcome(entry, record, &p.frame, epoch, false, sent, end)
            }
        }
    }

    /// H2: retire the staged move unsent. The Lab record keeps the real
    /// motion with a known zero dispatch on its own proposal. The move
    /// itself is dropped here and can ground nothing afterwards.
    fn retire_staged(&mut self, why: &str) -> Result<Overlapped> {
        let lab = self.lab()?;
        let Some(Staged { entry, .. }) = lab.staged.take() else {
            return Err(Fault::refuse("event_order"));
        };
        let withdrawn = lab.record.withdraw(entry.index, &entry.proposal, true, why);
        lab.lane.mark(
            "withdrawn",
            entry.index,
            json!({"reason":why,"motion":true,"h2":true,"proposal_id":entry.proposal,
                "trace":entry.trace}),
        );
        lab.serial.insert(entry.index);
        lab.stale = true;
        match withdrawn {
            Ok(()) => Ok(Overlapped::Withdrawn),
            Err(error) => Err(self.barrier_failed(error)),
        }
    }

    /// H2: the writer is gone after the predecessor's verified public
    /// terminal and before any press. The staged ordinal is the next public
    /// one: seal its own factual no-send, on the proposal its motion had.
    fn staged_stop(&mut self, fault: &Fault) -> Result<()> {
        let lab = self.lab()?;
        require(lab.sent.is_empty() && !lab.stopped, "event_order")?;
        let Some(Staged { mut entry, .. }) = lab.staged.take() else {
            return Err(Fault::refuse("event_order"));
        };
        let (epoch, sequence) = (entry.receipt.epoch[0], entry.receipt.sequence[0]);
        match self
            .journal
            .begin(entry.index, Some(&entry.proposal), epoch, sequence)
        {
            Ok((_, flight)) => entry.flight = Some(flight),
            Err(error) => return Err(self.barrier_failed(error)),
        }
        stamp(self.grounding.binding, &mut entry.receipt);
        entry.receipt.elapsed_ms = duration_ms(entry.start.elapsed());
        stop(&mut entry.receipt, fault, false);
        let lab = self.lab()?;
        lab.lane.mark(
            "unpressed",
            entry.index,
            json!({"reason":entry.receipt.reason,"proposal_id":entry.proposal}),
        );
        lab.sent.push(entry);
        self.seal_written(0, None)?;
        self.publish().map(drop)
    }

    /// H2: the press half of a staged ordinal. While its predecessor is in
    /// the lane it only waits, or retires the move. After the predecessor's
    /// verified public terminal it grounds again on a fresh publication,
    /// checks erratum 2 against the baseline bound before the motion, opens
    /// its own public intent and re-enters the ordinary wait and final
    /// guard with the recorded move. That move is spent by this one call.
    fn lane_press(
        &mut self,
        index: u8,
        step: &Step,
        window: &mut StepWindow<'_>,
    ) -> Result<Overlapped> {
        let lab = self.lab()?;
        let Some(staged) = lab.staged.as_ref() else {
            return Err(Fault::refuse("invalid_step_index"));
        };
        let end = staged.end;
        let (proposal, epoch, sequence) = (
            staged.entry.proposal.clone(),
            staged.entry.receipt.epoch[0],
            staged.entry.receipt.sequence[0],
        );
        // Its original deadline, never a later window's.
        let expired = Instant::now() >= end || window.deadline() > end;
        let waiting = !lab.sent.is_empty();
        let retire = if let Some(reason) = lab.lane.closed() {
            Some(reason)
        } else if expired {
            Some("deadline")
        } else if !waiting && lab.stopped {
            Some("predecessor_unproved")
        } else {
            None
        };
        if let Some(reason) = retire {
            return self.retire_staged(reason);
        }
        if waiting {
            return Ok(Overlapped::Staged { end });
        }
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
        overlap_cut("resume", index);
        // A fresh observation and grant after the predecessor's terminal.
        // A cancelled or expired run leaves the move to abort_lane.
        if self.grounding.reground(window).is_err() {
            window.check()?;
            return self.retire_staged("stale_frame");
        }
        self.lab()?.stale = false;
        let ready = with_child_deadline(window.deadline(), || {
            self.prepare(step, Some(&proposal), window, false)
        });
        let (guard, p) = match ready {
            Ok(Ready::Visual(guard, p, _)) => (guard, p),
            Ok(_) => return self.retire_staged("unsupported_action"),
            Err(fault) => {
                window.check()?;
                return self.retire_staged(&reason(&fault));
            }
        };
        let lab = self
            .lab
            .as_deref_mut()
            .ok_or_else(|| Fault::refuse("unsupported"))?;
        let run = &mut self.grounding;
        // Everything checked before the public record names this proposal
        // can still be retired to the serial route.
        let checked = with_child_deadline(window.deadline(), || {
            lab.lane.rejoin(run.binding)?;
            if let Some(reason) = lab.lane.closed() {
                return Err(Fault::refuse(reason));
            }
            let held = &lab
                .staged
                .as_ref()
                .ok_or_else(|| Fault::refuse("event_order"))?
                .held;
            let b = &*run.binding;
            require(
                b.control == epoch && (b.geometry, b.control) == held.issued,
                "stale_frame",
            )?;
            // The pointer still rests where the recorded move left it.
            let pointer = b.x.query_pointer(x11::root(&b.x))?.reply()?;
            require(
                pointer.same_screen && (pointer.root_x, pointer.root_y) == held.point,
                "input_state_changed",
            )?;
            let (f, rgb) = run.sample()?;
            require(
                RasterProof::crop(f, rgb, held.region)? == held.baseline,
                overlap::UNQUALIFIED,
            )?;
            lab.lane.ground(f, rgb);
            match lab.lane.closed() {
                Some(reason) => Err(Fault::refuse(reason)),
                None => window.check(),
            }
        });
        if let Err(fault) = checked {
            window.check()?;
            return self.retire_staged(&reason(&fault));
        }
        let frame_id = run.binding.grant.as_ref().map(|g| g.0.clone());
        // The public record's own intent, on the stamps the Lab intent named.
        let flight = match self.journal.begin(index, Some(&proposal), epoch, sequence) {
            Ok((_, flight)) => flight,
            Err(error) => return Err(self.barrier_failed(error)),
        };
        let lab = self
            .lab
            .as_deref_mut()
            .ok_or_else(|| Fault::refuse("unsupported"))?;
        let Some(Staged {
            mut entry, held, ..
        }) = lab.staged.take()
        else {
            return Err(Fault::refuse("event_order"));
        };
        entry.flight = Some(flight);
        entry.trace.frame_id = frame_id;
        lab.lane
            .mark("resume", index, json!({"proposal_id":entry.proposal}));
        overlap_cut("press", index);
        let run = &mut self.grounding;
        let mut record = json!({"dispatch_count":0});
        let motion = held.motion;
        let mut held = Some(held);
        let sent = with_child_deadline(window.deadline(), || {
            window.check()?;
            run.binding.dead.h2 = held.take().map(h2::Slot::Resume);
            let hover = RunHover {
                motion,
                window,
                // No hover witness shortens the window from the real motion.
                terminal: &|_, _| Ok(false),
            };
            run.dispatch_visual(&guard, &p, &mut record, hover, true)
        });
        // The recorded move is spent, whatever the final guard found.
        run.binding.dead.h2 = None;
        self.lane_outcome(entry, record, &p.frame, epoch, true, sent, end)
    }

    // The Lab terminal for a receipt that is already complete.
    fn seal_written(&mut self, at: usize, taint: Option<&'static str>) -> Result<()> {
        let lab = self.lab()?;
        let entry = &mut lab.sent[at];
        overlap_cut("terminal", entry.index);
        let written = lab.record.terminal(&entry.receipt, taint);
        entry.trace.commit_ns = Some(mono_ns());
        entry.sealed = true;
        lab.lane.mark(
            "terminal",
            entry.index,
            json!({"status":entry.receipt.status,"reason":entry.receipt.reason,"taint":taint,
                "proposal_id":entry.proposal,"dispatch_count":entry.receipt.dispatch_count}),
        );
        written.map_err(|error| self.barrier_failed(error))
    }

    /// This ordinal's own factual outcome, after its ACK, proof and custody.
    fn seal(&mut self, at: usize, verdict: overlap::Verdict) -> Result<()> {
        let lab = self
            .lab
            .as_deref_mut()
            .ok_or_else(|| Fault::refuse("unsupported"))?;
        let b = &mut *self.grounding.binding;
        let index = lab.sent[at].index;
        let ordinal = lab.lane.retire(b, index);
        // An overlapped receipt closes at its successor's input publication
        // when one was sent, which is the frame the next intent names.
        let successor = lab
            .sent
            .get(at + 1)
            .map(|next| &next.receipt)
            .or(lab.staged.as_ref().map(|staged| &staged.entry.receipt))
            .filter(|next| next.index == index + 1)
            .map(|next| next.sequence[0]);
        let entry = &mut lab.sent[at];
        let r = &mut entry.receipt;
        r.elapsed_ms = duration_ms(entry.start.elapsed());
        let mut taint = ordinal.as_ref().and_then(|o| o.taint);
        match verdict {
            overlap::Verdict::Settled(proof) if !b.uncertain => {
                let proof = *proof;
                r.epoch[1] = r.epoch[0].saturating_add(1);
                r.sequence[1] = successor.unwrap_or(proof.sequence);
                r.status = Settled;
                r.custody = Custody::Released;
                r.reason = "verified".into();
                r.native_outcome = Some("verified".into());
                r.stability_policy = Some("full-region".into());
                r.stability_ms = Some(joined_stability_ms(proof.proved_ns).min(r.elapsed_ms));
                r.evidence_digest = Some(frame::digest(&serde_json::to_vec(&(
                    &r.proposal_id,
                    &r.action_digest,
                    &r.expectation_digest,
                    &proof.frame,
                    &proof.frame_sha256,
                    &proof.effect,
                ))?));
                entry.trace.effect_ns = Some(proof.proved_ns);
                entry.trace.visible_sha256 = Some(proof.visible);
                entry.trace.successor_id = Some(proof.frame);
                RUN_EVIDENCE.with_borrow_mut(|evidence| {
                    evidence.insert(
                        index,
                        Evidence {
                            frame_sha256: proof.frame_sha256,
                            proof: proof.effect,
                            wait: None,
                        },
                    );
                });
                taint = None;
            }
            overlap::Verdict::Settled(_) => {
                stamp(b, r);
                stop(r, &Fault::refuse("delivery_uncertain"), true);
            }
            overlap::Verdict::Unproved(why) => {
                stamp(b, r);
                stop(r, &Fault::refuse(why), b.uncertain);
            }
            overlap::Verdict::Open => return Err(Fault::refuse("event_order")),
        }
        if let Some(ordinal) = &ordinal {
            lab.lane
                .mark("proof", index, json!({"marks":ordinal.marks,"taint":taint}));
        }
        self.seal_written(at, taint)
    }

    /// Move the front lane ordinal into the public record, in ordinal order.
    /// Beyond a stop the public reply cannot carry it: the Lab record does.
    fn publish(&mut self) -> Result<Overlapped> {
        let lab = self
            .lab
            .as_deref_mut()
            .ok_or_else(|| Fault::refuse("unsupported"))?;
        require(lab.sent.first().is_some_and(|s| s.sealed), "event_order")?;
        let entry = lab.sent.remove(0);
        let receipt = Receipt::decode(&entry.receipt.encode()?)?;
        let success = receipt.status == Settled;
        let public = !lab.stopped;
        overlap_cut("publish", entry.index);
        if public {
            // Reserve the next lane ordinal's exact proposal in the same
            // barrier, when it was grounded on this receipt's closing stamps.
            let next = lab
                .sent
                .first()
                .filter(|next| {
                    success
                        && next.index == entry.index + 1
                        && (next.receipt.epoch[0], next.receipt.sequence[0])
                            == (receipt.epoch[1], receipt.sequence[1])
                })
                .map(|next| next.proposal.clone());
            let flight = match entry.flight {
                Some(flight) => Ok(flight),
                None => self
                    .journal
                    .begin(
                        entry.index,
                        Some(&entry.proposal),
                        receipt.epoch[0],
                        receipt.sequence[0],
                    )
                    .map(|(_, flight)| flight),
            };
            let finished = flight.and_then(|flight| {
                self.journal
                    .finish(entry.receipt, next.as_deref(), flight)
                    .map(drop)
            });
            if let Err(error) = finished {
                return Err(self.barrier_failed(error));
            }
            lab.public += 1;
            lab.stopped = !success;
            self.trace.push(entry.trace);
            if success {
                self.slots.push(entry.index);
                self.grounding.overlapped_commit(entry.region)?;
            }
        } else {
            lab.outside
                .push(json!({"index":entry.index,"proposal_id":entry.proposal,
                "status":receipt.status,"reason":receipt.reason,"custody":receipt.custody,
                "dispatch_count":receipt.dispatch_count,"ack":receipt.ack,
                "receipt_sha256":frame::digest(&receipt.encode()?),"trace":entry.trace}));
        }
        lab.lane
            .mark("published", entry.index, json!({"public":public}));
        if receipt.status == InputUncertain {
            self.fence();
        }
        Ok(Overlapped::Terminal {
            receipt: Box::new(receipt),
            public,
        })
    }

    fn lane_poll(&mut self, index: u8, window: &mut StepWindow<'_>) -> Result<Overlapped> {
        let lab = self
            .lab
            .as_deref_mut()
            .ok_or_else(|| Fault::refuse("unsupported"))?;
        let at = lab
            .sent
            .iter()
            .position(|s| s.index == index)
            .ok_or_else(|| Fault::refuse("invalid_step_index"))?;
        if !lab.sent[at].sealed {
            let b = &mut *self.grounding.binding;
            // The shared sample, its pause and the application reply run
            // only in a window cut at this ordinal's original deadline. The
            // window minted to seal an expiring ordinal is later than that
            // and never advances F, G or J.
            let end = lab.lane.end(index);
            let own = end.is_some_and(|end| Instant::now() < end && window.deadline() <= end);
            let oldest = lab.lane.oldest() == Some(index);
            if oldest && own && !b.uncertain {
                let sampled: Result<()> = with_child_deadline(window.deadline(), || {
                    lab.lane.pause(window)?;
                    // A joined reply asks for one more sample at once: J.
                    // Anything still open after it waits for the next pass.
                    for _ in 0..2 {
                        if !lab.lane.probe(
                            b,
                            &lab.session,
                            &lab.host,
                            lab.liveness.as_mut(),
                            window,
                        )? {
                            break;
                        }
                    }
                    Ok(())
                });
                match sampled {
                    Err(error) if error.code == CHILD_DEADLINE => (),
                    // The ordinal's own original deadline. Its verdict below
                    // is the factual one. The run's clock is checked again
                    // by the next window.
                    Err(error)
                        if error.code == "deadline"
                            && lab.lane.end(index).is_some_and(|end| Instant::now() >= end) => {}
                    other => other?,
                }
            }
            if b.uncertain {
                lab.lane.abandon("delivery_uncertain");
            }
            match lab.lane.verdict(index) {
                overlap::Verdict::Open => {
                    if let Some(end) = end.filter(|_| oldest && !own) {
                        // Wait out the last instants of its deadline unsampled.
                        std::thread::sleep(
                            end.saturating_duration_since(Instant::now())
                                .min(Duration::from_millis(5)),
                        );
                    }
                    return Ok(Overlapped::Pending {
                        anchored: lab.lane.anchored(index),
                        closed: lab.lane.closed(),
                        end: end.unwrap_or_else(Instant::now),
                    });
                }
                verdict => self.seal(at, verdict)?,
            }
        }
        if at == 0 {
            self.publish()
        } else {
            Ok(Overlapped::Sealed)
        }
    }

    /// A barrier, a withdrawn ordinal or a closed lane: the ordinary guarded
    /// serial route, on fresh grounding after a complete drain.
    fn lane_serial(
        &mut self,
        index: u8,
        step: &Step,
        window: &mut StepWindow<'_>,
    ) -> Result<Overlapped> {
        require(self.lab()?.sent.is_empty(), "overlap_barrier")?;
        if self.lab()?.stale {
            match self.grounding.reground(window) {
                Ok(()) => self.lab()?.stale = false,
                Err(error) => {
                    self.stop.get_or_insert(error);
                }
            }
        }
        self.lab()?.lane.mark("serial", index, json!({}));
        let receipt = StepExecutor::<Receipt>::execute(self, index, step, window)?;
        let lab = self.lab()?;
        lab.public += 1;
        lab.stopped = !matches!(receipt.status, Settled | Passed);
        Ok(Overlapped::Terminal {
            receipt: Box::new(receipt),
            public: true,
        })
    }

    /// The scheduler lost its writer. Every lane ordinal already sent still
    /// gets its own terminal. Returns the next public ordinal and whether
    /// the public record already has its stop.
    fn abort_lane(&mut self, fault: &Fault) -> Result<Option<(usize, bool)>> {
        if self.lab.is_none() {
            return Ok(None);
        }
        let why = match fault.code.as_str() {
            "cancelled" => "cancelled",
            "disconnected" => "disconnected",
            "deadline" => "deadline",
            "takeover" => "takeover",
            "closed" => "closed",
            "input_uncertain" => "input_uncertain",
            _ => "run_stopped",
        };
        self.lab()?.lane.abandon(why);
        for at in 0..self.lab()?.sent.len() {
            if !self.lab()?.sent[at].sealed {
                let index = self.lab()?.sent[at].index;
                let verdict = self.lab()?.lane.verdict(index);
                self.seal(at, verdict)?;
            }
        }
        while !self.lab()?.sent.is_empty() {
            self.publish()?;
        }
        // H2: the staged move never pressed. Beyond a public stop the Lab
        // record carries it. Otherwise it is the next public ordinal.
        if self.lab()?.staged.is_some() {
            if self.lab()?.stopped {
                self.retire_staged(why)?;
            } else {
                self.staged_stop(fault)?;
            }
        }
        let lab = self.lab()?;
        Ok(Some((lab.public, lab.stopped)))
    }

    fn lab_report(&mut self, decisions: Option<Vec<Value>>) -> Option<Value> {
        let lab = self.lab.as_deref_mut()?;
        overlap::Lane::disarm(self.grounding.binding);
        let mut serial: Vec<_> = lab.serial.iter().copied().collect();
        serial.sort_unstable();
        Some(
            json!({"max_in_flight":lab.record.max_in_flight(),"h2":lab.h2,
            "boundaries":std::mem::take(&mut lab.lane.log),
            "decisions":decisions,"measure":lab.lane.measure,"syncs":lab.record.syncs,
            "outside_prefix":std::mem::take(&mut lab.outside),"serial_route":serial,
            "public_receipts":lab.public,"public_stop":lab.stopped}),
        )
    }
}

#[cfg(test)]
impl StepExecutor<Overlapped> for GuiExecutor<'_, '_> {
    fn execute(
        &mut self,
        index: u8,
        step: &Step,
        window: &mut StepWindow<'_>,
    ) -> Result<Overlapped> {
        let lab = self.lab()?;
        let staged = lab.staged.as_ref().is_some_and(|s| s.entry.index == index);
        let stage = lab.h2 && !lab.sent.is_empty();
        if lab.sent.iter().any(|s| s.index == index) {
            self.lane_poll(index, window)
        } else if staged {
            self.lane_press(index, step, window)
        } else if lab.serial.contains(&index)
            || lab.lane.closed().is_some()
            || overlap_shape(step).is_none()
            || self.stop.is_some()
        {
            self.lane_serial(index, step, window)
        } else if stage {
            self.lane_stage(index, step, window)
        } else {
            self.lane_dispatch(index, step, window)
        }
    }
}

#[cfg(test)]
impl RunJob {
    /// The Lab record's durable facts for one run, as a rejoin reads them.
    pub fn overlap_evidence(&self, run_id: &str) -> Result<Option<Value>> {
        self.ledger.overlap_evidence(self.scope(), run_id)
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
        Command::Hold(hold) => {
            action["hold"] = json!(hold);
            ("hold", true)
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
    /// Why the next step cannot start from the page a delivery left.
    handover: &'a mut Option<Fault>,
    last: bool,
}

impl Attempt<'_, '_> {
    fn perform(
        &mut self,
        run: &mut Grounding<'_>,
        step: &Step,
        ready: Ready<'_>,
        keep_value: bool,
    ) -> Result<Option<Box<BrowserRasterReadback>>> {
        let ready = match ready {
            Ready::Semantic(guard) if matches!(step.expect, Some(Expect::Delivery {})) => {
                return self.deliver(run, step, *guard).map(|()| None);
            }
            ready => ready,
        };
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
                let proof = if let Some(anchor) = page_anchor(step, self.subjects)? {
                    let armed = arm_page(run.binding, state, anchor, window, false)?;
                    let found = poll_page(run.binding, armed, window)?;
                    let proof = json!({"predicate":frame::digest(&serde_json::to_vec(state)?),
                        "matched":found});
                    r.matched = Some(found);
                    proof
                } else {
                    wait(
                        run.binding,
                        state,
                        None,
                        self.owner,
                        window,
                        matches!(step.action, Command::Assert {}),
                    )?
                };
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
                if let Some(lane) = run.binding.dead.h0.as_mut() {
                    lane.step = Some(r.index);
                }
                // What the grant of this proposal was issued for, before input.
                #[cfg(test)]
                let issued = (run.binding.geometry, r.epoch[0], run.binding.w.xid);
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
                // H0: a click with two native events, or any ACK that names
                // a rest witness, is a known delivery only when that witness
                // joins this proposal on a plan that opted in. The count
                // alone never proves the absence of a motion.
                #[cfg(test)]
                if !run.binding.uncertain && record["dispatch_count"] == 1 {
                    let ack = &record["ack"];
                    let two = matches!(step.action, Command::ClickAt {})
                        && ack["events"].as_u64() == Some(2);
                    if (two || !ack["rest"].is_null())
                        && !(run.binding.dead.h0.is_some()
                            && matches!(step.action, Command::ClickAt {})
                            && record["motion"] == false
                            && rest_ack(&proposal, ack, issued))
                    {
                        run.binding.uncertain = true;
                        r.dispatch_count = None;
                        return Err(Fault::refuse("delivery_uncertain"));
                    }
                }
                if run.binding.uncertain {
                    r.dispatch_count = None;
                } else if record["dispatch_count"] == 1 {
                    r.dispatch_count = Some(1);
                    let ack = &record["ack"];
                    if ack["frame_id"] == proposal.frame
                        && ack["control_epoch"].as_u64() == r.epoch[0].checked_add(1)
                        && (ack["events"].as_u64().is_some_and(|n| n > 0)
                            || ack["hold"]["stopped"].is_string())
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

impl Attempt<'_, '_> {
    /// Press a control whose effect nothing proves, because the caller asked
    /// for it. The step stays UNPROVED. Only the caller's own condition, unmet
    /// before the click, lets the Run go on in the same document. It names a
    /// state of the page, never what caused it.
    fn deliver(
        &mut self,
        run: &mut Grounding<'_>,
        step: &Step,
        guard: SemanticGuard<'_>,
    ) -> Result<()> {
        let (r, window) = (&mut *self.r, &mut *self.window);
        let proposal = r.proposal_id.clone().unwrap_or_default();
        run.admit(&guard, window)?;
        let b = &mut *run.binding;
        let target = guard.id().to_owned();
        let subject = Subject::from_binding(b, &target)?;
        precondition(b, step, Some(&subject), self.subjects, window)?;
        let until = step.wait_until.as_ref();
        let (mut page, mut selected) = (None, None);
        if let Some(predicate) = until {
            if let Some(anchor) = page_anchor(step, self.subjects)? {
                // Too little room refuses before the condition touches the page.
                window.prepare_input(Input::Browser)?;
                page = Some(arm_page(b, predicate, anchor, window, true)?);
            } else {
                selected = predicate_target(step, predicate, Some(&subject), self.subjects)?;
                let met = sample(b, predicate, selected, window)?;
                require(!met, "condition_already_met")?;
            }
        }
        let sent = (|| {
            let (effect, _) = Delivery {
                b: &mut *run.binding,
                window,
                r,
                trace: self.trace,
            }
            .browser_transition(step, BrowserInput::Click { target })?;
            r.native_outcome = Some("delivered".into());
            let reason = match effect["kind"].as_str() {
                Some("document_changed") => "rotated_document",
                Some("modal_opened") => "js_dialog_open",
                Some("unproved") if until.is_none() => {
                    effect["reason"].as_str().unwrap_or("effect_unproved")
                }
                _ => "effect_unproved",
            };
            let Some(predicate) = until.filter(|_| reason == "effect_unproved") else {
                return Err(Fault::refuse(reason));
            };
            run.succeed(&guard, window).map(|()| predicate)
        })();
        let b = &mut *run.binding;
        // A condition that is never polled ends with its click.
        if let (Err(_), Some((document, _)), Some(browser)) = (&sent, &page, &mut b.owned_browser) {
            browser.port.end_wait(document, r.dispatch_count == Some(0));
        }
        let predicate = sent?;
        let result = match page {
            Some(armed) => poll_page(b, armed, window).map(Some),
            None => wait(b, predicate, selected, self.owner, window, false).map(|_| None),
        };
        r.matched = result.inspect_err(|e| {
            if e.code == "wait_unmet" {
                r.wait_outcome = Some("unmet".into());
            }
        })?;
        r.wait_outcome = Some("verified".into());
        // The condition was met, whatever the page does next. Only a following
        // step needs the page to hold still.
        if !self.last {
            *self.handover = run.finish_delivery(guard, &proposal, window).err();
        }
        self.trace.successor_id = run.frame().ok().map(|f| f.frame_id.clone());
        Ok(())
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

/// The issued ID of a page wait's container.
fn page_wait(step: &Step) -> Option<&str> {
    match step.wait_until.as_ref()?.container()? {
        Locator::Id { id } => Some(id),
        _ => None,
    }
}

fn page_anchor<'a>(
    step: &Step,
    subjects: &'a HashMap<String, Subject>,
) -> Result<Option<&'a Anchor>> {
    match page_wait(step).map(|id| subjects.get(&container_key(id))) {
        None => Ok(None),
        Some(Some(Subject::Container(anchor))) => Ok(Some(anchor)),
        Some(_) => Err(Fault::refuse("invalid_anchor")),
    }
}

/// A plan can name one issued ID as a control and as a container. Issued IDs
/// have no colon, so the two never collide.
fn container_key(id: &str) -> String {
    format!("container:{id}")
}

enum Subject {
    Container(Anchor),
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
                Predicate::Appears {
                    container: Locator::Id { id },
                    ..
                }
                | Predicate::TextStable {
                    container: Locator::Id { id },
                    ..
                } => {
                    let frame = &current(b).ok()?.frame_id;
                    let at = b.owned_browser.as_ref()?.publication.as_ref()?;
                    let field = at.field(id).ok().filter(|_| at.frame == *frame);
                    Some((container_key(id), Self::Container(Anchor::new(id, field))))
                }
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

fn editable(b: &mut Binding, w: &StepWindow<'_>) -> Result<Editable> {
    let main = b.main();
    let multiple = b.dead.program.as_ref().is_some_and(|p| p.live.len() > 1);
    // Retry only while the next probe keeps its post-probe reserve.
    let end = DEADLINE
        .get()
        .map_or(w.deadline(), |d| w.deadline().min(d.end()));
    let room = end.checked_sub(PROGRAM_POST_PROBE_RESERVE).unwrap_or(end);
    let mut mismatch = None;
    loop {
        // Cancellation and transport faults win. A lapsed window keeps the mismatch.
        w.check().map_err(|e| match mismatch.take() {
            Some(m) if e.code == "deadline" => m,
            _ => e,
        })?;
        let title = x11::title(&b.x, b.w.xid)?;
        let edit = b
            .program_edit
            .as_mut()
            .ok_or_else(|| Fault::refuse("ax_target_missing"))?;
        match edit.probe(
            &b.w,
            Some(&title),
            main,
            multiple,
            ProgramRead::Recheck(None),
        ) {
            // An edit can retitle the window (gedit marks it modified). X and
            // AT-SPI publish the new title separately, so poll until they join.
            Err(e) if e.code == WINDOW_MISMATCH && retry_poll(room) => mismatch = Some(e),
            // Running out of probe room keeps the concrete mismatch.
            Err(e) if e.code == "ax_deadline" => return Err(mismatch.unwrap_or(e)),
            sample => {
                return sample?
                    .snapshot
                    .editable
                    .map_err(|reason| Fault::refuse(&reason));
            }
        }
    }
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
    // The Lab lane's ordered boundaries, measurements and durable facts for
    // the latest fresh overlapped run on this thread.
    pub(super) static OVERLAP_REPORT: RefCell<Option<Value>> = const { RefCell::new(None) };
    // The H0 lane's decisions and tracker audit for the latest fresh run
    // on this thread that opted in.
    pub(super) static H0_REPORT: RefCell<Option<Value>> = const { RefCell::new(None) };
    // One-shot for the next run on this thread: later steps may be presses. The
    // Lab drives its lanes, guards, journal and skills with plans of several.
    pub(super) static LATER_PRESSES: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    // Named cuts of the lane, for the Lab to interrupt: "intent" after both
    // intents and before any motion, "terminal" before an ordinal's own
    // terminal and "publish" between it and the public record. H2 adds
    // "staging" between a checked motion and its record as a staged move.
    pub(super) static OVERLAP_CUT: RefCell<Option<CutHook>> = const { RefCell::new(None) };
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
type CutHook = Box<dyn FnMut(&str, u8)>;

#[cfg(test)]
fn overlap_cut(point: &str, index: u8) {
    // Run it outside the borrow: a cut may unwind.
    if let Some(mut hook) = OVERLAP_CUT.take() {
        hook(point, index);
        OVERLAP_CUT.with_borrow_mut(|slot| {
            slot.get_or_insert(hook);
        });
    }
}
#[cfg(test)]
type StepHook = Box<dyn FnOnce(&mut Step)>;

/// H0 (Lab only): one run's lane and rest tracker on the binding. Leaving
/// the run by any path, a refusal or an unwind included, takes the lane,
/// retires the tracker on its reader and publishes the lane's report.
#[cfg(test)]
struct H0Scope<'a>(&'a mut Binding);

#[cfg(test)]
impl<'a> H0Scope<'a> {
    /// `exclusive` is false when the overlap or H2 lane was selected: the
    /// one-shot opt-in is spent and no H0 lane opens beside it.
    fn enter(b: &'a mut Binding, exclusive: bool, plan_digest: &str) -> Self {
        let chosen = b.dead.h0_select.take().as_deref() == Some(plan_digest);
        let mut scope = Self(b);
        // Nothing an earlier run left behind is credited to this one.
        scope.0.dead.h0 = None;
        scope.end();
        scope.0.dead.h0 = (chosen && exclusive).then(Default::default);
        scope
    }

    /// Every decision of the lane and what its last tracker saw.
    fn end(&mut self) {
        let b = &mut *self.0;
        let audit = b.dead.rest.take().map(|mut rest| rest.retire(&b.x));
        if let Some(lane) = b.dead.h0.take() {
            H0_REPORT.set(Some(json!({"decisions":lane.log,"audit":audit})));
        }
    }
}

#[cfg(test)]
impl std::ops::Deref for H0Scope<'_> {
    type Target = Binding;

    fn deref(&self) -> &Binding {
        self.0
    }
}

#[cfg(test)]
impl std::ops::DerefMut for H0Scope<'_> {
    fn deref_mut(&mut self) -> &mut Binding {
        self.0
    }
}

#[cfg(test)]
impl Drop for H0Scope<'_> {
    fn drop(&mut self) {
        self.end();
    }
}

/// H0 (Lab only): whether a visual ACK attests the no-motion path for this
/// proposal. It needs a `click_at`, the frame, both epochs of the grant and
/// the drawable they were issued for, the action's own point and region, a
/// live tracker generation and receiver, the full rest interval in order, a
/// released button and the server's record of exactly one press and one
/// release between its markers.
#[cfg(test)]
pub(super) fn rest_ack(
    proposal: &Proposal,
    ack: &Value,
    (geometry, control, drawable): (u64, u64, u32),
) -> bool {
    let rest = &ack["rest"];
    let certificate = &rest["certificate"];
    let action = &proposal.decision.action;
    let (Some(point), Ok(region)) = (action.point(), proposal.raster_region()) else {
        return false;
    };
    let rested = x11::rest::REST.as_nanos() as u64;
    let nonzero = |value: &Value| value.as_u64().is_some_and(|id| id != 0);
    let ns = |name: &str| certificate[name].as_u64();
    action.kind == "click_at"
        && ack["native"] == "checked_xtest"
        && ack["events"].as_u64() == Some(2)
        && ack["frame_id"] == proposal.frame
        && ack["control_epoch"].as_u64() == control.checked_add(1)
        && rest["frame_id"] == proposal.frame
        && rest["issued"][0].as_u64() == Some(geometry)
        && rest["issued"][1].as_u64() == Some(control)
        && rest["motion"] == false
        && rest["released"] == true
        && rest["record"]["requests"].as_u64() == Some(2)
        && rest["record"]["enclosed"].as_u64() == Some(5)
        && rest["record"]["delivered"].as_u64() == Some(2)
        && certificate["button"] == 1
        && certificate["geometry_epoch"].as_u64() == Some(geometry)
        && certificate["drawable"].as_u64() == Some(u64::from(drawable))
        && nonzero(&certificate["generation"])
        && nonzero(&certificate["receiver"])
        && certificate["pixel"] == json!(point)
        && certificate["region"] == json!(region)
        && ns("rested_ns").is_some_and(|ns| ns >= rested)
        && ns("armed_ns")
            .zip(ns("since_ns"))
            .is_some_and(|(armed, since)| armed <= since)
        && ns("since_ns")
            .zip(ns("sealed_ns"))
            .is_some_and(|(since, sealed)| since < sealed)
}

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
        Predicate::Event { .. } | Predicate::Appears { .. } | Predicate::TextStable { .. } => {
            return Ok(false);
        }
    };
    let value = match selected.ok_or_else(|| Fault::refuse("unsupported_target"))? {
        Subject::Container(_) => return Err(Fault::refuse("unsupported_target")),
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
            let e = editable(b, w)?;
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
                "value" if field.row["select"]["text_omitted"] == false => {
                    field.row["select"]["value"].clone()
                }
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

/// One wait on an issued container. The page's own events wake each probe.
struct PageProbe<'a> {
    b: &'a mut Binding,
    document: crate::cdp::OwnedDocument,
    progress: Progress,
}

impl PageProbe<'_> {
    /// Custody, window and document as `sample` checks them for a field.
    fn document(b: &mut Binding, w: &StepWindow<'_>) -> Result<crate::cdp::OwnedDocument> {
        w.check()?;
        check_document(b)?;
        let at = b
            .owned_browser
            .as_ref()
            .and_then(|browser| browser.publication.as_ref())
            .ok_or_else(|| Fault::refuse("stale_frame"))?;
        Ok(at.document.clone())
    }

    fn read(&mut self, w: &StepWindow<'_>) -> Result<Option<run_protocol::Matched>> {
        w.check()?;
        self.b.refresh()?;
        current(self.b)?;
        let browser = self
            .b
            .owned_browser
            .as_mut()
            .ok_or_else(|| Fault::refuse("stale_browser_target"))?;
        owned_cdp_deadline(&mut browser.port)?;
        let found =
            browser
                .port
                .poll_wait(&self.document, &self.b.w, &mut self.progress, w.deadline())?;
        if found.is_some() {
            Self::document(self.b, w)?;
        }
        Ok(found)
    }
}

impl Source for PageProbe<'_> {
    type Output = run_protocol::Matched;
    fn arm(&mut self, w: &StepWindow<'_>) -> Result<()> {
        w.check()
    }
    fn drain(&mut self, w: &StepWindow<'_>) -> Result<()> {
        w.check()
    }
    fn fence(&mut self, w: &StepWindow<'_>) -> Result<()> {
        w.check()
    }
    fn probe(&mut self, _: &Watermark, w: &StepWindow<'_>) -> Result<Probe<Self::Output>> {
        // As in PredicateProbe, a read cut by the deadline would lose the attachment.
        let room = w.deadline().saturating_duration_since(Instant::now());
        if room <= (3 * self.progress.cost).max(Duration::from_millis(100)) {
            return Ok(Probe::At(w.deadline()));
        }
        let found = self.read(w)?;
        // The page already waited for its next event.
        Ok(found.map_or_else(|| Probe::At(Instant::now()), Probe::Ready))
    }
}

fn page_port(b: &mut Binding) -> Result<&mut crate::cdp::ProfilePort> {
    let browser = b
        .owned_browser
        .as_mut()
        .ok_or_else(|| Fault::refuse("stale_browser_target"))?;
    owned_cdp_deadline(&mut browser.port)?;
    Ok(&mut browser.port)
}

type PageWait = (crate::cdp::OwnedDocument, Progress);

/// Take the baseline of a page wait. A `fresh` one never continues the
/// baseline that an earlier unmet wait left, and puts it aside.
fn arm_page(
    b: &mut Binding,
    predicate: &Predicate,
    anchor: &Anchor,
    window: &StepWindow<'_>,
    fresh: bool,
) -> Result<PageWait> {
    let want = match predicate {
        Predicate::Appears { role, name, .. } => Want::Appears {
            role: role.clone(),
            name: name.clone(),
        },
        Predicate::TextStable { for_ms, .. } => Want::TextStable {
            hold: Duration::from_millis(u64::from(*for_ms)),
        },
        _ => return Err(Fault::refuse("invalid_read_step")),
    };
    b.refresh()?;
    current(b)?;
    let document = PageProbe::document(b, window)?;
    let control = b.control;
    let life = window.deadline().saturating_duration_since(Instant::now());
    let begun = page_port(b)?.begin_wait(&document, anchor, want, control, life, fresh);
    match begun {
        Ok(progress) => Ok((document, progress)),
        Err(e) => Err(page_fault(b, e)),
    }
}

fn poll_page(
    b: &mut Binding,
    (document, progress): PageWait,
    window: &mut StepWindow<'_>,
) -> Result<run_protocol::Matched> {
    // The click that a wait was armed for is part of its chain.
    let control = b.control;
    page_port(b)?.carry_wait(control);
    let result = window.observe(&mut PageProbe {
        b: &mut *b,
        document: document.clone(),
        progress,
    });
    end_page(b, &document, result)
}

fn end_page<T>(
    b: &mut Binding,
    document: &crate::cdp::OwnedDocument,
    result: Result<T>,
) -> Result<T> {
    let result = result.map_err(|e| page_fault(b, e));
    // The next Run of a chain continues an unmet or interrupted wait.
    if !matches!(&result, Err(e) if matches!(e.code.as_str(), "wait_unmet" | "cancelled" | "disconnected"))
        && let Ok(port) = page_port(b)
    {
        port.end_wait(document, false);
    }
    result
}

fn page_fault(b: &mut Binding, e: Fault) -> Fault {
    match e.code.as_str() {
        "deadline" | "child_deadline" => Fault::refuse("wait_unmet"),
        // The renderer drops the isolated world with its document. The
        // navigation event can arrive after the failed read.
        "foreign_or_failed_reply" | "stale_target"
            if page_port(b).is_ok() && check_document(b).is_err() =>
        {
            Fault::refuse("rotated_document")
        }
        _ => e,
    }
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
    Form {
        document: String,
        frame: String,
        target: String,
        original: Box<Value>,
        selection: Option<String>,
    },
}

enum Feedback {
    Stable(Visible),
    Navigation(Box<Navigation>),
    JoinedSince(u64),
    /// Acknowledged input that the caller asked for without proof.
    Delivered,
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
            Witnessed::Editor(after) => require(editable(b, w)? == **after, "ax_editable_changed")?,
            Witnessed::Form {
                document,
                frame,
                target,
                original,
                selection,
            } => {
                let browser = b
                    .owned_browser
                    .as_mut()
                    .ok_or_else(|| Fault::refuse("stale_browser_target"))?;
                let at = browser
                    .publication
                    .as_ref()
                    .filter(|at| at.document_id == *document)
                    .ok_or_else(|| Fault::refuse("rotated_document"))?;
                browser
                    .port
                    .check_owned_document(&browser.profile, &b.x, &b.w, &at.document)?;
                let rows = browser
                    .port
                    .owned_fields(&at.document, &b.w, frame, b.sequence)?;
                let row = &rows
                    .iter()
                    .find(|f| f.row["id"] == *target)
                    .ok_or_else(|| Fault::refuse("stale_browser_target"))?
                    .row;
                require(
                    row["focused"] == true
                        && ["name", "role", "editable", "box"]
                            .iter()
                            .all(|k| row[*k] == original[*k])
                        && selection.as_ref().is_none_or(|value| {
                            row["select"]["value"] == *value
                                && row["select"]["text_omitted"] == false
                        }),
                    "unjoined_effect",
                )?;
                browser
                    .port
                    .check_owned_document(&browser.profile, &b.x, &b.w, &at.document)?;
            }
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
        // A click on a non-editable target takes the activation path that
        // `standpoint_propose` uses. The edit path proves editable focus only.
        let field = self
            .b
            .owned_browser
            .as_ref()
            .and_then(|b| b.publication.as_ref()?.field(id).ok());
        let activation = matches!(input, BrowserInput::Click { .. })
            && field.is_some_and(|field| !field.editable());
        let select = field.is_some_and(|field| field.row.get("select").is_some());
        let edit_key = matches!(&input, BrowserInput::Key { keysym, .. }
            if field.is_some_and(|field| field.edit_key(keysym)));
        if activation
            || select
            || matches!(input, BrowserInput::Key { .. }) && !edit_key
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
        require(b.control < u64::MAX, "invalid_epoch")?;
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
        let refreshed = b.refresh();
        let kept = (b.geometry, b.control) == epoch;
        // The input spends its epoch. The events of its window have their own.
        b.control += 1;
        refreshed?;
        require(kept, "stale_frame")?;
        if effect["kind"] == "unproved" {
            return Err(Fault::refuse(
                effect["reason"].as_str().unwrap_or("unjoined_effect"),
            ));
        }
        let expected = if click {
            "focused_control"
        } else if edit_key {
            "field_key"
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
        // The delivery window may have closed since the ACK. That stops the plan, not the session.
        self.window.check()?;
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
                let after = editable(self.b, self.window)?;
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
    pub(super) kind: Input,
    area: Rect,
    pressed: &'a mut Vec<u8>,
    moved: &'a mut bool,
    condition: Option<&'a Predicate>,
    pub(super) requested: bool,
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
        // A form step requires an explicit postcondition on the same
        // receiver. Plain selects still refuse before dispatch. A handled
        // submit can prove state only via the native trusted submit witness.
        let select = field.row.get("select").is_some();
        let same_target = matches!(&step.wait_until,Some(Predicate::Node{target:Locator::Id{id},..}) if matches!(&step.target,Some(Locator::Id{id:t}) if t==id));
        let form = same_target
            && matches!(step.expect, Some(Expect::State {}))
            && match (&input, &step.wait_until) {
                (
                    BrowserInput::Click { .. },
                    Some(Predicate::Node {
                        property,
                        equals: PropertyValue::Flag(true),
                        ..
                    }),
                ) => {
                    property == "focused"
                        && (select
                            || (!field.editable()
                                && field.handles_submit()
                                && field.row["role"] == "button"))
                }
                (
                    BrowserInput::Key { keysym, .. },
                    Some(Predicate::Node {
                        property,
                        equals: PropertyValue::Text(value),
                        ..
                    }),
                ) => {
                    select
                        && property == "value"
                        && matches!(keysym.as_str(), "Down" | "Up" | "Home" | "End")
                        && field.row["select"]["text_omitted"] == false
                        && field.row["select"]["value"] != *value
                        && field.row["select"]["options"]
                            .as_array()
                            .is_some_and(|rows| {
                                rows.iter()
                                    .filter(|r| r["value"] == *value && r["disabled"] == false)
                                    .count()
                                    == 1
                            })
                }
                _ => false,
            };
        require(
            browser_actions(browser.click, browser.type_text, browser.key, field)
                .contains(&input.kind())
                && (!select || form),
            "unsupported_capability",
        )?;
        let navigation = browser_input_cap(&input, Some(field)) == Input::Navigation.room();
        let requested = matches!(step.expect, Some(Expect::Delivery {}));
        let script_state = matches!(step.expect, Some(Expect::State {}))
            && matches!(input, BrowserInput::Click { .. })
            && field.script_activation();
        let supported = match step.expect {
            Some(Expect::Document {}) => navigation && field.navigates(),
            Some(Expect::Delivery {}) => navigation,
            _ => !navigation || form || script_state,
        };
        require(supported, "unsupported_expectation")?;
        let kind = if navigation && !requested && !script_state {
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
        let mut area = field_area(field)?;
        let form_witness = if form {
            // Editable focus uses the same eight-pixel perimeter as
            // Grounding::join_edit. Include nearby submit feedback as well.
            let pad = if select { 8 } else { 64 };
            let x = area.x.saturating_sub(pad);
            let y = area.y.saturating_sub(pad);
            area = Rect {
                x,
                y,
                w: (area.x + area.w + pad).min(u32::from(b.w.width)) - x,
                h: (area.y + area.h + pad).min(u32::from(b.w.height)) - y,
            };
            Some(Witnessed::Form {
                document: before_doc.clone(),
                frame: id.clone(),
                target: input.target().to_owned(),
                original: Box::new(field.row.clone()),
                selection: match &step.wait_until {
                    Some(Predicate::Node {
                        equals: PropertyValue::Text(s),
                        ..
                    }) => Some(s.clone()),
                    _ => None,
                },
            })
        } else {
            None
        };
        let readback = if form || requested {
            None
        } else if script_state {
            owned_cdp_deadline(&mut browser.port)?;
            Some(browser.port.arm_run_state(&at.document, field)?)
        } else {
            let fields = at
                .fields
                .as_deref()
                .ok_or_else(|| Fault::refuse("stale_browser_target"))?;
            owned_cdp_deadline(&mut browser.port)?;
            let readback = browser.port.prepare_raster_readback(
                &at.document,
                &b.w,
                fields,
                Some(fields),
                &gesture,
                rect(area)?,
            )?;
            // A link or form readback is its hit-tested activation.
            require(
                readback.is_some(),
                if navigation {
                    "stale_browser_target"
                } else {
                    "unsupported_expectation"
                },
            )?;
            readback
        };
        let cold = capture(b, area)?;
        let mut pressed = Vec::new();
        let press = BrowserPress {
            window: self.window,
            kind,
            area,
            pressed: &mut pressed,
            moved: &mut self.r.motion,
            condition: step.precondition.as_ref(),
            requested,
        };
        self.trace.input_ns = Some(mono_ns());
        let result = b.browser_input_checked(&id, input, Some(press));
        if b.uncertain {
            self.r.dispatch_count = None;
        }
        let (ack, _) = result?;
        // Window events after the input add to its epoch.
        if ack["frame_id"] != id
            || ack["control_epoch"].as_u64() <= Some(self.r.epoch[0])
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
        self.window.check()?;
        let effect = ack["effect"].clone();
        if requested {
            return Ok((effect, Feedback::Delivered));
        }
        if effect["kind"] == "unproved" {
            return Err(Fault::refuse(
                effect["reason"].as_str().unwrap_or("unjoined_effect"),
            ));
        }
        if let Some(witness) = form_witness {
            let verified = match &step.action {
                Command::Click {} if select => effect["kind"] == "focused_control",
                Command::Key { .. } => {
                    effect["kind"] == "select_value"
                        && effect["selected"]["events"] == json!(["input", "change"])
                        && matches!(&step.wait_until,Some(Predicate::Node{equals:PropertyValue::Text(v),..}) if effect["selected"]["value"]==*v)
                }
                Command::Click {} => {
                    effect["kind"] == "form_submitted"
                        && effect["trusted"] == true
                        && effect["default_prevented"] == true
                }
                _ => false,
            };
            require(verified && effect["reresolved"] != true, "unjoined_effect")?;
            let proof = Visible::verify(b, area, &cold, &pressed, witness, self.window)?;
            let mut effect = effect;
            effect["visible_sha256"] = json!(proof.digest);
            return Ok((effect, Feedback::Stable(proof)));
        }
        let readback = readback.ok_or_else(|| Fault::refuse("unjoined_effect"))?;
        if script_state {
            require(effect["kind"] == "dom_changed", "unjoined_effect")?;
            let witness = Witnessed::Browser(Box::new(readback));
            let proof = Visible::verify(b, area, &cold, &pressed, witness, self.window)?;
            return Ok((effect, Feedback::Stable(proof)));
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

/// Private Lab issuer. A resident owns the operator and its live grants. The
/// durable book contains only scoped digests and ordinals. Losing a grant or
/// restarting the reviewer cannot reconstruct authority from the book.
#[cfg(test)]
pub mod standing {
    use super::*;
    use run_protocol::standing::Consent;
    use serde::Deserialize;
    use std::{
        collections::BTreeMap,
        fs::{File, OpenOptions},
        io::{Read, Seek, Write},
        os::unix::fs::{MetadataExt, OpenOptionsExt},
        sync::{Condvar, Mutex},
    };

    thread_local! {
        /// One-shot Lab interruption between the two independent syncs.
        pub static AFTER_RESERVE: std::cell::Cell<Option<fn() -> Result<()>>> = const {std::cell::Cell::new(None)};
    }

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Use {
        consent: String,
        plan: String,
        ordinal: u32,
    }

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Book {
        issuer: String,
        uses: BTreeMap<String, Use>,
    }

    impl Book {
        fn count(&self, consent: &Consent) -> Result<u32> {
            let count = self
                .uses
                .values()
                .filter(|u| u.consent == consent.id)
                .count();
            require(count <= consent.limit as usize, "consent_storage")?;
            Ok(count as u32)
        }

        // A torn in-place update invalidates the entire book. Never repair it
        // from the ordinary journal: reservation can precede journal creation.
        fn save(&self, file: &mut File) -> Result<()> {
            let seal = frame::digest(&serde_json::to_vec(self)?);
            let bytes = serde_json::to_vec(&(self, seal))?;
            file.rewind()?;
            file.write_all(&bytes)?;
            file.set_len(bytes.len() as u64)?;
            file.sync_all()?;
            Ok(())
        }
    }

    #[derive(Clone, Debug)]
    pub struct Audit {
        pub decision: String,
        pub ordinal: Option<u32>,
        pub plan: Option<String>,
        pub consent: Option<String>,
        pub qualification: Option<String>,
        pub claim: Option<String>,
        pub outcome: Option<String>,
        pub admission_ns: Option<u128>,
    }

    pub struct Issuer {
        path: PathBuf,
        id: String,
        inode: (u64, u64),
        log: Mutex<Vec<Audit>>,
    }

    fn storage() -> Fault {
        Fault::refuse("consent_storage")
    }

    impl Issuer {
        pub fn create(service: &Service) -> Result<Self> {
            let path = service.work.join("pk1-uses.json");
            let mut file = OpenOptions::new()
                .create_new(true)
                .mode(0o600)
                .write(true)
                .open(path)?;
            Book {
                issuer: token()?,
                uses: BTreeMap::new(),
            }
            .save(&mut file)?;
            File::open(&service.work)?.sync_all()?;
            Self::open(service)
        }

        pub fn open(service: &Service) -> Result<Self> {
            let path = service.work.join("pk1-uses.json");
            let (file, book) = Self::load(&path).map_err(|_| storage())?;
            let m = file.metadata()?;
            Ok(Self {
                path,
                id: book.issuer,
                inode: (m.dev(), m.ino()),
                log: Mutex::default(),
            })
        }

        fn load(path: &Path) -> Result<(File, Book)> {
            let mut file = OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
                .open(path)?;
            let m = file.metadata()?;
            require(
                m.is_file()
                    && m.nlink() == 1
                    && m.mode() & 0o777 == 0o600
                    && m.uid() == rustix::process::getuid().as_raw(),
                "consent_storage",
            )?;
            file.lock()?;
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes)?;
            let (book, seal): (Book, String) = serde_json::from_slice(&bytes)?;
            require(
                frame::digest(&serde_json::to_vec(&book)?) == seal,
                "consent_storage",
            )?;
            Ok((file, book))
        }

        fn locked(&self) -> Result<(File, Book)> {
            let (file, book) = Self::load(&self.path).map_err(|_| storage())?;
            self.verify(&file)?;
            require(book.issuer == self.id, "consent_storage")?;
            Ok((file, book))
        }

        fn verify(&self, file: &File) -> Result<()> {
            let m = file.metadata().map_err(|_| storage())?;
            let p = self.path.symlink_metadata().map_err(|_| storage())?;
            require(
                self.inode == (m.dev(), m.ino()) && self.inode == (p.dev(), p.ino()),
                "consent_storage",
            )
        }

        pub fn issue(
            &self,
            job: &RunJob,
            identity: &str,
            review: &Review,
            scope: &SkillScope,
            limit: u32,
            ttl: Duration,
        ) -> Result<Grant> {
            self.locked()?;
            let consent = Consent::issue(
                &self.id,
                &binding(job)?,
                identity,
                review,
                scope,
                limit,
                ttl,
            )?;
            Ok(Grant {
                consent,
                state: Mutex::default(),
                drained: Condvar::new(),
            })
        }

        pub fn used(&self, grant: &Grant) -> Result<u32> {
            self.locked()?.1.count(&grant.consent)
        }

        pub fn audit(&self) -> Vec<Audit> {
            self.log.lock().unwrap().clone()
        }

        pub fn trigger(
            &self,
            job: &RunJob,
            call: Trigger<'_>,
            bytes: &[u8],
            published: Option<Published<'_>>,
            queued: impl FnOnce(Control),
        ) -> Result<Report> {
            let start = Instant::now();
            let mut audit = Audit {
                decision: String::new(),
                ordinal: None,
                plan: None,
                claim: None,
                consent: call.grant.map(|g| g.consent.id.clone()),
                qualification: call.grant.map(|g| g.consent.qualification.clone()),
                outcome: None,
                admission_ns: None,
            };
            let result = (|| {
                let grant = call
                    .grant
                    .ok_or_else(|| Fault::refuse("consent_required"))?;
                let key = binding(job)?;
                grant.consent.authenticate(&self.id, &key, call.identity)?;
                let invocation = Invocation::decode(bytes)?;
                let query = invocation.rejoin()?;
                let prior = match job.lookup(&query) {
                    Ok(reply) => Some(reply),
                    Err(e) if e.code == "unknown_run" => None,
                    Err(e) => return Err(e),
                };
                let original = invocation.context().to_owned();
                // Only R19 can interpret slots. Re-encode with Run's own
                // normalization before joining the two durable identities.
                let (body, context) = call.review.expand(invocation).map_err(|e| {
                    if prior.is_some() {
                        Fault::refuse("run_body_changed")
                    } else {
                        e
                    }
                })?;
                let request = Request::decode(&body)?;
                let Request::Execute(plan) = &request else {
                    return Err(Fault::refuse("invalid_request"));
                };
                let canonical = request.encode()?;
                // This is the exact key of Ledger::admit_run, including the
                // authenticated principal, incarnation and session.
                audit.claim = Some(frame::digest(&serde_json::to_vec(&(&key, &plan.run_id))?));
                audit.plan = Some(frame::digest(&canonical));
                let gate = Gate {
                    issuer: self,
                    grant,
                    review: call.review,
                    scope: call.scope,
                    claim: audit.claim.as_deref().unwrap(),
                    plan: audit.plan.as_deref().unwrap(),
                    reservation: std::cell::Cell::new(None),
                    start,
                };
                let run = (|| {
                    if prior.is_some() {
                        return job.lookup(&canonical).map(Report::replay);
                    }
                    // If the journal appeared between the two reads, use its
                    // factual replay. Never turn a reservation into a retry.
                    // Read the ID and count under the same file lock so a
                    // racing duplicate cannot look like an exhausted new ID.
                    let (existing, count) = gate.usage()?;
                    if existing.is_some() {
                        return job.lookup(&canonical).map(Report::replay).map_err(|e| {
                            if e.code == "invalid_context" {
                                Fault::refuse("consent_unresolved")
                            } else {
                                e
                            }
                        });
                    }
                    gate.check()?;
                    require(count < grant.consent.limit, "consent_exhausted")?;
                    let mut live = published.ok_or_else(|| Fault::refuse("invalid_context"))?;
                    require(
                        original == live.frame_id && original == live.observed.context,
                        "invalid_context",
                    )?;
                    live.observed.context = &context;
                    // RunClock carries the consent cutoff into every window,
                    // including the checks before motion and after dwell.
                    // Review::attach and Grant::revoke interrupt that same
                    // ticket when qualification or standing consent changes.
                    live.lease_end = live.lease_end.min(grant.consent.expires);
                    job.execute_inner(
                        &canonical,
                        Some(live),
                        queued,
                        Some((call.review, call.scope)),
                        Some(&gate),
                    )
                })();
                if let Some((ordinal, ns)) = gate.reservation.get() {
                    audit.ordinal = Some(ordinal);
                    audit.admission_ns = Some(ns);
                }
                let report = run?;
                if audit.ordinal.is_none() {
                    require(gate.usage()?.0.is_some(), "consent_unbound")?;
                    audit.decision = "replay".into();
                } else {
                    audit.decision = if grant.revoked() {
                        "consent_revoked"
                    } else if Instant::now() >= grant.consent.expires
                        && report.reply.status != run_protocol::RunStatus::Completed
                    {
                        "consent_expired"
                    } else {
                        "permit"
                    }
                    .into();
                }
                if report
                    .reply
                    .receipts
                    .iter()
                    .any(|r| matches!(r.status, Unproved | Deviated | InputUncertain))
                {
                    call.review.quarantine();
                }
                audit.outcome = Some(frame::digest(&serde_json::to_vec(&(
                    report.reply.status,
                    &report.reply.receipts,
                ))?));
                Ok(report)
            })();
            if let Err(e) = &result {
                audit.decision = e.code.clone();
            }
            self.log.lock().unwrap().push(audit);
            result
        }
    }

    fn binding(job: &RunJob) -> Result<String> {
        Ok(frame::digest(&serde_json::to_vec(&[
            &job.principal,
            &job.incarnation,
            &job.session,
        ])?))
    }

    #[derive(Clone, Copy)]
    pub struct Trigger<'a> {
        pub grant: Option<&'a Grant>,
        pub identity: &'a str,
        pub review: &'a Review,
        pub scope: &'a SkillScope,
    }

    #[derive(Default)]
    struct State {
        revoked: bool,
        active: Option<Control>,
        spent: u32,
    }

    pub struct Grant {
        consent: Consent,
        state: Mutex<State>,
        drained: Condvar,
    }

    impl Grant {
        // Cancellation shares the reactor's send lock. A native call which
        // already won the handoff must drain before revocation is acknowledged.
        pub fn revoke(&self) {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            state.revoked = true;
            if let Some(control) = &state.active {
                control.cancel();
            }
        }

        fn revoked(&self) -> bool {
            self.state.lock().is_ok_and(|s| s.revoked)
        }

        pub fn wait_fenced(&self) {
            let state = self.state.lock().unwrap();
            assert!(state.revoked);
            drop(
                self.drained
                    .wait_while(state, |s| s.active.is_some())
                    .unwrap(),
            );
        }
    }

    pub(super) struct Active<'a>(&'a Grant);
    impl Drop for Active<'_> {
        fn drop(&mut self) {
            self.0
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .active = None;
            self.0.drained.notify_all();
        }
    }

    pub(super) struct Gate<'a> {
        issuer: &'a Issuer,
        grant: &'a Grant,
        review: &'a Review,
        scope: &'a SkillScope,
        claim: &'a str,
        plan: &'a str,
        reservation: std::cell::Cell<Option<(u32, u128)>>,
        start: Instant,
    }

    impl Gate<'_> {
        pub(super) fn check(&self) -> Result<()> {
            if let Some((ordinal, _)) = self.reservation.get() {
                require(self.usage()?.0 == Some(ordinal), "consent_storage")?;
            }
            let state = self.grant.state.lock().map_err(|_| storage())?;
            require(!state.revoked, "consent_revoked")?;
            self.grant.consent.check(self.review, self.scope)
        }

        pub(super) fn attach(&self, control: Control) -> Result<Active<'_>> {
            self.check()?;
            require(
                self.issuer.used(self.grant)? < self.grant.consent.limit,
                "consent_exhausted",
            )?;
            let mut state = self.grant.state.lock().map_err(|_| storage())?;
            require(!state.revoked, "consent_revoked")?;
            require(state.active.is_none(), "consent_busy")?;
            state.active = Some(control);
            Ok(Active(self.grant))
        }

        fn usage(&self) -> Result<(Option<u32>, u32)> {
            let (_file, book) = self.issuer.locked()?;
            let count = book.count(&self.grant.consent)?;
            let state = self.grant.state.lock().map_err(|_| storage())?;
            require(count >= state.spent, "consent_storage")?;
            if let Some(row) = book.uses.get(self.claim) {
                require(row.plan == self.plan, "run_body_changed")?;
                require(row.consent == self.grant.consent.id, "consent_unbound")?;
                return Ok((Some(row.ordinal), count));
            }
            Ok((None, count))
        }

        pub(super) fn reserve(&self, claim: &run_protocol::Claim) -> Result<()> {
            require(
                self.plan == claim.plan_digest
                    && self.claim
                        == frame::digest(&serde_json::to_vec(&(&claim.binding, &claim.run_id))?),
                "run_body_changed",
            )?;
            let (mut file, mut book) = self.issuer.locked()?;
            let mut state = self.grant.state.lock().map_err(|_| storage())?;
            require(!state.revoked, "consent_revoked")?;
            let consent = &self.grant.consent;
            consent.check(self.review, self.scope)?;
            require(!book.uses.contains_key(self.claim), "consent_unresolved")?;
            let count = book.count(consent)?;
            require(count >= state.spent, "consent_storage")?;
            require(count < consent.limit, "consent_exhausted")?;
            let ordinal = count + 1;
            book.uses.insert(
                self.claim.into(),
                Use {
                    consent: consent.id.clone(),
                    plan: self.plan.into(),
                    ordinal,
                },
            );
            // Never refund, including a sync error or a crash before claim.
            state.spent = ordinal;
            book.save(&mut file).map_err(|_| storage())?;
            self.issuer.verify(&file)?;
            self.reservation
                .set(Some((ordinal, self.start.elapsed().as_nanos())));
            Ok(())
        }
    }
}
