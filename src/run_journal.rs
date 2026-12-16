//! Atomic run snapshots. Only the original admission owns a writer. A reader
//! never obtains a plan, a grant, or a way to resume an interrupted dispatch.
use super::{Ledger, MAX_ENTRIES, MAX_JOURNAL_BYTES, Stage, sealed, valid_id};
use crate::{
    Fault, Result, authority,
    frame::{digest, ns},
    native::digest_form,
    require,
    run_protocol::{
        self, Admission, Expect, MAX_RECEIPT_BYTES, MAX_REPLY_BYTES, MAX_STEPS, Observation, Plan,
        Predicate, Receipt, Reply, ReplySchema, Request, RunStatus, Step, StepStatus, Timing,
    },
};
use rustix::fs::{RenameFlags, renameat_with};
use serde::{Deserialize, Serialize};
use std::time::Instant;

/// All three components come from the authenticated resident, never the request.
#[derive(Clone, Copy)]
pub struct RunScope<'a> {
    pub principal: &'a str,
    pub incarnation: &'a str,
    pub session: &'a str,
}

pub enum RunAdmission<'a> {
    Execute(Run<'a>),
    Rejoin(Reply),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Barrier {
    Claim,
    Intent,
    Terminal,
}

/// Native timings are separate from the closed v1 reply's millisecond summary.
#[derive(Debug, Serialize)]
pub struct JournalTiming {
    pub barrier: Barrier,
    pub index: Option<u8>,
    pub journal_sync_ns: u64,
}

fn timed_sync(
    timing: &mut Vec<JournalTiming>,
    barrier: Barrier,
    index: Option<u8>,
    write: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let start = Instant::now();
    // Keep the existing transport stage vocabulary. Individual syncs belong
    // to the run, not the aggregated dispatch timing on an MCP reply.
    let result = authority::timed("dispatch", write);
    timing.push(JournalTiming {
        barrier,
        index,
        journal_sync_ns: ns(start),
    });
    result
}

// Retain only the identities needed to verify receipts and render the untouched
// suffix. In particular, never persist the opaque context or text to be typed.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StepKey {
    action: String,
    expectation: String,
    read: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    wait: Option<bool>,
}

impl StepKey {
    fn new(step: &Step) -> Result<Self> {
        Ok(Self {
            action: digest(&serde_json::to_vec(&(
                &step.action,
                &step.target,
                &step.precondition,
            ))?),
            expectation: digest(&serde_json::to_vec(&(&step.expect, &step.wait_until))?),
            read: step.is_read(),
            wait: Some(step.wait_until.is_some()),
        })
    }

    fn proves_no_wait(&self) -> Result<bool> {
        if let Some(wait) = self.wait {
            return Ok(!wait);
        }
        // Earlier snapshots sealed only the expectation digest. The three
        // parameterless expectations can prove absence of a wait by digest.
        // A region needs its box from a matching execute retry.
        for expect in [Expect::State {}, Expect::Value {}, Expect::Document {}] {
            if self.expectation == digest(&serde_json::to_vec(&(expect, None::<Predicate>))?) {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

// An intent cannot express an ACK, a dispatch count or a successful outcome.
// Those facts only exist in the separately committed receipt.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    index: u8,
    proposal_id: Option<String>,
    epoch: u64,
    sequence: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    binding: String,
    run_id: String,
    plan_digest: String,
    evidence_policy: String,
    steps: Vec<StepKey>,
    receipts: Vec<Receipt>,
    intent: Option<Intent>,
}

impl Record {
    fn receipt(
        &self,
        index: usize,
        proposal: Option<&str>,
        epoch: u64,
        sequence: u64,
    ) -> Result<Receipt> {
        let key = &self.steps[index];
        Ok(Receipt {
            index: index as u8,
            proposal_id: proposal.map(str::to_owned),
            plan_digest: self.plan_digest.clone(),
            action_digest: key.action.clone(),
            expectation_digest: key.expectation.clone(),
            status: if key.read {
                StepStatus::Deviated
            } else {
                StepStatus::InputUncertain
            },
            reason: "intent_without_terminal".into(),
            epoch: [epoch; 2],
            sequence: [sequence; 2],
            motion: false,
            dispatch_count: key.read.then_some(0),
            ack: None,
            evidence_digest: None,
            stability_policy: None,
            stability_ms: None,
            native_outcome: None,
            wait_outcome: None,
            custody: serde_json::from_value("fenced".into())?,
            elapsed_ms: 0,
            evidence_policy: self.evidence_policy.clone(),
        })
    }

    fn check_receipt(&self, index: usize, r: &Receipt) -> Result<()> {
        let step = &self.steps[index];
        require(
            usize::from(r.index) == index
                && r.plan_digest == self.plan_digest
                && r.evidence_policy == self.evidence_policy
                && r.action_digest == step.action
                && r.expectation_digest == step.expectation
                && r.status != StepStatus::NotAttempted
                && if step.read {
                    r.proposal_id.is_none()
                        && r.dispatch_count == Some(0)
                        && r.ack.is_none()
                        && !r.motion
                } else {
                    r.proposal_id.is_some()
                        && r.status != StepStatus::Passed
                        && (r.status != StepStatus::Settled
                            || match r.wait_outcome.as_deref() {
                                Some(outcome) => outcome == "verified",
                                None => step.proves_no_wait()?,
                            })
                        && self.receipts[..index]
                            .iter()
                            .all(|other| other.proposal_id != r.proposal_id)
                },
            "receipt_mismatch",
        )?;
        r.encode()?;
        Ok(())
    }

    fn reply(mut self, active: bool, start: Instant, queue_ms: u32) -> Result<Reply> {
        let total = self.steps.len();
        require(
            (1..=MAX_STEPS).contains(&total)
                && digest_form(&self.plan_digest, 64)
                && !self.evidence_policy.is_empty()
                && self.receipts.len() + usize::from(self.intent.is_some()) <= total,
            "corrupt_journal",
        )?;
        if let Some(intent) = self.intent.take() {
            let index = usize::from(intent.index);
            require(index == self.receipts.len(), "corrupt_journal")?;
            if !active {
                self.receipts.push(self.receipt(
                    index,
                    intent.proposal_id.as_deref(),
                    intent.epoch,
                    intent.sequence,
                )?);
            }
        }
        for (index, r) in self.receipts.iter().enumerate() {
            self.check_receipt(index, r)?;
        }
        let prefix = self
            .receipts
            .iter()
            .take_while(|r| verified(r.status))
            .count();
        let (status, stop_index, reason) = if let Some(stop) = self.receipts.get(prefix) {
            require(self.receipts.len() == prefix + 1, "corrupt_journal")?;
            let status = if stop.status == StepStatus::CancelledBeforeInput {
                RunStatus::Cancelled
            } else {
                RunStatus::Stopped
            };
            let (epoch, sequence, reason) = (stop.epoch[1], stop.sequence[1], stop.reason.clone());
            for i in prefix + 1..total {
                let mut skipped = self.receipt(i, None, epoch, sequence)?;
                skipped.status = StepStatus::NotAttempted;
                skipped.dispatch_count = Some(0);
                skipped.reason = "not_attempted".into();
                skipped.custody.clone_from(&self.receipts[prefix].custody);
                skipped.encode()?;
                self.receipts.push(skipped);
            }
            (status, Some(prefix as u8), reason)
        } else if prefix == total {
            (RunStatus::Completed, None, "completed".into())
        } else {
            (RunStatus::Pending, None, "pending".into())
        };
        let reply = Reply {
            schema: ReplySchema::V1,
            run_id: self.run_id,
            plan_digest: self.plan_digest,
            evidence_policy: self.evidence_policy,
            status,
            verified_prefix: prefix as u8,
            stop_index,
            reason,
            receipts: self.receipts,
            timing: Timing {
                elapsed_ms: start.elapsed().as_millis() as u32,
                queue_ms,
            },
            next_context: None,
        };
        // The sealed step identities above bind this snapshot even after the
        // live protocol claim is gone. Never mint a new claim just to replay.
        require(
            serde_json::to_vec(&reply)?.len() <= MAX_REPLY_BYTES,
            "reply_too_large",
        )?;
        Ok(reply)
    }
}

fn verified(status: StepStatus) -> bool {
    matches!(status, StepStatus::Settled | StepStatus::Passed)
}

impl Ledger {
    /// Resolve scope and canonical intent in one transaction. Only ENOENT is
    /// absence. A damaged or unreadable record can never grant a new execution.
    pub fn admit_run(
        &self,
        scope: RunScope<'_>,
        bytes: &[u8],
        live: Option<&Observation<'_>>,
    ) -> Result<RunAdmission<'_>> {
        let start = Instant::now();
        let components = [scope.principal, scope.incarnation, scope.session];
        require(components.iter().all(|s| !s.is_empty()), "wrong_binding")?;
        let binding = digest(&serde_json::to_vec(&components)?);
        let request = Request::decode(bytes)?;
        let id = match &request {
            Request::Execute(plan) => &plan.run_id,
            Request::Rejoin { run_id, .. } => run_id,
        };
        let key = digest(&serde_json::to_vec(&(&binding, id))?);
        let name = format!("run-{key}.json");
        let queued = Instant::now();
        let active = self.transaction()?;
        let queue_ms = queued.elapsed().as_millis() as u32;
        self.check_dir()?;
        if let Some(mut record) = self.read_record::<Record>(&name)? {
            require(
                record.binding == binding && record.run_id == *id,
                "unknown_run",
            )?;
            if let Request::Execute(plan) = &request {
                require(
                    record.plan_digest == digest(&request.encode()?),
                    "run_body_changed",
                )?;
                require(record.steps.len() == plan.steps.len(), "corrupt_journal")?;
                for (key, step) in record.steps.iter_mut().zip(&plan.steps) {
                    key.wait.get_or_insert(step.wait_until.is_some());
                }
            }
            return Ok(RunAdmission::Rejoin(record.reply(
                active.contains(&name),
                start,
                queue_ms,
            )?));
        }
        require(!active.contains(&name), "run_fenced")?;
        // The scratch inode is never replay evidence. Its name alone prevents
        // a fresh claim if the authoritative snapshot was lost mid-attempt.
        let reservation = format!(".stage-{key}");
        self.require_absent(&reservation, "run_fenced")?;
        let Admission::Execute {
            request: Request::Execute(plan),
            claim,
        } = run_protocol::admit(bytes, &binding, None, live)?
        else {
            return Err(Fault::refuse("unknown_run"));
        };
        let count = plan.steps.len();
        require(count <= MAX_ENTRIES, "proposal_limit")?;
        let record = Record {
            binding: claim.binding,
            run_id: claim.run_id,
            plan_digest: claim.plan_digest,
            evidence_policy: plan.evidence_policy.clone(),
            steps: plan.steps.iter().map(StepKey::new).collect::<Result<_>>()?,
            receipts: Vec::with_capacity(count),
            intent: None,
        };
        let header = sealed(&record)?;
        // Each ordinal needs at most one bounded receipt. The unresolved
        // intent uses that same slot and is smaller than its receipt.
        let reserve = header.len() + count * (MAX_RECEIPT_BYTES + 1);
        require(reserve <= MAX_JOURNAL_BYTES, "journal_capacity")?;
        self.reserve_files(2)?;
        let mut current = Stage::new(self, reserve)?;
        let spare = Stage::at(self, reservation, reserve)?;
        let mut timing = Vec::with_capacity(1 + 2 * count);
        timed_sync(&mut timing, Barrier::Claim, None, || {
            current.install(&name, &header, true)
        })?;
        Ok(RunAdmission::Execute(Run {
            plan: Box::new(plan),
            record,
            current,
            spare,
            timing,
            fenced: false,
        }))
    }
}

impl Stage<'_> {
    /// The two preallocated inodes alternate roles. Never overwrite the
    /// authoritative one. An exchange keeps the old snapshot available for
    /// rollback if the directory barrier fails.
    fn replace(&mut self, current: &mut Self, bytes: &[u8]) -> Result<()> {
        let ledger = self.ledger;
        ledger.check_dir()?;
        self.check_inode()?;
        self.prepare(bytes)?;
        current.check_inode()?;
        let exchange = || {
            renameat_with(
                &ledger.dir,
                self.name.as_str(),
                &ledger.dir,
                current.name.as_str(),
                RenameFlags::EXCHANGE,
            )
        };
        exchange()?;
        if let Err(failure) = ledger.sync(&ledger.dir) {
            exchange().map_err(Fault::cleanup)?;
            ledger.dir.sync_all().map_err(Fault::cleanup)?;
            return Err(failure);
        }
        std::mem::swap(&mut self.file, &mut current.file);
        Ok(())
    }
}

/// A live dispatch hides the provisional receipt from concurrent readers.
/// On error or unwind they must see the unresolved intent, even before restart.
struct InFlight<'a> {
    ledger: &'a Ledger,
    name: String,
}

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        if let Ok(mut active) = self.ledger.transaction() {
            active.remove(&self.name);
        }
    }
}

pub struct Run<'a> {
    plan: Box<Plan>,
    record: Record,
    current: Stage<'a>,
    spare: Stage<'a>,
    timing: Vec<JournalTiming>,
    fenced: bool,
}

impl Drop for Run<'_> {
    fn drop(&mut self) {
        // Preserve the scoped reservation across a restart when the named
        // snapshot can no longer account for a possible dispatch.
        if self.current.check_inode().is_err() {
            self.spare.temporary = false;
        }
    }
}

impl Run<'_> {
    pub fn plan(&self) -> &Plan {
        &self.plan
    }

    pub fn timing(&self) -> &[JournalTiming] {
        &self.timing
    }

    fn persist(&mut self, barrier: Barrier, index: u8) -> Result<()> {
        timed_sync(&mut self.timing, barrier, Some(index), || {
            self.spare
                .replace(&mut self.current, &sealed(&self.record)?)
        })
    }

    /// Run the native operation exactly once, between the intent and terminal
    /// barriers. The executor must revalidate its grant inside the callback.
    /// Return Ok with a factual receipt for a known refusal or deviation.
    /// An error after intent leaves the durable uncertainty fence in place.
    pub fn step(
        &mut self,
        index: u8,
        proposal: Option<&str>,
        epoch: u64,
        sequence: u64,
        dispatch: impl FnOnce(&Step, &mut Receipt) -> Result<()>,
    ) -> Result<&Receipt> {
        require(!self.fenced, "run_fenced")?;
        let i = usize::from(index);
        require(
            i == self.record.receipts.len() && i < self.plan.steps.len(),
            "invalid_step_index",
        )?;
        require(
            if self.plan.steps[i].is_read() {
                proposal.is_none()
            } else {
                proposal.is_some_and(valid_id)
                    && self
                        .record
                        .receipts
                        .iter()
                        .all(|r| r.proposal_id.as_deref() != proposal)
            },
            "invalid_proposal",
        )?;
        let mut terminal = self.record.receipt(i, proposal, epoch, sequence)?;
        // Recovery must always be representable, even if the executor never returns.
        terminal.encode()?;
        self.fenced = true;
        self.record.intent = Some(Intent {
            index,
            proposal_id: terminal.proposal_id.clone(),
            epoch,
            sequence,
        });
        let ledger = self.current.ledger;
        let mut active = ledger.transaction()?;
        self.persist(Barrier::Intent, index)?;
        active.insert(self.current.name.clone());
        drop(active);
        let _flight = InFlight {
            ledger,
            name: self.current.name.clone(),
        };
        dispatch(&self.plan.steps[i], &mut terminal)?;
        require(
            terminal.proposal_id.as_deref() == proposal
                && terminal.epoch[0] == epoch
                && terminal.sequence[0] == sequence,
            "receipt_mismatch",
        )?;
        self.record.check_receipt(i, &terminal)?;
        self.record.intent = None;
        self.record.receipts.push(terminal);
        let _guard = ledger.transaction()?;
        self.persist(Barrier::Terminal, index)?;
        let committed = &self.record.receipts[i];
        self.fenced = !verified(committed.status);
        Ok(committed)
    }
}
