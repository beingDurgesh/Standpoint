//! Durable run claims. Only the original admission owns a writer. A reader
//! never obtains a plan, a grant, or a way to resume an interrupted dispatch.
use super::{
    Ledger, MAX_ENTRIES, MAX_JOURNAL_BYTES, Stage, read_private, sealed, unseal, valid_id,
};
use crate::{
    Fault, Result, authority,
    frame::{digest, ns},
    native::digest_form,
    require,
    run_protocol::{
        self, Admission, Custody, Expect, MAX_RECEIPT_BYTES, MAX_REPLY_BYTES, MAX_STEPS,
        Observation, Plan, Predicate, Receipt, Reply, ReplySchema, Request, Return, RunStatus,
        Step, StepStatus, Timing,
    },
    run_reactor::{InputCheck, record_input_checks},
};
use rustix::fs::{
    AtFlags, FallocateFlags, Mode, OFlags, RenameFlags, fallocate, openat, renameat_with, statat,
    unlinkat,
};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashSet, VecDeque},
    fs::File,
    io::Write,
    os::unix::fs::{FileExt, MetadataExt},
    time::Instant,
};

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
    /// One physical barrier, indexed by the completed step.
    TerminalAndIntent,
}

/// Native timings are separate from the closed v1 reply's millisecond summary.
#[derive(Debug, Serialize)]
pub struct JournalTiming {
    pub barrier: Barrier,
    pub index: Option<u8>,
    pub journal_sync_ns: u64,
}

#[derive(Serialize)]
struct StepChecks {
    index: u8,
    checks: Vec<InputCheck>,
}

/// A private timing row for the existing resident log. It carries no grant
/// or input payload and is separate from the durable receipt and reply codecs.
#[derive(Serialize)]
pub(crate) struct ReceiptTiming {
    run_id_sha256: String,
    plan_digest: String,
    admission_ns: u64,
    requested_return: Return,
    effective_return: &'static str,
    min_room_ms: Vec<Option<u32>>,
    refused_index: Option<usize>,
    steps: Vec<StepChecks>,
}

impl ReceiptTiming {
    pub(crate) fn new(
        plan: &Plan,
        plan_digest: String,
        admission_ns: u64,
        min_room_ms: Vec<Option<u32>>,
    ) -> Self {
        Self {
            run_id_sha256: digest(plan.run_id.as_bytes()),
            plan_digest,
            admission_ns,
            requested_return: plan.projection,
            // Record::reply renders one shared shape for both modes. A
            // refusal also supplies no projection evidence.
            effective_return: "unknown",
            min_room_ms,
            refused_index: None,
            steps: Vec::new(),
        }
    }

    pub(crate) fn refuse(mut self, index: usize) {
        self.refused_index = Some(index);
        self.write();
    }

    fn write(&self) {
        let stderr = std::io::stderr();
        // The launcher already redirects resident logs. Avoid blocking on a
        // reader when this code runs inside an embedded or serial MCP host.
        if !rustix::fs::fstat(&stderr).is_ok_and(|stat| {
            rustix::fs::FileType::from_raw_mode(stat.st_mode) == rustix::fs::FileType::RegularFile
        }) {
            return;
        }
        if let Ok(row) = serde_json::to_string(self) {
            let _ = writeln!(stderr.lock(), "standpoint.run.join/v1 {row}");
        }
    }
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
// Those facts only exist in the terminal for this same step.
#[derive(PartialEq, Serialize, Deserialize)]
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
    fn proposal_valid(&self, index: usize, proposal: Option<&str>) -> bool {
        if self.steps[index].read {
            proposal.is_none()
        } else {
            proposal.is_some_and(valid_id)
                && self
                    .receipts
                    .iter()
                    .all(|r| r.proposal_id.as_deref() != proposal)
        }
    }

    fn check_intent(&self, intent: &Intent) -> Result<()> {
        require(
            self.receipts.last().is_none_or(|r| verified(r.status)),
            "corrupt_journal",
        )?;
        self.begin_step(
            usize::from(intent.index),
            intent.proposal_id.as_deref(),
            intent.epoch,
            intent.sequence,
        )
        .map_err(|_| Fault::refuse("corrupt_journal"))?;
        Ok(())
    }

    fn begin_step(
        &self,
        index: usize,
        proposal: Option<&str>,
        epoch: u64,
        sequence: u64,
    ) -> Result<Receipt> {
        require(
            index == self.receipts.len() && index < self.steps.len(),
            "invalid_step_index",
        )?;
        require(self.proposal_valid(index, proposal), "invalid_proposal")?;
        let terminal = self.receipt(index, proposal, epoch, sequence)?;
        // Recovery must fit even if the executor never returns.
        terminal.encode()?;
        Ok(terminal)
    }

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
            matched: None,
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

// A run owns one fixed extent: a claim and at most two frames per step.
// Each frame starts in a fresh block so an interrupted append never has
// to rewrite the preceding intent. SPJ1 | hex length | [seq,prev,body] |
// hex SHA-256 of everything through the body | zero padding.
const MAGIC: &[u8] = b"SPJ1";
const BLOCK: usize = 4096;
const SEAL: usize = 64;

struct Segment {
    image: Vec<u8>,
    next: usize,
    tip: String,
}

fn frame(n: usize, prev: &str, body: impl Serialize) -> Result<(Vec<u8>, String)> {
    let payload = serde_json::to_vec(&(n, prev, body))?;
    let mut bytes = format!("SPJ1{:04x}", payload.len()).into_bytes();
    bytes.extend(payload);
    let seal = digest(&bytes);
    bytes.extend_from_slice(seal.as_bytes());
    Ok((bytes, seal))
}

fn packet(block: &[u8]) -> Option<(&[u8], &str)> {
    let len = std::str::from_utf8(block.strip_prefix(MAGIC)?.get(..4)?).ok()?;
    let end = 8 + usize::from_str_radix(len, 16).ok()?;
    let seal = std::str::from_utf8(block.get(end..end + SEAL)?).ok()?;
    (block[end + SEAL..].iter().all(|&b| b == 0) && digest(&block[..end]) == seal)
        .then(|| (&block[8..end], seal))
}

fn decode_frame<T: serde::de::DeserializeOwned>(
    bytes: &[u8],
    index: usize,
    tip: &str,
) -> Result<T> {
    let (n, prev, body): (usize, &str, T) =
        serde_json::from_slice(bytes).map_err(|_| Fault::refuse("corrupt_journal"))?;
    require(n == index && prev == tip, "corrupt_journal")?;
    Ok(body)
}

impl Segment {
    fn prepare(stage: &Stage<'_>, record: &Record) -> Result<Option<Self>> {
        Self::reserve(stage, record, 2 * record.steps.len())
    }

    // One claim block and a fixed number of later frames, whatever they carry.
    fn reserve(stage: &Stage<'_>, header: impl Serialize, frames: usize) -> Result<Option<Self>> {
        let extent = (1 + frames) * BLOCK;
        let (mut image, tip) = frame(0, "", header)?;
        if image.len() > BLOCK || extent > MAX_JOURNAL_BYTES {
            return Ok(None);
        }
        // The smaller atomic reservation still exists. Downgrade only here,
        // before any claim or dispatch, never as a response to a bad journal.
        let reserve = || {
            #[cfg(test)]
            if let Some(fault) = super::SEGMENT_FAULT.take() {
                return Err(fault);
            }
            fallocate(&stage.file, FallocateFlags::KEEP_SIZE, 0, extent as u64)
        };
        match reserve() {
            Ok(()) => {}
            Err(Errno::NOSPC | Errno::DQUOT | Errno::FBIG) => return Ok(None),
            Err(error) => return Err(Fault::runtime(error)),
        }
        // Stage::install writes the zeros as well as the claim, then syncs
        // the file and the directory before giving the caller its writer.
        image.resize(extent, 0);
        Ok(Some(Self {
            image,
            next: 1,
            tip,
        }))
    }

    fn recover(bytes: &[u8]) -> Result<Record> {
        let (blocks, _) = bytes.as_chunks::<BLOCK>();
        let (header, mut tip) = blocks
            .first()
            .and_then(|block| packet(block))
            .ok_or_else(|| Fault::refuse("corrupt_journal"))?;
        let mut record: Record = decode_frame(header, 0, "")?;
        let count = record.steps.len();
        require(
            (1..=MAX_STEPS).contains(&count)
                && bytes.len() == (1 + 2 * count) * BLOCK
                && record.intent.is_none()
                && record.receipts.is_empty()
                && record.steps.iter().all(|s| s.wait.is_some()),
            "corrupt_journal",
        )?;
        let mut joint_read = false;
        for (i, block) in blocks.iter().enumerate().skip(1) {
            let Some((payload, link)) = packet(block) else {
                // A zero suffix is unused capacity. A torn last terminal
                // (including a joint write) leaves the prior intent unresolved.
                // Never skip a hole or infer a new intent from damaged bytes.
                require(
                    (block.iter().all(|&b| b == 0) || record.intent.is_some())
                        && bytes[(i + 1) * BLOCK..].iter().all(|&b| b == 0),
                    "corrupt_journal",
                )?;
                break;
            };
            let (terminal, intent): (Option<Receipt>, Option<Intent>) =
                decode_frame(payload, i, tip)?;
            require(terminal.is_some() || intent.is_some(), "corrupt_journal")?;
            let joint = terminal.is_some() && intent.is_some();
            if let Some(r) = terminal {
                let old = record
                    .intent
                    .take()
                    .ok_or_else(|| Fault::refuse("corrupt_journal"))?;
                require(
                    r.index == old.index
                        && r.proposal_id == old.proposal_id
                        && r.epoch[0] == old.epoch
                        && r.sequence[0] == old.sequence
                        && intent.as_ref().is_none_or(|next| {
                            (next.epoch, next.sequence) == (r.epoch[1], r.sequence[1])
                        }),
                    "corrupt_journal",
                )?;
                record.receipts.push(r);
            } else if let Some(old) = &record.intent {
                // A refreshed read may supersede its inert read reservation.
                // No proposal, including one without a terminal, can be replaced.
                require(joint_read && old.proposal_id.is_none(), "corrupt_journal")?;
            }
            if let Some(next) = &intent {
                record.check_intent(next)?;
            }
            joint_read = joint
                && intent
                    .as_ref()
                    .is_some_and(|next| next.proposal_id.is_none());
            record.intent = intent;
            tip = link;
        }
        Ok(record)
    }

    // The writer's image is exactly the validated prefix plus unused zeros.
    // Recheck the entire bounded extent under the transaction, including
    // before consuming an intent synced by the previous step.
    fn check(&self, current: &Stage<'_>, spare: &Stage<'_>) -> Result<()> {
        current.ledger.check_dir()?;
        current.check_inode()?;
        spare.check_inode()?;
        require(
            current.file.metadata()?.len() == self.image.len() as u64,
            "invalid_journal",
        )?;
        let mut bytes = vec![0; self.image.len()];
        current.file.read_exact_at(&mut bytes, 0)?;
        require(bytes == self.image, "corrupt_journal")
    }

    fn append(
        &mut self,
        current: &Stage<'_>,
        spare: &Stage<'_>,
        terminal: Option<&Receipt>,
        intent: Option<&Intent>,
    ) -> Result<()> {
        // Never spend the last reserved frame on an intent.
        let required = if intent.is_some() { 2 } else { 1 };
        self.write(current, spare, (terminal, intent), required)
    }

    fn write(
        &mut self,
        current: &Stage<'_>,
        spare: &Stage<'_>,
        body: impl Serialize,
        required: usize,
    ) -> Result<()> {
        self.check(current, spare)?;
        let (bytes, tip) = frame(self.next, &self.tip, body)?;
        let offset = self.next * BLOCK;
        require(
            bytes.len() <= BLOCK && offset + required * BLOCK <= self.image.len(),
            "journal_capacity",
        )?;
        let file = &current.file;
        self.image[offset..offset + bytes.len()].copy_from_slice(&bytes);
        file.write_all_at(&bytes, offset as u64)?;
        if let Err(fault) = current.ledger.sync(file) {
            // A failed sync can still leave a complete frame in page cache.
            // Undo only our exact, still named write. A partial write or a
            // displaced/changed inode belongs to recovery, never to repair.
            self.check(current, spare)?;
            file.write_all_at(&[0; BLOCK], offset as u64)
                .map_err(Fault::cleanup)?;
            file.sync_all().map_err(Fault::cleanup)?;
            return Err(fault);
        }
        self.check(current, spare)?;
        self.tip = tip;
        self.next += 1;
        Ok(())
    }
}

// One append-only file remembers every identity whose own record may be gone.
// It reuses the run journal's sealed, chained frames, one per batch.
const SPENT: &str = "spent.ids";
const SPENT_BATCH: usize = 32;
const SPENT_BLOCK: usize = 2048;
const SPENT_BLOCKS: usize = 8192;
/// The newest reported runs keep their records even when the directory is full.
const REPORTED_RUNS: usize = 256;

pub(super) fn spent_id(digest: &str) -> Result<u128> {
    digest
        .get(..32)
        .and_then(|hex| u128::from_str_radix(hex, 16).ok())
        .ok_or_else(|| Fault::refuse("corrupt_journal"))
}

/// Identities that can never be admitted again: the proposals of every closed
/// history segment and every retired run.
#[derive(Default)]
pub(super) struct Spent {
    ids: Option<HashSet<u128>>,
    blocks: usize,
    tip: String,
    /// Finished runs this process has already answered for, oldest first. A
    /// record that nobody has read since a restart is not in here.
    reported: VecDeque<String>,
}

impl Spent {
    fn load(&mut self, dir: &File) -> Result<&mut HashSet<u128>> {
        if self.ids.is_none() {
            let (mut ids, mut blocks, mut tip) = (HashSet::new(), 0, String::new());
            let bytes = read_private(dir, SPENT, SPENT_BLOCKS * SPENT_BLOCK)?
                .map_or_else(Vec::new, |(_, bytes)| bytes);
            for block in bytes.chunks(SPENT_BLOCK) {
                let Some((payload, seal)) = packet(block) else {
                    // Nothing was removed on the strength of an append that
                    // never finished. Any other damage could hide an identity.
                    require(
                        bytes.len().div_ceil(SPENT_BLOCK) == blocks + 1
                            && (block.len() < SPENT_BLOCK || block.iter().all(|&b| b == 0)),
                        "corrupt_journal",
                    )?;
                    break;
                };
                for id in decode_frame::<Vec<String>>(payload, blocks, &tip)? {
                    ids.insert(spent_id(&id)?);
                }
                tip = seal.to_owned();
                blocks += 1;
            }
            (self.blocks, self.tip) = (blocks, tip);
            self.ids = Some(ids);
        }
        self.ids
            .as_mut()
            .ok_or_else(|| Fault::refuse("corrupt_journal"))
    }

    pub(super) fn contains(&mut self, dir: &File, id: u128) -> Result<bool> {
        Ok(self.load(dir)?.contains(&id))
    }

    /// Durable on return. Only then may the caller remove what it replaces.
    pub(super) fn record(&mut self, ledger: &Ledger, ids: &[u128]) -> Result<()> {
        let known = self.load(&ledger.dir)?;
        let fresh: Vec<u128> = ids
            .iter()
            .copied()
            .filter(|id| !known.contains(id))
            .collect();
        if fresh.is_empty() {
            return Ok(());
        }
        require(self.blocks < SPENT_BLOCKS, "journal_capacity")?;
        let body: Vec<String> = fresh.iter().map(|id| format!("{id:032x}")).collect();
        let (mut bytes, tip) = frame(self.blocks, &self.tip, body)?;
        require(bytes.len() <= SPENT_BLOCK, "journal_capacity")?;
        bytes.resize(SPENT_BLOCK, 0);
        let mut flags = OFlags::RDWR | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        if self.blocks == 0 {
            flags |= OFlags::CREATE;
        }
        let file = File::from(openat(&ledger.dir, SPENT, flags, Mode::RUSR | Mode::WUSR)?);
        let (m, offset) = (file.metadata()?, (self.blocks * SPENT_BLOCK) as u64);
        require(
            m.is_file()
                && m.uid() == rustix::process::getuid().as_raw()
                && m.mode() & 0o777 == 0o600
                && m.nlink() == 1
                && m.len() >= offset,
            "invalid_journal",
        )?;
        file.write_all_at(&bytes, offset)?;
        file.set_len(offset + SPENT_BLOCK as u64)?;
        ledger.sync(&file)?;
        if self.blocks == 0 {
            ledger.sync(&ledger.dir)?;
        }
        self.load(&ledger.dir)?.extend(fresh);
        self.blocks += 1;
        self.tip = tip;
        Ok(())
    }

    fn report(&mut self, name: &str) {
        if !self.reported.iter().any(|known| known == name) {
            self.reported.push_back(name.to_owned());
        }
    }
}

/// Possible delivery without a known count keeps its record and its fence.
fn finished(reply: &Reply) -> bool {
    reply.status != RunStatus::Pending
        && reply.receipts.iter().all(|r| {
            r.status != StepStatus::InputUncertain
                && r.dispatch_count.is_some()
                && r.custody != Custody::Fenced
        })
}

impl Ledger {
    /// Retire one batch of the oldest finished and reported runs. Their
    /// identities stay spent. False when no run may give up its record.
    pub(super) fn retire_runs(&self) -> Result<bool> {
        let mut spent = self.spent()?;
        let (mut batch, mut ids, mut held) = (Vec::new(), Vec::new(), Vec::new());
        while batch.len() < SPENT_BATCH && spent.reported.len() > REPORTED_RUNS {
            let Some(name) = spent.reported.pop_front() else {
                break;
            };
            let key = name.trim_start_matches("run-").trim_end_matches(".json");
            // A reservation outlives its run only while the writer exists or
            // after it could no longer account for a dispatch.
            let reservation = format!(".stage-{key}");
            match statat(&self.dir, reservation.as_str(), AtFlags::SYMLINK_NOFOLLOW) {
                Err(Errno::NOENT) => {
                    ids.push(spent_id(key)?);
                    batch.push(name);
                }
                _ => held.push(name),
            }
        }
        spent.reported.extend(held);
        if let Err(error) = spent.record(self, &ids) {
            for name in batch.into_iter().rev() {
                spent.reported.push_front(name);
            }
            return Err(error);
        }
        for name in &batch {
            match unlinkat(&self.dir, name.as_str(), AtFlags::empty()) {
                Ok(()) | Err(Errno::NOENT) => {}
                Err(error) => return Err(Fault::runtime(error)),
            }
        }
        Ok(!batch.is_empty())
    }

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
        if let Some((file, bytes)) = self.read_file(&name)? {
            let mut record: Record = if bytes.starts_with(MAGIC) {
                let record = Segment::recover(&bytes)?;
                // A process may have died between pwrite and fsync. Even a
                // checksum-valid surviving frame must be durable to publish.
                file.sync_all()?;
                record
            } else {
                unseal(&bytes)?
            };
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
            let reply = record.reply(active.contains(&name), start, queue_ms)?;
            if finished(&reply) {
                self.spent()?.report(&name);
            }
            return Ok(RunAdmission::Rejoin(reply));
        }
        require(
            !self.spent()?.contains(&self.dir, spent_id(&key)?)?,
            "run_retired",
        )?;
        require(!active.contains(&name), "run_fenced")?;
        // The reservation is never replay evidence. Its name prevents a
        // fresh claim if the authoritative file has been lost.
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
        self.reserve(2)?;
        let mut current = Stage::new(self, reserve)?;
        let segment = Segment::prepare(&current, &record)?;
        // Both formats leave the reservation temporary until Run::drop checks the journal.
        let spare = Stage::at(
            self,
            reservation,
            if segment.is_some() { 0 } else { reserve },
        )?;
        let mut timing = Vec::with_capacity(1 + 2 * count);
        timed_sync(&mut timing, Barrier::Claim, None, || {
            let bytes = segment.as_ref().map_or(&header, |s| &s.image);
            current.install(&name, bytes, true)?;
            if let Some(s) = &segment {
                s.check(&current, &spare)?;
            }
            Ok(())
        })?;
        let receipt_timing = ReceiptTiming::new(
            &plan,
            record.plan_digest.clone(),
            claim.admission_ns,
            claim.min_room_ms,
        );
        Ok(RunAdmission::Execute(Run {
            plan: Box::new(plan),
            record,
            current,
            spare,
            segment: segment.map(Box::new),
            staged: None,
            timing,
            receipt_timing: Box::new(receipt_timing),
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
pub(crate) struct InFlight<'a> {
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
    segment: Option<Box<Segment>>,
    staged: Option<InFlight<'a>>,
    timing: Vec<JournalTiming>,
    receipt_timing: Box<ReceiptTiming>,
    fenced: bool,
}

impl Drop for Run<'_> {
    fn drop(&mut self) {
        // Preserve the scoped reservation across a restart when the named
        // snapshot can no longer account for a possible dispatch.
        if self.current.check_inode().is_err() {
            self.spare.temporary = false;
        }
        self.receipt_timing.write();
    }
}

impl<'a> Run<'a> {
    pub fn plan(&self) -> &Plan {
        &self.plan
    }

    pub fn timing(&self) -> &[JournalTiming] {
        &self.timing
    }

    fn persist(&mut self, barrier: Barrier, index: u8) -> Result<()> {
        timed_sync(&mut self.timing, barrier, Some(index), || {
            if let Some(segment) = &mut self.segment {
                let terminal = if barrier == Barrier::Intent {
                    None
                } else {
                    self.record.receipts.last()
                };
                segment.append(
                    &self.current,
                    &self.spare,
                    terminal,
                    self.record.intent.as_ref(),
                )
            } else {
                self.spare
                    .replace(&mut self.current, &sealed(&self.record)?)
            }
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
        self.step_with_next(index, proposal, epoch, sequence, None, dispatch)
    }

    /// A caller that already owns the exact next proposal may reserve it at
    /// the verified successor's epoch and sequence. A read needs no proposal.
    /// Neither reservation dispatches or grants authority: the next call must
    /// supply its live identity and check its guard inside its own callback.
    pub fn step_with_next(
        &mut self,
        index: u8,
        proposal: Option<&str>,
        epoch: u64,
        sequence: u64,
        next_proposal: Option<&str>,
        dispatch: impl FnOnce(&Step, &mut Receipt) -> Result<()>,
    ) -> Result<&Receipt> {
        let (mut terminal, flight) = self.begin(index, proposal, epoch, sequence)?;
        let (outcome, checks) =
            record_input_checks(|| dispatch(&self.plan.steps[usize::from(index)], &mut terminal));
        if !checks.is_empty() {
            self.receipt_timing.steps.push(StepChecks { index, checks });
        }
        outcome?;
        self.finish(terminal, next_proposal, flight)
    }

    /// The intent barrier alone. The returned receipt is the provisional
    /// terminal for this same step and the flight hides it from readers.
    /// Dropping the flight without finish leaves the durable uncertainty fence.
    pub(crate) fn begin(
        &mut self,
        index: u8,
        proposal: Option<&str>,
        epoch: u64,
        sequence: u64,
    ) -> Result<(Receipt, InFlight<'a>)> {
        require(!self.fenced, "run_fenced")?;
        let i = usize::from(index);
        let terminal = self
            .record
            .begin_step(i, proposal, epoch, sequence)
            .inspect_err(|_| {
                // A malformed activation retires a staged input. Read-only
                // reservations can still be refreshed without risking delivery.
                if self
                    .record
                    .intent
                    .as_ref()
                    .is_some_and(|p| p.proposal_id.is_some())
                {
                    self.fenced = true;
                    self.staged = None;
                }
            })?;
        self.fenced = true;
        let intent = Intent {
            index,
            proposal_id: terminal.proposal_id.clone(),
            epoch,
            sequence,
        };
        let ledger = self.current.ledger;
        // Drop the flight after the transaction guard on every error or
        // unwind. Between jointly committed steps it stays with the writer.
        let flight = self.staged.take().unwrap_or_else(|| InFlight {
            ledger,
            name: self.current.name.clone(),
        });
        let mut active = ledger.transaction()?;
        if self.record.intent.as_ref() == Some(&intent) {
            self.segment
                .as_ref()
                .ok_or_else(|| Fault::refuse("run_fenced"))?
                .check(&self.current, &self.spare)?;
        } else {
            // A read can be refreshed during preparation. Write its actual
            // identity separately. Never silently rebind an input proposal.
            require(
                self.record.intent.is_none() || self.plan.steps[i].is_read(),
                "run_fenced",
            )?;
            self.record.intent = Some(intent);
            self.persist(Barrier::Intent, index)?;
        }
        active.insert(self.current.name.clone());
        drop(active);
        Ok((terminal, flight))
    }

    /// The terminal barrier for the step opened by begin. It can jointly
    /// reserve the exact next proposal at the verified successor's stamps.
    pub(crate) fn finish(
        &mut self,
        terminal: Receipt,
        next_proposal: Option<&str>,
        flight: InFlight<'a>,
    ) -> Result<&Receipt> {
        let opened = self
            .record
            .intent
            .as_ref()
            .ok_or_else(|| Fault::refuse("run_fenced"))?;
        let index = opened.index;
        let i = usize::from(index);
        require(
            terminal.proposal_id == opened.proposal_id
                && terminal.epoch[0] == opened.epoch
                && terminal.sequence[0] == opened.sequence,
            "receipt_mismatch",
        )?;
        let ledger = self.current.ledger;
        self.record.check_receipt(i, &terminal)?;
        let (epoch, sequence) = (terminal.epoch[1], terminal.sequence[1]);
        self.record.receipts.push(terminal);
        self.record.intent = None;
        if self.segment.is_some()
            && i + 1 < self.plan.steps.len()
            && self.record.proposal_valid(i + 1, next_proposal)
        {
            let next = Intent {
                index: index + 1,
                proposal_id: next_proposal.map(str::to_owned),
                epoch,
                sequence,
            };
            if self.record.check_intent(&next).is_ok() {
                self.record.intent = Some(next);
            }
        }
        let joint = self.record.intent.is_some();
        let _guard = ledger.transaction()?;
        self.persist(
            if joint {
                Barrier::TerminalAndIntent
            } else {
                Barrier::Terminal
            },
            index,
        )?;
        if joint {
            self.staged = Some(flight);
        }
        let committed = &self.record.receipts[i];
        self.fenced = !verified(committed.status);
        Ok(committed)
    }
}

/// Isolated Lab builds only. An append-only record of every overlapped
/// ordinal, on the run journal's own frames and barriers. It can hold several
/// unresolved intents. The single-intent record above remains the only source
/// of the public reply, and no fact here advances it.
#[cfg(test)]
pub(crate) mod overlap {
    use super::*;
    use crate::run_protocol::Custody;
    use serde_json::{Value, json};
    use std::collections::HashSet;

    pub(crate) const DEPTHS: std::ops::RangeInclusive<u8> = 2..=4;
    pub(crate) const SCHEMA: &str = "standpoint.lab.overlap/v1";

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Header {
        binding: String,
        run_id: String,
        plan_digest: String,
        evidence_policy: String,
        max_in_flight: u8,
        steps: Vec<(String, String)>,
    }

    #[derive(Debug, Serialize, Deserialize)]
    #[serde(rename_all = "snake_case", deny_unknown_fields)]
    pub(crate) enum Fact {
        /// Synced before any motion or press of this ordinal.
        Intent {
            index: u8,
            proposal_id: String,
            epoch: u64,
            sequence: u64,
        },
        /// A no-send proved under the final grab. Only the ordinary serial
        /// route may attempt this ordinal again, with another proposal.
        Withdrawn {
            index: u8,
            proposal_id: String,
            motion: bool,
            reason: String,
        },
        /// Synced after this ordinal's own ACK, proof and custody.
        Terminal {
            receipt: Box<Receipt>,
            taint: Option<String>,
        },
    }

    struct State {
        header: Header,
        facts: Vec<Fact>,
        open: Vec<(u8, String, u64, u64)>,
        seen: HashSet<String>,
        last: Option<u8>,
    }

    impl State {
        fn new(header: Header) -> Self {
            Self {
                header,
                facts: Vec::new(),
                open: Vec::new(),
                seen: HashSet::new(),
                last: None,
            }
        }

        fn opened(&self, index: u8, proposal: &str) -> Result<&(u8, String, u64, u64)> {
            self.open
                .iter()
                .find(|intent| intent.0 == index && intent.1 == proposal)
                .ok_or_else(|| Fault::refuse("receipt_mismatch"))
        }

        // The writer and recovery apply the same rules, in the same order.
        fn check(&self, fact: &Fact) -> Result<()> {
            let depth = usize::from(self.header.max_in_flight);
            match fact {
                Fact::Intent {
                    index, proposal_id, ..
                } => {
                    require(
                        usize::from(*index) < self.header.steps.len()
                            && self.last.is_none_or(|last| *index > last),
                        "invalid_step_index",
                    )?;
                    require(
                        valid_id(proposal_id) && !self.seen.contains(proposal_id),
                        "invalid_proposal",
                    )?;
                    require(self.open.len() < depth, "overlap_occupancy")?;
                    require(
                        self.open
                            .first()
                            .is_none_or(|oldest| usize::from(*index - oldest.0) < depth),
                        "overlap_distance",
                    )
                }
                Fact::Withdrawn {
                    index,
                    proposal_id,
                    reason,
                    ..
                } => {
                    self.opened(*index, proposal_id)?;
                    require(reason.len() <= 48 && valid_id(reason), "invalid_receipt")
                }
                Fact::Terminal { receipt: r, taint } => {
                    let proposal = r
                        .proposal_id
                        .as_deref()
                        .ok_or_else(|| Fault::refuse("receipt_mismatch"))?;
                    let (_, _, epoch, sequence) = self.opened(r.index, proposal)?;
                    let (action, expectation) = &self.header.steps[usize::from(r.index)];
                    require(
                        r.epoch[0] == *epoch
                            && r.sequence[0] == *sequence
                            && r.plan_digest == self.header.plan_digest
                            && r.evidence_policy == self.header.evidence_policy
                            && r.action_digest == *action
                            && r.expectation_digest == *expectation
                            && r.status != StepStatus::NotAttempted
                            && r.status != StepStatus::Passed
                            && taint
                                .as_deref()
                                .is_none_or(|t| t.len() <= 48 && valid_id(t))
                            && (taint.is_none() || r.status != StepStatus::Settled),
                        "receipt_mismatch",
                    )?;
                    r.encode().map(drop)
                }
            }
        }

        fn push(&mut self, fact: Fact) {
            match &fact {
                Fact::Intent {
                    index,
                    proposal_id,
                    epoch,
                    sequence,
                } => {
                    self.seen.insert(proposal_id.clone());
                    self.last = Some(*index);
                    self.open
                        .push((*index, proposal_id.clone(), *epoch, *sequence));
                }
                Fact::Withdrawn { index, .. } => self.open.retain(|intent| intent.0 != *index),
                Fact::Terminal { receipt, .. } => {
                    self.open.retain(|intent| intent.0 != receipt.index)
                }
            }
            self.facts.push(fact);
        }

        // Possible delivery without a terminal has exactly one reading once
        // its writer is gone, here as in the single-intent record.
        fn fenced(&self, intent: &(u8, String, u64, u64)) -> Receipt {
            let (index, proposal, epoch, sequence) = intent;
            let (action, expectation) = &self.header.steps[usize::from(*index)];
            Receipt {
                index: *index,
                proposal_id: Some(proposal.clone()),
                plan_digest: self.header.plan_digest.clone(),
                action_digest: action.clone(),
                expectation_digest: expectation.clone(),
                status: StepStatus::InputUncertain,
                reason: "intent_without_terminal".into(),
                epoch: [*epoch; 2],
                sequence: [*sequence; 2],
                motion: false,
                dispatch_count: None,
                ack: None,
                evidence_digest: None,
                stability_policy: None,
                stability_ms: None,
                native_outcome: None,
                wait_outcome: None,
                custody: Custody::Fenced,
                elapsed_ms: 0,
                evidence_policy: self.header.evidence_policy.clone(),
                matched: None,
            }
        }

        fn evidence(&self, live: bool, torn: bool) -> Result<Value> {
            let sealed = |source: &str, r: &Receipt, taint: Option<&String>| -> Result<Value> {
                Ok(
                    json!({"index":r.index,"source":source,"taint":taint,"receipt":r,
                    "receipt_sha256":digest(&r.encode()?)}),
                )
            };
            let mut ordinals = Vec::new();
            let mut withdrawn = Vec::new();
            for fact in &self.facts {
                match fact {
                    Fact::Terminal { receipt, taint } => {
                        ordinals.push(sealed("terminal", receipt, taint.as_ref())?)
                    }
                    Fact::Withdrawn {
                        index,
                        proposal_id,
                        motion,
                        reason,
                    } => withdrawn.push(json!({"index":index,"proposal_id":proposal_id,
                        "motion":motion,"reason":reason,"dispatch_count":0})),
                    Fact::Intent { .. } => (),
                }
            }
            for intent in &self.open {
                ordinals.push(if live {
                    json!({"index":intent.0,"source":"open","proposal_id":intent.1})
                } else {
                    sealed("fenced_intent", &self.fenced(intent), None)?
                });
            }
            ordinals.sort_by_key(|row| row["index"].as_u64());
            Ok(json!({"schema":SCHEMA,"run_id":self.header.run_id,
                "plan_digest":self.header.plan_digest,"max_in_flight":self.header.max_in_flight,
                "live":live,"torn":torn,"facts":self.facts,"ordinals":ordinals,
                "withdrawn":withdrawn}))
        }
    }

    fn names(scope: RunScope<'_>, run_id: &str) -> Result<(String, String)> {
        let components = [scope.principal, scope.incarnation, scope.session];
        require(
            components.iter().all(|s| !s.is_empty()) && valid_id(run_id),
            "wrong_binding",
        )?;
        let binding = digest(&serde_json::to_vec(&components)?);
        let key = digest(&serde_json::to_vec(&(&binding, run_id))?);
        Ok((binding, format!("ovl-{key}.json")))
    }

    fn recover(bytes: &[u8]) -> Result<(State, bool)> {
        let (blocks, rest) = bytes.as_chunks::<BLOCK>();
        let (header, mut tip) = blocks
            .first()
            .and_then(|block| packet(block))
            .ok_or_else(|| Fault::refuse("corrupt_journal"))?;
        let header: Header = decode_frame(header, 0, "")?;
        require(
            rest.is_empty()
                && DEPTHS.contains(&header.max_in_flight)
                && (1..=MAX_STEPS).contains(&header.steps.len())
                && blocks.len() == 1 + 2 * header.steps.len(),
            "corrupt_journal",
        )?;
        let mut state = State::new(header);
        let mut torn = false;
        for (i, block) in blocks.iter().enumerate().skip(1) {
            let Some((payload, link)) = packet(block) else {
                // Zeros are unused capacity. Damaged bytes can only be the
                // last write, whose own fact is lost: an unsynced intent has
                // moved nothing and a lost terminal leaves its intent open.
                require(
                    bytes[(i + 1) * BLOCK..].iter().all(|&b| b == 0),
                    "corrupt_journal",
                )?;
                torn = block.iter().any(|&b| b != 0);
                break;
            };
            let fact: Fact = decode_frame(payload, i, tip)?;
            state
                .check(&fact)
                .map_err(|_| Fault::refuse("corrupt_journal"))?;
            state.push(fact);
            tip = link;
        }
        Ok((state, torn))
    }

    pub(crate) struct Overlap<'a> {
        stage: Stage<'a>,
        segment: Segment,
        state: State,
        _flight: InFlight<'a>,
        /// Barrier name, ordinal and duration of each append.
        pub(crate) syncs: Vec<(&'static str, u8, u64)>,
    }

    impl Ledger {
        /// None leaves the plan on the serial schedule: this reservation is
        /// taken before any claim of overlap, never in response to a fault.
        pub(crate) fn admit_overlap(
            &self,
            scope: RunScope<'_>,
            plan: &Plan,
            plan_digest: &str,
            max_in_flight: u8,
        ) -> Result<Option<Overlap<'_>>> {
            require(DEPTHS.contains(&max_in_flight), "unsupported")?;
            let (binding, name) = names(scope, &plan.run_id)?;
            let header = Header {
                binding,
                run_id: plan.run_id.clone(),
                plan_digest: plan_digest.to_owned(),
                evidence_policy: plan.evidence_policy.clone(),
                max_in_flight,
                steps: plan
                    .steps
                    .iter()
                    .map(|s| Ok((s.action_digest()?, s.expectation_digest()?)))
                    .collect::<Result<_>>()?,
            };
            let mut active = self.transaction()?;
            self.check_dir()?;
            self.require_absent(&name, "run_exists")?;
            self.reserve_files(1)?;
            let mut stage = Stage::new(self, 0)?;
            let Some(segment) = Segment::reserve(&stage, &header, 2 * plan.steps.len())? else {
                return Ok(None);
            };
            stage.install(&name, &segment.image, true)?;
            segment.check(&stage, &stage)?;
            active.insert(name.clone());
            drop(active);
            Ok(Some(Overlap {
                stage,
                segment,
                state: State::new(header),
                _flight: InFlight { ledger: self, name },
                syncs: Vec::new(),
            }))
        }

        /// Read-only. Committed facts are returned as written. An intent
        /// whose writer is gone is possible delivery under a fence.
        pub(crate) fn overlap_evidence(
            &self,
            scope: RunScope<'_>,
            run_id: &str,
        ) -> Result<Option<Value>> {
            let (binding, name) = names(scope, run_id)?;
            let active = self.transaction()?;
            self.check_dir()?;
            let Some((file, bytes)) = self.read_file(&name)? else {
                return Ok(None);
            };
            let (state, torn) = recover(&bytes)?;
            file.sync_all()?;
            require(
                state.header.binding == binding && state.header.run_id == run_id,
                "unknown_run",
            )?;
            state.evidence(active.contains(&name), torn).map(Some)
        }
    }

    impl Overlap<'_> {
        pub(crate) fn max_in_flight(&self) -> u8 {
            self.state.header.max_in_flight
        }

        /// The fenced reading of an open intent, for its own writer to complete.
        pub(crate) fn provisional(&self, index: u8) -> Result<Receipt> {
            self.state
                .open
                .iter()
                .find(|intent| intent.0 == index)
                .map(|intent| self.state.fenced(intent))
                .ok_or_else(|| Fault::refuse("invalid_step_index"))
        }

        fn put(&mut self, barrier: &'static str, index: u8, fact: Fact) -> Result<()> {
            self.state.check(&fact)?;
            let start = Instant::now();
            let written = {
                let _guard = self.stage.ledger.transaction()?;
                authority::timed("dispatch", || {
                    self.segment.write(&self.stage, &self.stage, &fact, 1)
                })
            };
            self.syncs.push((barrier, index, ns(start)));
            written?;
            self.state.push(fact);
            Ok(())
        }

        pub(crate) fn intent(
            &mut self,
            index: u8,
            proposal: &str,
            epoch: u64,
            sequence: u64,
        ) -> Result<()> {
            self.put(
                "intent",
                index,
                Fact::Intent {
                    index,
                    proposal_id: proposal.to_owned(),
                    epoch,
                    sequence,
                },
            )
        }

        pub(crate) fn withdraw(
            &mut self,
            index: u8,
            proposal: &str,
            motion: bool,
            reason: &str,
        ) -> Result<()> {
            self.put(
                "withdrawn",
                index,
                Fact::Withdrawn {
                    index,
                    proposal_id: proposal.to_owned(),
                    motion,
                    reason: reason.to_owned(),
                },
            )
        }

        pub(crate) fn terminal(&mut self, receipt: &Receipt, taint: Option<&str>) -> Result<()> {
            self.put(
                "terminal",
                receipt.index,
                Fact::Terminal {
                    receipt: Box::new(Receipt::decode(&receipt.encode()?)?),
                    taint: taint.map(str::to_owned),
                },
            )
        }
    }
}
