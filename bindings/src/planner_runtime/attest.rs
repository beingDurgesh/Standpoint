use serde::Serialize;
use standpoint_engine::{
    Fault, frame,
    planner::{Json, Mode},
};
use std::{path::PathBuf, time::Instant};

#[derive(Default, Serialize)]
pub(super) struct Launch {
    pub pid: libc::pid_t,
    pub namespace: Option<String>,
    pub reaped: bool,
    pub exit: Option<i32>,
    pub signal: Option<i32>,
}

#[derive(Serialize)]
pub(super) struct Stream {
    pub examined: usize,
    pub retained: usize,
    pub sha256: String,
}

impl Stream {
    pub fn new(examined: usize, bytes: &[u8]) -> Self {
        Self {
            examined,
            retained: bytes.len(),
            sha256: frame::digest(bytes),
        }
    }
}

#[derive(Serialize)]
pub(super) struct Phase {
    pub name: &'static str,
    pub status: String,
    pub launch: Option<Launch>,
    pub stdin_written: usize,
    pub stdin_writes: usize,
    pub stdin_short_writes: usize,
    pub start_ms: u64,
    pub elapsed_ms: u64,
    pub stdout: Stream,
    pub stderr: Stream,
    pub longest_line: usize,
}

#[derive(Serialize)]
pub(super) struct Bytes {
    pub bytes: usize,
    pub sha256: String,
}

impl From<&[u8]> for Bytes {
    fn from(bytes: &[u8]) -> Self {
        Self {
            bytes: bytes.len(),
            sha256: frame::digest(bytes),
        }
    }
}

#[derive(Serialize)]
pub(super) struct Binary {
    pub path: PathBuf,
    pub device: u64,
    pub inode: u64,
}

#[derive(Default, Serialize)]
pub(super) struct Reported {
    pub model: Option<String>,
}

#[derive(Default, Serialize)]
pub(super) struct Attestation {
    pub attempt_id: Option<String>,
    pub observation_id: Option<String>,
    pub profile: Option<String>,
    pub origin: Option<&'static str>,
    pub executable: Option<Binary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub executable_sha256: Option<String>,
    pub selected_provider: Option<&'static str>,
    pub mode: Option<Mode>,
    pub reported: Reported,
    pub latency_ms: u64,
    pub deadline_ms: u64,
    pub cancelled_ms: Option<u64>,
    pub status: String,
    pub tokens: Option<Json>,
    pub process_group_cleanup: Option<bool>,
    pub workspace_removed: Option<bool>,
    pub body: Option<Bytes>,
    pub stdin: Option<Bytes>,
    pub rgb: Option<Bytes>,
    pub png: Option<Bytes>,
    pub reply: Option<Bytes>,
    pub inventory_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reported_revision: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network_isolated: Option<bool>,
    pub phases: Vec<Phase>,
}

#[derive(Serialize)]
pub(super) struct Outcome {
    pub stage: &'static str,
    pub fault: Fault,
}

#[derive(Default, Serialize)]
pub(super) struct Answer {
    pub action: Option<Json>,
    pub outcome: Option<Outcome>,
    pub attestation: Attestation,
}

impl Answer {
    pub fn reject(&mut self, stage: &'static str, fault: Fault) {
        self.action = None;
        self.outcome = Some(Outcome { stage, fault });
    }

    pub fn stamp(&mut self, start: Instant) {
        self.attestation.status = self
            .outcome
            .as_ref()
            .map_or_else(|| "ok".to_owned(), |outcome| outcome.fault.code.clone());
        self.attestation.latency_ms = start.elapsed().as_millis() as u64;
    }
}
