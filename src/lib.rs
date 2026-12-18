pub mod action;
pub mod atspi;
pub mod authority;
pub mod cdp;
mod effect;
pub mod environment;
pub mod frame;
pub mod ipc;
pub mod profile;
pub mod provider;
pub mod run_protocol;
pub mod run_reactor;
pub mod vision;
pub mod vm;
pub mod x11;

use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{fmt, fs::File, io, io::Read};

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum OsKind {
    NotFound,
    PermissionDenied,
    InvalidInput,
    Unsupported,
    TimedOut,
    AlreadyExists,
    StorageFull,
    Other,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OsCause {
    kind: OsKind,
    pub(crate) errno: Option<i32>,
}

impl From<&io::Error> for OsCause {
    fn from(error: &io::Error) -> Self {
        let kind = match error.kind() {
            io::ErrorKind::NotFound => OsKind::NotFound,
            io::ErrorKind::PermissionDenied => OsKind::PermissionDenied,
            io::ErrorKind::InvalidInput => OsKind::InvalidInput,
            io::ErrorKind::Unsupported => OsKind::Unsupported,
            io::ErrorKind::TimedOut => OsKind::TimedOut,
            io::ErrorKind::AlreadyExists => OsKind::AlreadyExists,
            io::ErrorKind::StorageFull => OsKind::StorageFull,
            _ => OsKind::Other,
        };
        Self {
            kind,
            errno: error.raw_os_error(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fault {
    pub code: String,
    pub detail: String,
    pub rc: u8,
}
impl Fault {
    pub fn refuse(code: &str) -> Self {
        Self {
            code: code.into(),
            detail: code.into(),
            rc: 2,
        }
    }
    pub fn runtime(e: impl fmt::Display) -> Self {
        Self {
            code: "runtime".into(),
            detail: e.to_string(),
            rc: 1,
        }
    }
    pub fn cleanup(e: impl fmt::Display) -> Self {
        Self {
            code: "cleanup_unproved".into(),
            detail: e.to_string(),
            rc: 3,
        }
    }
    pub(crate) fn cleanup_io(error: impl Into<io::Error>) -> Self {
        Self::cleanup(json!(OsCause::from(&error.into())))
    }
    pub(crate) fn wire(code: &str, path: &str, expected: &str) -> Self {
        Self {
            detail: json!({"path": path, "expected": expected}).to_string(),
            ..Self::refuse(code)
        }
    }
}
impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.detail)
    }
}
impl std::error::Error for Fault {}
impl From<io::Error> for Fault {
    fn from(e: io::Error) -> Self {
        Self::runtime(json!(OsCause::from(&e)))
    }
}
impl From<rustix::io::Errno> for Fault {
    fn from(e: rustix::io::Errno) -> Self {
        Self::from(io::Error::from(e))
    }
}
impl From<serde_json::Error> for Fault {
    fn from(error: serde_json::Error) -> Self {
        // Legacy native callers receive the scalar diagnostic. The Run codec
        // classifies its own decode errors through Fault::wire.
        Self {
            detail: error.to_string(),
            ..Self::refuse("invalid_message")
        }
    }
}
pub type Result<T> = std::result::Result<T, Fault>;
pub fn token() -> Result<String> {
    let mut b = [0u8; 24];
    File::open("/dev/urandom")?.read_exact(&mut b)?;
    Ok(hex(&b))
}
pub fn hex(bytes: &[u8]) -> String {
    use fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        write!(out, "{b:02x}").unwrap();
    }
    out
}
pub fn require(ok: bool, code: &str) -> Result<()> {
    if ok { Ok(()) } else { Err(Fault::refuse(code)) }
}

pub mod budget {
    //! Host-load measurements and monotonic service budgets for resident requests.
    use super::{Fault, Result, action::mono_ns, require};
    use serde::{Deserialize, Serialize};
    use sha2::{Digest, Sha256};
    use std::{
        fs,
        io::{Read, Write},
        os::unix::{fs::MetadataExt, net::UnixStream},
        path::Path,
        sync::OnceLock,
        thread,
        time::{Duration, Instant},
    };

    pub const PROBE_VERSION: &str = "standpoint.host.load/v2";
    pub const SAMPLE_COUNT: usize = 16;
    pub const MAX_TIMEOUT_MS: u32 = 30_000;
    const WAKEUP: Duration = Duration::from_millis(1);
    const PROBE_LIMIT: Duration = Duration::from_millis(150);
    const MAX_SCALE: f64 = 2.0;

    // GB10 CPUs 16–19 under the campaign timing lock, 24 rounds of 16 samples each.
    // Use the median across rounds for each metric. SHA-256 timing depends on optimization.
    #[cfg(not(debug_assertions))]
    const LOAD_REFERENCE: Option<ProbeRound> = Some(ProbeRound {
        version: PROBE_VERSION,
        sample_count: SAMPLE_COUNT,
        raster_hash_p50_ns: Some(23_076.0), // min–max 23_048–23_144 ns
        wakeup_p50_ns: Some(54_030.75),     // 53_087–55_270.5 ns
        wakeup_p90_ns: Some(56_462.5),      // 53_862–274_904 ns
        rtt_p50_ns: Some(9_848.0),          // 8_216–13_448 ns
    });
    #[cfg(not(debug_assertions))]
    const LOAD_REFERENCE_ID: &str = "gb10-16-19-v2-release"; // 17.65 ms per round (17.44–18.86)

    #[cfg(debug_assertions)]
    const LOAD_REFERENCE: Option<ProbeRound> = Some(ProbeRound {
        version: PROBE_VERSION,
        sample_count: SAMPLE_COUNT,
        raster_hash_p50_ns: Some(435_399.5), // min–max 432_555–437_115.5 ns
        wakeup_p50_ns: Some(53_860.5),       // 53_136.5–54_832.5 ns
        wakeup_p90_ns: Some(55_473.0),       // 54_520–102_073 ns
        rtt_p50_ns: Some(10_648.0),          // 7_256–127_457 ns
    });
    #[cfg(debug_assertions)]
    const LOAD_REFERENCE_ID: &str = "gb10-16-19-v2-debug"; // 24.23 ms per round (24.03–26.91)

    #[derive(Debug, Clone, Copy, Serialize)]
    pub struct ProbeRound {
        pub version: &'static str,
        pub sample_count: usize,
        pub raster_hash_p50_ns: Option<f64>,
        pub wakeup_p50_ns: Option<f64>,
        pub wakeup_p90_ns: Option<f64>,
        pub rtt_p50_ns: Option<f64>,
    }

    impl ProbeRound {
        fn positive(self) -> Option<[f64; 4]> {
            let values = [
                self.raster_hash_p50_ns?,
                self.wakeup_p50_ns?,
                self.wakeup_p90_ns?,
                self.rtt_p50_ns?,
            ];
            (self.version == PROBE_VERSION
                && self.sample_count == SAMPLE_COUNT
                && values[2] >= values[1]
                && values.iter().all(|n| n.is_finite() && *n > 0.0))
            .then_some(values)
        }
    }

    #[derive(Debug, Clone, Copy, Serialize)]
    pub struct CpuCapacity {
        pub affinity_cpus: Option<u32>,
        pub quota_cpus: Option<f64>,
        pub effective_cpus: Option<f64>,
    }

    impl CpuCapacity {
        fn read() -> Self {
            let affinity_cpus = fs::read_to_string("/proc/thread-self/status")
                .ok()
                .and_then(|status| {
                    let cpus = status
                        .lines()
                        .find_map(|line| line.strip_prefix("Cpus_allowed_list:"))?;
                    cpus.trim().split(',').try_fold(0u32, |count, range| {
                        let (first, last) = range.split_once('-').unwrap_or((range, range));
                        let span = last.parse::<u32>().ok()?.checked_sub(first.parse().ok()?)?;
                        count.checked_add(span.checked_add(1)?)
                    })
                });
            let quota = (|| {
                let cgroups = fs::read_to_string("/proc/thread-self/cgroup").ok()?;
                let mounts = fs::read_to_string("/proc/self/mountinfo").ok()?;
                cpu_quota(&cgroups, &mounts)
            })();
            Self::from_limits(affinity_cpus, quota)
        }

        fn from_limits(affinity_cpus: Option<u32>, quota: Option<Option<f64>>) -> Self {
            Self {
                affinity_cpus,
                quota_cpus: quota.flatten(),
                effective_cpus: affinity_cpus.zip(quota).map(|(affinity, quota)| {
                    quota.map_or(f64::from(affinity), |quota| quota.min(f64::from(affinity)))
                }),
            }
        }
    }

    // The tightest quota in the visible hierarchy bounds a thread even when its leaf is unlimited.
    // The outer Option distinguishes an unreadable hierarchy from an unlimited one.
    fn cpu_quota(cgroups: &str, mounts: &str) -> Option<Option<f64>> {
        let rows = cgroups.lines().filter_map(|line| {
            let mut fields = line.splitn(3, ':');
            fields.next()?;
            Some((fields.next()?, fields.next()?))
        });
        let mut cap: Option<f64> = None;
        for (controllers, group) in rows {
            let unified = controllers.is_empty();
            if !unified && !controllers.split(',').any(|controller| controller == "cpu") {
                continue;
            }
            let group = Path::new(group);
            let (mount, suffix) = mounts
                .lines()
                .filter_map(|line| {
                    let (mount, details) = line.split_once(" - ")?;
                    let mut details = details.split_whitespace();
                    let kind = details.next()?;
                    details.next()?;
                    let options = details.next()?;
                    if (unified && kind != "cgroup2")
                        || (!unified
                            && (kind != "cgroup" || !options.split(',').any(|s| s == "cpu")))
                    {
                        return None;
                    }
                    let mut fields = mount.split_whitespace().skip(3);
                    let root = fields.next()?;
                    let path = fields.next()?;
                    // mountinfo escapes whitespace and backslashes as octal sequences.
                    let decode = |value: &str| {
                        value
                            .replace("\\040", " ")
                            .replace("\\011", "\t")
                            .replace("\\012", "\n")
                            .replace("\\134", "\\")
                    };
                    let suffix = group.strip_prefix(decode(root)).ok()?.to_owned();
                    Some((decode(path), suffix))
                })
                .max_by_key(|(_, suffix)| suffix.components().count())?;
            let mount = Path::new(&mount);
            let leaf = mount.join(suffix);
            for path in leaf.ancestors().take_while(|path| path.starts_with(mount)) {
                let found = if unified {
                    match fs::read_to_string(path.join("cpu.max")) {
                        Ok(row) => {
                            let mut values = row.split_whitespace();
                            let quota = values.next()?;
                            let period = values.next()?;
                            quota_ratio(quota, period, "max")?
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                        Err(_) => return None,
                    }
                } else {
                    let quota = fs::read_to_string(path.join("cpu.cfs_quota_us")).ok()?;
                    let period = fs::read_to_string(path.join("cpu.cfs_period_us")).ok()?;
                    quota_ratio(quota.trim(), period.trim(), "-1")?
                };
                if let Some(found) = found {
                    cap = Some(cap.map_or(found, |cap| cap.min(found)));
                }
            }
        }
        Some(cap)
    }

    fn quota_ratio(quota: &str, period: &str, unlimited: &str) -> Option<Option<f64>> {
        let period = period.parse::<u64>().ok().filter(|&n| n > 0)?;
        if quota == unlimited {
            return Some(None);
        }
        let quota = quota.parse::<u64>().ok().filter(|&n| n > 0)?;
        Some(Some(quota as f64 / period as f64))
    }

    fn summarize(mut samples: [[u64; SAMPLE_COUNT]; 3]) -> ProbeRound {
        samples.iter_mut().for_each(|values| values.sort_unstable());
        let median = |row: usize| {
            (samples[row][0] > 0).then(|| (samples[row][7] as f64 + samples[row][8] as f64) / 2.0)
        };
        ProbeRound {
            version: PROBE_VERSION,
            sample_count: SAMPLE_COUNT,
            raster_hash_p50_ns: median(0),
            wakeup_p50_ns: median(1),
            wakeup_p90_ns: (samples[1][0] > 0).then_some(samples[1][14] as f64), // nearest rank
            rtt_p50_ns: median(2),
        }
    }

    fn sample_probes(sleep: impl Fn(Duration), limit: Duration) -> Result<ProbeRound> {
        let end = Instant::now() + limit;
        let tile: [u8; 256] = std::array::from_fn(|value| value as u8);
        let raster = tile.repeat(128 * 128 * 3 / tile.len());
        let (mut client, mut echo) = UnixStream::pair()?;
        echo.set_write_timeout(Some(limit))?;
        echo.set_read_timeout(Some(limit))?;
        thread::scope(|scope| {
            let worker = thread::Builder::new().spawn_scoped(scope, move || -> Result<()> {
                for _ in 0..SAMPLE_COUNT {
                    let mut byte = [0];
                    echo.read_exact(&mut byte)?;
                    echo.write_all(&byte)?;
                }
                Ok(())
            })?;
            let result = (|| {
                let [mut hashes, mut wakeups, mut rtts] = [[0; SAMPLE_COUNT]; 3];
                for ((hash_ns, wakeup_ns), rtt_ns) in
                    hashes.iter_mut().zip(&mut wakeups).zip(&mut rtts)
                {
                    let start = mono_ns();
                    std::hint::black_box(Sha256::digest(&raster));
                    *hash_ns = mono_ns() - start;
                    let start = mono_ns();
                    sleep(WAKEUP);
                    *wakeup_ns = (mono_ns() - start).saturating_sub(WAKEUP.as_nanos() as u64);
                    let remaining = end.saturating_duration_since(Instant::now());
                    require(!remaining.is_zero(), "load_probe_deadline")?;
                    client.set_read_timeout(Some(remaining))?;
                    client.set_write_timeout(Some(remaining))?;
                    let start = mono_ns();
                    client.write_all(b"x")?;
                    let mut byte = [0];
                    client.read_exact(&mut byte)?;
                    require(byte == *b"x", "load_probe_echo")?;
                    *rtt_ns = mono_ns() - start;
                    require(Instant::now() < end, "load_probe_deadline")?;
                }
                Ok(summarize([hashes, wakeups, rtts]))
            })();
            drop(client);
            let echo = worker
                .join()
                .map_err(|_| Fault::runtime("LOAD echo worker failed"))?;
            result.and_then(|sample| echo.map(|()| sample))
        })
    }

    #[derive(Debug, Clone, Copy, Serialize)]
    pub struct Calibration {
        pub probe_version: &'static str,
        pub status: &'static str,
        pub reason: Option<&'static str>,
        pub probe_ms: Option<f64>,
        pub reference_id: Option<&'static str>,
        scale: f64,
        /// The largest observed/reference ratio before clamping, when representable.
        pub raw_max_ratio: Option<f64>,
        /// Whether a valid probe pair exceeded the budget ceiling.
        pub saturated: Option<bool>,
        pub cpu: CpuCapacity,
        pub reference: Option<ProbeRound>,
        pub observed: Option<ProbeRound>,
    }

    impl Calibration {
        pub fn scale(&self) -> f64 {
            self.scale
        }

        /// Take the slowest observed/reference ratio over raster and RTT medians and wakeup
        /// median and p90. Clamp to [1, 2]. Quota describes capacity, not extra latency.
        /// A missing or invalid round uses the explicit upper envelope.
        pub fn from_load(
            reference: Option<ProbeRound>,
            observed: Option<ProbeRound>,
            cpu: CpuCapacity,
        ) -> Self {
            let valid = reference
                .and_then(ProbeRound::positive)
                .zip(observed.and_then(ProbeRound::positive));
            let max_ratio = valid.map(|(reference, actual)| {
                actual
                    .into_iter()
                    .zip(reference)
                    .map(|(actual, reference)| actual / reference)
                    .fold(0.0, f64::max)
            });
            let reason = if reference.is_none() {
                Some("missing_load_reference")
            } else if reference.and_then(ProbeRound::positive).is_none() {
                Some("invalid_load_reference")
            } else if valid.is_none() {
                Some("incomplete_load_probe")
            } else {
                None
            };
            Self {
                probe_version: PROBE_VERSION,
                status: if reason.is_none() {
                    "calibrated"
                } else {
                    "uncalibrated"
                },
                reason,
                probe_ms: None,
                reference_id: None,
                scale: max_ratio.map_or(MAX_SCALE, |ratio| ratio.clamp(1.0, MAX_SCALE)),
                raw_max_ratio: max_ratio.filter(|ratio| ratio.is_finite() && *ratio > 0.0),
                saturated: max_ratio.map(|ratio| ratio > MAX_SCALE),
                cpu,
                reference,
                observed,
            }
        }

        /// Reuse the process's first measurement for every subsequent admission.
        pub fn process() -> Self {
            static SNAPSHOT: OnceLock<Calibration> = OnceLock::new();
            *SNAPSHOT.get_or_init(Self::measure)
        }

        fn measure() -> Self {
            let cpu = CpuCapacity::read();
            if LOAD_REFERENCE.and_then(ProbeRound::positive).is_none() {
                return Self::from_load(LOAD_REFERENCE, None, cpu);
            }
            let start = Instant::now();
            let observed = sample_probes(thread::sleep, PROBE_LIMIT).ok();
            let mut calibration = Self::from_load(LOAD_REFERENCE, observed, cpu);
            calibration.probe_ms = Some(start.elapsed().as_secs_f64() * 1_000.0);
            calibration.reference_id = Some(LOAD_REFERENCE_ID);
            calibration
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Kind {
        Ordinary,
        OwnedOpen,
        Teardown,
    }

    #[derive(Debug, Clone, Copy)]
    pub struct RequestBudget {
        started: Instant,
        started_ns: u64,
        calibration: Calibration,
        operation: Duration,
        ipc: Duration,
        response: Duration,
        limit: Option<Duration>,
    }

    #[derive(Debug, Serialize)]
    pub struct BudgetReport {
        version: u8,
        calibration: Calibration,
        started_ns: u64,
        operation_deadline_ns: u64,
        ipc_deadline_ns: u64,
        response_deadline_ns: u64,
        connect_ms: u64,
        wait_slice_ms: u64,
        elapsed_ns: u64,
        exhausted_phase: Option<&'static str>,
    }

    impl RequestBudget {
        pub fn start(calibration: Calibration, kind: Kind) -> Self {
            let started_ns = mono_ns();
            Self::at(Instant::now(), started_ns, calibration, kind)
        }

        /// Start charging the request before reading or refreshing the process calibration.
        pub fn current(kind: Kind) -> Self {
            let started_ns = mono_ns();
            let started = Instant::now();
            Self::at(started, started_ns, Calibration::process(), kind)
        }

        pub(crate) fn at(
            started: Instant,
            started_ns: u64,
            calibration: Calibration,
            kind: Kind,
        ) -> Self {
            let scaled = |seconds: f64| Duration::from_secs_f64(seconds * calibration.scale);
            let (operation, ipc, response) = match kind {
                Kind::Ordinary => (scaled(12.0), scaled(13.0), scaled(15.0)),
                Kind::OwnedOpen => (
                    Duration::from_secs(115),
                    Duration::from_secs(120),
                    Duration::from_secs(125),
                ),
                Kind::Teardown => (
                    Duration::from_secs(12),
                    Duration::from_secs(12),
                    Duration::from_secs(12),
                ),
            };
            Self {
                started,
                started_ns,
                calibration,
                operation,
                ipc,
                response,
                limit: None,
            }
        }

        pub(crate) fn limit(mut self, span: Duration) -> Self {
            self.limit = Some(span.min(self.limit.unwrap_or(self.ipc)));
            self
        }

        pub fn calibration(&self) -> Calibration {
            self.calibration
        }

        /// Includes time spent before admission, including a rewound wire budget.
        pub(crate) fn ingress(&self) -> Instant {
            self.started
        }

        pub fn scaled(&self, seconds: f64) -> Duration {
            Duration::from_secs_f64(seconds * self.calibration.scale)
        }

        fn capped(&self, duration: Duration) -> Duration {
            self.limit.map_or(duration, |limit| limit.min(duration))
        }

        pub fn connect_deadline(&self) -> Instant {
            self.started + self.capped(self.scaled(2.5))
        }

        pub fn operation_deadline(&self) -> Instant {
            self.started + self.capped(self.operation)
        }

        pub fn ipc_deadline(&self) -> Instant {
            self.started + self.capped(self.ipc)
        }

        pub fn response_deadline(&self, timeout_ms: Option<u32>) -> Result<Instant> {
            let duration = if let Some(ms) = timeout_ms {
                require(ms <= MAX_TIMEOUT_MS, "invalid_timeout_ms")?;
                Duration::from_millis(u64::from(ms))
            } else {
                self.response
            };
            Ok(self.started + duration)
        }

        pub fn wait_slice(&self, response_end: Instant) -> Duration {
            self.scaled(5.0)
                .min(response_end.saturating_duration_since(Instant::now()))
        }

        pub fn backoff(attempt: u32) -> Duration {
            Duration::from_millis((50u64 << attempt.min(4)).min(500))
        }

        pub fn report(
            &self,
            timeout_ms: Option<u32>,
            phase: Option<&'static str>,
        ) -> Result<BudgetReport> {
            let span = |deadline: Instant| deadline.duration_since(self.started).as_nanos() as u64;
            let response = self.response_deadline(timeout_ms)?;
            let now = Instant::now();
            let exhausted_phase = phase.or_else(|| {
                if now >= response {
                    Some("response")
                } else if now >= self.ipc_deadline() {
                    Some("ipc")
                } else if now >= self.operation_deadline() {
                    Some("operation")
                } else {
                    None
                }
            });
            Ok(BudgetReport {
                version: 1,
                calibration: self.calibration,
                started_ns: self.started_ns,
                operation_deadline_ns: self.started_ns + span(self.operation_deadline()),
                ipc_deadline_ns: self.started_ns + span(self.ipc_deadline()),
                response_deadline_ns: self.started_ns + span(response),
                connect_ms: self.capped(self.scaled(2.5)).as_millis() as u64,
                wait_slice_ms: self.scaled(5.0).as_millis() as u64,
                elapsed_ns: self.started.elapsed().as_nanos() as u64,
                exhausted_phase,
            })
        }

        pub(crate) fn annotate(&self, mut fault: Fault, phase: &'static str) -> Fault {
            if fault.code == "deadline"
                && let Ok(report) = self.report(None, Some(phase))
                && let Ok(detail) = serde_json::to_string(&report)
            {
                fault.detail = detail;
            }
            fault
        }

        pub(crate) fn wire(&self) -> Option<WireBudget> {
            Some(WireBudget {
                time_namespace: fs::metadata("/proc/thread-self/ns/time").ok()?.ino(),
                started_ns: self.started_ns,
                ipc_ns: self.capped(self.ipc).as_nanos() as u64,
            })
        }
    }

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct WireBudget {
        time_namespace: u64,
        started_ns: u64,
        ipc_ns: u64,
    }

    impl WireBudget {
        pub(crate) fn admit(
            &self,
            received: Instant,
            received_ns: u64,
            budget: RequestBudget,
        ) -> RequestBudget {
            let same_clock = fs::metadata("/proc/thread-self/ns/time")
                .is_ok_and(|ns| ns.ino() == self.time_namespace);
            if !same_clock || self.started_ns > received_ns {
                return budget;
            }
            let age = Duration::from_nanos(received_ns - self.started_ns);
            if age > Duration::from_secs(125) {
                return budget.limit(Duration::ZERO);
            }
            let Some(start) = received.checked_sub(age) else {
                return budget.limit(Duration::ZERO);
            };
            let ipc = budget
                .capped(budget.ipc)
                .min(Duration::from_nanos(self.ipc_ns));
            // Apply the resident's operation-to-IPC ratio to the shared cap so
            // a tighter client budget still leaves time to reply on the same socket.
            let operation_ns = ipc.as_nanos() * budget.operation.as_nanos() / budget.ipc.as_nanos();
            RequestBudget {
                started: start,
                started_ns: self.started_ns,
                operation: Duration::from_nanos(operation_ns as u64),
                ..budget
            }
            .limit(ipc)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn wire_budget_expires_when_receive_time_cannot_be_rewound() {
            let mut received = Instant::now();
            // Find the lower Instant boundary independently of host uptime.
            for bit in (0..64).rev() {
                if let Some(earlier) = received.checked_sub(Duration::from_secs(1 << bit)) {
                    received = earlier;
                }
            }
            let age = Duration::from_secs(1);
            assert!(received.checked_sub(age).is_none());
            let calibration = Calibration::from_load(None, None, CpuCapacity::read());
            let received_ns = age.as_nanos() as u64;
            let resident = RequestBudget::at(received, received_ns, calibration, Kind::Ordinary);
            let wire = RequestBudget::at(received, 0, calibration, Kind::Ordinary)
                .wire()
                .unwrap();

            let admitted = wire.admit(received, received_ns, resident);
            assert_eq!(admitted.operation_deadline(), received);
            assert_eq!(admitted.ipc_deadline(), received);
        }

        #[test]
        fn wire_budget_retains_reply_reserve_with_a_slower_resident() {
            let received_ns = mono_ns();
            let received = Instant::now();
            let cpu = CpuCapacity::read();
            let round = summarize([[100; SAMPLE_COUNT]; 3]);
            let fast = Calibration::from_load(Some(round), Some(round), cpu);
            let slow = Calibration::from_load(None, None, cpu);
            let client = RequestBudget::at(received, received_ns, fast, Kind::Ordinary);
            let resident = RequestBudget::at(received, received_ns, slow, Kind::Ordinary);
            let admitted = client
                .wire()
                .unwrap()
                .admit(received, received_ns, resident);

            assert_eq!(admitted.operation_deadline(), client.operation_deadline());
            assert_eq!(admitted.ipc_deadline(), client.ipc_deadline());
            assert_eq!(
                admitted.ipc_deadline() - admitted.operation_deadline(),
                Duration::from_secs(1),
            );
        }

        #[test]
        #[ignore = "reference measurement requires the locked GB10 timing CPUs"]
        fn record_load_reference() {
            const ROUNDS: usize = 24;
            let mut metrics = [[0.0; ROUNDS]; 5];
            for i in 0..ROUNDS {
                let start = Instant::now();
                let round = sample_probes(thread::sleep, PROBE_LIMIT).unwrap();
                for (column, value) in metrics.iter_mut().zip(round.positive().unwrap()) {
                    column[i] = value;
                }
                metrics[4][i] = start.elapsed().as_secs_f64() * 1_000.0;
            }
            println!("{ROUNDS} rounds, {SAMPLE_COUNT} samples per round");
            for (name, mut values) in [
                "raster_hash_p50_ns",
                "wakeup_p50_ns",
                "wakeup_p90_ns",
                "rtt_p50_ns",
                "probe_ms",
            ]
            .into_iter()
            .zip(metrics)
            {
                values.sort_by(f64::total_cmp);
                let middle = ROUNDS / 2;
                println!(
                    "{name}: p50={}, min={}, p90={}, max={}",
                    (values[middle - 1] + values[middle]) / 2.0,
                    values[0],
                    values[(ROUNDS * 9).div_ceil(10) - 1],
                    values[ROUNDS - 1]
                );
            }
        }

        #[test]
        fn process_load_reference_is_complete() {
            assert!(
                Calibration::process()
                    .reference
                    .and_then(ProbeRound::positive)
                    .is_some()
            );
        }

        #[test]
        fn load_reference_requires_matching_positive_complete_probes() {
            let reference = summarize([[100; SAMPLE_COUNT]; 3]);
            let mut observed = [[100; SAMPLE_COUNT]; 3];
            observed[1][14..].fill(175);
            let observed = summarize(observed);
            assert_eq!(observed.wakeup_p50_ns, Some(100.0));
            let cpu = CpuCapacity::read();
            let calibrated = Calibration::from_load(Some(reference), Some(observed), cpu);
            assert_eq!((calibrated.status, calibrated.scale), ("calibrated", 1.75));
            assert_eq!(
                Calibration::from_load(Some(observed), Some(reference), cpu).scale,
                1.0,
            );
            for reference in [
                None,
                Some(ProbeRound {
                    rtt_p50_ns: None,
                    ..reference
                }),
                Some(ProbeRound {
                    wakeup_p90_ns: Some(0.0),
                    ..reference
                }),
                Some(ProbeRound {
                    raster_hash_p50_ns: Some(f64::NAN),
                    ..reference
                }),
                Some(ProbeRound {
                    sample_count: 15,
                    ..reference
                }),
                Some(ProbeRound {
                    version: "unknown",
                    ..reference
                }),
            ] {
                let result = Calibration::from_load(reference, Some(observed), cpu);
                assert_eq!((result.status, result.scale), ("uncalibrated", 2.0));
                assert!(result.reason.is_some());
            }
            let slow = summarize([[300; SAMPLE_COUNT]; 3]);
            assert_eq!(
                Calibration::from_load(Some(reference), Some(slow), cpu).scale,
                2.0,
            );
            let failed = Calibration::from_load(Some(reference), None, cpu);
            assert_eq!((failed.status, failed.scale), ("uncalibrated", 2.0));
            assert_eq!(failed.reason, Some("incomplete_load_probe"));
        }

        #[test]
        fn load_report_distinguishes_saturation_from_fallback() {
            let reference = summarize([[100; SAMPLE_COUNT]; 3]);
            let tail = ProbeRound {
                wakeup_p90_ns: Some(1200.0),
                ..reference
            };
            let rtt = ProbeRound {
                rtt_p50_ns: Some(1700.0),
                ..reference
            };
            let fast = summarize([[50; SAMPLE_COUNT]; 3]);
            let ceiling = summarize([[200; SAMPLE_COUNT]; 3]);
            for (observed, raw_max_ratio, saturated, scale) in [
                (None, None, None, 2.0),
                (Some(fast), Some(0.5), Some(false), 1.0),
                (Some(ceiling), Some(2.0), Some(false), 2.0),
                (Some(tail), Some(12.0), Some(true), 2.0),
                (Some(rtt), Some(17.0), Some(true), 2.0),
            ] {
                let calibration = Calibration::from_load(
                    Some(reference),
                    observed,
                    CpuCapacity::from_limits(None, None),
                );
                let budget = RequestBudget::start(calibration, Kind::Ordinary);
                let report = budget.report(None, None).unwrap();
                if observed.is_none() {
                    assert_eq!(calibration.status, "uncalibrated");
                    assert_eq!(calibration.reason, Some("incomplete_load_probe"));
                } else {
                    assert_eq!(calibration.status, "calibrated");
                }
                assert_eq!(calibration.scale(), scale);
                assert_eq!(
                    [
                        report.operation_deadline_ns - report.started_ns,
                        report.ipc_deadline_ns - report.started_ns,
                        report.response_deadline_ns - report.started_ns,
                    ],
                    [12.0, 13.0, 15.0].map(|seconds| {
                        Duration::from_secs_f64(seconds * scale).as_nanos() as u64
                    })
                );
                let json = serde_json::to_value(report).unwrap();
                let published = &json["calibration"];
                assert_eq!(
                    published.get("raw_max_ratio"),
                    Some(&serde_json::json!(raw_max_ratio))
                );
                assert_eq!(
                    published.get("saturated"),
                    Some(&serde_json::json!(saturated))
                );
            }
        }

        #[test]
        fn load_probe_samples_injected_wakeup_delay() {
            let sample = sample_probes(
                |requested| thread::sleep(requested + Duration::from_millis(3)),
                Duration::from_secs(3),
            )
            .unwrap();
            assert_eq!(
                (sample.version, sample.sample_count),
                (PROBE_VERSION, SAMPLE_COUNT)
            );
            assert!(sample.wakeup_p90_ns.unwrap() >= 3_000_000.0);
            assert!(sample.positive().is_some());
        }

        #[test]
        fn request_budget_freezes_scale_and_parent_quota() {
            let root = std::env::temp_dir().join(super::super::token().unwrap());
            let parent = root.join("parent");
            let leaf = parent.join("child");
            fs::create_dir_all(&leaf).unwrap();
            fs::write(leaf.join("cpu.max"), "max 100000").unwrap();
            let quota_file = parent.join("cpu.max");
            fs::write(&quota_file, "150000 100000").unwrap();
            let mounts = format!("1 0 0:42 / {} rw - cgroup2 cgroup rw", root.display());
            let read_cpu =
                || CpuCapacity::from_limits(Some(4), cpu_quota("0::/parent/child\n", &mounts));
            let reference = summarize([[100; SAMPLE_COUNT]; 3]);
            let warm = Calibration::from_load(Some(reference), Some(reference), read_cpu());
            let budget = RequestBudget::start(warm, Kind::Ordinary);
            let original = budget.report(None, None).unwrap();
            fs::write(&quota_file, "50000 100000").unwrap();
            let slower = summarize([[175; SAMPLE_COUNT]; 3]);
            let next = Calibration::from_load(Some(reference), Some(slower), read_cpu());
            let next_budget = RequestBudget::start(next, Kind::Ordinary);
            fs::remove_dir_all(root).unwrap();
            assert_eq!(warm.cpu.effective_cpus, Some(1.5));
            assert_eq!(next.cpu.effective_cpus, Some(0.5));
            assert_eq!(budget.calibration().cpu.effective_cpus, Some(1.5));
            assert_eq!(budget.calibration().scale(), 1.0);
            let retained = budget.report(None, None).unwrap();
            assert_eq!(retained.calibration.cpu.effective_cpus, Some(1.5));
            assert_eq!(retained.calibration.scale, 1.0);
            assert_eq!(retained.ipc_deadline_ns, original.ipc_deadline_ns);
            assert_eq!(
                next_budget.report(None, None).unwrap().calibration.scale,
                1.75
            );
        }

        #[test]
        fn request_budget_keeps_operation_ipc_and_response_bounds() {
            let calibration = Calibration::from_load(None, None, CpuCapacity::read());
            let start = Instant::now() - Duration::from_millis(10);
            let budget =
                RequestBudget::at(start, mono_ns() - 10_000_000, calibration, Kind::Ordinary);
            let report = budget.report(None, None).unwrap();
            assert_eq!(report.version, 1);
            assert_eq!(
                report.operation_deadline_ns - report.started_ns,
                24_000_000_000
            );
            assert_eq!(report.ipc_deadline_ns - report.started_ns, 26_000_000_000);
            assert_eq!(
                report.response_deadline_ns - report.started_ns,
                30_000_000_000
            );
            assert_eq!((report.connect_ms, report.wait_slice_ms), (5000, 10000));
            assert!(report.elapsed_ns >= 10_000_000);
            let zero = budget.report(Some(0), None).unwrap();
            assert_eq!(zero.response_deadline_ns, report.started_ns);
            assert_eq!(zero.exhausted_phase, Some("response"));
            assert_eq!(budget.wait_slice(start), Duration::ZERO);
            assert_eq!(
                budget.response_deadline(Some(30_000)).unwrap(),
                start + Duration::from_secs(30)
            );
            assert_eq!(
                budget.response_deadline(Some(30_001)).unwrap_err().code,
                "invalid_timeout_ms"
            );
            assert_eq!(
                [0, 1, 2, 3, 4, u32::MAX].map(|n| RequestBudget::backoff(n).as_millis()),
                [50, 100, 200, 400, 500, 500]
            );
            let owned = RequestBudget::at(start, 0, calibration, Kind::OwnedOpen);
            assert_eq!(owned.operation_deadline() - start, Duration::from_secs(115));
            assert_eq!(owned.ipc_deadline() - start, Duration::from_secs(120));
            assert_eq!(
                owned.response_deadline(None).unwrap() - start,
                Duration::from_secs(125)
            );
            let teardown = RequestBudget::at(start, 0, calibration, Kind::Teardown);
            assert_eq!(
                teardown.operation_deadline() - start,
                Duration::from_secs(12)
            );
            assert_eq!(teardown.ipc_deadline() - start, Duration::from_secs(12));
        }
    }
}

pub mod native {
    use super::{Fault, Result, hex, require};
    use rustix::fs::{self, CWD, Mode, OFlags, ResolveFlags};
    use serde::{Deserialize, Serialize};
    use sha2::{Digest, Sha256};
    use std::{
        collections::BTreeMap,
        ffi::{OsStr, OsString},
        fs::{File, canonicalize},
        io::{self, Read, Seek, SeekFrom},
        os::unix::{ffi::OsStrExt, fs::MetadataExt},
        path::{Path, PathBuf},
    };

    #[derive(Debug, Deserialize, Serialize, Eq, PartialEq)]
    #[serde(deny_unknown_fields)]
    pub struct FileRow {
        pub mode: u32,
        pub bytes: u64,
        pub sha256: String,
    }

    pub fn digest_form(value: &str, length: usize) -> bool {
        value.len() == length
            && value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }

    pub fn option_pairs(
        mut args: impl Iterator<Item = OsString>,
        identify: impl Fn(&OsStr) -> Option<&'static str>,
        [invalid, missing, duplicate]: [&str; 3],
    ) -> Result<BTreeMap<&'static str, OsString>> {
        let mut options = BTreeMap::new();
        while let Some(option) = args.next() {
            let key = identify(&option).ok_or_else(|| Fault::refuse(invalid))?;
            let value = args.next().ok_or_else(|| Fault::refuse(missing))?;
            require(options.insert(key, value).is_none(), duplicate)?;
        }
        Ok(options)
    }

    pub fn canonical_input(path: &Path) -> Result<PathBuf> {
        let leaf = path
            .file_name()
            .filter(|leaf| path.as_os_str().as_bytes().ends_with(leaf.as_bytes()))
            .ok_or(rustix::io::Errno::NOTDIR)?;
        let parent = path.parent().ok_or(rustix::io::Errno::NOTDIR)?;
        Ok(canonicalize(parent)?.join(leaf))
    }

    pub fn input_bytes(
        file: File,
        max: u64,
        not_regular: &str,
        too_large: &str,
    ) -> Result<Vec<u8>> {
        require(file.metadata()?.is_file(), not_regular)?;
        let mut bytes = Vec::new();
        file.take(max + 1).read_to_end(&mut bytes)?;
        require(bytes.len() as u64 <= max, too_large)?;
        Ok(bytes)
    }

    pub fn check_pin(bytes: &[u8], expected: &str, code: &str) -> Result<()> {
        require(hex(&Sha256::digest(bytes)) == expected, code)
    }

    pub fn open(path: &Path) -> Result<File> {
        fs::openat2(
            CWD,
            path,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS,
        )
        .map(File::from)
        .map_err(Fault::runtime)
    }

    pub fn file_row(file: &mut File) -> Result<FileRow> {
        let before = file.metadata()?;
        require(before.is_file(), "not_regular_file")?;
        file.rewind()?;
        let mut hash = Sha256::new();
        let mut bytes = 0;
        let mut buf = [0; 32768];
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hash.update(&buf[..n]);
            bytes += n as u64;
        }
        let after = file.metadata()?;
        require(
            bytes == before.len()
                && before.len() == after.len()
                && before.ctime() == after.ctime()
                && before.ctime_nsec() == after.ctime_nsec(),
            "file_changed_during_read",
        )?;
        Ok(FileRow {
            mode: before.mode() & 0o7777,
            bytes,
            sha256: hex(&hash.finalize()),
        })
    }

    pub fn check_elf(file: &mut File, executable: bool) -> Result<()> {
        let machine = match std::env::consts::ARCH {
            "aarch64" => 183,
            "x86_64" => 62,
            _ => return Err(Fault::refuse("unsupported_native_architecture")),
        };
        let mut header = [0; 64];
        file.rewind()?;
        read_elf(file, &mut header)?;
        let kind = u16::from_le_bytes([header[16], header[17]]);
        let entry = word(&header, 24);
        require(
            &header[..7] == b"\x7fELF\x02\x01\x01"
                && header[20..24] == [1, 0, 0, 0]
                && header[52..56] == [64, 0, 56, 0],
            "invalid_elf64",
        )?;
        require(header[18..20] == [machine, 0], "wrong_elf_architecture")?;
        let len = file.metadata()?.len();
        let offset = word(&header, 32);
        let count = u64::from(u16::from_le_bytes([header[56], header[57]]));
        require(
            offset >= 64 && offset <= len && count * 56 <= len - offset,
            "invalid_elf_headers",
        )?;
        file.seek(SeekFrom::Start(offset))?;
        let mut mapped_entry = false;
        let mut interpreter = false;
        let mut dynamic = false;
        for _ in 0..count {
            let mut segment = [0; 56];
            read_elf(file, &mut segment)?;
            match segment[..4] {
                [1, 0, 0, 0] if segment[4] & 1 != 0 => {
                    if let Some(delta) = entry.checked_sub(word(&segment, 16)) {
                        mapped_entry |= delta < word(&segment, 32);
                    }
                }
                [2, 0, 0, 0] => dynamic = true,
                [3, 0, 0, 0] => interpreter = true,
                _ => {}
            }
        }
        let permissions = file.metadata()?.mode();
        require(
            if executable {
                matches!(kind, 2 | 3)
                    && entry != 0
                    && mapped_entry
                    && permissions & 0o7000 == 0
                    && permissions & 0o111 != 0
            } else {
                kind == 3 && entry == 0 && dynamic && !interpreter
            },
            "wrong_elf_role",
        )
    }

    fn word(bytes: &[u8], start: usize) -> u64 {
        u64::from_le_bytes(bytes[start..start + 8].try_into().unwrap())
    }

    fn read_elf(file: &mut File, buf: &mut [u8]) -> Result<()> {
        file.read_exact(buf).map_err(|error| {
            if error.kind() == io::ErrorKind::UnexpectedEof {
                Fault::refuse("truncated_elf")
            } else {
                Fault::runtime(error)
            }
        })
    }
}

#[test]
fn smoke_packed_rgb_extent() {
    assert_eq!(frame::extent(2, 3).unwrap(), 18);
    assert_eq!(frame::extent(0, 3).unwrap_err().code, "invalid_extent");
    assert_eq!(frame::extent(3840, 2160).unwrap(), 24_883_200);
    assert_eq!(
        frame::extent(4096, 4096).unwrap_err().code,
        "invalid_extent"
    );
}
