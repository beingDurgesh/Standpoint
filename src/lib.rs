pub mod action;
pub mod atspi;
pub mod authority;
pub mod cdp;
mod effect;
pub mod environment;
pub mod frame;
pub mod ipc;
pub mod planner;
pub mod profile;
pub mod provider;
pub mod vision;
pub mod vm;
pub mod x11;

use serde::{Deserialize, Serialize};
use std::{fmt, fs::File, io, io::Read};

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
}
impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.detail)
    }
}
impl std::error::Error for Fault {}
impl From<io::Error> for Fault {
    fn from(e: io::Error) -> Self {
        Self::runtime(e)
    }
}
impl From<rustix::io::Errno> for Fault {
    fn from(e: rustix::io::Errno) -> Self {
        Self::runtime(e)
    }
}
impl From<serde_json::Error> for Fault {
    fn from(e: serde_json::Error) -> Self {
        Self::refuse(&format!("invalid_message: {e}"))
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
                scale: valid.map_or(2.0, |(reference, actual)| {
                    actual
                        .into_iter()
                        .zip(reference)
                        .map(|(actual, reference)| actual / reference)
                        .fold(1.0, f64::max)
                        .min(2.0)
                }),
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

/// The Python coordinator ships with this crate. Check its native control epoch,
/// owned Program and bound close units in an isolated interpreter.
#[test]
fn python_owned_program_units() {
    const UNITS: &str = r#"import errno
import os
import sys
import threading
from contextlib import ExitStack, contextmanager, nullcontext, redirect_stdout
from copy import deepcopy
from dataclasses import asdict, replace
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace as ns
from unittest.mock import patch

sys.path.insert(0, sys.argv[1])
from contracts import standpoint_l1 as wire  # noqa: E402
from standpoint import cli, computer_use as cu, control  # noqa: E402
from standpoint.task_profiles import Intent  # noqa: E402


def native_error(code):
    error = ValueError(code)
    error.code = code
    return error


def view(generation, epoch, host="h"):
    return ns(publication=wire.Binding("run", "s", "0x1", generation, epoch, host))


# A read keeps control; one own dispatch moves it by one; later references move forward only.
lease = cu._same_program_lease
assert lease(view(1, 1), view(2, 1)) and not lease(view(1, 1), view(2, 2))
assert lease(view(1, 1), view(2, 2), dispatched=1)
assert not lease(view(1, 1), view(2, 1), dispatched=1) and not lease(view(1, 1), view(3, 3), dispatched=1)
assert lease(view(1, 1), view(5, 4), dispatched=None)
assert not lease(view(2, 2), view(3, 1), dispatched=None) and not lease(view(2, 1), view(1, 1), dispatched=None)
assert not lease(view(1, 1), view(2, 2, "other"), dispatched=1)

main = cu.ProgramWindow((7, 23, 31), 7, "note.txt (~/exchange) - gedit", (10, 20), (200, 100), None)
dialog = cu.ProgramWindow((8, 24, 32), 7, "Save As", (-5, 15), (100, 80), 7)
opened = dict(xid=7, pid=23, start_time=31, parent=6)


def rejects(check, error=wire.WireError):
    try:
        check()
    except error:
        return
    raise AssertionError("invalid Program evidence was accepted")


def capture(window, seq=1, epoch=3, host="h"):
    binding = view(1, 1, host).publication
    return cu.Capture(wire.Frame(binding, f"frame-{seq}", seq, "a" * 64),
                      replace(binding, generation=seq, control_epoch=epoch), *window.size,
                      b"", 0, 0, 1, 0, {}, window)


def test_program_handoff_replaced_or_changed():
    perception = object.__new__(cu.LinuxPerception)
    perception.editor = {"title_suffix": " (~/exchange) - gedit", "modified_prefix": "*",
                         "untitled": "Untitled Document", "caret": {"pitch": 10, "origin": (0, 0)},
                         "body_box": (0, 0, 200, 100)}
    files = {"note.txt": b"Draft\n", "other.txt": b"Sibling\n"}
    perception.profile = ns(seeds=tuple(files))
    perception._buffer = perception._source_file = None
    frame = capture(main)
    snapshot = cu.ProgramSnapshot(frame.publication, frame.frame, (1, 2), tuple(files.items()))
    start = cu.SurfaceView(frame.publication, (10, 20, *main.size), "VE", (),
                           title=main.title, content="Draft", persisted_text="Draft\n",
                           program_window=main, program_snapshot=snapshot)
    assert cu._program_open_name(start, perception.editor) == "note.txt"
    assert cu._program_open_name(replace(start, title=None), perception.editor) is None
    assert not perception.native_start(replace(start, publication=view(1, 4).publication), "note.txt", files)
    assert not perception.native_start(start, "note.txt", files | {"other.txt": b"Changed\n"})
    assert not perception.native_start(start, "other.txt", files)
    assert perception.native_start(start, "note.txt", files)
    assert (perception._buffer, perception._source_file) == ("Draft\n", "note.txt")
    perception.intent = Intent("append", ("Approved",), ordinal=1)
    assert perception._save_blocker(replace(start, modified=True)) == "source_unverified"
    untitled = "Untitled Document 1 - gedit"
    pristine = replace(start, title=untitled, program_window=replace(main, title=untitled),
                       content="", persisted_text=None, file_rows=tuple(files))
    assert perception.native_start(pristine, None, files)
    for bad in (start, replace(pristine, file_rows=()), replace(pristine, file_rows=tuple(reversed(files)))):
        assert not perception.native_start(bad, None, files)
    rejects(lambda: tuple(cu._program_file_rows(None, (200, 80), (0, 60, 100, 18), 2, (0, 0, 0))))
    with TemporaryDirectory() as root:
        exchange = Path(root) / "exchange"
        exchange.mkdir()
        fd = os.open(exchange, os.O_RDONLY | os.O_DIRECTORY)
        try:
            dev, ino = os.fstat(fd).st_dev, os.fstat(fd).st_ino
            owned = ns(exchange_fd=fd, metadata={"exchange": str(exchange), "exchange_dev": dev, "exchange_ino": ino})
            assert cu._exchange_current(owned) == (dev, ino)
            exchange.rename(Path(root) / "moved")
            exchange.mkdir()
            rejects(lambda: cu._exchange_current(owned))
        finally:
            os.close(fd)


def receipt(before, after, direction=None):
    def metadata(sample):
        x, pid, birth = sample.program.drawable
        return dict(xid=x, pid=pid, start_time=birth, width=sample.width, height=sample.height,
                    session="s", host="h", sequence=sample.frame.seq, geometry_epoch=1,
                    control_epoch=sample.publication.control_epoch, sha256="a" * 64, frame_id=sample.frame.frame_id)

    frame = before.frame.frame_id
    key = "ctrl+shift+s" if direction == "dialog" else "return"
    proposal = dict(run="run", host="h", session="s", proposal_id="p", target=frame, frame=frame,
                    decision=dict(schema="cu.action/v1", observation="obs", action=cu._action("key", keysym=key),
                                  expectation=dict(kind="changed_region", region=cu._box((0, 0, *before.program.size)))))
    effect = dict(after=metadata(after))
    if direction:
        proposal["focus_program"] = direction
        proposal["decision"]["expectation"] = dict(kind="state_change", region=None)
        effect["activation"] = dict(operation="FocusProgram", trigger="map" if direction == "dialog" else "unmap",
                                    root=6, main=7, from_focus=7 if direction == "dialog" else 6,
                                    to_focus=after.program.drawable[0], control_epoch=after.publication.control_epoch,
                                    revision_before=0, revision_after=1,
                                    before=cu._program_endpoint(before.program) | {"parent": 6},
                                    after=cu._program_endpoint(after.program) | {"parent": 6})
    terminal = dict(status="settled", dispatch_count=1, before=metadata(before), effect=effect,
                    ack=dict(native="checked_xtest", frame_id=frame, control_epoch=before.publication.control_epoch+1,
                             strokes=1))
    return dict(proposal=proposal, reply=dict(run="run", proposal_id="p", original_host="h", reply_host="h",
                                              body_sha256="b" * 64, terminal=terminal))


def test_program_title_and_dialog_coordinates():
    for source, target, direction, epoch in ((main, dialog, "dialog", 6), (dialog, main, "main", 6),
                                              (main, main, None, 4)):
        issued, joined, fresh = capture(source), capture(target, 2, epoch), capture(target, 3, epoch)
        trace = receipt(issued, joined, direction)
        body, terminal = trace["proposal"], trace["reply"]["terminal"]
        use = object.__new__(cu.ComputerUse)
        use.binding, use.session = issued.frame.binding, ns(id="s")
        use.owned = ns(metadata={"binding": opened})
        use.capture = lambda: fresh
        assert use._join_terminal(issued, terminal, body) == fresh
        for field, value in (("root_origin", (12, 20)), ("parent", 99),
                             ("drawable", (target.drawable[0], target.drawable[1], 99))):
            altered = replace(fresh, program=replace(target, **{field: value}))
            rejects(lambda: use._join_terminal(issued, terminal, body, fresh=altered))
        for section, key, value in (("before", "host", "foreign"), ("before", "start_time", 99),
                                     ("ack", "strokes", True), ("ack", "frame_id", "foreign"),
                                     ("effect", "transition", {})):
            bad = deepcopy(terminal)
            bad[section][key] = value
            rejects(lambda: cu._program_terminal(issued, bad, body, opened))
        if direction:
            for key, value in (("root", 5), ("from_focus", 8), ("revision_after", True), ("control_epoch", epoch+1)):
                bad = deepcopy(terminal)
                bad["effect"]["activation"][key] = value
                rejects(lambda: cu._program_terminal(issued, bad, body, opened))
            bad = deepcopy(terminal)
            del bad["effect"]["activation"]
            rejects(lambda: cu._program_terminal(issued, bad, body, opened))
            wrong_key = deepcopy(body)
            wrong_key["decision"]["action"]["keysym"] = "ctrl+s"
            rejects(lambda: cu._program_terminal(issued, terminal, wrong_key, opened))
            calls = []
            reply = trace["reply"]
            client = ns(verify_peer=lambda: "h", proposal=lambda encoded, rejoin:
                        calls.append((encoded, rejoin)) or cu.json_bytes(reply).decode())
            assert cu.settle_proposal(client, body, {}, lambda _: None) == terminal
            assert calls == [(cu.json_bytes(body).decode(), False), (cu.json_bytes(body).decode(), True)]
            client.verify_peer = lambda: "foreign"
            rejects(lambda: cu.settle_proposal(client, body, {}, lambda _: None), cu.UnsettledAction)
            client.verify_peer = lambda: "h"
            client.proposal = lambda _, rejoin: cu.json_bytes(reply if rejoin else reply | {"body_sha256": "c" * 64})
            rejects(lambda: cu.settle_proposal(client, body, {}, lambda _: None), cu.UnsettledAction)
            calls.clear()
            def lost_reply(encoded, rejoin):
                calls.append((encoded, rejoin))
                if not rejoin:
                    raise OSError("transport closed after dispatch")
                return cu.json_bytes(reply).decode()
            client.proposal = lost_reply
            verified = {}
            assert cu.settle_proposal(client, body, verified, lambda _: None) == terminal
            assert len(calls) == 2 and calls[0][0] == calls[1][0] and "lost_reply" in verified
        else:
            forged = receipt(issued, capture(dialog, 2, 6), "dialog")["reply"]["terminal"]
            rejects(lambda: cu._program_terminal(issued, forged, body, opened))
            edge = forged["effect"].pop("activation")
            forged["effect"]["transition"] = dict(before=edge["before"] | {"parent": None},
                                                   after=edge["after"] | {"parent": 7})
            rejects(lambda: cu._program_terminal(issued, forged, body, opened))
            body["decision"]["expectation"] = dict(kind="state_change", region=None)
            assert cu._program_terminal(issued, forged, body, opened)[1] == cu._program_endpoint(dialog)


def test_program_close_retained_then_last():
    display = ":121"
    binding = dict(instance="s", session="s", host="h", binding=opened, xvfb_pid=30, xvfb_start=31,
                   app=dict(pid=23, start_time=31), exchange="/tmp/owned/exchange")
    stopped = dict(reaped=[dict(pid=23, start_time=31)], close_method="graceful")
    retained = dict(stopped, outcome="retained", display_clean=False, server=dict(pid=30, start_time=31, live=True),
                    members=["/tmp/sibling"])
    last = dict(stopped, outcome="closed", display_clean=True,
                server=dict(reaped=[dict(pid=30, start_time=31)], close_method="graceful", display_clean=True))
    with patch.object(cli, "_display_surface", return_value=(display, "auth")), patch.object(
            cli, "_process_start", return_value=None), patch.object(cli, "_display_removed") as removed:
        assert cli._verified_stop(binding, ns(id="s"), retained, display)["native"] == retained
        removed.assert_not_called()
        for members in (["/tmp/owned"], ["/tmp/sibling/../escaped"]):
            rejects(lambda: cli._verified_stop(binding, ns(id="s"), retained | {"members": members}, display))
        rejects(lambda: cli._verified_stop(binding, ns(id="foreign"), last, display))
        closed = cli._verified_stop(binding, ns(id="s"), last, display)
        removed.assert_called_once_with(display, "auth")
        assert cli._verified_stop(binding, ns(id="s"), last, display) == closed


def test_program_first_capture_resamples_startup_race():
    binding = wire.Binding("run", "s", "0x7", 1, 1, "h")

    def sample(outcomes, *, latest=None, owned=True, bound=None, base=100):
        use = object.__new__(cu.ComputerUse)
        use.binding, use.session, use.surface, use.latest = binding, object(), None, latest
        use.window = dict(xid=7, pid=23, start_time=31)
        use.owned = object.__new__(cu.OwnedProgram) if owned else None
        outcomes, taken = list(outcomes), []

        def native(_session):
            taken.append(outcomes.pop(0))
            if taken[-1] not in ("ok", "stale"):
                raise native_error(taken[-1])
            meta = dict(session="s", host="h", frame_id=f"frame-{len(taken)}", sequence=base + len(taken),
                        sha256="a" * 64, width=200, height=100, control_epoch=1, geometry_epoch=2,
                        capture_ns=0, xid=7, pid=23, start_time=31)
            return meta, b"", {}

        def window(_session, _main, _meta):
            if taken[-1] == "stale":
                raise cu.ComputerUseError("Program publication is no longer current") from native_error("stale_frame")
            return main

        with ExitStack() as stack:
            for name, effect in (("_native_frame", native), ("_program_window", window),
                                 ("_bound_capture", lambda *_: None)):
                stack.enter_context(patch.object(cu, name, side_effect=effect))
            if bound is not None:
                stack.enter_context(patch.object(cu, "PROGRAM_STARTUP_TIMEOUT_S", bound))
            try:
                return use.capture(), taken, use
            except ValueError as exc:
                return exc, taken, use

    # gedit's startup restack can land during the first Program sample or before its window proof.
    for outcomes in (["late_frame", "ok"], ["stale", "ok"], ["late_frame", "stale", "ok"]):
        captured, taken, use = sample(outcomes)
        assert isinstance(captured, cu.Capture) and taken == outcomes, (captured, taken)
        assert use.latest is captured and captured.frame.seq == 100 + len(outcomes) and captured.program == main
    # Later publications, other codes, non-Program sessions and an exhausted bound raise as before.
    first = sample(["ok"], base=0)[0]
    for outcomes, options, code in ((["late_frame", "ok"], dict(latest=first), "late_frame"),
                                    (["stale", "ok"], dict(latest=first), "stale_frame"),
                                    (["custody_unavailable", "ok"], {}, "custody_unavailable"),
                                    (["late_frame", "ok"], dict(owned=False), "late_frame"),
                                    (["late_frame", "ok"], dict(bound=0), "late_frame")):
        error, taken, use = sample(outcomes, **options)
        assert isinstance(error, ValueError) and getattr(error.__cause__ or error, "code", None) == code, error
        assert taken == outcomes[:1] and use.latest is options.get("latest"), (taken, use.latest)


test_program_handoff_replaced_or_changed()
test_program_title_and_dialog_coordinates()
test_program_close_retained_then_last()
test_program_first_capture_resamples_startup_race()


class Session:
    id = "s"

    def __init__(self, *replies):
        self.replies = list(replies)

    def status(self):
        reply = self.replies.pop(0) if len(self.replies) > 1 else self.replies[0]
        if isinstance(reply, Exception):
            raise reply
        return reply


# Close stays reachable on a retired session; other operations need live AI custody.
bound = object.__new__(control.BoundControl)
bound.identity, bound.lease, bound.closed_lease, bound.stopping = "agent", object(), None, False
bound.evidence_invalid = False
bound.session, bound.expected_epoch = Session(native_error("retired_session")), 1
close = {"op": "standpoint.session.close", "context": {"session_id": "s"}}
observe = {"op": "standpoint.observe", "context": {"session_id": "s"}}
for closing in (True, False):
    bound.closing = closing
    assert bound._grant("agent", close) is bound.lease and bound._grant("agent", observe) is None
assert bound._grant("other", close) is None
bound.session = Session('{"session": "s", "holder": "ai", "control_epoch": 1}')
assert bound._grant("agent", observe) is bound.lease

# Publish native receipts immediately. Only verified completion advances the expected epoch.
published = []
bound.lock = threading.RLock()
bound._native = lambda cycle, trace: published.append(trace)
uncertain = {"reply": {"terminal": {"status": "unknown", "dispatch_count": 1, "reason": "delivery_uncertain"}}}
bound._terminal(None, uncertain)
assert bound.expected_epoch == 1 and published == [uncertain]
bound._terminal(None, {"reply": {"terminal": {"status": "settled", "dispatch_count": 1,
                                              "ack": {"control_epoch": 2}}}})
assert bound.expected_epoch == 1 and len(published) == 2

# A lost reply whose Rejoin failed keeps its proposal in the finished record.
records = []
bound._describe = lambda value: records.append(value) or ({"path": "r", "sha256": "0" * 64},)
bound.use = ns(goal_capture=None, goal_visible=False)
bound.input_unsettled, bound.completed, bound.cycle = False, {}, None
cycle = control.Cycle()
lost = {"proposal": {"proposal_id": "p"}, "lost_reply": "deadline"}
error = cu.UnsettledAction("proposal has no verified terminal")
error.trace = lost
bound._finish_cycle(cycle, None, error)
assert cycle.receipt == lost and records[-1]["native_receipt"] == lost and cycle.code == "INPUT_UNCERTAIN"


def test_resident_program_open_observe_close():
    issued, joined, fresh = capture(main), capture(dialog, 2, 6), capture(dialog, 3, 6)
    observation = ns(identity="obs", capture=issued)
    trace = receipt(issued, joined, "dialog")
    request = dict(op="standpoint.wait_verify", context={"observation_id": "obs", "claim": "agent"})
    bound.lease = ns(admits=lambda req, _: req["context"]["claim"] == "agent")
    bound._status = lambda: {"host": "h", "holder": "ai", "control_epoch": 6}
    result = ns(observation=observation, native_receipt=trace, proposal=issued.frame, dispatch=issued.frame,
                verification=wire.Verification("verify", "dispatch", fresh.frame, True), effect="save-as-dialog-open")
    use = object.__new__(cu.ComputerUse)
    use.binding, use.session, use.owned = issued.frame.binding, Session(), ns(metadata={"binding": opened})
    use.latest, use.goal_capture, use.goal_visible = fresh, None, False
    bound.use, bound.session = use, use.session
    for publish, live_epoch, expected, code in ((True, 6, 6, "OK"), (False, 6, 3, "UNCERTAIN_OUTCOME"),
                                                 (None, 6, 3, "UNCERTAIN_OUTCOME"),
                                                 (True, 7, 3, "UNCERTAIN_OUTCOME")):
        bound.input_unsettled, bound.expected_epoch = False, 3
        cycle = bound.cycle = control.Cycle(observation=observation, proposed=True)
        assert bound._live(request) and bound._pending_code(cycle) == "HOLD"
        assert not bound._live(request | {"context": {"observation_id": "obs", "claim": "foreign"}})
        assert not bound._live(observe)
        cycle.receipt = trace
        bound._status = lambda: {"host": "h", "holder": "human", "control_epoch": 6}
        assert not bound._live(request)
        bound._status = lambda: {"host": "h", "holder": "ai", "control_epoch": live_epoch}
        assert bound._live(request) == (live_epoch == 6)
        def finish_evidence(_):
            if publish is None:
                raise OSError("evidence write failed")
            return ({"path": "finished", "sha256": "0"*64},) if publish else ()
        bound._describe = finish_evidence
        bound._finish_cycle(cycle, result, None)
        assert cycle.finished.is_set() and cycle.code == code and bound.expected_epoch == expected
        assert cycle.receipt == trace and bound.input_unsettled is (code != "OK")
        bound._status = lambda: {"host": "h", "holder": "ai", "control_epoch": 6}


test_resident_program_open_observe_close()

# The viewer window reads live custody through the session_busy retry.
host = object.__new__(cli._ControlHost)
host.viewer_tools, host.args, host.finalized, host.use = object(), ns(desktop=None), False, object()
host.session, host.receipt, host.viewer = Session(native_error("session_busy"), '{"holder": "ai"}'), {}, None
try:
    host.window(False)
except wire.WireError as exc:
    assert str(exc) == "no placed viewer", exc
else:
    raise AssertionError("window opened without a placed viewer")


def test_repeated_pixels_survives_later_capture_and_close():
    binding = wire.Binding("run", "surface", "window", 1, 1, "capsule")
    repeated_digest, new_digest = "a" * 64, "b" * 64
    view = object.__new__(cli._RunViewer)
    view.binding, view.desktop, view.cancel = binding, False, cli._Cancellation()
    view._changed = threading.Condition()
    view.started_ns, view.xid, view.sentinel = 1, 42, 43
    view._steals, view._event_ns, view._exit = 0, 0, None
    view._gap = view._eof = view._closed = False
    view._paints, view._paint_ids, view._required = [], set(), {}
    view._first_visible, view._missing, view._missing_start = True, [], 0
    view._timing = {"required": []}
    view._driver = None
    view._initial_key, view._settled = None, {}
    view.receipt = {"paints": [], "intake_ns": 1, "unwitnessed_frames": view._missing}

    def paint(sequence, digest, submitted, observed):
        view._record_event({
            "event": "paint", "session": binding.surface_id, "host": binding.capsule_generation,
            "geometry_epoch": 1, "control_epoch": 1, "sequence": sequence, "frame_id": f"{sequence:048x}",
            "sha256": digest, "width": 1, "height": 1, "sampled_ns": submitted - 1, "submitted_ns": submitted,
            "observed_ns": observed, "visible": True, "reason": None,
        })

    def capture(sequence, digest, received):
        return ns(frame=wire.Frame(binding, f"{sequence:048x}", sequence, digest),
                  publication=replace(binding, generation=sequence),
                  received_ns=received, geometry_epoch=1, width=1, height=1)

    with view._changed:
        paint(11, repeated_digest, 10, 20)
        first = capture(1, repeated_digest, 30)
        view._required[first.frame, first.publication] = (*view._capture_interval(first, 60), {})
        assert view._qualify() is None
        expected = [{"frame": asdict(first.frame), "publication": asdict(first.publication),
                     "received_ns": first.received_ns, "reason": "repeated_pixels"}]
        assert view._missing == expected, view._missing
        paint(12, new_digest, 61, 70)
    second = capture(2, new_digest, 61)
    view.paint(second, required=True)
    assert view.last_paint["observed_ns"] == 70
    assert view._missing == expected, view._missing

    view.process = ns(poll=lambda: 0, returncode=0)
    view._worker = ns(ident=1, join=lambda timeout: None, is_alive=lambda: False)
    view._eof = True
    view._record_event({"event": "exit", "paints": 2, "coalesced": 0, "steals": 0})

    def probe(*args):
        if args == ("getwindowname", str(view.xid)):
            return ns(returncode=1, stderr=f"BadWindow\nResource id in failed request: {view.xid:#x}\n".encode())
        assert args == ("getactivewindow",)
        return ns(returncode=0, stdout=str(view.sentinel).encode())

    with patch.object(view, "_probe", side_effect=probe):
        view.close()
    assert view.receipt["viewer_removed"] is True
    assert view._missing == expected, view._missing


test_repeated_pixels_survives_later_capture_and_close()


@contextmanager
def viewer_fixture(probed_xid=42):
    binding = wire.Binding("run", "surface", "window", 1, 1, "capsule")
    receipt = {"paints": [], "intake_ns": cli.time.monotonic_ns()}
    spawned = threading.Event()
    stopped = threading.Event()
    seat_closed = threading.Event()
    read_fd, write_fd = os.pipe()
    stream = os.fdopen(read_fd, "rb")
    writer = os.fdopen(write_fd, "wb", buffering=0)
    process = ns(pid=os.getpid(), stdout=stream, returncode=None)
    process.poll = lambda: process.returncode
    process.terminate = stopped.set

    def wait(timeout):
        assert stopped.wait(timeout), "viewer termination was not requested"
        process.returncode = 0
        return 0

    process.wait = wait

    def emit(**row):
        writer.write(cli.json.dumps(row).encode() + b"\n")

    def seat(_binaries, _scratch, _cancel, stack, **_options):
        stack.callback(seat_closed.set)
        return ns(name=":121", auth="test-cookie", sentinel=43)

    def spawn(*_args, **_options):
        spawned.set()
        return process

    def probe(_self, *args):
        assert stopped.is_set() and not seat_closed.is_set(), "viewer probe requires the live seat"
        if args == ("getwindowname", "42"):
            return ns(returncode=1, stderr=f"BadWindow\nResource id in failed request: {probed_xid:#x}\n".encode())
        assert args == ("getactivewindow",)
        return ns(returncode=0, stdout=b"43")

    with TemporaryDirectory() as work, patch.object(cli, "_Display", side_effect=seat), \
            patch.object(cli.subprocess, "Popen", side_effect=spawn), patch.object(cli._RunViewer, "_probe", probe), \
            patch.object(cli.os, "pidfd_open", side_effect=OSError(errno.ENOSYS, "pidfd unavailable"), create=True):
        try:
            yield ns(receipt=receipt, binding=binding, spawned=spawned, stopped=stopped, seat_closed=seat_closed,
                     process=process, emit=emit, writer=writer,
                     argv=({"viewer": "viewer", "xdotool": "xdotool"}, Path(work), "socket", binding,
                           cli._Cancellation()))
        finally:
            writer.close()
            stream.close()


def viewer_capture(binding, seq, received, digest="a" * 64):
    return ns(frame=wire.Frame(binding, f"{seq:048x}", seq, digest),
              publication=replace(binding, generation=seq), received_ns=received,
              geometry_epoch=1, width=1, height=1)


def viewer_paint(fixture, sequence, submitted, observed, **changes):
    row = dict(event="paint", session=fixture.binding.surface_id, host=fixture.binding.capsule_generation,
               geometry_epoch=1, control_epoch=1, sequence=sequence, frame_id=f"{sequence:048x}",
               sha256="a" * 64, width=1, height=1, sampled_ns=submitted, submitted_ns=submitted,
               observed_ns=observed, visible=True, reason=None)
    fixture.emit(**(row | changes))


def test_resident_viewer_timestamps_follow_real_boundaries():
    with viewer_fixture() as fixture:
        with ExitStack() as stack:
            fixture.emit(event="ready", pid=fixture.process.pid, xid=42)
            view = cli._RunViewer(*fixture.argv, stack, fixture.receipt, None, None)
            capture = viewer_capture(fixture.binding, 1, cli.time.monotonic_ns())
            viewer_paint(fixture, 11, cli.time.monotonic_ns(), cli.time.monotonic_ns())
            view.paint(capture, required=True)
            fixture.emit(event="exit", paints=1, coalesced=0, steals=0)
            fixture.writer.close()
        assert fixture.seat_closed.is_set() and fixture.receipt["viewer_removed"] is True
        [timing] = fixture.receipt["viewer_timing"]
        [required] = timing["required"]
        assert required["frame_id"] == capture.frame.frame_id
        assert required["received_ns"] == capture.received_ns
        [paint] = fixture.receipt["paints"]
        assert timing["first_visible_ns"] == paint["observed_ns"]
        assert timing["reader_finished_ns"] <= timing["reader_drained_ns"]
        ticks = [timing["seat_start_ns"], timing["seat_ready_ns"], timing["spawn_ns"], timing["ready_ns"],
                 required["received_ns"], paint["submitted_ns"], paint["observed_ns"], required["qualified_ns"],
                 timing["stop_requested_ns"], timing["reaped_ns"], timing["reader_drained_ns"],
                 timing["xid_probe_ns"], timing["seat_closed_ns"]]
        assert ticks == sorted(ticks) and required["registered_ns"] <= required["qualified_ns"], timing


test_resident_viewer_timestamps_follow_real_boundaries()


def test_sync_paint_ends_on_present_evidence():
    # A fake clock: each blocking wait advances time by its slice instead of sleeping, so whether
    # a required paint settles on evidence or holds until its deadline does not depend on timing.
    binding = wire.Binding("run", "surface", "window", 1, 1, "capsule")
    pixels, other, ms = "a" * 64, "b" * 64, 1_000_000
    clock = [10_000 * ms]
    for case in ("repeated", "moved_on", "sampled_before", "no_evidence", "gap"):
        waited = []
        view = object.__new__(cli._RunViewer)
        view.binding, view.desktop, view.cancel = binding, False, cli._Cancellation()
        view._changed = threading.Condition()
        view._gap, view._eof, view._exit, view._driver = case == "gap", False, None, None
        view._paints, view._required, view._settled, view._initial_key = [], {}, {}, None
        view._timing, view._missing, view._missing_start = {"required": []}, [], 0
        view.qualified, view.last_paint = [], None

        def blocked(timeout=None):
            waited.append(timeout)
            clock[0] += max(1, round(timeout * 1e9))
            return False

        view._changed.wait = blocked

        def shows(sequence, digest, sampled, submitted, observed):
            key = (binding.surface_id, binding.capsule_generation, 1, 1, 1, 1, digest)
            view._paints.append((key, {"witness": {"witness_id": f"{sequence:048x}", "visible": True,
                                                   "frame": {"seq": sequence, "sha256_rgb24": digest}},
                                       "sampled_ns": sampled, "submitted_ns": submitted,
                                       "observed_ns": observed, "reason": None}))

        t0 = clock[0]
        if case != "no_evidence":
            shows(11, pixels, t0 - 300 * ms, t0 - 290 * ms, t0 - 280 * ms)
        if case in ("moved_on", "sampled_before"):
            # The viewer shows other pixels after the capture arrived; only a view sampled after
            # that arrival proves the surface had moved on.
            shows(12, other, t0 - (60 if case == "moved_on" else 120) * ms, t0 - 50 * ms, t0 - 40 * ms)
        capture = viewer_capture(binding, 1, t0 - 100 * ms, pixels)
        deadline = t0 + 300 * ms if case == "sampled_before" else None
        with patch.object(cli.time, "monotonic_ns", lambda: clock[0]):
            view.paint(capture, required=True, deadline_ns=deadline)
            [timing] = view._timing["required"]
            [missing] = view._missing
            reason = {"repeated": "repeated_pixels", "moved_on": "digest_mismatch",
                      "sampled_before": "digest_mismatch", "no_evidence": "presentation_timeout",
                      "gap": "viewer_evidence_gap"}[case]
            assert missing["reason"] == reason, (case, missing)
            assert timing["deadline_ns"] == (deadline or t0 + 1_000 * ms), (case, timing)
            if case in ("repeated", "moved_on", "gap"):
                assert waited == [] and clock[0] == t0, f"{case} waited for the paint deadline"
                assert timing.get("settled_ns") == (None if case == "gap" else t0), (case, timing)
            else:
                assert 0 <= clock[0] - timing["deadline_ns"] <= 50 * ms and "settled_ns" not in timing, (case, timing)
            if case == "repeated":
                # The next action changes the surface inside the old window; settled evidence stands.
                shows(13, other, t0 + 10 * ms, t0 + 20 * ms, t0 + 30 * ms)
                clock[0] += 40 * ms
                assert view._qualify() is None and view._missing == [missing], view._missing
                # A later gap voids that evidence: the settle time goes with the qualification.
                view._gap = True
                assert view._qualify() is None and "settled_ns" not in timing and "qualified_ns" not in timing
                assert [row["reason"] for row in view._missing] == ["viewer_evidence_gap"], view._missing


def test_viewer_paint_sample_bounds():
    # sampled_ns must lie in [started_ns, submitted_ns]; the boundary row is the valid contrast.
    binding = wire.Binding("run", "surface", "window", 1, 1, "capsule")
    ms = 1_000_000
    started = 10_000 * ms
    view = object.__new__(cli._RunViewer)
    view.binding, view.started_ns, view.xid, view._exit, view._driver = binding, started, 42, None, None
    view._paints, view._paint_ids, view._required, view._event_ns, view._steals = [], set(), {}, 0, 0
    view._timing, view._first_visible = {"required": []}, True
    view.receipt = {"paints": [], "intake_ns": started}

    def row(sequence, sampled, submitted):
        return dict(event="paint", session=binding.surface_id, host=binding.capsule_generation,
                    geometry_epoch=1, control_epoch=1, sequence=sequence, frame_id=f"{sequence:048x}",
                    sha256="a" * 64, width=1, height=1, sampled_ns=sampled, submitted_ns=submitted,
                    observed_ns=submitted + ms, visible=True, reason=None)

    with patch.object(cli.time, "monotonic_ns", lambda: started + 100 * ms):
        for sampled, submitted in ((started + 20 * ms, started + 10 * ms), (started - 1, started + 10 * ms)):
            try:
                view._record_event(row(1, sampled, submitted))
            except wire.WireError as exc:
                assert str(exc) == "invalid viewer paint", exc
            else:
                raise AssertionError(f"viewer paint sampled at {sampled} was accepted")
            assert view._paints == [] and view._paint_ids == set() and view.receipt["paints"] == []
        view._record_event(row(1, started, started))
        [(_, paint)] = view._paints
        assert paint["sampled_ns"] == paint["submitted_ns"] == started, paint


def start_resident_viewer(fixture, stack):
    return cli._RunViewer(*fixture.argv, stack, fixture.receipt, None, None, background=True)


def test_resident_first_gesture_runs_while_viewer_starts():
    with viewer_fixture() as fixture:
        gesture = threading.Event()
        capture = viewer_capture(fixture.binding, 1, cli.time.monotonic_ns())
        gesture_before_ready = []

        def display():
            gesture_before_ready.append(gesture.wait(0.5))
            assert fixture.spawned.wait(2)
            fixture.emit(event="ready", pid=fixture.process.pid, xid=42)
            viewer_paint(fixture, 11, cli.time.monotonic_ns(), cli.time.monotonic_ns())
            fixture.emit(event="exit", paints=1, coalesced=0, steals=0)
            fixture.writer.close()

        helper = threading.Thread(target=display, daemon=True)
        helper.start()
        with ExitStack() as stack:
            view = start_resident_viewer(fixture, stack)
            view.paint(capture, required=True)
            gesture.set()
            view.request_stop()
        helper.join(timeout=2)
        assert gesture_before_ready == [True], "first input waited for viewer startup or paint"
        assert [row[0]["frame_id"] for row in view.qualified] == [capture.frame.frame_id]


def test_resident_cleanup_enters_with_paint_pending():
    with viewer_fixture() as fixture:
        fixture.emit(event="ready", pid=fixture.process.pid, xid=42)

        # A frame already submitted when SIGTERM arrives may be witnessed on exit.
        with ExitStack() as stack:
            view = start_resident_viewer(fixture, stack)
            with view._changed:
                assert view._changed.wait_for(lambda: view.xid is not None, timeout=2)
            capture = viewer_capture(fixture.binding, 1, cli.time.monotonic_ns())
            # An abort skips the drain. The rendered frame still belongs to this interval.
            view.paint(capture, required=True)
            submitted = cli.time.monotonic_ns()

            def terminate():
                fixture.stopped.set()
                viewer_paint(fixture, 11, submitted, cli.time.monotonic_ns())
                fixture.emit(event="exit", paints=1, coalesced=0, steals=0)
                fixture.writer.close()

            fixture.process.terminate = terminate
        [timing] = fixture.receipt["viewer_timing"]
        [required] = timing["required"]
        assert submitted <= timing["stop_attempt_ns"] <= required["qualified_ns"] <= timing["reader_drained_ns"]
        assert timing["reader_drained_ns"] <= timing["xid_probe_ns"] <= timing["seat_closed_ns"]
        assert view.last_paint is not None and fixture.receipt["viewer_removed"] is True

    with viewer_fixture(probed_xid=43) as fixture:
        fixture.emit(event="ready", pid=fixture.process.pid, xid=42)
        fixture.emit(event="exit", paints=0, coalesced=0, steals=0)
        fixture.writer.close()

        def remove_viewer():
            with ExitStack() as stack:
                view = start_resident_viewer(fixture, stack)
                view.request_stop()

        rejects(remove_viewer)
        assert fixture.receipt["viewer_removed"] is False

    with viewer_fixture() as fixture:
        fixture.emit(event="ready", pid=fixture.process.pid, xid=42)
        stack = ExitStack()
        view = start_resident_viewer(fixture, stack)
        with view._changed:
            assert view._changed.wait_for(lambda: view.xid is not None, timeout=2)
        with patch.object(view._worker, "join", return_value=None):
            rejects(stack.close)
        assert fixture.receipt["viewer_removed"] is False
        fixture.writer.close()
        view._worker.join(timeout=2)


def test_initial_supersession_releases_private_drain():
    for mismatch in (False, True):
        with viewer_fixture() as fixture, ExitStack() as stack:
            binaries, scratch, socket, binding, cancel = fixture.argv
            view = cli._RunViewer(binaries, scratch, socket, None, cancel, stack,
                                  fixture.receipt, None, None, background=True)
            initial = viewer_capture(binding, 1, cli.time.monotonic_ns(), "b" * 64)
            view.attach(binding, initial)
            assert fixture.spawned.wait(2)
            fixture.emit(event="ready", pid=fixture.process.pid, xid=42)
            view.wait_started()
            key = initial.frame, initial.publication
            _, end, _, timing = view._required[key]
            for sequence, fields in enumerate(({"control_epoch": 2, "width": 2},
                                                {"control_epoch": 2, "geometry_epoch": 2}), 11):
                now = cli.time.monotonic_ns()
                viewer_paint(fixture, sequence, now, now, **fields)
                with view._changed:
                    assert view._changed.wait_for(lambda: len(view._paints) == sequence - 10, timeout=1)
                    assert view._qualify(key) == end and not view.qualified
            # A newer control epoch supersedes the frame; other pixels in its own epoch, sampled
            # after it arrived, show the surface moved on. Either settles the drain.
            now = cli.time.monotonic_ns()
            viewer_paint(fixture, 13, now, now, control_epoch=1 if mismatch else 2)
            view.request_stop()
            stopped_early = fixture.stopped.wait(.45)
            assert not fixture.writer.closed
            fixture.emit(event="exit", paints=3, coalesced=0, steals=0)
            fixture.writer.close()
            stack.close()
            assert stopped_early and view._timing["stop_attempt_ns"] < end, "supersession waited on the receipt pipe"
            [missing] = fixture.receipt["unwitnessed_frames"]
            expected = "digest_mismatch" if mismatch else "superseded_presentation"
            assert missing["reason"] == expected and "qualified_ns" not in timing, missing
            assert now <= timing["settled_ns"] <= view._timing["stop_attempt_ns"], timing


def test_resident_saved_capture_joins_live_view_sample():
    for mode in ("exact", "before_capture", "after_deadline", "occluded", "repeated", "digest_mismatch"):
        with viewer_fixture() as fixture, ExitStack() as stack:
            fixture.emit(event="ready", pid=fixture.process.pid, xid=42)
            view = start_resident_viewer(fixture, stack)
            view.wait_started()

            base = view.started_ns
            cutoff = base + 220
            deadline = cutoff if mode == "exact" else cutoff + 20
            fixture.argv[-1].deadline = (cutoff + 20 if mode == "exact" else cutoff) / 1e9
            clamped = min(deadline, int(fixture.argv[-1].deadline * 1e9))
            saved = viewer_capture(fixture.binding, 2, base + 150, "b" * 64)
            saved.publication = replace(saved.publication, control_epoch=2)
            view.paint(saved, required=True, deadline_ns=deadline)
            fixture.argv[-1].deadline = None
            wrong = base + (155 if mode == "exact" else 105)
            viewer_paint(fixture, 11, wrong, wrong + 5, control_epoch=2)
            submit = base + (130 if mode == "before_capture" else 190)
            observed = base + 230 if mode == "after_deadline" else submit + 5
            reason = {"occluded": "drawable_obscured", "repeated": "repeated_pixels"}.get(mode)
            digest = "c" * 64 if mode == "digest_mismatch" else saved.frame.sha256_rgb24
            viewer_paint(fixture, 12, submit, observed, control_epoch=2, sha256=digest,
                         visible=reason is None, reason=reason)
            with view._changed:
                assert view._changed.wait_for(lambda: len(view._paints) == 2, timeout=1)
            view.wait_for_paint(saved)
            [timing] = view._timing["required"]
            assert timing["deadline_ns"] == clamped
            if mode == "exact":
                [(frame, publication, paint)] = view.qualified
                assert frame == asdict(saved.frame) and publication == asdict(saved.publication)
                assert paint["submitted_ns"] == submit and paint["observed_ns"] == observed
                assert view.started_ns <= timing["qualified_ns"] and not fixture.stopped.is_set()
            else:
                assert not view.qualified and "qualified_ns" not in timing, mode
                [missing] = fixture.receipt["unwitnessed_frames"]
                assert missing["reason"] == (reason or {
                    "before_capture": "repeated_pixels",
                    "digest_mismatch": "digest_mismatch",
                }.get(mode, "presentation_timeout")), missing
            fixture.emit(event="exit", paints=2, coalesced=0, steals=0)
            fixture.writer.close()
            view.request_stop()
            stack.close()
            assert fixture.receipt["viewer_removed"]


def test_viewer_reaps_on_pidfd_readiness():
    for mode in ("term", "kill", "unsupported", "exited", "unreaped", "poll_error"):
        reaped = mode not in ("unreaped", "poll_error")
        with viewer_fixture() as fixture, ExitStack() as stack:
            fixture.emit(event="ready", pid=fixture.process.pid, xid=42)
            view = start_resident_viewer(fixture, stack)
            view.wait_started()
            fixture.emit(event="exit", paints=0, coalesced=0, steals=0)
            fixture.writer.close()
            fd, writer = os.pipe()
            os.close(writer)
            calls = []

            def open_fd(pid):
                assert pid == fixture.process.pid and not fixture.stopped.is_set()
                calls.append("open")
                if mode == "unsupported":
                    raise OSError(errno.ENOSYS, "pidfd unavailable")
                if mode == "exited":
                    fixture.stopped.set()
                    fixture.process.returncode = 0
                    raise ProcessLookupError(errno.ESRCH, "child exited")
                return fd

            def poll(milliseconds):
                assert 0 < milliseconds <= 3000
                calls.append("poll")
                if mode == "kill" and "kill" not in calls:
                    return []
                if mode == "unreaped":
                    return []
                if mode == "poll_error":
                    return [(fd, cli.select.POLLERR)]
                if calls.count("poll") == 1:
                    raise InterruptedError
                return [(fd, cli.select.POLLHUP)]

            def terminate():
                calls.append("term")
                fixture.stopped.set()

            def reap(timeout=None):
                calls.append(("reap", timeout))
                fixture.process.returncode = 0
                return 0

            def register(selected, events):
                assert selected == fd and events & cli.select.POLLIN

            fixture.process.args = ["viewer"]
            fixture.process.terminate = terminate
            fixture.process.kill = lambda: calls.append("kill")
            fixture.process.wait = reap
            try:
                with patch.object(cli.os, "pidfd_open", side_effect=open_fd, create=True), \
                        patch.object(cli.select, "poll", return_value=ns(register=register, poll=poll)):
                    if not reaped:
                        rejects(stack.close)
                    else:
                        stack.close()
                if mode not in ("unsupported", "exited"):
                    rejects(lambda: os.fstat(fd), OSError)
            finally:
                try:
                    os.close(fd)
                except OSError as exc:
                    assert exc.errno == errno.EBADF
            assert calls == {
                "term": ["open", "term", "poll", "poll", ("reap", None)],
                "kill": ["open", "term", "poll", "kill", "poll", ("reap", None)],
                "unsupported": ["open", "term", ("reap", 3)],
                "exited": ["open"],
                "unreaped": ["open", "term", "poll", "kill", "poll"],
                "poll_error": ["open", "term", "poll"],
            }[mode], (mode, calls)
            assert fixture.receipt["viewer_removed"] is reaped
            timing = view._timing
            if reaped:
                assert timing["reaped_ns"] <= timing["reader_drained_ns"] <= timing["xid_probe_ns"]
            else:
                assert "reaped_ns" not in timing
            if mode == "poll_error":
                assert fixture.receipt["viewer_cleanup_error"] == "viewer pidfd readiness unproved"
            assert timing["xid_probe_ns"] <= timing["seat_closed_ns"]


def test_resident_goal_readback_qualify_before_term():
    with viewer_fixture() as fixture, ExitStack() as stack:
        fixture.emit(event="ready", pid=fixture.process.pid, xid=42)
        view = start_resident_viewer(fixture, stack)
        with view._changed:
            assert view._changed.wait_for(lambda: view.xid is not None, timeout=2)
        goal = viewer_capture(fixture.binding, 1, cli.time.monotonic_ns())
        readback = viewer_capture(fixture.binding, 2, cli.time.monotonic_ns(), "b" * 64)
        view.paint(goal, required=True)
        view.paint(readback, required=True)
        finish_requested = threading.Event()

        def poll_before_exit():
            assert finish_requested.wait(2)
            if fixture.stopped.wait(.05):
                fixture.emit(event="exit", paints=0, coalesced=0, steals=0)
                fixture.writer.close()
                return
            # The first poll sampled the goal's pixels before the readback capture arrived.
            viewer_paint(fixture, 11, cli.time.monotonic_ns(), cli.time.monotonic_ns(), sampled_ns=goal.received_ns)
            viewer_paint(fixture, 12, cli.time.monotonic_ns(), cli.time.monotonic_ns(), sha256="b" * 64)
            assert fixture.stopped.wait(2)
            fixture.emit(event="exit", paints=2, coalesced=0, steals=0)
            fixture.writer.close()

        helper = threading.Thread(target=poll_before_exit, daemon=True)
        helper.start()
        view.request_stop()
        finish_requested.set()
        stack.close()
        helper.join(timeout=2)
        [timing] = fixture.receipt["viewer_timing"]
        evidence = cli.readback_evidence.viewer_join(
            fixture.receipt["paints"], {"goal_frame": asdict(goal.frame), "goal_publication": asdict(goal.publication),
                                        "frame": asdict(readback.frame), "publication": asdict(readback.publication)},
            qualified=view.qualified, unwitnessed_frames=fixture.receipt["unwitnessed_frames"])
        assert evidence["goal_frame"] is not None and evidence["readback_frame"] is not None, evidence
        assert not helper.is_alive() and fixture.seat_closed.is_set() and fixture.receipt["viewer_removed"] is True
        for required in timing["required"]:
            assert timing["stop_requested_ns"] < required["qualified_ns"] <= timing["stop_attempt_ns"]
            assert timing["stop_attempt_ns"] < required["deadline_ns"], "cleanup slept until the paint deadline"


def test_resident_steady_goal_survives_coalesced_readback():
    for planner_done in (False, True):
        with viewer_fixture() as fixture, ExitStack() as stack:
            fixture.emit(event="ready", pid=fixture.process.pid, xid=42)
            view = start_resident_viewer(fixture, stack)
            view.wait_started()
            cancel = fixture.argv[-1]
            wait = view._wait
            action_deadline = paint_observed = None

            @contextmanager
            def action():
                nonlocal action_deadline
                cancel.deadline = action_deadline = cli.time.monotonic() + .75
                try:
                    yield
                finally:
                    cancel.deadline = None

            def emit_paint():
                nonlocal paint_observed
                assert paint_observed is None
                submitted = cli.time.monotonic_ns()
                paint_observed = cli.time.monotonic_ns()
                viewer_paint(fixture, 11, submitted, paint_observed)

            def wait_for_goal(end, done):
                assert cancel.deadline is None, "paint waited within the action scope"
                [registered] = fixture.receipt["viewer_timing"][0]["required"]
                assert end == registered["deadline_ns"] == int(action_deadline * 1e9)
                emit_paint()
                return wait(end, done)

            def step(_task):
                assert cancel.deadline is not None
                goal = viewer_capture(fixture.binding, 1, cli.time.monotonic_ns())
                goal.program = main
                use.latest = use.goal_capture = goal
                use.goal_visible = True
                if planner_done:
                    return None
                return ns(proposal=wire.Proposal("proposal", wire.Observation("observation", goal.frame),
                                                 wire.Key("ctrl+s")),
                          dispatch=wire.Dispatch("dispatch", "proposal", goal.frame),
                          verification=wire.Verification("verify", "dispatch", goal.frame, True),
                          native_receipt={}, effect="saved", observation=ns(capture=goal))

            def capture_readback():
                capture = viewer_capture(fixture.binding, 2, cli.time.monotonic_ns())
                capture.program = main
                if paint_observed is None:
                    # The next poll can land in both intervals if readback precedes the wait.
                    emit_paint()
                return capture

            def terminate():
                fixture.stopped.set()
                fixture.emit(event="exit", paints=1, coalesced=1, steals=0)
                fixture.writer.close()

            use = ns(goal_visible=False, step=step, capture=capture_readback, owned=None, surface=None,
                     perception=ns(sealed_goal=lambda snapshot: snapshot.files == files))
            receipt = {"steps": [{"effect": "saved"}] if planner_done else [], "refusals": []}
            request = ns(task="save", profile=ns(kind="program"))
            files = (("note.txt", b"Draft\n"),)
            fixture.process.terminate = terminate
            stack.enter_context(patch.object(cancel, "action", action))
            stack.enter_context(patch.object(view, "_wait", wait_for_goal))
            stack.enter_context(patch.object(cli, "_initial_program", return_value=None))
            stack.enter_context(patch.object(cli, "read_program_exchange",
                                             side_effect=lambda _o, _s, _r, capture, **_: ns(
                                                 frame=capture.frame, publication=capture.publication, files=files)))
            output = cli._perform(use, request, None, view, cancel, receipt, {}, {})
            view.request_stop()
            stack.close()
            evidence = cli.readback_evidence.viewer_join(
                fixture.receipt["paints"], output, qualified=view.qualified,
                unwitnessed_frames=fixture.receipt["unwitnessed_frames"])
            assert evidence["goal_frame"] is not None and evidence["readback_frame"] is None, evidence
            assert [gap["reason"] for gap in evidence["unwitnessed_frames"]] == ["repeated_pixels"], evidence
            [gap] = evidence["unwitnessed_frames"]
            assert gap["frame"] == output["frame"] and gap["publication"] == output["publication"]
            [goal, readback] = fixture.receipt["viewer_timing"][0]["required"]
            assert evidence["goal_frame"]["observed_ns"] == paint_observed < readback["received_ns"]
            assert paint_observed <= goal["qualified_ns"] < readback["received_ns"]
            assert "qualified_ns" not in readback and fixture.receipt["viewer_removed"] is True


def test_program_readback_paint_deadline():
    for path, timeout, action_timeout in (
        ("direct", .5, None), ("bound", .5, None),
        ("bound", .5, .25), ("direct", 2, None),
    ):
        with viewer_fixture() as fixture, ExitStack() as stack:
            fixture.emit(event="ready", pid=fixture.process.pid, xid=42)
            view = start_resident_viewer(fixture, stack)
            view.wait_started()
            started = readback_now = cli.time.monotonic()
            cancel = fixture.argv[-1]
            cancel.deadline = None if action_timeout is None else started + action_timeout
            received = cli.time.monotonic_ns()
            goal = viewer_capture(fixture.binding, 1, received - 1)
            saved = viewer_capture(fixture.binding, 2, received, "b" * 64)
            goal.program = saved.program = main
            files = (("note.txt", b"Draft\nSaved\n"),)
            snapshot = ns(frame=saved.frame, publication=saved.publication, files=files)
            exchange = object()

            def read_program(_owned, _surface, _request, capture, *, expected_exchange):
                nonlocal readback_now
                assert capture is saved and expected_exchange is exchange
                readback_now += .05
                return snapshot

            use = ns(goal_capture=goal, goal_visible=True, capture=lambda: saved, owned=None, surface=None,
                     perception=ns(sealed_goal=lambda checked: checked is snapshot))
            request = ns(task="save", profile=ns(kind="program"))
            receipt = {"steps": [{"effect": "saved"}], "refusals": []}
            with patch.dict(cli.READBACK_TIMEOUT_S, program=timeout), \
                    patch.dict(sys.modules, {"standpoint._native": None}), \
                    patch.object(cli.time, "monotonic", side_effect=lambda: readback_now), \
                    patch.object(cli, "read_program_exchange", side_effect=read_program):
                if path == "bound":
                    host = object.__new__(cli._ControlHost)
                    host.viewer = view
                    output = cli._read_goal(use, request, exchange, host, cancel)
                else:
                    with patch.object(cli, "_initial_program", return_value=exchange), patch.object(cli, "_step"):
                        output = cli._perform(use, request, None, view, cancel, receipt, {}, {})

            [timing] = view._timing["required"]
            deadline = min(int((started + timeout * 2.0) * 1_000_000_000),
                           timing["registered_ns"] + 1_000_000_000)
            if cancel.deadline is not None:
                deadline = min(deadline, int(cancel.deadline * 1_000_000_000))
            # Sampled before the saved capture arrived, other pixels do not settle the frame.
            viewer_paint(fixture, 11, received + 1, received + 2, sampled_ns=received - 1)
            with view._changed:
                assert view._changed.wait_for(lambda: len(view._paints) == 1, timeout=1)
                assert not view.qualified
                assert view._qualify() == timing["deadline_ns"]
                assert fixture.receipt["unwitnessed_frames"][0]["reason"] == "digest_mismatch"
            viewer_paint(fixture, 12, received + 3, received + 4, sha256=saved.frame.sha256_rgb24)
            fixture.emit(event="exit", paints=2, coalesced=0, steals=0)
            fixture.writer.close()
            view.wait_for_paint(saved)
            view.request_stop()
            stack.close()
            assert timing["deadline_ns"] == deadline, (path, timeout, timing, deadline)
            assert timing["frame_id"] == saved.frame.frame_id and timing["received_ns"] == received
            assert timing["qualified_ns"] < deadline and fixture.receipt["viewer_removed"]
            assert not fixture.receipt["unwitnessed_frames"]
            [(frame, publication, paint)] = view.qualified
            assert frame == output["frame"] == asdict(saved.frame)
            assert publication == output["publication"] == asdict(saved.publication)
            assert paint["observed_ns"] == received + 4
            assert output["output"] == {name: cli.b64encode(data).decode("ascii") for name, data in files}
            assert output["output_sha256"] == cli.measurement.digest(cli.json_bytes(output["output"]))


def test_private_display_search_timeout_is_wire_error(*, split_displayfd=False):
    for recover in ((True,) if split_displayfd else (False, True)):
        now = 0.0
        children, probes = [], []
        displayfd, readiness_checks = None, 0
        select = cli.select.select

        def sleep(delay):
            nonlocal now
            now += delay

        def select_ready(*args):
            nonlocal readiness_checks
            readiness_checks += 1
            if readiness_checks == 2:
                os.write(displayfd, b"\n")
            return select(*args)

        class Child:
            def __init__(self, argv, *, pass_fds=(), **_options):
                nonlocal displayfd
                self.args, self.returncode = argv, None
                self.stdout = nullcontext()
                children.append(self)
                if argv[0] == "Xvfb":
                    if split_displayfd:
                        displayfd = os.dup(pass_fds[0])
                        stack.callback(os.close, displayfd)
                        os.write(displayfd, b"121")
                    else:
                        os.write(pass_fds[0], b"121\n")
                if argv[0] == "xdotool":
                    probes.append(argv[1])

            def poll(self):
                return self.returncode

            def communicate(self, *, timeout):
                command = self.args[1]
                if command == "search":
                    first = probes.count("search") == 1
                    if not recover and first:
                        sleep(7.94)
                        self.returncode = 1
                        return b"", b""
                    if not recover or first:
                        sleep(timeout)
                        raise cli.subprocess.TimeoutExpired(self.args, timeout)
                self.returncode = 0
                return (b"" if command == "windowactivate" else b"43\n"), b""

            def terminate(self):
                pass

            def wait(self, *, timeout):
                self.returncode = 0
                return self.returncode

        try:
            with TemporaryDirectory() as work, ExitStack() as stack, \
                    patch.object(cli, "_private_display", return_value=":121"), \
                    patch.object(cli, "time", ns(monotonic=lambda: now, sleep=sleep)), \
                    patch.object(cli.subprocess, "Popen", side_effect=Child):
                if split_displayfd:
                    stack.enter_context(patch.object(cli.select, "select", side_effect=select_ready))
                binaries = {name: name for name in ("Xvfb", "openbox", "xmessage", "xdotool")}
                if recover:
                    seat = cli._Display(binaries, Path(work), cli._Cancellation(), stack)
                    assert seat.sentinel == 43
                else:
                    try:
                        cli._Display(binaries, Path(work), cli._Cancellation(), stack)
                    except wire.WireError as exc:
                        assert str(exc) == "private foreground sentinel could not be verified", exc
                    else:
                        raise AssertionError("exhausted sentinel search was admitted")
        finally:
            assert children and all(child.poll() is not None for child in children)
        expected = ["search", "search", "windowactivate", "getactivewindow"] if recover else ["search", "search"]
        assert probes == expected, probes
        if split_displayfd:
            assert readiness_checks == 2, "private display admitted before the newline was written"
        assert "-noreset" in children[0].args, children[0].args


def test_private_display_reads_split_readiness():
    test_private_display_search_timeout_is_wire_error(split_displayfd=True)


def test_resident_viewer_abort_during_startup():
    with viewer_fixture() as fixture, ExitStack() as stack:
        binaries, scratch, socket, _, cancel = fixture.argv
        view = cli._RunViewer(binaries, scratch, socket, None, cancel, stack,
                              fixture.receipt, None, None, background=True)
        view.request_stop()
        try:
            assert view._stop.is_set(), "stop requested before admission left startup waiting for a binding"
        finally:
            view.abort()
        stack.close()
        assert not fixture.spawned.is_set()

    for phase in ("displayfd", "sentinel"):
        waiting = threading.Event()
        spawns, reaped = [], []

        class Child:
            def __init__(self, argv, *, pass_fds=(), **_options):
                self.args, self.returncode, self.pipe = argv, None, None
                self.stdout = nullcontext()
                name = argv[0]
                spawns.append(name)
                if name == "Xvfb":
                    if phase == "displayfd":
                        self.pipe = os.dup(pass_fds[0])
                        waiting.set()
                    else:
                        os.write(pass_fds[0], b"121\n")

            def __enter__(self):
                return self

            def __exit__(self, *_):
                pass

            def poll(self):
                return self.returncode

            def communicate(self, input=None, timeout=None):
                waiting.set()
                threading.Event().wait(timeout)
                raise cli.subprocess.TimeoutExpired(self.args, timeout)

            def terminate(self):
                pass

            kill = terminate

            def wait(self, timeout=None):
                if self.returncode is None:
                    self.returncode = 0
                    reaped.append(self.args[0])
                    if self.pipe is not None:
                        os.close(self.pipe)
                return self.returncode

        with TemporaryDirectory() as work, ExitStack() as stack, \
                patch.object(cli, "_private_display", return_value=":121"), \
                patch.object(cli.subprocess, "Popen", side_effect=Child):
            binaries = {name: name for name in ("Xvfb", "openbox", "xmessage", "xdotool", "viewer")}
            cli._RunViewer(binaries, Path(work), "socket", None, cli._Cancellation(), stack,
                           {"paints": []}, None, None, background=True)
            assert waiting.wait(2), phase
            start = cli.time.monotonic()
            stack.close()
            assert cli.time.monotonic() - start < 1, phase
            assert "viewer" not in spawns and sorted(reaped) == sorted(spawns), (phase, spawns, reaped)

    with viewer_fixture() as fixture, ExitStack() as stack:
        spawned = threading.Event()

        def spawn(*_args, **_kwargs):
            spawned.set()
            return fixture.process

        def terminate():
            fixture.stopped.set()
            fixture.writer.close()

        fixture.process.terminate = terminate
        with patch.object(cli.subprocess, "Popen", side_effect=spawn):
            start_resident_viewer(fixture, stack)
            assert spawned.wait(2)
            start = cli.time.monotonic()
            rejects(stack.close)  # No admitted XID means removal cannot be proved.
            assert cli.time.monotonic() - start < 1 and fixture.receipt["viewer_removed"] is False
        assert fixture.seat_closed.is_set() and fixture.process.returncode == 0

    with viewer_fixture() as fixture:
        stack = ExitStack()
        cancel = fixture.argv[-1]
        cancelled = threading.Event()

        def cancel_start(_binaries, _scratch, cancel, stack, **_options):
            stack.callback(fixture.seat_closed.set)
            cancel.request(cli.signal.SIGTERM, None)
            cancelled.set()
            cancel.check()

        with patch.object(cli, "_Display", side_effect=cancel_start):
            view = start_resident_viewer(fixture, stack)
            assert cancelled.wait(2)
            rejects(stack.close, InterruptedError)
            rejects(view.close, InterruptedError)
        assert cancel.is_set() and fixture.seat_closed.is_set() and not fixture.stopped.is_set()

    with viewer_fixture() as fixture, ExitStack() as stack:
        rejects(lambda: cli._RunViewer(*fixture.argv, stack, fixture.receipt, (":121", "cookie"), None, background=True))

    for error in (TypeError("bad probe"), KeyboardInterrupt()):
        with viewer_fixture() as fixture, ExitStack() as stack:
            fixture.emit(event="ready", pid=fixture.process.pid, xid=42)
            fixture.emit(event="exit", paints=0, coalesced=0, steals=0)
            fixture.writer.close()
            view = start_resident_viewer(fixture, stack)
            with view._changed:
                assert view._changed.wait_for(lambda: view.xid is not None, timeout=2)
            with patch.object(view, "_probe", side_effect=error):
                try:
                    stack.close()
                except type(error) as caught:
                    assert caught is error
                else:
                    raise AssertionError("close swallowed the original exception")
            assert fixture.seat_closed.is_set()


def test_async_paint_preserves_witness_and_gap_reasons():
    with viewer_fixture() as fixture, ExitStack() as stack:
        fixture.emit(event="ready", pid=fixture.process.pid, xid=42)
        view = start_resident_viewer(fixture, stack)
        with view._changed:
            assert view._changed.wait_for(lambda: view.xid is not None, timeout=2)
        base = view.started_ns
        a, b, c = "a" * 64, "b" * 64, "c" * 64

        def register(sequence, start, end, digest):
            fixture.argv[-1].deadline = (base + end) / 1e9
            capture = viewer_capture(fixture.binding, sequence, base + start, digest)
            view.paint(capture, required=True)
            return capture.frame.frame_id

        exact = register(1, 100, 900, a)
        straddled = register(2, 550, 650, c)
        reuse_a = register(3, 1100, 1700, b)
        reuse_b = register(4, 1150, 1600, b)
        fixture.argv[-1].deadline = None
        assert not view.qualified
        for sequence, submitted, observed, digest, fields in (
            (11, 130, 150, b, {"visible": False, "reason": "obscured"}),
            (12, 200, 250, a, {}),
            (13, 290, 330, a, {"width": 2, "control_epoch": 2}),
            (14, 375, 400, a, {"geometry_epoch": 2}),
            (15, 410, 440, c, {}),
            (16, 600, 670, c, {}),
            (17, 700, 730, c, {}),
            (18, 930, 950, a, {}),
            (19, 1300, 1350, b, {}),
        ):
            viewer_paint(fixture, sequence, base + submitted, base + observed, sha256=digest, **fields)
        fixture.emit(event="exit", paints=9, coalesced=0, steals=0)
        fixture.writer.close()
        with view._changed:
            assert view._changed.wait_for(lambda: len(view._paints) == 9, timeout=2)
            assert [row[0]["frame_id"] for row in view.qualified] == [exact], "reader did not qualify the exact paint"
        stack.close()
        paints = fixture.receipt["paints"]
        assert paints[0]["ttff_ns"] is None and paints[1]["ttff_ns"] == base + 250 - fixture.receipt["intake_ns"]
        assert [row["ttff_ns"] for row in paints[2:]] == [None] * 7
        assert {row["frame"]["frame_id"]: row["reason"] for row in fixture.receipt["unwitnessed_frames"]} == {
            straddled: "presentation_timeout", reuse_a: "ambiguous_presentation", reuse_b: "ambiguous_presentation",
        }
        [timing] = fixture.receipt["viewer_timing"]
        assert [row["frame_id"] for row in timing["required"] if "qualified_ns" in row] == [exact]

    for fault in ("foreign", "truncated", "tally"):
        with viewer_fixture() as fixture, ExitStack() as stack:
            fixture.emit(event="ready", pid=fixture.process.pid, xid=42)
            view = start_resident_viewer(fixture, stack)
            with view._changed:
                assert view._changed.wait_for(lambda: view.xid is not None, timeout=2)
            now = cli.time.monotonic_ns()
            view.paint(viewer_capture(fixture.binding, 1, now), required=True)
            viewer_paint(fixture, 11, cli.time.monotonic_ns(), cli.time.monotonic_ns())
            with view._changed:
                assert view._changed.wait_for(lambda: bool(view.qualified), timeout=2)
            if fault == "foreign":
                viewer_paint(fixture, 12, cli.time.monotonic_ns(), cli.time.monotonic_ns(), session="foreign")
            fixture.emit(event="exit", paints=2 if fault == "tally" else 1, coalesced=0, steals=0)
            if fault == "truncated":
                fixture.writer.write(b'{"event":')
            fixture.writer.close()
            stack.close()
            assert fixture.receipt["viewer_removed"] is True
            assert not view.qualified and view.last_paint is None
            assert [row["reason"] for row in fixture.receipt["unwitnessed_frames"]] == ["viewer_evidence_gap"], fault
            assert "qualified_ns" not in fixture.receipt["viewer_timing"][0]["required"][0], fault

    for width, reason in ((1, "superseded_presentation"), (2, "presentation_timeout")):
        with viewer_fixture() as fixture, ExitStack() as stack:
            binaries, scratch, socket, binding, cancel = fixture.argv
            view = cli._RunViewer(binaries, scratch, socket, None, cancel, stack,
                                  fixture.receipt, None, None, background=True)
            initial = viewer_capture(binding, 1, cli.time.monotonic_ns())
            view.attach(binding, initial)
            assert fixture.spawned.wait(2)
            fixture.emit(event="ready", pid=fixture.process.pid, xid=42)
            viewer_paint(fixture, 11, cli.time.monotonic_ns(), cli.time.monotonic_ns(),
                         sha256="b" * 64, control_epoch=2, width=width)
            fixture.emit(event="exit", paints=1, coalesced=0, steals=0)
            fixture.writer.close()
            view.request_stop()
            stack.close()
            [missing] = fixture.receipt["unwitnessed_frames"]
            assert missing["frame"] == asdict(initial.frame) and missing["reason"] == reason, missing
            assert "qualified_ns" not in fixture.receipt["viewer_timing"][0]["required"][0]


def test_resident_startup_failure_precedes_output_seal():
    with viewer_fixture() as fixture, ExitStack() as stack:
        work = fixture.argv[1]
        runs = work / "runs"
        runs.mkdir(mode=0o700)
        exchange = runs / "test-run" / "exchange"
        profile = wire.Profile("test", "program", None, "arm64", None, "gedit")
        request = wire.OpenRequest("test-run", "task", profile, exchange, None)
        profiles = ns(external_input=None, surface=None, lock={}, request=lambda *a, **k: request,
                      stimulus=lambda _task: {"id": "task"}, fixture_files=lambda _task: {})
        args = ns(workspace=exchange, desktop=None, task="task", profile=None, entry_url=None,
                  receipt_out=None, brain="test", viewer="private", reset_stratum="cold1")
        entered_task = threading.Event()
        order = []

        def fail_seat(_binaries, _scratch, _cancel, owned, **_options):
            owned.callback(order.append, "seat")
            assert entered_task.wait(2), "task waited for startup"
            raise wire.WireError("seat startup failed")

        def perform(*_args):
            entered_task.set()
            return {"output_sha256": "a" * 64}

        @contextmanager
        def host(_path):
            yield ns(open_program=object()), ns(pid=os.getpid(), poll=lambda: 0), "test-host"
            order.append("host")

        def close_surface(_binding, _session, _display, receipt):
            order.append("surface")
            receipt["stop"] = {"removed_verified": True}

        use = ns(binding=fixture.binding, capture=lambda: viewer_capture(fixture.binding, 1, cli.time.monotonic_ns()))
        manifest = work / "manifest.json"
        manifest.write_text("{}")
        planner = ns(backend="command", admit_runtime=lambda: (None, {"revision": "test"}),
                     describe=lambda: ns(id="test", allow_images=False, timeout_ms=1000),
                     close=lambda: None)
        stack.enter_context(patch.object(cli.PlannerAdapter, "from_config", return_value=planner))
        for name, value in {
            "_revision": "test", "_viewer_inputs": fixture.argv[0], "_reset_start": {"residents_before": {}},
            "_private_display": ":121", "_visual_launch": None, "_attempt_open": object(),
            "_visual_session": asdict(fixture.binding), "_program_persist": None, "network_enforcement": None,
            "ComputerUse": use, "LinuxPerception": None, "_seal_measurement": manifest,
        }.items():
            stack.enter_context(patch.object(cli, name, return_value=value))
        for name, substitute in {
            "_Display": fail_seat, "_owned_host": host,
            "_host_exchange_fd": nullcontext, "_perform": perform, "_close_visual": close_surface,
        }.items():
            stack.enter_context(patch.object(cli, name, side_effect=substitute))
        stack.enter_context(patch.object(cli.readback_evidence, "fixture_identity",
                                         return_value={"task_fixture_sha256": "a" * 64}))
        stack.enter_context(patch.dict(os.environ, {}, clear=True))
        custody_fd = stack.enter_context(cli._directory_fd(work))
        status = StringIO()
        with redirect_stdout(status):
            rc = cli._execute(args, work, profiles, runs, work / "custody.json", custody_fd, stack,
                              cli.time.monotonic_ns(), fixture.argv[-1], [])
        receipt = cli.json.loads((runs / "test-run.receipt.json").read_bytes())
        assert rc == cli.FAILED and receipt["error"] == "seat startup failed", receipt
        assert cli.json.loads(status.getvalue())["status"] == "failed"
        assert receipt["stage"] == "viewer.start" and receipt["output_sha256"] is None, receipt
        assert "output_path" not in receipt and not (exchange.parent / "output.json").exists()
        assert order == ["seat", "surface", "host"], order


errors = []
for test in (test_resident_first_gesture_runs_while_viewer_starts, test_resident_cleanup_enters_with_paint_pending,
             test_initial_supersession_releases_private_drain, test_resident_saved_capture_joins_live_view_sample,
             test_viewer_reaps_on_pidfd_readiness, test_program_readback_paint_deadline,
             test_resident_goal_readback_qualify_before_term, test_resident_steady_goal_survives_coalesced_readback,
             test_private_display_search_timeout_is_wire_error, test_private_display_reads_split_readiness,
             test_resident_viewer_abort_during_startup,
             test_resident_startup_failure_precedes_output_seal, test_async_paint_preserves_witness_and_gap_reasons,
             test_sync_paint_ends_on_present_evidence, test_viewer_paint_sample_bounds):
    try:
        test()
    except Exception:
        import traceback
        errors.append(test.__name__ + "\n" + traceback.format_exc())
assert not errors, "\n" + "\n".join(errors)
print("ok")
"#;
    let out = std::process::Command::new("python3")
        .args(["-I", "-B", "-c", UNITS, env!("CARGO_MANIFEST_DIR")])
        .output()
        .expect("python3 runs the coordinator units");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"ok\n");
}

/// Check the Browser fixture's pre-open ordering, origin probe, entry title and
/// storage binding units in an isolated interpreter.
#[test]
fn python_browser_fixture_units() {
    const UNITS: &str = r#"import contextlib
from dataclasses import replace
import json
import os
import socket
import sys
import tempfile
import threading
from pathlib import Path
from types import SimpleNamespace as ns

sys.path.insert(0, sys.argv[1])
from contracts import standpoint_l1 as wire  # noqa: E402
from standpoint import cli, computer_use as cu, goal_readback as readback, session as host  # noqa: E402


def refused(call, error, message=None):
    try:
        call()
    except error as exc:
        assert message is None or str(exc) == message, exc
        return exc
    raise AssertionError("admitted")


def answer_once(listener, reply):
    def answer():
        connection, _ = listener.accept()
        with connection:
            received = b""
            while b"\r\n\r\n" not in received:
                received += connection.recv(4096)
            connection.sendall(reply)
            connection.shutdown(socket.SHUT_WR)
    threading.Thread(target=answer, daemon=True).start()


def free_origin():
    with socket.create_server(("127.0.0.1", 0)) as probe:
        return f"http://127.0.0.1:{probe.getsockname()[1]}"


browser = wire.Profile("standpoint-browser", "browser", None, "arm64", None, None)
program = wire.Profile("standpoint-program", "program", None, "arm64", None, "notepad")
origin = "http://127.0.0.1:8000"
request = wire.OpenRequest("run", "task", browser, Path("/run/exchange"), origin)
row = {"readback_storage_key": "goal"}


class Fixture:
    id = "s"

    def __init__(self, origin=origin):
        self.origin, self.reads = origin, []

    def storage(self, frame, key):
        self.reads.append((frame, key))
        return json.dumps({"frame_seq": frame, "origin": self.origin, "key": key, "value": '"done"'})


# A readback asks the host only for a non-empty origin and key at a positive publication.
assert readback.browser_readback(Fixture(), request, row, 3) == "done"
unbound = replace(request, fixture_origin=None)
for case, key_row, frame in ((unbound, row, 3), (request, {}, 3), (request, {"readback_storage_key": ""}, 3),
                             (request, row, True), (request, row, 0)):
    fixture = Fixture(case.fixture_origin)
    refused(lambda: readback.browser_readback(fixture, case, key_row, frame), readback.ReadbackUnavailable)
    assert fixture.reads == []

# Storage is read only through the Browser session the surface is bound to.
binding = wire.Binding("run", "s", "0x1", 1, 1, "h")
rgb = bytes(3)
capture = host.Capture(wire.Frame(binding, "f", 1, host.digest(rgb)), binding, 1, 1, rgb, 0, 0, 1, 0, {})
surface = wire.Session(binding, browser)
use = ns(latest=capture)
assert cu.read_browser_store(cu.OwnedFixture(Fixture(), use), surface, request, row, capture).value == "done"
foreign = Fixture()
foreign.id = "other"
for owned, view, case in ((cu.OwnedFixture(foreign, use), surface, request),
                          (cu.OwnedFixture(Fixture(), use), wire.Session(binding, program),
                           replace(request, profile=program))):
    refused(lambda: cu.read_browser_store(owned, view, case, row, capture), cu.ComputerUseError)
    assert owned.session.reads == []

# A malformed or truncated HTTP reply from the origin is a seed mismatch, not an escaped error.
server = object.__new__(host.FixtureServer)
for reply in (b"garbage\r\n\r\n", b"HTTP/1.1 200 OK\r\nContent-Length: 64\r\n\r\npartial"):
    with socket.create_server(("127.0.0.1", 0)) as listener:
        server.origin = f"http://127.0.0.1:{listener.getsockname()[1]}"
        answer_once(listener, reply)
        assert refused(lambda: server.probe("index.html"), host.FixtureRefused).code == "fixture_seed_mismatch"

# The entry title is checked before the origin is bound; a served entry yields its collapsed title.
scratch_dir = tempfile.TemporaryDirectory()
scratch = Path(scratch_dir.name).resolve()
with socket.create_server(("127.0.0.1", 0)) as busy:
    taken = f"http://127.0.0.1:{busy.getsockname()[1]}"
    for n, page in enumerate((b"<p>no title</p>", b"<title> \n\t</title>", b"<title>\xff</title>")):
        (scratch / f"x{n}").mkdir()
        case = replace(request, exchange=scratch / f"x{n}", fixture_origin=taken)
        refused(lambda: host.serve_fixture(case, "index.html", {"index.html": page}), wire.WireError,
                "browser entry lacks a UTF-8 title")
    (scratch / "x").mkdir()
    case = replace(request, exchange=scratch / "x", fixture_origin=taken)
    refused(lambda: host.serve_fixture(case, "index.html", {"index.html": b"<title>t</title>"}), host.FixtureRefused,
            "fixture_origin_busy")
(scratch / "ok").mkdir()
page = {"index.html": b"<title>\n A &amp; B </title>", "app.js": b"1"}
served, seeds, title = host.serve_fixture(replace(request, exchange=scratch / "ok", fixture_origin=free_origin()),
                                          "index.html", page)
served.close()
assert title == "A & B" and seeds == {name: host.digest(data) for name, data in page.items()}

# A control run marks the Open started only once the host is asked to open the served entry, so a
# pre-open failure still proves that no owned object exists and the run closes.
calls = []
process = ns(pid=1, poll=lambda: 0)


@contextlib.contextmanager
def owned_host(run_dir):
    yield client, process, "h"


def open_fixture(*args):
    calls.append((control.receipt.get("open_started"), args))
    error = ValueError("display_busy")
    error.rc, error.code = 2, "display_busy"
    raise error


client = ns(open_fixture=open_fixture)
cli._revision = lambda _root: None
cli.check_native_runtime = lambda _root: (None, {"revision": None})
cli._publish_custody = lambda *args: None
cli._owned_host, cli._private_display = owned_host, lambda: ":121"
runs = scratch / "runs"
runs.mkdir(mode=0o700)
custody_fd = os.open(runs, os.O_RDONLY | os.O_DIRECTORY)
for page, error, message in (
    (b"<p>no title</p>", wire.WireError, "browser entry lacks a UTF-8 title"),
    (b"<title>t</title>", ValueError, "display_busy"),
):
    origin = free_origin()
    profiles = ns(root=scratch, lock=None, surface=None, fixture_files=lambda task: {"index.html": page},
                  stimulus=lambda task: {"id": "t", "entry": "index.html"},
                  request=lambda runs, run_id, task: wire.OpenRequest(run_id, task, browser,
                                                                      runs / run_id / "exchange", origin))
    with contextlib.ExitStack() as paths:
        control = cli._ControlHost(ns(task="t", desktop=None, viewer="none"), profiles, runs,
                                   runs / "custody.json", custody_fd, None, paths)
        refused(control.open, error, message)
        receipt = control.close()
    assert receipt["status"] == "closed" and receipt["owned_objects_absent"] is True, receipt
assert len(calls) == 1 and calls[0][0] is True, calls
assert calls[0][1][1:] == (":121", f"{origin}/index.html", "t"), calls
scratch_dir.cleanup()
print("ok")
"#;
    let out = std::process::Command::new("python3")
        .args(["-I", "-B", "-c", UNITS, env!("CARGO_MANIFEST_DIR")])
        .output()
        .expect("python3 runs the coordinator units");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"ok\n");
}
