use super::{
    Deadline,
    attest::{Phase, Stream},
    linux::{self, Child, Command},
    transport,
};
use standpoint_engine::{Fault, Result};
use std::{
    fs::File,
    io::{self, Read},
    os::fd::{AsFd, AsRawFd},
    time::{Duration, Instant},
};

const MAX_STDERR: usize = 256 * 1024;
const WRITE_CHUNK: usize = 256 * 1024;
const CHUNK: usize = 16 * 1024;
const TICK: Duration = Duration::from_millis(15);
const TERM_GRACE: Duration = Duration::from_millis(250);

#[derive(Default)]
struct Output {
    data: Vec<u8>,
    examined: usize,
    line: usize,
    longest: usize,
}

struct Pipes<'a> {
    input: &'a [u8],
    max_reply: usize,
    offset: usize,
    writes: usize,
    short_writes: usize,
    out: Output,
    err: Output,
}

pub(super) struct Exchange {
    pub stdout: Vec<u8>,
    pub rc: Option<i32>,
    pub result: Result<()>,
    pub phase: Phase,
}

fn io_fault(e: io::Error) -> Fault {
    transport("planner_io", e)
}

pub(super) fn run(
    command: &Command<'_>,
    input: &[u8],
    max_reply: usize,
    deadline: &Deadline<'_>,
) -> Exchange {
    let start = Instant::now();
    let mut pipes = Pipes {
        input,
        max_reply,
        offset: 0,
        writes: 0,
        short_writes: 0,
        out: Output::default(),
        err: Output::default(),
    };
    let mut witness = None;
    let mut rc = None;
    let result = (|| {
        deadline.check(true)?;
        let (mut child, admitted) =
            Child::spawn(command).map_err(|e| transport("planner_namespace_launch", e))?;
        let mut result = if let Err(e) = admitted {
            Err(transport("planner_namespace_admission", e))
        } else {
            pipes.drive(&mut child, deadline)
        };
        if !child.witness.reaped && !collect(&mut child, deadline) {
            result = Err(Fault::cleanup("pid namespace init was not collected"));
        }
        rc = child.witness.exit;
        witness = Some(child.witness);
        result?;
        if rc == Some(125) {
            return Err(transport(
                "planner_exec_failed",
                "exec or pre-exec setup failed",
            ));
        }
        Ok(())
    })();
    let phase = Phase {
        name: "command",
        launch: witness,
        status: result
            .as_ref()
            .map_or_else(|e| e.code.clone(), |_| "ok".into()),
        stdin_written: pipes.offset,
        stdin_writes: pipes.writes,
        stdin_short_writes: pipes.short_writes,
        start_ms: start.duration_since(deadline.attempt.start).as_millis() as u64,
        elapsed_ms: start.elapsed().as_millis() as u64,
        stdout: Stream::new(pipes.out.examined, &pipes.out.data),
        stderr: Stream::new(pipes.err.examined, &pipes.err.data),
        longest_line: pipes.out.longest,
    };
    Exchange {
        stdout: pipes.out.data,
        rc,
        result,
        phase,
    }
}

impl Pipes<'_> {
    fn drive(&mut self, child: &mut Child, deadline: &Deadline<'_>) -> Result<()> {
        loop {
            let end = deadline.check(true)?;
            let child_exited = child.reap().map_err(io_fault)?;
            if self.offset == self.input.len() {
                child.stdin.take();
            }
            if child_exited && child.stdout.is_none() && child.stderr.is_none() {
                if self.offset != self.input.len() {
                    return Err(transport(
                        "incomplete_stdin",
                        "command closed before full stdin write",
                    ));
                }
                return Ok(());
            }
            let mut polls = [
                poll(child.stdin.as_ref().map(AsRawFd::as_raw_fd), libc::POLLOUT),
                poll(child.stdout.as_ref().map(AsRawFd::as_raw_fd), libc::POLLIN),
                poll(child.stderr.as_ref().map(AsRawFd::as_raw_fd), libc::POLLIN),
                poll(
                    (!child_exited).then(|| child.pidfd.as_raw_fd()),
                    libc::POLLIN,
                ),
            ];
            linux::ready(
                &mut polls,
                end.saturating_duration_since(Instant::now()).min(TICK),
            )
            .map_err(io_fault)?;
            // Read each ready stream once so writer backpressure cannot starve either drain.
            for (p, file, buffer, limit, count_lines, code) in [
                (
                    polls[1],
                    &mut child.stdout,
                    &mut self.out,
                    self.max_reply,
                    true,
                    "stdout_limit",
                ),
                (
                    polls[2],
                    &mut child.stderr,
                    &mut self.err,
                    MAX_STDERR,
                    false,
                    "stderr_limit",
                ),
            ] {
                if p.revents != 0 {
                    buffer.read(file, limit, count_lines, code)?;
                }
            }
            if polls[0].revents != 0 {
                let fd = child.stdin.as_ref().expect("polled stdin");
                let end = self.input.len().min(self.offset + WRITE_CHUNK);
                match linux::socket_write(fd.as_fd(), &self.input[self.offset..end]) {
                    Ok(n) if n > 0 => {
                        self.short_writes += usize::from(n < end - self.offset);
                        self.offset += n;
                        self.writes += 1;
                    }
                    Ok(_) => {
                        return Err(transport(
                            "incomplete_stdin",
                            "command closed before full stdin write",
                        ));
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                        ) => {}
                    Err(e) if e.kind() == io::ErrorKind::BrokenPipe => {
                        return Err(transport(
                            "incomplete_stdin",
                            "command closed before full stdin write",
                        ));
                    }
                    Err(e) => return Err(io_fault(e)),
                }
            }
        }
    }
}

impl Output {
    fn read(
        &mut self,
        file: &mut Option<File>,
        limit: usize,
        count_lines: bool,
        code: &str,
    ) -> Result<()> {
        let mut bytes = [0; CHUNK];
        // A one-byte read at the ceiling distinguishes overflow from EOF.
        let remaining = limit - self.data.len();
        let cap = CHUNK.min(remaining + 1);
        let n = match file
            .as_mut()
            .expect("polled stream")
            .read(&mut bytes[..cap])
        {
            Ok(0) => {
                file.take();
                return Ok(());
            }
            Ok(n) => n,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                return Ok(());
            }
            Err(e) => return Err(io_fault(e)),
        };
        self.examined += n;
        let allowed = remaining.min(n);
        if count_lines {
            for &byte in &bytes[..allowed] {
                if byte == b'\n' {
                    self.line = 0;
                } else {
                    self.line += 1;
                    self.longest = self.longest.max(self.line);
                }
            }
        }
        self.data.extend_from_slice(&bytes[..allowed]);
        if allowed < n {
            return Err(Fault::refuse(code));
        }
        Ok(())
    }
}

fn poll(fd: Option<libc::c_int>, events: i16) -> libc::pollfd {
    libc::pollfd {
        fd: fd.unwrap_or(-1),
        events,
        revents: 0,
    }
}

fn await_init(child: &mut Child, end: Instant, deadline: &Deadline<'_>) -> bool {
    loop {
        match child.reap() {
            Ok(true) => return true,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return false,
            Ok(false) => {}
        }
        let remaining = end
            .min(deadline.cleanup_end())
            .saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return false;
        }
        if linux::ready(
            &mut [poll(Some(child.pidfd.as_raw_fd()), libc::POLLIN)],
            remaining.min(TICK),
        )
        .is_err()
        {
            return false;
        }
    }
}

fn collect(child: &mut Child, deadline: &Deadline<'_>) -> bool {
    child.stdin.take();
    if child.reap().unwrap_or(false) {
        return true;
    }
    let remaining = deadline
        .cleanup_end()
        .saturating_duration_since(Instant::now());
    let term = TERM_GRACE.min(remaining / 2);
    if !term.is_zero()
        && child.signal(libc::SIGTERM).is_ok()
        && await_init(child, Instant::now() + term, deadline)
    {
        return true;
    }
    child.signal(libc::SIGKILL).is_ok() && await_init(child, deadline.cleanup_end(), deadline)
}
