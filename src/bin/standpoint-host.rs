use rustix::io::Errno;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use standpoint_engine::{Fault, Result, ipc, native, require, vm::endpoint::Launch};
use std::{
    collections::{BTreeMap, BTreeSet},
    env::{self, consts::ARCH},
    ffi::OsString,
    fs::{self, File, Metadata},
    os::fd::{AsFd, AsRawFd},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ViewerOrigin {
    package: String,
    version: String,
    source: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OriginRecord {
    schema: String,
    executable: PathBuf,
    sha256: String,
    origin: ViewerOrigin,
}

fn system_package(path: &Path) -> Option<ViewerOrigin> {
    let query = |args: &[&str]| {
        let output = Command::new("/usr/bin/dpkg-query")
            .env_clear()
            .env("LC_ALL", "C")
            .current_dir("/")
            .args(args)
            .output()
            .ok()?;
        output.status.success().then_some(())?;
        String::from_utf8(output.stdout).ok()
    };
    let path = path.to_str()?;
    let owners = query(&["--search", "--", path])?;
    let (owner, owned_path) = owners.trim_end().split_once(": ")?;
    if owned_path != path || owner.contains([',', '\n']) {
        return None;
    }
    let record = query(&[
        "--show",
        "--showformat=${binary:Package}\t${Version}\t${source:Package}\t${db:Status-Status}\n",
        "--",
        owner,
    ])?;
    let fields = record.trim_end().split('\t').collect::<Vec<_>>();
    let [package, version, source, "installed"] = fields.as_slice() else {
        return None;
    };
    Some(ViewerOrigin {
        package: (*package).into(),
        version: (*version).into(),
        source: (*source).into(),
    })
}

fn discovery(args: impl Iterator<Item = OsString>) -> Result<(Value, Option<(File, Metadata)>)> {
    let options = native::option_pairs(
        args,
        |option| match option.to_str() {
            Some("--viewer") => Some("viewer"),
            Some("--viewer-sha256") => Some("pin"),
            Some("--viewer-origin") => Some("origin"),
            Some("--viewer-origin-sha256") => Some("origin_pin"),
            _ => None,
        },
        [
            "invalid_viewer_option",
            "missing_viewer_value",
            "duplicate_viewer_option",
        ],
    )?;
    let pin = |key| -> Result<Option<&str>> {
        options
            .get(key)
            .map(|p| {
                let p = p
                    .to_str()
                    .filter(|s| native::digest_form(s, 64))
                    .ok_or_else(|| Fault::refuse("invalid_viewer_pin"))?;
                Ok(p)
            })
            .transpose()
    };
    let expected = pin("pin")?;
    let origin_pin = pin("origin_pin")?;
    require(
        origin_pin.is_some() == options.contains_key("origin"),
        "viewer_origin_pin_required",
    )?;
    let explicit = options.get("viewer");
    let mut candidates = BTreeSet::new();
    if let Some(path) = explicit {
        require(Path::new(path).is_absolute(), "invalid_viewer_path")?;
        candidates
            .insert(fs::canonicalize(path).map_err(|_| Fault::refuse("invalid_viewer_path"))?);
    } else if let Some(path) = env::var_os("PATH") {
        for dir in env::split_paths(&path).filter(|dir| dir.is_absolute()) {
            match fs::canonicalize(dir.join("remote-viewer")) {
                Ok(path) => {
                    candidates.insert(path);
                }
                Err(e)
                    if matches!(
                        Errno::from_io_error(&e),
                        Some(Errno::NOENT | Errno::NOTDIR | Errno::ACCESS | Errno::LOOP)
                    ) => {}
                Err(e) => return Err(e.into()),
            }
        }
    }
    require(candidates.len() <= 1, "viewer_ambiguous")?;
    let Some(path) = candidates.into_iter().next() else {
        return Ok((
            json!({"scope":"vm", "status":"unavailable", "reason":"viewer_missing"}),
            None,
        ));
    };
    require(
        path.file_name().is_some_and(|s| s == "remote-viewer"),
        "invalid_viewer_name",
    )?;
    let mut file = native::open(&path)?;
    let before = file.metadata()?;
    require(before.is_file(), "not_regular_file")?;
    native::check_elf(&mut file, true)?;
    let row = native::file_row(&mut file)?;
    let after = native::open(&path)?.metadata()?;
    require(
        (
            before.dev(),
            before.ino(),
            before.ctime(),
            before.ctime_nsec(),
        ) == (after.dev(), after.ino(), after.ctime(), after.ctime_nsec()),
        "viewer_file_changed",
    )?;
    rustix::fs::accessat(
        rustix::fs::CWD,
        format!("/proc/self/fd/{}", file.as_raw_fd()),
        rustix::fs::Access::EXEC_OK,
        rustix::fs::AtFlags::EACCESS,
    )
    .map_err(|_| Fault::refuse("viewer_not_executable"))?;
    require(
        expected.is_none_or(|pin| pin == row.sha256),
        "viewer_pin_mismatch",
    )?;
    let (origin, origin_type) = if let Some(expected_origin) = origin_pin {
        let path_to_record = Path::new(&options["origin"]);
        require(path_to_record.is_absolute(), "invalid_viewer_origin_path")?;
        let unavailable = |error: rustix::io::Errno| {
            if matches!(
                error,
                rustix::io::Errno::NOENT | rustix::io::Errno::NOTDIR | rustix::io::Errno::LOOP
            ) {
                Fault::refuse("invalid_viewer_origin")
            } else {
                Fault::runtime(error)
            }
        };
        let leaf = path_to_record
            .file_name()
            .filter(|leaf| {
                path_to_record
                    .as_os_str()
                    .as_encoded_bytes()
                    .ends_with(leaf.as_encoded_bytes())
            })
            .ok_or_else(|| Fault::refuse("invalid_viewer_origin"))?;
        let parent = std::fs::canonicalize(path_to_record.parent().unwrap()).map_err(|error| {
            error.raw_os_error().map_or_else(
                || Fault::runtime(&error),
                |code| unavailable(rustix::io::Errno::from_raw_os_error(code)),
            )
        })?;
        let record_fd = rustix::fs::openat2(
            rustix::fs::CWD,
            parent.join(leaf),
            rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::CLOEXEC | rustix::fs::OFlags::NONBLOCK,
            rustix::fs::Mode::empty(),
            rustix::fs::ResolveFlags::NO_SYMLINKS,
        )
        .map_err(unavailable)?;
        let bytes = native::input_bytes(
            File::from(record_fd),
            16 << 10,
            "invalid_viewer_origin",
            "viewer_origin_pin_mismatch",
        )?;
        native::check_pin(&bytes, expected_origin, "viewer_origin_pin_mismatch")?;
        let record: OriginRecord =
            serde_json::from_slice(&bytes).map_err(|_| Fault::refuse("invalid_viewer_origin"))?;
        require(
            record.schema == "standpoint.viewer-origin/v1"
                && record.executable == path
                && record.sha256 == row.sha256
                && [
                    &record.origin.package,
                    &record.origin.version,
                    &record.origin.source,
                ]
                .into_iter()
                .all(|field| !field.is_empty() && field.len() <= 512),
            "viewer_origin_mismatch",
        )?;
        (Some(record.origin), Some("pinned_record"))
    } else {
        let origin = system_package(&path);
        let kind = origin.as_ref().map(|_| "dpkg");
        (origin, kind)
    };
    let reason = match (expected, &origin) {
        (None, _) => Some("viewer_pin_required"),
        (Some(_), None) => Some("viewer_origin_unverified"),
        _ => None,
    };
    Ok((
        json!({
            "scope": "vm", "status": if reason.is_none() {"candidate"} else {"unqualified"},
            "reason": reason, "path": path, "location": if explicit.is_some() {"explicit"} else {"path"},
            "arch": ARCH, "bytes": row.bytes, "sha256": row.sha256, "expected_sha256": expected,
            "origin": origin, "origin_type": origin_type,
        }),
        Some((file, before)),
    ))
}

fn launch(args: Vec<OsString>, placement: BTreeMap<String, OsString>) -> Result<Launch> {
    let display = placement.get("--viewer-display").and_then(|d| d.to_str());
    ipc::check_viewer_placement(
        env::var_os("WAYLAND_DISPLAY").as_deref(),
        display,
        placement
            .get("--viewer-xauthority")
            .map(OsString::as_os_str),
    )?;
    require(
        args.len() == 8 && placement.len() == 3,
        "viewer_startup_pins_required",
    )?;
    let (row, executable) = discovery(args.into_iter())?;
    require(
        row["scope"] == "vm"
            && row["status"] == "candidate"
            && row["location"] == "explicit"
            && row["origin_type"] == "pinned_record"
            && row["arch"] == ARCH,
        "viewer_unqualified",
    )?;
    let (file, identity) = executable.ok_or_else(|| Fault::refuse("viewer_missing"))?;
    let digest = row["sha256"]
        .as_str()
        .ok_or_else(|| Fault::refuse("invalid_viewer_pin"))?;
    let display = display.ok_or_else(|| Fault::refuse("invalid_display"))?;
    Launch::new(
        file,
        identity,
        digest.into(),
        display.into(),
        PathBuf::from(&placement["--viewer-xauthority"]),
        PathBuf::from(&placement["--viewer-bus"]),
    )
}

fn run(mut args: impl Iterator<Item = OsString>) -> Result<()> {
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o077));
    // Let the journal handle EFBIG and unlink its staging file under a file-size quota.
    // SAFETY: this empty signal handler performs no operations in signal context.
    unsafe { signal_hook::low_level::register(signal_hook::consts::SIGXFSZ, || {})? };
    let mut socket = None;
    let mut work = None;
    let mut owner = None;
    let mut reserved_display = None;
    let mut viewer = vec![];
    let mut placement = BTreeMap::new();
    while let Some(k) = args.next() {
        let mut value = || args.next().ok_or_else(|| Fault::refuse("missing_path"));
        match k.to_str() {
            Some("--owner-pid" | "--reserved-display") => {
                let slot = if k == "--owner-pid" {
                    &mut owner
                } else {
                    &mut reserved_display
                };
                require(slot.replace(value()?).is_none(), "duplicate_option")?;
            }
            Some("--socket" | "--work-dir") => {
                let slot = if k == "--socket" {
                    &mut socket
                } else {
                    &mut work
                };
                require(
                    slot.replace(PathBuf::from(value()?)).is_none(),
                    "duplicate_option",
                )?;
            }
            Some("--viewer" | "--viewer-sha256" | "--viewer-origin" | "--viewer-origin-sha256") => {
                viewer.extend([k, value()?]);
            }
            Some(option @ ("--viewer-display" | "--viewer-xauthority" | "--viewer-bus")) => {
                require(
                    placement.insert(option.to_owned(), value()?).is_none(),
                    "duplicate_option",
                )?;
            }
            _ => return Err(Fault::refuse("invalid_option")),
        }
    }
    let viewer = if viewer.is_empty() && placement.is_empty() {
        Err(Fault::refuse("viewer_missing"))
    } else {
        launch(viewer, placement)
    };
    let stop = Arc::new(AtomicBool::new(false));
    for s in [signal_hook::consts::SIGTERM, signal_hook::consts::SIGINT] {
        signal_hook::flag::register(s, stop.clone())?;
    }
    if let Some(owner) = owner {
        use rustix::process::{Pid, Signal, getppid, set_parent_process_death_signal};

        let expected = owner
            .to_str()
            .and_then(|s| s.parse::<i32>().ok())
            .filter(|&pid| pid > 1)
            .and_then(Pid::from_raw)
            .ok_or_else(|| Fault::refuse("invalid_owner_pid"))?;
        // Arm in the exec'd host, then check for death before the arm.
        set_parent_process_death_signal(Some(Signal::TERM))?;
        require(
            getppid() == Some(expected) && !stop.load(Ordering::Acquire),
            "owner_exited_before_start",
        )?;
    }
    if let Some(display) = reserved_display {
        let number = standpoint_engine::x11::display_number(
            display
                .to_str()
                .ok_or_else(|| Fault::refuse("invalid_display"))?,
        )?;
        // The controller gives us its bound socket as stdin. Retain the
        // reservation until native teardown and keep it out of app children.
        let stdin = std::io::stdin();
        let fd = stdin.as_fd();
        let address = rustix::net::getsockname(fd)
            .and_then(rustix::net::SocketAddrUnix::try_from)
            .map_err(|_| Fault::refuse("display_reservation_lost"))?;
        require(
            address.abstract_name() == Some(format!("standpoint-display-{number}").as_bytes()),
            "display_reservation_lost",
        )?;
        rustix::io::fcntl_setfd(fd, rustix::io::FdFlags::CLOEXEC)?;
    }
    // Adoption alone does not grant wait or signal custody over a process.
    rustix::process::set_child_subreaper(Some(rustix::process::Pid::INIT))
        .map_err(Fault::runtime)?;
    ipc::serve_with_viewer(
        &socket.ok_or_else(|| Fault::refuse("missing_socket"))?,
        &work.ok_or_else(|| Fault::refuse("missing_work_dir"))?,
        stop,
        viewer,
    )
}
fn main() {
    let mut args = env::args_os().skip(1).peekable();
    if args.next_if(|arg| arg == "--discover-viewer").is_some() {
        match discovery(args) {
            Ok((row, _)) => println!("{row}"),
            Err(error) => {
                println!(
                    "{}",
                    json!({"scope":"vm", "status":"refused", "reason":error.code})
                );
                eprintln!("{error}");
                std::process::exit(error.rc.into());
            }
        }
    } else if args
        .next_if(|arg| arg == "--discover-dependencies")
        .is_some()
    {
        if args.next().is_some() {
            let error = Fault::refuse("invalid_option");
            eprintln!("{error}");
            std::process::exit(error.rc.into());
        }
        println!(
            "{}",
            standpoint_engine::environment::effective_dependencies()
        );
    } else if let Err(e) = run(args) {
        eprintln!("{e}");
        std::process::exit(e.rc.into());
    }
}
