use rustix::{
    fs::{
        self as fd, AtFlags, CWD, Dir, FileType, FlockOperation, MemfdFlags, Mode, OFlags,
        ResolveFlags, SealFlags,
    },
    io::Errno,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use standpoint_engine::{
    Fault, Result, hex,
    native::{self, FileRow},
    require, token,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    env::{self, consts::ARCH},
    ffi::OsStr,
    fs::{self, File},
    io::{self, Read, Seek, Write},
    os::{
        fd::AsRawFd,
        unix::{ffi::OsStrExt, fs::MetadataExt, process::CommandExt},
    },
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

const RELEASE: &str = "runtime/runtime-manifest.json";
const RECEIPT: &str = "install-receipt.json";
const LAUNCHER: &str = "app/bin/standpoint";
const LOCK: &str = ".install.lock";
const UNINSTALL: &str = ".uninstall-in-progress.json";
const PYTHON: &str = "app/bin/python";
const HELPER: &str = "standpoint-viewer";
const RECEIPT_SCHEMA: &str = "standpoint.install-receipt/v1";
const UNINSTALL_SCHEMA: &str = "standpoint.uninstall/v1";
const PRIVATE: Mode = Mode::from_bits_truncate(0o700);
const READ: OFlags = OFlags::RDONLY;
const DIR: OFlags = OFlags::DIRECTORY;
const NEW: OFlags = OFlags::RDWR.union(OFlags::CREATE).union(OFlags::EXCL);
const SEALED: SealFlags = SealFlags::WRITE
    .union(SealFlags::GROW)
    .union(SealFlags::SHRINK)
    .union(SealFlags::SEAL);

#[derive(Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct Abi {
    tag: String,
    soabi: String,
    ext_suffix: String,
    platlib: String,
}

impl Abi {
    /// The minimum CPython minor `XY` of a stable-ABI `cp3XY-abi3-linux_ARCH` release
    /// (`release.py` `_abi`): one `_native.abi3.so` that every CPython from 3.XY on loads.
    fn abi3_minimum(&self) -> Option<u32> {
        let minor = self
            .tag
            .strip_prefix("cp3")?
            .strip_suffix(&format!("-abi3-linux_{ARCH}"))
            .filter(|m| !m.is_empty() && m.len() <= 3 && m.bytes().all(|b| b.is_ascii_digit()))?
            .parse()
            .ok()?;
        (self.soabi == "abi3" && self.ext_suffix == ".abi3.so" && minor >= 12).then_some(minor)
    }
}

/// The mode `venv.EnvBuilder.setup_python` gives every copied interpreter in `app/bin`.
const VENV_PYTHON_MODE: u32 = 0o755;

/// An admitted interpreter: its file row and the venv platlib it installs into.
struct Admission {
    row: FileRow,
    platlib: String,
    tag: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wheel {
    filename: String,
    row: FileRow,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Member {
    path: String,
    row: FileRow,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Release {
    schema: String,
    revision: String,
    arch: String,
    abi: Abi,
    interpreter: FileRow,
    installer: FileRow,
    helper: FileRow,
    wheel: Wheel,
    dependencies: Vec<Wheel>,
    dependencies_by_python: Option<BTreeMap<String, Vec<Wheel>>>,
    files: Vec<Member>,
}

#[derive(Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    schema: String,
    revision: String,
    prefix: PathBuf,
    launcher: PathBuf,
    runtime_manifest_sha256: String,
    files: BTreeMap<String, FileRow>,
}

#[derive(Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Inventory {
    files: BTreeMap<String, FileRow>,
    directories: BTreeMap<String, u32>,
    lib64: bool,
}

/// Rows proved before deactivation; a rerun finishes from them.
#[derive(Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Removal {
    schema: String,
    prefix: PathBuf,
    generations: BTreeMap<String, Inventory>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MissingMember {
    missing: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ProbeOutput {
    Inventory(Inventory),
    Missing(MissingMember),
}

struct Interpreter {
    path: PathBuf,
    file: File,
}

struct Inputs {
    python: Interpreter,
    helper: File,
    wheels: Vec<File>,
    plain_seed: bool,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Verb {
    Install,
    Verify,
    Uninstall,
}

// Keep the fixture-free inventory aligned with wheel_backend.SOURCE_FILES.
const PRODUCT_FILES: &[&str] = &[
    "Cargo.lock",
    "LICENSE",
    "contracts/control-v2.schema.json",
    "contracts/cu_action.schema.json",
    "contracts/decision-v1.schema.json",
    "contracts/launch-v1.schema.json",
    "contracts/observation-v1.schema.json",
    "contracts/planner-adapter-v1.schema.json",
    "contracts/timing-v1.schema.json",
    "contracts/tool-map.v1.json",
    "contracts/tool-map.v1.schema.json",
    "contracts/wire.py",
    "install/linux/wheel_backend.py",
    "lab.lock",
    "profiles/linux.json",
    "pyproject.toml",
    "standpoint/__init__.py",
    "standpoint/__main__.py",
    "standpoint/cli.py",
    "standpoint/computer_use.py",
    "standpoint/control.py",
    "standpoint/coordinator.py",
    "standpoint/decision_source.py",
    "standpoint/discovery.py",
    "standpoint/effects.py",
    "standpoint/goal_readback.py",
    "standpoint/mcp.py",
    "standpoint/measurement.py",
    "standpoint/observation.py",
    "standpoint/outcome.py",
    "standpoint/planner_adapter.py",
    "standpoint/prepared_vm.py",
    "standpoint/program.py",
    "standpoint/protocol.py",
    "standpoint/runtime_identity.py",
    "standpoint/session.py",
    "standpoint/task_profiles.py",
    "tools/check_pins.py",
];
const LEGACY_CATALOGUE: &str = "profiles/public/tasks.json";

impl Release {
    fn parse(bytes: &[u8], reopen_installed: bool) -> Result<Self> {
        let release: Self = serde_json::from_slice(bytes)?;
        require(
            release.schema == "standpoint.native-release/v1"
                && native::digest_form(&release.revision, 40),
            "invalid_release",
        )?;
        require(
            release.arch == ARCH && matches!(ARCH, "aarch64" | "x86_64"),
            "wrong_release_architecture",
        )?;
        require(
            release.abi.tag.starts_with("cp")
                && release.abi.tag.ends_with(&format!("-linux_{ARCH}"))
                && release.abi.ext_suffix == format!(".{}.so", release.abi.soabi)
                && relative(&release.abi.platlib),
            "invalid_release_abi",
        )?;
        let product_suffix = format!("-{}.whl", release.abi.tag);
        let dist = release
            .wheel
            .filename
            .strip_suffix(&product_suffix)
            .filter(|s| s.starts_with("standpoint-") && s.len() > "standpoint-".len())
            .ok_or_else(|| Fault::refuse("wrong_wheel_platform"))?;
        let later = release.dependencies_by_python.iter().flatten();
        if release.dependencies_by_python.is_some() {
            require(
                release.abi.abi3_minimum() == Some(12)
                    && !release.dependencies.is_empty()
                    && later.clone().any(|(tag, _)| tag == "cp313")
                    && later.clone().any(|(tag, _)| tag == "cp314")
                    && later.clone().all(|(tag, wheels)| {
                        tag.strip_prefix("cp3")
                            .and_then(|minor| minor.parse::<u32>().ok())
                            .is_some_and(|minor| minor > 12 && *tag == format!("cp3{minor}"))
                            && wheels.len() == release.dependencies.len()
                            && wheels
                                .iter()
                                .all(|wheel| wheel.filename.contains(&format!("-{tag}-{tag}-")))
                    }),
                "invalid_wheel_inventory",
            )?;
        }
        let mut wheels = BTreeSet::new();
        for wheel in release.wheels().chain(later.flat_map(|(_, wheels)| wheels)) {
            require(
                wheel.filename.ends_with(".whl")
                    && wheel
                        .filename
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
                    && wheels.insert(&wheel.filename),
                "invalid_wheel_inventory",
            )?;
        }
        let mut members = BTreeSet::new();
        for member in &release.files {
            require(
                relative(&member.path)
                    && (member.path == "bin/standpoint-host"
                        || member
                            .path
                            .strip_prefix(&release.abi.platlib)
                            .is_some_and(|p| p.starts_with('/')))
                    && members.insert(member.path.as_str()),
                "invalid_product_inventory",
            )?;
        }
        let extension = format!("standpoint/_native{}", release.abi.ext_suffix);
        let platlib = &release.abi.platlib;
        require(members.contains("bin/standpoint-host"), "missing_resident")?;
        if reopen_installed && members.contains(format!("{platlib}/{LEGACY_CATALOGUE}").as_str()) {
            for path in [
                "standpoint/__init__.py",
                "standpoint/cli.py",
                "standpoint/mcp.py",
                "LICENSE",
                "Cargo.lock",
                &extension,
            ] {
                require(
                    members.contains(format!("{platlib}/{path}").as_str()),
                    "missing_product_resource",
                )?;
            }
            require(
                members.contains(format!("{platlib}/contracts/wire.py").as_str())
                    || members.contains(format!("{platlib}/contracts/standpoint_l1.py").as_str()),
                "missing_product_resource",
            )?;
        } else {
            let mut expected = BTreeSet::from(["bin/standpoint-host".to_string()]);
            expected.extend(PRODUCT_FILES.iter().map(|path| format!("{platlib}/{path}")));
            expected.insert(format!("{platlib}/{extension}"));
            expected.extend(
                ["METADATA", "WHEEL", "entry_points.txt"]
                    .map(|path| format!("{platlib}/{dist}.dist-info/{path}")),
            );
            require(
                expected.iter().all(|path| members.contains(path.as_str())),
                "missing_product_resource",
            )?;
            require(members.len() == expected.len(), "invalid_product_inventory")?;
        }
        Ok(release)
    }

    fn wheels(&self) -> impl Iterator<Item = &Wheel> {
        std::iter::once(&self.wheel).chain(&self.dependencies)
    }

    /// Bind the admitted interpreter row. `venv --copies` copies those bytes and always sets
    /// the copy to mode 0755, so the installed row keeps the bytes and digest and takes that
    /// mode. An abi3 release installs into that CPython's own venv platlib
    /// (`lib/python3.14/...` for a `cp312-abi3` wheel), so its member paths move there; a
    /// legacy release has already proved the exact platlib.
    fn admit(&mut self, admission: Admission) -> Result<()> {
        if let Some(mut matrix) = self.dependencies_by_python.take() {
            let tag = admission.tag.split('-').next().unwrap_or_default();
            if tag != "cp312" {
                self.dependencies = matrix
                    .remove(tag)
                    .ok_or_else(|| mismatch("dependency_wheels_unpinned", &admission.tag))?;
            }
        }
        self.interpreter = FileRow {
            mode: VENV_PYTHON_MODE,
            ..admission.row
        };
        if self.abi.abi3_minimum().is_none() || admission.platlib == self.abi.platlib {
            return Ok(());
        }
        require(relative(&admission.platlib), "wrong_python_abi")?;
        let logical = format!("{}/", self.abi.platlib);
        for member in &mut self.files {
            if let Some(rest) = member.path.strip_prefix(&logical) {
                member.path = format!("{}/{rest}", admission.platlib);
            }
        }
        self.abi.platlib = admission.platlib;
        Ok(())
    }
}

fn relative(path: &str) -> bool {
    path.split('/')
        .all(|c| !matches!(c, "" | "." | "..") && !c.contains(['\\', '\0', '\n', '\r']))
}

fn open_at(
    dir: &File,
    path: impl AsRef<Path>,
    flags: OFlags,
    mode: Mode,
) -> rustix::io::Result<File> {
    fd::openat2(
        dir,
        path.as_ref(),
        flags | OFlags::CLOEXEC | OFlags::NONBLOCK,
        mode,
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS,
    )
    .map(File::from)
}

fn open_dir(path: &Path) -> rustix::io::Result<File> {
    fd::openat2(
        CWD,
        path,
        READ | DIR | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )
    .map(File::from)
}

fn private_dir(dir: &File) -> Result<()> {
    let m = dir.metadata()?;
    let uid = rustix::process::geteuid().as_raw();
    let mode = m.mode() & 0o7777;
    if !m.is_dir() || m.uid() != uid || mode != 0o700 {
        return Err(mismatch(
            "private_prefix_required",
            format!(
                "prefix mode={mode:04o} uid={}; use a directory owned by uid={uid} with mode=0700",
                m.uid()
            ),
        ));
    }
    Ok(())
}

fn create_prefix(parent: &File, leaf: &OsStr) -> Result<bool> {
    let mode = parent.metadata()?.mode() & 0o7777;
    if mode & 0o2000 != 0 {
        // A new child would inherit setgid. Leave any existing prefix to private_dir.
        return match fd::statat(parent, leaf, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => Ok(false),
            Err(Errno::NOENT) => Err(mismatch(
                "private_prefix_required",
                format!(
                    "parent directory mode={mode:04o} would pass setgid to the prefix; use an existing owner-only mode=0700 prefix or choose a parent without setgid"
                ),
            )),
            Err(error) => Err(error.into()),
        };
    }
    match fd::mkdirat(parent, leaf, PRIVATE) {
        Ok(()) => {
            parent.sync_all()?;
            Ok(true)
        }
        Err(Errno::EXIST) => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn same_inode(a: &File, b: &File) -> Result<()> {
    let (a, b) = (a.metadata()?, b.metadata()?);
    require(
        (a.dev(), a.ino()) == (b.dev(), b.ino()),
        "install_directory_changed",
    )
}

fn input_bytes(file: File, max: u64) -> Result<Vec<u8>> {
    native::input_bytes(file, max, "not_regular_file", "install_record_too_large")
}

fn mismatch(code: &str, path: impl std::fmt::Display) -> Fault {
    let mut err = Fault::refuse(code);
    err.detail = path.to_string();
    err
}

fn check_row(file: &mut File, expected: &FileRow, path: &str) -> Result<()> {
    if native::file_row(file)? != *expected {
        return Err(mismatch("artifact_drift", path));
    }
    Ok(())
}

fn check_artifact_mode(path: &str, expected: u32, observed: u32) -> Result<()> {
    let prohibited = ((expected | observed) & 0o6022) | (expected & !0o777);
    if prohibited != 0 {
        let mut reasons: Vec<_> = [
            (0o4000, "setuid"),
            (0o2000, "setgid"),
            (0o0020, "group-write"),
            (0o0002, "other-write"),
            (0o1000, "sticky"),
        ]
        .into_iter()
        .filter(|(bit, _)| prohibited & bit != 0)
        .map(|(_, reason)| reason.to_owned())
        .collect();
        let unsupported = prohibited & !0o7022;
        if unsupported != 0 {
            reasons.push(format!("unsupported pinned bits (0o{unsupported:04o})"));
        }
        let acceptable = if path.ends_with(".whl") { 0o644 } else { 0o755 };
        return Err(mismatch(
            "artifact_mode",
            format_args!(
                "{path}: expected {expected:04o}, observed {observed:04o}. \
                 Prohibited mode bits are {}. Use mode {acceptable:04o}.",
                reasons.join(", ")
            ),
        ));
    }
    Ok(())
}

fn verify_installer(expected: &FileRow) -> Result<()> {
    let mut executable = File::open("/proc/self/exe")?;
    let row = native::file_row(&mut executable)?;
    check_artifact_mode("installer", expected.mode, row.mode)?;
    if expected.mode & 0o111 == 0 || row.bytes != expected.bytes || row.sha256 != expected.sha256 {
        return Err(mismatch("artifact_drift", "installer"));
    }
    native::check_elf(&mut executable, true)
}

fn check_lib64_link(app: &File) -> Result<()> {
    require(
        fd::readlinkat(app, "lib64", Vec::new())?.to_bytes() == b"lib",
        "invalid_venv_link",
    )
}

fn physical_platlib(app: &File, logical: &Path) -> Result<PathBuf> {
    if let Ok(suffix) = logical.strip_prefix("lib64") {
        let stat = fd::statat(app, "lib64", AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|e| mismatch("missing_product_file", format!("app/lib64: {e}")))?;
        if FileType::from_raw_mode(stat.st_mode) == FileType::Symlink {
            check_lib64_link(app)?;
            return Ok(Path::new("lib").join(suffix));
        }
    }
    Ok(logical.into())
}

fn verify_artifacts(
    generation_fd: &File,
    release: &Release,
    files: &BTreeMap<String, FileRow>,
) -> Result<PathBuf> {
    let check = |path: &str, expected: &FileRow| {
        require(files.get(path).is_some(), "missing_product_file")?;
        if files.get(path) == Some(expected) {
            Ok(())
        } else {
            Err(mismatch("artifact_drift", path))
        }
    };
    for wheel in release.wheels() {
        let path = format!("runtime/{}", wheel.filename);
        check(&path, &wheel.row)?;
    }
    for (path, expected) in [
        (PYTHON.to_owned(), &release.interpreter),
        (format!("app/bin/{HELPER}"), &release.helper),
    ] {
        check(&path, expected)?;
        native::check_elf(
            &mut open_at(generation_fd, &path, READ, Mode::empty())?,
            true,
        )?;
    }
    let app = open_at(generation_fd, "app", READ | DIR, Mode::empty())?;
    let physical = physical_platlib(&app, Path::new(&release.abi.platlib))?;
    let logical = format!("{}/", release.abi.platlib);
    let extension = physical.join(format!("standpoint/_native{}", release.abi.ext_suffix));
    for member in &release.files {
        let resident = member.path == "bin/standpoint-host";
        let relative = if resident {
            PathBuf::from(&member.path)
        } else {
            physical.join(
                member
                    .path
                    .strip_prefix(&logical)
                    .ok_or_else(|| Fault::refuse("invalid_product_inventory"))?,
            )
        };
        check(&format!("app/{}", relative.display()), &member.row)?;
        if resident || relative == extension {
            native::check_elf(
                &mut open_at(&app, &relative, READ, Mode::empty())?,
                resident,
            )?;
        }
    }
    Ok(physical)
}

fn inventory(dir: &File, base: &str, rows: &mut Inventory, sync: bool) -> Result<()> {
    let uid = rustix::process::geteuid().as_raw();
    let mut entries = Dir::read_from(dir)?;
    while let Some(entry) = entries.read() {
        let entry = entry?;
        let name = entry.file_name().to_str().map_err(Fault::runtime)?;
        if matches!(name, "." | "..") {
            continue;
        }
        let path = format!("{base}{name}");
        let stat = fd::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
        require(stat.st_uid == uid, "unsafe_installed_owner")?;
        match FileType::from_raw_mode(stat.st_mode) {
            FileType::Directory if path != RECEIPT => {
                let child = open_at(dir, name, READ | DIR, Mode::empty())?;
                let m = child.metadata()?;
                require(
                    m.ino() == stat.st_ino && m.dev() == stat.st_dev && m.uid() == uid,
                    "unsafe_installed_entry",
                )?;
                rows.directories.insert(path.clone(), m.mode() & 0o7777);
                inventory(&child, &format!("{path}/"), rows, sync)?;
            }
            FileType::RegularFile if path != RECEIPT => {
                let mut file = open_at(dir, name, READ, Mode::empty())?;
                let m = file.metadata()?;
                require(
                    m.ino() == stat.st_ino
                        && m.dev() == stat.st_dev
                        && m.uid() == uid
                        && m.nlink() == 1
                        && m.mode() & 0o7000 == 0,
                    "unsafe_installed_file",
                )?;
                rows.files.insert(path, native::file_row(&mut file)?);
                if sync {
                    file.sync_all()?;
                }
            }
            FileType::RegularFile if stat.st_nlink == 1 && stat.st_mode & 0o7000 == 0 => {}
            FileType::Symlink if path == "app/lib64" => {
                check_lib64_link(dir)?;
                rows.lib64 = true;
            }
            _ => return Err(mismatch("unsafe_installed_entry", path)),
        }
    }
    if sync {
        dir.sync_all()?;
    }
    Ok(())
}

fn launcher(path: &Path) -> Result<Vec<u8>> {
    let python = path.join(PYTHON);
    let path = python
        .to_str()
        .ok_or_else(|| Fault::refuse("invalid_install_path"))?;
    Ok(format!(
        "#!/bin/sh\nexec '{}' -IB -m standpoint \"$@\"\n",
        path.replace('\'', "'\\''")
    )
    .into_bytes())
}

fn reopen(
    generation_fd: &File,
    path: &Path,
    pin: Option<&str>,
    python: Option<&Interpreter>,
) -> Result<Receipt> {
    private_dir(generation_fd)?;
    let bytes = input_bytes(
        open_at(generation_fd, RELEASE, READ, Mode::empty())?,
        4 << 20,
    )?;
    let digest = hex(&Sha256::digest(&bytes));
    require(
        pin.is_none_or(|pin| pin == digest),
        "installed_release_pin_mismatch",
    )?;
    // Reopen previous generations against the member inventory recorded in their release.
    let mut release = Release::parse(&bytes, pin.is_none())?;
    let cfg = native::input_bytes(
        open_at(generation_fd, "app/pyvenv.cfg", READ, Mode::empty())
            .map_err(|e| lookup_error("invalid_venv_configuration", "app/pyvenv.cfg", e))?,
        8192,
        "invalid_venv_configuration",
        "install_record_too_large",
    )?;
    let cfg = std::str::from_utf8(&cfg).map_err(|e| mismatch("invalid_venv_configuration", e))?;
    let executable = cfg
        .lines()
        .find_map(|line| line.strip_prefix("executable = "))
        .map(Path::new)
        .ok_or_else(|| Fault::refuse("invalid_venv_configuration"))?;
    let system;
    let python = match python {
        Some(python) if python.path.as_os_str() == executable.as_os_str() => python,
        Some(_) if pin.is_some() => return Err(Fault::refuse("invalid_venv_configuration")),
        _ => {
            let leaf = exact_leaf(executable)
                .ok_or_else(|| Fault::refuse("untrusted_venv_interpreter"))?;
            let parent = executable
                .parent()
                .filter(|p| {
                    matches!(p.as_os_str().as_bytes(), b"/usr/bin" | b"/usr/local/bin")
                        && p.join(leaf).as_os_str() == executable.as_os_str()
                })
                .ok_or_else(|| Fault::refuse("untrusted_venv_interpreter"))?;
            require(
                leaf.as_bytes().starts_with(b"python"),
                "untrusted_venv_interpreter",
            )?;
            let dir = open_dir(parent)
                .map_err(|e| lookup_error("untrusted_venv_interpreter", parent.display(), e))?;
            let file = open_at(&dir, leaf, READ, Mode::empty())
                .map_err(|e| lookup_error("untrusted_venv_interpreter", executable.display(), e))?;
            let system_uid = open_dir(Path::new("/"))?.metadata()?.uid();
            for entry in [&dir, &file] {
                let info = entry.metadata()?;
                require(
                    info.uid() == system_uid && info.mode() & 0o022 == 0,
                    "untrusted_venv_interpreter",
                )?;
            }
            system = Interpreter {
                path: executable.into(),
                file,
            };
            &system
        }
    };
    let admission = check_python(python, &release, path)?;
    release.admit(admission)?;
    let snapshot = check_inventory(generation_fd, path, &release, &bytes, python, false)?;
    Ok(Receipt {
        schema: RECEIPT_SCHEMA.into(),
        revision: release.revision,
        prefix: path.into(),
        launcher: path.join(LAUNCHER),
        runtime_manifest_sha256: digest,
        files: snapshot.files,
    })
}

fn reopen_verified(
    generation_fd: &File,
    path: &Path,
    pin: Option<&str>,
    python: Option<&Interpreter>,
) -> Result<Receipt> {
    let read = || -> Result<Receipt> {
        let file = open_at(generation_fd, RECEIPT, READ, Mode::empty())?;
        let info = file.metadata()?;
        require(
            info.is_file()
                && info.uid() == rustix::process::geteuid().as_raw()
                && info.nlink() == 1
                && info.mode() & 0o7000 == 0,
            "unsafe_installed_file",
        )?;
        Ok(serde_json::from_slice(&input_bytes(file, 16 << 20)?)?)
    };
    let actual = read().map_err(|error| mismatch("install_receipt_invalid", error))?;
    let expected = reopen(generation_fd, path, pin, python)?;
    require(actual == expected, "install_receipt_mismatch")?;
    Ok(expected)
}

fn selection(prefix: &File) -> Result<Option<String>> {
    match fd::readlinkat(prefix, "current", Vec::new()) {
        Ok(target) => {
            let target = target.to_str().map_err(Fault::runtime)?;
            require(
                target
                    .strip_prefix("gen-")
                    .is_some_and(|v| native::digest_form(v, 48)),
                "foreign_activation_pointer",
            )?;
            Ok(Some(target.into()))
        }
        Err(Errno::NOENT) => Ok(None),
        Err(e) => Err(mismatch("foreign_activation_pointer", e)),
    }
}

fn vacant_prefix(prefix: &File) -> Result<()> {
    let mut entries = Dir::read_from(prefix)?;
    while let Some(entry) = entries.read() {
        require(
            matches!(
                entry?.file_name().to_bytes(),
                b"." | b".." | b".install.lock"
            ),
            "foreign_install_prefix",
        )?;
    }
    Ok(())
}

/// The writer lock; `None` for an uninstall whose final teardown already unlinked it,
/// which the uninstall marker then serialises alone.
fn prefix_lock(prefix: &File, verb: Verb) -> Result<(Option<File>, bool)> {
    let install = verb == Verb::Install;
    let shared = verb == Verb::Verify;
    let flags = if shared { READ } else { OFlags::RDWR };
    let open = || open_at(prefix, LOCK, flags, Mode::empty());
    let marker = || fd::statat(prefix, UNINSTALL, AtFlags::SYMLINK_NOFOLLOW);
    // An interrupted uninstall owns the prefix until a rerun finishes it.
    let idle = || {
        require(
            matches!(marker(), Err(Errno::NOENT)),
            "uninstall_in_progress",
        )
    };
    let (lock, created) = match open() {
        Err(Errno::NOENT) if verb == Verb::Uninstall && !matches!(marker(), Err(Errno::NOENT)) => {
            return Ok((None, false));
        }
        Err(Errno::NOENT) if install => {
            let vacant = (|| {
                idle()?;
                require(selection(prefix)?.is_none(), "invalid_writer_lock")?;
                vacant_prefix(prefix)
            })();
            match vacant {
                Ok(()) => match open_at(prefix, LOCK, NEW, Mode::RUSR | Mode::WUSR) {
                    Err(Errno::EXIST) => (open(), false),
                    result => (result, true),
                },
                Err(error) => match open() {
                    Err(Errno::NOENT) => return Err(error),
                    result => (result, false),
                },
            }
        }
        result => (result, false),
    };
    let lock = lock.map_err(|e| match e {
        Errno::NOENT if !install => Fault::refuse("missing_activation"),
        Errno::NOTDIR | Errno::LOOP | Errno::ISDIR => mismatch("invalid_writer_lock", e),
        _ => Fault::runtime(e),
    })?;
    let m = lock.metadata()?;
    require(
        m.is_file()
            && m.uid() == rustix::process::geteuid().as_raw()
            && m.nlink() == 1
            && m.mode() & 0o7777 == 0o600,
        "invalid_writer_lock",
    )?;
    fd::flock(
        &lock,
        if shared {
            FlockOperation::LockShared
        } else {
            FlockOperation::LockExclusive
        },
    )?;
    same_inode(&lock, &open()?)?;
    if install {
        idle()?;
    }
    Ok((Some(lock), created))
}

fn write_new(dir: &File, name: &str, bytes: &[u8]) -> Result<()> {
    let mut file = open_at(dir, name, NEW, Mode::RUSR | Mode::WUSR)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

/// Links a private `name` only once `write` has made its bytes durable, so a failed
/// or interrupted write leaves no entry behind.
fn publish_new(
    dir: &File,
    name: &str,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> Result<()> {
    let mut file = open_at(
        dir,
        ".",
        OFlags::RDWR | OFlags::TMPFILE,
        Mode::RUSR | Mode::WUSR,
    )?;
    write(&mut file)?;
    file.sync_all()?;
    fd::linkat(
        CWD,
        format!("/proc/self/fd/{}", file.as_raw_fd()),
        dir,
        name,
        AtFlags::SYMLINK_FOLLOW,
    )?;
    Ok(())
}

fn lookup_error(code: &str, path: impl std::fmt::Display, e: Errno) -> Fault {
    if matches!(e, Errno::NOENT | Errno::NOTDIR | Errno::LOOP) {
        mismatch(code, format!("{path}: {e}"))
    } else {
        Fault::runtime(e)
    }
}

fn artifact_error(path: impl std::fmt::Display, e: Errno) -> Fault {
    lookup_error("artifact_unavailable", path, e)
}

fn exact_leaf(path: &Path) -> Option<&OsStr> {
    path.file_name()
        .filter(|name| path.as_os_str().as_bytes().ends_with(name.as_bytes()))
}

fn canonical_artifact(path: &Path) -> Result<PathBuf> {
    fs::canonicalize(path).map_err(|e| match e.raw_os_error() {
        Some(code) => artifact_error(path.display(), Errno::from_raw_os_error(code)),
        None => Fault::runtime(e),
    })
}

fn artifact_parent(path: &Path) -> Result<(File, &OsStr)> {
    let leaf = exact_leaf(path).ok_or_else(|| mismatch("artifact_unavailable", path.display()))?;
    let parent = canonical_artifact(path.parent().unwrap())?;
    let dir = open_dir(&parent).map_err(|e| artifact_error(parent.display(), e))?;
    Ok((dir, leaf))
}

fn admit_file(root: &File, name: &str, pin: &FileRow) -> Result<File> {
    let source = open_at(root, name, READ, Mode::empty()).map_err(|e| artifact_error(name, e))?;
    let meta = source.metadata()?;
    check_artifact_mode(name, pin.mode, meta.mode() & 0o7777)?;
    require(
        meta.is_file() && meta.len() == pin.bytes,
        "artifact_identity_mismatch",
    )?;
    let mut copy = File::from(fd::memfd_create(
        "standpoint-release",
        MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
    )?);
    io::copy(&mut (&source).take(pin.bytes.saturating_add(1)), &mut copy)?;
    check_artifact_mode(name, pin.mode, source.metadata()?.mode() & 0o7777)?;
    fd::fchmod(&copy, Mode::from_bits_truncate(pin.mode))?;
    fd::fcntl_add_seals(&copy, SEALED)?;
    check_row(&mut copy, pin, name)?;
    copy.rewind()?;
    Ok(copy)
}

fn stage_file(source: &File, generation_fd: &File, dest: &str, pin: &FileRow) -> Result<()> {
    let mut source = source;
    let mut copy = open_at(generation_fd, dest, NEW, Mode::RUSR | Mode::WUSR)?;
    io::copy(&mut source, &mut copy)?;
    fd::fchmod(&copy, Mode::from_bits_truncate(pin.mode))?;
    Ok(())
}

fn command(program: &Path, work: &Path) -> Command {
    let mut cmd = Command::new(program);
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LC_ALL", "C.UTF-8")
        .env("HOME", work)
        .env("TMPDIR", work)
        .env("PIP_CONFIG_FILE", "/dev/null")
        .current_dir(work);
    cmd
}

fn interpreter(binary: &File, path: &Path, work: &Path) -> Command {
    let descriptor = format!("/proc/self/fd/{}", binary.as_raw_fd());
    let mut cmd = command(Path::new(&descriptor), work);
    cmd.arg0(path);
    cmd
}

fn checked(cmd: &mut Command, gate: &str) -> Result<Output> {
    let result = cmd.output()?;
    if !result.status.success() {
        return Err(mismatch(
            gate,
            format!(
                "{}: {}",
                result.status,
                String::from_utf8_lossy(&result.stderr)
            ),
        ));
    }
    Ok(result)
}

const ABI_PROBE: &str = r#"
import json, sys, sysconfig as c
assert sys.platform == 'linux' and sys.implementation.name == 'cpython'
i = 'cp%d%d' % sys.version_info[:2]
p = c.get_platform().replace('-', '_').replace('.', '_')
plat = c.get_path('platlib', scheme='venv', vars={'base':'','platbase':''}).lstrip('/')
print(json.dumps(dict(tag=f'{i}-{i}{sys.abiflags}-{p}', soabi=c.get_config_var('SOABI'),
    ext_suffix=c.get_config_var('EXT_SUFFIX'), platlib=plat)))
"#;

/// Name the CPython a release wheel needs, e.g. Ubuntu 26.04 ships 3.14 for a cp312 wheel.
fn python_remedy(release: &Release) -> String {
    let need = match release.abi.abi3_minimum() {
        Some(minor) => format!("CPython 3.{minor} or later for {}", release.abi.tag),
        None => format!("CPython for {}", release.abi.tag),
    };
    format!(
        "the release wheels need {need}; pass that interpreter with --python \
         (see docs/AGENT_INSTALL.md, Supported CPython)"
    )
}

/// Admit a probed CPython for a stable-ABI release needing 3.`minimum`: the same Linux
/// platform, no ABI flags (free-threaded and debug builds cannot load abi3) and a minor
/// version from `minimum` on.
fn check_abi3(abi: &Abi, minimum: u32, python: &Interpreter, release: &Release) -> Result<()> {
    let mut parts = abi.tag.splitn(3, '-');
    let (found, flags, platform) = (
        parts.next().unwrap_or_default(),
        parts.next().unwrap_or_default(),
        parts.next().unwrap_or_default(),
    );
    let minor = found
        .strip_prefix("cp3")
        .filter(|m| !m.is_empty() && m.len() <= 3 && m.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|m| m.parse::<u32>().ok());
    let wheel = format!("cp3{minimum}-abi3");
    match minor {
        Some(minor) if minor < minimum => Err(mismatch(
            "python_abi_mismatch",
            format_args!(
                "wheel {wheel} needs CPython 3.{minimum} or later, found {found} ({}); {}",
                python.path.display(),
                python_remedy(release)
            ),
        )),
        Some(_) if flags == found && platform == format!("linux_{ARCH}") => Ok(()),
        _ => Err(mismatch(
            "wrong_python_abi",
            format_args!(
                "observed {} ({}); a {wheel} wheel needs a linux_{ARCH} CPython without ABI \
                 flags; {}",
                abi.tag,
                abi.soabi,
                python_remedy(release)
            ),
        )),
    }
}

const DISTRO_PYTHON: &str = "/usr/bin/python3.12";

/// Where `install.sh bootstrap` admits a patched system CPython for prebuilt legacy assets:
/// the dpkg architecture and the wheel ABI it serves (`release.py`
/// `X86_LEGACY_TAG`/`X86_LEGACY_SOABI`). Other hosts and other non-abi3 ABIs accept only the
/// pinned interpreter; abi3 releases admit any trusted CPython they load into.
struct DistroTarget<'a> {
    arch: &'a str,
    tag: &'a str,
    soabi: &'a str,
}

fn distro_target() -> Option<DistroTarget<'static>> {
    (ARCH == "x86_64").then_some(DistroTarget {
        arch: "amd64",
        tag: "cp312-cp312-linux_x86_64",
        soabi: "cpython-312-x86_64-linux-gnu",
    })
}

/// `3\.12\.[0-9]+-[0-9]+ubuntu[0-9.]+`, the Ubuntu package version form.
fn ubuntu_312(version: &[u8]) -> bool {
    let digits = |s: &[u8]| s.iter().take_while(|b| b.is_ascii_digit()).count();
    let Some(rest) = version.strip_prefix(b"3.12.") else {
        return false;
    };
    let n = digits(rest);
    let Some(rest) = rest[n..].strip_prefix(b"-").filter(|_| n > 0) else {
        return false;
    };
    let n = digits(rest);
    rest[n..]
        .strip_prefix(b"ubuntu")
        .filter(|_| n > 0)
        .is_some_and(|r| !r.is_empty() && r.iter().all(|b| b.is_ascii_digit() || *b == b'.'))
}

/// Same rule as `release.py::_is_distro_python`: the selected bytes are the dpkg-recorded
/// `/usr/bin/python3.12` of an installed Ubuntu `python3.12-minimal` that `/usr/bin/python3`
/// selects, root-owned and without setuid, setgid or group/other write. Returns the failed
/// attribute.
fn distro_python(
    python: &Interpreter,
    row: &FileRow,
    arch: &str,
) -> std::result::Result<(), String> {
    let selected = fs::canonicalize("/usr/bin/python3").ok();
    if python.path != Path::new(DISTRO_PYTHON)
        || selected.as_deref() != Some(Path::new(DISTRO_PYTHON))
    {
        return Err(format!(
            "only {DISTRO_PYTHON} selected by /usr/bin/python3 can differ from the pin"
        ));
    }
    let info = python.file.metadata().map_err(|e| e.to_string())?;
    if info.uid() != 0 || info.mode() & 0o7022 != 0 {
        return Err(format!(
            "{DISTRO_PYTHON} must be root-owned without setuid, setgid or group/other write \
             (uid {}, mode {:04o})",
            info.uid(),
            info.mode() & 0o7777
        ));
    }
    let package = format!("python3.12-minimal:{arch}");
    let run = |program: &str, args: &[&str], input: Stdio| {
        Command::new(program)
            .env_clear()
            .env("LC_ALL", "C")
            .args(args)
            .stdin(input)
            .stderr(Stdio::null())
            .output()
            .ok()
            .filter(|out| out.status.success())
            .map(|out| out.stdout)
    };
    let query = |args: &[&str]| {
        let mut argv = vec!["--admindir=/var/lib/dpkg"];
        argv.extend(args);
        run("/usr/bin/dpkg-query", &argv, Stdio::null())
    };
    let status = query(&["-W", "-f=${Status}\t${Architecture}\t${Version}", &package])
        .ok_or_else(|| format!("dpkg package {package} is not installed"))?;
    let fields: Vec<_> = status.split(|b| *b == b'\t').collect();
    if !(fields.len() == 3
        && fields[0] == b"install ok installed"
        && fields[1] == arch.as_bytes()
        && ubuntu_312(fields[2]))
    {
        return Err(format!(
            "dpkg package {package} is not an installed Ubuntu 3.12 build ({})",
            String::from_utf8_lossy(&status)
        ));
    }
    let sums = query(&["--control-show", &package, "md5sums"])
        .ok_or_else(|| format!("dpkg md5sums of {package} are unavailable"))?;
    let mut image = python.file.try_clone().map_err(|e| e.to_string())?;
    image.rewind().map_err(|e| e.to_string())?;
    let md5 = run("/usr/bin/md5sum", &[], Stdio::from(image))
        .ok_or_else(|| "md5sum of the selected interpreter failed".to_owned())?;
    let md5 = md5.split(|b| *b == b' ').next().unwrap_or_default();
    let listed = sums.split(|b| *b == b'\n').any(|line| {
        line.split(|b| *b == b' ')
            .filter(|f| !f.is_empty())
            .eq([md5, &DISTRO_PYTHON.as_bytes()[1..]])
    });
    if !listed {
        return Err(format!(
            "the selected bytes are not the dpkg-recorded {DISTRO_PYTHON} of {package}"
        ));
    }
    // Bind the bytes checked against dpkg to the row admitted for installation.
    match native::file_row(&mut python.file.try_clone().map_err(|e| e.to_string())?) {
        Ok(after) if after == *row => Ok(()),
        _ => Err(format!("{DISTRO_PYTHON} changed during the check")),
    }
}

fn probe_abi(binary: &File, python: &Interpreter, work: &Path) -> Result<Abi> {
    Ok(serde_json::from_slice(
        &checked(
            interpreter(binary, &python.path, work).args(["-IBS", "-c", ABI_PROBE]),
            "python_probe",
        )?
        .stdout,
    )?)
}

/// The single interpreter-identity check for install and verify: the pinned row, the
/// distro CPython `install.sh bootstrap` admits as `distro_patch` for a legacy `cp312`
/// release, or for an abi3 release any trusted CPython from its minimum version on.
/// Returns the admitted row and platlib.
fn check_python(python: &Interpreter, release: &Release, work: &Path) -> Result<Admission> {
    check_python_for(python, release, work, distro_target())
}

fn check_python_for(
    python: &Interpreter,
    release: &Release,
    work: &Path,
    distro: Option<DistroTarget>,
) -> Result<Admission> {
    let mut binary = python.file.try_clone()?;
    let row = native::file_row(&mut binary)?;
    let pinned = &release.interpreter;
    let abi = &release.abi;
    let abi3 = abi.abi3_minimum();
    // Only a machine ELF that no other user can replace is probed or admitted by ABI.
    let info = binary.metadata()?;
    let trusted = info.mode() & 0o7022 == 0
        && (info.uid() == 0 || info.uid() == rustix::process::geteuid().as_raw());
    let admitted = if row == *pinned {
        Ok(())
    } else if row.sha256 == pinned.sha256 && row.bytes != pinned.bytes {
        // A pin whose size contradicts its digest admits nothing, whatever the release ABI.
        Err(format!(
            "its size {} bytes differs from the pinned {} bytes under the same sha256",
            row.bytes, pinned.bytes
        ))
    } else if abi3.is_some() {
        // Same bytes under another mode, or another CPython: the trust rule decides.
        if trusted {
            Ok(())
        } else {
            Err(format!(
                "an abi3 release admits another CPython only when root or the installing user \
                 owns it without setuid, setgid or group/other write (uid {}, mode {:04o})",
                info.uid(),
                info.mode() & 0o7777
            ))
        }
    } else if row.mode != pinned.mode {
        Err(format!(
            "its mode {:04o} differs from the pinned {:04o}",
            row.mode, pinned.mode
        ))
    } else {
        match distro {
            Some(target)
                if abi.tag == target.tag
                    && abi.soabi == target.soabi
                    && abi.ext_suffix == format!(".{}.so", target.soabi) =>
            {
                distro_python(python, &row, target.arch)
            }
            Some(target) => Err(format!(
                "the patched {DISTRO_PYTHON} qualifies only for {} wheels, not {}",
                target.tag, abi.tag
            )),
            None => Err(format!("only the pinned interpreter qualifies on {ARCH}")),
        }
    };
    let reason = match admitted {
        Ok(()) => {
            native::check_elf(&mut binary, true)?;
            let abi = probe_abi(&binary, python, work)?;
            if let Some(minimum) = abi3 {
                check_abi3(&abi, minimum, python, release)?;
            } else if abi != release.abi {
                return Err(mismatch(
                    "wrong_python_abi",
                    format_args!(
                        "observed {} ({}); {}",
                        abi.tag,
                        abi.soabi,
                        python_remedy(release)
                    ),
                ));
            }
            return Ok(Admission {
                row,
                platlib: abi.platlib,
                tag: abi.tag,
            });
        }
        Err(reason) => reason,
    };
    // Name a different CPython by its ABI, never probing inside an installed generation.
    let observed = trusted
        .then(|| {
            native::check_elf(&mut binary, true)
                .and_then(|()| probe_abi(&binary, python, Path::new("/")))
                .ok()
        })
        .flatten();
    let short = |tag: &str| tag.split('-').next().unwrap_or_default().to_owned();
    if let Some(abi) = observed.filter(|abi| short(&abi.tag) != short(&release.abi.tag)) {
        return Err(mismatch(
            "python_abi_mismatch",
            format_args!(
                "wheel {}, found {} ({}); {}",
                short(&release.abi.tag),
                short(&abi.tag),
                python.path.display(),
                python_remedy(release)
            ),
        ));
    }
    Err(mismatch(
        "python_identity_mismatch",
        format_args!(
            "{}: expected sha256 {} ({} bytes, mode {:04o}), found sha256 {} ({} bytes, mode {:04o}); \
             {reason}. Pass the release's pinned interpreter with --python, or on Ubuntu 24.04 \
             x86_64 its dpkg-verified {DISTRO_PYTHON}; {}",
            python.path.display(),
            pinned.sha256,
            pinned.bytes,
            pinned.mode,
            row.sha256,
            row.bytes,
            row.mode,
            python_remedy(release)
        ),
    ))
}

fn open_python(path: &Path) -> Result<Interpreter> {
    let path = canonical_artifact(path)?;
    let file = native::open(&path)?;
    Ok(Interpreter { path, file })
}

fn data_row(data: &[u8], mode: u32) -> FileRow {
    FileRow {
        mode,
        bytes: data.len() as u64,
        sha256: hex(&Sha256::digest(data)),
    }
}

// CPython can serialize equivalent seed bytecode differently depending on which objects
// the pip process already interned. Let pip install the seed without compiling it.
const VENV_WITHOUT_SEED_BYTECODE: &str = r#"
import sys, venv

def setup_pip(builder, context):
    builder._call_new_python(context, '-IB', '-c', '''
import ensurepip

run_pip = ensurepip._run_pip

def install_seed(args, *pos, **kw):
    return run_pip([*args, '--no-compile'], *pos, **kw)

ensurepip._run_pip = install_seed
ensurepip.bootstrap(upgrade=True, default_pip=True)
''')

venv.EnvBuilder._setup_pip = setup_pip
venv.main(['--copies', sys.argv[1]])
"#;

const RECORD_PROBE: &str = r#"
import atexit, base64, configparser, contextlib, csv, ensurepip, hashlib, io, json, os, stat
import sys, sysconfig, tempfile, venv, warnings, zipfile
from email.parser import Parser
from importlib.util import cache_from_source
from importlib._bootstrap_external import _code_to_timestamp_pyc
from pathlib import Path
from types import SimpleNamespace

root = Path(sys.argv[1])
stage = sys.argv[2] == 'stage'
alias = sys.argv[3] == 'link'
launcher = json.loads(sys.argv[4])
manifest = (root / 'runtime/runtime-manifest.json').read_bytes()
assert hashlib.sha256(manifest).hexdigest() == sys.argv[5], 'manifest changed'
release = json.loads(manifest)
dependency_matrix = release.get('dependencies_by_python')
plain_seed = dependency_matrix is not None and sys.version_info.minor >= 13
interpreter = json.loads(sys.argv[6])
app = root / 'app'
base = str(app)
scheme = {key: Path(path) for key, path in sysconfig.get_paths('venv', vars=dict(
    base=base, platbase=base, installed_base=base, installed_platbase=base)).items()}
source = Path(sys.executable)
venv_python = scheme['scripts'] / source.name
native_python = app / 'bin/python'
files = {}


def physical(path):
    if alias and path.is_relative_to(app / 'lib64'):
        return app / 'lib' / path.relative_to(app / 'lib64')
    return path


def row(data, mode=0o644):
    return dict(mode=mode, bytes=len(data), sha256=hashlib.sha256(data).hexdigest())


def member(path):
    # An abi3 release installs into this CPython's own platlib (standpoint-install admit).
    logical = release['abi']['platlib'] + '/'
    if release['abi']['soabi'] == 'abi3' and path.startswith(logical):
        return scheme['platlib'].relative_to(app).as_posix() + '/' + path[len(logical):]
    return path


def add(path, value):
    key = str(physical(path).relative_to(root))
    assert key not in files, 'overlapping installed file: ' + key
    files[key] = value


def seal(value):
    digest = base64.urlsafe_b64encode(bytes.fromhex(value['sha256'])).decode().rstrip('=')
    return 'sha256=' + digest, str(value['bytes'])


class Shape(venv.EnvBuilder):
    # This CPython's own `venv --copies` steps, with each copy an empty file.
    def symlink_or_copy(self, src, dst, relative_symlinks_ok=False):
        Path(dst).touch()


# Replay the layout in private scratch outside the generation: the copied interpreter
# names (3.14 adds a UTF-8 alias), the include directory (`include/python3.12` on 3.12,
# `include` from 3.13), the activation prompt ('(app) ' on 3.12, 'app' from 3.13) and the
# .gitignore that `python -m venv` writes from 3.13 on.
shape = Shape()
with tempfile.TemporaryDirectory(prefix='sp-venv-shape-', dir='/tmp') as scratch:
    context = shape.ensure_directories(os.path.join(scratch, 'app'))
    shape.setup_python(context)
    copies = sorted(path.name for path in Path(context.bin_path).iterdir())
    include = physical(root / Path(context.inc_path).relative_to(scratch)).relative_to(root)
    prompt = context.prompt
    ignore = None
    if hasattr(shape, 'create_git_ignore_file'):
        shape.create_git_ignore_file(context)
        ignore = (Path(context.env_dir) / '.gitignore').read_bytes()
assert source.name in copies and 'python' in copies, 'venv interpreter copies'
for name in copies:
    add(scheme['scripts'] / name, interpreter)
if ignore is not None:
    add(app / '.gitignore', row(ignore))

add(app / 'pyvenv.cfg', row((
    f'home = {source.parent}\ninclude-system-site-packages = false\n'
    f'version = {"%d.%d.%d" % sys.version_info[:3]}\nexecutable = {source}\n'
    f'command = {source} -m venv --copies {app}\n').encode()))
builder = venv.EnvBuilder()
templates = Path(venv.__file__).parent / 'scripts'
for group in ('common', os.name):
    for template in sorted((templates / group).rglob('*')):
        if template.is_file():
            context = SimpleNamespace(env_dir=base, env_name='app', prompt=prompt,
                                      bin_name='bin', env_exe=str(venv_python), script_path=str(template))
            script = builder.replace_variables(template.read_bytes().decode(), context)
            add(scheme['scripts'] / template.relative_to(templates / group),
                row(script.encode(), stat.S_IMODE(template.stat().st_mode)))

# The host's ensurepip wheels provide the same inputs as venv --copies.
# The interpreter runs with site disabled and never loads installed packages.
held = contextlib.ExitStack()
# Closed on every exit, including the missing-member SystemExit, so an extracted seed is removed.
atexit.register(held.close)
if hasattr(ensurepip, '_get_packages'):
    seeds = {name: Path(pkg.wheel_path) if pkg.wheel_path else
             Path(ensurepip.__file__).parent / '_bundled' / pkg.wheel_name
             for name, pkg in ensurepip._get_packages().items()}
else:
    # CPython 3.13+ resolves its pip wheel through a context held until exit.
    seeds = {'pip': Path(held.enter_context(ensurepip._get_pip_whl_path_ctx()))}
sys.path.insert(0, str(seeds['pip']))
from pip._internal.operations.install.wheel import PipScriptMaker, get_console_script_specs
from pip._internal.utils.unpacking import zip_item_is_executable
from pip._vendor.distlib.scripts import enquote_executable
try:
    from pip._internal.cli.index_command import _create_truststore_ssl_context
except ImportError:
    pass
else:
    # pip >= 24.2 loads truststore while installing itself. Its interned names change the
    # marshalled seed bytecode from CPython 3.13 on, so load it the same way here.
    _create_truststore_ssl_context()


class ScriptRows(PipScriptMaker):
    def _write_script(self, names, shebang, script_bytes, filenames, ext):
        for name in names:
            path = scheme['scripts'] / name
            assert path not in self.rows and path.parent == scheme['scripts'], 'console script path'
            self.rows[path] = row(shebang.rstrip(b'\n') + b'\n' + script_bytes, 0o755)


def rendered(rows, newline):
    stream = io.StringIO(newline='')
    csv.writer(stream, lineterminator=newline).writerows(sorted(rows))
    return stream.getvalue().encode()


def wheel(archive, product=False, pin=None):
    exe = venv_python if pin is None else native_python
    name, version = archive.name.split('-')[:2]
    dist = f'{name}-{version}'
    info = dist + '.dist-info/'
    record = info + 'RECORD'
    with archive.open('rb') as stream:
        if pin:
            assert hashlib.file_digest(stream, 'sha256').hexdigest() == pin, 'archive changed'
            stream.seek(0)
        with zipfile.ZipFile(stream) as pack:
            names = pack.namelist()
            assert len(names) == len(set(names)), 'duplicate archive member'
            members = {item.filename: item for item in pack.infolist() if not item.is_dir()}
            for path in names:
                assert all(part not in ('', '.', '..') for part in path.rstrip('/').split('/')), 'wheel path'
                assert all(c not in path for c in ('\\', '\x00', '\r', '\n')), 'wheel path'
            metadata = Parser().parsestr(pack.read(info + 'WHEEL').decode())
            lib = scheme['purelib'] if metadata['Root-Is-Purelib'] == 'true' else scheme['platlib']
            if product:
                identity = Parser().parsestr(pack.read(info + 'METADATA').decode())
                assert (identity['Name'], identity['Version']) == ('standpoint', version), 'distribution identity'
                assert (metadata.get_all('Tag') == [release['abi']['tag']]
                        and metadata['Root-Is-Purelib'] == 'false'), 'wheel ABI tag'
            rows = list(csv.reader(io.StringIO(pack.read(record).decode())))
            assert len(rows) == len(members) and {r[0] for r in rows} == members.keys(), 'archive RECORD inventory'
            layout = {}
            installed = {}
            for path, digest, size in rows:
                if path == record:
                    assert not digest and not size, 'archive RECORD self row'
                    continue
                dest = lib / path
                if path.startswith(dist + '.data/'):
                    _, key, tail = path.split('/', 2)
                    target = (app / 'include/site' / ('python' + sysconfig.get_python_version()) / name
                              if key == 'headers' else scheme[key])
                    assert target.is_relative_to(app), 'wheel install path'
                    dest = target / tail
                data = pack.read(path)
                raw = row(data, 0o755 if zip_item_is_executable(members[path]) else 0o644)
                assert (digest, size) == seal(raw), 'archive RECORD seal: ' + path
                if dest.is_relative_to(scheme['scripts']) and data.startswith(b'#!python'):
                    data = b'#!' + os.fsencode(exe) + b'\n' + data.partition(b'\n')[2]
                value = row(data, raw['mode']) if data.startswith(b'#!') else raw
                layout[physical(dest)] = value
                add(dest, value)
                installed[dest] = seal(value)
                if pin is None and not plain_seed and dest.suffix == '.py':
                    target = physical(dest)
                    try:
                        mtime = int(target.stat().st_mtime)
                    except FileNotFoundError:
                        print(json.dumps(dict(missing=str(target.relative_to(root)))))
                        raise SystemExit(0)
                    cache = Path(cache_from_source(str(dest)))
                    with warnings.catch_warnings():
                        warnings.simplefilter('ignore')
                        code = compile(data, str(dest), 'exec', dont_inherit=True, optimize=0)
                    bytecode = _code_to_timestamp_pyc(code, mtime, len(data))
                    add(cache, row(bytecode))
                    installed[cache] = ('', '')
            if product:
                expected = {physical(app / member(item['path'])): item['row'] for item in release['files']}
                assert layout == expected, 'product wheel inventory'
                profile = json.loads(pack.read('profiles/linux.json'))
                pins = {'task_map_sha256', 'public_stimuli_sha256'}
                if 'profiles/public/tasks.json' in members:
                    assert pins <= profile.keys(), 'legacy fixture pins missing'
                    catalogue = json.loads(pack.read('profiles/public/tasks.json'))
                    for path, digest in catalogue['fixture_lock']['files'].items():
                        if path != 'fixtures/replay/joined-episode.json':
                            assert expected[physical(lib / 'profiles/public' / path)]['sha256'] == digest, 'fixture closure'
                else:
                    assert not pins & profile.keys(), 'missing legacy fixture catalogue'
            entries = configparser.ConfigParser(interpolation=None)
            entries.optionxform = str
            if info + 'entry_points.txt' in members:
                entries.read_string(pack.read(info + 'entry_points.txt').decode())

    scripts = ScriptRows(None, str(scheme['scripts']))
    scripts.rows = {}
    scripts.variants = {''}
    scripts.executable = enquote_executable(str(exe))
    scripts.make_multiple(get_console_script_specs(dict(entries['console_scripts'])) if
                          'console_scripts' in entries else [])
    for script, target in entries['gui_scripts'].items() if 'gui_scripts' in entries else ():
        scripts.make(f'{script} = {target}', options={'gui': True})
    for path, value in scripts.rows.items():
        if not (product and path == app / 'bin/standpoint'):
            add(path, value)
        installed[path] = seal(value)
    generated = {'INSTALLER': b'pip\n', 'REQUESTED': b''}
    if pin:
        generated['direct_url.json'] = json.dumps(dict(
            archive_info=dict(hash='sha256=' + pin, hashes=dict(sha256=pin)),
            url=archive.as_uri()), sort_keys=True).encode()
    for name, data in generated.items():
        value = row(data)
        add(lib / info / name, value)
        installed[lib / info / name] = seal(value)
    installed[lib / record] = ('', '')
    relative_rows = lambda: [(os.path.relpath(path, lib), *values) for path, values in installed.items()]
    if product:
        console = app / 'bin/standpoint'
        assert console in installed, 'missing launcher RECORD row'
        if stage:
            assert (lib / record).read_bytes() == rendered(relative_rows(), '\r\n'), 'staged RECORD content'
        installed[console] = seal(launcher)
    data = rendered(relative_rows(), '\n' if product else '\r\n')
    if product and stage:
        (lib / record).write_bytes(data)
    add(lib / record, row(data))


for seed in seeds.values():
    wheel(seed)
dependencies = release['dependencies']
if dependency_matrix is not None and sys.version_info.minor != 12:
    dependencies = dependency_matrix[f'cp3{sys.version_info.minor}']
for item in [release['wheel'], *dependencies]:
    wheel(root / 'runtime' / item['filename'], item is release['wheel'], item['row']['sha256'])

directories = {str(parent): 0o755 for path in (*files, include)
               for parent in Path(path).parents if parent != Path('.')}
# The include directory can be empty, and runtime is private.
directories[str(include)] = 0o755
directories['runtime'] = 0o700
if stage:
    directories['scratch'] = 0o700
print(json.dumps(dict(files=files, directories=directories,
                      lib64=alias or not scheme['platlib'].is_relative_to(app / 'lib64'))))
"#;

fn probe_records(
    path: &Path,
    python: &Interpreter,
    lib64: bool,
    launcher: &FileRow,
    digest: &str,
    interpreter_row: &FileRow,
    stage: bool,
) -> Result<Inventory> {
    let output = checked(
        interpreter(&python.file, &python.path, path)
            .args(["-IBS", "-c", RECORD_PROBE])
            .arg(path)
            .arg(if stage { "stage" } else { "verify" })
            .arg(if lib64 { "link" } else { "directory" })
            .arg(serde_json::to_string(launcher)?)
            .arg(digest)
            .arg(serde_json::to_string(interpreter_row)?),
        "installed_record_mismatch",
    )?;
    match serde_json::from_slice(&output.stdout)? {
        ProbeOutput::Inventory(inventory) => Ok(inventory),
        ProbeOutput::Missing(member) => {
            require(relative(&member.missing), "installed_record_mismatch")?;
            Err(mismatch("installed_inventory_drift", member.missing))
        }
    }
}

fn check_inventory(
    generation_fd: &File,
    path: &Path,
    release: &Release,
    bytes: &[u8],
    python: &Interpreter,
    stage: bool,
) -> Result<Inventory> {
    let mut actual = Inventory::default();
    inventory(generation_fd, "", &mut actual, false)?;
    let physical = verify_artifacts(generation_fd, release, &actual.files)?;
    let manifest = data_row(bytes, 0o600);
    require(
        actual.files.get(RELEASE) == Some(&manifest),
        "installed_release_pin_mismatch",
    )?;
    let launcher = data_row(&launcher(path)?, 0o755);
    require(
        actual.files.get(LAUNCHER) == Some(&launcher),
        "installed_launcher_drift",
    )?;

    let mut expected = probe_records(
        path,
        python,
        actual.lib64,
        &launcher,
        &manifest.sha256,
        &release.interpreter,
        stage,
    )?;
    if stage {
        let suffix = format!("-{}.whl", release.abi.tag);
        let dist = release.wheel.filename.strip_suffix(&suffix).unwrap();
        let record = format!("app/{}/{dist}.dist-info/RECORD", physical.display());
        let mut file = open_at(generation_fd, &record, READ, Mode::empty())?;
        actual.files.insert(record, native::file_row(&mut file)?);
    }
    expected.files.insert(LAUNCHER.into(), launcher);
    expected.files.insert(RELEASE.into(), manifest);
    for (name, row) in std::iter::once((format!("app/bin/{HELPER}"), &release.helper)).chain(
        release
            .wheels()
            .map(|wheel| (format!("runtime/{}", wheel.filename), &wheel.row)),
    ) {
        expected.files.insert(
            name,
            FileRow {
                mode: row.mode,
                bytes: row.bytes,
                sha256: row.sha256.clone(),
            },
        );
    }
    if actual.lib64 != expected.lib64 || actual.directories != expected.directories {
        return Err(Fault::refuse("installed_inventory_drift"));
    }
    for (name, row) in &expected.files {
        if actual.files.get(name).is_some_and(|actual| actual != row) {
            let code = if name.ends_with(".dist-info/RECORD") {
                "installed_record_mismatch"
            } else {
                "artifact_drift"
            };
            return Err(mismatch(code, name));
        }
    }
    if let Some(name) = actual
        .files
        .keys()
        .find(|name| !expected.files.contains_key(*name))
        .or_else(|| {
            expected
                .files
                .keys()
                .find(|name| !actual.files.contains_key(*name))
        })
    {
        return Err(mismatch("installed_inventory_drift", name));
    }
    Ok(actual)
}

fn stage(
    generation_fd: &File,
    path: &Path,
    release: &Release,
    bytes: &[u8],
    inputs: &Inputs,
) -> Result<Receipt> {
    fd::mkdirat(generation_fd, "runtime", PRIVATE)?;
    fd::mkdirat(generation_fd, "scratch", PRIVATE)?;
    let work = path.join("scratch");
    write_new(generation_fd, RELEASE, bytes)?;
    stage_file(
        &inputs.helper,
        generation_fd,
        "runtime/helper",
        &release.helper,
    )?;
    native::check_elf(
        &mut open_at(generation_fd, "runtime/helper", READ, Mode::empty())?,
        true,
    )?;
    for (wheel, source) in release.wheels().zip(&inputs.wheels) {
        stage_file(
            source,
            generation_fd,
            &format!("runtime/{}", wheel.filename),
            &wheel.row,
        )?;
    }
    let python = &inputs.python;
    let mut venv = interpreter(&python.file, &python.path, &work);
    if inputs.plain_seed {
        venv.args(["-IBS", "-c", VENV_WITHOUT_SEED_BYTECODE]);
    } else {
        venv.args(["-IBS", "-m", "venv", "--copies"]);
    }
    checked(venv.arg(path.join("app")), "venv_stage")?;
    let app_python = path.join(PYTHON);
    let mut app_binary = open_at(generation_fd, PYTHON, READ, Mode::empty())?;
    check_row(&mut app_binary, &release.interpreter, PYTHON)?;
    native::check_elf(&mut app_binary, true)?;
    let mut pip = command(&app_python, &work);
    pip.args([
        "-IB",
        "-m",
        "pip",
        "--isolated",
        "--disable-pip-version-check",
        "--no-cache-dir",
        "install",
        "--no-index",
        "--no-deps",
        "--no-compile",
        "--only-binary=:all:",
    ]);
    for wheel in release.wheels() {
        pip.arg(path.join("runtime").join(&wheel.filename));
    }
    checked(&mut pip, "wheel_stage")?;
    fd::renameat(
        generation_fd,
        "runtime/helper",
        generation_fd,
        format!("app/bin/{HELPER}"),
    )?;

    let mut console = open_at(
        generation_fd,
        "app/bin/.standpoint-launcher",
        NEW,
        Mode::RUSR | Mode::WUSR,
    )?;
    console.write_all(&launcher(path)?)?;
    fd::fchmod(&console, Mode::from_bits_truncate(0o755))?;
    drop(console);
    fd::renameat(
        generation_fd,
        "app/bin/.standpoint-launcher",
        generation_fd,
        LAUNCHER,
    )?;
    let mut before_import = check_inventory(generation_fd, path, release, bytes, python, true)?;
    checked(
        command(&app_python, &work).args([
            "-IB",
            "-m",
            "pip",
            "--isolated",
            "--disable-pip-version-check",
            "check",
        ]),
        "dependency_closure",
    )?;
    checked(
        command(&app_python, &work).args(["-IB", "-c",
            "from pathlib import Path; import sys, standpoint._native, standpoint.cli, standpoint.mcp; \
             root = Path(sys.executable).parent.parent; \
             assert Path(sys.prefix) == root and all(Path(m.__file__).resolve().is_relative_to(root) \
             for m in (standpoint, standpoint._native, standpoint.cli, standpoint.mcp))"]),
        "installed_import",
    )?;
    checked(
        command(&path.join("app/bin/standpoint-host"), &work)
            .env("PATH", "")
            .arg("--discover-viewer"),
        "resident_loader",
    )?;
    let passive = command(&path.join("app/bin").join(HELPER), &work).output()?;
    require(
        passive.status.code() == Some(2) && passive.stderr == b"missing_option: missing_option\n",
        "helper_loader",
    )?;
    fs::remove_dir_all(&work)?;

    let mut after_import = Inventory::default();
    inventory(generation_fd, "", &mut after_import, true)?;
    before_import.directories.remove("scratch");
    require(before_import == after_import, "installed_inventory_drift")?;
    let receipt = Receipt {
        schema: RECEIPT_SCHEMA.into(),
        revision: release.revision.clone(),
        prefix: path.into(),
        launcher: path.join(LAUNCHER),
        runtime_manifest_sha256: hex(&Sha256::digest(bytes)),
        files: after_import.files,
    };
    write_new(generation_fd, RECEIPT, &serde_json::to_vec(&receipt)?)?;
    generation_fd.sync_all()?;
    Ok(receipt)
}

fn install(
    prefix: &File,
    path: &Path,
    release: &Release,
    bytes: &[u8],
    inputs: &Inputs,
) -> Result<Receipt> {
    let previous = selection(prefix)?;
    if let Some(name) = &previous {
        reopen_verified(
            &open_at(prefix, name, READ | DIR, Mode::empty())?,
            &path.join(name),
            None,
            Some(&inputs.python),
        )?;
    } else {
        vacant_prefix(prefix)?;
    }
    let name = format!("gen-{}", token()?);
    let pending = format!(".activate-{name}");
    fd::mkdirat(prefix, &name, PRIVATE)?;
    let generation_fd = open_at(prefix, &name, READ | DIR, Mode::empty())?;
    let path_to_gen = path.join(&name);
    let mut linked = false;
    let before_rename: Result<Receipt> = (|| {
        let receipt = stage(&generation_fd, &path_to_gen, release, bytes, inputs)?;
        same_inode(prefix, &open_dir(path)?)?;
        let reopened = open_at(prefix, &name, READ | DIR, Mode::empty())?;
        same_inode(&generation_fd, &reopened)?;
        require(selection(prefix)? == previous, "activation_changed")?;
        prefix.sync_all()?;
        fd::symlinkat(&name, prefix, &pending)?;
        linked = true;
        fd::renameat(prefix, &pending, prefix, "current")?;
        Ok(receipt)
    })();
    let receipt = match before_rename {
        Ok(receipt) => receipt,
        Err(original) => {
            let cleanup = (|| -> Result<()> {
                if linked {
                    fd::unlinkat(prefix, &pending, AtFlags::empty())?;
                }
                same_inode(
                    &generation_fd,
                    &open_at(prefix, &name, READ | DIR, Mode::empty())?,
                )?;
                fs::remove_dir_all(
                    PathBuf::from(format!("/proc/self/fd/{}", prefix.as_raw_fd())).join(&name),
                )?;
                prefix.sync_all()?;
                Ok(())
            })();
            return Err(match cleanup {
                Ok(()) => original,
                Err(e) => Fault::cleanup(format!("{original}; {e}")),
            });
        }
    };
    if let Err(error) = prefix.sync_all() {
        let selected = selection(prefix)?;
        return Err(Fault::cleanup(format!(
            "activation sync failed for {name}; current={selected:?}: {error}"
        )));
    }
    Ok(receipt)
}

fn generation_name(name: &str) -> bool {
    name.strip_prefix("gen-")
        .is_some_and(|v| native::digest_form(v, 48))
}

fn owned_generations(prefix: &File, path: &Path, python: Option<&Interpreter>) -> Result<Removal> {
    let mut generations = BTreeMap::new();
    let mut entries = Dir::read_from(prefix)?;
    while let Some(entry) = entries.read() {
        let entry = entry?;
        let Some(name) = entry
            .file_name()
            .to_str()
            .ok()
            .filter(|n| generation_name(n))
        else {
            continue;
        };
        let stat = fd::statat(prefix, name, AtFlags::SYMLINK_NOFOLLOW)?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::Directory {
            continue;
        }
        let generation = open_at(prefix, name, READ | DIR, Mode::empty())?;
        reopen(&generation, &path.join(name), None, python)?;
        let mut owned = Inventory::default();
        inventory(&generation, "", &mut owned, false)?;
        match open_at(&generation, RECEIPT, READ, Mode::empty()) {
            Ok(mut receipt) => {
                owned
                    .files
                    .insert(RECEIPT.into(), native::file_row(&mut receipt)?);
            }
            Err(Errno::NOENT) => {}
            Err(e) => return Err(mismatch("unsafe_installed_entry", e)),
        }
        generations.insert(name.to_owned(), owned);
    }
    if let Some(name) = selection(prefix)? {
        require(
            generations.contains_key(&name),
            "foreign_activation_pointer",
        )?;
    }
    Ok(Removal {
        schema: UNINSTALL_SCHEMA.into(),
        prefix: path.into(),
        generations,
    })
}

/// Reads the removal recorded in the held uninstall marker, from its start.
fn recorded(marker: &File, path: &Path) -> Result<Removal> {
    let mut file = marker.try_clone()?;
    file.rewind()?;
    let bytes = native::input_bytes(
        file,
        16 << 20,
        "foreign_uninstall_marker",
        "install_record_too_large",
    )?;
    let removal: Removal =
        serde_json::from_slice(&bytes).map_err(|e| mismatch("foreign_uninstall_marker", e))?;
    require(
        removal.schema == UNINSTALL_SCHEMA
            && removal.prefix == path
            && removal.generations.iter().all(|(name, owned)| {
                generation_name(name)
                    && owned
                        .files
                        .keys()
                        .chain(owned.directories.keys())
                        .all(|p| relative(p))
            }),
        "foreign_uninstall_marker",
    )?;
    Ok(removal)
}

/// Holds the uninstall marker exclusively; `None` once it is gone.
fn marker_lock(prefix: &File) -> Result<Option<File>> {
    let open = || open_at(prefix, UNINSTALL, READ, Mode::empty());
    let marker = match open() {
        Err(Errno::NOENT) => return Ok(None),
        result => result.map_err(|e| mismatch("foreign_uninstall_marker", e))?,
    };
    let m = marker.metadata()?;
    require(
        m.is_file()
            && m.uid() == rustix::process::geteuid().as_raw()
            && m.nlink() == 1
            && m.mode() & 0o7777 == 0o600,
        "foreign_uninstall_marker",
    )?;
    fd::flock(&marker, FlockOperation::LockExclusive)?;
    match open() {
        Err(Errno::NOENT) => Ok(None),
        result => {
            same_inode(&marker, &result?)?;
            Ok(Some(marker))
        }
    }
}

fn gone(result: rustix::io::Result<()>) -> Result<()> {
    match result {
        Err(Errno::NOENT) => Ok(()),
        result => Ok(result?),
    }
}

/// Opens the parent of `rel` beneath `root` without following links; `None` once it is gone.
fn parent_at<'a>(root: &File, rel: &'a str) -> Result<Option<(File, &'a str)>> {
    let (dir, leaf) = rel.rsplit_once('/').unwrap_or((".", rel));
    match open_at(root, dir, READ | DIR, Mode::empty()) {
        Err(Errno::NOENT) => Ok(None),
        result => Ok(Some((
            result.map_err(|e| lookup_error("foreign_install_entry", rel, e))?,
            leaf,
        ))),
    }
}

fn remove_owned(generation: &File, rel: &str, row: &FileRow) -> Result<()> {
    let Some((parent, leaf)) = parent_at(generation, rel)? else {
        return Ok(());
    };
    let mut file = match open_at(&parent, leaf, READ, Mode::empty()) {
        Err(Errno::NOENT) => return Ok(()),
        result => result.map_err(|e| lookup_error("foreign_install_entry", rel, e))?,
    };
    check_row(&mut file, row, rel)?;
    let (m, stat) = (
        file.metadata()?,
        fd::statat(&parent, leaf, AtFlags::SYMLINK_NOFOLLOW)?,
    );
    require(
        m.dev() == stat.st_dev && m.ino() == stat.st_ino,
        "foreign_install_entry",
    )?;
    gone(fd::unlinkat(&parent, leaf, AtFlags::empty()))
}

fn remove_generation(prefix: &File, name: &str, owned: &Inventory) -> Result<Vec<String>> {
    let generation = match open_at(prefix, name, READ | DIR, Mode::empty()) {
        Err(Errno::NOENT) => return Ok(Vec::new()),
        result => result.map_err(|e| lookup_error("foreign_install_entry", name, e))?,
    };
    for (rel, row) in &owned.files {
        remove_owned(&generation, rel, row)?;
    }
    if owned.lib64
        && let Some((app, leaf)) = parent_at(&generation, "app/lib64")?
    {
        match fd::statat(&app, leaf, AtFlags::SYMLINK_NOFOLLOW) {
            Err(Errno::NOENT) => {}
            Ok(stat) if FileType::from_raw_mode(stat.st_mode) == FileType::Symlink => {
                check_lib64_link(&app)?;
                gone(fd::unlinkat(&app, leaf, AtFlags::empty()))?;
            }
            _ => return Err(mismatch("foreign_install_entry", "app/lib64")),
        }
    }
    let mut kept = Vec::new();
    let mut rmdir = |parent: &File, leaf: &str, label: String| -> Result<()> {
        match fd::unlinkat(parent, leaf, AtFlags::REMOVEDIR) {
            Ok(()) | Err(Errno::NOENT) => Ok(()),
            Err(Errno::NOTEMPTY | Errno::EXIST) => {
                kept.push(label);
                Ok(())
            }
            Err(e) => Err(lookup_error("foreign_install_entry", label, e)),
        }
    };
    let mut directories: Vec<&str> = owned.directories.keys().map(String::as_str).collect();
    directories.sort_by_key(|rel| std::cmp::Reverse(rel.matches('/').count()));
    for rel in directories {
        if let Some((parent, leaf)) = parent_at(&generation, rel)? {
            rmdir(&parent, leaf, format!("{name}/{rel}"))?;
        }
    }
    rmdir(prefix, name, name.into())?;
    Ok(kept)
}

fn uninstall(
    directory: &File,
    leaf: &OsStr,
    prefix: &File,
    lock: Option<File>,
    path: &Path,
    python: Option<&Interpreter>,
) -> Result<serde_json::Value> {
    // The marker is held from the moment it exists and the removal is read from that held
    // inode alone; without the lock it alone serialises.
    let (marker, removal) = match marker_lock(prefix)? {
        Some(marker) => {
            let removal = recorded(&marker, path)?;
            (marker, removal)
        }
        None => {
            require(lock.is_some(), "missing_activation")?;
            let removal = owned_generations(prefix, path, python)?;
            let bytes = serde_json::to_vec(&removal)?;
            publish_new(prefix, UNINSTALL, |file| file.write_all(&bytes))?;
            prefix.sync_all()?;
            let marker =
                marker_lock(prefix)?.ok_or_else(|| Fault::refuse("foreign_uninstall_marker"))?;
            (marker, removal)
        }
    };
    if let Some(name) = selection(prefix)? {
        require(
            removal.generations.contains_key(&name),
            "foreign_activation_pointer",
        )?;
        gone(fd::unlinkat(prefix, "current", AtFlags::empty()))?;
    }
    // An interrupted activation leaves `.activate-<generation>`. Only our own link to a
    // proved generation goes; every other pending name is foreign and kept.
    let uid = rustix::process::geteuid().as_raw();
    for name in removal.generations.keys() {
        let pending = format!(".activate-{name}");
        let stat = match fd::statat(prefix, &pending, AtFlags::SYMLINK_NOFOLLOW) {
            Err(Errno::NOENT) => continue,
            result => result?,
        };
        if FileType::from_raw_mode(stat.st_mode) == FileType::Symlink
            && stat.st_uid == uid
            && fd::readlinkat(prefix, &pending, Vec::new())?.to_bytes() == name.as_bytes()
        {
            gone(fd::unlinkat(prefix, &pending, AtFlags::empty()))?;
        }
    }
    prefix.sync_all()?;
    let mut kept = BTreeSet::new();
    for (name, owned) in &removal.generations {
        kept.extend(remove_generation(prefix, name, owned)?);
    }
    prefix.sync_all()?;
    // Teardown proceeds only while the held marker is still linked and still records this removal.
    same_inode(
        &marker,
        &open_at(prefix, UNINSTALL, READ, Mode::empty())
            .map_err(|e| mismatch("foreign_uninstall_marker", e))?,
    )?;
    require(
        recorded(&marker, path)? == removal,
        "foreign_uninstall_marker",
    )?;
    // The lock goes first: until the marker goes too, a rerun finishes from the marker alone.
    if let Some(lock) = &lock {
        same_inode(lock, &open_at(prefix, LOCK, READ, Mode::empty())?)?;
        fd::unlinkat(prefix, LOCK, AtFlags::empty())?;
        prefix.sync_all()?;
    }
    same_inode(&marker, &open_at(prefix, UNINSTALL, READ, Mode::empty())?)?;
    fd::unlinkat(prefix, UNINSTALL, AtFlags::empty())?;
    prefix.sync_all()?;
    same_inode(
        prefix,
        &open_at(directory, leaf, READ | DIR, Mode::empty())?,
    )?;
    match fd::unlinkat(directory, leaf, AtFlags::REMOVEDIR) {
        Ok(()) => {}
        Err(Errno::NOTEMPTY | Errno::EXIST) => {
            let mut entries = Dir::read_from(prefix)?;
            while let Some(entry) = entries.read() {
                let name = entry?.file_name().to_string_lossy().into_owned();
                if !matches!(name.as_str(), "." | "..") {
                    kept.insert(name);
                }
            }
        }
        Err(e) => return Err(e.into()),
    }
    directory.sync_all()?;
    Ok(serde_json::json!({
        "uninstalled": path,
        "generations": removal.generations.keys().collect::<Vec<_>>(),
        "kept": kept,
    }))
}

fn run() -> Result<()> {
    rustix::process::umask(Mode::from_bits_truncate(0o022));
    // Turn the installer file-size limit into an ordinary staging I/O error.
    // SAFETY: the handler performs no operations in signal context.
    unsafe { signal_hook::low_level::register(signal_hook::consts::SIGXFSZ, || {})? };
    let mut args = env::args_os().skip(1);
    let verb = match args.next().as_deref().and_then(OsStr::to_str) {
        Some("install") => Verb::Install,
        Some("verify") => Verb::Verify,
        Some("uninstall") => Verb::Uninstall,
        _ => return Err(Fault::refuse("expected_install_or_verify")),
    };
    let install_mode = verb == Verb::Install;
    let released = verb != Verb::Uninstall;
    let options = native::option_pairs(
        args,
        |key| match key.to_str() {
            Some("--prefix") => Some("prefix"),
            Some("--manifest") if released => Some("manifest"),
            Some("--manifest-sha256") if released => Some("pin"),
            Some("--python") => Some("python"),
            Some("--wheelhouse") if install_mode => Some("wheelhouse"),
            _ => None,
        },
        [
            "invalid_install_option",
            "missing_install_value",
            "duplicate_install_option",
        ],
    )?;
    let arg = |key| {
        options
            .get(key)
            .ok_or_else(|| mismatch("missing_install_option", key))
    };
    let path_arg = |key| -> Result<&Path> {
        let path = Path::new(arg(key)?);
        require(
            path.is_absolute()
                && !path
                    .as_os_str()
                    .as_bytes()
                    .iter()
                    .any(|b| b.is_ascii_control()),
            "invalid_install_path",
        )?;
        Ok(path)
    };
    let path = path_arg("prefix")?;
    // A newer installer removes older generations; install.sh pins its executed bytes.
    let mut release = if released {
        let manifest = path_arg("manifest")?;
        let pin = arg("pin")?
            .to_str()
            .filter(|s| native::digest_form(s, 64))
            .ok_or_else(|| Fault::refuse("invalid_release_pin"))?;
        let (source, manifest_leaf) = artifact_parent(manifest)?;
        let bytes = native::input_bytes(
            open_at(&source, manifest_leaf, READ, Mode::empty())
                .map_err(|e| artifact_error(manifest.display(), e))?,
            4 << 20,
            "artifact_unavailable",
            "install_record_too_large",
        )?;
        native::check_pin(&bytes, pin, "release_pin_mismatch")?;
        let release = Release::parse(&bytes, false)?;
        verify_installer(&release.installer)?;
        Some((source, pin, bytes, release))
    } else {
        None
    };

    // The installed venv copies the admitted interpreter; the manifest bytes keep their pin.
    let pinned_python = release.as_ref().map(|(.., r)| FileRow {
        mode: r.interpreter.mode,
        bytes: r.interpreter.bytes,
        sha256: r.interpreter.sha256.clone(),
    });
    let inputs = if let (true, Some((source, _, _, release))) = (install_mode, &mut release) {
        let root = path_arg("wheelhouse")?;
        let (wheel_parent, wheel_leaf) = artifact_parent(root)?;
        let wheelhouse = open_at(&wheel_parent, wheel_leaf, READ | DIR, Mode::empty())
            .map_err(|e| artifact_error(root.display(), e))?;
        let python = open_python(path_arg("python")?)?;
        let admission = check_python(&python, release, Path::new("/"))?;
        let plain_seed =
            release.dependencies_by_python.is_some() && !admission.tag.starts_with("cp312-");
        release.admit(admission)?;
        let helper = admit_file(source, HELPER, &release.helper)?;
        native::check_elf(&mut helper.try_clone()?, true)?;
        (&helper).rewind()?;
        let wheels = release
            .wheels()
            .map(|wheel| {
                let dir = if wheel.filename == release.wheel.filename {
                    &*source
                } else {
                    &wheelhouse
                };
                admit_file(dir, &wheel.filename, &wheel.row)
            })
            .collect::<Result<_>>()?;
        Some(Inputs {
            python,
            helper,
            wheels,
            plain_seed,
        })
    } else {
        None
    };
    let python = if !install_mode && options.contains_key("python") {
        Some(open_python(path_arg("python")?)?)
    } else {
        None
    };

    let parent = path
        .parent()
        .ok_or_else(|| Fault::refuse("invalid_prefix"))?;
    let leaf = path
        .file_name()
        .ok_or_else(|| Fault::refuse("invalid_prefix"))?;
    require(
        path.to_str()
            .and_then(|path| path.strip_prefix('/'))
            .is_some_and(|path| path.split('/').all(|part| !matches!(part, "" | "." | ".."))),
        "invalid_prefix",
    )?;
    let activation_error = |error| {
        if !install_mode && error == Errno::NOENT {
            Fault::refuse("missing_activation")
        } else {
            Fault::runtime(error)
        }
    };
    let directory = open_dir(parent).map_err(|error| {
        if matches!(error, Errno::LOOP | Errno::NOTDIR) {
            Fault::refuse("invalid_prefix")
        } else {
            let mut fault = activation_error(error);
            if error == Errno::NOENT {
                fault.detail =
                    "install prefix parent directory is missing; provide an existing parent".into();
            }
            fault
        }
    })?;
    let created_prefix = install_mode && create_prefix(&directory, leaf)?;
    let reopen_prefix = || open_at(&directory, leaf, READ | DIR, Mode::empty());
    let prefix = reopen_prefix().map_err(|e| match e {
        Errno::LOOP => Fault::refuse("invalid_prefix"),
        Errno::NOTDIR => mismatch(
            "private_prefix_required",
            "install prefix must be a directory owned by the current user with mode=0700",
        ),
        Errno::NOENT if !install_mode => mismatch(
            "missing_activation",
            "install prefix directory is missing; provide the existing install prefix",
        ),
        _ => activation_error(e),
    })?;
    private_dir(&prefix)?;
    let (lock, created_lock) = prefix_lock(&prefix, verb)?;
    same_inode(&prefix, &reopen_prefix()?)?;
    let Some((_, pin, bytes, release)) = &release else {
        let report = uninstall(&directory, leaf, &prefix, lock, path, python.as_ref())?;
        return writeln!(io::stdout().lock(), "{report}")
            .map_err(|e| Fault::cleanup(format!("uninstalled {}: {e}", path.display())));
    };
    // Install and verify always hold the writer lock.
    let lock = lock.ok_or_else(|| Fault::refuse("missing_activation"))?;
    let receipt = if let Some(inputs) = inputs {
        match install(&prefix, path, release, bytes, &inputs) {
            Err(error) if created_prefix && created_lock && selection(&prefix)?.is_none() => {
                let cleanup = (|| -> Result<()> {
                    same_inode(&prefix, &reopen_prefix()?)?;
                    vacant_prefix(&prefix)?;
                    same_inode(&lock, &open_at(&prefix, LOCK, READ, Mode::empty())?)?;
                    fd::unlinkat(&prefix, LOCK, AtFlags::empty())?;
                    fd::unlinkat(&directory, leaf, AtFlags::REMOVEDIR)?;
                    directory.sync_all()?;
                    Ok(())
                })();
                return Err(match cleanup {
                    Ok(()) => error,
                    Err(e) => Fault::cleanup(format!("{error}; {e}")),
                });
            }
            result => result?,
        }
    } else {
        let name = selection(&prefix)?.ok_or_else(|| Fault::refuse("missing_activation"))?;
        let generation_fd = open_at(&prefix, &name, READ | DIR, Mode::empty())?;
        let generation = path.join(name);
        reopen_verified(&generation_fd, &generation, Some(*pin), python.as_ref())?
    };
    let interpreter = if receipt.files.get(PYTHON) == pinned_python.as_ref() {
        "pinned"
    } else if release.abi.abi3_minimum().is_some() {
        "abi3"
    } else {
        "distro_patch"
    };
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{}", serde_json::json!({"revision": receipt.revision, "generation": receipt.prefix,
        "launcher": receipt.launcher, "runtime_manifest_sha256": receipt.runtime_manifest_sha256, "files": receipt.files.len(),
        "interpreter": interpreter}))
        .map_err(|e| Fault::cleanup(format!("selected {}: {e}", receipt.prefix.display())))?;
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("{error}");
        std::process::exit(error.rc.into());
    }
}

#[test]
fn prefix_creation_mode_is_owner_only() {
    assert_eq!(PRIVATE, Mode::RUSR | Mode::WUSR | Mode::XUSR);
}

#[test]
fn release_dependency_matrix_selects_only_pinned_interpreters() {
    use serde_json::{Value, json};

    let platlib = "lib/python3.12/site-packages";
    let dist = concat!("standpoint-", env!("CARGO_PKG_VERSION"));
    let row = FileRow {
        mode: 0o644,
        bytes: 0,
        sha256: "0".repeat(64),
    };
    let wheel = |tag: &str| json!({"filename": format!("numpy-2.0.0-{tag}-{tag}-linux_{ARCH}.whl"), "row": row});
    let manifest = |abi: &str, soabi: &str| {
        let tag = format!("cp312-{abi}-linux_{ARCH}");
        let suffix = format!(".{soabi}.so");
        let mut files = vec![json!({"path": "bin/standpoint-host", "row": row})];
        let member = |path: &str| json!({"path": format!("{platlib}/{path}"), "row": row});
        files.extend(PRODUCT_FILES.iter().copied().map(member));
        files.push(member(&format!("standpoint/_native{suffix}")));
        files.extend(
            ["METADATA", "WHEEL", "entry_points.txt"]
                .map(|name| member(&format!("{dist}.dist-info/{name}"))),
        );
        json!({
            "schema": "standpoint.native-release/v1",
            "revision": "0".repeat(40),
            "arch": ARCH,
            "abi": {"tag": tag, "soabi": soabi, "ext_suffix": suffix, "platlib": platlib},
            "interpreter": row, "installer": row, "helper": row,
            "wheel": {"filename": format!("{dist}-{tag}.whl"), "row": row},
            "dependencies": [wheel("cp312")],
            "dependencies_by_python": {"cp313": [wheel("cp313")], "cp314": [wheel("cp314")]},
            "files": files,
        })
    };
    let parse = |value: &Value| Release::parse(&serde_json::to_vec(value).unwrap(), false);
    let valid = manifest("abi3", "abi3");
    let admission = |minor| Admission {
        row: FileRow {
            mode: row.mode,
            bytes: row.bytes,
            sha256: row.sha256.clone(),
        },
        platlib: format!("lib/python3.{minor}/site-packages"),
        tag: format!("cp3{minor}-cp3{minor}-linux_{ARCH}"),
    };
    for (minor, expected) in [(12, "cp312"), (13, "cp313"), (14, "cp314")] {
        let mut release = parse(&valid).unwrap();
        release.admit(admission(minor)).unwrap();
        assert_eq!(release.dependencies.len(), 1);
        assert_eq!(
            release.dependencies[0].filename,
            wheel(expected)["filename"].as_str().unwrap()
        );
    }
    let refusal = parse(&valid).unwrap().admit(admission(15)).unwrap_err();
    assert_eq!(refusal.code, "dependency_wheels_unpinned");

    let invalid_inventory = |value: &Value, case: &str| {
        assert_eq!(
            parse(value).err().unwrap().code,
            "invalid_wheel_inventory",
            "{case}"
        );
    };
    for tag in ["cp313", "cp314"] {
        let mut invalid = valid.clone();
        invalid["dependencies_by_python"]
            .as_object_mut()
            .unwrap()
            .remove(tag);
        invalid_inventory(&invalid, tag);
    }
    let mut invalid = valid.clone();
    invalid["dependencies_by_python"]["cp31x"] = json!([wheel("cp31x")]);
    invalid_inventory(&invalid, "invalid interpreter key");

    for (case, field, replacement) in [
        (
            "wrong wheel count",
            "/dependencies_by_python/cp313",
            json!([]),
        ),
        (
            "wrong filename tag",
            "/dependencies_by_python/cp314",
            json!([wheel("cp315")]),
        ),
        (
            "duplicate filename",
            "/dependencies",
            json!([wheel("cp313")]),
        ),
    ] {
        let mut invalid = valid.clone();
        *invalid.pointer_mut(field).unwrap() = replacement;
        invalid_inventory(&invalid, case);
    }
    let soabi = format!("cpython-312-{ARCH}-linux-gnu");
    invalid_inventory(
        &manifest("cp312", &soabi),
        "interpreter-specific release ABI",
    );
}

#[test]
fn release_inventory_distinguishes_current_and_installed_legacy() {
    let platlib = "lib/python3.12/site-packages";
    let soabi = format!("cpython-312-{ARCH}-linux-gnu");
    let extension = format!("standpoint/_native.{soabi}.so");
    let tag = format!("cp312-cp312-linux_{ARCH}");
    let dist = concat!("standpoint-", env!("CARGO_PKG_VERSION"));
    let row = serde_json::json!({"mode": 420, "bytes": 0, "sha256": "0".repeat(64)});
    let member = |path| serde_json::json!({"path": path, "row": row});
    let product_member = |path: &str| member(format!("{platlib}/{path}"));
    let resident = member("bin/standpoint-host".into());
    let mut files = vec![resident.clone(), product_member(&extension)];
    files.extend(PRODUCT_FILES.iter().map(|path| product_member(path)));
    files.extend(
        ["METADATA", "WHEEL", "entry_points.txt"]
            .map(|path| product_member(&format!("{dist}.dist-info/{path}"))),
    );
    let manifest = |files: &[serde_json::Value]| {
        serde_json::to_vec(&serde_json::json!({
            "schema": "standpoint.native-release/v1",
            "revision": "0".repeat(40),
            "arch": ARCH,
            "abi": {"tag": tag, "soabi": soabi, "ext_suffix": format!(".{soabi}.so"), "platlib": platlib},
            "interpreter": row, "installer": row, "helper": row,
            "wheel": {"filename": format!("{dist}-{tag}.whl"), "row": row},
            "dependencies": [], "files": files,
        }))
        .unwrap()
    };
    let refusal = |files: &[serde_json::Value], legacy| {
        Release::parse(&manifest(files), legacy).err().unwrap().code
    };

    assert!(Release::parse(&manifest(&files), false).is_ok());
    for extra in [LEGACY_CATALOGUE, "unrelated.txt"] {
        let mut added = files.clone();
        added.push(product_member(extra));
        assert_eq!(
            refusal(&added, false),
            "invalid_product_inventory",
            "{extra}"
        );
    }
    files.retain(|file| file["path"] != format!("{platlib}/profiles/linux.json"));
    assert_eq!(refusal(&files, false), "missing_product_resource");

    let mut legacy = vec![resident, product_member(&extension)];
    legacy.extend(
        [
            "standpoint/__init__.py",
            "standpoint/cli.py",
            "standpoint/mcp.py",
            "Cargo.lock",
            "contracts/standpoint_l1.py",
            LEGACY_CATALOGUE,
            "LICENSE",
        ]
        .map(product_member),
    );
    assert!(Release::parse(&manifest(&legacy), true).is_ok());
    assert_eq!(refusal(&legacy, false), "missing_product_resource");
    legacy.pop();
    assert_eq!(refusal(&legacy, true), "missing_product_resource");
}

#[test]
fn python_refusals_name_the_required_cpython_tag() {
    let python = open_python(&fs::canonicalize("/usr/bin/python3").unwrap()).unwrap();
    let pinned = native::file_row(&mut python.file.try_clone().unwrap()).unwrap();
    let row = |sha256: &str| FileRow {
        mode: pinned.mode,
        bytes: pinned.bytes,
        sha256: sha256.into(),
    };
    let required = format!("cp30-cp30-linux_{ARCH}");
    let release = |interpreter| Release {
        schema: "standpoint.native-release/v1".into(),
        revision: "0".repeat(40),
        arch: ARCH.into(),
        abi: Abi {
            tag: required.clone(),
            soabi: format!("cpython-30-{ARCH}-linux-gnu"),
            ext_suffix: format!(".cpython-30-{ARCH}-linux-gnu.so"),
            platlib: "lib/python3.0/site-packages".into(),
        },
        interpreter,
        installer: row(""),
        helper: row(""),
        wheel: Wheel {
            filename: String::new(),
            row: row(""),
        },
        dependencies: Vec::new(),
        dependencies_by_python: None,
        files: Vec::new(),
    };
    let work = env::temp_dir();
    let refusal = |release: Release| check_python(&python, &release, &work).err().unwrap();

    // A different minor version is named by its ABI before any identity detail, also
    // when the mode matches and the production distro rule is consulted.
    let other = refusal(release(row(&"0".repeat(64))));
    assert_eq!(other.code, "python_abi_mismatch");
    let path = python.path.display();
    assert!(
        other.detail.starts_with("wheel cp30, found cp3"),
        "{}",
        other.detail
    );
    assert!(other.detail.contains(&format!(" ({path}); ")));
    assert!(other.detail.contains(&format!("CPython for {required};")));

    // Same ABI, different bytes: expected and found digests and the failed attribute.
    let mut same = release(FileRow {
        mode: pinned.mode ^ 0o100,
        ..row(&"0".repeat(64))
    });
    same.abi = probe_abi(&python.file, &python, &work).unwrap();
    let drift = check_python(&python, &same, &work).err().unwrap();
    assert_eq!(drift.code, "python_identity_mismatch");
    assert!(
        drift.detail.starts_with(&format!(
            "{path}: expected sha256 {} ({} bytes, mode {:04o}), found sha256 {} ({} bytes, mode {:04o}); \
             its mode {:04o} differs from the pinned {:04o}. Pass the release's pinned interpreter",
            "0".repeat(64),
            pinned.bytes,
            pinned.mode ^ 0o100,
            pinned.sha256,
            pinned.bytes,
            pinned.mode,
            pinned.mode,
            pinned.mode ^ 0o100,
        )),
        "{}",
        drift.detail
    );
    assert!(
        drift
            .detail
            .contains(&format!("dpkg-verified {DISTRO_PYTHON}"))
    );

    let abi = refusal(release(row(&pinned.sha256)));
    assert_eq!(abi.code, "wrong_python_abi");
    assert!(abi.detail.starts_with("observed cp3"), "{}", abi.detail);
    assert!(abi.detail.contains(&format!("-linux_{ARCH} (cpython-3")));
    assert!(abi.detail.contains(&format!("CPython for {required};")));
    assert!(abi.detail.contains("--python"));
    assert!(check_python(&python, &same, &work).is_err());
    same.interpreter = row(&pinned.sha256);
    assert_eq!(check_python(&python, &same, &work).unwrap().row, pinned);
}

#[test]
fn ubuntu_python_version_form() {
    for version in [
        "3.12.3-1ubuntu0.17",
        "3.12.10-2ubuntu1",
        "3.12.3-1ubuntu0.1.2",
    ] {
        assert!(ubuntu_312(version.as_bytes()), "{version}");
    }
    for version in [
        "3.12.3-1",
        "3.12.3-1ubuntu",
        "3.12.-1ubuntu1",
        "3.12.3-ubuntu1",
        "3.13.0-1ubuntu1",
        "3.12.3-1ubuntu1~",
        "3.12.3-1debian1",
        "",
    ] {
        assert!(!ubuntu_312(version.as_bytes()), "{version}");
    }
}

/// The bootstrap distro rule against this host's dpkg database; the production rule
/// applies it only to `amd64` (`distro_target`).
#[test]
fn distro_python_binds_dpkg_identity_path_and_bytes() {
    let Some(arch) = (match ARCH {
        "x86_64" => Some("amd64"),
        "aarch64" => Some("arm64"),
        _ => None,
    }) else {
        return;
    };
    let foreign = if arch == "amd64" { "arm64" } else { "amd64" };
    let Ok(python) = open_python(Path::new(DISTRO_PYTHON)) else {
        return;
    };
    let row = native::file_row(&mut python.file.try_clone().unwrap()).unwrap();
    let other = |error: std::result::Result<(), String>, needle: &str| {
        let reason = error.unwrap_err();
        assert!(reason.contains(needle), "{reason}");
    };
    other(distro_python(&python, &row, foreign), "is not installed");
    let changed = FileRow {
        sha256: "0".repeat(64),
        ..native::file_row(&mut python.file.try_clone().unwrap()).unwrap()
    };
    let installed = Command::new("/usr/bin/dpkg-query")
        .args(["-W", &format!("python3.12-minimal:{arch}")])
        .output()
        .is_ok_and(|out| out.status.success());
    if installed
        && fs::canonicalize("/usr/bin/python3").ok().as_deref() == Some(Path::new(DISTRO_PYTHON))
    {
        assert_eq!(distro_python(&python, &row, arch), Ok(()));
        other(
            distro_python(&python, &changed, arch),
            "changed during the check",
        );
    }
    let dir = env::temp_dir().join(format!("sp-distro-{}", token().unwrap()));
    fs::create_dir(&dir).unwrap();
    let copy = dir.join("python3.12");
    fs::copy(DISTRO_PYTHON, &copy).unwrap();
    let tampered = open_python(&copy).unwrap();
    let result = distro_python(&tampered, &row, arch);
    fs::remove_dir_all(&dir).unwrap();
    other(
        result,
        "only /usr/bin/python3.12 selected by /usr/bin/python3",
    );
}

/// `check_python_for` with this host's dpkg architecture and CPython ABI standing in for
/// the `amd64` `cp312` target, so every host exercises the full distro admission path.
#[test]
fn distro_admission_gates_abi_digest_and_untrusted_binaries() {
    use std::os::unix::fs::PermissionsExt;
    let Some(arch) = (match ARCH {
        "x86_64" => Some("amd64"),
        "aarch64" => Some("arm64"),
        _ => None,
    }) else {
        return;
    };
    let Ok(python) = open_python(Path::new(DISTRO_PYTHON)) else {
        return;
    };
    let work = env::temp_dir();
    let host = probe_abi(&python.file, &python, &work).unwrap();
    let actual = native::file_row(&mut python.file.try_clone().unwrap()).unwrap();
    let target = || {
        Some(DistroTarget {
            arch,
            tag: &host.tag,
            soabi: &host.soabi,
        })
    };
    let other_abi = || Abi {
        tag: format!("cp30-cp30-linux_{ARCH}"),
        soabi: format!("cpython-30-{ARCH}-linux-gnu"),
        ext_suffix: format!(".cpython-30-{ARCH}-linux-gnu.so"),
        platlib: "lib/python3.0/site-packages".into(),
    };
    let host_abi = || Abi {
        tag: host.tag.clone(),
        soabi: host.soabi.clone(),
        ext_suffix: host.ext_suffix.clone(),
        platlib: host.platlib.clone(),
    };
    let filler = || FileRow {
        mode: 0o644,
        bytes: 1,
        sha256: "1".repeat(64),
    };
    let release = |abi: Abi, interpreter: FileRow| Release {
        schema: "standpoint.native-release/v1".into(),
        revision: "0".repeat(40),
        arch: ARCH.into(),
        abi,
        interpreter,
        installer: filler(),
        helper: filler(),
        wheel: Wheel {
            filename: String::new(),
            row: filler(),
        },
        dependencies: Vec::new(),
        dependencies_by_python: None,
        files: Vec::new(),
    };
    let foreign = |of: &FileRow| FileRow {
        mode: of.mode,
        bytes: of.bytes,
        sha256: "0".repeat(64),
    };
    let check = |python: &Interpreter, release: &Release| {
        check_python_for(python, release, &work, target())
    };

    // The dpkg-verified distro CPython is admitted for its own ABI despite a foreign digest.
    let installed = Command::new("/usr/bin/dpkg-query")
        .args(["-W", &format!("python3.12-minimal:{arch}")])
        .output()
        .is_ok_and(|out| out.status.success());
    if installed
        && fs::canonicalize("/usr/bin/python3").ok().as_deref() == Some(Path::new(DISTRO_PYTHON))
    {
        assert_eq!(
            check(&python, &release(host_abi(), foreign(&actual)))
                .unwrap()
                .row,
            actual
        );
    }

    // Another wheel ABI never enters the distro rule: the refusal names both ABIs.
    let short = host.tag.split('-').next().unwrap();
    let other = check(&python, &release(other_abi(), foreign(&actual)))
        .err()
        .unwrap();
    assert_eq!(other.code, "python_abi_mismatch");
    assert!(
        other
            .detail
            .starts_with(&format!("wheel cp30, found {short} ({DISTRO_PYTHON}); ")),
        "{}",
        other.detail
    );

    // Same digest, different size: an identity refusal naming the size.
    let sized = FileRow {
        mode: actual.mode,
        bytes: actual.bytes + 1,
        sha256: actual.sha256.clone(),
    };
    let size = check(&python, &release(host_abi(), sized)).err().unwrap();
    assert_eq!(size.code, "python_identity_mismatch");
    assert!(
        size.detail.contains(&format!(
            "its size {} bytes differs from the pinned {} bytes under the same sha256",
            actual.bytes,
            actual.bytes + 1
        )),
        "{}",
        size.detail
    );

    // A copy others can write is never executed to name its ABI; a private copy is.
    let dir = work.join(format!("sp-distro-gate-{}", token().unwrap()));
    fs::create_dir(&dir).unwrap();
    let copy = dir.join("python3.12");
    fs::copy(DISTRO_PYTHON, &copy).unwrap();
    let outcome = |mode: u32| {
        fs::set_permissions(&copy, fs::Permissions::from_mode(mode)).unwrap();
        let tampered = open_python(&copy).unwrap();
        let row = native::file_row(&mut tampered.file.try_clone().unwrap()).unwrap();
        check(&tampered, &release(other_abi(), foreign(&row)))
            .err()
            .unwrap()
            .code
    };
    let (writable, private) = (outcome(0o777), outcome(0o755));
    fs::remove_dir_all(&dir).unwrap();
    assert_eq!(writable, "python_identity_mismatch");
    assert_eq!(private, "python_abi_mismatch");
}

/// An abi3 release admits any trusted CPython from its minimum version on and moves its
/// members into that interpreter's platlib; an older CPython, an interpreter others can
/// write and a legacy `cpXY-cpXY` release under a foreign digest still refuse.
#[test]
fn abi3_release_admits_trusted_newer_cpython() {
    use std::os::unix::fs::PermissionsExt;
    let Ok(python) = open_python(&fs::canonicalize("/usr/bin/python3").unwrap()) else {
        return;
    };
    let work = env::temp_dir();
    let host = probe_abi(&python.file, &python, &work).unwrap();
    let actual = || native::file_row(&mut python.file.try_clone().unwrap()).unwrap();
    let foreign = || FileRow {
        sha256: "0".repeat(64),
        ..actual()
    };
    let abi3 = |minimum: &str, platlib: &str| Abi {
        tag: format!("cp3{minimum}-abi3-linux_{ARCH}"),
        soabi: "abi3".into(),
        ext_suffix: ".abi3.so".into(),
        platlib: platlib.into(),
    };
    let release = |abi: Abi| Release {
        schema: "standpoint.native-release/v1".into(),
        revision: "0".repeat(40),
        arch: ARCH.into(),
        files: vec![
            Member {
                path: "bin/standpoint-host".into(),
                row: foreign(),
            },
            Member {
                path: format!("{}/standpoint/_native.abi3.so", abi.platlib),
                row: foreign(),
            },
        ],
        abi,
        interpreter: foreign(),
        installer: foreign(),
        helper: foreign(),
        wheel: Wheel {
            filename: String::new(),
            row: foreign(),
        },
        dependencies: Vec::new(),
        dependencies_by_python: None,
    };
    assert_eq!(abi3("12", "x").abi3_minimum(), Some(12));
    assert_eq!(abi3("11", "x").abi3_minimum(), None);
    assert_eq!(
        Abi {
            soabi: host.soabi.clone(),
            ..abi3("12", "x")
        }
        .abi3_minimum(),
        None
    );

    // The host CPython (3.12 or later) under a foreign pin and another platlib is admitted.
    let mut admitted = release(abi3("12", "lib/python3.12x/site-packages"));
    let admission = check_python(&python, &admitted, &work).unwrap();
    assert_eq!(
        (&admission.row, &admission.platlib),
        (&actual(), &host.platlib)
    );
    admitted.admit(admission).unwrap();
    assert_eq!(admitted.interpreter, actual());
    assert_eq!(admitted.abi.platlib, host.platlib);
    assert_eq!(
        admitted
            .files
            .iter()
            .map(|m| m.path.clone())
            .collect::<Vec<_>>(),
        [
            "bin/standpoint-host".to_owned(),
            format!("{}/standpoint/_native.abi3.so", host.platlib)
        ]
    );

    // Negative: a CPython older than the wheel minimum is refused by its ABI.
    let old = check_python(&python, &release(abi3("99", "lib")), &work)
        .err()
        .unwrap();
    assert_eq!(old.code, "python_abi_mismatch");
    let found = host.tag.split('-').next().unwrap();
    assert!(
        old.detail.starts_with(&format!(
            "wheel cp399-abi3 needs CPython 3.99 or later, found {found} ("
        )),
        "{}",
        old.detail
    );
    assert!(
        old.detail
            .contains("CPython 3.99 or later for cp399-abi3-linux_")
    );

    // Negative: a legacy (non-abi3) release of the host ABI still needs the exact pin.
    let legacy = Release {
        files: Vec::new(),
        ..release(Abi {
            tag: host.tag.clone(),
            soabi: host.soabi.clone(),
            ext_suffix: host.ext_suffix.clone(),
            platlib: host.platlib.clone(),
        })
    };
    let exact = check_python_for(&python, &legacy, &work, None)
        .err()
        .unwrap();
    assert_eq!(exact.code, "python_identity_mismatch");

    // Negative: a copy others can write is neither admitted nor probed.
    let dir = work.join(format!("sp-abi3-gate-{}", token().unwrap()));
    fs::create_dir(&dir).unwrap();
    let copy = dir.join("python3");
    fs::copy(&python.path, &copy).unwrap();
    fs::set_permissions(&copy, fs::Permissions::from_mode(0o777)).unwrap();
    let writable = open_python(&copy).unwrap();
    let refused = check_python(&writable, &release(abi3("12", "lib")), &work)
        .err()
        .unwrap();
    fs::remove_dir_all(&dir).unwrap();
    assert_eq!(refused.code, "python_identity_mismatch");
    assert!(
        refused
            .detail
            .contains("an abi3 release admits another CPython only")
    );
    assert!(refused.detail.contains("mode 0777"));
}

/// Install and bootstrap agree on abi3 admission: the pinned bytes under a private mode
/// are admitted and install as the 0755 venv copy, a pin whose size contradicts its digest
/// refuses first, and a probed CPython with ABI flags, on another platform or older than the
/// wheel minimum is refused by name.
#[test]
fn abi3_admission_parity_and_abi_refusals() {
    use std::os::unix::fs::PermissionsExt;
    let Ok(python) = open_python(&fs::canonicalize("/usr/bin/python3").unwrap()) else {
        return;
    };
    let work = env::temp_dir();
    let host = probe_abi(&python.file, &python, &work).unwrap();
    let pinned = || native::file_row(&mut python.file.try_clone().unwrap()).unwrap();
    let pinned_755 = || FileRow {
        mode: 0o755,
        ..pinned()
    };
    let abi3 = || Abi {
        tag: format!("cp312-abi3-linux_{ARCH}"),
        soabi: "abi3".into(),
        ext_suffix: ".abi3.so".into(),
        platlib: host.platlib.clone(),
    };
    let legacy_abi = || Abi {
        tag: host.tag.clone(),
        soabi: host.soabi.clone(),
        ext_suffix: host.ext_suffix.clone(),
        platlib: host.platlib.clone(),
    };
    let release = |abi: Abi, interpreter: FileRow| Release {
        schema: "standpoint.native-release/v1".into(),
        revision: "0".repeat(40),
        arch: ARCH.into(),
        files: Vec::new(),
        abi,
        interpreter,
        installer: pinned(),
        helper: pinned(),
        wheel: Wheel {
            filename: String::new(),
            row: pinned(),
        },
        dependencies: Vec::new(),
        dependencies_by_python: None,
    };

    // check_abi3 names the reason for each probed ABI.
    let wheel = release(abi3(), pinned());
    let probed = |tag: &str| Abi {
        tag: tag.to_owned(),
        ..legacy_abi()
    };
    let current = format!("cp314-cp314-linux_{ARCH}");
    assert!(check_abi3(&probed(&current), 12, &python, &wheel).is_ok());
    for (tag, code) in [
        (format!("cp314-cp314t-linux_{ARCH}"), "wrong_python_abi"),
        (format!("cp313-cp313d-linux_{ARCH}"), "wrong_python_abi"),
        ("cp314-cp314-linux_riscv64".to_owned(), "wrong_python_abi"),
        (
            "cp314-cp314-macosx_14_0_arm64".to_owned(),
            "wrong_python_abi",
        ),
        (format!("cp311-cp311-linux_{ARCH}"), "python_abi_mismatch"),
    ] {
        let refused = check_abi3(&probed(&tag), 12, &python, &wheel)
            .err()
            .unwrap();
        assert_eq!(refused.code, code, "{tag}");
        assert!(refused.detail.contains("cp312-abi3"), "{}", refused.detail);
    }

    // The pinned bytes copied under owner-only mode 0700 are admitted for abi3 and install
    // as the venv's 0755 copy of the same bytes.
    let dir = work.join(format!("sp-abi3-parity-{}", token().unwrap()));
    fs::create_dir(&dir).unwrap();
    let copy = dir.join("python3");
    fs::copy(&python.path, &copy).unwrap();
    fs::set_permissions(&copy, fs::Permissions::from_mode(0o700)).unwrap();
    let private = open_python(&copy).unwrap();
    let mut admitted = release(abi3(), pinned_755());
    let admission = check_python(&private, &admitted, &work);
    // Legacy contrast: the same private copy under the host's exact ABI needs the pinned mode.
    let legacy = check_python_for(&private, &release(legacy_abi(), pinned_755()), &work, None)
        .err()
        .unwrap();
    fs::remove_dir_all(&dir).unwrap();
    // A pin with the right digest and a contradicting size refuses before any trust rule.
    let corrupt = || FileRow {
        bytes: pinned().bytes + 1,
        ..pinned_755()
    };
    let corrupt_abi3 = check_python(&python, &release(abi3(), corrupt()), &work)
        .err()
        .unwrap();
    let corrupt_legacy = check_python_for(&python, &release(legacy_abi(), corrupt()), &work, None)
        .err()
        .unwrap();

    let admission = admission.unwrap();
    assert_eq!(admission.row.mode, 0o700);
    assert_eq!(
        (&admission.row.sha256, admission.row.bytes),
        (&pinned().sha256, pinned().bytes)
    );
    admitted.admit(admission).unwrap();
    assert_eq!(admitted.interpreter, pinned_755());
    assert_eq!(legacy.code, "python_identity_mismatch");
    assert!(
        legacy
            .detail
            .contains("its mode 0700 differs from the pinned 0755")
    );
    for refused in [corrupt_abi3, corrupt_legacy] {
        assert_eq!(refused.code, "python_identity_mismatch");
        assert!(
            refused.detail.contains("under the same sha256"),
            "{}",
            refused.detail
        );
    }
}
