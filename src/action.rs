//! Resident-owned proposal identity, closed editor decisions and durable replay.
use crate::{Fault, Result, frame::digest, require, token};
use rustix::fs::{
    AtFlags, FlockOperation, Mode as FileMode, OFlags, flock, openat, renameat, unlinkat,
};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};
use std::{
    fs::File,
    io::{Read, Write},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

fn nullable<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> std::result::Result<Option<T>, D::Error> {
    Option::deserialize(d)
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    schema: String,
    observation: String,
    pub action: Action,
    expectation: Expectation,
    confidence: f64,
    #[serde(deserialize_with = "nullable")]
    need_reasoning: Option<bool>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Expectation {
    kind: String,
    #[serde(deserialize_with = "nullable")]
    region: Option<Region>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Region {
    x: u16,
    y: u16,
    w: u16,
    h: u16,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Action {
    pub kind: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) x: Option<i32>,
    #[serde(deserialize_with = "nullable")]
    pub(crate) y: Option<i32>,
    #[serde(deserialize_with = "nullable")]
    pub(crate) keysym: Option<String>,
    #[serde(deserialize_with = "nullable")]
    pub text: Option<String>,
    #[serde(deserialize_with = "nullable")]
    pub ms: Option<u32>,
    #[serde(deserialize_with = "nullable")]
    pub element_id: Option<String>,
    #[serde(deserialize_with = "nullable")]
    mark_id: Option<i32>,
}
/// Chord names and their X keysyms.
const KEYSYMS: [(&str, u32); 16] = [
    ("ctrl", 0xffe3),
    ("shift", 0xffe1),
    ("home", 0xff50),
    ("end", 0xff57),
    ("left", 0xff51),
    ("right", 0xff53),
    ("up", 0xff52),
    ("down", 0xff54),
    ("backspace", 0xff08),
    ("delete", 0xffff),
    ("return", 0xff0d),
    ("tab", 0xff09),
    ("escape", 0xff1b),
    ("a", 0x61),
    ("o", 0x6f),
    ("s", 0x73),
];
impl Action {
    pub(crate) fn chord(&self) -> Result<Vec<u32>> {
        self.keysym
            .as_deref()
            .unwrap_or_default()
            .split('+')
            .map(|name| {
                KEYSYMS
                    .iter()
                    .find(|(known, _)| known.eq_ignore_ascii_case(name))
                    .map(|(_, sym)| *sym)
            })
            .collect::<Option<Vec<_>>>()
            .filter(|syms| syms.len() <= 8)
            .ok_or_else(|| Fault::refuse("unsupported_chord"))
    }
    pub(crate) fn point(&self) -> Option<(u16, u16)> {
        Some((u16::try_from(self.x?).ok()?, u16::try_from(self.y?).ok()?))
    }

    pub(crate) fn program_click_id(&self) -> Option<&str> {
        self.element_id
            .as_deref()
            .filter(|id| self.kind == "click" && id.starts_with("click-"))
    }
}
#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Editor,
    Browser,
    Visual,
}
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum FocusProgram {
    Dialog,
    Main,
}

fn present_focus<'de, D: Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<FocusProgram>, D::Error> {
    FocusProgram::deserialize(d).map(Some)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proposal {
    pub run: String,
    pub proposal_id: String,
    pub host: String,
    pub session: String,
    pub frame: String,
    pub target: String,
    pub decision: Decision,
    #[serde(
        default,
        deserialize_with = "present_focus",
        skip_serializing_if = "Option::is_none"
    )]
    pub(crate) focus_program: Option<FocusProgram>,
}
pub fn mono_ns() -> u64 {
    let now = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    now.tv_sec as u64 * 1_000_000_000 + now.tv_nsec as u64
}
impl Proposal {
    pub fn decode(body: &str) -> Result<Box<Self>> {
        require(body.len() <= 16 * 1024, "proposal_too_large")?;
        Ok(serde_json::from_str(body)?)
    }
    pub fn check_extent(&self, w: u16, h: u16) -> Result<()> {
        require(
            self.decision.expectation.region.as_ref().is_none_or(|r| {
                r.x.checked_add(r.w).is_some_and(|x| x <= w)
                    && r.y.checked_add(r.h).is_some_and(|y| y <= h)
            }),
            "invalid_expectation_region",
        )
    }
    pub(crate) fn guest_region(&self) -> Result<(u16, u16, u16, u16)> {
        let r = self
            .decision
            .expectation
            .region
            .as_ref()
            .ok_or_else(|| Fault::refuse("guest_region_required"))?;
        Ok((r.x, r.y, r.w, r.h))
    }
    /// The region a visual change is awaited in (whole frame when unset); `None` expects none.
    pub(crate) fn expected_change(&self, w: u16, h: u16) -> Option<(u16, u16, u16, u16)> {
        let e = &self.decision.expectation;
        (e.kind != "none").then(|| {
            e.region
                .as_ref()
                .map_or((0, 0, w, h), |r| (r.x, r.y, r.w, r.h))
        })
    }
    pub(crate) fn expects_state_change(&self) -> bool {
        let e = &self.decision.expectation;
        e.kind == "state_change" && e.region.is_none()
    }
    pub fn normalize(&mut self) -> Result<String> {
        self.normalize_for(Mode::Editor)
    }

    /// Coordinates, chords and text for an owned visual binding; the frame grant is the target.
    pub fn normalize_visual(&mut self) -> Result<String> {
        self.normalize_for(Mode::Visual)
    }

    /// The caller must still check the element against the binding's issued grant.
    pub fn normalize_browser_click(&mut self) -> Result<String> {
        require(self.decision.action.kind == "click", "unsupported_action")?;
        self.normalize_for(Mode::Browser)
    }

    fn normalize_for(&mut self, m: Mode) -> Result<String> {
        require(
            self.focus_program.is_none()
                || m == Mode::Visual
                    && self.expects_state_change()
                    && matches!(self.decision.action.kind.as_str(), "key" | "click"),
            "unsupported_action",
        )?;
        let d = &mut self.decision;
        require(
            d.schema == "cu.action/v1"
                && (0.0..=1.0).contains(&d.confidence)
                && matches!(
                    d.expectation.kind.as_str(),
                    "changed_region" | "state_change" | "none"
                )
                && (m != Mode::Visual
                    || d.expectation.kind != "changed_region"
                    || d.expectation.region.is_some())
                && d.expectation.region.as_ref().is_none_or(|r| {
                    r.w > 0
                        && r.h > 0
                        && r.x.checked_add(r.w).is_some()
                        && r.y.checked_add(r.h).is_some()
                }),
            "invalid_decision",
        )?;
        let a = &mut d.action;
        let pointed = if m == Mode::Visual {
            "click"
        } else {
            "guest_click"
        };
        require(
            (a.kind == pointed || a.x.is_none() && a.y.is_none()) && a.mark_id.is_none(),
            "unsupported_coordinates",
        )?;
        match a.kind.as_str() {
            "guest_click" | "guest_key" if m != Mode::Visual => {
                require(
                    d.expectation.kind == "changed_region"
                        && d.expectation.region.is_some()
                        && a.text.is_none()
                        && a.ms.is_none()
                        && a.element_id.is_none()
                        && if a.kind == "guest_click" {
                            a.x.is_some() && a.y.is_some() && a.keysym.is_none()
                        } else {
                            a.keysym.as_deref().is_some_and(|s| {
                                s.len() == 1 && (0x20..=0x7e).contains(&s.as_bytes()[0])
                            })
                        },
                    "invalid_guest_gesture",
                )?;
            }
            "click" if m == Mode::Browser => require(
                a.text.is_none()
                    && a.keysym.is_none()
                    && a.ms.is_none()
                    && a.element_id.as_deref().is_some_and(valid_id)
                    && d.expectation.kind == "state_change"
                    && d.expectation.region.is_none(),
                "invalid_browser_click",
            )?,
            "click" if m == Mode::Visual => {
                let target = match a.program_click_id() {
                    Some(id) => {
                        a.x.is_none()
                            && a.y.is_none()
                            && valid_id(id)
                            && self.focus_program.is_none()
                    }
                    None => a.point().is_some(),
                };
                require(
                    a.text.is_none() && a.keysym.is_none() && a.ms.is_none() && target,
                    "invalid_visual_click",
                )?;
            }
            "type" => require(
                a.keysym.is_none()
                    && a.ms.is_none()
                    && a.text.as_ref().is_some_and(|s| {
                        // A visual text may be whitespace alone; an editor edit must be observable.
                        let kept = if m == Mode::Visual {
                            s.as_str()
                        } else {
                            s.trim()
                        };
                        !kept.is_empty()
                            && s.len() <= 1024
                            && s.bytes().all(|b| b == b'\n' || (32..127).contains(&b))
                    }),
                "invalid_text",
            )?,
            "key" => {
                require(
                    a.text.is_none()
                        && a.ms.is_none()
                        && (m == Mode::Visual
                            || a.keysym
                                .as_deref()
                                .is_some_and(|s| s.eq_ignore_ascii_case("ctrl+s"))),
                    "unsupported_chord",
                )?;
                a.chord()?;
                a.keysym = a.keysym.as_deref().map(str::to_ascii_lowercase);
            }
            "wait" | "done" => require(
                a.text.is_none()
                    && a.keysym.is_none()
                    && a.element_id.is_none()
                    && if a.kind == "wait" {
                        a.ms.is_some_and(|ms| ms <= 1000)
                    } else {
                        a.ms.is_none()
                    },
                "invalid_control",
            )?,
            _ => return Err(Fault::refuse("unsupported_action")),
        }
        require(
            valid_id(&self.run) && valid_id(&self.proposal_id),
            "invalid_identifier",
        )?;
        Ok(digest(&serde_json::to_vec(self)?))
    }
}
pub fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub proposal: Proposal,
    pub digest: String,
    pub terminal: Option<Value>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct History {
    pub run: String,
    pub host: String,
    pub session: String,
    pub entries: Vec<Entry>,
}
impl History {
    pub fn lookup(&self, id: &str, digest: &str) -> Result<Option<Value>> {
        let Some(e) = self.entries.iter().find(|e| e.proposal.proposal_id == id) else {
            return Ok(None);
        };
        require(e.digest == digest, "proposal_body_changed")?;
        Ok(Some(e.terminal.clone().unwrap_or_else(
            || json!({"status":"unknown","reason":"intent_without_terminal","dispatch_count":null}),
        )))
    }
    pub(crate) fn settled(&self) -> Result<()> {
        require(
            self.entries.iter().all(|e| {
                e.terminal
                    .as_ref()
                    .is_some_and(|t| matches!(t["status"].as_str(), Some("settled" | "refused")))
            }),
            "run_fenced",
        )
    }
    pub fn admit(&mut self, proposal: &Proposal, digest: &str) -> Result<()> {
        require(self.entries.len() < 32, "proposal_limit")?;
        self.settled()?;
        self.entries.push(Entry {
            proposal: proposal.clone(),
            digest: digest.into(),
            terminal: None,
        });
        Ok(())
    }
}
/// Lock the work directory inode, including services started on alternate socket names.
pub struct Ledger {
    dir: File,
    path: PathBuf,
}
impl Ledger {
    pub fn new(path: &Path) -> Result<Self> {
        let dir = File::from(
            rustix::fs::open(
                path,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                FileMode::empty(),
            )
            .map_err(Fault::runtime)?,
        );
        flock(&dir, FlockOperation::NonBlockingLockExclusive)
            .map_err(|_| Fault::refuse("work_directory_busy"))?;
        Ok(Self {
            dir,
            path: path.into(),
        })
    }
    fn name(&self, run: &str) -> Result<String> {
        require(valid_id(run), "invalid_run")?;
        let m = self.dir.metadata()?;
        let p = std::fs::symlink_metadata(&self.path)?;
        require(
            p.is_dir()
                && (m.dev(), m.ino()) == (p.dev(), p.ino())
                && m.mode() & 0o777 == 0o700
                && m.uid() == rustix::process::getuid().as_raw(),
            "ledger_directory_changed",
        )?;
        Ok(format!("act-{}.json", digest(run.as_bytes())))
    }
    pub(crate) fn check_unused(&self, run: &str) -> Result<()> {
        let name = self.name(run)?;
        match rustix::fs::statat(&self.dir, &*name, AtFlags::SYMLINK_NOFOLLOW) {
            Err(rustix::io::Errno::NOENT) => Ok(()),
            Ok(_) => Err(Fault::refuse("run_exists")),
            Err(error) => Err(Fault::runtime(error)),
        }
    }
    pub fn read(&self, run: &str) -> Result<History> {
        let name = self.name(run)?;
        let file = File::from(
            openat(
                &self.dir,
                &*name,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                FileMode::empty(),
            )
            .map_err(|_| Fault::refuse("journal_unavailable"))?,
        );
        let m = file.metadata()?;
        require(
            m.is_file()
                && m.uid() == rustix::process::getuid().as_raw()
                && m.mode() & 0o777 == 0o600
                && m.nlink() == 1
                && m.len() <= 524288,
            "invalid_journal",
        )?;
        let mut bytes = Vec::new();
        file.take(524289).read_to_end(&mut bytes)?;
        let (sha, history): (String, History) = serde_json::from_slice(&bytes)?;
        require(
            bytes.len() as u64 == m.len()
                && history.run == run
                && sha == digest(&serde_json::to_vec(&history)?),
            "corrupt_journal",
        )?;
        self.dir.sync_all()?;
        Ok(history)
    }
    pub fn write(&self, h: &History, create: bool) -> Result<()> {
        let name = self.name(&h.run)?;
        if create {
            require(
                std::fs::read_dir(&self.path)?.take(4097).count() < 4096,
                "journal_capacity",
            )?;
        }
        let tmp = format!(".stage-{}", token()?);
        let bytes = serde_json::to_vec(&(digest(&serde_json::to_vec(h)?), h))?;
        require(bytes.len() <= 524288, "journal_capacity")?;
        let mut file = File::from(
            openat(
                &self.dir,
                &*tmp,
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                FileMode::RUSR | FileMode::WUSR,
            )
            .map_err(Fault::runtime)?,
        );
        let result = (|| -> Result<()> {
            file.write_all(&bytes)?;
            file.sync_all()?;
            if create {
                rustix::fs::renameat_with(
                    &self.dir,
                    &*tmp,
                    &self.dir,
                    &*name,
                    rustix::fs::RenameFlags::NOREPLACE,
                )
                .map_err(|e| {
                    if e == rustix::io::Errno::EXIST {
                        Fault::refuse("run_exists")
                    } else {
                        Fault::runtime(e)
                    }
                })?;
            } else {
                renameat(&self.dir, &*tmp, &self.dir, &*name).map_err(Fault::runtime)?;
            }
            Ok(())
        })();
        if result.is_err() {
            unlinkat(&self.dir, &*tmp, AtFlags::empty()).map_err(Fault::cleanup)?;
        }
        result?;
        self.dir.sync_all()?;
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    fn proposal(kind: &str, fields: Value, expectation: Value) -> Proposal {
        let mut action = json!({"kind":kind,"x":null,"y":null,"keysym":null,"text":null,"ms":null,"element_id":null,"mark_id":null});
        for (k, v) in fields.as_object().unwrap() {
            action[k] = v.clone();
        }
        let body = json!({"run":"run-1","proposal_id":"step-1","host":"h","session":"s","frame":"f","target":"f",
            "decision":{"schema":"cu.action/v1","observation":"o","action":action,"expectation":expectation,
                "confidence":0.5,"need_reasoning":null}});
        *Proposal::decode(&body.to_string()).unwrap()
    }
    fn visual(kind: &str, fields: Value) -> Result<String> {
        proposal(kind, fields, json!({"kind":"state_change","region":null})).normalize_visual()
    }
    fn refused(r: Result<String>) -> String {
        r.unwrap_err().code
    }

    #[test]
    fn normalize_visual_table() {
        for (kind, fields) in [
            ("click", json!({"x":0,"y":767,"element_id":"e3"})),
            ("key", json!({"keysym":"ctrl+shift+home"})),
            ("key", json!({"keysym":"BackSpace"})),
            ("type", json!({"text":"Approved\n"})),
            ("type", json!({"text":" "})),
            ("wait", json!({"ms":1000})),
            ("done", json!({})),
        ] {
            visual(kind, fields).unwrap();
        }
        let region = json!({"kind":"changed_region","region":{"x":0,"y":0,"w":4,"h":4}});
        proposal("click", json!({"x":1,"y":1}), region)
            .normalize_visual()
            .unwrap();
        for (kind, fields, code) in [
            ("key", json!({"keysym":"super"}), "unsupported_chord"),
            ("key", json!({"keysym":"ctrl+f4"}), "unsupported_chord"),
            ("key", json!({"keysym":"ctrl++s"}), "unsupported_chord"),
            (
                "key",
                json!({"keysym":"a+o+s+a+o+s+a+o+s"}),
                "unsupported_chord",
            ),
            ("type", json!({"text":""}), "invalid_text"),
            ("type", json!({"text":"x".repeat(1025)}), "invalid_text"),
            ("type", json!({"text":"café"}), "invalid_text"),
            ("type", json!({"text":"a\tb"}), "invalid_text"),
            ("click", json!({"element_id":"e3"}), "invalid_visual_click"),
            ("click", json!({"x":-1,"y":0}), "invalid_visual_click"),
            (
                "click",
                json!({"x":1,"y":1,"text":"a"}),
                "invalid_visual_click",
            ),
            (
                "guest_click",
                json!({"x":1,"y":1}),
                "unsupported_coordinates",
            ),
            ("guest_key", json!({"keysym":"a"}), "unsupported_action"),
            (
                "click",
                json!({"x":1,"y":1,"mark_id":2}),
                "unsupported_coordinates",
            ),
            ("wait", json!({"ms":1001}), "invalid_control"),
            ("scroll", json!({}), "unsupported_action"),
        ] {
            assert_eq!(refused(visual(kind, fields)), code, "{kind}");
        }
        let unbounded = json!({"kind":"changed_region","region":null});
        let p = proposal("click", json!({"x":1,"y":1}), unbounded);
        assert_eq!(refused(p.clone().normalize_visual()), "invalid_decision");

        // The editor route keeps its closed verbs.
        let key = |s: &str| {
            proposal(
                "key",
                json!({"keysym":s}),
                json!({"kind":"none","region":null}),
            )
        };
        assert_eq!(
            refused(key("ctrl+shift+home").normalize()),
            "unsupported_chord"
        );
        let mut save = key("Ctrl+S");
        save.normalize().unwrap();
        assert_eq!(save.decision.action.keysym.as_deref(), Some("ctrl+s"));
        let click = proposal(
            "click",
            json!({"x":1,"y":1}),
            json!({"kind":"none","region":null}),
        );
        assert_eq!(
            refused(click.clone().normalize()),
            "unsupported_coordinates"
        );
        assert_eq!(
            refused(click.clone().normalize_browser_click()),
            "unsupported_coordinates"
        );

        // Rejoin relies on equal bodies giving equal digests.
        let digest = |fields: Value| visual("key", fields).unwrap();
        assert_eq!(
            digest(json!({"keysym":"Ctrl+Shift+Home"})),
            digest(json!({"keysym":"ctrl+shift+home"}))
        );
        assert_ne!(
            digest(json!({"keysym":"ctrl+home"})),
            digest(json!({"keysym":"ctrl+end"}))
        );
        assert_eq!(
            visual("click", json!({"x":3,"y":4})).unwrap(),
            visual("click", json!({"x":3,"y":4})).unwrap()
        );
    }
}
