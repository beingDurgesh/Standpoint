//! Resident-owned proposal identity, closed editor decisions and durable replay.
use crate::{Fault, Result, frame::digest, require, token};
use rustix::fs::{
    AtFlags, FallocateFlags, FlockOperation, Mode as FileMode, OFlags, RenameFlags, fallocate,
    flock, openat, renameat, renameat_with, statat, unlinkat,
};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    fs::File,
    io::Read,
    os::unix::fs::{FileExt, MetadataExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
};

#[path = "run_journal.rs"]
pub mod run_journal;
use run_journal::Spent;

/// Proposals in one history segment. A full, settled segment is closed and the
/// next proposal opens its successor.
const MAX_ENTRIES: usize = 32;
/// Closed segments that still answer with their terminals. The identities of
/// older ones stay spent.
const CLOSED_SEGMENTS: u32 = 32;
const MAX_JOURNAL_BYTES: usize = 512 * 1024;
/// More than one bounded proposal and its bounded terminal.
const ENTRY_ROOM: usize = 64 * 1024;
const MAX_FILES: usize = 4096;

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dx: Option<i16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dy: Option<i16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    from: Option<Point>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    to: Option<Point>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) hold: Option<Hold>,
}
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Point {
    pub(crate) x: u16,
    pub(crate) y: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Button {
    Left = 1,
    Middle,
    Right,
}

/// A motion by an amount, spread evenly over its own time or over the whole hold.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct By {
    pub(crate) dx: i16,
    pub(crate) dy: i16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) ms: Option<u16>,
}

/// One key or button that goes down and up inside a hold.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tap {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) button: Option<Button>,
    pub(crate) at: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) ms: Option<u16>,
}

impl Tap {
    /// When it goes down and when it is up again.
    pub(crate) fn span(&self) -> (u32, u32) {
        let at = u32::from(self.at);
        (at, at + u32::from(self.ms.unwrap_or(40)))
    }
}

/// Up to four keys and one mouse button held for `ms`, with one motion meanwhile.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hold {
    pub(crate) ms: u16,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) keys: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) button: Option<Button>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) by: Option<By>,
    #[serde(
        default,
        deserialize_with = "hold_path",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub(crate) path: Vec<Point>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) taps: Vec<Tap>,
}

fn hold_path<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Vec<Point>, D::Error> {
    let path = Vec::deserialize(d)?;
    if path.is_empty() {
        return Err(serde::de::Error::custom("empty hold path"));
    }
    Ok(path)
}

impl Hold {
    /// The keysym of one held or tapped key.
    pub(crate) fn key(name: &str) -> Result<u32> {
        require(name.chars().count() <= 16, "unsupported_key")?;
        let (keys, _) = chord(name).map_err(|_| Fault::refuse("unsupported_key"))?;
        let [key] = keys[..] else {
            return Err(Fault::refuse("unsupported_key"));
        };
        sendable(&keys, false)?;
        Ok(key)
    }

    pub(crate) fn check(&self) -> Result<()> {
        let time = |ms: u16| (1..=self.ms).contains(&ms);
        let keys = self.keys.iter().map(|name| Self::key(name));
        let keys = keys.collect::<Result<Vec<_>>>()?;
        let taps = self.taps.iter().map(|tap| {
            let key = tap.key.as_deref().map(Self::key).transpose()?;
            Ok(((key, tap.button), tap.span()))
        });
        let taps = taps.collect::<Result<Vec<_>>>()?;
        let tapped = |i: usize| {
            let ((key, button), (at, end)) = taps[i];
            key.is_some() != button.is_some()
                && self.taps[i].ms.is_none_or(time)
                && end <= u32::from(self.ms)
                // A held key or button is already down, and so is one that another tap still holds.
                && !key.is_some_and(|key| keys.contains(&key))
                && (button.is_none() || button != self.button)
                && taps[..i]
                    .iter()
                    .all(|(what, (from, to))| *what != (key, button) || at > *to || end < *from)
        };
        let moves = self.by.is_some() || !self.path.is_empty();
        require(
            (1..=2000).contains(&self.ms)
                && keys.len() <= 4
                && taps.len() <= 2
                && self.path.len() <= 16
                && (moves || self.button.is_some() || !keys.is_empty() || !taps.is_empty())
                && (self.by.is_none() || self.path.is_empty())
                && self.by.is_none_or(|by| {
                    (by.dx, by.dy) != (0, 0)
                        && (-4096..=4096).contains(&by.dx)
                        && (-4096..=4096).contains(&by.dy)
                        && by.ms.is_none_or(time)
                })
                && (0..keys.len()).all(|i| !keys[..i].contains(&keys[i]))
                && (0..taps.len()).all(tapped),
            "invalid_hold",
        )
    }

    /// Whether these keys can form a command of the browser itself.
    pub(crate) fn commands_browser(&self) -> bool {
        let keys: Vec<_> = self
            .keys
            .iter()
            .chain(self.taps.iter().filter_map(|tap| tap.key.as_ref()))
            .filter_map(|name| Self::key(name).ok())
            .collect();
        let modifier = |key: &u32| matches!(key, 0xffe1..=0xffee);
        keys.contains(&0xffc9)
            || keys.iter().any(|key| modifier(key) && *key != 0xffe1)
                && keys.iter().any(|key| !modifier(key))
    }
}

#[derive(Clone, Copy)]
pub(crate) enum PointerAction {
    Scroll((u16, u16), i16, i16),
    Drag((u16, u16), (u16, u16)),
    DoubleClick((u16, u16)),
    RightClick((u16, u16)),
}

impl PointerAction {
    pub(crate) fn destination(self) -> (u16, u16) {
        match self {
            Self::Drag(_, point)
            | Self::Scroll(point, _, _)
            | Self::DoubleClick(point)
            | Self::RightClick(point) => point,
        }
    }
}

pub(crate) fn valid_text(text: &str, allow_return: bool) -> bool {
    !text.is_empty()
        && text.len() <= 1024
        && text
            .chars()
            .all(|c| !c.is_control() || allow_return && c == '\n')
}

pub(crate) fn valid_visual_text(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 1024
        && text
            .chars()
            .all(|c| !c.is_control() || matches!(c, '\t' | '\n'))
}

/// How a key is written. contracts/wire.py admits the same words.
pub(crate) const KEY_FORM: &str = "one character or key name, after any of ctrl+, alt+, shift+ and super+, \
     like a, Return, ctrl+space, shift+F10 or ctrl+shift+Left";

/// The modifiers in the order that every chord takes.
const MODIFIERS: [(&str, u32); 4] = [
    ("ctrl", 0xffe3),
    ("alt", 0xffe9),
    ("shift", 0xffe1),
    ("super", 0xffeb),
];

/// X names from each keysym on. Any other key is written as its character or its keysym, `0x` first.
const KEY_NAMES: &[(u32, &str)] = &[
    (
        0x20,
        "space exclam quotedbl numbersign dollar percent ampersand apostrophe parenleft parenright \
         asterisk plus comma minus period slash",
    ),
    (0x2a, "multiply"),
    (0x3a, "colon semicolon less equal greater question at"),
    (
        0x5b,
        "bracketleft backslash bracketright asciicircum underscore grave",
    ),
    (0x7b, "braceleft bar braceright asciitilde"),
    (0xfe50, "dead_grave dead_acute dead_circumflex dead_tilde"),
    (0xfe57, "dead_diaeresis"),
    (0xff08, "backspace tab"),
    (0xff0d, "return"),
    (0xff0d, "enter"),
    (0xff13, "pause scroll_lock"),
    (0xff1b, "escape"),
    (0xff50, "home left up right down prior next end begin"),
    (0xff55, "pageup pagedown"),
    (0xff55, "page_up page_down"),
    (0xff61, "print"),
    (0xff63, "insert"),
    (0xff65, "undo redo menu find cancel help"),
    (0xff7f, "num_lock"),
    (0xff8d, "kp_enter"),
    (
        0xff95,
        "kp_home kp_left kp_up kp_right kp_down kp_prior kp_next kp_end kp_begin kp_insert \
         kp_delete",
    ),
    (
        0xffaa,
        "kp_multiply kp_add kp_separator kp_subtract kp_decimal kp_divide kp_0 kp_1 kp_2 kp_3 kp_4 \
         kp_5 kp_6 kp_7 kp_8 kp_9",
    ),
    (0xffbd, "kp_equal"),
    (0xffe3, "control"),
    (0xffe5, "caps_lock"),
    (0xffff, "delete"),
];

/// What is never sent, by reason, and whether that holds only in a browser.
const WITHHELD: &[(&str, bool, &[&str])] = &[
    (
        "closes_browser_window",
        true,
        &[
            "alt+f4",
            "ctrl+w",
            "ctrl+f4",
            "ctrl+shift+w",
            "ctrl+shift+q",
        ],
    ),
    (
        "opens_developer_tools",
        true,
        &["f12", "ctrl+shift+c", "ctrl+shift+i", "ctrl+shift+j"],
    ),
    // The session would lose sight of its own window.
    ("opens_browser_window", true, &["ctrl+n", "ctrl+shift+n"]),
    // The lock would outlive the call and change the text typed after it.
    ("locks_keyboard", false, &["caps_lock", "num_lock"]),
];

fn keysym(name: &str) -> Option<u32> {
    let mut chars = name.chars();
    if let (Some(c), None) = (chars.next(), chars.next()) {
        // Latin-1 characters are their own keysyms.
        return (!c.is_control()).then_some(match u32::from(c) {
            c @ 0..=0xff => c,
            c => 0x0100_0000 | c,
        });
    }
    if let Some(code) = name.strip_prefix("0x") {
        // Latin-1 has characters, which the refusals know.
        return u32::from_str_radix(code, 16)
            .ok()
            .filter(|code| *code > 0xff);
    }
    if let Some(n @ 1..=35) = name.strip_prefix('f').and_then(|n| n.parse::<u32>().ok()) {
        return Some(0xffbd + n);
    }
    let modifiers = MODIFIERS.iter().map(|(name, sym)| (*sym, *name));
    KEY_NAMES
        .iter()
        .copied()
        .chain(modifiers)
        .find_map(|(first, names)| {
            let at = names.split(' ').position(|known| known == name)?;
            Some(first + at as u32)
        })
}

/// The keysyms of a chord, modifiers first, and its name in that order and in lower case.
pub(crate) fn chord(name: &str) -> Result<(Vec<u32>, String)> {
    let name = name.to_lowercase();
    // The last plus of `ctrl++` is the key.
    let (held, key) = match name.strip_suffix("++") {
        Some(held) => (Some(held), "plus"),
        None if name == "+" => (None, "plus"),
        None => name
            .rsplit_once('+')
            .map_or((None, name.as_str()), |(held, key)| (Some(held), key)),
    };
    // One name for the key that ends a dialog.
    let key = if key == "esc" { "escape" } else { key };
    let parse = || {
        let mut held = held
            .into_iter()
            .flat_map(|held| held.split('+'))
            .map(|name| MODIFIERS.iter().position(|row| Some(row.1) == keysym(name)))
            .collect::<Option<Vec<_>>>()?;
        held.sort_unstable();
        let (names, mut keys): (Vec<_>, Vec<_>) = held.iter().map(|&i| MODIFIERS[i]).unzip();
        keys.push(keysym(key)?);
        let repeated = (1..keys.len()).any(|i| keys[..i].contains(&keys[i]));
        (!repeated).then(|| (keys, [&names[..], &[key]].concat().join("+")))
    };
    parse().ok_or_else(|| Fault::wire("unsupported_chord", "/", KEY_FORM))
}

/// Refuse what the one table withholds from a browser or from a program.
pub(crate) fn sendable(keys: &[u32], browser: bool) -> Result<()> {
    let row = WITHHELD.iter().find(|(_, only, chords)| {
        (browser || !only)
            && chords
                .iter()
                .any(|name| chord(name).is_ok_and(|(withheld, _)| withheld == keys))
    });
    row.map_or(Ok(()), |(reason, _, _)| Err(Fault::refuse(reason)))
}

impl Action {
    pub(crate) fn raster(&self) -> bool {
        matches!(
            self.kind.as_str(),
            "click_at"
                | "type_visible"
                | "key_visible"
                | "scroll"
                | "drag"
                | "double_click"
                | "right_click"
                | "hold"
        )
    }

    pub(crate) fn pointer_action(&self) -> Result<PointerAction> {
        let invalid = || Fault::refuse("invalid_pointer_gesture");
        require(
            self.element_id.is_none()
                && self.keysym.is_none()
                && self.text.is_none()
                && self.ms.is_none()
                && (self.kind == "scroll" || self.dx.is_none() && self.dy.is_none())
                && (self.kind == "drag" || self.from.is_none() && self.to.is_none()),
            "invalid_pointer_gesture",
        )?;
        Ok(match self.kind.as_str() {
            "scroll" => {
                let point = self.point().ok_or_else(invalid)?;
                let (dx, dy) = self.dx.zip(self.dy).ok_or_else(invalid)?;
                require(
                    (1..=16)
                        .contains(&(u32::from(dx.unsigned_abs()) + u32::from(dy.unsigned_abs()))),
                    "invalid_scroll_delta",
                )?;
                PointerAction::Scroll(point, dx, dy)
            }
            "drag" => {
                let (from, to) = self.from.zip(self.to).ok_or_else(invalid)?;
                require(
                    (1..=1024).contains(&from.x.abs_diff(to.x).max(from.y.abs_diff(to.y))),
                    "invalid_drag_path",
                )?;
                PointerAction::Drag((from.x, from.y), (to.x, to.y))
            }
            "double_click" => PointerAction::DoubleClick(self.point().ok_or_else(invalid)?),
            "right_click" => PointerAction::RightClick(self.point().ok_or_else(invalid)?),
            _ => return Err(invalid()),
        })
    }

    pub(crate) fn chord(&self) -> Result<Vec<u32>> {
        Ok(chord(self.keysym.as_deref().unwrap_or_default())?.0)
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
    pub(crate) fn raster_region(&self) -> Result<(u16, u16, u16, u16)> {
        let expectation = &self.decision.expectation;
        let r = expectation
            .region
            .as_ref()
            .filter(|r| expectation.kind == "changed_region" && r.w > 0 && r.h > 0)
            .ok_or_else(|| Fault::refuse("invalid_expectation_region"))?;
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
        if self.decision.action.raster() {
            require(
                m == Mode::Visual && self.decision.action.element_id.is_none(),
                "unsupported_action",
            )?;
            self.raster_region()?;
        }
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
        let pointed = match m {
            Mode::Visual => matches!(
                a.kind.as_str(),
                "click" | "click_at" | "scroll" | "double_click" | "right_click" | "hold"
            ),
            _ => a.kind == "guest_click",
        };
        require(
            (pointed || a.x.is_none() && a.y.is_none()) && a.mark_id.is_none(),
            "unsupported_coordinates",
        )?;
        require(
            matches!(a.kind.as_str(), "scroll" | "drag")
                || (a.dx.is_none() && a.dy.is_none() && a.from.is_none() && a.to.is_none()),
            "invalid_pointer_gesture",
        )?;
        require((a.kind == "hold") == a.hold.is_some(), "invalid_hold")?;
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
            "click" | "click_at" if m == Mode::Visual => {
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
            "type" | "type_visible" => require(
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
                            && if m == Mode::Visual && a.kind == "type_visible" {
                                valid_visual_text(s)
                            } else {
                                valid_text(s, true)
                            }
                    }),
                "invalid_text",
            )?,
            "scroll" | "drag" | "double_click" | "right_click" => {
                a.pointer_action()?;
            }
            "hold" if m == Mode::Visual => {
                require(
                    a.text.is_none()
                        && a.keysym.is_none()
                        && a.ms.is_none()
                        && (a.point().is_some() || a.x.is_none() && a.y.is_none()),
                    "invalid_hold",
                )?;
                a.hold.as_ref().expect("held input").check()?;
            }
            "copy" | "paste" if m == Mode::Visual => require(
                d.expectation.kind == "state_change"
                    && d.expectation.region.is_none()
                    && a.keysym.is_none()
                    && a.text.is_none()
                    && a.ms.is_none()
                    && a.element_id.is_none(),
                "invalid_clipboard_action",
            )?,
            "key" | "key_visible" => {
                require(
                    a.text.is_none()
                        && a.ms.is_none()
                        && (m == Mode::Visual
                            || a.keysym
                                .as_deref()
                                .is_some_and(|s| s.eq_ignore_ascii_case("ctrl+s"))),
                    "unsupported_chord",
                )?;
                let (keys, name) = chord(a.keysym.as_deref().unwrap_or_default())?;
                if a.kind == "key" && matches!(keys[..], [0xffe3, 0x63 | 0x76]) {
                    require(
                        d.expectation.kind == "state_change" && d.expectation.region.is_none(),
                        "invalid_clipboard_action",
                    )?;
                }
                a.keysym = Some(name);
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
    #[serde(default, skip_serializing_if = "first_segment")]
    segment: u32,
    #[serde(skip)]
    closed: Option<Closed>,
}
impl Entry {
    fn answer(&self, digest: &str) -> Result<Value> {
        require(self.digest == digest, "proposal_body_changed")?;
        Ok(self.terminal.clone().unwrap_or_else(
            || json!({"status":"unknown","reason":"intent_without_terminal","dispatch_count":null}),
        ))
    }
}
fn first_segment(segment: &u32) -> bool {
    *segment == 0
}

/// Read access to the segments behind a live history.
#[derive(Clone)]
struct Closed {
    dir: Arc<File>,
    spent: Arc<Mutex<Spent>>,
}
impl Closed {
    fn lookup(&self, run: &str, live: u32, id: &str, digest: &str) -> Result<Option<Value>> {
        let known = self
            .spent
            .lock()
            .map_err(|_| Fault::refuse("run_fenced"))?
            .contains(&self.dir, spent_proposal(run, id)?)?;
        if !known {
            return Ok(None);
        }
        for segment in (live.saturating_sub(CLOSED_SEGMENTS)..live).rev() {
            let Some((_, bytes)) = read_private(
                &self.dir,
                &history_name(run, Some(segment)),
                MAX_JOURNAL_BYTES,
            )?
            else {
                break;
            };
            let history: History = unseal(&bytes)?;
            require(
                history.run == run && history.segment()? == segment,
                "corrupt_journal",
            )?;
            if let Some(entry) = history.find(id) {
                return entry.answer(digest).map(Some);
            }
        }
        Err(Fault::refuse("proposal_retired"))
    }
}

/// The live segment has the history's own name. A closed one adds its ordinal.
fn history_name(run: &str, closed: Option<u32>) -> String {
    let key = digest(run.as_bytes());
    closed.map_or_else(
        || format!("act-{key}.json"),
        |segment| format!("act-{key}.{segment}.json"),
    )
}

fn spent_proposal(run: &str, id: &str) -> Result<u128> {
    run_journal::spent_id(&digest(&serde_json::to_vec(&("proposal", run, id))?))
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
        if let Some(entry) = self.find(id) {
            return entry.answer(digest).map(Some);
        }
        match self.entries.first() {
            Some(Entry {
                closed: Some(closed),
                segment,
                ..
            }) => closed.lookup(&self.run, *segment, id, digest),
            _ => Ok(None),
        }
    }
    fn find(&self, id: &str) -> Option<&Entry> {
        self.entries.iter().find(|e| e.proposal.proposal_id == id)
    }
    /// Every entry of one file belongs to the same segment.
    fn segment(&self) -> Result<u32> {
        let segment = self.entries.first().map_or(0, |e| e.segment);
        require(
            self.entries.iter().all(|e| e.segment == segment),
            "corrupt_journal",
        )?;
        Ok(segment)
    }
    fn full(&self) -> Result<bool> {
        Ok(self.entries.len() >= MAX_ENTRIES
            || serde_json::to_vec(self)?.len() > MAX_JOURNAL_BYTES - ENTRY_ROOM)
    }
    pub(crate) fn settled(&self) -> Result<()> {
        require(
            self.entries.iter().all(|e| {
                e.terminal.as_ref().is_some_and(|t| {
                    matches!(
                        t["status"].as_str(),
                        Some("settled" | "refused" | "unproved")
                    )
                })
            }),
            "run_fenced",
        )
    }
    pub fn admit(&mut self, proposal: &Proposal, digest: &str) -> Result<()> {
        // An open or uncertain entry keeps its fence, also in a full segment.
        self.settled()?;
        let (mut segment, closed) = self
            .entries
            .first()
            .map_or((0, None), |e| (e.segment, e.closed.clone()));
        if self.full()? {
            segment = segment
                .checked_add(1)
                .ok_or_else(|| Fault::refuse("proposal_limit"))?;
            // Ledger::write closes the durable copy before this one replaces it.
            self.entries.clear();
        }
        self.entries.push(Entry {
            proposal: proposal.clone(),
            digest: digest.into(),
            terminal: None,
            segment,
            closed,
        });
        Ok(())
    }
}
// The paired Lab can sample the resident's own syncs and fail the next
// segment allocation on the executing thread, including through Service.
#[cfg(test)]
thread_local! {
    static SEGMENT_FAULT: std::cell::Cell<Option<rustix::io::Errno>> = const { std::cell::Cell::new(None) };
    static AFTER_SYNC: std::cell::Cell<fn(&File, u64)> = const { std::cell::Cell::new(|_, _| {}) };
}

/// Lock the work directory inode, including services started on alternate socket names.
pub struct Ledger {
    dir: Arc<File>,
    path: PathBuf,
    // flock excludes other residents, not concurrent jobs in this one. Hold
    // this guard only over file transactions, never over native input.
    in_flight: Mutex<HashSet<String>>,
    // Always taken after in_flight, or alone by a history lookup.
    spent: Arc<Mutex<Spent>>,
    #[cfg(test)]
    before_sync: fn(&File) -> std::io::Result<()>,
}
impl Drop for Ledger {
    // A descriptor inherited by a forked child can outlive close until its
    // exec, so release the lock on the pinned descriptor, not by last close.
    fn drop(&mut self) {
        let _ = flock(&self.dir, FlockOperation::Unlock);
    }
}
impl Ledger {
    pub fn new(path: &Path) -> Result<Self> {
        let dir = Arc::new(File::from(
            rustix::fs::open(
                path,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                FileMode::empty(),
            )
            .map_err(Fault::runtime)?,
        ));
        flock(&dir, FlockOperation::NonBlockingLockExclusive)
            .map_err(|_| Fault::refuse("work_directory_busy"))?;
        Ok(Self {
            dir,
            path: path.into(),
            in_flight: Mutex::default(),
            spent: Arc::default(),
            #[cfg(test)]
            before_sync: |_| Ok(()),
        })
    }
    fn transaction(&self) -> Result<MutexGuard<'_, HashSet<String>>> {
        self.in_flight
            .lock()
            .map_err(|_| Fault::refuse("run_fenced"))
    }
    fn spent(&self) -> Result<MutexGuard<'_, Spent>> {
        self.spent.lock().map_err(|_| Fault::refuse("run_fenced"))
    }
    fn check_dir(&self) -> Result<()> {
        let m = self.dir.metadata()?;
        let p = std::fs::symlink_metadata(&self.path)?;
        require(
            p.is_dir()
                && (m.dev(), m.ino()) == (p.dev(), p.ino())
                && m.mode() & 0o777 == 0o700
                && m.uid() == rustix::process::getuid().as_raw(),
            "ledger_directory_changed",
        )
    }
    fn name(&self, run: &str) -> Result<String> {
        require(valid_id(run), "invalid_run")?;
        self.check_dir()?;
        Ok(history_name(run, None))
    }
    pub(crate) fn check_unused(&self, run: &str) -> Result<()> {
        self.require_absent(&self.name(run)?, "run_exists")
    }
    fn require_absent(&self, name: &str, occupied: &str) -> Result<()> {
        match statat(&self.dir, name, AtFlags::SYMLINK_NOFOLLOW) {
            Err(rustix::io::Errno::NOENT) => Ok(()),
            Ok(_) => Err(Fault::refuse(occupied)),
            Err(error) => Err(Fault::runtime(error)),
        }
    }
    pub fn read(&self, run: &str) -> Result<History> {
        let name = self.name(run)?;
        let mut history: History = self
            .read_record(&name)?
            .ok_or_else(|| Fault::refuse("journal_unavailable"))?;
        require(history.run == run, "corrupt_journal")?;
        history.segment()?;
        if let Some(first) = history.entries.first_mut() {
            first.closed = Some(Closed {
                dir: self.dir.clone(),
                spent: self.spent.clone(),
            });
        }
        Ok(history)
    }
    fn read_record<T: serde::de::DeserializeOwned + Serialize>(
        &self,
        name: &str,
    ) -> Result<Option<T>> {
        let Some((_, bytes)) = self.read_file(name)? else {
            return Ok(None);
        };
        Ok(Some(unseal(&bytes)?))
    }

    fn read_file(&self, name: &str) -> Result<Option<(File, Vec<u8>)>> {
        read_private(&self.dir, name, MAX_JOURNAL_BYTES)
    }
    /// Reserve directory entries. Under pressure the oldest finished runs that
    /// have already been reported give up theirs.
    fn reserve(&self, count: usize) -> Result<()> {
        loop {
            match self.reserve_files(count) {
                Err(full) if full.code == "journal_capacity" => {
                    if !self.retire_runs()? {
                        return Err(full);
                    }
                }
                other => return other,
            }
        }
    }
    fn reserve_files(&self, count: usize) -> Result<()> {
        let mut available = MAX_FILES;
        for entry in std::fs::read_dir(&self.path)? {
            entry?;
            require(available > count, "journal_capacity")?;
            available -= 1;
        }
        Ok(())
    }
    fn sync(&self, file: &File) -> Result<()> {
        #[cfg(test)]
        (self.before_sync)(file)?;
        #[cfg(test)]
        let start = std::time::Instant::now();
        file.sync_all()?;
        #[cfg(test)]
        AFTER_SYNC.get()(file, crate::frame::ns(start));
        Ok(())
    }
    pub fn write(&self, h: &History, create: bool) -> Result<()> {
        let _guard = self.transaction()?;
        let name = self.name(&h.run)?;
        require(h.entries.len() <= MAX_ENTRIES, "proposal_limit")?;
        let segment = h.segment()?;
        if let Some(intent) = h.entries.last().filter(|e| e.terminal.is_none()) {
            let id = spent_proposal(&h.run, &intent.proposal.proposal_id)?;
            require(!self.spent()?.contains(&self.dir, id)?, "proposal_retired")?;
        }
        if create {
            require(segment == 0, "journal_unavailable")?;
            self.reserve(1)?;
        } else {
            // A replacement may not silently mint a fresh, unreserved claim.
            statat(&self.dir, name.as_str(), AtFlags::SYMLINK_NOFOLLOW)
                .map_err(|_| Fault::refuse("journal_unavailable"))?;
        }
        let bytes = sealed(h)?;
        let opened = segment > 0 && h.entries.len() == 1 && self.close_segment(h, segment)?;
        self.install(&name, &bytes, create)?;
        if let Some(old) = segment.checked_sub(CLOSED_SEGMENTS + 1).filter(|_| opened) {
            // Its identities are already spent, so a leftover is only disk space.
            let _ = unlinkat(
                &self.dir,
                history_name(&h.run, Some(old)).as_str(),
                AtFlags::empty(),
            );
        }
        Ok(())
    }
    fn install(&self, name: &str, bytes: &[u8], create: bool) -> Result<()> {
        let mut stage = Stage::new(self, 0)?;
        let result = stage.install(name, bytes, create);
        stage.discard()?;
        result
    }
    /// Keep the full durable segment under its own name and spend its
    /// identities before `next` replaces it. A crash in between leaves the full
    /// segment live, and the same steps run again. False if `next` is already
    /// durable. The caller has sent nothing for the proposal that opens `next`,
    /// so a segment that cannot be closed is a refusal, never an uncertainty.
    fn close_segment(&self, next: &History, segment: u32) -> Result<bool> {
        let (_, bytes) = self
            .read_file(&history_name(&next.run, None))?
            .ok_or_else(|| Fault::refuse("journal_unavailable"))?;
        let full: History = unseal(&bytes)?;
        require(
            (&full.run, &full.host, &full.session) == (&next.run, &next.host, &next.session),
            "corrupt_journal",
        )?;
        if full.segment()? == segment {
            return Ok(false);
        }
        require(
            full.segment()?.checked_add(1) == Some(segment) && !full.entries.is_empty(),
            "corrupt_journal",
        )?;
        full.settled()?;
        let ids = full
            .entries
            .iter()
            .map(|e| spent_proposal(&full.run, &e.proposal.proposal_id))
            .collect::<Result<Vec<_>>>()?;
        // Two entries: the closed segment and, the first time, the spent file.
        self.reserve(2)
            .and_then(|()| self.install(&history_name(&full.run, Some(segment - 1)), &bytes, false))
            .and_then(|()| self.spent()?.record(self, &ids))
            .map_err(|cause| Fault {
                rc: 2,
                code: "proposal_limit".into(),
                detail: if cause.rc == 2 {
                    cause.code
                } else {
                    cause.detail
                },
            })?;
        Ok(true)
    }
}

fn read_private(dir: &File, name: &str, limit: usize) -> Result<Option<(File, Vec<u8>)>> {
    let file = match openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        FileMode::empty(),
    ) {
        Ok(fd) => File::from(fd),
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(_) => return Err(Fault::refuse("journal_unavailable")),
    };
    let m = file.metadata()?;
    require(
        m.is_file()
            && m.uid() == rustix::process::getuid().as_raw()
            && m.mode() & 0o777 == 0o600
            && m.nlink() == 1
            && m.len() <= limit as u64,
        "invalid_journal",
    )?;
    let mut bytes = Vec::with_capacity(m.len() as usize);
    (&file).take(limit as u64 + 1).read_to_end(&mut bytes)?;
    require(bytes.len() as u64 == m.len(), "corrupt_journal")?;
    dir.sync_all()?;
    Ok(Some((file, bytes)))
}

fn unseal<T: serde::de::DeserializeOwned + Serialize>(bytes: &[u8]) -> Result<T> {
    let (sha, value): (String, T) = serde_json::from_slice(bytes)?;
    require(
        sha == digest(&serde_json::to_vec(&value)?),
        "corrupt_journal",
    )?;
    Ok(value)
}

fn sealed(value: &impl Serialize) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(&(digest(&serde_json::to_vec(value)?), value))?;
    require(bytes.len() <= MAX_JOURNAL_BYTES, "journal_capacity")?;
    Ok(bytes)
}

/// A private inode prepared before publication. A run keeps a second one
/// reserved so even the last terminal can be written at the directory quota.
struct Stage<'a> {
    ledger: &'a Ledger,
    name: String,
    file: File,
    temporary: bool,
}

impl<'a> Stage<'a> {
    fn new(ledger: &'a Ledger, reserve: usize) -> Result<Self> {
        Self::at(ledger, format!(".stage-{}", token()?), reserve)
    }
    fn at(ledger: &'a Ledger, name: String, reserve: usize) -> Result<Self> {
        let file = File::from(openat(
            &ledger.dir,
            name.as_str(),
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            FileMode::RUSR | FileMode::WUSR,
        )?);
        let stage = Self {
            ledger,
            name,
            file,
            temporary: true,
        };
        if reserve > 0 {
            fallocate(&stage.file, FallocateFlags::KEEP_SIZE, 0, reserve as u64)?;
        }
        Ok(stage)
    }
    fn check_inode(&self) -> Result<()> {
        let named = statat(
            &self.ledger.dir,
            self.name.as_str(),
            AtFlags::SYMLINK_NOFOLLOW,
        )?;
        let pinned = self.file.metadata()?;
        require(
            (named.st_dev, named.st_ino) == (pinned.dev(), pinned.ino())
                && pinned.nlink() == 1
                && pinned.mode() & 0o777 == 0o600
                && pinned.uid() == rustix::process::getuid().as_raw(),
            "invalid_journal",
        )
    }
    fn discard(&mut self) -> Result<()> {
        if self.temporary {
            self.temporary = false;
            self.check_inode().map_err(Fault::cleanup)?;
            unlinkat(&self.ledger.dir, self.name.as_str(), AtFlags::empty())
                .map_err(Fault::cleanup)?;
        }
        Ok(())
    }
    fn prepare(&self, bytes: &[u8]) -> Result<()> {
        self.file.write_all_at(bytes, 0)?;
        if self.file.metadata()?.len() > bytes.len() as u64 {
            self.file.set_len(bytes.len() as u64)?;
        }
        self.ledger.sync(&self.file)?;
        self.check_inode()
    }
    fn install(&mut self, name: &str, bytes: &[u8], create: bool) -> Result<()> {
        self.prepare(bytes)?;
        let dir = &self.ledger.dir;
        if create {
            renameat_with(dir, self.name.as_str(), dir, name, RenameFlags::NOREPLACE).map_err(
                |e| match e {
                    rustix::io::Errno::EXIST => Fault::refuse("run_exists"),
                    _ => Fault::runtime(e),
                },
            )?;
        } else {
            renameat(dir, self.name.as_str(), dir, name)?;
        }
        self.temporary = false;
        self.name = name.into();
        self.ledger.sync(dir)
    }
}

impl Drop for Stage<'_> {
    fn drop(&mut self) {
        let _ = self.discard();
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn proposal(kind: &str, fields: Value, expectation: Value) -> Proposal {
        let mut action = json!({"kind":kind,"x":null,"y":null,"keysym":null,"text":null,"ms":null,"element_id":null,"mark_id":null});
        for (k, v) in fields.as_object().unwrap() {
            action[k] = v.clone();
        }
        let body = json!({"run":"run-1","proposal_id":"step-1","host":"h","session":"s","frame":"f","target":"f",
            "decision":{"schema":"cu.action/v1","observation":"o","action":action,"expectation":expectation,
                "confidence":0.5,"need_reasoning":null}});
        *Proposal::decode(&body.to_string()).unwrap()
    }

    #[test]
    fn normalize_explicit_raster_requires_a_closed_action_and_region() {
        let changed = json!({"kind":"changed_region","region":{"x":0,"y":0,"w":8,"h":8}});
        for (kind, fields) in [
            ("click_at", json!({"x":3,"y":4})),
            ("type_visible", json!({"text":"Hi\n"})),
            ("key_visible", json!({"keysym":"BackSpace"})),
        ] {
            let mut p = proposal(kind, fields, changed.clone());
            assert!(p.clone().normalize().is_err());
            let digest = p.normalize_visual().unwrap();
            assert_eq!(p.decision.action.kind, kind);
            assert_eq!(p.normalize_visual().unwrap(), digest);
            assert!(p.check_extent(4, 8).is_err());
        }
        for (kind, fields, expectation) in [
            ("click_at", json!({"x":3}), changed.clone()),
            (
                "click_at",
                json!({"x":3,"y":4,"element_id":"click-another-0"}),
                changed.clone(),
            ),
            (
                "type_visible",
                json!({"text":"Hi","x":0,"y":1}),
                changed.clone(),
            ),
            ("key_visible", json!({"keysym":"ctrl+ctrl+f4"}), changed),
            (
                "type_visible",
                json!({"text":"Hi"}),
                json!({"kind":"changed_region","region":null}),
            ),
            (
                "key_visible",
                json!({"keysym":"tab"}),
                json!({"kind":"none","region":{"x":0,"y":0,"w":1,"h":1}}),
            ),
            (
                "click_at",
                json!({"x":3,"y":4}),
                json!({"kind":"changed_region","region":{"x":0,"y":0,"w":0,"h":8}}),
            ),
        ] {
            assert!(
                proposal(kind, fields, expectation)
                    .normalize_visual()
                    .is_err(),
                "{kind}"
            );
        }
    }

    #[test]
    fn issue_32_semantic_enter_uses_return_keysym() {
        for (key, expected) in [
            ("Enter", &[0xff0d][..]),
            ("Ctrl+Enter", &[0xffe3, 0xff0d][..]),
        ] {
            let mut p = proposal(
                "key",
                json!({"keysym":key}),
                json!({"kind":"state_change","region":null}),
            );
            p.normalize_visual().unwrap();
            assert_eq!(p.decision.action.chord().unwrap(), expected, "{key}");
        }
    }
}
