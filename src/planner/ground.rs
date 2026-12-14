use super::{Json, unicode, valid_id};
use crate::{Fault, Result, require};
use serde_json::{Value, json};
use std::collections::HashSet;

pub(super) const FLAGS: [&str; 12] = [
    "busy", "checked", "current", "disabled", "expanded", "hidden", "pressed", "selected",
    "visible", "focused", "read", "acked",
];
const AX_FLAGS: [&str; 13] = [
    "busy",
    "checked",
    "current",
    "disabled",
    "expanded",
    "hidden",
    "pressed",
    "selected",
    "focused",
    "actionable",
    "visible",
    "enabled",
    "value_nonempty",
];
const DISABLED: usize = 3;
const HIDDEN: usize = 5;
const VISIBLE: usize = 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Rect(pub i64, pub i64, pub i64, pub i64);

impl Rect {
    pub fn parse(value: &Json, extent: (u16, u16)) -> Result<Self> {
        let invalid = || Fault::refuse("invalid_bounds");
        let v = ["x", "y", "w", "h"].map(|key| value.get(key).and_then(Json::i64));
        let [Some(x), Some(y), Some(w), Some(h)] = v else {
            return Err(invalid());
        };
        Self::checked(x, y, w, h, extent)
    }

    fn from_box(value: &Json, extent: (u16, u16)) -> Result<Self> {
        if let Some([x, y, w, h]) = value.array()
            && let (Some(x), Some(y), Some(w), Some(h)) = (x.i64(), y.i64(), w.i64(), h.i64())
        {
            return Self::checked(x, y, w, h, extent);
        }
        Self::parse(value, extent)
    }

    fn checked(x: i64, y: i64, w: i64, h: i64, (width, height): (u16, u16)) -> Result<Self> {
        require(
            x >= 0
                && y >= 0
                && x < i64::from(width)
                && y < i64::from(height)
                && w > 0
                && h > 0
                && w <= i64::from(width) - x
                && h <= i64::from(height) - y,
            "invalid_bounds",
        )?;
        Ok(Self(x, y, w, h))
    }

    pub fn center(self) -> (i64, i64) {
        (self.0 + self.2 / 2, self.1 + self.3 / 2)
    }

    pub fn contains(self, x: i64, y: i64) -> bool {
        x >= self.0 && x < self.0 + self.2 && y >= self.1 && y < self.1 + self.3
    }

    pub fn area(self) -> i64 {
        self.2 * self.3
    }

    pub fn intersection(self, other: Self) -> i64 {
        let width = (self.0 + self.2).min(other.0 + other.2) - self.0.max(other.0);
        let height = (self.1 + self.3).min(other.1 + other.3) - self.1.max(other.1);
        width.max(0) * height.max(0)
    }

    pub fn json(self) -> Json {
        Json::object([
            ("x", self.0.into()),
            ("y", self.1.into()),
            ("w", self.2.into()),
            ("h", self.3.into()),
        ])
    }
}

#[derive(Debug)]
pub(super) struct Target {
    pub id: String,
    pub name: String,
    pub rect: Option<Rect>,
    pub actionable: bool,
    pub flags: [Option<bool>; FLAGS.len()],
}

impl Target {
    pub fn eligible(&self) -> bool {
        self.actionable
            && self.flags[VISIBLE] == Some(true)
            && self.flags[DISABLED] != Some(true)
            && self.flags[HIDDEN] != Some(true)
    }
}

fn bool_flag(value: &Json) -> Option<bool> {
    match value {
        Json::Bool(value) => Some(*value),
        _ => None,
    }
}

fn flag(value: Option<&Json>) -> Option<bool> {
    match value? {
        Json::String(value) if value == "false" => Some(false),
        Json::String(value) if matches!(value.as_str(), "true" | "mixed") => Some(true),
        value => bool_flag(value),
    }
}

pub(super) fn lane_flags(states: Option<&Json>) -> [Option<bool>; FLAGS.len()] {
    FLAGS.map(|key| {
        states
            .and_then(|v| v.get(key))
            .map_or_else(|| (key == "visible").then_some(true), bool_flag)
    })
}

fn state(source: &Json) -> Result<[Option<bool>; FLAGS.len()]> {
    let container = |key| -> Result<Option<&Json>> {
        let value = source.get(key).filter(|v| **v != Json::Null);
        require(
            value.is_none_or(|v| v.fields().is_some()),
            "invalid_target_states",
        )?;
        Ok(value)
    };
    let states = container("states")?;
    let flags = container("state_flags")?;
    let props = container("props")?;
    let layout = if props.is_some() {
        &AX_FLAGS[..]
    } else {
        &FLAGS[..]
    };
    let word = source
        .get("state_word")
        .map(|w| {
            w.u64()
                .filter(|w| *w < (1 << layout.len()))
                .ok_or_else(|| Fault::refuse("invalid_state_word"))
        })
        .transpose()?;
    let bit = |key| {
        word.zip(layout.iter().position(|k| *k == key))
            .map(|(w, i)| w & (1 << i) != 0)
    };
    let reports = |key| {
        [Some(source), flags, states, props]
            .into_iter()
            .map(move |record| flag(record.and_then(|v| v.get(key))))
            .chain(std::iter::once(bit(key)))
    };
    let mut projected = FLAGS.map(|key| {
        if let Some(value) = source.get(key).and_then(bool_flag) {
            return Some(value);
        }
        if let Some(value) = flags
            .and_then(|v| v.get(key))
            .or_else(|| states.and_then(|v| v.get(key)))
        {
            return bool_flag(value);
        }
        bit(key)
            .or_else(|| {
                props
                    .and_then(|v| v.get(key))
                    .map(|v| flag(Some(v)) == Some(true))
            })
            .or_else(|| (key == "visible" && source.get(key).is_none()).then_some(true))
    });
    if reports("enabled").any(|v| v == Some(false)) || reports("disabled").any(|v| v == Some(true))
    {
        projected[DISABLED] = Some(true);
    }
    if reports("hidden").any(|v| v == Some(true)) {
        projected[HIDDEN] = Some(true);
    }
    if reports("visible").any(|v| v == Some(false)) {
        projected[VISIBLE] = Some(false);
    }
    Ok(projected)
}

fn target_name(value: &Json) -> &str {
    match value.get("accessible_name") {
        Some(Json::Null) => "",
        accessible => accessible
            .and_then(Json::text)
            .or_else(|| value.string("name"))
            .unwrap_or(""),
    }
}

/// Native target producers supply a stable per-surface id, a rectangle in full-frame
/// pixels (top-left origin), explicit booleans for actionability, visibility and
/// enabled state, and bounded display text. A CDP box exists only for a visible node.
pub(crate) fn fixture_targets(snapshot: &Value) -> Result<Vec<Value>> {
    let rows = snapshot["elements"]
        .as_array()
        .ok_or_else(|| Fault::refuse("invalid_ground_targets"))?;
    rows.iter()
        .map(|row| {
            let invalid = || Fault::refuse("invalid_ground_targets");
            let id = row["id"].as_str().ok_or_else(invalid)?;
            let role = row["role"].as_str().ok_or_else(invalid)?;
            let name = row["name"].as_str().ok_or_else(invalid)?;
            let states = row["states"].as_object().ok_or_else(invalid)?;
            // In CDP an absent disabled property reports null.
            Ok(json!({
                "id": id, "role": role, "name": name.trim(), "bbox": row["box"],
                "actionable": row["actionable"] == true || role == "switch",
                "states": {
                    "enabled": states.get("enabled") != Some(&Value::Bool(false)),
                    "visible": true, "focused": row["focused"] == true,
                    "checked": states.get("checked"), "expanded": states.get("expanded"),
                    "selected": states.get("selected"),
                },
                "value_len": row["value_len"],
                "purpose": (role == "combobox").then_some("form-choice"),
            }))
        })
        .collect()
}

pub(super) fn targets(values: &[Json], extent: (u16, u16)) -> Result<Vec<Target>> {
    values
        .iter()
        .map(|value| {
            let id = value
                .string("id")
                .filter(|id| valid_id(id))
                .ok_or_else(|| Fault::refuse("invalid_target"))?;
            let mut rect = None;
            for key in ["bbox_px", "bbox", "box"] {
                if let Some(v) = value.get(key).filter(|v| **v != Json::Null) {
                    let found = Rect::from_box(v, extent)?;
                    require(
                        rect.is_none_or(|previous| previous == found),
                        "inconsistent_target_bounds",
                    )?;
                    rect = Some(found);
                }
            }
            if ["x", "y", "w", "h"]
                .into_iter()
                .any(|key| value.get(key).is_some())
            {
                let found = Rect::parse(value, extent)?;
                require(
                    rect.is_none_or(|previous| previous == found),
                    "inconsistent_target_bounds",
                )?;
                rect = Some(found);
            }
            let actionable = match value.get("actionable") {
                None | Some(Json::Bool(true)) => true,
                Some(Json::Bool(false)) => false,
                _ => return Err(Fault::refuse("invalid_target")),
            };
            Ok(Target {
                id: id.into(),
                name: target_name(value).into(),
                rect,
                actionable,
                flags: state(value)?,
            })
        })
        .collect()
}

#[derive(Debug)]
pub(super) struct Mark {
    pub id: i64,
    pub rect: Rect,
    pub index: usize,
}

pub(super) fn marks(values: &[Json], extent: (u16, u16)) -> Result<Vec<Mark>> {
    let mut ids = HashSet::new();
    let mut out: Vec<_> = values
        .iter()
        .enumerate()
        .map(|(index, source)| {
            let id = source
                .get("id")
                .and_then(Json::i64)
                .filter(|id| (1..=24).contains(id) && ids.insert(*id))
                .ok_or_else(|| Fault::refuse("invalid_mark_id"))?;
            let rect = Rect::parse(source, extent)?;
            if let Some(bbox) = source.get("bbox") {
                require(
                    Rect::from_box(bbox, extent)? == rect,
                    "inconsistent_mark_bounds",
                )?;
            }
            Ok(Mark { id, rect, index })
        })
        .collect::<Result<_>>()?;
    out.sort_by_key(|mark| mark.id);
    Ok(out)
}

pub(super) fn raw_click(
    targets: &[Target],
    marks: &[Mark],
    observation: &str,
    x: i64,
    y: i64,
) -> Result<()> {
    require(
        !targets
            .iter()
            .filter(|e| e.actionable)
            .filter_map(|e| e.rect)
            .chain(marks.iter().map(|m| m.rect))
            .any(|b| b.contains(x, y)),
        "raw_click_covers_target",
    )?;
    let intent = unicode::fold(observation);
    require(
        !targets
            .iter()
            .filter(|e| e.actionable && e.rect.is_some())
            .any(|e| {
                let name = unicode::fold(&e.name);
                unicode::whole_word(&intent, &unicode::fold(&e.id))
                    || unicode::whole_word(&intent, &name)
                    || unicode::words(&name)
                        .any(|word| word.chars().count() >= 4 && unicode::whole_word(&intent, word))
            }),
        "raw_click_names_target",
    )
}
