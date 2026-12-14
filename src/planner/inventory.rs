use super::{
    Choice, Json, Observation,
    ground::{FLAGS, Mark, Rect, Target, lane_flags},
    json::dump,
    privacy, unicode,
};
use crate::{Fault, Result, frame, require};
use std::collections::{BTreeMap, HashMap, HashSet};

const SCHEMA: &str = "vqa.element-table/v1";
const MAX_ROWS: usize = 30;
const MAX_BYTES: usize = 1200;
const MAX_SEB_TARGETS: usize = 19;
const MAX_RECENCY: usize = 15;
const ABSTAIN: &str = "No safely grounded visible option; hand off for reasoning.";
const INPUTS: &[&str] = &[
    "textbox",
    "searchbox",
    "combobox",
    "input",
    "textarea",
    "password",
];
const ACTIONS: &[&str] = &[
    "click", "type", "key", "scroll", "select", "toggle", "focus",
];
const BLOCKED: &[&str] = &[
    "upgrade",
    "mejorar",
    "plan",
    "billing",
    "facturacion",
    "facturación",
    "try pro",
    "subscribe",
    "suscribirse",
    "account",
    "cuenta",
    "settings",
    "ajustes",
    "configuracion",
    "configuración",
    "logout",
    "log out",
    "cerrar sesion",
    "cerrar sesión",
];

pub(super) struct Inventory {
    pub elements: Vec<Json>,
    pub table: Json,
    pub recency: Vec<Json>,
    pub published_ids: HashSet<String>,
    pub sha256: String,
}

/// Project the fitted lane to records with exactly one eligible, bounded target.
/// The legacy table and its receipt retain their original encoding.
pub(super) fn public_records(
    elements: &[Json],
    targets: &[Target],
) -> Result<(serde_json::Value, HashSet<String>)> {
    let mut counts = HashMap::new();
    for target in targets {
        *counts.entry(target.id.as_str()).or_insert(0) += 1;
    }
    let publishable: HashSet<_> = targets
        .iter()
        .filter(|t| t.rect.is_some() && t.eligible() && counts[t.id.as_str()] == 1)
        .map(|t| t.id.as_str())
        .collect();
    let mut ids = HashSet::new();
    let records = elements
        .iter()
        .filter_map(|row| {
            let id = row.string("id").filter(|id| publishable.contains(id))?;
            ids.insert(id.to_owned()).then(|| row.clone())
        })
        .collect();
    let mut records = serde_json::to_value(privacy::project(Json::Array(records)))?;
    records.sort_all_objects();
    Ok((records, ids))
}

struct Row {
    option: String,
    stable: String,
    target: Option<usize>,
    mark: Option<i64>,
    role: String,
    name: String,
    canon: String,
    region: usize,
    scope: Option<String>,
    header: Option<Json>,
    anchor: Option<String>,
    flags: [Option<bool>; FLAGS.len()],
    value_len: Option<usize>,
    actions: String,
    rect: Option<Rect>,
    change: Option<Json>,
    priority: usize,
    ordinal: Option<(usize, usize)>,
    line: String,
    tail: Option<usize>,
}

impl Row {
    fn key(&self) -> (usize, i64, i64, &str, &str) {
        (
            self.region,
            self.rect.map_or(i64::MAX, |r| r.1),
            self.rect.map_or(i64::MAX, |r| r.0),
            &self.stable,
            &self.option,
        )
    }

    fn location(&self) -> String {
        self.rect.map_or_else(
            || " AUSENTE".into(),
            |r| {
                let (x, y) = r.center();
                format!(" @({x},{y})")
            },
        )
    }

    fn render(&mut self) {
        use std::fmt::Write as _;
        let mut line = format!("{}: ", self.option);
        if self.target.is_none() {
            write!(&mut line, "[M{}] {} AUSENTE", self.mark.unwrap(), self.role).unwrap();
        } else {
            let name = if self.name.is_empty() {
                "AUSENTE"
            } else {
                &self.name
            };
            write!(
                &mut line,
                "{} {}",
                self.role,
                encoded(&Json::from(name), false, false)
            )
            .unwrap();
            if let Some((k, n)) = self.ordinal {
                write!(&mut line, " [{k}-of-{n}]").unwrap();
                if let Some(scope) = &self.scope
                    && !scope.is_empty()
                {
                    write!(&mut line, " scope={scope}").unwrap();
                }
                if let Some(header) = &self.header
                    && let Some(fields) = header.fields()
                {
                    for (key, value) in fields {
                        write!(
                            &mut line,
                            " {key}={}",
                            value
                                .text()
                                .map_or_else(|| encoded(value, false, false), str::to_owned)
                        )
                        .unwrap();
                    }
                }
                for (i, flag) in self.flags.iter().enumerate() {
                    if *flag == Some(true) && FLAGS[i] != "visible" {
                        write!(&mut line, " [{}]", FLAGS[i]).unwrap();
                    }
                }
                let wl = Json::Array(vec![
                    self.role.clone().into(),
                    self.canon.clone().into(),
                    self.scope.clone().map_or(Json::Null, Json::from),
                    self.header.clone().unwrap_or(Json::Null),
                    k.into(),
                ]);
                let digest = frame::digest(encoded(&wl, false, true).as_bytes());
                write!(&mut line, " wl={}", &digest[..8]).unwrap();
            }
            write!(&mut line, " {}", self.actions).unwrap();
        }
        line.push_str(&self.location());
        let head_len = line.len();
        if let Some(Rect(x, y, w, h)) = self.rect {
            write!(&mut line, " [bbox={x},{y},{w},{h}]").unwrap();
        }
        if let Some(change) = &self.change
            && change.fields().is_some_and(|fields| !fields.is_empty())
        {
            write!(&mut line, " {}", encoded(change, true, true)).unwrap();
        }
        self.tail = (head_len != line.len()).then_some(head_len);
        self.line = line;
    }
}

fn encoded(value: &Json, compact: bool, ascii: bool) -> String {
    let mut bytes = Vec::new();
    dump(value, &mut bytes, compact, ascii).expect("write to vector");
    String::from_utf8(bytes).unwrap()
}

fn rank(region: &str) -> usize {
    match region {
        "composer" => 0,
        "answer:last" => 1,
        "main" => 2,
        "dialog" => 3,
        "menu" => 4,
        "toolbar" => 6,
        "nav" | "navigation" => 7,
        "sidebar" => 8,
        "footer" => 9,
        _ => 5,
    }
}

fn reject_blend(value: &Json) -> Result<()> {
    match value {
        Json::Object(fields) => {
            require(
                !matches!(value.get("confidence"), Some(Json::Number(n)) if n.is_f64()),
                "blended_confidence_prohibited",
            )?;
            for (key, v) in fields {
                if !matches!(key.as_str(), "raw_ax" | "value") {
                    reject_blend(v)?;
                }
            }
        }
        Json::Array(values) => {
            for value in values {
                reject_blend(value)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn sort_object(mut value: Json) -> Json {
    match &mut value {
        Json::Object(fields) => {
            fields.sort_by(|a, b| a.0.cmp(&b.0));
            for (_, v) in fields {
                *v = sort_object(std::mem::replace(v, Json::Null));
            }
        }
        Json::Array(values) => {
            for v in values {
                *v = sort_object(std::mem::replace(v, Json::Null));
            }
        }
        _ => {}
    }
    value
}

fn no_float(value: &Json) -> bool {
    match value {
        Json::Number(n) => !n.is_f64(),
        Json::Object(fields) => fields.iter().all(|(_, v)| no_float(v)),
        Json::Array(v) => v.iter().all(no_float),
        _ => true,
    }
}

fn richer_fields(source: &Json) -> Result<(Option<String>, Option<Json>, Option<Json>)> {
    let scope = source
        .string("container_scope")
        .map(privacy::clean)
        .or_else(|| {
            source
                .get("container")
                .and_then(|v| v.get("ordinal"))
                .and_then(Json::i64)
                .map(|i| format!("container:{i}_actions"))
        });
    let header = source
        .get("row_col_header")
        .filter(|v| **v != Json::Null)
        .map(|v| {
            let fields = v
                .fields()
                .ok_or_else(|| Fault::refuse("invalid_row_header"))?;
            Ok::<_, Fault>(sort_object(Json::Object(
                fields
                    .iter()
                    .filter(|(k, _)| matches!(k.as_str(), "row" | "col" | "row_key" | "header"))
                    .map(|(key, value)| {
                        let value = if value.i64().is_some() {
                            value.clone()
                        } else {
                            privacy::clean(value.text().unwrap_or(&encoded(value, false, false)))
                                .into()
                        };
                        (key.clone(), value)
                    })
                    .collect(),
            )))
        })
        .transpose()?;
    let change = source
        .get("change_tag")
        .filter(|v| **v != Json::Null)
        .map(|v| {
            require(no_float(v), "invalid_change_tag")?;
            let fields = v
                .fields()
                .ok_or_else(|| Fault::refuse("invalid_change_tag"))?;
            Ok::<_, Fault>(sort_object(Json::Object(
                fields
                    .iter()
                    .filter(|(k, _)| {
                        matches!(k.as_str(), "cls" | "kind" | "mv" | "edge_ppm" | "novelty")
                    })
                    .map(|(k, v)| {
                        (
                            k.clone(),
                            v.text().map_or_else(
                                || privacy::project(v.clone()),
                                |s| privacy::clean(s).into(),
                            ),
                        )
                    })
                    .collect(),
            )))
        })
        .transpose()?;
    Ok((scope, header, change))
}

fn canonical_name(name: &str) -> String {
    let mut canon = unicode::fold(name);
    let label = "investigando";
    let mut from = 0;
    while let Some(relative) = canon[from..].find(label) {
        let i = from + relative;
        from = i + label.len();
        if canon[..i].chars().next_back().is_some_and(unicode::word) {
            continue;
        }
        let tail = &canon[from..];
        let number = tail.trim_start_matches(unicode::space);
        let end = number.find(|c| !unicode::digit(c)).unwrap_or(number.len());
        let Some(suffix) = number[end..]
            .trim_start_matches(unicode::space)
            .strip_prefix('s')
        else {
            continue;
        };
        if number.len() == tail.len()
            || end == 0
            || suffix.chars().next().is_some_and(unicode::word)
        {
            continue;
        }
        let stop = canon.len() - suffix.len();
        canon.replace_range(from..stop, " <n>");
        from += " <n>".len();
    }
    canon
}

fn semantic_rows<'a>(
    sources: impl IntoIterator<Item = (&'a Json, &'a Target)>,
    stripped: bool,
    goal_words: &HashSet<&str>,
    checkpoint: &mut impl FnMut() -> Result<()>,
) -> Result<(Vec<Row>, usize, usize)> {
    let mut rows = Vec::new();
    let mut hidden = 0;
    let mut blocked = 0;
    for (index, (source, target)) in sources.into_iter().enumerate() {
        if index.is_multiple_of(32) {
            checkpoint()?;
        }
        reject_blend(source)?;
        let name = if stripped {
            source.string("name").unwrap_or("").to_owned()
        } else {
            privacy::clean(&target.name)
        };
        let region = privacy::clean(
            source
                .string("region_landmark")
                .or_else(|| source.string("region"))
                .unwrap_or("main"),
        );
        let folded = unicode::fold(&name);
        if matches!(region.as_str(), "navigation" | "sidebar" | "nav")
            && !matches!(folded.as_str(), "nuevo" | "new" | "new thread" | "new chat")
        {
            hidden += 1;
            continue;
        }
        if BLOCKED
            .iter()
            .any(|label| unicode::whole_word(&folded, label))
        {
            blocked += 1;
            continue;
        }
        if !target.eligible()
            || privacy::project(target.id.as_str().into()).text() != Some(&target.id)
        {
            continue;
        }
        let mut flags = if stripped {
            lane_flags(source.get("states"))
        } else {
            target.flags
        };
        let role = source
            .string("role")
            .filter(|s| !s.is_empty())
            .unwrap_or("visual_unknown");
        let role = privacy::project(role.into()).text().unwrap().to_owned();
        let canon = canonical_name(&name);
        if canon.contains("investigando <n>") {
            flags[0] = Some(true);
        }
        let ordinal = source
            .get("ordinal")
            .map_or(Some(0), Json::u64)
            .ok_or_else(|| Fault::refuse("invalid_ordinal"))?;
        let original_id = source
            .string("stable_id")
            .filter(|s| !s.is_empty())
            .unwrap_or(&target.id);
        let stable =
            if original_id.len() == 16 && original_id.bytes().all(|b| b.is_ascii_hexdigit()) {
                original_id.to_owned()
            } else {
                frame::digest(format!("{role}\0{canon}\0{ordinal}").as_bytes())[..16].into()
            };
        let input = INPUTS.contains(&role.as_str());
        let mut actions = match source
            .get("action_kind")
            .and_then(Json::array)
            .filter(|a| !a.is_empty())
        {
            Some(a) => a
                .iter()
                .filter_map(Json::text)
                .filter(|k| ACTIONS.contains(k))
                .collect::<Vec<_>>(),
            None if input => vec!["type", "focus"],
            None => vec!["click"],
        };
        actions.sort_unstable();
        actions.dedup();
        let length = source
            .get("value_len")
            .filter(|v| **v != Json::Null)
            .map(|v| {
                v.u64()
                    .and_then(|n| usize::try_from(n).ok())
                    .ok_or_else(|| Fault::refuse("invalid_value_len"))
            })
            .transpose()?;
        let value_len = if input {
            length.or_else(|| {
                source.get("value").filter(|v| **v != Json::Null).map(|v| {
                    v.text().map_or_else(
                        || encoded(v, false, false).encode_utf16().count(),
                        |s| s.encode_utf16().count(),
                    )
                })
            })
        } else {
            None
        };
        let (scope, header, change) = richer_fields(source)?;
        let priority = if matches!(region.as_str(), "composer" | "answer:last")
            || unicode::words(&canon).any(|word| goal_words.contains(word))
        {
            0
        } else if region == "main" {
            1
        } else {
            2
        };
        rows.push(Row {
            option: privacy::clean(&target.id),
            stable,
            target: Some(index),
            mark: None,
            role,
            name,
            canon,
            region: rank(&region),
            scope,
            header,
            anchor: source.string("anchor_id").map(str::to_owned),
            flags,
            value_len,
            actions: actions.join("/"),
            rect: target.rect,
            change,
            priority,
            ordinal: None,
            line: String::new(),
            tail: None,
        });
    }
    rows.sort_by(|a, b| a.key().cmp(&b.key()));
    for (index, row) in rows.iter_mut().enumerate() {
        row.option = format!("e{index}");
    }
    Ok((rows, hidden, blocked))
}

fn join_marks(
    rows: &mut Vec<Row>,
    marks: &[Mark],
    observation: &Observation,
    goal_words: &HashSet<&str>,
) -> Result<usize> {
    let mut unmatched = 0;
    for mark in marks {
        let source = &observation.marks[mark.index];
        reject_blend(source)?;
        let candidate = rows
            .iter()
            .enumerate()
            .filter(|(_, row)| row.mark.is_none())
            .filter_map(|(i, row)| {
                let rect = row.rect?;
                let overlap = mark.rect.intersection(rect);
                let union = mark.rect.area() + rect.area() - overlap;
                (2 * overlap >= union).then_some((
                    (-overlap * 1_000_000).div_euclid(union),
                    &row.stable,
                    i,
                ))
            })
            .min();
        if let Some((_, _, i)) = candidate {
            if let Some(score) = source.get("score").filter(|v| **v != Json::Null) {
                require(
                    score.number().is_some_and(|n| (0.0..=1.0).contains(&n)),
                    "invalid_rim_score",
                )?;
            }
            rows[i].mark = Some(mark.id);
            continue;
        }
        unmatched += 1;
        if source.get("ocr_text").is_some_and(|v| *v != Json::Null)
            && source
                .get("ocr_score_promille")
                .is_some_and(|v| *v != Json::Null && !v.u64().is_some_and(|n| n <= 1000))
        {
            return Err(Fault::refuse("invalid_ocr_score"));
        }
        let role = if source.string("kind") == Some("button") {
            "visual_button"
        } else {
            "visual_unknown"
        };
        let priority = if ["this", "that", "aquí", "here", "visual"]
            .iter()
            .any(|word| goal_words.contains(word))
        {
            0
        } else {
            3
        };
        rows.push(Row {
            option: format!("M{}", mark.id),
            stable: String::new(),
            target: None,
            mark: Some(mark.id),
            role: role.into(),
            name: String::new(),
            canon: String::new(),
            region: rank("main"),
            scope: None,
            header: None,
            anchor: None,
            flags: [None; FLAGS.len()],
            value_len: None,
            actions: "click".into(),
            rect: Some(mark.rect),
            change: None,
            priority,
            ordinal: None,
            line: String::new(),
            tail: None,
        });
    }
    Ok(unmatched)
}

fn root(parents: &mut [usize], mut i: usize) -> usize {
    while parents[i] != i {
        parents[i] = parents[parents[i]];
        i = parents[i];
    }
    i
}

fn prefix_collision(rows: &[Row], group: &[usize]) -> bool {
    [48, 8].into_iter().any(|limit| {
        let mut seen = HashSet::new();
        group.iter().any(|i| {
            let head = head(&rows[*i]).as_bytes();
            !seen.insert(&head[..limit.min(head.len())])
        })
    })
}

fn head(row: &Row) -> &str {
    row.line.split_once(": ").map_or("", |(_, head)| head)
}

fn render_rows(rows: &mut [Row], checkpoint: &mut impl FnMut() -> Result<()>) -> Result<bool> {
    let mut parents: Vec<_> = (0..rows.len()).collect();
    let mut labels = HashMap::new();
    for (i, a) in rows.iter().enumerate().filter(|(_, a)| !a.canon.is_empty()) {
        if i.is_multiple_of(32) {
            checkpoint()?;
        }
        if let Some(previous) = labels.insert((&a.role, &a.canon), i) {
            let p = root(&mut parents, i);
            parents[p] = root(&mut parents, previous);
        }
        for (j, b) in rows[..i]
            .iter()
            .enumerate()
            .filter(|(_, b)| !b.canon.is_empty())
        {
            let nested_anchor = a
                .anchor
                .as_ref()
                .zip(b.anchor.as_ref())
                .is_some_and(|(x, y)| {
                    x.strip_prefix(y).is_some_and(|s| s.starts_with('.'))
                        || y.strip_prefix(x).is_some_and(|s| s.starts_with('.'))
                });
            let nested_bounds = a.rect.zip(b.rect).is_some_and(|(x, y)| {
                let smaller = x.area().min(y.area());
                x.area().max(y.area()) >= 2 * smaller
                    && x.intersection(y) * 1000 >= 850 * smaller
                    && (a.canon.contains(&b.canon) || b.canon.contains(&a.canon))
            });
            if nested_anchor || nested_bounds {
                let p = root(&mut parents, i);
                parents[p] = root(&mut parents, j);
            }
        }
    }
    let mut groups = BTreeMap::<_, Vec<usize>>::new();
    for i in 0..rows.len() {
        groups.entry(root(&mut parents, i)).or_default().push(i);
    }
    groups.retain(|_, group| {
        group.len() > 1 || {
            let row = &rows[group[0]];
            row.role == "gridcell" && !row.canon.is_empty() && row.canon.chars().all(unicode::digit)
        }
    });
    for group in groups.values_mut() {
        group.sort_by(|&a, &b| rows[a].key().cmp(&rows[b].key()));
        for (index, &i) in group.iter().enumerate() {
            rows[i].ordinal = Some((index + 1, group.len()));
        }
    }
    for row in rows.iter_mut() {
        row.render();
    }
    let mut unresolved = false;
    for group in groups.values() {
        if prefix_collision(rows, group) {
            for &i in group {
                let row = &mut rows[i];
                let (k, n) = row.ordinal.unwrap();
                let ordinal = format!("[{k}-of-{n}] ");
                row.line.insert_str(row.option.len() + 2, &ordinal);
                if let Some(tail) = &mut row.tail {
                    *tail += ordinal.len();
                }
            }
        }
        unresolved |= prefix_collision(rows, group);
    }
    Ok(unresolved)
}

fn line_cost(rows: &[Row]) -> usize {
    rows.iter().map(|r| r.line.len()).sum::<usize>() + rows.len().saturating_sub(1)
}

fn lane(row: &Row, target: &Target, source: &Json, choices: &[Choice]) -> Json {
    let mut fields = vec![
        ("id".into(), target.id.clone().into()),
        ("role".into(), row.role.clone().into()),
        (
            "name".into(),
            if row.name.is_empty() {
                Json::Null
            } else {
                row.name.clone().into()
            },
        ),
    ];
    if let Some(rect) = row.rect {
        fields.push(("bbox".into(), rect.json()));
    }
    if let Some(length) = row.value_len {
        fields.push(("value_len".into(), length.into()));
    }
    let input_states = source.get("states");
    if input_states.is_some()
        || (row.role == "combobox" && source.string("purpose") == Some("form-choice"))
    {
        let mut states: Vec<(String, Json)> = input_states
            .and_then(Json::fields)
            .unwrap_or_default()
            .iter()
            .filter(|(k, _)| k != "choice_label")
            .cloned()
            .collect();
        if row.role == "combobox" && source.string("purpose") == Some("form-choice") {
            let label = choices
                .iter()
                .find(|c| c.element_id == target.id)
                .map_or("unverified", |c| &c.label);
            states.push(("choice_label".into(), label.into()));
        }
        fields.push(("states".into(), Json::Object(states)));
    }
    for key in ["actionable", "parent"] {
        if let Some(v) = source.get(key) {
            fields.push((key.into(), v.clone()));
        }
    }
    Json::Object(fields)
}

pub(super) fn build(
    observation: &Observation,
    targets: &[Target],
    marks: &[Mark],
    choices: &[Choice],
    checkpoint: &mut impl FnMut() -> Result<()>,
) -> Result<Inventory> {
    let goal = unicode::fold(&privacy::clean(&observation.task));
    let goal_words = unicode::words(&goal).collect::<HashSet<_>>();
    let (mut rows, hidden, blocked) = semantic_rows(
        observation.targets.iter().zip(targets),
        false,
        &goal_words,
        checkpoint,
    )?;
    let unmatched = join_marks(&mut rows, marks, observation, &goal_words)?;
    let eligible = rows.len();
    let (unresolved, cost, downgraded) = render_and_fit(&mut rows, checkpoint)?;
    let mut canonical: Vec<_> = rows.iter().collect();
    canonical.sort_by(|a, b| a.key().cmp(&b.key()));
    let mut selected: Vec<_> = rows.iter().take(MAX_SEB_TARGETS).collect();
    selected.sort_by(|a, b| a.key().cmp(&b.key()));
    if unresolved {
        selected.clear();
    }
    let mut seb: Vec<_> = selected
        .iter()
        .enumerate()
        .map(|(i, r)| (char::from(b'A' + i as u8).to_string(), head(r).into()))
        .collect();
    seb.push((
        char::from(b'A' + selected.len() as u8).to_string(),
        ABSTAIN.into(),
    ));
    let canonical_targets = canonical
        .iter()
        .map(|r| {
            let target = r.target.map_or_else(
                || Json::object([("mark_id", r.mark.unwrap().into())]),
                |i| Json::object([("element_id", targets[i].id.clone().into())]),
            );
            (r.option.clone(), target)
        })
        .collect();
    let options = canonical
        .iter()
        .filter(|r| !marks.is_empty() || r.target.is_some())
        .map(|r| r.line.clone().into())
        .collect();
    let receipt = Json::object([
        ("total_nodes", targets.len().into()),
        ("eligible_nodes", eligible.into()),
        ("retained_options", rows.len().into()),
        ("omitted_count", (eligible - rows.len()).into()),
        ("marks_count", marks.len().into()),
        ("unmatched_marks", unmatched.into()),
        ("sidebar_hidden", hidden.into()),
        ("blocked_control_present", blocked.into()),
        ("tokenizer_id", "byte_bound_v1".into()),
        ("head_tokens", cost.into()),
        ("truncated", (rows.len() < eligible).into()),
        ("downgraded_count", downgraded.into()),
        ("collision_unresolved", unresolved.into()),
        ("seb_omitted_count", (rows.len() - selected.len()).into()),
    ]);
    let table = privacy::project(Json::object([
        ("schema", SCHEMA.into()),
        ("targets", Json::Object(canonical_targets)),
        ("options", Json::Array(options)),
        ("seb_options", Json::Object(seb)),
        ("inventory_receipt", receipt),
        ("image_worthy", (!marks.is_empty()).into()),
    ]));
    let sha256 = frame::digest(encoded(&table, false, false).as_bytes());
    let recency = rows
        .iter()
        .filter(|r| r.priority == 0)
        .take(MAX_RECENCY)
        .map(|r| r.line.clone().into())
        .collect();

    // Wender renders the stripped lane with its own order and row budget.
    // Reuse the same table mechanics against its safe projected fields.
    let retained_by_index: HashMap<_, _> = canonical
        .iter()
        .filter_map(|r| r.target.map(|i| (i, r)))
        .collect();
    let mut lane_sources: Vec<_> = targets
        .iter()
        .enumerate()
        .filter_map(|(i, target)| {
            retained_by_index
                .get(&i)
                .map(|row| (lane(row, target, &observation.targets[i], choices), target))
        })
        .collect();
    let (mut render_rows_lane, _, _) = semantic_rows(
        lane_sources
            .iter()
            .map(|(source, target)| (source, *target)),
        true,
        &goal_words,
        checkpoint,
    )?;
    join_marks(&mut render_rows_lane, marks, observation, &goal_words)?;
    render_and_fit(&mut render_rows_lane, checkpoint)?;
    render_rows_lane.sort_by(|a, b| a.key().cmp(&b.key()));
    let mut published_ids = HashSet::new();
    let elements = render_rows_lane
        .iter()
        .filter_map(|r| {
            let i = r.target?;
            let (item, target) = &mut lane_sources[i];
            published_ids.insert(target.id.clone());
            Some(std::mem::replace(item, Json::Null))
        })
        .collect();
    Ok(Inventory {
        elements,
        table,
        recency,
        published_ids,
        sha256,
    })
}

fn render_and_fit(
    rows: &mut Vec<Row>,
    checkpoint: &mut impl FnMut() -> Result<()>,
) -> Result<(bool, usize, usize)> {
    let unresolved = render_rows(rows, checkpoint)?;
    rows.sort_by(|a, b| {
        a.priority
            .cmp(&b.priority)
            .then_with(|| a.key().cmp(&b.key()))
    });
    rows.truncate(MAX_ROWS);
    let mut cost = line_cost(rows);
    for row in rows.iter_mut().rev() {
        if cost <= MAX_BYTES {
            break;
        }
        if let Some(index) = row.tail {
            cost -= row.line.len() - index;
            row.line.truncate(index);
        }
    }
    while cost > MAX_BYTES {
        cost -= rows.pop().expect("positive row cost").line.len() + usize::from(!rows.is_empty());
    }
    let downgraded = rows
        .iter()
        .filter(|row| row.tail == Some(row.line.len()))
        .count();
    Ok((unresolved, cost, downgraded))
}
