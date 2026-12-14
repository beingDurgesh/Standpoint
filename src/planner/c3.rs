use super::{
    Json, MAX_REPLY, Prepared,
    ground::{self, Rect},
    parse_json,
};
use crate::{Fault, Result, require};
use std::sync::OnceLock;

pub(super) fn schema() -> &'static Json {
    static SCHEMA: OnceLock<Json> = OnceLock::new();
    SCHEMA.get_or_init(|| {
        parse_json(include_bytes!("../../contracts/cu_action.schema.json"))
            .expect("valid shipped C3 schema")
    })
}

fn type_matches(value: &Json, kind: &str) -> bool {
    match kind {
        "object" => value.fields().is_some(),
        "string" => value.text().is_some(),
        "integer" => value.i64().is_some() || value.u64().is_some(),
        "number" => value.number().is_some_and(f64::is_finite),
        "boolean" => matches!(value, Json::Bool(_)),
        "null" => *value == Json::Null,
        _ => false,
    }
}

fn check(value: &Json, rule: &Json) -> Result<()> {
    for (name, argument) in rule.fields().expect("C3 schema object") {
        let ok = match name.as_str() {
            "$schema" | "title" | "properties" => true,
            "type" => match argument {
                Json::String(kind) => type_matches(value, kind),
                Json::Array(kinds) => kinds
                    .iter()
                    .any(|k| k.text().is_some_and(|k| type_matches(value, k))),
                _ => false,
            },
            "const" => value == argument,
            "enum" => argument.array().unwrap().contains(value),
            "minimum" => {
                *value == Json::Null
                    || value
                        .number()
                        .zip(argument.number())
                        .is_some_and(|(x, n)| x >= n)
            }
            "maximum" => {
                *value == Json::Null
                    || value
                        .number()
                        .zip(argument.number())
                        .is_some_and(|(x, n)| x <= n)
            }
            "minLength" => {
                *value == Json::Null
                    || value
                        .text()
                        .is_some_and(|s| s.chars().count() as u64 >= argument.u64().unwrap())
            }
            "required" => {
                *value == Json::Null
                    || argument
                        .array()
                        .unwrap()
                        .iter()
                        .all(|k| value.get(k.text().unwrap()).is_some())
            }
            "additionalProperties" => {
                *value == Json::Null
                    || *argument != Json::Bool(false)
                    || value.fields().is_some_and(|fields| {
                        fields.iter().all(|(key, _)| {
                            rule.get("properties").and_then(|p| p.get(key)).is_some()
                        })
                    })
            }
            _ => false,
        };
        require(ok, "invalid_c3_schema")?;
    }
    if let Some(fields) = value.fields()
        && let Some(properties) = rule.get("properties")
    {
        for (key, value) in fields {
            if let Some(property) = properties.get(key) {
                check(value, property)?;
            }
        }
    }
    Ok(())
}

fn fill_nullable(fields: &mut Vec<(String, Json)>, rule: &Json) {
    for (key, prop) in rule.get("properties").unwrap().fields().unwrap() {
        if prop
            .get("type")
            .and_then(Json::array)
            .is_some_and(|types| types.contains(&Json::from("null")))
            && !fields.iter().any(|(k, _)| k == key)
        {
            fields.push((key.clone(), Json::Null));
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Decode {
    Offline,
    Planner,
    External,
}

pub(super) fn decode(prepared: &Prepared, bytes: &[u8], mode: Decode) -> Result<Json> {
    require(bytes.len() <= MAX_REPLY, "reply_limit")?;
    let mut reply = parse_json(bytes)?;
    let live = mode != Decode::Offline;
    if mode == Decode::External {
        require(
            reply.string("observation") == Some(&prepared.identity.observation_id),
            "unbound_observation",
        )?;
    }
    let allowed: &[&str] = match reply.get("action").and_then(|a| a.string("kind")) {
        Some("click") => &["x", "y", "element_id", "mark_id"],
        Some("key") => &["keysym"],
        Some("type") => &["text"],
        Some("wait") => &["ms"],
        Some("done") => &[],
        _ => return Err(Fault::refuse("invalid_c3_kind")),
    };
    let Json::Object(fields) = &mut reply else {
        return Err(Fault::refuse("invalid_c3_schema"));
    };
    if mode != Decode::External {
        fill_nullable(fields, schema());
        for (key, value) in fields.iter_mut() {
            if !matches!(key.as_str(), "action" | "expectation") {
                continue;
            }
            if let Json::Object(slots) = value {
                fill_nullable(slots, schema().get("properties").unwrap().get(key).unwrap());
                if key == "action" {
                    for (key, v) in slots {
                        if !allowed.contains(&key.as_str())
                            && (matches!(key.as_str(), "keysym" | "text") && v.text() == Some("")
                                || key == "ms" && v.i64() == Some(0))
                        {
                            *v = Json::Null;
                        }
                    }
                }
            }
        }
    }
    check(&reply, schema())?;

    let fields = match &mut reply {
        Json::Object(fields) => fields,
        _ => unreachable!(),
    };
    fields.retain(|(_, v)| *v != Json::Null);
    let extent = (
        prepared.identity.frame.width,
        prepared.identity.frame.height,
    );
    let description = fields
        .iter()
        .find(|(k, _)| k == "observation")
        .unwrap()
        .1
        .text()
        .unwrap()
        .to_owned();
    for (key, value) in fields {
        let kind = value.string("kind").unwrap_or("");
        match key.as_str() {
            "action" => {
                let point = match kind {
                    "click" => resolve_click(prepared, value, &description, mode)?,
                    "key" | "type" | "wait" => {
                        require(!live || kind != "wait", "action_outside_capabilities")?;
                        require(
                            value.get(allowed[0]).is_some_and(|v| *v != Json::Null),
                            "missing_c3_payload",
                        )?;
                        None
                    }
                    _ => None,
                };
                let Json::Object(slots) = value else {
                    unreachable!()
                };
                slots.retain(|(_, v)| *v != Json::Null);
                require(
                    slots
                        .iter()
                        .all(|(key, _)| key == "kind" || allowed.contains(&key.as_str())),
                    "unrelated_c3_payload",
                )?;
                if let Some((x, y)) = point {
                    slots.extend([("x".into(), x.into()), ("y".into(), y.into())]);
                }
            }
            "expectation" => {
                if let Some(region) = value.get("region").filter(|v| **v != Json::Null) {
                    Rect::parse(region, extent)?;
                } else {
                    require(kind != "changed_region", "missing_changed_region")?;
                    value.take("region");
                }
            }
            _ => {}
        }
    }
    Ok(reply)
}

fn resolve_click(
    prepared: &Prepared,
    action: &Json,
    description: &str,
    mode: Decode,
) -> Result<Option<(i64, i64)>> {
    let live = mode != Decode::Offline;
    let get = |key| action.get(key).filter(|v| **v != Json::Null);
    let (x, y, element, mark) = (get("x"), get("y"), get("element_id"), get("mark_id"));
    require(
        x.is_some() == y.is_some() && [x, element, mark].into_iter().flatten().count() == 1,
        "invalid_click_grounding",
    )?;
    if let Some(id) = element.and_then(Json::text) {
        let mut matches = prepared.targets.iter().filter(|target| target.id == id);
        let target = matches
            .next()
            .ok_or_else(|| Fault::refuse("unknown_element"))?;
        require(matches.next().is_none(), "ambiguous_element")?;
        require(target.eligible(), "ineligible_element")?;
        require(
            mode != Decode::External || target.rect.is_some(),
            "unbound_element",
        )?;
        require(
            !live || prepared.published_ids.contains(id),
            "unpublished_element",
        )?;
        return target
            .rect
            .map(|b| Some(b.center()))
            .ok_or_else(|| Fault::refuse("unbound_element"));
    }
    require(!live, "live_click_requires_element")?;
    if let Some(id) = mark.and_then(Json::i64) {
        return prepared
            .marks
            .iter()
            .find(|m| m.id == id)
            .map(|m| Some(m.rect.center()))
            .ok_or_else(|| Fault::refuse("unknown_mark"));
    }
    let coords = x.and_then(Json::i64).zip(y.and_then(Json::i64));
    let (x, y) = coords.ok_or_else(|| Fault::refuse("invalid_bounds"))?;
    let frame = &prepared.identity.frame;
    require(
        (0..i64::from(frame.width)).contains(&x) && (0..i64::from(frame.height)).contains(&y),
        "invalid_bounds",
    )?;
    ground::raw_click(&prepared.targets, &prepared.marks, description, x, y)?;
    Ok(None)
}
