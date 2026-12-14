//! Deterministic C3 planning. Admission carries host authority independently of prompt data.
mod buffer;
mod c3;
mod ground;
mod inventory;
mod json;
mod privacy;
mod prompt;
mod replay;
mod unicode;

pub use buffer::CappedBuffer;
pub(crate) use ground::fixture_targets;
pub use json::{Json, parse_json};
pub use replay::Replay;

use crate::{Fault, Result, frame, require};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

pub const MAX_METADATA: usize = 4 * 1024 * 1024;
pub const MAX_PROMPT: usize = 2 * 1024 * 1024;
pub const MAX_REPLY: usize = 256 * 1024;
pub const CORRECTION: &str =
    "choose one kind and use only its fields. For a click use the exact element ID, without x or y";

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Text,
    Image,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub run_id: String,
    pub surface_id: String,
    pub window_id: String,
    pub generation: u64,
    pub control_epoch: u64,
    pub capsule_generation: String,
}

impl Binding {
    fn admits(&self, publication: &Self) -> bool {
        self.generation > 0
            && self.generation <= publication.generation
            && self.control_epoch > 0
            && self.control_epoch == publication.control_epoch
            && self.run_id == publication.run_id
            && self.surface_id == publication.surface_id
            && self.window_id == publication.window_id
            && self.capsule_generation == publication.capsule_generation
            && [
                &self.run_id,
                &self.surface_id,
                &self.window_id,
                &self.capsule_generation,
            ]
            .into_iter()
            .all(|id| valid_id(id))
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FrameIdentity {
    pub binding: Binding,
    pub frame_id: String,
    pub seq: u64,
    pub sha256_rgb24: String,
    pub width: u16,
    pub height: u16,
    pub stride: usize,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    pub attempt_id: String,
    pub observation_id: String,
    pub lease_id: String,
    pub publication: Binding,
    pub frame: FrameIdentity,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Choice {
    pub element_id: String,
    pub label: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Authority {
    pub task: String,
    pub identity: Identity,
    pub mode: Mode,
    pub allow_image: bool,
    #[serde(default)]
    pub choices: Vec<Choice>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    task: String,
    identity: Identity,
    view_publication: Binding,
    describe: Json,
    targets: Vec<Json>,
    #[serde(default)]
    trace_steps: Vec<Json>,
    #[serde(default)]
    marks: Vec<Json>,
    #[serde(default = "empty_object")]
    lane_status: Json,
    feedback: Option<Json>,
}

fn empty_object() -> Json {
    Json::Object(Vec::new())
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 256
        && id.chars().all(|c| !c.is_control())
        && !id.trim().is_empty()
}

/// The caller must pass the expected lease and egress permission from its admitted state.
pub fn prepare(metadata: &[u8], rgb: &[u8], authority: &Authority) -> Result<Prepared> {
    prepare_checked(metadata, rgb, authority, || Ok(()))
}

/// Assemble metadata from a native verified publication. The binding is responsible for
/// obtaining the frame, description, targets and choices from its resident connection.
pub fn prepare_retained(
    task: String,
    identity: Identity,
    describe: Json,
    rgb: &[u8],
    targets: Vec<Json>,
    choices: Vec<Choice>,
) -> Result<Retained> {
    let metadata = serde_json::to_vec(&Observation {
        task: task.clone(),
        view_publication: identity.publication.clone(),
        identity: identity.clone(),
        describe,
        targets,
        trace_steps: vec![],
        marks: vec![],
        lane_status: empty_object(),
        feedback: None,
    })?;
    let authority = Authority {
        task,
        identity,
        mode: Mode::Text,
        allow_image: false,
        choices,
    };
    let mut prepared = prepare_checked(&metadata, rgb, &authority, || Ok(()))?;
    let (inventory, ids) = inventory::public_records(&prepared.elements, &prepared.targets)?;
    let sha256 = frame::digest(&serde_json::to_vec(&inventory)?);
    prepared.published_ids = ids;
    Ok(Retained {
        prepared,
        inventory,
        sha256,
    })
}

/// A caller with a deadline can interrupt admission and inventory construction.
pub fn prepare_checked(
    metadata: &[u8],
    rgb: &[u8],
    authority: &Authority,
    mut checkpoint: impl FnMut() -> Result<()>,
) -> Result<Prepared> {
    checkpoint()?;
    require(metadata.len() <= MAX_METADATA, "metadata_limit")?;
    let mut observation: Observation =
        serde_json::from_slice(metadata).map_err(|_| Fault::refuse("invalid_observation"))?;
    checkpoint()?;
    let id = &observation.identity;
    let f = &id.frame;
    require(
        observation.task == authority.task
            && id == &authority.identity
            && [
                &id.attempt_id,
                &id.observation_id,
                &id.lease_id,
                &f.frame_id,
            ]
            .into_iter()
            .all(|id| valid_id(id))
            && f.seq > 0
            && f.binding.admits(&id.publication)
            && observation.view_publication == id.publication,
        "unbound_observation",
    )?;
    require(
        f.stride == usize::from(f.width) * 3 && frame::extent(f.width, f.height)? == rgb.len(),
        "unbound_rgb_extent",
    )?;
    require(frame::digest(rgb) == f.sha256_rgb24, "unbound_rgb_digest")?;
    require(
        observation.describe.string("schema") == Some("ve.cu_describe/v1")
            && observation.describe.get("width").and_then(Json::u64) == Some(u64::from(f.width))
            && observation.describe.get("height").and_then(Json::u64) == Some(u64::from(f.height))
            && observation.describe.string("frame_sha256") == Some(f.sha256_rgb24.as_str())
            && observation
                .describe
                .get("sha256_rgb24")
                .is_none_or(|v| v.text() == Some(&f.sha256_rgb24)),
        "unbound_describe",
    )?;
    require(
        authority.mode != Mode::Image || authority.allow_image,
        "image_egress_refused",
    )?;
    require(
        observation.lane_status.fields().is_some()
            && observation.feedback.as_ref().is_none_or(|f| {
                f.fields().is_some()
                    && f.get("validator_message")
                        .is_none_or(|v| v.text().is_some())
            }),
        "invalid_observation",
    )?;
    let mut choice_ids = HashSet::new();
    require(
        authority
            .choices
            .iter()
            .all(|c| valid_id(&c.element_id) && choice_ids.insert(&c.element_id)),
        "invalid_verified_choices",
    )?;
    drop(observation.describe.take("timing_us"));
    // The exported provider path supplies a full frame or no image. It has no
    // annotated image carrier. Marks remain available to offline C3 grounding.
    let extent = (f.width, f.height);
    let targets = ground::targets(&observation.targets, extent)?;
    let marks = ground::marks(&observation.marks, extent)?;
    let inventory = inventory::build(
        &observation,
        &targets,
        &marks,
        &authority.choices,
        &mut checkpoint,
    )?;
    checkpoint()?;
    let prompt = prompt::render(observation, &inventory, authority.mode)?;
    checkpoint()?;
    Ok(Prepared {
        identity: authority.identity.clone(),
        mode: authority.mode,
        targets,
        marks,
        elements: inventory.elements,
        published_ids: inventory.published_ids,
        body: prompt.0,
        stdin: prompt.1,
        inventory_sha256: inventory.sha256,
    })
}

#[derive(Debug)]
pub struct Prepared {
    identity: Identity,
    mode: Mode,
    targets: Vec<ground::Target>,
    marks: Vec<ground::Mark>,
    elements: Vec<Json>,
    published_ids: HashSet<String>,
    body: Vec<u8>,
    stdin: Vec<u8>,
    inventory_sha256: String,
}

impl Prepared {
    pub fn identity(&self) -> &Identity {
        &self.identity
    }
    pub fn mode(&self) -> Mode {
        self.mode
    }
    pub fn body(&self) -> &[u8] {
        &self.body
    }
    pub fn stdin(&self) -> &[u8] {
        &self.stdin
    }
    pub fn inventory_sha256(&self) -> &str {
        &self.inventory_sha256
    }
    pub fn has_marks(&self) -> bool {
        !self.marks.is_empty()
    }

    pub fn decode(&self, reply: &[u8]) -> Result<Json> {
        c3::decode(self, reply, c3::Decode::Offline)
    }

    pub fn decode_live(&self, reply: &[u8]) -> Result<Json> {
        c3::decode(self, reply, c3::Decode::Planner)
    }
}

/// Bounded public target records and the exact authority used to ground external decisions.
pub struct Retained {
    prepared: Prepared,
    inventory: serde_json::Value,
    sha256: String,
}

impl Retained {
    pub fn identity(&self) -> &Identity {
        self.prepared.identity()
    }
    pub fn inventory(&self) -> &serde_json::Value {
        &self.inventory
    }
    pub fn inventory_sha256(&self) -> &str {
        &self.sha256
    }
    pub fn decode_live(&self, reply: &[u8]) -> Result<Json> {
        c3::decode(&self.prepared, reply, c3::Decode::External)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn project(value: Value) -> Json {
        parse_json(&serde_json::to_vec(&value).unwrap()).unwrap()
    }

    #[test]
    fn retained_inventory_and_external_decision_are_bound() {
        let rgb = vec![0; 60 * 40 * 3];
        let sha256 = frame::digest(&rgb);
        let binding = Binding {
            run_id: "run".into(),
            surface_id: "surface".into(),
            window_id: "window".into(),
            generation: 1,
            control_epoch: 1,
            capsule_generation: "host".into(),
        };
        let identity = Identity {
            attempt_id: "attempt".into(),
            observation_id: "external-observation".into(),
            lease_id: "lease".into(),
            publication: binding.clone(),
            frame: FrameIdentity {
                binding,
                frame_id: "frame".into(),
                seq: 1,
                sha256_rgb24: sha256.clone(),
                width: 60,
                height: 40,
                stride: 180,
            },
        };
        let row = |id, name, enabled| {
            json!({
                "id":id, "role":"combobox", "name":name, "purpose":"form-choice",
                "bbox":{"x":2,"y":4,"w":12,"h":10},"actionable":true,
                "states":{"visible":true,"enabled":enabled,"choice_label":"caller text"}
            })
        };
        let targets = vec![
            row("choice", "Shift", true),
            row("disabled", "Disabled", false),
            row("blocked", "Billing", true),
            row("duplicate", "First", true),
            row("duplicate", "Second", true),
            json!({"id":"no-box","role":"button","name":"Geometry absent"}),
        ];
        let prepare = |targets: Vec<Value>| {
            prepare_retained(
            "Pick a shift".into(), identity.clone(),
            project(json!({"schema":"ve.cu_describe/v1","width":60,"height":40,"frame_sha256":sha256})),
            &rgb, targets.into_iter().map(project).collect(),
            vec![Choice { element_id: "choice".into(), label: "Morning".into() }],
        ).unwrap()
        };
        let retained = prepare(targets.clone());
        let public = retained.inventory().as_array().unwrap();
        assert_eq!(public.len(), 1);
        assert_eq!(public[0]["id"], "choice");
        assert_eq!(public[0]["states"]["choice_label"], "Morning");
        assert_eq!(
            retained.inventory_sha256(),
            prepare(targets).inventory_sha256()
        );
        assert_eq!(
            retained.inventory_sha256(),
            frame::digest(&serde_json::to_vec(public).unwrap())
        );
        assert_ne!(
            retained.inventory_sha256(),
            retained.prepared.inventory_sha256()
        );

        let decision = |obs, id: Value, mark: Value, x: Value| {
            json!({
                "schema":"cu.action/v1","observation":obs,
                "action":{"kind":"click","element_id":id,"mark_id":mark,"x":x,"y":x,
                          "keysym":null,"text":null,"ms":null},
                "expectation":{"kind":"state_change","region":null},
                "confidence":1,"need_reasoning":null
            })
            .to_string()
        };
        let nominal = decision(
            "external-observation",
            json!("choice"),
            Value::Null,
            Value::Null,
        );
        let grounded = retained.decode_live(nominal.as_bytes()).unwrap();
        assert_eq!(
            grounded.get("action").unwrap().get("x"),
            Some(&Json::from(8_i64))
        );
        assert_eq!(
            grounded.get("action").unwrap().get("y"),
            Some(&Json::from(9_i64))
        );
        let historical = decision("An open window", json!("choice"), Value::Null, Value::Null);
        assert_eq!(
            grounded.get("action"),
            retained
                .prepared
                .decode_live(historical.as_bytes())
                .unwrap()
                .get("action")
        );
        assert_eq!(
            retained
                .decode_live(historical.as_bytes())
                .unwrap_err()
                .code,
            "unbound_observation"
        );
        let refused = |reply: String, code| {
            assert_eq!(
                retained.decode_live(reply.as_bytes()).unwrap_err().code,
                code
            )
        };
        for (id, code) in [
            ("missing", "unknown_element"),
            ("disabled", "ineligible_element"),
            ("blocked", "unpublished_element"),
            ("duplicate", "ambiguous_element"),
            ("no-box", "unbound_element"),
        ] {
            refused(
                decision("external-observation", json!(id), Value::Null, Value::Null),
                code,
            );
        }
        refused(
            decision("external-observation", Value::Null, json!(1), Value::Null),
            "live_click_requires_element",
        );
        refused(
            decision("external-observation", Value::Null, Value::Null, json!(5)),
            "live_click_requires_element",
        );
    }
}
