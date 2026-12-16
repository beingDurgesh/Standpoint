//! Closed Standpoint run wire contract. Only `admit` joins a decoded plan to the
//! server's observation or a previous claim. Both reply codecs require that
//! claim, including on rejoin. Nothing here issues grants or input.
use crate::{
    Fault, Result,
    action::{valid_id, valid_text},
    frame::digest,
    native::digest_form,
    require,
};
use serde::{Deserialize, Deserializer, Serialize, de};
use serde_json::{Value, value::RawValue};
use std::collections::BTreeMap;

pub const MAX_REQUEST_BYTES: usize = 8192;
pub const MAX_RECEIPT_BYTES: usize = 1024;
pub const MAX_REPLY_BYTES: usize = 32768;
pub const MAX_STEPS: usize = 16;

fn wire_error(error: serde_json::Error) -> Fault {
    // Never echo caller text (which may include a context or action payload).
    let message = error.to_string();
    let code = if message.starts_with("duplicate field") {
        "duplicate_key"
    } else if message.starts_with("unknown field") {
        "unknown_field"
    } else if message.starts_with("unknown variant") {
        "unsupported_tag"
    } else if message.starts_with("number out of range")
        || message.starts_with("invalid value: integer")
        || message.starts_with("invalid type: floating point")
    {
        "invalid_integer"
    } else if message.starts_with("receipt_too_large") {
        "receipt_too_large"
    } else {
        "invalid_request"
    };
    Fault::refuse(code)
}

fn bounded(bytes: &[u8], limit: usize, code: &str) -> Result<()> {
    require(bytes.len() <= limit, code)?;
    require(std::str::from_utf8(bytes).is_ok(), "invalid_utf8")
}

// Serde also accepts positional arrays for structs and singleton maps for
// unit variants. Require the exact JSON shapes, independent of key order.
// Always decode the original bytes into closed types to catch duplicate keys.
fn closed<T: de::DeserializeOwned + Serialize>(bytes: &[u8], shape: Value) -> Result<T> {
    let typed: T = serde_json::from_slice(bytes).map_err(wire_error)?;
    require(serde_json::to_value(&typed)? == shape, "invalid_request")?;
    Ok(typed)
}

fn encode(value: &impl Serialize, limit: usize, code: &str) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(value)?;
    require(bytes.len() <= limit, code)?;
    Ok(bytes)
}

// Missing and null have different wire meanings. Use present for omissible
// non-null fields and nullable for mandatory fields whose value may be unknown.
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> std::result::Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}
fn nullable<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> std::result::Result<Option<T>, D::Error> {
    Option::deserialize(d)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Route {
    Atspi,
    Cdp,
    Visual,
    Serial,
}

#[derive(Debug, Serialize)]
pub struct Capabilities {
    pub min_room_ms: BTreeMap<Route, u32>,
    pub evidence_policy: String,
}

/// Trusted input from the authenticated observation, never from the wire.
/// Region digests are scoped to this frame *and* to the exact issued box.
pub struct Observation<'a> {
    pub context: &'a str,
    pub capabilities: &'a Capabilities,
    pub width: u32,
    pub height: u32,
    pub route: Route,
    pub regions: &'a [(Rect, &'a str)],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rect {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
}

impl Rect {
    fn check(&self, frame: &Observation<'_>) -> Result<()> {
        require(
            self.w > 0
                && self.h > 0
                && self.x.checked_add(self.w).is_some_and(|x| x <= frame.width)
                && self
                    .y
                    .checked_add(self.h)
                    .is_some_and(|y| y <= frame.height),
            "outside_frame",
        )
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Point {
    pub x: u32,
    pub y: u32,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reference {
    pub r#box: Rect,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Anchor {
    Id(String),
    Step(u8),
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Relation {
    Child {
        anchor: Anchor,
        role: String,
        name: String,
    },
    ControlledBy {
        anchor: Anchor,
    },
    LabelledBy {
        anchor: Anchor,
    },
    FocusSuccessor {
        anchor: Anchor,
    },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Locator {
    Id {
        id: String,
    },
    Point {
        x: u32,
        y: u32,
    },
    Match {
        r#ref: Reference,
        search: Rect,
        offset: Point,
        await_ms: u32,
    },
    Relation {
        relation: Relation,
    },
    Session {},
}

impl Locator {
    fn check(&self, frame: &Observation<'_>, index: usize, timeout: u32) -> Result<()> {
        match self {
            Self::Id { id } => require(valid_id(id), "invalid_identifier"),
            Self::Point { x, y } => require(*x < frame.width && *y < frame.height, "outside_frame"),
            Self::Match {
                r#ref: reference,
                search,
                offset,
                await_ms,
            } => {
                let template = reference.r#box;
                template.check(frame)?;
                search.check(frame)?;
                require(
                    search.w >= template.w
                        && search.h >= template.h
                        && offset.x < template.w
                        && offset.y < template.h
                        && (1..=timeout).contains(await_ms),
                    "invalid_match",
                )
            }
            Self::Relation { relation } => {
                let anchor = match relation {
                    Relation::Child { anchor, role, .. } => {
                        require(!role.is_empty(), "invalid_relation")?;
                        anchor
                    }
                    Relation::ControlledBy { anchor }
                    | Relation::LabelledBy { anchor }
                    | Relation::FocusSuccessor { anchor } => anchor,
                };
                require(
                    match anchor {
                        Anchor::Id(id) => valid_id(id),
                        Anchor::Step(step) => usize::from(*step) < index,
                    },
                    "invalid_anchor",
                )
            }
            Self::Session {} => Ok(()),
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    Click {},
    ClickAt {},
    RightClick {},
    Type { text: String },
    Key { keysym: String },
    Scroll { dx: i16, dy: i16 },
    Wait {},
    Assert {},
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Expect {
    State {},
    Region { r#box: Rect },
    Value {},
    Document {},
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PropertyValue {
    Flag(bool),
    Text(String),
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Predicate {
    Region {
        r#box: Rect,
        sha256: String,
    },
    Node {
        target: Locator,
        property: String,
        equals: PropertyValue,
    },
    Text {
        target: Locator,
        exact: String,
    },
    Event {
        source: String,
        r#type: String,
        scope: String,
        state: Box<Predicate>,
    },
}

impl Predicate {
    fn check(
        &self,
        frame: &Observation<'_>,
        index: usize,
        timeout: u32,
        allow_event: bool,
    ) -> Result<()> {
        match self {
            Self::Region {
                r#box: area,
                sha256,
            } => {
                area.check(frame)?;
                require(
                    digest_form(sha256, 64) && frame.regions.contains(&(*area, sha256.as_str())),
                    "unissued_region",
                )
            }
            Self::Node {
                target, property, ..
            } => {
                require(!property.is_empty(), "invalid_property")?;
                target.check(frame, index, timeout)
            }
            Self::Text { target, .. } => target.check(frame, index, timeout),
            Self::Event {
                source,
                r#type: kind,
                scope,
                state,
            } => {
                require(
                    allow_event && !source.is_empty() && !kind.is_empty() && !scope.is_empty(),
                    "invalid_event",
                )?;
                state.check(frame, index, timeout, false)
            }
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    pub action: Action,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub target: Option<Locator>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub expect: Option<Expect>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub precondition: Option<Predicate>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub wait_until: Option<Predicate>,
    pub timeout_ms: u32,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub independent: Option<bool>,
}

impl Step {
    pub fn is_read(&self) -> bool {
        matches!(self.action, Action::Wait {} | Action::Assert {})
    }

    /// SHA-256 of compact UTF-8 JSON in declared field order. Missing tuple
    /// entries are null. The plan digest also binds timing and independence.
    pub fn action_digest(&self) -> Result<String> {
        Ok(digest(&serde_json::to_vec(&(
            &self.action,
            &self.target,
            &self.precondition,
        ))?))
    }

    /// The read predicate or extra wait is part of the promised result.
    pub fn expectation_digest(&self) -> Result<String> {
        Ok(digest(&serde_json::to_vec(&(
            &self.expect,
            &self.wait_until,
        ))?))
    }

    fn normalize(&mut self) -> Result<()> {
        require((1..=15000).contains(&self.timeout_ms), "invalid_timeout")?;
        if self.is_read() {
            return require(
                self.target.is_none()
                    && self.expect.is_none()
                    && self.precondition.is_none()
                    && self.independent.is_none()
                    && self.wait_until.is_some(),
                "invalid_read_step",
            );
        }
        require(
            self.target.is_some() && self.expect.is_some(),
            "invalid_input_step",
        )?;
        // Omitted and explicit defaults must yield the same plan digest.
        self.independent = self.independent.filter(|flag| *flag);
        match &self.action {
            Action::Type { text } => {
                require(text.len() <= 1024, "text_too_large")?;
                require(valid_text(text, true), "invalid_text")
            }
            Action::Key { keysym } => require(
                !keysym.is_empty() && !keysym.chars().any(char::is_control),
                "invalid_keysym",
            ),
            Action::Scroll { dx, dy } => {
                let distance = u32::from(dx.unsigned_abs()) + u32::from(dy.unsigned_abs());
                require((1..=16).contains(&distance), "invalid_scroll_delta")
            }
            _ => Ok(()),
        }
    }

    fn check(&self, frame: &Observation<'_>, index: usize, run_ms: u32) -> Result<()> {
        require(self.timeout_ms <= run_ms, "invalid_timeout")?;
        if let Some(predicate) = &self.precondition {
            predicate.check(frame, index, self.timeout_ms, false)?;
        }
        if let Some(predicate) = &self.wait_until {
            predicate.check(frame, index, self.timeout_ms, true)?;
        }
        if self.is_read() {
            return Ok(());
        }
        let (Some(target), Some(expect)) = (&self.target, &self.expect) else {
            return Err(Fault::refuse("invalid_input_step"));
        };
        target.check(frame, index, self.timeout_ms)?;
        if let Expect::Region { r#box: area } = expect {
            area.check(frame)?;
        }
        // The server selects the semantic lane. A point or template selects
        // visual input on a graphical surface, never on a serial console.
        let route = match (target, frame.route) {
            (Locator::Session {}, Route::Serial) => Route::Serial,
            (Locator::Point { .. } | Locator::Match { .. }, route) if route != Route::Serial => {
                Route::Visual
            }
            (
                Locator::Id { .. } | Locator::Relation { .. },
                route @ (Route::Atspi | Route::Cdp),
            ) => route,
            _ => return Err(Fault::refuse("unsupported_target")),
        };
        require(
            matches!(
                (route, &self.action, expect),
                (
                    Route::Visual,
                    Action::ClickAt {}
                        | Action::RightClick {}
                        | Action::Scroll { .. }
                        | Action::Type { .. }
                        | Action::Key { .. },
                    Expect::Region { .. }
                ) | (
                    Route::Atspi | Route::Cdp,
                    Action::Click {} | Action::Key { .. },
                    Expect::State {}
                ) | (
                    Route::Cdp,
                    Action::Click {} | Action::Key { .. },
                    Expect::Document {}
                ) | (
                    Route::Atspi | Route::Cdp | Route::Serial,
                    Action::Type { .. },
                    Expect::Value {}
                ) | (Route::Serial, Action::Key { .. }, Expect::State {})
            ),
            "unsupported_expectation",
        )?;
        // This is an upper bound at admission. The owner must recheck actual
        // remaining time and receiver-specific costs before each dispatch.
        let minimum = frame
            .capabilities
            .min_room_ms
            .get(&route)
            .ok_or_else(|| Fault::refuse("unsupported"))?;
        require(self.timeout_ms >= *minimum, "deadline")
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub enum RequestSchema {
    #[serde(rename = "standpoint.run.req/v1")]
    V1,
}

#[derive(Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Return {
    #[default]
    Token,
    Compact,
}
impl Return {
    fn token(&self) -> bool {
        *self == Self::Token
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub schema: RequestSchema,
    pub context: String,
    pub run_id: String,
    pub evidence_policy: String,
    pub timeout_ms: u32,
    #[serde(rename = "return", default, skip_serializing_if = "Return::token")]
    pub projection: Return,
    pub steps: Vec<Step>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Execute(Plan),
    Rejoin {
        schema: RequestSchema,
        run_id: String,
    },
}

impl Request {
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        bounded(bytes, MAX_REQUEST_BYTES, "request_too_large")?;
        let mut shape: Value = serde_json::from_slice(bytes).map_err(wire_error)?;
        if shape.get("skill").is_some() && shape.get("steps").is_some() {
            return Err(Fault::refuse("skill_with_steps"));
        }
        require(
            ["skill", "settlement", "max_in_flight", "chain"]
                .iter()
                .all(|k| shape.get(k).is_none()),
            "unsupported",
        )?;
        if let Value::Object(fields) = &mut shape
            && fields.get("return").and_then(Value::as_str) == Some("token")
        {
            fields.remove("return");
        }
        let mut request: Self = closed(bytes, shape)?;
        match &mut request {
            Self::Execute(plan) => {
                require(valid_id(&plan.run_id), "invalid_identifier")?;
                require(!plan.context.is_empty(), "invalid_context")?;
                require(!plan.evidence_policy.is_empty(), "invalid_policy")?;
                require((1..=30000).contains(&plan.timeout_ms), "invalid_timeout")?;
                require(
                    (1..=MAX_STEPS).contains(&plan.steps.len()),
                    "invalid_step_count",
                )?;
                for step in &mut plan.steps {
                    step.normalize()?;
                }
            }
            Self::Rejoin { run_id, .. } => require(valid_id(run_id), "invalid_identifier")?,
        }
        Ok(request)
    }

    /// Compact JSON in declared field order, UTF-8, defaults elided.
    pub fn encode(&self) -> Result<Vec<u8>> {
        encode(self, MAX_REQUEST_BYTES, "request_too_large")
    }
}

/// The binding key is supplied by the authenticated owner. It must scope
/// principal, incarnation and session. The client never supplies this claim.
#[derive(Clone, Debug)]
pub struct Claim {
    pub binding: String,
    pub run_id: String,
    pub plan_digest: String,
    evidence_policy: String,
    steps: Vec<StepClaim>,
}

// Keep the admitted identities for ID-only rejoin without retaining input text.
#[derive(Clone, Debug)]
struct StepClaim {
    action_digest: String,
    expectation_digest: String,
    read: bool,
    wait: bool,
}

#[derive(Debug)]
pub enum Admission {
    Execute {
        request: Request,
        claim: Claim,
    },
    /// The caller can only read the committed prefix. No fresh authority.
    Rejoin(Claim),
}

/// The owner must serialize lookup and durable insertion by (binding, run_id),
/// or insert atomically and re-admit a losing candidate against the winner.
/// `Execute` alone never authorizes input. Only the successful claimant may
/// spend the observation. Rejoin needs no unspent observation.
pub fn admit(
    bytes: &[u8],
    binding: &str,
    existing: Option<&Claim>,
    live: Option<&Observation<'_>>,
) -> Result<Admission> {
    require(!binding.is_empty(), "wrong_binding")?;
    let request = Request::decode(bytes)?;
    if let Some(saved) = existing {
        let run_id = match &request {
            Request::Rejoin { run_id, .. } => run_id,
            Request::Execute(plan) => &plan.run_id,
        };
        require(
            saved.binding == binding && saved.run_id == *run_id,
            "unknown_run",
        )?;
        if matches!(request, Request::Execute(_)) {
            require(
                saved.plan_digest == digest(&request.encode()?),
                "run_body_changed",
            )?;
        }
        return Ok(Admission::Rejoin(saved.clone()));
    }
    let Request::Execute(plan) = &request else {
        return Err(Fault::refuse("unknown_run"));
    };
    let frame = live.ok_or_else(|| Fault::refuse("invalid_context"))?;
    require(plan.context == frame.context, "invalid_context")?;
    require(
        plan.evidence_policy == frame.capabilities.evidence_policy,
        "invalid_policy",
    )?;
    let mut steps = Vec::with_capacity(plan.steps.len());
    for (index, step) in plan.steps.iter().enumerate() {
        step.check(frame, index, plan.timeout_ms)?;
        steps.push(StepClaim {
            action_digest: step.action_digest()?,
            expectation_digest: step.expectation_digest()?,
            read: step.is_read(),
            wait: step.wait_until.is_some(),
        });
    }
    let claim = Claim {
        binding: binding.into(),
        run_id: plan.run_id.clone(),
        plan_digest: digest(&request.encode()?),
        evidence_policy: plan.evidence_policy.clone(),
        steps,
    };
    Ok(Admission::Execute { request, claim })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum StepStatus {
    /// Count this input in the prefix. Never repeat it.
    Settled,
    /// Count the successful read. No input was dispatched.
    Passed,
    /// Reconcile any motion before seeking fresh admission.
    Refused,
    /// Delivery is known. Inspect live state before replanning.
    Unproved,
    /// Read or extra wait failed. Inspect live state before replanning.
    Deviated,
    /// Fence input until delivery has been reconciled.
    InputUncertain,
    /// Reconcile staged motion before seeking fresh admission.
    CancelledBeforeInput,
    /// Untouched suffix. Replan from a fresh observation, without automatic replay.
    NotAttempted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Custody {
    Released,
    /// Retain the binding until the owner reconciles delivery.
    Fenced,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub index: u8,
    #[serde(deserialize_with = "nullable")]
    pub proposal_id: Option<String>,
    pub plan_digest: String,
    pub action_digest: String,
    pub expectation_digest: String,
    pub status: StepStatus,
    pub reason: String,
    pub epoch: [u64; 2],
    pub sequence: [u64; 2],
    pub motion: bool,
    #[serde(deserialize_with = "nullable")]
    pub dispatch_count: Option<u32>,
    #[serde(deserialize_with = "nullable")]
    pub ack: Option<bool>,
    #[serde(deserialize_with = "nullable")]
    pub evidence_digest: Option<String>,
    #[serde(deserialize_with = "nullable")]
    pub stability_policy: Option<String>,
    #[serde(deserialize_with = "nullable")]
    pub stability_ms: Option<u32>,
    #[serde(deserialize_with = "nullable")]
    pub native_outcome: Option<String>,
    #[serde(deserialize_with = "nullable")]
    pub wait_outcome: Option<String>,
    pub custody: Custody,
    pub elapsed_ms: u32,
    pub evidence_policy: String,
}

impl Receipt {
    fn check(&self) -> Result<()> {
        require(
            usize::from(self.index) < MAX_STEPS
                && self.proposal_id.as_deref().is_none_or(valid_id)
                && [
                    &self.plan_digest,
                    &self.action_digest,
                    &self.expectation_digest,
                ]
                .into_iter()
                .all(|d| digest_form(d, 64))
                && self
                    .evidence_digest
                    .as_deref()
                    .is_none_or(|d| digest_form(d, 64))
                && !self.evidence_policy.is_empty(),
            "invalid_receipt",
        )?;
        use StepStatus::*;
        if matches!(self.status, Settled | Passed) {
            let [old_epoch, epoch] = self.epoch;
            let [old_sequence, sequence] = self.sequence;
            require(
                self.custody == Custody::Released
                    && epoch >= old_epoch
                    && sequence >= old_sequence
                    && matches!(self.wait_outcome.as_deref(), None | Some("verified")),
                "invalid_receipt",
            )?;
            require(
                if self.status == Settled {
                    (epoch > old_epoch || sequence > old_sequence)
                        && self
                            .stability_policy
                            .as_deref()
                            .is_some_and(|p| !p.trim().is_empty())
                        && self.stability_ms.is_some_and(|ms| ms <= self.elapsed_ms)
                        && self.native_outcome.as_deref() == Some("verified")
                } else {
                    self.evidence_digest.is_some() || self.wait_outcome.is_some()
                },
                "invalid_receipt",
            )?;
        }
        require(
            match self.status {
                Settled => {
                    self.dispatch_count == Some(1)
                        && self.ack == Some(true)
                        && self.proposal_id.is_some()
                        && self.evidence_digest.is_some()
                }
                Passed | NotAttempted => {
                    self.dispatch_count == Some(0)
                        && !self.motion
                        && self.ack.is_none()
                        && (self.status != Passed || self.proposal_id.is_none())
                }
                Refused | CancelledBeforeInput => self.dispatch_count == Some(0),
                Unproved => self.dispatch_count == Some(1),
                Deviated => matches!(self.dispatch_count, Some(0 | 1)),
                InputUncertain => {
                    self.custody == Custody::Fenced && matches!(self.dispatch_count, None | Some(1))
                }
            },
            "invalid_dispatch",
        )
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        bounded(bytes, MAX_RECEIPT_BYTES, "receipt_too_large")?;
        let receipt: Self = closed(bytes, serde_json::from_slice(bytes).map_err(wire_error)?)?;
        receipt.check()?;
        Ok(receipt)
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.check()?;
        encode(self, MAX_RECEIPT_BYTES, "receipt_too_large")
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub enum ReplySchema {
    #[serde(rename = "standpoint.run.reply/v1")]
    V1,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RunStatus {
    /// Continue with next_context when supplied, otherwise observe again.
    Completed,
    /// Inspect the first non-prefix receipt and follow its recovery rule.
    Stopped,
    /// Reconcile delivery and custody before planning any further input.
    Cancelled,
    /// Rejoin under the original binding. Do not redispatch.
    Pending,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Timing {
    pub elapsed_ms: u32,
    pub queue_ms: u32,
}

// Measure embedded objects before whitespace or escaping is normalized.
fn receipts<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Vec<Receipt>, D::Error> {
    let raw = Vec::<&RawValue>::deserialize(d)?;
    raw.into_iter()
        .map(|value| {
            if value.get().len() > MAX_RECEIPT_BYTES {
                return Err(de::Error::custom("receipt_too_large"));
            }
            serde_json::from_str(value.get()).map_err(de::Error::custom)
        })
        .collect()
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reply {
    pub schema: ReplySchema,
    pub run_id: String,
    pub plan_digest: String,
    pub evidence_policy: String,
    pub status: RunStatus,
    pub verified_prefix: u8,
    #[serde(deserialize_with = "nullable")]
    pub stop_index: Option<u8>,
    pub reason: String,
    #[serde(deserialize_with = "receipts")]
    pub receipts: Vec<Receipt>,
    pub timing: Timing,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub next_context: Option<String>,
}

impl Reply {
    fn check(&self, claim: &Claim) -> Result<()> {
        use StepStatus::*;
        require(
            valid_id(&self.run_id)
                && digest_form(&self.plan_digest, 64)
                && !self.evidence_policy.is_empty()
                && self.receipts.len() <= MAX_STEPS,
            "invalid_reply",
        )?;
        require(
            self.run_id == claim.run_id
                && self.plan_digest == claim.plan_digest
                && self.evidence_policy == claim.evidence_policy
                && match self.status {
                    RunStatus::Pending => self.receipts.len() <= claim.steps.len(),
                    _ => self.receipts.len() == claim.steps.len(),
                },
            "receipt_mismatch",
        )?;
        require(
            self.next_context
                .as_ref()
                .is_none_or(|c| !c.is_empty() && self.status == RunStatus::Completed),
            "invalid_continuation",
        )?;
        for (index, (r, step)) in self.receipts.iter().zip(&claim.steps).enumerate() {
            r.encode()?;
            require(
                usize::from(r.index) == index
                    && r.plan_digest == self.plan_digest
                    && r.evidence_policy == self.evidence_policy
                    && r.action_digest == step.action_digest
                    && r.expectation_digest == step.expectation_digest
                    && match r.status {
                        Settled => !step.read && (!step.wait || r.wait_outcome.is_some()),
                        Passed => step.read,
                        _ => {
                            !step.read
                                || (r.dispatch_count == Some(0) && !r.motion && r.ack.is_none())
                        }
                    },
                "receipt_mismatch",
            )?;
        }
        let prefix = self
            .receipts
            .iter()
            .take_while(|r| matches!(r.status, Settled | Passed))
            .count();
        require(
            prefix == usize::from(self.verified_prefix),
            "invalid_prefix",
        )?;
        let suffix = &self.receipts[prefix..];
        require(
            match self.status {
                RunStatus::Completed => {
                    prefix > 0 && suffix.is_empty() && self.stop_index.is_none()
                }
                RunStatus::Pending => suffix.is_empty() && self.stop_index.is_none(),
                RunStatus::Stopped | RunStatus::Cancelled => {
                    self.stop_index == Some(self.verified_prefix)
                        && suffix.split_first().is_some_and(|(stop, tail)| {
                            stop.status != NotAttempted
                                && tail
                                    .iter()
                                    .all(|r| r.status == NotAttempted && r.custody == stop.custody)
                        })
                }
            },
            "invalid_stop_index",
        )
    }

    /// Validate against the original admission before exposing a continuation.
    pub fn decode(bytes: &[u8], claim: &Claim) -> Result<Self> {
        bounded(bytes, MAX_REPLY_BYTES, "reply_too_large")?;
        let reply: Self = closed(bytes, serde_json::from_slice(bytes).map_err(wire_error)?)?;
        reply.check(claim)?;
        Ok(reply)
    }

    pub fn encode(&self, claim: &Claim) -> Result<Vec<u8>> {
        self.check(claim)?;
        encode(self, MAX_REPLY_BYTES, "reply_too_large")
    }
}
