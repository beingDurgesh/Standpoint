//! Private, reviewer-provisioned Run templates. A review is an immutable
//! catalogue entry shared by every holder using this qualified tuple. The
//! wire cannot supply a verifier, an artifact, a scope or a qualification.
use super::*;
use crate::run_reactor::Control;
use std::{
    collections::BTreeSet,
    sync::{Arc, Mutex, MutexGuard, RwLock, RwLockReadGuard},
};

/// Implemented by the trusted signing service adapter. Verify the detached
/// signature over the exact message with the public key pinned by the owner.
pub trait Verifier: Send + Sync {
    fn verify(&self, pin: &str, message: &[u8], signature: &[u8]) -> bool;
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    /// Digest of the authenticated application build or bound browser origin.
    pub application: String,
    pub fixture: String,
    pub profile: String,
    pub verifier: String,
    pub evidence_policy: String,
    pub permissions: String,
    pub generation: u64,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Slot {
    Target,
    Text { max_bytes: usize },
    Integer { min: u32, max: u32 },
    Boolean,
    Choice { values: Vec<String> },
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Instruction {
    FocusClick {
        target: String,
        timeout_ms: u32,
    },
    Choose {
        target: String,
        keysym: String,
        value: String,
        timeout_ms: u32,
    },
    Click {
        target: String,
        timeout_ms: u32,
    },
    Type {
        target: String,
        text: String,
        timeout_ms: u32,
    },
    Key {
        target: String,
        keysym: String,
        timeout_ms: u32,
    },
    Focused {
        target: String,
        equals: String,
        timeout_ms: u32,
    },
    Text {
        target: String,
        exact: String,
        timeout_ms: u32,
    },
    Point {
        x: String,
        y: String,
        area: Rect,
        timeout_ms: u32,
    },
    Match {
        source: Rect,
        search: Rect,
        offset: Point,
        area: Rect,
        timeout_ms: u32,
    },
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Template {
    schema: String,
    id: String,
    scope: Scope,
    slots: BTreeMap<String, Slot>,
    steps: Vec<Instruction>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Skill {
    id: String,
    sha256: String,
    #[serde(deserialize_with = "parameters")]
    params: BTreeMap<String, Value>,
}

// Deserialize from the original stream. In particular, escaped aliases must
// not silently replace an earlier parameter before the consent hash.
fn parameters<'de, D: Deserializer<'de>>(
    d: D,
) -> std::result::Result<BTreeMap<String, Value>, D::Error> {
    struct Params;
    impl<'de> de::Visitor<'de> for Params {
        type Value = BTreeMap<String, Value>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("parameter object")
        }
        fn visit_map<A: de::MapAccess<'de>>(
            self,
            mut map: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            let mut out = BTreeMap::new();
            while let Some((key, value)) = map.next_entry::<String, Value>()? {
                if out.insert(key, value).is_some() {
                    return Err(de::Error::duplicate_field("parameter"));
                }
            }
            Ok(out)
        }
    }
    d.deserialize_map(Params)
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Invocation {
    schema: RequestSchema,
    mode: String,
    context: String,
    run_id: String,
    evidence_policy: String,
    timeout_ms: u32,
    #[serde(rename = "return", default, skip_serializing_if = "Return::token")]
    projection: Return,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    chain: Option<Chain>,
    skill: Skill,
}

impl Invocation {
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self> {
        bounded(bytes, MAX_REQUEST_BYTES, "request_too_large")?;
        let mut shape = shape::<Self>(bytes)?;
        require(shape.get("steps").is_none(), "skill_with_steps")?;
        if shape["return"] == "token" {
            shape.as_object_mut().unwrap().remove("return");
        }
        let call: Self = closed(bytes, shape)?;
        require(
            call.mode == "execute"
                && valid_id(&call.run_id)
                && valid_id(&call.skill.id)
                && digest_form(&call.skill.sha256, 64),
            "invalid_request",
        )?;
        require(!call.context.is_empty(), "invalid_context")?;
        require(
            call.skill
                .params
                .iter()
                .all(|(k, v)| valid_id(k) && (v.is_boolean() || v.is_i64() || v.is_string())),
            "invalid_slot",
        )?;
        Ok(call)
    }

    pub(crate) fn rejoin(&self) -> Result<Vec<u8>> {
        Request::Rejoin {
            schema: RequestSchema::V1,
            run_id: self.run_id.clone(),
        }
        .encode()
    }

    pub(crate) fn context(&self) -> &str {
        &self.context
    }
}

struct Slots<'a> {
    kinds: &'a BTreeMap<String, Slot>,
    values: &'a BTreeMap<String, Value>,
    used: BTreeSet<String>,
}

impl Slots<'_> {
    fn get(&mut self, key: &str) -> Result<(&Slot, &Value)> {
        self.used.insert(key.to_owned());
        self.kinds
            .get(key)
            .zip(self.values.get(key))
            .ok_or_else(|| Fault::refuse("invalid_slot"))
    }
    fn text(&mut self, key: &str, target: bool) -> Result<String> {
        let (kind, v) = self.get(key)?;
        let s = v.as_str().ok_or_else(|| Fault::refuse("invalid_slot"))?;
        let valid = match kind {
            Slot::Target => target && valid_id(s),
            Slot::Text { max_bytes } => {
                !target
                    && (1..=1024).contains(max_bytes)
                    && s.len() <= *max_bytes
                    && valid_text(s, true)
            }
            Slot::Choice { values } => !target && values.iter().any(|a| a == s),
            _ => false,
        };
        require(valid, "invalid_slot")?;
        Ok(s.to_owned())
    }
    fn target(&mut self, key: &str) -> Result<Locator> {
        Ok(Locator::Id {
            id: self.text(key, true)?,
        })
    }
    fn integer(&mut self, key: &str) -> Result<u32> {
        if let (Slot::Integer { min, max }, v) = self.get(key)?
            && let Some(n) = v.as_u64().and_then(|n| u32::try_from(n).ok())
            && (*min..=*max).contains(&n)
        {
            return Ok(n);
        }
        Err(Fault::refuse("invalid_slot"))
    }
    fn step(&mut self, inst: &Instruction) -> Result<Step> {
        use Instruction::*;
        let mut wait_until = None;
        let (action, target, expect, timeout) = match inst {
            FocusClick { target, timeout_ms } => {
                wait_until = Some(Predicate::Node {
                    target: self.target(target)?,
                    property: "focused".into(),
                    equals: PropertyValue::Flag(true),
                });
                (
                    Action::Click {},
                    Some(self.target(target)?),
                    Some(Expect::State {}),
                    timeout_ms,
                )
            }
            Choose {
                target,
                keysym,
                value,
                timeout_ms,
            } => {
                require(
                    matches!(self.kinds.get(keysym), Some(Slot::Choice { .. }))
                        && matches!(self.kinds.get(value), Some(Slot::Choice { .. })),
                    "invalid_slot",
                )?;
                wait_until = Some(Predicate::Node {
                    target: self.target(target)?,
                    property: "value".into(),
                    equals: PropertyValue::Text(self.text(value, false)?),
                });
                (
                    Action::Key {
                        keysym: self.text(keysym, false)?,
                    },
                    Some(self.target(target)?),
                    Some(Expect::State {}),
                    timeout_ms,
                )
            }
            Click { target, timeout_ms } => (
                Action::Click {},
                Some(self.target(target)?),
                Some(Expect::State {}),
                timeout_ms,
            ),
            Type {
                target,
                text,
                timeout_ms,
            } => (
                Action::Type {
                    text: self.text(text, false)?,
                },
                Some(self.target(target)?),
                Some(Expect::Value {}),
                timeout_ms,
            ),
            Key {
                target,
                keysym,
                timeout_ms,
            } => {
                require(
                    matches!(self.kinds.get(keysym), Some(Slot::Choice { .. })),
                    "invalid_slot",
                )?;
                (
                    Action::Key {
                        keysym: self.text(keysym, false)?,
                    },
                    Some(self.target(target)?),
                    Some(Expect::State {}),
                    timeout_ms,
                )
            }
            Focused {
                target,
                equals,
                timeout_ms,
            } => {
                let (Slot::Boolean, Value::Bool(flag)) = self.get(equals)? else {
                    return Err(Fault::refuse("invalid_slot"));
                };
                let equals = PropertyValue::Flag(*flag);
                wait_until = Some(Predicate::Node {
                    target: self.target(target)?,
                    property: "focused".into(),
                    equals,
                });
                (Action::Assert {}, None, None, timeout_ms)
            }
            Text {
                target,
                exact,
                timeout_ms,
            } => {
                wait_until = Some(Predicate::Text {
                    target: self.target(target)?,
                    exact: self.text(exact, false)?,
                });
                (Action::Assert {}, None, None, timeout_ms)
            }
            Point {
                x,
                y,
                area,
                timeout_ms,
            } => (
                Action::ClickAt {},
                Some(Locator::Point {
                    x: self.integer(x)?,
                    y: self.integer(y)?,
                }),
                Some(Expect::Region { r#box: *area }),
                timeout_ms,
            ),
            Match {
                source,
                search,
                offset,
                area,
                timeout_ms,
            } => (
                Action::ClickAt {},
                Some(Locator::Match {
                    r#ref: Reference { r#box: *source },
                    search: *search,
                    offset: super::Point {
                        x: offset.x,
                        y: offset.y,
                    },
                    await_ms: *timeout_ms,
                }),
                Some(Expect::Region { r#box: *area }),
                timeout_ms,
            ),
        };
        Ok(Step {
            action,
            target,
            expect,
            timeout_ms: *timeout,
            precondition: None,
            wait_until,
            independent: None,
        })
    }
}

impl Template {
    // Reject dangling references and literal IDs even when the artifact
    // itself has a valid signature. No template can carry a target grant.
    fn validate_slots(&self) -> Result<()> {
        let mut values = BTreeMap::new();
        for (key, slot) in &self.slots {
            let value = match slot {
                Slot::Target | Slot::Text { .. } => Value::String("x".into()),
                Slot::Integer { min, .. } => Value::from(*min),
                Slot::Boolean => Value::Bool(false),
                Slot::Choice { values } => Value::String(
                    values
                        .first()
                        .ok_or_else(|| Fault::refuse("invalid_template"))?
                        .clone(),
                ),
            };
            values.insert(key.clone(), value);
        }
        let mut slots = Slots {
            kinds: &self.slots,
            values: &values,
            used: BTreeSet::new(),
        };
        for inst in &self.steps {
            let mut step = slots
                .step(inst)
                .map_err(|_| Fault::refuse("invalid_template"))?;
            step.normalize()?;
        }
        require(slots.used.len() == self.slots.len(), "invalid_template")
    }
}

/// Signed evidence is produced by the independent reviewer, never by a
/// holder. Each proof and readback digest covers its own run and fixture.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Oracle {
    pub run_id: String,
    pub proof: String,
    pub readback: String,
    pub verified_prefix: usize,
    pub released: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Negative {
    pub target: String,
    pub effect: String,
    pub custody: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    pub runs: Vec<Oracle>,
    /// One ordered set of rejected mutant transcripts per expanded step.
    pub negatives: Vec<Negative>,
}

struct State {
    qualification: Option<String>,
    fence: Option<&'static str>,
    active: BTreeMap<String, Control>,
}

pub struct Review {
    template: Template,
    sha256: String,
    pin: String,
    verifier: Arc<dyn Verifier>,
    challenge: String,
    state: Mutex<State>,
    handoff: RwLock<()>,
}

impl Review {
    /// Open a single immutable canonical artifact. A restart always starts
    /// unqualified. A recorded signature cannot clear a later quarantine.
    pub fn open(
        pin: &str,
        verifier: Arc<dyn Verifier>,
        bytes: &[u8],
        signature: &[u8],
    ) -> Result<Self> {
        bounded(bytes, MAX_REQUEST_BYTES, "request_too_large")?;
        require(
            digest_form(pin, 64) && verifier.verify(pin, bytes, signature),
            "skill_signature",
        )?;
        let shape = shape::<Template>(bytes)?;
        // Canonical compact, sorted JSON also rules out duplicate slot keys.
        require(serde_json::to_vec(&shape)? == bytes, "invalid_template")?;
        let t: Template = closed(bytes, shape)?;
        let s = &t.scope;
        require(
            t.schema == "standpoint.run.skill/v1"
                && valid_id(&t.id)
                && (1..=MAX_STEPS).contains(&t.steps.len())
                && t.slots.iter().all(|(k, slot)| {
                    valid_id(k)
                        && match slot {
                            Slot::Target | Slot::Boolean => true,
                            Slot::Integer { min, max } => min <= max,
                            Slot::Text { max_bytes } => (1..=1024).contains(max_bytes),
                            Slot::Choice { values } => {
                                (1..=16).contains(&values.len())
                                    && values.iter().collect::<BTreeSet<_>>().len() == values.len()
                                    && values
                                        .iter()
                                        .all(|v| v.len() <= 1024 && valid_text(v, false))
                            }
                        }
                })
                && valid_id(&s.profile)
                && !s.evidence_policy.is_empty()
                && s.generation > 0
                && [&s.application, &s.fixture, &s.verifier, &s.permissions]
                    .iter()
                    .all(|v| digest_form(v, 64)),
            "invalid_template",
        )?;
        t.validate_slots()?;
        Ok(Self {
            template: t,
            sha256: digest(bytes),
            pin: pin.to_owned(),
            verifier,
            challenge: crate::token()?,
            state: Mutex::new(State {
                qualification: None,
                fence: None,
                active: BTreeMap::new(),
            }),
            handoff: RwLock::new(()),
        })
    }

    fn state(&self) -> Result<MutexGuard<'_, State>> {
        self.state
            .lock()
            .map_err(|_| Fault::refuse("skill_quarantined"))
    }

    /// The reviewer signs only after checking current revocation, resolved
    /// journal custody, and the independent evidence on this exact tuple.
    pub fn message(&self, evidence: &Evidence) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&(
            "standpoint.skill.qualification/v1",
            &self.challenge,
            &self.pin,
            &self.template.id,
            &self.sha256,
            &self.template.scope,
            evidence,
        ))?)
    }

    pub fn qualify(&self, evidence: &Evidence, signature: &[u8]) -> Result<()> {
        let message = self.message(evidence)?;
        require(
            self.verifier.verify(&self.pin, &message, signature),
            "skill_signature",
        )?;
        let mut ids = BTreeSet::new();
        let mut seen = BTreeSet::new();
        let n = self.template.steps.len();
        let mut unique = |v: &String| digest_form(v, 64) && seen.insert(v.clone());
        require(
            evidence.runs.len() >= 20
                && evidence.negatives.len() == n
                && evidence.runs.iter().all(|r| {
                    r.released
                        && r.verified_prefix == n
                        && valid_id(&r.run_id)
                        && ids.insert(&r.run_id)
                        && unique(&r.proof)
                        && unique(&r.readback)
                })
                && evidence
                    .negatives
                    .iter()
                    .all(|m| unique(&m.target) && unique(&m.effect) && unique(&m.custody)),
            "skill_evidence",
        )?;
        let mut state = self.state()?;
        require(
            state.fence.is_none() && state.qualification.is_none(),
            "skill_quarantined",
        )?;
        state.qualification = Some(digest(&message));
        Ok(())
    }

    /// Reviewer-side PK1 lookup. This result is evidence, never authority.
    pub fn qualification(&self, scope: &Scope) -> Result<String> {
        if scope != &self.template.scope {
            self.quarantine();
            return Err(Fault::refuse("skill_scope"));
        }
        let state = self.state()?;
        if let Some(reason) = state.fence {
            return Err(Fault::refuse(reason));
        }
        state
            .qualification
            .clone()
            .ok_or_else(|| Fault::refuse("skill_unqualified"))
    }

    fn stop(&self, reason: &'static str) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.fence.get_or_insert(reason);
        // Interrupt only these tickets. Control orders cancellation against
        // PendingInput::send, including CDP's immediate nonblocking write.
        for control in state.active.values() {
            control.cancel();
        }
    }
    /// Interrupt first so an in-progress hover can stop before its press.
    /// A reviewer acknowledges revocation only after wait_fenced returns.
    pub fn withdraw(&self) {
        self.stop("skill_revoked")
    }
    pub(crate) fn quarantine(&self) {
        self.stop("skill_quarantined")
    }

    /// Final withdrawal barrier for a reviewer thread. A staged visual send
    /// also checks the ticket after motion. An already entered native call
    /// must return before we can report that no further write is possible.
    pub fn wait_fenced(&self) -> Result<()> {
        require(self.state()?.fence.is_some(), "skill_not_fenced")?;
        drop(
            self.handoff
                .write()
                .map_err(|_| Fault::refuse("skill_quarantined"))?,
        );
        Ok(())
    }

    pub(crate) fn attach(&self, scope: &Scope, control: Control) -> Result<Ticket<'_>> {
        self.qualification(scope)?;
        let id = crate::token()?;
        let mut state = self.state()?;
        if let Some(reason) = state.fence {
            return Err(Fault::refuse(reason));
        }
        state.active.insert(id.clone(), control);
        Ok(Ticket { review: self, id })
    }

    pub(crate) fn handoff(&self) -> Result<RwLockReadGuard<'_, ()>> {
        let guard = self
            .handoff
            .read()
            .map_err(|_| Fault::refuse("skill_quarantined"))?;
        if let Some(reason) = self.state()?.fence {
            return Err(Fault::refuse(reason));
        }
        Ok(guard)
    }

    pub(crate) fn expand(&self, call: Invocation) -> Result<(Vec<u8>, String)> {
        require(call.skill.id == self.template.id, "unknown_skill")?;
        require(call.skill.sha256 == self.sha256, "skill_digest")?;
        require(
            call.evidence_policy == self.template.scope.evidence_policy,
            "invalid_policy",
        )?;
        let mut slots = Slots {
            kinds: &self.template.slots,
            values: &call.skill.params,
            used: BTreeSet::new(),
        };
        require(slots.kinds.keys().eq(slots.values.keys()), "invalid_slot")?;
        let steps = self
            .template
            .steps
            .iter()
            .map(|s| slots.step(s))
            .collect::<Result<Vec<_>>>()?;
        require(slots.used.len() == slots.kinds.len(), "invalid_slot")?;
        // Scope the ordinary inline context to the original holder consent.
        // The frame ID, live checks and journal key are unchanged. Only the
        // digest is retained, never the parameter map or a reusable grant.
        let context = digest(&serde_json::to_vec(&(
            "standpoint.skill.context/v1",
            &self.pin,
            &call,
        ))?);
        let plan = Plan {
            schema: call.schema,
            context: context.clone(),
            run_id: call.run_id,
            evidence_policy: call.evidence_policy,
            timeout_ms: call.timeout_ms,
            projection: call.projection,
            chain: call.chain,
            steps,
        };
        Ok((Request::Execute(plan).encode()?, context))
    }
}

pub(crate) struct Ticket<'a> {
    review: &'a Review,
    id: String,
}
impl Drop for Ticket<'_> {
    fn drop(&mut self) {
        if let Ok(mut state) = self.review.state() {
            state.active.remove(&self.id);
        }
        if std::thread::panicking() {
            self.review.quarantine();
        }
    }
}
