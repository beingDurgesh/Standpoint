//! Closed Standpoint run wire contract. Only `admit` joins a decoded plan to the
//! server's observation or a previous claim. Both reply codecs require that
//! claim, including on rejoin. Nothing here issues grants or input.
use crate::{
    Fault, Result,
    action::{Hold, mono_ns, run_journal::ReceiptTiming, valid_id, valid_text},
    frame::digest,
    native::digest_form,
    require,
};
use serde::{Deserialize, Deserializer, Serialize, de, de::IntoDeserializer};
use serde_json::{Value, value::RawValue};
use std::{collections::BTreeMap, fmt};

#[path = "run_skills.rs"]
pub mod skills;

pub const MAX_REQUEST_BYTES: usize = 8192;
pub const MAX_RECEIPT_BYTES: usize = 1024;
pub const MAX_REPLY_BYTES: usize = 32768;
pub const MAX_STEPS: usize = 16;
// Match the normal JSON decoder's nesting limit during diagnostic replay.
const JSON_DEPTH_LIMIT: usize = 128;

#[derive(Debug)]
enum WireCondition {
    DuplicateKey,
    UnknownField,
    UnsupportedTag,
    InvalidInteger,
    InvalidRequest,
}

impl WireCondition {
    fn diagnostic(&self) -> (&'static str, &'static str) {
        match self {
            Self::DuplicateKey => ("duplicate_key", "unique object keys"),
            Self::UnknownField => ("unknown_field", "schema-defined fields"),
            Self::UnsupportedTag => ("unsupported_tag", "supported tag"),
            Self::InvalidInteger => ("invalid_integer", "integer in range"),
            Self::InvalidRequest => ("invalid_request", "valid Run JSON"),
        }
    }
}

impl fmt::Display for WireCondition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.diagnostic().0)
    }
}

impl std::error::Error for WireCondition {}

impl de::Error for WireCondition {
    fn custom<T: fmt::Display>(_: T) -> Self {
        Self::InvalidRequest
    }
    fn duplicate_field(_: &'static str) -> Self {
        Self::DuplicateKey
    }
    fn unknown_field(_: &str, _: &'static [&'static str]) -> Self {
        Self::UnknownField
    }
    fn unknown_variant(_: &str, _: &'static [&'static str]) -> Self {
        Self::UnsupportedTag
    }
    fn invalid_type(value: de::Unexpected<'_>, _: &dyn de::Expected) -> Self {
        match value {
            de::Unexpected::Float(_) => Self::InvalidInteger,
            _ => Self::InvalidRequest,
        }
    }
    fn invalid_value(value: de::Unexpected<'_>, _: &dyn de::Expected) -> Self {
        match value {
            de::Unexpected::Signed(_) | de::Unexpected::Unsigned(_) => Self::InvalidInteger,
            _ => Self::InvalidRequest,
        }
    }
}

// Replay only a failed decode with an error type that receives Serde's typed
// conditions. Raw members preserve duplicate keys and numeric tokens while
// the same derived wire types still own field and variant admission.
fn wire_error<T: de::DeserializeOwned>(bytes: &[u8]) -> Fault {
    let condition = serde_json::from_slice::<&RawValue>(bytes)
        .ok()
        .and_then(|raw| T::deserialize(WireValue { raw, depth: 0 }).err())
        .unwrap_or(WireCondition::InvalidRequest);
    let (code, expected) = condition.diagnostic();
    Fault::wire(code, "/", expected)
}

struct ObjectEntries<'de>(Vec<(String, &'de RawValue)>);

impl<'de> Deserialize<'de> for ObjectEntries<'de> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct Object;
        impl<'de> de::Visitor<'de> for Object {
            type Value = ObjectEntries<'de>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_map<A: de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut entries = Vec::new();
                while let Some(entry) = map.next_entry()? {
                    entries.push(entry);
                }
                Ok(ObjectEntries(entries))
            }
        }
        deserializer.deserialize_map(Object)
    }
}

type WireResult<T> = std::result::Result<T, WireCondition>;

#[derive(Clone, Copy)]
struct WireValue<'de> {
    raw: &'de RawValue,
    depth: usize,
}

impl<'de> WireValue<'de> {
    fn child(self, raw: &'de RawValue) -> Self {
        Self {
            raw,
            depth: self.depth + 1,
        }
    }

    fn object(self) -> WireResult<impl de::MapAccess<'de, Error = WireCondition>> {
        let ObjectEntries(entries) =
            serde_json::from_str(self.raw.get()).map_err(|_| WireCondition::InvalidRequest)?;
        Ok(de::value::MapDeserializer::new(
            entries
                .into_iter()
                .map(move |(key, raw)| (key, self.child(raw))),
        ))
    }
}

impl<'de> IntoDeserializer<'de, WireCondition> for WireValue<'de> {
    type Deserializer = Self;

    fn into_deserializer(self) -> Self {
        self
    }
}

impl<'de> Deserializer<'de> for WireValue<'de> {
    type Error = WireCondition;

    fn deserialize_any<V: de::Visitor<'de>>(self, visitor: V) -> WireResult<V::Value> {
        let raw = self.raw.get();
        if self.depth >= JSON_DEPTH_LIMIT {
            return Err(WireCondition::InvalidRequest);
        }
        match raw.as_bytes()[0] {
            b'{' => visitor.visit_map(self.object()?),
            b'[' => {
                let items: Vec<&RawValue> =
                    serde_json::from_str(raw).map_err(|_| WireCondition::InvalidRequest)?;
                visitor.visit_seq(de::value::SeqDeserializer::new(
                    items.into_iter().map(|item| self.child(item)),
                ))
            }
            b'-' | b'0'..=b'9' => {
                // RawValue already checked the token's syntax. An unrepresentable
                // number (including exponents beyond f64) is an integer refusal.
                let number: serde_json::Number =
                    serde_json::from_str(raw).map_err(|_| WireCondition::InvalidInteger)?;
                if let Some(value) = number.as_u64() {
                    visitor.visit_u64(value)
                } else if let Some(value) = number.as_i64() {
                    visitor.visit_i64(value)
                } else {
                    visitor.visit_f64(number.as_f64().ok_or(WireCondition::InvalidInteger)?)
                }
            }
            b'"' => visitor.visit_string(
                serde_json::from_str(raw).map_err(|_| WireCondition::InvalidRequest)?,
            ),
            b't' => visitor.visit_bool(true),
            b'f' => visitor.visit_bool(false),
            _ => visitor.visit_unit(),
        }
    }

    fn deserialize_option<V: de::Visitor<'de>>(self, visitor: V) -> WireResult<V::Value> {
        if self.raw.get() == "null" {
            visitor.visit_none()
        } else {
            visitor.visit_some(self)
        }
    }

    fn deserialize_enum<V: de::Visitor<'de>>(
        self,
        _: &'static str,
        _: &'static [&'static str],
        visitor: V,
    ) -> WireResult<V::Value> {
        match self.raw.get().as_bytes()[0] {
            b'"' => {
                let tag: String = serde_json::from_str(self.raw.get())
                    .map_err(|_| WireCondition::InvalidRequest)?;
                visitor.visit_enum(tag.into_deserializer())
            }
            b'{' if self.depth < JSON_DEPTH_LIMIT => {
                visitor.visit_enum(de::value::MapAccessDeserializer::new(self.object()?))
            }
            _ => Err(WireCondition::InvalidRequest),
        }
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf unit unit_struct newtype_struct seq tuple tuple_struct
        map struct identifier ignored_any
    }
}

fn bounded(bytes: &[u8], limit: usize, code: &str) -> Result<()> {
    require(bytes.len() <= limit, code)?;
    std::str::from_utf8(bytes).map_err(|_| Fault::wire("invalid_utf8", "/", "UTF-8 JSON"))?;
    Ok(())
}

fn shape<T: de::DeserializeOwned>(bytes: &[u8]) -> Result<Value> {
    serde_json::from_slice(bytes).map_err(|_| wire_error::<T>(bytes))
}

// Serde also accepts positional arrays for structs and singleton maps for
// unit variants. Require the exact JSON shapes, independent of key order.
// Always decode the original bytes into closed types to catch duplicate keys.
fn closed<T: de::DeserializeOwned + Serialize>(bytes: &[u8], shape: Value) -> Result<T> {
    let typed: T = serde_json::from_slice(bytes).map_err(|_| wire_error::<T>(bytes))?;
    if serde_json::to_value(&typed)? != shape {
        let (code, expected) = WireCondition::InvalidRequest.diagnostic();
        return Err(Fault::wire(code, "/", expected));
    }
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
    Type {
        text: String,
    },
    Key {
        keysym: String,
    },
    Scroll {
        dx: i16,
        dy: i16,
    },
    /// It starts at the target.
    Hold(Hold),
    Wait {},
    Assert {},
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Expect {
    State {},
    Region {
        r#box: Rect,
    },
    Value {},
    Document {},
    /// Known delivery alone. The step ends UNPROVED and stops the Run, unless
    /// its own `wait_until`, unmet before the click, is met after it.
    Delivery {},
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
    /// One new accessible match in the container that holds an issued control.
    /// A match that was there when the wait began never counts.
    Appears {
        container: Locator,
        role: String,
        name: String,
    },
    /// The container's text differs from the start of the wait and then stays
    /// the same for this long.
    TextStable {
        container: Locator,
        for_ms: u32,
    },
}

impl Predicate {
    /// The issued control that names the container of a page wait.
    pub(crate) fn container(&self) -> Option<&Locator> {
        match self {
            Self::Appears { container, .. } | Self::TextStable { container, .. } => Some(container),
            _ => None,
        }
    }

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
            // `allow_event` is false for a precondition and inside an event.
            Self::Appears { .. } | Self::TextStable { .. } if !allow_event => {
                Err(Fault::refuse("wait_step_required"))
            }
            Self::Appears { .. } | Self::TextStable { .. } if frame.route != Route::Cdp => {
                Err(Fault::refuse("unsupported_predicate"))
            }
            Self::Appears {
                container,
                role,
                name,
            } => {
                Self::check_container(container)?;
                // The receipt repeats both, so they must fit beside its digests.
                let bounded = |text: &str, limit: usize| {
                    !text.trim().is_empty()
                        && text.chars().count() <= limit
                        && !text.chars().any(char::is_control)
                };
                require(
                    bounded(role, 32) && role.bytes().all(|b| b.is_ascii_alphanumeric()),
                    "invalid_role",
                )?;
                require(
                    bounded(name, 120) && serde_json::to_vec(name)?.len() <= 180,
                    "invalid_name",
                )
            }
            Self::TextStable { container, for_ms } => {
                Self::check_container(container)?;
                require((1..=timeout).contains(for_ms), "invalid_stability")
            }
        }
    }

    fn check_container(container: &Locator) -> Result<()> {
        match container {
            Locator::Id { id } => require(valid_id(id), "invalid_identifier"),
            _ => Err(Fault::refuse("unsupported_target")),
        }
    }
}

/// What a page wait matched. The box is null when the match is outside the view.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Matched {
    Appears {
        role: String,
        name: String,
        #[serde(deserialize_with = "nullable")]
        r#box: Option<Rect>,
    },
    /// SHA-256 and code points of the container's rendered text (`innerText`).
    TextStable {
        sha256: String,
        chars: u32,
        stable_ms: u32,
    },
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
            Action::Key { keysym } => crate::action::chord(keysym).map(drop),
            Action::Scroll { dx, dy } => {
                let distance = u32::from(dx.unsigned_abs()) + u32::from(dy.unsigned_abs());
                require((1..=16).contains(&distance), "invalid_scroll_delta")
            }
            Action::Hold(hold) => hold.check(),
            _ => Ok(()),
        }
    }

    fn check(&self, frame: &Observation<'_>, index: usize, run_ms: u32) -> Result<Option<u32>> {
        require(self.timeout_ms <= run_ms, "invalid_timeout")?;
        if let Some(predicate) = &self.precondition {
            predicate.check(frame, index, self.timeout_ms, false)?;
        }
        let delivery = matches!(self.expect, Some(Expect::Delivery {}));
        if let Some(predicate) = &self.wait_until {
            // A page wait has a start of its own. A proved input step or a
            // single sample does not.
            require(
                predicate.container().is_none()
                    || delivery
                    || matches!(self.action, Action::Wait {}),
                "wait_step_required",
            )?;
            require(
                !delivery || !matches!(predicate, Predicate::Event { .. }),
                "invalid_event",
            )?;
            predicate.check(frame, index, self.timeout_ms, true)?;
        }
        if self.is_read() {
            return Ok(None);
        }
        let (Some(target), Some(expect)) = (&self.target, &self.expect) else {
            return Err(Fault::refuse("invalid_input_step"));
        };
        target.check(frame, index, self.timeout_ms)?;
        if let Action::Hold(hold) = &self.action {
            require(
                hold.path
                    .iter()
                    .all(|p| u32::from(p.x) < frame.width && u32::from(p.y) < frame.height),
                "outside_frame",
            )?;
        }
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
            _ => {
                return Err(Fault::wire(
                    "unsupported_target",
                    &format!("/steps/{index}/target"),
                    match frame.route {
                        Route::Atspi | Route::Cdp => "id | relation | point | match",
                        Route::Visual => "point | match",
                        Route::Serial => "session",
                    },
                ));
            }
        };
        // Name the field to correct with the kinds that can prove this target.
        // `delivery` proves nothing, so it is never offered as a correction.
        // contracts/wire.py recomputes both from the submitted plan.
        let unsupported = |field: &str, kinds: &str| {
            let path = format!("/steps/{index}/{field}/kind");
            Fault::wire("unsupported_expectation", &path, kinds)
        };
        let proofs = match (route, &self.action) {
            (
                Route::Visual,
                Action::ClickAt {}
                | Action::RightClick {}
                | Action::Scroll { .. }
                | Action::Hold(..)
                | Action::Type { .. }
                | Action::Key { .. },
            ) => "region",
            (Route::Atspi | Route::Cdp | Route::Serial, Action::Type { .. }) => "value",
            (Route::Cdp, Action::Click {} | Action::Key { .. }) => "state | document",
            (Route::Atspi, Action::Click {} | Action::Key { .. })
            | (Route::Serial, Action::Key { .. }) => "state",
            _ => {
                return Err(unsupported(
                    "action",
                    match route {
                        Route::Visual => "click_at | right_click | scroll | type | key | hold",
                        Route::Atspi | Route::Cdp => "click | type | key",
                        Route::Serial => "type | key",
                    },
                ));
            }
        };
        let proof = match expect {
            Expect::State {} => "state",
            Expect::Region { .. } => "region",
            Expect::Value {} => "value",
            Expect::Document {} => "document",
            Expect::Delivery {} => "delivery",
        };
        let pressed = delivery && route == Route::Cdp && matches!(self.action, Action::Click {});
        if !pressed && !proofs.split(" | ").any(|kind| kind == proof) {
            return Err(unsupported("expect", proofs));
        }
        frame
            .capabilities
            .min_room_ms
            .get(&route)
            .map(|&minimum| {
                let held = match &self.action {
                    Action::Hold(hold) => u32::from(hold.ms),
                    _ => 0,
                };
                Some(minimum + held)
            })
            .ok_or_else(|| Fault::refuse("unsupported"))
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub enum RequestSchema {
    #[serde(rename = "standpoint.run.req/v1")]
    V1,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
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

/// A condition on a fresh execute. Both fields belong to the plan digest.
/// Only the owning writer can verify them against its scoped journal.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Chain {
    pub run_id: String,
    pub verified_prefix: u8,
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
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub chain: Option<Chain>,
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
        let mut shape = shape::<Self>(bytes)?;
        if shape.get("skill").is_some() && shape.get("steps").is_some() {
            return Err(Fault::refuse("skill_with_steps"));
        }
        // The ordinary codec has no trusted reviewer. Only the authenticated
        // native holder path can turn a closed invocation into an inline plan.
        if shape.get("skill").is_some_and(|s| s.get("id").is_some()) {
            skills::Invocation::decode(bytes)?;
            return Err(Fault::refuse("skill_unqualified"));
        }
        require(
            ["skill", "settlement", "max_in_flight"]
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
                if let Some(chain) = &plan.chain {
                    require(valid_id(&chain.run_id), "invalid_identifier")?;
                    require(chain.run_id != plan.run_id, "invalid_chain")?;
                    require(
                        usize::from(chain.verified_prefix) <= MAX_STEPS,
                        "invalid_prefix",
                    )?;
                }
                require(!plan.context.is_empty(), "invalid_context")?;
                require(!plan.evidence_policy.is_empty(), "invalid_policy")?;
                require((1..=30000).contains(&plan.timeout_ms), "invalid_timeout")?;
                require(
                    (1..=MAX_STEPS).contains(&plan.steps.len()),
                    "invalid_step_count",
                )?;
                for (index, step) in plan.steps.iter_mut().enumerate() {
                    step.normalize()
                        .map_err(|error| match error.code.as_str() {
                            "unsupported_chord" => {
                                let path = format!("/steps/{index}/action/keysym");
                                Fault::wire(&error.code, &path, crate::action::KEY_FORM)
                            }
                            _ => error,
                        })?;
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
    pub(crate) admission_ns: u64,
    pub(crate) min_room_ms: Vec<Option<u32>>,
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
/// spend the observation. Before claiming a chained plan, the writer must
/// verify its predecessor. Rejoin needs no unspent observation or predecessor.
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
    // The serial console has a separate writer without GUI predecessor admission.
    require(
        plan.chain.is_none() || frame.route != Route::Serial,
        "unsupported",
    )?;
    require(
        plan.evidence_policy == frame.capabilities.evidence_policy,
        "invalid_policy",
    )?;
    let admission_ns = mono_ns();
    let mut min_room_ms = Vec::with_capacity(plan.steps.len());
    let mut steps = Vec::with_capacity(plan.steps.len());
    for (index, step) in plan.steps.iter().enumerate() {
        let minimum = step.check(frame, index, plan.timeout_ms)?;
        min_room_ms.push(minimum);
        // The declared timeout bounds the available room. The input gate
        // checks the actual remainder and the receiver-specific minimum.
        if minimum.is_some_and(|minimum| step.timeout_ms < minimum) {
            if let Ok(bytes) = request.encode() {
                ReceiptTiming::new(plan, digest(&bytes), admission_ns, min_room_ms).refuse(index);
            }
            return Err(Fault::refuse("deadline"));
        }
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
        admission_ns,
        min_room_ms,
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
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub matched: Option<Matched>,
}

impl Receipt {
    /// Settled inputs and passed reads. Nothing else counts in the prefix.
    pub fn proved(&self) -> bool {
        matches!(self.status, StepStatus::Settled | StepStatus::Passed)
    }

    /// The next step may run: this one is proved, or it is a requested
    /// delivery whose own condition was met. That one stays UNPROVED.
    pub fn goes_on(&self) -> bool {
        self.proved()
            || self.status == StepStatus::Unproved
                && self.delivered()
                && self.wait_outcome.as_deref() == Some("verified")
    }

    pub(crate) fn delivered(&self) -> bool {
        self.native_outcome.as_deref() == Some("delivered")
    }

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
        require(
            self.matched.as_ref().is_none_or(|found| {
                self.status != Settled
                    && self.goes_on()
                    && self.wait_outcome.as_deref() == Some("verified")
                    && match found {
                        Matched::Appears { .. } => true,
                        Matched::TextStable { sha256, .. } => digest_form(sha256, 64),
                    }
            }),
            "invalid_receipt",
        )?;
        if self.goes_on() {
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
                match self.status {
                    Settled => {
                        (epoch > old_epoch || sequence > old_sequence)
                            && self
                                .stability_policy
                                .as_deref()
                                .is_some_and(|p| !p.trim().is_empty())
                            && self.stability_ms.is_some_and(|ms| ms <= self.elapsed_ms)
                            && self.native_outcome.as_deref() == Some("verified")
                    }
                    Passed => self.evidence_digest.is_some() || self.wait_outcome.is_some(),
                    // A requested delivery is acknowledged and carries no proof.
                    _ => {
                        self.ack == Some(true)
                            && self.proposal_id.is_some()
                            && self.evidence_digest.is_none()
                    }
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
        let receipt: Self = closed(bytes, shape::<Self>(bytes)?)?;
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
fn check_receipt_sizes(bytes: &[u8]) -> Result<()> {
    #[derive(Deserialize)]
    struct EmbeddedReceipts<'a> {
        #[serde(borrow)]
        receipts: Vec<&'a RawValue>,
    }

    if let Ok(embedded) = serde_json::from_slice::<EmbeddedReceipts<'_>>(bytes)
        && let Some(index) = embedded
            .receipts
            .iter()
            .position(|raw| raw.get().len() > MAX_RECEIPT_BYTES)
    {
        return Err(Fault::wire(
            "receipt_too_large",
            &format!("/receipts/{index}"),
            "bounded receipt",
        ));
    }
    Ok(())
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
        self.check_progress()
    }

    /// The proved prefix and the step that stopped. The Run can go on past a
    /// delivery, so the stop can lie behind the prefix.
    pub(crate) fn check_progress(&self) -> Result<()> {
        use StepStatus::*;
        let count =
            |goes: fn(&Receipt) -> bool| self.receipts.iter().take_while(|r| goes(r)).count();
        require(
            usize::from(self.verified_prefix) == count(Receipt::proved),
            "invalid_prefix",
        )?;
        let reached = count(Receipt::goes_on);
        let rest = &self.receipts[reached..];
        require(
            match self.status {
                RunStatus::Completed => reached > 0 && rest.is_empty() && self.stop_index.is_none(),
                RunStatus::Pending => rest.is_empty() && self.stop_index.is_none(),
                RunStatus::Stopped | RunStatus::Cancelled => {
                    self.stop_index.map(usize::from) == Some(reached)
                        && rest.split_first().is_some_and(|(stop, tail)| {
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
        let shape = shape::<Self>(bytes)?;
        check_receipt_sizes(bytes)?;
        let reply: Self = closed(bytes, shape)?;
        reply.check(claim)?;
        Ok(reply)
    }

    pub fn encode(&self, claim: &Claim) -> Result<Vec<u8>> {
        self.check(claim)?;
        encode(self, MAX_REPLY_BYTES, "reply_too_large")
    }
}

/// A Lab operator issues this opaque value locally. Nothing on the Run wire
/// can deserialize it. Review::qualification commits the review nonce, signer,
/// skill ID, whole template (including schema and typed slot bounds), scope
/// and signed evidence. A newly opened review cannot inherit this grant.
#[cfg(test)]
pub(crate) mod standing {
    use super::*;
    use skills::{Review, Scope};
    use std::time::{Duration, Instant};

    pub(crate) struct Consent {
        pub id: String,
        pub limit: u32,
        pub expires: Instant,
        pub qualification: String,
        audience: String,
    }

    fn audience(issuer: &str, binding: &str, identity: &str) -> Result<String> {
        require(valid_id(identity), "consent_scope")?;
        Ok(digest(&serde_json::to_vec(&(issuer, binding, identity))?))
    }

    impl Consent {
        pub fn issue(
            issuer: &str,
            binding: &str,
            identity: &str,
            review: &Review,
            scope: &Scope,
            limit: u32,
            ttl: Duration,
        ) -> Result<Self> {
            require(limit > 0 && !ttl.is_zero(), "consent_bounds")?;
            let audience = audience(issuer, binding, identity)?;
            let qualification = review.qualification(scope)?;
            let issued = Instant::now();
            let expires = issued
                .checked_add(ttl)
                .ok_or_else(|| Fault::refuse("consent_bounds"))?;
            let id = digest(&serde_json::to_vec(&(
                "standpoint.lab.consent/v1",
                crate::token()?,
                &audience,
                &qualification,
                scope,
                limit,
                ttl,
                crate::action::mono_ns(),
            ))?);
            Ok(Self {
                id,
                limit,
                expires,
                qualification,
                audience,
            })
        }

        pub fn authenticate(&self, issuer: &str, binding: &str, identity: &str) -> Result<()> {
            require(
                self.audience == audience(issuer, binding, identity)?,
                "consent_scope",
            )
        }

        pub fn check(&self, review: &Review, scope: &Scope) -> Result<()> {
            require(
                review.qualification(scope)? == self.qualification,
                "consent_qualification",
            )?;
            require(Instant::now() < self.expires, "consent_expired")
        }
    }
}
