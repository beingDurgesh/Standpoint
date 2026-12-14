use super::{CORRECTION, Json, Prepared};
use crate::{Fault, Result, require};
use serde::de::{Error, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::value::RawValue;

const MAX_BYTES: usize = 4 * 1024 * 1024;
const MAX_ENTRIES: usize = 256;

/// Per-source replay cursor. A malformed consumed decision does not rewind it.
#[derive(Debug)]
pub struct Replay {
    entries: Vec<Box<RawValue>>,
    cursor: usize,
    feedback: Option<&'static str>,
}

impl Replay {
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        require(bytes.len() <= MAX_BYTES, "replay_limit")?;
        serde_json::from_slice(bytes).map_err(|_| Fault::refuse("invalid_replay"))
    }

    pub fn cursor(&self) -> usize {
        self.cursor
    }

    pub fn feedback(&self) -> Option<&'static str> {
        self.feedback
    }

    pub fn last_reply(&self) -> Option<&[u8]> {
        self.cursor
            .checked_sub(1)
            .map(|i| self.entries[i].get().as_bytes())
    }

    pub fn plan(&mut self, prepared: &Prepared) -> Result<Json> {
        let entry = self
            .entries
            .get(self.cursor)
            .ok_or_else(|| Fault::refuse("replay exhausted"))?;
        self.cursor += 1;
        let result = prepared.decode(entry.get().as_bytes());
        self.feedback = result.is_err().then_some(CORRECTION);
        result
    }
}

impl<'de> Deserialize<'de> for Replay {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct Entries;
        impl<'de> Visitor<'de> for Entries {
            type Value = Replay;
            fn expecting(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                out.write_str("bounded array of replay decisions")
            }
            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut a: A,
            ) -> std::result::Result<Replay, A::Error> {
                let mut entries = Vec::new();
                while let Some(entry) = a.next_element()? {
                    if entries.len() == MAX_ENTRIES {
                        return Err(A::Error::custom("replay entry limit"));
                    }
                    entries.push(entry);
                }
                Ok(Replay {
                    entries,
                    cursor: 0,
                    feedback: None,
                })
            }
        }
        d.deserialize_seq(Entries)
    }
}
