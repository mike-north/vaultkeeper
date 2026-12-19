//! Structural validation shared by both directions of the wire protocol.
//!
//! Validate before dispatch or schema decoding so even an unknown member's
//! value must be valid JSON, and a member name has only one meaning per object.
//! The decoder also rejects numbers outside the finite `f64` range, including
//! in unrecognized members, before an operation can be classified.

use serde::de::{DeserializeSeed, Error, MapAccess, SeqAccess, Visitor};
use std::collections::HashSet;
use std::fmt;

/// Bound parser stack use independently of the JSON library's recursion limit.
const MAX_DEPTH: usize = 32;

/// Check that the body contains one entire object using the wire JSON rules.
pub(super) fn validate_object(body: &[u8]) -> serde_json::Result<()> {
    use serde::Deserializer;

    let mut decoder = serde_json::Deserializer::from_slice(body);
    decoder.deserialize_map(ValueAtDepth(1))?;
    decoder.end()
}

/// Walk a value without retaining it or letting the decoder skip its contents.
/// The depth counts enclosing containers, including this value if it is one.
#[derive(Clone, Copy)]
struct ValueAtDepth(usize);

impl<'de> DeserializeSeed<'de> for ValueAtDepth {
    type Value = ();

    fn deserialize<D: serde::Deserializer<'de>>(self, decoder: D) -> Result<(), D::Error> {
        decoder.deserialize_any(self)
    }
}

impl ValueAtDepth {
    /// Check the current container and provide the visitor for its contents.
    fn child<E: Error>(self) -> Result<Self, E> {
        if self.0 > MAX_DEPTH {
            return Err(E::custom("daemon JSON nesting limit exceeded"));
        }
        Ok(Self(self.0 + 1))
    }
}

impl<'de> Visitor<'de> for ValueAtDepth {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an unambiguous JSON value")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let child = self.child()?;
        let mut names = HashSet::new();
        while let Some(name) = map.next_key::<String>()? {
            if !names.insert(name) {
                return Err(A::Error::custom("duplicate daemon JSON member"));
            }
            map.next_value_seed(child)?;
        }
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        let child = self.child()?;
        while seq.next_element_seed(child)?.is_some() {}
        Ok(())
    }

    // Scalars need no validation beyond the decoder's JSON grammar and UTF-8 checks.
    fn visit_bool<E: Error>(self, _: bool) -> Result<(), E> {
        Ok(())
    }

    fn visit_i64<E: Error>(self, _: i64) -> Result<(), E> {
        Ok(())
    }

    fn visit_u64<E: Error>(self, _: u64) -> Result<(), E> {
        Ok(())
    }

    fn visit_f64<E: Error>(self, _: f64) -> Result<(), E> {
        Ok(())
    }

    fn visit_str<E: Error>(self, _: &str) -> Result<(), E> {
        Ok(())
    }

    fn visit_unit<E: Error>(self) -> Result<(), E> {
        Ok(())
    }
}
