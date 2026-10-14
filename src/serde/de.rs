// SPDX-License-Identifier: Apache-2.0
use crate::{
    AttrId, Attributes, Multiproof, SIGIL,
    error::MultiproofError,
    multiproof::{MAX_ATTRIBUTES, MAX_DECODED_SIZE},
};
use core::fmt;
use multi_codec::Codec;
use multi_trait::Null;
use multi_util::{EncodedVarbytes, Varbytes};
use serde::{
    Deserialize, Deserializer,
    de::{DeserializeSeed, Error, MapAccess, SeqAccess, Visitor},
};

/// Visitor that accepts borrowed bytes, owned bytes, and byte buffers.
/// Used by the non-human-readable `Deserialize` paths so that deserializers
/// which cannot lend borrowed slices (e.g. `ciborium`) still work.
struct ByteBufVisitor;

impl<'de> Visitor<'de> for ByteBufVisitor {
    type Value = Vec<u8>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("byte buffer")
    }

    fn visit_borrowed_bytes<E: Error>(self, v: &'de [u8]) -> Result<Self::Value, E> {
        Ok(v.to_vec())
    }

    fn visit_bytes<E: Error>(self, v: &[u8]) -> Result<Self::Value, E> {
        Ok(v.to_vec())
    }

    fn visit_byte_buf<E: Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
        Ok(v)
    }
}

/// Deserialize instance of [`crate::AttrId`]
impl<'de> Deserialize<'de> for AttrId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct AttrVisitor;

        impl<'de> Visitor<'de> for AttrVisitor {
            type Value = AttrId;

            fn expecting(&self, fmt: &mut fmt::Formatter) -> fmt::Result {
                write!(fmt, "borrowed str, str, String, or u8")
            }

            fn visit_u8<E>(self, c: u8) -> Result<Self::Value, E>
            where
                E: Error,
            {
                AttrId::try_from(c).map_err(E::custom)
            }

            fn visit_str<E>(self, s: &str) -> Result<Self::Value, E>
            where
                E: Error,
            {
                AttrId::try_from(s).map_err(E::custom)
            }

            fn visit_borrowed_str<E>(self, s: &'de str) -> Result<Self::Value, E>
            where
                E: Error,
            {
                AttrId::try_from(s).map_err(E::custom)
            }

            fn visit_string<E>(self, s: String) -> Result<Self::Value, E>
            where
                E: Error,
            {
                AttrId::try_from(s.as_str()).map_err(E::custom)
            }
        }

        deserializer.deserialize_any(AttrVisitor)
    }
}

/// Deserialize instance of [`crate::Multiproof`]
impl<'de> Deserialize<'de> for Multiproof {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        const FIELDS: &[&str] = &["codec", "comment", "attributes"];

        #[derive(Deserialize)]
        #[serde(field_identifier, rename_all = "lowercase")]
        enum Field {
            Codec,
            Comment,
            Attributes,
        }

        struct MultiproofVisitor;

        impl<'de> Visitor<'de> for MultiproofVisitor {
            type Value = Multiproof;

            fn expecting(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt.write_str("struct Multiproof")
            }

            fn visit_map<V>(self, mut map: V) -> Result<Self::Value, V::Error>
            where
                V: MapAccess<'de>,
            {
                let mut codec = None;
                let mut comment = None;
                let mut attributes = None;
                // The human-readable path enforces the same decode budgets
                // the wire path enforces: the attribute-count cap, the
                // cumulative decoded-size budget, and the per-value budget
                // the wire applies to the comment through its varbytes
                // decode. Neither the count nor the cumulative total can be
                // read up front from a streaming document, so the checks run
                // as each field arrives.
                let mut budget = 0usize;
                while let Some(key) = map.next_key()? {
                    match key {
                        Field::Codec => {
                            if codec.is_some() {
                                return Err(Error::duplicate_field("codec"));
                            }
                            let c: Codec = map.next_value()?;
                            codec = Some(c);
                        }
                        Field::Comment => {
                            if comment.is_some() {
                                return Err(Error::duplicate_field("comment"));
                            }
                            let c: String = map.next_value()?;
                            // per-value budget: the wire path rides the
                            // comment through the varbytes decode, which
                            // rejects a value over its per-value maximum
                            let cap = Varbytes::max_decoded_size();
                            if c.len() > cap {
                                return Err(Error::custom(MultiproofError::InputTooLarge {
                                    claimed: c.len(),
                                    max: cap,
                                }));
                            }
                            budget = budget.saturating_add(c.len());
                            if budget > MAX_DECODED_SIZE {
                                return Err(Error::custom(MultiproofError::InputTooLarge {
                                    claimed: budget,
                                    max: MAX_DECODED_SIZE,
                                }));
                            }
                            comment = Some(c);
                        }
                        Field::Attributes => {
                            if attributes.is_some() {
                                return Err(Error::duplicate_field("attributes"));
                            }
                            let a = map.next_value_seed(AttributesBudget { total: &mut budget })?;
                            attributes = Some(a);
                        }
                    }
                }
                let codec = codec.ok_or_else(|| Error::missing_field("codec"))?;
                let comment = comment.ok_or_else(|| Error::missing_field("comment"))?;
                let attributes = attributes.ok_or_else(|| Error::missing_field("attributes"))?;

                let mp = Self::Value {
                    codec,
                    comment,
                    attributes,
                };
                // the structurally null container is the zero placeholder and
                // not a statement; everything else must satisfy the statement
                // rules
                if !mp.is_null() {
                    crate::role::validate_statement(&mp).map_err(Error::custom)?;
                }
                Ok(mp)
            }
        }

        if deserializer.is_human_readable() {
            deserializer.deserialize_struct(SIGIL.as_str(), FIELDS, MultiproofVisitor)
        } else {
            let b = deserializer.deserialize_byte_buf(ByteBufVisitor)?;
            Ok(Self::try_from(b.as_slice()).map_err(D::Error::custom)?)
        }
    }
}

/// Deserializes the attributes sequence under the shared decode budget.
///
/// The visitor processes one element at a time and never materializes an
/// intermediate vector, so a crafted sequence rejects at the first element
/// that crosses a cap instead of after the full list parses. The count cap
/// precedes the budget check and the budget check precedes insertion,
/// mirroring the wire path, which rejects the declared attribute count
/// before any attribute decodes and measures its cumulative byte total
/// across the same fields.
struct AttributesBudget<'a> {
    /// cumulative decoded byte count so far, shared with the other
    /// fields of the containing visitor
    total: &'a mut usize,
}

impl<'de> Visitor<'de> for AttributesBudget<'_> {
    type Value = Attributes;

    fn expecting(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt.write_str("a sequence of attribute id and value pairs")
    }

    fn visit_seq<E>(self, mut seq: E) -> Result<Self::Value, E::Error>
    where
        E: SeqAccess<'de>,
    {
        let mut attributes = Attributes::new();
        while let Some((id, encoded)) = seq.next_element::<(AttrId, EncodedVarbytes)>()? {
            // count cap, before insertion: the wire path rejects the
            // declared attribute count before any attribute decodes
            if attributes.len() >= MAX_ATTRIBUTES {
                return Err(Error::custom(MultiproofError::TooManyAttributes(
                    attributes.len().saturating_add(1),
                    MAX_ATTRIBUTES,
                )));
            }
            // the attribute rides its wire frame on both paths: the id
            // byte and the value bytes are the decoded content the wire
            // path counts into its cumulative budget
            let value = (**encoded).clone();
            *self.total = self.total.saturating_add(1).saturating_add(value.len());
            if *self.total > MAX_DECODED_SIZE {
                return Err(Error::custom(MultiproofError::InputTooLarge {
                    claimed: *self.total,
                    max: MAX_DECODED_SIZE,
                }));
            }
            if attributes.insert(id, value).is_some() {
                return Err(Error::duplicate_field("duplicate attribute id"));
            }
        }
        Ok(attributes)
    }
}

impl<'de> DeserializeSeed<'de> for AttributesBudget<'_> {
    type Value = Attributes;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_seq(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use multi_base::Base;
    use serde::{Serialize, Serializer};

    /// The multibase string of an attribute's varbytes wire frame: the
    /// form the human-readable path decodes attribute values from,
    /// computed rather than hand-transcribed.
    fn value_token(value: &[u8]) -> String {
        Varbytes::encoded_new(Base::Base16Lower, value.to_vec()).to_string()
    }

    /// An attribute table with more entries than the wire path accepts
    /// rejects on the human-readable path. The path cannot read a declared
    /// count up front, so with the small attribute-id space no table
    /// reaches the count cap itself: the streaming visitor rejects the
    /// first repeated id and never materializes the over-long list.
    #[test]
    fn test_human_readable_rejects_excess_attributes() {
        let id = AttrId::ProofData.as_str();
        let value = value_token(b"payload");
        let pairs: Vec<String> = (0..300)
            .map(|_| format!(r#"["{}","{}"]"#, id, value))
            .collect();
        let text = format!(
            r#"{{"codec":"identity","comment":"","attributes":[{}]}}"#,
            pairs.join(",")
        );

        let err = serde_json::from_str::<Multiproof>(&text).unwrap_err();
        assert!(
            err.to_string().contains("duplicate attribute id"),
            "unexpected error: {err}"
        );
    }

    /// The human-readable path enforces the cumulative decoded-size budget
    /// the wire path enforces: two 8 MiB attribute values push the decoded
    /// total past `MAX_DECODED_SIZE`, and this path rejects where the wire
    /// path rejects the same content.
    #[test]
    fn test_human_readable_rejects_budget_exceeded() {
        let big = vec![0xA5u8; 8 * 1024 * 1024];
        let text = format!(
            r#"{{"codec":"identity","comment":"","attributes":[["{}","{}"],["{}","{}"]]}}"#,
            AttrId::ProofData.as_str(),
            value_token(&big),
            AttrId::Freshness.as_str(),
            value_token(&big)
        );

        let err = serde_json::from_str::<Multiproof>(&text).unwrap_err();
        assert!(
            err.to_string().contains("decoded size") && err.to_string().contains("exceeds maximum"),
            "unexpected error: {err}"
        );
    }

    /// The comment carries the per-value budget the wire path applies to
    /// it through the varbytes decode: a comment of exactly the cap decodes
    /// and fails the statement rules on the missing proof data instead,
    /// and one byte over rejects on the per-value budget.
    #[test]
    fn test_human_readable_rejects_oversized_comment() {
        let at_cap = "a".repeat(Varbytes::max_decoded_size());
        let text = format!(r#"{{"codec":"identity","comment":"{at_cap}","attributes":[]}}"#);

        let err = serde_json::from_str::<Multiproof>(&text).unwrap_err();
        assert!(
            err.to_string().contains("proof-data"),
            "unexpected error: {err}"
        );

        let over = "a".repeat(Varbytes::max_decoded_size().saturating_add(1));
        let text = format!(r#"{{"codec":"identity","comment":"{over}","attributes":[]}}"#);

        let err = serde_json::from_str::<Multiproof>(&text).unwrap_err();
        assert!(
            err.to_string().contains("exceeds maximum"),
            "unexpected error: {err}"
        );
    }

    /// The binary serde path delegates to the strict conversion: a byte
    /// buffer carrying a container plus junk bytes rejects, while the same
    /// buffer decodes through the streaming remainder form.
    #[test]
    fn test_binary_serde_rejects_trailing_bytes() {
        // rides the padded wire as one CBOR byte string, the form the
        // binary deserialize path reads; serde's own slice impls
        // serialize a sequence instead, so the bytes need the explicit
        // serialize_bytes form
        struct WireBytes<'a>(&'a Vec<u8>);

        impl Serialize for WireBytes<'_> {
            fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
            where
                S: Serializer,
            {
                serializer.serialize_bytes(self.0)
            }
        }

        let mut wire: Vec<u8> = Multiproof::default().into();
        wire.extend_from_slice(&[0xFF]);

        let mut cbor = Vec::new();
        ciborium::into_writer(&WireBytes(&wire), &mut cbor).unwrap();

        let err = ciborium::from_reader::<Multiproof, _>(cbor.as_slice()).unwrap_err();
        assert!(
            err.to_string().contains("extra bytes"),
            "unexpected error: {err}"
        );
    }
}
