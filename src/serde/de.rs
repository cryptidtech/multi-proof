// SPDX-License-Identifier: Apache-2.0
use crate::builder::Builder;
use crate::multiproof::{GenericValue, Multiproof};
use crate::public_value::{PublicValue, Reference};
use crate::role::Role;
use core::{fmt, marker::PhantomData};
use multi_base::{Base, decode};
use multi_transcript::Transcript;
use serde::{
    Deserialize, Deserializer,
    de::{Error, MapAccess, Visitor},
};

/// one readable public-value entry: the bytes as a multibase string or
/// the reference by name
///
/// The externally tagged form of the derived deserializer accepts the
/// two variant keys, rejects every unknown key, and rejects a second
/// key, because a readable entry carries exactly one variant.
#[derive(serde::Deserialize)]
#[serde(rename_all = "lowercase")]
enum ReadableValue {
    Bytes(String),
    Reference(String),
}

/// decode one multibase string of the readable form
///
/// The leading base code must name base58btc, the base of the byte
/// strings of the readable form, and the digits must decode under it.
fn decode_multibase<E>(encoded: &str) -> Result<Vec<u8>, E>
where
    E: Error,
{
    match decode(encoded, false) {
        Ok((Base::Base58Btc, bytes)) => Ok(bytes),
        _ => Err(Error::custom("invalid multibase")),
    }
}

/// map one readable entry to its public value
///
/// The multibase string decodes back to the bytes, and the name goes
/// through [`Reference::new`], so the reference cap applies.
fn map_public_value<E>(entry: ReadableValue) -> Result<PublicValue, E>
where
    E: Error,
{
    match entry {
        ReadableValue::Bytes(encoded) => decode_multibase(&encoded).map(PublicValue::Bytes),
        ReadableValue::Reference(name) => Reference::new(name)
            .map(PublicValue::Reference)
            .map_err(|e| Error::custom(e.to_string())),
    }
}

/// assemble the container from the decoded fields
///
/// The transcript wire decodes under the role with no octets after it,
/// and [`Builder::try_build`] runs every container rule: the caps, the
/// role rules, the stack-shape check, and the push-index check. An
/// assembled readable form therefore cannot express anything the wire
/// rejects. Every [`crate::error::Error`] becomes the serde error
/// message of the visitor, and the error type itself never crosses the
/// serde boundary.
fn from_parts<E, P, F>(
    role_name: Option<String>,
    purpose: Option<P>,
    family: Option<F>,
    public_values: Option<Vec<PublicValue>>,
    transcript_wire: Option<Vec<u8>>,
) -> Result<Multiproof<P, F>, E>
where
    E: Error,
    P: GenericValue,
    F: GenericValue,
{
    let role_name = role_name.ok_or_else(|| Error::missing_field("role"))?;
    let role = role_name
        .parse::<Role>()
        .map_err(|e| Error::custom(e.to_string()))?;
    let purpose = purpose.ok_or_else(|| Error::missing_field("purpose"))?;
    let family = family.ok_or_else(|| Error::missing_field("family"))?;
    let public_values = public_values.ok_or_else(|| Error::missing_field("public_values"))?;
    let wire = transcript_wire.ok_or_else(|| Error::missing_field("transcript"))?;
    let (transcript, rest) = Transcript::decode(wire.as_slice(), role.into())
        .map_err(|e| Error::custom(e.to_string()))?;
    if !rest.is_empty() {
        return Err(Error::custom("trailing octets follow the transcript"));
    }
    let instructions = transcript.instructions().to_vec();
    Builder::new(purpose, family)
        .role(role)
        .public_values(public_values)
        .transcript(instructions)
        .try_build()
        .map_err(|e| Error::custom(e.to_string()))
}

/// Deserialize instance of [`crate::Multiproof`]
///
/// A human-readable deserializer gets the named-field structure and
/// requires every field. A binary deserializer gets the canonical wire
/// bytes and decodes them through the strict form
/// [`Multiproof::try_from`], which rejects trailing octets.
impl<'de, P: GenericValue, F: GenericValue> Deserialize<'de> for Multiproof<P, F> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        const FIELDS: &[&str] = &["role", "purpose", "family", "public_values", "transcript"];

        #[derive(Deserialize)]
        #[serde(field_identifier, rename_all = "snake_case")]
        enum Field {
            Role,
            Purpose,
            Family,
            PublicValues,
            Transcript,
        }

        struct MultiproofVisitor<P, F> {
            marker: PhantomData<Multiproof<P, F>>,
        }

        impl<'de, P, F> Visitor<'de> for MultiproofVisitor<P, F>
        where
            P: GenericValue,
            F: GenericValue,
        {
            type Value = Multiproof<P, F>;

            fn expecting(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt.write_str("struct Multiproof")
            }

            fn visit_map<V>(self, mut map: V) -> Result<Self::Value, V::Error>
            where
                V: MapAccess<'de>,
            {
                let mut role: Option<String> = None;
                let mut purpose: Option<P> = None;
                let mut family: Option<F> = None;
                let mut public_values: Option<Vec<PublicValue>> = None;
                let mut transcript: Option<Vec<u8>> = None;
                while let Some(key) = map.next_key::<Field>()? {
                    match key {
                        Field::Role => {
                            if role.is_some() {
                                return Err(Error::duplicate_field("role"));
                            }
                            role = Some(map.next_value()?);
                        }
                        Field::Purpose => {
                            if purpose.is_some() {
                                return Err(Error::duplicate_field("purpose"));
                            }
                            purpose = Some(map.next_value()?);
                        }
                        Field::Family => {
                            if family.is_some() {
                                return Err(Error::duplicate_field("family"));
                            }
                            family = Some(map.next_value()?);
                        }
                        Field::PublicValues => {
                            if public_values.is_some() {
                                return Err(Error::duplicate_field("public_values"));
                            }
                            let entries: Vec<ReadableValue> = map.next_value()?;
                            let values = entries
                                .into_iter()
                                .map(map_public_value)
                                .collect::<Result<Vec<_>, V::Error>>()?;
                            public_values = Some(values);
                        }
                        Field::Transcript => {
                            if transcript.is_some() {
                                return Err(Error::duplicate_field("transcript"));
                            }
                            let encoded: String = map.next_value()?;
                            transcript = Some(decode_multibase(&encoded)?);
                        }
                    }
                }
                from_parts(role, purpose, family, public_values, transcript)
            }
        }

        struct WireVisitor<P, F> {
            marker: PhantomData<Multiproof<P, F>>,
        }

        impl<'de, P, F> Visitor<'de> for WireVisitor<P, F>
        where
            P: GenericValue,
            F: GenericValue,
        {
            type Value = Multiproof<P, F>;

            fn expecting(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt.write_str("Multiproof wire bytes")
            }

            // the default `visit_borrowed_bytes` forwards here, which
            // keeps `serde_cbor_2` on the borrowed path alongside the
            // reader-based decoders that hand over owned bytes
            fn visit_bytes<E>(self, v: &[u8]) -> Result<Self::Value, E>
            where
                E: Error,
            {
                Multiproof::try_from(v).map_err(|e| Error::custom(e.to_string()))
            }

            fn visit_byte_buf<E>(self, v: Vec<u8>) -> Result<Self::Value, E>
            where
                E: Error,
            {
                self.visit_bytes(v.as_slice())
            }
        }

        if deserializer.is_human_readable() {
            deserializer.deserialize_struct(
                "Multiproof",
                FIELDS,
                MultiproofVisitor {
                    marker: PhantomData,
                },
            )
        } else {
            // `deserialize_byte_buf` with a visitor that accepts borrowed
            // and owned bytes works with `serde_cbor_2`, reader-based
            // decoders, and the schema-less binary decoders `postcard` and
            // `serde_bare`
            deserializer.deserialize_byte_buf(WireVisitor {
                marker: PhantomData,
            })
        }
    }
}
