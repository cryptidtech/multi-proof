// SPDX-License-Identifier: Apache-2.0
use crate::builder::Builder;
use crate::engine::Engine;
use crate::multiproof::{GenericValue, Multiproof};
use crate::public_value::{PublicValue, Reference};
use core::{fmt, marker::PhantomData};
use multi_base::{Base, decode};
use multi_transcript::{Instruction, Transcript, TranscriptRole};
use serde::{
    Deserialize, Deserializer,
    de::{Error, MapAccess, Visitor},
};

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
fn map_public_value<E>(entry: super::ReadableValue) -> Result<PublicValue, E>
where
    E: Error,
{
    match entry {
        super::ReadableValue::Bytes(encoded) => decode_multibase(&encoded).map(PublicValue::Bytes),
        super::ReadableValue::Reference(name) => Reference::new(name)
            .map(PublicValue::Reference)
            .map_err(|e| Error::custom(e.to_string())),
    }
}

/// assemble the container from the decoded fields
///
/// The two transcript wires decode under their roles with no octets
/// after either one, and the first public value carries the hash sigil
/// of the container in its canonical varuint form. [`Builder::try_build`]
/// runs every container rule: the caps, the role rules, the
/// stack-shape check, the engine set, and the push-index check. An
/// assembled readable form therefore cannot express anything the wire
/// rejects. Every [`crate::error::Error`] becomes the serde error
/// message of the visitor, and the error type itself never crosses the
/// serde boundary.
///
/// The `prover_wire` parameter needs the extra `Option`: the field can
/// be absent, and a present field can carry `null` for a container with
/// no prover transcript.
#[allow(clippy::option_option)]
fn from_parts<S, P, F, E>(
    purpose: Option<P>,
    family: Option<F>,
    public_values: Option<Vec<PublicValue>>,
    verifier_wire: Option<Vec<u8>>,
    prover_wire: Option<Option<Vec<u8>>>,
) -> Result<Multiproof<P, F, E>, S>
where
    S: Error,
    P: GenericValue,
    F: GenericValue,
    E: Engine,
{
    let purpose = purpose.ok_or_else(|| Error::missing_field("purpose"))?;
    let family = family.ok_or_else(|| Error::missing_field("family"))?;
    let mut public_values = public_values.ok_or_else(|| Error::missing_field("public_values"))?;
    let verifier_wire = verifier_wire.ok_or_else(|| Error::missing_field("verifier"))?;
    let prover_wire = prover_wire.ok_or_else(|| Error::missing_field("prover"))?;
    if public_values.is_empty() {
        return Err(Error::custom(
            "public value 0 is not a multihash function sigil",
        ));
    }
    // the first entry of the full table is the hash sigil of the
    // container: one canonical varuint of a multihash function code
    let first = public_values.remove(0);
    let sigil_bytes = match first {
        PublicValue::Bytes(bytes) => bytes,
        PublicValue::Reference(_) => {
            return Err(Error::custom(
                "public value 0 is not a multihash function sigil",
            ));
        }
    };
    let (code, rest) = crate::multiproof::decode_hash_sigil(&sigil_bytes)
        .map_err(|e| Error::custom(e.to_string()))?;
    if !rest.is_empty() {
        return Err(Error::custom(
            "public value 0 is not a multihash function sigil",
        ));
    }
    let (verifier, rest) =
        Transcript::<Instruction>::decode(verifier_wire.as_slice(), TranscriptRole::Verifier)
            .map_err(|e| Error::custom(e.to_string()))?;
    if !rest.is_empty() {
        return Err(Error::custom("trailing octets follow the transcript"));
    }
    let verifier_instructions = verifier.instructions().to_vec();
    let builder = Builder::<P, F, E>::engine(purpose, family)
        .hash(code)
        .public_values(public_values)
        .verifier(verifier_instructions);
    let builder = match prover_wire {
        None => builder,
        Some(prover_wire) => {
            let (prover, rest) = Transcript::<Instruction>::decode_with_proof_values(
                prover_wire.as_slice(),
                TranscriptRole::Prover,
                E::MAX_PROOF_VALUES,
            )
            .map_err(|e| Error::custom(e.to_string()))?;
            if !rest.is_empty() {
                return Err(Error::custom("trailing octets follow the transcript"));
            }
            builder.prover(prover.instructions().to_vec())
        }
    };
    builder
        .try_build()
        .map_err(|e| Error::custom(e.to_string()))
}

/// Deserialize instance of [`crate::Multiproof`]
///
/// A human-readable deserializer gets the named-field structure and
/// requires every field; the `prover` field carries `null` for a
/// container with no prover transcript. A binary deserializer gets the
/// canonical wire bytes and decodes them through the strict form
/// [`Multiproof::try_from`], which rejects trailing octets.
impl<'de, P: GenericValue, F: GenericValue, E: Engine> Deserialize<'de> for Multiproof<P, F, E> {
    #[allow(clippy::implicit_hasher)]
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        const FIELDS: &[&str] = &["purpose", "family", "public_values", "verifier", "prover"];

        #[derive(Deserialize)]
        #[serde(field_identifier, rename_all = "snake_case")]
        enum Field {
            Purpose,
            Family,
            PublicValues,
            Verifier,
            Prover,
        }

        struct MultiproofVisitor<P, F, E>
        where
            E: Engine,
        {
            marker: PhantomData<Multiproof<P, F, E>>,
        }

        impl<'de, P, F, E> Visitor<'de> for MultiproofVisitor<P, F, E>
        where
            P: GenericValue,
            F: GenericValue,
            E: Engine,
        {
            type Value = Multiproof<P, F, E>;

            fn expecting(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt.write_str("struct Multiproof")
            }

            fn visit_map<V>(self, mut map: V) -> Result<Self::Value, V::Error>
            where
                V: MapAccess<'de>,
            {
                let mut purpose: Option<P> = None;
                let mut family: Option<F> = None;
                let mut public_values: Option<Vec<PublicValue>> = None;
                let mut verifier: Option<Vec<u8>> = None;
                let mut prover: Option<Option<Vec<u8>>> = None;
                while let Some(key) = map.next_key::<Field>()? {
                    match key {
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
                            let entries: Vec<super::ReadableValue> = map.next_value()?;
                            let values = entries
                                .into_iter()
                                .map(map_public_value)
                                .collect::<Result<Vec<_>, V::Error>>()?;
                            public_values = Some(values);
                        }
                        Field::Verifier => {
                            if verifier.is_some() {
                                return Err(Error::duplicate_field("verifier"));
                            }
                            let encoded: String = map.next_value()?;
                            verifier = Some(decode_multibase(&encoded)?);
                        }
                        Field::Prover => {
                            if prover.is_some() {
                                return Err(Error::duplicate_field("prover"));
                            }
                            let encoded: Option<String> = map.next_value()?;
                            prover = Some(
                                encoded
                                    .map(|encoded| decode_multibase(&encoded))
                                    .transpose()?,
                            );
                        }
                    }
                }
                from_parts(purpose, family, public_values, verifier, prover)
            }
        }

        struct WireVisitor<P, F, E>
        where
            E: Engine,
        {
            marker: PhantomData<Multiproof<P, F, E>>,
        }

        impl<'de, P, F, E> Visitor<'de> for WireVisitor<P, F, E>
        where
            P: GenericValue,
            F: GenericValue,
            E: Engine,
        {
            type Value = Multiproof<P, F, E>;

            fn expecting(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt.write_str("Multiproof wire bytes")
            }

            // the default `visit_borrowed_bytes` forwards here, which
            // keeps `serde_cbor_2` on the borrowed path alongside the
            // reader-based decoders that hand over owned bytes
            fn visit_bytes<Er>(self, v: &[u8]) -> Result<Self::Value, Er>
            where
                Er: Error,
            {
                Multiproof::try_from(v).map_err(|e| Error::custom(e.to_string()))
            }

            fn visit_byte_buf<Er>(self, v: Vec<u8>) -> Result<Self::Value, Er>
            where
                Er: Error,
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
