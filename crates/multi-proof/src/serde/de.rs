// SPDX-License-Identifier: Apache-2.0

//! The serde `Deserialize` impls of the Multiproof container.
//!
//! A human-readable deserializer gets the named-field structure and
//! requires every field; the `prover` field carries `null` for a
//! container with no prover transcript. A binary deserializer gets the
//! container bytes of the active form: the canonical container bytes of
//! the strict form under the `multiformats` feature, through the
//! trailing-bytes reject of
//! [`Multiproof::try_from`](crate::Multiproof::try_from), and the sealed
//! bytes of the container under the `vbare` feature, through
//! [`Multiproof::open`](crate::Multiproof::open).
//!
//! The readable form assembles through the builder, so every serde form
//! accepts exactly the containers the wire accepts.

use crate::builder::Builder;
use crate::engine::Engine;
use crate::multiproof::{MAX_DECODED_SIZE, MAX_PUBLIC_VALUE_LEN, MAX_PUBLIC_VALUES, Multiproof};
use crate::public_value::{PublicValue, Reference};
use core::{fmt, marker::PhantomData};
use multi_transcript::{Transcript, TranscriptRole};
#[cfg(feature = "vbare")]
use serde::de::DeserializeOwned;
use serde::{
    Deserialize, Deserializer,
    de::{Error, MapAccess, SeqAccess, Visitor},
};

/// the encoded-size cap of one readable value entry before its decode
///
/// The base58btc digits of one octet of bytes number at most about
/// 1.37, so the encoding of one value at the value cap
/// [`MAX_PUBLIC_VALUE_LEN`] cannot exceed one and a half times the cap.
/// An encoded string over this cap can never decode into a value inside
/// the cap, and the rejection runs before the decode allocates.
const MAX_ENCODED_VALUE: usize = MAX_PUBLIC_VALUE_LEN / 2 + MAX_PUBLIC_VALUE_LEN;

/// the encoded-size cap of one readable transcript entry before its
/// decode
///
/// The transcript wire of one entry, the verifier or the prover, is
/// inside the wire of the container, so the encoding of a transcript at
/// the container cap [`MAX_DECODED_SIZE`] cannot exceed one and a half
/// times the cap. An encoded string over this cap can never decode into
/// a transcript wire inside the cap.
const MAX_ENCODED_TRANSCRIPT: usize = MAX_DECODED_SIZE / 2 + MAX_DECODED_SIZE;

/// decode one multibase string of the readable form under an encoded
/// size cap
///
/// The leading base code must name base58btc, the base of the byte
/// strings of the readable form, and the digits must decode under it.
/// The cap rejects before the decode allocates, so an encoded string
/// whose decode would exceed the container caps never allocates.
fn decode_multibase<E>(encoded: &str, max_encoded: usize) -> Result<Vec<u8>, E>
where
    E: Error,
{
    if encoded.len() > max_encoded {
        return Err(Error::custom(format!(
            "encoded length {} exceeds maximum {}",
            encoded.len(),
            max_encoded
        )));
    }
    match multi_base::decode(encoded, false) {
        Ok((multi_base::Base::Base58Btc, bytes)) => Ok(bytes),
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
        super::ReadableValue::Bytes(encoded) => {
            decode_multibase(&encoded, MAX_ENCODED_VALUE).map(PublicValue::Bytes)
        }
        super::ReadableValue::Reference(name) => Reference::new(name)
            .map(PublicValue::Reference)
            .map_err(|e| Error::custom(e.to_string())),
    }
}

/// map the readable entries of the table under the entry cap
///
/// The readable field carries the hash-sigil entry first, so a table
/// with the cap of [`MAX_PUBLIC_VALUES`] values is the cap entries plus
/// the sigil entry. The cap rejects before any entry decodes, so a
/// table beyond the cap allocates no decoded bytes.
fn map_readable_entries<E>(entries: Vec<super::ReadableValue>) -> Result<Vec<PublicValue>, E>
where
    E: Error,
{
    let count = entries.len().saturating_sub(1);
    if count > MAX_PUBLIC_VALUES {
        return Err(Error::custom(format!(
            "public value count {count} exceeds maximum {MAX_PUBLIC_VALUES}"
        )));
    }
    entries
        .into_iter()
        .map(map_public_value)
        .collect::<Result<Vec<_>, E>>()
}

/// the public-value list of the readable form under the count cap
///
/// The list carries the hash-sigil entry first, which the readable
/// assembly strips and the builder re-adds, so the entry count of the
/// list is the value count of the built container. The visitor is
/// pull-driven: it pulls one entry at a time and rejects the first
/// entry past [`MAX_PUBLIC_VALUES`], so a table over the cap
/// materializes nothing beyond the entry over the cap and no entry
/// past the cap reaches its base decode.
/// [`map_readable_entries`] keeps its count check as the second line
/// of defense.
struct ReadableValueList(Vec<super::ReadableValue>);

impl<'de> Deserialize<'de> for ReadableValueList {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ReadableValueListVisitor;

        impl<'de> Visitor<'de> for ReadableValueListVisitor {
            type Value = ReadableValueList;

            fn expecting(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt.write_str("the public-value list of the readable form")
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut count = 0;
                let mut entries = Vec::new();
                while let Some(entry) = seq.next_element::<super::ReadableValue>()? {
                    count += 1;
                    if count > MAX_PUBLIC_VALUES {
                        return Err(Error::custom(format!(
                            "public value count {count} exceeds maximum {MAX_PUBLIC_VALUES}"
                        )));
                    }
                    entries.push(entry);
                }
                Ok(ReadableValueList(entries))
            }
        }
        deserializer.deserialize_seq(ReadableValueListVisitor)
    }
}

/// strip the leading hash sigil entry of the readable table and return
/// the code of its hash function
///
/// The first entry of the full table is the hash sigil of the container:
/// one canonical varuint of a multihash codec.
fn strip_hash_sigil<E>(public_values: &mut Vec<PublicValue>) -> Result<multi_codec::Codec, E>
where
    E: Error,
{
    if public_values.is_empty() {
        return Err(Error::custom(
            "public value 0 is not a multihash function sigil",
        ));
    }
    let first = public_values.remove(0);
    let sigil_bytes = match first {
        PublicValue::Bytes(bytes) => bytes,
        PublicValue::Reference(_) => {
            return Err(Error::custom(
                "public value 0 is not a multihash function sigil",
            ));
        }
    };
    crate::multiproof::decode_hash_sigil(&sigil_bytes).map_err(|e| Error::custom(e.to_string()))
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
#[cfg(feature = "multiformats")]
#[allow(clippy::option_option)]
fn from_parts_multiformats<S, P, F, E>(
    purpose: Option<P>,
    family: Option<F>,
    public_values: Option<Vec<PublicValue>>,
    verifier_wire: Option<Vec<u8>>,
    prover_wire: Option<Option<Vec<u8>>>,
) -> Result<Multiproof<P, F, E>, S>
where
    S: Error,
    P: MultiformatsValue,
    F: MultiformatsValue,
    E: Engine,
{
    let purpose = purpose.ok_or_else(|| Error::missing_field("purpose"))?;
    let family = family.ok_or_else(|| Error::missing_field("family"))?;
    let mut public_values = public_values.ok_or_else(|| Error::missing_field("public_values"))?;
    let verifier_wire = verifier_wire.ok_or_else(|| Error::missing_field("verifier"))?;
    let prover_wire = prover_wire.ok_or_else(|| Error::missing_field("prover"))?;
    let code = strip_hash_sigil(&mut public_values)?;
    let (verifier, rest) =
        Transcript::<E::Instructions>::decode(verifier_wire.as_slice(), TranscriptRole::Verifier)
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
            let (prover, rest) = Transcript::<E::Instructions>::decode_with_proof_values(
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

/// assemble the container from the decoded fields
///
/// The two transcript fields carry the sealed bytes of the transcripts,
/// which the envelopes of the `multi-transcript` crate open at exactly
/// one value each. The sealed envelope rejects a truncated input,
/// trailing bytes, a varuint that is not in its shortest form, a varuint
/// above 64 bits, and an unsupported version. The builder runs every
/// container rule of the readable form.
#[cfg(feature = "vbare")]
#[allow(clippy::option_option)]
fn from_parts_vbare<S, P, F, E>(
    purpose: Option<P>,
    family: Option<F>,
    public_values: Option<Vec<PublicValue>>,
    verifier_sealed: Option<Vec<u8>>,
    prover_sealed: Option<Option<Vec<u8>>>,
) -> Result<Multiproof<P, F, E>, S>
where
    S: Error,
    P: VbareValue,
    F: VbareValue,
    E: Engine,
{
    use ::vbare::Versioned as _;

    let purpose = purpose.ok_or_else(|| Error::missing_field("purpose"))?;
    let family = family.ok_or_else(|| Error::missing_field("family"))?;
    let mut public_values = public_values.ok_or_else(|| Error::missing_field("public_values"))?;
    let verifier_sealed = verifier_sealed.ok_or_else(|| Error::missing_field("verifier"))?;
    let prover_sealed = prover_sealed.ok_or_else(|| Error::missing_field("prover"))?;
    let code = strip_hash_sigil(&mut public_values)?;
    let verifier_body = multi_transcript::serde::vbare::TranscriptVersioned::decode(
        ::vbare::Bytes::copy_from_slice(verifier_sealed.as_slice()),
    )
    .map_err(|e| Error::custom(e.to_string()))?;
    let verifier =
        Transcript::<E::Instructions>::try_from((verifier_body, TranscriptRole::Verifier))
            .map_err(|e| Error::custom(e.to_string()))?;
    let verifier_instructions = verifier.instructions().to_vec();
    let builder = Builder::<P, F, E>::engine(purpose, family)
        .hash(code)
        .public_values(public_values)
        .verifier(verifier_instructions);
    let builder = match prover_sealed {
        None => builder,
        Some(prover_sealed) => {
            let prover_body = multi_transcript::serde::vbare::TranscriptVersioned::decode(
                ::vbare::Bytes::copy_from_slice(prover_sealed.as_slice()),
            )
            .map_err(|e| Error::custom(e.to_string()))?;
            let prover = Transcript::<E::Instructions>::try_from((
                prover_body,
                TranscriptRole::Prover,
                E::MAX_PROOF_VALUES,
            ))
            .map_err(|e| Error::custom(e.to_string()))?;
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
#[cfg(feature = "multiformats")]
use crate::serde::multiformats::MultiformatsValue;

#[cfg(feature = "multiformats")]
impl<'de, P: MultiformatsValue, F: MultiformatsValue, E: Engine> Deserialize<'de>
    for Multiproof<P, F, E>
{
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
            P: MultiformatsValue,
            F: MultiformatsValue,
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
                            let entries = map.next_value::<ReadableValueList>()?;
                            public_values = Some(map_readable_entries(entries.0)?);
                        }
                        Field::Verifier => {
                            if verifier.is_some() {
                                return Err(Error::duplicate_field("verifier"));
                            }
                            let encoded: String = map.next_value()?;
                            verifier = Some(decode_multibase(&encoded, MAX_ENCODED_TRANSCRIPT)?);
                        }
                        Field::Prover => {
                            if prover.is_some() {
                                return Err(Error::duplicate_field("prover"));
                            }
                            let encoded: Option<String> = map.next_value()?;
                            prover = Some(
                                encoded
                                    .map(|encoded| {
                                        decode_multibase(&encoded, MAX_ENCODED_TRANSCRIPT)
                                    })
                                    .transpose()?,
                            );
                        }
                    }
                }
                from_parts_multiformats(purpose, family, public_values, verifier, prover)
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
            P: MultiformatsValue,
            F: MultiformatsValue,
            E: Engine,
        {
            type Value = Multiproof<P, F, E>;

            fn expecting(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt.write_str("Multiproof wire bytes")
            }

            // the default `visit_borrowed_bytes` forwards here, which
            // keeps the cbor decoders on the borrowed path alongside the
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
            // and owned bytes works with the cbor decoders, reader-based
            // decoders, and the schema-less binary decoders `postcard` and
            // `serde_bare`
            deserializer.deserialize_byte_buf(WireVisitor {
                marker: PhantomData,
            })
        }
    }
}

#[cfg(feature = "vbare")]
use crate::serde::vbare::VbareValue;

/// Deserialize instance of [`crate::Multiproof`]
///
/// A human-readable deserializer gets the named-field structure and
/// requires every field; the `prover` field carries `null` for a
/// container with no prover transcript. A binary deserializer gets the
/// sealed bytes and decodes them through [`Multiproof::open`].
#[cfg(feature = "vbare")]
impl<'de, P: VbareValue + DeserializeOwned, F: VbareValue + DeserializeOwned, E: Engine>
    Deserialize<'de> for Multiproof<P, F, E>
{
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
            P: VbareValue + DeserializeOwned,
            F: VbareValue + DeserializeOwned,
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
                            let entries = map.next_value::<ReadableValueList>()?;
                            public_values = Some(map_readable_entries(entries.0)?);
                        }
                        Field::Verifier => {
                            if verifier.is_some() {
                                return Err(Error::duplicate_field("verifier"));
                            }
                            let encoded: String = map.next_value()?;
                            verifier = Some(decode_multibase(&encoded, MAX_ENCODED_TRANSCRIPT)?);
                        }
                        Field::Prover => {
                            if prover.is_some() {
                                return Err(Error::duplicate_field("prover"));
                            }
                            let encoded: Option<String> = map.next_value()?;
                            prover = Some(
                                encoded
                                    .map(|encoded| {
                                        decode_multibase(&encoded, MAX_ENCODED_TRANSCRIPT)
                                    })
                                    .transpose()?,
                            );
                        }
                    }
                }
                from_parts_vbare(purpose, family, public_values, verifier, prover)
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
            P: VbareValue,
            F: VbareValue,
            E: Engine,
        {
            type Value = Multiproof<P, F, E>;

            fn expecting(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt.write_str("Multiproof sealed bytes")
            }

            // the default `visit_borrowed_bytes` forwards here, which
            // keeps the cbor decoders on the borrowed path alongside the
            // reader-based decoders that hand over owned bytes
            fn visit_bytes<Er>(self, v: &[u8]) -> Result<Self::Value, Er>
            where
                Er: Error,
            {
                Multiproof::open(v).map_err(|e| Error::custom(e.to_string()))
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
            // and owned bytes works with the cbor decoders, reader-based
            // decoders, and the schema-less binary decoders `postcard` and
            // `serde_bare`
            deserializer.deserialize_byte_buf(WireVisitor {
                marker: PhantomData,
            })
        }
    }
}
