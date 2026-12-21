// SPDX-License-Identifier: Apache-2.0

//! The serde `Deserialize` impl of [`crate::Transcript`]
//!
//! Binary formats carry the bytes of the one wire form that the build
//! enables, behind the varuint role id, and human-readable formats carry
//! the struct of the role name and the multibase string of the
//! active-form bytes.

use crate::role::TranscriptRole;
use crate::{InstructionSet, Transcript};
use core::fmt;
use core::marker::PhantomData;
use multi_trait::TryDecodeFrom;
use multi_util::EncodedVarbytes;
use serde::{
    Deserialize, Deserializer,
    de::{Error, MapAccess, SeqAccess, Visitor},
};

/// decode one role-prefixed transcript wire payload: the leading role
/// varuint names the role, and the rest decodes as the transcript under
/// that role, with no octets after it
#[cfg(feature = "multiformats")]
fn from_wire<S: InstructionSet, E>(wire: &[u8]) -> Result<Transcript<S>, E>
where
    E: Error,
{
    let mut wire = wire;
    let (role_id, rest) = u64::try_decode_from(wire).map_err(|_| Error::custom("bad role byte"))?;
    let role = TranscriptRole::from_id(role_id).map_err(|_| Error::custom("reserved role id"))?;
    wire = rest;
    let (transcript, rest) =
        Transcript::<S>::decode(wire, role).map_err(|e| Error::custom(e.to_string()))?;
    if !rest.is_empty() {
        return Err(Error::custom("trailing octets follow the transcript"));
    }
    Ok(transcript)
}

/// assemble the transcript from the decoded role name and the decoded
/// transcript wire, and reject octets after the transcript
#[cfg(feature = "multiformats")]
fn from_parts<S: InstructionSet, E, N, W>(
    role_name: Option<N>,
    transcript_wire: Option<W>,
) -> Result<Transcript<S>, E>
where
    E: Error,
    N: AsRef<str>,
    W: AsRef<[u8]>,
{
    let role_name = role_name.ok_or_else(|| Error::missing_field("role"))?;
    let role = role_name
        .as_ref()
        .parse::<TranscriptRole>()
        .map_err(|_| Error::custom("unknown role name"))?;
    let wire = transcript_wire.ok_or_else(|| Error::missing_field("transcript"))?;
    let (transcript, rest) =
        Transcript::<S>::decode(wire.as_ref(), role).map_err(|e| Error::custom(e.to_string()))?;
    if !rest.is_empty() {
        return Err(Error::custom("trailing octets follow the transcript"));
    }
    Ok(transcript)
}

/// Deserialize instance of [`crate::Transcript`]
///
/// The multiformats form: a binary deserializer gets the varuint role id
/// and the transcript wire, and a human-readable deserializer gets the
/// struct of two named fields of the multibase string form.
#[cfg(feature = "multiformats")]
impl<'de, S: InstructionSet> Deserialize<'de> for Transcript<S> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        const FIELDS: &[&str] = &["role", "transcript"];

        #[derive(Deserialize)]
        #[serde(field_identifier, rename_all = "lowercase")]
        enum Field {
            Role,
            Transcript,
        }

        struct HumanVisitor<S>(PhantomData<fn() -> S>);

        impl<'de, S: InstructionSet> Visitor<'de> for HumanVisitor<S> {
            type Value = Transcript<S>;

            fn expecting(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt.write_str("struct transcript")
            }

            fn visit_map<V>(self, mut map: V) -> Result<Self::Value, V::Error>
            where
                V: MapAccess<'de>,
            {
                let mut role: Option<String> = None;
                let mut transcript: Option<EncodedVarbytes> = None;
                while let Some(key) = map.next_key()? {
                    match key {
                        Field::Role => {
                            if role.is_some() {
                                return Err(Error::duplicate_field("role"));
                            }
                            role = Some(map.next_value()?);
                        }
                        Field::Transcript => {
                            if transcript.is_some() {
                                return Err(Error::duplicate_field("transcript"));
                            }
                            transcript = Some(map.next_value()?);
                        }
                    }
                }
                let wire = transcript
                    .ok_or_else(|| Error::missing_field("transcript"))?
                    .to_inner()
                    .to_inner();
                from_parts(role, Some(wire))
            }

            // a readable serializer that frames the two fields as a
            // sequence rather than a map
            fn visit_seq<V>(self, mut seq: V) -> Result<Self::Value, V::Error>
            where
                V: SeqAccess<'de>,
            {
                let role: Option<String> = seq.next_element()?;
                let transcript: Option<EncodedVarbytes> = seq.next_element()?;
                let wire = transcript
                    .ok_or_else(|| Error::missing_field("transcript"))?
                    .to_inner()
                    .to_inner();
                from_parts(role, Some(wire))
            }
        }

        if deserializer.is_human_readable() {
            deserializer.deserialize_struct("transcript", FIELDS, HumanVisitor(PhantomData))
        } else {
            // `deserialize_byte_buf` with a visitor that accepts borrowed
            // and owned bytes, plus a byte-sequence drain, works with the
            // cbor decoders, reader-based decoders, and the schema-less
            // binary decoders `postcard` and `serde_bare`.
            struct WireVisitor<S>(PhantomData<fn() -> S>);

            impl<'de, S: InstructionSet> Visitor<'de> for WireVisitor<S> {
                type Value = Transcript<S>;

                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("role-prefixed transcript wire bytes")
                }

                fn visit_borrowed_bytes<E>(self, v: &'de [u8]) -> Result<Self::Value, E>
                where
                    E: Error,
                {
                    from_wire(v)
                }

                fn visit_bytes<E>(self, v: &[u8]) -> Result<Self::Value, E>
                where
                    E: Error,
                {
                    from_wire(v)
                }

                fn visit_byte_buf<E>(self, v: Vec<u8>) -> Result<Self::Value, E>
                where
                    E: Error,
                {
                    from_wire(v.as_slice())
                }

                fn visit_seq<V>(self, mut seq: V) -> Result<Self::Value, V::Error>
                where
                    V: SeqAccess<'de>,
                {
                    let mut wire = Vec::new();
                    while let Some(byte) = seq.next_element::<u8>()? {
                        wire.push(byte);
                    }
                    from_wire(wire.as_slice())
                }
            }

            deserializer.deserialize_byte_buf(WireVisitor(PhantomData))
        }
    }
}

/// decode one role-prefixed sealed payload: the leading role varuint
/// names the role, and the rest opens as the sealed bytes of the
/// transcript under that role
#[cfg(feature = "vbare")]
fn from_wire<S: InstructionSet, E>(wire: &[u8]) -> Result<Transcript<S>, E>
where
    E: Error,
{
    let (role_id, rest) = u64::try_decode_from(wire).map_err(|_| Error::custom("bad role byte"))?;
    let role = TranscriptRole::from_id(role_id).map_err(|_| Error::custom("reserved role id"))?;
    from_sealed(rest, role)
}

/// open the sealed bytes of the transcript under one role
#[cfg(feature = "vbare")]
fn from_sealed<S: InstructionSet, E>(
    sealed: &[u8],
    role: TranscriptRole,
) -> Result<Transcript<S>, E>
where
    E: Error,
{
    use ::vbare::Versioned as _;

    let body =
        crate::serde::vbare::TranscriptVersioned::decode(::vbare::Bytes::copy_from_slice(sealed))
            .map_err(|e| Error::custom(e.to_string()))?;
    Transcript::<S>::try_from((body, role)).map_err(|e| Error::custom(e.to_string()))
}

/// assemble the transcript from the decoded role name and the sealed
/// bytes of the transcript
#[cfg(feature = "vbare")]
fn from_parts<S: InstructionSet, E, N>(
    role_name: Option<N>,
    sealed: Option<Vec<u8>>,
) -> Result<Transcript<S>, E>
where
    E: Error,
    N: AsRef<str>,
{
    let role_name = role_name.ok_or_else(|| Error::missing_field("role"))?;
    let role = role_name
        .as_ref()
        .parse::<TranscriptRole>()
        .map_err(|_| Error::custom("unknown role name"))?;
    let sealed = sealed.ok_or_else(|| Error::missing_field("transcript"))?;
    from_sealed(sealed.as_slice(), role)
}

/// Deserialize instance of [`crate::Transcript`]
///
/// The sealed VBARE form: a binary deserializer gets the varuint role id
/// and the sealed bytes of the transcript, and a human-readable
/// deserializer gets the struct of two named fields of the multibase
/// string form of the sealed bytes. The sealed envelope rejects a
/// truncated input, trailing bytes, a varuint that is not in its
/// shortest form, a varuint above 64 bits, and an unsupported version.
#[cfg(feature = "vbare")]
impl<'de, S: InstructionSet> Deserialize<'de> for Transcript<S> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        const FIELDS: &[&str] = &["role", "transcript"];

        #[derive(Deserialize)]
        #[serde(field_identifier, rename_all = "lowercase")]
        enum Field {
            Role,
            Transcript,
        }

        struct HumanVisitor<S>(PhantomData<fn() -> S>);

        impl<'de, S: InstructionSet> Visitor<'de> for HumanVisitor<S> {
            type Value = Transcript<S>;

            fn expecting(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt.write_str("struct transcript")
            }

            fn visit_map<V>(self, mut map: V) -> Result<Self::Value, V::Error>
            where
                V: MapAccess<'de>,
            {
                let mut role: Option<String> = None;
                let mut transcript: Option<EncodedVarbytes> = None;
                while let Some(key) = map.next_key()? {
                    match key {
                        Field::Role => {
                            if role.is_some() {
                                return Err(Error::duplicate_field("role"));
                            }
                            role = Some(map.next_value()?);
                        }
                        Field::Transcript => {
                            if transcript.is_some() {
                                return Err(Error::duplicate_field("transcript"));
                            }
                            transcript = Some(map.next_value()?);
                        }
                    }
                }
                let sealed = transcript
                    .ok_or_else(|| Error::missing_field("transcript"))?
                    .to_inner()
                    .to_inner();
                from_parts(role, Some(sealed))
            }

            // a readable serializer that frames the two fields as a
            // sequence rather than a map
            fn visit_seq<V>(self, mut seq: V) -> Result<Self::Value, V::Error>
            where
                V: SeqAccess<'de>,
            {
                let role: Option<String> = seq.next_element()?;
                let transcript: Option<EncodedVarbytes> = seq.next_element()?;
                let sealed = transcript
                    .ok_or_else(|| Error::missing_field("transcript"))?
                    .to_inner()
                    .to_inner();
                from_parts(role, Some(sealed))
            }
        }

        if deserializer.is_human_readable() {
            deserializer.deserialize_struct("transcript", FIELDS, HumanVisitor(PhantomData))
        } else {
            // `deserialize_byte_buf` with a visitor that accepts borrowed
            // and owned bytes, plus a byte-sequence drain, works with the
            // cbor decoders, reader-based decoders, and the schema-less
            // binary decoders `postcard` and `serde_bare`.
            struct WireVisitor<S>(PhantomData<fn() -> S>);

            impl<'de, S: InstructionSet> Visitor<'de> for WireVisitor<S> {
                type Value = Transcript<S>;

                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("role-prefixed sealed transcript bytes")
                }

                fn visit_borrowed_bytes<E>(self, v: &'de [u8]) -> Result<Self::Value, E>
                where
                    E: Error,
                {
                    from_wire(v)
                }

                fn visit_bytes<E>(self, v: &[u8]) -> Result<Self::Value, E>
                where
                    E: Error,
                {
                    from_wire(v)
                }

                fn visit_byte_buf<E>(self, v: Vec<u8>) -> Result<Self::Value, E>
                where
                    E: Error,
                {
                    from_wire(v.as_slice())
                }

                fn visit_seq<V>(self, mut seq: V) -> Result<Self::Value, V::Error>
                where
                    V: SeqAccess<'de>,
                {
                    let mut wire = Vec::new();
                    while let Some(byte) = seq.next_element::<u8>()? {
                        wire.push(byte);
                    }
                    from_wire(wire.as_slice())
                }
            }

            deserializer.deserialize_byte_buf(WireVisitor(PhantomData))
        }
    }
}
