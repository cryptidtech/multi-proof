// SPDX-License-Identifier: Apache-2.0

//! The Multiproof container: the sigil, the container version, the
//! generic purpose and family, the public values, the verifier
//! transcript, and the prover transcript.
//!
//! A Multiproof carries one table of public values, a verifier
//! transcript, and an optional prover transcript, under one engine `E`.
//! The verifier transcript obeys the verifier rules. The prover
//! transcript is empty, or it obeys the prover rules and ends with
//! `1..=E::MAX_PROOF_VALUES` values. An empty prover transcript is for
//! an object that needs no proof data. This crate gives no meaning to a
//! purpose, a family, or a reference name; the container user defines
//! those meanings through its own [`Context`] and
//! [`CryptoProvider`].
//!
//! The engine parameter is not on the wire: two containers with the
//! same bytes and different engines encode to the same bytes.

use crate::engine::Engine;
use crate::error::Error;
#[cfg(feature = "multiformats")]
use crate::public_value::Reference;
use crate::public_value::{MAX_REFERENCE_LEN, PublicValue};
#[cfg(feature = "vbare")]
use crate::vbare::{
    VbareValue, table_public_value, table_transcript, wire_public_value, wire_transcript,
};
#[cfg(feature = "vbare")]
use ::vbare::Wire;
#[cfg(feature = "multiformats")]
use multi_base::Base;
use multi_codec::{Codec, Tag};
#[cfg(feature = "vbare")]
use multi_proof_wire::multiproof_v1;
#[cfg(feature = "vbare")]
use multi_proof_wire::{MultiproofVersioned, Versioned as _, WireError};
#[cfg(feature = "multiformats")]
use multi_trait::{EncodeInto, TryDecodeFrom};
use multi_transcript::{Instruction, InstructionSet, Transcript, TranscriptRole};
#[cfg(feature = "multiformats")]
use multi_util::{BaseEncoded, CodecInfo, EncodingInfo, Varbytes, Varuint};

/// the multicodec sigil of the Multiproof container
///
/// The retired statement sigil `0xd01330`, the retired relay sigil
/// `0xd01331`, and the retired two-stage container sigils `0xd04000`
/// (`multiproof-prover`) and `0xd04002` (`multiproof-verifier`) reject at
/// decode with [`Error::RemovedSigil`].
pub const SIGIL: Codec = Codec::MultiproofEvidence;

/// the container version of this release
///
/// A container whose version is another value rejects at decode with
/// [`Error::UnknownContainerVersion`]. No compatibility path exists: a
/// container of version `65` rejects at decode.
pub const CONTAINER_VERSION: u64 = 66;

/// the raw varuint values of the removed container sigils
///
/// The first two left the multicodec table in the 2.0.0 sigil
/// allocation, so a decoder can no longer name them; the last two are
/// still table rows under new names that no container may reuse. The
/// `decode_sigil` pre-check maps the varint bytes of all four to
/// [`Error::RemovedSigil`], which the fall-through unknown-code check
/// alone cannot give for the two that exist.
#[cfg(feature = "multiformats")]
const REMOVED_SIGILS: [u64; 4] = [0xd0_1330, 0xd0_1331, 0xd0_4000, 0xd0_4002];

/// the wire tags of the public-value variants of the multiformats wire
#[cfg(feature = "multiformats")]
const BYTES_TAG: u64 = 0;
#[cfg(feature = "multiformats")]
const REFERENCE_TAG: u64 = 1;

/// The maximum number of public values one container carries.
pub const MAX_PUBLIC_VALUES: usize = 256;

/// The maximum number of public values one container carries, as the
/// unsigned wire arithmetic of the cap check
#[cfg(feature = "multiformats")]
const MAX_PUBLIC_VALUES_WIRE: u64 = 256;

/// The maximum length of one public value, in octets: one mebibyte.
pub const MAX_PUBLIC_VALUE_LEN: usize = 1_048_576;

/// Maximum total decoded size (in bytes) of the containers this crate
/// accepts when decoding from untrusted wire data.
///
/// The decoder checks the input length against the cap before it
/// allocates, so a container whose framing carries more octets than the
/// cap rejects with `Error::InputTooLarge` before any value enters
/// memory. The builder enforces the cap on the wire of the container it
/// produces.
pub const MAX_DECODED_SIZE: usize = 16 * 1024 * 1024;

/// the codec of SHA2-512, the default hash codec of public value 0
///
/// The builder writes public value 0 as one canonical varuint of the
/// code of the codec — the code `0x13` of SHA2-512 — when the caller
/// names no function through [`Builder::hash`](crate::Builder::hash).
pub(crate) const DEFAULT_HASH_SIGIL: Codec = Codec::Sha2512;

/// whether the codec of the multi-codec table names a multihash function
///
/// Public value 0 carries the sigil of a hash function, and the tag
/// column of the multi-codec table marks the multihash rows, so the
/// check reads the tag of the codec. The frozen list of the 2.0.0 table
/// that the check replaces accepted 123 codes; the tag keeps 122 of
/// them, rejects the code `0x80` of blake3-hashseq — the tag column of
/// both the 2.0.0 and the 4.0.0 table names it `ipld` — and adds the
/// 236 multihash rows of the table that the list omitted, among them
/// the ripemd and skein families.
fn is_multihash_codec(codec: Codec) -> bool {
    codec.tag() == Tag::Multihash
}

/// A base encoded Multiproof structure
#[cfg(feature = "multiformats")]
pub type EncodedMultiproof<P, F, E = crate::engine::FullSet> = BaseEncoded<Multiproof<P, F, E>>;

/// The bounds every purpose and family value carries.
///
/// The struct needs the values equal, showable, and clonable, and
/// nothing else. The forms bound the rest: [`MultiformatsValue`] carries
/// the canonical binary encoding and the serde forms of the
/// multiformats wire, and a later form trait bounds the VBARE sealing
/// of the value.
///
/// The trait is public because the generic bounds of the [`Multiproof`]
/// impls name it. The blanket impl gives the trait to every type that
/// carries the bounds, so a container user does not have to implement
/// anything.
pub trait GenericValue: Clone + core::fmt::Debug + Eq {
    #[doc(hidden)]
    type Sealed;
}

impl<T> GenericValue for T
where
    T: Clone + core::fmt::Debug + Eq,
{
    type Sealed = ();
}

/// The bounds of the multiformats form of a purpose or family value.
///
/// The value carries the canonical binary encoding of the multi-trait
/// crate behind the container wire, and the container user moves it
/// through serde.
///
/// The trait is public because the generic bounds of the multiformats
/// wire impls of the [`Multiproof`] container name it. The blanket impl
/// gives the trait to every type that carries the bounds.
#[cfg(feature = "multiformats")]
pub trait MultiformatsValue:
    GenericValue
    + EncodeInto
    + for<'a> TryDecodeFrom<'a>
    + serde::Serialize
    + serde::de::DeserializeOwned
{
}

#[cfg(feature = "multiformats")]
impl<T> MultiformatsValue for T where
    T: GenericValue
        + EncodeInto
        + for<'a> TryDecodeFrom<'a>
        + serde::Serialize
        + serde::de::DeserializeOwned
{
}

/// map a shared varuint decode failure to the container error: an input
/// that ends inside the varuint truncates, and every other failure — an
/// overlong non-minimal form or an overfull one — is a non-canonical
/// encoding
#[cfg(feature = "multiformats")]
fn map_varint_error(error: multi_trait::Error) -> Error {
    match error {
        multi_trait::Error::UnsignedVarintDecode {
            source: unsigned_varint::decode::Error::Insufficient,
            ..
        } => Error::Truncated,
        _ => Error::NonCanonicalVarint,
    }
}

/// Decode one canonical minimal-length varuint; returns the value and the
/// slice after it.
///
/// # Errors
///
/// Returns [`Error::Truncated`] when the input ends inside the varuint,
/// and [`Error::NonCanonicalVarint`] when the encoding is not
/// minimal-length.
#[cfg(feature = "multiformats")]
pub(crate) fn decode_varu64(bytes: &[u8]) -> Result<(u64, &[u8]), Error> {
    let (value, rest) = u64::try_decode_from(bytes).map_err(map_varint_error)?;
    if value.encode_into() != bytes[..bytes.len() - rest.len()] {
        return Err(Error::NonCanonicalVarint);
    }
    Ok((value, rest))
}

/// decode the leading sigil of a Multiproof container
///
/// The removed sigils report their removal; every other leading varuint
/// that is not the evidence sigil rejects as [`Error::MissingSigil`].
///
/// # Errors
///
/// Returns [`Error::RemovedSigil`] for the removed container sigils, and
/// [`Error::MissingSigil`] for every other leading varuint.
#[cfg(feature = "multiformats")]
fn decode_sigil(bytes: &[u8]) -> Result<&[u8], Error> {
    if let Ok((raw, _)) = Varuint::<u64>::try_decode_from(bytes) {
        let inner = raw.to_inner();
        if REMOVED_SIGILS.contains(&inner) {
            return Err(Error::RemovedSigil(inner));
        }
    }
    Codec::try_decode_from(bytes)
        .map_err(|_| Error::MissingSigil)
        .and_then(|(code, after)| {
            if code == SIGIL {
                Ok(after)
            } else {
                Err(Error::MissingSigil)
            }
        })
}

/// Encode one canonical minimal-length varuint of the multiformats
/// table.
///
/// The encode and the decode of the varuint of the content rule of
/// public value 0 stay unconditional: the builder constructs value 0 in
/// every form, and both decoders check the same content in every form.
/// The wire framing of the `multiformats` form keeps the varuint helpers
/// of the multi-trait crate.
#[must_use]
fn encode_content_varuint(mut value: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(10);
    loop {
        let group = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(group);
            return out;
        }
        out.push(group | 0x80);
    }
}

/// Decode one canonical minimal-length varuint of the multiformats
/// table; returns the value and the slice after it.
///
/// # Errors
///
/// Returns [`Error::Truncated`] when the input ends inside the varuint,
/// and [`Error::NonCanonicalVarint`] when the encoding is not
/// minimal-length.
fn decode_content_varuint(bytes: &[u8]) -> Result<(u64, &[u8]), Error> {
    let mut value: u128 = 0;
    let mut rest = bytes;
    for group in 0..10u32 {
        let Some(&octet) = rest.first() else {
            return Err(Error::Truncated);
        };
        rest = &rest[1..];
        value |= u128::from(octet & 0x7f) << (group * 7);
        if octet & 0x80 == 0 {
            let value = u64::try_from(value).map_err(|_| Error::NonCanonicalVarint)?;
            let consumed = bytes.len() - rest.len();
            if encode_content_varuint(value) != bytes[..consumed] {
                return Err(Error::NonCanonicalVarint);
            }
            return Ok((value, rest));
        }
    }
    Err(Error::NonCanonicalVarint)
}

/// decode the hash sigil bytes of public value 0
///
/// The content is one canonical varuint, and its code names a codec of
/// the multihash tag of the multi-codec table. The builder validates the
/// codec the caller names through the same rule.
///
/// # Errors
///
/// Returns [`Error::InvalidValue0`] when the content carries extra
/// octets, names an unknown code, or names a codec outside the
/// multihash tag.
pub(crate) fn decode_hash_sigil(bytes: &[u8]) -> Result<Codec, Error> {
    let (code, rest) = decode_content_varuint(bytes)?;
    if !rest.is_empty() {
        return Err(Error::InvalidValue0);
    }
    match Codec::try_from(code) {
        Ok(codec) if is_multihash_codec(codec) => Ok(codec),
        _ => Err(Error::InvalidValue0),
    }
}

/// the public-value bytes of a hash-sigil codec: the validation of the
/// codec of [`Builder::hash`] and its canonical varuint wire form
///
/// # Errors
///
/// Returns [`Error::InvalidValue0`] when the codec names no multihash
/// function of the multi-codec table.
pub(crate) fn hash_sigil_bytes(codec: Codec) -> Result<Vec<u8>, Error> {
    if !is_multihash_codec(codec) {
        return Err(Error::InvalidValue0);
    }
    Ok(encode_content_varuint(u64::from(codec)))
}

/// The self-describing proof object of a container user.
///
/// The fields are private: [`Builder`](crate::Builder) is the one
/// constructor, and decode runs the same validation, so a container
/// whose transcripts do not fit the engine cannot exist. The container
/// carries public evidence only — no secret material ever enters a
/// `Multiproof` — so equality is the structural comparison and no
/// constant-time equality exists.
///
/// The type parameters `P` and `F` are the purpose and the family. The
/// engine type `E` names the instruction set, the proof-value cap, and
/// the run types; it is not on the wire. `Multiproof<P, F>` means a
/// container of the [`FullSet`](crate::FullSet) engine.
pub struct Multiproof<P, F, E: Engine = crate::engine::FullSet> {
    purpose: P,
    family: F,
    public_values: Vec<PublicValue>,
    verifier: Transcript<E::Instructions>,
    prover: Option<Transcript<E::Instructions>>,
}

/// map a varbytes framing rejection of the multi-util crate to the
/// container errors: an input that ends inside the length prefix
/// truncates, and a varint framing rejection is a non-canonical encoding;
/// every other rejection loses its detail and truncates
#[cfg(feature = "multiformats")]
fn map_varbytes(error: multi_util::Error) -> Error {
    match error {
        multi_util::Error::Multitrait(multi_trait::Error::UnsignedVarintDecode {
            source: unsigned_varint::decode::Error::Insufficient,
            ..
        }) => Error::Truncated,
        multi_util::Error::Multitrait(multi_trait::Error::UnsignedVarintDecode { .. }) => {
            Error::NonCanonicalVarint
        }
        _ => Error::Truncated,
    }
}

impl<P, F, E: Engine> Multiproof<P, F, E> {
    /// The purpose of the proof, as the container user defines it.
    #[must_use]
    pub const fn purpose(&self) -> &P {
        &self.purpose
    }

    /// The proof family, as the container user defines it.
    #[must_use]
    pub const fn family(&self) -> &F {
        &self.family
    }

    /// The ordered public values of the container, in table order.
    ///
    /// Value 0 carries the hash sigil bytes, and the values behind it
    /// follow in the order the builder gave them. Each `push` immediate
    /// of the two transcripts names one position of this table.
    #[must_use]
    pub fn public_values(&self) -> &[PublicValue] {
        &self.public_values
    }

    /// The verifier transcript of the container.
    #[must_use]
    pub const fn verifier_transcript(&self) -> &Transcript<E::Instructions> {
        &self.verifier
    }

    /// The prover transcript of the container, or `None` when the
    /// transcript is empty.
    #[must_use]
    pub const fn prover_transcript(&self) -> Option<&Transcript<E::Instructions>> {
        self.prover.as_ref()
    }

    /// constructor used by the builder and by decoding
    pub(crate) fn from_parts(
        purpose: P,
        family: F,
        public_values: Vec<PublicValue>,
        verifier: Transcript<E::Instructions>,
        prover: Option<Transcript<E::Instructions>>,
    ) -> Self {
        Self {
            purpose,
            family,
            public_values,
            verifier,
            prover,
        }
    }

    /// Reinterpret the container under a different engine.
    ///
    /// The purpose, the family, the public values, and the two
    /// transcripts carry over. Each instruction of the two transcripts
    /// converts through the instruction set of `E2`, and the prover
    /// transcript validates again against `E2::MAX_PROOF_VALUES`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Transcript`] with
    /// [`multi_transcript::Error::InstructionNotInSet`] for an
    /// instruction outside the set of `E2`, and with
    /// [`multi_transcript::Error::ProverEndDepth`] when the prover
    /// transcript ends with more values than the maximum of `E2`.
    pub fn rebind<E2: Engine>(self) -> Result<Multiproof<P, F, E2>, Error> {
        let verifier = Transcript::<E2::Instructions>::with_proof_values(
            TranscriptRole::Verifier,
            instruction_set_list::<E::Instructions, E2::Instructions>(
                self.verifier.instructions(),
            )?,
            E2::MAX_PROOF_VALUES,
        )?;
        let prover = match self.prover {
            None => None,
            Some(prover) => Some(Transcript::<E2::Instructions>::with_proof_values(
                TranscriptRole::Prover,
                instruction_set_list::<E::Instructions, E2::Instructions>(prover.instructions())?,
                E2::MAX_PROOF_VALUES,
            )?),
        };
        Ok(Multiproof::from_parts(
            self.purpose,
            self.family,
            self.public_values,
            verifier,
            prover,
        ))
    }
}

/// the instruction list of `D` that the instructions of one set convert
/// into: each member carries the full table through
/// [`InstructionSet::to_instruction`], and a member outside `D`
/// rejects
fn instruction_set_list<S: InstructionSet, D: InstructionSet>(
    instructions: &[S],
) -> Result<Vec<D>, multi_transcript::Error> {
    instructions
        .iter()
        .map(|stored| {
            let full = stored.to_instruction();
            D::from_instruction(full)
                .ok_or(multi_transcript::Error::InstructionNotInSet { tag: full.tag() })
        })
        .collect()
}

#[cfg(feature = "multiformats")]
impl<P: MultiformatsValue, F: MultiformatsValue, E: Engine> Multiproof<P, F, E> {
    /// Encode the canonical multiformats wire.
    ///
    /// The wire is the sigil, the container version, the purpose, the
    /// family, the public-value count, one tagged public value per
    /// entry, the verifier transcript wire, and the prover transcript
    /// wire, which carries the instruction count `0` for an empty prover
    /// transcript.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend(Vec::from(SIGIL));
        out.extend(CONTAINER_VERSION.encode_into());
        out.extend(self.purpose.encode_into());
        out.extend(self.family.encode_into());
        out.extend(usize_as_u64(self.public_values.len()).encode_into());
        for value in &self.public_values {
            match value {
                PublicValue::Bytes(bytes) => {
                    out.extend(BYTES_TAG.encode_into());
                    out.extend(usize_as_u64(bytes.len()).encode_into());
                    out.extend_from_slice(bytes);
                }
                PublicValue::Reference(name) => {
                    out.extend(REFERENCE_TAG.encode_into());
                    out.extend(usize_as_u64(name.as_str().len()).encode_into());
                    out.extend_from_slice(name.as_str().as_bytes());
                }
            }
        }
        out.extend(self.verifier.encode());
        match &self.prover {
            Some(prover) => out.extend(prover.encode()),
            None => out.extend(0u64.encode_into()),
        }
        out
    }

    /// Decode one Multiproof container from `bytes` and return it with
    /// the slice after it, so the decode shape follows the decode
    /// convention of the suite.
    ///
    /// The returned remainder is empty on success: octets after the
    /// prover transcript reject, so a container ends exactly where its
    /// prover transcript ends. [`Multiproof::try_from`] is the same
    /// strict form.
    ///
    /// # Errors
    ///
    /// Returns every rejection of the container rules: a non-canonical
    /// varuint, a removed or missing sigil, a container version other
    /// than 66, a violated cap, an invalid UTF-8 reference, a public
    /// value tag outside the tag set, a public value 0 of the wrong
    /// form, a verifier or prover transcript that does not decode under
    /// the rules of the engine, and trailing octets inside the container.
    pub fn try_decode_from(bytes: &[u8]) -> Result<(Self, &[u8]), Error> {
        // the cap check comes before any allocation: the decoder rejects
        // an overly large input before it builds a value
        if bytes.len() > MAX_DECODED_SIZE {
            return Err(Error::InputTooLarge {
                claimed: bytes.len(),
                max: MAX_DECODED_SIZE,
            });
        }
        let mut ptr = decode_sigil(bytes)?;
        let (version, after) = decode_varu64(ptr)?;
        if version != CONTAINER_VERSION {
            return Err(Error::UnknownContainerVersion(version));
        }
        ptr = after;
        let (purpose, after) = P::try_decode_from(ptr).map_err(|_| Error::Truncated)?;
        ptr = after;
        let (family, after) = F::try_decode_from(ptr).map_err(|_| Error::Truncated)?;
        ptr = after;
        let (count, after) = decode_varu64(ptr)?;
        if count > MAX_PUBLIC_VALUES_WIRE {
            return Err(Error::TooManyPublicValues {
                count: count as usize,
                max: MAX_PUBLIC_VALUES,
            });
        }
        ptr = after;
        let mut public_values = Vec::with_capacity(count as usize);
        for _ in 0..count {
            let (tag, after) = decode_varu64(ptr)?;
            ptr = after;
            match tag {
                BYTES_TAG => {
                    // the length claim of the value is checked against the
                    // cap before the allocation of the value; the claim
                    // peeks at the varbytes prefix without consuming it
                    let (claimed, _) = decode_varu64(ptr)?;
                    let claimed = usize::try_from(claimed).map_err(|_| Error::ValueTooLarge {
                        len: usize::MAX,
                        max: MAX_PUBLIC_VALUE_LEN,
                    })?;
                    if claimed > MAX_PUBLIC_VALUE_LEN {
                        return Err(Error::ValueTooLarge {
                            len: claimed,
                            max: MAX_PUBLIC_VALUE_LEN,
                        });
                    }
                    let (bytes, after) = Varbytes::try_decode_from(ptr).map_err(map_varbytes)?;
                    let bytes = bytes.to_inner();
                    ptr = after;
                    if public_values.is_empty() {
                        // value 0 is the hash sigil of the container: its
                        // content is one canonical varuint of a multihash
                        // code, and the claim check above keeps the
                        // allocation inside the caps
                        decode_hash_sigil(&bytes)?;
                    }
                    debug_assert_eq!(bytes.len(), claimed);
                    public_values.push(PublicValue::Bytes(bytes));
                }
                REFERENCE_TAG => {
                    // the length claim of the reference is checked against
                    // the cap before the allocation of the name, and the
                    // claim peeks at the varbytes prefix without consuming
                    // it
                    let (claimed, _) = decode_varu64(ptr)?;
                    let claimed =
                        usize::try_from(claimed).map_err(|_| Error::ReferenceTooLarge {
                            len: usize::MAX,
                            max: MAX_REFERENCE_LEN,
                        })?;
                    if claimed > MAX_REFERENCE_LEN {
                        return Err(Error::ReferenceTooLarge {
                            len: claimed,
                            max: MAX_REFERENCE_LEN,
                        });
                    }
                    if public_values.is_empty() {
                        // a reference cannot carry the hash sigil
                        return Err(Error::InvalidValue0);
                    }
                    let (name, after) = Varbytes::try_decode_from(ptr).map_err(map_varbytes)?;
                    let name = name.to_inner();
                    debug_assert_eq!(name.len(), claimed);
                    let name = String::from_utf8(name)?;
                    let reference = Reference::new(name)?;
                    public_values.push(PublicValue::Reference(reference));
                    ptr = after;
                }
                _ => return Err(Error::UnknownValueTag(tag)),
            }
        }
        if public_values.is_empty() {
            return Err(Error::InvalidValue0);
        }
        // the verifier transcript obeys the verifier rules: a minimum of
        // one check, and every instruction inside the set of the engine
        let (verifier, after) =
            Transcript::<E::Instructions>::decode(ptr, TranscriptRole::Verifier)?;
        ptr = after;
        // the prover transcript is empty, or it obeys the prover rules
        // with the maximum final depth of the engine. The count is the
        // first varuint of the transcript wire itself: an empty prover
        // transcript is the count `0`, and a decoded transcript consumes
        // its own count.
        let (prover_count, after) = decode_varu64(ptr)?;
        let prover = if prover_count == 0 {
            ptr = after;
            None
        } else {
            let (prover, after) = Transcript::<E::Instructions>::decode_with_proof_values(
                ptr,
                TranscriptRole::Prover,
                E::MAX_PROOF_VALUES,
            )?;
            ptr = after;
            Some(prover)
        };
        if !ptr.is_empty() {
            return Err(Error::TrailingBytes(ptr.len()));
        }
        validate_container_parts::<E>(&public_values, &verifier, prover.as_ref())?;
        Ok((
            Self::from_parts(purpose, family, public_values, verifier, prover),
            &[],
        ))
    }
}

/// The sealed VBARE form of the container: the versioned BARE schema of
/// the `multiproof_v1` module, sealed through the envelope of
/// [`MultiproofVersioned`].
///
/// The purpose and the family open and seal through the
/// [`VbareValue`](crate::VbareValue) impls of the consumer's own types.
/// The open checks the decoded-size cap before it allocates, and calls
/// the shared container validation of the multiformats decoder.
#[cfg(feature = "vbare")]
impl<P: VbareValue, F: VbareValue, E: Engine> Multiproof<P, F, E> {
    /// The sealed VBARE bytes of the container.
    ///
    /// The bytes are the schema version as a little-endian `u16` of two
    /// bytes, and then the BARE body. The purpose and the family are
    /// their sealed bytes from [`VbareValue::seal`], a missing prover
    /// transcript is the empty instruction list, and a reference is the
    /// UTF-8 name of itself, so
    /// [`Multiproof::open`](crate::Multiproof::open) of the sealed bytes
    /// of one container reads the same value table and the same
    /// transcripts in both forms, with each form carrying its own bytes.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InstructionNotInSchema`] when a transcript
    /// carries an instruction that the newest schema version of the
    /// sealed form carries no union member of.
    pub fn seal(&self) -> Result<Vec<u8>, Error> {
        let wire_value = multiproof_v1::Multiproof {
            purpose: self.purpose.seal().into(),
            family: self.family.seal().into(),
            public_values: self.public_values.iter().map(wire_public_value).collect(),
            verifier: wire_transcript(&self.verifier)?,
            prover: match &self.prover {
                Some(transcript) => wire_transcript(transcript)?,
                None => multiproof_v1::Transcript {
                    instructions: Vec::new(),
                },
            },
        };
        let mut sealed = Vec::with_capacity(MultiproofVersioned::sealed_len(&wire_value));
        sealed.extend_from_slice(&MultiproofVersioned::LATEST.to_le_bytes());
        // The message encoding writes into the growing sink of the
        // runtime, and the newest schema version needs no conversion, so
        // the only seal rejection is the schema union of a transcript.
        <multiproof_v1::MultiproofWire as Wire>::encode(&wire_value, &mut sealed);
        Ok(sealed)
    }

    /// Opens the sealed VBARE bytes of a container.
    ///
    /// The bytes carry no container sigil frame and no container
    /// version: the seal of [`Multiproof::seal`](crate::Multiproof::seal)
    /// is the schema version and the BARE body. The open checks the
    /// decoded-size cap before it allocates, opens the purpose and the
    /// family through [`VbareValue::open`], converts each transcript
    /// under its role: the verifier with a proof-value limit of one, and
    /// the prover with the maximum of the engine, and calls
    /// `validate_container_parts`, the shared validation of the
    /// multiformats decoder: the caps of the value table, the length
    /// caps, the rule of public value 0, and the push indexes of the two
    /// transcripts.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InputTooLarge`] when the input carries more
    /// octets than the cap, [`Error::Wire`] when the sealed framing, the
    /// purpose, or the family rejects, [`Error::Transcript`] when a
    /// transcript rejects its rules or its operand rules, and the
    /// container rejections of the shared validation: the caps of the
    /// value table, the length caps, the rule of public value 0, and the
    /// push indexes.
    pub fn open(wire: &[u8]) -> Result<Self, Error> {
        if wire.len() > MAX_DECODED_SIZE {
            return Err(Error::InputTooLarge {
                claimed: wire.len(),
                max: MAX_DECODED_SIZE,
            });
        }
        let body = MultiproofVersioned::decode(multiproof_v1::Bytes::copy_from_slice(wire))
            .map_err(|error| Error::Wire(WireError::from(error)))?;
        let purpose = P::open(&body.purpose).map_err(Error::Wire)?;
        let family = F::open(&body.family).map_err(Error::Wire)?;
        let public_values = body
            .public_values
            .iter()
            .map(table_public_value)
            .collect::<Result<Vec<PublicValue>, Error>>()?;
        let verifier = table_transcript(&body.verifier, TranscriptRole::Verifier, 1)?;
        let prover = if body.prover.instructions.is_empty() {
            None
        } else {
            Some(table_transcript(
                &body.prover,
                TranscriptRole::Prover,
                E::MAX_PROOF_VALUES,
            )?)
        };
        validate_container_parts::<E>(&public_values, &verifier, prover.as_ref())?;
        Ok(Self::from_parts(
            purpose,
            family,
            public_values,
            verifier,
            prover,
        ))
    }
}

impl<P: Clone, F: Clone, E: Engine> Clone for Multiproof<P, F, E> {
    fn clone(&self) -> Self {
        Self {
            purpose: self.purpose.clone(),
            family: self.family.clone(),
            public_values: self.public_values.clone(),
            verifier: self.verifier.clone(),
            prover: self.prover.clone(),
        }
    }
}

impl<P: core::fmt::Debug, F: core::fmt::Debug, E: Engine> core::fmt::Debug for Multiproof<P, F, E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Multiproof")
            .field("purpose", &self.purpose)
            .field("family", &self.family)
            .field("public_values", &self.public_values)
            .field("verifier_transcript", &self.verifier)
            .field("prover_transcript", &self.prover)
            .finish()
    }
}

impl<P: PartialEq, F: PartialEq, E: Engine> PartialEq for Multiproof<P, F, E> {
    fn eq(&self, other: &Self) -> bool {
        self.purpose == other.purpose
            && self.family == other.family
            && self.public_values == other.public_values
            && self.verifier == other.verifier
            && self.prover == other.prover
    }
}

impl<P: Eq, F: Eq, E: Engine> Eq for Multiproof<P, F, E> {}

#[cfg(feature = "multiformats")]
impl<P: MultiformatsValue, F: MultiformatsValue, E: Engine> From<Multiproof<P, F, E>> for Vec<u8> {
    fn from(mp: Multiproof<P, F, E>) -> Vec<u8> {
        mp.encode()
    }
}

/// the transition codec of the container, for the `CodecInfo` trait of
/// `multi-util` 2
///
/// [`SIGIL`] is a codec of multi-codec 4, and `multi-util` 2 still
/// names the codes of multi-codec 2 inside the trait, so the impl
/// carries the codec of the 2.x table. The conversion goes through the
/// raw code: the 2.0.0 table and the 4.0.0 table carry
/// `multiproof-evidence` at the same code `0xd04001`, and the 2.x codec
/// of that code is [`multi_codec_2::Codec::MultiproofEvidence`]. A test
/// pins the code equality, and the transition ends when multi-util
/// moves to multi-codec 4, in the later family plan.
#[cfg(feature = "multiformats")]
impl<P, F, E: Engine> CodecInfo for Multiproof<P, F, E> {
    fn preferred_codec() -> multi_codec_2::Codec {
        multi_codec_2::Codec::MultiproofEvidence
    }

    fn codec(&self) -> multi_codec_2::Codec {
        // the container carries its sigil as the only codec of the type
        Self::preferred_codec()
    }
}

#[cfg(feature = "multiformats")]
impl<P, F, E: Engine> EncodingInfo for Multiproof<P, F, E> {
    fn preferred_encoding() -> Base {
        Base::Base16Lower
    }

    fn encoding(&self) -> Base {
        Base::Base16Lower
    }
}

/// check that every `push` immediate names a public value of the
/// container
///
/// The transcript wire carries no value list, so the container decoder and
/// the builder apply the check where the count is known. The two
/// transcripts share the one table of public values.
///
/// # Errors
///
/// Returns [`Error::ValueIndexOutOfRange`] for an index above the value
/// count.
pub(crate) fn check_push_indexes<S: InstructionSet>(
    instructions: &[S],
    count: usize,
) -> Result<(), Error> {
    for stored in instructions.iter() {
        if let Instruction::Push(index) = stored.to_instruction()
            && u64::from(index.get()) >= usize_as_u64(count)
        {
            return Err(Error::ValueIndexOutOfRange {
                index: index.get(),
                count,
            });
        }
    }
    Ok(())
}

/// the container rules that both decoders share: the count cap of the
/// value table, the length caps of each value, the form of public value
/// 0, and the push indexes of the two transcripts
///
/// The role rules, the instruction-set check, the static stack-shape
/// check, and the proof-value cap run inside the transcript decoder
/// under the engine, which both decoders share.
///
/// # Errors
///
/// Returns [`Error::TooManyPublicValues`], [`Error::ValueTooLarge`],
/// [`Error::ReferenceTooLarge`], [`Error::InvalidValue0`], or
/// [`Error::ValueIndexOutOfRange`] for the first violated rule.
pub(crate) fn validate_container_parts<E: Engine>(
    public_values: &[PublicValue],
    verifier: &Transcript<E::Instructions>,
    prover: Option<&Transcript<E::Instructions>>,
) -> Result<(), Error> {
    if public_values.len() > MAX_PUBLIC_VALUES {
        return Err(Error::TooManyPublicValues {
            count: public_values.len(),
            max: MAX_PUBLIC_VALUES,
        });
    }
    for value in public_values {
        match value {
            PublicValue::Bytes(bytes) if bytes.len() > MAX_PUBLIC_VALUE_LEN => {
                return Err(Error::ValueTooLarge {
                    len: bytes.len(),
                    max: MAX_PUBLIC_VALUE_LEN,
                });
            }
            PublicValue::Reference(name) if name.as_str().len() > MAX_REFERENCE_LEN => {
                return Err(Error::ReferenceTooLarge {
                    len: name.as_str().len(),
                    max: MAX_REFERENCE_LEN,
                });
            }
            _ => {}
        }
    }
    match public_values.first() {
        Some(PublicValue::Bytes(bytes)) => {
            decode_hash_sigil(bytes)?;
        }
        _ => return Err(Error::InvalidValue0),
    }
    check_push_indexes(verifier.instructions(), public_values.len())?;
    if let Some(prover) = prover {
        check_push_indexes(prover.instructions(), public_values.len())?;
    }
    Ok(())
}

#[cfg(feature = "multiformats")]
impl<'a, P, F, E: Engine> TryFrom<&'a [u8]> for Multiproof<P, F, E>
where
    P: MultiformatsValue,
    F: MultiformatsValue,
{
    type Error = Error;

    /// Decodes exactly one Multiproof container from `bytes` and rejects
    /// any trailing bytes behind it.
    ///
    /// [`Multiproof::try_decode_from`] is the same strict form: octets
    /// after the prover transcript reject, and its returned remainder is
    /// always empty on success.
    fn try_from(bytes: &'a [u8]) -> Result<Self, Self::Error> {
        let (mp, rest) = Self::try_decode_from(bytes)?;
        if !rest.is_empty() {
            return Err(Error::TrailingBytes(rest.len()));
        }
        Ok(mp)
    }
}

/// a `usize` length as the wire varuint value
///
/// Lengths stay well inside `u64` on every supported platform.
const fn usize_as_u64(len: usize) -> u64 {
    len as u64
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "multiformats")]
    use super::{
        CONTAINER_VERSION, MAX_DECODED_SIZE, MAX_PUBLIC_VALUE_LEN, MAX_PUBLIC_VALUES, SIGIL,
        decode_varu64,
    };
    use super::{Codec, is_multihash_codec};
    use crate::builder::Builder;
    use crate::engine::Engine;
    #[cfg(feature = "multiformats")]
    use crate::engine::FullSet;
    use crate::error::Error;
    use crate::public_value::PublicValue;
    #[cfg(feature = "multiformats")]
    use crate::public_value::Reference;
    #[cfg(feature = "multiformats")]
    use multi_trait::EncodeInto;
    #[cfg(feature = "multiformats")]
    use multi_transcript::TranscriptRole;
    use multi_transcript::{Instruction, InstructionSet, ValueIndex};

    #[cfg(feature = "multiformats")]
    /// the codec of SHA2-256, the second multihash codec a container
    /// accepts
    const SHA2_256: Codec = Codec::Sha2256;
    #[cfg(feature = "multiformats")]
    /// the codec of SHA2-512, the default hash codec
    const SHA2_512: Codec = Codec::Sha2512;
    #[cfg(feature = "multiformats")]
    /// a codec of the multi-codec table that names no multihash
    /// function
    const NOT_A_HASH: Codec = Codec::Ed25519Pub;
    #[cfg(feature = "multiformats")]
    /// a raw code outside the multi-codec table
    const NOT_A_CODEC: u64 = 0x7f;

    #[cfg(feature = "multiformats")]
    /// An engine with the full table and a prover final depth of one.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct MaxOne;

    #[cfg(feature = "multiformats")]
    impl Engine for MaxOne {
        type Instructions = Instruction;

        type Output = ();

        type Error = core::convert::Infallible;

        const MAX_PROOF_VALUES: usize = 1;
    }

    #[cfg(feature = "multiformats")]
    /// An instruction set of the tags 0 to 19: the set of a lock engine.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum LockSet {
        /// the `push` instruction with its immediate
        Push(ValueIndex),
        /// the `squeeze` instruction
        Squeeze,
        /// the `sign` instruction
        Sign,
    }

    #[cfg(feature = "multiformats")]
    impl InstructionSet for LockSet {
        fn from_instruction(instruction: Instruction) -> Option<Self> {
            match instruction {
                Instruction::Push(index) => Some(Self::Push(index)),
                Instruction::Squeeze => Some(Self::Squeeze),
                Instruction::Sign => Some(Self::Sign),
                _ => None,
            }
        }

        fn to_instruction(self) -> Instruction {
            match self {
                Self::Push(index) => Instruction::Push(index),
                Self::Squeeze => Instruction::Squeeze,
                Self::Sign => Instruction::Sign,
            }
        }
    }

    /// An engine of the tags 0 to 19, like the lock engine.
    #[cfg(feature = "multiformats")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct LockEngine;

    #[cfg(feature = "multiformats")]
    impl Engine for LockEngine {
        type Instructions = LockSet;

        type Output = ();

        type Error = core::convert::Infallible;

        const MAX_PROOF_VALUES: usize = 1;
    }

    /// An instruction set that copies the lock subset of
    /// `tectonic/architecture.md` section 16: the tags 0 to 20 and the
    /// threshold pair 26 and 27, with the prover final depth of one.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct LockSubset(Instruction);

    impl LockSubset {
        /// whether the tag of one instruction of the full table is
        /// inside the subset
        fn inside(tag: u64) -> bool {
            tag <= 20 || tag == 26 || tag == 27
        }
    }

    impl InstructionSet for LockSubset {
        fn from_instruction(instruction: Instruction) -> Option<Self> {
            Self::inside(instruction.tag()).then_some(Self(instruction))
        }

        fn to_instruction(self) -> Instruction {
            self.0
        }
    }

    /// An engine of the lock subset, with the prover final depth of one.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct LockSubsetEngine;

    impl Engine for LockSubsetEngine {
        type Instructions = LockSubset;

        type Output = ();

        type Error = core::convert::Infallible;

        const MAX_PROOF_VALUES: usize = 1;
    }

    /// An instruction set that copies the policy subset of the craton
    /// plan section 5.1: the tags 0 to 8, the signature and preimage
    /// verify checks 15 and 17, the comparison, path, and membership
    /// checks 20 to 25, and the group-threshold and possession checks
    /// 28 to 30, with the prover final depth of sixteen.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct PolicySubset(Instruction);

    impl PolicySubset {
        /// whether the tag of one instruction of the full table is
        /// inside the subset
        fn inside(tag: u64) -> bool {
            tag <= 8
                || matches!(tag, 15 | 17)
                || (20..=25).contains(&tag)
                || (28..=30).contains(&tag)
        }
    }

    impl InstructionSet for PolicySubset {
        fn from_instruction(instruction: Instruction) -> Option<Self> {
            Self::inside(instruction.tag()).then_some(Self(instruction))
        }

        fn to_instruction(self) -> Instruction {
            self.0
        }
    }

    /// An engine of the policy subset, with the prover final depth of
    /// sixteen.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct PolicySubsetEngine;

    impl Engine for PolicySubsetEngine {
        type Instructions = PolicySubset;

        type Output = ();

        type Error = core::convert::Infallible;

        const MAX_PROOF_VALUES: usize = 16;
    }

    /// the canonical container: purpose `1`, family `0`, the default hash
    /// sigil, three byte values, a verifier transcript of one detached
    /// signature check, and a prover transcript of one generation
    #[cfg(feature = "multiformats")]
    fn canonical() -> crate::Multiproof<u8, u8> {
        Builder::new(1u8, 0u8)
            .public_values(vec![
                PublicValue::Bytes(b"m".to_vec()),
                PublicValue::Bytes(b"s".to_vec()),
                PublicValue::Bytes(b"k".to_vec()),
            ])
            .verifier(vec![
                Instruction::Push(ValueIndex::new(2)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Squeeze,
                Instruction::Push(ValueIndex::new(3)),
                Instruction::CheckDetachedSignature,
            ])
            .prover(vec![
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Squeeze,
                Instruction::Push(ValueIndex::new(3)),
                Instruction::Sign,
            ])
            .try_build()
            .unwrap()
    }

    /// like [`canonical`], without a prover transcript, and with one
    /// public value of a reference
    #[cfg(feature = "multiformats")]
    fn verifier_only() -> crate::Multiproof<u8, u8> {
        Builder::new(1u8, 0u8)
            .public_values(vec![
                PublicValue::Bytes(b"m".to_vec()),
                PublicValue::Bytes(b"k".to_vec()),
                PublicValue::Bytes(b"p".to_vec()),
                PublicValue::Bytes(b"y".to_vec()),
                PublicValue::Reference(Reference::new("name".to_string()).unwrap()),
            ])
            .verifier(vec![
                Instruction::Push(ValueIndex::new(3)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Squeeze,
                Instruction::Push(ValueIndex::new(5)),
                Instruction::CheckDetachedSignature,
            ])
            .try_build()
            .unwrap()
    }

    /// the canonical varuint encoding of one value
    #[cfg(feature = "multiformats")]
    fn varuint(value: u64) -> Vec<u8> {
        value.encode_into()
    }

    /// one `bytes` public-value entry on the wire
    #[cfg(feature = "multiformats")]
    fn bytes_entry(bytes: &[u8]) -> Vec<u8> {
        let mut out = varuint(0);
        out.extend(varuint(bytes.len() as u64));
        out.extend_from_slice(bytes);
        out
    }

    /// one `reference` public-value entry on the wire
    #[cfg(feature = "multiformats")]
    fn ref_entry(name: &str) -> Vec<u8> {
        let mut out = varuint(1);
        out.extend(varuint(name.len() as u64));
        out.extend_from_slice(name.as_bytes());
        out
    }

    /// the transcript wire of one instruction list: the count and one
    /// tagged instruction per entry, with the immediate of `push` and of
    /// the threshold pair
    #[cfg(feature = "multiformats")]
    fn transcript_wire(instructions: &[Instruction]) -> Vec<u8> {
        let mut out = varuint(instructions.len() as u64);
        for instruction in instructions {
            out.extend(varuint(instruction.tag()));
            if let Instruction::Push(index) = *instruction {
                out.extend(varuint(u64::from(index.get())));
            }
            if let Instruction::CheckThreshold(minimum, signers)
            | Instruction::CheckThresholdVerify(minimum, signers) = *instruction
            {
                out.extend(varuint(u64::from(minimum.get())));
                out.extend(varuint(u64::from(signers.get())));
            }
        }
        out
    }

    /// the container wire from its parts: the sigil, the version, the
    /// purpose, the family, the value entries, and the two transcripts
    #[cfg(feature = "multiformats")]
    fn container_wire(
        purpose: u8,
        family: u8,
        entries: &[Vec<u8>],
        verifier: &[u8],
        prover: &[u8],
    ) -> Vec<u8> {
        let mut out = Vec::<u8>::from(SIGIL);
        out.extend(varuint(CONTAINER_VERSION));
        out.extend(varuint(u64::from(purpose)));
        out.extend(varuint(u64::from(family)));
        out.extend(varuint(entries.len() as u64));
        for entry in entries {
            out.extend(entry.iter().copied());
        }
        out.extend_from_slice(verifier);
        out.extend_from_slice(prover);
        out
    }

    /// the default hash codec bytes, the value-0 entry of every fixture
    #[cfg(feature = "multiformats")]
    fn hash_sigil_entry(codec: Codec) -> Vec<u8> {
        bytes_entry(&varuint(u64::from(codec)))
    }

    /// One test pins the bytes of a small container of version 66.
    #[test]
    #[cfg(feature = "multiformats")]
    fn test_pin_container_bytes() {
        let wire = canonical().encode();
        let sigil = [0x81, 0x80, 0xc1, 0x06];
        assert_eq!(sigil, Vec::<u8>::from(SIGIL).as_slice(), "sigil varuint");
        // version 0x42 = 66, then the purpose, the family, the count of
        // four values with the hash sigil first, the five verifier
        // instructions, and the four prover instructions
        let expected = [
            &sigil[..],
            &[0x42],
            &[0x01, 0x00, 0x04],
            &bytes_entry(&varuint(u64::from(SHA2_512)))[..],
            &bytes_entry(b"m"),
            &bytes_entry(b"s"),
            &bytes_entry(b"k"),
            &transcript_wire(&[
                Instruction::Push(ValueIndex::new(2)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Squeeze,
                Instruction::Push(ValueIndex::new(3)),
                Instruction::CheckDetachedSignature,
            ]),
            &transcript_wire(&[
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Squeeze,
                Instruction::Push(ValueIndex::new(3)),
                Instruction::Sign,
            ]),
        ]
        .concat();
        assert_eq!(wire, expected);
    }

    /// the round trip passes for a container with a prover transcript and
    /// a container with an empty one
    #[test]
    #[cfg(feature = "multiformats")]
    fn test_wire_round_trip() {
        for mp in [canonical(), verifier_only()] {
            let bytes = mp.encode();
            let (decoded, rest) = crate::Multiproof::<u8, u8>::try_decode_from(&bytes).unwrap();
            assert_eq!(rest, [0u8; 0]);
            assert_eq!(decoded, mp);
        }
    }

    /// A container with version 65 does not decode.
    #[test]
    #[cfg(feature = "multiformats")]
    fn test_reject_version_65() {
        let mut wire = canonical().encode();
        assert_eq!(wire[Vec::<u8>::from(SIGIL).len()], CONTAINER_VERSION as u8);
        wire[Vec::<u8>::from(SIGIL).len()] = 65;
        let error = crate::Multiproof::<u8, u8>::try_decode_from(&wire).unwrap_err();
        assert!(matches!(error, Error::UnknownContainerVersion(65)));
        assert_eq!(error.kind(), "UnknownContainerVersion");
    }

    /// One container of more than MAX_DECODED_SIZE rejects before the
    /// first allocation.
    #[test]
    #[cfg(feature = "multiformats")]
    fn test_reject_input_too_large() {
        let claimed = MAX_DECODED_SIZE + 1;
        let bytes = vec![0u8; claimed];
        let error = crate::Multiproof::<u8, u8>::try_decode_from(&bytes).unwrap_err();
        assert!(
            matches!(error, Error::InputTooLarge { claimed: got, .. } if got == claimed),
            "claimed size: {error:?}"
        );
    }

    /// The builder rejects a container of more than MAX_DECODED_SIZE; the
    /// test values stay inside the value caps, and the count stays inside
    /// the container caps.
    #[test]
    #[cfg(feature = "multiformats")]
    fn test_builder_size_cap() {
        let values = std::iter::repeat_with(|| PublicValue::Bytes(vec![0u8; MAX_PUBLIC_VALUE_LEN]))
            .take(MAX_PUBLIC_VALUES - 2)
            .collect::<Vec<_>>();
        // the value count alone must exceed the size cap, so the
        // container rejects on its size and no other rule runs first
        const { assert!(MAX_PUBLIC_VALUE_LEN * (MAX_PUBLIC_VALUES - 2) > MAX_DECODED_SIZE) }
        let error = Builder::<u8, u8>::new(0u8, 0u8)
            .public_values(values)
            .verifier(vec![
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::CheckPreimage,
            ])
            .try_build()
            .unwrap_err();
        assert!(matches!(error, Error::InputTooLarge { .. }));
    }

    /// A container with an empty verifier transcript does not decode.
    #[test]
    #[cfg(feature = "multiformats")]
    fn test_reject_empty_verifier() {
        let wire = container_wire(
            1,
            0,
            &[
                hash_sigil_entry(SHA2_512),
                bytes_entry(b"m"),
                bytes_entry(b"s"),
            ],
            &transcript_wire(&[]),
            &transcript_wire(&[]),
        );
        let error = crate::Multiproof::<u8, u8>::try_decode_from(&wire).unwrap_err();
        assert!(matches!(error, Error::Transcript(_)));
    }

    /// A container with an empty prover transcript is valid.
    #[test]
    #[cfg(feature = "multiformats")]
    fn test_empty_prover_is_valid() {
        let wire = verifier_only().encode();
        let (mp, rest) = crate::Multiproof::<u8, u8>::try_decode_from(&wire).unwrap();
        assert_eq!(rest, [0u8; 0]);
        assert!(mp.prover_transcript().is_none());
        assert_eq!(mp.verifier_transcript().role(), TranscriptRole::Verifier);
    }

    /// A prover transcript with instructions and no generation
    /// instruction does not decode.
    #[test]
    #[cfg(feature = "multiformats")]
    fn test_reject_prover_without_generation() {
        // one `dup` instruction is no generation instruction, and its
        // final depth of zero also fails the prover rule
        let mut wire = verifier_only().encode();
        let prover_count_at = wire.len() - 1;
        assert_eq!(wire[prover_count_at], 0, "empty prover count");
        wire[prover_count_at] = 1;
        wire.extend(varuint(Instruction::Dup.tag()));
        let error = crate::Multiproof::<u8, u8>::try_decode_from(&wire).unwrap_err();
        assert!(matches!(error, Error::Transcript(_)));
    }

    /// A prover transcript that ends with more values than the maximum
    /// of the engine does not decode, and decodes under a wider engine.
    #[test]
    #[cfg(feature = "multiformats")]
    fn test_reject_prover_final_depth() {
        // the prover transcript of one extra `dup` ends with two values,
        // one above the maximum of one of the narrow engine
        let wire = container_wire(
            1,
            0,
            &[
                hash_sigil_entry(SHA2_512),
                bytes_entry(b"m"),
                bytes_entry(b"s"),
                bytes_entry(b"k"),
            ],
            &transcript_wire(&[
                Instruction::Push(ValueIndex::new(2)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Squeeze,
                Instruction::Push(ValueIndex::new(3)),
                Instruction::CheckDetachedSignature,
            ]),
            &transcript_wire(&[
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Squeeze,
                Instruction::Push(ValueIndex::new(3)),
                Instruction::Sign,
                Instruction::Dup,
            ]),
        );
        let error = crate::Multiproof::<u8, u8, MaxOne>::try_decode_from(&wire).unwrap_err();
        assert!(matches!(
            error,
            Error::Transcript(multi_transcript::Error::ProverEndDepth { depth: 2, max: 1 })
        ));
        // the same bytes under the full engine decode, and the two
        // containers with different engines encode to the same bytes
        let (wide, rest) = crate::Multiproof::<u8, u8>::try_decode_from(&wire).unwrap();
        assert_eq!(rest, [0u8; 0]);
        assert_eq!(wide.encode(), wire);
    }

    /// A container with an instruction outside the set of its engine
    /// does not decode; under an engine of the full table it decodes.
    #[test]
    #[cfg(feature = "multiformats")]
    fn test_reject_instruction_not_in_set() {
        // the verifier transcript of the canonical container checks a
        // detached signature; the same shape checks the equality of the
        // two top values, and the lock set carries no verify guard
        let wire = container_wire(
            1,
            0,
            &[
                hash_sigil_entry(SHA2_512),
                bytes_entry(b"m"),
                bytes_entry(b"s"),
            ],
            &transcript_wire(&[
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Push(ValueIndex::new(2)),
                Instruction::CheckEqVerify,
            ]),
            &transcript_wire(&[]),
        );
        let bytes = crate::Multiproof::<u8, u8, FullSet>::try_decode_from(&wire)
            .unwrap()
            .0
            .encode();
        assert_eq!(bytes, wire, "the full table carries the guard");
        let error = crate::Multiproof::<u8, u8, LockEngine>::try_decode_from(&wire).unwrap_err();
        assert!(
            error.to_string().contains("instruction"),
            "display: {error}"
        );
        // the rebind of the same container fails for the same reason
        let mp = crate::Multiproof::<u8, u8>::try_from(bytes.as_slice()).unwrap();
        let error = mp.rebind::<LockEngine>().unwrap_err();
        assert!(
            error.to_string().contains("instruction"),
            "display: {error}"
        );
    }

    /// `rebind` converts a container that fits, and fails when the two
    /// transcripts do not fit the new engine or its prover maximum.
    #[test]
    #[cfg(feature = "multiformats")]
    fn test_rebind() {
        let mp = canonical();
        let rebound = mp.clone().rebind::<MaxOne>().unwrap();
        assert_eq!(rebound.encode(), mp.encode());
        // a prover transcript that ends with two values does not fit the
        // engine of the maximum one; the fixture keeps the `sign` and
        // appends one `dup`, so the prover still carries a generation
        let mut wire = canonical().encode();
        // the prover transcript is the last block: the count, two pushes
        // with their immediates, one squeeze, and one sign
        let prover_count_at = wire.len() - 7;
        assert_eq!(wire[prover_count_at], 4, "canonical prover count");
        wire[prover_count_at] = 5;
        wire.extend(varuint(Instruction::Dup.tag()));
        let wide = crate::Multiproof::<u8, u8>::try_from(wire.as_slice()).unwrap();
        let error = wide.rebind::<MaxOne>().unwrap_err();
        assert!(matches!(
            error,
            Error::Transcript(multi_transcript::Error::ProverEndDepth { depth: 2, max: 1 })
        ));
    }

    /// One builder fixture of a restricted engine: the full-table forms
    /// convert into the instruction set of the engine through
    /// [`InstructionSet::from_instruction`], so a form outside the set
    /// rejects in the builder itself.
    fn restricted_build<E: Engine>(
        verifier: &[Instruction],
        prover: &[Instruction],
    ) -> Result<crate::Multiproof<u8, u8, E>, Error> {
        let convert = |instructions: &[Instruction]| {
            instructions
                .iter()
                .map(|instruction| E::Instructions::from_instruction(*instruction).unwrap())
                .collect::<Vec<_>>()
        };
        Builder::<u8, u8, E>::engine(1u8, 0u8)
            .public_values(vec![
                PublicValue::Bytes(b"m".to_vec()),
                PublicValue::Bytes(b"s".to_vec()),
                PublicValue::Bytes(b"k".to_vec()),
            ])
            .verifier(convert(verifier))
            .prover(convert(prover))
            .try_build()
    }

    /// the prover fixture: one squeeze, one sign, and four public
    /// values, so the run generates one proof value
    const PROVER_FIXTURE: [Instruction; 4] = [
        Instruction::Push(ValueIndex::new(1)),
        Instruction::Squeeze,
        Instruction::Push(ValueIndex::new(3)),
        Instruction::Sign,
    ];

    /// Each restricted engine builds, encodes, decodes, and rebinds a
    /// container through its own instruction type.
    #[test]
    #[cfg(feature = "multiformats")]
    fn test_restricted_engines_build_round_trip() {
        // the lock engine: the equality guard of the tags 0 to 20, and
        // the one proof value of its maximum
        let lock = restricted_build::<LockSubsetEngine>(
            &[
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Push(ValueIndex::new(2)),
                Instruction::CheckEqVerify,
            ],
            PROVER_FIXTURE.as_slice(),
        )
        .unwrap();
        let decoded =
            crate::Multiproof::<u8, u8, LockSubsetEngine>::try_from(lock.encode().as_slice())
                .unwrap();
        assert_eq!(decoded, lock, "the lock engine round trip");
        assert_eq!(
            decoded.rebind::<LockSubsetEngine>().unwrap().encode(),
            lock.encode(),
            "the lock engine rebinds to itself"
        );

        // the policy engine: the detached-signature verify check of tag
        // 15, and the proof-value maximum of sixteen
        let policy = restricted_build::<PolicySubsetEngine>(
            &[
                Instruction::Push(ValueIndex::new(2)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Squeeze,
                Instruction::Push(ValueIndex::new(3)),
                Instruction::CheckDetachedSignatureVerify,
            ],
            PROVER_FIXTURE.as_slice(),
        )
        .unwrap();
        let decoded =
            crate::Multiproof::<u8, u8, PolicySubsetEngine>::try_from(policy.encode().as_slice())
                .unwrap();
        assert_eq!(decoded, policy, "the policy engine round trip");
        assert_eq!(
            decoded.rebind::<PolicySubsetEngine>().unwrap().encode(),
            policy.encode(),
            "the policy engine rebinds to itself"
        );
    }

    /// Each restricted engine rejects a container that carries an
    /// instruction outside its set, and each counterpart carries the
    /// same wire.
    #[test]
    #[cfg(feature = "multiformats")]
    fn test_restricted_engines_decode_reject_the_outside_set() {
        let values = [
            hash_sigil_entry(SHA2_512),
            bytes_entry(b"m"),
            bytes_entry(b"s"),
            bytes_entry(b"k"),
        ];

        // the check-ne guard of tag 21 leaves the lock subset
        let ne_wire = container_wire(
            1,
            0,
            &values,
            &transcript_wire(&[
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Push(ValueIndex::new(2)),
                Instruction::CheckNeVerify,
            ]),
            &transcript_wire(&PROVER_FIXTURE),
        );
        let error = crate::Multiproof::<u8, u8, LockSubsetEngine>::try_from(ne_wire.as_slice())
            .unwrap_err();
        assert!(matches!(
            error,
            Error::Transcript(multi_transcript::Error::InstructionNotInSet { tag: 21 })
        ));
        // the full table carries the guard, and the policy subset
        // carries the comparison checks
        assert_eq!(
            crate::Multiproof::<u8, u8, FullSet>::try_from(ne_wire.as_slice())
                .unwrap()
                .encode(),
            ne_wire
        );
        assert!(
            crate::Multiproof::<u8, u8, PolicySubsetEngine>::try_from(ne_wire.as_slice()).is_ok()
        );

        // the prover-form signature check of tag 14 leaves the policy
        // subset, and the lock subset carries the prover form
        let detached_wire = container_wire(
            1,
            0,
            &values,
            &transcript_wire(&[
                Instruction::Push(ValueIndex::new(2)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Squeeze,
                Instruction::Push(ValueIndex::new(3)),
                Instruction::CheckDetachedSignature,
            ]),
            &transcript_wire(&PROVER_FIXTURE),
        );
        let error =
            crate::Multiproof::<u8, u8, PolicySubsetEngine>::try_from(detached_wire.as_slice())
                .unwrap_err();
        assert!(matches!(
            error,
            Error::Transcript(multi_transcript::Error::InstructionNotInSet { tag: 14 })
        ));
        assert!(
            crate::Multiproof::<u8, u8, LockSubsetEngine>::try_from(detached_wire.as_slice())
                .is_ok()
        );
    }

    /// Each restricted engine rejects the rebind of a container whose
    /// verifier instruction leaves the target set.
    #[test]
    fn test_restricted_engines_rebind_rejections() {
        // the policy container carries the check-ne guard of tag 21;
        // the lock subset carries the comparison checks 20 only, over
        // the tags 0 to 20
        let policy = restricted_build::<PolicySubsetEngine>(
            &[
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Push(ValueIndex::new(2)),
                Instruction::CheckNeVerify,
            ],
            PROVER_FIXTURE.as_slice(),
        )
        .unwrap();
        let error = policy.rebind::<LockSubsetEngine>().unwrap_err();
        assert!(matches!(
            error,
            Error::Transcript(multi_transcript::Error::InstructionNotInSet { tag: 21 })
        ));

        // the lock container carries the preimage check of tag 16; the
        // policy subset carries the verify form of tag 17 only
        let lock = restricted_build::<LockSubsetEngine>(
            &[
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Push(ValueIndex::new(2)),
                Instruction::CheckPreimage,
            ],
            PROVER_FIXTURE.as_slice(),
        )
        .unwrap();
        let error = lock.rebind::<PolicySubsetEngine>().unwrap_err();
        assert!(matches!(
            error,
            Error::Transcript(multi_transcript::Error::InstructionNotInSet { tag: 16 })
        ));
    }

    /// Each restricted engine rejects a prover transcript that ends
    /// above its proof-value cap, and carries a transcript at the cap.
    #[test]
    #[cfg(feature = "multiformats")]
    fn test_restricted_engines_prover_value_cap() {
        // the lock engine carries one proof value: one dup rejects
        let mut over = Vec::from(PROVER_FIXTURE);
        over.push(Instruction::Dup);
        let error = restricted_build::<LockSubsetEngine>(
            &[
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Push(ValueIndex::new(2)),
                Instruction::CheckEqVerify,
            ],
            over.as_slice(),
        )
        .unwrap_err();
        assert!(matches!(
            error,
            Error::Transcript(multi_transcript::Error::ProverEndDepth { depth: 2, max: 1 })
        ));

        // the policy engine carries sixteen: fifteen dups land at the
        // cap of sixteen, and one more rejects
        let mut at_cap = Vec::from(PROVER_FIXTURE);
        for _ in 0..15 {
            at_cap.push(Instruction::Dup);
        }
        let wide = restricted_build::<PolicySubsetEngine>(
            &[
                Instruction::Push(ValueIndex::new(2)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Squeeze,
                Instruction::Push(ValueIndex::new(3)),
                Instruction::CheckDetachedSignatureVerify,
            ],
            at_cap.as_slice(),
        )
        .unwrap();
        let decoded =
            crate::Multiproof::<u8, u8, PolicySubsetEngine>::try_from(wide.encode().as_slice())
                .unwrap();
        assert_eq!(decoded, wide, "sixteen proof values fit the cap");
        at_cap.push(Instruction::Dup);
        let error = restricted_build::<PolicySubsetEngine>(
            &[
                Instruction::Push(ValueIndex::new(2)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Squeeze,
                Instruction::Push(ValueIndex::new(3)),
                Instruction::CheckDetachedSignatureVerify,
            ],
            at_cap.as_slice(),
        )
        .unwrap_err();
        assert!(matches!(
            error,
            Error::Transcript(multi_transcript::Error::ProverEndDepth { depth: 17, max: 16 })
        ));
    }

    /// A `push` index outside the shared table fails in the builder and
    /// in the decoder.
    #[test]
    #[cfg(feature = "multiformats")]
    fn test_reject_push_index_out_of_range() {
        let builder_error = Builder::<u8, u8>::new(0u8, 0u8)
            .public_values(vec![PublicValue::Bytes(b"m".to_vec())])
            .verifier(vec![
                Instruction::Push(ValueIndex::new(9)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::CheckPreimage,
            ])
            .try_build()
            .unwrap_err();
        assert!(matches!(
            builder_error,
            Error::ValueIndexOutOfRange { index: 9, count: 2 }
        ));
        // the decoder of a container with four values rejects a push of
        // the index nine in the same shape
        let wire = container_wire(
            1,
            0,
            &[
                hash_sigil_entry(SHA2_512),
                bytes_entry(b"m"),
                bytes_entry(b"s"),
                bytes_entry(b"k"),
            ],
            &transcript_wire(&[
                Instruction::Push(ValueIndex::new(9)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::CheckEqVerify,
            ]),
            &transcript_wire(&[]),
        );
        let error = crate::Multiproof::<u8, u8>::try_decode_from(&wire).unwrap_err();
        assert!(matches!(
            error,
            Error::ValueIndexOutOfRange { index: 9, .. }
        ));
    }

    /// A container with no public value, or with a public value 0 that
    /// is not a multihash sigil of the right form, does not decode.
    #[test]
    #[cfg(feature = "multiformats")]
    fn test_reject_value_zero() {
        // no public value
        let wire = container_wire(1, 0, &[], &transcript_wire(&[]), &transcript_wire(&[]));
        let error = crate::Multiproof::<u8, u8>::try_decode_from(&wire).unwrap_err();
        assert!(matches!(error, Error::InvalidValue0));
        // a reference at the value-0 position
        let wire = container_wire(
            1,
            0,
            &[ref_entry("name")],
            &transcript_wire(&[]),
            &transcript_wire(&[]),
        );
        let error = crate::Multiproof::<u8, u8>::try_decode_from(&wire).unwrap_err();
        assert!(matches!(error, Error::InvalidValue0));
        // a code outside the multi-codec table
        let wire = container_wire(
            1,
            0,
            &[bytes_entry(&varuint(NOT_A_CODEC))],
            &transcript_wire(&[]),
            &transcript_wire(&[]),
        );
        let error = crate::Multiproof::<u8, u8>::try_decode_from(&wire).unwrap_err();
        assert!(matches!(error, Error::InvalidValue0));
        // a table codec that names no multihash function
        let wire = container_wire(
            1,
            0,
            &[hash_sigil_entry(NOT_A_HASH)],
            &transcript_wire(&[]),
            &transcript_wire(&[]),
        );
        let error = crate::Multiproof::<u8, u8>::try_decode_from(&wire).unwrap_err();
        assert!(matches!(error, Error::InvalidValue0));
        // extra octets behind the varuint
        let wire = container_wire(
            1,
            0,
            &[bytes_entry(&[0x13, 0x13])],
            &transcript_wire(&[]),
            &transcript_wire(&[]),
        );
        let error = crate::Multiproof::<u8, u8>::try_decode_from(&wire).unwrap_err();
        assert!(matches!(error, Error::InvalidValue0));
        // the sigil of SHA2-256 decodes; the engine decides the function
        let mp = Builder::<u8, u8>::new(1u8, 0u8)
            .hash(SHA2_256)
            .public_values(vec![PublicValue::Bytes(b"m".to_vec())])
            .verifier(vec![
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::CheckPreimage,
            ])
            .try_build()
            .unwrap();
        assert_eq!(mp.public_values()[0], PublicValue::Bytes(vec![0x12]));
        let bytes = mp.encode();
        let (decoded, _) = crate::Multiproof::<u8, u8>::try_decode_from(&bytes).unwrap();
        assert_eq!(decoded, mp);
    }

    /// the removed container sigils report their removal
    #[test]
    #[cfg(feature = "multiformats")]
    fn test_reject_removed_sigils() {
        for raw in [0xd0_1330, 0xd0_1331, 0xd0_4000, 0xd0_4002] {
            let error = crate::Multiproof::<u8, u8>::try_decode_from(&varuint(raw)).unwrap_err();
            assert!(
                matches!(error, Error::RemovedSigil(got) if got == raw),
                "sigil {raw:#x}: {error:?}"
            );
        }
    }

    /// octets after the prover transcript reject through both decode
    /// shapes
    #[test]
    #[cfg(feature = "multiformats")]
    fn test_reject_trailing_octets() {
        let mut wire = canonical().encode();
        wire.push(0xff);
        let error = crate::Multiproof::<u8, u8>::try_decode_from(&wire).unwrap_err();
        assert!(matches!(error, Error::TrailingBytes(1)));
        let error = crate::Multiproof::<u8, u8>::try_from(wire.as_slice()).unwrap_err();
        assert!(matches!(error, Error::TrailingBytes(1)));
    }

    /// a non-canonical varuint rejects, and an input that ends inside
    /// the framing truncates
    #[test]
    #[cfg(feature = "multiformats")]
    fn test_reject_varint_forms() {
        let mut wire = canonical().encode();
        // the count of four values, one value octet behind the purpose
        // and family, in the overlong form of eight octets
        let count_at = Vec::<u8>::from(SIGIL).len() + 3;
        let overlong = [vec![0x80, 0x00], wire[count_at + 1..].to_vec()].concat();
        wire.truncate(count_at);
        wire.extend(overlong);
        let error = crate::Multiproof::<u8, u8>::try_decode_from(&wire).unwrap_err();
        assert!(matches!(error, Error::NonCanonicalVarint));
        let mut wire = canonical().encode();
        wire.truncate(wire.len() - 3);
        let error = crate::Multiproof::<u8, u8>::try_decode_from(&wire).unwrap_err();
        assert!(matches!(error, Error::Transcript(_)));
    }

    /// a count of public values above the cap rejects
    #[test]
    #[cfg(feature = "multiformats")]
    fn test_reject_too_many_values() {
        let mut wire = canonical().encode();
        let count_at = Vec::<u8>::from(SIGIL).len() + 3;
        let count_rest = wire[count_at + 1..].to_vec();
        wire.truncate(count_at);
        wire.extend(varuint((MAX_PUBLIC_VALUES as u64) + 1));
        wire.extend(count_rest);
        let error = crate::Multiproof::<u8, u8>::try_decode_from(&wire).unwrap_err();
        assert!(matches!(error, Error::TooManyPublicValues { .. }));
    }

    /// a value length claim above the value cap rejects before the
    /// allocation of the value
    #[test]
    #[cfg(feature = "multiformats")]
    fn test_reject_value_too_large() {
        let entries = [
            hash_sigil_entry(SHA2_512),
            bytes_entry(&vec![0u8; MAX_PUBLIC_VALUE_LEN]),
            bytes_entry(&vec![0u8; MAX_PUBLIC_VALUE_LEN + 1]),
        ];
        let wire = container_wire(1, 0, &entries, &transcript_wire(&[]), &transcript_wire(&[]));
        let error = crate::Multiproof::<u8, u8>::try_decode_from(&wire).unwrap_err();
        assert!(matches!(error, Error::ValueTooLarge { .. }));
    }

    /// a reference length claim above the reference cap rejects
    #[test]
    #[cfg(feature = "multiformats")]
    fn test_reject_reference_too_large() {
        let entries = [
            hash_sigil_entry(SHA2_512),
            bytes_entry(b"m"),
            ref_entry(&"x".repeat(257)),
        ];
        let wire = container_wire(1, 0, &entries, &transcript_wire(&[]), &transcript_wire(&[]));
        let error = crate::Multiproof::<u8, u8>::try_decode_from(&wire).unwrap_err();
        assert!(matches!(error, Error::ReferenceTooLarge { .. }));
    }

    /// a reference that is no valid UTF-8 name rejects
    #[test]
    #[cfg(feature = "multiformats")]
    fn test_reject_invalid_reference_utf8() {
        let mut entries = vec![hash_sigil_entry(SHA2_512), bytes_entry(b"m")];
        let mut entry = varuint(1);
        entry.extend(varuint(2));
        entry.extend_from_slice(&[0xff, 0xfe]);
        entries.push(entry);
        let wire = container_wire(1, 0, &entries, &transcript_wire(&[]), &transcript_wire(&[]));
        let error = crate::Multiproof::<u8, u8>::try_decode_from(&wire).unwrap_err();
        assert!(matches!(error, Error::InvalidReference(_)));
    }

    /// a public value tag outside the defined tag set rejects
    #[test]
    #[cfg(feature = "multiformats")]
    fn test_reject_unknown_value_tag() {
        let entries = [hash_sigil_entry(SHA2_512), bytes_entry(b"m")];
        let mut wire = container_wire(1, 0, &entries, &transcript_wire(&[]), &transcript_wire(&[]));
        // the tag octet of the second value sits behind the first entry
        let tag_at = wire.len() - transcript_wire(&[]).len() - bytes_entry(b"m").len() - 1;
        assert_eq!(wire[tag_at], 0, "bytes tag");
        wire[tag_at] = 2;
        let error = crate::Multiproof::<u8, u8>::try_decode_from(&wire).unwrap_err();
        assert!(matches!(error, Error::UnknownValueTag(2)));
    }

    /// the multihash tag of the multi-codec table against the frozen
    /// list of the 2.0.0 table: every code of the list that the tag does
    /// not reject still names a multihash codec, one code of the list
    /// rejects, and the tag adds the multihash rows the list omitted
    #[test]
    fn test_multihash_tag_against_the_frozen_list() {
        // the frozen members outside the three ranges, minus the code
        // 0x80 that the tag rejects below
        for code in [0x00u64, 0x20, 0x56, 0xd4, 0xd5, 0x1100, 0x1d01, 0x534d] {
            let codec = Codec::try_from(code).unwrap();
            assert!(
                is_multihash_codec(codec),
                "{code:#x} is {codec}, and the frozen list accepted it"
            );
        }
        // the sha1 to keccak family: 0x11 to 0x1e
        for code in 0x11u64..=0x1e {
            let codec = Codec::try_from(code).unwrap();
            assert!(is_multihash_codec(codec), "{code:#x} is {codec}");
        }
        // the md4 and md5 codes: 0x1012 to 0x1015
        for code in 0x1012u64..=0x1015 {
            let codec = Codec::try_from(code).unwrap();
            assert!(is_multihash_codec(codec), "{code:#x} is {codec}");
        }
        // the blake2 families: 0xb201 to 0xb260
        for code in 0xb201u64..=0xb260 {
            let codec = Codec::try_from(code).unwrap();
            assert!(is_multihash_codec(codec), "{code:#x} is {codec}");
        }
        // the one code of the frozen list the tag rejects: the tag
        // column of both the 2.0.0 and the 4.0.0 table names
        // blake3-hashseq `ipld`, so the tag check narrows the frozen
        // list by that code, and the changelog records the widening
        let hashseq = Codec::try_from(0x80).unwrap();
        assert_eq!(hashseq, Codec::Blake3Hashseq, "the code 0x80");
        assert!(
            !is_multihash_codec(hashseq),
            "blake3-hashseq is no multihash codec under the tag column"
        );
        // codes the frozen list rejected stay outside the tag: the
        // codes 0x0f, 0x1f, and 0x1101 sit outside the table, and the
        // table rows 0x21 and 0x120c carry other tags
        for code in [0x0fu64, 0x1f, 0x1101] {
            assert!(
                Codec::try_from(code).is_err(),
                "no table row carries the code {code:#x}"
            );
        }
        for code in [0x21u64, 0x120c] {
            let codec = Codec::try_from(code).unwrap();
            assert!(
                !is_multihash_codec(codec),
                "{code:#x} is {codec}, and the frozen list rejected it"
            );
        }
        // the tag adds the multihash rows the frozen list omitted; two
        // examples pin the superset
        for code in [0x1053u64, 0xb301] {
            let codec = Codec::try_from(code).unwrap();
            assert!(
                is_multihash_codec(codec),
                "{code:#x} is {codec}, a multihash row outside the frozen list"
            );
        }
    }

    /// the transition codec of the `CodecInfo` impl carries the code of
    /// the sigil: the 2.0.0 table and the 4.0.0 table name
    /// `multiproof-evidence` at `0xd04001`
    #[test]
    #[cfg(feature = "multiformats")]
    fn test_transition_codec_carries_the_sigil_code() {
        use multi_util::CodecInfo;

        let multiproof = canonical();
        let codec = CodecInfo::codec(&multiproof);
        assert_eq!(u64::from(codec), u64::from(SIGIL), "the raw code");
        assert_eq!(
            codec,
            <crate::Multiproof<u8, u8> as CodecInfo>::preferred_codec(),
            "the only codec"
        );
    }

    /// the varuint helper of the container wire rejects and accepts as
    /// the suite canonicalizes
    #[test]
    #[cfg(feature = "multiformats")]
    fn test_decode_varu64() {
        let varint = varuint(300);
        let (value, rest) = decode_varu64(&varint).unwrap();
        assert_eq!(value, 300);
        assert_eq!(rest, [0u8; 0]);
        assert!(decode_varu64(&[0x80, 0x00]).is_err());
        assert!(decode_varu64(&[0x80]).is_err());
    }
}
