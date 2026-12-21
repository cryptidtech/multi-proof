// SPDX-License-Identifier: Apache-2.0

//! The multiformats wire form of the Multiproof container.
//!
//! Present only with the `multiformats` feature. The multiformats bytes
//! of a container are the sigil, the container version, the purpose, the
//! family, the public-value count, one tagged public value per entry,
//! the verifier transcript wire, and the prover transcript wire, in the
//! canonical minimal-length varint framing of the multi-trait crate.
//! [`Multiproof::encode`](crate::Multiproof::encode) writes those bytes,
//! and [`Multiproof::try_decode_from`](crate::Multiproof::try_decode_from)
//! accepts only a container that obeys every rule: the removed and the
//! unknown sigils reject, the container version rejects unless it is 66,
//! every varuint is its shortest form, the value table keeps its caps,
//! each value keeps its length cap, a reference is UTF-8, value 0 is one
//! canonical varuint of a multihash codec, the two transcripts decode
//! under their roles inside the instruction set of the engine, and no
//! octets follow the prover transcript. The decoder checks the
//! decoded-size cap before it allocates.
//!
//! The [`MultiformatsValue`](crate::serde::multiformats::MultiformatsValue)
//! bound names what a purpose or family value
//! carries in this form: the canonical binary encoding behind the
//! container wire, and the serde forms that the readable form of the
//! serde module uses. The blanket impl carries the bound for every type
//! that holds its bounds.
//!
use crate::engine::Engine;
use crate::error::Error;
use crate::multiproof::{
    CONTAINER_VERSION, GenericValue, MAX_DECODED_SIZE, MAX_PUBLIC_VALUE_LEN, MAX_PUBLIC_VALUES,
    MAX_PUBLIC_VALUES_WIRE, Multiproof, SIGIL, decode_hash_sigil, usize_as_u64,
    validate_container_parts,
};
use crate::public_value::{MAX_REFERENCE_LEN, PublicValue, Reference};
use multi_codec::Codec;
use multi_trait::{EncodeInto, TryDecodeFrom};
use multi_transcript::{Transcript, TranscriptRole};
use multi_util::{Varbytes, Varuint};
// the raw varuint values and the wire tags of the multiformats wire

/// the raw varuint values of the removed container sigils
///
/// The first two left the multicodec table in the 2.0.0 sigil
/// allocation, so a decoder can no longer name them; the last two are
/// still table rows under new names that no container may reuse. The
/// `decode_sigil` pre-check maps the varint bytes of all four to
/// [`Error::RemovedSigil`], which the fall-through unknown-code check
/// alone cannot give for the two that exist.
const REMOVED_SIGILS: [u64; 4] = [0xd0_1330, 0xd0_1331, 0xd0_4000, 0xd0_4002];

/// the wire tags of the public-value variants of the multiformats wire
const BYTES_TAG: u64 = 0;
const REFERENCE_TAG: u64 = 1;

/// The bounds of the multiformats form of a purpose or family value.
///
/// The value carries the canonical binary encoding of the multi-trait
/// crate behind the container wire, and the container user moves it
/// through serde.
///
/// The trait is public because the generic bounds of the multiformats
/// wire impls of the [`Multiproof`] container name it. The blanket impl
/// gives the trait to every type that carries the bounds.
pub trait MultiformatsValue:
    GenericValue
    + EncodeInto
    + for<'a> TryDecodeFrom<'a>
    + serde::Serialize
    + serde::de::DeserializeOwned
{
}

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

/// map a varbytes framing rejection of the multi-util crate to the
/// container errors: an input that ends inside the length prefix
/// truncates, and a varint framing rejection is a non-canonical encoding;
/// every other rejection loses its detail and truncates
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
        out.extend(self.purpose().encode_into());
        out.extend(self.family().encode_into());
        out.extend(usize_as_u64(self.public_values().len()).encode_into());
        for value in self.public_values() {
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
        out.extend(self.verifier_transcript().encode());
        match self.prover_transcript() {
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
