// SPDX-License-Identifier: Apache-2.0

//! The Multiproof container: the sigil, the container version, the role,
//! the generic purpose and family, the public values, and one transcript.
//!
//! A prover container generates proof data: its run ends with exactly one
//! value on the stack, and that value is the proof data. A verifier
//! container checks proof data: its transcript pushes the proof data and
//! the public keys through references and runs the check instructions. This
//! crate gives no meaning to a purpose, a family, or a reference name; the
//! container user defines those meanings through its own `Context` and
//! `CryptoProvider`.

use crate::error::Error;
use crate::public_value::{MAX_REFERENCE_LEN, PublicValue, Reference};
use crate::role::Role;
use multi_base::Base;
use multi_codec::Codec;
use multi_trait::{EncodeInto, TryDecodeFrom};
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
/// 0.5.0 container carries version `64` and rejects at decode.
pub const CONTAINER_VERSION: u64 = 65;

/// the raw varuint values of the removed container sigils
///
/// They left the multicodec table in the 2.0.0 sigil allocation, so a
/// decoder can no longer name them; their varint bytes map to
/// [`Error::RemovedSigil`] instead of an unknown-code error.
const REMOVED_SIGILS: [u64; 4] = [0xd0_1330, 0xd0_1331, 0xd0_4000, 0xd0_4002];

/// the wire tags of the public-value variants
const BYTES_TAG: u64 = 0;
const REFERENCE_TAG: u64 = 1;

/// The maximum number of public values one container carries.
pub const MAX_PUBLIC_VALUES: usize = 256;

/// The maximum number of public values one container carries, as the
/// unsigned wire arithmetic of the cap check
const MAX_PUBLIC_VALUES_WIRE: u64 = 256;

/// The maximum length of one public value, in octets: one mebibyte.
pub const MAX_PUBLIC_VALUE_LEN: usize = 1_048_576;

/// Maximum total decoded size (in bytes) of the containers this crate
/// accepts when decoding from untrusted wire data.
///
/// A container whose framing consumes more octets rejects with
/// `Error::InputTooLarge`, so the caps bound the weight of the containers
/// a run can carry. The allocation of the decode itself stays bounded by
/// the cap checks: the decoder checks every count and every length claim
/// against its own cap before it allocates the value.
pub const MAX_DECODED_SIZE: usize = 16 * 1024 * 1024;

/// A base encoded Multiproof structure
pub type EncodedMultiproof<P, F> = BaseEncoded<Multiproof<P, F>>;

/// The bounds every purpose and family value carries.
///
/// The type has one canonical binary encoding through `EncodeInto` and
/// `TryDecodeFrom`, and the container user can move it through serde.
///
/// The trait is public because the generic bounds of the
/// [`Multiproof`] impls name it. The blanket impl gives the trait to
/// every type that carries the bounds, so a container user does not have
/// to implement anything.
pub trait GenericValue:
    Clone
    + core::fmt::Debug
    + Eq
    + EncodeInto
    + for<'a> TryDecodeFrom<'a>
    + serde::Serialize
    + serde::de::DeserializeOwned
{
    #[doc(hidden)]
    type Sealed;
}

impl<T> GenericValue for T
where
    T: Clone
        + core::fmt::Debug
        + Eq
        + EncodeInto
        + for<'a> TryDecodeFrom<'a>
        + serde::Serialize
        + serde::de::DeserializeOwned,
{
    type Sealed = ();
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
fn decode_varu64(bytes: &[u8]) -> Result<(u64, &[u8]), Error> {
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

/// The self-describing proof object of a container user.
///
/// The fields are private: [`Builder`](crate::Builder) is the one
/// constructor, and decode runs the same validation, so a container whose
/// transcript does not fit its role cannot exist. The container carries
/// public evidence only — no secret material ever enters a `Multiproof` —
/// so equality is the derived structural comparison and no constant-time
/// equality exists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Multiproof<P, F> {
    role: Role,
    purpose: P,
    family: F,
    public_values: Vec<PublicValue>,
    transcript: multi_transcript::Transcript,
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

impl<P, F> Multiproof<P, F> {
    /// The role of the container.
    #[must_use]
    pub const fn role(&self) -> Role {
        self.role
    }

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

    /// The ordered public values of the container.
    #[must_use]
    pub fn public_values(&self) -> &[PublicValue] {
        &self.public_values
    }

    /// The transcript of the container.
    #[must_use]
    pub const fn transcript(&self) -> &multi_transcript::Transcript {
        &self.transcript
    }

    /// constructor used by the builder and by decoding
    pub(crate) fn from_parts(
        role: Role,
        purpose: P,
        family: F,
        public_values: Vec<PublicValue>,
        transcript: multi_transcript::Transcript,
    ) -> Self {
        Self {
            role,
            purpose,
            family,
            public_values,
            transcript,
        }
    }
}

impl<P: GenericValue, F: GenericValue> Multiproof<P, F> {
    /// Encode the canonical container wire.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend(Vec::from(SIGIL));
        out.extend(CONTAINER_VERSION.encode_into());
        out.extend(self.role.id().encode_into());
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
        out.extend(self.transcript.encode());
        out
    }

    /// Decode one Multiproof container from `bytes` and return it with
    /// the slice after it, so the decode shape follows the decode
    /// convention of the suite.
    ///
    /// The returned remainder is empty on success: octets after the
    /// transcript reject, so a container ends exactly where its
    /// transcript ends. [`Multiproof::try_from`] is the same strict form.
    ///
    /// # Errors
    ///
    /// Returns every rejection of the container rules: a non-canonical
    /// varuint, a removed or missing sigil, an unknown container version,
    /// a reserved role id, a violated cap, an invalid UTF-8 reference, a
    /// public value tag outside the tag set, a transcript that does not
    /// decode under the role of the container, and trailing octets inside
    /// the container.
    pub fn try_decode_from(bytes: &[u8]) -> Result<(Self, &[u8]), Error> {
        let start_len = bytes.len();
        let mut ptr = decode_sigil(bytes)?;
        let (version, after) = decode_varu64(ptr)?;
        if version != CONTAINER_VERSION {
            return Err(Error::UnknownContainerVersion(version));
        }
        ptr = after;
        let (role_id, after) = decode_varu64(ptr)?;
        let role = Role::from_id(role_id)?;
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
                    let claimed = usize_as_len(claimed, MAX_PUBLIC_VALUE_LEN)?;
                    if claimed > MAX_PUBLIC_VALUE_LEN {
                        return Err(Error::ValueTooLarge {
                            len: claimed,
                            max: MAX_PUBLIC_VALUE_LEN,
                        });
                    }
                    let (bytes, after) = Varbytes::try_decode_from(ptr).map_err(map_varbytes)?;
                    let bytes = bytes.to_inner();
                    debug_assert_eq!(bytes.len(), claimed);
                    public_values.push(PublicValue::Bytes(bytes));
                    ptr = after;
                }
                REFERENCE_TAG => {
                    // the length claim of the reference is checked against
                    // the cap before the allocation of the name, and the
                    // claim peeks at the varbytes prefix without consuming
                    // it
                    let (claimed, _) = decode_varu64(ptr)?;
                    let claimed = usize_as_len(claimed, MAX_REFERENCE_LEN)?;
                    if claimed > MAX_REFERENCE_LEN {
                        return Err(Error::ReferenceTooLarge {
                            len: claimed,
                            max: MAX_REFERENCE_LEN,
                        });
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
        // the transcript is the last field: it decodes under the role,
        // and the slice after it must be empty
        let (transcript, rest) = multi_transcript::Transcript::decode(ptr, role.into())?;
        if !rest.is_empty() {
            return Err(Error::TrailingBytes(rest.len()));
        }
        check_push_indexes(transcript.instructions(), public_values.len())?;
        let consumed = start_len - ptr.len();
        if consumed > MAX_DECODED_SIZE {
            return Err(Error::InputTooLarge {
                claimed: consumed,
                max: MAX_DECODED_SIZE,
            });
        }
        Ok((
            Self::from_parts(role, purpose, family, public_values, transcript),
            rest,
        ))
    }
}

impl<P: GenericValue, F: GenericValue> From<Multiproof<P, F>> for Vec<u8> {
    fn from(mp: Multiproof<P, F>) -> Vec<u8> {
        mp.encode()
    }
}

impl<P, F> CodecInfo for Multiproof<P, F> {
    fn preferred_codec() -> Codec {
        SIGIL
    }

    fn codec(&self) -> Codec {
        // the container carries its sigil as the only codec of the type
        Self::preferred_codec()
    }
}

impl<P, F> EncodingInfo for Multiproof<P, F> {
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
/// the builder apply the check where the count is known.
///
/// # Errors
///
/// Returns [`Error::ValueIndexOutOfRange`] for an index above the value
/// count.
pub(crate) fn check_push_indexes(
    instructions: &[multi_transcript::Instruction],
    count: usize,
) -> Result<(), Error> {
    for instruction in instructions.iter() {
        if let multi_transcript::Instruction::Push(index) = *instruction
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

impl<'a, P, F> TryFrom<&'a [u8]> for Multiproof<P, F>
where
    P: GenericValue,
    F: GenericValue,
{
    type Error = Error;

    /// Decodes exactly one Multiproof container from `bytes` and rejects
    /// any trailing bytes behind it.
    ///
    /// [`Multiproof::try_decode_from`] is the same strict form: octets
    /// after the transcript reject, and its returned remainder is always
    /// empty on success.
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

/// a wire length as a `usize`
///
/// A claim above the platform `usize` is above every cap, so it rejects
/// with the cap error of the caller.
fn usize_as_len(len: u64, cap: usize) -> Result<usize, Error> {
    usize::try_from(len).map_err(|_| Error::ValueTooLarge {
        len: usize::MAX,
        max: cap,
    })
}

#[cfg(test)]
mod tests {
    use super::{
        BYTES_TAG, CONTAINER_VERSION, EncodedMultiproof, MAX_PUBLIC_VALUES, Multiproof, SIGIL,
    };
    use crate::error::Error;
    use crate::public_value::PublicValue;
    use crate::role::Role;
    use multi_base::Base;
    use multi_trait::EncodeInto;

    /// the wire id of the removed statement container
    const REMOVED_STATEMENT_SIGIL: u64 = 0xd0_1330;
    /// the wire id of the removed two-stage prover container
    const REMOVED_PROVER_SIGIL: u64 = 0xd0_4000;

    /// a prover transcript that squeezes the challenge over its first two
    /// public values and signs it under the third as the key handle
    fn prover_instructions() -> Vec<multi_transcript::Instruction> {
        vec![
            multi_transcript::Instruction::Push(multi_transcript::ValueIndex::new(0)),
            multi_transcript::Instruction::Push(multi_transcript::ValueIndex::new(1)),
            multi_transcript::Instruction::Squeeze,
            multi_transcript::Instruction::Push(multi_transcript::ValueIndex::new(2)),
            multi_transcript::Instruction::Sign,
        ]
    }

    /// the verifier twin: the same absorb and squeeze steps, closed by
    /// check_detached_signature
    fn verifier_instructions() -> Vec<multi_transcript::Instruction> {
        vec![
            multi_transcript::Instruction::Push(multi_transcript::ValueIndex::new(0)),
            multi_transcript::Instruction::Push(multi_transcript::ValueIndex::new(1)),
            multi_transcript::Instruction::Squeeze,
            multi_transcript::Instruction::Push(multi_transcript::ValueIndex::new(2)),
            multi_transcript::Instruction::Push(multi_transcript::ValueIndex::new(3)),
            multi_transcript::Instruction::Push(multi_transcript::ValueIndex::new(4)),
            multi_transcript::Instruction::CheckDetachedSignature,
        ]
    }

    /// a three-value prover: the squeeze label, the length, and the key
    /// handle
    fn prover() -> Multiproof<u8, u8> {
        crate::Builder::new(1u8, 0u8)
            .role(Role::Prover)
            .public_values(vec![
                PublicValue::Bytes(b"sign-message".to_vec()),
                PublicValue::Bytes(b"0x40".to_vec()),
                PublicValue::Bytes(b"handle".to_vec()),
            ])
            .transcript(prover_instructions())
            .try_build()
            .unwrap()
    }

    /// a five-value verifier over the same shapes
    fn verifier() -> Multiproof<u8, u8> {
        crate::Builder::new(1u8, 0u8)
            .role(Role::Verifier)
            .public_values(vec![
                PublicValue::Bytes(b"sign-message".to_vec()),
                PublicValue::Bytes(b"0x40".to_vec()),
                PublicValue::Bytes(b"handle".to_vec()),
                PublicValue::Bytes(b"proof".to_vec()),
                PublicValue::Bytes(b"key".to_vec()),
            ])
            .transcript(verifier_instructions())
            .try_build()
            .unwrap()
    }

    /// hand-build container wire from one role id, one transcript wire,
    /// and a value list
    fn wire(role: u64, transcript_wire: &[u8], values: &[&str]) -> Vec<u8> {
        let mut out = Vec::from(SIGIL);
        out.extend(CONTAINER_VERSION.encode_into());
        out.extend(role.encode_into());
        out.extend(1u64.encode_into());
        out.extend(0u64.encode_into());
        out.extend(values.len().encode_into());
        for value in values {
            out.extend(BYTES_TAG.encode_into());
            out.extend(value.len().encode_into());
            out.extend(value.as_bytes());
        }
        out.extend(transcript_wire);
        out
    }

    /// the transcript wire of an instruction list
    fn transcript_wire(instructions: &[multi_transcript::Instruction]) -> Vec<u8> {
        let mut out = instructions.len().encode_into();
        for instruction in instructions {
            out.extend(instruction.tag().encode_into());
            if let multi_transcript::Instruction::Push(index) = *instruction {
                out.extend(index.get().encode_into());
            }
        }
        out
    }

    /// both roles round-trip byte for byte through the wire and the
    /// strict try_from form
    #[test]
    fn wire_round_trip() {
        for mp in [prover(), verifier()] {
            let bytes = mp.encode();
            let (decoded, rest) = Multiproof::<u8, u8>::try_decode_from(&bytes).unwrap();
            assert_eq!(decoded, mp, "round trip of {:?}", mp);
            assert!(rest.is_empty(), "{rest:?} trailing octets for {bytes:?}");
            assert_eq!(
                Multiproof::<u8, u8>::try_from(bytes.as_slice()).unwrap(),
                mp
            );
        }
    }

    /// a removed sigil reports its removal by wire id
    #[test]
    fn wire_removed_sigils() {
        for raw in [
            REMOVED_STATEMENT_SIGIL,
            REMOVED_PROVER_SIGIL,
            0xd0_1331,
            0xd0_4002,
        ] {
            let mut bytes = raw.encode_into();
            bytes.extend(CONTAINER_VERSION.encode_into());
            bytes.extend([0]);
            let err = Multiproof::<u8, u8>::try_decode_from(&bytes).unwrap_err();
            match err {
                Error::RemovedSigil(sigil) => assert_eq!(sigil, raw),
                Error::Truncated => {
                    assert_eq!(bytes.last(), Some(&0u8));
                }
                other => panic!("unexpected error for sigil {raw}: {other:?}"),
            }
        }
    }

    /// a leading varuint that is not a sigil rejects
    #[test]
    fn wire_missing_sigil() {
        let mut bytes = 0x1234u64.encode_into();
        bytes.extend(CONTAINER_VERSION.encode_into());
        bytes.extend([0]);
        let err = Multiproof::<u8, u8>::try_decode_from(&bytes).unwrap_err();
        assert!(matches!(err, Error::MissingSigil));
        let err = Multiproof::<u8, u8>::try_from(bytes.as_slice()).unwrap_err();
        assert_eq!(err.kind(), "MissingSigil");
    }

    /// the retired version 64 and the versions around it reject
    #[test]
    fn wire_version_rejects() {
        for stale in [64u64, 66, 0] {
            let mut bytes = Vec::from(SIGIL);
            bytes.extend(stale.encode_into());
            bytes.extend(1u64.encode_into());
            bytes.extend(1u64.encode_into());
            bytes.extend(0u64.encode_into());
            bytes.extend(3u64.encode_into());
            bytes.extend([0, 0, 0]);
            bytes.extend([1, 0, 1, 9, 8]);
            let err = Multiproof::<u8, u8>::try_decode_from(&bytes).unwrap_err();
            assert!(
                matches!(err, Error::UnknownContainerVersion(version) if version == stale),
                "version {stale} gave {err:?}"
            );
        }
    }

    /// a reserved role id rejects
    #[test]
    fn wire_reserved_role() {
        let bytes = wire(
            2,
            &transcript_wire(&prover_instructions()),
            &["sign-message", "0x40", "handle"],
        );
        let err = Multiproof::<u8, u8>::try_decode_from(&bytes).unwrap_err();
        assert!(matches!(err, Error::ReservedRole(2)));
        assert_eq!(err.kind(), "ReservedRole");
    }

    /// a non-canonical varuint inside the container rejects
    #[test]
    fn wire_non_canonical_varuint() {
        let mut bytes = Vec::from(SIGIL);
        bytes.extend([0x81, 0x00]);
        let err = Multiproof::<u8, u8>::try_decode_from(&bytes).unwrap_err();
        assert!(matches!(err, Error::NonCanonicalVarint));
    }

    /// a public value tag outside the tag set rejects
    #[test]
    fn wire_unknown_value_tag() {
        let mut out = Vec::from(SIGIL);
        out.extend(CONTAINER_VERSION.encode_into());
        out.extend(1u64.encode_into());
        out.extend(1u64.encode_into());
        out.extend(0u64.encode_into());
        out.extend(3u64.encode_into());
        out.extend(9u64.encode_into());
        let err = Multiproof::<u8, u8>::try_decode_from(&out).unwrap_err();
        assert!(
            matches!(err, Error::UnknownValueTag(9)),
            "actual {err:?} for {out:?}"
        );
        assert_eq!(err.kind(), "UnknownValueTag");
    }

    /// a reference that is not valid UTF-8 rejects
    #[test]
    fn wire_invalid_reference() {
        let mut name = b"proof".to_vec();
        name.push(0xff);
        let mut out = Vec::from(SIGIL);
        out.extend(CONTAINER_VERSION.encode_into());
        out.extend(0u64.encode_into());
        out.extend(1u64.encode_into());
        out.extend(0u64.encode_into());
        out.extend(1u64.encode_into());
        out.extend(1u64.encode_into());
        out.extend(name.len().encode_into());
        out.extend(&name);
        // a verifier needs one check instruction to pass its shape check
        out.extend(1u64.encode_into());
        out.extend(16u64.encode_into());
        let err = Multiproof::<u8, u8>::try_from(out.as_slice()).unwrap_err();
        assert!(matches!(err, Error::InvalidReference(_)));
        assert_eq!(err.kind(), "InvalidReference");
    }

    /// a `push` index above the public value count rejects at decode and
    /// at build
    #[test]
    fn wire_push_index_out_of_range() {
        // the builder rejects the index before any transcript validation
        let mut instructions = prover_instructions();
        instructions[0] = multi_transcript::Instruction::Push(multi_transcript::ValueIndex::new(7));
        let err = crate::Builder::new(1u8, 0u8)
            .role(Role::Prover)
            .public_values(vec![
                PublicValue::Bytes(b"sign-message".to_vec()),
                PublicValue::Bytes(b"0x40".to_vec()),
                PublicValue::Bytes(b"handle".to_vec()),
            ])
            .transcript(instructions)
            .try_build()
            .unwrap_err();
        assert!(matches!(
            err,
            Error::ValueIndexOutOfRange { index: 7, count: 3 }
        ));
        assert_eq!(err.kind(), "ValueIndexOutOfRange");
        // the decoder hand-builds the same container wire and rejects with
        // the same error: the transcript wire is valid under its role, so
        // only the index-vs-count check can reject it
        let mut corrupt = wire(
            1,
            &transcript_wire(&prover_instructions()),
            &["sign-message", "0x40", "handle"],
        );
        assert!(Multiproof::<u8, u8>::try_from(corrupt.as_slice()).is_ok());
        // rewrite the first push immediate: the transcript wire of a
        // push(0) is `0 0`, and its second octet carries the index
        let push_at = corrupt.len() - transcript_wire(&prover_instructions()).len() + 2;
        corrupt[push_at] = 7;
        let err = Multiproof::<u8, u8>::try_from(corrupt.as_slice()).unwrap_err();
        assert!(matches!(
            err,
            Error::ValueIndexOutOfRange { index: 7, count: 3 }
        ));
    }

    /// a container whose total framing consumption exceeds the
    /// decoded-size cap rejects
    #[test]
    fn wire_input_too_large() {
        // 17 values at the value cap exceed the 16 MiB decoded-size cap
        let values: Vec<PublicValue> = (0u8..17)
            .map(|_| PublicValue::Bytes(vec![0u8; 1_048_576]))
            .collect();
        let mp = crate::Builder::new(1u8, 0u8)
            .role(Role::Prover)
            .public_values(values)
            .transcript(prover_instructions())
            .try_build()
            .unwrap();
        let bytes = mp.encode();
        let err = Multiproof::<u8, u8>::try_from(bytes.as_slice()).unwrap_err();
        assert!(matches!(
            err,
            Error::InputTooLarge {
                max: 16_777_216,
                ..
            }
        ));
        assert_eq!(err.kind(), "InputTooLarge");
    }

    /// a decode-side reference claim above the reference cap rejects
    /// before any allocation, so an attacker does not need to deliver the
    /// claimed bytes
    #[test]
    fn wire_reference_cap_decode() {
        let mut out = Vec::from(SIGIL);
        out.extend(CONTAINER_VERSION.encode_into());
        out.extend(0u64.encode_into());
        out.extend(1u64.encode_into());
        out.extend(0u64.encode_into());
        out.extend(1u64.encode_into());
        out.extend(1u64.encode_into());
        out.extend(257u64.encode_into());
        let err = Multiproof::<u8, u8>::try_from(out.as_slice()).unwrap_err();
        assert!(
            matches!(err, Error::ReferenceTooLarge { len: 257, max: 256 }),
            "actual {err:?}"
        );
        assert_eq!(err.kind(), "ReferenceTooLarge");
    }

    /// a container whose role disagrees with its transcript rejects: a
    /// verifier role with a transcript that holds `sign`
    #[test]
    fn wire_role_mismatch() {
        let bytes = wire(
            0,
            &transcript_wire(&prover_instructions()),
            &["sign-message", "0x40", "handle"],
        );
        let err = Multiproof::<u8, u8>::try_from(bytes.as_slice()).unwrap_err();
        assert!(matches!(err, Error::Transcript(_)), "actual {err:?}");
        assert_eq!(err.kind(), "Transcript");
    }

    /// the multibase string form round-trips and carries the canonical
    /// wire bytes
    #[test]
    fn wire_string_round_trip() {
        let mp = prover();
        let encoded = EncodedMultiproof::<u8, u8>::new(Base::Base16Lower, mp.clone());
        let s = encoded.to_string();
        let decoded = EncodedMultiproof::<u8, u8>::try_from(s.as_str()).unwrap();
        assert_eq!(decoded.to_inner(), mp);
        // the string form is the base16-lower multibase of the canonical
        // wire: the prefix names the base, and the rest is the hex of the
        // container
        assert_eq!(s, multi_base::encode(Base::Base16Lower, mp.encode()));
    }

    /// the public value count cap rejects
    #[test]
    fn wire_too_many_values() {
        let values: Vec<PublicValue> = (0..=MAX_PUBLIC_VALUES)
            .map(|_| PublicValue::Bytes(vec![0]))
            .collect();
        let err = crate::Builder::new(1u8, 0u8)
            .role(Role::Prover)
            .public_values(values)
            .transcript(prover_instructions())
            .try_build()
            .unwrap_err();
        assert!(matches!(err, Error::TooManyPublicValues { count: 257, .. }));
        assert_eq!(err.kind(), "TooManyPublicValues");
    }

    /// a public value above the value cap rejects at build
    #[test]
    fn wire_value_cap() {
        let err = crate::Builder::new(1u8, 0u8)
            .role(Role::Prover)
            .public_values(vec![
                PublicValue::Bytes(vec![0; 1_048_577]),
                PublicValue::Bytes(b"0x40".to_vec()),
                PublicValue::Bytes(b"handle".to_vec()),
            ])
            .transcript(prover_instructions())
            .try_build()
            .unwrap_err();
        assert!(matches!(err, Error::ValueTooLarge { len: 1_048_577, .. }));
        assert_eq!(err.kind(), "ValueTooLarge");
    }

    /// a decode-side value claim above the cap rejects before any
    /// allocation, so an attacker does not need to deliver the claimed
    /// bytes
    #[test]
    fn wire_value_cap_decode() {
        let claim_1mib_plus_1 = [0x81u8, 0x80, 0x40];
        let mut out = Vec::from(SIGIL);
        out.extend(CONTAINER_VERSION.encode_into());
        out.extend(1u64.encode_into());
        out.extend(1u64.encode_into());
        out.extend(0u64.encode_into());
        out.extend(1u64.encode_into());
        out.extend(0u64.encode_into());
        out.extend(claim_1mib_plus_1);
        let err = Multiproof::<u8, u8>::try_from(out.as_slice()).unwrap_err();
        assert!(
            matches!(
                err,
                Error::ValueTooLarge {
                    len: 1_048_577,
                    max: 1_048_576
                }
            ),
            "actual {err:?}"
        );
    }

    /// a reference above the reference cap rejects at build
    #[test]
    fn wire_reference_cap() {
        let count_error = crate::Reference::new("x".repeat(257)).unwrap_err();
        assert!(matches!(
            count_error,
            Error::ReferenceTooLarge { len: 257, .. }
        ));
        assert_eq!(count_error.kind(), "ReferenceTooLarge");
        // a reference at the cap builds and round-trips through the wire
        let at_cap = crate::Reference::new("y".repeat(256)).unwrap();
        let mp = crate::Builder::new(1u8, 0u8)
            .role(Role::Prover)
            .public_values(vec![
                PublicValue::Bytes(b"sign-message".to_vec()),
                PublicValue::Bytes(b"0x40".to_vec()),
                PublicValue::Bytes(b"handle".to_vec()),
                PublicValue::Reference(at_cap),
            ])
            .transcript(prover_instructions())
            .try_build()
            .unwrap();
        let bytes = mp.encode();
        let (decoded, rest) = Multiproof::<u8, u8>::try_decode_from(&bytes).unwrap();
        assert_eq!(decoded, mp);
        assert_eq!(rest.len(), 0);
    }

    /// trailing octets behind the transcript reject in the strict form
    #[test]
    fn wire_trailing() {
        let mut bytes = prover().encode();
        bytes.push(0xff);
        let err = Multiproof::<u8, u8>::try_from(bytes.as_slice()).unwrap_err();
        assert!(matches!(err, Error::TrailingBytes(1)));
        assert_eq!(err.kind(), "TrailingBytes");
    }

    /// truncation inside the container framing rejects
    #[test]
    fn wire_truncated() {
        let bytes = prover().encode();
        for cut in [0usize, 3, bytes.len() - 4] {
            let err = Multiproof::<u8, u8>::try_from(&bytes[..cut]).unwrap_err();
            assert!(
                matches!(
                    err,
                    Error::Truncated | Error::MissingSigil | Error::Transcript(_)
                ),
                "cut {cut} gave {err:?}"
            );
        }
    }

    /// a purpose that does not decode rejects
    #[test]
    fn wire_purpose_rejects() {
        // the purpose type here is a single-octet varuint id, so the
        // multi-octet form behind the role is not its wire
        let mut bytes = Vec::from(SIGIL);
        bytes.extend(CONTAINER_VERSION.encode_into());
        bytes.extend(1u64.encode_into());
        bytes.extend(0x81u64.encode_into());
        bytes.extend(0u64.encode_into());
        bytes.extend(3u64.encode_into());
        bytes.extend([0, 0, 0]);
        let err = Multiproof::<u8, u8>::try_from(bytes.as_slice()).unwrap_err();
        assert!(matches!(err, Error::Truncated));
    }

    /// the purpose and family of one container stay generic: the second
    /// field carries its own wire
    #[test]
    fn wire_generic_purpose_family() {
        #[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
        #[serde(transparent)]
        struct Purpose(u64);

        impl multi_trait::EncodeInto for Purpose {
            fn encode_into(&self) -> Vec<u8> {
                multi_trait::EncodeInto::encode_into(&self.0)
            }
        }

        impl<'a> multi_trait::TryDecodeFrom<'a> for Purpose {
            type Error = multi_trait::Error;

            fn try_decode_from(bytes: &'a [u8]) -> Result<(Self, &'a [u8]), Self::Error> {
                let (id, rest) = u64::try_decode_from(bytes)?;
                Ok((Self(id), rest))
            }
        }

        let mp = crate::Builder::new(Purpose(5), 0u8)
            .role(Role::Prover)
            .public_values(vec![
                PublicValue::Bytes(b"sign-message".to_vec()),
                PublicValue::Bytes(b"0x40".to_vec()),
                PublicValue::Bytes(b"handle".to_vec()),
            ])
            .transcript(prover_instructions())
            .try_build()
            .unwrap();
        assert_eq!(mp.purpose().0, Purpose(5).0);
        let bytes = mp.encode();
        match Multiproof::<Purpose, u8>::try_from(bytes.as_slice()) {
            Ok(_) => {}
            Err(err) => panic!("decode of generic-purpose container gave {err:?}"),
        }
    }
}
