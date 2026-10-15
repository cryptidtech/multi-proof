// SPDX-License-Identifier: Apache-2.0

//! The canonical `all-your-base` relay component
//!
//! The relay is thin by construction: it carries no cryptography, it only
//! self-identifies a container header as a key-publication multiproof and
//! delegates to the host's verifier through the `pop` imports of
//! `wit/pop.wit`. The guest source lives in `components/all-your-base/`, a
//! Cargo project outside the workspace membership that builds for the
//! `wasm32-wasip2` target.
//!
//! The committed bytes at `components/all-your-base.wasm` are immutable
//! content: a byte change takes a crate release and a pass of `make check`,
//! which rebuilds the guest and byte-compares the rebuilt component against
//! the committed bytes. The bytes sit outside the guest package directory,
//! because cargo packages only the files of a parent package that live
//! outside sub-package directories.
//!
//! ## The script containers
//!
//! [`ProverScript`] and [`VerifierScript`] wrap wasm component bytes as
//! first-class codec values a log can store on key paths and a policy can
//! reference. Their wire form is the script sigil followed by the wrapped
//! bytes, byte for byte:
//!
//! ```text
//! <prover-script>   ::= 0xd04000 <wasm component bytes>
//! <verifier-script> ::= 0xd04002 <wasm component bytes>
//! ```
//!
//! The containers validate sigils and framing only. The identity of the
//! component they carry is the caller's pin check against
//! [`ALL_YOUR_BASE_HASH`], not a property of the container itself.
//!
//! ## The pin hashes
//!
//! The build script computes the blake3-256 and SHA2-256 digests of the
//! committed bytes and pins them as constants here. A verifying
//! implementation computes the digest of the bytes it is about to
//! instantiate and compares against [`ALL_YOUR_BASE_HASH`] before
//! instantiation, so a component the verifier does not publish cannot enter
//! its verification path.
//!
//! The [`fips`](crate) feature switches the active pin hash: the default is
//! the blake3 value, and under `fips` it is the SHA2-256 value. The
//! companion constants [`ALL_YOUR_BASE_BLAKE3`] and [`ALL_YOUR_BASE_SHA2_256`]
//! stay available in every configuration, so a verifier can pin either form.

use crate::{Error, error::MultiproofError, multiproof::decode_container_sigil};
use multi_codec::Codec;

include!(concat!(env!("OUT_DIR"), "/component_hashes.rs"));

/// the committed `all-your-base` relay component bytes
///
/// The path is relative to this file, so the constant survives any build
/// directory layout; the bytes are the exact content `make check` guards.
pub const ALL_YOUR_BASE_WASM: &[u8] = include_bytes!("../components/all-your-base.wasm");

/// the active pin hash of the committed component bytes: blake3-256
#[cfg(not(feature = "fips"))]
pub const ALL_YOUR_BASE_HASH: [u8; 32] = ALL_YOUR_BASE_BLAKE3;

/// the active pin hash of the committed component bytes: SHA2-256 under the
/// `fips` feature
#[cfg(feature = "fips")]
pub const ALL_YOUR_BASE_HASH: [u8; 32] = ALL_YOUR_BASE_SHA2_256;

/// the sigil codec of a prover script container: 0xd04000 in the
/// multicodec table
///
/// A prover script drives the protocol's prover-side host operations. A
/// container decoded through [`ProverScript`] rejects every other sigil,
/// including the evidence sigil and the two retired statement and relay
/// sigils, which the shared sigil decode reports as
/// [`MultiproofError::RemovedSigil`].
pub const PROVER_SCRIPT_SIGIL: Codec = Codec::MultiproofProver;

/// the sigil codec of a verifier script container: 0xd04002 in the
/// multicodec table
///
/// A verifier script drives the protocol's verifier-side host operations.
/// A container decoded through [`VerifierScript`] rejects every other
/// sigil, including the evidence sigil and the two retired statement and
/// relay sigils, which the shared sigil decode reports as
/// [`MultiproofError::RemovedSigil`].
pub const VERIFIER_SCRIPT_SIGIL: Codec = Codec::MultiproofVerifier;

/// decode the script sigil and split off the wrapped wasm bytes
///
/// The shared decode step of the two script containers: the sigil varint
/// names the container kind, and the whole remainder of the input is the
/// wrapped component bytes — the script carries no length framing of its
/// own, so the container extends to the end of the input. A retired sigil
/// varint reports [`MultiproofError::RemovedSigil`], a decoded sigil of
/// any other container kind reports [`MultiproofError::UnknownSigil`], and
/// an unparseable sigil varint propagates as the transparent multicodec
/// error.
///
/// # Errors
///
/// Returns [`MultiproofError::RemovedSigil`] for the retired `0xd01330`
/// and `0xd01331` varint bytes, [`MultiproofError::UnknownSigil`] when the
/// decoded sigil is a different container's codec, and the multicodec
/// error of an unparseable sigil varint otherwise.
fn decode_script(bytes: &[u8], expected: Codec) -> Result<Vec<u8>, Error> {
    let (sigil, rest) = decode_container_sigil(bytes)?;
    if sigil != expected {
        return Err(MultiproofError::UnknownSigil(sigil).into());
    }
    Ok(rest.to_vec())
}

/// a wasm component that drives the protocol's prover-side host operations
///
/// The script container makes wasm code a first-class codec value: a log
/// may store a script on a key path and a policy entry may reference it
/// there. The wire form is [`PROVER_SCRIPT_SIGIL`] followed by the wrapped
/// component bytes, byte for byte, with no framing of its own. The type
/// validates the sigil and the framing and nothing else — it carries the
/// bytes, and the identity of the component is the caller's pin check
/// against [`ALL_YOUR_BASE_HASH`], not a property of the container.
///
/// # Examples
///
/// ```
/// use multi_proof::{ProverScript, PROVER_SCRIPT_SIGIL};
///
/// let script = ProverScript::from(vec![0x4d, 0x5a]);
/// assert_eq!(script.bytes, vec![0x4d, 0x5a]);
///
/// let wire: Vec<u8> = script.clone().into();
/// let decoded = ProverScript::try_from(wire.as_slice()).unwrap();
/// assert_eq!(decoded, script);
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProverScript {
    /// the wrapped wasm component bytes
    pub bytes: Vec<u8>,
}

impl From<Vec<u8>> for ProverScript {
    /// wraps wasm component bytes as a prover script; every byte vector is
    /// a valid container, so the conversion is total
    fn from(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }
}

impl From<ProverScript> for Vec<u8> {
    /// emits the wire form: the prover script sigil followed by the
    /// wrapped bytes
    fn from(script: ProverScript) -> Self {
        let mut v = Self::default();
        v.append(&mut PROVER_SCRIPT_SIGIL.into());
        v.extend_from_slice(&script.bytes);
        v
    }
}

impl<'a> TryFrom<&'a [u8]> for ProverScript {
    type Error = Error;

    /// Decodes exactly one prover script container from `s`. The wrapped
    /// component bytes extend to the end of the input: the script carries
    /// no length framing, so there is no trailing-bytes case.
    ///
    /// # Errors
    ///
    /// Returns [`MultiproofError::RemovedSigil`] for the retired `0xd01330`
    /// and `0xd01331` varint bytes, [`MultiproofError::UnknownSigil`] when
    /// the sigil names another container kind, and the multicodec error of
    /// the shared sigil decode otherwise.
    fn try_from(s: &'a [u8]) -> Result<Self, Self::Error> {
        Ok(Self {
            bytes: decode_script(s, PROVER_SCRIPT_SIGIL)?,
        })
    }
}

/// a wasm component that drives the protocol's verifier-side host
/// operations
///
/// The script container makes wasm code a first-class codec value: a log
/// may store a script on a key path and a policy entry may reference it
/// there. The wire form is [`VERIFIER_SCRIPT_SIGIL`] followed by the
/// wrapped component bytes, byte for byte, with no framing of its own. The
/// type validates the sigil and the framing and nothing else — it carries
/// the bytes, and the identity of the component is the caller's pin check
/// against [`ALL_YOUR_BASE_HASH`], not a property of the container.
///
/// # Examples
///
/// ```
/// use multi_proof::{VerifierScript, VERIFIER_SCRIPT_SIGIL};
///
/// let script = VerifierScript::from(vec![0x4d, 0x5a]);
/// assert_eq!(script.bytes, vec![0x4d, 0x5a]);
///
/// let wire: Vec<u8> = script.clone().into();
/// let decoded = VerifierScript::try_from(wire.as_slice()).unwrap();
/// assert_eq!(decoded, script);
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifierScript {
    /// the wrapped wasm component bytes
    pub bytes: Vec<u8>,
}

impl From<Vec<u8>> for VerifierScript {
    /// wraps wasm component bytes as a verifier script; every byte vector
    /// is a valid container, so the conversion is total
    fn from(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }
}

impl From<VerifierScript> for Vec<u8> {
    /// emits the wire form: the verifier script sigil followed by the
    /// wrapped bytes
    fn from(script: VerifierScript) -> Self {
        let mut v = Self::default();
        v.append(&mut VERIFIER_SCRIPT_SIGIL.into());
        v.extend_from_slice(&script.bytes);
        v
    }
}

impl<'a> TryFrom<&'a [u8]> for VerifierScript {
    type Error = Error;

    /// Decodes exactly one verifier script container from `s`. The wrapped
    /// component bytes extend to the end of the input: the script carries
    /// no length framing, so there is no trailing-bytes case.
    ///
    /// # Errors
    ///
    /// Returns [`MultiproofError::RemovedSigil`] for the retired `0xd01330`
    /// and `0xd01331` varint bytes, [`MultiproofError::UnknownSigil`] when
    /// the sigil names another container kind, and the multicodec error of
    /// the shared sigil decode otherwise.
    fn try_from(s: &'a [u8]) -> Result<Self, Self::Error> {
        Ok(Self {
            bytes: decode_script(s, VERIFIER_SCRIPT_SIGIL)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use multi_trait::TryDecodeFrom;
    use multi_util::Varuint;

    /// the retired statement sigil 0xd01330 in front of junk bytes
    fn removed_sigil_wire() -> Vec<u8> {
        let mut v = Vec::from(Varuint(0xd0_1330u64));
        v.extend_from_slice(b"wasm-bytes");
        v
    }

    #[test]
    fn test_prover_script_round_trip() {
        let script = ProverScript::from(ALL_YOUR_BASE_WASM.to_vec());
        let wire: Vec<u8> = script.clone().into();
        // the wire form is the sigil followed by the wrapped bytes
        let (_, rest) = Codec::try_decode_from(&wire).unwrap();
        assert_eq!(rest, ALL_YOUR_BASE_WASM);
        // the wire decodes to the same container
        let decoded = ProverScript::try_from(wire.as_slice()).unwrap();
        assert_eq!(decoded, script);
    }

    #[test]
    fn test_verifier_script_round_trip() {
        let script = VerifierScript::from(ALL_YOUR_BASE_WASM.to_vec());
        let wire: Vec<u8> = script.clone().into();
        let (_, rest) = Codec::try_decode_from(&wire).unwrap();
        assert_eq!(rest, ALL_YOUR_BASE_WASM);
        let decoded = VerifierScript::try_from(wire.as_slice()).unwrap();
        assert_eq!(decoded, script);
    }

    #[test]
    fn test_script_sigil_mismatch_rejected() {
        // a verifier script container is not a prover script
        let wire: Vec<u8> = VerifierScript::from(vec![1, 2, 3]).into();
        let err = ProverScript::try_from(wire.as_slice()).unwrap_err();
        assert!(matches!(
            err,
            Error::Multiproof(MultiproofError::UnknownSigil(Codec::MultiproofVerifier))
        ));
        assert_eq!(err.kind(), "Multiproof");

        // and the other way around
        let wire: Vec<u8> = ProverScript::from(vec![1, 2, 3]).into();
        let err = VerifierScript::try_from(wire.as_slice()).unwrap_err();
        assert!(matches!(
            err,
            Error::Multiproof(MultiproofError::UnknownSigil(Codec::MultiproofProver))
        ));
    }

    #[test]
    fn test_script_container_kind_rejected() {
        // an evidence container is a different container kind than a script
        let wire: Vec<u8> = crate::SIGIL.into();
        let err = ProverScript::try_from(wire.as_slice()).unwrap_err();
        assert!(matches!(
            err,
            Error::Multiproof(MultiproofError::UnknownSigil(Codec::MultiproofEvidence))
        ));
    }

    #[test]
    fn test_removed_sigil_rejected_in_scripts() {
        // the shared sigil decode reports the retired statement sigil
        let err = ProverScript::try_from(removed_sigil_wire().as_slice()).unwrap_err();
        assert!(matches!(
            err,
            Error::Multiproof(MultiproofError::RemovedSigil(0xd0_1330))
        ));
        let err = VerifierScript::try_from(removed_sigil_wire().as_slice()).unwrap_err();
        assert!(matches!(
            err,
            Error::Multiproof(MultiproofError::RemovedSigil(0xd0_1330))
        ));
    }

    #[test]
    fn test_payload_extends_to_the_end() {
        // the script carries no length framing: every byte behind the
        // sigil is the wrapped component, appended bytes included
        let mut wire: Vec<u8> = ProverScript::from(vec![1, 2, 3]).into();
        wire.push(0x00);
        let decoded = ProverScript::try_from(wire.as_slice()).unwrap();
        assert_eq!(decoded.bytes, vec![1, 2, 3, 0x00]);

        let script = VerifierScript::from(ALL_YOUR_BASE_WASM.to_vec());
        let mut wire: Vec<u8> = script.clone().into();
        wire.extend_from_slice(b"junk");
        let decoded = VerifierScript::try_from(wire.as_slice()).unwrap();
        assert_ne!(decoded, script);
        let mut extended = ALL_YOUR_BASE_WASM.to_vec();
        extended.extend_from_slice(b"junk");
        assert_eq!(decoded.bytes, extended);
    }

    #[test]
    fn test_unparseable_sigil_propagates() {
        // a sigil varint that carries no codec surfaces as the transparent
        // multicodec error, not a container error
        let err = ProverScript::try_from([0xffu8, 0xff, 0xff, 0xff].as_slice()).unwrap_err();
        assert_eq!(err.kind(), "Multicodec");
        let err = VerifierScript::try_from([0xffu8, 0xff, 0xff, 0xff].as_slice()).unwrap_err();
        assert_eq!(err.kind(), "Multicodec");
    }
}
