// SPDX-License-Identifier: Apache-2.0

//! The four canonical script components
//!
//! The four canonical scripts are the committed artifacts of the protocol:
//!
//! | artifact | role | purpose | export |
//! |----------|------|------|--------|
//! | [`FOR_GREAT_JUSTICE_WASM`] | prover | authorization | `for-great-justice` |
//! | [`MOVE_EVERY_ZIG_WASM`] | verifier | authorization | `move-every-zig` |
//! | [`ALL_YOUR_BASE_WASM`] | prover | proof-of-possession | `all-your-base` |
//! | [`ARE_BELONG_TO_US_WASM`] | verifier | proof-of-possession | `are-belong-to-us` |
//!
//! Each component carries no cryptography of its own: it imports the host
//! operations of `cryptid:wacc/host@2.0.0` and drives the pipeline's steps
//! itself. The guest sources live in `components/<name>/`, one Cargo project
//! each outside the workspace membership, and build for the
//! `wasm32-wasip2` target.
//!
//! The committed bytes at `components/<name>.wasm` are immutable content: a
//! byte change takes a crate release and a pass of `make check`, which
//! rebuilds every guest and byte-compares the rebuilt components against
//! the committed bytes. The bytes sit outside the guest package directories,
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
//! component they carry is the caller's pin check, not a property of the
//! container itself.
//!
//! ## The pin hashes
//!
//! The build script computes the blake3-256 and SHA2-256 digests of every
//! committed artifact and pins them as constants here. A verifying
//! implementation computes the digest of the bytes it is about to
//! instantiate and compares against the artifact's pin before
//! instantiation, so a component the verifier does not publish cannot enter
//! its verification path.
//!
//! The [`fips`](crate) feature switches every active pin hash: the default
//! is the blake3 value, and under `fips` it is the SHA2-256 value. The
//! companion `*_BLAKE3` and `*_SHA2_256` constants stay available in every
//! configuration, so a verifier can pin either form.
//!
//! ## The typed artifact handles
//!
//! [`ScriptArtifact`] pairs one committed artifact with its script role and
//! evidence kind, and the four `CANONICAL_*` constants name those handles
//! directly: [`CANONICAL_AUTH_PROVER`], [`CANONICAL_AUTH_VERIFIER`],
//! [`CANONICAL_POP_PROVER`], and [`CANONICAL_POP_VERIFIER`]. A caller that
//! needs the artifact of one role and kind dispatches through
//! [`canonical_script`], and [`CANONICAL_SCRIPTS`] walks the whole set.

use crate::{
    Error, error::MultiproofError, multiproof::decode_container_sigil, policy::ScriptDescriptor,
};
use multi_codec::Codec;

include!(concat!(env!("OUT_DIR"), "/component_hashes.rs"));

/// the committed `all-your-base` component bytes, the canonical
/// proof-of-possession prover
///
/// The path is relative to this file, so the constant survives any build
/// directory layout; the bytes are the exact content `make check` guards.
pub const ALL_YOUR_BASE_WASM: &[u8] = include_bytes!("../components/all-your-base.wasm");

/// the committed `for-great-justice` component bytes, the canonical
/// authorization prover
///
/// The path is relative to this file, so the constant survives any build
/// directory layout; the bytes are the exact content `make check` guards.
pub const FOR_GREAT_JUSTICE_WASM: &[u8] = include_bytes!("../components/for-great-justice.wasm");

/// the committed `move-every-zig` component bytes, the canonical
/// authorization verifier
///
/// The path is relative to this file, so the constant survives any build
/// directory layout; the bytes are the exact content `make check` guards.
pub const MOVE_EVERY_ZIG_WASM: &[u8] = include_bytes!("../components/move-every-zig.wasm");

/// the committed `are-belong-to-us` component bytes, the canonical
/// proof-of-possession verifier
///
/// The path is relative to this file, so the constant survives any build
/// directory layout; the bytes are the exact content `make check` guards.
pub const ARE_BELONG_TO_US_WASM: &[u8] = include_bytes!("../components/are-belong-to-us.wasm");

/// the active pin hash of the committed `all-your-base` bytes: blake3-256
#[cfg(not(feature = "fips"))]
pub const ALL_YOUR_BASE_HASH: [u8; 32] = ALL_YOUR_BASE_BLAKE3;

/// the active pin hash of the committed `all-your-base` bytes: SHA2-256
/// under the `fips` feature
#[cfg(feature = "fips")]
pub const ALL_YOUR_BASE_HASH: [u8; 32] = ALL_YOUR_BASE_SHA2_256;

/// the active pin hash of the committed `for-great-justice` bytes: blake3-256
#[cfg(not(feature = "fips"))]
pub const FOR_GREAT_JUSTICE_HASH: [u8; 32] = FOR_GREAT_JUSTICE_BLAKE3;

/// the active pin hash of the committed `for-great-justice` bytes: SHA2-256
/// under the `fips` feature
#[cfg(feature = "fips")]
pub const FOR_GREAT_JUSTICE_HASH: [u8; 32] = FOR_GREAT_JUSTICE_SHA2_256;

/// the active pin hash of the committed `move-every-zig` bytes: blake3-256
#[cfg(not(feature = "fips"))]
pub const MOVE_EVERY_ZIG_HASH: [u8; 32] = MOVE_EVERY_ZIG_BLAKE3;

/// the active pin hash of the committed `move-every-zig` bytes: SHA2-256
/// under the `fips` feature
#[cfg(feature = "fips")]
pub const MOVE_EVERY_ZIG_HASH: [u8; 32] = MOVE_EVERY_ZIG_SHA2_256;

/// the active pin hash of the committed `are-belong-to-us` bytes: blake3-256
#[cfg(not(feature = "fips"))]
pub const ARE_BELONG_TO_US_HASH: [u8; 32] = ARE_BELONG_TO_US_BLAKE3;

/// the active pin hash of the committed `are-belong-to-us` bytes: SHA2-256
/// under the `fips` feature
#[cfg(feature = "fips")]
pub const ARE_BELONG_TO_US_HASH: [u8; 32] = ARE_BELONG_TO_US_SHA2_256;

/// the sigil codec of a prover script container: 0xd04000 in the
/// multicodec table
///
/// A prover script drives the protocol's prover-side host operations. A
/// container decoded through [`ProverScript`] rejects every other sigil,
/// including the evidence sigil and the retired statement and relay
/// sigils, which the shared sigil decode reports as
/// [`MultiproofError::RemovedSigil`].
pub const PROVER_SCRIPT_SIGIL: Codec = Codec::MultiproofProver;

/// the sigil codec of a verifier script container: 0xd04002 in the
/// multicodec table
///
/// A verifier script drives the protocol's verifier-side host operations.
/// A container decoded through [`VerifierScript`] rejects every other
/// sigil, including the evidence sigil and the retired statement and relay
/// sigils, which the shared sigil decode reports as
/// [`MultiproofError::RemovedSigil`].
pub const VERIFIER_SCRIPT_SIGIL: Codec = Codec::MultiproofVerifier;

/// the script role a canonical artifact serves
///
/// The role pairs the export name of a component with the side of the
/// paired script run it implements: the prover scripts produce the prover
/// state the verifier scripts re-trace.
#[derive(Clone, Copy, Debug, Hash, Ord, PartialOrd, PartialEq, Eq)]
pub enum ScriptRole {
    /// the prover (unlock) role, container sigil [`PROVER_SCRIPT_SIGIL`]
    Prover,
    /// the verifier (lock) role, container sigil [`VERIFIER_SCRIPT_SIGIL`]
    Verifier,
}

/// the evidence kind a script artifact covers
///
/// The kind is the script's own classification of the evidence its run
/// serves; it is not the container header of the evidence protocol, which
/// carries the statement's role, family, and purpose directly.
#[derive(Clone, Copy, Debug, Hash, Ord, PartialOrd, PartialEq, Eq)]
pub enum ScriptKind {
    /// the authorization evidence kind
    Authorization,
    /// the proof-of-possession evidence kind
    ProofOfPossession,
}

impl ScriptRole {
    /// the script container sigil of the role
    #[must_use]
    pub const fn sigil(self) -> Codec {
        match self {
            Self::Prover => PROVER_SCRIPT_SIGIL,
            Self::Verifier => VERIFIER_SCRIPT_SIGIL,
        }
    }
}

/// one canonical committed script artifact, typed by its role and kind
///
/// The handle carries the wrapped component bytes of the committed
/// artifact and both pinned digests of those bytes. The pin a verifying
/// run checks before instantiation is [`ScriptArtifact::digest`], the
/// active digest of the feature selection; the companion digests stay
/// available as the fields.
#[derive(Clone, Copy, Debug, Hash, Ord, PartialOrd, PartialEq, Eq)]
pub struct ScriptArtifact {
    /// the script role the artifact serves
    pub role: ScriptRole,
    /// the evidence kind the artifact's script covers
    pub kind: ScriptKind,
    /// the committed component bytes
    pub bytes: &'static [u8],
    /// the blake3-256 pin of the committed bytes
    pub blake3: [u8; 32],
    /// the SHA2-256 pin of the committed bytes
    pub sha2_256: [u8; 32],
}

impl ScriptArtifact {
    /// the active pin digest of the committed bytes: blake3-256 in the
    /// default build, SHA2-256 under the `fips` feature
    #[must_use]
    pub const fn digest(&self) -> [u8; 32] {
        #[cfg(not(feature = "fips"))]
        {
            self.blake3
        }
        #[cfg(feature = "fips")]
        {
            self.sha2_256
        }
    }

    /// the script descriptor of the artifact: the bytes and the active pin
    ///
    /// A [`ScriptDescriptor`] is the value a policy resolves for a key
    /// path. The canonical artifacts are the pinned descriptors a caller's
    /// default selector typically serves as its fallback, and this method
    /// carries one over.
    #[must_use]
    pub fn descriptor(&self) -> ScriptDescriptor {
        ScriptDescriptor {
            component: self.bytes.to_vec(),
            digest: self.digest(),
        }
    }
}

/// the canonical authorization prover artifact: `for-great-justice`
pub const CANONICAL_AUTH_PROVER: ScriptArtifact = ScriptArtifact {
    role: ScriptRole::Prover,
    kind: ScriptKind::Authorization,
    bytes: FOR_GREAT_JUSTICE_WASM,
    blake3: FOR_GREAT_JUSTICE_BLAKE3,
    sha2_256: FOR_GREAT_JUSTICE_SHA2_256,
};

/// the canonical authorization verifier artifact: `move-every-zig`
pub const CANONICAL_AUTH_VERIFIER: ScriptArtifact = ScriptArtifact {
    role: ScriptRole::Verifier,
    kind: ScriptKind::Authorization,
    bytes: MOVE_EVERY_ZIG_WASM,
    blake3: MOVE_EVERY_ZIG_BLAKE3,
    sha2_256: MOVE_EVERY_ZIG_SHA2_256,
};

/// the canonical proof-of-possession prover artifact: `all-your-base`
pub const CANONICAL_POP_PROVER: ScriptArtifact = ScriptArtifact {
    role: ScriptRole::Prover,
    kind: ScriptKind::ProofOfPossession,
    bytes: ALL_YOUR_BASE_WASM,
    blake3: ALL_YOUR_BASE_BLAKE3,
    sha2_256: ALL_YOUR_BASE_SHA2_256,
};

/// the canonical proof-of-possession verifier artifact: `are-belong-to-us`
pub const CANONICAL_POP_VERIFIER: ScriptArtifact = ScriptArtifact {
    role: ScriptRole::Verifier,
    kind: ScriptKind::ProofOfPossession,
    bytes: ARE_BELONG_TO_US_WASM,
    blake3: ARE_BELONG_TO_US_BLAKE3,
    sha2_256: ARE_BELONG_TO_US_SHA2_256,
};

/// the four canonical script artifacts
///
/// The order is authorization first, then proof-of-possession, and the
/// prover artifact before the verifier artifact of each kind:
/// [`CANONICAL_AUTH_PROVER`], [`CANONICAL_AUTH_VERIFIER`],
/// [`CANONICAL_POP_PROVER`], [`CANONICAL_POP_VERIFIER`].
pub const CANONICAL_SCRIPTS: [ScriptArtifact; 4] = [
    CANONICAL_AUTH_PROVER,
    CANONICAL_AUTH_VERIFIER,
    CANONICAL_POP_PROVER,
    CANONICAL_POP_VERIFIER,
];

/// the canonical artifact of one script role and evidence kind
///
/// Every role-kind pair has a canonical artifact, so the dispatch is total.
///
/// # Examples
///
/// ```
/// use multi_proof::{ScriptKind, ScriptRole, canonical_script};
///
/// // every role-kind pair dispatches to one artifact
/// let verifier = canonical_script(ScriptRole::Verifier, ScriptKind::ProofOfPossession);
/// assert_eq!(verifier.role, ScriptRole::Verifier);
/// assert_eq!(verifier.kind, ScriptKind::ProofOfPossession);
/// assert_eq!(verifier.role.sigil(), multi_proof::VERIFIER_SCRIPT_SIGIL);
/// ```
#[must_use]
pub const fn canonical_script(role: ScriptRole, kind: ScriptKind) -> &'static ScriptArtifact {
    match (role, kind) {
        (ScriptRole::Prover, ScriptKind::Authorization) => &CANONICAL_AUTH_PROVER,
        (ScriptRole::Verifier, ScriptKind::Authorization) => &CANONICAL_AUTH_VERIFIER,
        (ScriptRole::Prover, ScriptKind::ProofOfPossession) => &CANONICAL_POP_PROVER,
        (ScriptRole::Verifier, ScriptKind::ProofOfPossession) => &CANONICAL_POP_VERIFIER,
    }
}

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
/// against the artifact's pin (see [`ScriptArtifact`]), not a property of
/// the container.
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
/// there. The wire form is [`VERIFIER_SCRIPT_SIGIL`] followed by the wrapped
/// component bytes, byte for byte, with no framing of its own. The type
/// validates the sigil and the framing and nothing else — it carries the
/// bytes, and the identity of the component is the caller's pin check
/// against the artifact's pin (see [`ScriptArtifact`]), not a property of
/// the container.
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
    /// wraps wasm component bytes as a verifier script; every byte vector is
    /// a valid container, so the conversion is total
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
        let script = VerifierScript::from(ARE_BELONG_TO_US_WASM.to_vec());
        let wire: Vec<u8> = script.clone().into();
        let (_, rest) = Codec::try_decode_from(&wire).unwrap();
        assert_eq!(rest, ARE_BELONG_TO_US_WASM);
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

        let script = VerifierScript::from(ARE_BELONG_TO_US_WASM.to_vec());
        let mut wire: Vec<u8> = script.clone().into();
        wire.extend_from_slice(b"junk");
        let decoded = VerifierScript::try_from(wire.as_slice()).unwrap();
        assert_ne!(decoded, script);
        let mut extended = ARE_BELONG_TO_US_WASM.to_vec();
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

    /// the wasm component magic, per the build script's load-time gate
    const COMPONENT_MAGIC: [u8; 8] = [0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00];

    #[test]
    fn test_every_canonical_artifact_is_a_component() {
        for artifact in &CANONICAL_SCRIPTS {
            assert_eq!(
                artifact.bytes.get(..8),
                Some(&COMPONENT_MAGIC[..]),
                "the committed bytes of {artifact:?} are a component-model binary"
            );
        }
    }

    #[test]
    fn test_canonical_dispatch_matches_the_named_handles() {
        for artifact in &CANONICAL_SCRIPTS {
            let dispatched = canonical_script(artifact.role, artifact.kind);
            assert_eq!(dispatched.bytes, artifact.bytes);
            assert_eq!(dispatched.blake3, artifact.blake3);
            assert_eq!(dispatched.sha2_256, artifact.sha2_256);
            // the role rides its container sigil
            match artifact.role {
                ScriptRole::Prover => {
                    assert_eq!(artifact.role.sigil(), PROVER_SCRIPT_SIGIL);
                }
                ScriptRole::Verifier => {
                    assert_eq!(artifact.role.sigil(), VERIFIER_SCRIPT_SIGIL);
                }
            }
        }
    }

    #[test]
    fn test_the_canonical_kind_sets_match_the_sigils() {
        // each canonical artifact wraps in its role's container
        for artifact in CANONICAL_SCRIPTS {
            match artifact.role {
                ScriptRole::Prover => {
                    let script = ProverScript::from(artifact.bytes.to_vec());
                    let wire: Vec<u8> = script.into();
                    let decoded = ProverScript::try_from(wire.as_slice()).unwrap();
                    assert_eq!(decoded.bytes, artifact.bytes);
                }
                ScriptRole::Verifier => {
                    let script = VerifierScript::from(artifact.bytes.to_vec());
                    let wire: Vec<u8> = script.into();
                    let decoded = VerifierScript::try_from(wire.as_slice()).unwrap();
                    assert_eq!(decoded.bytes, artifact.bytes);
                }
            }
        }
    }

    #[cfg(not(feature = "fips"))]
    #[test]
    fn test_the_default_build_pins_the_blake3_digest() {
        for artifact in &CANONICAL_SCRIPTS {
            assert_eq!(artifact.digest(), artifact.blake3);
        }
    }

    #[cfg(feature = "fips")]
    #[test]
    fn test_the_fips_build_pins_the_sha2_256_digest() {
        for artifact in &CANONICAL_SCRIPTS {
            assert_eq!(artifact.digest(), artifact.sha2_256);
        }
    }

    #[test]
    fn test_the_canonical_descriptors_carry_the_active_pin() {
        for artifact in &CANONICAL_SCRIPTS {
            let descriptor = artifact.descriptor();
            assert_eq!(descriptor.component, artifact.bytes);
            assert_eq!(descriptor.digest, artifact.digest());
        }
    }

    #[test]
    fn test_the_canonical_artifacts_have_distinct_bytes() {
        for (i, left) in CANONICAL_SCRIPTS.iter().enumerate() {
            for right in &CANONICAL_SCRIPTS[i + 1..] {
                assert_ne!(left.bytes, right.bytes);
            }
        }
    }
}
