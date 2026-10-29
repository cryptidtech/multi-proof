// SPDX-License-Identifier: Apache-2.0

use crate::AttrId;
use crate::ProofRole;
use multi_codec::Codec;

/// errors created by this library
#[must_use]
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// attribute error
    #[error(transparent)]
    Attributes(#[from] AttributesError),
    /// multiproof container error
    #[error(transparent)]
    Multiproof(#[from] MultiproofError),
    /// multicodec decoding error
    #[error(transparent)]
    Multicodec(#[from] multi_codec::Error),
    /// multiutil error
    #[error(transparent)]
    Multiutil(#[from] multi_util::Error),
    /// multitrait encoding or decoding error
    #[error(transparent)]
    Multitrait(#[from] multi_trait::Error),
    /// multikey error
    #[error(transparent)]
    Multikey(#[from] multi_key::Error),
    /// multisig error
    #[error(transparent)]
    Multisig(#[from] multi_sig::Error),
    /// multitranscript error
    #[error(transparent)]
    Multitranscript(#[from] multi_transcript::Error),
    /// multihash error
    #[error(transparent)]
    Multihash(#[from] multi_hash::Error),
    /// utf8 error
    #[error(transparent)]
    Utf8(#[from] std::string::FromUtf8Error),
}

impl Error {
    /// get the error kind as a string
    #[must_use]
    pub const fn kind(&self) -> &str {
        match self {
            Self::Attributes(_) => "Attributes",
            Self::Multiproof(_) => "Multiproof",
            Self::Multicodec(_) => "Multicodec",
            Self::Multiutil(_) => "Multiutil",
            Self::Multitrait(_) => "Multitrait",
            Self::Multikey(_) => "Multikey",
            Self::Multisig(_) => "Multisig",
            Self::Multitranscript(_) => "Multitranscript",
            Self::Multihash(_) => "Multihash",
            Self::Utf8(_) => "Utf8",
        }
    }
}

/// container-level multiproof errors
///
/// These cover the wire form and the statement rules the container enforces
/// itself: sigil, attribute framing, and size caps from decoding; missing,
/// contradictory, or malformed statement attributes from both the wire
/// decode and the builder.
#[must_use]
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum MultiproofError {
    /// the wire data does not start with the multiproof sigil
    #[error("missing multiproof sigil")]
    MissingSigil,
    /// a script container names another container type, so its bytes are
    /// not the prover or verifier script the decoder expected
    #[error("unknown container sigil {0}")]
    UnknownSigil(Codec),
    /// the retired statement sigil 0xd01330 or retired relay sigil 0xd01331
    ///
    /// Both codes left the multicodec table in the 2.0.0 sigil allocation.
    /// The decoder maps their varint bytes to this variant so old wire data
    /// reports its removal instead of an unknown-code error.
    #[error("removed container sigil 0x{0:x}")]
    RemovedSigil(u64),
    /// the proof-role attribute carries neither the authorization nor the
    /// proof-of-possession kind, so no script or pipeline step of the
    /// uniform protocol dispatches for it
    #[error("unknown evidence kind {0}")]
    UnknownKind(u64),
    /// the container lacks a position attribute a path, key, or freshness
    /// binding check compares against
    #[error("missing {0} position attribute")]
    MissingPositionAttribute(AttrId),
    /// the wire data carries the same attribute id twice
    #[error("duplicate multiproof attribute: {0}")]
    DuplicateAttribute(u8),
    /// the wire data declares more attributes than the decoder accepts
    ///
    /// Bounds the work a crafted input can force the decoder to perform and
    /// mitigates CWE-400 (Uncontrolled Resource Consumption).
    #[error("attribute count {0} exceeds maximum {1}")]
    TooManyAttributes(usize, usize),
    /// the decoded byte total exceeds the configured maximum
    ///
    /// Bounds the worst-case allocation for untrusted wire data and
    /// mitigates CWE-400 (Uncontrolled Resource Consumption).
    #[error("decoded size {claimed} exceeds maximum {max}")]
    InputTooLarge {
        /// the number of bytes the wire data has claimed so far
        claimed: usize,
        /// the configured maximum decoded size
        max: usize,
    },
    /// the wire buffer carries extra bytes after the decoded container
    ///
    /// The strict conversion `Multiproof::try_from` rejects the trailing
    /// bytes and reports their count; the streaming form `TryDecodeFrom`
    /// returns them as its remainder instead.
    #[error("the wire buffer carries {0} extra bytes after the decoded container")]
    TrailingBytes(usize),
    /// a statement must carry a non-empty proof-data attribute
    #[error("proof-data attribute is mandatory and must not be empty")]
    MissingProofData,
    /// the proof role id sits in the reserved range between the protocol
    /// roles and the site-local base
    #[error("reserved proof role id {0}")]
    ReservedRole(u64),
    /// a site-local proof role references its role name, but none is present
    #[error("site-local proof role requires a role-name attribute")]
    MissingRoleName,
    /// a protocol proof role carries a role-name attribute, which only
    /// site-local roles may carry
    #[error("protocol proof role {0} must not carry a role-name attribute")]
    UnexpectedRoleName(u64),
    /// the proof-system codec has neither a built-in family nor a registered
    /// site-local implementation
    #[error("unsupported proof codec: {0}")]
    UnsupportedProofCodec(Codec),
    /// the key-algorithm attribute does not name the codec of the public-key
    /// attribute
    #[error("key-algorithm {key_algorithm} does not match public-key codec {public_key}")]
    KeyAlgorithmMismatch {
        /// the key codec named by the key-algorithm attribute
        key_algorithm: Codec,
        /// the key codec carried by the public-key attribute
        public_key: Codec,
    },
    /// a statement mandatory attribute is absent for the statement's role or codec
    #[error("missing {0} attribute")]
    MissingAttribute(AttrId),
    /// the role-name attribute is empty or longer than 64 bytes; a role-name
    /// attribute that is not valid UTF-8 surfaces as the transparent UTF-8 error
    #[error("role-name attribute must be non-empty and at most 64 bytes")]
    InvalidRoleName,
    /// the scheme-suite attribute is empty, not lowercase ASCII, or longer than 64 bytes
    #[error("scheme-suite attribute must be non-empty lowercase ASCII of at most 64 bytes")]
    InvalidSchemeSuite,
    /// an attribute value violates the value rules of the attribute table
    #[error("invalid {0} attribute value: {1}")]
    InvalidAttribute(AttrId, &'static str),
    /// the scheme-suite attribute value does not equal the registered suite
    /// string of the statement's codec pairing
    #[error("unknown scheme suite: {0}")]
    UnknownSchemeSuite(String),
    /// the paired scheme suite is not registered, or is registered but its
    /// proof gate has not passed, so no proof of the suite verifies or
    /// builds yet
    #[error("scheme suite {0} is not registered or pending its proof gate")]
    UnsupportedSuite(String),
    /// the registered suite does not allow the proof role the statement
    /// carries
    ///
    /// Statement validation consults the registered suite's role table
    /// with [`crate::registry::SuiteRoles::allows`]: a suite that rejects
    /// the role rejects every statement of that role naming the suite.
    /// This consult is build-independent; the verifier separately consults
    /// the feature-gated codec allowlists afterwards.
    #[error("scheme suite {suite} does not allow the {role} proof role")]
    RoleNotAllowed {
        /// the scheme-suite string the statement carries
        suite: String,
        /// the proof role the statement carries
        role: ProofRole,
    },
    /// the proof payload exceeds the per-suite proof cap registered for the
    /// statement's scheme suite
    #[error("proof data size {size} exceeds suite cap {max}")]
    ProofTooLarge {
        /// the size of the proof-data attribute value in bytes
        size: usize,
        /// the per-suite maximum proof size in bytes
        max: usize,
    },
    /// the statement's freshness attribute differs from the freshness the
    /// position values derive
    #[error("freshness attribute does not match the position-derived freshness")]
    FreshnessMismatch,
    /// the statement binds a transcript mode other than the mode this build
    /// of the library runs, so its challenges derive differently
    #[error("statement transcript mode {claimed} does not match the active mode {active}")]
    TranscriptModeMismatch {
        /// the transcript-mode id the statement claims
        claimed: u8,
        /// the transcript-mode id of this build
        active: u8,
    },
    /// a codec outside the authorization allowlist active in this build was
    /// consulted for the authorization role
    #[error("codec {0} is not authorized for the authorization role in this build")]
    NonPqAuthorization(Codec),
    /// a codec outside the key-publication allowlist active in this build was
    /// consulted for the key-publication role
    ///
    /// The XEdDSA codec bypasses this gate in every build; the compat codecs
    /// pass only when the crate builds with the `compat` feature.
    #[error("codec {0} is not authorized for the key-publication role in this build")]
    NonPqKeyPublication(Codec),
    /// the statement's proof-system codec does not match the codec the proof
    /// payload carries, or the proof payload does not sign for the key
    /// algorithm the statement names
    #[error("statement codec {statement} does not pair with the codec {signature}")]
    CodecMismatch {
        /// the proof-system codec of the statement
        statement: Codec,
        /// the codec of the proof payload, or of the key the proof must sign for
        signature: Codec,
    },
    /// the entry point verified a different proof-role family than the one
    /// the statement carries
    #[error("statement proof role {found} does not match the expected role {expected}")]
    RoleMismatch {
        /// the proof role the verification entry point handles
        expected: ProofRole,
        /// the proof role the statement carries
        found: ProofRole,
    },
    /// a stateful signature codec reached verification without the
    /// stateful-key guard the fail-closed rule requires
    #[error("stateful signature codec {0} requires a SignStateGuard to verify")]
    StatefulKeyUnguarded(Codec),
    /// a stateful signature claims a leaf index that the guard already
    /// consumed, for the same public key in any role
    #[error("stateful signature leaf index {0} was already consumed")]
    StatefulLeafReuse(u64),
    /// a stateful signature claims a leaf index that is not above the last
    /// index verified for the same public key
    #[error("stateful signature leaf index {0} is not above the last verified index")]
    StatefulLeafRegression(u64),
    /// a carried position attribute does not equal the value the proposed
    /// update event's pending entry derives
    #[error("the evidence's {} attribute does not match the proposed update event", .0.as_str())]
    PositionAttributeMismatch(AttrId),
    /// the evidence carries a context attribute that does not equal the key
    /// path the proposed update event modifies
    #[error("the evidence's context does not bind the key path of the proposed update event")]
    PathBindingMismatch,
    /// a proof-of-possession evidence does not carry the key the proposed
    /// update event publishes
    #[error("the evidence's public key does not equal the key the proposed update event publishes")]
    KeyBindingMismatch,
    /// the proposed update event publishes a key whose wire carries no
    /// parseable codec
    #[error("the published key does not carry a parseable codec")]
    InvalidPublishedKey,
    /// a declaration's canonical wire does not decode, its shapes are
    /// outside the declaration bounds, or a slot shape is malformed
    #[error("the declaration is not well formed: {0}")]
    InvalidDeclaration(&'static str),
    /// a declaration does not carry the root pattern: the recovery-threshold
    /// slot at check position 0, the single-key authorization slot at check
    /// position 1, and one-time admission in every slot
    #[error("the declaration does not carry the root pattern")]
    RootPatternMismatch,
    /// every competitor the winner rules received was rejected before the
    /// rungs compared anything, so no winner exists
    #[error("the winner rules received no competitor that remains a candidate")]
    LadderExhausted,
    /// a guard state blob does not carry the persisted one-time consumption
    /// record the import rules decode
    #[error("the guard state does not decode")]
    StatefulGuardInvalid,
}

impl MultiproofError {
    /// get the error kind as a string
    #[must_use]
    pub const fn kind(&self) -> &str {
        match self {
            Self::MissingSigil => "MissingSigil",
            Self::UnknownSigil(_) => "UnknownSigil",
            Self::RemovedSigil(_) => "RemovedSigil",
            Self::UnknownKind(_) => "UnknownKind",
            Self::MissingPositionAttribute(_) => "MissingPositionAttribute",
            Self::DuplicateAttribute(_) => "DuplicateAttribute",
            Self::TooManyAttributes(_, _) => "TooManyAttributes",
            Self::InputTooLarge { .. } => "InputTooLarge",
            Self::TrailingBytes(_) => "TrailingBytes",
            Self::MissingProofData => "MissingProofData",
            Self::ReservedRole(_) => "ReservedRole",
            Self::MissingRoleName => "MissingRoleName",
            Self::UnexpectedRoleName(_) => "UnexpectedRoleName",
            Self::UnsupportedProofCodec(_) => "UnsupportedProofCodec",
            Self::KeyAlgorithmMismatch { .. } => "KeyAlgorithmMismatch",
            Self::MissingAttribute(_) => "MissingAttribute",
            Self::InvalidRoleName => "InvalidRoleName",
            Self::InvalidSchemeSuite => "InvalidSchemeSuite",
            Self::InvalidAttribute(_, _) => "InvalidAttribute",
            Self::UnknownSchemeSuite(_) => "UnknownSchemeSuite",
            Self::UnsupportedSuite(_) => "UnsupportedSuite",
            Self::RoleNotAllowed { .. } => "RoleNotAllowed",
            Self::ProofTooLarge { .. } => "ProofTooLarge",
            Self::FreshnessMismatch => "FreshnessMismatch",
            Self::TranscriptModeMismatch { .. } => "TranscriptModeMismatch",
            Self::NonPqAuthorization(_) => "NonPqAuthorization",
            Self::NonPqKeyPublication(_) => "NonPqKeyPublication",
            Self::CodecMismatch { .. } => "CodecMismatch",
            Self::RoleMismatch { .. } => "RoleMismatch",
            Self::StatefulKeyUnguarded(_) => "StatefulKeyUnguarded",
            Self::StatefulLeafReuse(_) => "StatefulLeafReuse",
            Self::StatefulLeafRegression(_) => "StatefulLeafRegression",
            Self::PositionAttributeMismatch(_) => "PositionAttributeMismatch",
            Self::PathBindingMismatch => "PathBindingMismatch",
            Self::KeyBindingMismatch => "KeyBindingMismatch",
            Self::InvalidPublishedKey => "InvalidPublishedKey",
            Self::InvalidDeclaration(_) => "InvalidDeclaration",
            Self::RootPatternMismatch => "RootPatternMismatch",
            Self::LadderExhausted => "LadderExhausted",
            Self::StatefulGuardInvalid => "StatefulGuardInvalid",
        }
    }
}

/// attribute-level errors
#[must_use]
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AttributesError {
    /// the byte does not decode to a known attribute id
    #[error("invalid attribute value {0}")]
    InvalidAttributeValue(u8),
    /// the string does not name a known attribute id
    #[error("invalid attribute name {0}")]
    InvalidAttributeName(String),
}

impl AttributesError {
    /// get the error kind as a string
    #[must_use]
    pub const fn kind(&self) -> &str {
        match self {
            Self::InvalidAttributeValue(_) => "InvalidAttributeValue",
            Self::InvalidAttributeName(_) => "InvalidAttributeName",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_error_kind() {
        let err = Error::Multiproof(MultiproofError::MissingSigil);
        assert_eq!(err.kind(), "Multiproof");
        assert_eq!(MultiproofError::MissingSigil.kind(), "MissingSigil");
        assert_eq!(
            AttributesError::InvalidAttributeValue(0xFF).kind(),
            "InvalidAttributeValue"
        );
        assert_eq!(
            MultiproofError::NonPqKeyPublication(Codec::EddsaMsig).kind(),
            "NonPqKeyPublication"
        );
        assert_eq!(
            MultiproofError::UnknownSigil(Codec::Ed25519Pub).kind(),
            "UnknownSigil"
        );
        assert_eq!(
            MultiproofError::RemovedSigil(0xd0_1330).kind(),
            "RemovedSigil"
        );
        assert_eq!(MultiproofError::UnknownKind(0x40).kind(), "UnknownKind");
        assert_eq!(
            MultiproofError::PositionAttributeMismatch(AttrId::SeqNo).kind(),
            "PositionAttributeMismatch"
        );
        assert_eq!(
            MultiproofError::PathBindingMismatch.kind(),
            "PathBindingMismatch"
        );
        assert_eq!(
            MultiproofError::KeyBindingMismatch.kind(),
            "KeyBindingMismatch"
        );
        assert_eq!(
            MultiproofError::InvalidPublishedKey.kind(),
            "InvalidPublishedKey"
        );
        assert_eq!(
            MultiproofError::MissingPositionAttribute(AttrId::SeqNo).kind(),
            "MissingPositionAttribute"
        );
        assert_eq!(
            MultiproofError::CodecMismatch {
                statement: Codec::EddsaMsig,
                signature: Codec::MlDsa65Pub,
            }
            .kind(),
            "CodecMismatch"
        );
        assert_eq!(
            MultiproofError::RoleMismatch {
                expected: ProofRole::KeyPublication,
                found: ProofRole::Authorization,
            }
            .kind(),
            "RoleMismatch"
        );
        assert_eq!(
            MultiproofError::RoleNotAllowed {
                suite: "xeddsa-x25519-v1".to_string(),
                role: ProofRole::Authorization,
            }
            .kind(),
            "RoleNotAllowed"
        );
        assert_eq!(
            MultiproofError::StatefulKeyUnguarded(Codec::LamportMerkleBlake3256Sig).kind(),
            "StatefulKeyUnguarded"
        );
        assert_eq!(
            MultiproofError::StatefulLeafReuse(1).kind(),
            "StatefulLeafReuse"
        );
        assert_eq!(
            MultiproofError::StatefulLeafRegression(1).kind(),
            "StatefulLeafRegression"
        );
        assert_eq!(MultiproofError::TrailingBytes(3).kind(), "TrailingBytes");
    }

    #[test]
    fn test_error_display() {
        let err = MultiproofError::MissingSigil;
        assert_ne!(err.to_string(), "");
        let err: Error = AttributesError::InvalidAttributeName("nope".to_string()).into();
        assert_ne!(err.to_string(), "");
        let err: Error = MultiproofError::KeyAlgorithmMismatch {
            key_algorithm: Codec::Ed25519Pub,
            public_key: Codec::X25519Pub,
        }
        .into();
        assert_ne!(err.to_string(), "");
        let err = MultiproofError::MissingAttribute(AttrId::ProofRole);
        assert_ne!(err.to_string(), "");
        let err = MultiproofError::InvalidRoleName;
        assert_ne!(err.to_string(), "");
        let err = MultiproofError::InvalidSchemeSuite;
        assert_ne!(err.to_string(), "");
        let err = MultiproofError::InvalidAttribute(AttrId::Freshness, "must be exactly 32 bytes");
        assert_ne!(err.to_string(), "");
        let err = MultiproofError::UnknownSchemeSuite("eddsa-msig-v1".to_string());
        assert_ne!(err.to_string(), "");
        let err = MultiproofError::UnsupportedSuite("ml-kem-768-vg-v1".to_string());
        assert_ne!(err.to_string(), "");
        let err = MultiproofError::ProofTooLarge {
            size: 4097,
            max: 4096,
        };
        assert_ne!(err.to_string(), "");
        let err = MultiproofError::FreshnessMismatch;
        assert_ne!(err.to_string(), "");
        let err = MultiproofError::TranscriptModeMismatch {
            claimed: 0,
            active: 1,
        };
        assert_ne!(err.to_string(), "");
        let err = MultiproofError::NonPqAuthorization(Codec::EddsaMsig);
        assert_ne!(err.to_string(), "");
        let err = MultiproofError::NonPqKeyPublication(Codec::EddsaMsig);
        assert_ne!(err.to_string(), "");
        let err = MultiproofError::CodecMismatch {
            statement: Codec::MlDsa65Msig,
            signature: Codec::MlDsa87Msig,
        };
        assert_ne!(err.to_string(), "");
        let err = MultiproofError::RoleMismatch {
            expected: ProofRole::KeyPublication,
            found: ProofRole::Authorization,
        };
        assert_ne!(err.to_string(), "");
        let err = MultiproofError::RoleNotAllowed {
            suite: "xeddsa-x25519-v1".to_string(),
            role: ProofRole::Authorization,
        };
        assert_ne!(err.to_string(), "");
        let err = MultiproofError::StatefulKeyUnguarded(Codec::XmssSha210256Msig);
        assert_ne!(err.to_string(), "");
        let err = MultiproofError::StatefulLeafReuse(7);
        assert_ne!(err.to_string(), "");
        let err = MultiproofError::StatefulLeafRegression(3);
        assert_ne!(err.to_string(), "");
        let err = MultiproofError::TrailingBytes(3);
        assert_ne!(err.to_string(), "");
        let err = MultiproofError::UnknownSigil(Codec::Ed25519Pub);
        assert_ne!(err.to_string(), "");
        let err = MultiproofError::RemovedSigil(0xd0_1331);
        assert_ne!(err.to_string(), "");
        let err = MultiproofError::UnknownKind(0x40);
        assert_ne!(err.to_string(), "");
        let err = MultiproofError::MissingPositionAttribute(AttrId::PrevCid);
        assert_ne!(err.to_string(), "");
        let err = MultiproofError::PositionAttributeMismatch(AttrId::Subject);
        assert_ne!(err.to_string(), "");
        let err = MultiproofError::PathBindingMismatch;
        assert_ne!(err.to_string(), "");
        let err = MultiproofError::KeyBindingMismatch;
        assert_ne!(err.to_string(), "");
        let err = MultiproofError::InvalidPublishedKey;
        assert_ne!(err.to_string(), "");
    }

    #[test]
    fn test_error_send_sync() {
        fn assert_send<T: Send>() {}
        fn assert_sync<T: Sync>() {}

        assert_send::<Error>();
        assert_sync::<Error>();
        assert_send::<MultiproofError>();
        assert_sync::<MultiproofError>();
        assert_send::<AttributesError>();
        assert_sync::<AttributesError>();
    }
}
