// SPDX-License-Identifier: Apache-2.0

use crate::AttrId;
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
}

impl MultiproofError {
    /// get the error kind as a string
    #[must_use]
    pub const fn kind(&self) -> &str {
        match self {
            Self::MissingSigil => "MissingSigil",
            Self::DuplicateAttribute(_) => "DuplicateAttribute",
            Self::TooManyAttributes(_, _) => "TooManyAttributes",
            Self::InputTooLarge { .. } => "InputTooLarge",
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
