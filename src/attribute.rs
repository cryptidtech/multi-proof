// SPDX-License-Identifier: Apache-2.0
use crate::{Error, error::AttributesError};
use multi_trait::{EncodeInto, TryDecodeFrom};
use std::fmt;

/// enum of attribute identifiers carrying proof-of-possession statement facts
///
/// An attribute value wraps its bytes as a [`Varbytes`] on the wire unless
/// the column below says otherwise, and an id encodes as the varuint of its
/// code. The ids sort canonically by code, which makes the attribute set of
/// a container a canonical wire sequence.
///
/// | id | code | value encoding | meaning |
/// |----|------|----------------|---------|
/// | [`AttrId::ProofData`] | 0x00 | varbytes, capped per proof suite | proof payload bytes |
/// | [`AttrId::ProofRole`] | 0x01 | varuint role id | self-identifying role |
/// | [`AttrId::RoleName`] | 0x02 | varbytes UTF-8 | site-local role name |
/// | [`AttrId::KeyAlgorithm`] | 0x03 | varuint codec | key codec of the proven public key |
/// | [`AttrId::PublicKey`] | 0x04 | varbytes | canonical `Multikey` wire bytes |
/// | [`AttrId::Subject`] | 0x05 | varbytes | identity bytes |
/// | [`AttrId::KeyPurpose`] | 0x06 | varuint | 0 signing, 1 dh, 2 kem, 3 encryption |
/// | [`AttrId::Context`] | 0x07 | varbytes | application context, e.g. publication path |
/// | [`AttrId::Freshness`] | 0x08 | 32 raw bytes | position-derived freshness |
/// | [`AttrId::SchemeSuite`] | 0x09 | varbytes ASCII | registry-registered suite string |
/// | [`AttrId::AlgorithmName`] | 0x0A | varbytes UTF-8 | site-local proof-system name for `Codec::Identity` |
/// | [`AttrId::TranscriptMode`] | 0x0B | varuint | 0 Keccak default, 1 Shake256 fips |
///
/// [`Varbytes`]: multi_util::Varbytes
#[repr(u8)]
#[derive(Clone, Copy, Debug, Hash, Ord, PartialOrd, PartialEq, Eq)]
pub enum AttrId {
    /// the proof payload bytes
    ProofData,
    /// the self-identifying proof role id
    ProofRole,
    /// the site-local role name, valid UTF-8
    RoleName,
    /// the key codec of the proven public key, as the varuint codec encoding
    KeyAlgorithm,
    /// the canonical `Multikey` wire bytes of the proven public key
    PublicKey,
    /// the identity bytes of the subject the proof speaks for
    Subject,
    /// the purpose of the proven key: 0 signing, 1 dh, 2 kem, 3 encryption
    KeyPurpose,
    /// the application context, e.g. a publication path
    Context,
    /// the position-derived freshness digest, exactly 32 raw bytes
    Freshness,
    /// the registry-registered scheme-suite string, lowercase ASCII
    SchemeSuite,
    /// the site-local proof-system name, valid UTF-8; only on
    /// `Codec::Identity` containers
    AlgorithmName,
    /// the transcript sponge mode: 0 Keccak default, 1 Shake256 fips
    TranscriptMode,
}

impl AttrId {
    /// Get the code for the attribute id
    #[must_use]
    pub const fn code(&self) -> u8 {
        *self as u8
    }

    /// Convert the attribute id to &str
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::ProofData => "proof-data",
            Self::ProofRole => "proof-role",
            Self::RoleName => "role-name",
            Self::KeyAlgorithm => "key-algorithm",
            Self::PublicKey => "public-key",
            Self::Subject => "subject",
            Self::KeyPurpose => "key-purpose",
            Self::Context => "context",
            Self::Freshness => "freshness",
            Self::SchemeSuite => "scheme-suite",
            Self::AlgorithmName => "algorithm-name",
            Self::TranscriptMode => "transcript-mode",
        }
    }
}

impl From<AttrId> for u8 {
    fn from(val: AttrId) -> Self {
        val.code()
    }
}

impl TryFrom<u8> for AttrId {
    type Error = Error;

    fn try_from(c: u8) -> Result<Self, Self::Error> {
        match c {
            0x00 => Ok(Self::ProofData),
            0x01 => Ok(Self::ProofRole),
            0x02 => Ok(Self::RoleName),
            0x03 => Ok(Self::KeyAlgorithm),
            0x04 => Ok(Self::PublicKey),
            0x05 => Ok(Self::Subject),
            0x06 => Ok(Self::KeyPurpose),
            0x07 => Ok(Self::Context),
            0x08 => Ok(Self::Freshness),
            0x09 => Ok(Self::SchemeSuite),
            0x0A => Ok(Self::AlgorithmName),
            0x0B => Ok(Self::TranscriptMode),
            _ => Err(AttributesError::InvalidAttributeValue(c).into()),
        }
    }
}

impl From<AttrId> for Vec<u8> {
    fn from(val: AttrId) -> Self {
        let v: u8 = val.into();
        v.encode_into()
    }
}

impl<'a> TryFrom<&'a [u8]> for AttrId {
    type Error = Error;

    fn try_from(bytes: &'a [u8]) -> Result<Self, Self::Error> {
        let (id, _) = Self::try_decode_from(bytes)?;
        Ok(id)
    }
}

impl TryDecodeFrom<'_> for AttrId {
    type Error = Error;

    fn try_decode_from(bytes: &[u8]) -> Result<(Self, &[u8]), Self::Error> {
        let (code, ptr) = u8::try_decode_from(bytes)?;
        Ok((Self::try_from(code)?, ptr))
    }
}

impl TryFrom<&str> for AttrId {
    type Error = Error;

    /// The name contract is exact lowercase: [`Self::as_str`] and
    /// [`Display`] yield the canonical lowercase form and nothing else is
    /// accepted.
    fn try_from(s: &str) -> Result<Self, Self::Error> {
        match s {
            "proof-data" => Ok(Self::ProofData),
            "proof-role" => Ok(Self::ProofRole),
            "role-name" => Ok(Self::RoleName),
            "key-algorithm" => Ok(Self::KeyAlgorithm),
            "public-key" => Ok(Self::PublicKey),
            "subject" => Ok(Self::Subject),
            "key-purpose" => Ok(Self::KeyPurpose),
            "context" => Ok(Self::Context),
            "freshness" => Ok(Self::Freshness),
            "scheme-suite" => Ok(Self::SchemeSuite),
            "algorithm-name" => Ok(Self::AlgorithmName),
            "transcript-mode" => Ok(Self::TranscriptMode),
            _ => Err(AttributesError::InvalidAttributeName(s.to_string()).into()),
        }
    }
}

impl fmt::Display for AttrId {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_code_round_trip() {
        for code in 0x00u8..=0x0B {
            let id = AttrId::try_from(code).unwrap();
            assert_eq!(id.code(), code);
            assert_eq!(u8::from(id), code);
        }
    }

    #[test]
    fn test_invalid_code_rejected() {
        for code in [0x0C, 0x7F, 0xFF] {
            let err = AttrId::try_from(code).unwrap_err();
            assert!(matches!(
                err,
                Error::Attributes(AttributesError::InvalidAttributeValue(_))
            ));
            assert_eq!(err.kind(), "Attributes");
        }
    }

    #[test]
    fn test_name_round_trip() {
        for code in 0x00u8..=0x0B {
            let id = AttrId::try_from(code).unwrap();
            let name = id.as_str();
            assert_eq!(AttrId::try_from(name).unwrap(), id);
            assert_eq!(id.to_string(), name);
        }
    }

    #[test]
    fn test_invalid_name_rejected() {
        let err = AttrId::try_from("not-an-attribute").unwrap_err();
        assert!(matches!(
            err,
            Error::Attributes(AttributesError::InvalidAttributeName(_))
        ));
        assert!(AttrId::try_from("Proof-Data").is_err());
    }

    #[test]
    fn test_wire_encoding_is_varuint() {
        use multi_trait::EncodeInto;

        let (id, rest) = AttrId::try_decode_from(&[0x05, 0xAA]).unwrap();
        assert_eq!(id, AttrId::Subject);
        assert_eq!(rest, &[0xAA]);
        // ids encode as the varuint of their code; every id is single-byte
        assert_eq!(
            multi_util::Varuint(0x00u8).encode_into(),
            Vec::from(AttrId::ProofData)
        );
        assert_eq!(
            multi_util::Varuint(0x0Bu8).encode_into(),
            Vec::from(AttrId::TranscriptMode)
        );
    }
}
