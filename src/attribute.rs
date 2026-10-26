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
/// | [`AttrId::ProofRole`] | 0x01 | varuint role id | self-identifying role; the two protocol ids are the evidence kinds |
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
/// | [`AttrId::SeqNo`] | 0x0C | varuint | entry sequence number |
/// | [`AttrId::PrevCid`] | 0x0D | varbytes | canonical binary encoding of the entry's predecessor CID |
/// | [`AttrId::LipmaaCid`] | 0x0E | varbytes | canonical binary encoding of the entry's lipmaa link CID |
/// | [`AttrId::GenesisCid`] | 0x0F | varbytes | canonical binary encoding of the log's genesis entry CID |
/// | [`AttrId::EntryVersion`] | 0x10 | varuint | entry version |
/// | [`AttrId::ProtocolVersion`] | 0x11 | varuint | protocol version |
///
/// The six attributes from 0x0C on are the position attributes: they carry
/// the committed position values the freshness digest derives from (the
/// `PositionContext` fields, with the subject already carried by id 0x05),
/// so the container is self-describing about the log position the proof
/// binds.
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
    /// the entry sequence number of the log position the proof binds
    SeqNo,
    /// the canonical binary encoding of the entry's predecessor CID
    PrevCid,
    /// the canonical binary encoding of the entry's lipmaa link CID, or the
    /// null CID when the position is not a lipmaa position
    LipmaaCid,
    /// the canonical binary encoding of the log's genesis entry CID, or the
    /// null CID for a genesis entry
    GenesisCid,
    /// the entry version of the log position
    EntryVersion,
    /// the protocol version of the log position
    ProtocolVersion,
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
            Self::SeqNo => "seq-no",
            Self::PrevCid => "prev-cid",
            Self::LipmaaCid => "lipmaa-cid",
            Self::GenesisCid => "genesis-cid",
            Self::EntryVersion => "entry-version",
            Self::ProtocolVersion => "protocol-version",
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
            0x0C => Ok(Self::SeqNo),
            0x0D => Ok(Self::PrevCid),
            0x0E => Ok(Self::LipmaaCid),
            0x0F => Ok(Self::GenesisCid),
            0x10 => Ok(Self::EntryVersion),
            0x11 => Ok(Self::ProtocolVersion),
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
    /// [`std::fmt::Display`] yield the canonical lowercase form and nothing else is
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
            "seq-no" => Ok(Self::SeqNo),
            "prev-cid" => Ok(Self::PrevCid),
            "lipmaa-cid" => Ok(Self::LipmaaCid),
            "genesis-cid" => Ok(Self::GenesisCid),
            "entry-version" => Ok(Self::EntryVersion),
            "protocol-version" => Ok(Self::ProtocolVersion),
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
        for code in 0x00u8..=0x11 {
            let id = AttrId::try_from(code).unwrap();
            assert_eq!(id.code(), code);
            assert_eq!(u8::from(id), code);
        }
    }

    #[test]
    fn test_invalid_code_rejected() {
        for code in [0x12, 0x7F, 0xFF] {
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
        for code in 0x00u8..=0x11 {
            let id = AttrId::try_from(code).unwrap();
            let name = id.as_str();
            assert_eq!(AttrId::try_from(name).unwrap(), id);
            assert_eq!(id.to_string(), name);
        }
    }

    #[test]
    fn test_position_attributes_sort_above_the_statement_facts() {
        // the six position attributes carry the ids 0x0C to 0x11 and sort
        // after every statement fact, so an attribute set that carries both
        // serializes in one canonical order
        let position = [
            AttrId::SeqNo,
            AttrId::PrevCid,
            AttrId::LipmaaCid,
            AttrId::GenesisCid,
            AttrId::EntryVersion,
            AttrId::ProtocolVersion,
        ];
        assert_eq!(position[0].code(), 0x0C);
        assert_eq!(position[5].code(), 0x11);
        for pair in position.windows(2) {
            assert!(pair[0] < pair[1], "{} must sort below {}", pair[0], pair[1]);
        }
        for statement_fact in [
            AttrId::ProofData,
            AttrId::ProofRole,
            AttrId::Freshness,
            AttrId::TranscriptMode,
        ] {
            for attr in position {
                assert!(statement_fact < attr);
            }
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
