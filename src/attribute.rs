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
/// | [`AttrId::RoleName`] | 0x02 | varbytes UTF-8 | site-local deployment role name |
/// | [`AttrId::KeyAlgorithm`] | 0x03 | varuint codec | key codec of the proven public key |
/// | [`AttrId::PublicKey`] | 0x04 | varbytes | canonical `Multikey` wire bytes |
/// | [`AttrId::Subject`] | 0x05 | varbytes | identity octets of the subject |
/// | [`AttrId::KeyPurpose`] | 0x06 | varuint | key purpose: 0 signing, 1 key agreement, 2 key encapsulation, 3 encryption |
/// | [`AttrId::Context`] | 0x07 | varbytes | application context, e.g. a publication path |
/// | [`AttrId::Freshness`] | 0x08 | 32 raw octets | position-derived freshness digest |
/// | [`AttrId::SchemeSuite`] | 0x09 | varbytes ASCII | registered scheme-suite string |
/// | [`AttrId::AlgorithmName`] | 0x0a | varbytes UTF-8 | site-local proof-system name |
/// | [`AttrId::SpongeMode`] | 0x0b | varuint | sponge mode: 0 Keccak default, 1 Shake256 fips |
/// | [`AttrId::SeqNo`] | 0x0c | varuint | entry sequence number |
/// | [`AttrId::PrevLink`] | 0x0d | varbytes | canonical multihash encoding of the predecessor link |
/// | [`AttrId::LipmaaLink`] | 0x0e | varbytes | canonical multihash encoding of the lipmaa link |
/// | [`AttrId::GenesisLink`] | 0x0f | varbytes | canonical multihash encoding of the genesis-entry link |
/// | [`AttrId::EntryVersion`] | 0x10 | varuint | entry version |
/// | [`AttrId::ProtocolVersion`] | 0x11 | varuint | protocol version |
///
/// The six attributes from 0x0c on are the position attributes: they carry
/// the committed position values the freshness derivation derives from (the
/// `PositionContext` fields, with the subject already carried by id 0x05),
/// so the container is self-describing about the log position the proof
/// binds. The retired `proof-data` code 0x00 and `proof-role` code 0x01
/// are undefined codes: the proof material moved into the family payload
/// and the proof role moved into the container header, so a statement that
/// carries either code rejects at decode.
///
/// [`Varbytes`]: multi_util::Varbytes
#[repr(u8)]
#[derive(Clone, Copy, Debug, Hash, Ord, PartialOrd, PartialEq, Eq)]
pub enum AttrId {
    /// the site-local role name, valid UTF-8
    RoleName = 0x02,
    /// the key codec of the proven public key, as the varuint codec encoding
    KeyAlgorithm = 0x03,
    /// the canonical `Multikey` wire bytes of the proven public key
    PublicKey = 0x04,
    /// the identity bytes of the subject the proof speaks for
    Subject = 0x05,
    /// the purpose of the proven key: 0 signing, 1 dh, 2 kem, 3 encryption
    KeyPurpose = 0x06,
    /// the application context, e.g. a publication path
    Context = 0x07,
    /// the position-derived freshness digest, exactly 32 raw bytes
    Freshness = 0x08,
    /// the registry-registered scheme-suite string, lowercase ASCII
    SchemeSuite = 0x09,
    /// the site-local proof-system name, valid UTF-8; required with a
    /// site-local family
    AlgorithmName = 0x0A,
    /// the statement sponge mode: 0 Keccak default, 1 Shake256 fips
    SpongeMode = 0x0B,
    /// the entry sequence number of the log position the proof binds
    SeqNo = 0x0C,
    /// the canonical multihash encoding of the entry's predecessor link
    PrevLink = 0x0D,
    /// the canonical multihash encoding of the entry's lipmaa link, or the
    /// null link when the position is not a lipmaa position
    LipmaaLink = 0x0E,
    /// the canonical multihash encoding of the log's genesis entry link, or
    /// the null link for a genesis entry
    GenesisLink = 0x0F,
    /// the entry version of the log position
    EntryVersion = 0x10,
    /// the protocol version of the log position
    ProtocolVersion = 0x11,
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
            Self::RoleName => "role-name",
            Self::KeyAlgorithm => "key-algorithm",
            Self::PublicKey => "public-key",
            Self::Subject => "subject",
            Self::KeyPurpose => "key-purpose",
            Self::Context => "context",
            Self::Freshness => "freshness",
            Self::SchemeSuite => "scheme-suite",
            Self::AlgorithmName => "algorithm-name",
            Self::SpongeMode => "sponge-mode",
            Self::SeqNo => "seq-no",
            Self::PrevLink => "prev-link",
            Self::LipmaaLink => "lipmaa-link",
            Self::GenesisLink => "genesis-link",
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
            0x02 => Ok(Self::RoleName),
            0x03 => Ok(Self::KeyAlgorithm),
            0x04 => Ok(Self::PublicKey),
            0x05 => Ok(Self::Subject),
            0x06 => Ok(Self::KeyPurpose),
            0x07 => Ok(Self::Context),
            0x08 => Ok(Self::Freshness),
            0x09 => Ok(Self::SchemeSuite),
            0x0A => Ok(Self::AlgorithmName),
            0x0B => Ok(Self::SpongeMode),
            0x0C => Ok(Self::SeqNo),
            0x0D => Ok(Self::PrevLink),
            0x0E => Ok(Self::LipmaaLink),
            0x0F => Ok(Self::GenesisLink),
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
            "role-name" => Ok(Self::RoleName),
            "key-algorithm" => Ok(Self::KeyAlgorithm),
            "public-key" => Ok(Self::PublicKey),
            "subject" => Ok(Self::Subject),
            "key-purpose" => Ok(Self::KeyPurpose),
            "context" => Ok(Self::Context),
            "freshness" => Ok(Self::Freshness),
            "scheme-suite" => Ok(Self::SchemeSuite),
            "algorithm-name" => Ok(Self::AlgorithmName),
            "sponge-mode" => Ok(Self::SpongeMode),
            "seq-no" => Ok(Self::SeqNo),
            "prev-link" => Ok(Self::PrevLink),
            "lipmaa-link" => Ok(Self::LipmaaLink),
            "genesis-link" => Ok(Self::GenesisLink),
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
        for code in 0x02u8..=0x11 {
            let id = AttrId::try_from(code).unwrap();
            assert_eq!(id.code(), code);
            assert_eq!(u8::from(id), code);
        }
    }

    #[test]
    fn test_retired_codes_reject() {
        // the retired proof-data 0x00 and proof-role 0x01 codes are
        // undefined: every statement that carries them rejects
        for code in [0x00u8, 0x01] {
            let err = AttrId::try_from(code).unwrap_err();
            assert!(matches!(
                err,
                Error::Attributes(AttributesError::InvalidAttributeValue(_))
            ));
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
        for code in 0x02u8..=0x11 {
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
            AttrId::PrevLink,
            AttrId::LipmaaLink,
            AttrId::GenesisLink,
            AttrId::EntryVersion,
            AttrId::ProtocolVersion,
        ];
        assert_eq!(position[0].code(), 0x0C);
        assert_eq!(position[5].code(), 0x11);
        for pair in position.windows(2) {
            assert!(pair[0] < pair[1], "{} must sort below {}", pair[0], pair[1]);
        }
        for statement_fact in [AttrId::RoleName, AttrId::Freshness, AttrId::SpongeMode] {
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
        assert!(AttrId::try_from("Role-Name").is_err());
        // the retired attribute names are undefined names, too
        assert!(AttrId::try_from("proof-data").is_err());
        assert!(AttrId::try_from("proof-role").is_err());
        assert!(AttrId::try_from("prev-cid").is_err());
    }

    #[test]
    fn test_wire_encoding_is_varuint() {
        use multi_trait::EncodeInto;

        let (id, rest) = AttrId::try_decode_from(&[0x05, 0xAA]).unwrap();
        assert_eq!(id, AttrId::Subject);
        assert_eq!(rest, &[0xAA]);
        // ids encode as the varuint of their code; every id is single-byte
        assert_eq!(
            multi_util::Varuint(0x02u8).encode_into(),
            Vec::from(AttrId::RoleName)
        );
        assert_eq!(
            multi_util::Varuint(0x0Bu8).encode_into(),
            Vec::from(AttrId::SpongeMode)
        );
    }
}
