// SPDX-License-Identifier: Apache-2.0

//! The versioned envelopes of the `multiproof` schema: one enum with one variant per schema version.

use ::vbare::{Bytes, DecodeError, DecodeErrorKind, EncodeError, Sink, Versioned, Wire};

use super::multiproof_v1;

/// The length of the little-endian version header of the sealed framing.
const HEADER_LEN: usize = 2;

/// The top-level `multiproof` value, at one schema version.
///
/// The value is the container of one Multiproof, as the `v1.bare` schema
/// writes it: [`multiproof_v1::Multiproof`] carries the purpose and the
/// family, the public values, and the two transcripts. The sealed framing
/// and its rejection rules come from the [`Versioned`] trait.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MultiproofVersioned {
    /// The container, as the `v1.bare` schema writes it.
    V1(multiproof_v1::Multiproof),
}

impl Versioned for MultiproofVersioned {
    type Latest = multiproof_v1::Multiproof;

    /// The newest schema version, `v1.bare`.
    const LATEST: u16 = 1;

    fn wrap_latest(latest: Self::Latest) -> Self {
        Self::V1(latest)
    }

    fn unwrap_latest(self) -> anyhow::Result<Self::Latest> {
        match self {
            Self::V1(multiproof) => Ok(multiproof),
        }
    }

    /// Nothing precedes version 1, so no older body decodes.
    fn decode_version(version: u16, _body: Bytes) -> Result<Self, DecodeError> {
        Err(DecodeError::with_detail(
            DecodeErrorKind::UnsupportedVersion,
            0,
            format!("version {version}, latest is {}", Self::LATEST),
        ))
    }

    /// Nothing precedes version 1, so no older body encodes.
    fn encode_version<S: Sink>(&self, version: u16, _out: &mut S) -> Result<(), EncodeError> {
        Err(EncodeError::UnsupportedVersion(version))
    }

    /// Decodes a body at `version`, with no header.
    fn decode_body(body: Bytes, version: u16) -> Result<Self::Latest, DecodeError> {
        if version != Self::LATEST {
            return Err(DecodeError::with_detail(
                DecodeErrorKind::UnsupportedVersion,
                0,
                format!("version {version}, latest is {}", Self::LATEST),
            ));
        }
        vbare::decode::<multiproof_v1::MultiproofWire>(&body)
    }

    /// Encodes the value at `version`, with no header.
    fn encode_body<S: Sink>(
        value: &Self::Latest,
        version: u16,
        out: &mut S,
    ) -> Result<(), EncodeError> {
        if version != Self::LATEST {
            return Err(EncodeError::UnsupportedVersion(version));
        }
        <multiproof_v1::MultiproofWire as Wire>::encode(value, out);
        Ok(())
    }

    /// Writes the version header and the value at `version`.
    fn seal<S: Sink>(value: &Self::Latest, version: u16, out: &mut S) -> Result<(), EncodeError> {
        if version != Self::LATEST {
            return Err(EncodeError::UnsupportedVersion(version));
        }
        out.put_u16_le(version);
        <multiproof_v1::MultiproofWire as Wire>::encode(value, out);
        Ok(())
    }

    /// The exact length of the sealed form of `value` at the latest version: the header plus the
    /// body.
    fn sealed_len(value: &Self::Latest) -> usize {
        HEADER_LEN + <multiproof_v1::MultiproofWire as Wire>::encoded_len(value)
    }
}
