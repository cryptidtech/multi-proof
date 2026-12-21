// SPDX-License-Identifier: Apache-2.0

//! The versioned envelopes of the `transcript` schema: one enum with one variant per schema version.

use ::vbare::{Bytes, DecodeError, DecodeErrorKind, EncodeError, Sink, Versioned, Wire};

use super::transcript_v1;

/// The length of the little-endian version header of the sealed framing.
const HEADER_LEN: usize = 2;

/// The top-level `transcript` value, at one schema version.
///
/// The value is the instruction list of one Multiproof, as the `v1.bare`
/// schema writes it: [`transcript_v1::Transcript`] holds the instruction
/// list in its `instructions` field. The sealed framing and its rejection
/// rules come from the [`Versioned`] trait.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TranscriptVersioned {
    /// The transcript, as the `v1.bare` schema writes it.
    V1(transcript_v1::Transcript),
}

impl Versioned for TranscriptVersioned {
    type Latest = transcript_v1::Transcript;

    /// The newest schema version, `v1.bare`.
    const LATEST: u16 = 1;

    fn wrap_latest(latest: Self::Latest) -> Self {
        Self::V1(latest)
    }

    fn unwrap_latest(self) -> anyhow::Result<Self::Latest> {
        match self {
            Self::V1(transcript) => Ok(transcript),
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
        vbare::decode::<transcript_v1::TranscriptWire>(&body)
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
        <transcript_v1::TranscriptWire as Wire>::encode(value, out);
        Ok(())
    }

    /// Writes the version header and the value at `version`.
    fn seal<S: Sink>(value: &Self::Latest, version: u16, out: &mut S) -> Result<(), EncodeError> {
        if version != Self::LATEST {
            return Err(EncodeError::UnsupportedVersion(version));
        }
        out.put_u16_le(version);
        <transcript_v1::TranscriptWire as Wire>::encode(value, out);
        Ok(())
    }

    /// The exact length of the sealed form of `value` at the latest version: the header plus the
    /// body.
    fn sealed_len(value: &Self::Latest) -> usize {
        HEADER_LEN + <transcript_v1::TranscriptWire as Wire>::encoded_len(value)
    }
}
