// SPDX-License-Identifier: Apache-2.0

use crate::Error;
use crate::sponge::{DELIM_KECCAK, DELIM_SHAKE};

/// transcript sponge mode
///
/// Encodes the sponge discipline the transcript runs under, so a protocol
/// can bind proofs to the mode they were built in. `Keccak` is the default
/// mode: a Keccak-f1600 duplex with the legacy Keccak domain separation
/// byte, not a FIPS approved primitive. `Shake256` is the FIPS 202 approved
/// extendable-output function and becomes the active mode of a build with
/// the `fips` feature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum TranscriptMode {
    /// Keccak-f1600 duplex, the default mode
    Keccak = 0,
    /// FIPS 202 SHAKE256 duplex, the active mode under the `fips` feature
    Shake256 = 1,
}

impl TranscriptMode {
    /// the transcript mode this build of the crate runs
    ///
    /// [`Self::Keccak`] without the `fips` feature, [`Self::Shake256`] with
    /// it. Challenge and checkpoint values differ between modes, so a
    /// transcript history replayed under the other mode derives different
    /// bytes and a proof built in one mode rejects in the other.
    #[cfg(not(feature = "fips"))]
    /// the transcript mode of a default build
    pub const ACTIVE: Self = Self::Keccak;

    #[cfg(feature = "fips")]
    /// the transcript mode of a `fips` build
    pub const ACTIVE: Self = Self::Shake256;

    /// wire encoding of the mode for protocol binding
    ///
    /// The value carries as transcribed protocol data (a `Varuint`
    /// attribute value in the multiproof statement), not as a new
    /// multicodec row: the multicodec table has no legacy-Keccak codec and
    /// the transcript duplex is crate-internal under both modes.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// padding domain separation byte of the mode
    pub(crate) const fn delim(self) -> u8 {
        match self {
            Self::Keccak => DELIM_KECCAK,
            Self::Shake256 => DELIM_SHAKE,
        }
    }
}

impl TryFrom<u8> for TranscriptMode {
    type Error = Error;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Keccak),
            1 => Ok(Self::Shake256),
            _ => Err(Error::UnknownMode(value)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::TranscriptMode;
    use crate::Error;

    #[test]
    fn test_mode_values() {
        assert_eq!(TranscriptMode::Keccak.as_u8(), 0);
        assert_eq!(TranscriptMode::Shake256.as_u8(), 1);
    }

    #[test]
    fn test_mode_round_trip() {
        assert_eq!(TranscriptMode::try_from(0).unwrap(), TranscriptMode::Keccak);
        assert_eq!(
            TranscriptMode::try_from(1).unwrap(),
            TranscriptMode::Shake256
        );
    }

    #[test]
    fn test_mode_unknown_value() {
        let err = TranscriptMode::try_from(2).unwrap_err();
        assert!(matches!(err, Error::UnknownMode(2)));
        assert_eq!(err.kind(), "UnknownMode");
    }

    #[test]
    fn test_active_mode_matches_feature() {
        #[cfg(feature = "fips")]
        assert_eq!(TranscriptMode::ACTIVE, TranscriptMode::Shake256);
        #[cfg(not(feature = "fips"))]
        assert_eq!(TranscriptMode::ACTIVE, TranscriptMode::Keccak);
    }
}
