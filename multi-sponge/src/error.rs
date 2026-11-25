// SPDX-License-Identifier: Apache-2.0

use multi_codec::Codec;

/// errors created by this library
#[must_use]
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// the requested checkpoint hash codec is not a recognized multihash
    /// hash codec
    #[error("unsupported checkpoint hash codec: {0}")]
    UnsupportedHash(Codec),
    /// the requested challenge output exceeds the challenge size maximum
    #[error("challenge of {requested} bytes exceeds maximum {max}")]
    ChallengeTooLarge {
        /// number of challenge bytes requested
        requested: usize,
        /// configured maximum challenge size
        max: usize,
    },
    /// transcript mode value outside the known encodings
    #[error("unknown transcript mode value: {0}")]
    UnknownMode(u8),
    /// multihash builder error
    #[error(transparent)]
    Multihash(#[from] multi_hash::Error),
}

impl Error {
    /// get the error kind as a string
    #[must_use]
    pub const fn kind(&self) -> &str {
        match self {
            Self::UnsupportedHash(_) => "UnsupportedHash",
            Self::ChallengeTooLarge { .. } => "ChallengeTooLarge",
            Self::UnknownMode(_) => "UnknownMode",
            Self::Multihash(_) => "Multihash",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Error;
    use multi_codec::Codec;

    #[test]
    fn test_error_kind() {
        let err = Error::UnsupportedHash(Codec::Identity);
        assert_eq!(err.kind(), "UnsupportedHash");
        let err = Error::UnknownMode(2);
        assert_eq!(err.kind(), "UnknownMode");
    }

    #[test]
    fn test_error_display() {
        let err = Error::UnknownMode(2);
        assert_ne!(err.to_string(), "");
    }

    #[test]
    fn test_error_send_sync() {
        fn assert_send<T: Send>() {}
        fn assert_sync<T: Sync>() {}

        assert_send::<Error>();
        assert_sync::<Error>();
    }
}
