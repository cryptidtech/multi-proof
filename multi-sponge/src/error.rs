// SPDX-License-Identifier: Apache-2.0

/// errors created by this library
#[must_use]
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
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
}

impl Error {
    /// get the error kind as a string
    #[must_use]
    pub const fn kind(&self) -> &str {
        match self {
            Self::ChallengeTooLarge { .. } => "ChallengeTooLarge",
            Self::UnknownMode(_) => "UnknownMode",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Error;

    #[test]
    fn test_error_kind() {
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
