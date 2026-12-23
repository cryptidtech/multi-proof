// SPDX-License-Identifier: Apache-2.0

//! The digest transcript: one state, one absorb operation, and one
//! squeeze operation. Each operation is one computation of the hash
//! function, except the squeeze, which is two.
//!
//! The construction: a transcript has one state `S` of 64 bytes, and
//! three operations change it. `INITIALIZE` hashes `0x00 || BE64(len(
//! domain)) || domain` into the state. `ABSORB(label, data)` hashes
//! `0x01 || S || BE64(len(label)) || label || BE64(len(data)) || data`
//! into the state. `SQUEEZE(label)` hashes `0x02 || S || BE64(len(label))
//! || label` into `Z`, hashes `0x03 || S || Z` into the state, and
//! returns `Z`. `BE64` encodes a length as one big-endian 64-bit value.
//!
//! Each operation is one complete digest, except the squeeze, which is
//! two: one for the challenge and one for the next state. No function
//! returns a part of a digest, and no function returns more bytes than
//! one digest.

use core::marker::PhantomData;

use crate::UnsupportedHash;
use digest::{Digest, Output, typenum};
use multi_codec::Codec;
use typenum::Same;
use typenum::consts::U64;

/// The codec for SHA2-512 in the multicodec table: the row `sha2-512`
/// with the code `0x13`.
pub const SHA2_512_SIGIL: Codec = Codec::Sha2512;

/// The codec for SHA3-512 in the multicodec table: the row `sha3-512`
/// with the code `0x14`.
pub const SHA3_512_SIGIL: Codec = Codec::Sha3512;

/// The codec for BLAKE2b-512 in the multicodec table: the row
/// `blake2b-512` with the code `0xb240`.
pub const BLAKE2B_512_SIGIL: Codec = Codec::Blake2B512;

/// the big-endian 64-bit framing of a byte length
///
/// The frame saturates, because one transcript operand longer than
/// `u64::MAX` has no sane framing and no supported target can hash it.
fn be64(len: usize) -> [u8; 8] {
    u64::try_from(len).unwrap_or(u64::MAX).to_be_bytes()
}

/// A transcript over one digest function with an output of 64 bytes.
///
/// The state and each squeeze result are 64 bytes. The bound
/// `D::OutputSize: Same<U64>` rejects each digest with a different
/// output length, for example SHA2-256 and BLAKE3.
///
/// One transcript per protocol run. The transcript is a single-owner
/// object and is not `Clone`: two transcribers running from one
/// mid-protocol copy would derive identical challenge streams, which is
/// challenge reuse.
///
/// # Examples
///
/// ```
/// use multi_sponge::{AnyTranscript, SHA2_512_SIGIL};
///
/// let mut transcript = AnyTranscript::from_codec(
///     SHA2_512_SIGIL,
///     b"multiproof-example",
/// )
/// .unwrap();
/// transcript.absorb(b"protocol", b"multiproof-example");
/// let challenge = transcript.squeeze(b"mpcith-seed");
/// assert_eq!(challenge.len(), 64);
/// ```
///
/// A digest with a 32-byte output does not satisfy the bound:
///
/// ```compile_fail
/// use multi_sponge::DigestTranscript;
///
/// let _ = DigestTranscript::<sha2::Sha256>::new(b"domain");
/// ```
#[derive(Debug)]
pub struct DigestTranscript<D>
where
    D: Digest,
    D::OutputSize: Same<U64>,
{
    state: Output<D>,
    hash: PhantomData<D>,
}

impl<D> DigestTranscript<D>
where
    D: Digest,
    D::OutputSize: Same<U64>,
{
    /// A transcript for one protocol domain.
    ///
    /// The domain separates one protocol from another: the same absorb
    /// history over two domains derives different challenge bytes.
    #[must_use]
    pub fn new(domain: &[u8]) -> Self {
        let mut hasher = D::new();
        hasher.update([0x00]);
        hasher.update(be64(domain.len()));
        hasher.update(domain);
        let state = hasher.finalize();
        Self {
            state,
            hash: PhantomData,
        }
    }

    /// Absorb labeled statement data.
    ///
    /// The label separates the data streams of a statement from each
    /// other. Reuse of a label with different data is ordinary sequence
    /// flow, not an error.
    pub fn absorb(&mut self, label: &[u8], data: &[u8]) {
        let mut hasher = D::new();
        hasher.update([0x01]);
        hasher.update(self.state.as_slice());
        hasher.update(be64(label.len()));
        hasher.update(label);
        hasher.update(be64(data.len()));
        hasher.update(data);
        self.state = hasher.finalize();
    }

    /// Derive the challenge bytes under one label.
    ///
    /// One squeeze is two computations of the digest function: one for
    /// the challenge, and one for the state after the challenge. A
    /// second squeeze with no absorb between gives a different challenge
    /// from the first.
    pub fn squeeze(&mut self, label: &[u8]) -> Output<D> {
        let mut hasher = D::new();
        hasher.update([0x02]);
        hasher.update(self.state.as_slice());
        hasher.update(be64(label.len()));
        hasher.update(label);
        let challenge = hasher.finalize();
        let mut next = D::new();
        next.update([0x03]);
        next.update(self.state.as_slice());
        next.update(challenge.as_slice());
        self.state = next.finalize();
        challenge
    }
}

/// The default digest transcript: a [`DigestTranscript`] of SHA2-512.
pub type Sha512Transcript = DigestTranscript<sha2::Sha512>;

/// A [`DigestTranscript`] of one hash function that a codec selects.
///
/// The codec is [`multi_codec::Codec`]: [`SHA2_512_SIGIL`] names
/// SHA2-512, [`SHA3_512_SIGIL`] names SHA3-512 behind the `sha3`
/// feature, and [`BLAKE2B_512_SIGIL`] names BLAKE2b-512 behind the
/// `blake2` feature. Each other codec gives [`UnsupportedHash`]; a
/// build without a feature receives the same codec and still rejects
/// it.
///
/// # Examples
///
/// ```
/// use multi_codec::Codec;
/// use multi_sponge::{AnyTranscript, UnsupportedHash};
///
/// // SHA2-256 has a 32-byte output and cannot hold a transcript state.
/// assert!(matches!(
///     AnyTranscript::from_codec(Codec::Sha2256, b"domain"),
///     Err(UnsupportedHash { .. })
/// ));
/// // BLAKE3 has a 32-byte output as well.
/// assert!(matches!(
///     AnyTranscript::from_codec(Codec::Blake3, b"domain"),
///     Err(UnsupportedHash { .. })
/// ));
/// ```
#[derive(Debug)]
#[non_exhaustive]
pub enum AnyTranscript {
    /// the SHA2-512 transcript
    Sha512(DigestTranscript<sha2::Sha512>),
    /// the SHA3-512 transcript, behind the `sha3` feature
    #[cfg(feature = "sha3")]
    Sha3_512(DigestTranscript<sha3::Sha3_512>),
    /// the BLAKE2b-512 transcript, behind the `blake2` feature
    #[cfg(feature = "blake2")]
    Blake2b512(DigestTranscript<blake2::Blake2b<U64>>),
}

impl AnyTranscript {
    /// A transcript over the hash function the codec names.
    ///
    /// # Errors
    ///
    /// Returns [`UnsupportedHash`] for a codec that names a function
    /// with an output other than 64 bytes, or a function this build
    /// does not compile with.
    pub fn from_codec(codec: Codec, domain: &[u8]) -> Result<Self, UnsupportedHash> {
        match codec {
            SHA2_512_SIGIL => Ok(Self::Sha512(DigestTranscript::new(domain))),
            #[cfg(feature = "sha3")]
            SHA3_512_SIGIL => Ok(Self::Sha3_512(DigestTranscript::new(domain))),
            #[cfg(feature = "blake2")]
            BLAKE2B_512_SIGIL => Ok(Self::Blake2b512(DigestTranscript::new(domain))),
            _ => Err(UnsupportedHash),
        }
    }

    /// Absorb labeled statement data into the transcript.
    pub fn absorb(&mut self, label: &[u8], data: &[u8]) {
        match self {
            Self::Sha512(transcript) => transcript.absorb(label, data),
            #[cfg(feature = "sha3")]
            Self::Sha3_512(transcript) => transcript.absorb(label, data),
            #[cfg(feature = "blake2")]
            Self::Blake2b512(transcript) => transcript.absorb(label, data),
        }
    }

    /// Derive the 64 challenge bytes under one label.
    pub fn squeeze(&mut self, label: &[u8]) -> [u8; 64] {
        match self {
            Self::Sha512(transcript) => transcript.squeeze(label).0,
            #[cfg(feature = "sha3")]
            Self::Sha3_512(transcript) => transcript.squeeze(label).0,
            #[cfg(feature = "blake2")]
            Self::Blake2b512(transcript) => transcript.squeeze(label).0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AnyTranscript, BLAKE2B_512_SIGIL, SHA2_512_SIGIL, SHA3_512_SIGIL, UnsupportedHash,
    };
    use multi_codec::Codec;

    /// the codec table: the three supported values and two values that
    /// name functions with a 32-byte output
    #[test]
    fn test_sigil_constants() {
        assert_eq!(u64::from(SHA2_512_SIGIL), 0x13);
        assert_eq!(u64::from(SHA3_512_SIGIL), 0x14);
        assert_eq!(u64::from(BLAKE2B_512_SIGIL), 0xb240);
        for (name, codec) in [
            ("sha2-512", SHA2_512_SIGIL),
            ("sha3-512", SHA3_512_SIGIL),
            ("blake2b-512", BLAKE2B_512_SIGIL),
        ] {
            assert!(
                matches!(Codec::try_from(name), Ok(found) if found == codec),
                "the codec of {name}"
            );
        }
        assert!(matches!(
            AnyTranscript::from_codec(Codec::Sha2256, b"domain"),
            Err(UnsupportedHash { .. })
        ));
        assert!(matches!(
            AnyTranscript::from_codec(Codec::Blake3, b"domain"),
            Err(UnsupportedHash { .. })
        ));
        // a code outside the table names nothing and gives the
        // structured multi-codec error, so only table codes reach the
        // codec selection
        assert!(matches!(
            Codec::try_from(0x0bad_u64),
            Err(multi_codec::Error::InvalidValue { code: 0x0bad })
        ));
    }

    /// the `pqc` profile pins the codec list: the build accepts exactly
    /// the 512-bit codecs, and no sub-512-bit codec and no multi-hash
    /// `pqc` codec of a smaller digest joins the list, because a
    /// transcript digest is 64 bytes
    #[cfg(feature = "pqc")]
    #[test]
    fn test_pqc_pins_the_supported_codec_list() {
        let accepted = [
            Codec::Sha2512,
            #[cfg(feature = "sha3")]
            Codec::Sha3512,
            #[cfg(feature = "blake2")]
            Codec::Blake2B512,
        ];
        for codec in accepted {
            assert!(
                AnyTranscript::from_codec(codec, b"pqc").is_ok(),
                "the 512-bit codec accepts under the profile"
            );
        }
        for (name, codec) in [
            ("sha2-256", Codec::Sha2256),
            ("sha3-384", Codec::Sha3384),
            ("blake3", Codec::Blake3),
            ("shake256", Codec::Shake256),
        ] {
            assert!(
                matches!(
                    AnyTranscript::from_codec(codec, b"pqc"),
                    Err(UnsupportedHash)
                ),
                "{name} still rejects under the profile"
            );
        }
    }
}
