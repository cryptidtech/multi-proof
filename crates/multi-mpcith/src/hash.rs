// SPDX-License-Identifier: Apache-2.0

//! Blake3 domain separation for engine commitments and Fiat-Shamir values.
//!
//! Every engine hash routes through `multi-hash` with the `Blake3` codec
//! under one of two string domains, each followed by a one-byte purpose
//! tag:
//!
//! - `b"multi-mpcith-commit-v1"` covers commitments: per-party tape seed
//!   commitments, last-party commitments, the per-instance
//!   commitment hashes, the masked-key and broadcast-message commitments,
//!   Merkle fold nodes, and the empty padding slot.
//! - `b"multi-mpcith-fs-v1"` covers Fiat-Shamir and key material: the
//!   secret instance-tree root, tree child seeds, per-party tape
//!   extension, the challenge digest, and the challenge expansion.
//!
//! Within a domain the purpose tag is the first hashed byte, so no two
//! purposes can collide on the same input bytes.
//!
//! Tag budget: commitment purposes occupy `0x00..=0x05` and Fiat-Shamir
//! purposes occupy `0x10..=0x16`. Both ranges leave room for extension.
//!
//! Every multi-hash squeeze of the module carries the engine digest of
//! [`DIGEST_LEN`] octets: 32 in the default build, which every release
//! vector pins byte for byte, and 64 in the `pqc` build, where a
//! `Blake3` squeeze is one 64-octet digest and the squeezes of several
//! digests walk a chain of them. The two profiles share the framing and
//! diverge in the digest fields, so a proof of one profile desyncs a
//! verifier of the other and rejects with the structured framing
//! errors.

use crate::error::Error;
use multi_codec::Codec;

/// string domain of commitment and Merkle fold hashing
const COMMIT_DOMAIN: &[u8] = b"multi-mpcith-commit-v1";

/// string domain of Fiat-Shamir and key-material hashing
const FS_DOMAIN: &[u8] = b"multi-mpcith-fs-v1";

/// empty padding slot of the Cv fold
pub const TAG_EMPTY: u8 = 0x00;
/// commitment to a party tape seed, parties `0..=N-2`
pub const TAG_PARTY_COMMIT: u8 = 0x01;
/// commitment to the last-party tape seed with the auxiliary bits
pub const TAG_LAST_COMMIT: u8 = 0x02;
/// commitment to a masked key and all broadcast messages of one instance
pub const TAG_CV: u8 = 0x03;
/// commitment to the per-party commitments of one instance
pub const TAG_CH: u8 = 0x04;
/// internal node of the Cv fold
pub const TAG_MERKLE: u8 = 0x05;

/// secret instance-tree root derived from the binding inputs and witness
pub const TAG_FS_ROOT: u8 = 0x10;
/// child seed derivation inside the instance tree
pub const TAG_TREE_INSTANCE: u8 = 0x11;
/// child seed derivation inside a party tree
pub const TAG_TREE_PARTY: u8 = 0x12;
/// per-party random tape extension
pub const TAG_TAPE: u8 = 0x13;
/// Fiat-Shamir challenge digest
pub const TAG_FS_H: u8 = 0x14;
/// challenge expansion squeeze
pub const TAG_FS_EXPAND: u8 = 0x15;
/// challenge expansion re-key hash after block exhaustion
pub const TAG_FS_REKEY: u8 = 0x16;

/// digest size of every engine hash output, in bytes
///
/// The default build keeps 32 octets, and every release vector pins
/// those bytes. The `pqc` build keeps the digest behind the same name
/// and doubles it, so every call site carries one digest length.
#[cfg(not(feature = "pqc"))]
pub const DIGEST_LEN: usize = 32;

/// digest size of every engine hash output in the `pqc` build, in bytes
///
/// The `pqc` build squeezes BLAKE3 over 64 octets, the 512-bit digest
/// the family profile fixes, and the squeezes of several digests walk
/// the re-hash chain of [`fs_squeeze`].
#[cfg(feature = "pqc")]
pub const DIGEST_LEN: usize = 64;

/// bytes per challenge expansion block
pub const EXPAND_BLOCK: usize = 4096;

/// expansion block budget before the challenge is rejected
///
/// One block answers thousands of draws, so the budget is unreachable for
/// any well-formed challenge. An adversarial digest cannot drive an
/// unbounded expansion: the engine fails closed with a challenge mismatch.
const EXPAND_BLOCK_BUDGET: usize = 1024;

/// blake3 with a string domain, purpose tag, and explicit output length
///
/// In the `pqc` build the caller passes exactly [`DIGEST_LEN`]: the
/// `pqc` rule of multi-hash allows a `Blake3` squeeze only at 48 and 64
/// octets, and the squeezes of several digests go through
/// [`squeeze_stream`].
///
/// # Errors
///
/// Returns [`Error::Multihash`] when the multihash builder rejects the
/// codec or digest length.
fn blake3(domain: &[u8], tag: u8, parts: &[&[u8]], len: usize) -> Result<Vec<u8>, Error> {
    let mut builder = multi_hash::Builder::new(Codec::Blake3)?;
    builder.update(domain);
    builder.update([tag]);
    for part in parts {
        builder.update(part);
    }
    builder.output_len(len);
    Ok(builder.try_build()?.as_ref().to_vec())
}

/// fixed engine digest read from a blake3 output
fn to_digest(out: &[u8]) -> Result<[u8; DIGEST_LEN], Error> {
    <[u8; DIGEST_LEN]>::try_from(out).map_err(|_| {
        Error::from(multi_hash::Error::hash_compute_failed(
            Codec::Blake3,
            format!("commit digest is not exactly {DIGEST_LEN} bytes"),
        ))
    })
}

/// commitment-domain digest over a purpose tag and input parts
///
/// # Errors
///
/// Returns [`Error::Multihash`] when the multihash builder rejects the
/// codec or digest length.
pub fn commit_digest(tag: u8, parts: &[&[u8]]) -> Result<[u8; DIGEST_LEN], Error> {
    to_digest(&blake3(COMMIT_DOMAIN, tag, parts, DIGEST_LEN)?)
}

/// Fiat-Shamir domain digest over a purpose tag and input parts
///
/// # Errors
///
/// Returns [`Error::Multihash`] when the multihash builder rejects the
/// codec or digest length.
pub fn fs_digest(tag: u8, parts: &[&[u8]]) -> Result<[u8; DIGEST_LEN], Error> {
    to_digest(&blake3(FS_DOMAIN, tag, parts, DIGEST_LEN)?)
}

/// Fiat-Shamir domain squeeze of `len` bytes over a purpose tag and parts
///
/// # Errors
///
/// Returns [`Error::Multihash`] when the multihash builder rejects the
/// codec or output length.
pub fn fs_squeeze(tag: u8, parts: &[&[u8]], len: usize) -> Result<Vec<u8>, Error> {
    if len == 0 {
        return Ok(Vec::new());
    }
    squeeze_stream(FS_DOMAIN, tag, parts, len)
}

/// the stream squeeze of one purpose tag over one domain
///
/// The default build squeezes `len` bytes from one multi-hash call. The
/// `pqc` build squeezes exactly [`DIGEST_LEN`] octets per multi-hash
/// call, because its `Blake3` squeeze accepts only 48 and 64 octets:
/// the first block hashes the parts alone and walks the same tag over
/// the parts and the previous block for every block after the first,
/// and the chain truncates at `len`.
///
/// # Errors
///
/// Returns [`Error::Multihash`] when the multihash builder rejects the
/// codec, digest length, or output length.
#[cfg(not(feature = "pqc"))]
fn squeeze_stream(domain: &[u8], tag: u8, parts: &[&[u8]], len: usize) -> Result<Vec<u8>, Error> {
    blake3(domain, tag, parts, len)
}

/// the stream squeeze over one 64-octet digest per multi-hash call
///
/// The cap matches the output cap of multi-hash, which the non-`pqc`
/// path reaches through the builder itself, so the profiles reject one
/// squeeze length the same way.
///
/// # Errors
///
/// Returns [`Error::Multihash`] when the multihash builder rejects the
/// codec, digest length, or output length.
#[cfg(feature = "pqc")]
fn squeeze_stream(domain: &[u8], tag: u8, parts: &[&[u8]], len: usize) -> Result<Vec<u8>, Error> {
    if len > multi_hash::MAX_HASH_LENGTH {
        return Err(Error::from(multi_hash::Error::output_len_invalid(
            Codec::Blake3,
            len,
            multi_hash::MAX_HASH_LENGTH,
        )));
    }
    let mut out = Vec::with_capacity(len);
    let mut block = blake3(domain, tag, parts, DIGEST_LEN)?;
    let mut remaining = len;
    loop {
        let take = remaining.min(DIGEST_LEN);
        out.extend_from_slice(&block[..take]);
        remaining -= take;
        if remaining == 0 {
            return Ok(out);
        }
        // one chain step over the same domain and tag: the parts and
        // the previous block, concatenated because multi-hash streams
        // its parts without separators
        let mut chain = Vec::with_capacity(
            parts
                .iter()
                .map(|part| part.len())
                .sum::<usize>()
                .saturating_add(DIGEST_LEN),
        );
        for part in parts {
            chain.extend_from_slice(part);
        }
        chain.extend_from_slice(&block);
        block = blake3(domain, tag, &[&chain], DIGEST_LEN)?;
    }
}

/// deterministic draw sequence behind the instance and party challenges
///
/// The Fiat-Shamir digest expands to a byte stream in fixed order:
/// the first block squeezes the digest under the expansion tag, and every
/// later block re-keys through the re-key tag over the previous key. The
/// checked-instance list draws two-byte little-endian values and the
/// opened-party list one-byte values, so the stream is consumed in one
/// shared order by both proof sides.
pub struct ChallengeExpander {
    key: [u8; DIGEST_LEN],
    first: bool,
    buf: Vec<u8>,
    pos: usize,
    blocks: usize,
}

impl ChallengeExpander {
    /// an expander seeded by the Fiat-Shamir challenge digest
    #[must_use]
    pub(crate) const fn new(h: [u8; DIGEST_LEN]) -> Self {
        Self {
            key: h,
            first: true,
            buf: Vec::new(),
            pos: 0,
            blocks: 0,
        }
    }

    fn refill(&mut self) -> Result<(), Error> {
        if self.blocks >= EXPAND_BLOCK_BUDGET {
            return Err(Error::ChallengeMismatch(
                "challenge expansion exceeded its draw budget",
            ));
        }
        if !self.first {
            self.key = fs_digest(TAG_FS_REKEY, &[&self.key])?;
        }
        self.first = false;
        self.buf = fs_squeeze(TAG_FS_EXPAND, &[&self.key], EXPAND_BLOCK)?;
        self.pos = 0;
        self.blocks += 1;
        Ok(())
    }

    /// draw the next byte of the expansion stream
    ///
    /// # Errors
    ///
    /// Returns [`Error::ChallengeMismatch`] when the block budget is
    /// exhausted, which no well-formed challenge reaches.
    pub(crate) fn byte(&mut self) -> Result<u8, Error> {
        if self.pos >= self.buf.len() {
            self.refill()?;
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        Ok(b)
    }
}

#[cfg(test)]
mod tests {
    use super::{ChallengeExpander, EXPAND_BLOCK, commit_digest, fs_digest, fs_squeeze};

    #[test]
    fn test_commit_digest_deterministic_and_divergent() {
        let a = commit_digest(0x01, &[b"one", b"two"]).expect("commit digest");
        let b = commit_digest(0x01, &[b"one", b"two"]).expect("commit digest");
        assert_eq!(a, b);
        let c = commit_digest(0x02, &[b"one", b"two"]).expect("commit digest");
        assert_ne!(a, c, "the purpose tag enters the hash stream");
        // multi-hash streams parts without separators, so a split and its
        // concatenation share one digest; every engine call site passes
        // fixed-length fields, so this cannot create part ambiguity
        let d = commit_digest(0x01, &[b"onetwo"]).expect("commit digest");
        assert_eq!(a, d);
    }

    #[test]
    fn test_fs_digest_diverges_from_commit_domain() {
        let a = fs_digest(0x14, &[b"x"]).expect("fs digest");
        let b = commit_digest(0x14, &[b"x"]).expect("commit digest");
        assert_ne!(a, b);
    }

    #[test]
    fn test_fs_squeeze_lengths() {
        let empty = fs_squeeze(0x13, &[b"x"], 0).expect("empty squeeze");
        assert_eq!(empty.len(), 0, "an empty squeeze produces zero bytes");
        let long = fs_squeeze(0x13, &[b"x"], 4 * EXPAND_BLOCK).expect("long squeeze");
        assert_eq!(long.len(), 4 * EXPAND_BLOCK);
        let short = fs_squeeze(0x13, &[b"x"], 7).expect("short squeeze");
        assert_eq!(short.len(), 7);
    }

    #[test]
    fn test_expander_deterministic_and_divergent() {
        let h = fs_digest(0x14, &[b"challenge"]).expect("digest");
        let n = 64;
        let mut left = ChallengeExpander::new(h);
        let mut left_drawn = Vec::with_capacity(n);
        for _ in 0..n {
            left_drawn.push(left.byte().expect("byte"));
        }
        let mut right = ChallengeExpander::new(h);
        for (i, &b) in left_drawn.iter().enumerate() {
            assert_eq!(b, right.byte().expect("byte"), "position {i}");
        }
        let other = fs_digest(0x14, &[b"other"]).expect("digest");
        let mut divergent = ChallengeExpander::new(other);
        let mut other_drawn = Vec::with_capacity(n);
        for _ in 0..n {
            other_drawn.push(divergent.byte().expect("byte"));
        }
        assert_ne!(left_drawn, other_drawn);
    }

    #[test]
    fn test_expander_continues_across_blocks() {
        let h = fs_digest(0x14, &[b"long"]).expect("digest");
        // draw past the first block boundary into the re-keyed block
        let mut expander = ChallengeExpander::new(h);
        let n = EXPAND_BLOCK + 16;
        let mut drawn = Vec::with_capacity(n);
        for _ in 0..n {
            drawn.push(expander.byte().expect("byte"));
        }
        let mut replay = ChallengeExpander::new(h);
        for (i, &b) in drawn.iter().enumerate() {
            assert_eq!(b, replay.byte().expect("replay byte"), "position {i}");
        }
        assert_ne!(&drawn[..16], &drawn[EXPAND_BLOCK..EXPAND_BLOCK + 16]);
    }

    /// the default profile pins the 32-octet engine digest
    #[cfg(not(feature = "pqc"))]
    #[test]
    fn test_default_digest_is_32_octets() {
        let digest = fs_digest(0x14, &[b"chain"]).expect("digest derives");
        assert_eq!(digest.len(), 32);
        let squeezed = fs_squeeze(0x13, &[b"x"], 100).expect("squeeze derives");
        assert_eq!(squeezed.len(), 100);
    }

    /// the `pqc` profile: the engine digest carries 64 octets, and a
    /// squeeze of several digests walks the chain of one digest per
    /// block
    #[cfg(feature = "pqc")]
    #[test]
    fn test_pqc_digest_is_64_octets_and_the_squeeze_chains() {
        assert_eq!(super::DIGEST_LEN, 64);
        let digest = fs_digest(0x14, &[b"chain"]).expect("digest derives");
        assert_eq!(digest.len(), 64, "the engine digest carries 64 octets");
        // two blocks and a tail: block 0 hashes the parts, and every
        // block after hashes the parts and the previous block
        let len = 2 * EXPAND_BLOCK + 7;
        let long = fs_squeeze(0x13, &[b"x"], len).expect("squeeze derives");
        assert_eq!(long.len(), len);
        let first = fs_squeeze(0x13, &[b"x"], super::DIGEST_LEN).expect("first block");
        assert_eq!(
            &long[0..super::DIGEST_LEN],
            &first[..],
            "block 0 opens the chain"
        );
        let chained: Vec<&[u8]> = vec![b"x", &first];
        let second =
            super::blake3(super::FS_DOMAIN, 0x13, &chained, super::DIGEST_LEN).expect("block 1");
        assert_eq!(&long[super::DIGEST_LEN..2 * super::DIGEST_LEN], &second[..]);
        let next: Vec<&[u8]> = vec![b"x", &second];
        let third =
            super::blake3(super::FS_DOMAIN, 0x13, &next, super::DIGEST_LEN).expect("block 2");
        assert_eq!(
            &long[2 * super::DIGEST_LEN..2 * super::DIGEST_LEN + 7],
            &third[..7]
        );
    }
}
