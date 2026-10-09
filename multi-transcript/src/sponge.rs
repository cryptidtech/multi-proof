// SPDX-License-Identifier: Apache-2.0

//! Keccak-f1600 duplex sponge shared by both transcript modes.
//!
//! The sponge is the single engine for the crate: the two modes differ only
//! in the domain separation byte of the multi-rate (10*1) padding. The
//! default mode uses the legacy Keccak byte (0x01); the `fips` mode uses the
//! SHAKE byte (0x1f), the FIPS 202 extendable-output function domain.

/// sponge state length in bytes (the Keccak-f1600 state is 1600 bits)
const STATE_LEN: usize = 200;

/// sponge rate in bytes (200 - 64, a 512-bit capacity on a 1600-bit state)
const RATE: usize = 136;

/// domain separation byte of the legacy Keccak padding
pub const DELIM_KECCAK: u8 = 0x01;

/// domain separation byte of the SHAKE padding per FIPS 202
pub const DELIM_SHAKE: u8 = 0x1f;

/// a Keccak-f1600 duplex sponge
///
/// Every `duplex` call is one padded step: the absorbed bytes are XOR-combined
/// into the rate region with a permutation at each rate boundary, the call
/// boundary is padded, and the output bytes are drained rate-sized chunk
/// by chunk between permutations. The padding marks the call boundary, so
/// the byte streams of different call histories remain distinguishable.
///
/// The padding is the multi-rate `10*1` encoding with the mode's domain
/// byte.
#[derive(Debug, Clone)]
pub struct Sponge {
    /// flat Keccak-f1600 state in little-endian lane layout
    state: [u8; STATE_LEN],

    /// padding domain separation byte
    delim: u8,
}

impl Sponge {
    /// zero-state sponge for the given padding domain
    pub(crate) const fn new(delim: u8) -> Self {
        Self {
            state: [0; STATE_LEN],
            delim,
        }
    }

    /// apply the Keccak-f1600 permutation to the state
    fn permute(&mut self) {
        const _: () = assert!(STATE_LEN.is_multiple_of(8));

        let mut lanes = [0u64; 25];
        let (chunks, _) = self.state.as_chunks::<8>();
        for (lane, chunk) in lanes.iter_mut().zip(chunks) {
            *lane = u64::from_le_bytes(*chunk);
        }
        tiny_keccak::keccakf(&mut lanes);
        let (chunks, _) = self.state.as_chunks_mut::<8>();
        for (lane, chunk) in lanes.iter().zip(chunks) {
            *chunk = lane.to_le_bytes();
        }
    }

    /// absorb the slices, pad the call boundary, and drain output bytes
    ///
    /// The slices absorb in order as one byte stream. The padding applies
    /// to the block holding the last absorbed byte (or a fresh block when
    /// the stream is rate-aligned), merging with the trailing mark byte in
    /// the standard 10*1 encoding. Output bytes come from the rate region
    /// after each permutation.
    pub(crate) fn duplex(&mut self, slices: &[&[u8]], out: &mut [u8]) {
        let mut pos = 0usize;
        for slice in slices {
            for &byte in *slice {
                self.state[pos] ^= byte;
                pos += 1;
                if pos == RATE {
                    self.permute();
                    pos = 0;
                }
            }
        }
        self.state[pos] ^= self.delim;
        self.state[RATE - 1] ^= 0x80;
        self.permute();

        let mut remaining = out;
        while !remaining.is_empty() {
            let len = remaining.len().min(RATE);
            let (chunk, rest) = remaining.split_at_mut(len);
            chunk.copy_from_slice(&self.state[..len]);
            remaining = rest;
            if !remaining.is_empty() {
                self.permute();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{RATE, Sponge};
    use sha3::Digest;
    use shake::{ExtendableOutput, Update, XofReader};

    /// absorb one message through a fresh sponge and squeeze the digest
    fn sponge_digest(delim: u8, message: &[u8], len: usize) -> Vec<u8> {
        let mut sponge = Sponge::new(delim);
        let mut out = vec![0; len];
        sponge.duplex(&[message], &mut out);
        out
    }

    /// a single absorb call of the Keccak sponge matches the legacy
    /// Keccak-256 hash of the same message, cross-checked against the
    /// `RustCrypto` sha3 crate
    #[test]
    fn keccak_duplex_matches_legacy_keccak256() {
        for len in [0usize, 1, 63, 134, 135, 136, 300] {
            let message: Vec<u8> = (0..251u8).cycle().take(len).collect();
            let expected = {
                let mut hasher = sha3::Keccak256::default();
                sha3::Digest::update(&mut hasher, &message);
                hasher.finalize()
            };
            assert_eq!(
                sponge_digest(super::DELIM_KECCAK, &message, 32),
                expected.to_vec(),
                "legacy Keccak divergence at message length {len}"
            );
        }
    }

    /// a single absorb call of the SHAKE sponge matches the FIPS 202
    /// SHAKE256 XOF of the same message, including multi-rate messages,
    /// cross-checked against the `RustCrypto` shake crate
    #[test]
    fn shake_duplex_matches_fips_shake256() {
        for len in [0usize, 1, 63, 134, 135, 136, 300] {
            let message: Vec<u8> = (0..251u8).cycle().take(len).collect();
            let mut shake = shake::Shake256::default();
            shake.update(&message);
            let mut reader = shake.finalize_xof();
            let mut expected = vec![0u8; 32];
            reader.read(&mut expected);
            assert_eq!(
                sponge_digest(super::DELIM_SHAKE, &message, 32),
                expected,
                "SHAKE256 divergence at message length {len}"
            );
        }
    }

    /// the SHAKE sponge drains rate-sized chunks exactly like the FIPS 202
    /// XOF for outputs spanning several rate blocks
    #[test]
    fn shake_duplex_multi_chunk_squeeze_matches_fips() {
        let message: Vec<u8> = (0u8..=255).step_by(7).take(37).collect();
        for len in [RATE - 1, RATE, RATE + 1, 300] {
            let mut shake = shake::Shake256::default();
            shake.update(&message);
            let mut reader = shake.finalize_xof();
            let mut expected = vec![0u8; len];
            reader.read(&mut expected);
            assert_eq!(
                sponge_digest(super::DELIM_SHAKE, &message, len),
                expected,
                "SHAKE256 divergence at output length {len}"
            );
        }
    }

    /// the two modes produce different challenge bytes for the same absorb
    /// history: this is the engine-level pin of the off/on feature divergence
    #[test]
    fn modes_diverge_for_same_history() {
        let mut keccak_sponge = Sponge::new(super::DELIM_KECCAK);
        let mut shake_sponge = Sponge::new(super::DELIM_SHAKE);
        let frame: [u8; 8] = 4u64.to_le_bytes();
        let mut keccak_out = [0u8; 32];
        let mut shake_out = [0u8; 32];
        keccak_sponge.duplex(&[&frame, b"laba", &[0u8; 8]], &mut keccak_out);
        shake_sponge.duplex(&[&frame, b"laba", &[0u8; 8]], &mut shake_out);
        assert_ne!(keccak_out, shake_out);
    }

    /// absorb calls pad their boundaries, so the same byte stream split
    /// across two calls changes the state
    #[test]
    fn call_boundaries_change_state() {
        let mut single = Sponge::new(super::DELIM_KECCAK);
        let mut split = Sponge::new(super::DELIM_KECCAK);
        let mut single_out = [0u8; 32];
        let mut split_out = [0u8; 32];
        single.duplex(&[b"abcdefgh"], &mut single_out);
        split.duplex(&[b"abcd"], &mut []);
        split.duplex(&[b"efgh"], &mut split_out);
        assert_ne!(single_out, split_out);
    }
}
