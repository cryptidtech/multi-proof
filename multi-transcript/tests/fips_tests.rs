// SPDX-License-Identifier: Apache-2.0
//! FIPS 202 SHAKE-mode checkpoint vectors for the transcript
//!
//! With the `fips` feature the active transcript duplex is the SHAKE256
//! extendable-output function, and `TranscriptMode::ACTIVE` names that
//! mode. These tests pin the feature-active properties and replay the
//! committed known-answer history, checking the two checkpoint digests the
//! mode derives from it. The checkpoint advances the transcript state, so
//! each checkpoint replays the history on a fresh object.
#![cfg(feature = "fips")]

use multi_codec::Codec;
use multi_hash::SAFE_FIPS_CODECS;
use multi_hash::prelude::CodecInfo;
use multi_transcript::{Multitranscript, TranscriptMode};

/// the RFC 8032 Ed25519 test vector 1 public key the shared history absorbs
const PUBLIC_KEY: [u8; 32] = [
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
    0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
];

/// sha2-256 checkpoint of the SHAKE-mode history, committed as an expected
/// output of the cross-checked sponge: the drained 64-byte state read
/// wrapped by the `multi-hash` builder
const CHECKPOINT_SHA2256: &str = "024fcf2415352ff639e559e0eccf6a2958daafb3367a097b11c3092b0e2b109e";

/// shake256 checkpoint of the SHAKE-mode history in 64 bytes, committed as
/// an expected output of the cross-checked sponge: the drained 64-byte
/// state read wrapped by the `multi-hash` builder
const CHECKPOINT_SHAKE256: &str = "1b0b90f6581f15d19d449a735517143cbe407de1f6542827145298c51b02ae8d6a8a2ffa2091881e4208181b3c5f3a0fbcc3248ce86a501520a420310d46c723";

/// replay the shared known-answer history on a fresh transcript
///
/// The history absorbs the protocol labels and the Ed25519 public key,
/// derives the two Fiat-Shamir challenges, and returns the transcript for
/// the caller's checkpoint.
fn replay_history() -> Multitranscript {
    let mut transcript = Multitranscript::new(b"wacc-pop");
    transcript.append_label(b"protocol", b"wacc-pop");
    transcript.append_label(b"version", &[0x01]);
    transcript.append_label(b"proof-codec", b"xeddsa-x25519-v1");
    transcript.append_label(b"public-key", &PUBLIC_KEY);
    let mut seed = [0u8; 32];
    transcript.challenge_bytes(b"fs-seed", &mut seed).unwrap();
    transcript.append_label(b"statement", b"the quick brown fox jumps over the lazy dog");
    let mut sign_msg = [0u8; 32];
    transcript
        .challenge_bytes(b"sign-message", &mut sign_msg)
        .unwrap();
    transcript
}

/// the FIPS approved safe codec list admits `Shake256`, the active duplex
/// of the transcript under the `fips` feature
#[test]
fn test_safe_fips_codecs_contains_shake256() {
    assert!(SAFE_FIPS_CODECS.contains(&Codec::Shake256));
}

/// the active transcript mode of a `fips` build is the SHAKE256 duplex
#[test]
fn test_active_mode_is_shake256() {
    assert_eq!(TranscriptMode::ACTIVE, TranscriptMode::Shake256);
}

/// the SHAKE-mode history derives the committed sha2-256 checkpoint digest
#[test]
fn test_checkpoint_sha2256() {
    let mut transcript = replay_history();
    let checkpoint = transcript.checkpoint(Codec::Sha2256).unwrap();
    assert_eq!(checkpoint.codec(), Codec::Sha2256);
    assert_eq!(
        checkpoint.as_ref(),
        hex::decode(CHECKPOINT_SHA2256).unwrap().as_slice()
    );
}

/// the SHAKE-mode history derives the committed shake256 checkpoint digest
#[test]
fn test_checkpoint_shake256() {
    let mut transcript = replay_history();
    let checkpoint = transcript.checkpoint(Codec::Shake256).unwrap();
    assert_eq!(checkpoint.codec(), Codec::Shake256);
    assert_eq!(
        checkpoint.as_ref(),
        hex::decode(CHECKPOINT_SHAKE256).unwrap().as_slice()
    );
}
