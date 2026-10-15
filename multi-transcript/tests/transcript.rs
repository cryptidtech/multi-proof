// SPDX-License-Identifier: Apache-2.0
//! Integration tests for the `Multitranscript` absorb-challenge discipline
//!
//! Every assertion is relative, so the set holds under the default Keccak
//! duplex and the `fips` SHAKE256 duplex alike: determinism, domain and
//! order separation, label framing, duplicate labels, zero-length and
//! oversize challenges, and checkpoint behavior over every supported hash
//! codec.

use multi_codec::Codec;
use multi_hash::HASH_CODECS;
use multi_hash::Multihash;
use multi_hash::prelude::CodecInfo;
use multi_transcript::{Error, MAX_CHALLENGE_BYTES, Multitranscript, SealedMultitranscript};

/// a transcript replays an identical history into identical challenge bytes
/// and identical checkpoint digests
#[test]
fn test_determinism() {
    let mut left = Multitranscript::new(b"wacc-dom");
    left.append_label(b"session", b"shared-history-v1");
    left.append_label(b"party", &[0x11, 0x22, 0x33]);
    let mut left_seed = [0u8; 32];
    left.challenge_bytes(b"seed", &mut left_seed).unwrap();

    let mut right = Multitranscript::new(b"wacc-dom");
    right.append_label(b"session", b"shared-history-v1");
    right.append_label(b"party", &[0x11, 0x22, 0x33]);
    let mut right_seed = [0u8; 32];
    right.challenge_bytes(b"seed", &mut right_seed).unwrap();
    assert_eq!(left_seed, right_seed);

    let left_checkpoint = left.checkpoint(Codec::Blake3).unwrap();
    let right_checkpoint = right.checkpoint(Codec::Blake3).unwrap();
    assert_eq!(left_checkpoint.as_ref(), right_checkpoint.as_ref());
    assert_eq!(left_checkpoint.codec(), right_checkpoint.codec());
}

/// an empty domain is a valid, deterministic transcript that still
/// separates its byte stream from named domains
#[test]
fn test_empty_domain() {
    let mut first = Multitranscript::new(b"");
    first.append_label(b"session", b"history");
    let mut first_seed = [0u8; 32];
    first.challenge_bytes(b"seed", &mut first_seed).unwrap();

    let mut second = Multitranscript::new(b"");
    second.append_label(b"session", b"history");
    let mut second_seed = [0u8; 32];
    second.challenge_bytes(b"seed", &mut second_seed).unwrap();
    assert_eq!(first_seed, second_seed);

    // the empty domain still separates: the same history under a named
    // domain derives different bytes
    let mut named = Multitranscript::new(b"wacc-dom");
    named.append_label(b"session", b"history");
    let mut named_seed = [0u8; 32];
    named.challenge_bytes(b"seed", &mut named_seed).unwrap();
    assert_ne!(first_seed, named_seed);
}

/// different domains derive different challenge bytes for the same absorb
/// history
#[test]
fn test_domain_separation() {
    let mut first = Multitranscript::new(b"wacc-dom-a");
    first.append_label(b"session", b"history");
    let mut first_seed = [0u8; 32];
    first.challenge_bytes(b"seed", &mut first_seed).unwrap();

    let mut second = Multitranscript::new(b"wacc-dom-b");
    second.append_label(b"session", b"history");
    let mut second_seed = [0u8; 32];
    second.challenge_bytes(b"seed", &mut second_seed).unwrap();
    assert_ne!(first_seed, second_seed);
}

/// the same labels and data absorbed in a different order derive different
/// challenge bytes
#[test]
fn test_order_separation() {
    let mut forward = Multitranscript::new(b"wacc-dom");
    forward.append_label(b"first", b"one");
    forward.append_label(b"second", b"two");
    let mut forward_seed = [0u8; 32];
    forward.challenge_bytes(b"seed", &mut forward_seed).unwrap();

    let mut reverse = Multitranscript::new(b"wacc-dom");
    reverse.append_label(b"second", b"two");
    reverse.append_label(b"first", b"one");
    let mut reverse_seed = [0u8; 32];
    reverse.challenge_bytes(b"seed", &mut reverse_seed).unwrap();
    assert_ne!(forward_seed, reverse_seed);
}

/// the label/data boundary is framed by lengths, so the same byte stream
/// split differently between label and data derives different bytes, and
/// the empty label or empty data cases are valid and deterministic
#[test]
fn test_label_framing() {
    let mut left = Multitranscript::new(b"wacc-dom");
    left.append_label(b"ab", b"c");
    let mut left_seed = [0u8; 32];
    left.challenge_bytes(b"seed", &mut left_seed).unwrap();

    let mut right = Multitranscript::new(b"wacc-dom");
    right.append_label(b"a", b"bc");
    let mut right_seed = [0u8; 32];
    right.challenge_bytes(b"seed", &mut right_seed).unwrap();
    assert_ne!(left_seed, right_seed);

    // empty label and empty data absorb a framed, stateless-looking call
    // that still advances the sponge deterministically
    let mut first = Multitranscript::new(b"wacc-dom");
    first.append_label(b"", b"");
    let mut first_seed = [0u8; 32];
    first.challenge_bytes(b"seed", &mut first_seed).unwrap();

    let mut second = Multitranscript::new(b"wacc-dom");
    second.append_label(b"", b"");
    let mut second_seed = [0u8; 32];
    second.challenge_bytes(b"seed", &mut second_seed).unwrap();
    assert_eq!(first_seed, second_seed);
}

/// a repeated label is ordinary data flow, not an error: absorbing the same
/// label twice with different data changes the output deterministically
#[test]
fn test_duplicate_labels() {
    let mut once = Multitranscript::new(b"wacc-dom");
    once.append_label(b"role", b"first");
    let mut once_seed = [0u8; 32];
    once.challenge_bytes(b"seed", &mut once_seed).unwrap();

    let mut twice = Multitranscript::new(b"wacc-dom");
    twice.append_label(b"role", b"first");
    twice.append_label(b"role", b"second");
    let mut twice_seed = [0u8; 32];
    twice.challenge_bytes(b"seed", &mut twice_seed).unwrap();
    assert_ne!(once_seed, twice_seed);

    // the doubled absorption replays exactly
    let mut replay = Multitranscript::new(b"wacc-dom");
    replay.append_label(b"role", b"first");
    replay.append_label(b"role", b"second");
    let mut replay_seed = [0u8; 32];
    replay.challenge_bytes(b"seed", &mut replay_seed).unwrap();
    assert_eq!(twice_seed, replay_seed);
}

/// a zero-length challenge is valid and still advances the state, so the
/// next challenge of a replayed history matches
#[test]
fn test_zero_length_challenge() {
    let mut transcript = Multitranscript::new(b"wacc-dom");
    transcript.append_label(b"session", b"history");
    transcript.challenge_bytes(b"noop", &mut []).unwrap();
    let mut seed = [0u8; 32];
    transcript.challenge_bytes(b"seed", &mut seed).unwrap();

    let mut replay = Multitranscript::new(b"wacc-dom");
    replay.append_label(b"session", b"history");
    replay.challenge_bytes(b"noop", &mut []).unwrap();
    let mut replay_seed = [0u8; 32];
    replay.challenge_bytes(b"seed", &mut replay_seed).unwrap();
    assert_eq!(seed, replay_seed);
}

/// a challenge request above `MAX_CHALLENGE_BYTES` fails closed with named
/// fields, while a request of exactly the maximum succeeds
#[test]
fn test_challenge_too_large() {
    let mut transcript = Multitranscript::new(b"wacc-dom");

    let mut over = vec![0u8; MAX_CHALLENGE_BYTES + 1];
    let err = transcript.challenge_bytes(b"seed", &mut over).unwrap_err();
    match &err {
        Error::ChallengeTooLarge { requested, max } => {
            assert_eq!(*requested, MAX_CHALLENGE_BYTES + 1);
            assert_eq!(*max, MAX_CHALLENGE_BYTES);
        }
        other => panic!("unexpected error kind: {}", other.kind()),
    }
    assert_eq!(err.kind(), "ChallengeTooLarge");

    // a one-megabyte request is rejected the same way
    let mut huge = vec![0u8; 1 << 20];
    let err = transcript.challenge_bytes(b"seed", &mut huge).unwrap_err();
    assert!(matches!(&err, Error::ChallengeTooLarge { .. }));
    assert_eq!(err.kind(), "ChallengeTooLarge");

    // the oversize rejections absorb nothing, so a call of exactly the
    // maximum derives from the same state as a replayed history
    let mut exact = vec![0u8; MAX_CHALLENGE_BYTES];
    transcript.challenge_bytes(b"seed", &mut exact).unwrap();
    let mut replay = Multitranscript::new(b"wacc-dom");
    let mut expected = vec![0u8; MAX_CHALLENGE_BYTES];
    replay.challenge_bytes(b"seed", &mut expected).unwrap();
    assert_eq!(exact, expected);
}

/// every supported hash codec builds a checkpoint whose multihash codec
/// matches the request
#[test]
fn test_checkpoint_all_hash_codecs() {
    for &codec in &HASH_CODECS {
        let mut transcript = Multitranscript::new(b"wacc-dom");
        transcript.append_label(b"checkpoint", b"all-codecs");
        let checkpoint = transcript
            .checkpoint(codec)
            .unwrap_or_else(|err| panic!("checkpoint over {codec:?} rejected: {err}"));
        assert_eq!(checkpoint.codec(), codec, "{codec:?} checkpoint codec");
    }
}

/// checkpoint digests follow the codec output policy: 32 bytes for `Blake3`
/// and `Shake128`, 64 bytes for `Shake256`, 32 bytes for `Sha2256`
#[test]
fn test_checkpoint_digest_shapes() {
    for (codec, len) in [
        (Codec::Blake3, 32),
        (Codec::Shake128, 32),
        (Codec::Shake256, 64),
        (Codec::Sha2256, 32),
    ] {
        let mut transcript = Multitranscript::new(b"wacc-dom");
        transcript.append_label(b"checkpoint", b"digest-shapes");
        let checkpoint = transcript.checkpoint(codec).unwrap();
        assert_eq!(checkpoint.codec(), codec);
        assert_eq!(
            checkpoint.as_ref().len(),
            len,
            "digest length for {codec:?}"
        );
    }
}

/// a checkpoint advances the transcript, so two consecutive checkpoints of
/// one object differ and a replayed history derives the original digest
/// again
#[test]
fn test_checkpoint_advances_state() {
    let mut transcript = Multitranscript::new(b"wacc-dom");
    transcript.append_label(b"checkpoint", b"advance");
    let first = transcript.checkpoint(Codec::Blake3).unwrap();
    let second = transcript.checkpoint(Codec::Blake3).unwrap();
    assert_ne!(first.as_ref(), second.as_ref());

    let mut replay = Multitranscript::new(b"wacc-dom");
    replay.append_label(b"checkpoint", b"advance");
    let replayed = replay.checkpoint(Codec::Blake3).unwrap();
    assert_eq!(first.as_ref(), replayed.as_ref());
    assert_eq!(replayed.codec(), Codec::Blake3);
}

/// a checkpoint encodes to multihash wire bytes and decodes back to the
/// same codec and digest
#[test]
fn test_checkpoint_multihash_round_trip() {
    let mut transcript = Multitranscript::new(b"wacc-dom");
    transcript.append_label(b"statement", b"round trip");
    let checkpoint = transcript.checkpoint(Codec::Blake3).unwrap();

    let encoded = Vec::<u8>::from(checkpoint.clone());
    let decoded = Multihash::try_from(encoded.as_slice()).unwrap();
    assert_eq!(decoded.codec(), checkpoint.codec());
    assert_eq!(decoded.as_ref(), checkpoint.as_ref());
}

/// a checkpoint codec outside the supported hash list returns
/// `Error::UnsupportedHash`
#[test]
fn test_unsupported_checkpoint_codec() {
    let mut transcript = Multitranscript::new(b"wacc-dom");
    transcript.append_label(b"checkpoint", b"unsupported");
    let err = transcript.checkpoint(Codec::Identity).unwrap_err();
    assert!(matches!(&err, Error::UnsupportedHash(Codec::Identity)));
    assert_eq!(err.kind(), "UnsupportedHash");
}

/// the transcript is send-safe: a proof can absorb on one thread and
/// checkpoint on another without a wrapper
#[test]
fn test_transcript_send_sync() {
    fn assert_send<T: Send>() {}
    fn assert_sync<T: Sync>() {}

    assert_send::<Multitranscript>();
    assert_sync::<Multitranscript>();
}

/// sealing freezes the transcript state: repeated checkpoint calls of one
/// sealed state and checkpoints of every clone report the identical digest
///
/// The reuse paths stay rejected by construction: the sealed type offers
/// no absorb, no challenge derivation, and no path back to a live
/// transcript, so the only observable of a sealed state is its fixed
/// checkpoint, which is what these assertions pin.
#[test]
fn test_sealed_state_immutable() {
    let mut transcript = Multitranscript::new(b"wacc-dom");
    transcript.append_label(b"session", b"history");
    let mut seed = [0u8; 32];
    transcript.challenge_bytes(b"seed", &mut seed).unwrap();
    let sealed = transcript.seal();

    // the clone: the original stays in use after it, so both the original
    // and the copy are exercised
    let copy = sealed.clone();
    let first = sealed.checkpoint(Codec::Blake3).unwrap();
    let second = sealed.checkpoint(Codec::Blake3).unwrap();
    let copied = copy.checkpoint(Codec::Blake3).unwrap();
    assert_eq!(first.as_ref(), second.as_ref());
    assert_eq!(first.as_ref(), copied.as_ref());
}

/// a sealed checkpoint equals the checkpoint the live transcript derives at
/// the same point of its history
///
/// The live checkpoint advances the transcript and the sealed one does not,
/// so the equality holds only at the seal point.
#[test]
fn test_seal_matches_live_checkpoint() {
    let mut live = Multitranscript::new(b"wacc-dom");
    live.append_label(b"session", b"history");
    let live_checkpoint = live.checkpoint(Codec::Blake3).unwrap();

    let mut transcript = Multitranscript::new(b"wacc-dom");
    transcript.append_label(b"session", b"history");
    let sealed = transcript.seal();
    let sealed_checkpoint = sealed.checkpoint(Codec::Blake3).unwrap();

    assert_eq!(live_checkpoint.as_ref(), sealed_checkpoint.as_ref());
    assert_eq!(live_checkpoint.codec(), sealed_checkpoint.codec());

    // the equality also holds when the seal follows a live checkpoint: the
    // advanced history replays, seals at the same point, and the sealed
    // digest equals the live digest there
    let mut advanced_live = Multitranscript::new(b"wacc-dom");
    advanced_live.append_label(b"session", b"history");
    advanced_live.checkpoint(Codec::Blake3).unwrap();
    let after_checkpoint = advanced_live.checkpoint(Codec::Blake3).unwrap();

    let mut transcript = Multitranscript::new(b"wacc-dom");
    transcript.append_label(b"session", b"history");
    transcript.checkpoint(Codec::Blake3).unwrap();
    let sealed_after_checkpoint = transcript.seal().checkpoint(Codec::Blake3).unwrap();

    assert_eq!(after_checkpoint.as_ref(), sealed_after_checkpoint.as_ref());
}

/// one history seals to one checkpoint on every replay, and a changed
/// history seals to a different one
#[test]
fn test_seal_replay_and_separation() {
    let mut first = Multitranscript::new(b"wacc-dom");
    first.append_label(b"session", b"history-a");
    let sealed_first = first.seal();
    let sealed_checkpoint = sealed_first.checkpoint(Codec::Blake3).unwrap();

    let mut replay = Multitranscript::new(b"wacc-dom");
    replay.append_label(b"session", b"history-a");
    let replayed = replay.seal().checkpoint(Codec::Blake3).unwrap();
    assert_eq!(sealed_checkpoint.as_ref(), replayed.as_ref());

    let mut other = Multitranscript::new(b"wacc-dom");
    other.append_label(b"session", b"history-b");
    let other_checkpoint = other.seal().checkpoint(Codec::Blake3).unwrap();
    assert_ne!(sealed_checkpoint.as_ref(), other_checkpoint.as_ref());
}

/// the sealed checkpoint builds over every supported hash codec with the
/// codec of the request
#[test]
fn test_sealed_checkpoint_all_hash_codecs() {
    for &codec in &HASH_CODECS {
        let mut transcript = Multitranscript::new(b"wacc-dom");
        transcript.append_label(b"checkpoint", b"all-codecs");
        let sealed = transcript.seal();
        let checkpoint = sealed
            .checkpoint(codec)
            .unwrap_or_else(|err| panic!("sealed checkpoint over {codec:?} rejected: {err}"));
        assert_eq!(
            checkpoint.codec(),
            codec,
            "{codec:?} sealed checkpoint codec"
        );
    }
}

/// a sealed checkpoint follows the codec output policy as the live one: 32
/// bytes for `Blake3` and `Shake128`, 64 bytes for `Shake256`, 32 bytes for
/// `Sha2256`
#[test]
fn test_sealed_checkpoint_digest_shapes() {
    for (codec, len) in [
        (Codec::Blake3, 32),
        (Codec::Shake128, 32),
        (Codec::Shake256, 64),
        (Codec::Sha2256, 32),
    ] {
        let mut transcript = Multitranscript::new(b"wacc-dom");
        transcript.append_label(b"checkpoint", b"digest-shapes");
        let checkpoint = transcript.seal().checkpoint(codec).unwrap();
        assert_eq!(checkpoint.codec(), codec);
        assert_eq!(
            checkpoint.as_ref().len(),
            len,
            "digest length for {codec:?}"
        );
    }
}

/// a checkpoint codec outside the supported hash list returns
/// `Error::UnsupportedHash` for a sealed state, as for a live one
#[test]
fn test_sealed_unsupported_checkpoint_codec() {
    let mut transcript = Multitranscript::new(b"wacc-dom");
    transcript.append_label(b"checkpoint", b"unsupported");
    let sealed = transcript.seal();
    let err = sealed.checkpoint(Codec::Identity).unwrap_err();
    assert!(matches!(&err, Error::UnsupportedHash(Codec::Identity)));
    assert_eq!(err.kind(), "UnsupportedHash");
}

/// the sealed state is send-safe: finished proof evidence carries across
/// threads without a wrapper
#[test]
fn test_sealed_send_sync() {
    fn assert_send<T: Send>() {}
    fn assert_sync<T: Sync>() {}

    assert_send::<SealedMultitranscript>();
    assert_sync::<SealedMultitranscript>();
}
