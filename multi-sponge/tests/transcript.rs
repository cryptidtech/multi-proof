// SPDX-License-Identifier: Apache-2.0
//! Integration tests for the `Multisponge` absorb-challenge discipline
//!
//! Every assertion is relative, so the set holds under the default Keccak
//! duplex and the `fips` SHAKE256 duplex alike: determinism, domain and
//! order separation, label framing, duplicate labels, zero-length and
//! oversize challenges.

use multi_sponge::{Error, MAX_CHALLENGE_BYTES, Multisponge};

/// a transcript replays an identical history into identical challenge bytes
#[test]
fn test_determinism() {
    let mut left = Multisponge::new(b"multiproof-example");
    left.append_label(b"session", b"shared-history-v1");
    left.append_label(b"party", &[0x11, 0x22, 0x33]);
    let mut left_seed = [0u8; 32];
    left.challenge_bytes(b"seed", &mut left_seed).unwrap();

    let mut right = Multisponge::new(b"multiproof-example");
    right.append_label(b"session", b"shared-history-v1");
    right.append_label(b"party", &[0x11, 0x22, 0x33]);
    let mut right_seed = [0u8; 32];
    right.challenge_bytes(b"seed", &mut right_seed).unwrap();
    assert_eq!(left_seed, right_seed);
}

/// an empty domain is a valid, deterministic transcript that still
/// separates its byte stream from named domains
#[test]
fn test_empty_domain() {
    let mut first = Multisponge::new(b"");
    first.append_label(b"session", b"history");
    let mut first_seed = [0u8; 32];
    first.challenge_bytes(b"seed", &mut first_seed).unwrap();

    let mut second = Multisponge::new(b"");
    second.append_label(b"session", b"history");
    let mut second_seed = [0u8; 32];
    second.challenge_bytes(b"seed", &mut second_seed).unwrap();
    assert_eq!(first_seed, second_seed);

    // the empty domain still separates: the same history under a named
    // domain derives different bytes
    let mut named = Multisponge::new(b"multiproof-example");
    named.append_label(b"session", b"history");
    let mut named_seed = [0u8; 32];
    named.challenge_bytes(b"seed", &mut named_seed).unwrap();
    assert_ne!(first_seed, named_seed);
}

/// different domains derive different challenge bytes for the same absorb
/// history
#[test]
fn test_domain_separation() {
    let mut first = Multisponge::new(b"multiproof-example-a");
    first.append_label(b"session", b"history");
    let mut first_seed = [0u8; 32];
    first.challenge_bytes(b"seed", &mut first_seed).unwrap();

    let mut second = Multisponge::new(b"multiproof-example-b");
    second.append_label(b"session", b"history");
    let mut second_seed = [0u8; 32];
    second.challenge_bytes(b"seed", &mut second_seed).unwrap();
    assert_ne!(first_seed, second_seed);
}

/// the same labels and data absorbed in a different order derive different
/// challenge bytes
#[test]
fn test_order_separation() {
    let mut forward = Multisponge::new(b"multiproof-example");
    forward.append_label(b"first", b"one");
    forward.append_label(b"second", b"two");
    let mut forward_seed = [0u8; 32];
    forward.challenge_bytes(b"seed", &mut forward_seed).unwrap();

    let mut reverse = Multisponge::new(b"multiproof-example");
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
    let mut left = Multisponge::new(b"multiproof-example");
    left.append_label(b"ab", b"c");
    let mut left_seed = [0u8; 32];
    left.challenge_bytes(b"seed", &mut left_seed).unwrap();

    let mut right = Multisponge::new(b"multiproof-example");
    right.append_label(b"a", b"bc");
    let mut right_seed = [0u8; 32];
    right.challenge_bytes(b"seed", &mut right_seed).unwrap();
    assert_ne!(left_seed, right_seed);

    // empty label and empty data absorb a framed, stateless-looking call
    // that still advances the sponge deterministically
    let mut first = Multisponge::new(b"multiproof-example");
    first.append_label(b"", b"");
    let mut first_seed = [0u8; 32];
    first.challenge_bytes(b"seed", &mut first_seed).unwrap();

    let mut second = Multisponge::new(b"multiproof-example");
    second.append_label(b"", b"");
    let mut second_seed = [0u8; 32];
    second.challenge_bytes(b"seed", &mut second_seed).unwrap();
    assert_eq!(first_seed, second_seed);
}

/// a repeated label is ordinary data flow, not an error: absorbing the same
/// label twice with different data changes the output deterministically
#[test]
fn test_duplicate_labels() {
    let mut once = Multisponge::new(b"multiproof-example");
    once.append_label(b"role", b"first");
    let mut once_seed = [0u8; 32];
    once.challenge_bytes(b"seed", &mut once_seed).unwrap();

    let mut twice = Multisponge::new(b"multiproof-example");
    twice.append_label(b"role", b"first");
    twice.append_label(b"role", b"second");
    let mut twice_seed = [0u8; 32];
    twice.challenge_bytes(b"seed", &mut twice_seed).unwrap();
    assert_ne!(once_seed, twice_seed);

    // the doubled absorption replays exactly
    let mut replay = Multisponge::new(b"multiproof-example");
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
    let mut transcript = Multisponge::new(b"multiproof-example");
    transcript.append_label(b"session", b"history");
    transcript.challenge_bytes(b"noop", &mut []).unwrap();
    let mut seed = [0u8; 32];
    transcript.challenge_bytes(b"seed", &mut seed).unwrap();

    let mut replay = Multisponge::new(b"multiproof-example");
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
    let mut transcript = Multisponge::new(b"multiproof-example");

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
    let mut replay = Multisponge::new(b"multiproof-example");
    let mut expected = vec![0u8; MAX_CHALLENGE_BYTES];
    replay.challenge_bytes(b"seed", &mut expected).unwrap();
    assert_eq!(exact, expected);
}

/// the transcript is send-safe: a proof can absorb on one thread and
/// derive its challenges on another without a wrapper
#[test]
fn test_transcript_send_sync() {
    fn assert_send<T: Send>() {}
    fn assert_sync<T: Sync>() {}

    assert_send::<Multisponge>();
    assert_sync::<Multisponge>();
}
