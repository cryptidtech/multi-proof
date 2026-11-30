// SPDX-License-Identifier: Apache-2.0
//! Key-path program-policy selection integration tests: the delegated
//! prefix policy, the longest-prefix ordering, the equal-length tie, the
//! delegated entries over the canonical default program, and the default
//! descriptor's digest pin over its program bytes.

use multi_proof::{ProgramDescriptor, ProgramPolicy, default_program};
use multi_transcript::{Instruction, Program, ProgramRole};

/// the delegated key-path prefix of the authorization entries
const DELEGATED_AUTH_PREFIX: &str = "ops/keys";

/// the delegated key-path prefix of the proof-of-possession entries
const DELEGATED_POP_PREFIX: &str = "ops/keys/published";

/// a stand-in verifier program the stand-in descriptors pin
fn stand_in_program() -> Program {
    Program::new(
        ProgramRole::Verifier,
        vec![
            Instruction::Absorb {
                data_id: b"stand-in/policy-unit-0".to_vec(),
            },
            Instruction::Absorb {
                data_id: b"stand-in/policy-unit-1".to_vec(),
            },
            Instruction::Absorb {
                data_id: b"stand-in/policy-unit-2".to_vec(),
            },
        ],
    )
    .unwrap()
}

/// a stand-in descriptor, distinct per tag by its pinned digest
fn stand_in_descriptor(tag: u8) -> ProgramDescriptor {
    let mut descriptor = ProgramDescriptor::new(stand_in_program());
    descriptor.digest[usize::from(tag)] ^= 0x01;
    descriptor
}

/// the canonical default the caller falls back to: the pinned descriptor
/// over the default verifier program
fn default_descriptor() -> ProgramDescriptor {
    ProgramDescriptor::new(default_program())
}

/// the run-time consult one verification drives: a policy consult selects
/// the delegated entry or nothing, and nothing falls back to the default
/// program descriptor
fn select_with_fallback(policy: &ProgramPolicy, key_path: &str) -> ProgramDescriptor {
    policy
        .select(key_path)
        .cloned()
        .unwrap_or_else(default_descriptor)
}

/// The longest matching prefix selects, over any prefix order: a deeper
/// prefix wins over a shorter one whichever entry the caller added first,
/// and a key path whose prefixes stop at a shorter entry selects that
/// entry.
#[test]
fn test_longest_prefix_selects() {
    let deep_first = ProgramPolicy::new()
        .with_prefix(DELEGATED_POP_PREFIX, stand_in_descriptor(2))
        .with_prefix(DELEGATED_AUTH_PREFIX, stand_in_descriptor(1));
    let shallow_first = ProgramPolicy::new()
        .with_prefix(DELEGATED_AUTH_PREFIX, stand_in_descriptor(1))
        .with_prefix(DELEGATED_POP_PREFIX, stand_in_descriptor(2));

    for policy in [deep_first, shallow_first] {
        // the deeper prefix reaches the deeper entry
        assert_eq!(
            policy.select(DELEGATED_POP_PREFIX).unwrap(),
            &stand_in_descriptor(2)
        );
        // the shallow prefix stops at the shallow entry
        assert_eq!(
            policy.select("ops/keys/other").unwrap(),
            &stand_in_descriptor(1)
        );
    }
}

/// An equal-length tie keeps the earlier entry, wherever the tie sits: the
/// selection is a pure function of the entry order.
#[test]
fn test_equal_length_tie_keeps_the_earlier_entry() {
    let policy = ProgramPolicy::new()
        .with_prefix(DELEGATED_AUTH_PREFIX, stand_in_descriptor(1))
        .with_prefix(DELEGATED_AUTH_PREFIX, stand_in_descriptor(2));
    assert_eq!(
        policy.select("ops/keys/tie").unwrap(),
        &stand_in_descriptor(1)
    );
}

/// A prefix selects every key path it prefixes only: a key path no entry
/// prefixes selects nothing, and an entry whose prefix is not a real byte
/// prefix of the consulted path never reaches it.
#[test]
fn test_bare_prefix_selects_nothing() {
    let policy = ProgramPolicy::new()
        .with_prefix(DELEGATED_POP_PREFIX, stand_in_descriptor(2))
        .with_prefix("ops/alien", stand_in_descriptor(3));
    assert!(policy.select("ops").is_none());
    assert!(policy.select("ops/alibis/keys/published").is_none());
    assert!(policy.select("elsewhere/ops/keys/published").is_none());
    // the empty prefix matches everything: the delegated catch-all
    let policy = policy.with_prefix("", stand_in_descriptor(0));
    assert_eq!(policy.select("ops").unwrap(), &stand_in_descriptor(0));
    assert_eq!(
        policy.select(DELEGATED_POP_PREFIX).unwrap(),
        &stand_in_descriptor(2),
        "the deeper entry still wins over the catch-all"
    );
}

/// the empty policy selects nothing, the caller then falls back to the
/// default program descriptor
#[test]
fn test_empty_policy_selects_nothing() {
    let policy = ProgramPolicy::new();
    for path in ["", DELEGATED_AUTH_PREFIX, DELEGATED_POP_PREFIX] {
        assert!(policy.select(path).is_none());
    }
    // the fallthrough: the default descriptor serves the consult that
    // selects nothing
    let descriptor = select_with_fallback(&policy, "ops/keys/new");
    assert_eq!(descriptor, default_descriptor());
}

/// A delegated prefix entry overrides the default on match, and every
/// non-matching path falls back to the default program descriptor.
#[test]
fn test_delegated_prefix_overrides_the_default() {
    let policy = ProgramPolicy::new()
        .with_prefix(DELEGATED_AUTH_PREFIX, stand_in_descriptor(1))
        .with_prefix(DELEGATED_POP_PREFIX, stand_in_descriptor(2));

    for (prefix, delegated) in [
        (DELEGATED_AUTH_PREFIX, stand_in_descriptor(1)),
        (DELEGATED_POP_PREFIX, stand_in_descriptor(2)),
    ] {
        let selected = select_with_fallback(&policy, prefix);
        assert_eq!(selected, delegated);
        assert_ne!(selected.digest, default_descriptor().digest);
    }

    // the fallback serves the consult that no entry matches
    assert_eq!(
        select_with_fallback(&policy, "unmanaged/keys/a"),
        default_descriptor()
    );
}

/// The default descriptor pins its own program bytes: the digest
/// recomputes over the canonical program wire, and a disturbed digest
/// fails the pin, so a delegated entry that pins it cannot drift.
#[test]
fn test_the_default_descriptor_pins_its_program_bytes() {
    let descriptor = default_descriptor();
    descriptor
        .check()
        .expect("the default descriptor pins its own bytes");
    let mut tampered = descriptor.clone();
    tampered.digest[0] ^= 0x01;
    assert!(tampered.check().is_err());

    // the pinned descriptor travels unchanged through a policy consult
    let policy = ProgramPolicy::new().with_prefix("ops/", descriptor.clone());
    assert_eq!(policy.select("ops/keys/new").unwrap(), &descriptor);
}
