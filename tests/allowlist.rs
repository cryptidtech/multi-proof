// SPDX-License-Identifier: Apache-2.0
//! Key-path script-selection integration tests: the delegated prefix
//! policy, the longest-prefix ordering, the equal-length tie, the delegated
//! entries over the canonical default, and the descriptor digests pinned
//! against the committed script artifacts.

use multi_proof::{
    CANONICAL_AUTH_VERIFIER, CANONICAL_POP_VERIFIER, PrefixPolicy, ScriptDescriptor, ScriptKind,
    ScriptRole, ScriptSelector, canonical_script,
};

/// the delegated key-path prefix of the authorization entries
const DELEGATED_AUTH_PREFIX: &str = "ops/keys";

/// the delegated key-path prefix of the proof-of-possession entries
const DELEGATED_POP_PREFIX: &str = "ops/keys/published";

/// a stand-in descriptor over fixed bytes, distinct from the canonical ones
fn stand_in_descriptor(tag: u8) -> ScriptDescriptor {
    ScriptDescriptor {
        component: vec![tag; 16],
        digest: [tag; 32],
    }
}

/// the run-time consult one scripted verification drives: a policy consult
/// selects the delegated entry or nothing, and nothing falls back to the
/// canonical verifier of the evidence kind
fn select_with_fallback(
    selector: &dyn ScriptSelector,
    key_path: &str,
    kind: ScriptKind,
) -> ScriptDescriptor {
    selector
        .select(key_path)
        .unwrap_or_else(|| canonical_script(ScriptRole::Verifier, kind).descriptor())
}

/// The longest matching prefix selects, over any prefix order: a deeper
/// prefix wins over a shorter one whichever entry the caller added first,
/// and a key path whose prefixes stop at a shorter entry selects that
/// entry.
#[test]
fn test_longest_prefix_selects() {
    let deep_first = PrefixPolicy::new()
        .with_prefix(DELEGATED_POP_PREFIX, stand_in_descriptor(2))
        .with_prefix(DELEGATED_AUTH_PREFIX, stand_in_descriptor(1));
    let shallow_first = PrefixPolicy::new()
        .with_prefix(DELEGATED_AUTH_PREFIX, stand_in_descriptor(1))
        .with_prefix(DELEGATED_POP_PREFIX, stand_in_descriptor(2));

    let deep = stand_in_descriptor(2);
    let shallow = stand_in_descriptor(1);
    for policy in [deep_first, shallow_first] {
        // the deeper prefix reaches the deeper entry
        assert_eq!(policy.select(DELEGATED_POP_PREFIX).unwrap(), deep);
        // the shallow prefix stops at the shallow entry
        assert_eq!(policy.select("ops/keys/other").unwrap(), shallow);
    }
}

/// An equal-length tie keeps the earlier entry, wherever the tie sits: the
/// selection is a pure function of the entry order.
#[test]
fn test_equal_length_tie_keeps_the_earlier_entry() {
    let policy = PrefixPolicy::new()
        .with_prefix(DELEGATED_AUTH_PREFIX, stand_in_descriptor(1))
        .with_prefix(DELEGATED_AUTH_PREFIX, stand_in_descriptor(2));
    assert_eq!(
        policy.select("ops/keys/tie").unwrap(),
        stand_in_descriptor(1)
    );
}

/// A prefix selects every key path it prefixes only: a key path no entry
/// prefixes selects nothing, and an entry whose prefix is not a real byte
/// prefix of the consulted path never reaches it.
#[test]
fn test_bare_prefix_selects_nothing() {
    let policy = PrefixPolicy::new()
        .with_prefix(DELEGATED_POP_PREFIX, stand_in_descriptor(2))
        .with_prefix("ops/alien", stand_in_descriptor(3));
    assert!(policy.select("ops").is_none());
    assert!(policy.select("ops/alibis/keys/published").is_none());
    assert!(policy.select("elsewhere/ops/keys/published").is_none());
    // the empty prefix matches everything: the delegated catch-all
    let policy = policy.with_prefix("", stand_in_descriptor(0));
    assert_eq!(policy.select("ops").unwrap(), stand_in_descriptor(0));
    assert_eq!(
        policy.select(DELEGATED_POP_PREFIX).unwrap(),
        stand_in_descriptor(2),
        "the deeper entry still wins over the catch-all"
    );
}

/// the empty policy selects nothing, the caller then falls back to the
/// canonical verifier descriptors
#[test]
fn test_empty_policy_selects_nothing() {
    let policy = PrefixPolicy::new();
    for path in ["", DELEGATED_AUTH_PREFIX, DELEGATED_POP_PREFIX] {
        assert!(policy.select(path).is_none());
    }
    // the fallthrough: the default descriptor serves the consult that
    // selects nothing
    let descriptor = select_with_fallback(&policy, "ops/keys/new", ScriptKind::Authorization);
    assert_eq!(descriptor, CANONICAL_AUTH_VERIFIER.descriptor());
}

/// A delegated prefix entry overrides the default on match for both kinds,
/// and every non-matching path falls back to the canonical verifier of the
/// path's own kind.
#[test]
fn test_delegated_prefix_overrides_the_default() {
    let policy = PrefixPolicy::new()
        .with_prefix(DELEGATED_AUTH_PREFIX, stand_in_descriptor(1))
        .with_prefix(DELEGATED_POP_PREFIX, stand_in_descriptor(2));

    let delegations = [
        (
            DELEGATED_AUTH_PREFIX,
            ScriptKind::Authorization,
            stand_in_descriptor(1),
        ),
        (
            DELEGATED_POP_PREFIX,
            ScriptKind::ProofOfPossession,
            stand_in_descriptor(2),
        ),
    ];
    for (prefix, kind, delegated) in delegations {
        let selected = select_with_fallback(&policy, prefix, kind);
        assert_eq!(selected, delegated);
        assert_ne!(selected.component, canonical_default(kind).component);
    }

    // the fallback serves each kind its own canonical verifier
    assert_eq!(
        select_with_fallback(&policy, "unmanaged/keys/a", ScriptKind::Authorization),
        CANONICAL_AUTH_VERIFIER.descriptor()
    );
    assert_eq!(
        select_with_fallback(&policy, "unmanaged/keys/b", ScriptKind::ProofOfPossession),
        CANONICAL_POP_VERIFIER.descriptor()
    );
}

/// the canonical fallback of one kind
fn canonical_default(kind: ScriptKind) -> ScriptDescriptor {
    canonical_script(ScriptRole::Verifier, kind).descriptor()
}

/// The policy dispatches through the trait object the runtime drives: a
/// `Box<dyn ScriptSelector>` consults exactly as the concrete policy does.
#[test]
fn test_selector_dispatches_through_a_trait_object() {
    let selector = Box::<PrefixPolicy>::default();
    let dynamic: Box<dyn ScriptSelector> = selector;
    assert!(dynamic.select(DELEGATED_AUTH_PREFIX).is_none());

    let dynamic: Box<dyn ScriptSelector> = Box::new(
        PrefixPolicy::new()
            .with_prefix(DELEGATED_POP_PREFIX, stand_in_descriptor(2))
            .with_prefix(DELEGATED_AUTH_PREFIX, stand_in_descriptor(1)),
    );
    assert_eq!(
        dynamic.select(DELEGATED_POP_PREFIX).unwrap(),
        stand_in_descriptor(2)
    );
    assert_eq!(
        dynamic.select("ops/keys/tail").unwrap(),
        stand_in_descriptor(1)
    );
    assert!(dynamic.select("unmanaged").is_none());
}

/// The canonical descriptors pin the committed artifacts: the verifier
/// descriptor of each kind carries that artifact's bytes and its active pin
/// digest, and the companion digests stay pinned in both feature
/// configurations.
#[test]
fn test_default_descriptors_pin_the_committed_artifacts() {
    for (kind, artifact) in [
        (ScriptKind::Authorization, &CANONICAL_AUTH_VERIFIER),
        (ScriptKind::ProofOfPossession, &CANONICAL_POP_VERIFIER),
    ] {
        let descriptor = canonical_default(kind);
        assert_eq!(
            descriptor.component, artifact.bytes,
            "{kind:?}: the descriptor carries the committed component bytes"
        );
        assert_eq!(
            descriptor.digest,
            artifact.digest(),
            "{kind:?}: the descriptor carries the active pin digest"
        );
        // the active pin is the pinned constant of the artifact's bytes
        assert_eq!(
            descriptor.digest,
            active_hash_constant(kind),
            "{kind:?}: the active pin must be the pinned digest constant"
        );
        // the companion digests stay pinned: bytes-hash both ways
        #[cfg(not(feature = "fips"))]
        assert_eq!(descriptor.digest, artifact.blake3);
        #[cfg(feature = "fips")]
        assert_eq!(descriptor.digest, artifact.sha2_256);
        assert_eq!(
            canonical_script(ScriptRole::Verifier, kind).digest(),
            descriptor.digest
        );
    }
}

/// the active pin constant of the canonical verifier's bytes
const fn active_hash_constant(kind: ScriptKind) -> [u8; 32] {
    match kind {
        ScriptKind::Authorization => multi_proof::MOVE_EVERY_ZIG_HASH,
        ScriptKind::ProofOfPossession => multi_proof::ARE_BELONG_TO_US_HASH,
    }
}
