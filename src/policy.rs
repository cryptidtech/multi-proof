// SPDX-License-Identifier: Apache-2.0

//! Key-path script policy selection.
//!
//! The uniform pipeline is one verification mechanism, and a script run may
//! drive it. Which script runs for a key path is the caller's policy: every
//! scripted verification resolves the descriptor for the key path whose
//! verification runs, before any script instantiates. The policy surface
//! lives here so the runtime and the tests share the selection contract.
//!
//! A policy consults a [`ScriptSelector`] with a key path and receives a
//! [`ScriptDescriptor`], the pair of wasm component bytes and the digest
//! the bytes must hash to before instantiation. A consult that selects
//! nothing returns `Option::None`, and the caller then verifies through the
//! native pipeline itself — the native path is the mechanism, not a policy
//! failure.
//!
//! Delegated policy entries come from the caller. A previous update event
//! wrote them, keyed by key-path prefix; the key-value-prefix wiring of the
//! log that resolves them sits outside this crate. [`PrefixPolicy`] holds
//! the delegated entries and selects the entry whose prefix is the longest
//! match of the consulted key path; earlier entries win equal-length ties,
//! which makes the selection a pure function of the entry order. When no
//! entry matches, a caller may fall back to its own default descriptor —
//! typically the canonical pinned script artifacts — or verify through the
//! native pipeline itself.

/// the script a policy resolves for a key-path verification
///
/// The descriptor carries the wrapped wasm component bytes and the digest
/// those bytes must hash to before the component instantiates. The digest
/// is the anti-tamper pin of the run's component: a caller that verifies the
/// digest before instantiation rejects a substituted component closed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScriptDescriptor {
    /// the wasm component bytes of the selected script
    pub component: Vec<u8>,
    /// the digest the component's bytes must hash to before instantiation
    pub digest: [u8; 32],
}

/// resolves the script a key-path verification runs under
///
/// The selector is the policy point of the runtime: a consult returns the
/// descriptor of the script the key path's verification runs, or `None`
/// when the policy selects nothing and the caller verifies through the
/// native pipeline.
pub trait ScriptSelector {
    /// the descriptor for `key_path`, or `None` when the policy selects
    /// nothing
    fn select(&self, key_path: &str) -> Option<ScriptDescriptor>;
}

/// the delegated, prefix-keyed script policy
///
/// A [`PrefixPolicy`] resolves a key path by its matching prefixes: the
/// entry whose key-path prefix is the longest match selects the descriptor.
/// An earlier entry wins an equal-length tie, so the selection is a pure
/// function of the entry order, and a key path no entry prefixes selects
/// nothing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PrefixPolicy {
    /// the delegated entries, keyed by key-path prefix, in caller order
    entries: Vec<(String, ScriptDescriptor)>,
}

impl PrefixPolicy {
    /// create an empty prefix policy
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// add a delegated entry for a key-path prefix
    ///
    /// The prefix selects every key path it prefixes; the longest match
    /// wins, and an earlier entry wins an equal-length tie.
    #[must_use]
    pub fn with_prefix(mut self, prefix: impl Into<String>, descriptor: ScriptDescriptor) -> Self {
        self.entries.push((prefix.into(), descriptor));
        self
    }
}

impl ScriptSelector for PrefixPolicy {
    fn select(&self, key_path: &str) -> Option<ScriptDescriptor> {
        let mut selected: Option<(&str, &ScriptDescriptor)> = None;
        for (prefix, descriptor) in &self.entries {
            if !key_path.starts_with(prefix.as_str()) {
                continue;
            }
            if selected.is_some_and(|(best, _)| prefix.len() <= best.len()) {
                // an equal-length tie keeps the earlier entry, and a shorter
                // prefix never replaces a longer one
                continue;
            }
            selected = Some((prefix.as_str(), descriptor));
        }
        selected.map(|(_, descriptor)| descriptor.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn descriptor(tag: u8) -> ScriptDescriptor {
        ScriptDescriptor {
            component: vec![tag],
            digest: [tag; 32],
        }
    }

    #[test]
    fn test_empty_policy_selects_nothing() {
        let policy = PrefixPolicy::new();
        assert!(policy.select("any/key-path").is_none());
    }

    #[test]
    fn test_a_prefix_selects_its_key_paths() {
        let policy = PrefixPolicy::new().with_prefix("example/", descriptor(1));
        assert!(policy.select("example/published-key-path").is_some());
        assert!(policy.select("example").is_none());
        assert!(policy.select("another/example").is_none());
    }

    #[test]
    fn test_the_longest_prefix_selects() {
        let policy = PrefixPolicy::new()
            .with_prefix("example/", descriptor(1))
            .with_prefix("example/published", descriptor(2));
        let selected = policy.select("example/published-key-path").unwrap();
        // the deeper prefix wins over the shorter one
        assert_eq!(selected, descriptor(2));
        let selected = policy.select("example/other-path").unwrap();
        assert_eq!(selected, descriptor(1));
    }

    #[test]
    fn test_an_earlier_entry_wins_an_equal_length_tie() {
        let mut policy = PrefixPolicy::new();
        policy = policy.with_prefix("example/", descriptor(1));
        policy = policy.with_prefix("example/", descriptor(2));
        // the selection is a pure function of the entry order: the
        // same policy always selects the earlier entry
        assert_eq!(policy.select("example/other").unwrap(), descriptor(1));
        assert_eq!(policy.select("example/other").unwrap(), descriptor(1));
    }

    #[test]
    fn test_descriptors_travel_unchanged() {
        let policy = PrefixPolicy::new().with_prefix("example/", descriptor(7));
        let selected = policy.select("example/path").unwrap();
        assert_eq!(selected.component, vec![7u8]);
        assert_eq!(selected.digest, [7u8; 32]);
    }
}
