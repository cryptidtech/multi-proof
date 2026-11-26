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
//!
//! The program policy surface is the container counterpart:
//! [`ProgramPolicy`] resolves a key path to the pinned verifier program
//! descriptor the uniform pipeline's program run executes — the same
//! prefix rules over program digests, and no entry matches, the canonical
//! default program drives the run.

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

/// the delegated, prefix-keyed program policy
///
/// A [`ProgramPolicy`] resolves a key path to the pinned verifier program
/// the key path's verification runs: the entries carry a program
/// descriptor — the program bytes and the digest those bytes must hash to
/// before execution — keyed by key-path prefix. The entry whose prefix is
/// the longest match of the consulted key path selects, an earlier entry
/// wins an equal-length tie, so the selection is a pure function of the
/// entry order, and a key path no entry prefixes selects nothing, which
/// drives the canonical default program instead.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProgramPolicy {
    /// the delegated entries, keyed by key-path prefix, in caller order
    entries: Vec<(String, multi_transcript::ProgramDescriptor)>,
}

impl ProgramPolicy {
    /// create an empty program policy
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// add a delegated entry for a key-path prefix
    ///
    /// The prefix selects every key path it prefixes; the longest match
    /// wins, and an earlier entry wins an equal-length tie.
    #[must_use]
    pub fn with_prefix(
        mut self,
        prefix: impl Into<String>,
        descriptor: multi_transcript::ProgramDescriptor,
    ) -> Self {
        self.entries.push((prefix.into(), descriptor));
        self
    }

    /// resolve the pinned program descriptor for a key path
    ///
    /// The entry whose prefix is the longest match of `key_path` selects,
    /// an earlier entry wins an equal-length tie, and a key path no entry
    /// prefixes resolves to `None`.
    #[must_use]
    pub fn select(&self, key_path: &str) -> Option<&multi_transcript::ProgramDescriptor> {
        let mut selected: Option<(&str, &multi_transcript::ProgramDescriptor)> = None;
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
        selected.map(|(_, descriptor)| descriptor)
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

    /// a pinned program descriptor over a one-step verifier program
    fn program_descriptor(tag: u8) -> multi_transcript::ProgramDescriptor {
        let program = multi_transcript::Program::new(
            multi_transcript::ProgramRole::Verifier,
            vec![multi_transcript::Instruction::Absorb {
                data_id: b"pipeline/policy-unit".to_vec(),
            }],
        )
        .unwrap();
        let mut descriptor = multi_transcript::ProgramDescriptor::new(program);
        descriptor.digest[tag as usize] ^= 0x01;
        descriptor
    }

    #[test]
    fn test_program_policy_longest_prefix_selects() {
        let policy = ProgramPolicy::new()
            .with_prefix("example/", program_descriptor(0))
            .with_prefix("example/published-key-path", program_descriptor(1));
        assert!(policy.select("other/path").is_none());
        assert_eq!(
            policy.select("example/path").unwrap(),
            &program_descriptor(0)
        );
        assert_eq!(
            policy.select("example/published-key-path").unwrap(),
            &program_descriptor(1)
        );
    }

    #[test]
    fn test_program_policy_ties_and_defaults() {
        let policy = ProgramPolicy::new()
            .with_prefix("example/", program_descriptor(3))
            .with_prefix("example/", program_descriptor(4));
        // the selection is a pure function of the entry order: the same
        // policy always selects the earlier entry
        let selected = policy.select("example/other").unwrap();
        let again = policy.select("example/other").unwrap();
        assert_eq!(selected, again);

        // a key path no entry prefixes selects nothing, which drives the
        // canonical default program
        assert!(ProgramPolicy::new().select("any/path").is_none());
    }

    #[test]
    fn test_program_policy_descriptor_pins_the_digest() {
        // a descriptor over the canonical default program pins its own
        // bytes, and a digest that does not match the program bytes fails
        // the pin check
        let descriptor =
            multi_transcript::ProgramDescriptor::new(crate::program::default_program());
        descriptor
            .check()
            .expect("the descriptor pins its own bytes");
        let mut tampered = descriptor.clone();
        tampered.digest[0] ^= 0x01;
        assert!(tampered.check().is_err());
    }

    /// the digest the canonical default program pins in the default
    /// build: blake3-256 over the program's canonical wire bytes
    #[cfg(not(feature = "fips"))]
    const DEFAULT_PROGRAM_DIGEST: [u8; 32] = [
        0x5e, 0x0b, 0x7d, 0x3d, 0xe2, 0xbf, 0xbf, 0x51, 0xea, 0xd0, 0xea, 0x95, 0x22, 0x97, 0xd0,
        0x90, 0x8e, 0x78, 0xe1, 0xc1, 0x57, 0x11, 0x2b, 0xd9, 0xae, 0xb3, 0x44, 0x52, 0x69, 0xc7,
        0x57, 0x14,
    ];

    /// the digest the canonical default program pins under the `fips`
    /// feature: SHA2-256 over the same canonical wire bytes
    #[cfg(feature = "fips")]
    const DEFAULT_PROGRAM_DIGEST: [u8; 32] = [
        0xbb, 0xc0, 0xe7, 0x23, 0x7d, 0xc8, 0x96, 0x8f, 0xb5, 0xe6, 0x2c, 0x0f, 0xbe, 0xc9, 0xf5,
        0x0f, 0x8b, 0xea, 0x8c, 0x78, 0x9e, 0xb8, 0x8c, 0x92, 0x7d, 0x5c, 0x4d, 0xd3, 0xa1, 0x41,
        0x10, 0x59,
    ];

    #[test]
    fn test_program_digests_pin_the_configuration() {
        // the descriptive digest rule is a build-time choice: blake3-256
        // in the default build and SHA2-256 under the `fips` feature, the
        // same two rules the multiproof digest rules run under. The known
        // digests pin the crate's feature wiring, so a wiring that loses
        // the digest rule fails here instead of silently pinning the other
        // configuration's digest — the two values over the same canonical
        // program bytes differ.
        let descriptor =
            multi_transcript::ProgramDescriptor::new(crate::program::default_program());
        assert_eq!(descriptor.digest, DEFAULT_PROGRAM_DIGEST);
        descriptor
            .check()
            .expect("the descriptor pins a digest of its own bytes");
        let mut tampered = descriptor.clone();
        tampered.digest[0] ^= 0x01;
        assert!(tampered.check().is_err());
    }
}
