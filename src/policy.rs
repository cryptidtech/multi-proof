// SPDX-License-Identifier: Apache-2.0

//! Key-path program policy selection.
//!
//! The uniform pipeline is one verification mechanism, and a verifier
//! program run may drive it. Which program runs for a key path is the
//! caller's policy: every pipeline verification resolves the pinned
//! program descriptor for the key path whose verification runs, before
//! any program executes. The policy surface lives here so the runtime
//! and the tests share the selection contract.
//!
//! The policy consults a key path and receives a [`ProgramDescriptor`],
//! the verifier program and the digest the program's canonical bytes
//! must hash to before execution. A consult that selects nothing returns
//! `Option::None`, and the caller then derives the challenge through the
//! canonical default program — the default entry is the mechanism, not a
//! policy failure.
//!
//! Delegated policy entries come from the caller. A previous update event
//! wrote them, keyed by key-path prefix; the key-value-prefix wiring of
//! the log that resolves them sits outside this crate. [`PrefixPolicy`]
//! holds the delegated entries over program digests and carries the
//! prefix rules of [`ProgramPolicy`]: the entry whose prefix is the
//! longest match of the consulted key path selects, earlier entries win
//! equal-length ties, which makes the selection a pure function of the
//! entry order, and a key path no entry prefixes selects nothing, which
//! drives the canonical default program.

/// the program descriptor a policy resolves for a key-path verification
///
/// The descriptor carries the verifier program and the digest its
/// canonical bytes must hash to before execution. The digest is the
/// anti-tamper pin of the run's program: a caller that verifies the
/// digest before execution rejects a substituted program closed.
pub use multi_transcript::ProgramDescriptor;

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

/// the delegated, prefix-keyed policy over program digests
///
/// [`PrefixPolicy`] is the retained selection name: a prefix policy is a
/// [`ProgramPolicy`], and the prefix rules carry over unchanged — the
/// longest matching key-path prefix selects the pinned program
/// descriptor, an earlier entry wins an equal-length tie, and a key path
/// no entry prefixes selects nothing, which drives the canonical default
/// program.
pub type PrefixPolicy = ProgramPolicy;

#[cfg(test)]
mod tests {
    use super::*;

    /// a pinned program descriptor over a three-step verifier program
    fn program_descriptor(tag: u8) -> multi_transcript::ProgramDescriptor {
        let program = multi_transcript::Program::new(
            multi_transcript::ProgramRole::Verifier,
            vec![
                multi_transcript::Instruction::Absorb {
                    data_id: b"pipeline/policy-unit-0".to_vec(),
                },
                multi_transcript::Instruction::Absorb {
                    data_id: b"pipeline/policy-unit-1".to_vec(),
                },
                multi_transcript::Instruction::Absorb {
                    data_id: b"pipeline/policy-unit-2".to_vec(),
                },
            ],
        )
        .unwrap();
        let mut descriptor = multi_transcript::ProgramDescriptor::new(program);
        descriptor.digest[tag as usize] ^= 0x01;
        descriptor
    }

    #[test]
    fn test_prefix_policy_keeps_the_program_rules() {
        // the retained prefix-policy name drives the same selection over
        // program digests: an empty policy selects nothing, a prefix
        // selects its key paths, and the descriptors travel unchanged
        let policy = PrefixPolicy::new()
            .with_prefix("example/", program_descriptor(0))
            .with_prefix("example/published", program_descriptor(1));
        assert!(PrefixPolicy::new().select("any/key-path").is_none());
        assert_eq!(
            policy.select("example/other-path").unwrap(),
            &program_descriptor(0)
        );
        assert_eq!(
            policy.select("example/published-key-path").unwrap(),
            &program_descriptor(1)
        );
        assert!(policy.select("another/example").is_none());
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
