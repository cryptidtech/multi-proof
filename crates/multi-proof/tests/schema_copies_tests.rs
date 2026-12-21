// SPDX-License-Identifier: Apache-2.0

//! The equality of the two `Instruction` union definitions.
//!
//! The `multiproof` schema of this crate carries its own copy of the
//! `Instruction` union and of the shared types, because a BARE schema
//! file holds no cross-crate copy. The `transcript` schema of
//! `multi-transcript` is the original member list, and this test pins
//! the equality of the two union definitions, so the copies never drift
//! in review.

/// the `transcript` schema of `multi-transcript`: the original union
const TRANSCRIPT_SCHEMA: &str =
    include_str!("../../multi-transcript/schemas/vbare/transcript/v1.bare");

/// the `multiproof` schema of this crate: the self-contained copy
const MULTIPROOF_SCHEMA: &str = include_str!("../../multi-proof/schemas/vbare/multiproof/v1.bare");

/// The exact text of the `type Instruction union` block, from the header
/// line through its closing brace.
fn union_of(schema: &str) -> String {
    let start = schema
        .find("type Instruction union {")
        .expect("the schema carries the Instruction union");
    let tail = &schema[start..];
    // the union members carry no nested braces, so the first closing
    // brace at the start of a line closes the union; the needle is
    // three bytes
    let end = tail.find("\n}\n").expect("the union closes") + 3;
    tail[..end].trim().to_string()
}

#[test]
fn instruction_union_copies_match() {
    assert_eq!(
        union_of(TRANSCRIPT_SCHEMA),
        union_of(MULTIPROOF_SCHEMA),
        "the two union definitions"
    );
}
