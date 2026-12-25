// SPDX-License-Identifier: Apache-2.0

//! P4-B audit-fix probes of the readable form (plan 0005 phase 3)
//!
//! One probe per fix of MP-05, MP-06, and MP-07. The MP-05 and MP-06
//! probes fail on the pre-fix code and pin the fixed behavior. The
//! MP-07 probes pin the entry cap and an overlong readable claim,
//! whose outcome the pre-fix code reached only after the whole table
//! decoded and post-fix before any entry decodes. The target needs the
//! `mock-possession` feature, which only a debug build compiles: the
//! run is the `mock-possession` CI test.

use core::fmt::Write as _;

use multi_base::{Base, encode};
use multi_codec::Codec;
use multi_proof::possession::MockGenerator;
use multi_proof::{Builder, MAX_PUBLIC_VALUES, Multiproof, PossessionGenerator, PublicValue};
use multi_transcript::{Instruction, Transcript, TranscriptRole, ValueIndex};

/// the SHA2-512 code of the default hash sigil, the value 0 entry
const SHA2_512_CODE: u8 = 0x13;

/// the multibase string of one byte string, the readable form
fn multibase(bytes: &[u8]) -> String {
    encode(Base::Base58Btc, bytes).expect("base58btc encoding is valid")
}

/// the multibase string of the verifier transcript of the fixtures
fn verifier_string() -> String {
    let transcript = Transcript::<Instruction>::new(
        TranscriptRole::Verifier,
        vec![
            Instruction::Push(ValueIndex::new(0)),
            Instruction::Push(ValueIndex::new(0)),
            Instruction::CheckEqVerify,
        ],
    )
    .expect("the transcript builds");
    multibase(&transcript.encode())
}

/// the readable container with `count` public values and one check
fn readable_table(count: usize) -> String {
    let sigil = multibase(&[SHA2_512_CODE]);
    let filler = multibase(&[0x01]);
    let mut json =
        format!("{{\"purpose\":1,\"family\":0,\"public_values\":[{{\"bytes\":\"{sigil}\"}}");
    for _ in 1..count {
        json.push_str(",{\"bytes\":\"");
        json.push_str(&filler);
        json.push_str("\"}");
    }
    format!(
        "{json}],\"verifier\":\"{}\",\"prover\":null}}",
        verifier_string()
    )
}

/// the mock generator serves only the mock key codec, never the two
/// ML-KEM public key codecs (MP-05)
#[test]
fn mock_generator_serves_only_the_mock_key_codec() {
    let mock = MockGenerator;
    assert_eq!(mock.key_codecs(), &[Codec::MockKemPop]);
}

/// the container build enforces the same instruction cap the wire path
/// enforces (MP-06)
#[test]
fn container_build_rejects_more_instructions_than_the_cap() {
    // the shallow instruction list of one push and its pop
    let mut instructions = Vec::new();
    for _ in 0..128 {
        instructions.push(Instruction::Push(ValueIndex::new(0)));
        instructions.push(Instruction::Pop);
    }
    instructions.push(Instruction::Push(ValueIndex::new(0)));
    instructions.push(Instruction::Push(ValueIndex::new(0)));
    instructions.push(Instruction::CheckEqVerify);
    let build = Builder::new(1u8, 0u8)
        .public_values(vec![PublicValue::Bytes(vec![0x42]); 8])
        .verifier(instructions)
        .try_build();
    assert!(build.is_err(), "259 instructions reject at the build");
}

/// the readable table rejects a count over the entry cap (MP-07)
///
/// The readable field carries the sigil entry first, so the cap
/// applies to `MAX_PUBLIC_VALUES + 1` entries: one over the cap is two
/// over the entries of a valid table.
#[test]
fn readable_table_stops_at_the_entry_cap() {
    let json = readable_table(MAX_PUBLIC_VALUES + 2);
    let err = serde_json::from_str::<Multiproof<u8, u8>>(&json)
        .expect_err("the table over the cap rejects");
    assert!(err.to_string().contains("exceeds maximum"), "cap: {err}");
}

/// the readable table stops before decoding the entry over the cap
/// (MP-15, MP-07)
///
/// The table carries the sigil entry and 255 filler entries, the
/// maximum valid table, and one entry over the cap whose digits do not
/// decode under base58btc. Before the counting visitor the readable
/// list materialized whole before the count checked, so the decoder
/// reached the base decode of the entry over the cap and surfaced a
/// parse error. The counting visitor rejects the first entry past the
/// cap without its decode, so the error is the cap.
#[test]
fn readable_table_stops_before_decoding_the_entry_over_the_cap() {
    let sigil = multibase(&[SHA2_512_CODE]);
    let filler = multibase(&[0x01]);
    let mut json =
        format!("{{\"purpose\":1,\"family\":0,\"public_values\":[{{\"bytes\":\"{sigil}\"}}");
    for _ in 1..MAX_PUBLIC_VALUES {
        json.push_str(",{\"bytes\":\"");
        json.push_str(&filler);
        json.push_str("\"}");
    }
    // the first entry over the cap: a structurally valid entry whose
    // digits do not decode
    json.push_str(",{\"bytes\":\"z0OIl\"}]");
    write!(
        json,
        ",\"verifier\":\"{}\",\"prover\":null}}",
        verifier_string()
    )
    .expect("the verifier field formats");
    let err = serde_json::from_str::<Multiproof<u8, u8>>(&json)
        .expect_err("the table over the cap rejects");
    assert!(err.to_string().contains("exceeds maximum"), "cap: {err}");
}

/// the readable claim rejects an overlong encoded string (MP-07)
#[test]
fn readable_claim_rejects_an_overlong_encoded_string() {
    // the multibase string of 2 MiB: every '1' digit is one zero octet,
    // so the claim is over the encoded cap and its decode is over the
    // value cap
    let overlong = format!("z{}", "1".repeat(2 * 1024 * 1024));
    let json = format!(
        "{{\"purpose\":1,\"family\":0,\"public_values\":[{{\"bytes\":\"{overlong}\"}}],\
         \"verifier\":\"{}\",\"prover\":null}}",
        verifier_string()
    );
    let err =
        serde_json::from_str::<Multiproof<u8, u8>>(&json).expect_err("the overlong claim rejects");
    assert!(err.to_string().contains("exceeds maximum"), "cap: {err}");
}
