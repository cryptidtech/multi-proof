// SPDX-License-Identifier: Apache-2.0

//! P4-B audit-cap probes of the sealed form (plan 0005 phase 3, MP-02)
//!
//! The list counts of the sealed body reject above their caps before
//! any conversion allocates. The value-count probe pins the rejection
//! of a body whose value list is over the cap: the fixed code reports
//! the count cap before it reads the transcripts, the pre-fix code
//! reached the same reject after the conversions. The instruction-count
//! probe pins the reject of a verifier list over the transcript cap in
//! both codes. This target needs the `vbare` feature.

use ::vbare::{DecodeError, DecodeErrorKind, Versioned as _};
use multi_proof::serde::vbare::{MultiproofVersioned, SCHEMA_VERSION, VbareValue, multiproof_v1};
use multi_proof::{Error, MAX_PUBLIC_VALUES, Multiproof};
use multi_transcript::MAX_INSTRUCTIONS;
use multi_util::serde::vbare::WireError;

/// the body of the probes: one purpose and family, a value list of some
/// size, and a verifier of some instruction list
fn sealed_body(value_count: usize, instructions: Vec<multiproof_v1::Instruction>) -> Vec<u8> {
    let body = multiproof_v1::Multiproof {
        purpose: ::vbare::Bytes::copy_from_slice(&[0x01, 0x00, 0x01]),
        family: ::vbare::Bytes::copy_from_slice(&[0x01, 0x00, 0x01]),
        public_values: (0..value_count)
            .map(|_| multiproof_v1::PublicValue::Bytes(::vbare::Bytes::copy_from_slice(&[0x4a])))
            .collect(),
        verifier: multiproof_v1::Transcript { instructions },
        prover: multiproof_v1::Transcript {
            instructions: Vec::new(),
        },
    };
    MultiproofVersioned::seal_to_vec(&body, SCHEMA_VERSION).expect("the body seals")
}

/// the value list of a body rejects above the entry cap
#[test]
fn sealed_table_rejects_a_value_count_over_the_cap() {
    // the verifier of a valid container: the count cap must be the
    // first violated rule for the probe to pin the count rejection
    let verifier = vec![
        multiproof_v1::Instruction::Push(multiproof_v1::Push { index: 0 }),
        multiproof_v1::Instruction::Push(multiproof_v1::Push { index: 0 }),
        multiproof_v1::Instruction::CheckEqVerify,
    ];
    let sealed = sealed_body(MAX_PUBLIC_VALUES + 1, verifier);
    let err = Multiproof::<Id, Id>::open(&sealed).expect_err("the value list over the cap rejects");
    assert!(err.to_string().contains("exceeds maximum"), "cap: {err}");
}

/// the verifier list of a body rejects above the transcript cap
#[test]
fn sealed_verifier_rejects_an_instruction_count_over_the_cap() {
    let sealed = sealed_body(
        3,
        vec![multiproof_v1::Instruction::CheckEqVerify; MAX_INSTRUCTIONS + 1],
    );
    match Multiproof::<Id, Id>::open(&sealed) {
        Err(Error::Transcript(_)) => {}
        other => panic!("the count rejects as a transcript error: {other:?}"),
    }
}

/// the purpose or family value of the probes: the sealed bytes of the
/// schema version `1` and one value octet
#[derive(Debug, Clone, PartialEq, Eq)]
struct Id(u8);

impl VbareValue for Id {
    fn seal(&self) -> Result<Vec<u8>, WireError> {
        Ok(vec![0x01, 0x00, self.0])
    }

    fn open(bytes: &[u8]) -> Result<Self, WireError> {
        match bytes {
            [0x01, 0x00, value] => Ok(Self(*value)),
            _ => Err(WireError::Decode(DecodeError::with_detail(
                DecodeErrorKind::UnsupportedVersion,
                0,
                "the value is not the sealed bytes of an Id",
            ))),
        }
    }
}
