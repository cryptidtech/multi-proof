// SPDX-License-Identifier: Apache-2.0

//! Known-answer tests for the prover byte output of the KKW18 engine.
//!
//! One fixed engine over the default parameter set proves one fixed
//! witness against one pinned statement. The tests pin the proof byte
//! length and the blake3 digest of the full proof bytes, so any change in
//! the framing, the commitment passes, or the challenge derivation moves
//! the pins and shows up in review. The binding inputs, the witness, and
//! the statement are fixed constants, and the statement is re-simulated
//! locally so the pinned table cannot drift from the circuit.
//!
//! The pins describe the default build: the `pqc` profile doubles every
//! engine digest, so the pinned byte length and the pinned 32-octet
//! proof digest belong to the default build, and the pinned test skips
//! under `pqc` while the integration round-trip tests cover the
//! profile.

use std::fmt::Write as _;

use multi_codec::Codec;
use multi_hash::Builder;
use multi_mpcith::{Circuit, Gate, Kkw18, KkwParams};
use zeroize::Zeroizing;

/// pinned byte length of the known-answer proof
const KAT_PROOF_LEN: usize = 16008;

/// pinned blake3 hex digest of the known-answer proof
const KAT_PROOF_DIGEST: &str = "e2b082dad8d8771f1971341bdba988086ff43247a58052ef881bd207b9ad9ebe";

/// binding FS seed of the KAT engine
const FS_SEED: [u8; 32] = [0xC3u8; 32];

/// binding statement digest of the KAT engine
const STATEMENT_DIGEST: [u8; 32] = [0x7Eu8; 32];

/// the witness bits of the known answer
const WITNESS: [bool; 5] = [true, false, false, false, true];

/// the statement bits of the known answer
const STATEMENT: [bool; 3] = [true, false, false];

/// input wires of the KAT circuit
const INPUTS: u32 = 5;

/// a five-input mixed-gate circuit: XOR, constant, XOR with a constant,
/// two AND gates, and NOT, with three output wires
#[derive(Debug, Clone)]
struct KatCircuit {
    gates: Vec<Gate>,
    outputs: Vec<u32>,
}

impl KatCircuit {
    /// one KAT circuit instance
    fn new() -> Self {
        Self {
            gates: vec![
                Gate::Xor { a: 0, b: 1 },           // 5
                Gate::Const(true),                  // 6
                Gate::XorConst { a: 2, c: true },   // 7
                Gate::And { a: 5, b: 7 },           // 8
                Gate::Not { a: 3 },                 // 9
                Gate::And { a: 8, b: 9 },           // 10
                Gate::Xor { a: 10, b: 4 },          // 11
                Gate::XorConst { a: 11, c: false }, // 12
                Gate::And { a: 11, b: 7 },          // 13
            ],
            outputs: vec![8, 12, 13],
        }
    }
}

impl Circuit for KatCircuit {
    fn num_inputs(&self) -> u32 {
        INPUTS
    }

    fn gates(&self) -> &[Gate] {
        &self.gates
    }

    fn output_wires(&self) -> &[u32] {
        &self.outputs
    }

    fn clone_box(&self) -> Box<dyn Circuit> {
        Box::new(self.clone())
    }
}

/// the wire value as an index into the wire vector
fn wire(value: u32) -> usize {
    usize::try_from(value).expect("the KAT circuit wires fit usize")
}

/// simulate the circuit on the input bits and return the statement bits
fn evaluate(circuit: &KatCircuit, inputs: &[bool]) -> Vec<bool> {
    let mut wires: Vec<bool> = inputs.to_vec();
    for gate in circuit.gates() {
        match *gate {
            Gate::Xor { a, b } => wires.push(wires[wire(a)] ^ wires[wire(b)]),
            Gate::And { a, b } => wires.push(wires[wire(a)] & wires[wire(b)]),
            Gate::Not { a } => wires.push(!wires[wire(a)]),
            Gate::Const(value) => wires.push(value),
            Gate::XorConst { a, c } => wires.push(wires[wire(a)] ^ c),
            _ => unreachable!("the engine defines no other gates"),
        }
    }
    circuit
        .output_wires()
        .iter()
        .map(|&value| wires[wire(value)])
        .collect()
}

/// the KAT engine over the default parameter set
fn kat_engine() -> Kkw18 {
    Kkw18::new(
        KkwParams::picnic3_l1(),
        &KatCircuit::new(),
        FS_SEED,
        STATEMENT_DIGEST,
    )
    .expect("the KAT circuit installs")
}

/// the known-answer proof, generated fresh on every call
fn kat_proof() -> Vec<u8> {
    let engine = kat_engine();
    let witness = Zeroizing::new(WITNESS.to_vec());
    engine
        .prove(&witness, &STATEMENT)
        .expect("the known answer proves")
}

/// lowercase hex of the blake3 digest of the bytes
fn blake3_hex(bytes: &[u8]) -> String {
    let mut builder = Builder::new(Codec::Blake3).expect("builder");
    builder.update(bytes);
    builder.output_len(32);
    let digest = builder.try_build().expect("digest");
    let mut hex = String::with_capacity(64);
    for byte in digest.as_ref() {
        write!(hex, "{byte:02x}").expect("the digest hex writes");
    }
    hex
}

#[test]
fn test_kat_statement_matches_the_circuit() {
    assert_eq!(
        evaluate(&KatCircuit::new(), &WITNESS),
        STATEMENT.to_vec(),
        "the pinned statement matches the circuit output"
    );
}

/// KAT 1: the proof byte length and the proof digest match the pins
///
/// The pins are the default-profile framing: the `pqc` profile doubles
/// every engine digest, so the test skips under `pqc`.
#[test]
#[cfg_attr(
    feature = "pqc",
    ignore = "the pins describe the default-profile framing, and the pqc profile doubles every engine digest"
)]
fn test_kat_proof_length_and_digest() {
    let proof = kat_proof();
    assert_eq!(proof.len(), KAT_PROOF_LEN, "the pinned length moved");
    assert_eq!(
        blake3_hex(&proof),
        KAT_PROOF_DIGEST,
        "the pinned digest moved"
    );
}

/// KAT 2: proving twice under the same binding inputs is byte identical
#[test]
fn test_kat_prove_is_deterministic() {
    let first = kat_proof();
    let second = kat_proof();
    assert_eq!(first, second, "repeated proving is byte identical");
}

/// KAT 3: one flipped byte in the middle of the proof breaks it
#[test]
fn test_kat_tampered_proof_rejects() {
    let engine = kat_engine();
    let mut proof = kat_proof();
    let mid = proof.len() / 2;
    proof[mid] ^= 0x01;
    assert!(
        engine.verify(&proof, &STATEMENT).is_err(),
        "a flipped middle byte rejects"
    );
}

/// KAT 4: the pinned proof verifies against the pinned statement
#[test]
fn test_kat_proof_verifies() {
    let engine = kat_engine();
    let proof = kat_proof();
    engine
        .verify(&proof, &STATEMENT)
        .expect("the pinned proof verifies");
}
