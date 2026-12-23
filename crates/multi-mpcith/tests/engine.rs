// SPDX-License-Identifier: Apache-2.0

//! Prover and verifier round trip of the KKW18 engine through the public
//! integration API.
//!
//! The tests run installed engines over a local mixed-gate circuit:
//! prove and verify on computed statements, determinism across engines,
//! rejection of foreign binding inputs, foreign statements, mismatched
//! witnesses, wrong-length vectors, empty proofs, and single-byte flips
//! across the framed proof regions.

use multi_mpcith::{Circuit, Error, Gate, Kkw18, KkwParams};

/// input wires of the test circuit
const INPUTS: u32 = 5;

/// binding FS seed of the primary test engines
const FS_SEED: [u8; 32] = [0x5Au8; 32];

/// binding statement digest of the primary test engines
const STATEMENT_DIGEST: [u8; 32] = [0xA7u8; 32];

/// FS seed of a reject engine with a foreign binding seed
const ALT_FS_SEED: [u8; 32] = [0x19u8; 32];

/// statement digest of a reject engine with a foreign binding digest
const ALT_STATEMENT_DIGEST: [u8; 32] = [0x3Du8; 32];

/// proof size cap in bytes, matching the family container cap
const PROOF_CAP: usize = 16 * 1024 * 1024;

/// byte length of one engine digest, matching the build profile
///
/// The engine keeps its digest length private, so the integration tests
/// mirror it: 32 octets in the default build and 64 octets under the
/// `pqc` profile.
const DIGEST: usize = if cfg!(feature = "pqc") { 64 } else { 32 };

/// byte length of one seed-opening entry: node index plus seed
const OPENING_ENTRY: usize = 4 + DIGEST;

/// a five-input mixed-gate circuit: XOR, constant, XOR with a constant,
/// two AND gates, and NOT, with three output wires
#[derive(Debug, Clone)]
struct MixedCircuit {
    gates: Vec<Gate>,
    outputs: Vec<u32>,
}

impl MixedCircuit {
    /// one mixed circuit instance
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

impl Circuit for MixedCircuit {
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
    usize::try_from(value).expect("the test circuit wires fit usize")
}

/// simulate the circuit on the input bits and return the statement bits
fn evaluate(circuit: &MixedCircuit, inputs: &[bool]) -> Vec<bool> {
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

/// the statement the test circuit produces for the witness bits
fn statement_of(witness: &[bool]) -> Vec<bool> {
    evaluate(&MixedCircuit::new(), witness)
}

/// the witness patterns of the round trip, all-zero and all-one included
fn witness_patterns() -> Vec<Vec<bool>> {
    vec![
        vec![false; 5],
        vec![true; 5],
        vec![true, false, true, false, true],
        vec![false, true, false, true, false],
        vec![true, true, false, true, true],
    ]
}

/// an engine over the default parameter set and the given binding inputs
fn bound_engine(fs_seed: [u8; 32], statement_digest: [u8; 32]) -> Kkw18 {
    Kkw18::new(
        KkwParams::picnic3_l1(),
        &MixedCircuit::new(),
        fs_seed,
        statement_digest,
    )
    .expect("the test circuit installs")
}

/// a primary test engine over the fixed binding inputs
fn primary_engine() -> Kkw18 {
    bound_engine(FS_SEED, STATEMENT_DIGEST)
}

#[test]
fn test_prove_verify_round_trip() {
    let engine = primary_engine();
    for witness in witness_patterns() {
        let statement = statement_of(&witness);
        let proof = engine.prove(&witness, &statement).expect("prove succeeds");
        assert!(!proof.is_empty(), "the proof carries bytes");
        engine
            .verify(&proof, &statement)
            .expect("verify accepts the proof");
    }
}

#[test]
fn test_proof_respects_size_cap() {
    let engine = primary_engine();
    let witness = vec![true, false, false, true, false];
    let statement = statement_of(&witness);
    let proof = engine.prove(&witness, &statement).expect("prove succeeds");
    assert!(!proof.is_empty(), "the proof carries bytes");
    assert!(
        proof.len() <= PROOF_CAP,
        "the proof stays under the size cap"
    );
}

#[test]
fn test_prove_is_deterministic() {
    let engine = primary_engine();
    let witness = vec![true, false, false, true, false];
    let statement = statement_of(&witness);
    let first = engine.prove(&witness, &statement).expect("first prove");
    let second = engine.prove(&witness, &statement).expect("second prove");
    assert_eq!(first, second, "proving is byte-identical");
    let fresh = bound_engine(FS_SEED, STATEMENT_DIGEST);
    fresh
        .verify(&first, &statement)
        .expect("a fresh engine accepts the proof");
}

#[test]
fn test_foreign_binding_inputs_reject() {
    let engine = primary_engine();
    let witness = vec![true, false, false, true, false];
    let statement = statement_of(&witness);
    let proof = engine.prove(&witness, &statement).expect("prove succeeds");
    let seeded = bound_engine(ALT_FS_SEED, STATEMENT_DIGEST);
    let err = seeded
        .verify(&proof, &statement)
        .expect_err("a foreign FS seed rejects");
    assert!(matches!(err, Error::ChallengeMismatch(_)), "{err:?}");
    let digested = bound_engine(FS_SEED, ALT_STATEMENT_DIGEST);
    let err = digested
        .verify(&proof, &statement)
        .expect_err("a foreign statement digest rejects");
    assert!(matches!(err, Error::ChallengeMismatch(_)), "{err:?}");
}

#[test]
fn test_foreign_statement_rejects() {
    let engine = primary_engine();
    let witness = vec![true, false, false, true, false];
    let statement = statement_of(&witness);
    let proof = engine.prove(&witness, &statement).expect("prove succeeds");
    let mut foreign = statement;
    foreign[0] = !foreign[0];
    let err = engine
        .verify(&proof, &foreign)
        .expect_err("a foreign statement rejects");
    assert!(matches!(err, Error::OutputMismatch(_)), "{err:?}");
}

#[test]
fn test_witness_statement_mismatch_rejects_at_prove() {
    let engine = primary_engine();
    let witness = vec![true, false, false, false, false];
    let statement = statement_of(&witness);
    let mut claimed = statement.clone();
    claimed[0] = !claimed[0];
    let err = engine
        .prove(&witness, &claimed)
        .expect_err("a false statement rejects");
    assert!(matches!(err, Error::InvalidWitness(_)), "{err:?}");
    let mut wrong = witness;
    wrong[2] = !wrong[2];
    let err = engine
        .prove(&wrong, &statement)
        .expect_err("a foreign witness rejects");
    assert!(matches!(err, Error::InvalidWitness(_)), "{err:?}");
}

#[test]
fn test_wrong_length_vectors_reject() {
    let engine = primary_engine();
    let witness = vec![true, false, false, true, false];
    let statement = statement_of(&witness);
    let err = engine
        .prove(&witness[..4], &statement)
        .expect_err("a short witness rejects");
    assert!(matches!(err, Error::InvalidWitness(_)), "{err:?}");
    let err = engine
        .prove(&witness, &statement[..2])
        .expect_err("a short statement rejects");
    assert!(matches!(err, Error::InvalidStatement(_)), "{err:?}");
    let proof = engine.prove(&witness, &statement).expect("prove succeeds");
    let err = engine
        .verify(&proof, &statement[..2])
        .expect_err("a short statement rejects at verify");
    assert!(matches!(err, Error::InvalidStatement(_)), "{err:?}");
}

#[test]
fn test_empty_proof_rejects() {
    let engine = primary_engine();
    let statement = statement_of(&[false; 5]);
    let err = engine
        .verify(&[], &statement)
        .expect_err("an empty proof rejects");
    assert!(matches!(err, Error::MalformedProof(_)), "{err:?}");
}

#[test]
fn test_tampered_proof_bytes_reject() {
    let engine = primary_engine();
    let witness = vec![true, false, false, true, false];
    let statement = statement_of(&witness);
    let proof = engine.prove(&witness, &statement).expect("prove succeeds");
    let len = proof.len();
    // framing offsets: a 22-byte header, the digest (32 octets in the
    // default build and 64 under the `pqc` profile), the instance
    // opening, the Cv block, then the response blocks
    let params = KkwParams::picnic3_l1();
    let unchecked = usize::from(params.instances) - usize::from(params.checked);
    let h_end = 22 + DIGEST;
    let opening_leaves = usize::from(u16::from_le_bytes([proof[h_end], proof[h_end + 1]]));
    assert!(
        opening_leaves > 0,
        "the instance tree opens around the checked list"
    );
    let cv_start = h_end + 2 + opening_leaves * OPENING_ENTRY;
    let blocks_start = cv_start + 2 + unchecked * DIGEST;
    assert_eq!(
        usize::from(u16::from_le_bytes([proof[cv_start], proof[cv_start + 1]])),
        unchecked,
        "the Cv block covers the unchecked repetitions"
    );
    assert!(
        len > blocks_start + OPENING_ENTRY,
        "response data follows the Cv block"
    );

    // a header or shape flip is rejected structurally
    for (label, at) in [
        ("version byte", 0usize),
        ("parties byte", 1),
        ("instances byte", 2),
        ("checked byte", 4),
        ("inputs dim byte", 7),
        ("outputs dim byte", 19),
    ] {
        let mut tampered = proof.clone();
        tampered[at] ^= 0x01;
        let err = engine
            .verify(&tampered, &statement)
            .expect_err("a structural flip rejects");
        assert!(matches!(err, Error::MalformedProof(_)), "{label}: {err:?}");
    }

    // a digest flip selects a foreign challenge; the rejection kind
    // depends on the drawn selection, so only failure is pinned
    for at in [22usize, 22 + DIGEST - 1] {
        let mut tampered = proof.clone();
        tampered[at] ^= 0x01;
        assert!(
            engine.verify(&tampered, &statement).is_err(),
            "digest byte {at}"
        );
    }

    // a flipped opening seed replays the unchecked repetitions into
    // foreign commitments, and the digest re-check fails
    let mut tampered = proof.clone();
    tampered[h_end + 2 + 4] ^= 0x01;
    let err = engine
        .verify(&tampered, &statement)
        .expect_err("an opening seed flip rejects");
    assert!(matches!(err, Error::ChallengeMismatch(_)), "{err:?}");

    // a flipped Cv leaf moves the fold root, and the digest re-check
    // fails
    let mut tampered = proof.clone();
    tampered[cv_start + 2 + DIGEST + 1] ^= 0x01;
    let err = engine
        .verify(&tampered, &statement)
        .expect_err("a Cv byte flip rejects");
    assert!(matches!(err, Error::ChallengeMismatch(_)), "{err:?}");

    // response data sits at the proof tail: the masked key and the
    // opened party's broadcast message arrive substituted into the
    // checked replay, and both are taken as received into the Cv
    // commitment. A flip either propagates through the replay and
    // mismatches the statement, or cancels in the drawn instance and
    // moves only the Cv commitment, which trips the Fiat-Shamir
    // re-check. The cancel case is drawn only under the pqc profile,
    // where the doubled digest shifts the fold; the opened party's
    // commitment ends the proof, so the message block ends one digest
    // before the proof end
    let msgs_end = len - DIGEST;
    let mut tampered = proof.clone();
    tampered[msgs_end - 2] ^= 0x01;
    let err = engine
        .verify(&tampered, &statement)
        .expect_err("a masked-key flip rejects");
    #[cfg(not(feature = "pqc"))]
    assert!(matches!(err, Error::OutputMismatch(_)), "{err:?}");
    #[cfg(feature = "pqc")]
    assert!(
        matches!(err, Error::OutputMismatch(_) | Error::ChallengeMismatch(_)),
        "{err:?}"
    );
    let mut tampered = proof.clone();
    tampered[msgs_end - 1] ^= 0x01;
    let err = engine
        .verify(&tampered, &statement)
        .expect_err("a message flip rejects");
    #[cfg(not(feature = "pqc"))]
    assert!(matches!(err, Error::OutputMismatch(_)), "{err:?}");
    #[cfg(feature = "pqc")]
    assert!(
        matches!(err, Error::OutputMismatch(_) | Error::ChallengeMismatch(_)),
        "{err:?}"
    );

    // the opened party's commitment feeds the rebuilt commitment hash
    let mut tampered = proof.clone();
    tampered[len - DIGEST] ^= 0x01;
    let err = engine
        .verify(&tampered, &statement)
        .expect_err("a commitment flip rejects");
    assert!(matches!(err, Error::ChallengeMismatch(_)), "{err:?}");

    // the aux slot sits just before the masked key; the flip lands in the
    // auxiliary byte, or on a tail opening seed byte when the opened
    // party is the last party, and either flip must reject
    let mut tampered = proof.clone();
    tampered[len - DIGEST - 3] ^= 0x01;
    assert!(
        engine.verify(&tampered, &statement).is_err(),
        "a tail response flip rejects"
    );

    // the untouched proof survives every tampering attempt above
    engine
        .verify(&proof, &statement)
        .expect("the original proof still verifies");
}
