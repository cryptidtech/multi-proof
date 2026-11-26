// SPDX-License-Identifier: Apache-2.0

//! The mpcith family's integration tests
//!
//! The coupling the family layer keeps end to end: the shared sponge
//! derivation produces the engine's two binding inputs, the committed
//! known-answer table pins the derivation, the circuit-steps descriptor
//! reconstructs the engine's circuit, and a coupled prove-and-verify over
//! the framed payloads accepts only the matching statement, binding, and
//! material.
#![cfg(feature = "mpcith")]

use multi_mpcith::{Circuit, Gate, Kkw18, KkwParams};
use multi_proof::mpcith::{
    CircuitSteps, decode_verifier_payload, encode_verifier_payload, statement_bits,
};
use multi_proof::statement::canonical_statement;
use multi_proof::transcript::statement_transcript;
use multi_proof::{
    Builder, CONTAINER_VERSION, ChallengeSpec, Family, MPCITH_SEED_LABEL, MPCITH_SEED_LEN,
    Multiproof, Purpose, Role, SIGIL, SITE_LOCAL_BASE, derive, mpcith_binding, mpcith_program,
};
use multi_sponge::SpongeMode;
use multi_trait::EncodeInto;
use multi_transcript::{Instruction, Program, ProgramRole};
use multi_util::{Varbytes, Varuint};

/// the mode-selected committed constants of the transcript known-answer
/// table
///
/// The same committed constants `tests/kat/transcript.rs` pins for the
/// running sponge build; a regenerated table updates both pins together.
#[cfg(not(feature = "fips"))]
mod pins {
    /// canonical statement of the site-local known-answer vector
    pub const SITE_STMT: &str = "8180c1064001878080801087808080101e7472616e736372697074206b6e6f776e2d616e7377657220766563746f720302086b61742d736974650a076b61742d616c670b0100";
    /// mpcith-seed squeeze of the site-local known-answer vector
    pub const SITE_CH_MPCITH_SEED: &str =
        "8576f86a0a06fa3742cd6e2a79cfb02153d4af4df74e855ec646b526d1f4ed3b";
}

/// the fips sponge mode's committed table
#[cfg(feature = "fips")]
mod pins {
    /// canonical statement of the site-local known-answer vector
    pub const SITE_STMT: &str = "8180c1064001878080801087808080101e7472616e736372697074206b6e6f776e2d616e7377657220766563746f720302086b61742d736974650a076b61742d616c670b0101";
    /// mpcith-seed squeeze of the site-local known-answer vector
    pub const SITE_CH_MPCITH_SEED: &str =
        "26d6941320d07f1c37b17e3245a95e050a234db1d51340c1866eeb4d411e03a5";
}

/// the identity relation over the key wire: one and gate keeps the
/// engine's install rule, and one const-xor gate per remaining input
/// carries the bit, so the outputs reproduce the witness bits whose
/// octets are the multikey wire the statement publishes
#[derive(Clone)]
struct IdentityCircuit {
    inputs: u32,
    gates: Vec<Gate>,
    outputs: Vec<u32>,
}

impl IdentityCircuit {
    fn new(inputs: u32) -> Self {
        let mut gates = vec![Gate::And { a: 0, b: 0 }];
        for input in 1..inputs {
            gates.push(Gate::XorConst { a: input, c: false });
        }
        let outputs = (inputs
            ..inputs + u32::try_from(gates.len()).expect("the gate count fits the wire space"))
            .collect();
        Self {
            inputs,
            gates,
            outputs,
        }
    }
}

impl Circuit for IdentityCircuit {
    fn num_inputs(&self) -> u32 {
        self.inputs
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

/// the x25519 multikey wire the statement publishes and the relation's
/// outputs reproduce
fn engine_key() -> Vec<u8> {
    use multi_key::{Builder as MkBuilder, ViewBuilder as MkViewBuilder};
    let sk = MkBuilder::new(multi_codec::Codec::X25519Priv)
        .with_key_bytes(&[0x37u8; 32])
        .try_build()
        .unwrap();
    let conv = MkViewBuilder::new(&sk).conv().build().unwrap();
    Vec::from(conv.to_public_key().unwrap())
}

/// the octet bits in the suite layer's packing order
fn bits_lsb_first(octets: &[u8]) -> Vec<bool> {
    octets
        .iter()
        .flat_map(|octet| (0..8_u32).map(move |bit| (octet >> bit) & 1 == 1))
        .collect()
}

/// the exact site-local statement of the committed known-answer vector
fn kat_site() -> Multiproof {
    Builder::new(
        Role::Prover,
        Family::SiteLocal(SITE_LOCAL_BASE + 7),
        Purpose::SiteLocal(SITE_LOCAL_BASE + 7),
    )
    .with_comment("transcript known-answer vector")
    .with_payload(vec![0x77u8; 16])
    .with_role_name("kat-site")
    .with_algorithm_name("kat-alg")
    .with_sponge_mode(SpongeMode::ACTIVE)
    .try_build()
    .unwrap()
}

/// the relation's input count for one key wire: eight input wires per
/// octet, packed under the engine cap
fn key_input_count(key: &[u8]) -> u32 {
    u32::try_from(key.len() * 8).expect("the key wire packs under the engine input cap")
}

/// the site-local engine container: the relation's key wire, the proof
/// payload, and the names the statement rules pair
fn engine_container(payload: Vec<u8>, algorithm: &str) -> Multiproof {
    Builder::new(
        Role::Prover,
        Family::SiteLocal(SITE_LOCAL_BASE + 3),
        Purpose::SiteLocal(SITE_LOCAL_BASE + 3),
    )
    .with_key_algorithm(multi_codec::Codec::X25519Pub)
    .with_public_key(&engine_key())
    .with_role_name("engine-run")
    .with_algorithm_name(algorithm)
    .with_sponge_mode(SpongeMode::ACTIVE)
    .with_payload(payload)
    .try_build()
    .unwrap()
}

/// prove the relation over the statement's own binding pair and return
/// the proof with the descriptor material
fn engine_evidence(algorithm: &str) -> (Vec<u8>, CircuitSteps, Multiproof) {
    let key = engine_key();
    let witness_bits = bits_lsb_first(&key);
    let circuit = IdentityCircuit::new(key_input_count(&key));
    let steps = CircuitSteps::new(&circuit, KkwParams::picnic3_l1()).unwrap();

    // the derivation runs over a placeholder payload: the canonical
    // statement carries no proof material, so the binding does not move
    // with the payload swap
    let binding = mpcith_binding(&engine_container(vec![0u8; 4], algorithm)).unwrap();
    let engine = Kkw18::new(
        KkwParams::picnic3_l1(),
        &circuit,
        binding.fs_seed,
        binding.statement_digest,
    )
    .unwrap();
    let proof = engine.prove(&witness_bits, &witness_bits).unwrap();

    // the proof-carrying container rebinds onto the pair the prover used,
    // and the engine verifies the proof over the reconstructed circuit
    let evidence = engine_container(proof.clone(), algorithm);
    assert_eq!(mpcith_binding(&evidence).unwrap(), binding);
    let material = steps.to_bytes().to_vec();
    let steps = CircuitSteps::decode(&material).unwrap();
    let verifier = Kkw18::new(
        steps.params(),
        steps.circuit().as_ref(),
        binding.fs_seed,
        binding.statement_digest,
    )
    .unwrap();
    let statement_output = statement_bits(&evidence).unwrap();
    verifier.verify(&proof, &statement_output).unwrap();
    (proof, steps, evidence)
}

/// craft raw verifier-container wire bytes for the built-in mpcith
/// family: the framing the decode accepts structurally, the freshness and
/// sponge-mode attributes the derivation consumes, and one payload
fn verifier_wire(payload: &[u8]) -> Vec<u8> {
    let attrs = [
        (0x08u64, vec![7u8; 32]),
        (0x09u64, b"ml-kem-768-vg-v1".to_vec()),
        (0x0Bu64, vec![SpongeMode::ACTIVE.as_u8()]),
    ];
    let mut v = Vec::new();
    v.extend_from_slice(&Vec::from(SIGIL));
    v.extend_from_slice(&Vec::from(Varuint(CONTAINER_VERSION)));
    v.extend_from_slice(&Vec::from(Varuint(Role::Verifier.id())));
    v.extend_from_slice(&Vec::from(Varuint(family_id())));
    v.extend_from_slice(&Vec::from(Varuint(Purpose::LogEventAuthorization.id())));
    v.extend_from_slice(&Varbytes::new(Vec::new()).encode_into());
    v.extend_from_slice(&Vec::from(Varuint(attrs.len() as u64)));
    for (id, value) in attrs {
        v.extend_from_slice(&Vec::from(Varuint(id)));
        v.extend_from_slice(&Varbytes::new(value).encode_into());
    }
    v.extend_from_slice(&Varbytes::new(payload.to_vec()).encode_into());
    v
}

/// the built-in mpcith family's wire id
fn family_id() -> u64 {
    Family::Mpcith.id()
}

#[test]
fn test_the_binding_pins_the_committed_derivation() {
    let site = kat_site();

    // the family program records exactly the committed mpcith-seed
    // squeeze of the known-answer table
    let binding = mpcith_binding(&site).unwrap();
    assert_eq!(hex(&binding.fs_seed), pins::SITE_CH_MPCITH_SEED);

    // the derivation replays the same absorb history the transcript
    // helper replays, so the squeeze pairs with the transcript's own
    let mut replayed = statement_transcript(&site).unwrap();
    let mut squeeze = [0u8; 32];
    replayed
        .challenge_bytes(MPCITH_SEED_LABEL, &mut squeeze)
        .unwrap();
    assert_eq!(binding.fs_seed, squeeze);

    // the digest covers the committed canonical statement wire byte for
    // byte: the statement's canonical octets match the committed wire
    assert_eq!(hex(&binding.statement_digest), blake3_hex(&site));
    assert_eq!(
        canonical_statement(&site),
        committed_bytes(pins::SITE_STMT).unwrap()
    );
}

#[test]
fn test_the_engine_binds_the_shared_sponge() {
    let (proof, steps, evidence) = engine_evidence("mpcith-rel");

    // a foreign fs seed moves the engine's Fiat-Shamir hashing, and the
    // coupled proof rejects over it
    let binding = mpcith_binding(&evidence).unwrap();
    let mut foreign_seed = binding.fs_seed;
    foreign_seed[0] ^= 0x01;
    let material = steps.to_bytes().to_vec();
    let steps = CircuitSteps::decode(&material).unwrap();
    let foreign = Kkw18::new(
        steps.params(),
        steps.circuit().as_ref(),
        foreign_seed,
        binding.statement_digest,
    )
    .unwrap();
    let output = statement_bits(&evidence).unwrap();
    assert!(foreign.verify(&proof, &output).is_err());

    // a foreign statement digest rejects the same way: one changed name
    // attribute moves the digest while the container keeps its shape
    let swapped = engine_container(proof.clone(), "mpcith-rel-2");
    let swapped_binding = mpcith_binding(&swapped).unwrap();
    assert_ne!(swapped_binding.statement_digest, binding.statement_digest);
    let foreign = Kkw18::new(
        steps.params(),
        steps.circuit().as_ref(),
        swapped_binding.fs_seed,
        swapped_binding.statement_digest,
    )
    .unwrap();
    let output = statement_bits(&swapped).unwrap();
    assert!(foreign.verify(&proof, &output).is_err());
}

#[test]
fn test_the_verifier_payload_frames_the_program_and_material() {
    let (_, steps, _) = engine_evidence("mpcith-rel");
    let program = mpcith_program();

    let payload = encode_verifier_payload(&program, &steps);
    let (decoded_program, decoded_steps) = decode_verifier_payload(&payload).unwrap();
    assert_eq!(decoded_program, program);
    assert_eq!(decoded_steps.to_bytes(), steps.to_bytes());
    assert_eq!(decoded_steps.digest(), steps.digest());
    assert_eq!(decoded_steps.params(), steps.params());

    // trailing octets, a bare program, and a truncated frame reject
    let mut trailing = payload.clone();
    trailing.push(0x00);
    assert!(decode_verifier_payload(&trailing).is_err());
    assert!(decode_verifier_payload(&program.encode()).is_err());
    assert!(decode_verifier_payload(&payload[..payload.len() - 1]).is_err());
}

#[test]
fn test_the_family_derivation_forks_the_payload() {
    // the site-local containers keep the bare-program payload: the
    // derivation decodes the program and copies the family's challenge
    // specification unchanged
    let program = Program::new(
        ProgramRole::Verifier,
        vec![Instruction::Challenge {
            label: MPCITH_SEED_LABEL.to_vec(),
            out_len: MPCITH_SEED_LEN,
        }],
    )
    .unwrap();
    let site = Builder::new(
        Role::Verifier,
        Family::SiteLocal(SITE_LOCAL_BASE + 3),
        Purpose::SiteLocal(SITE_LOCAL_BASE + 3),
    )
    .with_role_name("engine-run")
    .with_algorithm_name("mpcith-rel")
    .with_sponge_mode(SpongeMode::ACTIVE)
    .with_payload(program.encode())
    .try_build()
    .unwrap();
    let derived = derive(&site).unwrap();
    assert_eq!(
        derived.challenge,
        Some(ChallengeSpec {
            label: MPCITH_SEED_LABEL.to_vec(),
            out_len: MPCITH_SEED_LEN,
        })
    );
    // the derived prover program carries the absorb history and the seal
    let instructions = derived.program.instructions();
    assert_eq!(instructions.len(), 1);
    assert!(matches!(instructions.last(), Some(Instruction::Seal)));

    // the built-in family's registry rows are gate pending, so a crafted
    // verifier container decode rejects closed on the unregistered suite
    let framed = encode_verifier_payload(&mpcith_program(), &steps_fixture());
    let error = Multiproof::try_from(verifier_wire(&framed).as_slice()).unwrap_err();
    assert!(matches!(
        error,
        multi_proof::Error::Multiproof(multi_proof::MultiproofError::UnsupportedSuite(_))
    ));
}

/// the fixture circuit steps the derivation test frames
fn steps_fixture() -> CircuitSteps {
    let circuit = IdentityCircuit::new(key_input_count(&engine_key()));
    CircuitSteps::new(&circuit, KkwParams::picnic3_l1()).unwrap()
}

#[test]
fn test_the_statement_bits_unpack_the_key_wire() {
    let site = engine_container(vec![0u8; 4], "mpcith-rel");
    let key = engine_key();
    assert_eq!(statement_bits(&site).unwrap(), bits_lsb_first(&key));

    // a statement without a public key rejects
    let site = Builder::new(
        Role::Prover,
        Family::SiteLocal(SITE_LOCAL_BASE + 7),
        Purpose::SiteLocal(SITE_LOCAL_BASE + 7),
    )
    .with_comment("transcript known-answer vector")
    .with_payload(vec![0x77u8; 16])
    .with_role_name("kat-site")
    .with_algorithm_name("kat-alg")
    .with_sponge_mode(SpongeMode::ACTIVE)
    .try_build()
    .unwrap();
    let error = statement_bits(&site).unwrap_err().to_string();
    assert!(error.contains("the statement carries no public key"));
}

/// the blake3 hex over the statement's canonical octets
fn blake3_hex(mp: &Multiproof) -> String {
    use multi_hash::Builder;
    let canonical = canonical_statement(mp);
    let mut builder = Builder::new(multi_codec::Codec::Blake3).unwrap();
    builder.update(&canonical);
    builder.output_len(32);
    let digest = builder
        .try_build()
        .expect("the known-answer digests build")
        .as_ref()
        .to_vec();
    hex(&digest)
}

/// decode one committed hex constant into its octets
fn committed_bytes(constant: &str) -> Result<Vec<u8>, std::num::ParseIntError> {
    (0..constant.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&constant[index..index + 2], 16))
        .collect()
}

/// the octets' lowercase hex
fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        write!(out, "{byte:02x}").expect("writing to a String cannot fail");
    }
    out
}
