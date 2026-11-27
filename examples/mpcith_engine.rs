// SPDX-License-Identifier: Apache-2.0

//! Prove and verify the mpcith family over the shared sponge's binding.
//!
//! The example builds one site-local statement, derives the family
//! engine's two binding inputs from it — the shared [`Multisponge`]
//! squeezes the `mpcith-seed` label into the 32-octet `fs_seed`, and the
//! engine's `statement_digest` is a blake3 digest over the statement's
//! canonical octets — and proves the key wire's relation over that pair.
//! The engine keeps its own contract: [`prove`][Kkw18::prove] and
//! [`verify`][Kkw18::verify] take the caller-supplied opaque
//! `statement_digest` and `fs_seed`, and the family layer only derives
//! them. The proof payload rides the statement builder's family payload,
//! the verifier reconstructs the circuit from the committed circuit-steps
//! material, and the verification replays the output wires the statement
//! publishes. A foreign binding input moves the engine's Fiat-Shamir
//! hashing, and the proof rejects over it.

use multi_codec::Codec;
use multi_key::{Builder as MultikeyBuilder, ViewBuilder as MultikeyViewBuilder};
use multi_mpcith::{Circuit, Gate, Kkw18, KkwParams};
use multi_proof::mpcith::{CircuitSteps, statement_bits};
use multi_proof::{Builder, Family, Multiproof, Purpose, Role, SITE_LOCAL_BASE, mpcith_binding};
use multi_sponge::SpongeMode;

/// the family wire id this example runs on: one id of the site-local band,
/// the band the container header dispatches on for a family the crate does
/// not register itself
const FAMILY_ID: u64 = SITE_LOCAL_BASE + 3;

/// the x25519 key wire the example's relation speaks: the witness bits are
/// the octet bits of the public key the fixed secret derives
fn engine_key() -> Vec<u8> {
    let secret = MultikeyBuilder::new(Codec::X25519Priv)
        .with_key_bytes(&[0x37u8; 32])
        .try_build()
        .expect("the example secret key builds");
    let conv = MultikeyViewBuilder::new(&secret)
        .conv()
        .build()
        .expect("the conv view opens");
    Vec::from(conv.to_public_key().expect("the public key derives"))
}

/// the octet bits in the packing order the suite layer unpacks
fn bits_lsb_first(octets: &[u8]) -> Vec<bool> {
    octets
        .iter()
        .flat_map(|octet| (0..8_u32).map(move |bit| (octet >> bit) & 1 == 1))
        .collect()
}

/// the identity relation over the key wire: one and gate keeps the
/// engine's install rule, and one const-xor gate per remaining input
/// carries the bit, so the outputs reproduce the witness bits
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

/// the site-local container the family layer derives and the statement
/// rules name: the key wire rides the key attributes, the proof payload
/// rides the family payload
fn engine_container(payload: Vec<u8>, algorithm: &str) -> Multiproof {
    Builder::new(
        Role::Prover,
        Family::SiteLocal(FAMILY_ID),
        Purpose::SiteLocal(FAMILY_ID),
    )
    .with_comment("mpcith engine example")
    .with_key_algorithm(Codec::X25519Pub)
    .with_public_key(&engine_key())
    .with_role_name("mpcith engine example")
    .with_algorithm_name(algorithm)
    .with_sponge_mode(SpongeMode::ACTIVE)
    .with_payload(payload)
    .try_build()
    .expect("the site-local container builds")
}

fn main() {
    // the statement the relation speaks over: the key wire's bits are the
    // witness, the outputs reproduce them, and the binding pairs the
    // relation to its statement
    let key = engine_key();
    let witness_bits = bits_lsb_first(&key);
    let circuit = IdentityCircuit::new(
        u32::try_from(key.len() * 8).expect("the key wire packs under the engine input cap"),
    );
    let steps =
        CircuitSteps::new(&circuit, KkwParams::picnic3_l1()).expect("the circuit steps build");

    // the binding derives over the placeholder payload: the canonical
    // statement carries no proof material, so the binding does not move
    // with the payload swap
    let binding = mpcith_binding(&engine_container(vec![0u8; 4], "mpcith-engine-example"))
        .expect("the shared sponge derives the binding");
    println!(
        "the shared sponge squeezed fs_seed and digested the statement: the engine binds both"
    );

    // the engine proves the relation over its caller-supplied binding pair
    let engine = Kkw18::new(
        KkwParams::picnic3_l1(),
        &circuit,
        binding.fs_seed,
        binding.statement_digest,
    )
    .expect("the engine builds");
    let proof = engine
        .prove(&witness_bits, &witness_bits)
        .expect("the engine proves");
    println!("the engine proved the key wire's relation");

    // the proof-carrying container rebinds onto the pair the prover used,
    // so a verifier re-derives the same binding from the container alone
    let evidence = engine_container(proof.clone(), "mpcith-engine-example");
    assert_eq!(
        mpcith_binding(&evidence).expect("the verification binding derives"),
        binding,
        "the shared sponge re-derives one binding"
    );

    // the verifier reconstructs the circuit from the committed material,
    // replays the output wires the statement publishes, and verifies over
    // the same binding pair
    let material = steps.to_bytes().to_vec();
    let steps = CircuitSteps::decode(&material).expect("the circuit steps decode");
    let verifier = Kkw18::new(
        steps.params(),
        steps.circuit().as_ref(),
        binding.fs_seed,
        binding.statement_digest,
    )
    .expect("the verifier engine builds");
    let output = statement_bits(&evidence).expect("the statement output bits unpack");
    verifier
        .verify(&proof, &output)
        .expect("the engine verifies its proof");
    println!("the verifier replayed the circuit and verified the proof");

    // a foreign fs seed moves the engine's Fiat-Shamir hashing, and the
    // coupled proof rejects over it
    let mut foreign_seed = binding.fs_seed;
    foreign_seed[0] ^= 0x01;
    let foreign = Kkw18::new(
        steps.params(),
        steps.circuit().as_ref(),
        foreign_seed,
        binding.statement_digest,
    )
    .expect("the foreign engine builds");
    assert!(
        foreign.verify(&proof, &output).is_err(),
        "a proof over one binding rejects over a foreign binding input"
    );
    println!("the same proof rejects over a foreign fs seed");
}
