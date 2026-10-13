// SPDX-License-Identifier: Apache-2.0

//! Known-answer tests for the ML-KEM key-generation circuits.
//!
//! The default profile pins the measured gate counts of both suites
//! against the engine cap, so the tally walk alone runs. The slow profile
//! generates the encoded public key from fixed seed witnesses through
//! each circuit, compares it byte for byte against the `ml-kem` reference
//! and against the public key the multi-key view derives from the same
//! seed, and pins the blake3 digest of every encoded public key, so any
//! drift in the reference semantics, the witness layout, or the output
//! encoding shows up in review.

use multi_mpcith::{CAP_GATES, GateStats, MlKemSuite, circuit_gate_stats};

/// pinned and-gate counts per suite, `[MlKem768, MlKem1024]`
const PINNED_AND_GATES: [u64; 2] = [34_032_564, 57_281_280];

/// pinned total-gate counts per suite, `[MlKem768, MlKem1024]`
const PINNED_TOTAL_GATES: [u64; 2] = [80_258_276, 133_813_224];

/// suites in pin order
const SUITES: [MlKemSuite; 2] = [MlKemSuite::MlKem768, MlKemSuite::MlKem1024];

#[test]
fn test_gate_stats_match_the_pins() {
    for (index, suite) in SUITES.into_iter().enumerate() {
        let GateStats {
            and_gates,
            total_gates,
        } = circuit_gate_stats(suite);
        assert_eq!(and_gates, PINNED_AND_GATES[index], "{suite:?} and gates");
        assert_eq!(
            total_gates, PINNED_TOTAL_GATES[index],
            "{suite:?} total gates"
        );
        assert!(and_gates < total_gates, "{suite:?} AND share");
    }
}

#[test]
fn test_gate_count_exceeds_the_engine_cap() {
    for suite in SUITES {
        let total_gates = circuit_gate_stats(suite).total_gates;
        assert!(
            u64::from(CAP_GATES) < total_gates,
            "{suite:?} sits above the engine cap"
        );
    }
}

#[cfg(feature = "slow-tests")]
mod slow_tests {
    use std::fmt::Write as _;

    use ml_kem::{
        MlKem768, MlKem1024,
        kem::{FromSeed, KeyExport},
    };
    use multi_codec::Codec;
    use multi_hash::Builder;
    use multi_key::{Builder as MultikeyBuilder, ViewBuilder};
    use multi_mpcith::{Circuit, Error, MlKemCircuit, MlKemSuite, SEED_BYTES, evaluate_keygen};

    /// the fixed seed witness of answer one, `d || z` hex
    const SEED_ONE: (&str, &str) = (
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        "1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100",
    );

    /// the fixed seed witness of answer two, `d || z` hex
    const SEED_TWO: (&str, &str) = (
        "3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c",
        "c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3",
    );

    /// the fixed seed witness of answer three, `d || z` hex
    const SEED_THREE: (&str, &str) = (
        "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff000102030405060708090a0b0c0d0e0f",
        "9a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9",
    );

    /// pinned blake3 hex digests of the encoded public keys, per seed in
    /// fixture order for `[MlKem768, MlKem1024]`
    const PINNED_EK_DIGESTS: [[&str; 3]; 2] = [
        [
            "cc4b207d7b69fc89154fcfc6f0b96f989939873391969bc1fe2eea03e6f389aa",
            "f32acbee5afbeae5c32fffa990320604acf399db04c49a6d8bc16414e67bca91",
            "8bf5b9e8cb5c8b01f1dd9c8afe365040921f5c9905faade542d11cce79179b0b",
        ],
        [
            "0373d7efa77073882491c2c884bedb981f96d051ca8cd73f0982447546542d8c",
            "4b2fb9153c2f463d6e57980644a0a367326235f6af547ab5058a6b7b3cd42edd",
            "f14d94a0f1be97550c53c152b4599973c25a9d0e20edb7cc4f6680990117c971",
        ],
    ];

    /// bytes of one seed witness from its `d || z` hex pair
    fn seed_of(pair: (&str, &str)) -> [u8; SEED_BYTES] {
        let mut seed = [0u8; SEED_BYTES];
        seed[..32].copy_from_slice(&from_hex(pair.0));
        seed[32..].copy_from_slice(&from_hex(pair.1));
        seed
    }

    /// bytes of one even-length lowercase hex string
    fn from_hex(hex: &str) -> Vec<u8> {
        assert!(hex.len().is_multiple_of(2), "{hex} is not even-length hex");
        (0..hex.len() / 2)
            .map(|index| u8::from_str_radix(&hex[2 * index..2 * index + 2], 16).expect("hex digit"))
            .collect()
    }

    /// the fixed seed witnesses in pin order
    fn seeds() -> [[u8; SEED_BYTES]; 3] {
        [seed_of(SEED_ONE), seed_of(SEED_TWO), seed_of(SEED_THREE)]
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

    /// multikey over one seed witness through the private-key codec
    fn multikey_of(codec: Codec, seed: &[u8; SEED_BYTES]) -> multi_key::Multikey {
        MultikeyBuilder::new(codec)
            .with_key_bytes(seed)
            .try_build()
            .expect("multikey of the fixed seed")
    }

    /// the reference encoded public key from the ml-kem crate
    fn reference_ek(suite: MlKemSuite, seed: &[u8; SEED_BYTES]) -> Vec<u8> {
        match suite {
            MlKemSuite::MlKem768 => {
                let (_dk, ek) = MlKem768::from_seed(&(*seed).into());
                ek.to_bytes().to_vec()
            }
            MlKemSuite::MlKem1024 => {
                let (_dk, ek) = MlKem1024::from_seed(&(*seed).into());
                ek.to_bytes().to_vec()
            }
        }
    }

    /// the public-key bytes the multi-key view derives from the seed
    fn multikey_ek(codec: Codec, seed: &[u8; SEED_BYTES]) -> Vec<u8> {
        let private = multikey_of(codec, seed);
        let conv = ViewBuilder::new(&private)
            .conv()
            .build()
            .expect("conv view");
        let public = conv.to_public_key().expect("public key derivation");
        let data = ViewBuilder::new(&public).data().build().expect("data view");
        data.key_bytes().expect("key bytes").to_vec()
    }

    #[test]
    fn test_circuit_shape_matches_the_reference_encoding() {
        for suite in super::SUITES {
            let circuit = MlKemCircuit::new(suite);
            assert_eq!(
                circuit.num_inputs(),
                u32::try_from(SEED_BYTES * 8).expect("witness fits u32")
            );
            assert_eq!(
                circuit.output_wires().len(),
                suite.ek_len() * 8,
                "{suite:?} output width"
            );
        }
    }

    #[test]
    fn test_public_key_bytes_match_the_reference() {
        for suite in super::SUITES {
            let circuit = MlKemCircuit::new(suite);
            for seed in seeds() {
                let ours = evaluate_keygen(&circuit, &seed).expect("circuit evaluation");
                assert_eq!(
                    ours,
                    reference_ek(suite, &seed),
                    "{suite:?} reference equality"
                );
            }
        }
    }

    #[test]
    fn test_public_key_bytes_match_the_multikey_view() {
        for suite in super::SUITES {
            let codec = match suite {
                MlKemSuite::MlKem768 => Codec::Mlkem768Priv,
                MlKemSuite::MlKem1024 => Codec::Mlkem1024Priv,
            };
            let circuit = MlKemCircuit::new(suite);
            for seed in seeds() {
                let ours = evaluate_keygen(&circuit, &seed).expect("circuit evaluation");
                assert_eq!(ours, multikey_ek(codec, &seed), "{suite:?} view equality");
            }
        }
    }

    #[test]
    fn test_seed_flips_move_or_hold_the_public_key() {
        for suite in super::SUITES {
            let circuit = MlKemCircuit::new(suite);
            let seed = seeds()[0];
            let baseline = evaluate_keygen(&circuit, &seed).expect("circuit evaluation");

            // a flipped bit inside the d domain moves rho and so the key
            let mut d_flipped = seed;
            d_flipped[5] ^= 0x01;
            let d_moved = evaluate_keygen(&circuit, &d_flipped).expect("circuit evaluation");
            assert_ne!(d_moved, baseline, "{suite:?} d flip moves the key");

            // a flipped bit inside the z domain leaves the encoded key equal
            let mut z_flipped = seed;
            z_flipped[40] ^= 0x01;
            let z_moved = evaluate_keygen(&circuit, &z_flipped).expect("circuit evaluation");
            assert_eq!(z_moved, baseline, "{suite:?} z flip holds the key");
        }
    }

    #[test]
    fn test_encoded_public_key_digests_match_the_pins() {
        for (suite_index, suite) in super::SUITES.into_iter().enumerate() {
            let circuit = MlKemCircuit::new(suite);
            for (seed_index, seed) in seeds().into_iter().enumerate() {
                let ek = evaluate_keygen(&circuit, &seed).expect("circuit evaluation");
                assert_eq!(
                    blake3_hex(&ek),
                    PINNED_EK_DIGESTS[suite_index][seed_index],
                    "{suite:?} seed {seed_index} digest"
                );
            }
        }
    }

    #[test]
    fn test_engine_refuses_the_keygen_circuits() {
        for suite in super::SUITES {
            let circuit = MlKemCircuit::new(suite);
            let installed = multi_mpcith::Kkw18::new(
                multi_mpcith::KkwParams::picnic3_l1(),
                &circuit,
                [0xC3u8; 32],
                [0x7Eu8; 32],
            );
            match installed {
                Err(Error::InvalidCircuit(_)) => {}
                other => panic!("{suite:?} installs despite the gate cap: {other:?}"),
            }
        }
    }
}
