// SPDX-License-Identifier: Apache-2.0

//! # ML-KEM key-generation circuits
//!
//! The module carries the Boolean circuits of the FIPS 203 ML-KEM-768
//! and ML-KEM-1024 key generation over the shared 64-byte seed
//! witness, plus the statistic surface of the gate review. One circuit
//! computes the encoded public key `ek = ByteEncode12(t_hat) || rho`
//! from the seed; the private key stays outside the circuit because
//! the ecosystem form `d || z` is exactly the witness.
//!
//! Wire contract: input wire `8j + b` holds bit `b` of seed byte `j`,
//! so `d` occupies bytes 0..32 and `z` bytes 32..64. Output wires
//! carry the ek bit stream in encoding order, `t_hat` coefficients
//! first and rho last, so the packed outputs are the public-key bytes
//! directly.

mod emit;
mod field;
mod keccak;
mod keygen;
mod poly;

use crate::circuit::{Circuit, Gate};
use crate::error::Error;
use crate::eval::evaluate_bits;
use crate::mpc::pack_bits_lsb;
use crate::shape::wire_index;
use emit::{Tally, Tape};
use zeroize::Zeroizing;

/// byte length of the witness seed pair `(d, z)`
pub const SEED_BYTES: usize = 64;

/// input wires of every key-generation circuit
pub(crate) const WITNESS_BITS: u32 = 512;

/// the witness count as a length, for indexing and the staging buffer
///
/// No `From<u32>` conversion to `usize` exists on all targets, so the
/// count widens exactly once here; the value is far below both limits.
#[allow(
    clippy::cast_lossless,
    reason = "the widening is exact and From is not const-callable"
)]
const fn witness_len() -> usize {
    WITNESS_BITS as usize
}

/// one supported ML-KEM parameter suite
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MlKemSuite {
    /// ML-KEM-768, matrix rows k = 3
    MlKem768,
    /// ML-KEM-1024, matrix rows k = 4
    MlKem1024,
}

impl MlKemSuite {
    /// rows of the matrix and noise vectors; also the `[k]` domain
    /// byte of the hash-to-seeds split
    #[must_use]
    pub const fn k(self) -> u8 {
        match self {
            Self::MlKem768 => 3,
            Self::MlKem1024 => 4,
        }
    }

    /// byte length of the encoded public key, `384 * k + 32`
    #[must_use]
    pub const fn ek_len(self) -> usize {
        match self {
            Self::MlKem768 => 1184,
            Self::MlKem1024 => 1568,
        }
    }
}

/// gate statistics of one circuit build
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GateStats {
    /// AND gates, the only tape-consuming gates
    pub and_gates: u64,
    /// every emitted gate
    pub total_gates: u64,
}

/// the statistic count of one suite's key-generation circuit
///
/// The counter shares the netlist build path, so the numbers describe
/// the exact gate list the engine sees, and the walk allocates no gate
/// list.
#[must_use]
pub fn circuit_gate_stats(suite: MlKemSuite) -> GateStats {
    let mut tally = Tally::new(WITNESS_BITS);
    let outputs = keygen::build(&mut tally, suite);
    debug_assert_eq!(
        outputs.len(),
        suite.ek_len() << 3,
        "the outputs cover one ek"
    );
    let (and_gates, total_gates) = tally.stats();
    GateStats {
        and_gates,
        total_gates,
    }
}

/// the key-generation circuit of one suite
///
/// The build allocates one gate list per suite; the engine clones the
/// circuit into its own boxed value on installation.
#[derive(Debug)]
pub struct MlKemCircuit {
    gates: Vec<Gate>,
    outputs: Vec<u32>,
}

impl MlKemCircuit {
    /// the circuit for one suite
    ///
    /// The construction walks the full emission and allocates the whole
    /// gate list, roughly 1.4 GB for ML-KEM-1024, before any engine cap
    /// has a chance to reject it; use [`circuit_gate_stats`] for a
    /// size-only probe.
    #[must_use]
    pub fn new(suite: MlKemSuite) -> Self {
        let mut tape = Tape::new(WITNESS_BITS);
        let outputs = keygen::build(&mut tape, suite);
        debug_assert_eq!(
            outputs.len(),
            suite.ek_len() << 3,
            "the outputs cover one ek"
        );
        let gates = tape.into_gates();
        Self { gates, outputs }
    }
}

impl Circuit for MlKemCircuit {
    fn num_inputs(&self) -> u32 {
        WITNESS_BITS
    }

    fn gates(&self) -> &[Gate] {
        &self.gates
    }

    fn output_wires(&self) -> &[u32] {
        &self.outputs
    }

    fn clone_box(&self) -> Box<dyn Circuit> {
        Box::new(Self {
            gates: self.gates.clone(),
            outputs: self.outputs.clone(),
        })
    }
}

/// run the circuit key generation over one seed pair
///
/// The seed must carry exactly 64 bytes; any other length rejects. The
/// staging witness and the wire trace are zeroizing scratch: the seed
/// copies never outlive the call.
///
/// # Errors
///
/// Returns [`Error::InvalidWitness`] for a seed of any other length.
pub fn evaluate_keygen(circuit: &MlKemCircuit, seed: &[u8]) -> Result<Vec<u8>, Error> {
    if seed.len() != SEED_BYTES {
        return Err(Error::InvalidWitness("the seed pair needs 64 bytes"));
    }
    let copy = Zeroizing::new(seed.to_vec());
    let mut witness = Zeroizing::new(vec![false; witness_len()]);
    for (index, byte) in copy.iter().enumerate() {
        for bit in 0..8 {
            witness[8 * index + bit] = (byte >> bit) & 1 == 1;
        }
    }
    let trace = Zeroizing::new(evaluate_bits(circuit.gates(), &witness));
    let outputs: Vec<bool> = circuit
        .outputs
        .iter()
        .map(|&wire| trace[wire_index(wire)])
        .collect();
    Ok(pack_bits_lsb(&outputs))
}

#[cfg(test)]
mod tests {
    use super::{MlKemSuite, SEED_BYTES};

    /// the suite constants match the reference encoding budget
    #[test]
    fn test_suite_parameters_match_the_reference() {
        for (suite, k) in [(MlKemSuite::MlKem768, 3), (MlKemSuite::MlKem1024, 4)] {
            assert_eq!(suite.k(), k);
            assert_eq!(suite.ek_len(), 384 * usize::from(k) + 32);
        }
        assert_eq!(SEED_BYTES, 64);
    }
}

#[cfg(all(test, feature = "slow-tests"))]
mod slow_tests {
    use super::emit::{Tally, Tape};
    use super::{MlKemCircuit, MlKemSuite, WITNESS_BITS, keygen, witness_len};
    use crate::circuit::{Circuit, Gate};
    use crate::shape::wire_index;

    /// both builders walk the same emissions: identical output wires
    /// and identical gate counters
    #[test]
    fn test_tape_matches_the_tally() {
        for suite in [MlKemSuite::MlKem768, MlKemSuite::MlKem1024] {
            let mut tape = Tape::new(WITNESS_BITS);
            let tape_outputs = keygen::build(&mut tape, suite);
            let mut tally = Tally::new(WITNESS_BITS);
            let tally_outputs = keygen::build(&mut tally, suite);
            assert_eq!(tape_outputs, tally_outputs, "{suite:?} output wires");
            let gates = tape.into_gates();
            let tape_and = gates
                .iter()
                .filter(|gate| matches!(gate, Gate::And { .. }))
                .count();
            let (and_gates, total_gates) = tally.stats();
            assert_eq!(
                u64::try_from(tape_and).expect("the and count fits u64"),
                and_gates,
                "{suite:?} and gates"
            );
            assert_eq!(
                u64::try_from(gates.len()).expect("the gate count fits u64"),
                total_gates,
                "{suite:?} total gates"
            );
        }
    }

    /// the output tail is one strictly ascending run of real XOR gates
    /// over the ek bit stream, each against the shared zero wire
    #[test]
    fn test_output_tail_is_the_encoded_public_key() {
        for suite in [MlKemSuite::MlKem768, MlKemSuite::MlKem1024] {
            let circuit = MlKemCircuit::new(suite);
            let gates = circuit.gates();
            let outputs = circuit.output_wires();
            assert_eq!(outputs.len(), suite.ek_len() << 3, "{suite:?} output width");
            let zeros: Vec<usize> = gates
                .iter()
                .enumerate()
                .filter(|(_, gate)| matches!(gate, Gate::Const(false)))
                .map(|(index, _)| index)
                .collect();
            assert_eq!(zeros.len(), 1, "the zero wire dedupes to one gate");
            let zero_wire = u32::try_from(zeros[0] + witness_len()).expect("wire fits u32");
            let first_tail = wire_index(outputs[0]) - witness_len();
            for (index, &wire) in outputs.iter().enumerate() {
                assert_eq!(
                    wire_index(wire),
                    first_tail + index + witness_len(),
                    "{suite:?} output wire {index} is ascending and contiguous"
                );
                let gate = &gates[wire_index(wire) - witness_len()];
                let Gate::Xor { b, .. } = *gate else {
                    panic!("the output tail holds XOR gates");
                };
                assert_eq!(
                    b, zero_wire,
                    "{suite:?} output wire {index} XORs the zero wire"
                );
            }
        }
    }
}
