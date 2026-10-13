// SPDX-License-Identifier: Apache-2.0

//! Circuit shape validation, engine dimension caps, and byte-length
//! helpers of the validated shape.

use crate::circuit::{Circuit, Gate};
use crate::error::Error;

/// cap on input wires
pub const CAP_INPUTS: u32 = 1 << 16;

/// cap on gates
pub const CAP_GATES: u32 = 1 << 20;

/// cap on output wires
pub const CAP_OUTPUTS: u32 = 1 << 16;

/// validated dimensions of an installed circuit
///
/// The engine carries these counts through every framing and byte-length
/// decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dims {
    /// input wires of the circuit
    pub inputs: u32,
    /// gates of the circuit
    pub gates: u32,
    /// AND gates of the circuit, the only tape-consuming gates
    pub and_gates: u32,
    /// output wires of the circuit
    pub outputs: u32,
}

/// a validated wire count as an index
///
/// Every accepted wire count fits `u32`, and `u32` fits `usize` on all
/// supported targets; the floor keeps hypothetical 16-bit targets safe.
pub fn wire_index(value: u32) -> usize {
    usize::try_from(u64::from(value)).unwrap_or(usize::MAX)
}

impl Dims {
    /// tape bits per party: one mask bit per input wire, then a product
    /// slot and a fresh output-mask bit per AND gate
    fn tape_bits(&self) -> usize {
        wire_index(self.inputs).saturating_add(wire_index(self.and_gates).saturating_mul(2))
    }

    /// byte length of one party tape
    #[must_use]
    pub(crate) fn tape_bytes(&self) -> usize {
        self.tape_bits().div_ceil(8)
    }

    /// byte length of one per-party broadcast message: one s-bit per AND
    /// gate followed by one mask-share bit per output wire
    #[must_use]
    pub(crate) fn msgs_bytes(&self) -> usize {
        wire_index(self.and_gates)
            .saturating_add(wire_index(self.outputs))
            .div_ceil(8)
    }

    /// byte length of the packed auxiliary bits
    #[must_use]
    pub(crate) fn aux_bytes(&self) -> usize {
        wire_index(self.and_gates).div_ceil(8)
    }

    /// byte length of the packed masked key
    #[must_use]
    pub(crate) fn masked_key_bytes(&self) -> usize {
        wire_index(self.inputs).div_ceil(8)
    }

    /// wires of the circuit: input wires plus gate output wires
    #[must_use]
    pub(crate) fn wire_count(&self) -> usize {
        wire_index(self.inputs).saturating_add(wire_index(self.gates))
    }
}

/// validate a circuit for engine installation
///
/// The contract: at least one input and one output wire, output wires
/// inside the wire space and strictly ascending, every gate reading only
/// strictly earlier wires, and at least one AND gate. A circuit without
/// an AND gate is rejected because an AND-free repetition gives the
/// adversary no soundness leverage over the challenge game.
///
/// # Errors
///
/// Returns [`Error::InvalidCircuit`] for every contract violation and
/// every cap overflow.
pub fn validate(circuit: &dyn Circuit) -> Result<Dims, Error> {
    let inputs = circuit.num_inputs();
    if inputs == 0 {
        return Err(Error::InvalidCircuit(
            "a circuit needs at least one input wire",
        ));
    }
    if inputs > CAP_INPUTS {
        return Err(Error::InvalidCircuit(
            "input wire count exceeds the engine cap",
        ));
    }
    let gates = u32::try_from(circuit.gates().len())
        .map_err(|_| Error::InvalidCircuit("gate count exceeds the engine cap"))?;
    if gates > CAP_GATES {
        return Err(Error::InvalidCircuit("gate count exceeds the engine cap"));
    }
    let output_len = circuit.output_wires().len();
    if output_len == 0 {
        return Err(Error::InvalidCircuit(
            "a circuit needs at least one output wire",
        ));
    }
    let outputs = u32::try_from(output_len)
        .map_err(|_| Error::InvalidCircuit("output wire count exceeds the engine cap"))?;
    if outputs > CAP_OUTPUTS {
        return Err(Error::InvalidCircuit(
            "output wire count exceeds the engine cap",
        ));
    }
    let wire_total = wire_index(inputs).saturating_add(wire_index(gates));
    let mut previous: Option<u32> = None;
    for &wire in circuit.output_wires() {
        if wire_index(wire) >= wire_total {
            return Err(Error::InvalidCircuit(
                "an output wire lies outside the wire space",
            ));
        }
        if previous.is_some_and(|last| wire <= last) {
            return Err(Error::InvalidCircuit("output wires do not ascend strictly"));
        }
        previous = Some(wire);
    }
    let mut and_gates = 0u64;
    for (gate_index, gate) in circuit.gates().iter().enumerate() {
        let bound = wire_index(inputs).saturating_add(gate_index);
        match *gate {
            Gate::Xor { a, b } => {
                check_wire(a, bound)?;
                check_wire(b, bound)?;
            }
            Gate::And { a, b } => {
                check_wire(a, bound)?;
                check_wire(b, bound)?;
                and_gates = and_gates.saturating_add(1);
            }
            Gate::Not { a } | Gate::XorConst { a, .. } => check_wire(a, bound)?,
            Gate::Const(_) => {}
        }
    }
    if and_gates == 0 {
        return Err(Error::InvalidCircuit(
            "a circuit needs at least one AND gate",
        ));
    }
    let and_gates = u32::try_from(and_gates)
        .map_err(|_| Error::InvalidCircuit("AND gate count exceeds the engine cap"))?;
    Ok(Dims {
        inputs,
        gates,
        and_gates,
        outputs,
    })
}

/// reject a wire at or after the reading gate's own output wire
fn check_wire(value: u32, bound: usize) -> Result<(), Error> {
    if wire_index(value) >= bound {
        return Err(Error::InvalidCircuit(
            "a gate reads a later or unknown wire",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Dims, validate, wire_index};
    use crate::circuit::{Gate, TestCircuit};
    use crate::error::Error;

    #[test]
    fn test_sample_mixed_dims() {
        let dims = validate(&TestCircuit::sample_mixed()).expect("mixed circuit is valid");
        assert_eq!(
            dims,
            Dims {
                inputs: 4,
                gates: 8,
                and_gates: 3,
                outputs: 2
            }
        );
        assert_eq!(dims.tape_bytes(), 2, "4 input bits and 3 times 2 gate bits");
        assert_eq!(dims.msgs_bytes(), 1, "3 s-bits and 2 output bits");
        assert_eq!(dims.aux_bytes(), 1);
        assert_eq!(dims.masked_key_bytes(), 1);
        assert_eq!(dims.wire_count(), 12);
    }

    #[test]
    fn test_sample_one_and_dims() {
        let dims = validate(&TestCircuit::sample_one_and()).expect("one-AND circuit is valid");
        assert_eq!(
            dims,
            Dims {
                inputs: 2,
                gates: 1,
                and_gates: 1,
                outputs: 1
            }
        );
        assert_eq!(dims.tape_bytes(), 1);
        assert_eq!(dims.msgs_bytes(), 1);
    }

    #[test]
    fn test_xor_only_circuit_rejects() {
        assert!(matches!(
            validate(&TestCircuit::sample_xor_only()),
            Err(Error::InvalidCircuit(_))
        ));
    }

    #[test]
    fn test_later_wire_reads_reject() {
        let reads_own_output = TestCircuit::new(2, vec![Gate::And { a: 0, b: 2 }], vec![2]);
        assert!(matches!(
            validate(&reads_own_output),
            Err(Error::InvalidCircuit(_))
        ));
        let self_reference = TestCircuit::new(2, vec![Gate::XorConst { a: 2, c: true }], vec![2]);
        assert!(matches!(
            validate(&self_reference),
            Err(Error::InvalidCircuit(_))
        ));
    }

    #[test]
    fn test_output_wire_rejections() {
        let outside = TestCircuit::new(2, vec![Gate::And { a: 0, b: 1 }], vec![3]);
        assert!(matches!(validate(&outside), Err(Error::InvalidCircuit(_))));
        let repeated = TestCircuit::new(2, vec![Gate::And { a: 0, b: 1 }], vec![2, 2]);
        assert!(matches!(validate(&repeated), Err(Error::InvalidCircuit(_))));
        let none = TestCircuit::new(2, vec![Gate::And { a: 0, b: 1 }], vec![]);
        assert!(matches!(validate(&none), Err(Error::InvalidCircuit(_))));
    }

    #[test]
    fn test_zero_inputs_rejects() {
        let circuit = TestCircuit::new(0, vec![Gate::Const(true)], vec![0]);
        assert!(matches!(validate(&circuit), Err(Error::InvalidCircuit(_))));
    }

    #[test]
    fn test_caps_reject() {
        let over_inputs = TestCircuit::new(65_537, vec![Gate::Const(true)], vec![0]);
        assert!(matches!(
            validate(&over_inputs),
            Err(Error::InvalidCircuit(_))
        ));
        let over_gates =
            TestCircuit::new(65_536, vec![Gate::Const(false); 1_048_577], vec![65_536]);
        assert!(matches!(
            validate(&over_gates),
            Err(Error::InvalidCircuit(_))
        ));
        let gates: Vec<Gate> = (0..65_537).map(|_| Gate::Xor { a: 0, b: 1 }).collect();
        let outputs: Vec<u32> = (0..65_537)
            .map(|j| u32::try_from(2 + j).expect("output wire fits u32"))
            .collect();
        let over_outputs = TestCircuit::new(2, gates, outputs);
        assert!(matches!(
            validate(&over_outputs),
            Err(Error::InvalidCircuit(_))
        ));
    }

    #[test]
    fn test_wire_index_identity() {
        assert_eq!(wire_index(0), 0);
        assert_eq!(wire_index(u32::MAX), 4_294_967_295);
    }
}
