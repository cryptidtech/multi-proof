// SPDX-License-Identifier: Apache-2.0

//! Plain gate evaluation over a wire vector.
//!
//! The evaluator walks a gate slice in order over one `Vec<bool>` wire
//! vector, so tests and the key-generation wrapper can run an emitted
//! netlist without the engine's tape machinery. The walk trusts the
//! topological wire contract that [`validate`](crate::shape::validate)
//! checks at engine installation; emitters in this crate produce gate
//! lists in that order by construction.

use crate::circuit::Gate;
use crate::shape::wire_index;

/// evaluate a gate list over the given input bits
///
/// The result is the full wire vector: index `i` holds input bit `i`
/// for `i < inputs.len()`, then the output of gate `j` at
/// `inputs.len() + j`, matching the wire numbering of [`Circuit`]
/// implementations.
pub fn evaluate_bits(gates: &[Gate], inputs: &[bool]) -> Vec<bool> {
    let mut wires: Vec<bool> = inputs.to_vec();
    for gate in gates {
        let value = match *gate {
            Gate::Xor { a, b } => wires[wire_index(a)] ^ wires[wire_index(b)],
            Gate::And { a, b } => wires[wire_index(a)] & wires[wire_index(b)],
            Gate::Not { a } => !wires[wire_index(a)],
            Gate::Const(c) => c,
            Gate::XorConst { a, c } => wires[wire_index(a)] ^ c,
        };
        wires.push(value);
    }
    wires
}

#[cfg(test)]
mod tests {
    use super::evaluate_bits;
    use crate::circuit::Gate;

    /// a mixed gate list evaluates in order over the wire vector
    #[test]
    fn test_mixed_gates_evaluate_in_order() {
        let gates = [
            Gate::Xor { a: 0, b: 1 },
            Gate::XorConst { a: 2, c: false },
            Gate::Not { a: 2 },
            Gate::And { a: 2, b: 3 },
        ];
        // inputs: w0 = true, w1 = false, w2 = true, w3 = true; then
        // w4 = w0 ^ w1, w5 = w2 ^ false, w6 = !w2, w7 = w2 & w3
        let wires = evaluate_bits(&gates, &[true, false, true, true]);
        assert_eq!(wires, [true, false, true, true, true, true, false, true]);
    }
}
