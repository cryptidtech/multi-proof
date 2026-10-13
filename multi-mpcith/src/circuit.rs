// SPDX-License-Identifier: Apache-2.0

//! Boolean circuit contract of the engine.
//!
//! Wire indexing is fixed: input wires are `0..num_inputs`, and the output
//! of gate `j` is wire `num_inputs + j`. A gate may only read strictly
//! earlier wires, so a [`Circuit::gates`] slice in slice order is a
//! topologically ordered DAG. The engine validates all of this when a
//! circuit is installed and rejects anything else.
//!
//! The trait requires no `Send` or `Sync` bounds. An engine value is
//! `Send` or `Sync` only when its circuit is, which callers state by
//! storing circuits behind their own bounds.

/// one Boolean gate over engine wires
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Gate {
    /// XOR of two wires
    Xor {
        /// left input wire
        a: u32,
        /// right input wire
        b: u32,
    },
    /// AND of two wires, the only gate that consumes tape and auxiliary
    /// bits
    And {
        /// left input wire
        a: u32,
        /// right input wire
        b: u32,
    },
    /// negation of one wire
    Not {
        /// input wire
        a: u32,
    },
    /// the constant value
    Const(bool),
    /// XOR of one wire with the constant
    XorConst {
        /// input wire
        a: u32,
        /// constant to XOR
        c: bool,
    },
}

/// a Boolean circuit the engine proves and verifies
///
/// The trait is the interface-first contract between proof suites and the
/// engine. Suites implement it for their key-generation circuits; the
/// engine owns a boxed clone for the lifetime of one engine value and
/// never borrows the caller's circuit.
pub trait Circuit {
    /// number of input wires
    fn num_inputs(&self) -> u32;
    /// gates in evaluation order
    fn gates(&self) -> &[Gate];
    /// the output wire indices, strictly ascending and distinct
    fn output_wires(&self) -> &[u32];
    /// clone the circuit into an owned boxed value
    fn clone_box(&self) -> Box<dyn Circuit>;
}

/// a circuit builder for crate tests
#[cfg(test)]
pub struct TestCircuit {
    inputs: u32,
    gates: Vec<Gate>,
    outputs: Vec<u32>,
}

#[cfg(test)]
impl TestCircuit {
    /// a test circuit over the given wires
    pub(crate) fn new(inputs: u32, gates: Vec<Gate>, outputs: Vec<u32>) -> Self {
        Self {
            inputs,
            gates,
            outputs,
        }
    }

    /// a mixed-gate circuit: XOR, AND chain, NOT, constant, and XOR with a
    /// constant, with two output wires
    pub(crate) fn sample_mixed() -> Self {
        Self::new(
            4,
            vec![
                Gate::Xor { a: 0, b: 1 },
                Gate::And { a: 4, b: 2 },
                Gate::Not { a: 5 },
                Gate::Const(true),
                Gate::XorConst { a: 6, c: false },
                Gate::And { a: 8, b: 7 },
                Gate::Xor { a: 9, b: 3 },
                Gate::And { a: 10, b: 5 },
            ],
            vec![5, 11],
        )
    }

    /// a single-AND circuit, the smallest sound shape the engine accepts
    pub(crate) fn sample_one_and() -> Self {
        Self::new(2, vec![Gate::And { a: 0, b: 1 }], vec![2])
    }

    /// an XOR-only chain used by negative tests
    pub(crate) fn sample_xor_only() -> Self {
        Self::new(
            3,
            vec![Gate::Xor { a: 0, b: 1 }, Gate::XorConst { a: 3, c: true }],
            vec![4],
        )
    }
}

#[cfg(test)]
impl Circuit for TestCircuit {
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
        Box::new(Self::new(
            self.inputs,
            self.gates.clone(),
            self.outputs.clone(),
        ))
    }
}
