// SPDX-License-Identifier: Apache-2.0

//! Wire emission of one ML-KEM key-generation circuit.
//!
//! The key-generation circuit is emitted once through the [`Emit`]
//! contract; the netlist collector behind the public module and the
//! zero-allocation statistic counter share that single build path through
//! two implementations, so gate statistics always describe the exact net
//! list that evaluators and the engine see.
//!
//! Wire identifiers are `u32`. The largest circuit this module builds has
//! well under 2^32 wires, so the counters cannot overflow; the debug
//! build additionally aborts on overflow rather than wrap.

use crate::circuit::Gate;

/// wire emitter of one circuit build
pub trait Emit {
    /// emit a wire holding `a ^ b`
    fn xor(&mut self, a: u32, b: u32) -> u32;
    /// emit a wire holding `a` toggled by `c`; `c == false` reuses `a`
    fn xor_const(&mut self, a: u32, c: bool) -> u32;
    /// emit a wire holding `a & b`, the only tape-consuming emission
    fn and(&mut self, a: u32, b: u32) -> u32;
    /// emit a wire holding `!a`
    fn not(&mut self, a: u32) -> u32;
    /// reuse or emit the fixed constant-`c` wire
    fn const_wire(&mut self, c: bool) -> u32;
    /// the input wire of witness bit `index`
    fn input(&self, index: u32) -> u32;
}

/// netlist collector; the emitter behind [`MlKemCircuit`](super::MlKemCircuit)
#[derive(Debug)]
pub struct Tape {
    inputs: u32,
    next: u32,
    gates: Vec<Gate>,
    zero: Option<u32>,
    one: Option<u32>,
}

impl Tape {
    /// a collector for a circuit with `inputs` input wires
    pub const fn new(inputs: u32) -> Self {
        Self {
            inputs,
            next: inputs,
            gates: Vec::new(),
            zero: None,
            one: None,
        }
    }

    /// the emitted gates in evaluation order
    pub fn into_gates(self) -> Vec<Gate> {
        self.gates
    }
}

impl Emit for Tape {
    fn xor(&mut self, a: u32, b: u32) -> u32 {
        let wire = self.next;
        self.next += 1;
        self.gates.push(Gate::Xor { a, b });
        wire
    }

    fn xor_const(&mut self, a: u32, c: bool) -> u32 {
        if c {
            let wire = self.next;
            self.next += 1;
            self.gates.push(Gate::XorConst { a, c: true });
            wire
        } else {
            a
        }
    }

    fn and(&mut self, a: u32, b: u32) -> u32 {
        let wire = self.next;
        self.next += 1;
        self.gates.push(Gate::And { a, b });
        wire
    }

    fn not(&mut self, a: u32) -> u32 {
        let wire = self.next;
        self.next += 1;
        self.gates.push(Gate::Not { a });
        wire
    }

    fn const_wire(&mut self, c: bool) -> u32 {
        let slot = if c { &mut self.one } else { &mut self.zero };
        if let Some(&wire) = slot.as_ref() {
            return wire;
        }
        let wire = self.next;
        self.next += 1;
        self.gates.push(Gate::Const(c));
        *slot = Some(wire);
        wire
    }

    fn input(&self, index: u32) -> u32 {
        debug_assert!(index < self.inputs, "input wire out of range");
        index
    }
}

/// statistic counter; zero-allocation mirror of [`Tape`]
#[derive(Debug)]
pub struct Tally {
    inputs: u32,
    next: u32,
    and_gates: u64,
    total: u64,
    zero: Option<u32>,
    one: Option<u32>,
}

impl Tally {
    /// a counter for a circuit with `inputs` input wires
    pub const fn new(inputs: u32) -> Self {
        Self {
            inputs,
            next: inputs,
            and_gates: 0,
            total: 0,
            zero: None,
            one: None,
        }
    }

    /// the recorded statistics
    pub const fn stats(&self) -> (u64, u64) {
        (self.and_gates, self.total)
    }
}

impl Emit for Tally {
    fn xor(&mut self, _a: u32, _b: u32) -> u32 {
        let wire = self.next;
        self.next += 1;
        self.total += 1;
        wire
    }

    fn xor_const(&mut self, a: u32, c: bool) -> u32 {
        if c {
            let wire = self.next;
            self.next += 1;
            self.total += 1;
            wire
        } else {
            a
        }
    }

    fn and(&mut self, _a: u32, _b: u32) -> u32 {
        let wire = self.next;
        self.next += 1;
        self.and_gates += 1;
        self.total += 1;
        wire
    }

    fn not(&mut self, _a: u32) -> u32 {
        let wire = self.next;
        self.next += 1;
        self.total += 1;
        wire
    }

    fn const_wire(&mut self, c: bool) -> u32 {
        let slot = if c { &mut self.one } else { &mut self.zero };
        if let Some(&wire) = slot.as_ref() {
            return wire;
        }
        let wire = self.next;
        self.next += 1;
        self.total += 1;
        *slot = Some(wire);
        wire
    }

    fn input(&self, index: u32) -> u32 {
        debug_assert!(index < self.inputs, "input wire out of range");
        index
    }
}

/// wire id of an internal wire index
///
/// Circuit sizes stay far below `u32::MAX`; the floor value is out of
/// reach for the emission walk, and the debug build asserts the bound
/// instead of trusting the floor.
#[must_use]
pub fn wire_of(index: usize) -> u32 {
    debug_assert!(index < usize::try_from(u64::from(u32::MAX)).unwrap_or(usize::MAX));
    u32::try_from(index).unwrap_or(u32::MAX)
}

/// ripple-carry add of two N-bit wire vectors; returns the N low bits
/// and the carry-out wire
///
/// Every caller drops the carry by contract: the summed values never
/// carry past the target width over their reachable inputs.
#[must_use]
pub fn rip_add<E: Emit, const N: usize>(e: &mut E, a: &[u32; N], b: &[u32; N]) -> ([u32; N], u32) {
    let mut out = [0u32; N];
    let mut carry = e.const_wire(false);
    for bit in 0..N {
        // sum = a ^ b ^ carry, and carry = ((a & b), (carry & (a ^ b)))
        // XORed together since the two terms are disjoint
        let axb = e.xor(a[bit], b[bit]);
        let ab = e.and(a[bit], b[bit]);
        let cab = e.and(carry, axb);
        out[bit] = e.xor(axb, carry);
        carry = e.xor(ab, cab);
    }
    (out, carry)
}

/// ripple-borrow subtract of N-bit `b` from N-bit `a`; returns N bits and
/// the borrow-out wire
#[must_use]
pub fn rip_sub<E: Emit, const N: usize>(e: &mut E, a: &[u32; N], b: &[u32; N]) -> ([u32; N], u32) {
    let mut out = [0u32; N];
    let mut borrow = e.const_wire(false);
    for bit in 0..N {
        // d = a ^ b ^ borrow; the borrow votes are !a, b, and borrow, and
        // their majority is (!a & b) ^ (borrow & (!a ^ b)) because the two
        // terms are disjoint
        let not_a = e.not(a[bit]);
        let without_borrow = e.and(not_a, b[bit]);
        let flipped_borrow = e.xor(not_a, b[bit]);
        let borrowed = e.and(borrow, flipped_borrow);
        let ab = e.xor(a[bit], b[bit]);
        out[bit] = e.xor(ab, borrow);
        borrow = e.xor(without_borrow, borrowed);
    }
    (out, borrow)
}

/// extend or truncate a wire slice to a fixed width, filling with the
/// constant-false wire; no gates are emitted
#[must_use]
pub fn pad_w<const W: usize>(e: &mut impl Emit, a: &[u32]) -> [u32; W] {
    let false_wire = e.const_wire(false);
    let mut out = [false_wire; W];
    for (index, &source) in a.iter().take(W).enumerate() {
        out[index] = source;
    }
    out
}
