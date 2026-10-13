// SPDX-License-Identifier: Apache-2.0

//! Field arithmetic over `GF(3329)` on wire vectors.
//!
//! The helpers mirror the reference algebra exactly: element values stay
//! below the prime between helper calls, addition and subtraction end in
//! one conditional subtraction, and every multiplication ends in the
//! Barrett reduction of the reference with shift 24 and multiplier
//! floor(2^24 / 3329). Barrett inputs are always products or sums of two
//! products of field elements, so they stay below `2 * Q * Q`, and their
//! reduced values stay below twice the prime for the one conditional
//! subtraction to canonicalize alone.

use super::emit::{Emit, pad_w, rip_add, rip_sub};

/// the prime of the field
pub const Q: u32 = 3329;

/// the Barrett shift of the reference algebra, twice the bit length of
/// `Q`
pub const BARRETT_SHIFT: usize = 24;

/// the Barrett multiplier of the reference algebra, `floor(2^24 / Q)`
pub const BARRETT_MULTIPLIER: u32 = 5039;

/// a field element as twelve wire bits, little-endian
pub type F12 = [u32; 12];

/// the thirteen-bit wide sum of two field elements
pub type F13 = [u32; 13];

/// the wide form of a product, or of a sum of two products, of field
/// elements; the Barrett input
pub type F26 = [u32; 26];

/// the wide head of the Barrett quotient space
type Q15 = [u32; 15];

/// the wire vector of a constant bit pattern
///
/// Bits above the value are the constant-false wire. Emitters dedupe
/// constants, so every reused value costs one gate row at most, and the
/// rows stay outside the AND accounting entirely.
#[must_use]
pub fn const_w<const N: usize>(e: &mut impl Emit, value: u32) -> [u32; N] {
    let mut out = [e.const_wire(false); N];
    for (bit, wire) in out.iter_mut().enumerate().take(N.min(32)) {
        if (value >> bit) & 1 == 1 {
            *wire = e.const_wire(true);
        }
    }
    out
}

/// one conditional subtraction of the prime over a wide sum
///
/// The result stays on twelve wires for any input below twice the
/// prime plus two, the widest walk a caller reaches; values below the
/// prime pass through and values above it lose one copy of the prime,
/// so a caller needing a canonical value repeats the pass once.
#[must_use]
pub fn small_reduce(e: &mut impl Emit, s: &F13) -> F12 {
    let q13 = const_w::<13>(e, Q);
    let (difference, borrow) = rip_sub(e, s, &q13);
    let geq = e.not(borrow);
    let mut out = [e.const_wire(false); 12];
    for (index, bit) in out.iter_mut().enumerate() {
        let flip = e.xor(s[index], difference[index]);
        let masked = e.and(geq, flip);
        *bit = e.xor(s[index], masked);
    }
    out
}

/// the F13 shape of a carry-extended twelve-bit sum
fn carry_wide(low12: &[u32; 12], carry: u32) -> F13 {
    let mut wide = [0u32; 13];
    wide[..12].copy_from_slice(low12);
    wide[12] = carry;
    wide
}

/// the canonical sum of two field elements
#[must_use]
pub fn add_q(e: &mut impl Emit, a: &F12, b: &F12) -> F12 {
    let (low, carry) = rip_add(e, a, b);
    small_reduce(e, &carry_wide(&low, carry))
}

/// the canonical difference of two field elements, mirroring the
/// reference form `small_reduce(a + (Q - b))`
#[must_use]
pub fn sub_q(e: &mut impl Emit, a: &F12, b: &F12) -> F12 {
    let q12 = const_w::<12>(e, Q);
    let (q_minus_b, _) = rip_sub(e, &q12, b);
    let (low, carry) = rip_add(e, a, &q_minus_b);
    small_reduce(e, &carry_wide(&low, carry))
}

/// the canonical product of a field element and a constant below the
/// prime
///
/// The partial-product rows are free wire shifts, added with wide
/// ripple adds, and the total ends in one Barrett reduction. A zero
/// constant short-circuits to the canonical zero. The constant is
/// `u64` so the constant-function zeta powers feed the sampler and
/// transform without a narrowing conversion.
#[must_use]
pub fn mul_const_q(e: &mut impl Emit, a: &F12, c: u64) -> F12 {
    debug_assert!(c < u64::from(Q), "constant outside the field");
    let wide = pad_w::<26>(e, a);
    let mut first = true;
    let mut product: F26 = wide;
    for bit in 0..12 {
        if (c >> bit) & 1 == 1 {
            let shifted = shift_w(e, &wide, bit);
            let row = pad_w::<26>(e, &shifted);
            if first {
                product = row;
                first = false;
            } else {
                let (next, _) = rip_add(e, &product, &row);
                product = next;
            }
        }
    }
    if first {
        return const_w::<12>(e, 0);
    }
    barrett_26(e, &product)
}

/// the wide, unreduced product of two field elements
///
/// Twelve partial-product rows, one per coefficient bit, joined by
/// eleven wide ripple adds, with no reduction; the wide total stays
/// below `Q * Q`. A caller that wants a canonical value ends the wide
/// total in [`barrett_26`] instead.
#[must_use]
pub fn mul_wide(e: &mut impl Emit, a: &F12, b: &F12) -> F26 {
    let head = wide_row(e, a, b, 0);
    let mut product = pad_w::<26>(e, &head);
    for row in 1..12 {
        let row_wires = wide_row(e, a, b, row);
        let shifted = shift_w(e, &row_wires, row);
        let widened = pad_w::<26>(e, &shifted);
        let (next, _) = rip_add(e, &product, &widened);
        product = next;
    }
    product
}

/// the twelve partial wires of one product row, `a & b[row]`
fn wide_row(e: &mut impl Emit, a: &F12, b: &F12, row: usize) -> F12 {
    let mut out: F12 = [0u32; 12];
    for (bit, value) in out.iter_mut().enumerate() {
        *value = e.and(a[bit], b[row]);
    }
    out
}

/// whether a twelve-bit wire vector holds a value below the prime; the
/// wire follows the comparison value, one means less
#[must_use]
pub fn lt_const(e: &mut impl Emit, x: &F12, c: u32) -> u32 {
    let comparator = const_w::<12>(e, c);
    let (_, borrow) = rip_sub(e, x, &comparator);
    borrow
}

/// the Barrett reduction of the reference algebra over a wide input
///
/// The input holds a product of field elements or a sum of two such
/// products, so it stays below `2 * Q * Q` and its reduced value stays
/// below twice the prime. The quotient is
/// `t = (x * BARRETT_MULTIPLIER) >> BARRETT_SHIFT`, taken from the
/// shifted product wires alone; the multiplier sits below the exact
/// inverse of `Q`, so `x - Q * t` never borrows and stays below twice
/// the prime, which one conditional subtraction canonicalizes, the
/// same shape the reference applies.
#[must_use]
pub fn barrett_26(e: &mut impl Emit, x: &F26) -> F12 {
    let mut first = true;
    let mut low: [u32; 39] = [e.const_wire(false); 39];
    for bit in 0..13 {
        if (BARRETT_MULTIPLIER >> bit) & 1 == 1 {
            let shifted = shift_w(e, x, bit);
            let row = pad_w::<39>(e, &shifted);
            if first {
                low = row;
                first = false;
            } else {
                let (next, _) = rip_add(e, &low, &row);
                low = next;
            }
        }
    }
    // the quotient wires are the slice above the Barrett shift; the
    // multiplier keeps the quotient inside fifteen bits
    let mut quotient: Q15 = [0u32; 15];
    for (index, wire) in quotient.iter_mut().enumerate() {
        *wire = low[BARRETT_SHIFT + index];
    }
    let scaled = mul_t(e, &quotient);
    let (difference, _) = rip_sub(e, x, &scaled);
    let mut reduced = [0u32; 13];
    reduced.copy_from_slice(&difference[..13]);
    small_reduce(e, &reduced)
}

/// the wide product `t * Q` of the reduced quotient, 26 bits
///
/// The prime has four set bits (`2^11 + 2^10 + 2^8 + 1`), so the rows
/// are one free shift plus three wide ripple adds.
fn mul_t(e: &mut impl Emit, t: &Q15) -> F26 {
    let mut product = pad_w::<26>(e, t);
    for shifted_by in [8_usize, 10, 11] {
        let shifted = shift_w(e, t, shifted_by);
        let row = pad_w::<26>(e, &shifted);
        let (next, _) = rip_add(e, &product, &row);
        product = next;
    }
    product
}

/// the wire slice shifted up by `by` positions, constant-false wires at
/// the low end; a free rewiring
fn shift_w<const N: usize>(e: &mut impl Emit, x: &[u32; N], by: usize) -> Vec<u32> {
    let zero = e.const_wire(false);
    let mut out = vec![zero; by];
    out.extend_from_slice(x);
    out
}

#[cfg(test)]
mod tests {
    use super::super::emit::{Emit, Tape};
    use crate::eval::evaluate_bits;

    use super::{
        Q, add_q, barrett_26, const_w, lt_const, mul_const_q, mul_wide, small_reduce, sub_q,
    };

    /// an xorshift64* generator over a fixed seed
    struct Random(u64);

    impl Random {
        /// the next pseudo-random value
        fn next(&mut self) -> u64 {
            let mut value = self.0;
            value ^= value >> 12;
            value ^= value << 25;
            value ^= value >> 27;
            self.0 = value;
            value.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }

        /// a field element below the prime
        fn element(&mut self) -> u32 {
            u32::try_from(self.next() % u64::from(Q)).expect("the field fits u32")
        }
    }

    /// value to little-endian input bits, least significant bit first
    fn bits_of(value: u32, width: usize) -> Vec<bool> {
        (0..width).map(|bit| (value >> bit) & 1 == 1).collect()
    }

    /// the value of a little-endian output wire vector
    fn read(wires: &[bool], result: &[u32]) -> u64 {
        let mut value = 0u64;
        for (bit, wire) in result.iter().enumerate() {
            let index = usize::try_from(u64::from(*wire)).expect("wire fits usize");
            if wires[index] {
                value |= 1 << bit;
            }
        }
        value
    }

    /// input wires of one field element at a fixed witness offset
    fn input_wires(tape: &Tape, base: usize) -> [u32; 12] {
        let mut out = [0u32; 12];
        for (bit, wire) in out.iter_mut().enumerate() {
            *wire = tape.input(u32::try_from(base + bit).expect("input fits u32"));
        }
        out
    }

    /// witness bits of two field elements as adjacent inputs
    fn witness(a: u32, b: u32) -> Vec<bool> {
        bits_of(a, 12).into_iter().chain(bits_of(b, 12)).collect()
    }

    #[test]
    fn test_add_matches_the_field() {
        let fixed = [
            (0, 0),
            (1, 0),
            (0, 1),
            (Q - 1, Q - 1),
            (Q - 1, 1),
            (1, Q - 1),
            (1337, 421),
            (2000, Q - 1),
        ];
        let mut random = Random(0x1157_6652_3329);
        for _ in 0..64 {
            let pair = (random.element(), random.element());
            let &(a, b) = fixed
                .iter()
                .chain(std::iter::once(&pair))
                .last()
                .expect("a case");
            let mut tape = Tape::new(24);
            let a_wires = input_wires(&tape, 0);
            let b_wires = input_wires(&tape, 12);
            let sum = add_q(&mut tape, &a_wires, &b_wires);
            let gates = tape.into_gates();
            let wires = evaluate_bits(&gates, &witness(a, b));
            assert_eq!(read(&wires, &sum), u64::from((a + b) % Q), "add {a} + {b}");
        }
    }

    #[test]
    fn test_sub_matches_the_field() {
        let fixed = [
            (0, 0),
            (2, 1),
            (1, 2),
            (0, 1),
            (Q - 1, 0),
            (0, Q - 1),
            (1337, 421),
            (2000, Q - 1),
        ];
        let mut random = Random(0x8329_3329_8866_2211);
        for _ in 0..64 {
            let pair = (random.element(), random.element());
            let &(a, b) = fixed
                .iter()
                .chain(std::iter::once(&pair))
                .last()
                .expect("a case");
            let mut tape = Tape::new(24);
            let a_wires = input_wires(&tape, 0);
            let b_wires = input_wires(&tape, 12);
            let difference = sub_q(&mut tape, &a_wires, &b_wires);
            let gates = tape.into_gates();
            let wires = evaluate_bits(&gates, &witness(a, b));
            assert_eq!(
                read(&wires, &difference),
                u64::from((2 * Q + a - b) % Q),
                "sub {a} - {b}"
            );
        }
    }

    #[test]
    fn test_small_reduce_covers_the_wide_sum_width() {
        for value in [0u32, 1, Q - 1, Q, Q + 1, 2 * Q - 1, 2 * Q, 2 * Q + 2] {
            let mut tape = Tape::new(13);
            let mut wide = [0u32; 13];
            for (bit, wire) in wide.iter_mut().enumerate() {
                *wire = tape.input(u32::try_from(bit).expect("input fits u32"));
            }
            let reduced = small_reduce(&mut tape, &wide);
            let gates = tape.into_gates();
            let wires = evaluate_bits(&gates, &bits_of(value, 13));
            let expected = if value >= Q { value - Q } else { value };
            assert_eq!(
                read(&wires, &reduced),
                u64::from(expected),
                "reduce {value}"
            );
        }
    }

    #[test]
    fn test_barrett_matches_the_field_product() {
        let corners = [0, 1, 2, Q - 2, Q - 1];
        let mut random = Random(0x3329_560D_9241);
        let mut randoms = [(0u32, 0u32); 48];
        for pair in &mut randoms {
            *pair = (random.element(), random.element());
        }
        let mut cases: Vec<(u32, u32)> = corners
            .iter()
            .flat_map(|&a| corners.iter().map(move |&b| (a, b)))
            .collect();
        cases.extend(randoms);
        for &(a, b) in &cases {
            let mut tape = Tape::new(24);
            let a_wires = input_wires(&tape, 0);
            let b_wires = input_wires(&tape, 12);
            let wide = mul_wide(&mut tape, &a_wires, &b_wires);
            let product = barrett_26(&mut tape, &wide);
            let gates = tape.into_gates();
            let wires = evaluate_bits(&gates, &witness(a, b));
            let expected = u64::from(a) * u64::from(b) % u64::from(Q);
            assert_eq!(read(&wires, &product), expected, "product {a} * {b}");
        }
    }

    #[test]
    fn test_mul_wide_matches_the_integer_product() {
        for &(a, b) in &[(0, 0), (Q - 1, Q - 1), (Q - 1, 0), (1337, 421)] {
            let mut tape = Tape::new(24);
            let a_wires = input_wires(&tape, 0);
            let b_wires = input_wires(&tape, 12);
            let product = mul_wide(&mut tape, &a_wires, &b_wires);
            let gates = tape.into_gates();
            let wires = evaluate_bits(&gates, &witness(a, b));
            let expected = u64::from(a) * u64::from(b);
            assert_eq!(read(&wires, &product), expected, "wide {a} * {b}");
        }
    }

    #[test]
    fn test_mul_const_matches_the_field_product() {
        let constants = [
            0,
            1,
            2,
            u64::from(Q) - 3,
            17,
            1337,
            u64::from(Q) - 2,
            u64::from(Q) - 1,
        ];
        for &c in &constants {
            for a in [0, 1, 2, 3, Q - 2, Q - 1] {
                let mut tape = Tape::new(12);
                let a_wires = input_wires(&tape, 0);
                let product = mul_const_q(&mut tape, &a_wires, c);
                let gates = tape.into_gates();
                let wires = evaluate_bits(&gates, &bits_of(a, 12));
                let expected = u64::from(a) * c % u64::from(Q);
                assert_eq!(read(&wires, &product), expected, "const product {a} * {c}");
            }
        }
    }

    #[test]
    fn test_lt_const_matches_the_comparison() {
        let comparators = [0, 1, 3328, Q, 4095];
        for &c in &comparators {
            for x in 0..4096 {
                let mut tape = Tape::new(12);
                let x_wires = input_wires(&tape, 0);
                let less = lt_const(&mut tape, &x_wires, c);
                let gates = tape.into_gates();
                let wires = evaluate_bits(&gates, &bits_of(x, 12));
                let index = usize::try_from(u64::from(less)).expect("wire fits usize");
                assert_eq!(wires[index], x < c, "lt {x} < {c}");
            }
        }
    }

    /// the constant wires carry the canonical value of their pattern
    #[test]
    fn test_const_w_covers_the_pattern() {
        for &value in &[0u32, 1, 2, 17, Q, 3328, 0xfff0] {
            let mut tape = Tape::new(0);
            let pattern = const_w::<12>(&mut tape, value);
            let gates = tape.into_gates();
            let wires = evaluate_bits(&gates, &[]);
            assert_eq!(
                u32::try_from(read(&wires, &pattern)).expect("pattern fits u32"),
                value & 0xfff,
                "pattern {value}"
            );
        }
    }
}
