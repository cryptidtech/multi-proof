// SPDX-License-Identifier: Apache-2.0

//! Polynomial sampling and the number-theoretic transform of the
//! ML-KEM key generation.
//!
//! The module builds circuits over the wire field layer for the FIPS
//! 203 algorithms the key generation needs: rejection sampling
//! ([`sample_ntt`]) over one fixed five-block `SHAKE128` pool,
//! centered binomial sampling ([`cbd_polynomial`] at eta two) over one
//! `64 * eta`-byte `SHAKE256` block, the forward [`ntt`], and the
//! NTT-domain pair product ([`base_case_multiply`]). Two
//! constant-function tables carry the zeta powers in the order the
//! algorithms consume them; the constant reduction is the field
//! Barrett estimate, so no table row needs runtime exponentiation or
//! an integer division.

use super::emit::{Emit, pad_w, rip_add, rip_sub};
use super::field::{
    BARRETT_MULTIPLIER, BARRETT_SHIFT, F12, F26, Q, add_q, barrett_26, const_w, lt_const,
    mul_const_q, mul_wide, small_reduce, sub_q,
};
use super::keccak::{
    SHAKE128_RATE_BYTES, SHAKE256_RATE_BYTES, const_byte_bits, shake128, shake256,
};

/// the NTT domain generator, ζ = 17
const ZETA: u64 = 17;

/// the `(butterfly half length, blocks)` schedule of the seven forward
/// NTT layers
const NTT_LAYERS: [(usize, usize); 7] = [
    (128, 1),
    (64, 2),
    (32, 4),
    (16, 8),
    (8, 16),
    (4, 32),
    (2, 64),
];

/// bytes of the fixed `SampleNTT` pool: five SHAKE128 blocks
const POOL_BYTES: usize = 5 * SHAKE128_RATE_BYTES;

/// 12-bit candidates in the fixed pool: 6720 pool bits make 560
/// candidates
const POOL_CANDIDATES: usize = 560;

/// bytes of one PRF output at η = 2, `64 * eta`
const PRF_BYTES: usize = 128;

/// one coefficient of every sampler output
const COEFFICIENTS: usize = 256;

/// the constant-domain reduction of a product of two canonical values
///
/// This is the Barrett estimate of the wire field with the same shift
/// and multiplier: the estimate stays below twice the prime for inputs
/// below the squared prime, and one conditional subtraction
/// canonicalizes. The walk is const callable with no division and no
/// narrowing conversion.
#[allow(
    clippy::cast_lossless,
    reason = "From is not const-callable on stable; the widening is exact"
)]
const fn reduce_const(value: u64) -> u64 {
    let quotient = (value * (BARRETT_MULTIPLIER as u64)) >> BARRETT_SHIFT;
    let reduced = value - quotient * (Q as u64);
    if reduced >= (Q as u64) {
        reduced - (Q as u64)
    } else {
        reduced
    }
}

/// ζ to the given exponent by square and multiply over the reduced
/// domain
const fn pow(mut base: u64, mut exponent: usize) -> u64 {
    let mut acc = 1u64;
    while exponent > 0 {
        if exponent & 1 == 1 {
            acc = reduce_const(acc * base);
        }
        base = reduce_const(base * base);
        exponent >>= 1;
    }
    acc
}

/// the reversal of the seven low bits, `BitRev_7`
const fn bitrev7(value: usize) -> usize {
    ((value & 1) << 6)
        | (((value >> 1) & 1) << 5)
        | (((value >> 2) & 1) << 4)
        | (((value >> 3) & 1) << 3)
        | (((value >> 4) & 1) << 2)
        | (((value >> 5) & 1) << 1)
        | ((value >> 6) & 1)
}

/// ζ^{BitRev₇(i)}, the butterfly zeta powers in the block order the
/// forward transform consumes them; the transform indexes this table
/// from one, matching the reference block counter
const ZETA_POW_BITREV: [u64; 128] = {
    let mut out = [0u64; 128];
    let mut i = 0;
    while i < 128 {
        out[i] = pow(ZETA, bitrev7(i));
        i += 1;
    }
    out
};

/// ζ^{2 BitRev₇(i) + 1}, the base-case zeta powers
pub const GAMMA: [u64; 128] = {
    let mut out = [0u64; 128];
    let mut i = 0;
    while i < 128 {
        out[i] = pow(ZETA, 2 * bitrev7(i) + 1);
        i += 1;
    }
    out
};

/// the rejection sample of one matrix row polynomial
///
/// The message is the 32-byte rho and the two single-byte transposed
/// matrix coordinates, so the pool is one `SHAKE128` absorb block. The
/// pool holds [`POOL_CANDIDATES`] little-endian 12-bit candidates, and
/// the accepted-candidate sequence is the candidates below the prime
/// in pool order. A one-hot coefficient counter holds the write
/// position: an accepted candidate writes into the coefficient equal
/// to the number of accepted candidates before it, which the wire
/// layer resolves without dynamic indexing. After 256 accepts the
/// counter falls to all zero and every later candidate contributes
/// nothing, so pool exhaustion pads the remaining coefficients with
/// zero.
#[must_use]
pub fn sample_ntt(e: &mut impl Emit, rho: &[u32], column: u8, row: u8) -> [F12; 256] {
    debug_assert!(
        rho.len() < (SHAKE128_RATE_BYTES - 1) << 3,
        "rho and the coordinates cover one rate block"
    );
    let mut message = Vec::with_capacity(rho.len() + 16);
    message.extend_from_slice(rho);
    message.extend_from_slice(&const_byte_bits(e, column));
    message.extend_from_slice(&const_byte_bits(e, row));
    let pool = shake128(e, &message, POOL_BYTES);
    debug_assert_eq!(
        pool.len(),
        POOL_CANDIDATES * 12,
        "the pool covers the candidates"
    );

    let mut out: [F12; COEFFICIENTS] = [[e.const_wire(false); 12]; COEFFICIENTS];
    let mut counter = [e.const_wire(false); COEFFICIENTS];
    counter[0] = e.const_wire(true);
    for candidate in 0..POOL_CANDIDATES {
        let offset = candidate * 12;
        let accept = {
            let mut value: F12 = [0u32; 12];
            for (bit, wire) in value.iter_mut().enumerate() {
                *wire = pool[offset + bit];
            }
            lt_const(e, &value, Q)
        };
        let not_accept = e.not(accept);
        let taps: F12 = {
            let mut taps: F12 = [0u32; 12];
            for (bit, tap) in taps.iter_mut().enumerate() {
                *tap = e.and(accept, pool[offset + bit]);
            }
            taps
        };
        // the hot counter position drains the tapped candidate into
        // its coefficient; every other position drains a zero
        for coefficient in 0..COEFFICIENTS {
            for (bit, tap) in taps.iter().enumerate() {
                let drained = e.and(counter[coefficient], *tap);
                out[coefficient][bit] = e.xor(out[coefficient][bit], drained);
            }
        }
        // shift the one-hot up on accept, hold it otherwise, and fall
        // to all zero once the last coefficient filled
        for coefficient in (1..COEFFICIENTS).rev() {
            let stay = e.and(counter[coefficient], not_accept);
            let advance = e.and(counter[coefficient - 1], accept);
            counter[coefficient] = e.xor(stay, advance);
        }
        counter[0] = e.and(counter[0], not_accept);
    }
    out
}

/// the centered binomial sample of one noise polynomial at η = 2
///
/// `n` is the PRF counter byte. One `SHAKE256` absorb block covers the
/// message, and the coefficients read the little-endian PRF bit stream
/// four bits at a time: the low two bits count up and the next two
/// count down, matching the reference ONES table.
#[must_use]
pub fn cbd_polynomial(e: &mut impl Emit, sigma: &[u32], n: u8) -> [F12; 256] {
    debug_assert!(
        sigma.len() < (SHAKE256_RATE_BYTES - 1) << 3,
        "sigma and the counter cover one rate block"
    );
    let mut message = Vec::with_capacity(sigma.len() + 8);
    message.extend_from_slice(sigma);
    message.extend_from_slice(&const_byte_bits(e, n));
    let prf = shake256(e, &message, PRF_BYTES);
    debug_assert_eq!(
        prf.len(),
        COEFFICIENTS * 4,
        "the prf covers the coefficient bits"
    );

    let mut out: [F12; COEFFICIENTS] = [[e.const_wire(false); 12]; COEFFICIENTS];
    for (coefficient, slot) in out.iter_mut().enumerate() {
        let offset = coefficient * 4;
        *slot = cbd_pair(
            e,
            prf[offset],
            prf[offset + 1],
            prf[offset + 2],
            prf[offset + 3],
        );
    }
    out
}

/// one centered binomial coefficient: the low two bits count up and
/// the next two count down over the field
///
/// The two-bit up and down counts sit on the base `2 * Q`, so the
/// signed difference lies in `[2Q - 2, 2Q + 2]`, and one extra
/// conditional subtraction past the field reduction canonicalizes the
/// top values.
#[must_use]
pub fn cbd_pair(e: &mut impl Emit, x0: u32, x1: u32, y0: u32, y1: u32) -> F12 {
    let up = [e.xor(x0, x1), e.and(x0, x1)];
    let down = [e.xor(y0, y1), e.and(y0, y1)];
    let base = const_w::<13>(e, 2 * Q);
    let padded_up = pad_w::<13>(e, &up);
    let padded_down = pad_w::<13>(e, &down);
    let (difference, _) = rip_sub(e, &base, &padded_down);
    let (wide, _) = rip_add(e, &difference, &padded_up);
    let once = small_reduce(e, &wide);
    let padded_once = pad_w::<13>(e, &once);
    small_reduce(e, &padded_once)
}

/// the forward NTT over the wire field
///
/// The block counter starts at one and walks the table rows in the
/// reference order; every butterfly scales the upper leg by a constant
/// zeta power and updates both legs from the original lower leg.
pub fn ntt(e: &mut impl Emit, f: &mut [F12; COEFFICIENTS]) {
    let mut block = 1usize;
    for &(len, blocks) in &NTT_LAYERS {
        for layer_block in 0..blocks {
            let gamma = ZETA_POW_BITREV[block];
            block += 1;
            let start = layer_block * 2 * len;
            for j in start..start + len {
                let scaled = mul_const_q(e, &f[j + len], gamma);
                let low = add_q(e, &f[j], &scaled);
                let high = sub_q(e, &f[j], &scaled);
                f[j] = low;
                f[j + len] = high;
            }
        }
    }
}

/// the NTT-domain product of one coefficient pair
///
/// The reference Algorithm 12 shape: the upper leg `b1` scales by the
/// base-case zeta power, both product sums form one wide add each, and
/// both sums end in the Barrett reduction.
#[must_use]
pub fn base_case_multiply(
    e: &mut impl Emit,
    a0: &F12,
    a1: &F12,
    b0: &F12,
    b1: &F12,
    gamma: u64,
) -> (F12, F12) {
    let scaled_b1 = mul_const_q(e, b1, gamma);
    let left0 = mul_wide(e, a0, b0);
    let right0 = mul_wide(e, a1, &scaled_b1);
    let sum0 = wide_sum(e, &left0, &right0);
    let c0 = barrett_26(e, &sum0);
    let left1 = mul_wide(e, a0, b1);
    let right1 = mul_wide(e, a1, b0);
    let sum1 = wide_sum(e, &left1, &right1);
    let c1 = barrett_26(e, &sum1);
    (c0, c1)
}

/// the wide sum of two wide products
///
/// Both inputs stay below the squared prime, so the sum stays below
/// twice the squared prime and never carries past the wide width.
fn wide_sum(e: &mut impl Emit, x: &F26, y: &F26) -> F26 {
    let (sum, _) = rip_add(e, x, y);
    sum
}

#[cfg(test)]
#[allow(
    clippy::integer_division_remainder_used,
    reason = "the integer-model oracle computes the reference field arithmetic in plain integers"
)]
mod tests {
    use sha3::{
        Shake128, Shake256,
        digest::{ExtendableOutput, Update, XofReader},
    };

    use super::super::emit::{Emit, Tape, wire_of};
    use super::super::field::{F12, Q};
    use super::{
        COEFFICIENTS, GAMMA, NTT_LAYERS, ZETA, ZETA_POW_BITREV, base_case_multiply, cbd_pair,
        cbd_polynomial, ntt, sample_ntt,
    };
    use crate::eval::evaluate_bits;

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

        /// one pseudo-random byte
        fn byte(&mut self) -> u8 {
            u8::try_from(self.next() & 0xff).expect("the byte fits u8")
        }
    }

    /// an independent seven-bit reversal
    fn model_bitrev7(value: usize) -> usize {
        (0..7).map(|bit| ((value >> bit) & 1) << (6 - bit)).sum()
    }

    /// the model ζ power by square and multiply over plain integers
    fn model_pow(base: u64, exponent: usize) -> u64 {
        let q = u64::from(Q);
        let mut acc = 1u64;
        let mut base = base % q;
        let mut remaining = exponent;
        while remaining > 0 {
            if remaining & 1 == 1 {
                acc = acc * base % q;
            }
            base = base * base % q;
            remaining >>= 1;
        }
        acc
    }

    /// value to little-endian input bits, least significant bit first
    fn value_bits(value: u32, width: usize) -> Vec<bool> {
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

    /// twelve input wires at a fixed witness offset
    fn input12(tape: &Tape, base: usize) -> F12 {
        let mut out = [0u32; 12];
        for (bit, wire) in out.iter_mut().enumerate() {
            *wire = tape.input(wire_of(base + bit));
        }
        out
    }

    /// one polynomial as adjacent 12-bit witness entries at a fixed
    /// input offset
    fn poly_inputs(tape: &Tape, base: usize) -> [F12; COEFFICIENTS] {
        let mut out: [F12; COEFFICIENTS] = [[0u32; 12]; COEFFICIENTS];
        for (coefficient, slot) in out.iter_mut().enumerate() {
            for (bit, wire) in slot.iter_mut().enumerate() {
                *wire = tape.input(wire_of(base + 12 * coefficient + bit));
            }
        }
        out
    }

    /// the witness bits of one 12-bit-per-coefficient polynomial
    fn poly_witness(values: &[u32]) -> Vec<bool> {
        let mut bits = Vec::with_capacity(values.len() * 12);
        for &value in values {
            bits.extend(value_bits(value, 12));
        }
        bits
    }

    /// one forward transform layer walk over plain integers, mirroring
    /// reference Algorithm 9 with independently recomputed zeta powers
    fn model_ntt(f: &mut [u32; COEFFICIENTS]) {
        let q = u64::from(Q);
        let mut block = 1usize;
        for &(len, blocks) in &NTT_LAYERS {
            for layer_block in 0..blocks {
                let gamma = model_pow(ZETA, model_bitrev7(block));
                block += 1;
                let start = layer_block * 2 * len;
                for j in start..start + len {
                    let t = gamma * u64::from(f[j + len]) % q;
                    let high = (2 * q + u64::from(f[j]) - t) % q;
                    let low = (u64::from(f[j]) + t) % q;
                    f[j + len] = u32::try_from(high).expect("the field fits u32");
                    f[j] = u32::try_from(low).expect("the field fits u32");
                }
            }
        }
    }

    /// the constant tables match an independent exponentiation, and
    /// the layer schedule holds the reference block count
    #[test]
    fn test_zeta_tables_match_the_model() {
        for i in 0..128usize {
            assert_eq!(
                ZETA_POW_BITREV[i],
                model_pow(ZETA, model_bitrev7(i)),
                "butterfly {i}"
            );
            assert_eq!(
                GAMMA[i],
                model_pow(ZETA, 2 * model_bitrev7(i) + 1),
                "gamma {i}"
            );
        }
        assert_eq!(
            ZETA_POW_BITREV[1], 1729,
            "the first butterfly scales by ζ raised to the bit-reversed one"
        );
        assert_eq!(GAMMA[0], 17, "the first base case scales by ζ");
        assert_eq!(
            NTT_LAYERS.iter().map(|&(_, blocks)| blocks).sum::<usize>(),
            127,
            "the transform walks 127 blocks"
        );
        assert_eq!(model_pow(ZETA, 256), 1, "ζ is a 256-th root of unity");
    }

    /// the base-case product matches the reference algebra
    #[test]
    fn test_base_case_matches_the_reference() {
        let corners = [0, 1, 2, Q - 2, Q - 1];
        let mut random = Random(0x5EED_C0DE_3329);
        let mut cases: Vec<(u32, u32, u32, u32, u64)> = Vec::new();
        for &a0 in &corners {
            for &b0 in &corners {
                cases.push((a0, corners[1], b0, corners[3], u64::from(Q) - 1));
            }
        }
        for _ in 0..32 {
            cases.push((
                random.element(),
                random.element(),
                random.element(),
                random.element(),
                u64::from(random.element()),
            ));
        }
        for &(a0, a1, b0, b1, gamma) in &cases {
            let mut tape = Tape::new(48);
            let a0_w = input12(&tape, 0);
            let a1_w = input12(&tape, 12);
            let b0_w = input12(&tape, 24);
            let b1_w = input12(&tape, 36);
            let (c0, c1) = base_case_multiply(&mut tape, &a0_w, &a1_w, &b0_w, &b1_w, gamma);
            let gates = tape.into_gates();
            let mut witness = Vec::with_capacity(48);
            witness.extend(value_bits(a0, 12));
            witness.extend(value_bits(a1, 12));
            witness.extend(value_bits(b0, 12));
            witness.extend(value_bits(b1, 12));
            let values = evaluate_bits(&gates, &witness);
            let scaled = u64::from(b1) * gamma % u64::from(Q);
            let expected_c0 =
                (u64::from(a0) * u64::from(b0) + u64::from(a1) * scaled) % u64::from(Q);
            let expected_c1 =
                (u64::from(a0) * u64::from(b1) + u64::from(a1) * u64::from(b0)) % u64::from(Q);
            assert_eq!(
                read(&values, &c0),
                expected_c0,
                "c0 pair ({a0}, {a1}) ({b0}, {b1}) γ {gamma}"
            );
            assert_eq!(
                read(&values, &c1),
                expected_c1,
                "c1 pair ({a0}, {a1}) ({b0}, {b1}) γ {gamma}"
            );
        }
    }

    /// the forward transform matches the plain-integer Algorithm 9
    #[test]
    fn test_ntt_matches_the_model() {
        let mut random = Random(0xB17D_5EED_0912);
        let poly: [u32; COEFFICIENTS] = core::array::from_fn(|_| random.element());
        let mut tape = Tape::new(u32::try_from(12 * COEFFICIENTS).expect("the witness fits u32"));
        let mut wires = poly_inputs(&tape, 0);
        ntt(&mut tape, &mut wires);
        let gates = tape.into_gates();
        let values = evaluate_bits(&gates, &poly_witness(&poly));
        let mut model = poly;
        model_ntt(&mut model);
        for coefficient in 0..COEFFICIENTS {
            let expected = u64::from(model[coefficient]);
            assert_eq!(
                read(&values, &wires[coefficient]),
                expected,
                "coefficient {coefficient}"
            );
        }
    }

    /// the centered binomial coefficient matches the ONES table over
    /// all sixteen input pairs
    #[test]
    fn test_cbd_pair_matches_the_ones_table() {
        for x0 in [false, true] {
            for x1 in [false, true] {
                for y0 in [false, true] {
                    for y1 in [false, true] {
                        let mut tape = Tape::new(4);
                        let x0_w = tape.input(wire_of(0));
                        let x1_w = tape.input(wire_of(1));
                        let y0_w = tape.input(wire_of(2));
                        let y1_w = tape.input(wire_of(3));
                        let slot = cbd_pair(&mut tape, x0_w, x1_w, y0_w, y1_w);
                        let gates = tape.into_gates();
                        let values = evaluate_bits(&gates, &[x0, x1, y0, y1]);
                        let up = u32::from(x0) + u32::from(x1);
                        let down = u32::from(y0) + u32::from(y1);
                        let expected = u64::from((up + Q - down) % Q);
                        assert_eq!(read(&values, &slot), expected, "cbd {up} - {down}");
                    }
                }
            }
        }
    }

    /// the noise polynomial over witness sigma bits matches the
    /// reference PRF stream decoded through the ONES table
    #[test]
    fn test_cbd_polynomial_matches_the_reference() {
        let mut random = Random(0x00C0_FFEE_3329);
        let sigma: Vec<u8> = (0..32).map(|_| random.byte()).collect();
        for &n in &[0u8, 3] {
            let mut tape = Tape::new(256);
            let mut sigma_wires = [0u32; 256];
            for (index, wire) in sigma_wires.iter_mut().enumerate() {
                *wire = tape.input(wire_of(index));
            }
            let wires = cbd_polynomial(&mut tape, &sigma_wires, n);
            let gates = tape.into_gates();
            let witness: Vec<bool> = sigma
                .iter()
                .flat_map(|byte| value_bits(u32::from(*byte), 8))
                .collect();
            let values = evaluate_bits(&gates, &witness);

            let mut prf = vec![0u8; 128];
            let mut hasher = Shake256::default();
            hasher.update(&sigma);
            hasher.update(&[n]);
            hasher.finalize_xof().read(&mut prf);
            let bit = |position: usize| u32::from(prf[position / 8] >> (position % 8) & 1 == 1);
            for (coefficient, slot) in wires.iter().enumerate() {
                let up = bit(4 * coefficient) + bit(4 * coefficient + 1);
                let down = bit(4 * coefficient + 2) + bit(4 * coefficient + 3);
                let expected = u64::from((up + Q - down) % Q);
                assert_eq!(
                    read(&values, slot),
                    expected,
                    "coefficient {coefficient} at n {n}"
                );
            }
        }
    }

    /// the matrix-row rejection sample over witness rho bits matches
    /// the reference pool candidate stream
    #[test]
    fn test_sample_ntt_matches_the_reference_stream() {
        let mut random = Random(0x5EED_5AFE_EA31);
        let rho: Vec<u8> = (0..32).map(|_| random.byte()).collect();
        for (column, row) in [(0u8, 0u8), (1, 2), (3, 4)] {
            let mut tape = Tape::new(256);
            let mut rho_wires = [0u32; 256];
            for (index, wire) in rho_wires.iter_mut().enumerate() {
                *wire = tape.input(wire_of(index));
            }
            let wires = sample_ntt(&mut tape, &rho_wires, column, row);
            let gates = tape.into_gates();
            let witness: Vec<bool> = rho
                .iter()
                .flat_map(|byte| value_bits(u32::from(*byte), 8))
                .collect();
            let values = evaluate_bits(&gates, &witness);

            let mut pool = vec![0u8; 5 * 168];
            let mut hasher = Shake128::default();
            hasher.update(&rho);
            hasher.update(&[column, row]);
            hasher.finalize_xof().read(&mut pool);
            let mut accepted: Vec<u32> = Vec::with_capacity(COEFFICIENTS);
            for candidate in 0..560_usize {
                let mut value = 0u32;
                for m in 0..12 {
                    let position = candidate * 12 + m;
                    if pool[position / 8] >> (position % 8) & 1 == 1 {
                        value |= 1 << m;
                    }
                }
                if value < Q {
                    accepted.push(value);
                    if accepted.len() == COEFFICIENTS {
                        break;
                    }
                }
            }
            for (coefficient, slot) in wires.iter().enumerate() {
                let expected = accepted.get(coefficient).unwrap_or(&0);
                assert_eq!(
                    read(&values, slot),
                    u64::from(*expected),
                    "coefficient {coefficient} at ({column}, {row})"
                );
            }
        }
    }
}
