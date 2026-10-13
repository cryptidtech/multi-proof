// SPDX-License-Identifier: Apache-2.0

//! The FIPS 202 Keccak-f[1600] permutation and the sponge wrappers of
//! the key generation.
//!
//! The state is one wire vector: the flat index of a state bit is
//! `64 * (5y + x) + z`, which is also the bit index of the byte stream,
//! so absorbing a short message and squeezing output bytes are free
//! wire rewirings; only the permutation itself emits gates. Every
//! wrapper here absorbs the message into a single rate block, which
//! covers the three call shapes of the key generation, and the
//! permutation rounds follow the standard step formulas directly.

use super::emit::Emit;

/// bits of one Keccak lane
const LANE_BITS: usize = 64;

/// lanes of the state, five by five
const LANES: usize = 25;

/// state bits of one permutation
const STATE_BITS: usize = LANE_BITS * LANES;

/// rate bytes of SHA3-512
const SHA3_512_RATE_BYTES: usize = 72;

/// domain byte of the SHA3 sponge prefix
const DOMAIN_SHA3: u8 = 0x06;

/// domain byte of the SHAKE sponge prefix
const DOMAIN_SHAKE: u8 = 0x1f;

/// rate bytes of SHAKE128
pub const SHAKE128_RATE_BYTES: usize = 168;

/// rate bytes of SHAKE256
pub const SHAKE256_RATE_BYTES: usize = 136;

/// round constants of the 24 permutation rounds
const ROUND_CONSTANTS: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

/// the lane rotation of the rho step, in bits, as `RHO[x][y]`
///
/// The values are the FIPS 202 rotation offsets; entry `RHO[x][y]`
/// rotates lane `(x, y)` for the rho step.
const RHO: [[usize; 5]; 5] = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
];

/// the destination column of the rho and pi step, `RHO_PI[x][y] =
/// (2x + 3y) mod 5`
const RHO_PI: [[usize; 5]; 5] = [
    [0, 3, 1, 4, 2],
    [2, 0, 3, 1, 4],
    [4, 2, 0, 3, 1],
    [1, 4, 2, 0, 3],
    [3, 1, 4, 2, 0],
];

/// the previous lane column along `x` with wraparound
const fn before(x: usize) -> usize {
    if x == 0 { 4 } else { x - 1 }
}

/// the next lane column along `x` with wraparound
const fn after(x: usize) -> usize {
    if x == 4 { 0 } else { x + 1 }
}

/// the lane column two steps along `x` with wraparound
const fn after_after(x: usize) -> usize {
    if x >= 3 { x - 3 } else { x + 2 }
}

/// one permutation round on the wire state
fn round(e: &mut impl Emit, state: &mut [u32; STATE_BITS], rc: u64) {
    // the theta column parities
    let mut parity = [[e.const_wire(false); LANE_BITS]; 5];
    for x in 0..5 {
        for z in 0..LANE_BITS {
            let mut total = state[64 * x + z];
            for y in 1..5 {
                total = e.xor(total, state[64 * (x + 5 * y) + z]);
            }
            parity[x][z] = total;
        }
    }
    // the theta applied values per lane column
    let mut column = [[e.const_wire(false); LANE_BITS]; 5];
    for (x, lane) in column.iter_mut().enumerate() {
        for (z, slot) in lane.iter_mut().enumerate() {
            *slot = e.xor(parity[before(x)][z], parity[after(x)][(z + 63) & 63]);
        }
    }
    // theta applied to the state
    let mut theta = [e.const_wire(false); STATE_BITS];
    for y in 0..5 {
        for (x, lane) in column.iter().enumerate() {
            for (z, &applied) in lane.iter().enumerate() {
                let index = 64 * (x + 5 * y) + z;
                theta[index] = e.xor(state[index], applied);
            }
        }
    }
    // rho rotates inside the lane and pi relabels the lane: the B layout
    // holds the value of lane `(y, RHO_PI[x][y])`
    let mut step = [e.const_wire(false); STATE_BITS];
    for y in 0..5 {
        for x in 0..5 {
            let destination = 5 * y + RHO_PI[x][y];
            let rotation = RHO[x][y];
            for z in 0..LANE_BITS {
                step[64 * destination + z] =
                    theta[64 * (x + 5 * y) + ((z + LANE_BITS - rotation) & 63)];
            }
        }
    }
    // chi over the first coordinate of the B layout, and the iota of the
    // lane `(0, 0)`
    let mut next = [e.const_wire(false); STATE_BITS];
    for y in 0..5 {
        for x in 0..5 {
            for z in 0..LANE_BITS {
                let head = step[64 * (5 * x + y) + z];
                let middle = step[64 * (5 * after(x) + y) + z];
                let tail = step[64 * (5 * after_after(x) + y) + z];
                let inverted = e.not(middle);
                let product = e.and(inverted, tail);
                let out = e.xor(head, product);
                next[64 * (x + 5 * y) + z] = if x == 0 && y == 0 {
                    e.xor_const(out, ((rc >> z) & 1) == 1)
                } else {
                    out
                };
            }
        }
    }
    *state = next;
}

/// one permutation of the wire state
pub fn keccak_f(e: &mut impl Emit, state: &mut [u32; STATE_BITS]) {
    for &rc in &ROUND_CONSTANTS {
        round(e, state, rc);
    }
}

/// the wire state after absorbing one full rate block with padding
///
/// The message is a whole number of bytes of little-endian bits and
/// fills one block together with the domain byte and the final-byte
/// terminator (all key-generation messages stay inside one block); no
/// gates are emitted, the constant wires cover the padding.
fn absorb(e: &mut impl Emit, message: &[u32], rate_bytes: usize, domain: u8) -> [u32; STATE_BITS] {
    debug_assert!(
        message.len().trailing_zeros() >= 3,
        "message bits are byte aligned"
    );
    debug_assert!(
        message.len() < (rate_bytes - 1) << 3,
        "the message and padding fill one block"
    );
    let mut state = [e.const_wire(false); STATE_BITS];
    for (index, wire) in state.iter_mut().enumerate() {
        if index < message.len() {
            *wire = message[index];
        }
    }
    // the domain byte follows the message at the padding byte
    for bit in 0..8 {
        if (domain >> bit) & 1 == 1 {
            state[message.len() + bit] = e.const_wire(true);
        }
    }
    // the last byte of the block carries the 0x80 terminator
    let terminator = (rate_bytes - 1) << 3;
    state[terminator + 7] = e.const_wire(true);
    state
}

/// the sponge over one absorb block and full output blocks
///
/// The wrapper absorbs the message into a single rate block, permutes,
/// and emits `out_bytes` bytes of little-endian bit wires from the rate
/// part, permuting between blocks when the output needs more.
fn sponge(
    e: &mut impl Emit,
    message: &[u32],
    rate_bytes: usize,
    domain: u8,
    out_bytes: usize,
) -> Vec<u32> {
    let mut state = absorb(e, message, rate_bytes, domain);
    let rate_bits = rate_bytes << 3;
    let wanted = out_bytes << 3;
    let mut out = Vec::with_capacity(wanted);
    keccak_f(e, &mut state);
    let mut served = 0;
    while served < wanted {
        let take = rate_bits.min(wanted - served);
        out.extend_from_slice(&state[..take]);
        served += take;
        if served < wanted {
            keccak_f(e, &mut state);
        }
    }
    out
}

/// SHA3-512 over the message bits; 64 output bytes as 512 wires
#[must_use]
pub fn sha3_512(e: &mut impl Emit, message: &[u32]) -> Vec<u32> {
    sponge(e, message, SHA3_512_RATE_BYTES, DOMAIN_SHA3, 64)
}

/// SHAKE128 over the message bits; the fixed output byte count
#[must_use]
pub fn shake128(e: &mut impl Emit, message: &[u32], out_bytes: usize) -> Vec<u32> {
    sponge(e, message, SHAKE128_RATE_BYTES, DOMAIN_SHAKE, out_bytes)
}

/// SHAKE256 over the message bits; the fixed output byte count
#[must_use]
pub fn shake256(e: &mut impl Emit, message: &[u32], out_bytes: usize) -> Vec<u32> {
    sponge(e, message, SHAKE256_RATE_BYTES, DOMAIN_SHAKE, out_bytes)
}

/// the wire bits of one constant byte, least significant bit first
#[must_use]
pub fn const_byte_bits(e: &mut impl Emit, byte: u8) -> [u32; 8] {
    let value = u32::from(byte);
    let mut out = [e.const_wire(false); 8];
    for (bit, wire) in out.iter_mut().enumerate() {
        if (value >> bit) & 1 == 1 {
            *wire = e.const_wire(true);
        }
    }
    out
}

#[cfg(test)]
#[allow(
    clippy::integer_division_remainder_used,
    reason = "the integer-model oracle indexes lanes with plain division and remainder"
)]
mod tests {
    use std::fmt::Write as _;

    use sha3::{
        Digest, Sha3_512, Shake128, Shake256,
        digest::{ExtendableOutput, Update, XofReader},
    };

    use super::super::emit::{Emit, Tape};
    use super::{
        LANE_BITS, LANES, STATE_BITS, const_byte_bits, keccak_f, sha3_512, shake128, shake256,
    };
    use crate::eval::evaluate_bits;
    use crate::mpc::pack_bits_lsb;
    use crate::shape::wire_index;

    /// lowercase hex of a byte slice, in the engine KAT pin style
    fn hex(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            write!(out, "{byte:02x}").expect("the digest hex writes");
        }
        out
    }

    /// constant message wires, least significant bit first per byte
    fn message_wires(tape: &mut Tape, message: &[u8]) -> Vec<u32> {
        let mut out = Vec::with_capacity(message.len() << 3);
        for byte in message {
            out.extend_from_slice(&const_byte_bits(tape, *byte));
        }
        out
    }

    /// evaluate a tape with no inputs and repack the given output wires
    fn packed_output(tape: Tape, wires: &[u32]) -> Vec<u8> {
        let gates = tape.into_gates();
        let values = evaluate_bits(&gates, &[]);
        let bits: Vec<bool> = wires.iter().map(|&wire| values[wire_index(wire)]).collect();
        pack_bits_lsb(&bits)
    }

    /// the crate SHA3-512 over a message
    fn crate_sha3_512(message: &[u8]) -> Vec<u8> {
        let mut reference = Sha3_512::new();
        Digest::update(&mut reference, message);
        reference.finalize().to_vec()
    }

    /// the crate SHAKE128 over a message with a fixed output length
    fn crate_shake128(message: &[u8], out_bytes: usize) -> Vec<u8> {
        let mut reference = Shake128::default();
        reference.update(message);
        let mut reader = reference.finalize_xof();
        let mut out = vec![0u8; out_bytes];
        reader.read(&mut out);
        out
    }

    /// the crate SHAKE256 over a message with a fixed output length
    fn crate_shake256(message: &[u8], out_bytes: usize) -> Vec<u8> {
        let mut reference = Shake256::default();
        reference.update(message);
        let mut reader = reference.finalize_xof();
        let mut out = vec![0u8; out_bytes];
        reader.read(&mut out);
        out
    }

    /// SHA3-512 over one constant message matches the crate oracle
    #[test]
    fn test_sha3_512_matches_the_crate() {
        // the shapes of the key-generation messages: empty, short, the
        // 33-byte `G(d || [k])` form, and one just below the rate limit
        let messages: [&[u8]; 4] = [b"", b"abc", &[7u8; 33], &[0xa5u8; 70]];
        for message in messages {
            let mut tape = Tape::new(0);
            let message_wires = message_wires(&mut tape, message);
            let wires = sha3_512(&mut tape, &message_wires);
            assert_eq!(wires.len(), 64 << 3, "SHA3-512 output width");
            let bytes = packed_output(tape, &wires);
            assert_eq!(bytes, crate_sha3_512(message), "SHA3-512 {}", hex(message));
        }
    }

    /// SHA3-512 of `abc` carries the published NIST known-answer value
    #[test]
    fn test_sha3_512_abc_is_the_reference_vector() {
        let mut tape = Tape::new(0);
        let abc_wires = message_wires(&mut tape, b"abc");
        let wires = sha3_512(&mut tape, &abc_wires);
        let bytes = packed_output(tape, &wires);
        assert_eq!(
            hex(&bytes),
            "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e\
             10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
        );
    }

    /// SHAKE128 of the `XOF(rho, i, j)` message shape matches the
    /// reference vector of the FIPS 203 draft and the crate oracle
    #[test]
    fn test_shake128_xof_shape_matches_the_reference_vector() {
        let mut message = Vec::with_capacity(34);
        message.extend_from_slice(b"Input rho, to an XOF invocation!");
        message.push(b'i');
        message.push(b'j');
        let mut tape = Tape::new(0);
        let xof_wires = message_wires(&mut tape, &message);
        let wires = shake128(&mut tape, &xof_wires, 32);
        assert_eq!(wires.len(), 32 << 3, "XOF output width");
        let bytes = packed_output(tape, &wires);
        assert_eq!(
            hex(&bytes),
            "0d2c3e65f754d074cb366cf1b099ae105cc40f018342509f15f1ba8a1a4144cb"
        );
        assert_eq!(bytes, crate_shake128(&message, 32), "crate XOF equality");
    }

    /// SHAKE256 of the `PRF(sigma, N)` message shapes matches the
    /// reference vectors and the crate oracle over two output blocks
    #[test]
    fn test_shake256_prf_shapes_match_the_reference_vectors() {
        // the PRF<2> and PRF<3> vectors of the reference crate are
        // SHAKE256 over a 32-byte seed string and `b'b'`, 128/192 bytes out
        let cases = [
            (
                b"Input s to an invocation of PRF2".as_slice(),
                "54c002415c2219b564d5c17b0df0c82f83ddf3fdecc7d814ed5d85457c06c2c3\
                 ed0b0584f926dffb1e57c6105f8604e81c4605b93f8284e44585104101042075\
                 568113c861516d91bed227638654fc7f872df205c113b8364091755b62284eec\
                 a6124f2cd4c1cdf598cb8324a4f373470a8f81ee618c75cc33f66facee01c213",
            ),
            (
                b"Input s to an invocation of PRF3".as_slice(),
                "5e12028f67479b862a12713cda833e21b8ccd51bff9ddc2bfb9ab2910a9dc2e6\
                 c58264a3f51ccc9ef4ff936a15505e016f60c36ffe300be01b9fb12eacd57867\
                 0873c24709d6146b42c42a07873522eac100d61942ae53e73fbf9095b29b1ab7\
                 169e954213c062703dad88c1c5f57f92af143f0364fe057b134b54ea8a55d94c\
                 67764b3fc6b37376453978b8f0caeb6b18c188c28ee8681e28339477e042d5a1\
                 b4a12deb1de8b9dad026b4e323e03973ffbe25dd511eed5460d22a9851cfc220",
            ),
        ];
        for (seed, expected) in cases {
            let mut message = seed.to_vec();
            message.push(b'b');
            let out_bytes = expected.len() >> 1;
            let mut tape = Tape::new(0);
            let prf_wires = message_wires(&mut tape, &message);
            let wires = shake256(&mut tape, &prf_wires, out_bytes);
            assert_eq!(wires.len(), out_bytes << 3, "PRF output width");
            let bytes = packed_output(tape, &wires);
            assert_eq!(hex(&bytes), expected, "PRF pin {out_bytes} bytes");
            assert_eq!(
                bytes,
                crate_shake256(&message, out_bytes),
                "crate PRF equality"
            );
        }
    }

    /// SHAKE128 output blocks beyond the first match the crate oracle,
    /// including the five-block pool of the `SampleNTT` circuit
    #[test]
    fn test_shake128_multi_block_outputs_match_the_crate() {
        let message = vec![b'x'; 34];
        for (block, out_bytes) in [(1, 168), (2, 169), (5, 840)] {
            let mut tape = Tape::new(0);
            let pool_wires = message_wires(&mut tape, &message);
            let wires = shake128(&mut tape, &pool_wires, out_bytes);
            assert_eq!(wires.len(), out_bytes << 3, "SHAKE128 {block} block width");
            let bytes = packed_output(tape, &wires);
            assert_eq!(bytes, crate_shake128(&message, out_bytes), "block {block}");
        }
    }

    /// the integer-model permutation, an independent step-by-step
    /// implementation, reproduces the circuit permutation exactly
    #[test]
    fn test_permutation_matches_the_model() {
        // a fixed nontrivial 1600-bit initial state
        let mut bits = [false; STATE_BITS];
        let mut seed = 0x0123_4567_89ab_cdef_u64;
        for slot in &mut bits {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            *slot = seed & 1 == 1;
        }
        let mut model = [0u64; LANES];
        for (index, &bit) in bits.iter().enumerate() {
            if bit {
                model[index / LANE_BITS] |= 1 << (index % LANE_BITS);
            }
        }
        let mut tape = Tape::new(u32::try_from(STATE_BITS).expect("state bits fit u32"));
        let mut state = [0u32; STATE_BITS];
        for (index, wire) in state.iter_mut().enumerate() {
            *wire = tape.input(u32::try_from(index).expect("state bits fit u32"));
        }
        keccak_f(&mut tape, &mut state);
        let gates = tape.into_gates();
        let wires = evaluate_bits(&gates, &bits);
        model_permute(&mut model);
        for (index, wire) in state.iter().enumerate() {
            let model_bit = model[index / LANE_BITS] >> (index % LANE_BITS) & 1 == 1;
            assert_eq!(wires[wire_index(*wire)], model_bit, "state bit {index}");
        }
    }

    /// one permutation round over `u64` lanes in the plain integer model;
    /// an independent reimplementation of the FIPS 202 step formulas
    fn model_permute(state: &mut [u64; 25]) {
        let rho: [[u32; 5]; 5] = super::RHO
            .map(|row| row.map(|bits| u32::try_from(bits).expect("the rotation fits u32")));
        let rho_pi = super::RHO_PI;
        for &rc in &super::ROUND_CONSTANTS {
            let mut parity = [0u64; 5];
            for x in 0..5 {
                let mut total = 0u64;
                for y in 0..5 {
                    total ^= state[x + 5 * y];
                }
                parity[x] = total;
            }
            let mut column = [0u64; 5];
            for x in 0..5 {
                let before = parity[(x + 4) % 5];
                let shifted = parity[(x + 1) % 5].rotate_left(1);
                column[x] = before ^ shifted;
            }
            for y in 0..5 {
                for x in 0..5 {
                    state[x + 5 * y] ^= column[x];
                }
            }
            let mut step = [0u64; 25];
            for y in 0..5 {
                for x in 0..5 {
                    let destination = 5 * y + rho_pi[x][y];
                    step[destination] = state[x + 5 * y].rotate_left(rho[x][y]);
                }
            }
            for y in 0..5 {
                for x in 0..5 {
                    let head = step[5 * x + y];
                    let middle = !step[5 * ((x + 1) % 5) + y];
                    let tail = step[5 * ((x + 2) % 5) + y];
                    let mut out = head ^ (middle & tail);
                    if x == 0 && y == 0 {
                        out ^= rc;
                    }
                    state[x + 5 * y] = out;
                }
            }
        }
    }
}
