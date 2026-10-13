// SPDX-License-Identifier: Apache-2.0

//! The ML-KEM key-generation circuit build.
//!
//! One build emits the whole public-key computation over the field,
//! sponge, and sampler layers; the netlist collector and the statistic
//! counter both walk it through their own `Emit` implementations. The
//! witness input wires carry the seed pair: wire `8j + b` holds bit
//! `b` of seed byte `j`, the first 32 bytes are the domain seed `d`,
//! and the trailing 32 bytes `z` stay unused by the gates. The output
//! wires return the ek bit stream in encoding order, `t_hat`
//! coefficients first and rho last, so the packed outputs are the
//! public-key bytes directly.

use super::MlKemSuite;
use super::emit::{Emit, wire_of};
use super::field::{F12, add_q};
use super::keccak::{const_byte_bits, sha3_512};
use super::poly::{GAMMA, base_case_multiply, cbd_polynomial, ntt, sample_ntt};

/// build the key-generation circuit and return the ek output wires
pub fn build(e: &mut impl Emit, suite: MlKemSuite) -> Vec<u32> {
    let k = suite.k();
    let rank = usize::from(k);

    // the witness holds d in the first 32 bytes; z stays unused
    let mut d_wires = [0u32; 256];
    for (index, wire) in d_wires.iter_mut().enumerate() {
        *wire = e.input(wire_of(index));
    }

    // (rho, sigma) = G(d || [k])
    let mut g_message = Vec::with_capacity(264 + 8);
    g_message.extend_from_slice(&d_wires);
    g_message.extend_from_slice(&const_byte_bits(e, k));
    let g_wires = sha3_512(e, &g_message);

    // the matrix rows reference `XOF(rho, j, i)` in transposed
    // coordinate order
    let mut a_hat: Vec<[F12; 256]> = Vec::with_capacity(rank * rank);
    for row in 0..k {
        for column in 0..k {
            a_hat.push(sample_ntt(e, &g_wires[..256], column, row));
        }
    }

    // s_hat[j] = NTT(CBD(PRF(sigma, j))) and e_hat[i] =
    // NTT(CBD(PRF(sigma, k + i))), counters interleaved by N
    let mut s_hat: Vec<[F12; 256]> = Vec::with_capacity(rank);
    let mut e_hat: Vec<[F12; 256]> = Vec::with_capacity(rank);
    for counter in 0..2 * k {
        let mut poly = cbd_polynomial(e, &g_wires[256..], counter);
        ntt(e, &mut poly);
        if counter < k {
            s_hat.push(poly);
        } else {
            e_hat.push(poly);
        }
    }

    // t_hat[i] = (A . s_hat)[i] + e_hat[i], coefficient pairs
    // accumulated through the base-case products
    let zero = e.const_wire(false);
    let mut t_hat: Vec<[F12; 256]> = Vec::with_capacity(rank);
    for row in 0..rank {
        let mut out_poly: [F12; 256] = [[zero; 12]; 256];
        for pair in 0..128 {
            let mut acc0 = e_hat[row][2 * pair];
            let mut acc1 = e_hat[row][2 * pair + 1];
            for column in 0..rank {
                let matrix_entry = &a_hat[row * rank + column];
                let secret_hat = &s_hat[column];
                let (c0, c1) = base_case_multiply(
                    e,
                    &matrix_entry[2 * pair],
                    &matrix_entry[2 * pair + 1],
                    &secret_hat[2 * pair],
                    &secret_hat[2 * pair + 1],
                    GAMMA[pair],
                );
                acc0 = add_q(e, &acc0, &c0);
                acc1 = add_q(e, &acc1, &c1);
            }
            out_poly[2 * pair] = acc0;
            out_poly[2 * pair + 1] = acc1;
        }
        t_hat.push(out_poly);
    }

    // the output tail re-emits every ek bit as a real XOR gate in
    // coefficient order across the transform vector, and rho closes the
    // stream, so the output wires stay one strictly ascending,
    // contiguous run above the body gates
    let mut outputs = Vec::with_capacity(suite.ek_len() << 3);
    for row in &t_hat {
        for coefficient in row {
            for bit in coefficient {
                outputs.push(e.xor(*bit, zero));
            }
        }
    }
    for &bit in &g_wires[..256] {
        outputs.push(e.xor(bit, zero));
    }
    outputs
}
