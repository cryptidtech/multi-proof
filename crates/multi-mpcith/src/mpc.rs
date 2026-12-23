// SPDX-License-Identifier: Apache-2.0

//! MPC-in-the-head tape layout, bit packing, and simulation.
//!
//! One repetition models `N` parties that evaluate the circuit on the
//! secret witness behind additive mask sharing, entirely inside the
//! prover's head. Each party holds one pseudorandom tape, bit-packed as
//! one mask-share bit per input wire, then for every AND gate in gate
//! order a product slot followed by a fresh output-mask bit.
//!
//! The masked value trace satisfies, for an AND gate `g` over wires
//! `a, b` with `m_i(w)` the mask share of party `i` on wire `w`:
//!
//! ```text
//! v_g = v_a * v_b ^ (sum over i of e_i)
//! e_i = v_a * m_i(b) ^ v_b * m_i(a) ^ q_i ^ o_i
//! ```
//!
//! where `q_i` is the product slot and `o_i` the output-mask bit of
//! party `i`. Because the last party's product slots carry the auxiliary
//! bits, `sum_i q_i` equals `m(a) * m(b)` over the full mask sums, so
//! `v_g` equals the plaintext gate value masked by the sum of the `o_i`
//! bits. Output wires unmask the same way, which makes the simulated
//! output a plaintext claim the verifier can check against the
//! statement.

use crate::circuit::Gate;
use crate::error::Error;
use crate::hash;
use crate::params::KkwParams;
use crate::shape::{Dims, wire_index};

/// read the bit at `index`, little-endian within each byte
#[must_use]
pub const fn get_bit(data: &[u8], index: usize) -> bool {
    data[index >> 3] & (1 << (index & 7)) != 0
}

/// write the bit at `index`, little-endian within each byte
pub const fn set_bit(data: &mut [u8], index: usize, value: bool) {
    let mask = 1u8 << (index & 7);
    if value {
        data[index >> 3] |= mask;
    } else {
        data[index >> 3] &= !mask;
    }
}

/// pack bits little-endian within each byte
#[must_use]
pub fn pack_bits_lsb(bits: &[bool]) -> Vec<u8> {
    let mut out = vec![0u8; bits.len().div_ceil(8)];
    for (index, &value) in bits.iter().enumerate() {
        if value {
            out[index >> 3] |= 1 << (index & 7);
        }
    }
    out
}

/// unpack `len` little-endian bits from a packed buffer
#[must_use]
pub fn bits_from(data: &[u8], len: usize) -> Vec<bool> {
    (0..len).map(|index| get_bit(data, index)).collect()
}

/// pseudorandom tapes of one MPC simulation, one byte vector per party
pub struct PartyTapes {
    /// packed tape bytes per party, in party order
    pub tapes: Vec<Vec<u8>>,
}

impl PartyTapes {
    /// zero-filled tapes for every party
    pub(crate) fn zeroed(parties: usize, byte_len: usize) -> Self {
        Self {
            tapes: vec![vec![0u8; byte_len]; parties],
        }
    }

    /// read one tape bit
    pub(crate) fn bit(&self, party: usize, index: usize) -> bool {
        get_bit(&self.tapes[party], index)
    }

    /// write one tape bit
    pub(crate) fn set(&mut self, party: usize, index: usize, value: bool) {
        set_bit(&mut self.tapes[party], index, value);
    }
}

/// sequential bit reader over a packed buffer
pub struct BitCursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> BitCursor<'a> {
    /// a reader over the whole buffer, starting at bit zero
    #[must_use]
    pub(crate) const fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    /// read one bit
    ///
    /// # Errors
    ///
    /// Returns [`Error::MalformedProof`] when the buffer is exhausted.
    pub(crate) const fn read_bit(&mut self) -> Result<bool, Error> {
        if self.pos >> 3 >= self.data.len() {
            return Err(Error::MalformedProof(
                "broadcast message bits are exhausted",
            ));
        }
        let value = get_bit(self.data, self.pos);
        self.pos += 1;
        Ok(value)
    }

    /// number of bits read so far
    #[must_use]
    pub(crate) const fn consumed(&self) -> usize {
        self.pos
    }
}

/// simulation context of one repetition
pub struct Mpc {
    dims: Dims,
    parties: usize,
}

impl Mpc {
    /// a simulation context over parameters and a validated shape
    #[must_use]
    pub(crate) fn new(params: KkwParams, dims: Dims) -> Self {
        Self {
            dims,
            parties: usize::from(params.parties),
        }
    }

    /// wire count of the circuit
    fn wire_count(&self) -> usize {
        self.dims.wire_count()
    }

    /// tape bit offset of the product slot of the AND gate with ordinal
    /// `and_index`
    fn q_offset(&self, and_index: usize) -> usize {
        wire_index(self.dims.inputs).saturating_add(and_index.saturating_mul(2))
    }

    /// tape bit offset of the output-mask bit of the AND gate with
    /// ordinal `and_index`
    fn o_offset(&self, and_index: usize) -> usize {
        self.q_offset(and_index).saturating_add(1)
    }
}

/// derive one party tape from its seed
///
/// # Errors
///
/// Returns [`Error::Multihash`] when the squeeze fails.
pub fn derive_tape(
    seed: &[u8; hash::DIGEST_LEN],
    instance: u16,
    party: u8,
    byte_len: usize,
) -> Result<Vec<u8>, Error> {
    hash::fs_squeeze(
        hash::TAG_TAPE,
        &[seed.as_ref(), &instance.to_le_bytes(), &[party]],
        byte_len,
    )
}

/// outcome of one MPC simulation
pub struct SimOutput {
    /// plaintext value per output wire, in output order
    pub z: Vec<bool>,
    /// packed broadcast message per party, in party order
    pub msgs: Vec<Vec<u8>>,
}

impl Mpc {
    /// read party `party`'s mask share of the output wire of `gate`
    ///
    /// AND outputs carry the fresh output-mask bit of the AND gate with
    /// ordinal `and_index`; XOR, NOT, and XOR-with-constant carry the
    /// input share through; constants carry no share.
    fn gate_share(
        &self,
        gate: &Gate,
        and_index: usize,
        party: usize,
        shares: &[Vec<bool>],
        tapes: &PartyTapes,
    ) -> bool {
        match *gate {
            Gate::Xor { a, b } => shares[party][wire_index(a)] ^ shares[party][wire_index(b)],
            Gate::And { .. } => tapes.bit(party, self.o_offset(and_index)),
            Gate::Not { a } | Gate::XorConst { a, .. } => shares[party][wire_index(a)],
            Gate::Const(_) => false,
        }
    }

    /// run the auxiliary pass over full tapes
    ///
    /// Reads the mask share of every wire from the tapes, computes for
    /// every AND gate `aux_g = m(a) * m(b) ^ product slots of parties
    /// 0..=N-2`, writes each auxiliary bit into the corresponding product
    /// slot of the last party's tape, and returns the packed auxiliary
    /// bits.
    ///
    /// The product slots of the last party never feed any mask share, so
    /// the auxiliary writes cannot interfere with the reads.
    pub(crate) fn compute_aux(&self, gates: &[Gate], tapes: &mut PartyTapes) -> Vec<u8> {
        let input_count = wire_index(self.dims.inputs);
        let mut shares: Vec<Vec<bool>> = vec![vec![false; self.wire_count()]; self.parties];
        for (party, row) in shares.iter_mut().enumerate() {
            for (w, share) in row.iter_mut().enumerate().take(input_count) {
                *share = tapes.bit(party, w);
            }
        }
        let mut aux: Vec<bool> = Vec::with_capacity(wire_index(self.dims.and_gates));
        let mut and_index = 0usize;
        for (gate_index, gate) in gates.iter().enumerate() {
            let w = input_count.saturating_add(gate_index);
            for party in 0..self.parties {
                shares[party][w] = self.gate_share(gate, and_index, party, &shares, tapes);
            }
            if let Gate::And { a, b } = *gate {
                let (a, b) = (wire_index(a), wire_index(b));
                let mask_a = shares.iter().fold(false, |acc, row| acc ^ row[a]);
                let mask_b = shares.iter().fold(false, |acc, row| acc ^ row[b]);
                let mut aux_bit = mask_a & mask_b;
                for party in 0..self.parties.saturating_sub(1) {
                    aux_bit ^= tapes.bit(party, self.q_offset(and_index));
                }
                aux.push(aux_bit);
                and_index = and_index.saturating_add(1);
            }
        }
        let last = self.parties.saturating_sub(1);
        let mut and_index = 0usize;
        for gate in gates {
            if matches!(gate, Gate::And { .. }) {
                // the floor is defensive: `aux` always carries exactly one
                // bit per AND gate, so the lookup cannot miss
                let value = aux.get(and_index).copied().unwrap_or(false);
                tapes.set(last, self.q_offset(and_index), value);
                and_index = and_index.saturating_add(1);
            }
        }
        pack_bits_lsb(&aux)
    }

    /// write packed auxiliary bits into the last party's product slots
    ///
    /// # Errors
    ///
    /// Returns [`Error::MalformedProof`] when the packed length does not
    /// match the circuit shape.
    pub(crate) fn set_aux_bits(
        &self,
        gates: &[Gate],
        tape: &mut [u8],
        aux_packed: &[u8],
    ) -> Result<(), Error> {
        if aux_packed.len() != self.dims.aux_bytes() {
            return Err(Error::MalformedProof(
                "auxiliary bit length does not match the circuit",
            ));
        }
        let aux = bits_from(aux_packed, wire_index(self.dims.and_gates));
        let mut and_index = 0usize;
        for gate in gates {
            if matches!(gate, Gate::And { .. }) {
                // the floor is defensive: `aux` always carries exactly one
                // bit per AND gate, so the lookup cannot miss
                let value = aux.get(and_index).copied().unwrap_or(false);
                set_bit(tape, self.q_offset(and_index), value);
                and_index = and_index.saturating_add(1);
            }
        }
        Ok(())
    }

    /// run the MPC simulation over the masked key and the party tapes
    ///
    /// Wire values are masked: the value of wire `w` is the plaintext XOR
    /// the sum of the parties' mask shares of `w`. The masked key carries
    /// the masked inputs. The broadcast messages hold one s-bit per AND
    /// gate in gate order followed by one mask-share bit per output wire
    /// in output order, packed little-endian within each byte.
    ///
    /// With `substituted = Some((p, bytes))`, the verifying side
    /// simulates a checked repetition around the hidden opened party: the
    /// caller zeroes party `p`'s tape and party `p`'s s-bits and output
    /// shares are read from `bytes` in the same order.
    ///
    /// # Errors
    ///
    /// Returns [`Error::MalformedProof`] when the masked key length, the
    /// substituted message length, or the substituted party index does
    /// not fit the circuit, and when the substituted bits do not cover
    /// the circuit exactly.
    pub(crate) fn simulate(
        &self,
        gates: &[Gate],
        output_wires: &[u32],
        masked_key: &[bool],
        tapes: &PartyTapes,
        substituted: Option<(usize, &[u8])>,
    ) -> Result<SimOutput, Error> {
        let input_count = wire_index(self.dims.inputs);
        if masked_key.len() != input_count {
            return Err(Error::MalformedProof(
                "masked key length does not match the circuit",
            ));
        }
        let substituted = self.validated_substitution(substituted)?;
        let sub_party = substituted.map(|(party, _)| party);
        let mut sub_cursor = substituted.map(|(_, bytes)| BitCursor::new(bytes));
        let mut v = vec![false; self.wire_count()];
        let mut shares: Vec<Vec<bool>> = vec![vec![false; self.wire_count()]; self.parties];
        for (party, row) in shares.iter_mut().enumerate() {
            for (w, share) in row.iter_mut().enumerate().take(input_count) {
                *share = tapes.bit(party, w);
            }
        }
        v[..input_count].copy_from_slice(masked_key);
        let message_bits =
            wire_index(self.dims.and_gates).saturating_add(wire_index(self.dims.outputs));
        let mut msg_bits: Vec<Vec<bool>> = vec![Vec::with_capacity(message_bits); self.parties];
        let mut and_index = 0usize;
        for (gate_index, gate) in gates.iter().enumerate() {
            let w = input_count.saturating_add(gate_index);
            for party in 0..self.parties {
                shares[party][w] = self.gate_share(gate, and_index, party, &shares, tapes);
            }
            match *gate {
                Gate::Xor { a, b } => {
                    v[w] = v[wire_index(a)] ^ v[wire_index(b)];
                }
                Gate::Not { a } => {
                    v[w] = !v[wire_index(a)];
                }
                Gate::Const(c) => {
                    v[w] = c;
                }
                Gate::XorConst { a, c } => {
                    v[w] = v[wire_index(a)] ^ c;
                }
                Gate::And { a, b } => {
                    let (left, right) = (wire_index(a), wire_index(b));
                    let product = v[left] & v[right];
                    let mut sum = false;
                    for party in 0..self.parties {
                        let e = match sub_party {
                            Some(sub) if sub == party => {
                                let cursor = sub_cursor.as_mut().ok_or(Error::MalformedProof(
                                    "substituted message bits are missing",
                                ))?;
                                cursor.read_bit()?
                            }
                            _ => {
                                v[left] & shares[party][right]
                                    ^ v[right] & shares[party][left]
                                    ^ tapes.bit(party, self.q_offset(and_index))
                                    ^ tapes.bit(party, self.o_offset(and_index))
                            }
                        };
                        sum ^= e;
                        msg_bits[party].push(e);
                    }
                    v[w] = product ^ sum;
                    and_index = and_index.saturating_add(1);
                }
            }
        }
        let z = self.output_shares(
            output_wires,
            &v,
            &shares,
            sub_party,
            &mut sub_cursor,
            &mut msg_bits,
        )?;
        if let Some(cursor) = sub_cursor.as_ref()
            && cursor.consumed() != message_bits
        {
            return Err(Error::MalformedProof(
                "substituted message bits do not cover the circuit",
            ));
        }
        let msgs = msg_bits.iter().map(|bits| pack_bits_lsb(bits)).collect();
        Ok(SimOutput { z, msgs })
    }

    /// validate the substituted parameters of a checked simulation
    ///
    /// # Errors
    ///
    /// Returns [`Error::MalformedProof`] when the substituted party index
    /// or message length does not fit the circuit.
    fn validated_substitution<'a>(
        &self,
        substituted: Option<(usize, &'a [u8])>,
    ) -> Result<Option<(usize, &'a [u8])>, Error> {
        let Some((party, bytes)) = substituted else {
            return Ok(None);
        };
        if party >= self.parties {
            return Err(Error::MalformedProof("substituted party is out of range"));
        }
        if bytes.len() != self.dims.msgs_bytes() {
            return Err(Error::MalformedProof(
                "substituted message length does not match the circuit",
            ));
        }
        Ok(Some((party, bytes)))
    }

    /// unmask the output wires and record every party's output share
    ///
    /// # Errors
    ///
    /// Returns [`Error::MalformedProof`] when the substituted message
    /// bits are exhausted before a substituted output share is read.
    fn output_shares(
        &self,
        output_wires: &[u32],
        v: &[bool],
        shares: &[Vec<bool>],
        sub_party: Option<usize>,
        sub_cursor: &mut Option<BitCursor<'_>>,
        msg_bits: &mut [Vec<bool>],
    ) -> Result<Vec<bool>, Error> {
        let mut z = Vec::with_capacity(output_wires.len());
        for &output_wire in output_wires {
            let w = wire_index(output_wire);
            let mut mask = false;
            for party in 0..self.parties {
                let share = match sub_party {
                    Some(sub) if sub == party => {
                        let cursor = sub_cursor.as_mut().ok_or(Error::MalformedProof(
                            "substituted message bits are exhausted",
                        ))?;
                        cursor.read_bit()?
                    }
                    _ => shares[party][w],
                };
                msg_bits[party].push(share);
                mask ^= share;
            }
            z.push(v[w] ^ mask);
        }
        Ok(z)
    }
}

#[cfg(test)]
mod tests {
    use super::{Mpc, PartyTapes, bits_from, derive_tape, pack_bits_lsb};
    use crate::circuit::{Circuit, Gate, TestCircuit};
    use crate::error::Error;
    use crate::hash;
    use crate::params::KkwParams;
    use crate::shape::validate;

    const TEST_INSTANCE: u16 = 7;

    fn tapes_from(
        parties: usize,
        byte_len: usize,
        seed: [u8; hash::DIGEST_LEN],
    ) -> Result<PartyTapes, Error> {
        let mut tapes = PartyTapes::zeroed(parties, byte_len);
        for (party, slot) in tapes.tapes.iter_mut().enumerate() {
            let party_u8 = u8::try_from(party).expect("test party fits u8");
            *slot = derive_tape(&seed, TEST_INSTANCE, party_u8, byte_len)?;
        }
        Ok(tapes)
    }

    /// plain evaluation oracle over the wire order of the circuit
    fn eval_plain(gates: &[Gate], outputs: &[u32], inputs: &[bool]) -> Vec<bool> {
        let mut v: Vec<bool> = inputs.to_vec();
        for gate in gates {
            let value = match *gate {
                Gate::Xor { a, b } => v[a as usize] ^ v[b as usize],
                Gate::And { a, b } => v[a as usize] & v[b as usize],
                Gate::Not { a } => !v[a as usize],
                Gate::Const(c) => c,
                Gate::XorConst { a, c } => v[a as usize] ^ c,
            };
            v.push(value);
        }
        outputs.iter().map(|&w| v[w as usize]).collect()
    }

    #[test]
    fn test_simulation_matches_plain_evaluation_and_reopens() {
        let circuit = TestCircuit::sample_mixed();
        let params = KkwParams::picnic3_l1();
        let dims = validate(&circuit).expect("circuit is valid");
        let mpc = Mpc::new(params, dims);
        let parties = usize::from(params.parties);
        let byte_len = dims.tape_bytes();
        let witness: Vec<bool> = vec![true, false, true, true];
        let seed =
            hash::fs_digest(hash::TAG_FS_ROOT, &[b"mpc-tests"]).expect("test tape seed derives");
        let mut tapes = tapes_from(parties, byte_len, seed).expect("tapes derive");
        let aux = mpc.compute_aux(circuit.gates(), &mut tapes);
        // masked key: witness XOR the full input mask
        let mut masked_key = witness.clone();
        for party in 0..parties {
            for (w, bit) in masked_key.iter_mut().enumerate() {
                *bit ^= tapes.bit(party, w);
            }
        }
        let sim = mpc
            .simulate(
                circuit.gates(),
                circuit.output_wires(),
                &masked_key,
                &tapes,
                None,
            )
            .expect("full simulation succeeds");
        assert_eq!(
            sim.z,
            eval_plain(circuit.gates(), circuit.output_wires(), &witness)
        );
        for packed in &sim.msgs {
            assert_eq!(packed.len(), dims.msgs_bytes());
        }
        // verifying-side closure: zeroing any party's tape and driving
        // its s-bits and output shares from its packed message reproduces
        // the plaintext output and the other parties' messages
        for opened in 0..parties {
            let mut fresh = tapes_from(parties, byte_len, seed).expect("tapes derive");
            if opened + 1 != parties {
                mpc.set_aux_bits(circuit.gates(), &mut fresh.tapes[parties - 1], &aux)
                    .expect("aux write succeeds");
            }
            fresh.tapes[opened] = vec![0u8; byte_len];
            let opened_msgs = sim.msgs[opened].clone();
            let reopened = mpc
                .simulate(
                    circuit.gates(),
                    circuit.output_wires(),
                    &masked_key,
                    &fresh,
                    Some((opened, &opened_msgs)),
                )
                .expect("substituted simulation succeeds");
            assert_eq!(
                reopened.z, sim.z,
                "opened party {opened} reproduces the output"
            );
            for (party, packed) in reopened.msgs.iter().enumerate() {
                let expected = if party == opened {
                    &sim.msgs[opened]
                } else {
                    &sim.msgs[party]
                };
                assert_eq!(
                    packed, expected,
                    "message of party {party} under opening {opened}"
                );
            }
        }
    }

    #[test]
    fn test_packing_round_trip() {
        let bits = [true, false, true, true, false, false, false, true, true];
        let packed = pack_bits_lsb(&bits);
        assert_eq!(packed.len(), 2);
        assert_eq!(bits_from(&packed, bits.len()), bits.to_vec());
    }

    #[test]
    fn test_simulation_rejects_malformed_inputs() {
        let circuit = TestCircuit::sample_one_and();
        let params = KkwParams::picnic3_l1();
        let dims = validate(&circuit).expect("circuit is valid");
        let mpc = Mpc::new(params, dims);
        let parties = usize::from(params.parties);
        let tapes = PartyTapes::zeroed(parties, dims.tape_bytes());
        // masked key longer than the input space
        let long = mpc.simulate(
            circuit.gates(),
            circuit.output_wires(),
            &[true, false, true],
            &tapes,
            None,
        );
        assert!(matches!(long, Err(Error::MalformedProof(_))));
        // substituted party out of range
        let masked: Vec<bool> = vec![false; crate::shape::wire_index(dims.inputs)];
        let bad_party = mpc.simulate(
            circuit.gates(),
            circuit.output_wires(),
            &masked,
            &tapes,
            Some((parties, &[0u8])),
        );
        assert!(matches!(bad_party, Err(Error::MalformedProof(_))));
        // substituted message of the wrong byte length
        let bad_len = mpc.simulate(
            circuit.gates(),
            circuit.output_wires(),
            &masked,
            &tapes,
            Some((0, &[])),
        );
        assert!(matches!(bad_len, Err(Error::MalformedProof(_))));
    }

    #[test]
    fn test_set_aux_bits_rejects_wrong_length() {
        let circuit = TestCircuit::sample_one_and();
        let params = KkwParams::picnic3_l1();
        let dims = validate(&circuit).expect("circuit is valid");
        let mpc = Mpc::new(params, dims);
        let mut tape = vec![0u8; dims.tape_bytes()];
        assert!(matches!(
            mpc.set_aux_bits(circuit.gates(), &mut tape, &[]),
            Err(Error::MalformedProof(_))
        ));
    }
}
