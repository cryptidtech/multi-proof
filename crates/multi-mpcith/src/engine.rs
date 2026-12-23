// SPDX-License-Identifier: Apache-2.0

//! The KKW18 engine: circuit installation, verification, and the
//! prover-side per-instance passes.
//!
//! One proof covers `M` repetitions of the MPC simulation. The prover
//! derives a secret instance-tree root from the binding inputs and the
//! witness, expands one instance seed per repetition, and commits to
//! every repetition: each party tape seed under its tree node, the last
//! party with the auxiliary bits, the per-party commitments into one
//! commitment hash, and the masked key with all broadcast messages into
//! one Cv value. The Fiat-Shamir digest binds the FS seed, the statement
//! digest, the circuit shape, all commitment hashes, the Cv fold root,
//! and the repetition structure. The digest selects `tau` checked
//! repetitions and one opened party per checked repetition.
//!
//! On the verifying side, the instance tree opens around the checked
//! repetitions, every unchecked repetition replays from its instance
//! seed, and every checked repetition replays around the hidden opened
//! party with the proof's substituted broadcast message and auxiliary
//! bits. The simulated plaintext output must equal the claimed
//! statement, and the recomputed digest must equal the digest carried in
//! the proof.

use crate::circuit::Circuit;
use crate::error::Error;
use crate::hash;
use crate::mpc::{self, PartyTapes};
use crate::params::KkwParams;
use crate::proof::{MAX_PROOF_BYTES, Proof, ZTuple};
use crate::seed_tree;
use crate::shape::{self, Dims, wire_index};

/// commitment and simulation state of one prover repetition
pub struct InstanceRun {
    /// per-party tape seeds of the repetition
    pub party_seeds: Vec<[u8; hash::DIGEST_LEN]>,
    /// packed auxiliary bits, also written into the last party's tape
    pub aux: Vec<u8>,
    /// packed masked key of the repetition
    pub masked_key: Vec<u8>,
    /// commitment hash over the per-party commitments
    pub ch: [u8; hash::DIGEST_LEN],
    /// commitment over the masked key and all broadcast messages
    pub cv: [u8; hash::DIGEST_LEN],
    /// packed broadcast message per party, in party order
    pub msgs: Vec<Vec<u8>>,
}

/// the KKW18 MPC-in-the-head engine
///
/// The engine binds every proof to two caller-supplied Fiat-Shamir
/// inputs: a 32-byte FS seed and a 32-byte statement digest. Both are
/// mandatory constructor inputs, so a proof verifies only when it was
/// generated over the same binding inputs; there is no default that
/// could silently weaken the binding. The FS seed is expected to come
/// from the proof suite's transcript, for example the challenge of
/// `multi_sponge`'s `AnyTranscript::squeeze(b"mpcith-seed")`, one
/// digest of 64 bytes.
pub struct Kkw18 {
    params: KkwParams,
    dims: Dims,
    mpc: mpc::Mpc,
    circuit: Box<dyn Circuit>,
    fs_seed: [u8; 32],
    statement_digest: [u8; 32],
}

impl std::fmt::Debug for Kkw18 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // the binding inputs stay out of the debug output even though they
        // are not secret material; a redacted shape keeps debug logs free
        // of any Fiat-Shamir input
        f.debug_struct("Kkw18")
            .field("params", &self.params)
            .field("dims", &self.dims)
            .finish_non_exhaustive()
    }
}

impl Kkw18 {
    /// install a circuit under the given parameters and binding inputs
    ///
    /// The engine treats `fs_seed` and `statement_digest` as opaque
    /// caller values and never checks their provenance, so the binding
    /// duty rests with the calling proof suite. The FS seed comes from
    /// the suite's Fiat-Shamir transcript, and `statement_digest` must
    /// derive from exactly the statement bits the proof commits to; the
    /// engine cannot verify that derivation. [`prove`](Kkw18::prove) and
    /// [`verify`](Kkw18::verify) accept a proof only when both sides
    /// construct their engines over the identical pair, and any other
    /// binding input fails [`Error::ChallengeMismatch`]. This contract
    /// is the only guard on the coupling until a suite-layer API owns
    /// the derivation (see the crate documentation).
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidParams`] when the parameter set fails
    /// validation or its soundness bound misses the `2^-128` target, and
    /// [`Error::InvalidCircuit`] when the circuit fails the shape
    /// contract.
    pub fn new(
        params: KkwParams,
        circuit: &dyn Circuit,
        fs_seed: [u8; 32],
        statement_digest: [u8; 32],
    ) -> Result<Self, Error> {
        params.validate()?;
        let dims = shape::validate(circuit)?;
        Ok(Self {
            mpc: mpc::Mpc::new(params, dims),
            circuit: circuit.clone_box(),
            params,
            dims,
            fs_seed,
            statement_digest,
        })
    }

    /// number of input wires of the installed circuit
    #[must_use]
    pub const fn num_inputs(&self) -> u32 {
        self.dims.inputs
    }

    /// number of output wires of the installed circuit
    #[must_use]
    pub const fn num_outputs(&self) -> u32 {
        self.dims.outputs
    }

    /// repetition parameters of the engine
    #[must_use]
    pub const fn params(&self) -> KkwParams {
        self.params
    }

    /// gates of the installed circuit
    pub(crate) fn gates(&self) -> &[crate::circuit::Gate] {
        self.circuit.gates()
    }

    /// output wires of the installed circuit
    pub(crate) fn output_wires(&self) -> &[u32] {
        self.circuit.output_wires()
    }

    /// circuit shape of the engine
    #[must_use]
    pub(crate) const fn dims(&self) -> Dims {
        self.dims
    }

    /// secret instance-tree root over the binding inputs and the witness
    ///
    /// The root never leaves the prover; openings in a proof reveal
    /// derived node seeds only.
    pub(crate) fn instance_root(
        &self,
        witness_bits: &[bool],
    ) -> Result<[u8; hash::DIGEST_LEN], Error> {
        let witness_packed = mpc::pack_bits_lsb(witness_bits);
        hash::fs_digest(
            hash::TAG_FS_ROOT,
            &[
                &self.fs_seed,
                &self.statement_digest,
                &self.dims.inputs.to_le_bytes(),
                &witness_packed,
            ],
        )
    }

    /// expand one repetition's party tape seeds from its instance seed
    ///
    /// # Errors
    ///
    /// Returns the seed-tree and multihash errors of the expansion.
    pub(crate) fn party_seeds(
        &self,
        instance_seed: &[u8; hash::DIGEST_LEN],
    ) -> Result<Vec<[u8; hash::DIGEST_LEN]>, Error> {
        seed_tree::expand_leaves(
            hash::TAG_TREE_PARTY,
            instance_seed,
            usize::from(self.params.parties),
        )
    }

    /// derive party tapes from seeds and run the auxiliary pass
    ///
    /// # Errors
    ///
    /// Returns the multihash error of a derivation or auxiliary failure.
    pub(crate) fn instance_tapes(
        &self,
        instance: u16,
        party_seeds: &[[u8; hash::DIGEST_LEN]],
    ) -> Result<(PartyTapes, Vec<u8>), Error> {
        let byte_len = self.dims.tape_bytes();
        let mut tapes = PartyTapes::zeroed(usize::from(self.params.parties), byte_len);
        for (party, slot) in tapes.tapes.iter_mut().enumerate() {
            let party_u8 = u8::try_from(party)
                .map_err(|_| Error::InvalidParams("the party count exceeds the byte range"))?;
            *slot = mpc::derive_tape(&party_seeds[party], instance, party_u8, byte_len)?;
        }
        let aux = self.mpc.compute_aux(self.gates(), &mut tapes);
        Ok((tapes, aux))
    }

    /// commitment of one party tape seed, the last party with auxiliary
    /// bits
    ///
    /// # Errors
    ///
    /// Returns [`Error::MalformedProof`] when a last-party commitment is
    /// requested without auxiliary bits, and the multihash error on
    /// backend failure.
    pub(crate) fn party_commit(
        &self,
        instance: u16,
        party: usize,
        seed: &[u8; hash::DIGEST_LEN],
        aux_packed: Option<&[u8]>,
    ) -> Result<[u8; hash::DIGEST_LEN], Error> {
        let party_bytes = u16::from(
            u8::try_from(party)
                .map_err(|_| Error::MalformedProof("the party count exceeds the byte range"))?,
        )
        .to_le_bytes();
        if party + 1 == usize::from(self.params.parties) {
            let Some(aux) = aux_packed else {
                return Err(Error::MalformedProof(
                    "auxiliary bits are absent for the last-party commitment",
                ));
            };
            hash::commit_digest(
                hash::TAG_LAST_COMMIT,
                &[&instance.to_le_bytes(), &party_bytes, seed.as_ref(), aux],
            )
        } else {
            hash::commit_digest(
                hash::TAG_PARTY_COMMIT,
                &[&instance.to_le_bytes(), &party_bytes, seed.as_ref()],
            )
        }
    }

    /// commitment hash over the per-party commitments of one repetition
    fn ch_hash(
        instance: u16,
        c: &[[u8; hash::DIGEST_LEN]],
    ) -> Result<[u8; hash::DIGEST_LEN], Error> {
        let mut input = Vec::with_capacity(2 + c.len().saturating_mul(hash::DIGEST_LEN));
        input.extend_from_slice(&instance.to_le_bytes());
        for value in c {
            input.extend_from_slice(value);
        }
        hash::commit_digest(hash::TAG_CH, &[&input])
    }

    /// per-party commitments and the commitment hash of one repetition
    ///
    /// # Errors
    ///
    /// Returns the commitment errors of the party commitment pass.
    pub(crate) fn commitments(
        &self,
        instance: u16,
        party_seeds: &[[u8; hash::DIGEST_LEN]],
        aux_packed: &[u8],
    ) -> Result<(Vec<[u8; hash::DIGEST_LEN]>, [u8; hash::DIGEST_LEN]), Error> {
        let mut c = Vec::with_capacity(usize::from(self.params.parties));
        for (party, seed) in party_seeds.iter().enumerate() {
            c.push(self.party_commit(instance, party, seed, Some(aux_packed))?);
        }
        let ch = Self::ch_hash(instance, &c)?;
        Ok((c, ch))
    }

    /// masked key of a repetition: witness XOR the full input mask
    fn masked_key_bits(&self, witness_bits: &[bool], tapes: &PartyTapes) -> Vec<bool> {
        let inputs = wire_index(self.dims.inputs);
        let mut masked = witness_bits.to_vec();
        for party in 0..usize::from(self.params.parties) {
            for (w, bit) in masked.iter_mut().enumerate().take(inputs) {
                *bit ^= tapes.bit(party, w);
            }
        }
        masked
    }

    /// Cv commitment of one repetition over its masked key and all
    /// broadcast messages
    pub(crate) fn cv_commitment(
        instance: u16,
        masked_key_packed: &[u8],
        msgs: &[&[u8]],
    ) -> Result<[u8; hash::DIGEST_LEN], Error> {
        let total: usize = msgs.iter().map(|m| m.len()).sum();
        let mut input = Vec::with_capacity(2 + masked_key_packed.len().saturating_add(total));
        input.extend_from_slice(&instance.to_le_bytes());
        input.extend_from_slice(masked_key_packed);
        for message in msgs {
            input.extend_from_slice(message);
        }
        hash::commit_digest(hash::TAG_CV, &[&input])
    }

    /// Fiat-Shamir digest over the binding inputs and the commitments
    ///
    /// The frame is the FS seed and statement digest, the circuit shape
    /// as four little-endian 32-bit counters, the per-instance commitment
    /// hashes in repetition order, the Cv fold root, and the repetition
    /// structure.
    pub(crate) fn challenge_digest(
        &self,
        ch_all: &[[u8; hash::DIGEST_LEN]],
        cv_root: &[u8; hash::DIGEST_LEN],
    ) -> Result<[u8; hash::DIGEST_LEN], Error> {
        let mut input = Vec::with_capacity(
            64 + 16 + ch_all.len().saturating_mul(hash::DIGEST_LEN) + hash::DIGEST_LEN + 5,
        );
        input.extend_from_slice(&self.fs_seed);
        input.extend_from_slice(&self.statement_digest);
        for value in [
            self.dims.inputs,
            self.dims.gates,
            self.dims.and_gates,
            self.dims.outputs,
        ] {
            input.extend_from_slice(&value.to_le_bytes());
        }
        for value in ch_all {
            input.extend_from_slice(value);
        }
        input.extend_from_slice(cv_root);
        input.extend_from_slice(&self.params.instances.to_le_bytes());
        input.push(self.params.parties);
        input.extend_from_slice(&self.params.checked.to_le_bytes());
        hash::fs_digest(hash::TAG_FS_H, &[&input])
    }

    /// run one repetition end to end on the prover side
    ///
    /// The simulated plaintext output must reproduce the claimed
    /// statement; a witness that does not is rejected before any
    /// commitment material leaves the function.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidWitness`] when the witness length does not
    /// match the circuit or the simulated output does not reproduce the
    /// statement, [`Error::InvalidStatement`] when the statement length
    /// does not match the circuit, and the derivation errors of the
    /// commitment passes.
    pub(crate) fn run_instance(
        &self,
        instance: u16,
        instance_seed: &[u8; hash::DIGEST_LEN],
        witness_bits: &[bool],
        statement_bits: &[bool],
    ) -> Result<InstanceRun, Error> {
        if witness_bits.len() != wire_index(self.dims.inputs) {
            return Err(Error::InvalidWitness(
                "witness length does not match the circuit",
            ));
        }
        if statement_bits.len() != wire_index(self.dims.outputs) {
            return Err(Error::InvalidStatement(
                "statement length does not match the circuit",
            ));
        }
        let party_seeds = self.party_seeds(instance_seed)?;
        let (tapes, aux) = self.instance_tapes(instance, &party_seeds)?;
        let (_c, ch) = self.commitments(instance, &party_seeds, &aux)?;
        let masked = self.masked_key_bits(witness_bits, &tapes);
        let sim = self
            .mpc
            .simulate(self.gates(), self.output_wires(), &masked, &tapes, None)?;
        for (produced, &claimed) in sim.z.iter().zip(statement_bits.iter()) {
            if *produced != claimed {
                return Err(Error::InvalidWitness(
                    "the witness does not reproduce the claimed statement",
                ));
            }
        }
        let masked_key = mpc::pack_bits_lsb(&masked);
        let refs: Vec<&[u8]> = sim.msgs.iter().map(Vec::as_slice).collect();
        let cv = Self::cv_commitment(instance, &masked_key, &refs)?;
        Ok(InstanceRun {
            party_seeds,
            aux,
            masked_key,
            ch,
            cv,
            msgs: sim.msgs,
        })
    }

    /// verify a proof against the claimed statement bits
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidStatement`] when the statement length does
    /// not match the circuit, [`Error::ProofTooLarge`] when the proof
    /// exceeds the size cap, [`Error::MalformedProof`] for framing
    /// failures, [`Error::OpeningMismatch`] when an opening does not
    /// match the deterministic tree structure,
    /// [`Error::CommitmentMismatch`] when commitment material is
    /// inconsistent, [`Error::OutputMismatch`] when a checked repetition
    /// simulates to a foreign statement, and [`Error::ChallengeMismatch`]
    /// when the recomputed digest does not match the proof digest.
    pub fn verify(&self, proof_bytes: &[u8], statement_bits: &[bool]) -> Result<(), Error> {
        if statement_bits.len() != wire_index(self.dims.outputs) {
            return Err(Error::InvalidStatement(
                "statement length does not match the circuit",
            ));
        }
        if proof_bytes.len() > MAX_PROOF_BYTES {
            return Err(Error::ProofTooLarge {
                requested: proof_bytes.len(),
                max: MAX_PROOF_BYTES,
            });
        }
        let proof = Proof::parse(proof_bytes, self.params, &self.dims)?;
        // instance tree around the checked repetitions
        let hidden_instances: Vec<u32> = proof.lc.iter().map(|&t| u32::from(t)).collect();
        let instance_leaves = seed_tree::reconstruct(
            hash::TAG_TREE_INSTANCE,
            usize::from(self.params.instances),
            &hidden_instances,
            &proof.i_seed_info,
        )?;
        // repetition position map, rejecting a duplicate checked instance
        let mut checked_at: Vec<Option<usize>> = vec![None; usize::from(self.params.instances)];
        for (k, &t) in proof.lc.iter().enumerate() {
            let slot = usize::from(t);
            if checked_at[slot].is_some() {
                return Err(Error::MalformedProof("a repetition is checked twice"));
            }
            checked_at[slot] = Some(k);
        }
        let mut ch_all: Vec<[u8; hash::DIGEST_LEN]> =
            Vec::with_capacity(usize::from(self.params.instances));
        let mut cv_leaves: Vec<[u8; hash::DIGEST_LEN]> =
            Vec::with_capacity(usize::from(self.params.instances));
        let mut cv_cursor = 0usize;
        for (t, position) in checked_at.iter().enumerate() {
            let instance = u16::try_from(t)
                .map_err(|_| Error::MalformedProof("repetition count exceeds the byte range"))?;
            match *position {
                None => {
                    let Some(instance_seed) = instance_leaves[t] else {
                        return Err(Error::OpeningMismatch(
                            "instance seed missing for an unchecked repetition",
                        ));
                    };
                    let party_seeds = self.party_seeds(&instance_seed)?;
                    let (_tapes, aux) = self.instance_tapes(instance, &party_seeds)?;
                    let (_c, ch) = self.commitments(instance, &party_seeds, &aux)?;
                    let Some(&leaf) = proof.cv_info.get(cv_cursor) else {
                        return Err(Error::CommitmentMismatch(
                            "cv values do not cover the unchecked repetitions",
                        ));
                    };
                    cv_cursor += 1;
                    ch_all.push(ch);
                    cv_leaves.push(leaf);
                }
                Some(k) => {
                    let tuple = proof.z.get(k).ok_or(Error::CommitmentMismatch(
                        "responses do not cover the checked repetitions",
                    ))?;
                    let opened = usize::from(*proof.lp.get(k).ok_or(Error::MalformedProof(
                        "opened parties do not cover the checked repetitions",
                    ))?);
                    self.verify_checked(
                        instance,
                        opened,
                        tuple,
                        statement_bits,
                        &mut ch_all,
                        &mut cv_leaves,
                    )?;
                }
            }
        }
        let root = cv_root(&cv_leaves)?;
        let expected = self.challenge_digest(&ch_all, &root)?;
        if expected != proof.h {
            return Err(Error::ChallengeMismatch(
                "the recomputed Fiat-Shamir digest does not match the proof digest",
            ));
        }
        Ok(())
    }

    /// the one-time state positions a proof consumed
    ///
    /// The checked repetitions of an `MPCitH` proof are the proof's consumed
    /// one-time state positions: the repetitions the Fiat-Shamir digest
    /// selected for checking are exactly the repetitions the proof reveals
    /// response material for, so a one-time codec binding these positions
    /// consumes them per proof. The verifying site reads this list after a
    /// successful [`verify`](Kkw18::verify) and records the positions
    /// against the declared key, and the record rejects a proof of the same
    /// key that reuses a position.
    ///
    /// The positions are a fact of the proof bytes alone — they ride the
    /// digest the proof carries — so the read needs no statement and no
    /// witness. The read rejects the same framing failures
    /// [`verify`](Kkw18::verify) rejects before the instance tree, and a
    /// proof that checks a repetition twice is malformed.
    ///
    /// # Errors
    ///
    /// Returns [`Error::ProofTooLarge`] when the proof exceeds the size
    /// cap, and [`Error::MalformedProof`] for framing failures and a proof
    /// that checks a repetition twice.
    pub fn state_positions(&self, proof_bytes: &[u8]) -> Result<Vec<u64>, Error> {
        if proof_bytes.len() > MAX_PROOF_BYTES {
            return Err(Error::ProofTooLarge {
                requested: proof_bytes.len(),
                max: MAX_PROOF_BYTES,
            });
        }
        let proof = Proof::parse(proof_bytes, self.params, &self.dims)?;
        // the consumed positions are the proof's own fact: a check list
        // with a repeated instance is not a consumption record at all
        let mut seen = std::collections::BTreeSet::new();
        for &t in &proof.lc {
            if !seen.insert(t) {
                return Err(Error::MalformedProof("a repetition is checked twice"));
            }
        }
        Ok(proof.lc.iter().copied().map(u64::from).collect())
    }

    /// process one checked repetition on the verifying side
    ///
    /// Reconstructs the party tapes around the hidden opened party,
    /// injects the proof's auxiliary bits into the last party's product
    /// slots exactly when the opened party is not the last party,
    /// simulates with the substituted broadcast message, checks the
    /// simulated output against the statement, and pushes the rebuilt
    /// commitment hash and Cv leaf.
    fn verify_checked(
        &self,
        instance: u16,
        opened: usize,
        tuple: &ZTuple,
        statement_bits: &[bool],
        ch_all: &mut Vec<[u8; hash::DIGEST_LEN]>,
        cv_leaves: &mut Vec<[u8; hash::DIGEST_LEN]>,
    ) -> Result<(), Error> {
        let parties = usize::from(self.params.parties);
        if opened >= parties {
            return Err(Error::MalformedProof(
                "the opened party is outside the simulation",
            ));
        }
        let hidden = [u32::try_from(opened)
            .map_err(|_| Error::MalformedProof("the opened party is outside the simulation"))?];
        let seeds =
            seed_tree::reconstruct(hash::TAG_TREE_PARTY, parties, &hidden, &tuple.seed_info)?;
        // tapes: derived where the opening revealed a seed, zero-filled at
        // the opened party
        let byte_len = self.dims.tape_bytes();
        let mut tapes = PartyTapes::zeroed(parties, byte_len);
        for (party, slot) in tapes.tapes.iter_mut().enumerate() {
            match seeds.get(party).copied().flatten() {
                Some(seed) => {
                    let party_u8 = u8::try_from(party).map_err(|_| {
                        Error::MalformedProof("the party count exceeds the byte range")
                    })?;
                    *slot = mpc::derive_tape(&seed, instance, party_u8, byte_len)?;
                }
                None => {
                    if party != opened {
                        return Err(Error::OpeningMismatch(
                            "a party seed is missing beyond the opened party",
                        ));
                    }
                    // the opened party's tape stays zero-filled; its
                    // s-bits and output shares arrive in the proof
                }
            }
        }
        // auxiliary bits into the last party's product slots, exactly when
        // the last party is not the opened party
        if opened + 1 != parties {
            let Some(aux) = tuple.aux.as_deref() else {
                return Err(Error::MalformedProof(
                    "auxiliary bits are absent for a non-last opened party",
                ));
            };
            self.mpc
                .set_aux_bits(self.gates(), &mut tapes.tapes[parties - 1], aux)?;
        }
        let masked_key = mpc::bits_from(&tuple.masked_key, wire_index(self.dims.inputs));
        let sim = self.mpc.simulate(
            self.gates(),
            self.output_wires(),
            &masked_key,
            &tapes,
            Some((opened, &tuple.msgs)),
        )?;
        for (produced, &claimed) in sim.z.iter().zip(statement_bits.iter()) {
            if *produced != claimed {
                return Err(Error::OutputMismatch(
                    "a checked repetition simulated to an output that does not match the statement",
                ));
            }
        }
        // rebuild the per-party commitments; the opened party's commitment
        // arrives in the proof and cannot be re-derived
        let mut c = Vec::with_capacity(parties);
        for (party, slot) in seeds.iter().enumerate() {
            if party == opened {
                c.push(tuple.party_commit);
                continue;
            }
            let Some(seed) = slot else {
                return Err(Error::CommitmentMismatch(
                    "party commitment material is missing",
                ));
            };
            c.push(self.party_commit(instance, party, seed, tuple.aux.as_deref())?);
        }
        ch_all.push(Self::ch_hash(instance, &c)?);
        // Cv over the received masked key and all broadcast messages; the
        // opened party's message is taken as received
        let message_refs: Vec<&[u8]> = (0..parties)
            .map(|party| {
                if party == opened {
                    tuple.msgs.as_slice()
                } else {
                    sim.msgs[party].as_slice()
                }
            })
            .collect();
        cv_leaves.push(Self::cv_commitment(
            instance,
            &tuple.masked_key,
            &message_refs,
        )?);
        Ok(())
    }
}

/// fold the Cv leaf values into one digest over a padded binary tree
///
/// The leaf list pads to a power of two with the empty-domain digest, and
/// every internal node hashes its absolute breadth-first index with both
/// children.
///
/// # Errors
///
/// Returns [`Error::InvalidParams`] for an empty leaf list and the
/// multihash error of a node digest.
pub fn cv_root(leaves: &[[u8; hash::DIGEST_LEN]]) -> Result<[u8; hash::DIGEST_LEN], Error> {
    if leaves.is_empty() {
        return Err(Error::InvalidParams("the Cv fold needs at least one leaf"));
    }
    let depth = seed_tree::leaf_depth(leaves.len());
    let slots = 1usize << depth;
    let empty = hash::commit_digest(hash::TAG_EMPTY, &[])?;
    let mut level: Vec<[u8; hash::DIGEST_LEN]> = leaves.to_vec();
    while level.len() < slots {
        level.push(empty);
    }
    // breadth-first node index of the first node on the current level
    let mut first_index = u32::try_from(slots.saturating_sub(1))
        .map_err(|_| Error::InvalidParams("the Cv fold leaf count exceeds the byte range"))?;
    while level.len() > 1 {
        let parent_first = first_index.saturating_sub(1) / 2;
        let mut next = Vec::with_capacity(level.len() / 2);
        for (node_index, pair) in (parent_first..).zip(level.chunks(2)) {
            let mut input = [0u8; 4 + 2 * hash::DIGEST_LEN];
            input[..4].copy_from_slice(&node_index.to_le_bytes());
            input[4..4 + hash::DIGEST_LEN].copy_from_slice(&pair[0]);
            input[4 + hash::DIGEST_LEN..].copy_from_slice(&pair[1]);
            next.push(hash::commit_digest(hash::TAG_MERKLE, &[&input])?);
        }
        level = next;
        first_index = parent_first;
    }
    Ok(level[0])
}

#[cfg(test)]
mod tests {
    use super::Kkw18;
    use crate::circuit::TestCircuit;
    use crate::error::Error;
    use crate::hash;
    use crate::params::KkwParams;
    use crate::proof::MAX_PROOF_BYTES;
    use crate::proof::expand_challenge;
    use crate::shape::validate;

    const TEST_FS_SEED: [u8; 32] = [0x42u8; 32];
    const TEST_STATEMENT_DIGEST: [u8; 32] = [0x11u8; 32];

    fn test_engine() -> Kkw18 {
        Kkw18::new(
            KkwParams::picnic3_l1(),
            &TestCircuit::sample_mixed(),
            TEST_FS_SEED,
            TEST_STATEMENT_DIGEST,
        )
        .expect("engine installs")
    }

    #[test]
    fn test_new_installs_and_reports_shape() {
        let engine = test_engine();
        assert_eq!(engine.num_inputs(), 4);
        assert_eq!(engine.num_outputs(), 2);
        assert_eq!(engine.params(), KkwParams::picnic3_l1());
    }

    #[test]
    fn test_new_rejects_invalid_parameters() {
        let error = Kkw18::new(
            KkwParams::new(2, 2, 1),
            &TestCircuit::sample_mixed(),
            TEST_FS_SEED,
            TEST_STATEMENT_DIGEST,
        )
        .expect_err("unsound parameters are rejected");
        assert!(matches!(error, Error::InvalidParams(_)));
    }

    #[test]
    fn test_new_rejects_invalid_circuits() {
        let error = Kkw18::new(
            KkwParams::picnic3_l1(),
            &TestCircuit::sample_xor_only(),
            TEST_FS_SEED,
            TEST_STATEMENT_DIGEST,
        )
        .expect_err("an AND-free circuit is rejected");
        assert!(matches!(error, Error::InvalidCircuit(_)));
    }

    #[test]
    fn test_verify_rejects_statement_length() {
        let engine = test_engine();
        let error = engine
            .verify(&[], &[false])
            .expect_err("statement of length one is rejected");
        assert!(matches!(error, Error::InvalidStatement(_)));
    }

    #[test]
    fn test_verify_rejects_oversize_proof() {
        let engine = test_engine();
        let oversized = vec![0u8; MAX_PROOF_BYTES + 1];
        let error = engine
            .verify(&oversized, &[false, false])
            .expect_err("an oversized proof is rejected");
        assert!(matches!(error, Error::ProofTooLarge { .. }));
    }

    #[test]
    fn test_verify_rejects_framing_failures() {
        let engine = test_engine();
        let error = engine
            .verify(&[], &[false, false])
            .expect_err("an empty proof is rejected");
        assert!(matches!(error, Error::MalformedProof(_)));
        let truncated = vec![crate::proof::PROOF_VERSION, 16];
        let error = engine
            .verify(&truncated, &[false, false])
            .expect_err("a truncated header is rejected");
        assert!(matches!(error, Error::MalformedProof(_)));
    }

    /// build a structurally framed but cryptographically unbacked proof:
    /// empty openings, zero Cv values, and zero-filled response bodies
    fn unbacked_proof_bytes(
        engine: &Kkw18,
        h: [u8; hash::DIGEST_LEN],
        dims: crate::shape::Dims,
    ) -> Vec<u8> {
        let params = engine.params();
        let (_, lp) = expand_challenge(h, params).expect("challenge expands");
        let last_party = usize::from(params.parties) - 1;
        let unchecked = usize::from(params.instances) - usize::from(params.checked);
        let mut out = Vec::new();
        out.push(crate::proof::PROOF_VERSION);
        out.push(params.parties);
        out.extend_from_slice(&params.instances.to_le_bytes());
        out.extend_from_slice(&params.checked.to_le_bytes());
        for value in [dims.inputs, dims.gates, dims.and_gates, dims.outputs] {
            out.extend_from_slice(&value.to_le_bytes());
        }
        out.extend_from_slice(&h);
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(
            &u16::try_from(unchecked)
                .expect("unchecked fits u16")
                .to_le_bytes(),
        );
        for _ in 0..unchecked {
            out.extend_from_slice(&[0u8; hash::DIGEST_LEN]);
        }
        for opened in &lp {
            out.extend_from_slice(&0u16.to_le_bytes());
            if usize::from(*opened) != last_party {
                out.extend(std::iter::repeat_n(0u8, dims.aux_bytes()));
            }
            out.extend(std::iter::repeat_n(0u8, dims.masked_key_bytes()));
            out.extend(std::iter::repeat_n(0u8, dims.msgs_bytes()));
            out.extend_from_slice(&[0xEEu8; hash::DIGEST_LEN]);
        }
        out
    }

    #[test]
    fn test_verify_rejects_unbacked_openings() {
        let engine = test_engine();
        let dims = validate(&TestCircuit::sample_mixed()).expect("circuit is valid");
        let h = hash::fs_digest(hash::TAG_FS_H, &[b"unbacked"]).expect("digest derives");
        let bytes = unbacked_proof_bytes(&engine, h, dims);
        let error = engine
            .verify(&bytes, &[false, false])
            .expect_err("empty openings cannot back the instance tree");
        assert!(matches!(error, Error::OpeningMismatch(_)));
    }

    #[test]
    fn test_verify_digest_drives_the_challenge_framing() {
        // a different digest expands to a different checked list; the
        // framing is rebuilt around the corrupted digest, so the proof
        // parses and the structural rejection still lands
        let engine = test_engine();
        let dims = validate(&TestCircuit::sample_mixed()).expect("circuit is valid");
        let h = hash::fs_digest(hash::TAG_FS_H, &[b"unbacked"]).expect("digest derives");
        let mut corrupted = h;
        corrupted[0] ^= 0xFF;
        assert_ne!(h, corrupted);
        let bytes = unbacked_proof_bytes(&engine, corrupted, dims);
        let error = engine
            .verify(&bytes, &[false, false])
            .expect_err("a corrupted digest is rejected");
        assert!(matches!(error, Error::OpeningMismatch(_)));
    }

    #[test]
    fn test_state_positions_reports_the_proven_consumptions() {
        let engine = test_engine();
        let proof = engine
            .prove(&[false, false, false, false], &[false, false])
            .expect("the engine proves the sample circuit");
        engine
            .verify(&proof, &[false, false])
            .expect("the proof verifies");
        let positions = engine
            .state_positions(&proof)
            .expect("the proof reads its consumption record");
        // exactly the checked repetitions, every one distinct and inside
        // the repetition count
        let params = engine.params();
        assert_eq!(positions.len(), usize::from(params.checked));
        // the draw order carries; the distinctness holds over the set
        let mut sorted = positions.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(
            sorted.len(),
            positions.len(),
            "consumed positions are distinct"
        );
        assert!(positions.iter().all(|&p| u64::from(params.instances) > p));
        // the positions ride the proof digest: expand_challenge over the
        // proof's own bytes cannot answer differently, and the read needs
        // no statement
        let h = crate::proof::Proof::parse(&proof, params, &engine.dims())
            .expect("the proven proof parses")
            .h;
        let (lc, _lp) = expand_challenge(h, params).expect("challenge expands");
        assert_eq!(
            positions,
            lc.iter().map(|&t| u64::from(t)).collect::<Vec<_>>()
        );
    }

    #[test]
    fn test_state_positions_reads_framed_proofs_without_backing() {
        // a structurally framed proof reads its consumption record before
        // any cryptographic backing: the positions are the digest's own
        // checked list
        let engine = test_engine();
        let dims = validate(&TestCircuit::sample_mixed()).expect("circuit is valid");
        let h = hash::fs_digest(hash::TAG_FS_H, &[b"unbacked"]).expect("digest derives");
        let bytes = unbacked_proof_bytes(&engine, h, dims);
        let positions = engine
            .state_positions(&bytes)
            .expect("a framed proof reads");
        let (lc, _lp) = expand_challenge(h, engine.params()).expect("challenge expands");
        assert_eq!(
            positions,
            lc.iter().map(|&t| u64::from(t)).collect::<Vec<_>>()
        );
    }

    #[test]
    fn test_state_positions_rejects_framing_failures() {
        let engine = test_engine();
        let oversized = vec![0u8; MAX_PROOF_BYTES + 1];
        assert!(matches!(
            engine.state_positions(&oversized),
            Err(Error::ProofTooLarge { .. })
        ));
        assert!(matches!(
            engine.state_positions(&[]),
            Err(Error::MalformedProof(_))
        ));
        let truncated = vec![crate::proof::PROOF_VERSION, 16];
        assert!(matches!(
            engine.state_positions(&truncated),
            Err(Error::MalformedProof(_))
        ));
    }

    /// reframe proof bytes with every digest-sized field at `width`
    /// octets
    ///
    /// The walk mirrors the serialization order of the framing: the
    /// verbatim header, the Fiat-Shamir digest, the openings with their
    /// u16 counts, the Cv block, and one response block per checked
    /// repetition. The source field always carries the build digest,
    /// the target field carries `width` octets of it — zero-padded
    /// above the source digest and truncated below it — and every
    /// count and packed byte copies verbatim, so the reframed bytes
    /// carry the proof at the other profile's field width.
    fn reframe_digest_fields(
        bytes: &[u8],
        params: KkwParams,
        dims: crate::shape::Dims,
        width: usize,
    ) -> Vec<u8> {
        fn copy_digest(
            out: &mut Vec<u8>,
            src: &[u8],
            at: &mut usize,
            digest: usize,
            keep: usize,
            pad: usize,
        ) {
            out.extend_from_slice(&src[*at..*at + keep]);
            if pad > 0 {
                out.extend(std::iter::repeat_n(0u8, pad));
            }
            *at += digest;
        }

        fn copy_opening(
            out: &mut Vec<u8>,
            src: &[u8],
            at: &mut usize,
            digest: usize,
            keep: usize,
            pad: usize,
        ) {
            let count = usize::from(u16::from_le_bytes([src[*at], src[*at + 1]]));
            out.extend_from_slice(&src[*at..*at + 2]);
            *at += 2;
            for _ in 0..count {
                out.extend_from_slice(&src[*at..*at + 4]);
                *at += 4;
                copy_digest(out, src, at, digest, keep, pad);
            }
        }

        // one version byte, the structure bytes, and the four shape
        // counters of the framing header
        const FRAME_HEADER: usize = 1 + 1 + 2 + 2 + 4 * 4;
        assert!(
            width == 32 || width == 64,
            "the reframe targets a profile field width"
        );
        assert_eq!(
            bytes.first(),
            Some(&crate::proof::PROOF_VERSION),
            "the walk starts at a proof"
        );
        let digest = hash::DIGEST_LEN;
        let keep = width.min(digest);
        let pad = width.saturating_sub(keep);
        let mut out = Vec::with_capacity(bytes.len());
        let mut at = FRAME_HEADER;
        out.extend_from_slice(&bytes[..FRAME_HEADER]);
        // the Fiat-Shamir digest of the source proof
        copy_digest(&mut out, bytes, &mut at, digest, keep, pad);
        // the instance-tree opening
        copy_opening(&mut out, bytes, &mut at, digest, keep, pad);
        // the Cv values of the unchecked repetitions
        let count = usize::from(u16::from_le_bytes([bytes[at], bytes[at + 1]]));
        out.extend_from_slice(&bytes[at..at + 2]);
        at += 2;
        for _ in 0..count {
            copy_digest(&mut out, bytes, &mut at, digest, keep, pad);
        }
        // one response block per checked repetition: the auxiliary bits
        // sit exactly in the frames whose opened party is not the last
        // party, driven by the digest of the source proof
        let (_, lp) = expand_challenge(
            {
                let mut framed = [0u8; hash::DIGEST_LEN];
                framed.copy_from_slice(&bytes[FRAME_HEADER..FRAME_HEADER + digest]);
                framed
            },
            params,
        )
        .expect("the source proof expands its challenge");
        let last_party = usize::from(params.parties) - 1;
        for opened in lp {
            copy_opening(&mut out, bytes, &mut at, digest, keep, pad);
            if usize::from(opened) != last_party {
                let aux = dims.aux_bytes();
                out.extend_from_slice(&bytes[at..at + aux]);
                at += aux;
            }
            let masked_key = dims.masked_key_bytes();
            out.extend_from_slice(&bytes[at..at + masked_key]);
            at += masked_key;
            let msgs = dims.msgs_bytes();
            out.extend_from_slice(&bytes[at..at + msgs]);
            at += msgs;
            copy_digest(&mut out, bytes, &mut at, digest, keep, pad);
        }
        assert_eq!(
            at,
            bytes.len(),
            "the walk consumes the source proof exactly"
        );
        out
    }

    /// a proof of the `pqc` profile rejects in the default build: the
    /// reader consumes the first half of every doubled digest field and
    /// desyncs at the next field, and the structured framing error
    /// rejects the proof
    #[cfg(not(feature = "pqc"))]
    #[test]
    fn test_pqc_shaped_proof_rejects_in_the_default_build() {
        let engine = test_engine();
        let statement = [false, false];
        let proof = engine
            .prove(&[false, false, false, false], &statement)
            .expect("the default profile proves");
        let pqc_shaped = reframe_digest_fields(&proof, engine.params(), engine.dims(), 64);
        assert!(
            pqc_shaped.len() > proof.len(),
            "the reframed proof carries the widened fields"
        );
        let error = engine
            .verify(&pqc_shaped, &statement)
            .expect_err("a proof of the foreign profile rejects");
        assert!(
            matches!(
                error,
                Error::MalformedProof(_) | Error::ChallengeMismatch(_)
            ),
            "the foreign profile rejects with a structured error: {error:?}"
        );
    }

    /// a proof of the default profile rejects in the `pqc` build: the
    /// reader consumes one 64-octet Fiat-Shamir digest per field and
    /// desyncs before the first opening, and the structured framing
    /// error rejects the proof
    #[cfg(feature = "pqc")]
    #[test]
    fn test_default_shaped_proof_rejects_in_the_pqc_build() {
        let engine = test_engine();
        let statement = [false, false];
        let proof = engine
            .prove(&[false, false, false, false], &statement)
            .expect("the pqc profile proves");
        let default_shaped = reframe_digest_fields(&proof, engine.params(), engine.dims(), 32);
        assert!(
            default_shaped.len() < proof.len(),
            "the reframed proof carries the truncated fields"
        );
        let error = engine
            .verify(&default_shaped, &statement)
            .expect_err("a proof of the foreign profile rejects");
        assert!(
            matches!(
                error,
                Error::MalformedProof(_) | Error::ChallengeMismatch(_)
            ),
            "the foreign profile rejects with a structured error: {error:?}"
        );
    }

    /// the `pqc` profile round trip: the engine proves and verifies its
    /// own proof, and the framed Fiat-Shamir digest and the squeezed
    /// engine digest carry 64 octets
    #[cfg(feature = "pqc")]
    #[test]
    fn test_pqc_profile_round_trip_at_64_octets() {
        assert_eq!(hash::DIGEST_LEN, 64);
        let engine = test_engine();
        let statement = [false, false];
        let proof = engine
            .prove(&[false, false, false, false], &statement)
            .expect("the pqc profile proves");
        engine
            .verify(&proof, &statement)
            .expect("the pqc profile verifies its own proof");
        let h = crate::proof::Proof::parse(&proof, engine.params(), &engine.dims())
            .expect("the proven proof parses")
            .h;
        assert_eq!(
            h.len(),
            64,
            "the framed Fiat-Shamir digest carries 64 octets"
        );
        let digest = hash::fs_digest(hash::TAG_FS_H, &[b"pqc-profile"])
            .expect("the multihash builder squeezes the engine digest");
        assert_eq!(digest.len(), 64);
    }
}
