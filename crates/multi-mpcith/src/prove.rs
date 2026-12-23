// SPDX-License-Identifier: Apache-2.0

//! Prover side of the [`Kkw18`] engine.
//!
//! Proof generation is commit-then-challenge: every value that enters the
//! Fiat-Shamir digest exists as a commitment before the digest does. The
//! prover first derives the secret instance-tree root over the binding
//! inputs and the witness, expands one instance seed per repetition, and
//! then runs every repetition end to end over the circuit. Each run
//! commits its party tape seeds, its masked key, and its broadcast
//! messages, and reports its commitment hash and its Cv value.
//!
//! The Fiat-Shamir digest then folds all commitment hashes and the Cv
//! fold root and selects the checked repetitions and the opened party of
//! each checked repetition. The proof carries exactly the openings the
//! selection needs: the instance tree opens around the checked
//! repetitions, every unchecked repetition is covered by its Cv value,
//! and every checked repetition reveals its party tree around the opened
//! party together with the substituted broadcast message and the
//! auxiliary bits the replay requires.

use crate::engine::{Kkw18, cv_root};
use crate::error::Error;
use crate::hash;
use crate::proof::{Proof, ZTuple, expand_challenge};
use crate::seed_tree;
use crate::shape::wire_index;
use zeroize::Zeroizing;

impl Kkw18 {
    /// generate a proof over the witness and statement bits
    ///
    /// The witness covers the input wires and the statement the output
    /// wires of the installed circuit. The secret tree root and the
    /// instance seeds stay zeroized once the proof is done. The proof
    /// binds to the engine's FS seed and statement digest, so
    /// [`verify`](Kkw18::verify) accepts it only over the same binding
    /// inputs and the same statement bits.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidWitness`] when the witness length does not
    /// match the circuit or the witness does not reproduce the claimed
    /// statement, [`Error::InvalidStatement`] when the statement length
    /// does not match the circuit, and the commitment, challenge, and
    /// serialization errors of the prover passes.
    pub fn prove(&self, witness_bits: &[bool], statement_bits: &[bool]) -> Result<Vec<u8>, Error> {
        if witness_bits.len() != wire_index(self.dims().inputs) {
            return Err(Error::InvalidWitness(
                "witness length does not match the circuit",
            ));
        }
        if statement_bits.len() != wire_index(self.dims().outputs) {
            return Err(Error::InvalidStatement(
                "statement length does not match the circuit",
            ));
        }
        let params = self.params();
        let root = Zeroizing::new(self.instance_root(witness_bits)?);
        let seeds = Zeroizing::new(seed_tree::expand_leaves(
            hash::TAG_TREE_INSTANCE,
            &root,
            usize::from(params.instances),
        )?);
        let runs = (0..params.instances)
            .map(|t| self.run_instance(t, &seeds[usize::from(t)], witness_bits, statement_bits))
            .collect::<Result<Vec<_>, Error>>()?;
        let commit_hashes: Vec<[u8; hash::DIGEST_LEN]> = runs.iter().map(|run| run.ch).collect();
        let cv_leaves: Vec<[u8; hash::DIGEST_LEN]> = runs.iter().map(|run| run.cv).collect();
        let root_cv = cv_root(&cv_leaves)?;
        let h = self.challenge_digest(&commit_hashes, &root_cv)?;
        let (lc, lp) = expand_challenge(h, params)?;
        // one response block per checked repetition, in draw order
        let mut z = Vec::with_capacity(lc.len());
        for (&t, &p) in lc.iter().zip(lp.iter()) {
            let opened = usize::from(p);
            let run = &runs[usize::from(t)];
            let seed_info = seed_tree::opening(
                hash::TAG_TREE_PARTY,
                &seeds[usize::from(t)],
                usize::from(params.parties),
                &[u32::from(p)],
            )?;
            let aux = if opened + 1 == usize::from(params.parties) {
                None
            } else {
                Some(run.aux.clone())
            };
            let party_commit =
                self.party_commit(t, opened, &run.party_seeds[opened], Some(&run.aux))?;
            z.push(ZTuple {
                seed_info,
                aux,
                masked_key: run.masked_key.clone(),
                msgs: run.msgs[opened].clone(),
                party_commit,
            });
        }
        let lc_hidden: Vec<u32> = lc.iter().map(|&t| u32::from(t)).collect();
        let i_seed_info = seed_tree::opening(
            hash::TAG_TREE_INSTANCE,
            &root,
            usize::from(params.instances),
            &lc_hidden,
        )?;
        let cv_info: Vec<[u8; hash::DIGEST_LEN]> = (0..params.instances)
            .filter(|t| !lc.contains(t))
            .map(|t| runs[usize::from(t)].cv)
            .collect();
        let proof = Proof {
            parties: params.parties,
            instances: params.instances,
            checked: params.checked,
            dims: self.dims(),
            h,
            lc,
            lp,
            i_seed_info,
            cv_info,
            z,
        };
        proof.to_bytes()
    }
}
