// SPDX-License-Identifier: Apache-2.0

//! Proof framing: serialization, exact-framing parsing, and challenge
//! derivation.
//!
//! The byte layout is deterministic. After a 22-byte version header, the
//! proof carries the Fiat-Shamir digest, the instance-tree opening, one
//! Cv value per unchecked repetition in ascending repetition order, and
//! one response block per checked repetition in draw order. The checked
//! repetitions and the opened parties derive from the digest itself, so
//! the framing carries no flags beyond what the digest already
//! determines, and parsing consumes the bytes to the end exactly.
//!
//! Each response block holds the party-tree opening, the packed
//! auxiliary bits exactly when the opened party is not the last party,
//! the packed masked key, the packed broadcast message of the opened
//! party, and that party's commitment.

use crate::error::Error;
use crate::hash::{ChallengeExpander, DIGEST_LEN};
use crate::params::KkwParams;
use crate::seed_tree::NodeSeed;
use crate::shape::Dims;

/// proof framing version
pub const PROOF_VERSION: u8 = 0x01;

/// proof size cap, matching the family container cap
pub const MAX_PROOF_BYTES: usize = 16 * 1024 * 1024;

/// node index and seed of one opening entry
const OPENING_ENTRY_BYTES: usize = 4 + DIGEST_LEN;

/// version byte plus structure and shape header
const HEADER_BYTES: usize = 1 + 21;

/// one checked repetition's response data
#[derive(Debug, Clone)]
pub struct ZTuple {
    /// opening of the checked repetition's party seed tree around the
    /// hidden opened party
    pub seed_info: Vec<NodeSeed>,
    /// packed auxiliary bits; present exactly when the opened party is
    /// not the last party
    pub aux: Option<Vec<u8>>,
    /// packed masked key of the repetition
    pub masked_key: Vec<u8>,
    /// packed broadcast message of the opened party
    pub msgs: Vec<u8>,
    /// the opened party's commitment, which the verifier cannot re-derive
    pub party_commit: [u8; DIGEST_LEN],
}

/// a parsed or assembled proof
#[derive(Debug, Clone)]
pub struct Proof {
    /// repetition structure the proof was framed for
    pub parties: u8,
    /// repetition structure the proof was framed for
    pub instances: u16,
    /// repetition structure the proof was framed for
    pub checked: u16,
    /// circuit shape the proof was framed for
    pub dims: Dims,
    /// Fiat-Shamir digest carried in the proof; the final binding check
    /// re-derives it
    pub h: [u8; DIGEST_LEN],
    /// checked repetitions in draw order
    pub lc: Vec<u16>,
    /// opened party per checked repetition, aligned with `lc`
    pub lp: Vec<u16>,
    /// opening of the instance seed tree around the checked repetitions
    pub i_seed_info: Vec<NodeSeed>,
    /// Cv value per unchecked repetition, in ascending repetition order
    pub cv_info: Vec<[u8; DIGEST_LEN]>,
    /// response per checked repetition, aligned with `lc`
    pub z: Vec<ZTuple>,
}

impl Proof {
    /// serialize the proof
    ///
    /// # Errors
    ///
    /// Returns [`Error::MalformedProof`] when an opening or Cv list
    /// exceeds the framing limits.
    pub(crate) fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::with_capacity(self.encoding_length());
        // header
        out.push(PROOF_VERSION);
        out.extend_from_slice(&self.structure_header());
        // digest
        out.extend_from_slice(&self.h);
        // instance tree opening
        write_opening(&mut out, &self.i_seed_info)?;
        // Cv values of the unchecked repetitions
        let cv_count = u16::try_from(self.cv_info.len())
            .map_err(|_| Error::MalformedProof("cv value count exceeds the framing limit"))?;
        out.extend_from_slice(&cv_count.to_le_bytes());
        for value in &self.cv_info {
            out.extend_from_slice(value);
        }
        // response blocks
        for tuple in &self.z {
            write_opening(&mut out, &tuple.seed_info)?;
            if let Some(aux) = tuple.aux.as_deref() {
                out.extend_from_slice(aux);
            }
            out.extend_from_slice(&tuple.masked_key);
            out.extend_from_slice(&tuple.msgs);
            out.extend_from_slice(&tuple.party_commit);
        }
        Ok(out)
    }

    /// the 21-byte repetition structure and shape header
    fn structure_header(&self) -> [u8; 21] {
        let mut header = [0u8; 21];
        header[0] = self.parties;
        let mut cursor = 1usize;
        for value in [self.instances, self.checked] {
            header[cursor..cursor + 2].copy_from_slice(&value.to_le_bytes());
            cursor += 2;
        }
        for value in [
            self.dims.inputs,
            self.dims.gates,
            self.dims.and_gates,
            self.dims.outputs,
        ] {
            header[cursor..cursor + 4].copy_from_slice(&value.to_le_bytes());
            cursor += 4;
        }
        header
    }

    /// byte estimate for the serialization buffer
    fn encoding_length(&self) -> usize {
        let responses: usize = self
            .z
            .iter()
            .map(|tuple| {
                2 + tuple.seed_info.len().saturating_mul(OPENING_ENTRY_BYTES)
                    + tuple.aux.as_ref().map_or(0, Vec::len)
                    + tuple.masked_key.len()
                    + tuple.msgs.len()
                    + DIGEST_LEN
            })
            .sum();
        HEADER_BYTES
            + DIGEST_LEN
            + 2
            + self.i_seed_info.len().saturating_mul(OPENING_ENTRY_BYTES)
            + 2
            + self.cv_info.len().saturating_mul(DIGEST_LEN)
            + responses
    }

    /// parse a proof against the engine parameters and circuit shape
    ///
    /// # Errors
    ///
    /// Returns [`Error::ProofTooLarge`] when the byte length exceeds the
    /// cap, [`Error::MalformedProof`] for every framing, parameter, or
    /// shape mismatch, and [`Error::ChallengeMismatch`] when the
    /// challenge expansion exceeds its draw budget.
    pub(crate) fn parse(bytes: &[u8], params: KkwParams, dims: &Dims) -> Result<Self, Error> {
        if bytes.len() > MAX_PROOF_BYTES {
            return Err(Error::ProofTooLarge {
                requested: bytes.len(),
                max: MAX_PROOF_BYTES,
            });
        }
        let mut reader = Reader {
            data: bytes,
            pos: 0,
        };
        // header
        let version = reader.byte()?;
        if version != PROOF_VERSION {
            return Err(Error::MalformedProof("unknown proof version"));
        }
        let parties = reader.byte()?;
        let instances = reader.u16()?;
        let checked = reader.u16()?;
        if parties != params.parties || instances != params.instances || checked != params.checked {
            return Err(Error::MalformedProof(
                "proof parameters do not match the engine",
            ));
        }
        let proof_dims = Dims {
            inputs: reader.u32()?,
            gates: reader.u32()?,
            and_gates: reader.u32()?,
            outputs: reader.u32()?,
        };
        if proof_dims != *dims {
            return Err(Error::MalformedProof(
                "proof circuit shape does not match the engine",
            ));
        }
        // digest and challenge
        let h = reader.digest()?;
        let (lc, lp) = expand_challenge(h, params)?;
        // instance tree opening
        let i_seed_info = reader.opening()?;
        // Cv values of the unchecked repetitions
        let cv_count = usize::from(reader.u16()?);
        if cv_count != usize::from(params.instances) - usize::from(params.checked) {
            return Err(Error::MalformedProof(
                "cv value count does not match the unchecked repetitions",
            ));
        }
        let mut cv_info = Vec::with_capacity(cv_count);
        for _ in 0..cv_count {
            cv_info.push(reader.digest()?);
        }
        // response blocks
        let last_party = usize::from(params.parties).saturating_sub(1);
        let mut z = Vec::with_capacity(usize::from(params.checked));
        for k in 0..usize::from(params.checked) {
            let seed_info = reader.opening()?;
            let opened = usize::from(*lp.get(k).ok_or(Error::MalformedProof(
                "opened parties do not cover the checked repetitions",
            ))?);
            let aux = if opened == last_party {
                None
            } else {
                Some(reader.take(dims.aux_bytes())?.to_vec())
            };
            let masked_key = reader.take(dims.masked_key_bytes())?.to_vec();
            let msgs = reader.take(dims.msgs_bytes())?.to_vec();
            let party_commit = reader.digest()?;
            z.push(ZTuple {
                seed_info,
                aux,
                masked_key,
                msgs,
                party_commit,
            });
        }
        reader.finish()?;
        Ok(Self {
            parties,
            instances,
            checked,
            dims: proof_dims,
            h,
            lc,
            lp,
            i_seed_info,
            cv_info,
            z,
        })
    }
}

/// append one opening as a count and node pairs
fn write_opening(out: &mut Vec<u8>, opening: &[NodeSeed]) -> Result<(), Error> {
    let count = u16::try_from(opening.len())
        .map_err(|_| Error::MalformedProof("opening node count exceeds the framing limit"))?;
    out.extend_from_slice(&count.to_le_bytes());
    for (index, seed) in opening {
        out.extend_from_slice(&index.to_le_bytes());
        out.extend_from_slice(seed);
    }
    Ok(())
}

/// byte reader over a proof slice
struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    /// take `len` bytes from the front of the unread region
    fn take(&mut self, len: usize) -> Result<&'a [u8], Error> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(Error::MalformedProof("proof length overflows"))?;
        if end > self.data.len() {
            return Err(Error::MalformedProof("proof ends before its framed length"));
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    /// read one byte
    fn byte(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }

    /// read a little-endian 16-bit value
    fn u16(&mut self) -> Result<u16, Error> {
        let value = self.take(2)?;
        Ok(u16::from_le_bytes([value[0], value[1]]))
    }

    /// read a little-endian 32-bit value
    fn u32(&mut self) -> Result<u32, Error> {
        let value = self.take(4)?;
        Ok(u32::from_le_bytes([value[0], value[1], value[2], value[3]]))
    }

    /// read one opening as a count and node pairs
    fn opening(&mut self) -> Result<Vec<NodeSeed>, Error> {
        let count = usize::from(self.u16()?);
        let mut opening = Vec::with_capacity(count);
        for _ in 0..count {
            let index = self.u32()?;
            let seed_bytes = self.take(DIGEST_LEN)?;
            let mut seed = [0u8; DIGEST_LEN];
            seed.copy_from_slice(seed_bytes);
            opening.push((index, seed));
        }
        Ok(opening)
    }

    /// read one 32-byte digest
    fn digest(&mut self) -> Result<[u8; DIGEST_LEN], Error> {
        let bytes = self.take(DIGEST_LEN)?;
        let mut digest = [0u8; DIGEST_LEN];
        digest.copy_from_slice(bytes);
        Ok(digest)
    }

    /// reject any unread bytes
    const fn finish(&self) -> Result<(), Error> {
        if self.pos != self.data.len() {
            return Err(Error::MalformedProof("proof has trailing bytes"));
        }
        Ok(())
    }
}

/// derive the checked repetitions and opened parties from the digest
///
/// The checked list draws two-byte little-endian values until `tau`
/// distinct values below `M` appear; the opened-party list draws one-byte
/// values below `N` with duplicates allowed. Both draw from one shared
/// expansion stream, checked list first.
///
/// # Errors
///
/// Returns [`Error::ChallengeMismatch`] when the expansion exceeds its
/// draw budget, which no well-formed challenge reaches.
pub fn expand_challenge(
    h: [u8; DIGEST_LEN],
    params: KkwParams,
) -> Result<(Vec<u16>, Vec<u16>), Error> {
    let mut expander = ChallengeExpander::new(h);
    let instances = usize::from(params.instances);
    let mut seen = vec![false; instances];
    let mut lc = Vec::with_capacity(usize::from(params.checked));
    while lc.len() < usize::from(params.checked) {
        let low = expander.byte()?;
        let high = expander.byte()?;
        let value = u16::from_le_bytes([low, high]);
        let index = usize::from(value);
        if index < instances && !seen[index] {
            seen[index] = true;
            lc.push(value);
        }
    }
    let parties = usize::from(params.parties);
    let mut lp = Vec::with_capacity(usize::from(params.checked));
    while lp.len() < usize::from(params.checked) {
        let byte = expander.byte()?;
        if usize::from(byte) < parties {
            lp.push(u16::from(byte));
        }
    }
    Ok((lc, lp))
}

#[cfg(test)]
mod tests {
    use super::{HEADER_BYTES, OPENING_ENTRY_BYTES, Proof, ZTuple, expand_challenge};
    use crate::circuit::TestCircuit;
    use crate::error::Error;
    use crate::hash::DIGEST_LEN;
    use crate::params::KkwParams;
    use crate::shape::{Dims, validate};

    fn sample_dims() -> Dims {
        validate(&TestCircuit::sample_mixed()).expect("circuit is valid")
    }

    fn sample_proof(params: KkwParams, dims: &Dims, h: [u8; DIGEST_LEN]) -> Proof {
        let (lc, lp) = expand_challenge(h, params).expect("challenge expands");
        let last_party = usize::from(params.parties) - 1;
        let i_seed_info = vec![
            (0u32, [1u8; DIGEST_LEN]),
            (2u32, [2u8; DIGEST_LEN]),
            (6u32, [3u8; DIGEST_LEN]),
        ];
        let cv_info =
            vec![[9u8; DIGEST_LEN]; usize::from(params.instances) - usize::from(params.checked)];
        let z = (0..usize::from(params.checked))
            .map(|k| ZTuple {
                seed_info: vec![(0u32, [4u8; DIGEST_LEN]), (5u32, [5u8; DIGEST_LEN])],
                aux: if usize::from(lp[k]) == last_party {
                    None
                } else {
                    Some(vec![0xAAu8; dims.aux_bytes()])
                },
                masked_key: vec![0x22u8; dims.masked_key_bytes()],
                msgs: vec![0x33u8; dims.msgs_bytes()],
                party_commit: [u8::try_from(k).expect("checked index fits u8"); DIGEST_LEN],
            })
            .collect();
        Proof {
            parties: params.parties,
            instances: params.instances,
            checked: params.checked,
            dims: *dims,
            h,
            lc,
            lp,
            i_seed_info,
            cv_info,
            z,
        }
    }

    #[test]
    fn test_round_trip_is_exact() {
        let params = KkwParams::picnic3_l1();
        let dims = sample_dims();
        let h = crate::hash::fs_digest(crate::hash::TAG_FS_H, &[b"proof-tests"])
            .expect("digest derives");
        let proof = sample_proof(params, &dims, h);
        let bytes = proof.to_bytes().expect("serialization succeeds");
        let parsed = Proof::parse(&bytes, params, &dims).expect("parse succeeds");
        assert_eq!(parsed.h, proof.h);
        assert_eq!(parsed.lc, proof.lc);
        assert_eq!(parsed.lp, proof.lp);
        assert_eq!(parsed.i_seed_info, proof.i_seed_info);
        assert_eq!(parsed.cv_info, proof.cv_info);
        assert_eq!(parsed.z.len(), proof.z.len());
        for (parsed, original) in parsed.z.iter().zip(&proof.z) {
            assert_eq!(parsed.seed_info, original.seed_info);
            assert_eq!(parsed.aux, original.aux);
            assert_eq!(parsed.masked_key, original.masked_key);
            assert_eq!(parsed.msgs, original.msgs);
            assert_eq!(parsed.party_commit, original.party_commit);
        }
        // serialization is deterministic
        assert_eq!(proof.to_bytes().expect("second serialization"), bytes);
    }

    #[test]
    fn test_challenge_expansion_contract() {
        let params = KkwParams::picnic3_l1();
        let h =
            crate::hash::fs_digest(crate::hash::TAG_FS_H, &[b"expansion"]).expect("digest derives");
        let (lc, lp) = expand_challenge(h, params).expect("challenge expands");
        assert_eq!(lc.len(), usize::from(params.checked));
        assert_eq!(lp.len(), usize::from(params.checked));
        let mut distinct = lc.clone();
        distinct.sort_unstable();
        distinct.dedup();
        assert_eq!(distinct.len(), lc.len(), "checked repetitions are distinct");
        assert!(
            lc.iter()
                .all(|&t| usize::from(t) < usize::from(params.instances))
        );
        assert!(
            lp.iter()
                .all(|&p| usize::from(p) < usize::from(params.parties))
        );
    }

    #[test]
    fn test_framing_rejections() {
        let params = KkwParams::picnic3_l1();
        let dims = sample_dims();
        let h =
            crate::hash::fs_digest(crate::hash::TAG_FS_H, &[b"framing"]).expect("digest derives");
        let proof = sample_proof(params, &dims, h);
        let bytes = proof.to_bytes().expect("serialization succeeds");
        // unknown version
        let mut bad_version = bytes.clone();
        bad_version[0] = 0x02;
        assert!(matches!(
            Proof::parse(&bad_version, params, &dims),
            Err(Error::MalformedProof(_))
        ));
        // engine parameter mismatch
        let other = KkwParams::new(16, 250, 37);
        assert!(matches!(
            Proof::parse(&bytes, other, &dims),
            Err(Error::MalformedProof(_))
        ));
        // circuit shape mismatch
        let wrong_dims = Dims {
            inputs: dims.inputs + 1,
            ..dims
        };
        assert!(matches!(
            Proof::parse(&bytes, params, &wrong_dims),
            Err(Error::MalformedProof(_))
        ));
        // truncated proof
        assert!(matches!(
            Proof::parse(&bytes[..bytes.len() - 1], params, &dims),
            Err(Error::MalformedProof(_))
        ));
        // trailing bytes
        let mut extended = bytes.clone();
        extended.push(0);
        assert!(matches!(
            Proof::parse(&extended, params, &dims),
            Err(Error::MalformedProof(_))
        ));
        // empty proof
        assert!(matches!(
            Proof::parse(&[], params, &dims),
            Err(Error::MalformedProof(_))
        ));
        // oversized proof
        let oversized = vec![0u8; super::MAX_PROOF_BYTES + 1];
        assert!(matches!(
            Proof::parse(&oversized, params, &dims),
            Err(Error::ProofTooLarge { .. })
        ));
        // cv count does not cover the unchecked repetitions
        let cv_count_at = HEADER_BYTES + crate::hash::DIGEST_LEN + 2 + 3 * OPENING_ENTRY_BYTES;
        let mut bad_cv = bytes;
        bad_cv[cv_count_at] = bad_cv[cv_count_at].wrapping_add(1);
        assert!(matches!(
            Proof::parse(&bad_cv, params, &dims),
            Err(Error::MalformedProof(_))
        ));
    }
}
