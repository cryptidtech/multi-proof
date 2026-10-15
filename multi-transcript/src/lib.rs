// SPDX-License-Identifier: Apache-2.0
//! # multi-transcript
//!
//! A Merlin-style absorb-challenge transcript for proof protocols. Statement
//! data is absorbed under domain-separated labels, and every challenge is
//! derived by the verifying party: the API accepts no prover-supplied
//! challenge input.
//!
//! The transcript is not byte-compatible with `merlin::Transcript`. The
//! shared property is the API discipline: domain-separated initialization,
//! labeled absorption, and verifier-derived challenges.
//!
//! ## Sponge modes
//!
//! The default mode runs a Keccak-f1600 duplex, and the `fips` feature runs
//! a SHAKE256 duplex, the FIPS 202 approved extendable-output function. A
//! proof built in one mode verifies only in that mode:
//! [`TranscriptMode::ACTIVE`] names the mode of the running build, and the
//! same absorb history derives different challenge bytes under each mode.
//! [`TranscriptMode::Keccak`] is not a FIPS approved primitive; [`TranscriptMode::Shake256`] is.
//!
//! ## Duplex framing
//!
//! The transcript is a duplex over the Keccak-f1600
//! permutation with a `136-byte` rate. Every call is one padded step:
//! absorbed bytes are XOR-combined into the rate region with a permutation at each
//! rate boundary, the call boundary is padded with the mode's domain
//! separation byte, and challenge bytes drain from the permuted state.
//!
//! Calls carry fixed-width framing:
//!
//! - [`Multitranscript::new`] absorbs `u64le(domain.len()) || domain`.
//! - [`Multitranscript::append_label`] absorbs
//!   `u64le(label.len()) || label || u64le(data.len()) || data`.
//! - [`Multitranscript::challenge_bytes`] absorbs
//!   `u64le(label.len()) || label || u64le(0)` and drains the challenge.
//!
//! Duplicate labels are data, not errors: the length framing and per-call
//! padding distinguish the byte streams. An empty domain is a valid,
//! deterministic transcript. A zero-length challenge is valid and still
//! advances the state, as does any challenge. A challenge and an
//! `append_label` with empty data absorb the same byte stream: the challenge
//! is that stream plus an output drain, which is why protocol absorb orders
//! fix where each call belongs in the sequence.
//!
//! ## Checkpoints
//!
//! [`Multitranscript::checkpoint`] squeezes a fixed 64-byte state read
//! through the active duplex and wraps it as a [`Multihash`] with the
//! requested multihash codec, never bypassing `multi-hash` for multihash
//! framing. Extendable-output codecs take policy lengths: 32 bytes for
//! `Blake3` and `Shake128`, 64 bytes for `Shake256`. A checkpoint advances
//! the transcript, so replays the same history to compare checkpoints
//! instead of checkpointing one object twice. Sealing freezes the state
//! instead: a [`SealedMultitranscript`] reports one fixed checkpoint.
//!
//! ## Sealing
//!
//! A live transcript is deliberately not `Clone`. Two transcribers running
//! from one mid-protocol copy would derive identical challenge streams,
//! which is challenge reuse: a related-input failure the protocol cannot
//! absorb. [`Multitranscript::seal`] consumes the live transcript and
//! freezes its state as a [`SealedMultitranscript`], the immutable final
//! state of the run. The sealed type is `Clone` — copies of finished
//! protocol state cannot misbehave, and every clone reports the identical
//! checkpoint — and it exposes no absorb, no challenge derivation, and no
//! path back to a live transcript, so a sealed history cannot extend.
//!
//! ## Scope
//!
//! No serde, no feature, and no wire format for the transcript itself:
//! checkpoints are `Multihash` values, which are multiformat objects. The
//! mode identifier travels as transcribed protocol data, not as a new
//! multicodec row, because the multicodec table has no legacy-Keccak codec
//! and the duplex is crate-internal under both modes.

mod error;
mod mode;
mod sponge;

pub use error::Error;
pub use mode::TranscriptMode;

use multi_codec::Codec;
use multi_hash::Multihash;
use sponge::Sponge;

/// maximum challenge output of one call, in bytes
///
/// Protocol challenges are 32 or 64 bytes. The cap rejects a misdirected
/// call before it drives the sponge over a huge drain, without limiting any
/// protocol use.
pub const MAX_CHALLENGE_BYTES: usize = 4096;

/// checkpoint state read length, in bytes
const CHECKPOINT_STATE_LEN: usize = 64;

/// checkpoint digest length for `Blake3` and `Shake128`
const XOF_SHORT_OUTPUT_LEN: usize = 32;

/// checkpoint digest length for `Shake256`
const XOF_LONG_OUTPUT_LEN: usize = 64;

/// fixed-width little-endian frame length for a call stream
const fn frame_len(len: usize) -> [u8; 8] {
    (len as u64).to_le_bytes()
}

/// drain the 64-byte state read through the duplex and build the codec's
/// checkpoint multihash over it
///
/// Shared by [`Multitranscript::checkpoint`] and
/// [`SealedMultitranscript::checkpoint`]: both derive one checkpoint
/// multihash from one duplex state read. The sealed read runs over a clone
/// of the frozen state, so it does not advance anything.
fn checkpoint_of(codec: Codec, sponge: &mut Sponge) -> Result<Multihash, Error> {
    let mut builder = multi_hash::Builder::new(codec).map_err(|_| Error::UnsupportedHash(codec))?;
    let mut state = [0u8; CHECKPOINT_STATE_LEN];
    sponge.duplex(&[], &mut state);
    builder.update(state);
    match codec {
        Codec::Blake3 | Codec::Shake128 => {
            builder.output_len(XOF_SHORT_OUTPUT_LEN);
        }
        Codec::Shake256 => {
            builder.output_len(XOF_LONG_OUTPUT_LEN);
        }
        _ => {}
    }
    builder.try_build().map_err(Error::from)
}

/// an absorb-challenge transcript
///
/// One transcript per protocol run. Absorb statement data under labels
/// while proving; derive every challenge through the same object while
/// verifying. The sponge mode is [`TranscriptMode::ACTIVE`], fixed by the
/// `fips` feature of the build.
///
/// The transcript is a single-owner object and is not `Clone`: two
/// transcribers running from one mid-protocol copy would derive identical
/// challenge streams, which is challenge reuse. Finish a run through
/// [`seal`](Self::seal), whose [`SealedMultitranscript`] is the only
/// copyable form of transcript state.
///
/// # Examples
///
/// ```
/// use multi_codec::Codec;
/// use multi_transcript::Multitranscript;
///
/// let domain = b"wacc-pop";
/// let mut transcript = Multitranscript::new(domain);
/// transcript.append_label(b"protocol", b"wacc-pop");
/// let mut seed = [0u8; 32];
/// transcript.challenge_bytes(b"mpcith-seed", &mut seed).unwrap();
///
/// // sealing consumes the transcript into the immutable final state: the
/// // sealed state is the only copyable form, and it derives nothing further
/// let sealed = transcript.seal();
/// let checkpoint = sealed.checkpoint(Codec::Blake3).unwrap();
/// let copy = sealed.clone();
/// let copied = copy.checkpoint(Codec::Blake3).unwrap();
/// assert_eq!(checkpoint.as_ref(), copied.as_ref());
/// ```
#[derive(Debug)]
pub struct Multitranscript {
    sponge: Sponge,
}

impl Multitranscript {
    /// a transcript for the protocol domain
    ///
    /// The domain separates one protocol from another: proofs replay
    /// transcripts built over the same domain. An empty domain is valid.
    #[must_use]
    pub fn new(domain: &[u8]) -> Self {
        let mut sponge = Sponge::new(TranscriptMode::ACTIVE.delim());
        let len = frame_len(domain.len());
        sponge.duplex(&[&len, domain], &mut []);
        Self { sponge }
    }

    /// absorb labeled statement data
    ///
    /// The label separates the data streams of a statement from each
    /// other; reuse of a label with different data is ordinary sequence
    /// flow, not an error.
    pub fn append_label(&mut self, label: &[u8], data: &[u8]) {
        let label_len = frame_len(label.len());
        let data_len = frame_len(data.len());
        self.sponge
            .duplex(&[&label_len, label, &data_len, data], &mut []);
    }

    /// derive challenge bytes under a label
    ///
    /// Re-absorbs the label framing before the squeeze, so the challenge
    /// binds to its derivation role. The caller writes into `out`; the
    /// maximum is [`MAX_CHALLENGE_BYTES`]. Zero-length challenges are valid
    /// and advance the state.
    ///
    /// # Errors
    ///
    /// Returns [`Error::ChallengeTooLarge`] when `out.len()` exceeds
    /// [`MAX_CHALLENGE_BYTES`].
    pub fn challenge_bytes(&mut self, label: &[u8], out: &mut [u8]) -> Result<(), Error> {
        if out.len() > MAX_CHALLENGE_BYTES {
            return Err(Error::ChallengeTooLarge {
                requested: out.len(),
                max: MAX_CHALLENGE_BYTES,
            });
        }
        let label_len = frame_len(label.len());
        let data_len = frame_len(0);
        self.sponge.duplex(&[&label_len, label, &data_len], out);
        Ok(())
    }

    /// squeeze the transcript state into a multihash checkpoint
    ///
    /// Drains a fixed 64-byte state read through the active duplex and
    /// builds the requested multihash codec over it through the
    /// `multi-hash` builder, which supports every codec of
    /// `multi_hash::HASH_CODECS` including `Codec::Blake3` and the FIPS
    /// codecs. The transcript state advances, so two checkpoints of one
    /// object return different digests.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnsupportedHash`] when the codec is outside the
    /// supported hash list, and [`Error::Multihash`] when the builder rejects a
    /// checkpoint digest under the codec's output policy.
    pub fn checkpoint(&mut self, codec: Codec) -> Result<Multihash, Error> {
        checkpoint_of(codec, &mut self.sponge)
    }

    /// seal the transcript into its immutable final state
    ///
    /// Consumes the transcript: a sealed state never absorbs, never derives
    /// a challenge, and never returns to a live transcript. The sealed state
    /// is the copyable form of transcript state, and every copy reports the
    /// identical checkpoint. Derive every challenge of the run before the
    /// seal.
    ///
    /// The checkpoint of the sealed state equals the checkpoint the live
    /// transcript derives at the same point of its history, so a finished
    /// proof can carry one sealed state as its checkable evidence.
    #[must_use]
    pub const fn seal(self) -> SealedMultitranscript {
        SealedMultitranscript {
            sponge: self.sponge,
        }
    }
}

/// the immutable final state of a sealed transcript
///
/// Sealing is the one finish transition of a transcript: the sealed type
/// carries the frozen state of a finished absorb history, and the type
/// system holds the discipline together. It exposes no absorb, no challenge
/// derivation, and no path back to a live transcript, so a sealed history
/// cannot extend and cannot feed a second derivation from the same state.
/// `Clone` is the copy of the finished state, and every clone reports the
/// identical checkpoint.
#[derive(Debug, Clone)]
pub struct SealedMultitranscript {
    /// the frozen sponge state at the seal point
    sponge: Sponge,
}

impl SealedMultitranscript {
    /// squeeze the sealed state into a multihash checkpoint
    ///
    /// Reads the frozen state through the same 64-byte duplex drain as
    /// [`Multitranscript::checkpoint`], without advancing it: repeated
    /// calls of one object return one digest, and equal seals of one
    /// history return one digest.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnsupportedHash`] when the codec is outside the
    /// supported hash list, and [`Error::Multihash`] when the builder rejects a
    /// checkpoint digest under the codec's output policy.
    pub fn checkpoint(&self, codec: Codec) -> Result<Multihash, Error> {
        let mut sponge = self.sponge.clone();
        checkpoint_of(codec, &mut sponge)
    }
}
