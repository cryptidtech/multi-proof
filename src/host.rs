// SPDX-License-Identifier: Apache-2.0

//! The script-context host backend of `wit/deps/wacc.wit`.
//!
//! The four script worlds import `cryptid:wacc/host@2.0.0`, and each
//! export runs against one [`ScriptContext`]: the module implements every
//! host operation of the interface natively over the shared step functions
//! of `src/transcript.rs`, `src/xeddsa.rs`, and `src/verifier.rs`, so the
//! wasmtime harness and every integrator drive one implementation surface.
//! No script holds secret key material, and every operation that checks
//! fails closed.
//!
//! ## The operation groups
//!
//! - The eight vendored WACC operations [`ScriptContext::push`],
//!   [`ScriptContext::push_value`], [`ScriptContext::branch`],
//!   [`ScriptContext::check_eq`], [`ScriptContext::check_preimage`],
//!   [`ScriptContext::check_preimage_value`],
//!   [`ScriptContext::check_signature`], and [`ScriptContext::log`]: the
//!   stack-and-check key-value machine the WACC recipes compose, over the
//!   caller's current and proposed pairs. Their names, parameters, and
//!   results are the vendored ones; the state they read is the script
//!   context's.
//! - The five named transcript operations [`ScriptContext::transcript_init`],
//!   [`ScriptContext::transcript_append`],
//!   [`ScriptContext::transcript_challenge`],
//!   [`ScriptContext::transcript_seal`], and
//!   [`ScriptContext::transcript_open`]: the named Merlin namespace
//!   machinery whose sequence guard enforces the canonical labels and their
//!   order.
//! - The eight evidence operations [`ScriptContext::evidence_decode`] through
//!   [`ScriptContext::check_evidence`]: the container, gate, and binding
//!   steps of the uniform pipeline, one host operation per pipeline step,
//!   and the declared-slot check that runs the pipeline under the calling
//!   script's coverage contract.
//! - The three registry operations [`ScriptContext::pq_only_codecs`],
//!   [`ScriptContext::kem_pop_codecs`], and
//!   [`ScriptContext::scheme_suite_registry`]: the scheme-suite registry's
//!   read surface.
//!
//! ## The record guard
//!
//! The caller of a script export supplies every field of the
//! `update-position` record before a run starts, and the script passes the
//! record back to the position-taking operations unchanged. Two fields are
//! host-owned: `log_vlad` and `update_content`, the pending entry's log
//! VLAD canonical bytes and proposal content bytes the composing host
//! derives per the Provenance Logs Specification. The context carries its
//! own composed copies, and every position-taking evidence operation
//! — [`ScriptContext::evidence_validate`],
//! [`ScriptContext::evidence_check_freshness`],
//! [`ScriptContext::evidence_check_path`],
//! [`ScriptContext::evidence_check_key`], [`ScriptContext::check_sig`], and
//! [`ScriptContext::check_evidence`] — applies the record guard first: a
//! record whose copies differ rejects before any check runs, and a
//! rejected guard consumes no check.
//!
//! The record's values also enter the freshness derivation: the derivation
//! of `src/freshness.rs` in its version 2 frames them as its two appended
//! inputs, so the evidence's freshness attribute binds them the same way a
//! re-trace binds every statement fact.
//!
//! ## The declared evidence slots
//!
//! [`ScriptContext::check_evidence`] verifies one evidence blob of the run
//! against the calling script's declaration, the ordered coverage contract
//! the site supplies to [`ScriptContext::new`]. The slot match is
//! first-admitting in declaration order with no cursor: a blob rides the
//! first slot that admits its kind and codec classification, whatever
//! checks the script ran before it. For a script of the conformant
//! governing call order — one `check-evidence` call per declared check, in
//! declaration order, the script feeding an empty blob for each slot whose
//! entry carries none — the run's consumed check count at the succeeded
//! check is its declared position, which is the count the winner rules
//! compare. Scripts are pinned artifacts, so the order their bytes follow
//! is fixed content the host reads as composed.
//!
//! ## The transcript-name binding rule
//!
//! A run binds one namespace. The host binds the name at the run's first
//! transcript operation, every later transcript operation of the run must
//! name the bound namespace, and a re-init of the bound name resets the
//! namespace to the fresh domain-seeded state. The host holds one slot, so
//! a name the run cannot bind takes the slot only while the run has bound
//! none yet; a follow-up operation under an unbound name fails with the
//! reason `the namespace is not bound to this run`, and a failed operation
//! absorbs nothing.
//!
//! The paired prover (unlock) script and verifier (lock) script of one run
//! therefore pass one namespace name. The handoff pairs the produced state:
//! [`ScriptContext::transcript_seal`] records the sealed checkpoint of the
//! namespace, and [`ScriptContext::transcript_open`] succeeds only for a
//! sealed blob that equals the recorded checkpoint of the same namespace,
//! consumes the record, and leaves the namespace at the fresh state where
//! the lock script re-traces.
//!
//! The namespace records the last challenge it derived for the
//! `check-sig` cross-check, and a seal or an open clears that record. The
//! lock script's flow is therefore one squeeze, the `sign-message` one of
//! the pipeline, before its `check-sig`: the cross-check pairs a challenge
//! with the live namespace state only.
//!
//! ## The fail-closed bounds
//!
//! Every operation that accepts script-supplied data enforces its cap
//! before it does work, and a capped call does nothing:
//!
//! - [`host::LABEL_CAP`], [`host::SCRIPT_ABSORB_CAP`], and
//!   [`host::SCRIPT_CHALLENGE_CAP`]
//!   carry the relay harness's bounds, so the relay retirement loses no
//!   bound;
//! - [`host::KVP_KEY_CAP`], [`host::PSTACK_CAP`], [`host::CHECK_FAIL_CAP`],
//!   and [`host::LOG_CAP`]
//!   mirror the WACC VM's own limits;
//! - [`host::TRANSCRIPT_NAME_CAP`] bounds the namespace name.
//!
//! The bool-returning vendored operations reply to the script with the bool
//! alone. [`ScriptContext::take_failure`] carries the reason of the most
//! recent failure for the diagnostics a WACC runtime reads off its result
//! stack; the check operations consume a check from [`host::CHECK_FAIL_CAP`]
//! for every failure, and past the limit every check fails, a passing
//! check included.
//!
//! # Examples
//!
//! The paired scripts of a key publication: the prover traces the
//! statement's steps, squeezes its challenge, and seals; the lock script
//! opens the seal, re-traces, derives the same challenge, runs the binding
//! checks, and verifies the signature over its own challenge.
//!
//! ```
//! use multi_codec::Codec;
//! use multi_key::{Builder as MultikeyBuilder, ViewBuilder as MultikeyViewBuilder};
//! use multi_proof::freshness::PositionContext;
//! use multi_proof::host::{ScriptContext, KvpValue, VerifyResult, update_position};
//! use multi_proof::{create_key_publication_pop, verifier};
//! use multi_trait::Null as _;
//!
//! // the caller's proposed update event: the position record the script
//! // surface carries
//! let secret = MultikeyBuilder::new(Codec::MlDsa65Priv)
//!     .with_key_bytes(&[0x07u8; 32])
//!     .try_build()
//!     .unwrap();
//! let position = PositionContext {
//!     log_genesis_cid: multi_cid::Cid::null(),
//!     prev_cid: multi_cid::Cid::null(),
//!     seqno: 42,
//!     lipmaa_cid: multi_cid::Cid::null(),
//!     entry_version: 1,
//!     protocol_version: 1,
//!     subject: b"doc-subject".to_vec(),
//!     log_vlad: b"doc-log-vlad".to_vec(),
//!     update_content: b"doc-proposal-content".to_vec(),
//! };
//! let pop = create_key_publication_pop(&secret, "ml-dsa-65-v1", b"doc/path", &position)
//!     .unwrap();
//! let update = update_position(
//!     &position.subject,
//!     position.seqno,
//!     &Vec::from(position.prev_cid.clone()),
//!     &Vec::from(position.lipmaa_cid.clone()),
//!     &Vec::from(position.log_genesis_cid.clone()),
//!     position.entry_version,
//!     position.protocol_version,
//!     &Vec::from(pop.proof.attributes.get(&multi_proof::AttrId::PublicKey)
//!         .cloned()
//!         .unwrap_or_default()),
//!     "doc/path",
//!     &position.log_vlad,
//!     &position.update_content,
//! )
//! .unwrap();
//! let evidence = Vec::from(pop.proof);
//!
//! // one context hosts both scripts of the paired run: the site supplies
//! // the host-owned record values and the calling script's declaration
//! let mut host = ScriptContext::new(
//!     Default::default(),
//!     Default::default(),
//!     "run/".to_string(),
//!     position.log_vlad.clone(),
//!     position.update_content.clone(),
//!     multi_proof::Declaration::new(),
//! );
//! host.transcript_init("wacc-pop");
//!
//! // the prover script: decode, gate, trace, challenge, seal
//! assert_eq!(host.evidence_validate(&evidence, &update), VerifyResult::Valid);
//! for step in host.evidence_step_values(&evidence).unwrap() {
//!     assert_eq!(
//!         host.transcript_append("wacc-pop", &step.label, &step.data),
//!         VerifyResult::Valid
//!     );
//! }
//! host.transcript_challenge("wacc-pop", verifier::SIGN_MESSAGE_LABEL, 32);
//! let blob = host.transcript_seal("wacc-pop");
//!
//! // the lock script: open, re-trace, challenge, binding checks, check-sig
//! host.transcript_open("wacc-pop", &blob).unwrap();
//! for step in host.evidence_step_values(&evidence).unwrap() {
//!     assert_eq!(
//!         host.transcript_append("wacc-pop", &step.label, &step.data),
//!         VerifyResult::Valid
//!     );
//! }
//! let challenge = host.transcript_challenge("wacc-pop", verifier::SIGN_MESSAGE_LABEL, 32);
//! assert_eq!(host.evidence_check_freshness(&evidence, &update), VerifyResult::Valid);
//! assert_eq!(host.evidence_check_path(&evidence, &update), VerifyResult::Valid);
//! assert_eq!(host.evidence_check_key(&evidence, &update), VerifyResult::Valid);
//! assert_eq!(
//!     host.check_sig(&evidence, &update, &challenge),
//!     VerifyResult::Valid
//! );
//! ```

use crate::declaration::Declaration;
use crate::error::MultiproofError;
use crate::freshness;
use crate::transcript::{DOMAIN, STEP_LABELS};
use crate::xeddsa::{SPECIALIZATION_LABELS, specialization_steps};
use crate::{AttrId, Error, Multiproof, ProofRole, verifier};
use multi_cid::Cid;
use multi_codec::Codec;
use multi_hash::{Builder as HashBuilder, Multihash};
use multi_key::{Multikey, ViewBuilder as MultikeyViewBuilder};
use multi_sig::Multisig;
use multi_trait::TryDecodeFrom;
use multi_transcript::Multitranscript;
use multi_util::CodecInfo;
use std::collections::BTreeMap;
use std::mem;

/// the cap of a script-supplied transcript label
///
/// A label the host cannot bound rejects instead of absorbing unbounded
/// host work; the value is the relay harness's label cap, carried so the
/// relay retirement loses no bound.
pub const LABEL_CAP: usize = 128;

/// the cap of a single script absorb, in place of unbounded host-owned
/// memory
pub const SCRIPT_ABSORB_CAP: usize = 1 << 20;

/// the cap of a single challenge squeeze
pub const SCRIPT_CHALLENGE_CAP: u32 = 1 << 10;

/// the cap of the namespace name a script binds
///
/// The name is a short, script-chosen tag; the host stores one name per
/// run.
pub const TRANSCRIPT_NAME_CAP: usize = 128;

/// the cap of a current or proposed key-value key, mirroring the WACC VM's
/// key length limit
pub const KVP_KEY_CAP: usize = 256;

/// the cap of the parameter stack's depth, mirroring the WACC VM's limit
pub const PSTACK_CAP: usize = 256;

/// the cap of failed check operations, mirroring the WACC VM's check limit
///
/// A failed check consumes one from the count, and past the limit every
/// check fails, a passing check included.
pub const CHECK_FAIL_CAP: usize = 256;

/// the cap of the script log buffer, mirroring the WACC VM's log limit
pub const LOG_CAP: usize = 64 * 1024;

/// the script reason of a namespace the run has not bound
const HOST_REASON_NOT_BOUND: &str = "the namespace is not bound to this run";

/// the script reason of a sealed blob that does not pair
const HOST_REASON_UNPAIRED: &str = "the sealed state does not pair with the namespace";

/// the script reason of a challenge that does not pair
const HOST_REASON_CHALLENGE: &str = "the challenge does not pair with the named transcript";

/// the script reason of a record whose log VLAD differs from the host's
const HOST_REASON_RECORD_VLAD: &str = "the record's log vlad does not match the host's own";

/// the script reason of a record whose proposal content differs from the
/// host's
const HOST_REASON_RECORD_CONTENT: &str =
    "the record's update content does not match the host's own";

/// the script reason of evidence bytes that decode to no container
const HOST_REASON_NO_DECODE: &str = "the evidence does not decode";

/// the script reason of evidence that no declared slot admits
const HOST_REASON_UNDECLARED: &str = "the evidence matches no declared slot";

/// the script reason of a declared slot whose entry carries no blob
const HOST_REASON_EMPTY_SLOT: &str = "the declared evidence slot carries no blob";

/// the check result of a script-visible proof operation
///
/// `Valid` reports that every check of the operation passed. `Invalid`
/// carries the reason of the first failing check as a short ASCII string.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VerifyResult {
    /// every check passed
    Valid,
    /// the first failing check as a short ASCII reason
    Invalid(String),
}

impl VerifyResult {
    /// the check result of a native pipeline step
    ///
    /// `Ok` maps to [`VerifyResult::Valid`], and the error's display text
    /// carries the reason, the way the retiring relay harness carried the
    /// native error display in its invalid reasons.
    pub fn of(result: Result<(), Error>) -> Self {
        match result {
            Ok(()) => Self::Valid,
            Err(error) => Self::Invalid(error.to_string()),
        }
    }

    /// whether every check of the operation passed
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        matches!(self, Self::Valid)
    }

    /// whether the operation's first check failed
    #[must_use]
    pub const fn is_invalid(&self) -> bool {
        !self.is_valid()
    }
}

/// one labeled absorb step of the evidence transcript
///
/// A step is one `(label, data)` absorb of the canonical statement trace.
/// The host validates the labels and their order, so a script re-traces by
/// appending the steps in the returned order, one host call per step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TranscriptStep {
    /// the step label
    pub label: Vec<u8>,
    /// the step data
    pub data: Vec<u8>,
}

/// the state of the run's one namespace slot
enum TranscriptSlot {
    /// the live transcript of the namespace and its next expected step
    Live {
        /// the Merlin state the namespace derives challenges over, boxed
        /// because the sealed slot carries no transcript at all
        transcript: Box<Multitranscript>,
        /// the index of the expected next step in the canonical trace
        next: usize,
    },
    /// the namespace sealed and carries no live transcript
    Sealed,
}

/// the paired-run state the named transcript operations maintain
///
/// One run binds one namespace: the seal of the namespace pairs the
/// prover's finish with the lock script's handoff, and the challenge slot
/// carries the namespace's last squeeze for the `check-sig` cross-check.
struct ScriptRun {
    /// the namespace name the run's first transcript operation bound
    bound: Option<String>,
    /// the bound namespace's transcript state
    state: TranscriptSlot,
    /// the recorded latest seal blob of the bound namespace
    seal: Option<Vec<u8>>,
    /// the last challenge the bound namespace derived
    challenge: Option<Vec<u8>>,
}

impl ScriptRun {
    /// the fresh run state: nothing bound, nothing recorded
    const fn new() -> Self {
        Self {
            bound: None,
            state: TranscriptSlot::Sealed,
            seal: None,
            challenge: None,
        }
    }
}

/// the expected next step label of a trace position
///
/// The trace is the canonical order of `src/transcript.rs`'s fourteen base
/// steps, and the family gate behind the last base step admits the two
/// specialization steps of `src/xeddsa.rs` in order. The gate itself is the
/// pairing check: a trace that carries or skips a family's specialization
/// steps fixes a challenge bytes that only that family's proof verifies, so
/// a non-XEdDSA trace with the specialization labels derives a challenge no
/// evidence signature pairs. `None` past the gate rejects every further
/// append: the trace is complete.
const fn expected_step(next: usize) -> Option<&'static [u8]> {
    if next < STEP_LABELS.len() {
        Some(STEP_LABELS[next])
    } else if next == STEP_LABELS.len() {
        Some(SPECIALIZATION_LABELS[0])
    } else if next == STEP_LABELS.len() + 1 {
        Some(SPECIALIZATION_LABELS[1])
    } else {
        None
    }
}

/// the hash algorithms the preimage checks accept
///
/// The codes are the vendored operations' own allowance: the broken digest
/// functions stay out, and the strong families of the multicodec table
/// stay in. A stored hash that does not decode through the crate's hash
/// layer rejects anyway.
const ALLOWED_HASH_CODES: [u64; 15] = [
    0x12,   // sha2-256
    0x13,   // sha2-512
    0x20,   // sha2-384
    0x17,   // sha3-224
    0x16,   // sha3-256
    0x15,   // sha3-384
    0x14,   // sha3-512
    0x1a,   // keccak-224
    0x1b,   // keccak-256
    0x1c,   // keccak-384
    0x1d,   // keccak-512
    0x1e,   // blake3
    0xb220, // blake2b-256
    0xb240, // blake2b-512
    0xb260, // blake2s-256
];

/// whether the preimage checks allow a hash codec
fn hash_is_allowed(codec: u64) -> bool {
    ALLOWED_HASH_CODES.contains(&codec)
}

/// a key-value pair value the script machine pushes and compares
///
/// The bin form carries bytes and the str form carries text. The value
/// kinds are part of every comparison: a bin value and a str value compare
/// unequal even at equal payload bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KvpValue {
    /// the bytes form
    Bin(Vec<u8>),
    /// the text form
    Str(String),
}

impl KvpValue {
    /// the raw payload bytes: the bytes form as-is, the text form as UTF-8
    fn payload(&self) -> &[u8] {
        match self {
            Self::Bin(data) => data.as_slice(),
            Self::Str(text) => text.as_bytes(),
        }
    }
}

/// the host context of the four script worlds
///
/// One context hosts one paired script run: the caller installs its current
/// and proposed key-value pairs, the run binds one transcript namespace,
/// the evidence operations run the uniform pipeline's steps against the
/// caller's position record, and every check fails closed. The context
/// carries the two host-owned record values — `log_vlad` and
/// `update_content`, which the composing host derives from its pending
/// entry — and the declaration of the calling script, the ordered coverage
/// contract the site supplies. Integrate the context into a wasmtime store
/// by delegating the generated host trait's methods to these operations.
///
/// Every position-taking evidence operation applies the record guard
/// first: a position record whose host-owned values differ from the
/// context's own composed copies rejects before any check runs, and a
/// rejected guard consumes no check.
///
/// The check count of [`ScriptContext::check_evidence`] emerges from the
/// conformant governing-script call order: the declaration's slot at index
/// `k` is the declared check at check position `k`, a script of the root
/// pattern calls one evidence check per declared position in order and
/// feeds an empty blob for each slot whose entry carries none, and the
/// checks the run consumed before the succeeded one are its declared
/// position. Scripts are pinned artifacts, so the call order their bytes
/// carry is fixed content, and the host reads the count off the run rather
/// than off a cursor: the slot match is first-admitting in declaration
/// order with no cursor state.
pub struct ScriptContext {
    /// the key-value pairs of the current log state
    current: BTreeMap<String, KvpValue>,
    /// the key-value pairs of the proposed state update
    proposed: BTreeMap<String, KvpValue>,
    /// the parameter stack the script machine composes
    pstack: Vec<KvpValue>,
    /// the branch prefix the script composes keys from
    context_path: String,
    /// the number of failed check operations so far
    checks: usize,
    /// the accumulated script log buffer
    log_buffer: Vec<u8>,
    /// the reason of the run's most recent failure
    failure: Option<String>,
    /// the paired-run state of the named transcript operations
    run: ScriptRun,
    /// the canonical bytes of the log's VLAD identifier the composing host
    /// derived from its pending entry, and the record guard's host-owned
    /// comparison value for `log_vlad`
    log_vlad: Vec<u8>,
    /// the proposal content bytes the composing host derived from its
    /// pending entry, and the record guard's host-owned comparison value
    /// for `update_content`
    update_content: Vec<u8>,
    /// the declaration of the calling script: the ordered coverage
    /// contract [`ScriptContext::check_evidence`] verifies against
    declaration: Declaration,
}

impl ScriptContext {
    /// a host context over the caller's key-value pairs, branch prefix,
    /// host-owned record values, and declaration
    ///
    /// The current pairs name the committed state the script machine reads,
    /// the proposed pairs name the update's values, and the context path
    /// prefixes every [`ScriptContext::branch`] key. The `log_vlad` and
    /// `update_content` values are the context's own composed record: the
    /// host derives both from its pending entry, and a script-supplied
    /// position record whose values differ rejects before any check runs.
    /// The declaration is the calling script's coverage contract the site
    /// supplies; a declaration of no slots declares nothing, so every
    /// evidence slot of [`ScriptContext::check_evidence`] fails closed.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        current: BTreeMap<String, KvpValue>,
        proposed: BTreeMap<String, KvpValue>,
        context_path: String,
        log_vlad: Vec<u8>,
        update_content: Vec<u8>,
        declaration: Declaration,
    ) -> Self {
        Self {
            current,
            proposed,
            pstack: Vec::new(),
            context_path,
            checks: 0,
            log_buffer: Vec::new(),
            failure: None,
            run: ScriptRun::new(),
            log_vlad,
            update_content,
            declaration,
        }
    }

    /// take the run's most recent failure reason
    ///
    /// The bool-returning operations reply to the script with the bool
    /// alone, so the caller reads the reason out of the context after the
    /// failing call. The take consumes the recorded reason: `None` means
    /// the run has recorded no failure since, whether the last operation
    /// passed or the take alone cleared it.
    pub fn take_failure(&mut self) -> Option<String> {
        self.failure.take()
    }

    /// record a non-check failure reason
    fn fail(&mut self, reason: String) -> bool {
        self.failure = Some(reason);
        false
    }

    /// record a check failure reason and consume one from the check count
    fn check_fail(&mut self, reason: String) -> bool {
        if self.checks >= CHECK_FAIL_CAP {
            return self.fail("maximum check count exceeded".to_string());
        }
        self.checks += 1;
        self.fail(reason)
    }

    /// conclude a check operation that passed, bounded by the check count
    fn check_succeed(&mut self) -> bool {
        if self.checks >= CHECK_FAIL_CAP {
            return self.fail("maximum check count exceeded".to_string());
        }
        true
    }

    /// the position-record guard every position-taking operation applies
    ///
    /// The host owns the record's `log_vlad` and `update_content` values: a
    /// script-supplied record whose copies differ from the context's own
    /// composed values names the first differing field's reason, and the
    /// calling operation rejects before any check runs. A rejected guard
    /// consumes no check.
    fn record_guard_mismatch(
        &self,
        position: &crate::update::UpdateContext,
    ) -> Option<&'static str> {
        if position.log_vlad != self.log_vlad {
            return Some(HOST_REASON_RECORD_VLAD);
        }
        if position.update_content != self.update_content {
            return Some(HOST_REASON_RECORD_CONTENT);
        }
        None
    }

    /// conclude a failed evidence check: consume one from the check count
    ///
    /// The consumption is the one [`ScriptContext::check_fail`] applies:
    /// the count's bound replaces the reason once the run passed the check
    /// limit, and a bounded run carries no increment.
    fn evidence_check_fail(&mut self, reason: String) -> VerifyResult {
        if self.checks >= CHECK_FAIL_CAP {
            return VerifyResult::Invalid("maximum check count exceeded".to_string());
        }
        self.checks += 1;
        VerifyResult::Invalid(reason)
    }

    /// conclude a passed evidence check, bounded by the check count
    ///
    /// A backed verdict consumes nothing; past the check limit the
    /// operation fails like every other check of the run.
    fn evidence_check_succeed(&self) -> VerifyResult {
        if self.checks >= CHECK_FAIL_CAP {
            return VerifyResult::Invalid("maximum check count exceeded".to_string());
        }
        VerifyResult::Valid
    }

    /// a copy of the parameter stack's top value
    fn stack_top(&self) -> Option<KvpValue> {
        self.pstack.last().cloned()
    }

    /// pop the parameter stack's top value
    fn stack_pop(&mut self) {
        let _ = self.pstack.pop();
    }

    /// push a value onto the parameter stack, bounded by the stack's depth
    fn stack_push(&mut self, value: KvpValue) -> bool {
        if self.pstack.len() >= PSTACK_CAP {
            return self.fail("parameter stack depth limit exceeded".to_string());
        }
        self.pstack.push(value);
        true
    }

    /// whether a key exceeds the host bound
    const fn key_unbounded(key: &str) -> bool {
        key.len() > KVP_KEY_CAP
    }

    // -- the vendored WACC host operations --------------------------------

    /// push the value of a current key-value key onto the parameter stack
    ///
    /// The operation is WACC's `push`: the key is one the caller composed
    /// with [`ScriptContext::branch`], the look-up reads the current
    /// state's pairs, and a missing key fails the push without consuming a
    /// check.
    pub fn push(&mut self, key: &str) -> bool {
        if Self::key_unbounded(key) {
            return self.fail("the key exceeds the host bound".to_string());
        }
        match self.current.get(key) {
            Some(value) => self.stack_push(value.clone()),
            None => self.fail(format!("kvp missing key: {key}")),
        }
    }

    /// push raw bytes onto the parameter stack
    ///
    /// The operation is WACC's `push-value`: the bytes enter the stack
    /// directly, without a key-value look-up.
    pub fn push_value(&mut self, data: &[u8]) -> bool {
        if data.len() > SCRIPT_ABSORB_CAP {
            return self.fail("the pushed value exceeds the host bound".to_string());
        }
        self.stack_push(KvpValue::Bin(data.to_vec()))
    }

    /// compose the full key of a branch key
    ///
    /// The operation is WACC's `branch`: the context prefix and the key
    /// concatenate. The look-up operations bound the composed key, so an
    /// over-long composition fails at its next look-up.
    #[must_use]
    pub fn branch(&self, key: &str) -> String {
        format!("{}{}", self.context_path, key)
    }

    /// check the stack top against the value of a current key-value key
    ///
    /// The operation is WACC's `check-eq`: an equal value pops the stack
    /// top and passes; a mismatch, a missing key, or a non-value look-up
    /// consumes a check from the count.
    pub fn check_eq(&mut self, key: &str) -> bool {
        if Self::key_unbounded(key) {
            return self.check_fail("the key exceeds the host bound".to_string());
        }
        let Some(value) = self.current.get(key).cloned() else {
            return self.check_fail(format!("no value associated with {key}"));
        };
        let Some(stack_value) = self.stack_top() else {
            return self.check_fail("no value on the stack".to_string());
        };
        if value == stack_value {
            self.stack_pop();
            self.check_succeed()
        } else {
            self.check_fail("values don't match".to_string())
        }
    }

    /// check the stack top's digest against the committed multihash of a
    /// key
    ///
    /// The operation is WACC's `check-preimage`: the current state's value
    /// decodes as a multihash through the hash allowance, the stack top
    /// hashes through the committed hash's codec, and the digests compare.
    /// A digest equal to the committed one pops the stack top and passes.
    pub fn check_preimage(&mut self, key: &str) -> bool {
        if Self::key_unbounded(key) {
            return self.check_fail("the key exceeds the host bound".to_string());
        }
        let committed = match self.current.get(key) {
            Some(KvpValue::Bin(data)) => match Multihash::try_from(data.as_slice()) {
                Ok(hash) => hash,
                Err(error) => return self.check_fail(error.to_string()),
            },
            Some(_) => {
                return self.check_fail(format!("unexpected value type associated with {key}"));
            }
            None => return self.check_fail(format!("kvp missing key: {key}")),
        };
        if !hash_is_allowed(u64::from(committed.codec())) {
            return self.check_fail(format!("no allowed hash at {key}"));
        }
        let Some(preimage) = self.stack_top() else {
            return self.check_fail("no value on the stack".to_string());
        };
        let input = preimage.payload();
        if input.len() > SCRIPT_ABSORB_CAP {
            return self.check_fail("the preimage exceeds the host bound".to_string());
        }
        // the builder pins a 32-byte digest: extendable-output codecs
        // require a length, and 32 is the digest length the stored hashes
        // keep; fixed-output codecs ignore the setting
        let Ok(mut builder) = HashBuilder::new(committed.codec()) else {
            return self.check_fail("the hash codec builds no hasher".to_string());
        };
        builder.output_len(32);
        builder.update(input);
        match builder.try_build() {
            Ok(digest) if digest == committed => {
                self.stack_pop();
                self.check_succeed()
            }
            Ok(_) => self.check_fail("preimage doesn't match".to_string()),
            Err(error) => self.check_fail(error.to_string()),
        }
    }

    /// check the fingerprint of a key-value key against a committed digest
    ///
    /// The operation is WACC's `check-preimage-value`: the committed bytes
    /// decode as a multihash through the hash allowance, the current
    /// state's key decodes as a `Multikey`, and the key's fingerprint
    /// through the committed hash's codec compares. The operation reads no
    /// stack value.
    pub fn check_preimage_value(&mut self, hash: &[u8], key: &str) -> bool {
        if Self::key_unbounded(key) {
            return self.check_fail("the key exceeds the host bound".to_string());
        }
        let fingerprint = match Multihash::try_from(hash) {
            Ok(fingerprint) if hash_is_allowed(u64::from(fingerprint.codec())) => fingerprint,
            Ok(_) => return self.check_fail("hash algorithm is not allowed".to_string()),
            Err(error) => return self.check_fail(error.to_string()),
        };
        let decoded = match self.current.get(key) {
            Some(KvpValue::Bin(data)) => Multikey::try_from(data.as_slice()).ok(),
            Some(_) => {
                return self.check_fail(format!("unexpected value type associated with {key}"));
            }
            None => return self.check_fail(format!("kvp missing key: {key}")),
        };
        let Some(pubkey) = decoded else {
            return self.check_fail(format!("no multikey at {key}"));
        };
        let Ok(view) = MultikeyViewBuilder::new(&pubkey).fingerprint().build() else {
            return self.check_fail("the key builds no fingerprint".to_string());
        };
        match view.fingerprint(fingerprint.codec()) {
            Ok(actual) if actual == fingerprint => self.check_succeed(),
            Ok(_) => self.check_fail("key fingerprint doesn't match".to_string()),
            Err(error) => self.check_fail(error.to_string()),
        }
    }

    /// verify a stack-top signature against a current key and a proposed
    /// message
    ///
    /// The operation is WACC's `check-signature`: the current state's key
    /// decodes as a `Multikey`, the proposed state's message verifies the
    /// stack-top `Multisig`, and a verified signature pops the stack top. A
    /// stateful signature codec fails closed: the context of a script run
    /// carries no leaf-consumption guard, so a stateful key verifies only
    /// through the native pipeline's own guard.
    pub fn check_signature(&mut self, key: &str, msg: &str) -> bool {
        if Self::key_unbounded(key) {
            return self.check_fail("the key exceeds the host bound".to_string());
        }
        let decoded = match self.current.get(key) {
            Some(KvpValue::Bin(data)) => Multikey::try_from(data.as_slice()).ok(),
            Some(_) => {
                return self.check_fail(format!("unexpected value type associated with {key}"));
            }
            None => return self.check_fail(format!("no multikey associated with {key}")),
        };
        let Some(pubkey) = decoded else {
            return self.check_fail(format!("no multikey at {key}"));
        };
        let Some(message) = self.proposed.get(msg).cloned() else {
            return self.check_fail(format!("no message associated with {msg}"));
        };
        let Some(sig) = self.stack_top() else {
            return self.check_fail("no multisig on the stack".to_string());
        };
        let Ok(sig) = Multisig::try_from(sig.payload()) else {
            return self.check_fail("no multisig on the stack".to_string());
        };
        if crate::signature::is_stateful_codec(sig.codec()) {
            return self.check_fail("the stateful signature requires its guard".to_string());
        }
        let Ok(view) = MultikeyViewBuilder::new(&pubkey).verify().build() else {
            return self.check_fail("the key builds no verify view".to_string());
        };
        match view.verify(&sig, Some(message.payload())) {
            Ok(()) => {
                self.stack_pop();
                self.check_succeed()
            }
            Err(error) => self.check_fail(error.to_string()),
        }
    }

    /// append a line to the run's log buffer
    ///
    /// The operation is WACC's `log`: the line joins the buffer with a
    /// newline, and a line that would pass the cap rejects without
    /// touching the buffer. A rejected log does not consume a check.
    pub fn log(&mut self, text: &str) -> bool {
        if self.log_buffer.len() + text.len() + 1 > LOG_CAP {
            return self.fail("log buffer size limit exceeded".to_string());
        }
        self.log_buffer.extend_from_slice(text.as_bytes());
        self.log_buffer.push(b'\n');
        true
    }

    /// the accumulated log buffer of the run
    #[must_use]
    pub fn log_buffer(&self) -> &[u8] {
        &self.log_buffer
    }

    // -- the named transcript operations ----------------------------------

    /// bind or re-init the run's transcript namespace
    ///
    /// The first transcript operation of the run binds the name, and a
    /// re-init of the bound name resets the namespace to the fresh
    /// domain-seeded state. The operation cannot fail: a name the run
    /// cannot bind, or one past the name cap, keeps the slot as it is, and
    /// the operations that follow under such a name fail.
    pub fn transcript_init(&mut self, name: &str) {
        if name.len() > TRANSCRIPT_NAME_CAP {
            return;
        }
        match self.run.bound.as_deref() {
            None => self.run.bound = Some(name.to_string()),
            Some(bound) if bound == name => {}
            Some(_) => return,
        }
        self.run.state = TranscriptSlot::Live {
            transcript: Box::new(Multitranscript::new(DOMAIN)),
            next: 0,
        };
        self.run.challenge = None;
    }

    /// absorb one labeled step into the run's transcript namespace
    ///
    /// The caller of the run traces the canonical steps in order, and the
    /// host validates every step against the namespace's expected next
    /// step before it absorbs: a wrong label, a repeated step, or a skipped
    /// step fails, and a failed append absorbs nothing. The two
    /// specialization steps of an XEdDSA family ride behind the last base
    /// step in order, and the proof verification rejects any trace whose
    /// challenge does not bind it: a trace that diverges from its evidence's
    /// family derives a challenge no evidence signature pairs. The label and
    /// data caps bound the absorb.
    pub fn transcript_append(&mut self, name: &str, label: &[u8], data: &[u8]) -> VerifyResult {
        if label.len() > LABEL_CAP || data.len() > SCRIPT_ABSORB_CAP {
            return VerifyResult::Invalid("the script absorb exceeds its host bound".to_string());
        }
        if self.run.bound.as_deref() != Some(name) {
            return VerifyResult::Invalid(HOST_REASON_NOT_BOUND.to_string());
        }
        let TranscriptSlot::Live { transcript, next } = &mut self.run.state else {
            return VerifyResult::Invalid("the sealed state does not absorb".to_string());
        };
        let Some(expected) = expected_step(*next).filter(|expected| *expected == label) else {
            return VerifyResult::Invalid(match expected_step(*next) {
                Some(expected) => {
                    format!(
                        "the expected next step is {}",
                        String::from_utf8_lossy(expected)
                    )
                }
                None => "the trace is complete".to_string(),
            });
        };
        transcript.append_label(expected, data);
        *next += 1;
        VerifyResult::Valid
    }

    /// squeeze a challenge from the run's transcript namespace
    ///
    /// The caller owns the derivation: the label frames the squeeze and the
    /// out length carries the size. An empty result reports a rejected
    /// squeeze: no bound namespace, a sealed namespace, a squeeze of no
    /// length, or a squeeze past the caps. A passed squeeze records itself
    /// for the `check-sig` cross-check.
    #[must_use]
    pub fn transcript_challenge(&mut self, name: &str, label: &[u8], out_len: u32) -> Vec<u8> {
        // A zero-length squeeze derives no challenge and would still
        // advance the namespace, so it rejects: an empty result carries a
        // reject, and a squeeze that derives nothing carries no pairing.
        if label.len() > LABEL_CAP || out_len == 0 || out_len > SCRIPT_CHALLENGE_CAP {
            return Vec::new();
        }
        if self.run.bound.as_deref() != Some(name) {
            return Vec::new();
        }
        let TranscriptSlot::Live { transcript, .. } = &mut self.run.state else {
            return Vec::new();
        };
        let mut out = vec![0u8; out_len as usize];
        if transcript.challenge_bytes(label, &mut out).is_err() {
            return Vec::new();
        }
        self.run.challenge = Some(out.clone());
        out
    }

    /// seal the run's transcript namespace into its immutable final state
    ///
    /// The seal records the namespace's sealed checkpoint and leaves the
    /// namespace sealed: it never absorbs, never derives a challenge, and
    /// the pairing lock script opens it. An empty result reports a rejected
    /// seal: no bound namespace, or a namespace that already sealed.
    ///
    /// The seal blob is the blake3 checkpoint digest of the sealed state:
    /// every reader of one sealed state derives one digest, so the paired
    /// scripts of one host build agree on the bytes the prover script seals
    /// and the lock script opens.
    #[must_use]
    pub fn transcript_seal(&mut self, name: &str) -> Vec<u8> {
        if self.run.bound.as_deref() != Some(name) {
            return Vec::new();
        }
        // replacing the slot with the sealed state consumes the live
        // transcript, so the namespace sealed once stays sealed
        let replaced = mem::replace(&mut self.run.state, TranscriptSlot::Sealed);
        let TranscriptSlot::Live { transcript, .. } = replaced else {
            return Vec::new();
        };
        let sealed = transcript.seal();
        // unreachable for the blake3 checkpoint; the namespace stays
        // sealed with no recorded blob, which fails every open
        let Ok(checkpoint) = sealed.checkpoint(Codec::Blake3) else {
            return Vec::new();
        };
        let blob = Vec::from(checkpoint);
        self.run.seal = Some(blob.clone());
        self.run.challenge = None;
        blob
    }

    /// open a sealed transcript state into the run's namespace
    ///
    /// The lock script opens the prover-state blob of its paired unlock
    /// script: the blob must equal the checkpoint the namespace's seal
    /// recorded. A passed open consumes the recorded seal and leaves the
    /// namespace at the fresh domain-seeded state, where the lock script
    /// re-traces with one append per labeled step. A failed open is a
    /// state handoff error, not a verification verdict.
    ///
    /// # Errors
    ///
    /// Carries a short ASCII reason: no bound namespace, or a sealed blob
    /// that does not pair with the namespace's recorded seal.
    pub fn transcript_open(&mut self, name: &str, sealed: &[u8]) -> Result<(), String> {
        if self.run.bound.as_deref() != Some(name) {
            return Err(HOST_REASON_NOT_BOUND.to_string());
        }
        match self.run.seal.as_deref() {
            Some(recorded) if recorded == sealed => {
                self.run.seal = None;
                self.run.challenge = None;
                self.run.state = TranscriptSlot::Live {
                    transcript: Box::new(Multitranscript::new(DOMAIN)),
                    next: 0,
                };
                Ok(())
            }
            _ => Err(HOST_REASON_UNPAIRED.to_string()),
        }
    }

    // -- the evidence operations ------------------------------------------

    /// decode a multiproof evidence container without verifying it
    ///
    /// The operation reports the container's kind as its protocol role,
    /// site-local values included: the raw wire ids 0 and 1 keep their
    /// protocol meaning, and a raw id outside the protocols reports its
    /// value as a site-local role. Failure carries the reason the bytes do
    /// not decode, the container carries no proof role, or the proof role
    /// is not the canonical varuint of its value.
    ///
    /// # Errors
    ///
    /// Carries a short ASCII reason when the container does not decode.
    pub fn evidence_decode(&self, bytes: &[u8]) -> Result<ProofRole, String> {
        let multiproof = Multiproof::try_from(bytes).map_err(|error| error.to_string())?;
        let raw = crate::role::canonical_varuint::<u64>(
            multiproof
                .attributes
                .get(&AttrId::ProofRole)
                .ok_or_else(|| "the container carries no proof role".to_string())?,
            AttrId::ProofRole,
            "the proof role is not a canonical varuint",
        )
        .map_err(|error| error.to_string())?;
        Ok(ProofRole::from(raw.to_inner()))
    }

    /// run the statement gate of an evidence against a position
    ///
    /// The operation checks the record guard first: a position record
    /// whose host-owned values differ rejects before any check runs. Then
    /// it checks the container and statement rules, the kind's codec
    /// allowlist consult, and the freshness attribute against the
    /// host-supplied position: the same gate the native verifier's entry
    /// runs before any binding step. The binding checks are the operations
    /// that follow, and no single verify call includes them.
    pub fn evidence_validate(
        &self,
        evidence: &[u8],
        position: &crate::update::UpdateContext,
    ) -> VerifyResult {
        if let Some(reason) = self.record_guard_mismatch(position) {
            return VerifyResult::Invalid(reason.to_string());
        }
        match gate(evidence, position) {
            Ok(()) => VerifyResult::Valid,
            Err(error) => VerifyResult::Invalid(error.to_string()),
        }
    }

    /// the labeled absorb steps of an evidence's statement trace
    ///
    /// The steps carry the canonical order of the statement transcript: the
    /// fourteen base steps, plus the two specialization steps of the proof
    /// family when the evidence's codec carries them. No step appends the
    /// publication record on its own: its values enter the trace only
    /// through the evidence's own attribute steps.
    ///
    /// # Errors
    ///
    /// Carries a short ASCII reason when the bytes do not decode, the
    /// statement rules reject the container, or the family's key does not
    /// lift.
    pub fn evidence_step_values(&self, evidence: &[u8]) -> Result<Vec<TranscriptStep>, String> {
        let multiproof = Multiproof::try_from(evidence).map_err(|error| error.to_string())?;
        let steps_of = |(label, data): (&'static [u8], Vec<u8>)| TranscriptStep {
            label: label.to_vec(),
            data,
        };
        let mut steps: Vec<TranscriptStep> = crate::transcript::statement_steps(&multiproof)
            .into_iter()
            .map(steps_of)
            .collect();
        if crate::xeddsa::is_xeddsa_codec(multiproof.codec()) {
            let specialized = specialization_steps(&multiproof)
                .map_err(|error| error.to_string())?
                .into_iter()
                .map(steps_of);
            steps.extend(specialized);
        }
        Ok(steps)
    }

    /// check the evidence's freshness attribute against a position
    ///
    /// The operation applies the record guard first: a position record
    /// whose host-owned values differ rejects before any check runs. The
    /// freshness digest is a derivation over the position record's fields,
    /// and the check rejects an evidence whose freshness attribute does
    /// not equal it.
    pub fn evidence_check_freshness(
        &self,
        evidence: &[u8],
        position: &crate::update::UpdateContext,
    ) -> VerifyResult {
        if let Some(reason) = self.record_guard_mismatch(position) {
            return VerifyResult::Invalid(reason.to_string());
        }
        VerifyResult::of(
            Multiproof::try_from(evidence).and_then(|multiproof| {
                freshness::check_freshness(&multiproof, &position.position())
            }),
        )
    }

    /// check the path binding of the evidence against a position
    ///
    /// The operation applies the record guard first: a position record
    /// whose host-owned values differ rejects before any check runs. Then
    /// it compares the evidence's claims against the key path the position
    /// record's pending entry modifies: the subject attribute against the
    /// record's subject, every carried position attribute against its
    /// record value, and the context attribute against the key path when
    /// the evidence carries it.
    pub fn evidence_check_path(
        &self,
        evidence: &[u8],
        position: &crate::update::UpdateContext,
    ) -> VerifyResult {
        if let Some(reason) = self.record_guard_mismatch(position) {
            return VerifyResult::Invalid(reason.to_string());
        }
        VerifyResult::of(
            Multiproof::try_from(evidence)
                .and_then(|multiproof| crate::update::check_path(&multiproof, position)),
        )
    }

    /// check the key binding of the evidence against a position
    ///
    /// The operation applies the record guard first: a position record
    /// whose host-owned values differ rejects before any check runs. Then
    /// it compares the evidence's claims against the key the position
    /// record's pending entry publishes: the authorization kind passes
    /// without a published-key binding, and the proof-of-possession kind
    /// must carry the published key and its codec.
    pub fn evidence_check_key(
        &self,
        evidence: &[u8],
        position: &crate::update::UpdateContext,
    ) -> VerifyResult {
        if let Some(reason) = self.record_guard_mismatch(position) {
            return VerifyResult::Invalid(reason.to_string());
        }
        VerifyResult::of(
            Multiproof::try_from(evidence)
                .and_then(|multiproof| crate::update::check_key(&multiproof, position)),
        )
    }

    /// verify the evidence's signature over a caller-derived challenge
    ///
    /// The operation applies the record guard first: a position record
    /// whose host-owned values differ rejects before any check runs. Then
    /// the verifier script's derived challenge — it derives the challenge
    /// with [`ScriptContext::transcript_challenge`] and passes it here —
    /// cross-checks against the pairing of the script run's namespace the
    /// host maintains: a challenge that is not 32 bytes, or one that does
    /// not match the namespace's last 32-byte squeeze, fails. This keeps
    /// the explicit re-trace meaningful: the script, not the host, drives
    /// the transcript.
    pub fn check_sig(
        &self,
        evidence: &[u8],
        position: &crate::update::UpdateContext,
        challenge: &[u8],
    ) -> VerifyResult {
        if let Some(reason) = self.record_guard_mismatch(position) {
            return VerifyResult::Invalid(reason.to_string());
        }
        if challenge.len() != 32 || self.run.challenge.as_deref() != Some(challenge) {
            return VerifyResult::Invalid(HOST_REASON_CHALLENGE.to_string());
        }
        let mut native = [0u8; 32];
        native.copy_from_slice(challenge);
        VerifyResult::of(
            Multiproof::try_from(evidence)
                .and_then(|multiproof| verifier::verify_proof(&multiproof, &native, None)),
        )
    }

    /// check one evidence blob of the run against the script's declared
    /// slots
    ///
    /// The declaration of the calling script names the evidence slots the
    /// script accepts; the site supplies it to [`ScriptContext::new`]. The
    /// operation applies the record guard first — a position record whose
    /// host-owned values differ rejects before any check runs and consumes
    /// no check — and then runs the `check-evidence` semantics fail closed:
    ///
    /// - evidence bytes of no length are the declared slot whose entry
    ///   carries no blob: a failed check, which consumes one from the
    ///   run's check count;
    /// - a blob that decodes to no container, and a decoded container that
    ///   no declared slot admits, are undeclared evidence: the check
    ///   reports failure and consumes no count;
    /// - a blob a declared slot admits rides the first slot in declaration
    ///   order that admits it. The slot match is first-admitting in
    ///   declaration order with no cursor: the host holds no call
    ///   position, so a blob a later slot also admits still rides the
    ///   earlier one. The native pipeline verifies the blob, and the
    ///   verdict rule of the script components pairs it: the challenge the
    ///   evidence's own `sign-message` derivation produces must pair with
    ///   the run namespace state the host maintains — the same pairing
    ///   rule [`ScriptContext::check_sig`]. A pipeline failure and a
    ///   pairing failure are both a false verdict, which consumes one from
    ///   the count; a backed verdict consumes nothing.
    ///
    /// The count the run carries is the declared check position the winner
    /// rules compare: a governing script of the conformant call order runs
    /// one `check-evidence` call per declared check in declaration order
    /// and feeds an empty blob for each declared slot whose entry carries
    /// none, so the checks consumed before the succeeded one are that
    /// check's declared position. Scripts are pinned artifacts, so the
    /// call order that produces the count is fixed content the host need
    /// not re-derive: the host holds no cursor over the declaration, and
    /// the count is the only state the runs' checks leave.
    pub fn check_evidence(
        &mut self,
        evidence: &[u8],
        position: &crate::update::UpdateContext,
    ) -> VerifyResult {
        // the record guard runs before any check: a script-supplied record
        // whose host-owned values differ rejects and consumes no check
        if let Some(reason) = self.record_guard_mismatch(position) {
            return VerifyResult::Invalid(reason.to_string());
        }
        // the declared slot whose entry carries no blob is a failed check,
        // and it consumes one; no declared slot makes the empty feed
        // undeclared, which fails closed without a count
        if evidence.is_empty() {
            return if self.declaration.is_empty() {
                VerifyResult::Invalid(HOST_REASON_UNDECLARED.to_string())
            } else {
                self.evidence_check_fail(HOST_REASON_EMPTY_SLOT.to_string())
            };
        }
        // undeclared evidence fails closed: a blob that decodes to no
        // container, and a decoded container that no declared slot admits,
        // consume no count
        let Ok(multiproof) = Multiproof::try_from(evidence) else {
            return VerifyResult::Invalid(HOST_REASON_NO_DECODE.to_string());
        };
        if self
            .declaration
            .matched_evidence_slot(&multiproof)
            .is_none()
        {
            return VerifyResult::Invalid(HOST_REASON_UNDECLARED.to_string());
        }
        // the native pipeline: a failure is a false verdict, which
        // consumes one from the count
        if let Err(error) = verifier::verify_evidence(&multiproof, position, None) {
            return self.evidence_check_fail(error.to_string());
        }
        // the verdict rule pairs the challenge the evidence's own
        // `sign-message` derivation produces with the run namespace state:
        // the same pairing rule `check_sig` enforces for a caller-derived
        // challenge, re-derived here from the decoded container
        let paired = match crate::transcript::statement_transcript(&multiproof) {
            Ok(mut state) => match verifier::sign_message_challenge(&multiproof, &mut state) {
                Ok(challenge) => self.run.challenge.as_deref() == Some(challenge.as_slice()),
                Err(_) => false,
            },
            // a derivation failure is a pairing failure: the evidence
            // carries no challenge that can pair
            Err(_) => false,
        };
        if paired {
            self.evidence_check_succeed()
        } else {
            self.evidence_check_fail(HOST_REASON_CHALLENGE.to_string())
        }
    }

    // -- the registry operations ------------------------------------------

    /// the post-quantum signature codecs authorized for every role
    #[must_use]
    pub fn pq_only_codecs(&self) -> Vec<u64> {
        crate::allowlist::PQ_ONLY_SIGIL_CODECS
            .iter()
            .map(|codec| u64::from(*codec))
            .collect()
    }

    /// the KEM public-key codecs of the scheme-suite registry
    #[must_use]
    pub fn kem_pop_codecs(&self) -> Vec<u64> {
        crate::allowlist::KEM_POP_CODECS
            .iter()
            .map(|codec| u64::from(*codec))
            .collect()
    }

    /// the scheme-suite registry as (key-algorithm code, suite, active,
    /// scheme class, one-time property) rows
    ///
    /// Each row carries the registry row's key codec, its suite string, its
    /// activation status as `1`/`0`, its scheme class as the class's wire
    /// byte, and its one-time property as the property's wire byte. The
    /// declaration of a governing script reads the class and the one-time
    /// property off these rows: every slot of a governing declaration
    /// admits one-time-classified codecs only.
    #[must_use]
    pub fn scheme_suite_registry(&self) -> Vec<(u64, String, u8, u8, u8)> {
        crate::registry::SCHEME_SUITES
            .iter()
            .map(|row| {
                (
                    u64::from(row.key_codec),
                    row.suite.to_string(),
                    match row.status {
                        crate::registry::SuiteStatus::Active => 1,
                        crate::registry::SuiteStatus::GatePending => 0,
                    },
                    row.class.wire(),
                    row.one_time.wire(),
                )
            })
            .collect()
    }
}

/// the statement gate the script surface runs before the binding steps: the
/// freshness gate the uniform pipeline's own verification entries run, over
/// an evidence the script surface decodes itself
fn gate(evidence: &[u8], position: &crate::update::UpdateContext) -> Result<(), Error> {
    let multiproof = Multiproof::try_from(evidence)?;
    verifier::freshness_gate(&multiproof, &position.position())
}

/// convert the script surface's `update-position` record into the native
/// [`crate::update::UpdateContext`] the binding checks consume
///
/// This is the conversion the host runs for `evidence-validate`,
/// `evidence-check-freshness`, `evidence-check-path`, `evidence-check-key`,
/// `check-sig`, and `check-evidence`: the record arrives as bare fields of
/// the WIT type, and the CID fields decode here as the canonical binary
/// encodings a record of no trailing bytes carries. The trailing
/// `log_vlad` and `update_content` fields carry the host-owned values the
/// composing host derives from its pending entry; the host stores both
/// into the native record, and the record guard of
/// [`ScriptContext`] rejects a script-supplied record whose copies differ.
/// Every field of the record is mandatory; no field carries a default, and
/// the host's own composed values are the comparison values, not caller
/// data.
///
/// # Errors
///
/// Reports [`MultiproofError::InvalidAttribute`] for a CID field that does
/// not decode canonically: the named attribute is the decode's id, and the
/// reason names the violation.
#[allow(clippy::too_many_arguments)] // the signature is the WIT update-position record itself
pub fn update_position(
    subject: &[u8],
    seqno: u64,
    prev_cid: &[u8],
    lipmaa_cid: &[u8],
    log_genesis_cid: &[u8],
    entry_version: u64,
    protocol_version: u64,
    published_key: &[u8],
    published_path: &str,
    log_vlad: &[u8],
    update_content: &[u8],
) -> Result<crate::update::UpdateContext, Error> {
    Ok(crate::update::UpdateContext {
        subject: subject.to_vec(),
        seqno,
        prev_cid: decode_position_cid(AttrId::PrevCid, prev_cid)?,
        lipmaa_cid: decode_position_cid(AttrId::LipmaaCid, lipmaa_cid)?,
        log_genesis_cid: decode_position_cid(AttrId::GenesisCid, log_genesis_cid)?,
        entry_version,
        protocol_version,
        published_key: published_key.to_vec(),
        published_path: published_path.to_string(),
        log_vlad: log_vlad.to_vec(),
        update_content: update_content.to_vec(),
    })
}

/// decode one canonical CID field of a `update-position` record
///
/// The streaming decode splits the record's bytes and the canonical check
/// requires the decode to consume all of them, so a value that carries its
/// CID in a padded or extended encoding never binds.
fn decode_position_cid(id: AttrId, bytes: &[u8]) -> Result<Cid, Error> {
    const NOT_A_CID: &str = "is not a canonical CID";
    let (cid, tail) = Cid::try_decode_from(bytes)
        .map_err(|_| MultiproofError::InvalidAttribute(id, NOT_A_CID))?;
    if !tail.is_empty() {
        return Err(MultiproofError::InvalidAttribute(id, NOT_A_CID).into());
    }
    Ok(cid)
}

/// a current or proposed key-value key-value pair map of the script caller
pub type KvpPairs = BTreeMap<String, KvpValue>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Builder;
    use crate::declaration::Slot;
    use crate::registry::SchemeClass;
    use multi_sig::Builder as MultisigBuilder;
    use multi_trait::{EncodeInto as _, Null as _};
    use multi_transcript::TranscriptMode;

    /// the host-owned log vlad the host tests share: the host fixture and
    /// the record fixtures carry the same values, so every position-taking
    /// operation's record guard passes
    const HOST_LOG_VLAD: &[u8] = b"host log vlad";

    /// the host-owned update content the host tests share
    const HOST_UPDATE_CONTENT: &[u8] = b"host update content";

    /// a fresh host context over a fixed pair set
    fn host() -> ScriptContext {
        let mut current: KvpPairs = BTreeMap::new();
        current.insert("key".to_string(), KvpValue::Bin(b"value".to_vec()));
        current.insert("hashed".to_string(), {
            let mut builder = HashBuilder::new(Codec::Sha2256).unwrap();
            builder.output_len(32);
            builder.update(b"preimage");
            KvpValue::Bin(Vec::from(builder.try_build().unwrap()))
        });
        current.insert("text".to_string(), KvpValue::Str("message".to_string()));
        current.insert(
            "pubkey".to_string(),
            KvpValue::Bin(Vec::from(ed25519_keypair().1)),
        );
        let mut proposed: KvpPairs = BTreeMap::new();
        proposed.insert("text".to_string(), KvpValue::Str("message".to_string()));
        // the declaration admits a key-publication statement of the
        // single-signer class: the publication evidence the check-evidence
        // tests feed rides it
        let declaration = Declaration::from_slots([Slot::admitting(
            [ProofRole::KeyPublication.id()],
            [SchemeClass::SingleSigner],
            false,
        )
        .unwrap()])
        .unwrap();
        ScriptContext::new(
            current,
            proposed,
            "unit/".to_string(),
            HOST_LOG_VLAD.to_vec(),
            HOST_UPDATE_CONTENT.to_vec(),
            declaration,
        )
    }

    /// a fixed ed25519 keypair from a fixed seed
    fn ed25519_keypair() -> (Multikey, Multikey) {
        let secret = multi_key::Builder::new_from_seed(Codec::Ed25519Priv, &[0x42u8; 32])
            .unwrap()
            .try_build()
            .unwrap();
        let public = MultikeyViewBuilder::new(&secret)
            .conv()
            .build()
            .unwrap()
            .to_public_key()
            .unwrap();
        (secret, public)
    }

    /// a fixed ml-dsa-65 keypair from a fixed seed
    fn ml_dsa_65_keypair() -> (Multikey, Multikey) {
        let secret = multi_key::Builder::new(Codec::MlDsa65Priv)
            .with_key_bytes(&[0x07u8; 32])
            .try_build()
            .unwrap();
        let public = MultikeyViewBuilder::new(&secret)
            .conv()
            .build()
            .unwrap()
            .to_public_key()
            .unwrap();
        (secret, public)
    }

    /// the fixed position context of the host tests
    fn position() -> freshness::PositionContext {
        freshness::PositionContext {
            log_genesis_cid: Cid::null(),
            prev_cid: Cid::null(),
            seqno: 42,
            lipmaa_cid: Cid::null(),
            entry_version: 1,
            protocol_version: 1,
            subject: b"host-subject".to_vec(),
            log_vlad: HOST_LOG_VLAD.to_vec(),
            update_content: HOST_UPDATE_CONTENT.to_vec(),
        }
    }

    /// a fresh key-publication evidence and its update record
    fn publication() -> (Vec<u8>, crate::update::UpdateContext) {
        let (secret, public) = ml_dsa_65_keypair();
        let update = crate::update::UpdateContext {
            subject: b"host-subject".to_vec(),
            seqno: 42,
            prev_cid: Cid::null(),
            lipmaa_cid: Cid::null(),
            log_genesis_cid: Cid::null(),
            entry_version: 1,
            protocol_version: 1,
            published_key: Vec::from(public.clone()),
            published_path: "unit/published-path".to_string(),
            log_vlad: HOST_LOG_VLAD.to_vec(),
            update_content: HOST_UPDATE_CONTENT.to_vec(),
        };
        let pop = crate::create_key_publication_pop(
            &secret,
            "ml-dsa-65-v1",
            update.published_path.as_bytes(),
            &position(),
        )
        .unwrap();
        (Vec::from(pop.proof), update)
    }

    /// trace every step of an evidence into the run's namespace
    fn trace(host: &mut ScriptContext, evidence: &[u8]) {
        let steps = host.evidence_step_values(evidence).unwrap();
        for step in &steps {
            assert_eq!(
                host.transcript_append("wacc-pop", &step.label, &step.data),
                VerifyResult::Valid,
                "the append of {} absorbed",
                String::from_utf8_lossy(&step.label)
            );
        }
    }

    // -- the KVP operations -----------------------------------------------

    #[test]
    fn test_push_composes_a_branched_key() {
        let mut host = host();
        assert!(host.push("key"));
        assert_eq!(host.branch("key"), "unit/key");
        // the branched key names the same pair: the context prefix is the
        // only difference, so the composed key reads the same value when
        // the caller installs it under the composed form
        assert_eq!(host.take_failure(), None);

        // the stack holds the pushed values in push order
        assert_eq!(host.stack_top(), Some(KvpValue::Bin(b"value".to_vec())));

        // a missing key fails the push without consuming a check
        assert!(!host.push("absent"));
        assert_eq!(
            host.take_failure().as_deref(),
            Some("kvp missing key: absent")
        );
    }

    #[test]
    fn test_push_value_pushes_raw_bytes() {
        let mut host = host();
        assert!(host.push_value(b"raw"));
        assert_eq!(host.stack_top(), Some(KvpValue::Bin(b"raw".to_vec())));

        // an over-long value rejects without pushing
        assert!(!host.push_value(&vec![0u8; SCRIPT_ABSORB_CAP + 1]));
        assert_eq!(host.stack_top(), Some(KvpValue::Bin(b"raw".to_vec())));
    }

    #[test]
    fn test_check_eq_compares_and_pops() {
        let mut host = host();
        assert!(host.push("key"));
        assert!(host.check_eq("key"));
        // a passed check pops the stack top
        assert_eq!(host.stack_top(), None);

        // a mismatched value consumes a check and stays on the stack
        assert!(host.push_value(b"other"));
        assert!(!host.check_eq("key"));
        assert_eq!(host.stack_top(), Some(KvpValue::Bin(b"other".to_vec())));
        assert_eq!(host.take_failure().as_deref(), Some("values don't match"));

        // a bin value never equals a str value at the same bytes
        assert!(host.push_value(b"message"));
        assert!(!host.check_eq("text"));
        assert_eq!(host.take_failure().as_deref(), Some("values don't match"));
    }

    #[test]
    fn test_check_preimage_hashes_the_stack_top() {
        let mut host = host();
        assert!(host.push_value(b"preimage"));
        assert!(host.check_preimage("hashed"));
        assert_eq!(host.stack_top(), None);

        assert!(host.push_value(b"other"));
        assert!(!host.check_preimage("hashed"));
        assert_eq!(
            host.take_failure().as_deref(),
            Some("preimage doesn't match")
        );

        // a missing key, a non-hash value at the key, and an unallowed
        // hash codec fail the check
        assert!(!host.check_preimage("absent"));
        assert!(!host.check_preimage("text"));
    }

    #[test]
    fn test_check_preimage_value_prints_the_fingerprint() {
        let mut host = host();
        let (_, public) = ed25519_keypair();
        let committed = {
            let view = MultikeyViewBuilder::new(&public)
                .fingerprint()
                .build()
                .unwrap();
            Vec::from(view.fingerprint(Codec::Sha2256).unwrap())
        };
        assert!(host.check_preimage_value(&committed, "pubkey"));

        // a foreign digest rejects
        let mut foreign = committed.clone();
        foreign[4] ^= 0x01;
        assert!(!host.check_preimage_value(&foreign, "pubkey"));
        assert_eq!(
            host.take_failure().as_deref(),
            Some("key fingerprint doesn't match")
        );

        // an unallowed hash codec rejects
        let mut unallowed = committed.clone();
        unallowed[0] = 0x11; // sha1
        assert!(!host.check_preimage_value(&unallowed, "pubkey"));
        assert_eq!(
            host.take_failure().as_deref(),
            Some("hash algorithm is not allowed")
        );
    }

    #[test]
    fn test_check_signature_verifies_a_signed_message() {
        let mut host = host();
        let (secret, _) = ed25519_keypair();
        let signed = MultikeyViewBuilder::new(&secret)
            .sign()
            .build()
            .unwrap()
            .sign(b"message", false, None)
            .expect("the key signs");
        assert!(host.push_value(&Vec::from(signed.clone())));
        assert!(host.check_signature("pubkey", "text"));
        // a passed verification pops the stack top
        assert_eq!(host.stack_top(), None);

        // a wrong message consumes the check and fails it
        assert!(host.push_value(&Vec::from(signed)));
        host.proposed
            .insert("text".to_string(), KvpValue::Str("other".to_string()));
        assert!(!host.check_signature("pubkey", "text"));
    }

    #[test]
    fn test_check_signatures_fail_closed_without_a_guard() {
        // a context that verifies a stateful-codec signature rejects it
        // closed: the script run carries no leaf-consumption guard
        let mut host = host();
        let stateful = MultisigBuilder::new(Codec::LamportMerkleBlake3256Sig)
            .with_signature_bytes(&[0x11u8; 64])
            .try_build()
            .expect("the stateful multisig builds");
        assert!(host.push_value(&Vec::from(stateful)));
        assert!(!host.check_signature("pubkey", "text"));
        assert_eq!(
            host.take_failure().as_deref(),
            Some("the stateful signature requires its guard")
        );
    }

    #[test]
    fn test_check_fails_close_past_the_check_count() {
        let mut host = host();
        // the check limit bounds the failed checks the run may consume
        for _ in 0..CHECK_FAIL_CAP {
            assert!(!host.check_eq("absent"));
        }
        // past the limit every check fails, a passing one included
        assert!(host.push("key"));
        assert!(!host.check_eq("key"));
        assert_eq!(
            host.take_failure().as_deref(),
            Some("maximum check count exceeded")
        );
    }

    #[test]
    fn test_log_accumulates_the_lines() {
        let mut host = host();
        assert!(host.log("first"));
        assert!(host.log("second"));
        assert_eq!(host.log_buffer(), b"first\nsecond\n");

        // a line past the log cap rejects without touching the buffer
        let long_line = "x".repeat(LOG_CAP);
        assert!(!host.log(&long_line));
        assert_eq!(
            host.take_failure().as_deref(),
            Some("log buffer size limit exceeded")
        );
        assert_eq!(host.log_buffer(), b"first\nsecond\n");
    }

    // -- the named transcript operations ----------------------------------

    #[test]
    fn test_transcript_sequence_guard() {
        let mut host = host();
        host.transcript_init("wacc-pop");

        // the fourteen base steps append in the canonical order
        for label in STEP_LABELS {
            assert_eq!(
                host.transcript_append("wacc-pop", label, b"step"),
                VerifyResult::Valid,
            );
        }

        // the family gate admits only the specialization pair, in order
        assert!(
            host.transcript_append("wacc-pop", SPECIALIZATION_LABELS[1], b"")
                .is_invalid()
        );
        assert_eq!(
            host.transcript_append("wacc-pop", SPECIALIZATION_LABELS[0], b""),
            VerifyResult::Valid
        );
        assert_eq!(
            host.transcript_append("wacc-pop", SPECIALIZATION_LABELS[1], b""),
            VerifyResult::Valid
        );

        // the complete trace rejects every further append
        assert!(
            host.transcript_append("wacc-pop", STEP_LABELS[0], b"")
                .is_invalid()
        );
    }

    #[test]
    fn test_transcript_rejects_a_skipped_step() {
        let mut host = host();
        host.transcript_init("wacc-pop");
        // the version label skips the protocol label and fails
        assert!(
            host.transcript_append("wacc-pop", STEP_LABELS[1], b"")
                .is_invalid()
        );
        // the failed append absorbed nothing: the protocol label appends
        assert_eq!(
            host.transcript_append("wacc-pop", STEP_LABELS[0], b""),
            VerifyResult::Valid
        );
    }

    #[test]
    fn test_transcript_rejects_a_repeat() {
        let mut host = host();
        host.transcript_init("wacc-pop");
        assert_eq!(
            host.transcript_append("wacc-pop", STEP_LABELS[0], b""),
            VerifyResult::Valid
        );
        // a repeated step fails as a wrong label: the version label is
        // expected now
        assert!(
            host.transcript_append("wacc-pop", STEP_LABELS[0], b"")
                .is_invalid()
        );
    }

    #[test]
    fn test_transcript_rejects_an_unbound_name() {
        let mut host = host();
        // the first operation binds the run's name; another name never
        // operates
        host.transcript_init("wacc-pop");
        assert!(
            host.transcript_append("other", STEP_LABELS[0], b"")
                .is_invalid()
        );
        assert_eq!(
            host.transcript_challenge("other", b"l", 32),
            Vec::<u8>::new()
        );
        assert_eq!(host.transcript_seal("other"), Vec::<u8>::new());
        assert!(host.transcript_open("other", b"blob").is_err());
    }

    #[test]
    fn test_transcript_reinit_resets_the_trace() {
        let mut host = host();
        host.transcript_init("wacc-pop");
        assert_eq!(
            host.transcript_append("wacc-pop", STEP_LABELS[0], b""),
            VerifyResult::Valid
        );
        // a re-init resets the namespace: the first step is expected again
        host.transcript_init("wacc-pop");
        assert_eq!(
            host.transcript_append("wacc-pop", STEP_LABELS[0], b""),
            VerifyResult::Valid
        );
    }

    #[test]
    fn test_transcript_caps() {
        let mut host = host();
        host.transcript_init("wacc-pop");
        let oversized = vec![0u8; SCRIPT_ABSORB_CAP + 1];
        assert!(
            host.transcript_append("wacc-pop", &[0u8; LABEL_CAP + 1], b"")
                .is_invalid()
        );
        assert!(
            host.transcript_append("wacc-pop", STEP_LABELS[0], &oversized)
                .is_invalid()
        );
        assert_eq!(
            host.transcript_challenge("wacc-pop", STEP_LABELS[0], SCRIPT_CHALLENGE_CAP + 1),
            Vec::<u8>::new()
        );
        // a squeeze of no length rejects and advances nothing
        assert_eq!(
            host.transcript_challenge("wacc-pop", STEP_LABELS[0], 0),
            Vec::<u8>::new()
        );
        assert_eq!(
            host.transcript_challenge("wacc-pop", &[0u8; LABEL_CAP + 1], 32),
            Vec::<u8>::new()
        );
        // the failed calls absorbed nothing: the protocol label appends
        assert_eq!(
            host.transcript_append("wacc-pop", STEP_LABELS[0], b""),
            VerifyResult::Valid
        );
    }

    // -- the seal and open handoff ----------------------------------------

    #[test]
    fn test_seal_and_open_pair() {
        let mut host = host();
        let (evidence, _) = publication();
        host.transcript_init("wacc-pop");
        trace(&mut host, &evidence);

        // the prover script derives its challenge before the seal
        let challenge = host.transcript_challenge("wacc-pop", verifier::SIGN_MESSAGE_LABEL, 32);
        let blob = host.transcript_seal("wacc-pop");
        assert_ne!(blob, Vec::<u8>::new());

        // a sealed namespace absorbs and derives nothing
        assert!(
            host.transcript_append("wacc-pop", STEP_LABELS[0], b"")
                .is_invalid()
        );
        assert_eq!(
            host.transcript_challenge("wacc-pop", b"l", 32),
            Vec::<u8>::new()
        );
        // the cross-check slot cleared at the seal
        assert!(
            !host
                .check_sig(
                    &evidence,
                    &crate::update::UpdateContext {
                        subject: b"host-subject".to_vec(),
                        seqno: 42,
                        prev_cid: Cid::null(),
                        lipmaa_cid: Cid::null(),
                        log_genesis_cid: Cid::null(),
                        entry_version: 1,
                        protocol_version: 1,
                        published_key: b"opaque".to_vec(),
                        published_path: "unit/published-path".to_string(),
                        log_vlad: HOST_LOG_VLAD.to_vec(),
                        update_content: HOST_UPDATE_CONTENT.to_vec(),
                    },
                    &challenge
                )
                .is_valid()
        );

        // the paired open resets the namespace for the lock script's
        // re-trace
        host.transcript_open("wacc-pop", &blob).unwrap();
        assert_eq!(
            host.transcript_append(
                "wacc-pop",
                &host.evidence_step_values(&evidence).unwrap()[0].label,
                b""
            ),
            VerifyResult::Valid
        );

        // the consumed record rejects a second open
        assert_eq!(
            host.transcript_open("wacc-pop", &blob),
            Err(HOST_REASON_UNPAIRED.to_string())
        );
    }

    #[test]
    fn test_open_rejects_an_unpaired_blob() {
        let mut host = host();
        host.transcript_init("wacc-pop");
        assert_eq!(
            host.transcript_append("wacc-pop", STEP_LABELS[0], b""),
            VerifyResult::Valid
        );
        let blob = host.transcript_seal("wacc-pop");

        // a foreign blob does not pair with the recorded seal
        let mut foreign = blob.clone();
        foreign[2] ^= 0x01;
        assert_eq!(
            host.transcript_open("wacc-pop", &foreign),
            Err(HOST_REASON_UNPAIRED.to_string())
        );
        // the failed open consumed nothing: the recorded seal still pairs
        host.transcript_open("wacc-pop", &blob).unwrap();
    }

    #[test]
    fn test_seal_handoff_edge_cases() {
        let mut host = host();
        host.transcript_init("wacc-pop");

        // a namespace with no recorded seal opens nothing
        assert_eq!(
            host.transcript_open("wacc-pop", &[]),
            Err(HOST_REASON_UNPAIRED.to_string())
        );

        // a first seal records the blob; a second seal rejects with an
        // empty result and leaves the recorded seal pairable
        assert_eq!(
            host.transcript_append("wacc-pop", STEP_LABELS[0], b""),
            VerifyResult::Valid
        );
        let blob = host.transcript_seal("wacc-pop");
        assert_ne!(blob, Vec::<u8>::new());
        assert_eq!(host.transcript_seal("wacc-pop"), Vec::<u8>::new());
        assert!(
            host.transcript_open("wacc-pop", &blob).is_ok(),
            "the recorded seal still pairs after a rejected second seal"
        );

        // an empty blob does not pair with the recorded seal
        assert_eq!(
            host.transcript_open("wacc-pop", &[]),
            Err(HOST_REASON_UNPAIRED.to_string())
        );

        // a recorded seal outlives a same-name re-init: the re-init resets
        // the trace, and the namespace's pairing target stays its last seal
        assert_eq!(
            host.transcript_append("wacc-pop", STEP_LABELS[0], b""),
            VerifyResult::Valid
        );
        let stale = host.transcript_seal("wacc-pop");
        assert_ne!(stale, Vec::<u8>::new());
        host.transcript_init("wacc-pop");
        assert!(
            host.transcript_open("wacc-pop", &stale).is_ok(),
            "the recorded seal outlives a same-name re-init"
        );
    }

    // -- the evidence operations ------------------------------------------

    #[test]
    fn test_evidence_decode_reports_the_kind() {
        let host = host();
        let (evidence, _) = publication();
        assert_eq!(
            host.evidence_decode(&evidence),
            Ok(ProofRole::KeyPublication)
        );
        // junk decodes nowhere
        assert!(host.evidence_decode(b"junk").is_err());
    }

    #[test]
    fn test_evidence_gate_and_binding_ops() {
        let host = host();
        let (evidence, update) = publication();

        // the gate runs the statement rules, the allowlist, and freshness
        assert_eq!(
            host.evidence_validate(&evidence, &update),
            VerifyResult::Valid
        );
        assert_eq!(
            host.evidence_check_freshness(&evidence, &update),
            VerifyResult::Valid
        );

        // the binding checks compare the claims against the record
        assert_eq!(
            host.evidence_check_path(&evidence, &update),
            VerifyResult::Valid
        );
        assert_eq!(
            host.evidence_check_key(&evidence, &update),
            VerifyResult::Valid
        );

        // a tampered position fails the freshness gate
        let mut foreign = update.clone();
        foreign.seqno += 1;
        assert!(host.evidence_validate(&evidence, &foreign).is_invalid());
        assert!(
            host.evidence_check_freshness(&evidence, &foreign)
                .is_invalid()
        );
    }

    #[test]
    fn test_evidence_check_path_and_key_reject_foreign_records() {
        let host = host();
        let (evidence, update) = publication();

        let mut foreign = update.clone();
        foreign.published_path = "another/path".to_string();
        assert!(host.evidence_check_path(&evidence, &foreign).is_invalid());

        let (_, other) = ed25519_keypair();
        let mut foreign = update.clone();
        foreign.published_key = Vec::from(other);
        assert!(host.evidence_check_key(&evidence, &foreign).is_invalid());
    }

    #[test]
    fn test_evidence_step_values_carry_the_labeled_steps() {
        let host = host();
        let (evidence, _) = publication();
        let steps = host.evidence_step_values(&evidence).unwrap();
        // the ml-dsa family carries the fourteen base steps alone
        assert_eq!(steps.len(), STEP_LABELS.len());
        for (step, label) in steps.iter().zip(STEP_LABELS) {
            assert_eq!(step.label, label);
        }

        // the xeddsa family carries the two specialization steps behind the
        // base steps
        let position = position();
        let secret = multi_key::Builder::new(Codec::X25519Priv)
            .with_key_bytes(&[0x08u8; 32])
            .try_build()
            .unwrap();
        let pop = crate::create_key_publication_pop(
            &secret,
            "xeddsa-x25519-v1",
            b"unit/published-path",
            &position,
        )
        .unwrap();
        let steps = host.evidence_step_values(&Vec::from(pop.proof)).unwrap();
        assert_eq!(steps.len(), STEP_LABELS.len() + SPECIALIZATION_LABELS.len());
        assert_eq!(&steps[STEP_LABELS.len()].label, SPECIALIZATION_LABELS[0]);
        assert_eq!(
            &steps[STEP_LABELS.len() + 1].label,
            SPECIALIZATION_LABELS[1]
        );
    }

    // -- the check-sig cross-check ----------------------------------------

    #[test]
    fn test_check_sig_cross_checks_and_verifies() {
        let fresh = host();
        let mut host = host();
        let (evidence, update) = publication();
        host.transcript_init("wacc-pop");
        trace(&mut host, &evidence);

        // the lock script re-traced and derives the challenge
        let challenge = host.transcript_challenge("wacc-pop", verifier::SIGN_MESSAGE_LABEL, 32);
        assert_ne!(challenge, Vec::<u8>::new());

        // the script's challenge is the one the pipeline derives, and the
        // host verifies the signature over it
        assert_eq!(
            host.check_sig(&evidence, &update, &challenge),
            VerifyResult::Valid
        );

        // a challenge that does not pair with the namespace fails
        assert!(host.check_sig(&evidence, &update, &[0u8; 32]).is_invalid());

        // no namespace carries the squeeze, so no challenge pairs
        assert!(fresh.check_sig(&evidence, &update, &challenge).is_invalid());
    }

    #[test]
    fn test_check_sig_rejects_a_wrong_length_challenge() {
        let mut host = host();
        let (evidence, update) = publication();
        host.transcript_init("wacc-pop");
        trace(&mut host, &evidence);
        // a squeeze past the challenge pairing shape: the namespace derives
        // a 16-byte challenge whose bytes never pair a 32-byte check
        let short = host.transcript_challenge("wacc-pop", b"other-label", 16);
        assert_eq!(short.len(), 16);
        assert!(host.check_sig(&evidence, &update, &short).is_invalid());
    }

    // -- the check-evidence verdict pair -----------------------------------

    #[test]
    fn test_check_evidence_backs_a_traced_evidence() {
        let mut host = host();
        let (evidence, update) = publication();
        host.transcript_init("wacc-pop");
        trace(&mut host, &evidence);

        // the calling script re-traced the statement and squeezed its
        // pairing challenge: the backed verdict consumes no check
        let challenge = host.transcript_challenge("wacc-pop", verifier::SIGN_MESSAGE_LABEL, 32);
        assert_eq!(challenge.len(), 32);
        assert_eq!(host.check_evidence(&evidence, &update), VerifyResult::Valid);
        assert_eq!(host.checks, 0);
    }

    #[test]
    fn test_check_evidence_rejects_foreign_records() {
        let mut host = host();
        let (evidence, update) = publication();

        // a foreign record value rejects before any check and consumes none
        let mut foreign = update.clone();
        foreign.log_vlad = b"another vlad".to_vec();
        assert_eq!(
            host.check_evidence(&evidence, &foreign),
            VerifyResult::Invalid(HOST_REASON_RECORD_VLAD.to_string())
        );
        assert_eq!(host.checks, 0);

        let mut foreign = update.clone();
        foreign.update_content = b"another content".to_vec();
        assert_eq!(
            host.check_evidence(&evidence, &foreign),
            VerifyResult::Invalid(HOST_REASON_RECORD_CONTENT.to_string())
        );
        assert_eq!(host.checks, 0);
    }

    #[test]
    fn test_check_evidence_fails_the_undeclared_slots_closed() {
        let mut host = host();
        let (_, update) = publication();

        // an empty feed over a declared declaration is the declared slot
        // whose entry carries no blob: a failed check that consumes one
        assert_eq!(
            host.check_evidence(b"", &update),
            VerifyResult::Invalid(HOST_REASON_EMPTY_SLOT.to_string())
        );
        assert_eq!(host.checks, 1);

        // a blob that decodes to no container is undeclared evidence, and
        // it consumes no count
        assert_eq!(
            host.check_evidence(b"junk", &update),
            VerifyResult::Invalid(HOST_REASON_NO_DECODE.to_string())
        );
        assert_eq!(host.checks, 1);

        // a decoded container that no declared slot admits fails closed
        // the same way, and it also consumes no count
        let (secret, _) = ml_dsa_65_keypair();
        let authorization =
            crate::create_authorization_pop(&secret, "ml-dsa-65-v1", &position()).unwrap();
        assert_eq!(
            host.check_evidence(&Vec::from(authorization.proof), &update),
            VerifyResult::Invalid(HOST_REASON_UNDECLARED.to_string())
        );
        assert_eq!(host.checks, 1);
    }

    #[test]
    fn test_check_evidence_reports_a_false_verdict() {
        let mut host = host();
        let (evidence, update) = publication();

        // the namespace pairs no challenge until the script squeezes one:
        // a verified evidence whose challenge cannot pair is a false
        // verdict, which consumes one from the count
        assert_eq!(
            host.check_evidence(&evidence, &update),
            VerifyResult::Invalid(HOST_REASON_CHALLENGE.to_string())
        );
        assert_eq!(host.checks, 1);

        // a foreign position fails the native pipeline, which is also a
        // false verdict and consumes one
        let mut foreign = update.clone();
        foreign.seqno += 1;
        assert!(host.check_evidence(&evidence, &foreign).is_invalid());
        assert_eq!(host.checks, 2);
    }

    #[test]
    fn test_check_evidence_bounds_the_run_check_count() {
        let mut host = host();
        let (evidence, update) = publication();
        // every empty slot feed is a failed check, and the count bounds them
        for _ in 0..CHECK_FAIL_CAP {
            assert_eq!(
                host.check_evidence(b"", &update),
                VerifyResult::Invalid(HOST_REASON_EMPTY_SLOT.to_string())
            );
        }
        // past the limit every consumed conclusion carries the bound reason
        assert_eq!(
            host.check_evidence(b"", &update),
            VerifyResult::Invalid("maximum check count exceeded".to_string())
        );

        // a conclusion that consumes no count keeps its own reason past the
        // limit: the undeclared and no-decode feeds, and the record guard
        assert_eq!(
            host.check_evidence(b"junk", &update),
            VerifyResult::Invalid(HOST_REASON_NO_DECODE.to_string())
        );
        let (secret, _) = ml_dsa_65_keypair();
        let authorization =
            crate::create_authorization_pop(&secret, "ml-dsa-65-v1", &position()).unwrap();
        assert_eq!(
            host.check_evidence(&Vec::from(authorization.proof), &update),
            VerifyResult::Invalid(HOST_REASON_UNDECLARED.to_string())
        );
        let mut foreign = update.clone();
        foreign.log_vlad = b"another vlad".to_vec();
        assert_eq!(
            host.check_evidence(&evidence, &foreign),
            VerifyResult::Invalid(HOST_REASON_RECORD_VLAD.to_string())
        );

        // a backed verdict past the limit fails like every other check, and
        // a false verdict past the limit carries the bound reason too
        host.transcript_init("wacc-pop");
        trace(&mut host, &evidence);
        let _ = host.transcript_challenge("wacc-pop", verifier::SIGN_MESSAGE_LABEL, 32);
        assert_eq!(
            host.check_evidence(&evidence, &update),
            VerifyResult::Invalid("maximum check count exceeded".to_string())
        );
    }

    // -- the update-position conversion -----------------------------------

    #[test]
    fn test_update_position_builds_the_record() {
        let (_, update) = publication();
        let built = update_position(
            &update.subject,
            update.seqno,
            &update.prev_cid.encode_into(),
            &update.lipmaa_cid.encode_into(),
            &update.log_genesis_cid.encode_into(),
            update.entry_version,
            update.protocol_version,
            &update.published_key,
            &update.published_path,
            &update.log_vlad,
            &update.update_content,
        )
        .unwrap();
        assert_eq!(built, update);

        // a CID field that does not decode canonically rejects
        let err = update_position(
            &update.subject,
            update.seqno,
            b"junk",
            &update.lipmaa_cid.encode_into(),
            &update.log_genesis_cid.encode_into(),
            update.entry_version,
            update.protocol_version,
            &update.published_key,
            &update.published_path,
            &update.log_vlad,
            &update.update_content,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            Error::Multiproof(MultiproofError::InvalidAttribute(AttrId::PrevCid, _))
        ));

        // the other CID fields name their own attribute
        let err = update_position(
            &update.subject,
            update.seqno,
            &update.prev_cid.encode_into(),
            b"junk",
            &update.log_genesis_cid.encode_into(),
            update.entry_version,
            update.protocol_version,
            &update.published_key,
            &update.published_path,
            &update.log_vlad,
            &update.update_content,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            Error::Multiproof(MultiproofError::InvalidAttribute(AttrId::LipmaaCid, _))
        ));
        let err = update_position(
            &update.subject,
            update.seqno,
            &update.prev_cid.encode_into(),
            &update.lipmaa_cid.encode_into(),
            b"junk",
            update.entry_version,
            update.protocol_version,
            &update.published_key,
            &update.published_path,
            &update.log_vlad,
            &update.update_content,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            Error::Multiproof(MultiproofError::InvalidAttribute(AttrId::GenesisCid, _))
        ));

        // a CID field that decodes with trailing bytes rejects the same way
        let mut padded = update.prev_cid.encode_into();
        padded.push(0x00);
        let err = update_position(
            &update.subject,
            update.seqno,
            &padded,
            &update.lipmaa_cid.encode_into(),
            &update.log_genesis_cid.encode_into(),
            update.entry_version,
            update.protocol_version,
            &update.published_key,
            &update.published_path,
            &update.log_vlad,
            &update.update_content,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            Error::Multiproof(MultiproofError::InvalidAttribute(AttrId::PrevCid, _))
        ));
    }

    // -- the registry operations ------------------------------------------

    #[test]
    fn test_registry_ops_mirror_the_registry() {
        let host = host();
        assert_ne!(host.pq_only_codecs(), Vec::<u64>::new());
        assert_ne!(host.kem_pop_codecs(), Vec::<u64>::new());
        let rows = host.scheme_suite_registry();
        assert_eq!(rows.len(), crate::registry::SCHEME_SUITES.len());
        for ((code, suite, active, class, one_time), row) in
            rows.iter().zip(&crate::registry::SCHEME_SUITES)
        {
            assert_eq!(*code, u64::from(row.key_codec));
            assert_eq!(suite, &row.suite.to_string());
            assert_eq!(
                *active,
                match row.status {
                    crate::registry::SuiteStatus::Active => 1,
                    crate::registry::SuiteStatus::GatePending => 0,
                }
            );
            assert_eq!(*class, row.class.wire());
            assert_eq!(*one_time, row.one_time.wire());
        }
    }

    // -- the proof-role raw mapping ---------------------------------------

    #[test]
    fn test_evidence_decode_maps_the_raw_ids() {
        // the raw wire ids keep their protocol meaning; a site-local raw id
        // reports itself
        let mut host = host();
        host.transcript_init("wacc-pop");
        // an authorization-kind evidence decodes as the authorization role
        let (secret, public) = ml_dsa_65_keypair();
        let pop = crate::create_authorization_pop(&secret, "ml-dsa-65-v1", &position()).unwrap();
        assert_eq!(
            host.evidence_decode(&Vec::from(pop.proof)),
            Ok(ProofRole::Authorization)
        );

        // the statement builder writes the kind through the proof-role
        // attribute: a site-local raw id decodes as a site-local role
        let statement = Builder::new(Codec::MlDsa65Msig)
            .with_proof_data(&[0u8; 8])
            .with_proof_role(crate::ROLE_SITE_LOCAL_BASE)
            .with_role_name("host unit role")
            .with_key_algorithm(Codec::MlDsa65Pub)
            .with_public_key(&Vec::from(public.clone()))
            .with_freshness(&position().derive_freshness().unwrap())
            .with_scheme_suite("ml-dsa-65-v1")
            .with_transcript_mode(TranscriptMode::ACTIVE)
            .try_build()
            .unwrap();
        assert_eq!(
            host.evidence_decode(&Vec::from(statement)),
            Ok(ProofRole::SiteLocal(crate::ROLE_SITE_LOCAL_BASE))
        );
    }
}
