// SPDX-License-Identifier: Apache-2.0

//! The run-context host backend of the paired verification runs.
//!
//! Every run — the prover stage and the verifier stage of a paired
//! verification — executes against one [`ScriptContext`]: the module
//! implements the program runs and their checks natively over the shared
//! step functions of `src/verifier.rs` and `src/xeddsa.rs`. The two-stage
//! handoff carries the deposit table only: the prover run resolves its
//! `push` data ids over the run context and records the table, and the
//! verifier run's `open` loads the table fail-closed as its first
//! instruction. No run holds secret key material, and every operation
//! that checks fails closed.
//!
//! ## The operation groups
//!
//! - The program-run pair [`ScriptContext::run_prover_program`] and
//!   [`ScriptContext::run_verifier_program`]: the prover run executes the
//!   program's push instructions and returns the deposit table in its
//!   [`ProverOutcome`]; the verifier run opens the table, re-traces its
//!   program's absorb list, squeezes its challenges, and runs its checks —
//!   the binding checks, the signature checks over the run's pushed
//!   material, the family verification, the zoo checks
//!   [`Instruction::CheckCombinedSignature`] and
//!   [`Instruction::CheckDetachedSignature`], and the [`Instruction::And`]
//!   and [`Instruction::Or`] verdicts. The [`SuppliedValues`] carry the
//!   caller's byte material, and the zoo pushes resolve the VLAD signature
//!   the caller supplies to [`ScriptContext::with_vlad_signature`].
//! - [`ScriptContext::recorded_squeeze`]: the label and bytes of the
//!   verifier run's last recorded squeeze, the challenge the caller hands
//!   back to the pipeline's family verification.
//! - The three registry operations [`ScriptContext::pq_only_codecs`],
//!   [`ScriptContext::kem_pop_codecs`], and
//!   [`ScriptContext::scheme_suite_registry`]: the scheme-suite registry's
//!   read surface.
//!
//! ## The record guard
//!
//! The caller of a run supplies every field of the
//! `update-position` record before the run starts, and the caller passes
//! the record to the run unchanged. Two fields are
//! host-owned: `log_vlad` and `update_content`, the pending entry's log
//! VLAD canonical bytes and proposal content bytes the composing host
//! derives per the Provenance Logs Specification. The context carries its
//! own composed copies, and every check of a program run
//! — [`ScriptContext::run_check_freshness`],
//! [`ScriptContext::run_check_path`],
//! [`ScriptContext::run_check_key`], [`ScriptContext::run_check_signature`],
//! and the zoo checks — applies the
//! record guard first: a record whose copies differ rejects before any
//! check runs.
//!
//! The record's values also enter the freshness derivation: the derivation
//! of `src/freshness.rs` in its version 3 frames them as its two appended
//! inputs, so the evidence's freshness attribute binds them the same way a
//! re-trace binds every statement fact.
//!
//! ## The pushed material and the check count
//!
//! The verifier-side zoo pushes carry the run's byte material into the
//! pushed-value ledger, and every material-consuming check —
//! [`ScriptContext::run_check_signature`] and the two zoo checks —
//! consumes its value first-unconsumed in push order. A failed check
//! returns its consumed value to the ledger: the value rides unconsumed
//! again, so a check that follows, the other referenced check of an
//! [`Instruction::Or`] verdict included, consumes the same material. The
//! run's check count rises once per failed check, and a succeeded
//! [`Instruction::Or`] or [`Instruction::And`] verdict reports the
//! declared check position of its succeeded check — the count of the
//! checks that failed before it, the value the winner rules compare.
//!
//! ## The namespace binding and the deposit handoff
//!
//! One context hosts one namespace. Every program run binds the namespace
//! name at its start: the bind gives the run a fresh live transcript over
//! the domain, clears the recorded challenge slots, and clears the
//! verifier-side pushed values, and it never carries a run state across
//! runs. A mismatched name rejects, and a failed bind absorbs nothing.
//!
//! The prover run's completion records the deposit table under the
//! namespace: the table replaces whatever the namespace recorded, so a prover
//! run that fails mid-way leaves no table at all. The verifier run's
//! [`Instruction::Open`] copies the recorded table into the run's
//! resolution context — an open against a namespace that carries no table
//! rejects fail-closed — and a later verifier run of the same namespace
//! opens the same table again, the clone semantics the lock flows of the
//! Provenance Logs Specification run under.
//!
//! The namespace records the last challenge the verifier run derived for
//! the checks' pairing: [`Instruction::CheckSignature`] accepts only a
//! challenge the run itself recorded, and a check whose label names no
//! recorded squeeze rejects.
//!
//! ## The fail-closed bounds
//!
//! Every operation that accepts program-supplied data enforces its cap
//! before it does work, and a capped call does nothing:
//!
//! - [`host::LABEL_CAP`], [`host::SCRIPT_ABSORB_CAP`], and
//!   [`host::SCRIPT_CHALLENGE_CAP`]
//!   carry the relay harness's bounds, so the relay retirement loses no
//!   bound;
//! - [`host::CHECK_FAIL_CAP`] bounds the run's consumed check count;
//! [`host::TRANSCRIPT_NAME_CAP`] bounds the namespace name.
//!
//! Every failed check consumes one from [`host::CHECK_FAIL_CAP`], and past
//! the limit every check fails, a passing check included.
//!
//! # Examples
//!
//! The paired runs of a key publication: the prover run records its
//! deposit table, and the verifier run opens it, re-traces the statement
//! history, and derives the same challenge the proof signs.
//!
//! ```
//! use multi_codec::Codec;
//! use multi_key::Builder as MultikeyBuilder;
//! use multi_proof::freshness::PositionContext;
//! use multi_proof::host::{ScriptContext, SuppliedValues, update_position};
//! use multi_proof::role::null_link;
//! use multi_proof::{create_key_publication_pop, verifier};
//! use multi_transcript::{Instruction, Program, ProgramRole};
//!
//! // the caller's proposed update event: the position record the run
//! // surface carries
//! let secret = MultikeyBuilder::new(Codec::MlDsa65Priv)
//!     .with_key_bytes(&[0x07u8; 32])
//!     .try_build()
//!     .unwrap();
//! let position = PositionContext {
//!     log_genesis_link: null_link(),
//!     prev_link: null_link(),
//!     seqno: 42,
//!     lipmaa_link: null_link(),
//!     entry_version: 1,
//!     protocol_version: 1,
//!     subject: b"doc-subject".to_vec(),
//!     log_vlad: b"doc-log-vlad".to_vec(),
//!     update_content: b"doc-proposal-content".to_vec(),
//! };
//! let pop = create_key_publication_pop(&secret, "ml-dsa-65-v1", b"doc/path", &position)
//!     .unwrap();
//! let prev_link = Vec::from(&position.prev_link);
//! let lipmaa_link = Vec::from(&position.lipmaa_link);
//! let log_genesis_link = Vec::from(&position.log_genesis_link);
//! let update = update_position(
//!     &position.subject,
//!     position.seqno,
//!     &prev_link,
//!     &lipmaa_link,
//!     &log_genesis_link,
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
//!
//! // one context hosts both stages of the paired run: the site supplies
//! // the host-owned record values
//! let mut host = ScriptContext::new(
//!     Default::default(),
//!     Default::default(),
//!     "run/".to_string(),
//!     position.log_vlad.clone(),
//!     position.update_content.clone(),
//! );
//!
//! // the prover stage: the push-only program records the deposit table
//! let prover = Program::new(
//!     ProgramRole::Prover,
//!     vec![Instruction::Push {
//!         data_id: b"doc-note".to_vec(),
//!     }],
//! )
//! .unwrap();
//! let mut supplied = SuppliedValues::new();
//! supplied.insert(b"doc-note".to_vec(), b"a publication note".to_vec());
//! let outcome = host
//!     .run_prover_program("run-pair", &prover, None, None, &supplied)
//!     .unwrap();
//! assert_eq!(outcome.deposits.len(), 1);
//!
//! // the verifier stage: open the table, trace the statement history,
//! // and derive the same `sign-message` challenge the proof signs
//! let verifier_program = Program::new(
//!     ProgramRole::Verifier,
//!     vec![
//!         Instruction::Open,
//!         Instruction::Absorb {
//!             data_id: b"protocol".to_vec(),
//!         },
//!         Instruction::Absorb {
//!             data_id: b"version".to_vec(),
//!         },
//!         Instruction::Absorb {
//!             data_id: b"sponge-mode".to_vec(),
//!         },
//!         Instruction::Challenge {
//!             label: verifier::SIGN_MESSAGE_LABEL.to_vec(),
//!             out_len: 32,
//!         },
//!     ],
//! )
//! .unwrap();
//! host.run_verifier_program(
//!     "run-pair",
//!     &verifier_program,
//!     Some(&pop.proof),
//!     &update,
//!     &SuppliedValues::new(),
//!     None,
//!     None,
//! )
//! .unwrap();
//! let (label, challenge) = host.recorded_squeeze().unwrap();
//! assert_eq!(label, verifier::SIGN_MESSAGE_LABEL);
//! assert_eq!(challenge.len(), 32);
//! ```

use crate::freshness;
use crate::transcript::DOMAIN;
use crate::update::UpdateContext;
use crate::verifier::SignStateGuard;
use crate::{AttrId, Error, Family, Multiproof, verifier};
use multi_hash::Multihash;
use multi_key::Multikey;
use multi_sig::Multisig;
use multi_sponge::Multisponge;
use multi_trait::TryDecodeFrom as _;
use multi_transcript::{Instruction, MAX_INSTRUCTIONS, MAX_VALUE_LEN, Program, ProgramRole};
use multi_util::Varuint;
use std::collections::BTreeMap;

/// the cap of a script-supplied transcript label
///
/// A label the host cannot bound rejects instead of absorbing unbounded
/// host work; the value is the relay harness's label cap, carried so the
/// relay retirement loses no bound.
pub const LABEL_CAP: usize = 128;

/// the cap of a single absorb or pushed value, in place of unbounded
/// host-owned memory
pub const SCRIPT_ABSORB_CAP: usize = 1 << 20;

/// the cap of a single challenge squeeze
pub const SCRIPT_CHALLENGE_CAP: u32 = 1 << 10;

/// the cap of the namespace name a run binds
///
/// The name is a short, caller-chosen tag; the host stores one name per
/// run.
pub const TRANSCRIPT_NAME_CAP: usize = 128;

/// the cap of failed check operations
///
/// A failed check consumes one from the count, and past the limit every
/// check fails, a passing check included.
pub const CHECK_FAIL_CAP: usize = 256;

/// the run reason of a namespace the run has not bound
const HOST_REASON_NOT_BOUND: &str = "the namespace is not bound to this run";

/// the run reason of a challenge that does not pair
const HOST_REASON_CHALLENGE: &str = "the challenge does not pair with the named transcript";

/// the run reason of a record whose log VLAD differs from the host's
const HOST_REASON_RECORD_VLAD: &str = "the record's log vlad does not match the host's own";

/// the run reason of a record whose proposal content differs from the
/// host's
const HOST_REASON_RECORD_CONTENT: &str =
    "the record's update content does not match the host's own";

/// the run reason of a data id the executor resolves to no value over
/// the value classes
const HOST_REASON_NO_DATA: &str = "the executor resolves no value for the data id";

/// the run reason of a verifier run whose open finds no deposit table
const HOST_REASON_NO_DEPOSIT: &str = "the namespace carries no deposit table";

/// the run reason of a verifier run that does not open the deposit table
/// as its first instruction
const HOST_REASON_OPEN_ORDER: &str =
    "the run does not open the deposit table as its first instruction";

/// the run reason of the `and` verdict composing a failed check
const HOST_REASON_AND: &str = "the and verdict composes a check that failed";

/// the run reason of the `or` verdict composing no succeeded check
const HOST_REASON_OR: &str = "the or verdict composes no check that succeeded";

/// the run reason of a check that consumes no pushed value of its kind
const HOST_REASON_NO_PUSHED: &str = "the run carries no pushed value the check consumes";

/// the run reason of a pushed value that does not carry the expected type
const HOST_REASON_PUSHED_TYPE: &str = "the pushed value does not carry the expected type";

/// the run reason of a combined check whose run carries no canonical
/// verifier container
const HOST_REASON_NO_CONTAINER: &str = "the run carries no canonical verifier container";

/// the run reason of a resolved key material that decodes to no key
const HOST_REASON_KEY_DECODE: &str = "the resolved key material decodes to no key";

/// the run reason of a push that finds no VLAD signature in the run context
const HOST_REASON_NO_VLAD: &str = "the run context carries no VLAD signature";

/// the run reason of a program whose role disagrees with the run
const HOST_REASON_SIDE: &str = "the program runs on the other side of the handoff";

/// the run reason of a challenge spec or squeeze outside the caps
const HOST_REASON_CHALLENGE_CAP: &str = "the challenge exceeds its host bound";

/// the run reason of a pushed-value state outside its cap
const HOST_REASON_PUSH_CAP: &str = "the pushed values exceed the run state's cap";

/// the run reason of a check whose run carries no evidence container
const HOST_REASON_NO_EVIDENCE: &str = "the run carries no evidence container";

/// the run reason of a family id the evidence does not carry
const HOST_REASON_FAMILY: &str = "the evidence carries another proof family";
/// the run reason of a build whose feature set carries no engine rule
/// for the requested family
#[cfg(not(feature = "mpcith"))]
const HOST_REASON_NO_ENGINE: &str = "the build carries no engine for the family";

/// the run reason of material ids that do not bind the evidence's key
/// material
const HOST_REASON_MATERIAL: &str = "the family material does not bind the evidence's key material";
/// the run reason of a family material that decodes to no circuit steps
#[cfg(feature = "mpcith")]
const HOST_REASON_STEPS: &str = "the family material decodes to no circuit steps";

/// the run reason of a resolved state key that matches no declared
/// public-input pin
const HOST_REASON_PIN: &str = "the resolved state key matches no declared public-input pin";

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

/// one id-keyed value deposit of a prover run's deposit table
///
/// A deposit is one `(data id, value)` pair: the prover run's `push`
/// instruction resolves the id and deposits the pair, and the verifier
/// run's data-id resolution reads the value for the same id after its
/// `open` instruction loads the table.
pub type Deposit = (Vec<u8>, Vec<u8>);

/// the state of the run's one namespace slot
enum TranscriptSlot {
    /// the live transcript the run derives its challenges over
    Live {
        /// the sponge state the run appends its absorb labels over
        transcript: Box<Multisponge>,
    },
    /// the namespace carries no live transcript: no run is in flight
    Unbound,
}

/// one value a verifier run's zoo push instruction carried
struct PushedValue {
    /// the pushed bytes
    value: Vec<u8>,
    /// the kind the push instruction bound the value as
    kind: PushedKind,
    /// whether a check consumed the value
    consumed: bool,
}

/// the kind a zoo push instruction bound its value as
enum PushedKind {
    /// a `push-data` or `push-proof` value that carries to-be-verified data
    Data,
    /// a `push-proof` value whose payload decodes as one `Multisig`
    Multisig,
    /// the combined VLAD signature a `push-vlad-signature` carried
    VladSignature,
}

/// the run state one namespace carries across its paired runs
///
/// One run binds one namespace: every program run gives the namespace a
/// fresh live transcript and clears the recorded challenge slots and the
/// pushed values, and the run's completion records its outputs. The
/// deposit table is the only state the two runs exchange: the prover run
/// records [`ScriptRun::deposits`] at its completion, and the verifier
/// run's `open` copies the table into [`ScriptRun::deposited`] for the
/// run's data-id resolution.
struct ScriptRun {
    /// the namespace name the run's first bind set
    bound: Option<String>,
    /// the bound namespace's transcript state
    state: TranscriptSlot,
    /// the last challenge the namespace's runs derived
    challenge: Option<Vec<u8>>,
    /// the label the last recorded squeeze derives under
    challenge_label: Option<Vec<u8>>,
    /// the deposit table the namespace's last completed prover run recorded
    deposits: Option<Vec<Deposit>>,
    /// the deposited values the run's open copied from the recorded table
    deposited: Vec<Deposit>,
    /// the values the run's zoo push instructions carried, in push order
    pushed_values: Vec<PushedValue>,
}

impl ScriptRun {
    /// the fresh run state: nothing bound, nothing recorded
    const fn new() -> Self {
        Self {
            bound: None,
            state: TranscriptSlot::Unbound,
            challenge: None,
            challenge_label: None,
            deposits: None,
            deposited: Vec::new(),
            pushed_values: Vec::new(),
        }
    }
}

/// the outcome of a prover program run
///
/// The outcome carries the deposit table the run recorded under its
/// namespace: the table of `(data id, value)` pairs the run's `push`
/// instructions deposited, and the only state the paired verifier run
/// consumes. A prover program pushes nothing for an empty table, and an
/// empty table is a valid table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProverOutcome {
    /// the deposit table the run recorded, in push order
    pub deposits: Vec<Deposit>,
}

/// the caller's supplied byte material the executor resolves data ids
/// against
///
/// The run context's fifth resolution class: byte material such as content
/// hashes the run's caller supplies, keyed by the opaque data id the
/// program carries.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SuppliedValues {
    /// the supplied values, keyed by data id
    values: BTreeMap<Vec<u8>, Vec<u8>>,
}

impl SuppliedValues {
    /// the empty supplied values
    #[must_use]
    pub const fn new() -> Self {
        Self {
            values: BTreeMap::new(),
        }
    }

    /// supply one value under one data id
    pub fn insert(&mut self, id: Vec<u8>, value: Vec<u8>) {
        self.values.insert(id, value);
    }

    /// the supplied value of one data id
    #[must_use]
    pub fn get(&self, id: &[u8]) -> Option<&[u8]> {
        self.values.get(id).map(Vec::as_slice)
    }
}

/// the update record's position fields the executor resolves over
///
/// The id of a position field is the record field's name as UTF-8 octets:
/// the link fields carry the canonical multihash encodings the record
/// surface compares, the count and version fields carry the canonical
/// varuint encodings, and the byte fields carry their record values. A
/// name no record field carries serves no position resolution.
pub(crate) fn resolve_position_field(position: &UpdateContext, id: &[u8]) -> Option<Vec<u8>> {
    let name = std::str::from_utf8(id).ok()?;
    let value = match name {
        "subject" => position.subject.clone(),
        "seqno" => Vec::from(Varuint(position.seqno)),
        "prev-link" => Vec::from(&position.prev_link),
        "lipmaa-link" => Vec::from(&position.lipmaa_link),
        "log-genesis-link" => Vec::from(&position.log_genesis_link),
        "entry-version" => Vec::from(Varuint(position.entry_version)),
        "protocol-version" => Vec::from(Varuint(position.protocol_version)),
        "published-key" => position.published_key.clone(),
        "published-path" => position.published_path.as_bytes().to_vec(),
        "log-vlad" => position.log_vlad.clone(),
        "update-content" => position.update_content.clone(),
        _ => return None,
    };
    Some(value)
}

/// a key-value pair value the run context resolves key-value paths over
///
/// The bin form carries bytes and the str form carries text. The kinds are
/// part of the values the resolver serves: the payload of a resolved value
/// is the bytes form as-is or the text form as UTF-8 octets.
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

/// the host context of the paired program runs
///
/// One context hosts one paired run: the caller installs its current
/// and proposed key-value pairs, the run binds one namespace, the runs
/// execute their programs against the caller's position record, and every
/// check fails closed. The context carries the two host-owned record
/// values — `log_vlad` and `update_content`, which the composing host
/// derives from its pending entry.
///
/// Every check of a program run applies the record guard first: a position
/// record whose host-owned values differ from the context's own composed
/// copies rejects before any check runs.
///
/// The run's check count rises once per failed check: the raw failed-check
/// count whose cap the check-count guard holds. The winner rules compare
/// the declared check position instead: the declared check position of the
/// run's closing verdict is the count of the checks that failed before the
/// succeeded check the composition reports. A failed check also returns
/// its consumed pushed value to the ledger, so a check that follows
/// consumes the same material.
pub struct ScriptContext {
    /// the key-value pairs of the current log state
    current: BTreeMap<String, KvpValue>,
    /// the key-value pairs of the proposed state update
    proposed: BTreeMap<String, KvpValue>,
    /// the branch prefix the run composes keys from
    context_path: String,
    /// the number of failed check operations so far
    checks: usize,
    /// the declared check position of the succeeded check of the run's
    /// closing verdict: the count of the checks that failed before it
    declared: usize,
    /// the run state across the paired runs
    run: ScriptRun,
    /// the combined VLAD signature the run context serves to
    /// `push-vlad-signature`: the container-internal identity commit the
    /// caller supplies for the lock flows that trace it
    vlad_signature: Option<Vec<u8>>,
    /// the canonical bytes of the log's VLAD identifier the composing host
    /// derived from its pending entry, and the record guard's host-owned
    /// comparison value for `log_vlad`
    log_vlad: Vec<u8>,
    /// the proposal content bytes the composing host derived from its
    /// pending entry, and the record guard's host-owned comparison value
    /// for `update_content`
    update_content: Vec<u8>,
}

impl ScriptContext {
    /// a host context over the caller's key-value pairs, branch prefix,
    /// and host-owned record values
    ///
    /// The current pairs name the committed state the run reads, the
    /// proposed pairs name the update's values, and the context path
    /// prefixes the key-value paths the resolver serves. The `log_vlad` and
    /// `update_content` values are the context's own composed record: the
    /// host derives both from its pending entry, and a caller-supplied
    /// position record whose values differ rejects before any check runs.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        current: BTreeMap<String, KvpValue>,
        proposed: BTreeMap<String, KvpValue>,
        context_path: String,
        log_vlad: Vec<u8>,
        update_content: Vec<u8>,
    ) -> Self {
        Self {
            current,
            proposed,
            context_path,
            checks: 0,
            declared: 0,
            run: ScriptRun::new(),
            vlad_signature: None,
            log_vlad,
            update_content,
        }
    }

    /// install the VLAD signature the run context serves
    ///
    /// A verifier run whose program carries [`Instruction::PushVladSignature`]
    /// pushes this signature, the log's combined VLAD commit whose embedded
    /// message the [`Instruction::CheckCombinedSignature`] of the same run
    /// binds to the executing container's canonical verifier-container
    /// bytes. A context that carries none fails the push fail-closed.
    pub fn with_vlad_signature(&mut self, signature: Vec<u8>) -> &mut Self {
        self.vlad_signature = Some(signature);
        self
    }

    /// the bound run's recorded squeeze
    ///
    /// The label and the bytes of the namespace's last squeeze: a
    /// verifier run records every challenge instruction's squeeze there,
    /// and a caller that runs a verifier program reads the recorded
    /// challenge out after the run to hand it to the pipeline's family
    /// verification.
    #[must_use]
    pub fn recorded_squeeze(&self) -> Option<(&[u8], &[u8])> {
        Some((
            self.run.challenge_label.as_deref()?,
            self.run.challenge.as_deref()?,
        ))
    }

    /// the position-record guard every check applies
    ///
    /// The host owns the record's `log_vlad` and `update_content` values: a
    /// caller-supplied record whose copies differ from the context's own
    /// composed values names the first differing field's reason, and the
    /// calling check rejects before any check runs.
    fn record_guard_mismatch(&self, position: &UpdateContext) -> Option<&'static str> {
        if position.log_vlad != self.log_vlad {
            return Some(HOST_REASON_RECORD_VLAD);
        }
        if position.update_content != self.update_content {
            return Some(HOST_REASON_RECORD_CONTENT);
        }
        None
    }

    /// conclude one check verdict of the run under the check-count cap
    ///
    /// A failed check consumes one from the check count, and past the cap
    /// every check fails, a passing check included, and the bounded count
    /// carries no further increment.
    fn conclude_check(&mut self, verdict: Result<(), String>) -> Result<(), String> {
        if self.checks >= CHECK_FAIL_CAP {
            return Err("maximum check count exceeded".to_string());
        }
        if verdict.is_err() {
            self.checks += 1;
        }
        verdict
    }

    /// bind the namespace for one program run
    ///
    /// Every run re-binds the namespace fresh: the bind gives the run a
    /// new live transcript over the domain, clears the recorded challenge
    /// slots and the verifier-side pushed values, and keeps nothing of the
    /// older run's in-flight state. The deposit table the namespace
    /// recorded stays: the table is the paired runs' only handoff, and a
    /// later verifier run opens the same table an earlier prover run
    /// recorded. A name the context has not bound sets the binding, and a
    /// different name rejects.
    fn bind_program_namespace(&mut self, name: &str) -> Result<(), String> {
        if name.len() > TRANSCRIPT_NAME_CAP {
            return Err(format!(
                "the namespace name exceeds its cap of {TRANSCRIPT_NAME_CAP}"
            ));
        }
        match self.run.bound.as_deref() {
            Some(bound) if bound != name => return Err(HOST_REASON_NOT_BOUND.to_string()),
            None => self.run.bound = Some(name.to_string()),
            Some(_) => {}
        }
        self.run.state = TranscriptSlot::Live {
            transcript: Box::new(Multisponge::new(DOMAIN)),
        };
        self.run.challenge = None;
        self.run.challenge_label = None;
        self.run.pushed_values.clear();
        self.run.deposited.clear();
        self.declared = 0;
        Ok(())
    }

    /// the index of a public-input data id
    ///
    /// The reserved id form is `public:<n>`: the literal prefix, the
    /// zero-based decimal index without a leading zero beyond a lone
    /// zero, and the closing angle bracket. An id outside the form serves
    /// no index.
    pub(crate) fn public_input_index(id: &[u8]) -> Option<usize> {
        let rest = id.strip_prefix(b"public:<")?;
        let index = rest.strip_suffix(b">")?;
        if index.is_empty() || (index.len() > 1 && index[0] == b'0') {
            return None;
        }
        if !index.iter().all(u8::is_ascii_digit) {
            return None;
        }
        std::str::from_utf8(index).ok()?.parse::<usize>().ok()
    }

    /// resolve one data id over the run context's resolution classes, in
    /// fail-closed class order
    ///
    /// The resolution classes of the statement protocol, in class order:
    /// the public-input class, where an id in the reserved `public:<n>`
    /// form resolves only over the program's public-input block and never
    /// falls through — an index past the block's table, and a value above
    /// the value cap the block values must keep, both reject — then the
    /// canonical statement classes over the evidence container, the update
    /// record's position fields, the key-value paths over the run's state
    /// pairs, the caller's supplied bytes, and the deposit table the run's
    /// open loaded. An id no class serves rejects the instruction.
    ///
    /// The key-value paths resolve over the state pairs' own keys: a bare
    /// id names the key under the context path prefix, and an id that
    /// carries the root separator — the `/locks/<n>`, `/proofs/<name>`,
    /// and `/entry/` data ids the Provenance Logs Specification defines —
    /// resolves without the prefix. A resolved public-input value stays
    /// uncapped for the canonical framings the container cap rules exempt
    /// and the absorb instruction caps itself; the block resolution keeps
    /// the 1 MiB value cap the program container states instead.
    fn resolve_data_id(
        &self,
        id: &[u8],
        block: &[Vec<u8>],
        evidence: Option<&Multiproof>,
        position: Option<&UpdateContext>,
        supplied: &SuppliedValues,
    ) -> Result<Vec<u8>, String> {
        // the public-input class: an id in the reserved form resolves only
        // here, and a resolution below its range fails closed
        if let Some(index) = Self::public_input_index(id) {
            let Some(value) = block.get(index) else {
                return Err(HOST_REASON_NO_DATA.to_string());
            };
            if value.len() > MAX_VALUE_LEN {
                return Err(format!(
                    "the public input exceeds its cap of {MAX_VALUE_LEN}"
                ));
            }
            return Ok(value.clone());
        }
        // the canonical statement classes over the evidence container; a
        // resolution error is the canonical class serving no value, which
        // falls through to the caller classes
        if let Some(multiproof) = evidence
            && let Ok(value) = crate::program::resolve(multiproof, id)
        {
            return Ok(value);
        }
        // the update record's position fields
        if let Some(value) = position.and_then(|position| resolve_position_field(position, id)) {
            return Ok(value);
        }
        // the key-value paths over the run's state pairs, the prefixed key
        // first and the root-separated key second, the current pairs before
        // the proposed ones
        if let Ok(key) = std::str::from_utf8(id) {
            let prefixed = format!("{}{key}", self.context_path);
            for pairs in [&self.current, &self.proposed] {
                if let Some(value) = pairs.get(&prefixed).or_else(|| pairs.get(key)) {
                    return Ok(value.payload().to_vec());
                }
            }
        }
        // the caller's supplied bytes
        if let Some(value) = supplied.get(id) {
            return Ok(value.to_vec());
        }
        // the deposited values the run's open copied, first deposit wins
        if let Some((_, value)) = self.run.deposited.iter().find(|(pushed, _)| pushed == id) {
            return Ok(value.clone());
        }
        Err(HOST_REASON_NO_DATA.to_string())
    }

    /// run a prover program against the run's resolvers
    ///
    /// The prover side carries the program's push instructions only: the
    /// run resolves every `push` data id over the run context's resolution
    /// classes and deposits the pair into the deposit table the namespace
    /// records at the run's completion. The run absorbs nothing and derives
    /// nothing — the deposit table is the only state the paired verifier
    /// run consumes — and a run that fails midway records no table at all.
    /// A program whose push list is empty is a valid run: it records the
    /// empty table.
    ///
    /// # Errors
    ///
    /// Carries a short ASCII reason: a namespace the run cannot bind, a
    /// program of the other role or a verifier-side instruction in a prover
    /// program, a data id the executor resolves to no value, and a pushed
    /// value or deposit count outside its host bound.
    pub fn run_prover_program(
        &mut self,
        name: &str,
        program: &Program,
        evidence: Option<&Multiproof>,
        position: Option<&UpdateContext>,
        supplied: &SuppliedValues,
    ) -> Result<ProverOutcome, String> {
        if program.role() != ProgramRole::Prover {
            return Err(HOST_REASON_SIDE.to_string());
        }
        self.bind_program_namespace(name)?;
        let mut deposits: Vec<Deposit> = Vec::new();
        for instruction in program.instructions() {
            let Instruction::Push { data_id } = instruction else {
                // every verifier-side instruction is prover-forbidden
                return Err(HOST_REASON_SIDE.to_string());
            };
            let value = self.resolve_data_id(data_id, &[], evidence, position, supplied)?;
            if value.len() > SCRIPT_ABSORB_CAP {
                return Err("the pushed value exceeds its host bound".to_string());
            }
            if deposits.len() >= MAX_INSTRUCTIONS {
                return Err(HOST_REASON_PUSH_CAP.to_string());
            }
            deposits.push((data_id.clone(), value));
        }
        self.run.deposits = Some(deposits.clone());
        Ok(ProverOutcome { deposits })
    }

    /// absorb one resolved value under one label over the live transcript
    ///
    /// The value cap of the absorb instruction applies, save for the two
    /// canonical framings the container cap rules exempt, and the live
    /// slot bound checks before the append. The program run carries no
    /// canonical order gate: the program is the order, and the verifier
    /// run traces the same list its challenges derive over.
    fn absorb_run_value(&mut self, label: &[u8], value: &[u8]) -> Result<(), String> {
        let framing = crate::program::RUN_VALUE_CAP_EXEMPT.contains(&label);
        if value.len() > SCRIPT_ABSORB_CAP && !framing {
            return Err("the script absorb exceeds its host bound".to_string());
        }
        let TranscriptSlot::Live { transcript, .. } = &mut self.run.state else {
            return Err("the run carries no live transcript to absorb".to_string());
        };
        transcript.append_label(label, value);
        Ok(())
    }

    /// squeeze one challenge over the live transcript and record it
    ///
    /// The label and squeeze caps of the challenge operation apply, and the
    /// squeeze records as the namespace's last one, so the run's signature
    /// checks pair against it.
    fn squeeze_run_challenge(&mut self, label: &[u8], out_len: usize) -> Result<Vec<u8>, String> {
        if label.len() > LABEL_CAP || out_len == 0 || out_len > SCRIPT_CHALLENGE_CAP as usize {
            return Err(HOST_REASON_CHALLENGE_CAP.to_string());
        }
        let TranscriptSlot::Live { transcript, .. } = &mut self.run.state else {
            return Err("the run carries no live transcript to squeeze".to_string());
        };
        let mut out = vec![0u8; out_len];
        // The sponge's own output cap sits above the host's out-length
        // cap, so this branch is unreachable at the host bounds; it stays
        // as the mapped defense for a cap change on either side.
        if transcript.challenge_bytes(label, &mut out).is_err() {
            return Err(HOST_REASON_CHALLENGE_CAP.to_string());
        }
        self.run.challenge = Some(out.clone());
        self.run.challenge_label = Some(label.to_vec());
        Ok(out)
    }

    /// run a verifier program against the run's resolvers
    ///
    /// The run's first instruction opens the deposit table the paired
    /// prover run recorded under the namespace: the open copies the table
    /// into the run's resolution context, and an open against a namespace
    /// that carries no table rejects fail-closed. The run then absorbs
    /// under its program order, squeezes the challenges it names, and
    /// executes its checks — the binding checks, the pushed-material
    /// signature checks, the family verification, the zoo pushes and
    /// checks, and the [`Instruction::And`] and [`Instruction::Or`]
    /// verdicts. The run keeps executing after a failed check; a
    /// succeeded `and` or `or` verdict masks the failures its referenced
    /// checks recorded, and the run's own rejections — an unresolvable
    /// data id, a failed push resolution, a verdict-type mismatch — end
    /// it immediately. The rejection reason of a run the verdicts reject
    /// is the first failure the verdicts left unmasked.
    ///
    /// The zoo pushes resolve over the same resolution classes the absorb
    /// instruction resolves, and the values they carry ride the ledger the
    /// checks consume first-unconsumed in push order. A failed check
    /// returns its consumed value to the ledger, so a referenced check of
    /// an `or` verdict can consume the same material. The run's check
    /// count rises once per failed check.
    ///
    /// The zoo signature checks resolve their key operand only over the
    /// program's public-input block: the combined check verifies the
    /// pushed VLAD commit's embedded message against the executing
    /// container's canonical verifier-container bytes, and the detached
    /// check verifies the pushed `Multisig` over the squeeze the run's own
    /// challenge instruction recorded.
    ///
    /// # Errors
    ///
    /// Carries a short ASCII reason: a namespace the run cannot bind, a
    /// program of the other role, a run that does not open the deposit
    /// table as its first instruction, an open against a namespace that
    /// carries no table, a data id the executor resolves to no value, a
    /// value or squeeze outside its host bound, any failing check's
    /// reason, and the `and` and `or` verdicts' rejections.
    #[allow(clippy::too_many_arguments)]
    pub fn run_verifier_program(
        &mut self,
        name: &str,
        program: &Program,
        evidence: Option<&Multiproof>,
        position: &UpdateContext,
        supplied: &SuppliedValues,
        container: Option<&[u8]>,
        guard: Option<&mut SignStateGuard>,
    ) -> Result<(), String> {
        if program.role() != ProgramRole::Verifier {
            return Err(HOST_REASON_SIDE.to_string());
        }
        // the open is the run's first instruction: the run loads the
        // deposit table before any instruction resolves over it
        match program.instructions().first() {
            Some(Instruction::Open) => {}
            _ => return Err(HOST_REASON_OPEN_ORDER.to_string()),
        }
        self.bind_program_namespace(name)?;
        let mut guard = guard;
        let block = program.public_inputs();
        let mut failed: Vec<(usize, String)> = Vec::new();
        let mut outcomes: Vec<Option<bool>> = program.instructions().iter().map(|_| None).collect();
        for (index, instruction) in program.instructions().iter().enumerate() {
            // an open past the first position is not the first instruction
            if index > 0 && matches!(instruction, Instruction::Open) {
                return Err(HOST_REASON_OPEN_ORDER.to_string());
            }
            match instruction {
                Instruction::Open => {
                    // the open copies the recorded table into the run's
                    // resolution context: a later verifier run of the same
                    // namespace opens the same table again
                    let Some(table) = self.run.deposits.clone() else {
                        return Err(HOST_REASON_NO_DEPOSIT.to_string());
                    };
                    self.run.deposited = table;
                }
                Instruction::Absorb { data_id } => {
                    let value =
                        self.resolve_data_id(data_id, block, evidence, Some(position), supplied)?;
                    self.absorb_run_value(data_id, &value)?;
                }
                Instruction::Challenge { label, out_len } => {
                    self.squeeze_run_challenge(label, *out_len)?;
                }
                Instruction::CheckFreshness => {
                    let verdict = self.conclude_check(self.run_check_freshness(evidence, position));
                    Self::record_verdict(index, &mut failed, &mut outcomes[index], &verdict);
                }
                Instruction::CheckPath => {
                    let verdict = self.conclude_check(self.run_check_path(evidence, position));
                    Self::record_verdict(index, &mut failed, &mut outcomes[index], &verdict);
                }
                Instruction::CheckKey => {
                    let verdict = self.conclude_check(self.run_check_key(evidence, position));
                    Self::record_verdict(index, &mut failed, &mut outcomes[index], &verdict);
                }
                Instruction::CheckSignature { key_id, label } => {
                    let verifier_verdict = self.run_check_signature(
                        key_id, label, block, evidence, position, supplied, &mut guard,
                    );
                    let verdict = self.conclude_check(verifier_verdict);
                    Self::record_verdict(index, &mut failed, &mut outcomes[index], &verdict);
                }
                Instruction::VerifyFamily {
                    family_id,
                    material_ids,
                } => {
                    if let Err(reason) = self.run_verify_family(
                        *family_id,
                        material_ids,
                        evidence,
                        position,
                        supplied,
                        &mut guard,
                    ) {
                        // the family verification is no compositional
                        // check: its failure carries into no verdict and
                        // rejects the run
                        failed.push((index, reason));
                    }
                }
                Instruction::And { first, second } => {
                    match Self::run_and_verdict(&outcomes, *first, *second) {
                        Ok(()) => {
                            Self::mask_verdict_failures(&mut failed, &[*first, *second]);
                            // both referenced checks succeeded: the declared
                            // check position counts no failed check
                            self.declared = 0;
                        }
                        Err(reason) => failed.push((index, reason)),
                    }
                }
                Instruction::Or { first, second } => {
                    match Self::run_or_verdict(&outcomes, *first, *second) {
                        Ok(()) => {
                            Self::mask_verdict_failures(&mut failed, &[*first, *second]);
                            // the declared check position of the succeeded
                            // check is the count of the checks that failed
                            // before it
                            let satisfied = if outcomes.get(*first).copied().flatten() == Some(true)
                            {
                                *first
                            } else {
                                *second
                            };
                            self.declared = (*first..satisfied)
                                .filter(|position| {
                                    outcomes.get(*position).copied().flatten() == Some(false)
                                })
                                .count();
                        }
                        Err(reason) => failed.push((index, reason)),
                    }
                }
                Instruction::PushData { path } => {
                    self.run_push_data(path, block, evidence, position, supplied)?;
                }
                Instruction::PushProof {
                    path,
                    expected_type,
                } => {
                    self.run_push_proof(path, expected_type, block, evidence, position, supplied)?;
                }
                Instruction::PushVladSignature => {
                    self.run_push_vlad_signature()?;
                }
                Instruction::CheckCombinedSignature { key_id } => {
                    let verdict_result =
                        self.run_check_combined_signature(key_id, block, container, &mut guard);
                    let verdict = self.conclude_check(verdict_result);
                    Self::record_verdict(index, &mut failed, &mut outcomes[index], &verdict);
                }
                Instruction::CheckDetachedSignature { key_id } => {
                    let verdict_result =
                        self.run_check_detached_signature(key_id, block, &mut guard);
                    let verdict = self.conclude_check(verdict_result);
                    Self::record_verdict(index, &mut failed, &mut outcomes[index], &verdict);
                }
                // every prover-side instruction is verifier-forbidden
                Instruction::Push { .. } => return Err(HOST_REASON_SIDE.to_string()),
            }
        }
        match failed.first() {
            None => Ok(()),
            Some((_, reason)) => Err(reason.clone()),
        }
    }

    /// mask one succeeded verdict's referenced check failures
    ///
    /// The verdict over succeeded referenced checks clears the failures
    /// the referenced checks recorded: a failed check consumes one from
    /// the run's check count and the run keeps executing, and the
    /// succeeded verdict composes the run's verdict over the positions it
    /// references, so a branch failure that the composition satisfied
    /// carries into no rejection.
    fn mask_verdict_failures(failed: &mut Vec<(usize, String)>, references: &[usize]) {
        failed.retain(|(position, _)| !references.contains(position));
    }

    /// record one check verdict against the run's outcomes and failure
    /// list
    ///
    /// The check operations record their verdict by instruction position
    /// for the `and` and `or` verdicts. A failed check consumes one from
    /// the run's check count and carries its reason into the failure list
    /// with the instruction position. A succeeded verdict masks the
    /// failures its referenced checks recorded
    /// ([`Self::mask_verdict_failures`]), and the run's rejection reason
    /// is the first failure the verdicts left unmasked.
    fn record_verdict(
        position: usize,
        failed: &mut Vec<(usize, String)>,
        outcome: &mut Option<bool>,
        verdict: &Result<(), String>,
    ) {
        match verdict {
            Ok(()) => *outcome = Some(true),
            Err(reason) => {
                *outcome = Some(false);
                failed.push((position, reason.clone()));
            }
        }
    }

    /// the `and` verdict over two referenced check positions
    ///
    /// The verdict succeeds only when both referenced positions carry a
    /// succeeded check of this run: an index past the run's instructions, a
    /// position that carries no check — a push instruction or the verdict
    /// itself — and a check that failed, all fail the verdict.
    fn run_and_verdict(
        outcomes: &[Option<bool>],
        first: usize,
        second: usize,
    ) -> Result<(), String> {
        let succeeded =
            |position: usize| outcomes.get(position).copied().flatten().unwrap_or(false);
        if succeeded(first) && succeeded(second) {
            Ok(())
        } else {
            Err(HOST_REASON_AND.to_string())
        }
    }

    /// the `or` verdict over two referenced check positions
    ///
    /// The verdict succeeds when either referenced position carries a
    /// succeeded check of this run: an index past the run's instructions, a
    /// position that carries no check — a push instruction or the verdict
    /// itself — and two checks that both failed, all fail the verdict. A
    /// referenced check that failed returned its consumed pushed value to
    /// the ledger, so the other referenced check can consume the same
    /// material.
    fn run_or_verdict(
        outcomes: &[Option<bool>],
        first: usize,
        second: usize,
    ) -> Result<(), String> {
        let succeeded =
            |position: usize| outcomes.get(position).copied().flatten().unwrap_or(false);
        if succeeded(first) || succeeded(second) {
            Ok(())
        } else {
            Err(HOST_REASON_OR.to_string())
        }
    }

    /// resolve the public-input key operand of a zoo check
    ///
    /// The zoo checks resolve their key operand only over the program's
    /// public-input block: an id outside the reserved form, an index the
    /// table does not carry, and material that decodes to no key, all fail
    /// the check.
    fn resolve_public_input_key(key_id: &[u8], block: &[Vec<u8>]) -> Result<Multikey, String> {
        let index =
            Self::public_input_index(key_id).ok_or_else(|| HOST_REASON_NO_DATA.to_string())?;
        let value = block
            .get(index)
            .ok_or_else(|| HOST_REASON_NO_DATA.to_string())?;
        Multikey::try_from(value.as_slice()).map_err(|_| HOST_REASON_KEY_DECODE.to_string())
    }

    /// carry one resolved value into the run's pushed-value ledger
    ///
    /// The pushed values keep the caller's byte material for the checks to
    /// consume, bounded like every other value the run resolves.
    fn push_ledger(&mut self, value: Vec<u8>, kind: PushedKind) -> Result<(), String> {
        if value.len() > SCRIPT_ABSORB_CAP {
            return Err("the pushed value exceeds its host bound".to_string());
        }
        if self.run.pushed_values.len() >= MAX_INSTRUCTIONS {
            return Err(HOST_REASON_PUSH_CAP.to_string());
        }
        self.run.pushed_values.push(PushedValue {
            value,
            kind,
            consumed: false,
        });
        Ok(())
    }

    /// the `push-data` zoo instruction: resolve the path's value into the
    /// ledger
    fn run_push_data(
        &mut self,
        path: &[u8],
        block: &[Vec<u8>],
        evidence: Option<&Multiproof>,
        position: &UpdateContext,
        supplied: &SuppliedValues,
    ) -> Result<(), String> {
        let value = self.resolve_data_id(path, block, evidence, Some(position), supplied)?;
        self.push_ledger(value, PushedKind::Data)
    }

    /// the `push-proof` zoo instruction: resolve the path's payload, bind
    /// it to the expected type, and carry it into the ledger
    ///
    /// The payload must carry the type its expected type names: the
    /// `multisig` payload decodes completely as one `Multisig` and carries
    /// as signature material the checks verify, the `multiproof` payload
    /// decodes as one evidence container and carries as to-be-verified
    /// data, and every other expected type fails the instruction closed.
    fn run_push_proof(
        &mut self,
        path: &[u8],
        expected_type: &[u8],
        block: &[Vec<u8>],
        evidence: Option<&Multiproof>,
        position: &UpdateContext,
        supplied: &SuppliedValues,
    ) -> Result<(), String> {
        let value = self.resolve_data_id(path, block, evidence, Some(position), supplied)?;
        let kind = match expected_type {
            b"multisig" => {
                let (_, rest) = Multisig::try_decode_from(value.as_slice())
                    .map_err(|_| HOST_REASON_PUSHED_TYPE.to_string())?;
                if !rest.is_empty() {
                    return Err(HOST_REASON_PUSHED_TYPE.to_string());
                }
                PushedKind::Multisig
            }
            b"multiproof" => {
                Multiproof::try_from(value.as_slice())
                    .map_err(|_| HOST_REASON_PUSHED_TYPE.to_string())?;
                PushedKind::Data
            }
            _ => return Err(HOST_REASON_PUSHED_TYPE.to_string()),
        };
        self.push_ledger(value, kind)
    }

    /// the `push-vlad-signature` zoo instruction: carry the run context's
    /// VLAD commit into the ledger
    fn run_push_vlad_signature(&mut self) -> Result<(), String> {
        let Some(signature) = self.vlad_signature.clone() else {
            return Err(HOST_REASON_NO_VLAD.to_string());
        };
        self.push_ledger(signature, PushedKind::VladSignature)
    }

    /// the `check-combined-signature` zoo check: verify the pushed VLAD
    /// commit under a public-input key against the executing container
    ///
    /// The check consumes the pushed VLAD commit first-unconsumed in push
    /// order, demands an embedded message that is not empty and equals the
    /// executing container's canonical verifier-container bytes, resolves
    /// its key operand over the public-input block alone, and verifies the
    /// commit under that key through the stateful guard.
    fn run_check_combined_signature(
        &mut self,
        key_id: &[u8],
        block: &[Vec<u8>],
        container: Option<&[u8]>,
        guard: &mut Option<&mut SignStateGuard>,
    ) -> Result<(), String> {
        let Some((pushed, value)) =
            self.consume_pushed(|kind| matches!(kind, PushedKind::VladSignature))
        else {
            return Err(HOST_REASON_NO_PUSHED.to_string());
        };
        let verdict = (|| {
            let (multisig, rest) = Multisig::try_decode_from(value.as_slice())
                .map_err(|_| HOST_REASON_PUSHED_TYPE.to_string())?;
            if !rest.is_empty() || multisig.message.is_empty() {
                return Err(HOST_REASON_PUSHED_TYPE.to_string());
            }
            let Some(container) = container else {
                return Err(HOST_REASON_NO_CONTAINER.to_string());
            };
            if multisig.message != container {
                return Err(HOST_REASON_PUSHED_TYPE.to_string());
            }
            let key = Self::resolve_public_input_key(key_id, block)?;
            crate::signature::verify_standalone(&value, &key, container, guard.as_deref_mut())
                .map_err(|error| error.to_string())
        })();
        match verdict {
            Err(reason) => {
                self.restore_pushed(pushed);
                Err(reason)
            }
            ok => ok,
        }
    }

    /// the `check-detached-signature` zoo check: verify the pushed
    /// `Multisig` under a public-input key over the run's own squeeze
    ///
    /// The check consumes the pushed signature material
    /// first-unconsumed in push order, demands a detached `Multisig` whose
    /// embedded message is empty, resolves its key operand over the
    /// public-input block alone, and verifies the signature over the
    /// challenge the run's own challenge instruction recorded through the
    /// stateful guard. A run that recorded no squeeze rejects the check.
    fn run_check_detached_signature(
        &mut self,
        key_id: &[u8],
        block: &[Vec<u8>],
        guard: &mut Option<&mut SignStateGuard>,
    ) -> Result<(), String> {
        let Some((pushed, value)) =
            self.consume_pushed(|kind| matches!(kind, PushedKind::Multisig))
        else {
            return Err(HOST_REASON_NO_PUSHED.to_string());
        };
        let verdict = (|| {
            let (multisig, rest) = Multisig::try_decode_from(value.as_slice())
                .map_err(|_| HOST_REASON_PUSHED_TYPE.to_string())?;
            if !rest.is_empty() || !multisig.message.is_empty() {
                return Err(HOST_REASON_PUSHED_TYPE.to_string());
            }
            let Some(challenge) = self.run.challenge.clone() else {
                return Err(HOST_REASON_CHALLENGE.to_string());
            };
            let key = Self::resolve_public_input_key(key_id, block)?;
            crate::signature::verify_standalone(&value, &key, &challenge, guard.as_deref_mut())
                .map_err(|error| error.to_string())
        })();
        match verdict {
            Err(reason) => {
                self.restore_pushed(pushed);
                Err(reason)
            }
            ok => ok,
        }
    }

    /// take the first unconsumed pushed value of one kind, in push order
    ///
    /// The material-consuming checks consume their pushed values
    /// first-unconsumed in push order: the earliest value the push
    /// instructions carried under the kind the check consumes, and one no
    /// earlier check consumed, is the check's value. Every other value
    /// keeps its place in the ledger for the checks that follow. The
    /// returned index names the ledger position the value keeps: a failed
    /// check hands it to [`ScriptContext::restore_pushed`].
    fn consume_pushed(&mut self, wanted: impl Fn(&PushedKind) -> bool) -> Option<(usize, Vec<u8>)> {
        let index = self
            .run
            .pushed_values
            .iter()
            .position(|pushed| !pushed.consumed && wanted(&pushed.kind))?;
        self.run.pushed_values[index].consumed = true;
        Some((index, self.run.pushed_values[index].value.clone()))
    }

    /// return a consumed pushed value to the ledger
    ///
    /// A failed check returns the value it consumed: the value rides
    /// unconsumed again, so a check that follows, the other referenced
    /// check of an [`Instruction::Or`] verdict included, consumes the same
    /// material.
    fn restore_pushed(&mut self, index: usize) {
        self.run.pushed_values[index].consumed = false;
    }

    /// the freshness check of a program run
    ///
    /// The record guard runs first, and a run that carries no evidence
    /// container, or one whose freshness attribute diverges from the
    /// position-derived digest, fails.
    fn run_check_freshness(
        &self,
        evidence: Option<&Multiproof>,
        position: &UpdateContext,
    ) -> Result<(), String> {
        if let Some(reason) = self.record_guard_mismatch(position) {
            return Err(reason.to_string());
        }
        let Some(multiproof) = evidence else {
            return Err(HOST_REASON_NO_EVIDENCE.to_string());
        };
        match VerifyResult::of(freshness::check_freshness(multiproof, &position.position())) {
            VerifyResult::Valid => Ok(()),
            VerifyResult::Invalid(reason) => Err(reason),
        }
    }

    /// the path-binding check of a program run
    ///
    /// The record guard runs first, and a run that carries no evidence
    /// container whose claims the position's key path binds fails.
    fn run_check_path(
        &self,
        evidence: Option<&Multiproof>,
        position: &UpdateContext,
    ) -> Result<(), String> {
        if let Some(reason) = self.record_guard_mismatch(position) {
            return Err(reason.to_string());
        }
        let Some(multiproof) = evidence else {
            return Err(HOST_REASON_NO_EVIDENCE.to_string());
        };
        match VerifyResult::of(crate::update::check_path(multiproof, position)) {
            VerifyResult::Valid => Ok(()),
            VerifyResult::Invalid(reason) => Err(reason),
        }
    }

    /// the key-binding check of a program run
    ///
    /// The record guard runs first, and a run that carries no evidence
    /// container whose claims the position's published key binds fails.
    fn run_check_key(
        &self,
        evidence: Option<&Multiproof>,
        position: &UpdateContext,
    ) -> Result<(), String> {
        if let Some(reason) = self.record_guard_mismatch(position) {
            return Err(reason.to_string());
        }
        let Some(multiproof) = evidence else {
            return Err(HOST_REASON_NO_EVIDENCE.to_string());
        };
        match VerifyResult::of(crate::update::check_key(multiproof, position)) {
            VerifyResult::Valid => Ok(()),
            VerifyResult::Invalid(reason) => Err(reason),
        }
    }

    /// the signature check of a program run
    ///
    /// The record guard runs first, the named label must name the run's
    /// last recorded squeeze and the squeeze must be a 32-byte challenge,
    /// and the key the named key id resolves to must bind the evidence's
    /// canonical public-key attribute. A program that carries a
    /// public-input block pins the key once more: the key equals at least
    /// one declared public-input value, the any-declared-pin rule the
    /// standing locks of the Provenance Logs Specification keep. The check
    /// then consumes the first unconsumed pushed `Multisig` of the run's
    /// ledger — its embedded message is empty, so the material signs the
    /// squeeze alone — and verifies it over the recorded challenge under
    /// the resolved key through the stateful guard. A failed check returns
    /// its consumed material to the ledger.
    #[allow(clippy::too_many_arguments)]
    fn run_check_signature(
        &mut self,
        key_id: &[u8],
        label: &[u8],
        block: &[Vec<u8>],
        evidence: Option<&Multiproof>,
        position: &UpdateContext,
        supplied: &SuppliedValues,
        guard: &mut Option<&mut SignStateGuard>,
    ) -> Result<(), String> {
        if let Some(reason) = self.record_guard_mismatch(position) {
            return Err(reason.to_string());
        }
        let Some(challenge) = self.run.challenge.clone() else {
            return Err(HOST_REASON_CHALLENGE.to_string());
        };
        if self.run.challenge_label.as_deref() != Some(label) || challenge.len() != 32 {
            return Err(HOST_REASON_CHALLENGE.to_string());
        }
        let Some(multiproof) = evidence else {
            return Err(HOST_REASON_NO_EVIDENCE.to_string());
        };
        let key =
            self.resolve_data_id(key_id, block, Some(multiproof), Some(position), supplied)?;
        if multiproof
            .attributes
            .get(&AttrId::PublicKey)
            .map(Vec::as_slice)
            != Some(key.as_slice())
        {
            return Err(HOST_REASON_MATERIAL.to_string());
        }
        if !block.is_empty() && !block.iter().any(|pin| pin.as_slice() == key.as_slice()) {
            return Err(HOST_REASON_PIN.to_string());
        }
        let key =
            Multikey::try_from(key.as_slice()).map_err(|_| HOST_REASON_KEY_DECODE.to_string())?;
        let Some((pushed, value)) =
            self.consume_pushed(|kind| matches!(kind, PushedKind::Multisig))
        else {
            return Err(HOST_REASON_NO_PUSHED.to_string());
        };
        let verdict = (|| {
            let (multisig, rest) = Multisig::try_decode_from(value.as_slice())
                .map_err(|_| HOST_REASON_PUSHED_TYPE.to_string())?;
            if !rest.is_empty() || !multisig.message.is_empty() {
                return Err(HOST_REASON_PUSHED_TYPE.to_string());
            }
            crate::signature::verify_standalone(&value, &key, &challenge, guard.as_deref_mut())
                .map_err(|error| error.to_string())
        })();
        match verdict {
            Err(reason) => {
                self.restore_pushed(pushed);
                Err(reason)
            }
            ok => ok,
        }
    }

    /// the family verification of a program run
    ///
    /// The family id names the proof family the evidence container must
    /// carry. The fork over the family picks the rule: a signed-challenge
    /// family resolves a non-empty material ids field to the evidence's
    /// canonical key material and verifies the proof over the run's
    /// recorded 32-byte squeeze; an engine family resolves the run datum
    /// to the circuit-steps material whose digest pins the ordered steps,
    /// and the engine binds the proof to the run's recorded
    /// `mpcith-seed` squeeze and the statement the evidence carries. The
    /// suite layer validates the recorded squeeze against the shared
    /// sponge before the engine runs: the binding derivation replays the
    /// family program over the evidence statement, and a recorded
    /// squeeze outside that derivation rejects. A build without the
    /// engine feature, and a family whose engine rule the material
    /// carries nowhere, rejects closed.
    fn run_verify_family(
        &self,
        family_id: u64,
        material_ids: &[u8],
        evidence: Option<&Multiproof>,
        position: &UpdateContext,
        supplied: &SuppliedValues,
        guard: &mut Option<&mut SignStateGuard>,
    ) -> Result<(), String> {
        if let Some(reason) = self.record_guard_mismatch(position) {
            return Err(reason.to_string());
        }
        let Some(multiproof) = evidence else {
            return Err(HOST_REASON_NO_EVIDENCE.to_string());
        };
        if family_id != multiproof.family().id() {
            return Err(HOST_REASON_FAMILY.to_string());
        }
        match multiproof.family() {
            Family::SignedChallenge => {
                if !material_ids.is_empty() {
                    let material = self.resolve_data_id(
                        material_ids,
                        &[],
                        Some(multiproof),
                        Some(position),
                        supplied,
                    )?;
                    if multiproof
                        .attributes
                        .get(&AttrId::PublicKey)
                        .map(Vec::as_slice)
                        != Some(material.as_slice())
                    {
                        return Err(HOST_REASON_MATERIAL.to_string());
                    }
                }
                // the family proof verifies over the run's recorded squeeze
                let Some(challenge) = self.run.challenge.clone() else {
                    return Err(HOST_REASON_CHALLENGE.to_string());
                };
                if challenge.len() != 32 {
                    return Err(HOST_REASON_CHALLENGE.to_string());
                }
                let mut native = [0u8; 32];
                native.copy_from_slice(&challenge);
                match VerifyResult::of(verifier::verify_proof(
                    multiproof,
                    &native,
                    guard.as_deref_mut(),
                )) {
                    VerifyResult::Valid => Ok(()),
                    VerifyResult::Invalid(reason) => Err(reason),
                }
            }
            _ => {
                // the engine families name their circuit steps through the
                // run datum: the material resolves to the circuit-steps
                // material whose digest pins the ordered steps, and the
                // engine binds the proof to the statement the evidence
                // carries and the run's recorded squeeze
                #[cfg(feature = "mpcith")]
                {
                    if material_ids.is_empty() {
                        return Err(HOST_REASON_NO_DATA.to_string());
                    }
                    let material = self.resolve_data_id(
                        material_ids,
                        &[],
                        Some(multiproof),
                        Some(position),
                        supplied,
                    )?;
                    // the run's recorded squeeze is the engine's fs seed: the
                    // run program squeezes the shared mpcith-seed challenge
                    let Some(squeeze) = self.run.challenge.clone() else {
                        return Err(HOST_REASON_CHALLENGE.to_string());
                    };
                    if self.run.challenge_label.as_deref()
                        != Some(crate::program::MPCITH_SEED_LABEL)
                        || squeeze.len() != crate::program::MPCITH_SEED_LEN
                    {
                        return Err(HOST_REASON_CHALLENGE.to_string());
                    }
                    // the suite layer validates the recorded squeeze against
                    // the shared sponge: the mpcith binding replays the
                    // family program over the evidence statement and
                    // squeezes the shared mpcith-seed challenge, so a run
                    // state recorded outside that binding is no state the
                    // engine accepts
                    let binding =
                        crate::mpcith_binding(multiproof).map_err(|error| error.to_string())?;
                    if squeeze.as_slice() != binding.fs_seed {
                        return Err(HOST_REASON_CHALLENGE.to_string());
                    }
                    Self::engine_family_verification(multiproof, &binding.fs_seed, &material)
                }
                #[cfg(not(feature = "mpcith"))]
                Err(HOST_REASON_NO_ENGINE.to_string())
            }
        }
    }

    /// verify the engine families' proof over the resolved circuit material
    ///
    /// The material decodes as the circuit-steps descriptor whose digest
    /// pins the ordered steps and the parameters. The engine installs over
    /// the reconstructed circuit with the run's recorded squeeze as its
    /// `fs_seed` and the statement layer's digest over the evidence's
    /// canonical octets as its `statement_digest`, and it verifies the
    /// evidence payload's framed proof over the statement bits the suite
    /// rule derives from the evidence's public key.
    #[cfg(feature = "mpcith")]
    fn engine_family_verification(
        multiproof: &Multiproof,
        fs_seed: &[u8; 32],
        material: &[u8],
    ) -> Result<(), String> {
        let steps = crate::mpcith::CircuitSteps::decode(material).map_err(|_| HOST_REASON_STEPS)?;
        let statement_digest =
            crate::statement::statement_digest(multiproof).map_err(|error| error.to_string())?;
        let statement_bits =
            crate::mpcith::statement_bits(multiproof).map_err(|error| error.to_string())?;
        let engine = multi_mpcith::Kkw18::new(
            steps.params(),
            steps.circuit().as_ref(),
            *fs_seed,
            statement_digest,
        )
        .map_err(|error| format!("the engine rejects the family run: {error}"))?;
        engine
            .verify(multiproof.payload(), &statement_bits)
            .map_err(|error| format!("the engine rejects the family proof: {error}"))
    }

    /// the number of failed check operations the run consumed from its
    /// check count
    ///
    /// The check-count cap guards this raw failed-check count. The winner
    /// rules compare the declared check position instead
    /// ([`Self::declared_check_position`]).
    #[must_use]
    pub fn failed_checks(&self) -> usize {
        self.checks
    }

    /// the declared check position of the run's succeeded verdict
    ///
    /// The declared check position of the succeeded check is the count of
    /// the checks that failed before it: the check-count ladder the
    /// winner rules of the Provenance Logs Specification compare. The
    /// run's `and` and `or` verdicts set the position at their execution,
    /// and the bind of a new run clears it, so the value a verifier run
    /// leaves behind is the position of that run's own closing verdict.
    #[must_use]
    pub fn declared_check_position(&self) -> usize {
        self.declared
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
    /// byte, and its one-time property as the property's wire byte.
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

/// convert the script surface's `update-position` record into the native
/// [`crate::update::UpdateContext`] the binding checks consume
///
/// This is the conversion the host runs for `evidence-validate`,
/// `evidence-check-freshness`, `evidence-check-path`, `evidence-check-key`,
/// and `check-sig`: the record arrives as bare fields of
/// the WIT type, and the link fields decode here as the canonical multihash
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
/// Reports [`MultiproofError::InvalidAttribute`] for a link field that does
/// not decode canonically: the named attribute is the decode's id, and the
/// reason names the violation.
#[allow(clippy::too_many_arguments)] // the signature is the WIT update-position record itself
pub fn update_position(
    subject: &[u8],
    seqno: u64,
    prev_link: &[u8],
    lipmaa_link: &[u8],
    log_genesis_link: &[u8],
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
        prev_link: decode_position_link(AttrId::PrevLink, prev_link)?,
        lipmaa_link: decode_position_link(AttrId::LipmaaLink, lipmaa_link)?,
        log_genesis_link: decode_position_link(AttrId::GenesisLink, log_genesis_link)?,
        entry_version,
        protocol_version,
        published_key: published_key.to_vec(),
        published_path: published_path.to_string(),
        log_vlad: log_vlad.to_vec(),
        update_content: update_content.to_vec(),
    })
}

/// decode one canonical multihash field of an `update-position` record
///
/// The canonical-multihash rule requires the decode to consume all of the
/// field's bytes and the multihash encoding to re-encode to its own bytes,
/// so a link that carries padding or an alternative framing never binds.
fn decode_position_link(id: AttrId, bytes: &[u8]) -> Result<Multihash, Error> {
    crate::role::canonical_multihash(&bytes.to_vec(), id)
}

/// a current or proposed key-value key-value pair map of the script caller
pub type KvpPairs = BTreeMap<String, KvpValue>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::MultiproofError;
    use crate::role::null_link;
    use multi_codec::Codec;
    use multi_hash::Builder as HashBuilder;
    use multi_key::ViewBuilder as MultikeyViewBuilder;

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
        ScriptContext::new(
            current,
            proposed,
            "unit/".to_string(),
            HOST_LOG_VLAD.to_vec(),
            HOST_UPDATE_CONTENT.to_vec(),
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
            log_genesis_link: null_link(),
            prev_link: null_link(),
            seqno: 42,
            lipmaa_link: null_link(),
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
            prev_link: null_link(),
            lipmaa_link: null_link(),
            log_genesis_link: null_link(),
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

    /// a fresh key-publication evidence with one oversized content
    /// attribute and its update record
    fn publication_with_content(content: &[u8]) -> (Vec<u8>, crate::update::UpdateContext) {
        let (secret, public) = ml_dsa_65_keypair();
        let update = crate::update::UpdateContext {
            subject: b"host-subject".to_vec(),
            seqno: 42,
            prev_link: null_link(),
            lipmaa_link: null_link(),
            log_genesis_link: null_link(),
            entry_version: 1,
            protocol_version: 1,
            published_key: Vec::from(public.clone()),
            published_path: "unit/published-path".to_string(),
            log_vlad: HOST_LOG_VLAD.to_vec(),
            update_content: content.to_vec(),
        };
        let mut position = position();
        position.update_content = update.update_content.clone();
        let pop = crate::create_key_publication_pop(
            &secret,
            "ml-dsa-65-v1",
            update.published_path.as_bytes(),
            &position,
        )
        .unwrap();
        (Vec::from(pop.proof), update)
    }

    // -- the update-position conversion -----------------------------------

    #[test]
    fn test_update_position_builds_the_record() {
        let (_, update) = publication();
        let built = update_position(
            &update.subject,
            update.seqno,
            &Vec::from(&update.prev_link),
            &Vec::from(&update.lipmaa_link),
            &Vec::from(&update.log_genesis_link),
            update.entry_version,
            update.protocol_version,
            &update.published_key,
            &update.published_path,
            &update.log_vlad,
            &update.update_content,
        )
        .unwrap();
        assert_eq!(built, update);

        // a link field that does not decode canonically rejects
        let err = update_position(
            &update.subject,
            update.seqno,
            b"junk",
            &Vec::from(&update.lipmaa_link),
            &Vec::from(&update.log_genesis_link),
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
            Error::Multiproof(MultiproofError::InvalidAttribute(AttrId::PrevLink, _))
        ));

        // the other link fields name their own attribute
        let err = update_position(
            &update.subject,
            update.seqno,
            &Vec::from(&update.prev_link),
            b"junk",
            &Vec::from(&update.log_genesis_link),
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
            Error::Multiproof(MultiproofError::InvalidAttribute(AttrId::LipmaaLink, _))
        ));
        let err = update_position(
            &update.subject,
            update.seqno,
            &Vec::from(&update.prev_link),
            &Vec::from(&update.lipmaa_link),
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
            Error::Multiproof(MultiproofError::InvalidAttribute(AttrId::GenesisLink, _))
        ));

        // a link field that decodes with trailing bytes rejects the same way
        let mut padded = Vec::from(&update.prev_link);
        padded.push(0x00);
        let err = update_position(
            &update.subject,
            update.seqno,
            &padded,
            &Vec::from(&update.lipmaa_link),
            &Vec::from(&update.log_genesis_link),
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
            Error::Multiproof(MultiproofError::InvalidAttribute(AttrId::PrevLink, _))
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

    // -- the purpose raw mapping ------------------------------------------

    /// the absorb id list over the canonical default program
    fn canonical_absorb_ids() -> Vec<Vec<u8>> {
        crate::program::absorb_ids(&crate::program::default_program())
    }

    /// the absorb instructions over one id list
    fn absorbs_over(ids: &[Vec<u8>]) -> Vec<Instruction> {
        ids.iter()
            .map(|id| Instruction::Absorb {
                data_id: id.clone(),
            })
            .collect()
    }

    /// the public-input id octets at one declared position
    fn public_id(position: usize) -> Vec<u8> {
        multi_transcript::public_input_id(position)
    }

    /// the record position the side and open rejection tests run over
    fn empty_update() -> crate::update::UpdateContext {
        crate::update::UpdateContext {
            subject: Vec::new(),
            seqno: 0,
            prev_link: null_link(),
            lipmaa_link: null_link(),
            log_genesis_link: null_link(),
            entry_version: 0,
            protocol_version: 0,
            published_key: Vec::new(),
            published_path: String::new(),
            log_vlad: HOST_LOG_VLAD.to_vec(),
            update_content: HOST_UPDATE_CONTENT.to_vec(),
        }
    }

    /// a host whose namespace `name` carries the empty deposit table a
    /// bare prover run records
    fn deposits_only(name: &str) -> ScriptContext {
        let mut context = host();
        let prover = Program::new(ProgramRole::Prover, Vec::new()).unwrap();
        context
            .run_prover_program(name, &prover, None, None, &SuppliedValues::new())
            .unwrap();
        context
    }

    /// the verifier program front the container rules demand: the run
    /// opens first, then the three declared public-input absorbs
    fn pinned_front() -> Vec<Instruction> {
        let mut front = vec![Instruction::Open];
        front.extend((0..3).map(|position| Instruction::Absorb {
            data_id: public_id(position),
        }));
        front
    }

    /// the zoo signature materials: the ed25519 key wire, the combined
    /// `Multisig` over one message, and a detached `Multisig`
    fn zoo_materials(container: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let (secret, public) = ed25519_keypair();
        let signing = MultikeyViewBuilder::new(&secret).sign().build().unwrap();
        let combined = signing.sign(container, true, None).unwrap();
        let detached = signing.sign(b"zoo detached message", false, None).unwrap();
        (
            Vec::from(public),
            Vec::from(&combined),
            Vec::from(&detached),
        )
    }

    /// the detached `Multisig` over the pinned program front's
    /// `zoo-check` squeeze, and the squeeze it signs
    fn pinned_detached(key_wire: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let mut squeeze_state = Multisponge::new(DOMAIN);
        squeeze_state.append_label(&public_id(0), key_wire);
        squeeze_state.append_label(&public_id(1), b"pin-1");
        squeeze_state.append_label(&public_id(2), b"pin-2");
        let mut squeeze = vec![0u8; 32];
        squeeze_state
            .challenge_bytes(b"zoo-check", &mut squeeze)
            .unwrap();
        let (secret, _) = ed25519_keypair();
        let signing = MultikeyViewBuilder::new(&secret).sign().build().unwrap();
        let pinned = signing.sign(&squeeze, false, None).unwrap();
        (Vec::from(&pinned), squeeze)
    }

    #[test]
    fn test_prover_run_records_the_deposit_table() {
        let mut context = host();
        let (evidence, update) = publication();
        let multiproof = Multiproof::try_from(evidence.as_slice()).unwrap();
        let wire = multiproof
            .attributes
            .get(&AttrId::PublicKey)
            .unwrap()
            .clone();

        // the prover run resolves each push id over the run context's
        // resolution classes — the supplied bytes, the position fields,
        // and the canonical statement classes — and records the table at
        // its completion
        let mut supplied = SuppliedValues::new();
        supplied.insert(b"stage-note".to_vec(), wire.clone());
        let prover = Program::new(
            ProgramRole::Prover,
            vec![
                Instruction::Push {
                    data_id: b"stage-note".to_vec(),
                },
                Instruction::Push {
                    data_id: b"published-path".to_vec(),
                },
                Instruction::Push {
                    data_id: b"public-key".to_vec(),
                },
            ],
        )
        .unwrap();
        let outcome = context
            .run_prover_program(
                "stage",
                &prover,
                Some(&multiproof),
                Some(&update),
                &supplied,
            )
            .unwrap();
        assert_eq!(
            outcome.deposits,
            vec![
                (b"stage-note".to_vec(), wire),
                (b"published-path".to_vec(), b"unit/published-path".to_vec()),
                (
                    b"public-key".to_vec(),
                    multiproof
                        .attributes
                        .get(&AttrId::PublicKey)
                        .unwrap()
                        .clone()
                ),
            ]
        );

        // a prover program that pushes nothing records the empty table
        let mut fresh = host();
        let empty = Program::new(ProgramRole::Prover, Vec::new()).unwrap();
        let outcome = fresh
            .run_prover_program("stage", &empty, None, None, &SuppliedValues::new())
            .unwrap();
        assert_eq!(outcome.deposits.len(), 0);
    }

    #[test]
    fn test_verifier_run_retraces_and_squeezes_the_statement_history() {
        let mut context = deposits_only("stage");
        let (evidence, update) = publication();
        let multiproof = Multiproof::try_from(evidence.as_slice()).unwrap();

        // the paired verifier run opens the recorded table, re-traces the
        // canonical absorb list, and squeezes the sign-message challenge:
        // the recorded squeeze is the canonical statement challenge the
        // pipeline derives
        let mut instructions = vec![Instruction::Open];
        instructions.extend(absorbs_over(&canonical_absorb_ids()));
        instructions.push(Instruction::Challenge {
            label: crate::program::SIGN_MESSAGE_LABEL.to_vec(),
            out_len: 32,
        });
        let verifier = Program::new(ProgramRole::Verifier, instructions).unwrap();
        context
            .run_verifier_program(
                "stage",
                &verifier,
                Some(&multiproof),
                &update,
                &SuppliedValues::new(),
                None,
                None,
            )
            .unwrap();
        let expected = {
            let mut state = crate::transcript::statement_transcript(&multiproof).unwrap();
            verifier::sign_message_challenge(&multiproof, &mut state).unwrap()
        };
        let (label, challenge) = context.recorded_squeeze().unwrap();
        assert_eq!(label, verifier::SIGN_MESSAGE_LABEL);
        assert_eq!(challenge, expected.as_slice());

        // a later verifier run of the same namespace opens the same
        // recorded table again: the deposit table stays across the fresh
        // re-bind
        let opener = Program::new(
            ProgramRole::Verifier,
            vec![
                Instruction::Open,
                Instruction::Absorb {
                    data_id: b"seqno".to_vec(),
                },
                Instruction::Absorb {
                    data_id: b"entry-version".to_vec(),
                },
                Instruction::Absorb {
                    data_id: b"protocol-version".to_vec(),
                },
            ],
        )
        .unwrap();
        context
            .run_verifier_program(
                "stage",
                &opener,
                None,
                &empty_update(),
                &SuppliedValues::new(),
                None,
                None,
            )
            .unwrap();
    }

    #[test]
    fn test_the_deposit_table_pairs_pushed_ids() {
        let mut context = host();
        let (evidence, update) = publication();
        let multiproof = Multiproof::try_from(evidence.as_slice()).unwrap();
        let wire = multiproof
            .attributes
            .get(&AttrId::PublicKey)
            .unwrap()
            .clone();

        // the prover run deposits the key material and the signature
        // material under their opaque ids
        let mut supplied = SuppliedValues::new();
        supplied.insert(b"stage-note".to_vec(), wire);
        supplied.insert(b"stage-sig".to_vec(), Vec::from(multiproof.payload()));
        let prover = Program::new(
            ProgramRole::Prover,
            vec![
                Instruction::Push {
                    data_id: b"stage-note".to_vec(),
                },
                Instruction::Push {
                    data_id: b"stage-sig".to_vec(),
                },
            ],
        )
        .unwrap();
        context
            .run_prover_program("stage", &prover, None, None, &supplied)
            .unwrap();

        // the verifier run resolves the check's key id from the deposited
        // table the open copied: the key binds the evidence's canonical key
        // material, the push instruction carries the deposited signature
        // material into the ledger, and the check verifies it over the
        // recorded squeeze
        let mut instructions = vec![Instruction::Open];
        instructions.extend(absorbs_over(&canonical_absorb_ids()));
        instructions.push(Instruction::Challenge {
            label: crate::program::SIGN_MESSAGE_LABEL.to_vec(),
            out_len: 32,
        });
        instructions.push(Instruction::PushProof {
            path: b"stage-sig".to_vec(),
            expected_type: b"multisig".to_vec(),
        });
        instructions.push(Instruction::CheckSignature {
            key_id: b"stage-note".to_vec(),
            label: crate::program::SIGN_MESSAGE_LABEL.to_vec(),
        });
        let verifier = Program::new(ProgramRole::Verifier, instructions).unwrap();
        context
            .run_verifier_program(
                "stage",
                &verifier,
                Some(&multiproof),
                &update,
                &SuppliedValues::new(),
                None,
                None,
            )
            .unwrap();
        assert_eq!(context.failed_checks(), 0);
    }

    #[test]
    fn test_the_run_value_cap_keeps_the_framing_exemptions() {
        // the proof-free framings of the container under verification are
        // made of the 16 MiB-bounded attribute values and the decoded
        // container: their absorb stays above the run's value cap by the
        // container cap rules, and every other value still rejects
        let big = vec![0x66u8; SCRIPT_ABSORB_CAP + 1];
        let (evidence, update) = publication_with_content(&big);
        let multiproof = Multiproof::try_from(evidence.as_slice()).unwrap();

        // the verifier run absorbs the canonical list — the `attributes`
        // and `statement` framings are above the cap — and squeezes the
        // canonical challenge
        let mut context = deposits_only("stage");
        let mut instructions = vec![Instruction::Open];
        instructions.extend(absorbs_over(&canonical_absorb_ids()));
        instructions.push(Instruction::Challenge {
            label: crate::program::SIGN_MESSAGE_LABEL.to_vec(),
            out_len: 32,
        });
        let verifier = Program::new(ProgramRole::Verifier, instructions).unwrap();
        context
            .run_verifier_program(
                "stage",
                &verifier,
                Some(&multiproof),
                &update,
                &SuppliedValues::new(),
                None,
                None,
            )
            .expect("the canonical framings escape the value cap");

        // a pushed value above the cap still rejects: the exemption names
        // the canonical framings and nothing else
        let mut supplied = SuppliedValues::new();
        supplied.insert(b"oversize".to_vec(), big);
        let prover = Program::new(
            ProgramRole::Prover,
            vec![Instruction::Push {
                data_id: b"oversize".to_vec(),
            }],
        )
        .unwrap();
        let mut fresh = host();
        let rejected = fresh.run_prover_program("stage", &prover, None, None, &supplied);
        assert!(rejected.is_err(), "the opaque value stays capped");
    }

    #[test]
    fn test_program_run_guards_the_sides_and_the_open_order() {
        let (evidence, _) = publication();
        let multiproof = Multiproof::try_from(evidence.as_slice()).unwrap();

        // a verifier program runs no prover run
        let mut context = host();
        let error = context
            .run_prover_program(
                "stage",
                &crate::program::default_program(),
                Some(&multiproof),
                None,
                &SuppliedValues::new(),
            )
            .unwrap_err();
        assert_eq!(error, HOST_REASON_SIDE);

        // a prover program runs no verifier run
        let prover = Program::new(
            ProgramRole::Prover,
            vec![Instruction::Push {
                data_id: b"note".to_vec(),
            }],
        )
        .unwrap();
        let mut paired = deposits_only("stage");
        let error = paired
            .run_verifier_program(
                "stage",
                &prover,
                None,
                &empty_update(),
                &SuppliedValues::new(),
                None,
                None,
            )
            .unwrap_err();
        assert_eq!(error, HOST_REASON_SIDE);

        // a verifier program that does not open the deposit table as its
        // first instruction rejects before any instruction resolves
        let bare =
            Program::new(ProgramRole::Verifier, absorbs_over(&canonical_absorb_ids())).unwrap();
        let error = paired
            .run_verifier_program(
                "stage",
                &bare,
                Some(&multiproof),
                &empty_update(),
                &SuppliedValues::new(),
                None,
                None,
            )
            .unwrap_err();
        assert_eq!(error, HOST_REASON_OPEN_ORDER);

        // an open against a namespace that carries no table rejects closed
        let opener = Program::new(
            ProgramRole::Verifier,
            vec![
                Instruction::Open,
                Instruction::Absorb {
                    data_id: b"seqno".to_vec(),
                },
                Instruction::Absorb {
                    data_id: b"entry-version".to_vec(),
                },
                Instruction::Absorb {
                    data_id: b"protocol-version".to_vec(),
                },
            ],
        )
        .unwrap();
        let mut unseeded = host();
        let error = unseeded
            .run_verifier_program(
                "stage",
                &opener,
                None,
                &empty_update(),
                &SuppliedValues::new(),
                None,
                None,
            )
            .unwrap_err();
        assert_eq!(error, HOST_REASON_NO_DEPOSIT);

        // the same open against the recorded empty table runs
        let mut seeded = deposits_only("stage");
        seeded
            .run_verifier_program(
                "stage",
                &opener,
                None,
                &empty_update(),
                &SuppliedValues::new(),
                None,
                None,
            )
            .unwrap();
    }

    #[test]
    fn test_the_namespace_rebinds_fresh_between_runs() {
        let (key_wire, _combined, detached) = zoo_materials(b"zoo container");
        let mut context = deposits_only("stage");
        let mut supplied = SuppliedValues::new();
        supplied.insert(b"stage-sig".to_vec(), detached);

        // the first run pushes one signature material into its ledger
        let first = Program::new(
            ProgramRole::Verifier,
            vec![
                Instruction::Open,
                Instruction::Absorb {
                    data_id: b"seqno".to_vec(),
                },
                Instruction::Absorb {
                    data_id: b"entry-version".to_vec(),
                },
                Instruction::Absorb {
                    data_id: b"protocol-version".to_vec(),
                },
                Instruction::PushProof {
                    path: b"stage-sig".to_vec(),
                    expected_type: b"multisig".to_vec(),
                },
            ],
        )
        .unwrap();
        context
            .run_verifier_program(
                "stage",
                &first,
                None,
                &empty_update(),
                &supplied,
                None,
                None,
            )
            .unwrap();

        // the second run's fresh bind clears the pushed values: the
        // detached check consumes no value of its kind and rejects
        let second = Program::new_with_public_inputs(
            ProgramRole::Verifier,
            {
                let mut instructions = pinned_front();
                instructions.push(Instruction::CheckDetachedSignature {
                    key_id: public_id(0),
                });
                instructions
            },
            vec![key_wire, b"pin-1".to_vec(), b"pin-2".to_vec()],
        )
        .unwrap();
        let error = context
            .run_verifier_program(
                "stage",
                &second,
                None,
                &empty_update(),
                &SuppliedValues::new(),
                None,
                None,
            )
            .unwrap_err();
        assert_eq!(error, HOST_REASON_NO_PUSHED);

        // the deposit table the namespace recorded stays across the runs
        let third = Program::new(
            ProgramRole::Verifier,
            vec![
                Instruction::Open,
                Instruction::Absorb {
                    data_id: b"seqno".to_vec(),
                },
                Instruction::Absorb {
                    data_id: b"entry-version".to_vec(),
                },
                Instruction::Absorb {
                    data_id: b"protocol-version".to_vec(),
                },
            ],
        )
        .unwrap();
        context
            .run_verifier_program(
                "stage",
                &third,
                None,
                &empty_update(),
                &SuppliedValues::new(),
                None,
                None,
            )
            .unwrap();

        // a different name on the same context rejects: one context
        // serves one namespace
        let empty = Program::new(ProgramRole::Prover, Vec::new()).unwrap();
        let error = context
            .run_prover_program("other", &empty, None, None, &SuppliedValues::new())
            .unwrap_err();
        assert_eq!(error, HOST_REASON_NOT_BOUND);
    }

    #[test]
    fn test_program_run_rejects_an_unresolved_data_id() {
        // a push id no resolution class serves rejects the prover run
        let mut context = host();
        let prover = Program::new(
            ProgramRole::Prover,
            vec![Instruction::Push {
                data_id: b"nothing-serves".to_vec(),
            }],
        )
        .unwrap();
        let error = context
            .run_prover_program("stage", &prover, None, None, &SuppliedValues::new())
            .unwrap_err();
        assert_eq!(error, HOST_REASON_NO_DATA);

        // an absorb id no resolution class serves rejects the verifier run
        let mut paired = deposits_only("stage");
        let verifier = Program::new(
            ProgramRole::Verifier,
            vec![
                Instruction::Open,
                Instruction::Absorb {
                    data_id: b"nothing-serves".to_vec(),
                },
                Instruction::Absorb {
                    data_id: b"seqno".to_vec(),
                },
                Instruction::Absorb {
                    data_id: b"entry-version".to_vec(),
                },
            ],
        )
        .unwrap();
        let error = paired
            .run_verifier_program(
                "stage",
                &verifier,
                None,
                &empty_update(),
                &SuppliedValues::new(),
                None,
                None,
            )
            .unwrap_err();
        assert_eq!(error, HOST_REASON_NO_DATA);
    }

    #[test]
    fn test_the_declared_key_pin_binds_the_program_inputs() {
        let mut context = deposits_only("stage");
        let (evidence, update) = publication();
        let multiproof = Multiproof::try_from(evidence.as_slice()).unwrap();
        let wire = multiproof
            .attributes
            .get(&AttrId::PublicKey)
            .unwrap()
            .clone();

        // the prover run deposits the key material and the signature
        // material: the verifier's check consumes the pushed multisig after
        // the pin
        let mut supplied = SuppliedValues::new();
        supplied.insert(b"stage-note".to_vec(), wire.clone());
        supplied.insert(b"stage-sig".to_vec(), Vec::from(multiproof.payload()));
        let prover = Program::new(
            ProgramRole::Prover,
            vec![
                Instruction::Push {
                    data_id: b"stage-note".to_vec(),
                },
                Instruction::Push {
                    data_id: b"stage-sig".to_vec(),
                },
            ],
        )
        .unwrap();
        context
            .run_prover_program("stage", &prover, None, None, &supplied)
            .unwrap();
        let program = Program::new_with_public_inputs(
            ProgramRole::Verifier,
            {
                let mut instructions = pinned_front();
                instructions.push(Instruction::Challenge {
                    label: crate::program::SIGN_MESSAGE_LABEL.to_vec(),
                    out_len: 32,
                });
                instructions.push(Instruction::PushProof {
                    path: b"stage-sig".to_vec(),
                    expected_type: b"multisig".to_vec(),
                });
                instructions.push(Instruction::CheckSignature {
                    key_id: b"stage-note".to_vec(),
                    label: crate::program::SIGN_MESSAGE_LABEL.to_vec(),
                });
                instructions
            },
            vec![wire.clone(), b"pin-1".to_vec(), b"pin-2".to_vec()],
        )
        .unwrap();
        let error = context
            .run_verifier_program(
                "stage",
                &program,
                Some(&multiproof),
                &update,
                &SuppliedValues::new(),
                None,
                None,
            )
            .unwrap_err();
        // the run gets past the pin: the recorded squeeze over the pinned
        // front is not the squeeze the material signs, and the material's
        // verification is the rejection that follows
        assert_ne!(error, HOST_REASON_PIN);

        // a block that carries the key nowhere rejects the check at the
        // pin, before the pushed material is consumed
        let program = Program::new_with_public_inputs(
            ProgramRole::Verifier,
            {
                let mut instructions = pinned_front();
                instructions.push(Instruction::Challenge {
                    label: crate::program::SIGN_MESSAGE_LABEL.to_vec(),
                    out_len: 32,
                });
                instructions.push(Instruction::PushProof {
                    path: b"stage-sig".to_vec(),
                    expected_type: b"multisig".to_vec(),
                });
                instructions.push(Instruction::CheckSignature {
                    key_id: b"stage-note".to_vec(),
                    label: crate::program::SIGN_MESSAGE_LABEL.to_vec(),
                });
                instructions
            },
            vec![
                b"another pin".to_vec(),
                b"pin-1".to_vec(),
                b"pin-2".to_vec(),
            ],
        )
        .unwrap();
        let error = context
            .run_verifier_program(
                "stage",
                &program,
                Some(&multiproof),
                &update,
                &SuppliedValues::new(),
                None,
                None,
            )
            .unwrap_err();
        assert_eq!(error, HOST_REASON_PIN);
    }

    #[test]
    fn test_the_zoo_pushes_and_checks_verify_the_signature_materials() {
        let container = b"the executing container's canonical wire";
        let (key_wire, combined, _detached) = zoo_materials(container);
        let block = vec![key_wire.clone(), b"pin-1".to_vec(), b"pin-2".to_vec()];

        // the pushed VLAD commit verifies under the declared public-input
        // key against the executing container's bytes
        let mut context = deposits_only("stage");
        context.with_vlad_signature(combined.clone());
        let program = Program::new_with_public_inputs(
            ProgramRole::Verifier,
            {
                let mut instructions = pinned_front();
                instructions.push(Instruction::PushVladSignature);
                instructions.push(Instruction::CheckCombinedSignature {
                    key_id: public_id(0),
                });
                instructions
            },
            block.clone(),
        )
        .unwrap();
        context
            .run_verifier_program(
                "stage",
                &program,
                None,
                &empty_update(),
                &SuppliedValues::new(),
                Some(container),
                None,
            )
            .unwrap();

        // an executing container the embedded message does not carry
        // rejects the pushed commit's type
        let error = context
            .run_verifier_program(
                "stage",
                &program,
                None,
                &empty_update(),
                &SuppliedValues::new(),
                Some(b"another container"),
                None,
            )
            .unwrap_err();
        assert_eq!(error, HOST_REASON_PUSHED_TYPE);

        // a run that carries no canonical verifier container rejects the
        // check
        let error = context
            .run_verifier_program(
                "stage",
                &program,
                None,
                &empty_update(),
                &SuppliedValues::new(),
                None,
                None,
            )
            .unwrap_err();
        assert_eq!(error, HOST_REASON_NO_CONTAINER);

        // a check whose push ran under no context signature rejects as its
        // own instruction: the run carries no VLAD commit
        let mut unbound = deposits_only("stage");
        let error = unbound
            .run_verifier_program(
                "stage",
                &program,
                None,
                &empty_update(),
                &SuppliedValues::new(),
                Some(container),
                None,
            )
            .unwrap_err();
        assert_eq!(error, HOST_REASON_NO_VLAD);

        // a key material that decodes to no key rejects the check
        let mut junk_block = block.clone();
        junk_block[0] = b"junk".to_vec();
        let program = Program::new_with_public_inputs(
            ProgramRole::Verifier,
            {
                let mut instructions = pinned_front();
                instructions.push(Instruction::PushVladSignature);
                instructions.push(Instruction::CheckCombinedSignature {
                    key_id: public_id(0),
                });
                instructions
            },
            junk_block,
        )
        .unwrap();
        let error = context
            .run_verifier_program(
                "stage",
                &program,
                None,
                &empty_update(),
                &SuppliedValues::new(),
                Some(container),
                None,
            )
            .unwrap_err();
        assert_eq!(error, HOST_REASON_KEY_DECODE);

        // the detached check verifies the pushed `Multisig` over the
        // squeeze the run's own challenge step recorded: the squeeze over
        // the pinned program front is precomputable, so the material
        // signs it
        let (pinned, _squeeze) = pinned_detached(&key_wire);
        let mut supplied = SuppliedValues::new();
        supplied.insert(b"stage-sig".to_vec(), pinned.clone());
        let program = Program::new_with_public_inputs(
            ProgramRole::Verifier,
            {
                let mut instructions = pinned_front();
                instructions.push(Instruction::Challenge {
                    label: b"zoo-check".to_vec(),
                    out_len: 32,
                });
                instructions.push(Instruction::PushProof {
                    path: b"stage-sig".to_vec(),
                    expected_type: b"multisig".to_vec(),
                });
                instructions.push(Instruction::CheckDetachedSignature {
                    key_id: public_id(0),
                });
                instructions
            },
            block.clone(),
        )
        .unwrap();
        context
            .run_verifier_program(
                "stage",
                &program,
                None,
                &empty_update(),
                &supplied,
                None,
                None,
            )
            .unwrap();

        // a run whose challenge step recorded no squeeze rejects the
        // detached check
        let mut unpaired = deposits_only("stage");
        let program = Program::new_with_public_inputs(
            ProgramRole::Verifier,
            {
                let mut instructions = pinned_front();
                instructions.push(Instruction::PushProof {
                    path: b"stage-sig".to_vec(),
                    expected_type: b"multisig".to_vec(),
                });
                instructions.push(Instruction::CheckDetachedSignature {
                    key_id: public_id(0),
                });
                instructions
            },
            block.clone(),
        )
        .unwrap();
        let error = unpaired
            .run_verifier_program(
                "stage",
                &program,
                None,
                &empty_update(),
                &supplied,
                None,
                None,
            )
            .unwrap_err();
        assert_eq!(error, HOST_REASON_CHALLENGE);

        // a pushed value of the wrong kind carries to no detached check:
        // the ledger keeps kinds
        let mut wrong_kind = deposits_only("stage");
        let program = Program::new_with_public_inputs(
            ProgramRole::Verifier,
            {
                let mut instructions = pinned_front();
                instructions.push(Instruction::Challenge {
                    label: b"zoo-check".to_vec(),
                    out_len: 32,
                });
                instructions.push(Instruction::PushData {
                    path: b"stage-sig".to_vec(),
                });
                instructions.push(Instruction::CheckDetachedSignature {
                    key_id: public_id(0),
                });
                instructions
            },
            block.clone(),
        )
        .unwrap();
        let error = wrong_kind
            .run_verifier_program(
                "stage",
                &program,
                None,
                &empty_update(),
                &supplied,
                None,
                None,
            )
            .unwrap_err();
        assert_eq!(error, HOST_REASON_NO_PUSHED);

        // an expected type the payload does not carry rejects the push
        // instruction closed: the run ends at the push
        let mut context = deposits_only("stage");
        let program = Program::new_with_public_inputs(
            ProgramRole::Verifier,
            {
                let mut instructions = pinned_front();
                instructions.push(Instruction::PushProof {
                    path: b"stage-other".to_vec(),
                    expected_type: b"vlad-note".to_vec(),
                });
                instructions
            },
            block.clone(),
        )
        .unwrap();
        let mut other_supplied = SuppliedValues::new();
        other_supplied.insert(b"stage-other".to_vec(), pinned.clone());
        let error = context
            .run_verifier_program(
                "stage",
                &program,
                None,
                &empty_update(),
                &other_supplied,
                None,
                None,
            )
            .unwrap_err();
        assert_eq!(error, HOST_REASON_PUSHED_TYPE);

        let mut context = deposits_only("stage");
        let program = Program::new_with_public_inputs(
            ProgramRole::Verifier,
            {
                let mut instructions = pinned_front();
                instructions.push(Instruction::PushProof {
                    path: b"stage-sig".to_vec(),
                    expected_type: b"multisig".to_vec(),
                });
                instructions
            },
            block,
        )
        .unwrap();
        let mut junk_supplied = SuppliedValues::new();
        junk_supplied.insert(b"stage-sig".to_vec(), b"junk".to_vec());
        let error = context
            .run_verifier_program(
                "stage",
                &program,
                None,
                &empty_update(),
                &junk_supplied,
                None,
                None,
            )
            .unwrap_err();
        assert_eq!(error, HOST_REASON_PUSHED_TYPE);
    }

    #[test]
    fn test_the_and_verdict_composes_the_referenced_checks() {
        let container = b"the executing container's canonical wire";
        let (key_wire, combined, _detached) = zoo_materials(container);
        let (pinned, _squeeze) = pinned_detached(&key_wire);
        let block = vec![key_wire, b"pin-1".to_vec(), b"pin-2".to_vec()];
        let mut context = deposits_only("stage");
        context.with_vlad_signature(combined);
        let mut supplied = SuppliedValues::new();
        supplied.insert(b"stage-detached".to_vec(), pinned);

        // the verdict over two succeeded zoo checks passes
        let passed = Program::new_with_public_inputs(
            ProgramRole::Verifier,
            {
                let mut instructions = pinned_front();
                instructions.push(Instruction::Challenge {
                    label: b"zoo-check".to_vec(),
                    out_len: 32,
                });
                instructions.push(Instruction::PushVladSignature);
                instructions.push(Instruction::CheckCombinedSignature {
                    key_id: public_id(0),
                });
                instructions.push(Instruction::PushProof {
                    path: b"stage-detached".to_vec(),
                    expected_type: b"multisig".to_vec(),
                });
                instructions.push(Instruction::CheckDetachedSignature {
                    key_id: public_id(0),
                });
                instructions.push(Instruction::And {
                    first: 6,
                    second: 8,
                });
                instructions
            },
            block.clone(),
        )
        .unwrap();
        context
            .run_verifier_program(
                "stage",
                &passed,
                None,
                &empty_update(),
                &supplied,
                Some(container),
                None,
            )
            .unwrap();

        // the verdict over one failed zoo check keeps the run's first
        // check failure: the composition recomposes the same rejection
        let failing = Program::new_with_public_inputs(
            ProgramRole::Verifier,
            {
                let mut instructions = pinned_front();
                instructions.push(Instruction::CheckCombinedSignature {
                    key_id: public_id(0),
                });
                instructions.push(Instruction::PushProof {
                    path: b"stage-detached".to_vec(),
                    expected_type: b"multisig".to_vec(),
                });
                instructions.push(Instruction::CheckDetachedSignature {
                    key_id: public_id(0),
                });
                instructions.push(Instruction::And {
                    first: 4,
                    second: 6,
                });
                instructions
            },
            block,
        )
        .unwrap();
        let error = context
            .run_verifier_program(
                "stage",
                &failing,
                None,
                &empty_update(),
                &supplied,
                Some(container),
                None,
            )
            .unwrap_err();
        assert_eq!(error, HOST_REASON_NO_PUSHED);
    }

    #[test]
    fn test_the_or_verdict_composes_the_referenced_checks() {
        let container = b"the executing container's canonical wire";
        let (key_wire, combined, _detached) = zoo_materials(container);
        let (pinned, _squeeze) = pinned_detached(&key_wire);
        let block = vec![key_wire, b"pin-1".to_vec(), b"pin-2".to_vec()];
        let mut context = deposits_only("stage");
        context.with_vlad_signature(combined);
        let mut supplied = SuppliedValues::new();
        supplied.insert(b"stage-detached".to_vec(), pinned);

        // the verdict over two succeeded zoo checks passes
        let passed = Program::new_with_public_inputs(
            ProgramRole::Verifier,
            {
                let mut instructions = pinned_front();
                instructions.push(Instruction::Challenge {
                    label: b"zoo-check".to_vec(),
                    out_len: 32,
                });
                instructions.push(Instruction::PushVladSignature);
                instructions.push(Instruction::CheckCombinedSignature {
                    key_id: public_id(0),
                });
                instructions.push(Instruction::PushProof {
                    path: b"stage-detached".to_vec(),
                    expected_type: b"multisig".to_vec(),
                });
                instructions.push(Instruction::CheckDetachedSignature {
                    key_id: public_id(0),
                });
                instructions.push(Instruction::Or {
                    first: 6,
                    second: 8,
                });
                instructions
            },
            block.clone(),
        )
        .unwrap();
        context
            .run_verifier_program(
                "stage",
                &passed,
                None,
                &empty_update(),
                &supplied,
                Some(container),
                None,
            )
            .unwrap();
        assert_eq!(context.failed_checks(), 0);

        // a failed check returns the material it consumed to the ledger:
        // the other referenced check consumes the same value, and its
        // success is the count the run consumes alone
        let mut rollback_context = deposits_only("stage");
        let rollback_supplied = supplied.clone();
        let rollback = Program::new_with_public_inputs(
            ProgramRole::Verifier,
            {
                let mut instructions = pinned_front();
                instructions.push(Instruction::Challenge {
                    label: b"zoo-check".to_vec(),
                    out_len: 32,
                });
                instructions.push(Instruction::PushProof {
                    path: b"stage-detached".to_vec(),
                    expected_type: b"multisig".to_vec(),
                });
                // the first referenced check's key operand decodes to no
                // key: the check fails and returns the value it consumed
                instructions.push(Instruction::CheckDetachedSignature {
                    key_id: public_id(1),
                });
                // the second referenced check consumes the returned value
                // and verifies it
                instructions.push(Instruction::CheckDetachedSignature {
                    key_id: public_id(0),
                });
                instructions.push(Instruction::Or {
                    first: 6,
                    second: 7,
                });
                instructions
            },
            block.clone(),
        )
        .unwrap();
        rollback_context
            .run_verifier_program(
                "stage",
                &rollback,
                None,
                &empty_update(),
                &rollback_supplied,
                Some(container),
                None,
            )
            .expect(
                "the run keeps executing past the failed check, and the \
                verdict composes the run's verdict over the succeeded check",
            );
        // the run's rejection stays away from the succeeded composition:
        // the closing verdict returns the unit the composition returns
        // the failed first check consumed one from the run's check count,
        // and the declared check position of the succeeded check is the
        // count of the checks that failed before it
        assert_eq!(rollback_context.failed_checks(), 1);
        assert_eq!(rollback_context.declared_check_position(), 1);

        // the verdict over two failed checks rejects: the composition
        // recomposes the run's first check failure, and both failures
        // consume from the run's check count
        let mut second_context = deposits_only("stage");
        let second_supplied = supplied.clone();
        let failing = Program::new_with_public_inputs(
            ProgramRole::Verifier,
            {
                let mut instructions = pinned_front();
                instructions.push(Instruction::Challenge {
                    label: b"zoo-check".to_vec(),
                    out_len: 32,
                });
                instructions.push(Instruction::PushProof {
                    path: b"stage-detached".to_vec(),
                    expected_type: b"multisig".to_vec(),
                });
                instructions.push(Instruction::CheckDetachedSignature {
                    key_id: public_id(1),
                });
                instructions.push(Instruction::CheckDetachedSignature {
                    key_id: public_id(2),
                });
                instructions.push(Instruction::Or {
                    first: 6,
                    second: 7,
                });
                instructions
            },
            block.clone(),
        )
        .unwrap();
        let error = second_context
            .run_verifier_program(
                "stage",
                &failing,
                None,
                &empty_update(),
                &second_supplied,
                Some(container),
                None,
            )
            .unwrap_err();
        assert_eq!(error, HOST_REASON_KEY_DECODE);
        assert_eq!(second_context.failed_checks(), 2);

        // a run whose material satisfies the first check of the ladder
        // succeeds: the declared check position of the succeeded check
        // counts no failed check before it, and the failed branch the
        // composition satisfied carries into no rejection
        let mut ladder_context = deposits_only("stage");
        let ladder_supplied = supplied.clone();
        let ladder = Program::new_with_public_inputs(
            ProgramRole::Verifier,
            {
                let mut instructions = pinned_front();
                instructions.push(Instruction::Challenge {
                    label: b"zoo-check".to_vec(),
                    out_len: 32,
                });
                instructions.push(Instruction::PushProof {
                    path: b"stage-detached".to_vec(),
                    expected_type: b"multisig".to_vec(),
                });
                instructions.push(Instruction::CheckDetachedSignature {
                    key_id: public_id(0),
                });
                // the second referenced check consumes no value: the
                // ledger is drained, the check fails, and the verdict
                // composes over the succeeded first check
                instructions.push(Instruction::CheckDetachedSignature {
                    key_id: public_id(1),
                });
                instructions.push(Instruction::Or {
                    first: 6,
                    second: 7,
                });
                instructions
            },
            block,
        )
        .unwrap();
        ladder_context
            .run_verifier_program(
                "stage",
                &ladder,
                None,
                &empty_update(),
                &ladder_supplied,
                Some(container),
                None,
            )
            .unwrap();
        assert_eq!(ladder_context.failed_checks(), 1);
        assert_eq!(ladder_context.declared_check_position(), 0);
    }

    /// the engine-family fixtures and the run tests over the deposit
    /// table
    #[cfg(feature = "mpcith")]
    mod engine_family {
        use super::*;
        use crate::mpcith::CircuitSteps;
        use crate::program::{MPCITH_SEED_LABEL, MPCITH_SEED_LEN};
        use multi_mpcith::{Circuit, Gate, Kkw18, KkwParams};
        use multi_sponge::SpongeMode;

        /// the identity relation over the key wire: one and gate keeps the
        /// engine's install rule, and one const-xor gate per remaining
        /// input carries the bit, so the outputs reproduce the witness bits
        /// whose octets are the multikey wire the statement publishes
        #[derive(Clone)]
        struct IdentityCircuit {
            inputs: u32,
            gates: Vec<Gate>,
            outputs: Vec<u32>,
        }

        impl IdentityCircuit {
            fn new(inputs: u32) -> Self {
                let mut gates = vec![Gate::And { a: 0, b: 0 }];
                for input in 1..inputs {
                    gates.push(Gate::XorConst { a: input, c: false });
                }
                Self {
                    outputs: (inputs..inputs + gates.len() as u32).collect(),
                    gates,
                    inputs,
                }
            }
        }

        impl Circuit for IdentityCircuit {
            fn num_inputs(&self) -> u32 {
                self.inputs
            }

            fn gates(&self) -> &[Gate] {
                &self.gates
            }

            fn output_wires(&self) -> &[u32] {
                &self.outputs
            }

            fn clone_box(&self) -> Box<dyn Circuit> {
                Box::new(self.clone())
            }
        }

        /// the octet bits in the suite layer's packing order
        fn bits_lsb_first(octets: &[u8]) -> Vec<bool> {
            octets
                .iter()
                .flat_map(|octet| (0..8_u32).map(move |bit| (octet >> bit) & 1 == 1))
                .collect()
        }

        /// the x25519 multikey wire the statement publishes and the
        /// relation's outputs reproduce
        fn engine_key() -> Vec<u8> {
            use multi_key::{Builder as MkBuilder, ViewBuilder as MkViewBuilder};
            let sk = MkBuilder::new(multi_codec::Codec::X25519Priv)
                .with_key_bytes(&[0x37u8; 32])
                .try_build()
                .unwrap();
            let conv = MkViewBuilder::new(&sk).conv().build().unwrap();
            Vec::from(conv.to_public_key().unwrap())
        }

        /// the site-local engine container: the relation's key wire, the
        /// proof payload, and the names the statement rules pair
        fn engine_container(payload: Vec<u8>, algorithm: &str) -> Multiproof {
            crate::Builder::new(
                crate::role::Role::Prover,
                crate::role::Family::SiteLocal(crate::role::SITE_LOCAL_BASE + 3),
                crate::role::Purpose::SiteLocal(crate::role::SITE_LOCAL_BASE + 3),
            )
            .with_key_algorithm(Codec::X25519Pub)
            .with_public_key(&engine_key())
            .with_role_name("engine-run")
            .with_algorithm_name(algorithm)
            .with_sponge_mode(SpongeMode::ACTIVE)
            .with_payload(payload)
            .try_build()
            .unwrap()
        }

        /// the witness bits and the circuit they prove: the outputs
        /// reproduce the key wire octets in the suite packing order
        fn engine_fixture() -> (Vec<bool>, IdentityCircuit) {
            let key = engine_key();
            let inputs = (key.len() * 8) as u32;
            (bits_lsb_first(&key), IdentityCircuit::new(inputs))
        }

        /// the host whose namespace deposits the ordered circuit steps
        fn deposited_engine_host(material: &[u8]) -> ScriptContext {
            let mut context = host();
            let mut supplied = SuppliedValues::new();
            supplied.insert(b"circuit-steps".to_vec(), material.to_vec());
            let prover = Program::new(
                ProgramRole::Prover,
                vec![Instruction::Push {
                    data_id: b"circuit-steps".to_vec(),
                }],
            )
            .unwrap();
            context
                .run_prover_program("stage", &prover, None, None, &supplied)
                .unwrap();
            context
        }

        /// the family program: open the deposit table, replay the canon,
        /// squeeze the shared seed under `label`, and verify the family
        /// over the deposited material
        fn engine_family_program(
            family_id: u64,
            material_ids: &[u8],
            challenge_label: &[u8],
        ) -> Program {
            let mut instructions = vec![Instruction::Open];
            instructions.extend(absorbs_over(&canonical_absorb_ids()));
            instructions.push(Instruction::Challenge {
                label: challenge_label.to_vec(),
                out_len: MPCITH_SEED_LEN,
            });
            instructions.push(Instruction::VerifyFamily {
                family_id,
                material_ids: material_ids.to_vec(),
            });
            Program::new(ProgramRole::Verifier, instructions).unwrap()
        }

        /// the proven evidence and its circuit material: the engine proof
        /// over the identity relation rides the container payload, and the
        /// material carries the ordered steps
        fn engine_evidence(algorithm: &str) -> (Multiproof, CircuitSteps) {
            let (witness_bits, circuit) = engine_fixture();
            let steps = CircuitSteps::new(&circuit, KkwParams::picnic3_l1()).unwrap();
            let binding =
                crate::mpcith_binding(&engine_container(vec![0u8; 4], algorithm)).unwrap();
            let engine = Kkw18::new(
                KkwParams::picnic3_l1(),
                &circuit,
                binding.fs_seed,
                binding.statement_digest,
            )
            .unwrap();
            let proof = engine.prove(&witness_bits, &witness_bits).unwrap();
            let evidence = engine_container(proof, algorithm);
            assert_eq!(crate::mpcith_binding(&evidence).unwrap(), binding);
            (evidence, steps)
        }

        #[test]
        fn test_engine_family_verifies_over_the_run_handoff() {
            let (evidence, steps) = engine_evidence("mpcith-rel");
            let mut context = deposited_engine_host(steps.to_bytes());
            context
                .run_verifier_program(
                    "stage",
                    &engine_family_program(
                        evidence.family().id(),
                        b"circuit-steps",
                        MPCITH_SEED_LABEL,
                    ),
                    Some(&evidence),
                    &empty_update(),
                    &SuppliedValues::new(),
                    None,
                    None,
                )
                .unwrap();
            assert_eq!(context.failed_checks(), 0);
        }

        #[test]
        fn test_engine_family_rejects_a_foreign_family_id() {
            let (evidence, steps) = engine_evidence("mpcith-rel");
            let mut context = deposited_engine_host(steps.to_bytes());
            let error = context
                .run_verifier_program(
                    "stage",
                    &engine_family_program(
                        evidence.family().id() + 1,
                        b"circuit-steps",
                        MPCITH_SEED_LABEL,
                    ),
                    Some(&evidence),
                    &empty_update(),
                    &SuppliedValues::new(),
                    None,
                    None,
                )
                .unwrap_err();
            assert_eq!(error, HOST_REASON_FAMILY);
        }

        #[test]
        fn test_engine_family_rejects_a_tampered_material_deposit() {
            let (evidence, steps) = engine_evidence("mpcith-rel");
            // a one-bit edit inside the outputs breaks the descriptor's own
            // wire bounds: the decode rejects closed
            let mut tampered = steps.to_bytes().to_vec();
            let last = tampered.len() - 1;
            tampered[last] ^= 0x01;
            let mut context = deposited_engine_host(&tampered);
            let error = context
                .run_verifier_program(
                    "stage",
                    &engine_family_program(
                        evidence.family().id(),
                        b"circuit-steps",
                        MPCITH_SEED_LABEL,
                    ),
                    Some(&evidence),
                    &empty_update(),
                    &SuppliedValues::new(),
                    None,
                    None,
                )
                .unwrap_err();
            assert_eq!(error, HOST_REASON_STEPS);

            // a descriptor the relation never proved over still decodes and
            // installs, and the engine rejects the proof at its own binding
            let key = engine_key();
            let inputs = (key.len() * 8) as u32;
            let mut gates = vec![Gate::And { a: 0, b: 0 }];
            for input in 1..inputs {
                gates.push(Gate::XorConst {
                    a: input,
                    c: input == 5,
                });
            }
            let foreign = IdentityCircuit {
                outputs: (inputs..inputs + gates.len() as u32).collect(),
                gates,
                inputs,
            };
            let foreign_steps = CircuitSteps::new(&foreign, KkwParams::picnic3_l1()).unwrap();
            let mut context = deposited_engine_host(foreign_steps.to_bytes());
            let error = context
                .run_verifier_program(
                    "stage",
                    &engine_family_program(
                        evidence.family().id(),
                        b"circuit-steps",
                        MPCITH_SEED_LABEL,
                    ),
                    Some(&evidence),
                    &empty_update(),
                    &SuppliedValues::new(),
                    None,
                    None,
                )
                .unwrap_err();
            assert!(error.contains("the engine rejects the family"));
        }

        #[test]
        fn test_engine_family_rejects_a_foreign_run_squeeze() {
            let (evidence, steps) = engine_evidence("mpcith-rel");
            let mut context = deposited_engine_host(steps.to_bytes());
            // the family program's own squeeze carries the sign-message
            // label, so the recorded squeeze is no state the engine's
            // binding derivation accepts: the run rejects before the
            // engine runs
            let error = context
                .run_verifier_program(
                    "stage",
                    &engine_family_program(
                        evidence.family().id(),
                        b"circuit-steps",
                        crate::program::SIGN_MESSAGE_LABEL,
                    ),
                    Some(&evidence),
                    &empty_update(),
                    &SuppliedValues::new(),
                    None,
                    None,
                )
                .unwrap_err();
            assert_eq!(error, HOST_REASON_CHALLENGE);
        }

        #[test]
        fn test_engine_family_rejects_a_swapped_statement() {
            let (evidence, steps) = engine_evidence("mpcith-rel");
            // the presented statement carries another name, so its digest
            // moves while the deposited material stays put: the binding
            // squeeze pairs, and the engine rejects the proof over the
            // foreign statement digest
            let swapped = engine_container(evidence.payload().to_vec(), "mpcith-rel-2");
            let mut context = deposited_engine_host(steps.to_bytes());
            let error = context
                .run_verifier_program(
                    "stage",
                    &engine_family_program(
                        swapped.family().id(),
                        b"circuit-steps",
                        MPCITH_SEED_LABEL,
                    ),
                    Some(&swapped),
                    &empty_update(),
                    &SuppliedValues::new(),
                    None,
                    None,
                )
                .unwrap_err();
            assert!(error.contains("the engine rejects the family proof"));
        }
    }
}
