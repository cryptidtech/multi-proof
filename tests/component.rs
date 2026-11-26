// SPDX-License-Identifier: Apache-2.0

//! The four canonical script components under a wasmtime harness
//!
//! The test instantiates the four committed components of
//! `src/component.rs` — `all-your-base`, `are-belong-to-us`,
//! `for-great-justice`, and `move-every-zig` — over `wasmtime`, implements
//! every imported operation of `cryptid:wacc/host@2.0.0` natively through
//! one shared [`ScriptContext`], and pins the paired-run behavior:
//!
//! - the host operations the exports call, in order and by count: one
//!   `transcript-init` in the prover (unlock) half, one seal/open pair, no
//!   `transcript-challenge` before the lock half, 14 `transcript-append`
//!   calls per half in the canonical label order (16 per half for an
//!   `XEdDSA` family, whose two specialization labels ride behind the last
//!   base step), one `evidence-validate` in the prover half and none in
//!   the lock half, one call to every binding check, and one `check-sig`
//!   over the lock's own derived challenge;
//! - the vendored WACC operations and the registry operations stay at zero
//!   calls: the canonical scripts sequence the pipeline operations and
//!   nothing else;
//! - every rejection surfaces through the exports' one result channel with
//!   the native reason.
//!
//! The committed bytes pin twice against their digest constants: through
//! an SHA2-256 recompute of the test crate, and through a blake3 recompute
//! via the crate's own hash layer.

// Every `bindgen!` invocation owns one world, and the generated code of
// each invocation lives under its own module, so the four invocations of
// the shared `cryptid:wacc/host@2.0.0` interface do not collide.
mod auth_prover {
    wasmtime::component::bindgen!({ path: "wit", world: "multiproof-auth-prover" });
}

mod auth_verifier {
    wasmtime::component::bindgen!({ path: "wit", world: "multiproof-auth-verifier" });
}

mod pop_prover {
    wasmtime::component::bindgen!({ path: "wit", world: "multiproof-pop-prover" });
}

mod pop_verifier {
    wasmtime::component::bindgen!({ path: "wit", world: "multiproof-pop-verifier" });
}

use multi_codec::Codec;
use multi_hash::Builder as HashBuilder;
use multi_key::{Builder as MultikeyBuilder, Multikey, ViewBuilder as MultikeyViewBuilder};
use multi_proof::{
    AttrId, Attributes, Declaration, Multiproof, PositionContext, Purpose, ScriptContext,
    UpdateContext, VerifyResult, create_authorization_pop, create_key_publication_pop, null_link,
};
use multi_sponge::SpongeMode;
use multi_util::Varuint;
use sha2::Digest as _;
use std::collections::BTreeMap;
use wasmtime::{
    Engine, Store,
    component::{Component, HasSelf, Linker},
};

/// the host-owned log vlad the harness fixtures share: the state's host
/// and the fixtures' records carry the same values, so the record guard
/// the host applies passes through every component run
const HARNESS_LOG_VLAD: &[u8] = b"harness log vlad";

/// the host-owned update content the harness fixtures share
const HARNESS_UPDATE_CONTENT: &[u8] = b"harness proposal content";

/// the specialization step labels of the `XEdDSA` family, in order
///
/// The labels are protocol constants of `src/xeddsa.rs`: the harness pins
/// the order the evidence's step trace carries and the host's append gate
/// absorbs.
const SPECIALIZATION_LABELS: [&[u8]; 2] = [b"montgomery-public-key", b"edwards-public-key"];

/// one recorded host operation of a script run
///
/// `transcript-append` and `transcript-challenge` carry their labels; every
/// other operation carries none.
#[derive(Clone, Debug, PartialEq, Eq)]
struct HostCall {
    /// the name of the imported operation, in WIT form
    op: &'static str,
    /// the label the script passed, if any
    label: Option<Vec<u8>>,
}

impl HostCall {
    const fn plain(op: &'static str) -> Self {
        Self { op, label: None }
    }

    const fn append(label: Option<Vec<u8>>) -> Self {
        Self {
            op: "transcript-append",
            label,
        }
    }

    fn challenge() -> Self {
        Self {
            op: "transcript-challenge",
            label: Some(multi_proof::SIGN_MESSAGE_LABEL.to_vec()),
        }
    }
}

/// the store state of one paired script run
///
/// The state wraps one [`ScriptContext`] and records every host operation
/// the two components invoke, in call order. The tests compare the records
/// against their expected sequences, and the challenge fields pin the
/// `check-sig` cross-check: the lock verifies over the challenge it
/// derived and no other.
struct HarnessState {
    /// the native host backend of the run
    host: ScriptContext,
    /// every host operation, in call order
    calls: Vec<HostCall>,
    /// the challenge the host recorded at the `transcript-challenge` call
    squeezed: Option<Vec<u8>>,
    /// the challenge the lock script handed to `check-sig`
    signed: Option<Vec<u8>>,
}

impl HarnessState {
    fn new() -> Self {
        // the canonical scripts call no check-evidence operation, so the
        // empty declaration declares nothing and binds nothing; the
        // host-owned values are the ones the fixtures' records carry, so
        // the record guard of every position-taking operation passes
        Self {
            host: ScriptContext::new(
                BTreeMap::new(),
                BTreeMap::new(),
                "wacc-run".into(),
                HARNESS_LOG_VLAD.to_vec(),
                HARNESS_UPDATE_CONTENT.to_vec(),
                Declaration::new(),
            ),
            calls: Vec::new(),
            squeezed: None,
            signed: None,
        }
    }

    /// record one host operation, with its label when the operation traces
    fn record(&mut self, op: &'static str, label: Option<&[u8]>) {
        self.calls.push(HostCall {
            op,
            label: label.map(<[u8]>::to_vec),
        });
    }

    /// how many times one operation was called
    fn count(&self, op: &str) -> usize {
        self.calls.iter().filter(|call| call.op == op).count()
    }

    /// the labels of the recorded `transcript-append` calls
    fn append_labels(&self) -> Vec<Vec<u8>> {
        self.calls
            .iter()
            .filter(|call| call.op == "transcript-append")
            .map(|call| call.label.clone().expect("append records carry labels"))
            .collect()
    }

    /// every operation that stays at zero calls through a canonical run
    ///
    /// The canonical scripts sequence only the pipeline operations: the
    /// eight vendored WACC operations and the three registry operations of
    /// the shared interface receive no call from a canonical component.
    const fn unused_operations() -> [&'static str; 11] {
        [
            "push",
            "push-value",
            "branch",
            "check-eq",
            "check-preimage",
            "check-preimage-value",
            "check-signature",
            "log",
            "pq-only-codecs",
            "kem-pop-codecs",
            "scheme-suite-registry",
        ]
    }
}

/// the wasmtime engine of the harness, built once per test process
fn harness_engine() -> Engine {
    static ENGINE: std::sync::OnceLock<Engine> = std::sync::OnceLock::new();
    ENGINE.get_or_init(Engine::default).clone()
}

/// the native host implementation of one generated world's imports
///
/// The generated trait of `cryptid:wacc/host@2.0.0` re-derives for each
/// world the macro names, and every method delegates to the operations of
/// the shared [`ScriptContext`].
macro_rules! host_impl {
    ($wit:ident) => {
        impl $wit::cryptid::wacc::host::Host for HarnessState {
            fn push(&mut self, key: String) -> bool {
                self.record("push", None);
                self.host.push(&key)
            }

            fn push_value(&mut self, data: Vec<u8>) -> bool {
                self.record("push-value", None);
                self.host.push_value(&data)
            }

            fn branch(&mut self, key: String) -> String {
                self.record("branch", None);
                self.host.branch(&key)
            }

            fn check_eq(&mut self, key: String) -> bool {
                self.record("check-eq", None);
                self.host.check_eq(&key)
            }

            fn check_preimage(&mut self, key: String) -> bool {
                self.record("check-preimage", None);
                self.host.check_preimage(&key)
            }

            fn check_preimage_value(&mut self, hash: Vec<u8>, key: String) -> bool {
                self.record("check-preimage-value", None);
                self.host.check_preimage_value(&hash, &key)
            }

            fn check_signature(&mut self, key: String, msg: String) -> bool {
                self.record("check-signature", None);
                self.host.check_signature(&key, &msg)
            }

            fn log(&mut self, text: String) -> bool {
                self.record("log", None);
                self.host.log(&text)
            }

            fn transcript_init(&mut self, name: String) {
                self.record("transcript-init", None);
                self.host.transcript_init(&name);
            }

            fn transcript_append(
                &mut self,
                name: String,
                label: Vec<u8>,
                data: Vec<u8>,
            ) -> $wit::cryptid::wacc::host::VerifyResult {
                self.record("transcript-append", Some(&label));
                $wit::cryptid::wacc::host::VerifyResult::from(
                    self.host.transcript_append(&name, &label, &data),
                )
            }

            fn transcript_challenge(
                &mut self,
                name: String,
                label: Vec<u8>,
                out_len: u32,
            ) -> Vec<u8> {
                self.record("transcript-challenge", Some(&label));
                let challenge = self.host.transcript_challenge(&name, &label, out_len);
                self.squeezed = Some(challenge.clone());
                challenge
            }

            fn transcript_seal(&mut self, name: String) -> Vec<u8> {
                self.record("transcript-seal", None);
                self.host.transcript_seal(&name)
            }

            fn transcript_open(&mut self, name: String, sealed: Vec<u8>) -> Result<(), String> {
                self.record("transcript-open", None);
                self.host.transcript_open(&name, &sealed)
            }

            fn evidence_decode(
                &mut self,
                bytes: Vec<u8>,
            ) -> Result<$wit::cryptid::wacc::host::ProofRole, String> {
                self.record("evidence-decode", None);
                self.host
                    .evidence_decode(&bytes)
                    .map($wit::cryptid::wacc::host::ProofRole::from)
            }

            fn evidence_validate(
                &mut self,
                evidence: Vec<u8>,
                position: $wit::cryptid::wacc::host::UpdatePosition,
            ) -> $wit::cryptid::wacc::host::VerifyResult {
                self.record("evidence-validate", None);
                match position.to_update_context() {
                    Ok(update) => $wit::cryptid::wacc::host::VerifyResult::from(
                        self.host.evidence_validate(&evidence, &update),
                    ),
                    Err(reason) => $wit::cryptid::wacc::host::VerifyResult::Invalid(reason),
                }
            }

            fn evidence_step_values(
                &mut self,
                evidence: Vec<u8>,
            ) -> Result<Vec<$wit::cryptid::wacc::host::TranscriptStep>, String> {
                self.record("evidence-step-values", None);
                self.host
                    .evidence_step_values(&evidence)
                    .map(|steps| steps.into_iter().map(Into::into).collect())
            }

            fn evidence_check_freshness(
                &mut self,
                evidence: Vec<u8>,
                position: $wit::cryptid::wacc::host::UpdatePosition,
            ) -> $wit::cryptid::wacc::host::VerifyResult {
                self.record("evidence-check-freshness", None);
                match position.to_update_context() {
                    Ok(update) => $wit::cryptid::wacc::host::VerifyResult::from(
                        self.host.evidence_check_freshness(&evidence, &update),
                    ),
                    Err(reason) => $wit::cryptid::wacc::host::VerifyResult::Invalid(reason),
                }
            }

            fn evidence_check_path(
                &mut self,
                evidence: Vec<u8>,
                position: $wit::cryptid::wacc::host::UpdatePosition,
            ) -> $wit::cryptid::wacc::host::VerifyResult {
                self.record("evidence-check-path", None);
                match position.to_update_context() {
                    Ok(update) => $wit::cryptid::wacc::host::VerifyResult::from(
                        self.host.evidence_check_path(&evidence, &update),
                    ),
                    Err(reason) => $wit::cryptid::wacc::host::VerifyResult::Invalid(reason),
                }
            }

            fn evidence_check_key(
                &mut self,
                evidence: Vec<u8>,
                position: $wit::cryptid::wacc::host::UpdatePosition,
            ) -> $wit::cryptid::wacc::host::VerifyResult {
                self.record("evidence-check-key", None);
                match position.to_update_context() {
                    Ok(update) => $wit::cryptid::wacc::host::VerifyResult::from(
                        self.host.evidence_check_key(&evidence, &update),
                    ),
                    Err(reason) => $wit::cryptid::wacc::host::VerifyResult::Invalid(reason),
                }
            }

            fn check_sig(
                &mut self,
                evidence: Vec<u8>,
                position: $wit::cryptid::wacc::host::UpdatePosition,
                challenge: Vec<u8>,
            ) -> $wit::cryptid::wacc::host::VerifyResult {
                self.record("check-sig", None);
                self.signed = Some(challenge.clone());
                match position.to_update_context() {
                    Ok(update) => $wit::cryptid::wacc::host::VerifyResult::from(
                        self.host.check_sig(&evidence, &update, &challenge),
                    ),
                    Err(reason) => $wit::cryptid::wacc::host::VerifyResult::Invalid(reason),
                }
            }

            fn pq_only_codecs(&mut self) -> Vec<u64> {
                self.record("pq-only-codecs", None);
                self.host.pq_only_codecs()
            }

            fn kem_pop_codecs(&mut self) -> Vec<u64> {
                self.record("kem-pop-codecs", None);
                self.host.kem_pop_codecs()
            }

            fn scheme_suite_registry(&mut self) -> Vec<(u64, String, u8, u8, u8)> {
                self.record("scheme-suite-registry", None);
                self.host.scheme_suite_registry()
            }

            fn check_evidence(
                &mut self,
                evidence: Vec<u8>,
                position: $wit::cryptid::wacc::host::UpdatePosition,
            ) -> $wit::cryptid::wacc::host::VerifyResult {
                self.record("check-evidence", None);
                match position.to_update_context() {
                    Ok(update) => $wit::cryptid::wacc::host::VerifyResult::from(
                        self.host.check_evidence(&evidence, &update),
                    ),
                    Err(reason) => $wit::cryptid::wacc::host::VerifyResult::Invalid(reason),
                }
            }
        }
    };
}

host_impl!(auth_prover);
host_impl!(auth_verifier);
host_impl!(pop_prover);
host_impl!(pop_verifier);

/// the per-world conversions the harness shares across its four worlds
///
/// The generated record types of `cryptid:wacc/host@2.0.0` ride their
/// module, so the conversions re-derive for each world.
macro_rules! wit_impls {
    ($wit:ident) => {
        impl $wit::cryptid::wacc::host::UpdatePosition {
            /// the native update context of the record
            fn to_update_context(&self) -> Result<UpdateContext, String> {
                multi_proof::update_position(
                    &self.subject,
                    self.seq_no,
                    &self.prev_cid,
                    &self.lipmaa_cid,
                    &self.genesis_cid,
                    self.entry_version,
                    self.protocol_version,
                    &self.published_key,
                    &self.published_path,
                    &self.log_vlad,
                    &self.update_content,
                )
                .map_err(|error| error.to_string())
            }

            /// the record of one native update context
            fn from_update(update: &UpdateContext) -> Self {
                Self {
                    subject: update.subject.clone(),
                    seq_no: update.seqno,
                    prev_cid: Vec::from(&update.prev_link),
                    lipmaa_cid: Vec::from(&update.lipmaa_link),
                    genesis_cid: Vec::from(&update.log_genesis_link),
                    entry_version: update.entry_version,
                    protocol_version: update.protocol_version,
                    published_key: update.published_key.clone(),
                    published_path: update.published_path.clone(),
                    log_vlad: update.log_vlad.clone(),
                    update_content: update.update_content.clone(),
                }
            }
        }

        impl From<multi_proof::VerifyResult> for $wit::cryptid::wacc::host::VerifyResult {
            fn from(result: multi_proof::VerifyResult) -> Self {
                match result {
                    multi_proof::VerifyResult::Valid => Self::Valid,
                    multi_proof::VerifyResult::Invalid(reason) => Self::Invalid(reason),
                }
            }
        }

        impl From<Purpose> for $wit::cryptid::wacc::host::ProofRole {
            fn from(purpose: Purpose) -> Self {
                match purpose {
                    Purpose::LogEventAuthorization => Self::Authorization,
                    Purpose::KeyPublicationAuthorization => Self::ProofOfPossession,
                    Purpose::SiteLocal(code) => Self::SiteLocal(code),
                }
            }
        }

        impl From<multi_proof::TranscriptStep> for $wit::cryptid::wacc::host::TranscriptStep {
            fn from(step: multi_proof::TranscriptStep) -> Self {
                Self {
                    label: step.label,
                    data: step.data,
                }
            }
        }

        impl From<$wit::cryptid::wacc::host::VerifyResult> for multi_proof::VerifyResult {
            fn from(result: $wit::cryptid::wacc::host::VerifyResult) -> Self {
                match result {
                    $wit::cryptid::wacc::host::VerifyResult::Valid => Self::Valid,
                    $wit::cryptid::wacc::host::VerifyResult::Invalid(reason) => {
                        Self::Invalid(reason)
                    }
                }
            }
        }
    };
}

wit_impls!(auth_prover);
wit_impls!(auth_verifier);
wit_impls!(pop_prover);
wit_impls!(pop_verifier);

// -- the fixtures ---------------------------------------------------------

/// the fixture secret of the ml-dsa-65-v1 suite
fn ml_dsa_secret() -> Multikey {
    MultikeyBuilder::new(Codec::MlDsa65Priv)
        .with_key_bytes(&[0x07u8; 32])
        .try_build()
        .unwrap()
}

/// another ml-dsa-65-v1 secret, for the key-mismatch negatives
fn foreign_ml_dsa_secret() -> Multikey {
    MultikeyBuilder::new(Codec::MlDsa65Priv)
        .with_key_bytes(&[0x33u8; 32])
        .try_build()
        .unwrap()
}

/// the fixture secret of the xeddsa-x25519-v1 suite
fn x25519_secret() -> Multikey {
    MultikeyBuilder::new(Codec::X25519Priv)
        .with_key_bytes(&[0x08u8; 32])
        .try_build()
        .unwrap()
}

/// the fixture secret of the eddsa-msig-v1 suite, under the `compat` build
#[cfg(feature = "compat")]
fn ed25519_secret() -> Multikey {
    MultikeyBuilder::new_from_seed(Codec::Ed25519Priv, &[0x42u8; 32])
        .unwrap()
        .try_build()
        .unwrap()
}

/// the public key of a secret-key fixture
fn public_key(secret: &Multikey) -> Multikey {
    MultikeyViewBuilder::new(secret)
        .conv()
        .build()
        .unwrap()
        .to_public_key()
        .unwrap()
}

/// the position context the fixtures bind
fn position() -> PositionContext {
    PositionContext {
        log_genesis_link: null_link(),
        prev_link: null_link(),
        seqno: 42,
        lipmaa_link: null_link(),
        entry_version: 1,
        protocol_version: 1,
        subject: b"script-subject".to_vec(),
        log_vlad: HARNESS_LOG_VLAD.to_vec(),
        update_content: HARNESS_UPDATE_CONTENT.to_vec(),
    }
}

/// the update record of one proposed update event
///
/// The record fields mirror [`position`]; a publication adds the key it
/// publishes and the path it publishes on.
fn update_of(published_path: &str, published: Option<&Multikey>) -> UpdateContext {
    UpdateContext {
        subject: b"script-subject".to_vec(),
        seqno: 42,
        prev_link: null_link(),
        lipmaa_link: null_link(),
        log_genesis_link: null_link(),
        entry_version: 1,
        protocol_version: 1,
        published_key: published.map_or_else(Vec::new, |key| Vec::from(key.clone())),
        published_path: published_path.to_string(),
        log_vlad: HARNESS_LOG_VLAD.to_vec(),
        update_content: HARNESS_UPDATE_CONTENT.to_vec(),
    }
}

/// the ml-dsa-65-v1 key-publication evidence of the `publish/ml-dsa-65`
/// path, with its update record
fn ml_dsa_publication() -> (Vec<u8>, UpdateContext) {
    let secret = ml_dsa_secret();
    let update = update_of("publish/ml-dsa-65", Some(&public_key(&secret)));
    let pop = create_key_publication_pop(
        &secret,
        "ml-dsa-65-v1",
        update.published_path.as_bytes(),
        &position(),
    )
    .unwrap();
    (Vec::from(pop.proof), update)
}

/// the ml-dsa-65-v1 authorization evidence, with its update record
fn ml_dsa_authorization() -> (Vec<u8>, UpdateContext) {
    let secret = ml_dsa_secret();
    let update = update_of("auth/ml-dsa-65", Some(&public_key(&secret)));
    let pop = create_authorization_pop(&secret, "ml-dsa-65-v1", &position()).unwrap();
    (Vec::from(pop.proof), update)
}

/// the xeddsa-x25519-v1 key-publication evidence, with its update record
fn xeddsa_publication() -> (Vec<u8>, UpdateContext) {
    let secret = x25519_secret();
    let update = update_of("publish/xeddsa", Some(&public_key(&secret)));
    let pop = create_key_publication_pop(
        &secret,
        "xeddsa-x25519-v1",
        update.published_path.as_bytes(),
        &position(),
    )
    .unwrap();
    (Vec::from(pop.proof), update)
}

/// the eddsa-msig-v1 key-publication evidence, with its update record,
/// under the `compat` build
#[cfg(feature = "compat")]
fn ed25519_publication() -> (Vec<u8>, UpdateContext) {
    let secret = ed25519_secret();
    let update = update_of("publish/ed25519", Some(&public_key(&secret)));
    let pop = create_key_publication_pop(
        &secret,
        "eddsa-msig-v1",
        update.published_path.as_bytes(),
        &position(),
    )
    .unwrap();
    (Vec::from(pop.proof), update)
}

/// the eddsa-msig-v1 authorization evidence, with its update record, under
/// the `compat` build
#[cfg(feature = "compat")]
fn ed25519_authorization() -> (Vec<u8>, UpdateContext) {
    let secret = ed25519_secret();
    let update = update_of("auth/ed25519", Some(&public_key(&secret)));
    let pop = create_authorization_pop(&secret, "eddsa-msig-v1", &position()).unwrap();
    (Vec::from(pop.proof), update)
}

// -- the container wire helpers -------------------------------------------

/// re-encode a decoded multiproof container byte for byte, with
/// caller-supplied attributes and family payload
fn encode_container(
    mp: &Multiproof,
    comment: &str,
    attributes: &Attributes,
    payload: &[u8],
) -> Vec<u8> {
    let mut wire: Vec<u8> = multi_proof::SIGIL.into();
    wire.extend_from_slice(&Vec::from(Varuint(multi_proof::CONTAINER_VERSION)));
    wire.extend_from_slice(&Vec::from(Varuint(mp.role().id())));
    wire.extend_from_slice(&Vec::from(Varuint(mp.family().id())));
    wire.extend_from_slice(&Vec::from(Varuint(mp.purpose().id())));
    let comment_bytes = comment.as_bytes();
    wire.extend_from_slice(&Vec::from(Varuint(comment_bytes.len() as u64)));
    wire.extend_from_slice(comment_bytes);
    wire.extend_from_slice(&Vec::from(Varuint(attributes.len() as u64)));
    for (id, value) in attributes {
        wire.extend_from_slice(&Vec::from(Varuint(u64::from(id.code()))));
        wire.extend_from_slice(&Vec::from(Varuint(value.len() as u64)));
        wire.extend_from_slice(value);
    }
    wire.extend_from_slice(&Vec::from(Varuint(payload.len() as u64)));
    wire.extend_from_slice(payload);
    wire
}

/// the wire of an evidence whose transcript-mode attribute claims the
/// build's other mode
fn container_claiming_foreign_mode(wire: &[u8]) -> Vec<u8> {
    let mp = Multiproof::try_from(wire).unwrap();
    let flip = 1 - SpongeMode::ACTIVE.as_u8();
    let mut attributes = mp.attributes.clone();
    attributes.insert(AttrId::SpongeMode, Vec::from(Varuint(u64::from(flip))));
    encode_container(&mp, &mp.comment, &attributes, mp.payload())
}

/// the wire of an evidence whose scheme-suite attribute names a
/// gate-pending suite instead of the implemented one
fn container_with_suite(wire: &[u8], suite: &str) -> Vec<u8> {
    let mp = Multiproof::try_from(wire).unwrap();
    let mut attributes = mp.attributes.clone();
    attributes.insert(AttrId::SchemeSuite, suite.as_bytes().to_vec());
    encode_container(&mp, &mp.comment, &attributes, mp.payload())
}

/// the wire of an evidence whose family payload carries one flipped byte
fn container_with_tampered_payload(wire: &[u8]) -> Vec<u8> {
    let mp = Multiproof::try_from(wire).unwrap();
    let mut payload = mp.payload().to_vec();
    let last = payload.len() - 1;
    payload[last] ^= 0xff;
    encode_container(&mp, &mp.comment, &mp.attributes, &payload)
}

// -- the runners ------------------------------------------------------------

/// run one paired prover/lock round trip of two committed components over
/// one shared host state
///
/// The prover export produces the sealed prover-state blob the lock export
/// opens; the two halves share one [`HarnessState`], whose call records
/// pin the sequence. A failed prover half hands the lock an empty blob,
/// and both halves reject at their own kind gates before any state is
/// touched.
macro_rules! paired_runner {
    ($runner:ident, $prover:ident, $lock:ident, $prover_world:ident, $lock_world:ident,
     $prover_call:ident, $lock_call:ident, $prover_wasm:expr, $lock_wasm:expr) => {
        fn $runner(
            evidence: &[u8],
            prover_update: &UpdateContext,
            lock_update: &UpdateContext,
        ) -> (Result<Vec<u8>, String>, VerifyResult, HarnessState) {
            let engine = harness_engine();
            let prover_component = Component::from_binary(&engine, $prover_wasm).unwrap();
            let lock_component = Component::from_binary(&engine, $lock_wasm).unwrap();

            let mut store = Store::new(&engine, HarnessState::new());

            let mut prover_linker = Linker::new(&engine);
            $prover::cryptid::wacc::host::add_to_linker::<_, HasSelf<_>>(
                &mut prover_linker,
                |state| state,
            )
            .unwrap();
            let mut lock_linker = Linker::new(&engine);
            $lock::cryptid::wacc::host::add_to_linker::<_, HasSelf<_>>(&mut lock_linker, |state| {
                state
            })
            .unwrap();

            let prover_position =
                $prover::cryptid::wacc::host::UpdatePosition::from_update(prover_update);
            let lock_position =
                $lock::cryptid::wacc::host::UpdatePosition::from_update(lock_update);

            let prover =
                $prover::$prover_world::instantiate(&mut store, &prover_component, &prover_linker)
                    .unwrap();
            let sealed = prover
                .$prover_call(&mut store, evidence, &prover_position)
                .unwrap();

            let lock =
                $lock::$lock_world::instantiate(&mut store, &lock_component, &lock_linker).unwrap();
            let blob = sealed.clone().unwrap_or_default();
            let verdict = lock
                .$lock_call(&mut store, evidence, &lock_position, &blob)
                .unwrap();

            (sealed, VerifyResult::from(verdict), store.into_data())
        }
    };
}

paired_runner!(
    run_pop_pair,
    pop_prover,
    pop_verifier,
    MultiproofPopProver,
    MultiproofPopVerifier,
    call_all_your_base,
    call_are_belong_to_us,
    multi_proof::ALL_YOUR_BASE_WASM,
    multi_proof::ARE_BELONG_TO_US_WASM
);

paired_runner!(
    run_auth_pair,
    auth_prover,
    auth_verifier,
    MultiproofAuthProver,
    MultiproofAuthVerifier,
    call_for_great_justice,
    call_move_every_zig,
    multi_proof::FOR_GREAT_JUSTICE_WASM,
    multi_proof::MOVE_EVERY_ZIG_WASM
);

/// run the lock export of the proof-of-possession pair alone, over a fresh
/// host state with no prior prover run
fn run_lock_only(
    evidence: &[u8],
    update: &UpdateContext,
    prover_state: &[u8],
) -> (VerifyResult, HarnessState) {
    let engine = harness_engine();
    let component = Component::from_binary(&engine, multi_proof::ARE_BELONG_TO_US_WASM).unwrap();
    let mut store = Store::new(&engine, HarnessState::new());
    let mut linker = Linker::new(&engine);
    pop_verifier::cryptid::wacc::host::add_to_linker::<_, HasSelf<_>>(&mut linker, |state| state)
        .unwrap();
    let position = pop_verifier::cryptid::wacc::host::UpdatePosition::from_update(update);
    let lock =
        pop_verifier::MultiproofPopVerifier::instantiate(&mut store, &component, &linker).unwrap();
    let verdict = lock
        .call_are_belong_to_us(&mut store, evidence, &position, prover_state)
        .unwrap();

    (VerifyResult::from(verdict), store.into_data())
}

// -- the expected-call builders ---------------------------------------------

/// the labels of one evidence's statement trace as the host reports them
fn trace_labels(evidence: &[u8]) -> Vec<Vec<u8>> {
    let host = ScriptContext::new(
        BTreeMap::new(),
        BTreeMap::new(),
        "labels".into(),
        HARNESS_LOG_VLAD.to_vec(),
        HARNESS_UPDATE_CONTENT.to_vec(),
        Declaration::new(),
    );
    host.evidence_step_values(evidence)
        .unwrap()
        .into_iter()
        .map(|step| step.label)
        .collect()
}

/// the expected host-call sequence of one successful paired run
///
/// The prover half runs first, then the lock half over the same host
/// state.
fn expected_paired_calls(labels: &[Vec<u8>]) -> Vec<HostCall> {
    let step = |label: &Vec<u8>| HostCall::append(Some(label.clone()));
    let mut expected = vec![
        // the prover half: gate, then the traced namespace, then the seal
        HostCall::plain("evidence-decode"),
        HostCall::plain("evidence-validate"),
        HostCall::plain("transcript-init"),
        HostCall::plain("evidence-step-values"),
    ];
    expected.extend(labels.iter().map(step));
    expected.push(HostCall::plain("transcript-seal"));
    // the lock half: no transcript-init, no evidence-validate; the open is
    // the state handoff and its appends re-trace the same labels
    expected.push(HostCall::plain("evidence-decode"));
    expected.push(HostCall::plain("transcript-open"));
    expected.push(HostCall::plain("evidence-step-values"));
    expected.extend(labels.iter().map(step));
    expected.push(HostCall::challenge());
    expected.push(HostCall::plain("evidence-check-freshness"));
    expected.push(HostCall::plain("evidence-check-path"));
    expected.push(HostCall::plain("evidence-check-key"));
    expected.push(HostCall::plain("check-sig"));
    expected
}

/// where the lock half starts in a successful run's recorded calls
const fn lock_start(labels: &[Vec<u8>]) -> usize {
    // decode, validate, init, steps, appends, seal
    5 + labels.len()
}

/// the native reason of the first failing check the pipeline runs over a
/// foreign position record
fn native_pipeline_reason(evidence: &[u8], update: &UpdateContext) -> String {
    let mp = Multiproof::try_from(evidence).unwrap();
    multi_proof::verify_evidence(&mp, update, None)
        .unwrap_err()
        .to_string()
}

/// the paired run over an evidence that both halves reject at decode, with
/// the surfaced reasons pinned against the native decode error
fn assert_decode_rejects(evidence: &[u8], update: &UpdateContext) {
    let native = Multiproof::try_from(evidence)
        .map(|_| String::from("decodes"))
        .unwrap_err()
        .to_string();
    let (sealed, verdict, state) = run_pop_pair(evidence, update, update);
    assert_eq!(sealed, Err(native.clone()));
    assert_eq!(verdict, VerifyResult::Invalid(native));
    assert_eq!(
        state.calls,
        vec![
            HostCall::plain("evidence-decode"),
            HostCall::plain("evidence-decode"),
        ]
    );
}

// -- the paired-run pins -----------------------------------------------------

#[test]
fn test_paired_ml_dsa_run_pins_the_host_calls() {
    let (evidence, update) = ml_dsa_publication();
    let labels = trace_labels(&evidence);
    assert_eq!(
        labels.len(),
        multi_proof::transcript::STEP_LABELS.len(),
        "an ml-dsa evidence traces the fourteen base steps alone"
    );
    let (sealed, verdict, state) = run_pop_pair(&evidence, &update, &update);

    // the sealed blob is the prover state the lock opens
    assert!(sealed.as_ref().is_ok_and(|blob| !blob.is_empty()));
    assert_eq!(verdict, VerifyResult::Valid);

    // the full sequence pins the explicit per-step behavior and the relay
    // retirement: no publication append, no vendored operation, and the
    // lock re-traces instead of revalidating
    assert_eq!(state.calls, expected_paired_calls(&labels));

    // the named counts
    assert_eq!(state.count("transcript-init"), 1);
    assert_eq!(state.count("transcript-seal"), 1);
    assert_eq!(state.count("transcript-open"), 1);
    assert_eq!(state.count("transcript-challenge"), 1);
    assert_eq!(state.count("transcript-append"), 2 * labels.len());
    assert_eq!(state.count("evidence-decode"), 2);
    assert_eq!(state.count("evidence-validate"), 1);
    assert_eq!(state.count("evidence-step-values"), 2);
    assert_eq!(state.count("evidence-check-freshness"), 1);
    assert_eq!(state.count("evidence-check-path"), 1);
    assert_eq!(state.count("evidence-check-key"), 1);
    assert_eq!(state.count("check-sig"), 1);
    for op in HarnessState::unused_operations() {
        assert_eq!(state.count(op), 0, "{op} received no call");
    }

    // the challenge the lock verified over is its own derived challenge
    assert_eq!(state.signed, state.squeezed);
}

#[test]
fn test_paired_xeddsa_run_pins_the_specialization_steps() {
    let (evidence, update) = xeddsa_publication();
    let base = multi_proof::transcript::STEP_LABELS.len();
    let labels = trace_labels(&evidence);
    assert_eq!(labels.len(), base + SPECIALIZATION_LABELS.len());
    assert_eq!(&labels[base..], &SPECIALIZATION_LABELS.to_vec());
    let (sealed, verdict, state) = run_pop_pair(&evidence, &update, &update);

    assert!(sealed.as_ref().is_ok_and(|blob| !blob.is_empty()));
    assert_eq!(verdict, VerifyResult::Valid);
    assert_eq!(state.calls, expected_paired_calls(&labels));

    // both halves re-trace the specialization appends in order
    let traced = state.append_labels();
    assert_eq!(&traced[base..labels.len()], &SPECIALIZATION_LABELS.to_vec());
    assert_eq!(
        &traced[labels.len() + base..],
        &SPECIALIZATION_LABELS.to_vec()
    );
    assert_eq!(state.count("transcript-append"), 2 * labels.len());
    assert_eq!(state.signed, state.squeezed);
}

#[test]
fn test_paired_authorization_run_pins_the_host_calls() {
    let (evidence, update) = ml_dsa_authorization();
    let labels = trace_labels(&evidence);
    assert_eq!(
        labels.len(),
        multi_proof::transcript::STEP_LABELS.len(),
        "an authorization evidence traces the fourteen base steps alone"
    );
    let (sealed, verdict, state) = run_auth_pair(&evidence, &update, &update);

    assert!(sealed.as_ref().is_ok_and(|blob| !blob.is_empty()));
    assert_eq!(verdict, VerifyResult::Valid);
    assert_eq!(state.calls, expected_paired_calls(&labels));
    assert_eq!(state.count("transcript-append"), 2 * labels.len());
    assert_eq!(state.signed, state.squeezed);
}

#[cfg(feature = "compat")]
#[test]
fn test_paired_ed25519_runs_in_the_compat_builds() {
    // both kinds of one compat suite: the publication entry drives the
    // proof-of-possession pair, the authorization entry drives the
    // authorization pair
    for (evidence, update) in [
        {
            let (evidence, update) = ed25519_publication();
            (evidence, update)
        },
        {
            let (evidence, update) = ed25519_authorization();
            (evidence, update)
        },
    ] {
        let labels = trace_labels(&evidence);
        assert_eq!(labels.len(), multi_proof::transcript::STEP_LABELS.len());
        let is_publication = Multiproof::try_from(evidence.as_slice()).unwrap().purpose()
            == Purpose::KeyPublicationAuthorization;
        let (sealed, verdict, state) = if is_publication {
            run_pop_pair(&evidence, &update, &update)
        } else {
            run_auth_pair(&evidence, &update, &update)
        };
        assert!(sealed.as_ref().is_ok_and(|blob| !blob.is_empty()));
        assert_eq!(verdict, VerifyResult::Valid);
        assert_eq!(state.calls, expected_paired_calls(&labels));
        assert_eq!(state.signed, state.squeezed);
    }
}

// -- the rejection pins ------------------------------------------------------

#[test]
fn test_the_wrong_kind_rejects_in_every_export() {
    let (pop_evidence, pop_update) = ml_dsa_publication();
    let (auth_evidence, auth_update) = ml_dsa_authorization();
    let wrong_kind = "evidence kind does not match this export";

    // the proof-of-possession pair rejects the authorization kind's
    // evidence, and the authorization pair the other way around: both
    // halves of each run exit at the decode's kind gate
    let (sealed, verdict, state) = run_pop_pair(&auth_evidence, &auth_update, &auth_update);
    assert_eq!(sealed, Err(wrong_kind.to_string()));
    assert_eq!(verdict, VerifyResult::Invalid(wrong_kind.to_string()));
    assert_eq!(
        state.calls,
        vec![
            HostCall::plain("evidence-decode"),
            HostCall::plain("evidence-decode"),
        ]
    );

    let (sealed, verdict, state) = run_auth_pair(&pop_evidence, &pop_update, &pop_update);
    assert_eq!(sealed, Err(wrong_kind.to_string()));
    assert_eq!(verdict, VerifyResult::Invalid(wrong_kind.to_string()));
    assert_eq!(
        state.calls,
        vec![
            HostCall::plain("evidence-decode"),
            HostCall::plain("evidence-decode"),
        ]
    );
}

#[test]
fn test_the_wrong_sigil_rejects_at_decode() {
    let (_, update) = ml_dsa_publication();

    // the script container sigil is not the evidence sigil: the wrapped
    // bytes carry no statement, so the decode reports the missing sigil
    let script_wire: Vec<u8> = multi_proof::VerifierScript::from(Vec::new()).into();
    assert_decode_rejects(&script_wire, &update);

    // the retired statement sigil reports its removal
    let mut removed = Vec::from(Varuint(0xd0_1330u64));
    removed.extend_from_slice(b"wasm-bytes");
    assert_decode_rejects(&removed, &update);
}

#[test]
fn test_a_tampered_proof_payload_rejects_at_the_check_sig() {
    let (evidence, update) = ml_dsa_publication();
    let labels = trace_labels(&evidence);
    let tampered = container_with_tampered_payload(&evidence);

    let (sealed, verdict, state) = run_pop_pair(&tampered, &update, &update);

    // the decode-level statement rules do not re-verify the payload: the
    // prover half still seals and the lock half still runs its full
    // sequence — the tamper changes the verdict, not the flow
    assert!(sealed.is_ok());
    assert_eq!(state.calls, expected_paired_calls(&labels));
    assert!(verdict.is_invalid());

    // the surfaced reason is the signature check's own failure
    let challenge = state
        .signed
        .expect("the check-sig call received a challenge");
    let native = {
        let mp = Multiproof::try_from(tampered.as_slice()).unwrap();
        multi_proof::verify_proof(&mp, challenge.as_slice().try_into().unwrap(), None)
            .unwrap_err()
            .to_string()
    };
    assert_eq!(verdict, VerifyResult::Invalid(native));
}

#[test]
fn test_a_freshness_mismatch_rejects_at_the_gate_and_the_check() {
    let (evidence, update) = ml_dsa_publication();
    let labels = trace_labels(&evidence);

    // the position's freshness derivation is what the evidence binds: a
    // record of another seqno rejects the prover's gate outright, and a
    // lock half that receives the foreign record rejects at its own
    // freshness check once the re-trace is done
    let mut foreign = update.clone();
    foreign.seqno = 43;
    let native = native_pipeline_reason(&evidence, &foreign);
    let expected = expected_paired_calls(&labels);

    // the foreign record in both halves: the prover exits at the gate, no
    // state seals, and the lock exits at the open over the fresh host
    let (sealed, verdict, state) = run_pop_pair(&evidence, &foreign, &foreign);
    assert_eq!(sealed, Err(native.clone()));
    assert_eq!(
        verdict,
        VerifyResult::Invalid("the namespace is not bound to this run".to_string()),
    );
    assert_eq!(
        state.calls,
        vec![
            HostCall::plain("evidence-decode"),
            HostCall::plain("evidence-validate"),
            HostCall::plain("evidence-decode"),
            HostCall::plain("transcript-open"),
        ]
    );

    // the split record: the prover seals over its record, and the lock's
    // own freshness check carries the verdict after the re-trace
    let (sealed, verdict, state) = run_pop_pair(&evidence, &update, &foreign);
    assert!(sealed.is_ok());
    assert_eq!(verdict, VerifyResult::Invalid(native));
    assert_eq!(&state.calls[..], &expected[..expected.len() - 3]);

    // the lock derives the challenge, then stops at the failed freshness
    // check: the check-sig call never receives a challenge
    assert!(state.signed.is_none());
    assert!(state.squeezed.is_some());
}

#[test]
fn test_the_path_mismatch_rejects_at_the_path_check() {
    let (evidence, update) = ml_dsa_publication();
    let labels = trace_labels(&evidence);

    // the evidence's context attribute binds the publication path: a
    // record that names another path fails the path check
    let mut foreign = update;
    foreign.published_path = "publish/other".to_string();

    let native = native_pipeline_reason(&evidence, &foreign);
    let (sealed, verdict, state) = run_pop_pair(&evidence, &foreign, &foreign);

    // the prover half completes: the gate does not consult the path
    assert!(sealed.is_ok());
    assert_eq!(verdict, VerifyResult::Invalid(native));
    let expected = expected_paired_calls(&labels);
    let prover_len = lock_start(&labels);
    let lock_calls = 6 + labels.len(); // the lock stops after the path check
    assert_eq!(&state.calls[..prover_len], &expected[..prover_len]);
    assert_eq!(
        &state.calls[prover_len..],
        &expected[prover_len..prover_len + lock_calls]
    );
}

#[test]
fn test_the_key_mismatch_rejects_at_the_key_check() {
    let (evidence, update) = ml_dsa_publication();
    let labels = trace_labels(&evidence);

    // the proof-of-possession kind binds the key the record publishes: a
    // record of another key fails the key check
    let mut foreign = update;
    foreign.published_key = Vec::from(public_key(&foreign_ml_dsa_secret()));

    let native = native_pipeline_reason(&evidence, &foreign);
    let (sealed, verdict, state) = run_pop_pair(&evidence, &foreign, &foreign);

    // the prover half completes, the path check passes, and the lock stops
    // after the key check
    assert!(sealed.is_ok());
    assert_eq!(verdict, VerifyResult::Invalid(native));
    let expected = expected_paired_calls(&labels);
    let prover_len = lock_start(&labels);
    let lock_calls = 7 + labels.len(); // the lock stops after the key check
    assert_eq!(&state.calls[..prover_len], &expected[..prover_len]);
    assert_eq!(
        &state.calls[prover_len..],
        &expected[prover_len..prover_len + lock_calls]
    );
}

#[test]
fn test_a_foreign_transcript_mode_rejects_at_decode() {
    let (evidence, update) = ml_dsa_publication();

    // the re-encode helper reproduces the canonical encoding byte for byte
    let mp = Multiproof::try_from(evidence.as_slice()).unwrap();
    assert_eq!(
        encode_container(&mp, &mp.comment, &mp.attributes, mp.payload()),
        evidence,
        "the helpers encode the canonical wire"
    );

    // the container that claims the build's other mode fails closed in
    // this build: under the default build it claims SHAKE256, under the
    // `fips` build it claims Keccak — the two directions of the mode rule
    let flipped = container_claiming_foreign_mode(&evidence);
    assert_decode_rejects(&flipped, &update);
}

#[test]
fn test_a_gate_pending_suite_fails_closed() {
    let (evidence, update) = ml_dsa_publication();

    // the evidence that names a registered but gate-pending suite fails
    // closed at the statement rules
    let patched = container_with_suite(&evidence, "ml-kem-768-vg-v1");
    assert_decode_rejects(&patched, &update);
}

#[test]
fn test_malformed_evidence_rejects_at_decode() {
    let (evidence, update) = ml_dsa_publication();

    // a container with trailing bytes is a decode error, not a partial
    // accept
    let mut trailing = evidence;
    trailing.extend_from_slice(b"junk");
    assert_decode_rejects(&trailing, &update);

    // the empty input and a garbage byte string do not decode
    assert_decode_rejects(&[], &update);
    assert_decode_rejects(&[0xffu8; 64], &update);
}

#[test]
fn test_a_lock_over_a_fresh_host_rejects_at_the_open() {
    let (evidence, update) = ml_dsa_publication();
    let (sealed, _, _) = run_pop_pair(&evidence, &update, &update);
    let blob = sealed.unwrap();

    // a lock run over a host that sealed nothing cannot open the blob: the
    // handoff is the re-trace's precondition, and the fresh namespace
    // rejects the open before any pairing question exists
    let (verdict, state) = run_lock_only(&evidence, &update, &blob);
    assert_eq!(
        verdict,
        VerifyResult::Invalid("the namespace is not bound to this run".to_string())
    );
    assert_eq!(
        state.calls,
        vec![
            HostCall::plain("evidence-decode"),
            HostCall::plain("transcript-open"),
        ]
    );
}

// -- the host gate pins ------------------------------------------------------

/// trace the whole statement trace of one evidence into a fresh namespace
fn trace(host: &mut ScriptContext, evidence: &[u8]) {
    for step in host.evidence_step_values(evidence).unwrap() {
        assert_eq!(
            host.transcript_append("wacc-pop", &step.label, &step.data),
            VerifyResult::Valid,
            "the append of {} absorbed",
            String::from_utf8_lossy(&step.label),
        );
    }
}

#[test]
fn test_the_append_gate_rejects_tampered_labels_and_order() {
    let labels: Vec<Vec<u8>> = multi_proof::transcript::STEP_LABELS
        .iter()
        .map(|label| label.to_vec())
        .collect();
    let step_names = multi_proof::transcript::STEP_LABELS;
    let mut host = ScriptContext::new(
        BTreeMap::new(),
        BTreeMap::new(),
        "wacc-run".into(),
        HARNESS_LOG_VLAD.to_vec(),
        HARNESS_UPDATE_CONTENT.to_vec(),
        Declaration::new(),
    );
    host.transcript_init("wacc-pop");

    // the trace starts at the first base step: a later label rejects and
    // names the expected step
    assert_eq!(
        host.transcript_append("wacc-pop", &labels[7], &labels[7]),
        VerifyResult::Invalid(format!(
            "the expected next step is {}",
            String::from_utf8_lossy(step_names[0]),
        )),
    );

    // the first step absorbs, and its repeat rejects with the next step
    // named
    assert_eq!(
        host.transcript_append("wacc-pop", &labels[0], b"data"),
        VerifyResult::Valid,
    );
    assert_eq!(
        host.transcript_append("wacc-pop", &labels[0], b"data"),
        VerifyResult::Invalid(format!(
            "the expected next step is {}",
            String::from_utf8_lossy(step_names[1]),
        )),
    );
}

#[test]
fn test_the_append_gate_rejects_after_the_seal_and_the_trace() {
    let (evidence, _) = ml_dsa_publication();
    let step_names = multi_proof::transcript::STEP_LABELS;
    let mut host = ScriptContext::new(
        BTreeMap::new(),
        BTreeMap::new(),
        "wacc-run".into(),
        HARNESS_LOG_VLAD.to_vec(),
        HARNESS_UPDATE_CONTENT.to_vec(),
        Declaration::new(),
    );
    host.transcript_init("wacc-pop");
    trace(&mut host, &evidence);

    // the base trace is done: a further base append names the first
    // specialization step the gate admits before the seal
    assert_eq!(
        host.transcript_append("wacc-pop", step_names[0], b"data"),
        VerifyResult::Invalid(format!(
            "the expected next step is {}",
            String::from_utf8_lossy(SPECIALIZATION_LABELS[0]),
        )),
    );

    // the seal of the run leaves no namespace that absorbs: the paired run
    // is the only consumer of the sealed state
    assert_ne!(host.transcript_seal("wacc-pop"), Vec::<u8>::new());
    assert_eq!(
        host.transcript_append("wacc-pop", step_names[0], b"data"),
        VerifyResult::Invalid("the sealed state does not absorb".to_string()),
    );
}

#[test]
fn test_the_check_sig_cross_check_pairs_the_challenge() {
    let (evidence, update) = ml_dsa_publication();
    let mut host = ScriptContext::new(
        BTreeMap::new(),
        BTreeMap::new(),
        "wacc-run".into(),
        HARNESS_LOG_VLAD.to_vec(),
        HARNESS_UPDATE_CONTENT.to_vec(),
        Declaration::new(),
    );
    host.transcript_init("wacc-pop");
    trace(&mut host, &evidence);

    let challenge = host.transcript_challenge("wacc-pop", multi_proof::SIGN_MESSAGE_LABEL, 32);
    assert_eq!(challenge.len(), 32);
    assert_eq!(
        host.check_sig(&evidence, &update, &challenge),
        VerifyResult::Valid
    );

    // a challenge that is not the namespace's squeeze does not pair
    assert_eq!(
        host.check_sig(&evidence, &update, &[9u8; 32]),
        VerifyResult::Invalid("the challenge does not pair with the named transcript".to_string()),
    );

    // a challenge of the wrong length does not pair either
    assert_eq!(
        host.check_sig(&evidence, &update, &[0u8; 16]),
        VerifyResult::Invalid("the challenge does not pair with the named transcript".to_string()),
    );
}

// -- the artifact pins -------------------------------------------------------

/// the component-model magic the build script's load-time gate checks
const COMPONENT_MAGIC: [u8; 8] = [0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00];

#[test]
fn test_the_committed_artifacts_hash_to_their_pins() {
    for artifact in multi_proof::CANONICAL_SCRIPTS {
        assert_eq!(
            &artifact.bytes[..8],
            &COMPONENT_MAGIC[..],
            "the committed bytes of {artifact:?} are a component-model binary",
        );
        // blake3-256 through the crate's own hash layer
        let mut builder = HashBuilder::new(Codec::Blake3).unwrap();
        builder.output_len(32);
        builder.update(artifact.bytes);
        let digest = builder.try_build().unwrap().as_ref().to_vec();
        assert_eq!(digest, artifact.blake3.to_vec());

        // sha2-256 through the test crate's hash
        let digest = sha2::Sha256::digest(artifact.bytes);
        assert_eq!(digest.as_slice(), &artifact.sha2_256);
    }
}

#[test]
fn test_every_component_imports_exactly_the_wacc_host_interface() {
    let engine = harness_engine();
    for artifact in multi_proof::CANONICAL_SCRIPTS {
        let component = Component::from_binary(&engine, artifact.bytes).unwrap();
        let component_type = component.component_type();
        let imports: Vec<&str> = component_type
            .imports(&engine)
            .map(|(name, _)| name)
            .collect();
        assert_eq!(
            imports,
            ["cryptid:wacc/host@2.0.0"],
            "the one import surface of the component {artifact:?}",
        );
    }
}

#[test]
fn test_every_component_exports_its_one_kind_served_function() {
    let engine = harness_engine();
    let exports_by_kind: Vec<(multi_proof::ScriptArtifact, &'static str)> = vec![
        (multi_proof::CANONICAL_AUTH_PROVER, "for-great-justice"),
        (multi_proof::CANONICAL_AUTH_VERIFIER, "move-every-zig"),
        (multi_proof::CANONICAL_POP_PROVER, "all-your-base"),
        (multi_proof::CANONICAL_POP_VERIFIER, "are-belong-to-us"),
    ];
    for (artifact, export) in exports_by_kind {
        let component = Component::from_binary(&engine, artifact.bytes).unwrap();
        let component_type = component.component_type();
        let exports: Vec<&str> = component_type
            .exports(&engine)
            .map(|(name, _)| name)
            .collect();
        assert_eq!(
            exports,
            [export],
            "the one function the export surface of the component {artifact:?} carries",
        );
        // the export name pairs with the kind the artifact carries: the
        // authorization pair serves the authorization kind, the
        // proof-of-possession pair the other kind
        match artifact.kind {
            multi_proof::ScriptKind::Authorization => {
                assert!(export == "for-great-justice" || export == "move-every-zig");
            }
            multi_proof::ScriptKind::ProofOfPossession => {
                assert!(export == "all-your-base" || export == "are-belong-to-us");
            }
        }
    }
}

#[test]
fn test_the_guest_wit_files_are_the_root_wit() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    for name in [
        "all-your-base",
        "are-belong-to-us",
        "for-great-justice",
        "move-every-zig",
    ] {
        for file in ["wit/pop.wit", "wit/deps/wacc.wit"] {
            let guest = std::fs::read(root.join("components").join(name).join(file)).unwrap();
            let root_file = std::fs::read(root.join(file)).unwrap();
            assert_eq!(
                guest, root_file,
                "components/{name}/{file} differs from the root {file}",
            );
        }
    }
}
