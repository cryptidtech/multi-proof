// SPDX-License-Identifier: Apache-2.0

//! End-to-end harness of the committed `all-your-base` relay component.
//!
//! The harness instantiates the committed bytes through wasmtime, supplies
//! every `pop` host import of `wit/pop.wit`, and delegates them to the
//! native prover and verifier APIs. The relay exports round trip a
//! publication of each active family and reject the negative cases: a
//! non-key-publication role, tampered proof data, a site-local proof
//! system, a transcript-mode mismatch, and containers the header gate
//! refuses. The host re-proves the digest pins of the committed bytes
//! before instantiation, mirroring the wacc rule.
//!
//! Two boundaries hold by construction here. The wasmtime store carries no
//! `SignStateGuard`, so the component-mediated verification of a stateful
//! codec fails closed with `StatefulKeyUnguarded`; the integration round
//! wires the shared wacc guard through the component host. And the
//! ML-KEM `MPCitH` suites stayed registered but inactive after the committed
//! gate report `multi-mpcith/docs/gate-reports/ml-kem-g1.md`, so the relay
//! cannot carry an ML-KEM publication in this build: the harness pins the
//! prover's fail-closed rejection and the fail-closed relay verification of
//! a re-labeled statement instead of a round trip.

use multi_codec::Codec;
use multi_hash::Multihash;
use multi_key::{Builder as MultikeyBuilder, Multikey};
use multi_proof::component::{
    ALL_YOUR_BASE_BLAKE3, ALL_YOUR_BASE_HASH, ALL_YOUR_BASE_SHA2_256, ALL_YOUR_BASE_WASM,
};
use multi_proof::freshness::PositionContext;
use multi_proof::{
    AttrId, Builder as StatementBuilder, Error, Multiproof, MultiproofError,
    create_authorization_pop, create_key_publication_pop, verify_key_publication_pop,
};
use multi_trait::{Null as _, TryDecodeFrom as _};
use multi_transcript::Multitranscript;
use multi_util::{CodecInfo as _, Varuint};
use std::fmt::Write as _;

wasmtime::component::bindgen!({
    path: "wit",
    world: "all-your-base-script",
});

use crate::cryptid::multiproof::pop::{
    ProofRole as RelayProofRole, VerifyResult as RelayVerifyResult,
};

/// the application context the publication statements of these tests
/// publish into
const CONTEXT: &[u8] = b"pop-component-context";

/// the published path the relay appends with its statement data
const PUBLISHED_PATH: &str = "example/published-key-path";

/// the committed blake3-256 digest of the committed component bytes,
/// regenerated with an independent scratch build of the blake3 crate and
/// pinned here against build-script drift
const BLAKE3_KAT_HEX: &str = "abd701d969529f8ecc9ab33ba0e203f19088046001f62146b880710e0e127139";

/// the committed SHA2-256 digest of the committed component bytes,
/// regenerated with the `sha256sum` coreutils command and pinned here
/// against build-script drift
const SHA2_256_KAT_HEX: &str = "a5a31a791d8d78ec3c2b635ec7ec39e1c658cc69e0f6a1ebcb738f62b34682ef";

/// the wasm component bytes magic and component-model layer version
const COMPONENT_MAGIC: [u8; 8] = [0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00];

/// the fail-closed bound of a relay-supplied label: a label the relay gate
/// cannot bound rejects instead of absorbing unbounded host work
const LABEL_CAP: usize = 128;

/// the fail-closed bound of a single script absorb, in place of unbounded
/// host-owned memory; the integration round binds the same absorb surface
/// to its fuel table
const SCRIPT_ABSORB_CAP: usize = 1 << 20;

/// the fail-closed bound of a single challenge squeeze
const SCRIPT_CHALLENGE_CAP: u32 = 1 << 10;

// -- host imports -----------------------------------------------------------

/// the host state the component sees: the position values of the pending
/// publication and the script transcript of the verification
struct HostState {
    position: PositionContext,
    transcript: Option<Multitranscript>,
}

impl HostState {
    /// a host state over the fixed position of the relay calls
    fn new(position: &PositionContext) -> Self {
        Self {
            position: position.clone(),
            transcript: None,
        }
    }
}

/// the verify-result of a delegated native failure
const fn relay_invalid(reason: String) -> RelayVerifyResult {
    RelayVerifyResult::Invalid(reason)
}

/// decode a multiproof container without verifying it
///
/// none when the bytes do not decode, the proof role cannot parse, or ...
/// see the `decode-multiproof` import of `wit/pop.wit`
fn decode_delegate(bytes: &[u8]) -> Option<(u64, RelayProofRole, Option<u64>)> {
    let statement = Multiproof::try_from(bytes).ok()?;
    let proof_codec: u64 = statement.codec().into();
    let (raw_role, _) =
        Varuint::<u64>::try_decode_from(statement.attributes.get(&AttrId::ProofRole)?.as_slice())
            .ok()?;
    let key_algorithm = match statement.attributes.get(&AttrId::KeyAlgorithm) {
        Some(value) => Some(u64::from(Codec::try_decode_from(value.as_slice()).ok()?.0)),
        None => None,
    };
    Some((proof_codec, relay_role(raw_role.to_inner()), key_algorithm))
}

/// the relay proof role of a raw wire id
const fn relay_role(raw: u64) -> RelayProofRole {
    match raw {
        0 => RelayProofRole::Authorization,
        1 => RelayProofRole::KeyPublication,
        raw => RelayProofRole::SiteLocal(raw),
    }
}

/// the native verification of one container for one requested role
///
/// Each verification instantiates without a `SignStateGuard`, so the
/// component-mediated path accepts only stateless proofs; a stateful codec
/// fails closed. The relay invalid reason carries the native error
/// display, and `verify-pop` never traps on a failed verification.
fn verify_delegate(
    position: &PositionContext,
    multiproof: &[u8],
    role: RelayProofRole,
) -> RelayVerifyResult {
    let statement = match Multiproof::try_from(multiproof) {
        Ok(statement) => statement,
        Err(error) => return relay_invalid(format!("statement decode failed: {error}")),
    };
    let verified = match role {
        RelayProofRole::KeyPublication => verify_key_publication_pop(&statement, position, None),
        RelayProofRole::Authorization => {
            multi_proof::verify_authorization_pop(&statement, position, None)
        }
        RelayProofRole::SiteLocal(id) => {
            return relay_invalid(format!("site-local role {id} has no native verifier"));
        }
    };
    match verified {
        Ok(()) => RelayVerifyResult::Valid,
        Err(error) => relay_invalid(error.to_string()),
    }
}

impl crate::cryptid::multiproof::pop::Host for HostState {
    /// delegate to the native verifier of the requested role
    fn verify_pop(&mut self, multiproof: Vec<u8>, role: RelayProofRole) -> RelayVerifyResult {
        verify_delegate(&self.position, &multiproof, role)
    }

    /// absorb host-namespaced script data into the verification transcript
    fn transcript_append(&mut self, label: Vec<u8>, data: Vec<u8>) -> RelayVerifyResult {
        if label.len() > LABEL_CAP || data.len() > SCRIPT_ABSORB_CAP {
            return relay_invalid("the script absorb exceeds its host bound".to_string());
        }
        let transcript = self
            .transcript
            .get_or_insert_with(|| Multitranscript::new(b"wacc-pop"));
        let mut framed = Vec::with_capacity(b"script-".len() + label.len());
        framed.extend_from_slice(b"script-");
        framed.extend_from_slice(&label);
        transcript.append_label(&framed, &data);
        RelayVerifyResult::Valid
    }

    /// squeeze a script challenge; an unbound request squeezes nothing
    fn transcript_challenge(&mut self, label: Vec<u8>, out_len: u32) -> Vec<u8> {
        if label.len() > LABEL_CAP || out_len > SCRIPT_CHALLENGE_CAP || self.transcript.is_none() {
            return Vec::new();
        }
        let transcript = self.transcript.as_mut().expect("checked above");
        let mut framed = Vec::with_capacity(b"script-".len() + label.len());
        framed.extend_from_slice(b"script-");
        framed.extend_from_slice(&label);
        let mut out = vec![0u8; out_len as usize];
        transcript
            .challenge_bytes(&framed, &mut out)
            .expect("the squeeze is within the transcript challenge bound");
        out
    }

    /// delegate to the native container decoding
    fn decode_multiproof(&mut self, bytes: Vec<u8>) -> Option<(u64, RelayProofRole, Option<u64>)> {
        decode_delegate(&bytes)
    }

    /// the post-quantum signature codecs authorized for every role
    fn pq_only_codecs(&mut self) -> Vec<u64> {
        multi_proof::allowlist::PQ_ONLY_SIGIL_CODECS
            .iter()
            .map(|codec| u64::from(*codec))
            .collect()
    }

    /// the KEM public-key codecs of the scheme-suite registry
    fn kem_pop_codecs(&mut self) -> Vec<u64> {
        multi_proof::allowlist::KEM_POP_CODECS
            .iter()
            .map(|codec| u64::from(*codec))
            .collect()
    }

    /// the scheme-suite registry as (key-algorithm code, suite, active) rows
    fn scheme_suite_registry(&mut self) -> Vec<(u64, String, u8)> {
        multi_proof::registry::SCHEME_SUITES
            .iter()
            .map(|row| {
                (
                    u64::from(row.key_codec),
                    row.suite.to_string(),
                    match row.status {
                        multi_proof::registry::SuiteStatus::Active => 1,
                        multi_proof::registry::SuiteStatus::GatePending => 0,
                    },
                )
            })
            .collect()
    }
}

// -- relay drivers ----------------------------------------------------------

/// the lowercased hex form of a digest, for the committed KAT pins
fn hex_of(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(hex, "{byte:02x}").expect("a string write cannot fail");
    }
    hex
}

/// the 32-byte digest of arbitrary bytes through the crate's hashing layer
fn component_digest(codec: Codec, bytes: &[u8]) -> [u8; 32] {
    let mut builder = multi_hash::Builder::new(codec).expect("the codec builds a hasher");
    builder.update(bytes);
    if codec == Codec::Blake3 {
        // the blake3 codec squeezes as an extensible-output function, so
        // the digest length is requested explicitly
        builder.output_len(32);
    }
    let multihash = builder.try_build().expect("the digest builds");
    multihash
        .as_ref()
        .try_into()
        .expect("the relay pin digests are exactly 32 bytes")
}

/// the digest of the committed bytes for the active pin selection
#[cfg(not(feature = "fips"))]
fn active_pin_digest() -> [u8; 32] {
    component_digest(Codec::Blake3, ALL_YOUR_BASE_WASM)
}

/// the digest of the committed bytes for the active pin selection
#[cfg(feature = "fips")]
fn active_pin_digest() -> [u8; 32] {
    component_digest(Codec::Sha2256, ALL_YOUR_BASE_WASM)
}

/// run one relay call over the committed bytes, after re-proving the byte
/// and hash pins
///
/// The `blake3` re-proof mirrors the wacc rule that a verifying host checks
/// the relay pin before instantiation.
fn relay_call(
    position: &PositionContext,
    published_key: &[u8],
    multiproof: &[u8],
) -> RelayVerifyResult {
    assert!(
        ALL_YOUR_BASE_WASM
            .get(..8)
            .is_some_and(|prefix| prefix == COMPONENT_MAGIC),
        "the committed bytes are a component"
    );
    assert_eq!(
        component_digest(Codec::Blake3, ALL_YOUR_BASE_WASM),
        ALL_YOUR_BASE_BLAKE3,
        "the blake3 companion pin recomputes"
    );
    assert_eq!(
        active_pin_digest(),
        ALL_YOUR_BASE_HASH,
        "the active pin hash recomputes"
    );

    let engine = wasmtime::Engine::default();
    let component = wasmtime::component::Component::from_binary(&engine, ALL_YOUR_BASE_WASM)
        .expect("the committed relay component compiles");
    let mut linker: wasmtime::component::Linker<HostState> =
        wasmtime::component::Linker::new(&engine);
    crate::cryptid::multiproof::pop::add_to_linker::<
        HostState,
        wasmtime::component::HasSelf<HostState>,
    >(&mut linker, |state: &mut HostState| state)
    .expect("the pop host imports register on the linker");
    let mut store = wasmtime::Store::new(&engine, HostState::new(position));
    let relay = AllYourBaseScript::instantiate(&mut store, &component, &linker)
        .expect("the relay component instantiates");
    relay
        .call_all_your_base(&mut store, published_key, PUBLISHED_PATH, multiproof)
        .expect("the relay call does not trap")
}

/// the published key bytes of a publication statement, as the pending
/// publication record carries them
fn published_key(statement: &Multiproof) -> &[u8] {
    statement
        .attributes
        .get(&AttrId::PublicKey)
        .expect("a key-publication statement publishes a key")
}

// -- statement fixtures ------------------------------------------------------

/// a sha2-256 multihash over fixed bytes, as the CIDs of the position need
fn fixed_multihash(data: &[u8]) -> Multihash {
    let mut builder = multi_hash::Builder::new(Codec::Sha2256).unwrap();
    builder.update(data);
    builder.try_build().unwrap()
}

/// a fixed target CID over a sha2-256 multihash of the given bytes
fn fixed_cid(data: &[u8]) -> multi_cid::Cid {
    multi_cid::cid::Builder::new(Codec::Cidv1)
        .with_target_codec(Codec::Multiproof)
        .with_hash(&fixed_multihash(data))
        .try_build()
        .unwrap()
}

/// the fixed position context of these tests: real genesis and predecessor
/// CIDs, a non-lipmaa position, and a fixed subject
fn position() -> PositionContext {
    PositionContext {
        log_genesis_cid: fixed_cid(b"pop-component genesis entry"),
        prev_cid: fixed_cid(b"pop-component previous entry"),
        seqno: 42,
        lipmaa_cid: multi_cid::Cid::null(),
        entry_version: 1,
        protocol_version: 1,
        subject: b"pop-component-subject".to_vec(),
    }
}

/// a secret key built from fixed key bytes
fn fixed_secret(codec: Codec, bytes: &[u8]) -> Multikey {
    MultikeyBuilder::new(codec)
        .with_key_bytes(bytes)
        .try_build()
        .expect("a fixed-secret key builds")
}

/// the fixed Ed25519 secret key
fn ed25519_key() -> Multikey {
    fixed_secret(Codec::Ed25519Priv, &[0x42u8; 32])
}

/// the fixed ML-DSA-65 secret key
fn ml_dsa_key() -> Multikey {
    fixed_secret(Codec::MlDsa65Priv, &[0x07u8; 32])
}

/// the fixed Alice X25519 secret key of `RFC 7748`, the `XEdDSA` fixture
fn x25519_key() -> Multikey {
    fixed_secret(
        Codec::X25519Priv,
        &[
            0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2,
            0x66, 0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5,
            0x1d, 0xb9, 0x2c, 0x2a,
        ],
    )
}

/// the wire bytes of one statement
fn wire(statement: &Multiproof) -> Vec<u8> {
    statement.clone().into()
}

/// the invalid reason of a relay call that must reject
fn relay_rejection(position: &PositionContext, published_key: &[u8], multiproof: &[u8]) -> String {
    match relay_call(position, published_key, multiproof) {
        RelayVerifyResult::Valid => panic!("the relay rejected nothing"),
        RelayVerifyResult::Invalid(reason) => reason,
    }
}

/// a statement of one suite through the prover, verified natively as the
/// round-trip control
fn publication(secret: &Multikey, suite: &str) -> Multiproof {
    let position = position();
    let pop = create_key_publication_pop(secret, suite, CONTEXT, &position)
        .expect("the prover builds the publication proof");
    assert!(
        pop.advanced_key.is_none(),
        "the fixture codecs are stateless"
    );
    verify_key_publication_pop(&pop.proof, &position, None)
        .expect("the native verifier accepts the publication");
    pop.proof
}

// -- committed bytes and pins ------------------------------------------------

/// the committed bytes keep the component magic
#[test]
fn the_committed_bytes_carry_the_component_magic() {
    assert_eq!(
        ALL_YOUR_BASE_WASM.get(..8),
        Some(&COMPONENT_MAGIC[..]),
        "the committed relay component is a component-model binary"
    );
}

/// the pinned digests match the committed bytes and the committed KAT hex
#[test]
fn the_pins_match_the_committed_bytes() {
    assert_eq!(
        hex_of(&ALL_YOUR_BASE_BLAKE3),
        BLAKE3_KAT_HEX,
        "the blake3 pin holds its committed KAT value"
    );
    assert_eq!(
        hex_of(&ALL_YOUR_BASE_SHA2_256),
        SHA2_256_KAT_HEX,
        "the SHA2-256 pin holds its committed KAT value"
    );
    assert_eq!(
        ALL_YOUR_BASE_BLAKE3,
        component_digest(Codec::Blake3, ALL_YOUR_BASE_WASM),
        "the blake3 pin recomputes through the crate's hashing layer"
    );
    assert_eq!(
        ALL_YOUR_BASE_SHA2_256,
        component_digest(Codec::Sha2256, ALL_YOUR_BASE_WASM),
        "the SHA2-256 pin recomputes through the crate's hashing layer"
    );
}

/// the sha2-256 codec of the fips-allowed hash set selects the active pin
#[cfg(feature = "fips")]
#[test]
fn the_fips_feature_selects_the_sha2_256_pin() {
    assert!(
        multi_hash::SAFE_FIPS_CODECS.contains(&Codec::Sha2256),
        "the sha2-256 codec is in the fips-safe hash set"
    );
    assert_eq!(
        ALL_YOUR_BASE_HASH, ALL_YOUR_BASE_SHA2_256,
        "the active pin hash is the sha2-256 companion"
    );
    assert_eq!(
        ALL_YOUR_BASE_HASH,
        active_pin_digest(),
        "the active pin hash recomputes"
    );
}

/// the default build selects the blake3 pin
#[cfg(not(feature = "fips"))]
#[test]
fn the_default_build_selects_the_blake3_pin() {
    assert_eq!(
        ALL_YOUR_BASE_HASH, ALL_YOUR_BASE_BLAKE3,
        "the active pin hash is the blake3 companion"
    );
    assert_eq!(
        ALL_YOUR_BASE_HASH,
        active_pin_digest(),
        "the active pin hash recomputes"
    );
}

/// the root and guest copies of the wit contract must not drift apart
#[test]
fn the_wit_copies_are_identical() {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root_wit = std::fs::read(root.join("wit/pop.wit")).expect("the root wit copy reads");
    let guest_wit = std::fs::read(root.join("components/all-your-base/wit/pop.wit"))
        .expect("the guest wit copy reads");
    assert_eq!(root_wit, guest_wit, "the wit copies drifted apart");
}

/// the component imports the typed pop interface and nothing else, so the
/// no-WASI property of the relay recipe stays verified
#[test]
fn the_component_imports_only_the_pop_interface() {
    let engine = wasmtime::Engine::default();
    let component = wasmtime::component::Component::from_binary(&engine, ALL_YOUR_BASE_WASM)
        .expect("the committed relay component compiles");
    let imports: Vec<String> = component
        .component_type()
        .imports(&engine)
        .map(|(name, _item)| name.to_string())
        .collect();
    assert_eq!(
        imports,
        vec!["cryptid:multiproof/pop@1.0.0".to_string()],
        "unexpected import surface: {imports:?}"
    );
}

// -- relay happy paths --------------------------------------------------------

/// a post-quantum signature publication round trips through the relay
#[test]
fn relay_round_trips_an_ml_dsa_65_publication() {
    let position = position();
    let statement = publication(&ml_dsa_key(), "ml-dsa-65-v1");
    let key = published_key(&statement).to_vec();
    let result = relay_call(&position, &key, &wire(&statement));
    assert!(
        matches!(result, RelayVerifyResult::Valid),
        "the relay accepts a post-quantum signature publication: {result:?}"
    );
}

/// a classic signature publication round trips through the relay: the
/// key-publication role is unconditioned, so the classic class round trips
/// in every build
#[test]
fn relay_round_trips_an_ed25519_publication() {
    let position = position();
    let statement = publication(&ed25519_key(), "eddsa-msig-v1");
    let key = published_key(&statement).to_vec();
    let result = relay_call(&position, &key, &wire(&statement));
    assert!(
        matches!(result, RelayVerifyResult::Valid),
        "the relay accepts an ed25519 signature publication: {result:?}"
    );
}

/// an `XEdDSA` X25519 publication round trips through the relay
#[test]
fn relay_round_trips_an_xeddsa_publication() {
    let position = position();
    let statement = publication(&x25519_key(), "xeddsa-x25519-v1");
    let key = published_key(&statement).to_vec();
    let result = relay_call(&position, &key, &wire(&statement));
    assert!(
        matches!(result, RelayVerifyResult::Valid),
        "the relay accepts an xeddsa publication: {result:?}"
    );
}

// -- relay rejection paths -----------------------------------------------------

/// the relay gate rejects a container whose role is not key-publication
/// before any host verification work
#[test]
fn relay_rejects_a_non_key_publication_role() {
    let position = position();
    let statement = publication(&ed25519_key(), "eddsa-msig-v1");
    let mut re_roled = statement.clone();
    re_roled
        .attributes
        .insert(AttrId::ProofRole, Varuint(0u64).into());
    let reason = relay_rejection(&position, published_key(&statement), &wire(&re_roled));
    assert_eq!(reason, "not a key-publication proof");
}

/// the relay rejects a container a tampered proof payload sits in: the
/// native verifier rejects the altered statement, and the relay carries the
/// failure as its invalid reason
#[test]
fn relay_rejects_tampered_proof_data() {
    let position = position();
    let statement = publication(&ed25519_key(), "eddsa-msig-v1");
    let mut tampered = statement
        .attributes
        .get(&AttrId::ProofData)
        .expect("the statement carries proof data")
        .clone();
    tampered[0] ^= 0x01;

    // rebuild through the builder so the mutated statement re-validates
    let rebuilt = {
        let mut builder =
            StatementBuilder::new(statement.codec()).with_comment(statement.comment.as_str());
        for (id, value) in &statement.attributes {
            if *id == AttrId::ProofData {
                builder = builder.with_proof_data(&tampered);
            } else {
                builder = builder.with_attribute(*id, value);
            }
        }
        builder
            .try_build()
            .expect("a proof-data mutation revalidates")
    };
    assert!(
        verify_key_publication_pop(&rebuilt, &position, None).is_err(),
        "the native verifier rejects tampered proof data"
    );
    let reason = relay_rejection(&position, published_key(&statement), &wire(&rebuilt));
    assert!(
        !reason.is_empty(),
        "the relay carries the native rejection reason"
    );
}

/// the relay rejects a site-local statement: the gate passes it to the
/// host, whose family dispatch cannot verify the identity codec in this
/// release
#[test]
fn relay_rejects_a_site_local_statement() {
    let position = position();
    let statement = publication(&ed25519_key(), "eddsa-msig-v1");
    let rebuilt = {
        let mut builder =
            StatementBuilder::new(Codec::Identity).with_comment(statement.comment.as_str());
        for (id, value) in &statement.attributes {
            if *id != AttrId::SchemeSuite {
                builder = builder.with_attribute(*id, value);
            }
        }
        builder
            .with_algorithm_name("site-local-example-v1")
            .try_build()
            .expect("a site-local statement revalidates")
    };
    assert!(
        verify_key_publication_pop(&rebuilt, &position, None).is_err(),
        "the native verifier rejects a site-local proof system"
    );
    let reason = relay_rejection(&position, published_key(&statement), &wire(&rebuilt));
    assert!(
        !reason.is_empty(),
        "the relay carries the native rejection reason for a site-local statement"
    );
}

/// a statement re-labeled with a gate-pending suite rejects on the relay
/// path: fail-closed publishing holds after the committed gate report
#[test]
fn relay_rejects_a_gate_pending_suite() {
    let position = position();
    let statement = publication(&ed25519_key(), "eddsa-msig-v1");
    for suite in ["ml-kem-768-vg-v1", "ml-kem-1024-vg-v1"] {
        // the prover rejects the inactive suite before any key work
        let error = create_key_publication_pop(&ed25519_key(), suite, CONTEXT, &position)
            .expect_err("the gate-pending suite rejects");
        let rejected_suite = match &error {
            Error::Multiproof(MultiproofError::UnsupportedSuite(name)) => name,
            other => panic!("unexpected gate failure: {other:?}"),
        };
        assert_eq!(
            rejected_suite, suite,
            "the gate-pending suite fails closed with its own name: {error:?}"
        );
    }

    let mut re_labeled = statement.clone();
    re_labeled
        .attributes
        .insert(AttrId::SchemeSuite, b"ml-kem-768-vg-v1".to_vec());
    let reason = relay_rejection(&position, published_key(&statement), &wire(&re_labeled));
    assert_eq!(
        reason,
        "statement decode failed: scheme suite ml-kem-768-vg-v1 is not registered or pending its proof gate"
    );
}

/// a container claiming the inactive transcript mode rejects at container
/// decode before any host verification work
///
/// The transcript mode is the last canonical attribute, and its value is a
/// one-byte varint, so the final byte of a canonical wire form is the mode
/// byte; flipping it claims the other mode, which container validation
/// rejects in both builds before the host sees the bytes.
#[test]
fn relay_rejects_a_transcript_mode_mismatch() {
    let position = position();
    let statement = publication(&ed25519_key(), "eddsa-msig-v1");
    let mut bytes = wire(&statement);
    let mode_byte = bytes
        .last_mut()
        .expect("the canonical wire ends in the mode value");
    let active = *mode_byte;
    let claimed = u8::from(active == 0);
    *mode_byte = claimed;

    let error = Multiproof::try_from(bytes.as_slice())
        .expect_err("the mutated bytes fail container validation");
    assert!(
        matches!(
            &error,
            Error::Multiproof(MultiproofError::TranscriptModeMismatch { .. })
        ),
        "the container decode rejects the inactive transcript mode: {error:?}"
    );
    let reason = relay_rejection(&position, published_key(&statement), &bytes);
    assert_eq!(
        reason,
        format!(
            "statement decode failed: statement transcript mode {claimed} does not match the active mode {active}",
        )
    );
}

/// truncated and sigil-breaking container bytes reject at the header gate
/// before any host verification work
#[test]
fn relay_rejects_malformed_and_non_multiproof_containers() {
    let position = position();
    let statement = publication(&ed25519_key(), "eddsa-msig-v1");
    let bytes = wire(&statement);

    let truncated = &bytes[..bytes.len() - 1];
    let reason = relay_rejection(&position, published_key(&statement), truncated);
    assert_eq!(reason, "malformed multiproof header");

    let mut re_sigiled = bytes.clone();
    // the multicodec varint of the container sigil starts at 0xb0; a
    // leading byte without the continuation bit decodes a different value
    re_sigiled[0] = 0x30;
    let reason = relay_rejection(&position, published_key(&statement), &re_sigiled);
    assert_eq!(reason, "not a multiproof");
}

// -- host import surfaces -------------------------------------------------------

/// the trait surface of the host imports, for the direct driver tests
use crate::cryptid::multiproof::pop::Host as RelayHost;

use multi_proof::allowlist::{COMPAT_SIG_CODECS, KEM_POP_CODECS, PQ_ONLY_SIGIL_CODECS};
use multi_proof::registry::{SCHEME_SUITES, SuiteStatus};

/// a clean host state over the fixed position, for the import drivers
fn driver_state() -> HostState {
    HostState::new(&position())
}

/// the decode import reports the codec, role, and key algorithm of a
/// container without verifying it
#[test]
fn the_decode_import_reports_the_header_fields() {
    let statement = publication(&ed25519_key(), "eddsa-msig-v1");
    let decoded = decode_delegate(&wire(&statement)).expect("the publication decodes");
    let proof_codec: u64 = statement.codec().into();
    assert_eq!(
        decoded.0, proof_codec,
        "the decode import reports the proof-system codec"
    );
    assert!(
        matches!(decoded.1, RelayProofRole::KeyPublication),
        "the decode import reports the key-publication role"
    );
    let key_algorithm_value = statement
        .attributes
        .get(&AttrId::KeyAlgorithm)
        .expect("a key-publication statement carries a key algorithm");
    let expected = u64::from(
        Codec::try_decode_from(key_algorithm_value.as_slice())
            .expect("the key-algorithm attribute decodes")
            .0,
    );
    assert_eq!(
        decoded.2,
        Some(expected),
        "the decode import reports the key-algorithm code"
    );
}

/// the decode import reports a container without a key-algorithm attribute
/// with an empty payload: the option shape of the import is load-bearing
///
/// An authorization statement carries no mandatory key algorithm, so its
/// wire form without the attribute decodes: the container re-encodes from
/// a clone whose attribute map no longer carries it.
#[test]
fn the_decode_import_reports_an_empty_key_algorithm_payload() {
    let position = position();
    let pop = create_authorization_pop(&ml_dsa_key(), "ml-dsa-65-v1", &position)
        .expect("the post-quantum authorization pop builds");
    let mut stripped = pop.proof;
    assert!(
        stripped.attributes.remove(&AttrId::KeyAlgorithm).is_some(),
        "the authorization statement carries the attribute under test"
    );
    let bytes = Vec::from(stripped);
    let decoded = decode_delegate(&bytes).expect("the stripped container decodes");
    assert!(
        matches!(decoded.1, RelayProofRole::Authorization),
        "the role is unchanged by the stripped attribute: {decoded:?}"
    );
    assert_eq!(
        decoded.2, None,
        "the decode import reports the missing attribute as none"
    );
}

/// the decode import squashes unparseable bytes
#[test]
fn the_decode_import_squashes_unparseable_bytes() {
    assert!(
        decode_delegate(&[]).is_none(),
        "the empty container decodes to none"
    );
    let not_a_multiproof = [0x30u8, 0x01, 0x02];
    assert!(
        decode_delegate(&not_a_multiproof).is_none(),
        "a non-multiproof container decodes to none"
    );
}

/// the pq-only-codecs import reports the post-quantum signature sigils
/// authorized for every role in every build
#[test]
fn the_pq_only_codecs_import_reports_the_allowlist() {
    let mut state = driver_state();
    let reported = RelayHost::pq_only_codecs(&mut state);
    assert_eq!(
        reported.len(),
        PQ_ONLY_SIGIL_CODECS.len(),
        "one code per post-quantum signature sigil"
    );
    assert!(
        reported.contains(&u64::from(Codec::MlDsa65Msig)),
        "the ml-dsa-65 sigil authorizes in every build"
    );
    let compat: Vec<u64> = COMPAT_SIG_CODECS
        .iter()
        .map(|codec| u64::from(*codec))
        .collect();
    assert!(
        reported.iter().all(|code| !compat.contains(code)),
        "the classic sigils authorize only under the compat feature"
    );
    let kem: Vec<u64> = KEM_POP_CODECS
        .iter()
        .map(|codec| u64::from(*codec))
        .collect();
    assert!(
        reported.iter().all(|code| !kem.contains(code)),
        "the signature allowlist and the KEM list are disjoint"
    );
}

/// the kem-pop-codecs import reports the gate-pending KEM key codecs in
/// registry order
#[test]
fn the_kem_pop_codecs_import_reports_the_pending_kems() {
    let mut state = driver_state();
    let reported = RelayHost::kem_pop_codecs(&mut state);
    assert_eq!(
        reported.len(),
        KEM_POP_CODECS.len(),
        "one code per registered gate-pending KEM suite"
    );
    let registry_rows: Vec<u64> = SCHEME_SUITES
        .iter()
        .filter(|row| row.status == SuiteStatus::GatePending)
        .map(|row| u64::from(row.key_codec))
        .collect();
    assert_eq!(
        reported, registry_rows,
        "the import order follows the registry KEM rows"
    );
    assert_eq!(
        reported.first().copied(),
        Some(u64::from(Codec::Mlkem768Pub)),
        "the ml-kem-768 key codec leads the list"
    );
}

/// the scheme-suite-registry import reports every registry row as
/// (key-algorithm code, suite, active) in registry order
#[test]
fn the_scheme_suite_registry_import_reports_the_registry() {
    let mut state = driver_state();
    let rows = RelayHost::scheme_suite_registry(&mut state);
    assert_eq!(
        rows.len(),
        SCHEME_SUITES.len(),
        "one row per registered suite"
    );
    for (reported, registered) in rows.iter().zip(SCHEME_SUITES.iter()) {
        assert_eq!(
            reported.0,
            u64::from(registered.key_codec),
            "row {} key codec",
            registered.suite
        );
        assert_eq!(
            reported.1, registered.suite,
            "row {} suite",
            registered.suite
        );
        assert_eq!(
            reported.2 != 0,
            registered.status == SuiteStatus::Active,
            "row {} activation",
            registered.suite
        );
    }
    let activation_of = |name: &str| rows.iter().find(|row| row.1 == name).map(|row| row.2);
    assert_eq!(
        activation_of("eddsa-msig-v1"),
        Some(1),
        "the classic signature suite is active"
    );
    assert_eq!(
        activation_of("ml-dsa-65-v1"),
        Some(1),
        "the ml-dsa signature suite is active"
    );
    assert_eq!(
        activation_of("xeddsa-x25519-v1"),
        Some(1),
        "the xeddsa suite is active"
    );
    assert_eq!(
        activation_of("ml-kem-768-vg-v1"),
        Some(0),
        "the ml-kem suite reports its proof gate as pending"
    );
    let mut names: Vec<&str> = rows.iter().map(|row| row.1.as_str()).collect();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), rows.len(), "the suite strings are unique");
}

/// the transcript-append import binds script data to labels and the
/// transcript-challenge import squeezes it deterministically
///
/// The relay recipe holds: no transcript is open until the first absorb,
/// the challenge is deterministic over one history and diverges across
/// two, and the host bounds reject unbounded work fail-closed.
#[test]
fn the_script_transcript_round_trips_and_diverges_across_history() {
    let mut state = driver_state();

    let fresh = RelayHost::transcript_challenge(&mut state, b"mpcith-seed".to_vec(), 32);
    assert!(
        fresh.is_empty(),
        "the challenge squeezes nothing without an open transcript"
    );

    RelayHost::transcript_append(
        &mut state,
        b"pop-entry".to_vec(),
        b"statement data".to_vec(),
    );
    let squeezed = RelayHost::transcript_challenge(&mut state, b"mpcith-seed".to_vec(), 32);
    assert_eq!(
        squeezed.len(),
        32,
        "the challenge returns the requested length"
    );

    let mut replay = driver_state();
    RelayHost::transcript_append(
        &mut replay,
        b"pop-entry".to_vec(),
        b"statement data".to_vec(),
    );
    let again = RelayHost::transcript_challenge(&mut replay, b"mpcith-seed".to_vec(), 32);
    assert_eq!(
        again, squeezed,
        "the challenge is deterministic over the same history"
    );

    let mut other = driver_state();
    RelayHost::transcript_append(&mut other, b"pop-entry".to_vec(), b"other data".to_vec());
    let divergent = RelayHost::transcript_challenge(&mut other, b"mpcith-seed".to_vec(), 32);
    assert_ne!(
        divergent, squeezed,
        "the challenge binds the absorbed history"
    );

    let over = RelayHost::transcript_challenge(
        &mut state,
        b"mpcith-seed".to_vec(),
        SCRIPT_CHALLENGE_CAP + 1,
    );
    assert!(over.is_empty(), "an unbounded squeeze fails closed");

    let result = RelayHost::transcript_append(
        &mut state,
        vec![0u8; LABEL_CAP + 1],
        b"absorb under an overbound label".to_vec(),
    );
    match result {
        RelayVerifyResult::Invalid(reason) => assert_eq!(
            reason, "the script absorb exceeds its host bound",
            "an unbound label rejects the absorb"
        ),
        RelayVerifyResult::Valid => panic!("an unbound label rejected nowhere"),
    }
}
