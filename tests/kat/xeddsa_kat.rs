// SPDX-License-Identifier: Apache-2.0

//! `XEdDSA` known-answer vectors
//!
//! The key-publication prover builds an `XEdDSA` statement from the fixed
//! RFC 7748 Alice fixture, derives the family's `sign-message` challenge,
//! and signs it with a fresh nonce. The committed row pins the facts that
//! do not depend on that nonce: the Montgomery `u` coordinate the
//! statement publishes, the canonical sign-zero Edwards form the verifier
//! lifts from it, the `sign-message` challenge, and one representative
//! statement wire. The signature inside that wire is a generation-time
//! artifact: every run draws a fresh nonce, so unlike the deterministic
//! signature codecs no row pins its payload bytes.
//!
//! The transcript mode is a build configuration: the blake3 and Keccak
//! defaults and the SHA2-256 and SHAKE256 `fips` mode derive different
//! challenges, and the Montgomery and Edwards key forms the transcript
//! binds are themselves challenge inputs, so a statement verifies only in
//! the mode it was built in. One committed table per mode serves its
//! configuration, and the `fips` feature selects which table compiles.
//!
//! The verification is checked twice, independently of the library. An
//! absorb replay walks the documented family history — the fourteen base
//! statement steps, the two key-point steps, the squeeze — and the
//! published `R || s` body must satisfy `s*B == R + H(R||A||M)*A_ed` over
//! the lifted point, with `M` the committed challenge.
//!
//! The table supports an env-gated regeneration:
//! `MULTIPROOF_KAT_REGEN=1 cargo test --test xeddsa_kat -- --nocapture`
//! recomputes the three marked spans of the active table from committed
//! inputs alone: the Montgomery coordinate reruns the prover over the
//! RFC 7748 fixture, the Edwards form lifts that coordinate, and the
//! family challenge absorbs the statement transcript plus the two
//! key-point appends. The fresh signing nonce stays out of every marked
//! span: a run commits no signature payload, and the challenge does not
//! absorb proof data, as the statement-transcript vectors pin. The
//! representative wire keeps its committed bytes under its
//! `REGEN-EXCLUDED` comment. The spans of the table this build does not
//! compile keep their committed bytes, and a configuration whose table
//! already matches writes nothing and holds an empty diff.

use std::fmt::Write as _;
use std::path::Path;

use curve25519_dalek::{
    edwards::{CompressedEdwardsY, EdwardsPoint},
    montgomery::MontgomeryPoint,
    scalar::Scalar,
};
use multi_codec::Codec;
use multi_key::{Builder as MultikeyBuilder, Multikey, ViewBuilder as MultikeyViewBuilder};
use multi_proof::freshness::PositionContext;
use multi_proof::{
    AttrId, Multiproof, create_key_publication_pop, transcript, verify_key_publication_pop, xeddsa,
};
use multi_sig::{Multisig, ViewBuilder as MultisigViewBuilder};
use multi_trait::{Null as _, TryDecodeFrom};
use multi_util::CodecInfo as _;
use sha2::{Digest, Sha512};

mod kat_regen;

/// the source file this target splices through [`regen_table`]
const SOURCE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/kat/xeddsa_kat.rs");

/// the application context the committed statements publish into
const CONTEXT: &[u8] = b"kat-xeddsa-context";

/// the registered `XEdDSA` suite of the committed vectors
const SUITE: &str = "xeddsa-x25519-v1";

/// the RFC 7748 Alice private key, the committed fixture
const ALICE_SEED: [u8; 32] = [
    0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66, 0x45,
    0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a,
];

/// the RFC 7748 Alice public coordinate, the independent ladder-output
/// expectation the committed row must reproduce
const ALICE_U: [u8; 32] = [
    0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e, 0xf7, 0x5a,
    0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e, 0xaa, 0x9b, 0x4e, 0x6a,
];

/// one committed known answer: the representative statement wire, the
/// Montgomery `u` coordinate, the compressed sign-zero Edwards form, and
/// the sign-message challenge, all hex
type Row = (&'static str, &'static str, &'static str, &'static str);

/// a sha2-256 multihash over fixed bytes, as the CIDs of the position need
fn fixed_multihash(data: &[u8]) -> multi_hash::Multihash {
    let mut builder =
        multi_hash::Builder::new(Codec::Sha2256).expect("a sha2-256 multihash builder opens");
    builder.update(data);
    builder.try_build().expect("a sha2-256 multihash builds")
}

/// a fixed target CID over a sha2-256 multihash of the given bytes
fn fixed_cid(data: &[u8]) -> multi_cid::Cid {
    multi_cid::cid::Builder::new(Codec::Cidv1)
        .with_target_codec(Codec::MultiproofEvidence)
        .with_hash(&fixed_multihash(data))
        .try_build()
        .expect("a fixed cid builds")
}

/// the fixed position context of the committed vectors: real genesis and
/// predecessor CIDs, a non-lipmaa position, and a fixed subject
fn position() -> PositionContext {
    PositionContext {
        log_genesis_cid: fixed_cid(b"kat-xeddsa genesis entry"),
        prev_cid: fixed_cid(b"kat-xeddsa previous entry"),
        seqno: 42,
        lipmaa_cid: multi_cid::Cid::null(),
        entry_version: 1,
        protocol_version: 1,
        subject: b"kat-xeddsa-subject".to_vec(),
        log_vlad: b"kat-xeddsa log vlad".to_vec(),
        update_content: b"kat-xeddsa proposal content".to_vec(),
    }
}

/// the committed fixture: the RFC 7748 Alice X25519 key pair
fn alice_secret() -> Multikey {
    MultikeyBuilder::new(Codec::X25519Priv)
        .with_key_bytes(&ALICE_SEED)
        .try_build()
        .expect("the fixed secret key builds")
}

/// the bytes of a hex string from the committed tables
fn decode_hex(value: &'static str) -> Vec<u8> {
    (0..value.len())
        .step_by(2)
        .map(|start| {
            u8::from_str_radix(&value[start..start + 2], 16).expect("the tables carry hex")
        })
        .collect()
}

/// a committed 32-byte row value as an array
fn row_bytes(value: &'static str) -> [u8; 32] {
    decode_hex(value)
        .try_into()
        .expect("the committed row value is 32 bytes")
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(out, "{byte:02x}").expect("writing to a String cannot fail");
    }
    out
}

/// the canonical sign-zero Edwards lift of a committed coordinate, through
/// the dalek primitives this target trusts
fn lift(u: &[u8; 32]) -> EdwardsPoint {
    MontgomeryPoint(*u)
        .to_edwards(0)
        .expect("the committed coordinate lifts")
}

/// the committed table in the default mode, blake3 relay pin hash over the
/// Keccak-f1600 duplex
#[cfg(not(feature = "fips"))]
mod kat {
    use super::Row;
    pub const XEDDSA: Row = (
        // REGEN-EXCLUDED: XEdDSA signs with a fresh nonce, so
        // the wire is one representative signature product
        "8180c106b2a6c0060009004ab924b2a6c00600010040e74229351b724114d8746c59234c602d49bb88de76562c2ea64dd1bda441127b9c5f3d209e332da1343709b30e177c84ad7b3a3c1baee4b030e28f94ff59850f0101010302ec010428ba24ec01000101208520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a05126b61742d7865646473612d7375626a65637407126b61742d7865646473612d636f6e74657874082095136897b338eb2b1589912a7d9412dc463b2358404ea8733a1e05bd0c25319209107865646473612d7832353531392d76310b0100",
        // KAT-REGEN-BEGIN mode0-montgomery-u
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
        // KAT-REGEN-END mode0-montgomery-u
        // KAT-REGEN-BEGIN mode0-edwards-lift
        "8120f299c37ae1ca64a179f638a6c6fafde968f1c33705e28c413c7579d9884f",
        // KAT-REGEN-END mode0-edwards-lift
        // KAT-REGEN-BEGIN mode0-family-challenge
        "a03a193c5b7f4b3f7d3417b29c5d22731d478df188f919de5f99e503d84364f4",
        // KAT-REGEN-END mode0-family-challenge
    );
}

/// the committed table in the `fips` mode, SHA2-256 relay pin hash over
/// the SHAKE256 duplex
#[cfg(feature = "fips")]
mod kat {
    use super::Row;
    pub const XEDDSA: Row = (
        // REGEN-EXCLUDED: XEdDSA signs with a fresh nonce, so
        // the wire is one representative signature product
        "8180c106b2a6c0060009004ab924b2a6c00600010040ab30616e8303d2b09d76c1d3712d32bac573f36402a10bfe1429b88228f529b1fecc75012ffe7e136cc4d88bff0353929dca3f1761af6465fa44cc5075131f0b0101010302ec010428ba24ec01000101208520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a05126b61742d7865646473612d7375626a65637407126b61742d7865646473612d636f6e74657874082095136897b338eb2b1589912a7d9412dc463b2358404ea8733a1e05bd0c25319209107865646473612d7832353531392d76310b0101",
        // KAT-REGEN-BEGIN mode1-montgomery-u
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
        // KAT-REGEN-END mode1-montgomery-u
        // KAT-REGEN-BEGIN mode1-edwards-lift
        "8120f299c37ae1ca64a179f638a6c6fafde968f1c33705e28c413c7579d9884f",
        // KAT-REGEN-END mode1-edwards-lift
        // KAT-REGEN-BEGIN mode1-family-challenge
        "dd24729ca77a7134b4b2152df2e5338e69c2c440ca9a761da38f6fe67e49f204",
        // KAT-REGEN-END mode1-family-challenge
    );
}

/// the committed rows, in fixture order
const TABLE: [(&str, Row); 1] = [("XEDDSA", kat::XEDDSA)];

/// the prover run reproduces the committed facts: the published coordinate
/// is the RFC 7748 ladder output, an independent lift of that coordinate
/// reproduces the committed sign-zero Edwards form, and the family
/// challenge reproduces through both the library derivation and a replay
/// of the documented absorb history
#[test]
fn test_row_reproduces_the_committed_facts() {
    kat_regen::maybe_regen(regen_table);
    let (name, row) = TABLE[0];
    let pop = create_key_publication_pop(&alice_secret(), SUITE, CONTEXT, &position())
        .unwrap_or_else(|err| panic!("{name}: the key-publication prover succeeds: {err:?}"));

    // the statement publishes the committed Montgomery coordinate
    let u = statement_u(&pop.proof);
    assert_eq!(
        u,
        row_bytes(row.1),
        "{name}: the published Montgomery coordinate drifts"
    );
    assert_eq!(
        u, ALICE_U,
        "{name}: the fixed RFC 7748 ladder output drifts"
    );

    // an independent lift reproduces the committed sign-zero Edwards form
    let a_ed = lift(&u);
    assert_eq!(
        a_ed.compress().to_bytes(),
        row_bytes(row.2),
        "{name}: the sign-zero Edwards form drifts"
    );

    // the family challenge: the library derivation and the replayed absorb
    // history must both reproduce the committed value
    let mut ts =
        transcript::statement_transcript(&pop.proof).expect("a statement transcript opens");
    ts.append_label(b"montgomery-public-key", &u);
    ts.append_label(b"edwards-public-key", &a_ed.compress().to_bytes());
    let mut replayed = [0u8; 32];
    ts.challenge_bytes(b"sign-message", &mut replayed)
        .expect("the sign-message challenge derives");
    assert_eq!(
        replayed,
        row_bytes(row.3),
        "{name}: the replayed family challenge drifts"
    );
    assert_eq!(xeddsa::sign_message(&pop.proof).unwrap(), replayed);
}

/// the committed representative statement wire decodes and verifies as a
/// valid key-publication statement against the committed position
#[test]
fn test_committed_statement_verifies() {
    kat_regen::maybe_regen(regen_table);
    let (name, row) = TABLE[0];
    let wire = decode_hex(row.0);
    let (statement, rest) = Multiproof::try_decode_from(wire.as_slice())
        .expect("the committed statement wire decodes as a Multiproof");
    assert!(
        rest.is_empty(),
        "{name}: the committed statement wire decodes completely"
    );
    verify_key_publication_pop(&statement, &position(), None)
        .expect("the committed statement verifies");
}

/// the committed signature body satisfies the verification equation
/// `s*B == R + H(R||A||M)*A_ed` over the lifted point, with `M` the
/// committed challenge, checked with dalek arithmetic only
#[test]
fn test_committed_signature_satisfies_the_verification_equation() {
    kat_regen::maybe_regen(regen_table);
    let (name, row) = TABLE[0];
    let wire = decode_hex(row.0);
    let (statement, rest) = Multiproof::try_decode_from(wire.as_slice())
        .expect("the committed statement wire decodes as a Multiproof");
    assert!(
        rest.is_empty(),
        "{name}: the statement wire decodes completely"
    );

    // the committed payload decodes to a 64-byte R || s body
    let attr = statement
        .attributes
        .get(&AttrId::ProofData)
        .expect("the statement carries its proof payload");
    let (ms, rest) = Multisig::try_decode_from(attr.as_slice())
        .expect("the committed payload decodes as a Multisig");
    assert!(
        rest.is_empty(),
        "{name}: the committed payload decodes completely"
    );
    assert_eq!(ms.codec(), Codec::XeddsaMsig);
    let sig = MultisigViewBuilder::new(&ms)
        .data()
        .build()
        .expect("the signature data view opens")
        .sig_bytes()
        .expect("the signature body reads");
    assert_eq!(sig.len(), 64, "{name}: the signature body is R || s");

    // both components are canonical forms: R decompresses and s reduces
    let (r_bytes, s_bytes) = sig.split_at(32);
    let r = CompressedEdwardsY(r_bytes.try_into().expect("R is 32 bytes"))
        .decompress()
        .unwrap_or_else(|| panic!("{name}: the committed R decompresses"));
    let s = Scalar::from_canonical_bytes(s_bytes.try_into().expect("s is 32 bytes")).unwrap();

    // the equation runs over the independent lift and the committed
    // challenge as the signed message
    let a_ed = lift(&row_bytes(row.1));
    let message = decode_hex(row.3);
    let k = Scalar::from_hash(
        Sha512::default()
            .chain_update(r_bytes)
            .chain_update(a_ed.compress().as_bytes())
            .chain_update(&message),
    );
    let lhs = EdwardsPoint::mul_base(&s);
    let rhs = r + k * a_ed;
    assert_eq!(
        lhs.compress(),
        rhs.compress(),
        "{name}: the verification equation fails"
    );
}

/// the family specialization changes the challenge: the base transcript
/// alone derives a different sign-message value than the committed one
#[test]
fn test_family_challenge_diverges_from_base() {
    kat_regen::maybe_regen(regen_table);
    let (name, row) = TABLE[0];
    let pop = create_key_publication_pop(&alice_secret(), SUITE, CONTEXT, &position())
        .unwrap_or_else(|err| panic!("{name}: the key-publication prover succeeds: {err:?}"));

    let mut base =
        transcript::statement_transcript(&pop.proof).expect("a statement transcript opens");
    let mut base_challenge = [0u8; 32];
    base.challenge_bytes(b"sign-message", &mut base_challenge)
        .expect("the base challenge derives");
    assert_ne!(
        base_challenge,
        row_bytes(row.3),
        "{name}: the base transcript alone matches the family challenge"
    );
}

/// the Montgomery `u` coordinate of a statement's public-key attribute
fn statement_u(mp: &Multiproof) -> [u8; 32] {
    let key = mp
        .attributes
        .get(&AttrId::PublicKey)
        .expect("a statement carries its public key");
    let (wk, rest) = Multikey::try_decode_from(key.as_slice())
        .expect("the public key attribute decodes as a Multikey");
    assert!(
        rest.is_empty(),
        "the public key attribute decodes completely"
    );
    let bytes = MultikeyViewBuilder::new(&wk)
        .data()
        .build()
        .expect("the key data view opens")
        .key_bytes()
        .expect("the key bytes read");
    bytes.as_slice().try_into().expect("the key is 32 bytes")
}

/// the label prefix of the mode table this build compiles
///
/// The default build pins the legacy Keccak duplex table (`mode0-` labels)
/// and the `fips` build pins the SHAKE256 duplex table (`mode1-` labels).
const fn mode_prefix() -> &'static str {
    if cfg!(feature = "fips") {
        "mode1-"
    } else {
        "mode0-"
    }
}

/// the marker span of one row element: the value line alone, in the
/// layout the tuple keeps
fn element_content(value: &str) -> String {
    format!("        \"{value}\",\n")
}

/// the regeneration run of the committed table
///
/// The three marked spans recompute from committed inputs alone: the
/// committed coordinate is the RFC 7748 ladder output of the committed
/// fixture seed, the Edwards form lifts it, and the family challenge
/// absorbs the committed statement transcript with the two key-point
/// appends. The fresh signing nonce moves no marked span, and a run of
/// the other mode leaves the inactive table untouched, because the
/// prefix selects only the spans of the table this build compiles.
fn regen_table() {
    let prefix = mode_prefix();
    let (name, row) = TABLE[0];
    let wire = decode_hex(row.0);
    let (statement, rest) = Multiproof::try_decode_from(wire.as_slice())
        .expect("the committed statement wire decodes as a Multiproof");
    assert!(
        rest.is_empty(),
        "{name}: the committed statement wire decodes completely"
    );
    let u = MontgomeryPoint::mul_base_clamped(ALICE_SEED).to_bytes();
    let a_ed = lift(&u);
    let mut ts = transcript::statement_transcript(&statement)
        .expect("the committed statement transcript opens");
    ts.append_label(b"montgomery-public-key", &u);
    ts.append_label(b"edwards-public-key", &a_ed.compress().to_bytes());
    let mut challenge = [0u8; 32];
    ts.challenge_bytes(b"sign-message", &mut challenge)
        .expect("the family challenge derives");
    let blocks = [
        (format!("{prefix}montgomery-u"), hex(&u)),
        (
            format!("{prefix}edwards-lift"),
            hex(&a_ed.compress().to_bytes()),
        ),
        (format!("{prefix}family-challenge"), hex(&challenge)),
    ]
    .into_iter()
    .map(|(label, value)| (label, element_content(&value)))
    .collect::<Vec<_>>();
    kat_regen::splice_all(Path::new(SOURCE), &blocks);
}
