// SPDX-License-Identifier: Apache-2.0

//! Statement protocol transcript known-answer vectors
//!
//! Pins the challenge bytes a fixed statement derives through
//! [`statement_transcript`] and the committed wire bytes of the canonical
//! attribute block and the canonical statement each vector replays. The
//! vectors bind the proof-free statement: the committed framing constants
//! carry no proof-data attribute, so they do not move when a statement's
//! proof payload changes, and a challenge over the absorbed history is a
//! value the prover can sign. The `transcript-mode` step binds the sponge of
//! the running build, so one committed table exists per build
//! configuration: the default build runs the legacy Keccak duplex (mode id
//! 0) and the `fips` build runs the SHAKE256 duplex (mode id 1). A build
//! checks only its own table, and the challenge vectors of the two tables
//! differ by design, which is the mode-binding property the statement rules
//! enforce.
//!
//! Every committed constant of the active table sits between a
//! `// KAT-REGEN-BEGIN <label>` and a `// KAT-REGEN-END <label>` comment,
//! so the tables support an env-gated regeneration:
//! `MULTIPROOF_KAT_REGEN=1 cargo test --test transcript_kat --
//! --nocapture` splices the `mode0-` spans of the legacy Keccak duplex
//! table (the default and `compat` builds compile that table), and
//! `MULTIPROOF_KAT_REGEN=1 cargo test --test transcript_kat --features
//! fips -- --nocapture` splices the `mode1-` spans of the SHAKE256 table
//! (the `fips` and `fips`+`compat` builds compile that table). The
//! attribute blocks and
//! statement wires derive from the fixed statement builders of this file,
//! so all four challenge and framing constants recompute with them; the
//! recomputation reads those builder inputs and nothing else, with no
//! randomness and no wire of a randomized signer involved. A build whose
//! table already matches writes nothing and produces an empty diff.
//! `MODE_ID` is a committed input column the tests pin, so it carries no
//! marker span. The inactive table keeps its committed bytes behind its
//! `cfg` gate untouched by a run of the other mode.

use std::fmt::Write as _;
use std::path::Path;

use multi_codec::Codec;
use multi_proof::statement::{ATTRS_FRAMING, canonical_attributes, canonical_statement};
use multi_proof::transcript::{DOMAIN, PROTOCOL_VERSION, statement_transcript};
use multi_proof::{AttrId, Builder, Multiproof, ROLE_SITE_LOCAL_BASE};
use multi_transcript::{Multitranscript, TranscriptMode};
use multi_util::{CodecInfo, Varuint};

mod kat_regen;

/// the source file this target splices through [`regen_table`]
const SOURCE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/kat/transcript.rs");

/// the committed vectors of the default build: the legacy Keccak duplex
#[cfg(not(feature = "fips"))]
mod kat {
    // the committed vectors of the default build (legacy Keccak duplex):
    /// the sponge mode id this table pins
    pub const MODE_ID: u8 = 0;
    /// canonical attribute block of the eddsa authorization statement
    // KAT-REGEN-BEGIN mode0-eddsa-attrs
    pub const EDDSA_ATTRS: &str = "776163632d706f702d61747472732d763105010100050b6b61742d7375626a65637408205a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a090d65646473612d6d7369672d76310b0100";
    // KAT-REGEN-END mode0-eddsa-attrs
    /// canonical statement of the eddsa authorization statement
    // KAT-REGEN-BEGIN mode0-eddsa-stmt
    pub const EDDSA_STMT: &str = "8180c10683a6c0061e7472616e736372697074206b6e6f776e2d616e7377657220766563746f7205010100050b6b61742d7375626a65637408205a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a090d65646473612d6d7369672d76310b0100";
    // KAT-REGEN-END mode0-eddsa-stmt
    /// challenge of the eddsa statement under the sign-message label
    // KAT-REGEN-BEGIN mode0-eddsa-ch-sign-message
    pub const EDDSA_CH_SIGN_MESSAGE: &str =
        "b0f90bc250a74d402bd7bdff0814480ea18a5b10f8349f0c088fea077e1d8d0a";
    // KAT-REGEN-END mode0-eddsa-ch-sign-message
    /// challenge of the eddsa statement under the mpcith-seed label
    // KAT-REGEN-BEGIN mode0-eddsa-ch-mpcith-seed
    pub const EDDSA_CH_MPCITH_SEED: &str =
        "f5eb4316143d09db753da75e257c5eebc95adb1212f4296f161357358526cd6d";
    // KAT-REGEN-END mode0-eddsa-ch-mpcith-seed
    /// canonical attribute block of the site-local key-publication statement
    // KAT-REGEN-BEGIN mode0-site-attrs
    pub const SITE_ATTRS: &str = "776163632d706f702d61747472732d7631040105878080801002086b61742d736974650a076b61742d616c670b0100";
    // KAT-REGEN-END mode0-site-attrs
    /// canonical statement of the site-local key-publication statement
    // KAT-REGEN-BEGIN mode0-site-stmt
    pub const SITE_STMT: &str = "8180c106001e7472616e736372697074206b6e6f776e2d616e7377657220766563746f72040105878080801002086b61742d736974650a076b61742d616c670b0100";
    // KAT-REGEN-END mode0-site-stmt
    /// challenge of the site-local statement under the sign-message label
    // KAT-REGEN-BEGIN mode0-site-ch-sign-message
    pub const SITE_CH_SIGN_MESSAGE: &str =
        "b2d8c792826e625918e911571563c1b897af95df8a2aa93817f705f59728ffe0";
    // KAT-REGEN-END mode0-site-ch-sign-message
    /// challenge of the site-local statement under the mpcith-seed label
    // KAT-REGEN-BEGIN mode0-site-ch-mpcith-seed
    pub const SITE_CH_MPCITH_SEED: &str =
        "18ad65ef4ab98e7b80b3409c4fde553fd74086e28203861cc6f2546e8957b721";
    // KAT-REGEN-END mode0-site-ch-mpcith-seed
}

#[cfg(feature = "fips")]
mod kat {
    // the committed vectors of the fips build (SHAKE256 duplex):
    /// the sponge mode id this table pins
    pub const MODE_ID: u8 = 1;
    /// canonical attribute block of the eddsa authorization statement
    // KAT-REGEN-BEGIN mode1-eddsa-attrs
    pub const EDDSA_ATTRS: &str = "776163632d706f702d61747472732d763105010100050b6b61742d7375626a65637408205a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a090d65646473612d6d7369672d76310b0101";
    // KAT-REGEN-END mode1-eddsa-attrs
    /// canonical statement of the eddsa authorization statement
    // KAT-REGEN-BEGIN mode1-eddsa-stmt
    pub const EDDSA_STMT: &str = "8180c10683a6c0061e7472616e736372697074206b6e6f776e2d616e7377657220766563746f7205010100050b6b61742d7375626a65637408205a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a090d65646473612d6d7369672d76310b0101";
    // KAT-REGEN-END mode1-eddsa-stmt
    /// challenge of the eddsa statement under the sign-message label
    // KAT-REGEN-BEGIN mode1-eddsa-ch-sign-message
    pub const EDDSA_CH_SIGN_MESSAGE: &str =
        "ed2d39e8f7e56e04b5dec204fe042e4d6dba7237599e96563350d60dd6f94dc0";
    // KAT-REGEN-END mode1-eddsa-ch-sign-message
    /// challenge of the eddsa statement under the mpcith-seed label
    // KAT-REGEN-BEGIN mode1-eddsa-ch-mpcith-seed
    pub const EDDSA_CH_MPCITH_SEED: &str =
        "897bb729f23e4cb453b793d995bc7ec5c1253c91ce7479f53e4015b210332ebb";
    // KAT-REGEN-END mode1-eddsa-ch-mpcith-seed
    /// canonical attribute block of the site-local key-publication statement
    // KAT-REGEN-BEGIN mode1-site-attrs
    pub const SITE_ATTRS: &str = "776163632d706f702d61747472732d7631040105878080801002086b61742d736974650a076b61742d616c670b0101";
    // KAT-REGEN-END mode1-site-attrs
    /// canonical statement of the site-local key-publication statement
    // KAT-REGEN-BEGIN mode1-site-stmt
    pub const SITE_STMT: &str = "8180c106001e7472616e736372697074206b6e6f776e2d616e7377657220766563746f72040105878080801002086b61742d736974650a076b61742d616c670b0101";
    // KAT-REGEN-END mode1-site-stmt
    /// challenge of the site-local statement under the sign-message label
    // KAT-REGEN-BEGIN mode1-site-ch-sign-message
    pub const SITE_CH_SIGN_MESSAGE: &str =
        "ce4a1785159e08a4a368c61a959adb7ff9fb2a21515dc926e8299a5ed087c8f9";
    // KAT-REGEN-END mode1-site-ch-sign-message
    /// challenge of the site-local statement under the mpcith-seed label
    // KAT-REGEN-BEGIN mode1-site-ch-mpcith-seed
    pub const SITE_CH_MPCITH_SEED: &str =
        "8b6a43fa3f5a9965bc04c3f329c8f02981767e97c55a21ba764fc90b9c57d43c";
    // KAT-REGEN-END mode1-site-ch-mpcith-seed
}

/// the fixed eddsa authorization statement of the vectors
fn eddsa_statement() -> Multiproof {
    Builder::new(Codec::EddsaMsig)
        .with_comment("transcript known-answer vector")
        .with_proof_data(&[0x42u8; 64])
        .with_proof_role(0)
        .with_subject(b"kat-subject")
        .with_freshness(&[0x5Au8; 32])
        .with_scheme_suite("eddsa-msig-v1")
        .with_transcript_mode(TranscriptMode::ACTIVE)
        .try_build()
        .unwrap()
}

/// the fixed site-local key-publication statement of the vectors
fn site_local_statement() -> Multiproof {
    Builder::new(Codec::Identity)
        .with_comment("transcript known-answer vector")
        .with_proof_data(&[0x77u8; 16])
        .with_proof_role(ROLE_SITE_LOCAL_BASE + 7)
        .with_role_name("kat-site")
        .with_algorithm_name("kat-alg")
        .with_transcript_mode(TranscriptMode::ACTIVE)
        .try_build()
        .unwrap()
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(out, "{byte:02x}").expect("writing to a String cannot fail");
    }
    out
}

fn challenge(mp: &Multiproof, label: &[u8]) -> String {
    let mut transcript = statement_transcript(mp).unwrap();
    let mut out = [0u8; 32];
    transcript.challenge_bytes(label, &mut out).unwrap();
    hex(&out)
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

/// one const span in the shape a string longer than the format width
/// keeps: the assignment and the value stay on the same line, which
/// rustfmt cannot break across lines
fn one_line_const(name: &str, value: &str) -> String {
    format!("    pub const {name}: &str = \"{value}\";\n")
}

/// one const span in the shape a short string keeps: the assignment
/// exceeds the format width only with the value inline, so rustfmt keeps
/// the value on the following line
fn split_line_const(name: &str, value: &str) -> String {
    format!("    pub const {name}: &str =\n        \"{value}\";\n")
}

/// the regeneration run of the active table
///
/// Every marked span recomputes from the two fixed statement builders of
/// this file, so a run reads committed inputs alone: the fixed seed and
/// label columns of the builders derive the attribute blocks, the
/// statement wires, and both challenge labels. A run of the other mode
/// leaves the inactive table untouched, because the prefix selects only
/// the spans of the table this build compiles.
fn regen_table() {
    let prefix = mode_prefix();
    let eddsa = eddsa_statement();
    let site = site_local_statement();
    let blocks = [
        (
            "eddsa-attrs",
            one_line_const("EDDSA_ATTRS", &hex(&canonical_attributes(&eddsa))),
        ),
        (
            "eddsa-stmt",
            one_line_const("EDDSA_STMT", &hex(&canonical_statement(&eddsa))),
        ),
        (
            "eddsa-ch-sign-message",
            split_line_const("EDDSA_CH_SIGN_MESSAGE", &challenge(&eddsa, b"sign-message")),
        ),
        (
            "eddsa-ch-mpcith-seed",
            split_line_const("EDDSA_CH_MPCITH_SEED", &challenge(&eddsa, b"mpcith-seed")),
        ),
        (
            "site-attrs",
            one_line_const("SITE_ATTRS", &hex(&canonical_attributes(&site))),
        ),
        (
            "site-stmt",
            one_line_const("SITE_STMT", &hex(&canonical_statement(&site))),
        ),
        (
            "site-ch-sign-message",
            split_line_const("SITE_CH_SIGN_MESSAGE", &challenge(&site, b"sign-message")),
        ),
        (
            "site-ch-mpcith-seed",
            split_line_const("SITE_CH_MPCITH_SEED", &challenge(&site, b"mpcith-seed")),
        ),
    ]
    .into_iter()
    .map(|(label, content)| (format!("{prefix}{label}"), content))
    .collect::<Vec<_>>();
    kat_regen::splice_all(Path::new(SOURCE), &blocks);
}

/// a challenge does not move when only the statement's proof data changes
#[test]
fn test_proof_data_never_moves_a_challenge() {
    kat_regen::maybe_regen(regen_table);
    let base = Builder::new(Codec::EddsaMsig)
        .with_comment("transcript known-answer vector")
        .with_proof_data(&[0x42u8; 64])
        .with_proof_role(0)
        .with_subject(b"kat-subject")
        .with_freshness(&[0x5Au8; 32])
        .with_scheme_suite("eddsa-msig-v1")
        .with_transcript_mode(TranscriptMode::ACTIVE)
        .try_build()
        .unwrap();
    let other = Builder::new(Codec::EddsaMsig)
        .with_comment("transcript known-answer vector")
        .with_proof_data(&[0x9Eu8; 512])
        .with_proof_role(0)
        .with_subject(b"kat-subject")
        .with_freshness(&[0x5Au8; 32])
        .with_scheme_suite("eddsa-msig-v1")
        .with_transcript_mode(TranscriptMode::ACTIVE)
        .try_build()
        .unwrap();
    assert_ne!(
        base.attributes.get(&AttrId::ProofData),
        other.attributes.get(&AttrId::ProofData)
    );
    assert_eq!(
        challenge(&base, b"sign-message"),
        challenge(&other, b"sign-message")
    );
    assert_eq!(
        challenge(&base, b"mpcith-seed"),
        challenge(&other, b"mpcith-seed")
    );
    // the framing constants of the table are both proof-free
    assert_eq!(
        hex(&canonical_attributes(&base)),
        hex(&canonical_attributes(&other))
    );
    assert_eq!(
        hex(&canonical_statement(&base)),
        hex(&canonical_statement(&other))
    );
}

#[test]
fn test_mode_id_matches_the_committed_table() {
    kat_regen::maybe_regen(regen_table);
    // the vectors pin the sponge mode of this configuration
    assert_eq!(TranscriptMode::ACTIVE.as_u8(), kat::MODE_ID);
}

#[test]
fn test_eddsa_statement_matches_the_committed_vectors() {
    kat_regen::maybe_regen(regen_table);
    let mp = eddsa_statement();
    assert_eq!(hex(&canonical_attributes(&mp)), kat::EDDSA_ATTRS);
    assert_eq!(hex(&canonical_statement(&mp)), kat::EDDSA_STMT);
    // every derived challenge of the statement carries the mode id the
    // table pins: the transcript-mode step sits between the protocol header
    // and the attribute steps
    let attrs = &mp.attributes;
    let mode = attrs.get(&AttrId::TranscriptMode).unwrap();
    assert_eq!(
        mode.as_slice(),
        &Vec::from(Varuint(u64::from(kat::MODE_ID)))
    );
    assert_eq!(challenge(&mp, b"sign-message"), kat::EDDSA_CH_SIGN_MESSAGE);
    assert_eq!(challenge(&mp, b"mpcith-seed"), kat::EDDSA_CH_MPCITH_SEED);
}

#[test]
fn test_site_local_statement_matches_the_committed_vectors() {
    kat_regen::maybe_regen(regen_table);
    let mp = site_local_statement();
    assert_eq!(hex(&canonical_attributes(&mp)), kat::SITE_ATTRS);
    assert_eq!(hex(&canonical_statement(&mp)), kat::SITE_STMT);
    assert_eq!(challenge(&mp, b"sign-message"), kat::SITE_CH_SIGN_MESSAGE);
    assert_eq!(challenge(&mp, b"mpcith-seed"), kat::SITE_CH_MPCITH_SEED);
}

/// replay the fourteen documented protocol steps directly into a transcript
///
/// The replay derives from the protocol definition, not from this crate's
/// absorb helper, so a committed digest can only match when the production
/// absorb order and framing keep matching the documented order.
fn replay_documented_absorb(mp: &Multiproof) -> Multitranscript {
    let empty: &[u8] = &[];
    let mut transcript = Multitranscript::new(DOMAIN);
    transcript.append_label(b"protocol", DOMAIN);
    transcript.append_label(b"version", &Vec::from(Varuint(PROTOCOL_VERSION)));
    transcript.append_label(
        b"transcript-mode",
        &Vec::from(Varuint(u64::from(TranscriptMode::ACTIVE.as_u8()))),
    );
    transcript.append_label(b"proof-codec", &Vec::from(mp.codec()));
    let steps: [(&[u8], AttrId); 6] = [
        (b"proof-role", AttrId::ProofRole),
        (b"key-algorithm", AttrId::KeyAlgorithm),
        (b"public-key", AttrId::PublicKey),
        (b"subject", AttrId::Subject),
        (b"key-purpose", AttrId::KeyPurpose),
        (b"context", AttrId::Context),
    ];
    for (label, id) in steps {
        transcript.append_label(label, attr_of(mp, id, empty));
    }
    transcript.append_label(b"attributes", &canonical_attributes(mp));
    let tail: [(&[u8], AttrId); 2] = [
        (b"freshness", AttrId::Freshness),
        (b"scheme-suite", AttrId::SchemeSuite),
    ];
    for (label, id) in tail {
        transcript.append_label(label, attr_of(mp, id, empty));
    }
    transcript.append_label(b"statement", &canonical_statement(mp));
    transcript
}

/// an attribute value, or an empty slice when the attribute is absent
fn attr_of<'a>(mp: &'a Multiproof, id: AttrId, empty: &'a [u8]) -> &'a [u8] {
    mp.attributes.get(&id).map_or(empty, Vec::as_slice)
}

#[test]
fn test_documented_absorb_order_replays_the_committed_challenges() {
    kat_regen::maybe_regen(regen_table);
    let eddsa = eddsa_statement();
    let site = site_local_statement();

    for label in [b"sign-message".as_slice(), b"mpcith-seed".as_slice()] {
        let mut built = [0u8; 32];
        let mut replayed = [0u8; 32];
        statement_transcript(&eddsa)
            .unwrap()
            .challenge_bytes(label, &mut built)
            .unwrap();
        replay_documented_absorb(&eddsa)
            .challenge_bytes(label, &mut replayed)
            .unwrap();
        assert_eq!(built, replayed, "eddsa replay mismatch {label:?}");
        statement_transcript(&site)
            .unwrap()
            .challenge_bytes(label, &mut built)
            .unwrap();
        replay_documented_absorb(&site)
            .challenge_bytes(label, &mut replayed)
            .unwrap();
        assert_eq!(built, replayed, "site-local replay mismatch {label:?}");
    }

    assert_eq!(
        challenge(&eddsa, b"sign-message"),
        kat::EDDSA_CH_SIGN_MESSAGE
    );
    assert_eq!(challenge(&eddsa, b"mpcith-seed"), kat::EDDSA_CH_MPCITH_SEED);
    assert_eq!(challenge(&site, b"sign-message"), kat::SITE_CH_SIGN_MESSAGE);
    assert_eq!(challenge(&site, b"mpcith-seed"), kat::SITE_CH_MPCITH_SEED);

    // the framing constants the replay relies on are the protocol's
    assert_eq!(hex(DOMAIN), "776163632d706f70");
    assert_eq!(hex(ATTRS_FRAMING), "776163632d706f702d61747472732d7631");
}
