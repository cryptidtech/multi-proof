// SPDX-License-Identifier: Apache-2.0

//! Statement protocol transcript known-answer vectors
//!
//! Pins the challenge bytes a fixed statement derives through
//! [`statement_transcript`] and the committed wire bytes of the canonical
//! attribute block and the canonical statement each vector replays. The
//! vectors bind the proof-free statement: the committed framing constants
//! carry no proof bytes, so they do not move when a statement's family
//! payload changes, and a challenge over the absorbed history is a value
//! the prover can sign. The `sponge-mode` step binds the sponge of the
//! running build, so one committed table exists per build configuration:
//! the default build runs the legacy Keccak duplex (mode id 0) and the
//! `fips` build runs the SHAKE256 duplex (mode id 1). A build checks only
//! its own table, and the challenge vectors of the two tables differ by
//! design, which is the mode-binding property the statement rules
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

use multi_proof::statement::{ATTRS_FRAMING, canonical_attributes, canonical_statement};
use multi_proof::transcript::{DOMAIN, PROTOCOL_VERSION, statement_transcript};
use multi_proof::{
    AttrId, Builder, Family, Multiproof, Purpose, Role, SITE_LOCAL_BASE, mpcith_binding,
};
use multi_sponge::{Multisponge, SpongeMode};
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
    pub const EDDSA_ATTRS: &str = "776163632d706f702d61747472732d7631040b0100";
    // KAT-REGEN-END mode0-eddsa-attrs
    /// canonical statement of the eddsa authorization statement
    // KAT-REGEN-BEGIN mode0-eddsa-stmt
    pub const EDDSA_STMT: &str = "8180c106400100001e7472616e736372697074206b6e6f776e2d616e7377657220766563746f7204050b6b61742d7375626a65637408205a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a090d65646473612d6d7369672d76310b0100";
    // KAT-REGEN-END mode0-eddsa-stmt
    /// challenge of the eddsa statement under the sign-message label
    // KAT-REGEN-BEGIN mode0-eddsa-ch-sign-message
    pub const EDDSA_CH_SIGN_MESSAGE: &str =
        "332bf2392666c3bea42893ead16bb1a8f612408e5f6a9cb34614960b46806210";
    // KAT-REGEN-END mode0-eddsa-ch-sign-message
    /// challenge of the eddsa statement under the mpcith-seed label
    // KAT-REGEN-BEGIN mode0-eddsa-ch-mpcith-seed
    pub const EDDSA_CH_MPCITH_SEED: &str =
        "0e12c4cc6c4eee6190cad61f4baec24903e18236acb3636bb42e507accf1232f";
    // KAT-REGEN-END mode0-eddsa-ch-mpcith-seed
    /// canonical attribute block of the site-local key-publication statement
    // KAT-REGEN-BEGIN mode0-site-attrs
    pub const SITE_ATTRS: &str =
        "776163632d706f702d61747472732d76310302086b61742d736974650a076b61742d616c670b0100";
    // KAT-REGEN-END mode0-site-attrs
    /// canonical statement of the site-local key-publication statement
    // KAT-REGEN-BEGIN mode0-site-stmt
    pub const SITE_STMT: &str = "8180c1064001878080801087808080101e7472616e736372697074206b6e6f776e2d616e7377657220766563746f720302086b61742d736974650a076b61742d616c670b0100";
    // KAT-REGEN-END mode0-site-stmt
    /// challenge of the site-local statement under the sign-message label
    // KAT-REGEN-BEGIN mode0-site-ch-sign-message
    pub const SITE_CH_SIGN_MESSAGE: &str =
        "ee9f187eb3cd836cc6e2259abac7a7a6bf6be63b020f809bf2266414341e704d";
    // KAT-REGEN-END mode0-site-ch-sign-message
    /// challenge of the site-local statement under the mpcith-seed label
    // KAT-REGEN-BEGIN mode0-site-ch-mpcith-seed
    pub const SITE_CH_MPCITH_SEED: &str =
        "8576f86a0a06fa3742cd6e2a79cfb02153d4af4df74e855ec646b526d1f4ed3b";
    // KAT-REGEN-END mode0-site-ch-mpcith-seed
}

#[cfg(feature = "fips")]
mod kat {
    // the committed vectors of the fips build (SHAKE256 duplex):
    /// the sponge mode id this table pins
    pub const MODE_ID: u8 = 1;
    /// canonical attribute block of the eddsa authorization statement
    // KAT-REGEN-BEGIN mode1-eddsa-attrs
    pub const EDDSA_ATTRS: &str = "776163632d706f702d61747472732d7631040b0101";
    // KAT-REGEN-END mode1-eddsa-attrs
    /// canonical statement of the eddsa authorization statement
    // KAT-REGEN-BEGIN mode1-eddsa-stmt
    pub const EDDSA_STMT: &str = "8180c106400100001e7472616e736372697074206b6e6f776e2d616e7377657220766563746f7204050b6b61742d7375626a65637408205a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a090d65646473612d6d7369672d76310b0101";
    // KAT-REGEN-END mode1-eddsa-stmt
    /// challenge of the eddsa statement under the sign-message label
    // KAT-REGEN-BEGIN mode1-eddsa-ch-sign-message
    pub const EDDSA_CH_SIGN_MESSAGE: &str =
        "cb991f6673a561697f347f16a8866ed8feb0ca0ec10bb8d3b06e652a1a523da6";
    // KAT-REGEN-END mode1-eddsa-ch-sign-message
    /// challenge of the eddsa statement under the mpcith-seed label
    // KAT-REGEN-BEGIN mode1-eddsa-ch-mpcith-seed
    pub const EDDSA_CH_MPCITH_SEED: &str =
        "aa17d3c4147c7c15b436a9d508615d162993ec263db378147f8fcfc5491c8434";
    // KAT-REGEN-END mode1-eddsa-ch-mpcith-seed
    /// canonical attribute block of the site-local key-publication statement
    // KAT-REGEN-BEGIN mode1-site-attrs
    pub const SITE_ATTRS: &str =
        "776163632d706f702d61747472732d76310302086b61742d736974650a076b61742d616c670b0101";
    // KAT-REGEN-END mode1-site-attrs
    /// canonical statement of the site-local key-publication statement
    // KAT-REGEN-BEGIN mode1-site-stmt
    pub const SITE_STMT: &str = "8180c1064001878080801087808080101e7472616e736372697074206b6e6f776e2d616e7377657220766563746f720302086b61742d736974650a076b61742d616c670b0101";
    // KAT-REGEN-END mode1-site-stmt
    /// challenge of the site-local statement under the sign-message label
    // KAT-REGEN-BEGIN mode1-site-ch-sign-message
    pub const SITE_CH_SIGN_MESSAGE: &str =
        "8fd970d157b894e00936dabe2d8773b47412948bcf2ce37db669afc7996bc20e";
    // KAT-REGEN-END mode1-site-ch-sign-message
    /// challenge of the site-local statement under the mpcith-seed label
    // KAT-REGEN-BEGIN mode1-site-ch-mpcith-seed
    pub const SITE_CH_MPCITH_SEED: &str =
        "26d6941320d07f1c37b17e3245a95e050a234db1d51340c1866eeb4d411e03a5";
    // KAT-REGEN-END mode1-site-ch-mpcith-seed
}

/// the fixed eddsa authorization statement of the vectors
fn eddsa_statement() -> Multiproof {
    Builder::new(
        Role::Prover,
        Family::SignedChallenge,
        Purpose::LogEventAuthorization,
    )
    .with_comment("transcript known-answer vector")
    .with_payload(vec![0x42u8; 64])
    .with_subject(b"kat-subject")
    .with_freshness(&[0x5Au8; 32])
    .with_scheme_suite("eddsa-msig-v1")
    .with_sponge_mode(SpongeMode::ACTIVE)
    .try_build()
    .unwrap()
}

/// the fixed site-local key-publication statement of the vectors
fn site_local_statement() -> Multiproof {
    Builder::new(
        Role::Prover,
        Family::SiteLocal(SITE_LOCAL_BASE + 7),
        Purpose::SiteLocal(SITE_LOCAL_BASE + 7),
    )
    .with_comment("transcript known-answer vector")
    .with_payload(vec![0x77u8; 16])
    .with_role_name("kat-site")
    .with_algorithm_name("kat-alg")
    .with_sponge_mode(SpongeMode::ACTIVE)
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

/// one const span in the shape rustfmt keeps
///
/// The shape follows the line widths. The inline form stays when the
/// whole assignment fits the format width, the value moves to its own
/// continuation line when only the inline form exceeds the width, and a
/// string that cannot fit on a continuation line keeps the whole
/// assignment on one line because splitting it gains nothing. A span
/// regenerated in one shape holds an empty diff.
fn const_span(name: &str, value: &str) -> String {
    // the inline line: the indent, the `pub const` assignment, the value,
    // and the quotes; the continuation line: the indent, the value, and
    // the quotes
    const INLINE_FIXED: usize = 26; // indent + `pub const ` + `: &str = ` + quotes + semicolon
    const CONTINUATION_FIXED: usize = 11;
    let inline_len = INLINE_FIXED + name.len() + value.len();
    if inline_len <= 100 || CONTINUATION_FIXED + value.len() > 100 {
        format!("    pub const {name}: &str = \"{value}\";\n")
    } else {
        format!("    pub const {name}: &str =\n        \"{value}\";\n")
    }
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
            const_span("EDDSA_ATTRS", &hex(&canonical_attributes(&eddsa))),
        ),
        (
            "eddsa-stmt",
            const_span("EDDSA_STMT", &hex(&canonical_statement(&eddsa))),
        ),
        (
            "eddsa-ch-sign-message",
            const_span("EDDSA_CH_SIGN_MESSAGE", &challenge(&eddsa, b"sign-message")),
        ),
        (
            "eddsa-ch-mpcith-seed",
            const_span("EDDSA_CH_MPCITH_SEED", &challenge(&eddsa, b"mpcith-seed")),
        ),
        (
            "site-attrs",
            const_span("SITE_ATTRS", &hex(&canonical_attributes(&site))),
        ),
        (
            "site-stmt",
            const_span("SITE_STMT", &hex(&canonical_statement(&site))),
        ),
        (
            "site-ch-sign-message",
            const_span("SITE_CH_SIGN_MESSAGE", &challenge(&site, b"sign-message")),
        ),
        (
            "site-ch-mpcith-seed",
            const_span("SITE_CH_MPCITH_SEED", &challenge(&site, b"mpcith-seed")),
        ),
    ]
    .into_iter()
    .map(|(label, content)| (format!("{prefix}{label}"), content))
    .collect::<Vec<_>>();
    kat_regen::splice_all(Path::new(SOURCE), &blocks);
}

/// a challenge does not move when only the statement's family payload
/// changes
#[test]
fn test_proof_data_never_moves_a_challenge() {
    kat_regen::maybe_regen(regen_table);
    let base = Builder::new(
        Role::Prover,
        Family::SignedChallenge,
        Purpose::LogEventAuthorization,
    )
    .with_comment("transcript known-answer vector")
    .with_payload(vec![0x42u8; 64])
    .with_subject(b"kat-subject")
    .with_freshness(&[0x5Au8; 32])
    .with_scheme_suite("eddsa-msig-v1")
    .with_sponge_mode(SpongeMode::ACTIVE)
    .try_build()
    .unwrap();
    let other = Builder::new(
        Role::Prover,
        Family::SignedChallenge,
        Purpose::LogEventAuthorization,
    )
    .with_comment("transcript known-answer vector")
    .with_payload(vec![0x9Eu8; 512])
    .with_subject(b"kat-subject")
    .with_freshness(&[0x5Au8; 32])
    .with_scheme_suite("eddsa-msig-v1")
    .with_sponge_mode(SpongeMode::ACTIVE)
    .try_build()
    .unwrap();
    assert_ne!(base.payload(), other.payload());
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
    assert_eq!(SpongeMode::ACTIVE.as_u8(), kat::MODE_ID);
}

#[test]
fn test_eddsa_statement_matches_the_committed_vectors() {
    kat_regen::maybe_regen(regen_table);
    let mp = eddsa_statement();
    assert_eq!(hex(&canonical_attributes(&mp)), kat::EDDSA_ATTRS);
    assert_eq!(hex(&canonical_statement(&mp)), kat::EDDSA_STMT);
    // every derived challenge of the statement carries the mode id the
    // table pins: the sponge-mode step sits between the protocol header
    // and the attribute steps
    let attrs = &mp.attributes;
    let mode = attrs.get(&AttrId::SpongeMode).unwrap();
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
fn replay_documented_absorb(mp: &Multiproof) -> Multisponge {
    let empty: &[u8] = &[];
    let mut transcript = Multisponge::new(DOMAIN);
    transcript.append_label(b"protocol", DOMAIN);
    transcript.append_label(b"version", &Vec::from(Varuint(PROTOCOL_VERSION)));
    transcript.append_label(
        b"sponge-mode",
        &Vec::from(Varuint(u64::from(SpongeMode::ACTIVE.as_u8()))),
    );
    transcript.append_label(b"proof-codec", &Vec::from(mp.codec()));
    // the header role step carries the varuint octets of the wire header's
    // role field, not an attribute value
    transcript.append_label(b"proof-role", &Vec::from(Varuint(mp.role().id())));
    let steps: [(&[u8], AttrId); 5] = [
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

/// the family suite rule derives the engine's binding pair over the
/// committed vectors
///
/// The mpcith family's `fs_seed` binding input is the statement
/// transcript's `mpcith-seed` squeeze, and its `statement_digest` binding
/// input is the blake3 digest over the committed canonical statement
/// octets. Both fixtures of the table derive through the suite rule, so
/// the pins lock the family derivation to the same committed bytes the
/// challenges bind.
#[test]
fn test_the_mpcith_binding_derives_over_the_committed_vectors() {
    let eddsa = eddsa_statement();
    let site = site_local_statement();

    // the squeeze the family program records equals the committed
    // mpcith-seed challenge of each vector
    assert_eq!(
        hex(&mpcith_binding(&eddsa).unwrap().fs_seed),
        kat::EDDSA_CH_MPCITH_SEED
    );
    assert_eq!(
        hex(&mpcith_binding(&site).unwrap().fs_seed),
        kat::SITE_CH_MPCITH_SEED
    );

    // the digest covers the committed canonical statement bytes byte for
    // byte: digest the committed statement wire and compare with the
    // derivation
    let committed_eddsa = fixture_bytes(kat::EDDSA_STMT);
    let committed_site = fixture_bytes(kat::SITE_STMT);
    let eddsa_digest = mpcith_binding(&eddsa).unwrap().statement_digest;
    let site_digest = mpcith_binding(&site).unwrap().statement_digest;
    assert_ne!(eddsa_digest, site_digest);
    assert_eq!(eddsa_digest, blake3_256(&committed_eddsa));
    assert_eq!(site_digest, blake3_256(&committed_site));
}

/// decode one committed hex constant into its octets
fn fixture_bytes(constant: &str) -> Vec<u8> {
    (0..constant.len())
        .step_by(2)
        .map(|index| {
            u8::from_str_radix(&constant[index..index + 2], 16)
                .expect("the committed constants are hex")
        })
        .collect()
}

/// the blake3 digest the statement layer binds over committed octets
fn blake3_256(bytes: &[u8]) -> [u8; 32] {
    use multi_hash::Builder;
    let mut builder = Builder::new(multi_codec::Codec::Blake3).expect("the blake3 builder builds");
    builder.update(bytes);
    builder.output_len(32);
    let digest = builder
        .try_build()
        .expect("the committed statement digests build")
        .as_ref()
        .to_vec();
    digest
        .try_into()
        .expect("the committed digest is 32 octets")
}
