// SPDX-License-Identifier: Apache-2.0

//! Statement protocol transcript known-answer vectors
//!
//! Pins the challenge bytes a fixed statement derives through
//! [`statement_transcript`] and the committed wire bytes of the canonical
//! attribute block and the canonical statement each vector replays. The
//! `transcript-mode` step binds the sponge of the running build, so one
//! committed table exists per build configuration: the default build runs
//! the legacy Keccak duplex (mode id 0) and the `fips` build runs the
//! SHAKE256 duplex (mode id 1). A build checks only its own table, and the
//! challenge vectors of the two tables differ by design, which is the
//! mode-binding property the statement rules enforce.

use std::fmt::Write as _;

use multi_codec::Codec;
use multi_proof::statement::{ATTRS_FRAMING, canonical_attributes, canonical_statement};
use multi_proof::transcript::{DOMAIN, PROTOCOL_VERSION, statement_transcript};
use multi_proof::{AttrId, Builder, Multiproof, ROLE_SITE_LOCAL_BASE};
use multi_transcript::{Multitranscript, TranscriptMode};
use multi_util::{CodecInfo, Varuint};

/// the committed vectors of the default build: the legacy Keccak duplex
#[cfg(not(feature = "fips"))]
mod kat {
    // the committed vectors of the default build (legacy Keccak duplex):
    /// the sponge mode id this table pins
    pub const MODE_ID: u8 = 0;
    /// canonical attribute block of the eddsa authorization statement
    pub const EDDSA_ATTRS: &str = "776163632d706f702d61747472732d763106004042424242424242424242424242424242424242424242424242424242424242424242424242424242424242424242424242424242424242424242424242424242010100050b6b61742d7375626a65637408205a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a090d65646473612d6d7369672d76310b0100";
    /// canonical statement of the eddsa authorization statement
    pub const EDDSA_STMT: &str = "b0a6c00683a6c0061e7472616e736372697074206b6e6f776e2d616e7377657220766563746f7206004042424242424242424242424242424242424242424242424242424242424242424242424242424242424242424242424242424242424242424242424242424242010100050b6b61742d7375626a65637408205a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a090d65646473612d6d7369672d76310b0100";
    /// challenge of the eddsa statement under the sign-message label
    pub const EDDSA_CH_SIGN_MESSAGE: &str =
        "88306755a14f6ef12953884aa36ea7d8585d7fc3683e731c5a8551fed171f7a1";
    /// challenge of the eddsa statement under the mpcith-seed label
    pub const EDDSA_CH_MPCITH_SEED: &str =
        "831d0c0309c2c64ccfef4fe8476b2fcf62a11b6d3d350ea3a481d60099e677f6";
    /// canonical attribute block of the site-local key-publication statement
    pub const SITE_ATTRS: &str = "776163632d706f702d61747472732d7631050010777777777777777777777777777777770105878080801002086b61742d736974650a076b61742d616c670b0100";
    /// canonical statement of the site-local key-publication statement
    pub const SITE_STMT: &str = "b0a6c006001e7472616e736372697074206b6e6f776e2d616e7377657220766563746f72050010777777777777777777777777777777770105878080801002086b61742d736974650a076b61742d616c670b0100";
    /// challenge of the site-local statement under the sign-message label
    pub const SITE_CH_SIGN_MESSAGE: &str =
        "91d432040734c1e5bbc361c6681b4bd50b7c6c78e81ab8e714ca8fac82b36254";
    /// challenge of the site-local statement under the mpcith-seed label
    pub const SITE_CH_MPCITH_SEED: &str =
        "3336838536d433f69b3dcd1404bdabc626a3ebef5ab333de99c2f8b39c3bde23";
}

/// the committed vectors of the fips build: the SHAKE256 duplex
#[cfg(feature = "fips")]
mod kat {
    // the committed vectors of the fips build (SHAKE256 duplex):
    /// the sponge mode id this table pins
    pub const MODE_ID: u8 = 1;
    /// canonical attribute block of the eddsa authorization statement
    pub const EDDSA_ATTRS: &str = "776163632d706f702d61747472732d763106004042424242424242424242424242424242424242424242424242424242424242424242424242424242424242424242424242424242424242424242424242424242010100050b6b61742d7375626a65637408205a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a090d65646473612d6d7369672d76310b0101";
    /// canonical statement of the eddsa authorization statement
    pub const EDDSA_STMT: &str = "b0a6c00683a6c0061e7472616e736372697074206b6e6f776e2d616e7377657220766563746f7206004042424242424242424242424242424242424242424242424242424242424242424242424242424242424242424242424242424242424242424242424242424242010100050b6b61742d7375626a65637408205a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a090d65646473612d6d7369672d76310b0101";
    /// challenge of the eddsa statement under the sign-message label
    pub const EDDSA_CH_SIGN_MESSAGE: &str =
        "d0341938220ee09b7614be5724f282ae8ac5aa8366fbbde0ed6ef33d7a50e89d";
    /// challenge of the eddsa statement under the mpcith-seed label
    pub const EDDSA_CH_MPCITH_SEED: &str =
        "9ee8ed9cbe678421845b0b124fc8398afa3731d844837f56f94ac6bf55d1d382";
    /// canonical attribute block of the site-local key-publication statement
    pub const SITE_ATTRS: &str = "776163632d706f702d61747472732d7631050010777777777777777777777777777777770105878080801002086b61742d736974650a076b61742d616c670b0101";
    /// canonical statement of the site-local key-publication statement
    pub const SITE_STMT: &str = "b0a6c006001e7472616e736372697074206b6e6f776e2d616e7377657220766563746f72050010777777777777777777777777777777770105878080801002086b61742d736974650a076b61742d616c670b0101";
    /// challenge of the site-local statement under the sign-message label
    pub const SITE_CH_SIGN_MESSAGE: &str =
        "32b825fe7676ea0228d102a5924b0df38b7174bfcf279baf2b2ee71cf3c85f28";
    /// challenge of the site-local statement under the mpcith-seed label
    pub const SITE_CH_MPCITH_SEED: &str =
        "a80b08071909cd04845fa17b43004e1c2134e9025cfb4e273e668ce991a52539";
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

#[test]
fn test_mode_id_matches_the_committed_table() {
    // the vectors pin the sponge mode of this configuration
    assert_eq!(TranscriptMode::ACTIVE.as_u8(), kat::MODE_ID);
}

#[test]
fn test_eddsa_statement_matches_the_committed_vectors() {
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
