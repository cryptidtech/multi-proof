// SPDX-License-Identifier: Apache-2.0

//! Freshness known-answer vectors
//!
//! The statement protocol binds a publication to its position through a
//! blake3 digest of the length-framed position context, so the digest an
//! entry publishes is a committed fact. These vectors pin the digest this
//! crate derives for fixed contexts and the digest divergence each
//! position field causes. Blake3 carries one fixed freshness policy, so a
//! single committed table serves every build configuration.
//!
//! The digests are a pure function of the committed contexts, so the
//! table supports an env-gated regeneration:
//! `MULTIPROOF_KAT_REGEN=1 cargo test --test freshness_kat --
//! --nocapture` recomputes every committed digest from the context named
//! by its `KAT-REGEN` marker label and splices only the marked spans,
//! printing the state of every span. One table serves every
//! feature configuration because the derived bytes do not depend on the
//! build mode, so that one command regenerates the table in any feature
//! set. A configuration whose digests already match writes nothing and
//! holds an empty diff; the recomputation reads the committed contexts
//! and no other source.

use std::fmt::Write as _;
use std::path::Path;

use multi_codec::Codec;
use multi_proof::freshness::{PositionContext, check_freshness, derive_freshness};

mod kat_regen;

/// the source file this target splices through [`regen_table`]
const SOURCE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/kat/freshness.rs");

/// a sha2-256 multihash over fixed bytes, as the links of the vectors need
fn fixed_multihash(data: &[u8]) -> multi_hash::Multihash {
    let mut builder = multi_hash::Builder::new(Codec::Sha2256).unwrap();
    builder.update(data);
    builder.try_build().unwrap()
}

/// the base context of the vectors: a real genesis entry, a real
/// predecessor, a non-lipmaa position at seqno 42, and the fixed
/// host-owned values a composing log carries alongside the entry
fn base_context() -> PositionContext {
    PositionContext {
        log_genesis_link: fixed_multihash(b"kat genesis entry"),
        prev_link: fixed_multihash(b"kat previous entry"),
        seqno: 42,
        lipmaa_link: multi_proof::null_link(),
        entry_version: 1,
        protocol_version: 1,
        subject: b"kat-log-subject".to_vec(),
        log_vlad: b"kat log vlad".to_vec(),
        update_content: b"kat update content 1".to_vec(),
    }
}

/// the committed known-answer table: one context name per committed digest
///
/// Each entry names the position context its digest answers: the base
/// entry, each single-field move of the base entry over the committed and
/// the host-owned values alike, and the genesis entry whose genesis and
/// predecessor links are both the null link.
const KAT: [(&str, &str); 8] = [
    // KAT-REGEN-BEGIN entry
    (
        "entry",
        "b895e9d1ff63a831b6ee7d23647b562f9991e9d50c964a4fe967a48abdfb8210",
    ),
    // KAT-REGEN-END entry
    // KAT-REGEN-BEGIN entry-seqno-moved
    (
        "entry-seqno-moved",
        "3fdeb9b1ed06d9b3fa73c2ee0046c337ef04499b88b3e58f53feebf07716026a",
    ),
    // KAT-REGEN-END entry-seqno-moved
    // KAT-REGEN-BEGIN entry-predecessor-moved
    (
        "entry-predecessor-moved",
        "03a710af3f52f59145eac3ee6ad013915f97891ce45678ca97e77364d2b24437",
    ),
    // KAT-REGEN-END entry-predecessor-moved
    // KAT-REGEN-BEGIN entry-lipmaa-linked
    (
        "entry-lipmaa-linked",
        "49c527b8bbaf035c3f29a088a519181061d6944b069dde9733ebdcbf12c8a042",
    ),
    // KAT-REGEN-END entry-lipmaa-linked
    // KAT-REGEN-BEGIN entry-subject-moved
    (
        "entry-subject-moved",
        "bc79d6dea63e3a594fa169b33a8c7bebca65c3d63cb8d4a87c5da75746f11aba",
    ),
    // KAT-REGEN-END entry-subject-moved
    // KAT-REGEN-BEGIN genesis-entry
    (
        "genesis-entry",
        "09842fb057cd84923f0ccb47a0ed14fab4e660acd7107029d942fa4e9c51a83b",
    ),
    // KAT-REGEN-END genesis-entry
    // KAT-REGEN-BEGIN entry-vlad-moved
    (
        "entry-vlad-moved",
        "1d25b871b96a42b55f0784409310d06e2d9e6a929e968bd6e89d6fb122c5f389",
    ),
    // KAT-REGEN-END entry-vlad-moved
    // KAT-REGEN-BEGIN entry-content-moved
    (
        "entry-content-moved",
        "351b04a39c06174f077c120ecd2cb249a8d72c2ebc83c3e56c3e2011f9e4bc62",
    ),
    // KAT-REGEN-END entry-content-moved
];

/// the context of each committed case, in KAT order
fn kat_contexts() -> Vec<PositionContext> {
    let mut entry_subject_moved = base_context();
    entry_subject_moved.subject = b"other-log-subject".to_vec();
    let mut entry_vlad_moved = base_context();
    entry_vlad_moved.log_vlad = b"kat log vlad 2".to_vec();
    let mut entry_content_moved = base_context();
    entry_content_moved.update_content = b"kat update content 2".to_vec();
    vec![
        base_context(),
        PositionContext {
            seqno: 43,
            ..base_context()
        },
        PositionContext {
            prev_link: fixed_multihash(b"other previous entry"),
            ..base_context()
        },
        PositionContext {
            lipmaa_link: fixed_multihash(b"kat lipmaa link"),
            ..base_context()
        },
        entry_subject_moved,
        PositionContext {
            log_genesis_link: multi_proof::null_link(),
            prev_link: multi_proof::null_link(),
            seqno: 1,
            lipmaa_link: multi_proof::null_link(),
            entry_version: 1,
            protocol_version: 1,
            subject: b"kat-log-subject".to_vec(),
            log_vlad: b"kat log vlad".to_vec(),
            update_content: b"kat update content 1".to_vec(),
        },
        entry_vlad_moved,
        entry_content_moved,
    ]
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(out, "{byte:02x}").expect("writing to a String cannot fail");
    }
    out
}

/// the regeneration run of the committed table
///
/// Every entry digest derives from the committed context its marker label
/// names, in table order, and only the eight marked entry spans splice.
fn regen_table() {
    let contexts = kat_contexts();
    assert_eq!(
        KAT.len(),
        contexts.len(),
        "the committed table and its contexts diverged"
    );
    let blocks: Vec<(String, String)> = KAT
        .iter()
        .zip(contexts.iter())
        .map(|((name, _), ctx)| {
            let digest = hex(&ctx.derive_freshness().expect("a committed context derives"));
            (name.to_string(), entry_content(name, &digest))
        })
        .collect();
    kat_regen::splice_all(Path::new(SOURCE), &blocks);
}

/// the marker span of one committed table entry: the name line first, the
/// derived digest second, exactly the layout the table keeps
fn entry_content(name: &str, digest: &str) -> String {
    format!("    (\n        \"{name}\",\n        \"{digest}\",\n    ),\n")
}

#[test]
fn test_derivation_matches_the_committed_digests() {
    kat_regen::maybe_regen(regen_table);
    for ((name, committed), ctx) in KAT.iter().zip(kat_contexts()) {
        let digest = ctx.derive_freshness().unwrap();
        assert_eq!(hex(&digest), *committed, "digest drift at {name}");
    }
}

#[test]
fn test_each_position_field_diverges() {
    kat_regen::maybe_regen(regen_table);
    let contexts = kat_contexts();
    for (index, ctx) in contexts.iter().enumerate() {
        let digest = derive_freshness(ctx).unwrap();
        for other in &contexts[index + 1..] {
            assert_ne!(digest, derive_freshness(other).unwrap());
        }
    }
}

#[test]
fn test_statement_binds_the_committed_freshness() {
    kat_regen::maybe_regen(regen_table);
    let ctx = base_context();
    let digest = ctx.derive_freshness().unwrap();
    let mp = multi_proof::Builder::new(
        multi_proof::Role::Prover,
        multi_proof::Family::SignedChallenge,
        multi_proof::Purpose::LogEventAuthorization,
    )
    .with_payload(vec![0x42u8; 32])
    .with_freshness(&digest)
    .with_scheme_suite("eddsa-msig-v1")
    .with_sponge_mode(multi_sponge::SpongeMode::ACTIVE)
    .try_build()
    .unwrap();
    check_freshness(&mp, &ctx).unwrap();

    // the genesis-entry digest answers a different position, so the
    // statement carrying it rejects
    let (_, genesis_hex) = KAT[5];
    let genesis: [u8; 32] = (0..32)
        .map(|i| u8::from_str_radix(&genesis_hex[i * 2..i * 2 + 2], 16).unwrap())
        .collect::<Vec<u8>>()
        .try_into()
        .unwrap();
    let mp_wrong = multi_proof::Builder::new(
        multi_proof::Role::Prover,
        multi_proof::Family::SignedChallenge,
        multi_proof::Purpose::LogEventAuthorization,
    )
    .with_payload(vec![0x42u8; 32])
    .with_freshness(&genesis)
    .with_scheme_suite("eddsa-msig-v1")
    .with_sponge_mode(multi_sponge::SpongeMode::ACTIVE)
    .try_build()
    .unwrap();
    let err = check_freshness(&mp_wrong, &ctx).unwrap_err();
    assert!(matches!(
        err,
        multi_proof::Error::Multiproof(multi_proof::MultiproofError::FreshnessMismatch)
    ));
}
