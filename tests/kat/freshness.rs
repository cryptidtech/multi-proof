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

use multi_cid::Cid;
use multi_codec::Codec;
use multi_proof::freshness::{PositionContext, check_freshness, derive_freshness};
use multi_trait::Null;

mod kat_regen;

/// the source file this target splices through [`regen_table`]
const SOURCE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/kat/freshness.rs");

/// a sha2-256 multihash over fixed bytes, as the CIDs of the vectors need
fn fixed_multihash(data: &[u8]) -> multi_hash::Multihash {
    let mut builder = multi_hash::Builder::new(Codec::Sha2256).unwrap();
    builder.update(data);
    builder.try_build().unwrap()
}

/// a fixed target CID over a sha2-256 multihash of the given bytes
fn fixed_cid(data: &[u8]) -> Cid {
    multi_cid::cid::Builder::new(Codec::Cidv1)
        .with_target_codec(Codec::MultiproofEvidence)
        .with_hash(&fixed_multihash(data))
        .try_build()
        .unwrap()
}

/// the base context of the vectors: a real genesis entry, a real
/// predecessor, a non-lipmaa position at seqno 42, and the fixed
/// host-owned values a composing log carries alongside the entry
fn base_context() -> PositionContext {
    PositionContext {
        log_genesis_cid: fixed_cid(b"kat genesis entry"),
        prev_cid: fixed_cid(b"kat previous entry"),
        seqno: 42,
        lipmaa_cid: Cid::null(),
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
/// predecessor CIDs are both the null CID.
const KAT: [(&str, &str); 8] = [
    // KAT-REGEN-BEGIN entry
    (
        "entry",
        "226bf6d3fc6e2b6d01ca500dc09993ca89c9f81c6da4a2fe923031bcbbdb358c",
    ),
    // KAT-REGEN-END entry
    // KAT-REGEN-BEGIN entry-seqno-moved
    (
        "entry-seqno-moved",
        "f4b5ae3f071166959437afca38e57b3f9e465eab02a49980203ee832528a5037",
    ),
    // KAT-REGEN-END entry-seqno-moved
    // KAT-REGEN-BEGIN entry-predecessor-moved
    (
        "entry-predecessor-moved",
        "f1f6394f68068c8d5b1c6172a2459769df1a56fbe98d3c46ee137d017833f751",
    ),
    // KAT-REGEN-END entry-predecessor-moved
    // KAT-REGEN-BEGIN entry-lipmaa-linked
    (
        "entry-lipmaa-linked",
        "24536d24a373abf4e0514fa78e3a8385bf15d2d3ecebc6ba825166b289034af8",
    ),
    // KAT-REGEN-END entry-lipmaa-linked
    // KAT-REGEN-BEGIN entry-subject-moved
    (
        "entry-subject-moved",
        "dd46a943756006faa110c5e6115e9b62b2eeea0b94a4190ab1f3e9c48d4d768f",
    ),
    // KAT-REGEN-END entry-subject-moved
    // KAT-REGEN-BEGIN genesis-entry
    (
        "genesis-entry",
        "ba7d9e890210c5cc4741b805d289a38e0733de806035af7650d7b05587476f79",
    ),
    // KAT-REGEN-END genesis-entry
    // KAT-REGEN-BEGIN entry-vlad-moved
    (
        "entry-vlad-moved",
        "d0d0c329ec3263bc771820f867912d0b0ca7f5733cca081c1544318ffc5288d2",
    ),
    // KAT-REGEN-END entry-vlad-moved
    // KAT-REGEN-BEGIN entry-content-moved
    (
        "entry-content-moved",
        "79bccd4c87a0f15cf4f5cdf866c2ebce72d9568ba386caf8a55721b2ea0fabdc",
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
            prev_cid: fixed_cid(b"other previous entry"),
            ..base_context()
        },
        PositionContext {
            lipmaa_cid: fixed_cid(b"kat lipmaa link"),
            ..base_context()
        },
        entry_subject_moved,
        PositionContext {
            log_genesis_cid: Cid::null(),
            prev_cid: Cid::null(),
            seqno: 1,
            lipmaa_cid: Cid::null(),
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
    let mp = multi_proof::Builder::new(Codec::EddsaMsig)
        .with_proof_data(&[0x42u8; 32])
        .with_proof_role(0)
        .with_freshness(&digest)
        .with_scheme_suite("eddsa-msig-v1")
        .with_transcript_mode(multi_transcript::TranscriptMode::ACTIVE)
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
    let mp_wrong = multi_proof::Builder::new(Codec::EddsaMsig)
        .with_proof_data(&[0x42u8; 32])
        .with_proof_role(0)
        .with_freshness(&genesis)
        .with_scheme_suite("eddsa-msig-v1")
        .with_transcript_mode(multi_transcript::TranscriptMode::ACTIVE)
        .try_build()
        .unwrap();
    let err = check_freshness(&mp_wrong, &ctx).unwrap_err();
    assert!(matches!(
        err,
        multi_proof::Error::Multiproof(multi_proof::MultiproofError::FreshnessMismatch)
    ));
}
