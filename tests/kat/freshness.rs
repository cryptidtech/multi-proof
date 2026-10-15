// SPDX-License-Identifier: Apache-2.0

//! Freshness known-answer vectors
//!
//! The statement protocol binds a publication to its position through a
//! blake3 digest of the length-framed position context, so the digest an
//! entry publishes is a committed fact. These vectors pin the digest this
//! crate derives for fixed contexts and the digest divergence each
//! position field causes. Blake3 carries one fixed freshness policy, so a
//! single committed table serves every build configuration.

use std::fmt::Write as _;

use multi_cid::Cid;
use multi_codec::Codec;
use multi_proof::freshness::{PositionContext, check_freshness, derive_freshness};
use multi_trait::Null;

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
/// predecessor, a non-lipmaa position at seqno 42
fn base_context() -> PositionContext {
    PositionContext {
        log_genesis_cid: fixed_cid(b"kat genesis entry"),
        prev_cid: fixed_cid(b"kat previous entry"),
        seqno: 42,
        lipmaa_cid: Cid::null(),
        entry_version: 1,
        protocol_version: 1,
        subject: b"kat-log-subject".to_vec(),
    }
}

/// the committed known-answer table: one context name per committed digest
///
/// Each entry names the position context its digest answers: the base
/// entry, each single-field move of the base entry, and the genesis entry
/// whose genesis and predecessor CIDs are both the null CID.
const KAT: [(&str, &str); 6] = [
    (
        "entry",
        "56d8096c9d6cc3ea1b49a9167369d776306fa0706eba2d7c5a3c0b27475c8e7d",
    ),
    (
        "entry-seqno-moved",
        "cd54487592240a04128b914e448e7b4a0d1e9e26f983fef2c2b3c9a1d12b8737",
    ),
    (
        "entry-predecessor-moved",
        "9332c717eff99a97158eaa8be84d69bb844829997d5eb4952019ce6bd802e764",
    ),
    (
        "entry-lipmaa-linked",
        "e0a15e0f8eef1aefef9f182d329f0d2a37271c34ceffff78b570dbed54f991f0",
    ),
    (
        "entry-subject-moved",
        "a7658902ef5cc06370055df048b860e8b60dce603171309e593a72af362fff58",
    ),
    (
        "genesis-entry",
        "f137ca4d0da701d6bc64ed29652cbf0adba4fcec7a872a6f3aa5e14b3b64bd2d",
    ),
];

/// the context of each committed case, in KAT order
fn kat_contexts() -> Vec<PositionContext> {
    let mut entry_subject_moved = base_context();
    entry_subject_moved.subject = b"other-log-subject".to_vec();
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
        },
    ]
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(out, "{byte:02x}").expect("writing to a String cannot fail");
    }
    out
}

#[test]
fn test_derivation_matches_the_committed_digests() {
    for ((name, committed), ctx) in KAT.iter().zip(kat_contexts()) {
        let digest = ctx.derive_freshness().unwrap();
        assert_eq!(hex(&digest), *committed, "digest drift at {name}");
    }
}

#[test]
fn test_each_position_field_diverges() {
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
