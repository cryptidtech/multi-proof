// SPDX-License-Identifier: Apache-2.0
//! Property-based tests for multi-proof
//!
//! The properties generate complete, valid statements: an invalid statement
//! must never enter the container, so the roundtrip properties exercise what
//! the statement rules admit. The reserved-role property pins the rule the
//! other way around: statement ids in the reserved band never build.

use multi_codec::Codec;
use multi_proof::{AttrId, Builder, Error, Multiproof, MultiproofError};
use multi_trait::TryDecodeFrom;
use multi_transcript::TranscriptMode;
use multi_util::CodecInfo;
use proptest::prelude::*;
use std::sync::OnceLock;

/// the raw wire id of a site-local role used by the properties
const SITE_LOCAL_ID: u64 = 1 << 32;

/// a deterministic Ed25519 public key in canonical `Multikey` wire form,
/// derived once from a fixed private-key seed
fn ed25519_pub_multikey() -> &'static Vec<u8> {
    use multi_key::{Builder as MkBuilder, ViewBuilder};

    static KEY: OnceLock<Vec<u8>> = OnceLock::new();
    KEY.get_or_init(|| {
        let seed = [0x5Au8; 32];
        let sk = MkBuilder::new_from_seed(Codec::Ed25519Priv, &seed)
            .unwrap()
            .try_build()
            .unwrap();
        let conv = ViewBuilder::new(&sk).conv().build().unwrap();
        conv.to_public_key().unwrap().into()
    })
}

/// The proof-system codecs exercised by the properties
fn proof_codecs() -> impl Strategy<Value = Codec> {
    prop::sample::select(vec![Codec::EddsaMsig, Codec::XeddsaMsig, Codec::Identity])
}

/// A fixed non-empty proof payload
fn proof_payload() -> impl Strategy<Value = Vec<u8>> {
    prop::collection::vec(any::<u8>(), 1..300)
}

/// A fixed 32-byte freshness value
fn freshness_value() -> impl Strategy<Value = [u8; 32]> {
    prop::collection::vec(any::<u8>(), 32).prop_map(|v| {
        let mut a = [0u8; 32];
        a.copy_from_slice(&v);
        a
    })
}

/// Non-empty lowercase ASCII strings of at most 64 bytes: valid role names
/// and valid scheme-suite strings.
fn short_lowers() -> impl Strategy<Value = String> {
    proptest::string::string_regex("[a-z0-9]{1,64}").expect("valid role-name regex")
}

/// An always-compatible key-algorithm attribute paired with the canonical
/// `Multikey` wire bytes of a real public key of that algorithm.
fn key_pair_option() -> impl Strategy<Value = Option<(Codec, &'static Vec<u8>)>> {
    prop::option::of(Just((Codec::Ed25519Pub, ed25519_pub_multikey())))
}

/// Optional statement extras the rules leave unconstrained: identity bytes,
/// an application context, and a known key purpose.
fn extras() -> impl Strategy<Value = (Option<Vec<u8>>, Option<Vec<u8>>, Option<u8>)> {
    (
        prop::option::of(prop::collection::vec(any::<u8>(), 0..64)),
        prop::option::of(prop::collection::vec(any::<u8>(), 0..64)),
        prop::option::of(0u8..4),
    )
}

// Property: a complete statement roundtrips through the wire format:
// identical after decode, empty remainder, byte-identical when re-encoded,
// and clone-equal. Arbitrary values cover the wire framing; the skeleton
// covers every mandatory-attribute rule.
proptest! {
    #[test]
    fn test_wire_roundtrip(
        codec in proof_codecs(),
        proof in proof_payload(),
        freshness in freshness_value(),
        role_name in short_lowers(),
        algorithm_name in short_lowers(),
        key_pair in key_pair_option(),
        (subject, context, purpose) in extras(),
    ) {
        // a site-local role keeps the role-name pairing legal for any name
        let mut builder = Builder::new(codec)
            .with_proof_data(&proof)
            .with_proof_role(SITE_LOCAL_ID + 7)
            .with_role_name(&role_name)
            .with_freshness(&freshness)
            .with_transcript_mode(TranscriptMode::ACTIVE);
        if codec == Codec::Identity {
            builder = builder.with_algorithm_name(&algorithm_name);
        } else {
            builder = builder.with_scheme_suite(
                multi_proof::registry::suite_for_proof_codec(codec)
                    .unwrap_or_else(|| panic!("no registered suite for {codec:?}"))
                    .suite,
            );
        }
        if let Some(subject) = subject {
            builder = builder.with_subject(&subject);
        }
        if let Some(context) = context {
            builder = builder.with_context(&context);
        }
        if let Some(purpose) = purpose {
            builder = builder.with_key_purpose(purpose);
        }
        if let Some((key_codec, key)) = key_pair {
            builder = builder.with_key_algorithm(key_codec).with_public_key(key);
        }
        let mp = builder.try_build().unwrap();
        prop_assert_eq!(mp.codec(), codec);

        let bytes: Vec<u8> = mp.clone().into();
        let (decoded, remaining) = Multiproof::try_decode_from(bytes.as_slice()).unwrap();

        prop_assert_eq!(&decoded, &mp);
        prop_assert!(remaining.is_empty());

        let reencoded: Vec<u8> = decoded.into();
        prop_assert_eq!(&reencoded, &bytes);

        prop_assert_eq!(&mp, &mp.clone());
    }

    // Property: an arbitrary comment roundtrips through the wire format
    // byte-identically.
    #[test]
    fn test_comment_roundtrip(
        comment in prop::string::string_regex("[\\s\\S]{0,128}").expect("valid comment regex"),
        proof in proof_payload(),
        freshness in freshness_value(),
    ) {
        let mp = Builder::new(Codec::EddsaMsig)
            .with_comment(&comment)
            .with_proof_data(&proof)
            .with_proof_role(0)
            .with_freshness(&freshness)
            .with_scheme_suite("eddsa-msig-v1")
            .with_transcript_mode(TranscriptMode::ACTIVE)
            .try_build()
            .unwrap();

        let bytes: Vec<u8> = mp.into();
        let (decoded, remaining) = Multiproof::try_decode_from(bytes.as_slice()).unwrap();

        prop_assert_eq!(&decoded.comment, &comment);
        prop_assert!(remaining.is_empty());

        let reencoded: Vec<u8> = decoded.into();
        prop_assert_eq!(&reencoded, &bytes);
    }

    // Property: proof-role ids behave per the role table at every point of
    // the id space: protocol ids carry their mandatory attributes, ids in
    // the reserved band reject with `ReservedRole`, and site-local ids
    // roundtrip with their role name.
    #[test]
    fn test_role_id_band(
        id in any::<u64>(),
        role_name in short_lowers(),
    ) {
        let mut builder = Builder::new(Codec::EddsaMsig)
            .with_proof_data(&[0x42u8; 16])
            .with_proof_role(id)
            .with_freshness(&[0u8; 32])
            .with_scheme_suite("eddsa-msig-v1")
            .with_transcript_mode(TranscriptMode::ACTIVE);
        if id >= SITE_LOCAL_ID {
            builder = builder.with_role_name(&role_name);
        }
        if id == 0 || id >= SITE_LOCAL_ID {
            let mp = builder.try_build().unwrap();
            let bytes: Vec<u8> = mp.clone().into();
            let (decoded, remaining) = Multiproof::try_decode_from(bytes.as_slice()).unwrap();
            prop_assert!(remaining.is_empty());
            prop_assert_eq!(&decoded, &mp);
        } else if id == 1 {
            // the key-publication role is statement-complete only with its
            // key attributes; the first absent mandatory attribute names
            // itself
            let err = builder.try_build().unwrap_err();
            prop_assert!(matches!(
                err,
                Error::Multiproof(MultiproofError::MissingAttribute(AttrId::KeyAlgorithm))
            ), "unexpected error: {err:?}");
        } else {
            // ids in 2..SITE_LOCAL_ID are reserved
            let err = builder.try_build().unwrap_err();
            prop_assert!(matches!(
                err,
                Error::Multiproof(MultiproofError::ReservedRole(rid)) if rid == id
            ), "unexpected error: {err:?}");
        }
    }
}
