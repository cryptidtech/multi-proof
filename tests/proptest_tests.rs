// SPDX-License-Identifier: Apache-2.0
//! Property-based tests for multi-proof

use multi_codec::Codec;
use multi_proof::{AttrId, Builder, Multiproof};
use multi_trait::TryDecodeFrom;
use multi_util::CodecInfo;
use proptest::prelude::*;

/// The proof-system codecs exercised by the properties
fn proof_codecs() -> impl Strategy<Value = Codec> {
    prop::sample::select(vec![
        Codec::EddsaMsig,
        Codec::XeddsaMsig,
        Codec::Es256Msig,
        Codec::Identity,
    ])
}

/// Distinct attribute ids (0 proof-data is always present) paired with
/// arbitrary values of arbitrary length.
fn attributes() -> impl Strategy<Value = Vec<(AttrId, Vec<u8>)>> {
    let proof = prop::collection::vec(any::<u8>(), 1..300);
    let others = prop::collection::btree_set(1u8..0x0C, 0..0x0C);
    (proof, others).prop_flat_map(|(proof, ids)| {
        let count = ids.len();
        prop::collection::vec(prop::collection::vec(any::<u8>(), 0..300), count).prop_map(
            move |values| {
                let mut pairs: Vec<(AttrId, Vec<u8>)> = Vec::with_capacity(ids.len() + 1);
                pairs.push((AttrId::ProofData, proof.clone()));
                pairs.extend(
                    ids.iter()
                        .copied()
                        .zip(values)
                        .map(|(id, value)| (AttrId::try_from(id).unwrap(), value)),
                );
                pairs
            },
        )
    })
}

/// Arbitrary comments: any Unicode, any length up to 128.
fn comments() -> impl Strategy<Value = String> {
    prop::collection::vec(prop::char::any(), 0..128).prop_map(|chars| chars.into_iter().collect())
}

// Property: an arbitrary attribute collection roundtrips through the wire
// format: identical after decode, empty remainder, byte-identical when
// re-encoded, and clone-equal.
proptest! {
    #[test]
    fn test_wire_roundtrip(codec in proof_codecs(), attrs in attributes()) {
        let mut builder = Builder::new(codec);
        for (id, value) in &attrs {
            builder = builder.with_attribute(*id, value);
        }
        let mp = builder.try_build().unwrap();
        assert_eq!(mp.codec(), codec);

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
        codec in proof_codecs(),
        comment in comments(),
        proof in prop::collection::vec(any::<u8>(), 1..300),
    ) {
        let mp = Builder::new(codec)
            .with_comment(&comment)
            .with_proof_data(&proof)
            .try_build()
            .unwrap();

        let bytes: Vec<u8> = mp.into();
        let (decoded, remaining) = Multiproof::try_decode_from(bytes.as_slice()).unwrap();

        prop_assert_eq!(&decoded.comment, &comment);
        prop_assert!(remaining.is_empty());

        let reencoded: Vec<u8> = decoded.into();
        prop_assert_eq!(&reencoded, &bytes);
    }
}
