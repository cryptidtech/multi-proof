// SPDX-License-Identifier: Apache-2.0
//! Edge case tests for multi-proof
#![allow(clippy::explicit_iter_loop)]

use multi_key::mk::SIGIL as MULTIKEY_SIGIL;
use multi_proof::{
    AttrId, AttributesError, Builder, Error, Family, MAX_ATTRIBUTES, MAX_DECODED_SIZE, Multiproof,
    MultiproofError, Purpose, Role, SIGIL, SITE_LOCAL_BASE,
};
use multi_trait::{EncodeInto as _, Null};
use multi_util::{Varbytes, Varuint};

/// A wire header for a crafted container: the multiproof sigil, the
/// container version, the role, family, and purpose header fields, the
/// comment bytes, and the attribute count.
fn crafted_header(purpose: Purpose, comment: &[u8], count: usize) -> Vec<u8> {
    let mut v = Vec::from(SIGIL);
    v.append(&mut Vec::from(Varuint(multi_proof::CONTAINER_VERSION)));
    v.append(&mut Vec::from(Varuint(Role::Prover.id())));
    v.append(&mut Vec::from(Varuint(Family::SignedChallenge.id())));
    v.append(&mut Vec::from(Varuint(purpose.id())));
    v.append(&mut Varbytes::new(comment.to_vec()).encode_into());
    v.append(&mut Varuint(count).encode_into());
    v
}

/// Test null multiproof
#[test]
fn test_null_multiproof() {
    let null_mp = Multiproof::null();
    assert!(null_mp.is_null());
    assert_eq!(null_mp, Multiproof::default());
}

/// Test container and builder Send/Sync
#[test]
fn test_send_sync() {
    fn assert_send<T: Send>() {}
    fn assert_sync<T: Sync>() {}

    assert_send::<Multiproof>();
    assert_sync::<Multiproof>();
    assert_send::<Builder>();
    assert_sync::<Builder>();
}

/// A container whose sigil is not the multiproof sigil is rejected with
/// `MissingSigil`, even when the rest of the wire form is well-formed.
#[test]
fn test_wrong_sigil_rejected() {
    let mut bad: Vec<u8> = Vec::from(MULTIKEY_SIGIL);
    bad.append(&mut Varbytes::new(Vec::new()).encode_into());
    bad.append(&mut Varuint(0usize).encode_into());

    let err = Multiproof::try_from(bad.as_slice()).unwrap_err();
    assert!(
        matches!(err, Error::Multiproof(MultiproofError::MissingSigil)),
        "unexpected error: {err:?}"
    );
    assert_eq!(err.kind(), "Multiproof");
}

/// a complete authorization statement builder over the eddsa-msig codec,
/// with a one-byte family payload and every mandatory attribute of the
/// purpose set
fn authorization() -> Builder {
    let mut freshness = [0u8; 32];
    freshness[0] = 0xF0;
    Builder::new(
        Role::Prover,
        Family::SignedChallenge,
        Purpose::LogEventAuthorization,
    )
    .with_payload(vec![0x42u8; 1])
    .with_freshness(&freshness)
    .with_scheme_suite("eddsa-msig-v1")
    .with_sponge_mode(multi_sponge::SpongeMode::ACTIVE)
}

/// Dropping the last byte of a container truncates the final frame behind
/// its length claim: the decode is rejected, not short-read.
#[test]
fn test_truncated_data_rejected() {
    let mp = authorization()
        .with_comment("hello world")
        .try_build()
        .unwrap();
    let wire: Vec<u8> = mp.into();

    let truncated = &wire[..wire.len() - 1];
    match Multiproof::try_from(truncated).unwrap_err() {
        Error::Multiutil(multi_util::Error::InsufficientData { expected, actual }) => {
            // the final frame is the two-byte family payload: the one-byte
            // varuint length claim followed by the payload byte; dropping
            // one byte leaves the length claim behind
            assert_eq!(expected, 1);
            assert_eq!(actual, 0);
        }
        e => panic!("Expected InsufficientData, got: {e:?}"),
    }
}

/// A malformed varuint (a run of continuation bytes that never terminates)
/// is rejected without a panic.
#[test]
fn test_malformed_varint_rejected() {
    let invalid = vec![0xFF; 10];
    assert!(Multiproof::try_from(invalid.as_slice()).is_err());

    // a continuation byte with no terminator right behind the sigil also
    // fails the container version decode
    let mut bad = Vec::from(SIGIL);
    bad.push(0x80);
    assert!(Multiproof::try_from(bad.as_slice()).is_err());
}

/// Empty bytes carry no sigil and are rejected without a panic.
#[test]
fn test_empty_bytes_rejected() {
    let err = Multiproof::try_from(&[][..]).unwrap_err();
    assert!(
        matches!(err, Error::Multiproof(MultiproofError::MissingSigil)),
        "unexpected error: {err:?}"
    );
}

/// An attribute id one past the known table is rejected as an invalid
/// attribute value.
#[test]
fn test_unknown_attribute_id_rejected() {
    let mut bad = crafted_header(Purpose::LogEventAuthorization, &[], 1);
    bad.push(0x12); // first id past the known attribute table
    bad.append(&mut Varbytes::new(vec![1, 2, 3]).encode_into());

    let err = Multiproof::try_from(bad.as_slice()).unwrap_err();
    assert!(
        matches!(
            err,
            Error::Attributes(AttributesError::InvalidAttributeValue(0x12))
        ),
        "unexpected error: {err:?}"
    );
    assert_eq!(err.kind(), "Attributes");
}

/// The same attribute id declared twice is rejected as a duplicate.
#[test]
fn test_duplicate_attribute_id_rejected() {
    let mut bad = crafted_header(Purpose::LogEventAuthorization, &[], 2);
    bad.push(AttrId::Subject.code());
    bad.append(&mut Varbytes::new(vec![0xA5u8; 8]).encode_into());
    bad.push(AttrId::Subject.code());
    bad.append(&mut Varbytes::new(vec![0xA5u8; 8]).encode_into());

    let err = Multiproof::try_from(bad.as_slice()).unwrap_err();
    assert!(
        matches!(
            err,
            Error::Multiproof(MultiproofError::DuplicateAttribute(0x05))
        ),
        "unexpected error: {err:?}"
    );
}

/// The duplicate check is order-blind: a descending, non-canonical pair
/// stream that repeats an id rejects with the same generic duplicate
/// error.
#[test]
fn test_duplicate_attribute_in_non_canonical_order_rejected() {
    // the pairs arrive out of id order: 0x11, 0x07, 0x11
    let mut bad = crafted_header(Purpose::LogEventAuthorization, &[], 3);
    for (id, value) in [
        (AttrId::ProtocolVersion.code(), Vec::from(Varuint(1u64))),
        (AttrId::Context.code(), b"path".to_vec()),
        (AttrId::ProtocolVersion.code(), Vec::from(Varuint(1u64))),
    ] {
        bad.push(id);
        bad.append(&mut Varbytes::new(value).encode_into());
    }

    let err = Multiproof::try_from(bad.as_slice()).unwrap_err();
    assert!(
        matches!(
            err,
            Error::Multiproof(MultiproofError::DuplicateAttribute(0x11))
        ),
        "unexpected error: {err:?}"
    );
}

/// A count claim above the attribute ceiling is rejected before any
/// attribute is decoded.
#[test]
fn test_too_many_attributes_rejected() {
    let bad = crafted_header(Purpose::LogEventAuthorization, &[], MAX_ATTRIBUTES + 1);

    match Multiproof::try_from(bad.as_slice()).unwrap_err() {
        Error::Multiproof(MultiproofError::TooManyAttributes(n, max)) => {
            assert_eq!(n, MAX_ATTRIBUTES + 1);
            assert_eq!(max, MAX_ATTRIBUTES);
        }
        e => panic!("Expected TooManyAttributes, got: {e:?}"),
    }
}

/// A per-attribute length claim above the per-attribute cap is rejected
/// before any payload byte is consumed.
#[test]
fn test_attribute_value_over_cap_rejected() {
    let claim = 17 * 1024 * 1024;
    let mut bad = crafted_header(Purpose::LogEventAuthorization, &[], 1);
    bad.append(&mut Vec::from(AttrId::Subject));
    bad.append(&mut Varuint::<usize>(claim).encode_into());
    // the claim exceeds the per-attribute cap, so no payload follows

    match Multiproof::try_from(bad.as_slice()).unwrap_err() {
        Error::Multiutil(multi_util::Error::InputTooLarge { claimed, max }) => {
            assert_eq!(claimed, claim);
            assert_eq!(max, multi_util::varbytes::DEFAULT_MAX);
        }
        e => panic!("Expected InputTooLarge, got: {e:?}"),
    }
}

/// A per-attribute length claim within the cap but greater than the bytes
/// actually present is rejected as insufficient data.
#[test]
fn test_attribute_value_insufficient_data_rejected() {
    let claim = 4 * 1024 * 1024;
    let mut bad = crafted_header(Purpose::LogEventAuthorization, &[], 1);
    bad.append(&mut Vec::from(AttrId::Context));
    bad.append(&mut Varuint::<usize>(claim).encode_into());
    bad.extend_from_slice(&[0x42u8; 16]);

    match Multiproof::try_from(bad.as_slice()).unwrap_err() {
        Error::Multiutil(multi_util::Error::InsufficientData { expected, actual }) => {
            assert_eq!(expected, claim);
            assert_eq!(actual, 16);
        }
        e => panic!("Expected InsufficientData, got: {e:?}"),
    }
}

/// Two large attribute values push the container past the total decoded
/// size cap; the decode of the real container is rejected at the second
/// attribute instead of finishing.
///
/// The container is site-local: a built-in statement would hit the
/// per-suite payload cap at build time first, and the container rule under
/// test is the decode-size accounting of the wire itself.
#[test]
fn test_total_decoded_size_cap_rejected() {
    let half = vec![0xA5u8; 8 * 1024 * 1024];
    let spill = vec![0x5Au8; 8 * 1024 * 1024 + 1024];

    let mp = Builder::new(
        Role::Prover,
        Family::SiteLocal(SITE_LOCAL_BASE + 7),
        Purpose::SiteLocal(SITE_LOCAL_BASE + 7),
    )
    .with_payload(half)
    .with_role_name("site")
    .with_algorithm_name("total-size-cap")
    .with_attribute(AttrId::Context, &spill)
    .with_sponge_mode(multi_sponge::SpongeMode::ACTIVE)
    .try_build()
    .unwrap();
    let wire: Vec<u8> = mp.into();

    let err = Multiproof::try_from(wire.as_slice()).unwrap_err();
    assert!(
        matches!(
            err,
            Error::Multiproof(MultiproofError::InputTooLarge { .. })
        ),
        "unexpected error: {err:?}"
    );
    if let Error::Multiproof(MultiproofError::InputTooLarge { claimed, max }) = err {
        assert!(claimed > MAX_DECODED_SIZE);
        assert_eq!(max, MAX_DECODED_SIZE);
    }
}

/// A comment frame whose bytes are not valid UTF-8 is rejected as a UTF-8
/// error.
#[test]
fn test_non_utf8_comment_rejected() {
    let bad = crafted_header(Purpose::LogEventAuthorization, &[0xC3, 0x28], 0);

    let err = Multiproof::try_from(bad.as_slice()).unwrap_err();
    assert!(matches!(err, Error::Utf8(_)), "unexpected error: {err:?}");
    assert_eq!(err.kind(), "Utf8");
}

/// The structurally null container is the zero placeholder of the
/// container space: its comment, attributes, and family payload are all
/// empty, its decode skips the statement rules, and it round trips through
/// the wire unchanged, still null.
#[test]
fn test_empty_builder_builds_the_structurally_null_container() {
    let null_mp = Multiproof::null();
    assert_eq!(null_mp, Multiproof::default());

    let bytes: Vec<u8> = null_mp.clone().into();
    assert_eq!(bytes.len(), 11);
    let decoded = Multiproof::try_from(bytes.as_slice()).unwrap();
    assert_eq!(decoded, null_mp);
    assert!(decoded.is_null());

    // a container of the same header shape with a framed payload stops
    // being the zero place while every mandatory attribute stays absent:
    // the decode owes the full statement rules and rejects named
    let mut shaped_wire = crafted_header(Purpose::LogEventAuthorization, &[], 0);
    shaped_wire.append(&mut Varbytes::new(vec![0x42u8]).encode_into());
    let err = Multiproof::try_from(shaped_wire.as_slice()).unwrap_err();
    assert!(
        matches!(err, Error::Multiproof(MultiproofError::MissingAttribute(_))),
        "unexpected error: {err:?}"
    );
}

/// The error types are Send and Sync
#[test]
fn test_error_send_sync() {
    fn assert_send<T: Send>() {}
    fn assert_sync<T: Sync>() {}

    assert_send::<Error>();
    assert_sync::<Error>();
    assert_send::<MultiproofError>();
    assert_sync::<MultiproofError>();
    assert_send::<AttributesError>();
    assert_sync::<AttributesError>();
}

// -- retired sigils and position attribute value shapes

/// The varint bytes of the two retired sigil codes report their removal
/// instead of an unknown-code error: the container decoder maps the
/// `multiproof 0xd01330` statement sigil and the `wacc-script-with-pop
/// 0xd01331` relay sigil to the named removal variant, whose error kind
/// stays the container kind.
#[test]
fn test_retired_sigils_rejected() {
    for raw in [0xd0_1330u64, 0xd0_1331] {
        let mut wire = Vec::from(Varuint(raw));
        wire.extend_from_slice(&[0x01, 0x02]);

        let err = Multiproof::try_from(wire.as_slice()).unwrap_err();
        assert!(
            matches!(
                err,
                Error::Multiproof(MultiproofError::RemovedSigil(got)) if got == raw
            ),
            "unexpected error for {raw:x}: {err:?}"
        );
        assert_eq!(err.kind(), "Multiproof");
    }
}

/// the base attribute pairs of a complete authorization statement over the
/// `eddsa-msig-v1` suite, in canonical order
fn complete_authorization_pairs() -> Vec<(u8, Vec<u8>)> {
    vec![
        (0x08, vec![0u8; 32]),
        (0x09, b"eddsa-msig-v1".to_vec()),
        (
            0x0B,
            Vec::from(Varuint(u64::from(multi_sponge::SpongeMode::ACTIVE.as_u8()))),
        ),
    ]
}

/// a container wire over a complete authorization base plus one attribute
/// pair of `id` and `value`, closed with a framed one-byte family payload
fn wire_with_one_position_pair(id: u8, value: Vec<u8>) -> Vec<u8> {
    let mut attrs = complete_authorization_pairs();
    attrs.push((id, value));
    let mut bytes = crafted_header(Purpose::LogEventAuthorization, &[], attrs.len());
    for (pair_id, pair_value) in &attrs {
        bytes.push(*pair_id);
        bytes.append(&mut Varbytes::new(pair_value.clone()).encode_into());
    }
    bytes.append(&mut Varbytes::new(vec![0x42u8]).encode_into());
    bytes
}

/// The position attribute value shapes reject closed at the statement
/// rules: a sequence number that carries trailing bytes is the named
/// invalid-attribute error, an overlong varuint never decodes at all and
/// surfaces as the transparent multiutil error, and a predecessor link
/// value that is not a canonical multihash is the named invalid-attribute
/// error.
#[test]
fn test_position_attribute_value_shapes() {
    // a seq-no value that is a canonical varuint with a trailing byte
    let err = Multiproof::try_from(wire_with_one_position_pair(0x0C, vec![0x2A, 0x00]).as_slice())
        .unwrap_err();
    assert!(
        matches!(
            err,
            Error::Multiproof(MultiproofError::InvalidAttribute(AttrId::SeqNo, _))
        ),
        "unexpected error: {err:?}"
    );
    assert_eq!(err.kind(), "Multiproof");

    // a non-minimal varuint does not decode at all and surfaces as the
    // transparent multiutil error, not the named attribute error
    let err = Multiproof::try_from(wire_with_one_position_pair(0x10, vec![0x80, 0x00]).as_slice())
        .unwrap_err();
    assert_eq!(err.kind(), "Multiutil");

    // a lipmaa value that is not a canonical multihash is the named
    // invalid-attribute error
    let err = Multiproof::try_from(wire_with_one_position_pair(0x0E, vec![0xDE, 0xAD]).as_slice())
        .unwrap_err();
    assert!(
        matches!(
            err,
            Error::Multiproof(MultiproofError::InvalidAttribute(AttrId::LipmaaLink, _))
        ),
        "unexpected error: {err:?}"
    );
}

/// a sha2-256 multihash over fixed bytes, as the links of the position need
fn fixed_multihash(data: &[u8]) -> multi_hash::Multihash {
    let mut builder = multi_hash::Builder::new(multi_codec::Codec::Sha2256).unwrap();
    builder.update(data);
    builder.try_build().unwrap()
}

/// Zero position values are canonical statement facts: a site-local
/// container built at the log start carries the zero sequence number, the
/// zero entry and protocol versions, and the null lipmaa link, every one
/// of them in canonical one-byte wire form, and the container roundtrips
/// through the wire unchanged.
#[test]
fn test_zero_position_values_are_canonical() {
    let genesis = fixed_multihash(b"zero position genesis entry");
    let prev = fixed_multihash(b"zero position previous entry");
    let built = Builder::new(
        Role::Prover,
        Family::SiteLocal(SITE_LOCAL_BASE + 7),
        Purpose::SiteLocal(SITE_LOCAL_BASE + 7),
    )
    .with_comment("zero position")
    .with_payload(vec![0x5Au8; 32])
    .with_role_name("site")
    .with_algorithm_name("zero-position-v1")
    .with_sponge_mode(multi_sponge::SpongeMode::ACTIVE)
    .with_seq_no(0)
    .with_prev_link(&prev)
    .with_lipmaa_link(&multi_proof::null_link())
    .with_genesis_link(&genesis)
    .with_entry_version(0)
    .with_protocol_version(0)
    .try_build()
    .unwrap();

    // the zero values ride the canonical one-byte varuint form
    assert_eq!(
        built.attributes.get(&AttrId::SeqNo).unwrap(),
        &Vec::from(Varuint(0u64))
    );
    assert_eq!(
        built.attributes.get(&AttrId::EntryVersion).unwrap(),
        &Vec::from(Varuint(0u64))
    );
    assert_eq!(
        built.attributes.get(&AttrId::ProtocolVersion).unwrap(),
        &Vec::from(Varuint(0u64))
    );
    assert_eq!(
        built.attributes.get(&AttrId::LipmaaLink).unwrap(),
        &Vec::from(&multi_proof::null_link())
    );
    assert_eq!(
        built.attributes.get(&AttrId::GenesisLink).unwrap(),
        &Vec::from(&genesis)
    );
    assert_eq!(
        built.attributes.get(&AttrId::PrevLink).unwrap(),
        &Vec::from(&prev)
    );

    // the wire roundtrips the canonical form of the content
    let bytes: Vec<u8> = built.clone().into();
    let decoded = Multiproof::try_from(bytes.as_slice()).unwrap();
    assert_eq!(decoded, built);
    let reencoded: Vec<u8> = decoded.into();
    assert_eq!(reencoded, bytes);
}
