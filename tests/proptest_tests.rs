// SPDX-License-Identifier: Apache-2.0
//! Property-based tests for multi-proof
//!
//! The properties generate complete, valid statements: an invalid statement
//! must never enter the container, so the roundtrip properties exercise what
//! the statement rules admit. The reserved-role property pins the rule the
//! other way around: statement ids in the reserved band never build.

use multi_codec::Codec;
use multi_key::{Builder as MultikeyBuilder, Multikey, ViewBuilder as MultikeyViewBuilder};
use multi_proof::{
    AttrId, Builder, Error, Family, Multiproof, MultiproofError, Purpose, Role, SIGIL,
    SITE_LOCAL_BASE, UpdateContext, sign_message_challenge, transcript, verify_evidence, xeddsa,
};
use multi_sponge::SpongeMode;
use multi_trait::{EncodeInto as _, TryDecodeFrom};
use multi_util::{CodecInfo as _, Varbytes, Varuint};
use proptest::prelude::*;
use std::cmp::Ordering;
use std::sync::OnceLock;

/// the attribute fact count of the ordering property statement: the twelve
/// attribute facts of the skeleton, the family payload aside
const ORDERING_FACTS: usize = 12;

/// the Montgomery prime `p = 2^255 - 19`, little-endian: a `u` coordinate
/// at or above this value is not a canonical encoding
const MONTGOMERY_PRIME: [u8; 32] = [
    0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
];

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

/// Non-empty byte strings: subject and context attribute values
fn attribute_bytes() -> impl Strategy<Value = Vec<u8>> {
    prop::collection::vec(any::<u8>(), 1..64)
}

/// the canonical X25519 `Multikey` wire of a coordinate, which the key
/// container builds for any 32-byte value
fn x25519_key(u: &[u8; 32]) -> Vec<u8> {
    use multi_key::Builder as MkBuilder;

    let key = MkBuilder::new(Codec::X25519Pub)
        .with_key_bytes(u)
        .try_build()
        .unwrap();
    Vec::from(key)
}

/// a fixed X25519 public key in canonical `Multikey` wire form, as the
/// suite-cap and lift statements publish
fn x25519_pub_multikey() -> Vec<u8> {
    x25519_key(&[0x42u8; 32])
}

/// a sha2-256 multihash over fixed bytes, as the CIDs of the position need
fn fixed_multihash(data: &[u8]) -> multi_hash::Multihash {
    let mut builder = multi_hash::Builder::new(Codec::Sha2256).unwrap();
    builder.update(data);
    builder.try_build().unwrap()
}

/// the three fixed links the properties draw the position attributes from:
/// the null link and two real entry links
fn fixture_links() -> &'static [multi_hash::Multihash] {
    static LINKS: OnceLock<[multi_hash::Multihash; 3]> = OnceLock::new();
    LINKS.get_or_init(|| {
        [
            multi_proof::null_link(),
            fixed_multihash(b"proptest genesis entry"),
            fixed_multihash(b"proptest previous entry"),
        ]
    })
}

/// a link drawn from the three fixture links
fn link_choice() -> impl Strategy<Value = multi_hash::Multihash> {
    prop::sample::select(fixture_links().to_vec())
}

/// key paths of at most 48 bytes: the delegated entries and update records
/// key on them
fn key_path_strategy() -> impl Strategy<Value = String> {
    proptest::string::string_regex("[a-z0-9/.-]{1,48}").expect("valid key-path regex")
}

/// the attribute facts of a complete authorization statement in a fixed
/// reference order: the ordering properties permute the construction order
/// of exactly this set
fn statement_facts(freshness: &[u8; 32], subject: &[u8], context: &[u8]) -> Vec<(AttrId, Vec<u8>)> {
    vec![
        (AttrId::Subject, subject.to_vec()),
        (AttrId::KeyPurpose, Vec::from(Varuint(0u8))),
        (AttrId::Context, context.to_vec()),
        (AttrId::Freshness, freshness.to_vec()),
        (AttrId::SchemeSuite, b"eddsa-msig-v1".to_vec()),
        (
            AttrId::SpongeMode,
            Vec::from(Varuint(SpongeMode::ACTIVE.as_u8())),
        ),
        // the six position attributes the binding checks compare
        (AttrId::SeqNo, Vec::from(Varuint(7u64))),
        (
            AttrId::PrevLink,
            Vec::from(&fixed_multihash(b"proptest previous entry")),
        ),
        (AttrId::LipmaaLink, Vec::from(&multi_proof::null_link())),
        (
            AttrId::GenesisLink,
            Vec::from(&fixed_multihash(b"proptest genesis entry")),
        ),
        (AttrId::EntryVersion, Vec::from(Varuint(1u64))),
        (AttrId::ProtocolVersion, Vec::from(Varuint(1u64))),
    ]
}

/// a shuffled construction order over the ordering facts: the fact indices
/// sorted by generated keys
fn fact_order() -> impl Strategy<Value = Vec<usize>> {
    prop::collection::vec(any::<u64>(), ORDERING_FACTS).prop_map(|keys| {
        let mut order: Vec<usize> = (0..keys.len()).collect();
        order.sort_by_key(|&fact| keys[fact]);
        order
    })
}

/// the two active signature suites with the four-KiB proof cap: the
/// registered suite string, its proof-system codec, and its registered cap
fn capped_sig_suites() -> impl Strategy<Value = (&'static str, Codec, usize)> {
    prop::sample::select(vec![
        (
            "eddsa-msig-v1",
            Codec::EddsaMsig,
            multi_proof::registry::CAP_COMPAT_SIG,
        ),
        (
            "xeddsa-x25519-v1",
            Codec::XeddsaMsig,
            multi_proof::registry::CAP_XEDDSA,
        ),
    ])
}

/// the wire offset of an attribute's value bytes in the canonical encoding
/// of a statement: the walk replays the framing the decoder reads, the
/// sigil, the container version and the role, family, and purpose header
/// fields, the comment varbytes, the attribute count, then one id varuint
/// and one value varbytes per attribute in id order
fn attribute_value_offset(mp: &Multiproof, target: AttrId) -> Option<usize> {
    let mut offset = Vec::from(SIGIL).len()
        + Vec::from(Varuint(multi_proof::CONTAINER_VERSION)).len()
        + Vec::from(Varuint(mp.role().id())).len()
        + Vec::from(Varuint(mp.family().id())).len()
        + Vec::from(Varuint(mp.purpose().id())).len();
    offset += Vec::from(Varuint(mp.comment.len())).len() + mp.comment.len();
    offset += Vec::from(Varuint(mp.attributes.len())).len();
    for (id, value) in &mp.attributes {
        let ahead = Vec::from(*id).len() + Vec::from(Varuint(value.len())).len();
        if *id == target {
            return Some(offset + ahead);
        }
        offset += ahead + value.len();
    }
    None
}

/// whether a little-endian coordinate encodes a value at or above the
/// Montgomery prime, compared from the most significant byte down
fn ge_montgomery_prime(point: &[u8; 32]) -> bool {
    for (code, byte) in point.iter().enumerate().rev() {
        match byte.cmp(&MONTGOMERY_PRIME[code]) {
            Ordering::Greater => return true,
            Ordering::Less => return false,
            Ordering::Equal => {}
        }
    }
    // the prime itself is not a canonical encoding
    true
}

/// subtract 19 from a little-endian coordinate; the call only reaches
/// values at or above the prime, so the borrow resolves before the value
/// underflows
fn subtract_nineteen(mut point: [u8; 32]) -> [u8; 32] {
    let mut borrow = u16::from(19u8);
    for byte in &mut point {
        let value = u16::from(*byte);
        if value >= borrow {
            *byte = u8::try_from(value - borrow).expect("the subtraction stays in byte range");
            borrow = 0;
        } else {
            *byte = u8::try_from(value + 256 - borrow).expect("the borrow stays in byte range");
            borrow = 1;
        }
    }
    point
}

/// a complete xeddsa key-publication statement over the given key wire,
/// with a placeholder proof payload: the challenge derivation binds the
/// proof-free statement, so the payload never moves a challenge
fn xeddsa_key_publication_statement(key_wire: &[u8], freshness: &[u8; 32]) -> Multiproof {
    Builder::new(
        Role::Prover,
        Family::SignedChallenge,
        Purpose::KeyPublicationAuthorization,
    )
    .with_payload(vec![0u8; 1])
    .with_key_algorithm(Codec::X25519Pub)
    .with_public_key(key_wire)
    .with_context(b"lift-property-context")
    .with_freshness(freshness)
    .with_scheme_suite("xeddsa-x25519-v1")
    .with_sponge_mode(SpongeMode::ACTIVE)
    .try_build()
    .unwrap()
}

/// craft a raw well-formed wire form carrying the generated purpose id in
/// the header: the role, family, comment, attribute pairs, and family
/// payload stay the fixed eddsa skeleton, whose suite pairs the eddsa codec
fn purpose_wire(purpose_id: u64, attrs: &[(u64, Vec<u8>)], payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&Vec::from(SIGIL));
    v.extend_from_slice(&Vec::from(Varuint(multi_proof::CONTAINER_VERSION)));
    v.extend_from_slice(&Vec::from(Varuint(Role::Prover.id())));
    v.extend_from_slice(&Vec::from(Varuint(Family::SignedChallenge.id())));
    v.extend_from_slice(&Vec::from(Varuint(purpose_id)));
    v.extend_from_slice(&Varbytes::new(b"band property".to_vec()).encode_into());
    v.extend_from_slice(&Vec::from(Varuint(attrs.len() as u64)));
    for (id, value) in attrs {
        v.extend_from_slice(&Vec::from(Varuint(*id)));
        v.extend_from_slice(&Varbytes::new(value.clone()).encode_into());
    }
    v.extend_from_slice(&Varbytes::new(payload.to_vec()).encode_into());
    v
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
        positions in prop::option::of((
            0u64..4,
            link_choice(),
            link_choice(),
            link_choice(),
            0u64..4,
            0u64..4,
        )),
    ) {
        // a site-local proof system names itself with its role name and its
        // algorithm name; a built-in family carries its registry suite and
        // no role name, and its payload purpose is one the suite's
        // registered purpose table serves — the key-publication-only xeddsa
        // suite completes its key facts and publication context
        let mut builder = if codec == Codec::Identity {
            Builder::new(
                Role::Prover,
                Family::SiteLocal(SITE_LOCAL_BASE),
                Purpose::SiteLocal(SITE_LOCAL_BASE),
            )
            .with_payload(proof)
            .with_role_name(&role_name)
            .with_algorithm_name(&algorithm_name)
            .with_freshness(&freshness)
            .with_sponge_mode(SpongeMode::ACTIVE)
        } else {
            let suite = multi_proof::registry::suite_for_proof_codec(codec)
                .unwrap_or_else(|| panic!("no registered suite for {codec:?}"));
            let purpose = if suite.roles.allows(Purpose::LogEventAuthorization) {
                Purpose::LogEventAuthorization
            } else {
                Purpose::KeyPublicationAuthorization
            };
            let builder = Builder::new(Role::Prover, Family::SignedChallenge, purpose)
                .with_payload(proof)
                .with_freshness(&freshness)
                .with_scheme_suite(suite.suite)
                .with_sponge_mode(SpongeMode::ACTIVE);
            if purpose == Purpose::KeyPublicationAuthorization {
                builder
                    .with_key_algorithm(Codec::X25519Pub)
                    .with_public_key(x25519_pub_multikey().as_slice())
                    .with_context(b"proptest publication context")
            } else {
                builder
            }
        };
        if let Some(subject) = subject {
            builder = builder.with_subject(&subject);
        }
        if let Some(context) = context {
            builder = builder.with_context(&context);
        }
        if let Some(purpose) = purpose {
            builder = builder.with_key_purpose(purpose);
        }
        if let Some((seqno, prev, lipmaa, genesis, entry_version, protocol_version)) = positions {
            builder = builder
                .with_seq_no(seqno)
                .with_prev_link(&prev)
                .with_lipmaa_link(&lipmaa)
                .with_genesis_link(&genesis)
                .with_entry_version(entry_version)
                .with_protocol_version(protocol_version);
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
        let mp = Builder::new(
            Role::Prover,
            Family::SignedChallenge,
            Purpose::LogEventAuthorization,
        )
        .with_comment(&comment)
        .with_payload(proof)
        .with_freshness(&freshness)
        .with_scheme_suite("eddsa-msig-v1")
        .with_sponge_mode(SpongeMode::ACTIVE)
        .try_build()
        .unwrap();

        let bytes: Vec<u8> = mp.into();
        let (decoded, remaining) = Multiproof::try_decode_from(bytes.as_slice()).unwrap();

        prop_assert_eq!(&decoded.comment, &comment);
        prop_assert!(remaining.is_empty());

        let reencoded: Vec<u8> = decoded.into();
        prop_assert_eq!(&reencoded, &bytes);
    }

    // Property: the purpose header field behaves per the purpose table at
    // every point of the id space: the two protocol purposes decode with
    // their mandatory attribute sets, ids in the reserved band reject with
    // `ReservedPurpose` at the header, and a site-local purpose over a
    // built-in family fails closed at the suite consult.
    #[test]
    fn test_purpose_header_band(id in any::<u64>()) {
        let attrs = vec![
            (0x08, vec![0x11u8; 32]),
            (0x09, b"eddsa-msig-v1".to_vec()),
            (0x0B, vec![SpongeMode::ACTIVE.as_u8()]),
        ];
        let bytes = purpose_wire(id, &attrs, &[0x42u8; 16]);

        if id == 0 {
            // the log-event purpose reads back through the header
            let (decoded, remaining) = Multiproof::try_decode_from(bytes.as_slice()).unwrap();
            prop_assert!(remaining.is_empty());
            prop_assert_eq!(decoded.purpose(), Purpose::LogEventAuthorization);
        } else if id == 1 {
            // the key-publication purpose is statement-complete only with
            // its key facts; the first absent mandatory attribute names
            // itself
            let err = Multiproof::try_from(bytes.as_slice()).unwrap_err();
            prop_assert!(
                matches!(
                    err,
                    Error::Multiproof(MultiproofError::MissingAttribute(AttrId::KeyAlgorithm))
                ),
                "unexpected error: {err:?}"
            );

            // complete with its key facts, the statement decodes and the
            // purpose reads back as the key-publication purpose
            let mut complete = attrs;
            complete.push((0x03, Vec::from(Codec::X25519Pub)));
            complete.push((0x04, x25519_pub_multikey()));
            complete.push((0x07, b"proptest context".to_vec()));
            let bytes = purpose_wire(id, &complete, &[0x42u8; 16]);
            let (decoded, remaining) = Multiproof::try_decode_from(bytes.as_slice()).unwrap();
            prop_assert!(remaining.is_empty());
            prop_assert_eq!(decoded.purpose(), Purpose::KeyPublicationAuthorization);
        } else if id >= SITE_LOCAL_BASE {
            // a site-local purpose over a built-in family fails closed at
            // the suite consult: the registered purpose table serves the
            // two protocol purposes only
            let err = Multiproof::try_from(bytes.as_slice()).unwrap_err();
            prop_assert!(
                matches!(
                    err,
                    Error::Multiproof(MultiproofError::RoleNotAllowed { ref suite, ref purpose })
                        if suite == "eddsa-msig-v1" && *purpose == Purpose::SiteLocal(id)
                ),
                "unexpected error for id {id}: {err:?}"
            );
        } else {
            // ids in 2..SITE_LOCAL_BASE are reserved
            let err = Multiproof::try_from(bytes.as_slice()).unwrap_err();
            prop_assert!(
                matches!(
                    err,
                    Error::Multiproof(MultiproofError::ReservedPurpose(rid)) if rid == id
                ),
                "unexpected error: {err:?}"
            );
        }
    }

    // Property: one attribute set inserted in a shuffled construction order
    // encodes byte-identically to the same set inserted in the reference
    // order: attributes sort canonically by id, so construction order never
    // moves the wire bytes.
    #[test]
    fn test_construction_order_invariance(
        proof in proof_payload(),
        freshness in freshness_value(),
        subject in attribute_bytes(),
        context in attribute_bytes(),
        order in fact_order(),
    ) {
        let facts = statement_facts(&freshness, &subject, &context);
        let skeleton = || {
            Builder::new(
                Role::Prover,
                Family::SignedChallenge,
                Purpose::LogEventAuthorization,
            )
            .with_payload(proof.clone())
        };
        let canonical = facts
            .iter()
            .fold(skeleton(), |builder, (id, value)| {
                builder.with_attribute(*id, value)
            });
        let shuffled = order
            .iter()
            .fold(skeleton(), |builder, fact| {
                let (id, value) = &facts[*fact];
                builder.with_attribute(*id, value)
            });

        let canonical_bytes: Vec<u8> = canonical.try_build().unwrap().into();
        let shuffled_bytes: Vec<u8> = shuffled.try_build().unwrap().into();
        prop_assert_eq!(canonical_bytes, shuffled_bytes);
    }

    // Property: the active four-KiB suites enforce their registered proof
    // cap: a payload of exactly the cap builds, and one byte past it
    // rejects with the attempted length and the cap the registry row
    // carries.
    #[test]
    fn test_suite_proof_cap(
        (suite, codec, cap) in capped_sig_suites(),
        base in prop::collection::vec(any::<u8>(), 0..512),
    ) {
        // the generated bytes stretch to the requested length, grown with a
        // fixed filler byte
        let stretched = |length: usize| {
            let mut bytes = base.clone();
            bytes.resize(length, 0xED);
            bytes
        };
        let build = |proof: &[u8]| {
            // the xeddsa suite signs at the key-publication purpose, so its
            // statement completes with the key facts and the application
            // context; the compat suite binds the log-event purpose
            if codec == Codec::XeddsaMsig {
                Builder::new(
                    Role::Prover,
                    Family::SignedChallenge,
                    Purpose::KeyPublicationAuthorization,
                )
                .with_payload(proof.to_vec())
                .with_freshness(&[0x33u8; 32])
                .with_key_algorithm(Codec::X25519Pub)
                .with_public_key(x25519_pub_multikey().as_slice())
                .with_context(b"cap-property-context")
                .with_scheme_suite(suite)
                .with_sponge_mode(SpongeMode::ACTIVE)
                .try_build()
            } else {
                Builder::new(
                    Role::Prover,
                    Family::SignedChallenge,
                    Purpose::LogEventAuthorization,
                )
                .with_payload(proof.to_vec())
                .with_freshness(&[0x33u8; 32])
                .with_scheme_suite(suite)
                .with_sponge_mode(SpongeMode::ACTIVE)
                .try_build()
            }
        };

        let built = build(&stretched(cap));
        prop_assert!(
            built.is_ok(),
            "a payload at the suite cap builds: {:?}",
            built.err()
        );
        let err = build(&stretched(cap + 1)).expect_err("a payload past the suite cap rejects");
        prop_assert!(
            matches!(
                err,
                Error::Multiproof(MultiproofError::ProofTooLarge { size, max })
                    if size == cap + 1 && max == cap
            ),
            "unexpected error: {err:?}"
        );
    }

    // Property: two independent statement transcript builds of one
    // statement derive the identical sign-message challenge under
    // whichever sponge mode the build runs.
    #[test]
    fn test_transcript_determinism(
        comment in prop::string::string_regex("[\\s\\S]{0,128}").expect("valid comment regex"),
        proof in proof_payload(),
        freshness in freshness_value(),
        subject in prop::option::of(attribute_bytes()),
        context in prop::option::of(attribute_bytes()),
    ) {
        let mut builder = Builder::new(
            Role::Prover,
            Family::SignedChallenge,
            Purpose::LogEventAuthorization,
        )
        .with_comment(&comment)
        .with_payload(proof)
        .with_freshness(&freshness)
        .with_scheme_suite("eddsa-msig-v1")
        .with_sponge_mode(SpongeMode::ACTIVE);
        if let Some(subject) = subject {
            builder = builder.with_subject(&subject);
        }
        if let Some(context) = context {
            builder = builder.with_context(&context);
        }
        let mp = builder.try_build().unwrap();

        let mut first = transcript::statement_transcript(&mp).unwrap();
        let mut second = transcript::statement_transcript(&mp).unwrap();
        let mut challenge = [0u8; 32];
        let mut replayed = [0u8; 32];
        first.challenge_bytes(b"sign-message", &mut challenge).unwrap();
        second.challenge_bytes(b"sign-message", &mut replayed).unwrap();
        prop_assert_eq!(challenge, replayed);
    }

    // Property: the statement sponge mode never floats: a statement
    // claiming the other sponge mode rejects at the build with the claimed
    // and active ids, and a wire whose one-byte mode value is flipped to
    // the other mode rejects at decode with the same error, so the
    // container cannot re-enter in the mode the build does not run.
    #[test]
    fn test_sponge_mode_binding(
        proof in proof_payload(),
        freshness in freshness_value(),
    ) {
        let other = SpongeMode::try_from(SpongeMode::ACTIVE.as_u8() ^ 1)
            .expect("the active mode's complement is a known mode");

        let err = Builder::new(Role::Prover, Family::SignedChallenge, Purpose::LogEventAuthorization)
            .with_payload(proof.clone())
            .with_freshness(&freshness)
            .with_scheme_suite("eddsa-msig-v1")
            .with_sponge_mode(other)
            .try_build()
            .expect_err("a statement claiming the other mode rejects at the build");
        prop_assert!(
            matches!(
                err,
                Error::Multiproof(MultiproofError::SpongeModeMismatch { claimed, active })
                    if claimed == other.as_u8() && active == SpongeMode::ACTIVE.as_u8()
            ),
            "unexpected error: {err:?}"
        );

        let mp = Builder::new(Role::Prover, Family::SignedChallenge, Purpose::LogEventAuthorization)
            .with_payload(proof)
            .with_freshness(&freshness)
            .with_scheme_suite("eddsa-msig-v1")
            .with_sponge_mode(SpongeMode::ACTIVE)
            .try_build()
            .unwrap();
        // the mode value is a one-byte varuint, so flipping it never moves
        // the framing that follows
        let wire: Vec<u8> = mp.clone().into();
        let at = attribute_value_offset(&mp, AttrId::SpongeMode)
            .expect("a valid statement carries its sponge-mode attribute");
        let mut patched = wire;
        patched[at] ^= 0x01;
        let err = Multiproof::try_decode_from(patched.as_slice())
            .expect_err("a mode-flipped wire rejects at decode");
        prop_assert!(
            matches!(
                err,
                Error::Multiproof(MultiproofError::SpongeModeMismatch { claimed, active })
                    if claimed == other.as_u8() && active == SpongeMode::ACTIVE.as_u8()
            ),
            "unexpected error: {err:?}"
        );
    }
}

// Property: the xeddsa lift is deterministic for a random valid u. The
// point-validation matrix accepts roughly six percent of random canonical
// coordinates: on-curve about half the time, and torsion-free one eighth
// of those, so this block raises the global reject budget far above the
// proptest default to admit the full case count.
proptest! {
    #![proptest_config(ProptestConfig {
        max_global_rejects: 64_000,
        ..ProptestConfig::default()
    })]
    #[test]
    fn test_xeddsa_lift_determinism(
        u in prop::collection::vec(any::<u8>(), 32),
        freshness in freshness_value(),
    ) {
        // canonicalize the coordinate: mask the top bit, then reduce a
        // value at or above the Montgomery prime with one conditional
        // subtract
        let mut point: [u8; 32] = u.try_into().unwrap();
        point[31] &= 0x7f;
        if ge_montgomery_prime(&point) {
            point = subtract_nineteen(point);
        }
        let mp = xeddsa_key_publication_statement(&x25519_key(&point), &freshness);

        let first = xeddsa::sign_message(&mp);
        // off-curve, small-order, and mixed-order coordinates fail the
        // lift; they never reach the determinism check
        prop_assume!(first.is_ok(), "the coordinate does not lift: {:?}", first.err());
        let challenge = first.unwrap();
        let again = xeddsa::sign_message(&mp).unwrap();
        prop_assert_eq!(challenge, again);
    }
}

/// whether an error is one of the binding or freshness checks the uniform
/// pipeline walks before the proof check
const fn is_gate_error(err: &Error) -> bool {
    use Error::Multiproof;
    matches!(
        err,
        Multiproof(
            MultiproofError::FreshnessMismatch
                | MultiproofError::PositionAttributeMismatch(_)
                | MultiproofError::PathBindingMismatch
                | MultiproofError::KeyBindingMismatch
                | MultiproofError::MissingPositionAttribute(_)
        )
    )
}

// Property: a generated authorization evidence walks the binding gate
// clean. The statement carries the generated position values and the
// freshness the position derives, and the update record carries the same
// values, so the freshness, path, and key binding checks all pass and the
// pipeline's only failure is the proof check over the placeholder payload.
proptest! {
    #[test]
    fn test_generated_positions_walk_the_binding_gate(
        payload in proof_payload(),
        seqno in 0u64..4,
        prev_link in link_choice(),
        lipmaa_link in link_choice(),
        genesis_link in link_choice(),
        entry_version in 0u64..4,
        protocol_version in 0u64..4,
        subject in attribute_bytes(),
        key_path in key_path_strategy(),
    ) {
        let update = UpdateContext {
            subject: subject.clone(),
            seqno,
            prev_link: prev_link.clone(),
            lipmaa_link: lipmaa_link.clone(),
            log_genesis_link: genesis_link.clone(),
            entry_version,
            protocol_version,
            published_key: x25519_key(&[0x13u8; 32]),
            published_path: key_path,
            log_vlad: b"proptest log vlad".to_vec(),
            update_content: b"proptest proposal content".to_vec(),
        };
        let freshness = update.derived_freshness().unwrap();

        // the statement binds the record through every carried fact
        let mp = Builder::new(Role::Prover, Family::SignedChallenge, Purpose::LogEventAuthorization)
            .with_payload(payload)
            .with_key_algorithm(Codec::Ed25519Pub)
            .with_public_key(ed25519_pub_multikey())
            .with_key_purpose(0)
            .with_subject(&subject)
            .with_freshness(&freshness)
            .with_scheme_suite("eddsa-msig-v1")
            .with_sponge_mode(SpongeMode::ACTIVE)
            .with_seq_no(seqno)
            .with_prev_link(&prev_link)
            .with_lipmaa_link(&lipmaa_link)
            .with_genesis_link(&genesis_link)
            .with_entry_version(entry_version)
            .with_protocol_version(protocol_version)
            .try_build()
            .unwrap();

        // the gate walks clean: the only failure is the proof check
        let err = verify_evidence(&mp, &update, None)
            .expect_err("a placeholder payload must not verify");
        prop_assert!(
            !is_gate_error(&err),
            "the binding gate must walk clean: {err:?}"
        );

        // the decoded wire form walks the same gate
        let bytes: Vec<u8> = mp.into();
        let (decoded, remaining) = Multiproof::try_decode_from(bytes.as_slice()).unwrap();
        prop_assert!(remaining.is_empty());
        let err = verify_evidence(&decoded, &update, None)
            .expect_err("a placeholder payload must not verify decoded either");
        prop_assert!(
            !is_gate_error(&err),
            "the decoded container must walk the same gate: {err:?}"
        );
    }
}

/// rebuild a statement around a new family payload, keeping every other
/// container fact: the payload does not enter the absorb history, so the
/// signature derived over the placeholder statement still binds it
fn rebuilt_payload(mp: &Multiproof, payload: &[u8]) -> Multiproof {
    let mut builder = Builder::new(mp.role(), mp.family(), mp.purpose())
        .with_comment(mp.comment.as_str())
        .with_payload(payload.to_vec());
    for (id, value) in &mp.attributes {
        builder = builder.with_attribute(*id, value.as_slice());
    }
    builder
        .try_build()
        .expect("a statement re-assembled from a validated statement builds")
}

/// the fixed ML-DSA-65 signing fixture the pipeline property signs with:
/// the canonical secret key, the public key's `Multikey` wire form, and the
/// key codec the wire derives
fn ml_dsa_65_fixture() -> &'static (Multikey, Vec<u8>, Codec) {
    static KEYPAIR: OnceLock<(Multikey, Vec<u8>, Codec)> = OnceLock::new();
    KEYPAIR.get_or_init(|| {
        let secret = MultikeyBuilder::new(Codec::MlDsa65Priv)
            .with_key_bytes(&[0x07u8; 32])
            .try_build()
            .expect("the ML-DSA-65 seed builds");
        let public = MultikeyViewBuilder::new(&secret)
            .conv()
            .build()
            .expect("the conv view opens")
            .to_public_key()
            .expect("the public key derives");
        let key_codec = public.codec();
        (secret, Vec::from(public), key_codec)
    })
}

// Property: a complete ML-DSA-65 evidence of either kind, signed by hand
// over its own position attributes, verifies through the uniform pipeline
// on its decoded wire form. The prover's placeholders never carry the
// position attributes, so this property exercises the pipeline from the
// attribute-complete shape: the statement derives its challenge from the
// position-carrying skeleton, the signature replaces the placeholder
// payload without moving any absorb history, and the decoded evidence
// verifies against the record its position values mirror.
proptest! {
    #![proptest_config(ProptestConfig::with_cases(8))]
    #[test]
    fn test_generated_evidence_verifies_through_the_pipeline(
        purpose in prop::sample::select(vec![
            Purpose::LogEventAuthorization,
            Purpose::KeyPublicationAuthorization,
        ]),
        seqno in 0u64..4,
        prev_link in link_choice(),
        lipmaa_link in link_choice(),
        genesis_link in link_choice(),
        entry_version in 0u64..4,
        protocol_version in 0u64..4,
        subject in attribute_bytes(),
        key_path in key_path_strategy(),
    ) {
        let (secret, public_wire, key_codec) = ml_dsa_65_fixture();

        let update = UpdateContext {
            subject: subject.clone(),
            seqno,
            prev_link: prev_link.clone(),
            lipmaa_link: lipmaa_link.clone(),
            log_genesis_link: genesis_link.clone(),
            entry_version,
            protocol_version,
            published_key: public_wire.clone(),
            published_path: key_path.clone(),
            log_vlad: b"proptest log vlad".to_vec(),
            update_content: b"proptest proposal content".to_vec(),
        };

        // the skeleton: every fact of the final statement, the position
        // attributes included, with a placeholder family payload standing in
        // for the signature
        let mut builder = Builder::new(Role::Prover, Family::SignedChallenge, purpose)
            .with_payload(vec![0u8; 1])
            .with_key_algorithm(*key_codec)
            .with_public_key(public_wire)
            .with_subject(&subject)
            .with_freshness(&update.derived_freshness().unwrap())
            .with_scheme_suite("ml-dsa-65-v1")
            .with_sponge_mode(SpongeMode::ACTIVE)
            .with_seq_no(seqno)
            .with_prev_link(&prev_link)
            .with_lipmaa_link(&lipmaa_link)
            .with_genesis_link(&genesis_link)
            .with_entry_version(entry_version)
            .with_protocol_version(protocol_version);
        builder = match purpose {
            // the authorization purpose names the key purpose and carries
            // no published key path; the key-publication purpose is the
            // other way around
            Purpose::LogEventAuthorization => builder.with_key_purpose(0),
            Purpose::KeyPublicationAuthorization => builder.with_context(key_path.as_bytes()),
            Purpose::SiteLocal(_) => unreachable!("the skeleton serves the two protocol purposes"),
        };
        let placeholder = builder.try_build().unwrap();

        // the signing challenge derives over the placeholder statement
        let mut ts = transcript::statement_transcript(&placeholder).unwrap();
        let challenge = sign_message_challenge(&placeholder, &mut ts).unwrap();

        // the signature replaces the placeholder family payload through a
        // builder reconstruction, which revalidates the full rule set
        let signer = MultikeyViewBuilder::new(secret).sign().build().unwrap();
        let signed = signer.sign(&challenge, false, None).unwrap();
        let statement = rebuilt_payload(&placeholder, &Vec::from(signed));
        prop_assert_eq!(statement.purpose(), purpose);

        // the wire form carries the signed evidence into the pipeline
        let bytes: Vec<u8> = statement.clone().into();
        let (decoded, remaining) = Multiproof::try_decode_from(bytes.as_slice()).unwrap();
        prop_assert!(remaining.is_empty());
        prop_assert_eq!(&decoded, &statement);

        verify_evidence(&decoded, &update, None)
            .expect("the generated evidence verifies through the pipeline");
    }
}

#[cfg(feature = "mpcith")]
mod mpcith_binding {
    //! the engine binding property: a proof verifies only under the fs seed
    //! and statement digest its engine bound at construction

    // the shared 32-byte generator; the binding seeds are plain bytes, not
    // freshness values, so the alias keeps the property's intent readable
    use super::freshness_value as bytes32;
    use multi_mpcith::{Circuit, Gate, Kkw18, KkwParams};
    use proptest::prelude::*;

    /// input wires of the harness circuit
    const INPUTS: usize = 5;

    /// the property harness circuit: the five-input mixed-gate circuit of
    /// the engine suite, copied because the integration test binaries
    /// cannot share code
    #[derive(Debug, Clone)]
    struct MixedCircuit {
        gates: Vec<Gate>,
        outputs: Vec<u32>,
    }

    impl MixedCircuit {
        /// one mixed circuit instance
        fn new() -> Self {
            Self {
                gates: vec![
                    Gate::Xor { a: 0, b: 1 },           // 5
                    Gate::Const(true),                  // 6
                    Gate::XorConst { a: 2, c: true },   // 7
                    Gate::And { a: 5, b: 7 },           // 8
                    Gate::Not { a: 3 },                 // 9
                    Gate::And { a: 8, b: 9 },           // 10
                    Gate::Xor { a: 10, b: 4 },          // 11
                    Gate::XorConst { a: 11, c: false }, // 12
                    Gate::And { a: 11, b: 7 },          // 13
                ],
                outputs: vec![8, 12, 13],
            }
        }
    }

    impl Circuit for MixedCircuit {
        fn num_inputs(&self) -> u32 {
            u32::try_from(INPUTS).expect("the harness input count fits u32")
        }

        fn gates(&self) -> &[Gate] {
            &self.gates
        }

        fn output_wires(&self) -> &[u32] {
            &self.outputs
        }

        fn clone_box(&self) -> Box<dyn Circuit> {
            Box::new(self.clone())
        }
    }

    /// the wire value as an index into the wire vector
    fn wire(value: u32) -> usize {
        usize::try_from(value).expect("the harness circuit wires fit usize")
    }

    /// simulate the circuit on the input bits and return the statement bits
    fn evaluate(circuit: &MixedCircuit, inputs: &[bool]) -> Vec<bool> {
        let mut wires: Vec<bool> = inputs.to_vec();
        for gate in circuit.gates() {
            match *gate {
                Gate::Xor { a, b } => wires.push(wires[wire(a)] ^ wires[wire(b)]),
                Gate::And { a, b } => wires.push(wires[wire(a)] & wires[wire(b)]),
                Gate::Not { a } => wires.push(!wires[wire(a)]),
                Gate::Const(value) => wires.push(value),
                Gate::XorConst { a, c } => wires.push(wires[wire(a)] ^ c),
                _ => unreachable!("the harness defines no other gates"),
            }
        }
        circuit
            .output_wires()
            .iter()
            .map(|&value| wires[wire(value)])
            .collect()
    }

    /// an engine over the harness circuit and the given binding inputs
    fn bound_engine(fs_seed: [u8; 32], statement_digest: [u8; 32]) -> Kkw18 {
        Kkw18::new(
            KkwParams::picnic3_l1(),
            &MixedCircuit::new(),
            fs_seed,
            statement_digest,
        )
        .expect("the harness circuit installs")
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(4))]
        #[test]
        fn test_binding_rejects_foreign_inputs(
            fs_seed in bytes32(),
            statement_digest in bytes32(),
            witness in prop::collection::vec(any::<bool>(), INPUTS),
        ) {
            // the alt engines bind complements of the generated inputs, so
            // the binding difference survives every shrink
            let alt_fs_seed = fs_seed.map(|byte| !byte);
            let alt_statement_digest = statement_digest.map(|byte| !byte);

            let primary = bound_engine(fs_seed, statement_digest);
            let alt_seed = bound_engine(alt_fs_seed, statement_digest);
            let alt_digest = bound_engine(fs_seed, alt_statement_digest);

            let statement = evaluate(&MixedCircuit::new(), &witness);
            let proof = primary.prove(&witness, &statement).expect("the primary engine proves");

            primary
                .verify(&proof, &statement)
                .expect("the primary engine verifies its own proof");
            prop_assert!(
                alt_seed.verify(&proof, &statement).is_err(),
                "a proof must reject under a foreign fs seed"
            );
            prop_assert!(
                alt_digest.verify(&proof, &statement).is_err(),
                "a proof must reject under a foreign statement digest"
            );
        }
    }
}
