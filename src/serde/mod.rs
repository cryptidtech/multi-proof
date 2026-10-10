// SPDX-License-Identifier: Apache-2.0
//! Serde (de)serialization for [`crate::Multiproof`] and [`crate::AttrId`].
//!
//! The human-readable form is a named struct keyed on the multiproof sigil
//! name with the fields `codec`, `comment`, and `attributes`; an attribute id
//! rides as its name string and an attribute value rides as a base-encoded
//! varbytes string. The binary form is the canonical wire encoding carried as
//! raw bytes. Every impl splits on [`serde::Serializer::is_human_readable`]
//! (or the [`serde::Deserializer`] counterpart), mirroring the `multi-key`
//! family convention.
mod de;
mod ser;

#[cfg(test)]
mod tests {
    use crate::{AttrId, Builder, Multiproof};
    use multi_base::Base;
    use multi_codec::Codec;
    use multi_trait::Null;
    use multi_transcript::TranscriptMode;
    use multi_util::{Varbytes, Varuint};
    use serde::Serialize;
    use serde_test::{Configure, Token, assert_tokens};

    /// Serialize a value to CBOR bytes using `ciborium`.
    fn cbor_to_vec<T: Serialize>(value: &T) -> Vec<u8> {
        let mut buf = Vec::new();
        ciborium::into_writer(value, &mut buf).expect("CBOR serialize");
        buf
    }

    /// Hand a runtime-computed byte vector to the token asserts.
    ///
    /// The byte tokens of this `serde_test` version carry `'static` slices,
    /// and these are one-shot test constants, so leaking is acceptable here.
    fn static_bytes(v: Vec<u8>) -> &'static [u8] {
        Box::leak(v.into_boxed_slice())
    }

    /// The readable token string of an attribute value: the multibase
    /// base16lower encoding of the attribute's varbytes wire frame,
    /// computed at test time rather than hand-transcribed.
    fn token_value(value: &[u8]) -> &'static str {
        let encoded = Varbytes::encoded_new(Base::Base16Lower, value.to_vec());
        Box::leak(encoded.to_string().into_boxed_str())
    }

    #[test]
    fn test_serde_compact() {
        let mut freshness = [0u8; 32];
        freshness[..2].copy_from_slice(&[0x13u8, 0xe1]);
        let mp = Builder::new(Codec::EddsaMsig)
            .with_comment("test proof")
            .with_proof_data(&[0x13u8, 0xe1, 0xe6, 0xe8])
            .with_proof_role(0)
            .with_freshness(&freshness)
            .with_scheme_suite("eddsa-msig-v1")
            .with_transcript_mode(TranscriptMode::ACTIVE)
            .try_build()
            .unwrap();

        // the compact form is the canonical wire encoding of the container
        let wire = static_bytes(mp.clone().into());
        let tokens = [Token::BorrowedBytes(wire)];
        assert_tokens(&mp.compact(), &tokens);
    }

    #[test]
    fn test_serde_readable() {
        let freshness = [0x11u8; 32];
        let mp = Builder::new(Codec::EddsaMsig)
            .with_comment("test proof")
            .with_proof_data(&[0x13u8, 0xe1, 0xe6, 0xe8])
            .with_proof_role(0)
            .with_freshness(&freshness)
            .with_scheme_suite("eddsa-msig-v1")
            .with_transcript_mode(TranscriptMode::ACTIVE)
            .try_build()
            .unwrap();

        assert_tokens(
            &mp.readable(),
            &[
                Token::Struct {
                    name: "multiproof",
                    len: 3,
                },
                Token::Str("codec"),
                Token::Str("eddsa-msig"),
                Token::Str("comment"),
                Token::Str("test proof"),
                Token::Str("attributes"),
                Token::Seq { len: Some(5) },
                Token::Tuple { len: 2 },
                Token::Str("proof-data"),
                Token::Str(token_value(&[0x13u8, 0xe1, 0xe6, 0xe8])),
                Token::TupleEnd,
                Token::Tuple { len: 2 },
                Token::Str("proof-role"),
                Token::Str(token_value(&Vec::from(Varuint(0u64)))),
                Token::TupleEnd,
                Token::Tuple { len: 2 },
                Token::Str("freshness"),
                Token::Str(token_value(&freshness)),
                Token::TupleEnd,
                Token::Tuple { len: 2 },
                Token::Str("scheme-suite"),
                Token::Str(token_value(b"eddsa-msig-v1")),
                Token::TupleEnd,
                Token::Tuple { len: 2 },
                Token::Str("transcript-mode"),
                Token::Str(token_value(&Vec::from(Varuint(
                    TranscriptMode::ACTIVE.as_u8(),
                )))),
                Token::TupleEnd,
                Token::SeqEnd,
                Token::StructEnd,
            ],
        );
    }

    #[test]
    fn test_serde_json_roundtrip() {
        let mut freshness = [0u8; 32];
        freshness[..2].copy_from_slice(&[0xCA, 0xFE]);
        let mp = Builder::new(Codec::EddsaMsig)
            .with_comment("json round trip")
            .with_proof_data(&[0xAAu8; 24])
            .with_proof_role(0)
            .with_freshness(&freshness)
            .with_scheme_suite("eddsa-msig-v1")
            .with_transcript_mode(TranscriptMode::ACTIVE)
            .try_build()
            .unwrap();

        let s = serde_json::to_string(&mp).unwrap();
        let decoded: Multiproof = serde_json::from_str(&s).unwrap();
        assert_eq!(mp, decoded);
    }

    #[test]
    fn test_serde_cbor_roundtrip() {
        let mut freshness = [0u8; 32];
        freshness[..2].copy_from_slice(&[0x5A, 0x5A]);
        let mp = Builder::new(Codec::EddsaMsig)
            .with_comment("cbor round trip")
            .with_proof_data(&[0xA5u8; 24])
            .with_proof_role(0)
            .with_freshness(&freshness)
            .with_scheme_suite("xeddsa-x25519-v1")
            .with_transcript_mode(TranscriptMode::ACTIVE)
            .with_key_purpose(0)
            .try_build()
            .unwrap();

        // the binary form reconstructs the exact canonical wire bytes
        let wire: Vec<u8> = mp.clone().into();
        let buf = cbor_to_vec(&mp);
        let decoded: Multiproof = ciborium::from_reader(buf.as_slice()).unwrap();
        assert_eq!(mp, decoded);
        let reencoded: Vec<u8> = decoded.into();
        assert_eq!(reencoded, wire);
    }

    #[test]
    fn test_serde_cbor_corrupt_rejected() {
        let mut freshness = [0u8; 32];
        freshness[..2].copy_from_slice(&[0xA5, 0xA5]);
        let mp = Builder::new(Codec::EddsaMsig)
            .with_proof_data(&[0xA5u8; 24])
            .with_proof_role(0)
            .with_freshness(&freshness)
            .with_scheme_suite("eddsa-msig-v1")
            .with_transcript_mode(TranscriptMode::ACTIVE)
            .try_build()
            .unwrap();

        // a truncated binary buffer must fail to deserialize rather than
        // hand back a decoded container
        let buf = cbor_to_vec(&mp);
        let truncated = &buf[..buf.len() - 1];
        assert!(ciborium::from_reader::<Multiproof, _>(truncated).is_err());
    }

    #[test]
    fn test_null_multiproof_serde_compact() {
        let mp = Multiproof::null();

        // the null container rides as its exact wire encoding, computed at
        // test time rather than hand-transcribed
        let wire = static_bytes(Multiproof::default().into());
        let tokens = [Token::BorrowedBytes(wire)];
        assert_tokens(&mp.compact(), &tokens);
    }

    #[test]
    fn test_null_multiproof_serde_readable() {
        let mp = Multiproof::null();
        assert_tokens(
            &mp.readable(),
            &[
                Token::Struct {
                    name: "multiproof",
                    len: 3,
                },
                Token::Str("codec"),
                Token::Str("identity"),
                Token::Str("comment"),
                Token::Str(""),
                Token::Str("attributes"),
                Token::Seq { len: Some(0) },
                Token::SeqEnd,
                Token::StructEnd,
            ],
        );
    }

    #[test]
    fn test_unknown_attribute_name_rejected() {
        let text =
            r#"{"codec":"identity","comment":"","attributes":[["not-an-attribute","f01020304"]]}"#;
        assert!(serde_json::from_str::<Multiproof>(text).is_err());
    }

    #[test]
    fn test_attrid_serde_roundtrip() {
        for code in 0x00u8..=0x0B {
            let id = AttrId::try_from(code).unwrap();
            // human readable: the attribute name string
            let tokens = [Token::Str(id.as_str())];
            assert_tokens(&id.readable(), &tokens);
            // binary: the attribute id code byte
            let tokens = [Token::U8(code)];
            assert_tokens(&id.compact(), &tokens);
        }
    }
}
