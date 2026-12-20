// SPDX-License-Identifier: Apache-2.0

//! Serde (de)serialization for the Multiproof container.
//!
//! A human-readable serializer gets a struct of five named fields: the
//! role, as its display name, the purpose and the family, each within
//! the serde form of its own type, the public values, as externally
//! tagged entries whose byte strings are multibase-encoded under
//! base58btc, and the transcript, as the multibase string of the
//! transcript wire. A binary serializer gets one byte string: the
//! canonical container wire of [`Multiproof::encode`]. The binary form
//! carries the container rules of the strict form, the multibase string
//! form of a Multiproof is the multibase encoding of the canonical wire
//! bytes, and the readable form re-assembles through the builder, so
//! every serde form accepts exactly the containers the wire accepts.

mod de;
mod ser;

#[cfg(test)]
mod tests {
    use crate::{
        Builder, Multiproof, PublicValue, Reference, Role,
        multiproof::{CONTAINER_VERSION, SIGIL},
    };
    use multi_base::{Base, encode};
    use multi_trait::{EncodeInto, TryDecodeFrom};
    use multi_transcript::{Instruction, ValueIndex};

    /// a prover container with three byte values that squeezes the
    /// challenge over two of them and signs it under the third
    fn prover() -> Multiproof<u8, u8> {
        Builder::new(1u8, 0u8)
            .role(Role::Prover)
            .public_values(vec![
                PublicValue::Bytes(b"sign-message".to_vec()),
                PublicValue::Bytes(b"0x40".to_vec()),
                PublicValue::Bytes(b"handle".to_vec()),
            ])
            .transcript(vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Squeeze,
                Instruction::Push(ValueIndex::new(2)),
                Instruction::Sign,
            ])
            .try_build()
            .unwrap()
    }

    /// a verifier container with four byte values and one reference of
    /// five values that squeezes the challenge over two of them and
    /// checks the detached signature over the rest
    fn verifier() -> Multiproof<u8, u8> {
        Builder::new(1u8, 0u8)
            .role(Role::Verifier)
            .public_values(vec![
                PublicValue::Bytes(b"sign-message".to_vec()),
                PublicValue::Bytes(b"0x40".to_vec()),
                PublicValue::Bytes(b"proof".to_vec()),
                PublicValue::Bytes(b"key".to_vec()),
                PublicValue::Reference(Reference::new("handle".to_string()).unwrap()),
            ])
            .transcript(vec![
                Instruction::Push(ValueIndex::new(0)),
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Squeeze,
                Instruction::Push(ValueIndex::new(2)),
                Instruction::Push(ValueIndex::new(3)),
                Instruction::Push(ValueIndex::new(4)),
                Instruction::CheckDetachedSignature,
            ])
            .try_build()
            .unwrap()
    }

    /// frame one container wire payload behind a varuint length, as the
    /// schema-less binary decoders `postcard` and `serde_bare` frame a
    /// byte string
    fn framed(wire: &[u8]) -> Vec<u8> {
        let mut out = wire.len().encode_into();
        out.extend_from_slice(wire);
        out
    }

    /// the readable json form pins the field names, the field order, the
    /// role display names, the variant keys, and the multibase strings
    #[test]
    fn test_readable_fields() {
        let message = encode(Base::Base58Btc, b"sign-message");
        let length = encode(Base::Base58Btc, b"0x40");
        let proof = encode(Base::Base58Btc, b"proof");
        let key = encode(Base::Base58Btc, b"key");
        let handle = encode(Base::Base58Btc, b"handle");
        let prover_wire = encode(Base::Base58Btc, prover().transcript().encode());
        let expected = format!(
            "{{\"role\":\"prover\",\"purpose\":1,\
             \"family\":0,\"public_values\":[{{\"bytes\":\"{message}\"}},\
             {{\"bytes\":\"{length}\"}},{{\"bytes\":\"{handle}\"}}],\
             \"transcript\":\"{prover_wire}\"}}"
        );
        let json = serde_json::to_string(&prover()).unwrap();
        assert_eq!(json, expected, "prover field layout");
        assert!(json.contains("\"bytes\":\"z"), "multibase prefix: {json}");
        assert!(
            json.contains("\"transcript\":\"z"),
            "multibase prefix: {json}"
        );
        let verifier_wire = encode(Base::Base58Btc, verifier().transcript().encode());
        let expected = format!(
            "{{\"role\":\"verifier\",\"purpose\":1,\
             \"family\":0,\"public_values\":[{{\"bytes\":\"{message}\"}},\
             {{\"bytes\":\"{length}\"}},{{\"bytes\":\"{proof}\"}},\
             {{\"bytes\":\"{key}\"}},{{\"reference\":\"handle\"}}],\
             \"transcript\":\"{verifier_wire}\"}}"
        );
        let json = serde_json::to_string(&verifier()).unwrap();
        assert_eq!(json, expected, "verifier field layout");
        assert!(
            json.contains("\"reference\":\""),
            "reference variant: {json}"
        );
    }

    /// both roles round-trip through the readable json form
    #[test]
    fn test_serde_json() {
        for mp in [prover(), verifier()] {
            let json = serde_json::to_string(&mp).unwrap();
            assert_eq!(
                serde_json::from_str::<Multiproof<u8, u8>>(&json).unwrap(),
                mp
            );
        }
    }

    /// both roles round-trip through the binary cbor form, which carries
    /// the canonical wire bytes
    #[test]
    fn test_serde_cbor() {
        for mp in [prover(), verifier()] {
            let bytes = serde_cbor_2::to_vec(&mp).unwrap();
            assert_eq!(
                serde_cbor_2::from_slice::<Multiproof<u8, u8>>(&bytes).unwrap(),
                mp
            );
        }
    }

    /// both roles round-trip through the binary bare form, which carries
    /// the canonical wire bytes
    #[test]
    fn test_serde_bare() {
        for mp in [prover(), verifier()] {
            let bytes = serde_bare::to_vec(&mp).unwrap();
            assert_eq!(
                serde_bare::from_slice::<Multiproof<u8, u8>>(&bytes).unwrap(),
                mp
            );
        }
    }

    /// both roles round-trip through the binary postcard form, which
    /// carries the canonical wire bytes
    #[test]
    fn test_serde_postcard() {
        for mp in [prover(), verifier()] {
            let bytes = postcard::to_stdvec(&mp).unwrap();
            assert_eq!(
                postcard::from_bytes::<Multiproof<u8, u8>>(&bytes).unwrap(),
                mp
            );
        }
    }

    /// both roles round-trip through the readable yaml form
    #[test]
    fn test_serde_yaml() {
        for mp in [prover(), verifier()] {
            let s = yaml_serde::to_string(&mp).unwrap();
            assert_eq!(yaml_serde::from_str::<Multiproof<u8, u8>>(&s).unwrap(), mp);
        }
    }

    /// both roles round-trip through the readable toml form, which a
    /// named struct carries directly at the top level
    #[test]
    fn test_serde_toml() {
        for mp in [prover(), verifier()] {
            let s = toml::to_string(&mp).unwrap();
            assert_eq!(toml::from_str::<Multiproof<u8, u8>>(&s).unwrap(), mp);
        }
    }

    /// the binary forms carry the canonical wire: the postcard and bare
    /// payloads sit behind their varuint length prefixes, and the cbor
    /// payload ends with the wire, so no readable framing reaches the
    /// byte string
    #[test]
    fn test_binary_wire_payloads() {
        for mp in [prover(), verifier()] {
            let wire = mp.encode();
            let cbor = serde_cbor_2::to_vec(&mp).unwrap();
            assert!(cbor.ends_with(wire.as_slice()), "cbor payload: {cbor:?}");
            let bytes = postcard::to_stdvec(&mp).unwrap();
            let (len, rest) = usize::try_decode_from(bytes.as_slice()).unwrap();
            assert_eq!(len, wire.len());
            assert_eq!(rest, wire.as_slice());
            let bytes = serde_bare::to_vec(&mp).unwrap();
            let (len, rest) = usize::try_decode_from(bytes.as_slice()).unwrap();
            assert_eq!(len, wire.len());
            assert_eq!(rest, wire.as_slice());
        }
    }

    /// the readable map form rejects a role name outside the display
    /// names of the two roles
    #[test]
    fn test_reject_unknown_role_name() {
        let transcript = encode(Base::Base58Btc, verifier().transcript().encode());
        let json = format!(
            "{{\"role\":\"presentation\",\"purpose\":1,\"family\":0, \
             \"public_values\":[],\"transcript\":\"{transcript}\"}}"
        );
        let err = serde_json::from_str::<Multiproof<u8, u8>>(&json)
            .unwrap_err()
            .to_string();
        assert!(err.contains("unknown role name"), "role name: {err}");
    }

    /// the readable map form rejects an entry whose variant key is
    /// outside the tag set, and an entry that carries a second key
    #[test]
    fn test_reject_unknown_value_variant() {
        let transcript = encode(Base::Base58Btc, prover().transcript().encode());
        let json = format!(
            "{{\"role\":\"prover\",\"purpose\":1,\"family\":0, \
             \"public_values\":[{{\"squeeze\":\"0\"}}],\"transcript\":\"{transcript}\"}}"
        );
        let err = serde_json::from_str::<Multiproof<u8, u8>>(&json)
            .unwrap_err()
            .to_string();
        assert!(err.contains("unknown variant"), "variant key: {err}");
        let two_keys = r#"{"bytes":"z2","reference":"name"}"#;
        let json = format!(
            "{{\"role\":\"prover\",\"purpose\":1,\"family\":0, \
             \"public_values\":[{two_keys}],\"transcript\":\"{transcript}\"}}"
        );
        assert!(serde_json::from_str::<Multiproof<u8, u8>>(&json).is_err());
    }

    /// the readable map form rejects a transcript string that is no or
    /// not-decodable multibase
    #[test]
    fn test_reject_bad_multibase_transcript() {
        for transcript in ["$invalid", "z0OIl"] {
            let json = format!(
                "{{\"role\":\"prover\",\"purpose\":1,\"family\":0, \
                 \"public_values\":[],\"transcript\":\"{transcript}\"}}"
            );
            let err = serde_json::from_str::<Multiproof<u8, u8>>(&json)
                .unwrap_err()
                .to_string();
            assert!(err.contains("invalid multibase"), "multibase: {err}");
        }
    }

    /// the readable map form rejects a transcript wire that ends inside
    /// the instruction framing
    #[test]
    fn test_reject_truncated_transcript_wire() {
        let wire = prover().transcript().encode();
        let truncated = encode(Base::Base58Btc, &wire[..wire.len() - 1]);
        let json = format!(
            "{{\"role\":\"prover\",\"purpose\":1,\"family\":0, \
             \"public_values\":[],\"transcript\":\"{truncated}\"}}"
        );
        let err = serde_json::from_str::<Multiproof<u8, u8>>(&json)
            .unwrap_err()
            .to_string();
        assert!(err.contains("framing"), "truncated wire: {err}");
    }

    /// the binary form rejects the retired version-64 wire through the
    /// strict decode of the byte payload
    #[test]
    fn test_reject_container_version_64() {
        // 65 < 128, so the version varuint is the single octet behind
        // the four-octet sigil
        const _: () = assert!(CONTAINER_VERSION < 128);
        let version_at = Vec::<u8>::from(SIGIL).len();
        assert_eq!(version_at, 4, "sigil varuint length");
        let mut stale = prover().encode();
        assert_eq!(
            stale[version_at],
            u8::try_from(CONTAINER_VERSION).unwrap(),
            "version octet behind the sigil"
        );
        stale[version_at] = 0x40;
        let framed = framed(stale.as_slice());
        let err = postcard::from_bytes::<Multiproof<u8, u8>>(&framed).unwrap_err();
        assert!(
            matches!(err, postcard::Error::SerdeDeCustom),
            "postcard reject: {err:?}"
        );
        let err = serde_bare::from_slice::<Multiproof<u8, u8>>(&framed)
            .unwrap_err()
            .to_string();
        assert!(err.contains("container version"), "bare reject: {err}");
    }

    /// the assembly path runs the builder cap: a value list of 257
    /// entries rejects in the readable form
    #[test]
    fn test_reject_too_many_values() {
        let bytes = encode(Base::Base58Btc, [0u8]);
        let entry = format!("{{\"bytes\":\"{bytes}\"}}");
        let entries = (0u32..257)
            .map(|_| entry.clone())
            .collect::<Vec<_>>()
            .join(",");
        let transcript = encode(Base::Base58Btc, prover().transcript().encode());
        let json = format!(
            "{{\"role\":\"prover\",\"purpose\":1,\"family\":0, \
             \"public_values\":[{entries}],\"transcript\":\"{transcript}\"}}"
        );
        let err = serde_json::from_str::<Multiproof<u8, u8>>(&json)
            .unwrap_err()
            .to_string();
        assert!(err.contains("public value count 257"), "cap: {err}");
    }

    /// the strict binary form rejects octets after the transcript
    #[test]
    fn test_reject_trailing_octets() {
        let mut wire = prover().encode();
        wire.push(0xff);
        let framed = framed(wire.as_slice());
        assert!(postcard::from_bytes::<Multiproof<u8, u8>>(&framed).is_err());
        let err = serde_bare::from_slice::<Multiproof<u8, u8>>(&framed)
            .unwrap_err()
            .to_string();
        assert!(err.contains("trailing octets"), "trailing: {err}");
    }
}
