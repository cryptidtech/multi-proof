// SPDX-License-Identifier: Apache-2.0

//! Serde (de)serialization for the transcript.
//!
//! A human-readable serializer gets a struct of two named fields: the
//! role, as its display name, and the transcript, as the multibase string
//! of the transcript wire. A binary serializer gets one byte string: the
//! varuint role id followed by the transcript wire. The binary payload
//! carries the role, because the transcript wire alone names no role.

mod de;
mod ser;

#[cfg(test)]
mod tests {
    use crate::{Instruction, Transcript, TranscriptRole, ValueIndex};
    use serde::{Deserialize, Serialize};

    /// one detached-signature prover transcript under round-trip
    fn sample() -> Transcript {
        let instructions = vec![
            Instruction::Push(ValueIndex::new(0)),
            Instruction::Push(ValueIndex::new(1)),
            Instruction::Absorb,
            Instruction::Push(ValueIndex::new(2)),
            Instruction::Push(ValueIndex::new(3)),
            Instruction::Squeeze,
            Instruction::Push(ValueIndex::new(4)),
            Instruction::Sign,
        ];
        Transcript::new(TranscriptRole::Prover, instructions).unwrap()
    }

    /// one verifier transcript under round-trip
    fn verifier() -> Transcript {
        let instructions = vec![
            Instruction::Push(ValueIndex::new(0)),
            Instruction::Push(ValueIndex::new(1)),
            Instruction::CheckPreimage,
        ];
        Transcript::new(TranscriptRole::Verifier, instructions).unwrap()
    }

    /// the readable struct carries the role name and the multibase wire
    #[test]
    fn test_readable_fields() {
        let s = serde_json::to_string(&verifier()).unwrap();
        assert!(s.contains("\"role\":\"verifier\""), "role field: {s}");
        assert!(s.contains("\"transcript\":\""), "wire field: {s}");
        let s = serde_json::to_string(&sample()).unwrap();
        assert!(s.contains("\"role\":\"prover\""), "role field: {s}");
    }

    #[test]
    fn test_serde_json() {
        for transcript in [sample(), verifier()] {
            let s = serde_json::to_string(&transcript).unwrap();
            assert_eq!(serde_json::from_str::<Transcript>(&s).unwrap(), transcript);
        }
    }

    #[test]
    fn test_serde_cbor() {
        for transcript in [sample(), verifier()] {
            let bytes = serde_cbor_2::to_vec(&transcript).unwrap();
            assert_eq!(
                serde_cbor_2::from_slice::<Transcript>(&bytes).unwrap(),
                transcript
            );
        }
    }

    #[test]
    fn test_serde_bare() {
        for transcript in [sample(), verifier()] {
            let bytes = serde_bare::to_vec(&transcript).unwrap();
            assert_eq!(
                serde_bare::from_slice::<Transcript>(&bytes).unwrap(),
                transcript
            );
        }
    }

    #[test]
    fn test_serde_postcard() {
        for transcript in [sample(), verifier()] {
            let bytes = postcard::to_stdvec(&transcript).unwrap_or_else(|e| panic!("{e:?}"));
            assert_eq!(
                postcard::from_bytes::<Transcript>(&bytes).unwrap(),
                transcript
            );
        }
    }

    #[test]
    fn test_serde_yaml() {
        for transcript in [sample(), verifier()] {
            let s = yaml_serde::to_string(&transcript).unwrap();
            assert_eq!(yaml_serde::from_str::<Transcript>(&s).unwrap(), transcript);
        }
    }

    /// a toml document wraps the transcript in a struct, because a toml
    /// serializer requires a named table at the top level
    #[test]
    fn test_serde_toml() {
        #[derive(Debug, PartialEq, Serialize, Deserialize)]
        struct Wrapper {
            transcript: Transcript,
        }
        for transcript in [sample(), verifier()] {
            let out = toml::to_string(&Wrapper {
                transcript: transcript.clone(),
            })
            .unwrap();
            let wrapper = toml::from_str::<Wrapper>(&out).unwrap();
            assert_eq!(wrapper.transcript, transcript);
        }
    }

    /// the readable map form rejects octets after the transcript wire
    #[test]
    fn test_reject_trailing_octets() {
        let mut bytes = verifier().encode();
        bytes.push(0xff);
        let s = multi_base::encode(multi_base::Base::Base58Btc, bytes);
        let json = format!("{{\"role\":\"verifier\",\"transcript\":\"{s}\"}}");
        assert!(serde_json::from_str::<Transcript>(&json).is_err());
    }

    /// the readable map form rejects a role name outside the display
    /// names of the two roles
    #[test]
    fn test_reject_unknown_role_name() {
        let bytes = verifier().encode();
        let s = multi_base::encode(multi_base::Base::Base58Btc, bytes);
        let json = format!("{{\"role\":\"presentation\",\"transcript\":\"{s}\"}}");
        assert!(serde_json::from_str::<Transcript>(&json).is_err());
    }
}
