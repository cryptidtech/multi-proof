// SPDX-License-Identifier: Apache-2.0

//! The serde `Serialize` impls of the Multiproof container.
//!
//! A human-readable serializer gets the named-field structure of five
//! fields: the purpose and the family, each within the serde form of
//! its own type, the full table of public values, as externally tagged
//! entries whose byte strings are multibase-encoded under base58btc,
//! the verifier transcript, as the multibase string of the active-form
//! bytes of the transcript, and the prover transcript, as the same
//! string form or `null` when the container carries no prover
//! transcript. The public-value field carries the value-0 hash sigil
//! of the container as its first entry, so the field pins the whole
//! table. The active-form bytes of a transcript are the transcript
//! wire under the `multiformats` feature, and the sealed bytes of the
//! transcript under the `vbare` feature.
//!
//! A binary serializer gets one byte string: the container bytes of
//! the active form. Under `multiformats` those are the canonical
//! container bytes of [`Multiproof::encode`](crate::Multiproof::encode),
//! which carry the container rules of the strict form, so every serde
//! form accepts exactly the containers the wire accepts. Under `vbare`
//! those are the sealed bytes of
//! [`Multiproof::seal`](crate::Multiproof::seal).

use crate::engine::Engine;
use crate::multiproof::Multiproof;
use crate::public_value::PublicValue;
use multi_base::{Base, encode};
use serde::ser::{self, SerializeStruct};

#[cfg(feature = "multiformats")]
use crate::serde::multiformats::MultiformatsValue;

/// Serialize instance of [`crate::Multiproof`]
///
/// A human-readable serializer gets the named-field structure of five
/// fields: the purpose and the family, each within the serde form of its
/// own type, the full table of public values, as externally tagged
/// entries whose byte strings are multibase-encoded under base58btc,
/// the verifier transcript, as the multibase string of the transcript
/// wire, and the prover transcript, as the same string form or `null`
/// when the container carries no prover transcript. The public-value
/// field carries the value-0 hash sigil of the container as its first
/// entry, so the field pins the whole table.
///
/// A binary serializer gets one byte string: the canonical container
/// wire of [`Multiproof::encode`].
#[cfg(feature = "multiformats")]
impl<P: MultiformatsValue, F: MultiformatsValue, E: Engine> ser::Serialize for Multiproof<P, F, E> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: ser::Serializer,
    {
        if serializer.is_human_readable() {
            let public_values: Vec<super::ReadableValue> = self
                .public_values()
                .iter()
                .map(|value| match value {
                    PublicValue::Bytes(bytes) => super::ReadableValue::Bytes(
                        encode(Base::Base58Btc, bytes).expect("base58btc encoding is valid"),
                    ),
                    PublicValue::Reference(name) => {
                        super::ReadableValue::Reference(name.as_str().to_string())
                    }
                })
                .collect();
            let verifier = encode(Base::Base58Btc, self.verifier_transcript().encode())
                .expect("base58btc encoding is valid");
            let prover = self.prover_transcript().map(|prover| {
                encode(Base::Base58Btc, prover.encode()).expect("base58btc encoding is valid")
            });
            let mut ss = serializer.serialize_struct("Multiproof", 5)?;
            ss.serialize_field("purpose", self.purpose())?;
            ss.serialize_field("family", self.family())?;
            ss.serialize_field("public_values", &public_values)?;
            ss.serialize_field("verifier", &verifier)?;
            ss.serialize_field("prover", &prover)?;
            ss.end()
        } else {
            let wire = self.encode();
            serializer.serialize_bytes(wire.as_slice())
        }
    }
}

#[cfg(feature = "vbare")]
use crate::serde::vbare::VbareValue;

/// Serialize instance of [`crate::Multiproof`]
///
/// A human-readable serializer gets the named-field structure of five
/// fields: the purpose and the family, each within the serde form of its
/// own type, the full table of public values, as externally tagged
/// entries whose byte strings are multibase-encoded under base58btc,
/// the verifier transcript, as the multibase string of the sealed bytes
/// of the transcript, and the prover transcript, as the same string form
/// or `null` when the container carries no prover transcript. The
/// public-value field carries the value-0 hash sigil of the container as
/// its first entry, so the field pins the whole table.
///
/// A binary serializer gets one byte string: the sealed bytes of
/// [`Multiproof::seal`].
#[cfg(feature = "vbare")]
impl<P: VbareValue + ser::Serialize, F: VbareValue + ser::Serialize, E: Engine> ser::Serialize
    for Multiproof<P, F, E>
{
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: ser::Serializer,
    {
        if serializer.is_human_readable() {
            let public_values: Vec<super::ReadableValue> = self
                .public_values()
                .iter()
                .map(|value| match value {
                    PublicValue::Bytes(bytes) => super::ReadableValue::Bytes(
                        encode(Base::Base58Btc, bytes).expect("base58btc encoding is valid"),
                    ),
                    PublicValue::Reference(name) => {
                        super::ReadableValue::Reference(name.as_str().to_string())
                    }
                })
                .collect();
            let verifier = encode(Base::Base58Btc, self.verifier_transcript().seal())
                .expect("base58btc encoding is valid");
            let prover = self.prover_transcript().map(|prover| {
                encode(Base::Base58Btc, prover.seal()).expect("base58btc encoding is valid")
            });
            let mut ss = serializer.serialize_struct("Multiproof", 5)?;
            ss.serialize_field("purpose", self.purpose())?;
            ss.serialize_field("family", self.family())?;
            ss.serialize_field("public_values", &public_values)?;
            ss.serialize_field("verifier", &verifier)?;
            ss.serialize_field("prover", &prover)?;
            ss.end()
        } else {
            let sealed = self
                .seal()
                .map_err(|error| ser::Error::custom(error.to_string()))?;
            serializer.serialize_bytes(sealed.as_slice())
        }
    }
}
