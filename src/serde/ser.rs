// SPDX-License-Identifier: Apache-2.0
use crate::multiproof::{GenericValue, Multiproof};
use crate::public_value::PublicValue;
use multi_base::{Base, encode};
use serde::ser::{self, SerializeStruct};

/// one readable public-value entry: the bytes as a multibase string or
/// the reference by name
///
/// The externally tagged form of the derived serializer gives one entry
/// shape per variant: `{"bytes": <multibase>}` or
/// `{"reference": <name>}`.
#[derive(serde::Serialize)]
#[serde(rename_all = "lowercase")]
enum ReadableValue {
    Bytes(String),
    Reference(String),
}

/// Serialize instance of [`crate::Multiproof`]
///
/// A human-readable serializer gets the named-field structure. A binary
/// serializer gets the canonical wire of [`Multiproof::encode`].
impl<P: GenericValue, F: GenericValue> ser::Serialize for Multiproof<P, F> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: ser::Serializer,
    {
        if serializer.is_human_readable() {
            let public_values: Vec<ReadableValue> = self
                .public_values()
                .iter()
                .map(|value| match value {
                    PublicValue::Bytes(bytes) => {
                        ReadableValue::Bytes(encode(Base::Base58Btc, bytes))
                    }
                    PublicValue::Reference(name) => {
                        ReadableValue::Reference(name.as_str().to_string())
                    }
                })
                .collect();
            let transcript = encode(Base::Base58Btc, self.transcript().encode());
            let mut ss = serializer.serialize_struct("Multiproof", 5)?;
            ss.serialize_field("role", &self.role().to_string())?;
            ss.serialize_field("purpose", self.purpose())?;
            ss.serialize_field("family", self.family())?;
            ss.serialize_field("public_values", &public_values)?;
            ss.serialize_field("transcript", &transcript)?;
            ss.end()
        } else {
            let wire = self.encode();
            serializer.serialize_bytes(wire.as_slice())
        }
    }
}
