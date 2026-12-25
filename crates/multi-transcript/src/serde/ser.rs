// SPDX-License-Identifier: Apache-2.0

//! The serde `Serialize` impl of [`crate::Transcript`]
//!
//! Binary formats carry the bytes of the one wire form that the build
//! enables, behind the varuint role id, and human-readable formats carry
//! the struct of the role name and the multibase string of the
//! active-form bytes.

use crate::{InstructionSet, Transcript};
#[cfg(feature = "multiformats")]
use multi_base::Base;
#[cfg(feature = "multiformats")]
use multi_trait::EncodeInto;
#[cfg(feature = "multiformats")]
use multi_util::Varbytes;
use serde::ser::{self, SerializeStruct};

/// Serialize instance of [`crate::Transcript`]
///
/// A human-readable serializer gets a struct of two named fields: the
/// role, as its display name, and the transcript, as the multibase string
/// of the transcript wire under base58btc. A binary serializer gets one
/// byte string: the varuint role id, then the transcript wire.
///
/// The binary payload carries the role, because the transcript wire alone
/// names no role.
#[cfg(feature = "multiformats")]
impl<S: InstructionSet> ser::Serialize for Transcript<S> {
    fn serialize<Ser>(&self, serializer: Ser) -> Result<Ser::Ok, Ser::Error>
    where
        Ser: ser::Serializer,
    {
        if serializer.is_human_readable() {
            let transcript = Varbytes::encoded_new(Base::Base58Btc, self.encode())
                .expect("transcript is within the default cap");
            let mut ss = serializer.serialize_struct("transcript", 2)?;
            ss.serialize_field("role", &self.role().to_string())?;
            ss.serialize_field("transcript", &transcript)?;
            ss.end()
        } else {
            let mut wire = self.role().id().encode_into();
            wire.extend_from_slice(&self.encode());
            serializer.serialize_bytes(wire.as_slice())
        }
    }
}

#[cfg(feature = "vbare")]
use multi_base::Base;
#[cfg(feature = "vbare")]
use multi_trait::EncodeInto;
#[cfg(feature = "vbare")]
use multi_util::Varbytes;

/// Serialize instance of [`crate::Transcript`]
///
/// A human-readable serializer gets a struct of two named fields: the
/// role, as its display name, and the transcript, as the multibase string
/// of the sealed bytes of the transcript under base58btc. A binary
/// serializer gets one byte string: the varuint role id, then the sealed
/// bytes.
///
/// The payload carries the role, because the sealed bytes alone name no
/// role, and each form keeps its own byte string: the sealed bytes begin
/// with the schema version, and the multiformats bytes begin with the
/// instruction count.
#[cfg(feature = "vbare")]
impl<S: InstructionSet> ser::Serialize for Transcript<S> {
    fn serialize<Ser>(&self, serializer: Ser) -> Result<Ser::Ok, Ser::Error>
    where
        Ser: ser::Serializer,
    {
        if serializer.is_human_readable() {
            let transcript = Varbytes::encoded_new(Base::Base58Btc, self.seal())
                .expect("sealed transcript is within the default cap");
            let mut ss = serializer.serialize_struct("transcript", 2)?;
            ss.serialize_field("role", &self.role().to_string())?;
            ss.serialize_field("transcript", &transcript)?;
            ss.end()
        } else {
            let mut wire = self.role().id().encode_into();
            wire.extend_from_slice(&self.seal());
            serializer.serialize_bytes(wire.as_slice())
        }
    }
}
