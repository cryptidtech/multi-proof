// SPDX-License-Identifier: Apache-2.0
use crate::{InstructionSet, Transcript};
use multi_base::Base;
use multi_trait::EncodeInto;
use multi_util::Varbytes;
use serde::ser::{self, SerializeStruct};

/// Serialize instance of [`crate::Transcript`]
impl<S: InstructionSet> ser::Serialize for Transcript<S> {
    fn serialize<Ser>(&self, serializer: Ser) -> Result<Ser::Ok, Ser::Error>
    where
        Ser: ser::Serializer,
    {
        if serializer.is_human_readable() {
            let transcript = Varbytes::encoded_new(Base::Base58Btc, self.encode());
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
