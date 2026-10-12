// SPDX-License-Identifier: Apache-2.0
//! Built-in proof-data view over a `Multiproof`.
//!
//! The view reads the proof payload and decodes the proven public key from
//! its canonical `Multikey` wire form; a site-local proof system supplies
//! its own view through a factory registered on the
//! [`ViewBuilder`](crate::views::builder::ViewBuilder).

use crate::{AttrId, DataView, Error, Multiproof, error::MultiproofError, views::attribute_bytes};

pub(crate) struct View<'mp> {
    mp: &'mp Multiproof,
}

impl<'mp> TryFrom<&'mp Multiproof> for View<'mp> {
    type Error = Error;

    fn try_from(mp: &'mp Multiproof) -> Result<Self, Self::Error> {
        Ok(Self { mp })
    }
}

impl DataView for View<'_> {
    fn proof_data(&self) -> Result<&[u8], Error> {
        attribute_bytes(self.mp, AttrId::ProofData)
    }

    fn public_key(&self) -> Result<multi_key::Multikey, Error> {
        let bytes = self
            .mp
            .attributes
            .get(&AttrId::PublicKey)
            .ok_or(MultiproofError::MissingAttribute(AttrId::PublicKey))?;
        Ok(multi_key::Multikey::try_from(bytes.as_slice())?)
    }

    fn attribute_value(&self, attr: AttrId) -> Result<&[u8], Error> {
        attribute_bytes(self.mp, attr)
    }
}
