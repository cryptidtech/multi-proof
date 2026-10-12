// SPDX-License-Identifier: Apache-2.0
//! Built-in basic-attributes view over a `Multiproof`.
//!
//! The view reads the statement attributes common to every registered
//! proof-system codec; a site-local proof system supplies its own view
//! through a factory registered on the
//! [`ViewBuilder`](crate::views::builder::ViewBuilder).

use crate::{
    AttrId, AttrView, Error, Multiproof, ProofRole,
    error::MultiproofError,
    role::{canonical_codec, canonical_varuint},
    views::attribute_bytes,
};
use multi_codec::Codec;

pub(crate) struct View<'mp> {
    mp: &'mp Multiproof,
}

impl<'mp> TryFrom<&'mp Multiproof> for View<'mp> {
    type Error = Error;

    fn try_from(mp: &'mp Multiproof) -> Result<Self, Self::Error> {
        Ok(Self { mp })
    }
}

impl AttrView for View<'_> {
    fn role(&self) -> Result<ProofRole, Error> {
        let value = self
            .mp
            .attributes
            .get(&AttrId::ProofRole)
            .ok_or(MultiproofError::MissingAttribute(AttrId::ProofRole))?;
        let raw = canonical_varuint(value, AttrId::ProofRole, "not a canonical varuint")?;
        ProofRole::try_from_varuint(raw)
    }

    fn key_algorithm(&self) -> Result<Codec, Error> {
        let value = self
            .mp
            .attributes
            .get(&AttrId::KeyAlgorithm)
            .ok_or(MultiproofError::MissingAttribute(AttrId::KeyAlgorithm))?;
        canonical_codec(value)
    }

    fn scheme_suite(&self) -> Result<String, Error> {
        let value = self
            .mp
            .attributes
            .get(&AttrId::SchemeSuite)
            .ok_or(MultiproofError::MissingAttribute(AttrId::SchemeSuite))?;
        Ok(String::from_utf8(value.clone())?)
    }

    fn subject(&self) -> Result<&[u8], Error> {
        attribute_bytes(self.mp, AttrId::Subject)
    }

    fn key_purpose(&self) -> Result<u8, Error> {
        let value = self
            .mp
            .attributes
            .get(&AttrId::KeyPurpose)
            .ok_or(MultiproofError::MissingAttribute(AttrId::KeyPurpose))?;
        let purpose =
            canonical_varuint::<u8>(value, AttrId::KeyPurpose, "not a canonical varuint")?;
        Ok(purpose.to_inner())
    }

    fn context(&self) -> Result<&[u8], Error> {
        attribute_bytes(self.mp, AttrId::Context)
    }

    fn freshness(&self) -> Result<&[u8], Error> {
        attribute_bytes(self.mp, AttrId::Freshness)
    }

    fn attribute_value(&self, attr: AttrId) -> Result<&[u8], Error> {
        attribute_bytes(self.mp, attr)
    }

    fn attribute_count(&self) -> usize {
        self.mp.attributes.len()
    }
}
