// SPDX-License-Identifier: Apache-2.0
//! Built-in statement-mutation view over a `Multiproof`.
//!
//! Each mutation clones the viewed container, applies the single change,
//! and revalidates the result against the complete statement rule set, so
//! mutation never produces an invalid container. A site-local proof system
//! supplies its own view through a factory registered on the
//! [`ViewBuilder`](crate::views::builder::ViewBuilder).

use crate::{AttrId, Error, Multiproof, ProofRole, StatementView};
use multi_util::Varuint;

pub(crate) struct View<'mp> {
    mp: &'mp Multiproof,
}

impl<'mp> TryFrom<&'mp Multiproof> for View<'mp> {
    type Error = Error;

    fn try_from(mp: &'mp Multiproof) -> Result<Self, Self::Error> {
        Ok(Self { mp })
    }
}

impl StatementView for View<'_> {
    fn with_role(&self, role: ProofRole) -> Result<Multiproof, Error> {
        let mut mutated = self.mp.clone();
        mutated
            .attributes
            .insert(AttrId::ProofRole, Vec::from(Varuint(role.id())));
        mutated.validate_statement()?;
        Ok(mutated)
    }

    fn with_context(&self, context: &[u8]) -> Result<Multiproof, Error> {
        let mut mutated = self.mp.clone();
        mutated.attributes.insert(AttrId::Context, context.to_vec());
        mutated.validate_statement()?;
        Ok(mutated)
    }

    fn set_attribute(&self, attr: AttrId, value: &[u8]) -> Result<Multiproof, Error> {
        let mut mutated = self.mp.clone();
        mutated.attributes.insert(attr, value.to_vec());
        mutated.validate_statement()?;
        Ok(mutated)
    }

    fn remove_attribute(&self, attr: AttrId) -> Result<Multiproof, Error> {
        let mut mutated = self.mp.clone();
        mutated.attributes.remove(&attr);
        mutated.validate_statement()?;
        Ok(mutated)
    }
}
