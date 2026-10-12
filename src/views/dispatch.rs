// SPDX-License-Identifier: Apache-2.0
//! Crate-internal view dispatch for `Multiproof`.
//!
//! Every view-kind construction site shares this dispatch: a codec listed in
//! [`PROOF_CODECS`](crate::views::PROOF_CODECS) maps to its built-in view,
//! and every other codec — the site-local `Codec::Identity` systems
//! included — reports
//! [`MultiproofError::UnsupportedProofCodec`](crate::MultiproofError::UnsupportedProofCodec)
//! with the codec carried by the container on fallthrough. The fallthrough
//! error is the key the local-codec factories registered on
//! [`ViewBuilder`](crate::views::builder::ViewBuilder) dispatch on, so this
//! module stays the single authority on which codecs the built-in views
//! serve.

use crate::{
    AttrView, DataView, Error, Multiproof, StatementView,
    error::MultiproofError,
    views::{PROOF_CODECS, attr, data, statement},
};
use multi_util::CodecInfo;

/// Provide a read-only view to access the multiproof statement attributes
///
/// Falls back to `MultiproofError::UnsupportedProofCodec` with the codec
/// carried by `mp` when no built-in view supports the codec.
pub(crate) fn dispatch_attr_view(mp: &Multiproof) -> Result<Box<dyn AttrView + '_>, Error> {
    if PROOF_CODECS.contains(&mp.codec()) {
        Ok(Box::new(attr::View::try_from(mp)?))
    } else {
        Err(MultiproofError::UnsupportedProofCodec(mp.codec()).into())
    }
}

/// Provide a read-only view to access the proof payload and proven public key
///
/// Falls back to `MultiproofError::UnsupportedProofCodec` with the codec
/// carried by `mp` when no built-in view supports the codec.
pub(crate) fn dispatch_data_view(mp: &Multiproof) -> Result<Box<dyn DataView + '_>, Error> {
    if PROOF_CODECS.contains(&mp.codec()) {
        Ok(Box::new(data::View::try_from(mp)?))
    } else {
        Err(MultiproofError::UnsupportedProofCodec(mp.codec()).into())
    }
}

/// Provide the statement-mutation view over the multiproof statement
///
/// Falls back to `MultiproofError::UnsupportedProofCodec` with the codec
/// carried by `mp` when no built-in view supports the codec.
pub(crate) fn dispatch_statement_view(
    mp: &Multiproof,
) -> Result<Box<dyn StatementView + '_>, Error> {
    if PROOF_CODECS.contains(&mp.codec()) {
        Ok(Box::new(statement::View::try_from(mp)?))
    } else {
        Err(MultiproofError::UnsupportedProofCodec(mp.codec()).into())
    }
}
