// SPDX-License-Identifier: Apache-2.0

//! Builder-pattern view creation over Multiproofs.
//!
//! A [`crate::views::builder::ViewBuilder`] selects one view kind, optionally registers local codec
//! factories for that kind, and builds the view. It dispatches through the
//! crate-internal dispatch core and covers built-in proof systems and
//! site-local ones alike: a codec listed in
//! [`PROOF_CODECS`] reaches its built-in view,
//! and every other codec falls through to the factory registered for its
//! kind.
//!
//! The three steps for a built-in proof family:
//!
//! ```
//! use multi_proof::views::builder::ViewBuilder;
//! use multi_proof::{AttrView, Builder, Family, Purpose, Role};
//!
//! let mp = Builder::new(Role::Prover, Family::SignedChallenge, Purpose::LogEventAuthorization)
//!     .with_payload(b"proof material".to_vec())
//!     .with_freshness(&[0u8; 32])
//!     .with_scheme_suite("eddsa-msig-v1")
//!     .with_sponge_mode(multi_sponge::SpongeMode::ACTIVE)
//!     .try_build()
//!     .unwrap();
//!
//! let attrs = ViewBuilder::new(&mp).attr().build().unwrap();
//! assert_eq!(attrs.role().unwrap(), Role::Prover);
//! assert_eq!(attrs.purpose().unwrap(), Purpose::LogEventAuthorization);
//! ```
//!
//! A site-local proof system stores [`multi_codec::Codec::Identity`] as its
//! proof-system codec and names itself through the `algorithm-name`
//! attribute, mirroring the custom-protocol keys of the `multi-key` crate.
//! It has no built-in views, so it dispatches to the factory registered for
//! its kind:
//!
//! ```
//! use multi_codec::Codec;
//! use multi_proof::views::builder::ViewBuilder;
//! use multi_proof::{
//!     AttrId, AttrView, Builder, Error, Family, MultiproofError, Purpose, Role,
//!     SITE_LOCAL_BASE,
//! };
//!
//! let mp = Builder::new(
//!     Role::Prover,
//!     Family::SiteLocal(SITE_LOCAL_BASE),
//!     Purpose::SiteLocal(SITE_LOCAL_BASE + 1),
//! )
//! .with_payload(b"site-local proof payload".to_vec())
//! .with_role_name("example")
//! .with_algorithm_name("example-protocol")
//! .with_sponge_mode(multi_sponge::SpongeMode::ACTIVE)
//! .try_build()
//! .unwrap();
//!
//! // the site-local view the factory serves: it reads its own facts from
//! // the container, and the attributes of other protocols stay absent
//! struct SiteLocalAttr {
//!     algorithm_name: Vec<u8>,
//! }
//!
//! impl AttrView for SiteLocalAttr {
//!     fn role(&self) -> Result<Role, Error> {
//!         Ok(Role::Prover)
//!     }
//!
//!     fn family(&self) -> Result<Family, Error> {
//!         Ok(Family::SiteLocal(SITE_LOCAL_BASE))
//!     }
//!
//!     fn purpose(&self) -> Result<Purpose, Error> {
//!         Ok(Purpose::SiteLocal(SITE_LOCAL_BASE + 1))
//!     }
//!
//!     fn key_algorithm(&self) -> Result<Codec, Error> {
//!         Err(MultiproofError::MissingAttribute(AttrId::KeyAlgorithm).into())
//!     }
//!
//!     fn scheme_suite(&self) -> Result<String, Error> {
//!         Err(MultiproofError::MissingAttribute(AttrId::SchemeSuite).into())
//!     }
//!
//!     // the site-local system names its subject by its algorithm name
//!     fn subject(&self) -> Result<&[u8], Error> {
//!         Ok(&self.algorithm_name)
//!     }
//!
//!     fn key_purpose(&self) -> Result<u8, Error> {
//!         Err(MultiproofError::MissingAttribute(AttrId::KeyPurpose).into())
//!     }
//!
//!     fn context(&self) -> Result<&[u8], Error> {
//!         Err(MultiproofError::MissingAttribute(AttrId::Context).into())
//!     }
//!
//!     fn freshness(&self) -> Result<&[u8], Error> {
//!         Err(MultiproofError::MissingAttribute(AttrId::Freshness).into())
//!     }
//!
//!     fn attribute_value(&self, attr: AttrId) -> Result<&[u8], Error> {
//!         if attr == AttrId::AlgorithmName {
//!             Ok(&self.algorithm_name)
//!         } else {
//!             Err(MultiproofError::MissingAttribute(attr).into())
//!         }
//!     }
//!
//!     fn attribute_count(&self) -> usize {
//!         1
//!     }
//! }
//!
//! let view = ViewBuilder::new(&mp)
//!     .attr()
//!     .with_local_codec(Codec::Identity, |mp| {
//!         let algorithm_name = mp
//!             .attributes
//!             .get(&AttrId::AlgorithmName)
//!             .ok_or(MultiproofError::MissingAttribute(AttrId::AlgorithmName))?;
//!         Ok(Box::new(SiteLocalAttr {
//!             algorithm_name: algorithm_name.to_vec(),
//!         }))
//!     })
//!     .build()
//!     .unwrap();
//!
//! assert_eq!(view.role().unwrap(), Role::Prover);
//! assert_eq!(view.family().unwrap(), Family::SiteLocal(SITE_LOCAL_BASE));
//! assert_eq!(view.subject().unwrap(), b"example-protocol");
//! ```
//!
//! # Site-local systems that share a codec
//!
//! Site-local proof systems of different protocols share the
//! [`multi_codec::Codec::Identity`] codec, so the codec alone cannot say
//! which protocol a container serves. The `algorithm-name` attribute does: a
//! local-codec factory reads it from the passed-in Multiproof and branches
//! on it, serving its own protocol and erroring for other protocols (or
//! branching internally between view structs).
//! [`Builder::with_algorithm_name`](crate::Builder::with_algorithm_name)
//! stamps the attribute.
//!
//! # Dispatch order
//!
//! `build` consults the built-in codec dispatch first. A codec listed in
//! [`PROOF_CODECS`] reaches its built-in view.
//! Only when the built-in dispatch reports
//! [`MultiproofError::UnsupportedProofCodec`](crate::MultiproofError::UnsupportedProofCodec)
//! for the codec carried by the `Multiproof` is a registered local factory
//! consulted, keyed on that codec. A factory registered for any other codec
//! is ignored and the original error propagates. A built-in view is
//! therefore never overridden by a factory.
//!
//! # Factory contract
//!
//! A factory satisfies a higher-ranked closure shape so the built view can
//! bind to the viewed container's lifetime:
//!
//! ```text
//! for<'a> Fn(&'a Multiproof) -> Result<Box<dyn Trait + 'a>, Error>
//! ```
//!
//! The closure must not capture borrows; it works from owned state (a
//! clone, an `Arc`, static data) and must be `Send + Sync + 'static`.
//! Errors from a factory propagate unchanged. A repeat `with_local_codec`
//! call for the same kind and codec replaces the earlier factory: the last
//! registration wins.
//!
//! The returned view boxes carry no `Send`/`Sync` supertrait, same as the
//! built-in views. The builder itself is `Send + Sync` with and without
//! registered factories.

use crate::{
    AttrView, DataView, Error, Multiproof, StatementView,
    error::MultiproofError,
    views::dispatch::{dispatch_attr_view, dispatch_data_view, dispatch_statement_view},
};
use multi_codec::Codec;
use std::collections::BTreeMap;

mod sealed {
    /// Types outside this module cannot implement the `ViewKind` trait.
    pub trait Sealed {}
}

/// The view kinds a [`ViewBuilder`] can produce.
///
/// One marker type implements this trait per view kind. The kind markers are
/// sealed: code outside this module cannot implement the trait.
///
/// This trait's associated type is implementation plumbing for the builder's
/// local factory table; callers select kinds with the fluent methods and
/// never name or work with this associated type.
pub trait ViewKind: sealed::Sealed {
    /// The local factory table held by a [`ViewBuilder`] for this kind.
    type Factories;
}

/// Marker for a [`ViewBuilder`] with no kind selected yet.
///
/// The kind selectors ([`ViewBuilder::attr`], [`ViewBuilder::data`], and
/// [`ViewBuilder::statement`]) transform a builder of this kind into a
/// builder of the selected kind. Only kind-selected builders can register
/// local codec factories or build.
pub struct Unselected;

/// Marker for the basic-attributes view kind (`attr`), producing
/// `Box<dyn AttrView>`.
pub struct AttrKind;

/// Marker for the proof-data view kind (`data`), producing
/// `Box<dyn DataView>`.
pub struct DataKind;

/// Marker for the statement-mutation view kind (`statement`), producing
/// `Box<dyn StatementView>`.
pub struct StatementKind;

impl sealed::Sealed for Unselected {}
impl ViewKind for Unselected {
    type Factories = ();
}
impl sealed::Sealed for AttrKind {}
impl ViewKind for AttrKind {
    type Factories = AttrFactories;
}
impl sealed::Sealed for DataKind {}
impl ViewKind for DataKind {
    type Factories = DataFactories;
}
impl sealed::Sealed for StatementKind {}
impl ViewKind for StatementKind {
    type Factories = StatementFactories;
}

/// A local-codec factory for the attr view kind.
type AttrFactory =
    Box<dyn for<'a> Fn(&'a Multiproof) -> Result<Box<dyn AttrView + 'a>, Error> + Send + Sync>;
/// Local codec factories registered for the attr view kind, keyed by codec.
type AttrFactories = BTreeMap<Codec, AttrFactory>;
/// A local-codec factory for the data view kind.
type DataFactory =
    Box<dyn for<'a> Fn(&'a Multiproof) -> Result<Box<dyn DataView + 'a>, Error> + Send + Sync>;
/// Local codec factories registered for the data view kind, keyed by codec.
type DataFactories = BTreeMap<Codec, DataFactory>;
/// A local-codec factory for the statement view kind.
type StatementFactory =
    Box<dyn for<'a> Fn(&'a Multiproof) -> Result<Box<dyn StatementView + 'a>, Error> + Send + Sync>;
/// Local codec factories registered for the statement view kind, keyed by codec.
type StatementFactories = BTreeMap<Codec, StatementFactory>;

/// Builder-pattern view creation over a Multiproof.
///
/// Create the builder with [`ViewBuilder::new`], select a view kind with one
/// of the fluent kind selectors ([`ViewBuilder::attr`],
/// [`ViewBuilder::data`], [`ViewBuilder::statement`]), optionally register
/// local codec factories with [`with_local_codec`](Self::with_local_codec),
/// then build with [`build`](Self::build).
///
/// The dispatch order and the factory contract are documented in this
/// module's docs; a repeat `with_local_codec` call for the same kind and
/// codec replaces the earlier factory, and the returned view boxes carry no
/// `Send`/`Sync` supertrait.
pub struct ViewBuilder<'mp, K: ViewKind = Unselected> {
    /// the Multiproof being viewed
    mp: &'mp Multiproof,
    /// local codec factories registered for the selected kind
    local: Option<K::Factories>,
}

impl<'mp> ViewBuilder<'mp, Unselected> {
    /// Create an unselected view builder over `mp`.
    #[must_use]
    pub const fn new(mp: &'mp Multiproof) -> Self {
        Self { mp, local: None }
    }

    /// Select the basic-attributes view kind.
    #[must_use]
    pub fn attr(self) -> ViewBuilder<'mp, AttrKind> {
        ViewBuilder {
            mp: self.mp,
            local: None,
        }
    }

    /// Select the proof-data view kind.
    #[must_use]
    pub fn data(self) -> ViewBuilder<'mp, DataKind> {
        ViewBuilder {
            mp: self.mp,
            local: None,
        }
    }

    /// Select the statement-mutation view kind.
    #[must_use]
    pub fn statement(self) -> ViewBuilder<'mp, StatementKind> {
        ViewBuilder {
            mp: self.mp,
            local: None,
        }
    }
}

impl<'mp> ViewBuilder<'mp, AttrKind> {
    /// Set a local-codec factory for this kind, replacing any factory
    /// already registered for `codec`.
    ///
    /// The factory applies only when the built-in attr dispatch reports
    /// [`MultiproofError::UnsupportedProofCodec`] for a codec.
    #[must_use]
    pub fn with_local_codec<F>(mut self, codec: Codec, factory: F) -> Self
    where
        F: for<'a> Fn(&'a Multiproof) -> Result<Box<dyn AttrView + 'a>, Error>
            + Send
            + Sync
            + 'static,
    {
        self.local
            .get_or_insert_with(BTreeMap::new)
            .insert(codec, Box::new(factory));
        self
    }

    /// Build the basic-attributes view for the viewed Multiproof.
    ///
    /// # Errors
    ///
    /// The built-in fallthrough
    /// [`MultiproofError::UnsupportedProofCodec`]
    /// propagates, with the codec value it carries, when no factory is
    /// registered for that codec; a factory error and every other dispatch
    /// error propagate unchanged.
    pub fn build(self) -> Result<Box<dyn AttrView + 'mp>, Error> {
        match dispatch_attr_view(self.mp) {
            Ok(view) => Ok(view),
            Err(Error::Multiproof(MultiproofError::UnsupportedProofCodec(codec))) => {
                match self.local.as_ref().and_then(|f| f.get(&codec)) {
                    Some(factory) => factory(self.mp),
                    None => Err(Error::Multiproof(MultiproofError::UnsupportedProofCodec(
                        codec,
                    ))),
                }
            }
            Err(err) => Err(err),
        }
    }
}

impl<'mp> ViewBuilder<'mp, DataKind> {
    /// Set a local-codec factory for this kind, replacing any factory
    /// already registered for `codec`.
    ///
    /// The factory applies only when the built-in data dispatch reports
    /// [`MultiproofError::UnsupportedProofCodec`] for a codec.
    #[must_use]
    pub fn with_local_codec<F>(mut self, codec: Codec, factory: F) -> Self
    where
        F: for<'a> Fn(&'a Multiproof) -> Result<Box<dyn DataView + 'a>, Error>
            + Send
            + Sync
            + 'static,
    {
        self.local
            .get_or_insert_with(BTreeMap::new)
            .insert(codec, Box::new(factory));
        self
    }

    /// Build the proof-data view for the viewed Multiproof.
    ///
    /// # Errors
    ///
    /// The built-in fallthrough
    /// [`MultiproofError::UnsupportedProofCodec`]
    /// propagates, with the codec value it carries, when no factory is
    /// registered for that codec; a factory error and every other dispatch
    /// error propagate unchanged.
    pub fn build(self) -> Result<Box<dyn DataView + 'mp>, Error> {
        match dispatch_data_view(self.mp) {
            Ok(view) => Ok(view),
            Err(Error::Multiproof(MultiproofError::UnsupportedProofCodec(codec))) => {
                match self.local.as_ref().and_then(|f| f.get(&codec)) {
                    Some(factory) => factory(self.mp),
                    None => Err(Error::Multiproof(MultiproofError::UnsupportedProofCodec(
                        codec,
                    ))),
                }
            }
            Err(err) => Err(err),
        }
    }
}

impl<'mp> ViewBuilder<'mp, StatementKind> {
    /// Set a local-codec factory for this kind, replacing any factory
    /// already registered for `codec`.
    ///
    /// The factory applies only when the built-in statement dispatch reports
    /// [`MultiproofError::UnsupportedProofCodec`] for a codec.
    #[must_use]
    pub fn with_local_codec<F>(mut self, codec: Codec, factory: F) -> Self
    where
        F: for<'a> Fn(&'a Multiproof) -> Result<Box<dyn StatementView + 'a>, Error>
            + Send
            + Sync
            + 'static,
    {
        self.local
            .get_or_insert_with(BTreeMap::new)
            .insert(codec, Box::new(factory));
        self
    }

    /// Build the statement-mutation view for the viewed Multiproof.
    ///
    /// # Errors
    ///
    /// The built-in fallthrough
    /// [`MultiproofError::UnsupportedProofCodec`]
    /// propagates, with the codec value it carries, when no factory is
    /// registered for that codec; a factory error and every other dispatch
    /// error propagate unchanged.
    pub fn build(self) -> Result<Box<dyn StatementView + 'mp>, Error> {
        match dispatch_statement_view(self.mp) {
            Ok(view) => Ok(view),
            Err(Error::Multiproof(MultiproofError::UnsupportedProofCodec(codec))) => {
                match self.local.as_ref().and_then(|f| f.get(&codec)) {
                    Some(factory) => factory(self.mp),
                    None => Err(Error::Multiproof(MultiproofError::UnsupportedProofCodec(
                        codec,
                    ))),
                }
            }
            Err(err) => Err(err),
        }
    }
}
