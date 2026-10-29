// SPDX-License-Identifier: Apache-2.0

//! The proposed-update-event input surface of the uniform pipeline.
//!
//! A proposed update event modifies a key path, publishes a key, and claims
//! the actor identity that performs it. [`UpdateContext`] carries those
//! values next to the position values of the event's pending entry, and it
//! is the one input every binding check consumes: the freshness attribute
//! binds the evidence to the position values, [`check_path`] binds the
//! evidence's claims to the key path, and [`check_key`] binds the evidence's
//! proof-of-possession to the published key.
//!
//! The type mirrors the script surface's `update-position` record of
//! `wit/deps/wacc.wit` field for field: the script caller of an export
//! supplies `update-position`, and the host implementation converts it to
//! this native struct. Representations follow [`PositionContext`]: the CID
//! fields hold [`multi_cid::Cid`] values, and every binding compares their canonical
//! binary encodings, so the canonical encoding of a native null CID is what
//! the null entry binds. No field has a
//! default, and no field is ever blank in a fresh derivation.
//!
//! The event's actor claims ride the `subject` field, next to their use as
//! a freshness input: the actor of the event claims to speak for the
//! subject identity, and the path binding check requires every evidence to
//! name that exact identity under the `subject` attribute. A script cannot
//! substitute any of the record's values — the host composes the published
//! key and path values into the step data they feed, and no transcript step
//! absorbs them separately.
//!
//! The record's `log_vlad` and `update_content` are the two host-owned
//! values the freshness derivation appends in its version 2: the composing
//! host derives both from the pending entry and carries them in its own
//! composed record, and a script-supplied record whose values differ
//! rejects before any check runs (the record guard of
//! [`crate::host::ScriptContext`]).
//!
//! # The binding checks
//!
//! [`check_path`] compares the evidence's claims against the pending entry:
//!
//! - the `subject` attribute is mandatory and must equal the evidence's
//!   subject, so a publication speaks for the subject the event claims;
//! - every position attribute the evidence carries (the six attributes
//!   0x0C to 0x11) must equal the position values of the pending entry;
//!   attributes the evidence does not carry compare not at all;
//! - the `context` attribute is compared when the evidence carries it: it
//!   must equal the key path the pending entry modifies. The statement
//!   rules already require the attribute for the key-publication kind, so
//!   a key publication binds its path here, and an authorization statement
//!   binds nothing else of the path.
//!
//! [`check_key`] compares the evidence's proof-of-possession against the
//! published key:
//!
//! - the authorization kind carries no published-key binding: it passes;
//! - the proof-of-possession kind must carry a `public-key` attribute that
//!   equals the published key byte for byte, and its `key-algorithm`
//!   attribute must name the published key's codec.
//!
//! # Errors
//!
//! Every binding mismatch rejects with a named
//! [`MultiproofError`] variant, and a missing mandatory attribute rejects
//! with [`MultiproofError::MissingPositionAttribute`] or
//! [`MultiproofError::MissingAttribute`] like the other statement rules.
//! Nothing panics: every check is a byte comparison over the decoded
//! evidence and the caller's record.

use crate::error::MultiproofError;
use crate::{AttrId, Error, Multiproof, ProofKind, freshness};
use multi_trait::EncodeInto;
use multi_util::{CodecInfo, Varuint};

/// the proposed-update-event values every binding check consumes
///
/// The fields mirror the script surface's `update-position` record: the
/// position values of the event's pending entry next to the key it
/// publishes and the key path it modifies. The `subject` field carries the
/// event's actor claim: the identity the actor claims to speak for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateContext {
    /// the identity bytes of the log's subject, and the event's actor claim
    pub subject: Vec<u8>,
    /// the entry sequence number
    pub seqno: u64,
    /// the entry's predecessor CID, bound through its canonical binary
    /// encoding
    pub prev_cid: multi_cid::Cid,
    /// the entry's lipmaa link CID, bound through its canonical binary
    /// encoding
    pub lipmaa_cid: multi_cid::Cid,
    /// the log's genesis entry CID, bound through its canonical binary
    /// encoding
    pub log_genesis_cid: multi_cid::Cid,
    /// the entry version
    pub entry_version: u64,
    /// the protocol version
    pub protocol_version: u64,
    /// the key the proposed update event publishes, in its canonical
    /// `Multikey` wire encoding
    pub published_key: Vec<u8>,
    /// the key path the proposed update event modifies
    pub published_path: String,
    /// the canonical bytes of the log's VLAD identifier, host-owned
    ///
    /// The composing host derives the value from the pending entry — the
    /// log's VLAD canonical bytes — and owns it: a script-supplied record
    /// whose bytes differ rejects before any check runs. The freshness
    /// derivation frames the bytes as one of its two appended version-2
    /// inputs.
    pub log_vlad: Vec<u8>,
    /// the proposal content bytes of the pending entry, host-owned
    ///
    /// The composing host derives the value from the pending entry — the
    /// canonical encoding of the entry's `ops`, `locks`, and `unlock`
    /// regions in the entry's binary layout order, with the proofs map
    /// excluded — and owns it the same way. The freshness derivation frames
    /// the bytes as the other appended version-2 input.
    pub update_content: Vec<u8>,
}

impl UpdateContext {
    /// the pending entry's position context
    ///
    /// The freshness derivation reads the position values through
    /// [`freshness::PositionContext`], the record's `log_vlad` and
    /// `update_content` included; the helper reconstructs it from the
    /// record field for field.
    #[must_use]
    pub fn position(&self) -> freshness::PositionContext {
        freshness::PositionContext {
            log_genesis_cid: self.log_genesis_cid.clone(),
            prev_cid: self.prev_cid.clone(),
            seqno: self.seqno,
            lipmaa_cid: self.lipmaa_cid.clone(),
            entry_version: self.entry_version,
            protocol_version: self.protocol_version,
            subject: self.subject.clone(),
            log_vlad: self.log_vlad.clone(),
            update_content: self.update_content.clone(),
        }
    }

    /// the freshness digest the pending entry derives
    ///
    /// The free-function form over the record: see
    /// [`freshness::derive_freshness`].
    ///
    /// # Errors
    ///
    /// Reports the same derivation error
    /// [`freshness::PositionContext::derive_freshness`]
    /// reports.
    pub fn derived_freshness(&self) -> Result<[u8; freshness::FRESHNESS_LEN], Error> {
        self.position().derive_freshness()
    }
}

/// check the path binding of an evidence against a proposed update event
///
/// The evidence's claims bind against the key path the event's pending
/// entry modifies. The `subject` attribute is mandatory and must equal the
/// event's subject; every position attribute the evidence carries must
/// equal the pending entry's position value; the `context` attribute, when
/// the evidence carries it, must equal the event's key path. A path the
/// evidence does not carry compares not at all: the authorization kind
/// carries no context under the statement rules, and it binds only its
/// subject and position attributes.
///
/// Non-canonical attribute encodings fail by comparison: every carried
/// position attribute must equal the canonical encoding of its position
/// value byte for byte, so a value that carries its canonical content in
/// another encoding never binds.
///
/// # Errors
///
/// Reports [`MultiproofError::MissingPositionAttribute`] for evidence that
/// carries no subject attribute, and
/// [`MultiproofError::PositionAttributeMismatch`] and
/// [`MultiproofError::PathBindingMismatch`] for every carried attribute
/// that does not equal its record value.
pub fn check_path(mp: &Multiproof, update: &UpdateContext) -> Result<(), Error> {
    // the subject attribute is mandatory: a publication speaks for the
    // subject identity the event's actor claims
    let subject = mp
        .attributes
        .get(&AttrId::Subject)
        .ok_or(MultiproofError::MissingPositionAttribute(AttrId::Subject))?;
    if subject.as_slice() != update.subject.as_slice() {
        return Err(MultiproofError::PositionAttributeMismatch(AttrId::Subject).into());
    }

    // every carried position attribute must equal the pending entry's
    // position value; an attribute the evidence does not carry compares not
    for id in [
        AttrId::SeqNo,
        AttrId::PrevCid,
        AttrId::LipmaaCid,
        AttrId::GenesisCid,
        AttrId::EntryVersion,
        AttrId::ProtocolVersion,
    ] {
        let Some(value) = mp.attributes.get(&id) else {
            continue;
        };
        if let Some(expected) = position_attribute_bytes(update, id)
            && value.as_slice() != expected.as_slice()
        {
            return Err(MultiproofError::PositionAttributeMismatch(id).into());
        }
    }

    // the context attribute binds the key path when the evidence carries it
    if let Some(context) = mp.attributes.get(&AttrId::Context)
        && context.as_slice() != update.published_path.as_bytes()
    {
        return Err(MultiproofError::PathBindingMismatch.into());
    }
    Ok(())
}

/// the canonical value bytes an evidence position attribute must equal
///
/// `None` for an attribute the check never compares.
fn position_attribute_bytes(update: &UpdateContext, id: AttrId) -> Option<Vec<u8>> {
    match id {
        AttrId::SeqNo => Some(Vec::from(Varuint(update.seqno))),
        AttrId::PrevCid => Some(update.prev_cid.encode_into()),
        AttrId::LipmaaCid => Some(update.lipmaa_cid.encode_into()),
        AttrId::GenesisCid => Some(update.log_genesis_cid.encode_into()),
        AttrId::EntryVersion => Some(Vec::from(Varuint(update.entry_version))),
        AttrId::ProtocolVersion => Some(Vec::from(Varuint(update.protocol_version))),
        _ => None,
    }
}

/// check the key binding of an evidence against a proposed update event
///
/// The evidence's proof-of-possession binds against the key the event
/// publishes. The authorization kind carries no published-key binding and
/// passes; the proof-of-possession kind must carry a `public-key` attribute
/// equal to the published key byte for byte, and its `key-algorithm`
/// attribute must name the published key's codec. The codec is read from
/// the first varint of the published key, and the canonical comparison of
/// the statement's own rules makes a non-canonical encoding reject
/// closed.
///
/// # Errors
///
/// Reports [`MultiproofError::InvalidPublishedKey`] when the published key
/// carries no parseable codec, [`MultiproofError::KeyBindingMismatch`] when
/// the evidence's public key differs from the published key, and
/// [`MultiproofError::MissingAttribute`] and
/// [`MultiproofError::KeyAlgorithmMismatch`] for the attribute rules of a
/// proof-of-possession evidence.
pub fn check_key(mp: &Multiproof, update: &UpdateContext) -> Result<(), Error> {
    // the authorization kind binds through the event's subject and, when
    // the evidence carries a context, through its path; no key attribute
    // of the authorization role compares
    if mp.kind()? == ProofKind::Authorization {
        return Ok(());
    }

    // the published key's codec must parse: the key binds a scheme suite
    // the codec names, and a record of no key encodings fails closed
    let published = multi_key::Multikey::try_from(update.published_key.as_slice())
        .map_err(|_| MultiproofError::InvalidPublishedKey)?;
    let published_codec = published.codec();

    // the evidence's public key must be the published key
    let public_key = mp
        .attributes
        .get(&AttrId::PublicKey)
        .ok_or(MultiproofError::MissingAttribute(AttrId::PublicKey))?;
    if public_key.as_slice() != update.published_key.as_slice() {
        return Err(MultiproofError::KeyBindingMismatch.into());
    }

    // the key-algorithm attribute must name the published key's codec
    let algorithm = mp
        .attributes
        .get(&AttrId::KeyAlgorithm)
        .ok_or(MultiproofError::MissingAttribute(AttrId::KeyAlgorithm))?;
    let algorithm = crate::role::canonical_codec(algorithm)?;
    if algorithm != published_codec {
        return Err(MultiproofError::KeyAlgorithmMismatch {
            key_algorithm: algorithm,
            public_key: published_codec,
        }
        .into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Builder;
    use multi_codec::Codec;
    use multi_hash::Multihash;
    use multi_transcript::TranscriptMode;

    /// a fixed CID over a sha2-256 multihash of the given bytes
    fn fixed_cid(data: &[u8]) -> multi_cid::Cid {
        let mut builder = multi_hash::Builder::new(Codec::Sha2256).unwrap();
        builder.update(data);
        let hash: Multihash = builder.try_build().unwrap();
        multi_cid::cid::Builder::new(Codec::Cidv1)
            .with_target_codec(Codec::MultiproofEvidence)
            .with_hash(&hash)
            .try_build()
            .unwrap()
    }

    /// the fixed update context of the binding-check tests
    fn update() -> UpdateContext {
        UpdateContext {
            subject: b"binding-test-subject".to_vec(),
            seqno: 42,
            prev_cid: fixed_cid(b"previous entry"),
            lipmaa_cid: fixed_cid(b"lipmaa link"),
            log_genesis_cid: fixed_cid(b"genesis entry"),
            entry_version: 1,
            protocol_version: 1,
            published_key: {
                let key = multi_key::Builder::new(Codec::X25519Pub)
                    .with_key_bytes(&[0x0Bu8; 32])
                    .try_build()
                    .unwrap();
                Vec::from(key)
            },
            published_path: "example/published-key-path".to_string(),
            log_vlad: b"binding-unit log vlad".to_vec(),
            update_content: b"binding-unit proposal content".to_vec(),
        }
    }

    /// an authorization-role statement whose subject matches the context
    fn authorization_statement(update: &UpdateContext) -> Multiproof {
        Builder::new(Codec::MlDsa65Msig)
            .with_comment("binding unit statement")
            .with_proof_data(&[0u8; 1])
            .with_proof_role(0)
            .with_subject(&update.subject)
            .with_freshness(&update.derived_freshness().unwrap())
            .with_scheme_suite("ml-dsa-65-v1")
            .with_transcript_mode(TranscriptMode::ACTIVE)
            .try_build()
            .unwrap()
    }

    #[test]
    fn test_check_path_requires_the_subject() {
        let update = update();
        let mp = authorization_statement(&update);
        check_path(&mp, &update).unwrap();

        // an evidence without a subject attribute rejects with the
        // named missing-position error
        let mut missing = mp.clone();
        missing.attributes.remove(&AttrId::Subject);
        let err = check_path(&missing, &update).unwrap_err();
        assert!(matches!(
            err,
            Error::Multiproof(MultiproofError::MissingPositionAttribute(AttrId::Subject))
        ));
    }

    #[test]
    fn test_check_path_rejects_a_foreign_subject() {
        let update = update();
        let mp = authorization_statement(&update);
        let mut foreign = mp.clone();
        foreign
            .attributes
            .insert(AttrId::Subject, b"another-subject".to_vec());
        let err = check_path(&foreign, &update).unwrap_err();
        assert!(matches!(
            err,
            Error::Multiproof(MultiproofError::PositionAttributeMismatch(AttrId::Subject))
        ));
    }

    #[test]
    fn test_check_path_compares_carried_position_attributes_only() {
        let update = update();
        let mp = authorization_statement(&update);
        // an evidence with no position attributes binds the subject alone
        check_path(&mp, &update).unwrap();

        // each carried position attribute must equal the record value
        let mut carried = mp.clone();
        carried.attributes.insert(AttrId::SeqNo, {
            let mut seq = Vec::from(Varuint(update.seqno));
            seq.push(0);
            seq
        });
        assert!(matches!(
            check_path(&carried, &update).unwrap_err(),
            Error::Multiproof(MultiproofError::PositionAttributeMismatch(AttrId::SeqNo))
        ));

        // a non-canonical encoding of the equal value still binds nothing
        let mut carried = mp.clone();
        carried.attributes.insert(AttrId::SeqNo, vec![0x88, 0x01]);
        assert!(matches!(
            check_path(&carried, &update).unwrap_err(),
            Error::Multiproof(MultiproofError::PositionAttributeMismatch(AttrId::SeqNo))
        ));

        // an equal prev-cid attribute binds
        let mut carried = mp.clone();
        carried
            .attributes
            .insert(AttrId::PrevCid, update.prev_cid.encode_into());
        check_path(&carried, &update).unwrap();

        // a foreign genesis cid rejects
        let mut carried = mp.clone();
        carried
            .attributes
            .insert(AttrId::GenesisCid, Vec::from(Varuint(0xd0_4001u64)));
        assert!(matches!(
            check_path(&carried, &update).unwrap_err(),
            Error::Multiproof(MultiproofError::PositionAttributeMismatch(
                AttrId::GenesisCid
            ))
        ));
    }

    #[test]
    fn test_check_path_compares_the_context_when_carried() {
        let update = update();
        let mp = authorization_statement(&update);
        // an authorization statement carries no context and binds the path
        // not at all
        check_path(&mp, &update).unwrap();

        // a carried context equal to the key path binds
        let mut carried = mp.clone();
        carried
            .attributes
            .insert(AttrId::Context, update.published_path.as_bytes().to_vec());
        check_path(&carried, &update).unwrap();

        // a foreign context rejects with the path-binding error
        let mut carried = mp.clone();
        carried
            .attributes
            .insert(AttrId::Context, b"another/context".to_vec());
        let err = check_path(&carried, &update).unwrap_err();
        assert!(matches!(
            err,
            Error::Multiproof(MultiproofError::PathBindingMismatch)
        ));
    }

    #[test]
    fn test_check_key_bind_the_published_key() {
        let mut update = update();
        // the published key is an x25519 multikey wire; a proof-of-possession
        // statement for the same key binds
        let mp = Builder::new(Codec::XeddsaMsig)
            .with_comment("binding unit statement")
            .with_proof_data(&[0u8; 1])
            .with_proof_role(1)
            .with_key_algorithm(Codec::X25519Pub)
            .with_public_key(&update.published_key)
            .with_context(update.published_path.as_bytes())
            .with_subject(&update.subject)
            .with_freshness(&update.derived_freshness().unwrap())
            .with_scheme_suite("xeddsa-x25519-v1")
            .with_transcript_mode(TranscriptMode::ACTIVE)
            .try_build()
            .unwrap();
        check_key(&mp, &update).unwrap();
        // the position fields of the record feed the same values the
        // statement binds through its freshness attribute
        let claimed: [u8; 32] = mp
            .attributes
            .get(&AttrId::Freshness)
            .cloned()
            .unwrap()
            .try_into()
            .unwrap();
        assert_eq!(update.position().derive_freshness().unwrap(), claimed);

        // a published key of another value rejects the binding
        let other_key = multi_key::Builder::new(Codec::X25519Pub)
            .with_key_bytes(&[0xFFu8; 32])
            .try_build()
            .unwrap();
        update.published_key = Vec::from(other_key);
        assert!(matches!(
            check_key(&mp, &update).unwrap_err(),
            Error::Multiproof(MultiproofError::KeyBindingMismatch)
        ));

        // a record whose published key carries no codec rejects closed
        update.published_key = Vec::new();
        let err = check_key(&mp, &update).unwrap_err();
        assert!(matches!(
            err,
            Error::Multiproof(MultiproofError::InvalidPublishedKey)
        ));

        // a record whose published key never carries the evidence's key
        // rejects the binding before the codec consult
        let other_key = multi_key::Builder::new(Codec::Mlkem768Pub)
            .with_key_bytes(&[0x0Bu8; 1184])
            .try_build()
            .unwrap();
        update.published_key = Vec::from(other_key);
        assert!(matches!(
            check_key(&mp, &update).unwrap_err(),
            Error::Multiproof(MultiproofError::KeyBindingMismatch)
        ));
    }

    #[test]
    fn test_check_key_reports_missing_key_attributes() {
        let update = update();
        let mp = Builder::new(Codec::XeddsaMsig)
            .with_proof_data(&[0u8; 1])
            .with_proof_role(1)
            .with_key_algorithm(Codec::X25519Pub)
            .with_public_key(&update.published_key)
            .with_context(update.published_path.as_bytes())
            .with_subject(&update.subject)
            .with_freshness(&update.derived_freshness().unwrap())
            .with_scheme_suite("xeddsa-x25519-v1")
            .with_transcript_mode(TranscriptMode::ACTIVE)
            .try_build()
            .unwrap();
        // a decoded container always validates, so this case is reachable
        // only through containers assembled outside the statement rules;
        // the check rejects the missing attribute like the other rules
        let mut missing = mp.clone();
        missing.attributes.remove(&AttrId::PublicKey);
        assert!(matches!(
            check_key(&missing, &update).unwrap_err(),
            Error::Multiproof(MultiproofError::MissingAttribute(AttrId::PublicKey))
        ));
        let mut missing = mp.clone();
        missing.attributes.remove(&AttrId::KeyAlgorithm);
        assert!(matches!(
            check_key(&missing, &update).unwrap_err(),
            Error::Multiproof(MultiproofError::MissingAttribute(AttrId::KeyAlgorithm))
        ));
    }

    #[test]
    fn test_check_key_passes_the_authorization_kind() {
        let update = update();
        let mp = authorization_statement(&update);
        check_key(&mp, &update).unwrap();
    }

    #[test]
    fn test_derived_freshness_matches_the_position_helper() {
        let update = update();
        let position = update.position();
        assert_eq!(
            update.derived_freshness().unwrap(),
            position.derive_freshness().unwrap()
        );
        // the actor claim rides the subject of the position
        assert_eq!(position.subject, update.subject);
        // the host-owned version-2 inputs ride the position helper one for
        // one
        assert_eq!(position.log_vlad, update.log_vlad);
        assert_eq!(position.update_content, update.update_content);
    }

    #[test]
    fn test_derived_freshness_binds_the_appended_inputs() {
        // changing only the proposal content moves the record's derived
        // freshness: the two appended inputs are version-2 derivation
        // inputs through the update surface too
        let base = update();
        let mut foreign = base.clone();
        foreign.update_content = b"another proposal content".to_vec();
        assert_ne!(
            base.derived_freshness().unwrap(),
            foreign.derived_freshness().unwrap()
        );
        let mut foreign = base.clone();
        foreign.log_vlad = b"another log vlad".to_vec();
        assert_ne!(
            base.derived_freshness().unwrap(),
            foreign.derived_freshness().unwrap()
        );
        // the position helper reproduces the same divergence
        assert_ne!(
            base.position().derive_freshness().unwrap(),
            foreign.position().derive_freshness().unwrap()
        );
    }
}
