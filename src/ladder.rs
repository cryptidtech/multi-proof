// SPDX-License-Identifier: Apache-2.0

//! The winner rules of competing evidence
//!
//! Competing evidence objects resolve to exactly one winner. The comparison
//! orders only evidence facts — the declared check position, the governing
//! lock script key path, the registry's scheme class, the declared public
//! key, and the consumed one-time state position — and every rung either
//! separates the competitors or falls through to the next rung. No rung
//! compares content identifiers, and no rung compares the entries' own
//! content.
//!
//! The rungs, in order:
//!
//! 1. the lower declared check position wins: it is the check count the
//!    competitor's dominant run consumed, the position of the check that
//!    succeeded inside the governing declaration's order;
//! 2. the governing lock script key path closer to the root `"/"` branch
//!    wins: the path with fewer key-path segments;
//! 3. the evidence whose codec the scheme-suite registry classifies
//!    [`SchemeClass::Threshold`] wins over evidence classified
//!    [`SchemeClass::SingleSigner`];
//! 4. the evidence declaring the canonically lower declared public key
//!    wins: the declared key the statement carries, byte-wise;
//! 5. the evidence that consumed the later one-time state position wins.
//!
//! The rungs terminate for every input: when every rung ties, the earlier
//! candidate wins, so two competitors that carry equal evidence facts are
//! one entry, not a rivalry.
//!
//! A one-time reuse rejects before the rungs compare anything: a candidate
//! whose declared key already carries its consumed one-time state position
//! in the site's record is a reuse and drops out of the selection. When
//! every candidate drops out, no winner exists. The site keeps the consumed
//! positions in its [`SignStateGuard`] record, one record per declared key,
//! so the selection reads the reuse state the verification itself writes.

use crate::error::MultiproofError;
use crate::registry::SchemeClass;
use crate::verifier::SignStateGuard;

/// one competitor's evidence facts the winner rules compare
///
/// Every field is a fact the rungs read directly. The declared key is the
/// canonical `Multikey` wire bytes the evidence's claims carry, and the
/// site records one-time state positions against the same bytes. The
/// one-time state position is the consumed datum of a one-time-classified
/// codec; evidence of a reusable codec carries none.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    /// the declared check position: the check count the competitor's
    /// dominant run consumed
    pub check_position: u64,
    /// the governing lock script's key path
    pub lock_path: String,
    /// the scheme class the registry classifies the evidence's codec into
    pub scheme_class: SchemeClass,
    /// the canonical declared public key bytes the evidence's claims carry
    pub declared_key: Vec<u8>,
    /// the consumed one-time state position, when the evidence's codec is
    /// one-time
    pub state_position: Option<u64>,
}

/// the number of key-path segments a key path carries
///
/// The root path `"/"` carries no segments, `"/delegated/"` carries one,
/// and `"/delegated/walker/"` carries two. The rung that compares paths
/// treats the shallower path as the one closer to the root branch; two
/// paths of equal depth tie and the comparison falls through.
fn path_depth(path: &str) -> usize {
    path.split('/')
        .filter(|segment| !segment.is_empty())
        .count()
}

/// whether one candidate's one-time state position is later than another's
///
/// A candidate with a consumed position is later than one without, and two
/// candidates both without a position tie. A governing declaration admits
/// one-time-classified codecs only, so in the ladder's governed use both
/// competitors carry a position and the `None` arms never rank anything;
/// treating no consumption as the earliest position keeps the comparison
/// total and fails closed for an ungoverned caller.
fn later_position(a: Option<u64>, b: Option<u64>) -> bool {
    match (a, b) {
        (Some(x), Some(y)) => x > y,
        (Some(_), None) => true,
        _ => false,
    }
}

/// whether a candidate outranks the best competitor so far
///
/// The rungs compare in order and stop at the first separating rung; a
/// candidate that ties every rung does not outrank the incumbent, which
/// keeps the earlier candidate the winner.
fn outranks(candidate: &Candidate, incumbent: &Candidate) -> bool {
    if candidate.check_position != incumbent.check_position {
        return candidate.check_position < incumbent.check_position;
    }
    let candidate_depth = path_depth(&candidate.lock_path);
    let incumbent_depth = path_depth(&incumbent.lock_path);
    if candidate_depth != incumbent_depth {
        return candidate_depth < incumbent_depth;
    }
    if candidate.scheme_class != incumbent.scheme_class {
        return candidate.scheme_class == SchemeClass::Threshold;
    }
    if candidate.declared_key != incumbent.declared_key {
        return candidate.declared_key < incumbent.declared_key;
    }
    later_position(candidate.state_position, incumbent.state_position)
}

/// select the one winner over the competing candidates
///
/// The selection applies the reuse rejection first: a candidate whose
/// declared key already carries its consumed one-time state position in the
/// site's record drops out before any rung compares anything. The rungs
/// then reduce the remaining candidates in input order, and the reduction
/// terminates: the earlier candidate wins every full tie.
///
/// # Errors
///
/// Reports [`MultiproofError::LadderExhausted`] when no candidate remains:
/// the input carries no candidate, or every candidate is a reuse against
/// the site's record.
pub fn select_winner<'a>(
    candidates: &'a [Candidate],
    consumed: &SignStateGuard,
) -> Result<&'a Candidate, MultiproofError> {
    let mut winner: Option<&Candidate> = None;
    for candidate in candidates {
        if let Some(position) = candidate.state_position
            && consumed.consumed_position(&candidate.declared_key, position)
        {
            continue;
        }
        match winner {
            None => winner = Some(candidate),
            Some(incumbent) => {
                if outranks(candidate, incumbent) {
                    winner = Some(candidate);
                }
            }
        }
    }
    winner.ok_or(MultiproofError::LadderExhausted)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// one candidate over the ladder's fact values
    fn candidate(
        check_position: u64,
        lock_path: &str,
        scheme_class: SchemeClass,
        declared_key: &[u8],
        state_position: Option<u64>,
    ) -> Candidate {
        Candidate {
            check_position,
            lock_path: lock_path.to_string(),
            scheme_class,
            declared_key: declared_key.to_vec(),
            state_position,
        }
    }

    #[test]
    fn test_lower_check_position_wins() {
        let guard = SignStateGuard::new();
        let candidates = [
            candidate(2, "/", SchemeClass::SingleSigner, &[9u8; 32], Some(7)),
            candidate(
                1,
                "/delegated/",
                SchemeClass::SingleSigner,
                &[0u8; 32],
                None,
            ),
        ];
        let winner = select_winner(&candidates, &guard).unwrap();
        assert_eq!(winner.check_position, 1);
    }

    #[test]
    fn test_shallower_lock_path_wins() {
        let guard = SignStateGuard::new();
        let candidates = [
            candidate(
                1,
                "/delegated/walker/",
                SchemeClass::SingleSigner,
                &[9u8; 32],
                None,
            ),
            candidate(
                1,
                "/delegated/",
                SchemeClass::SingleSigner,
                &[0u8; 32],
                Some(3),
            ),
        ];
        let winner = select_winner(&candidates, &guard).unwrap();
        assert_eq!(winner.lock_path, "/delegated/");
        // the root path outranks every deeper path
        let root_first = [
            candidate(1, "/a/", SchemeClass::SingleSigner, &[9u8; 32], None),
            candidate(1, "/", SchemeClass::SingleSigner, &[0u8; 32], Some(1)),
        ];
        assert_eq!(select_winner(&root_first, &guard).unwrap().lock_path, "/");
        // equal depths tie and the rung falls through
        let equal = [
            candidate(1, "/a/", SchemeClass::SingleSigner, &[9u8; 32], Some(1)),
            candidate(1, "/b/", SchemeClass::SingleSigner, &[0u8; 32], None),
        ];
        assert_eq!(
            select_winner(&equal, &guard).unwrap().declared_key,
            [0u8; 32]
        );
    }

    #[test]
    fn test_threshold_class_outranks_single_signer() {
        let guard = SignStateGuard::new();
        let candidates = [
            candidate(1, "/", SchemeClass::SingleSigner, &[0u8; 32], Some(9)),
            candidate(1, "/", SchemeClass::Threshold, &[9u8; 32], None),
        ];
        let winner = select_winner(&candidates, &guard).unwrap();
        assert_eq!(winner.scheme_class, SchemeClass::Threshold);
    }

    #[test]
    fn test_canonically_lower_declared_key_wins() {
        let guard = SignStateGuard::new();
        let candidates = [
            candidate(1, "/", SchemeClass::SingleSigner, &[0x80u8; 32], None),
            candidate(1, "/", SchemeClass::SingleSigner, &[0x10u8; 32], Some(1)),
        ];
        let winner = select_winner(&candidates, &guard).unwrap();
        assert_eq!(winner.declared_key, [0x10u8; 32]);
    }

    #[test]
    fn test_later_one_time_position_wins() {
        let guard = SignStateGuard::new();
        let candidates = [
            candidate(1, "/", SchemeClass::SingleSigner, &[7u8; 32], Some(3)),
            candidate(1, "/", SchemeClass::SingleSigner, &[7u8; 32], Some(4)),
        ];
        let winner = select_winner(&candidates, &guard).unwrap();
        assert_eq!(winner.state_position, Some(4));
        // a consumed position is later than no consumption
        let positioned_vs_none = [
            candidate(1, "/", SchemeClass::SingleSigner, &[7u8; 32], None),
            candidate(1, "/", SchemeClass::SingleSigner, &[7u8; 32], Some(2)),
        ];
        assert_eq!(
            select_winner(&positioned_vs_none, &guard)
                .unwrap()
                .state_position,
            Some(2)
        );
    }

    #[test]
    fn test_reuse_rejects_before_the_ladder_compares() {
        let key = [7u8; 32];
        let mut guard = SignStateGuard::new();
        guard.record(key.to_vec(), 1).unwrap();
        // the reuse candidate would win the first rung, but its declared
        // key already carries the consumed position
        let candidates = [
            candidate(0, "/", SchemeClass::SingleSigner, &key, Some(1)),
            candidate(
                5,
                "/delegated/",
                SchemeClass::SingleSigner,
                &[0u8; 32],
                None,
            ),
        ];
        let winner = select_winner(&candidates, &guard).unwrap();
        assert_eq!(winner.declared_key, [0u8; 32]);
        // every candidate a reuse drops out leaves no winner
        let all_reused = [candidate(0, "/", SchemeClass::SingleSigner, &key, Some(1))];
        assert!(matches!(
            select_winner(&all_reused, &guard),
            Err(MultiproofError::LadderExhausted)
        ));
        // an empty input leaves no winner
        assert!(matches!(
            select_winner(&[], &guard),
            Err(MultiproofError::LadderExhausted)
        ));
    }

    #[test]
    fn test_ladder_terminates_on_equal_facts() {
        let guard = SignStateGuard::new();
        let candidates = [
            candidate(1, "/", SchemeClass::Threshold, &[3u8; 32], Some(2)),
            candidate(1, "/", SchemeClass::Threshold, &[3u8; 32], Some(2)),
        ];
        // equal facts are one entry, not a rivalry: the earlier candidate
        // wins, and the selection always terminates with a winner
        let winner = select_winner(&candidates, &guard).unwrap();
        assert!(std::ptr::eq(winner, candidates.as_ptr()));
    }
}
