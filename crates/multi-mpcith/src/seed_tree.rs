// SPDX-License-Identifier: Apache-2.0

//! GGM seed trees over padded complete binary trees.
//!
//! The engine derives pseudorandom seeds in binary trees with two
//! purposes: the instance tree expands the secret root into one seed per
//! Fiat-Shamir repetition, and each repetition expands its instance seed
//! into one tape seed per party. Trees are padded complete trees of
//! `2^d` leaf slots with breadth-first node indexing: the root is node
//! `0`, and node `u`'s children are nodes `2u+1` and `2u+2`. A child
//! seed derives from its parent seed and its absolute child index under
//! the tree's purpose tag, so a revealed parent reveals its whole
//! subtree.
//!
//! The opening of a hidden leaf set is the depth-first, left-to-right
//! list of nodes whose subtree hides no real leaf while the parent's
//! subtree hides at least one. Reconstruction replays exactly that walk,
//! consumes one opening per required node, and assigns seeds only for
//! real, non-hidden leaves. A shorter, longer, reordered, or misplaced
//! opening list fails, and no hidden leaf seed is ever derived, because
//! hidden subtrees are never expanded.

use crate::error::Error;
use crate::hash;

/// one opening entry: absolute node index and its seed
pub type NodeSeed = (u32, [u8; hash::DIGEST_LEN]);

/// a hidden leaf value as a leaf position
///
/// The floor is unreachable for engine leaf counts and keeps 16-bit
/// targets safe.
fn leaf_position(h: u32) -> usize {
    usize::try_from(u64::from(h)).unwrap_or(usize::MAX)
}

/// breadth-first position of a node within its level
///
/// The absolute index of level `level`'s first node is `2^level - 1`, so
/// the position is the absolute index minus that offset.
fn level_pos(index: u32, level: u32) -> usize {
    let offset = (1u64 << level).saturating_sub(1);
    usize::try_from(u64::from(index))
        .unwrap_or(usize::MAX)
        .saturating_sub(usize::try_from(offset).unwrap_or(usize::MAX))
}

/// depth of the padded complete tree over `leaves` leaf slots
///
/// # Panics
///
/// Panics when `leaves` is zero, which every caller rejects first.
#[must_use]
pub const fn leaf_depth(leaves: usize) -> u32 {
    let m = leaves - 1;
    m.bit_width()
}

/// absolute breadth-first index of the node at `pos` on `level`
fn node_abs(pos: usize, level: u32) -> u32 {
    let first = (1u64 << level) - 1;
    u32::try_from(first + u64::try_from(pos).unwrap_or(u64::MAX)).unwrap_or(u32::MAX)
}

/// span of leaf slots covered by one node on `level`
const fn node_span(level: u32, depth: u32) -> usize {
    1usize << (depth - level)
}

/// first real leaf slot covered by the node at `pos` on `level`
///
/// Values above the leaf count mean the covered range is pure padding.
const fn node_start(pos: usize, level: u32, depth: u32) -> usize {
    pos.saturating_mul(node_span(level, depth))
}

/// child seed of `parent` under its absolute child index
///
/// # Errors
///
/// Returns [`Error::Multihash`] when the underlying builder fails.
pub fn child_seed(
    domain: u8,
    parent: &[u8; hash::DIGEST_LEN],
    child_index: u32,
) -> Result<[u8; hash::DIGEST_LEN], Error> {
    hash::fs_digest(domain, &[parent.as_ref(), &child_index.to_le_bytes()])
}

/// the hidden set as a sorted, deduplicated slice over valid leaf slots
fn hidden_sorted(hidden: &[u32], leaves: usize) -> Result<Vec<u32>, Error> {
    let mut sorted: Vec<u32> = hidden.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    for &h in &sorted {
        if leaf_position(h) >= leaves {
            return Err(Error::InvalidParams("a hidden leaf lies outside the tree"));
        }
    }
    Ok(sorted)
}

/// does the covered leaf range contain a hidden leaf
fn hides_hidden(start: usize, span: usize, leaves: usize, hidden: &[u32]) -> bool {
    let end = start.saturating_add(span).min(leaves);
    if start >= end {
        return false;
    }
    let first = hidden.partition_point(|&h| leaf_position(h) < start);
    first < hidden.len() && leaf_position(hidden[first]) < end
}

/// derive the leaf seeds of a padded complete tree
///
/// Only subtrees covering at least one real leaf are derived; padding
/// slots are never expanded.
///
/// # Errors
///
/// Returns [`Error::InvalidParams`] for a zero leaf count and
/// [`Error::Multihash`] when the builder fails.
pub fn expand_leaves(
    domain: u8,
    root: &[u8; hash::DIGEST_LEN],
    leaves: usize,
) -> Result<Vec<[u8; hash::DIGEST_LEN]>, Error> {
    if leaves == 0 {
        return Err(Error::InvalidParams("a seed tree needs at least one leaf"));
    }
    let depth = leaf_depth(leaves);
    let mut frontier: Vec<(usize, [u8; hash::DIGEST_LEN])> = vec![(0, *root)];
    for level in 0..depth {
        let mut next: Vec<(usize, [u8; hash::DIGEST_LEN])> = Vec::new();
        for &(pos, seed) in &frontier {
            for k in 0..2usize {
                let child_pos = pos.saturating_mul(2).saturating_add(k);
                let child_start = node_start(child_pos, level + 1, depth);
                if child_start >= leaves {
                    continue;
                }
                let seed = child_seed(domain, &seed, node_abs(child_pos, level + 1))?;
                next.push((child_pos, seed));
            }
        }
        frontier = next;
    }
    Ok(frontier.into_iter().map(|(_, seed)| seed).collect())
}

/// compute the opening of a hidden leaf set
///
/// ## Emission rule
///
/// A node enters the opening when its subtree covers at least one real
/// leaf, hides none of them, and its parent's subtree hides at least
/// one. The root emits only when nothing is hidden. Hidden leaves emit
/// nothing and are never expanded.
///
/// # Errors
///
/// Returns [`Error::InvalidParams`] for a zero leaf count or a hidden
/// leaf outside the tree, and [`Error::Multihash`] when the builder
/// fails.
pub fn opening(
    domain: u8,
    root: &[u8; hash::DIGEST_LEN],
    leaves: usize,
    hidden: &[u32],
) -> Result<Vec<NodeSeed>, Error> {
    if leaves == 0 {
        return Err(Error::InvalidParams("a seed tree needs at least one leaf"));
    }
    let hidden = hidden_sorted(hidden, leaves)?;
    let mut ctx = OpenCtx {
        domain,
        leaves,
        depth: leaf_depth(leaves),
        hidden: &hidden,
        out: Vec::new(),
    };
    ctx.emit(0, 0, *root)?;
    Ok(ctx.out)
}

struct OpenCtx<'a> {
    domain: u8,
    leaves: usize,
    depth: u32,
    hidden: &'a [u32],
    out: Vec<NodeSeed>,
}

impl OpenCtx<'_> {
    fn emit(&mut self, index: u32, level: u32, seed: [u8; hash::DIGEST_LEN]) -> Result<(), Error> {
        let pos = level_pos(index, level);
        let start = node_start(pos, level, self.depth);
        if start >= self.leaves {
            return Ok(());
        }
        let span = node_span(level, self.depth);
        if !hides_hidden(start, span, self.leaves, self.hidden) {
            self.out.push((index, seed));
            return Ok(());
        }
        if level == self.depth {
            return Ok(());
        }
        let left = child_seed(
            self.domain,
            &seed,
            index.saturating_mul(2).saturating_add(1),
        )?;
        self.emit(index.saturating_mul(2).saturating_add(1), level + 1, left)?;
        let right = child_seed(
            self.domain,
            &seed,
            index.saturating_mul(2).saturating_add(2),
        )?;
        self.emit(index.saturating_mul(2).saturating_add(2), level + 1, right)?;
        Ok(())
    }
}

/// reconstruct leaf seeds through an opening, hidden leaves excluded
///
/// The function replays the emission walk of [`opening`] without seeds:
/// every required node must appear in the opening list at its exact
/// position, the list must end exactly there, and every real non-hidden
/// leaf under a revealed node receives its derived seed. Hidden leaves
/// stay absent.
///
/// # Errors
///
/// Returns [`Error::InvalidParams`] for a zero leaf count or a hidden
/// leaf outside the tree, [`Error::OpeningMismatch`] when the opening
/// does not equal the deterministic structure, and [`Error::Multihash`]
/// when the builder fails.
pub fn reconstruct(
    domain: u8,
    leaves: usize,
    hidden: &[u32],
    openings: &[NodeSeed],
) -> Result<Vec<Option<[u8; hash::DIGEST_LEN]>>, Error> {
    if leaves == 0 {
        return Err(Error::InvalidParams("a seed tree needs at least one leaf"));
    }
    let hidden = hidden_sorted(hidden, leaves)?;
    let mut ctx = RecCtx {
        domain,
        leaves,
        depth: leaf_depth(leaves),
        hidden: &hidden,
        openings,
        cursor: 0,
        out: vec![None; leaves],
    };
    ctx.walk(0, 0)?;
    if ctx.cursor != openings.len() {
        return Err(Error::OpeningMismatch("opening has superfluous nodes"));
    }
    Ok(ctx.out)
}

struct RecCtx<'a> {
    domain: u8,
    leaves: usize,
    depth: u32,
    hidden: &'a [u32],
    openings: &'a [NodeSeed],
    cursor: usize,
    out: Vec<Option<[u8; hash::DIGEST_LEN]>>,
}

impl RecCtx<'_> {
    fn walk(&mut self, index: u32, level: u32) -> Result<(), Error> {
        let pos = level_pos(index, level);
        let start = node_start(pos, level, self.depth);
        if start >= self.leaves {
            return Ok(());
        }
        let span = node_span(level, self.depth);
        if !hides_hidden(start, span, self.leaves, self.hidden) {
            let expected = self
                .openings
                .get(self.cursor)
                .ok_or(Error::OpeningMismatch(
                    "opening ends before the required nodes",
                ))?;
            if expected.0 != index {
                return Err(Error::OpeningMismatch(
                    "opening node does not match the required tree position",
                ));
            }
            self.cursor += 1;
            self.assign(expected.1, pos, level);
            return Ok(());
        }
        if level == self.depth {
            return Ok(());
        }
        self.walk(index.saturating_mul(2).saturating_add(1), level + 1)?;
        self.walk(index.saturating_mul(2).saturating_add(2), level + 1)?;
        Ok(())
    }

    /// assign every real leaf beneath a revealed node its derived seed
    fn assign(&mut self, seed: [u8; hash::DIGEST_LEN], pos: usize, level: u32) {
        if level == self.depth {
            self.out[pos] = Some(seed);
            return;
        }
        for k in 0..2usize {
            let child_pos = pos.saturating_mul(2).saturating_add(k);
            let child_start = node_start(child_pos, level + 1, self.depth);
            if child_start >= self.leaves {
                continue;
            }
            let child_index = node_abs(child_pos, level + 1);
            let Ok(child_seed_val) = child_seed(self.domain, &seed, child_index) else {
                // a derivation failure here leaves the subtree leaves
                // absent, and the engine rejects any absent leaf it needs
                continue;
            };
            self.assign(child_seed_val, child_pos, level + 1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{expand_leaves, leaf_depth, opening, reconstruct};
    use crate::hash;

    const TEST_DOMAIN: u8 = hash::TAG_TREE_PARTY;

    fn test_root() -> [u8; hash::DIGEST_LEN] {
        hash::fs_digest(hash::TAG_FS_ROOT, &[b"seed-tree-tests"]).expect("test root derives")
    }

    #[test]
    fn test_leaf_depth_boundaries() {
        assert_eq!(leaf_depth(1), 0);
        assert_eq!(leaf_depth(2), 1);
        assert_eq!(leaf_depth(3), 2);
        assert_eq!(leaf_depth(4), 2);
        assert_eq!(leaf_depth(5), 3);
        assert_eq!(leaf_depth(250), 8);
    }

    #[test]
    fn test_expand_leaves_count_and_distinctness() {
        let root = test_root();
        for leaves in [1usize, 2, 3, 5, 16, 17, 250] {
            let seeds = expand_leaves(TEST_DOMAIN, &root, leaves).expect("expansion derives");
            assert_eq!(seeds.len(), leaves);
            let mut distinct = seeds;
            distinct.sort_unstable();
            distinct.dedup();
            assert_eq!(
                distinct.len(),
                leaves,
                "leaf seeds of {leaves} leaves repeat"
            );
        }
        assert!(expand_leaves(TEST_DOMAIN, &root, 0).is_err());
    }

    /// reconstruction matches the direct expansion away from the hidden
    /// leaves, for every single hidden leaf of several tree sizes
    #[test]
    fn test_single_hidden_round_trip_matches_expansion() {
        let root = test_root();
        for leaves in [2usize, 3, 5, 16, 17, 33, 64] {
            let direct = expand_leaves(TEST_DOMAIN, &root, leaves).expect("expansion derives");
            for hidden_leaf in 0..leaves {
                let hidden = vec![u32::try_from(hidden_leaf).expect("leaf fits u32")];
                let revealed =
                    opening(TEST_DOMAIN, &root, leaves, &hidden).expect("opening computes");
                let seeds = reconstruct(TEST_DOMAIN, leaves, &hidden, &revealed)
                    .expect("reconstruction succeeds");
                assert_eq!(seeds.len(), leaves);
                for (position, seed) in seeds.iter().enumerate() {
                    if position == hidden_leaf {
                        assert!(seed.is_none(), "hidden leaf {hidden_leaf} stayed derived");
                    } else {
                        assert_eq!(seed.expect("seed present"), direct[position]);
                    }
                }
            }
        }
    }

    #[test]
    fn test_scattered_hidden_set_round_trip() {
        let root = test_root();
        let leaves = 64usize;
        let hidden: Vec<u32> = vec![1, 5, 17, 32, 33, 63];
        let revealed = opening(TEST_DOMAIN, &root, leaves, &hidden).expect("opening computes");
        let seeds = reconstruct(TEST_DOMAIN, leaves, &hidden, &revealed).expect("reconstructs");
        let direct = expand_leaves(TEST_DOMAIN, &root, leaves).expect("expansion derives");
        for (position, seed) in seeds.iter().enumerate() {
            let position_u32 = u32::try_from(position).expect("leaf fits u32");
            if hidden.contains(&position_u32) {
                assert!(seed.is_none());
            } else {
                assert_eq!(seed.expect("seed present"), direct[position]);
            }
        }
    }

    #[test]
    fn test_nothing_hidden_reveals_root_only() {
        let root = test_root();
        let revealed = opening(TEST_DOMAIN, &root, 16, &[]).expect("opening computes");
        assert_eq!(revealed.len(), 1, "an unhidden tree reveals the root alone");
        assert_eq!(revealed[0].0, 0);
        let seeds = reconstruct(TEST_DOMAIN, 16, &[], &revealed).expect("reconstructs");
        let direct = expand_leaves(TEST_DOMAIN, &root, 16).expect("expansion derives");
        for (position, seed) in seeds.iter().enumerate() {
            assert_eq!(seed.expect("seed present"), direct[position]);
        }
    }

    #[test]
    fn test_every_leaf_hidden_emits_nothing() {
        let root = test_root();
        let leaves = 8usize;
        let hidden: Vec<u32> = (0..leaves)
            .map(|p| u32::try_from(p).expect("leaf fits u32"))
            .collect();
        let revealed = opening(TEST_DOMAIN, &root, leaves, &hidden).expect("opening computes");
        assert_eq!(revealed.len(), 0, "a fully hidden tree emits nothing");
        let seeds = reconstruct(TEST_DOMAIN, leaves, &hidden, &revealed).expect("reconstructs");
        assert!(seeds.iter().all(Option::is_none));
    }

    #[test]
    fn test_opening_structure_corruption_rejects() {
        let root = test_root();
        let leaves = 16usize;
        let hidden = vec![3u32, 10];
        let revealed = opening(TEST_DOMAIN, &root, leaves, &hidden).expect("opening computes");
        assert!(revealed.len() > 1, "two hidden leaves need several nodes");
        // reordered openings fail
        let mut reversed_list = revealed.clone();
        reversed_list.reverse();
        assert!(reconstruct(TEST_DOMAIN, leaves, &hidden, &reversed_list).is_err());
        // a dropped node fails
        assert!(
            reconstruct(
                TEST_DOMAIN,
                leaves,
                &hidden,
                &revealed[..revealed.len() - 1]
            )
            .is_err()
        );
        // an extra node fails
        let mut extended = revealed.clone();
        extended.push((u32::MAX, [7u8; hash::DIGEST_LEN]));
        assert!(reconstruct(TEST_DOMAIN, leaves, &hidden, &extended).is_err());
        // a forged index fails
        let mut forged = revealed.clone();
        forged[0].0 = 999_999;
        assert!(reconstruct(TEST_DOMAIN, leaves, &hidden, &forged).is_err());
        // a duplicated node fails
        let mut duplicated = revealed.clone();
        duplicated.insert(0, revealed[0]);
        assert!(reconstruct(TEST_DOMAIN, leaves, &hidden, &duplicated).is_err());
    }

    #[test]
    fn test_hidden_leaf_outside_tree_rejects() {
        let root = test_root();
        assert!(opening(TEST_DOMAIN, &root, 8, &[8]).is_err());
        assert!(reconstruct(TEST_DOMAIN, 8, &[8], &[]).is_err());
    }
}
