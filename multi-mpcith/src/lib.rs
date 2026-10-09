// SPDX-License-Identifier: Apache-2.0
//! # multi-mpcith
//!
//! MPC-in-the-head proof engine for post-quantum key-generation proofs of
//! possession. The crate hosts the KKW18 engine with preprocessing in the
//! Picnic3 line, the GGM seed tree, the circuit trait, and the ML-KEM-768
//! and ML-KEM-1024 key-generation circuits.
//!
//! Engine proofs bind to caller-supplied external Fiat-Shamir inputs: an FS
//! seed and a statement digest. The constructor requires both, and proofs
//! verify only when generated over the same binding inputs.
