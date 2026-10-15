// SPDX-License-Identifier: Apache-2.0
//! # multi-mpcith
//!
//! MPC-in-the-head proof engine for post-quantum key-generation proofs of
//! possession. The crate hosts the KKW18 engine with preprocessing in the
//! Picnic3 line, the GGM seed tree, and the circuit trait. The ML-KEM-768
//! and ML-KEM-1024 key-generation circuits and their proof suites build
//! on this engine in their own modules.
//!
//! Engine proofs bind to caller-supplied external Fiat-Shamir inputs: an
//! FS seed and a statement digest. The constructor requires both, and
//! proofs verify only when generated over the same binding inputs.
//!
//! Typical use: implement [`Circuit`] for the suite's key-generation
//! circuit, install it with [`Kkw18::new`] over [`KkwParams`], derive the
//! statement bits from the public key, and call `prove` and `verify` with
//! the statement and the binding inputs.
//!
//! The engine checks the statement bits against the simulated output, but
//! it cannot check that the caller's `statement_digest` was derived from
//! the same statement bits: both are caller inputs. The proof suite owns
//! that coupling and must derive both from the same public value, or a
//! proof could bind to a foreign digest while claiming foreign output
//! bits.
//!
//! Until that suite layer exists, this caveat is the only guard the
//! engine offers. An integration that calls [`Kkw18`] directly must
//! derive `statement_digest` from exactly the statement bytes the proof
//! is generated over and must reject digest material whose source it
//! cannot trace to those bytes. The engine export is not a suite API:
//! before the `mpcith` feature is productized, a suite-layer
//! construction API must derive the statement digest internally from the
//! statement bytes, and a cross-boundary test must prove the two values
//! share one source.

mod circuit;
mod engine;
mod error;
mod eval;
mod hash;
mod mpc;
mod params;
mod proof;
pub mod prove;
mod seed_tree;
mod shape;

pub mod ml_kem;
pub use circuit::{Circuit, Gate};
pub use engine::Kkw18;
pub use error::Error;
pub use ml_kem::{
    GateStats, MlKemCircuit, MlKemSuite, SEED_BYTES, circuit_gate_stats, evaluate_keygen,
};
pub use params::KkwParams;
pub use shape::CAP_GATES;
pub use shape::Dims;
