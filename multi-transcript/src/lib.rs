// SPDX-License-Identifier: Apache-2.0
//! # multi-transcript
//!
//! A Merlin-style absorb-challenge transcript for proof protocols. Statement
//! data is absorbed under domain-separated labels, and every challenge is
//! derived by the verifying party: the API accepts no prover-supplied
//! challenge input.
//!
//! The transcript is not byte-compatible with `merlin::Transcript`. The
//! shared property is the API discipline: domain-separated initialization,
//! labeled absorption, and verifier-derived challenges.
//!
//! Sponge modes: the default mode runs a Keccak-f1600 duplex, and the `fips`
//! feature runs a SHAKE256 duplex, the FIPS 202 approved extendable-output
//! function. A proof built in one mode verifies only in that mode.