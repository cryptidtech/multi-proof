// SPDX-License-Identifier: Apache-2.0
//! FIPS 202 SHAKE-mode properties of the transcript
//!
//! With the `fips` feature the active transcript duplex is the SHAKE256
//! extendable-output function, and `SpongeMode::ACTIVE` names that
//! mode. These tests pin the feature-active properties of the build.
#![cfg(feature = "fips")]

use multi_sponge::SpongeMode;

/// the active transcript mode of a `fips` build is the SHAKE256 duplex
#[test]
fn test_active_mode_is_shake256() {
    assert_eq!(SpongeMode::ACTIVE, SpongeMode::Shake256);
}
