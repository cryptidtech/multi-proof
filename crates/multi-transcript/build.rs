// SPDX-License-Identifier: Apache-2.0

//! The build script of `multi-transcript`
//!
//! Compiles the BARE schemas of the crate's `schemas/vbare` directory
//! into Rust modules in `OUT_DIR`, one module per schema folder and
//! version. The module of `transcript/v1.bare` is `transcript_v1`. The
//! `vbare-compiler` prints its own `cargo:rerun-if-changed` line for the
//! schema directory.
//!
//! The build runs with the `vbare` feature only: the feature check reads
//! the `CARGO_FEATURE_VBARE` environment variable that cargo sets, and
//! every other build exits before the compiler runs.

use std::path::Path;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::var_os("CARGO_FEATURE_VBARE").is_none() {
        return Ok(());
    }
    let schemas = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("schemas")
        .join("vbare");
    vbare_compiler::process_schemas(&schemas)
}
