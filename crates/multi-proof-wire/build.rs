// SPDX-License-Identifier: Apache-2.0

//! The build script of `multi-proof-wire`
//!
//! Compiles the BARE schemas of the crate's `schemas` directory into Rust
//! modules in `OUT_DIR`, one module per schema folder and version. The
//! module of `transcript/v1.bare` is `transcript_v1`. The `vbare-compiler`
//! prints its own `cargo:rerun-if-changed` line for the schema directory.

use std::path::Path;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let schemas = Path::new(env!("CARGO_MANIFEST_DIR")).join("schemas");
    vbare_compiler::process_schemas(&schemas)
}
