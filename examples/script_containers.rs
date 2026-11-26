// SPDX-License-Identifier: Apache-2.0

//! Print the four committed canonical script artifacts through the typed
//! handles of the component module.
//!
//! For each artifact the example wraps the committed component bytes in the
//! artifact's role's script container — the prover script sigil 0xd04000 or
//! the verifier script sigil 0xd04002 in front of the wrapped wasm
//! component bytes — and decodes the container back from its wire form.
//! The example runs no wasm runtime: a script container validates its
//! sigil and framing only, and the artifact's identity is its pinned
//! digest, which the build script computed over the committed bytes.

use std::fmt::Write as _;

use multi_proof::{
    CANONICAL_SCRIPTS, ProverScript, ScriptArtifact, ScriptKind, ScriptRole, VerifierScript,
};

/// the name of one canonical artifact, as the component crate names it
const fn artifact_name(artifact: &ScriptArtifact) -> &'static str {
    match (artifact.role, artifact.kind) {
        (ScriptRole::Prover, ScriptKind::Authorization) => "for-great-justice",
        (ScriptRole::Verifier, ScriptKind::Authorization) => "move-every-zig",
        (ScriptRole::Prover, ScriptKind::ProofOfPossession) => "all-your-base",
        (ScriptRole::Verifier, ScriptKind::ProofOfPossession) => "are-belong-to-us",
    }
}

/// the lowercase hex form of some bytes
fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        write!(out, "{b:02x}").unwrap();
    }
    out
}

/// wrap one artifact's component bytes in its role's script container and
/// decode the container back from its wire form
///
/// The prover containers decode through [`ProverScript`] and the verifier
/// containers through [`VerifierScript`]; the decoded bytes must equal the
/// committed bytes byte for byte.
fn decode_container(artifact: &ScriptArtifact) -> Vec<u8> {
    match artifact.role {
        ScriptRole::Prover => {
            let wire: Vec<u8> = ProverScript::from(artifact.bytes.to_vec()).into();
            let decoded =
                ProverScript::try_from(wire.as_slice()).expect("the prover script container wraps");
            decoded.bytes
        }
        ScriptRole::Verifier => {
            let wire: Vec<u8> = VerifierScript::from(artifact.bytes.to_vec()).into();
            let decoded = VerifierScript::try_from(wire.as_slice())
                .expect("the verifier script container wraps");
            decoded.bytes
        }
    }
}

fn main() {
    println!("the canonical script artifacts:");
    for artifact in &CANONICAL_SCRIPTS {
        // the wire form round-trips: the sigil in front, the committed
        // component bytes behind it, byte for byte
        let decoded = decode_container(artifact);
        assert_eq!(
            decoded, artifact.bytes,
            "the decoded container carries the committed bytes"
        );
        let sigil = u64::from(artifact.role.sigil());
        println!(
            "  {}: role {:?}, kind {:?}, sigil 0x{sigil:04x}, digest 0x{}, {} wrapped bytes",
            artifact_name(artifact),
            artifact.role,
            artifact.kind,
            hex(&artifact.digest()),
            artifact.bytes.len()
        );
    }
}
