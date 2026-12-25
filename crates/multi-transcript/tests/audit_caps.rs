// SPDX-License-Identifier: Apache-2.0

//! P4-B audit-cap probes of the in-memory transcript paths (plan 0005
//! phase 3, MP-06)
//!
//! The wire path enforces the instruction cap; the audit found the
//! in-memory constructors without it. The probes pin the cap through
//! `Transcript::new`: the probe list stays inside the role rules and
//! the stack rules and is above only the instruction cap, so the
//! pre-fix code builds it and the fixed code rejects it.

use multi_transcript::{Instruction, Transcript, TranscriptRole, ValueIndex};

/// the verifier instruction list of the probes: 259 instructions of
/// one push and its pop and one check, inside the role rules, the
/// stack-depth cap, and the static stack shape, above only the
/// instruction cap
fn over_cap_verifier() -> Vec<Instruction> {
    let mut instructions = Vec::new();
    for _ in 0..128 {
        instructions.push(Instruction::Push(ValueIndex::new(0)));
        instructions.push(Instruction::Pop);
    }
    instructions.push(Instruction::Push(ValueIndex::new(0)));
    instructions.push(Instruction::Push(ValueIndex::new(0)));
    instructions.push(Instruction::CheckEqVerify);
    instructions
}

/// the in-memory constructor enforces the same instruction cap the wire
/// path enforces
#[test]
fn transcript_new_enforces_the_instruction_cap() {
    let transcript = Transcript::<Instruction>::new(TranscriptRole::Verifier, over_cap_verifier());
    assert!(transcript.is_err(), "259 instructions reject");
}
