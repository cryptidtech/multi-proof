#![no_main]

use libfuzzer_sys::fuzz_target;
use multi_transcript::{Instruction, Transcript, TranscriptRole};

// MP-14: the strict decode rule of the transcript wire per role. A byte
// string that decodes under a role re-encodes and decodes back to the
// same value under that role; the `rest` slice of the split stays in the
// result because the transcript wire is a prefix form, the enclosing
// container names its own trailing-bytes rule; every rejection is a
// structured `Error`, never a panic.
fuzz_target!(|data: &[u8]| {
    for role in [TranscriptRole::Verifier, TranscriptRole::Prover] {
        if let Ok((transcript, _rest)) = Transcript::<Instruction>::decode(data, role) {
            let wire = transcript.encode();
            let (again, _rest) = Transcript::<Instruction>::decode(&wire, role)
                .expect("a transcript that decoded re-encodes and decodes back");
            assert_eq!(again, transcript);
        }
    }
});
