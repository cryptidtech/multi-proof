// SPDX-License-Identifier: Apache-2.0

//! Wire round-trip and rejection matrix of the transcript.

use multi_trait::EncodeInto;
use multi_transcript::Error;
use multi_transcript::{
    Instruction, InstructionSet, MAX_INSTRUCTIONS, MAX_SQUEEZE_LEN, MAX_STACK_DEPTH, MAX_VALUE_LEN,
    ThresholdMinimum, ThresholdSigners, Transcript, TranscriptRole, ValueIndex, check_value_len,
};

/// the tags of the check instructions, tags 10 to 28 and 30
const CHECK_TAGS: [u64; 20] = [
    10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 30,
];

/// the threshold operand pair the tag 26 and 27 tests use
fn threshold_pair() -> (ThresholdMinimum, ThresholdSigners) {
    ThresholdMinimum::pair(2, 3).unwrap()
}

/// the instruction of one tag, with the `push` index from the closure counter
/// and the threshold operand pair of the tags 26 and 27
fn instruction_of(
    tag: u64,
    index: ValueIndex,
    threshold: (ThresholdMinimum, ThresholdSigners),
) -> Instruction {
    match tag {
        0 => Instruction::Push(index),
        1 => Instruction::Pop,
        2 => Instruction::Dup,
        3 => Instruction::Over,
        4 => Instruction::Swap,
        5 => Instruction::Absorb,
        6 => Instruction::Squeeze,
        7 => Instruction::Hash,
        8 => Instruction::Sign,
        9 => Instruction::Encapsulate,
        10 => Instruction::CheckDecapsulate,
        11 => Instruction::CheckDecapsulateVerify,
        12 => Instruction::CheckCombinedSignature,
        13 => Instruction::CheckCombinedSignatureVerify,
        14 => Instruction::CheckDetachedSignature,
        15 => Instruction::CheckDetachedSignatureVerify,
        16 => Instruction::CheckPreimage,
        17 => Instruction::CheckPreimageVerify,
        18 => Instruction::CheckMpcith,
        19 => Instruction::CheckMpcithVerify,
        20 => Instruction::CheckEqVerify,
        21 => Instruction::CheckNeVerify,
        22 => Instruction::CheckRangeVerify,
        23 => Instruction::CheckPrefixVerify,
        24 => Instruction::CheckInSetVerify,
        25 => Instruction::CheckMemberVerify,
        26 => Instruction::CheckThreshold(threshold.0, threshold.1),
        27 => Instruction::CheckThresholdVerify(threshold.0, threshold.1),
        28 => Instruction::CheckGroupThresholdVerify,
        29 => Instruction::ProvePossession,
        30 => Instruction::CheckPossessionVerify,
        _ => panic!("tag outside the table: {tag}"),
    }
}

/// the stack effect of one tag, as `(pops, pushes)`; the threshold tags
/// compute from the signer count `n` of their operand pair
fn effect_of(tag: u64, threshold: (ThresholdMinimum, ThresholdSigners)) -> (usize, usize) {
    let signers = threshold.1.get() as usize;
    match tag {
        0 => (0, 1),
        1 => (1, 0),
        2 => (1, 2),
        3 => (2, 3),
        4 => (2, 2),
        5 | 17 | 20 | 21 | 23 | 24 | 25 => (2, 0),
        6..=9 | 16 | 29 => (2, 1),
        10 | 12 | 14 => (3, 1),
        11 | 13 | 15 | 22 | 30 => (3, 0),
        18 => (4, 1),
        19 => (4, 0),
        26 => (1 + 2 * signers, 1),
        27 => (1 + 2 * signers, 0),
        28 => (5, 0),
        _ => panic!("tag outside the table: {tag}"),
    }
}

/// build a transcript around one candidate instruction so the role rules and
/// the shape check hold: enough pushes satisfy the pop demand of the
/// candidate, the prover closure ends at depth one with a generation
/// instruction, and the verifier closure carries a check instruction. Returns
/// `None` for the instructions the role set rejects.
fn shaped(
    role: TranscriptRole,
    tag: u64,
    threshold: (ThresholdMinimum, ThresholdSigners),
    next: &mut u32,
) -> Option<Transcript> {
    // a instruction outside the instruction set of the role has no transcript
    if matches!(
        (role, tag),
        (TranscriptRole::Verifier, 8 | 9 | 29) | (TranscriptRole::Prover, 10..=28 | 30)
    ) {
        return None;
    }
    let (pops, pushes) = effect_of(tag, threshold);
    let is_check = CHECK_TAGS.contains(&tag);
    let mut instructions = Vec::new();
    let immediate = ValueIndex::new(*next);
    *next += 1;
    for _ in 0..pops {
        instructions.push(Instruction::Push(ValueIndex::new(*next)));
        *next += 1;
    }
    let mut depth = 0usize;
    let generation = matches!(tag, 8 | 9 | 29);
    let skipped = role == TranscriptRole::Verifier && generation;
    if !skipped {
        instructions.push(instruction_of(tag, immediate, threshold));
        depth = pushes;
    }
    // close the transcript under the role rules
    match role {
        TranscriptRole::Prover => {
            if generation {
                // the candidate is the generation instruction and ends at the
                // required depth of one by construction
            } else {
                while depth < 2 {
                    instructions.push(Instruction::Push(ValueIndex::new(*next)));
                    *next += 1;
                    depth += 1;
                }
                // one dup fixes an odd depth, then absorb pairs down to
                // depth two
                if depth % 2 == 1 {
                    instructions.push(Instruction::Dup);
                    depth += 1;
                }
                while depth > 2 {
                    instructions.push(Instruction::Absorb);
                    depth -= 2;
                }
                instructions.push(Instruction::Sign);
            }
        }
        TranscriptRole::Verifier => {
            if !is_check {
                instructions.push(Instruction::Push(ValueIndex::new(*next)));
                *next += 1;
                instructions.push(Instruction::Push(ValueIndex::new(*next)));
                *next += 1;
                instructions.push(Instruction::CheckPreimage);
            }
        }
    }
    Some(Transcript::new(role, instructions).unwrap())
}

/// every instruction of the table round-trips through the wire under both
/// roles it is allowed in: the bare tags encode as one octet, and the
/// threshold tags encode their two canonical varuint operands after the
/// tag
#[test]
fn wire_round_trip_all_instructions() {
    let threshold = threshold_pair();
    for tag in 0u64..=30 {
        let mut next: u32 = 0;
        for role in [TranscriptRole::Verifier, TranscriptRole::Prover] {
            if let Some(transcript) = shaped(role, tag, threshold, &mut next) {
                let bytes = transcript.encode();
                let (decoded, rest) = Transcript::<Instruction>::decode(&bytes, role).unwrap();
                assert_eq!(decoded, transcript, "round trip of tag {tag} as {role}");
                assert_eq!(rest.len(), 0);
            }
        }
    }
}

/// a minimal canonical varuint encoder for hand-crafted wire bytes
fn varuint(mut value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
    }
    out
}

/// the push immediate is the second varuint inside one instruction
#[test]
fn wire_push_framing() {
    let transcript = Transcript::<Instruction>::new(
        TranscriptRole::Verifier,
        vec![
            Instruction::Push(ValueIndex::new(127)),
            Instruction::Push(ValueIndex::new(0)),
            Instruction::Push(ValueIndex::new(1)),
            Instruction::CheckPreimage,
        ],
    )
    .unwrap();
    assert_eq!(
        transcript.encode(),
        varuint(4)
            .into_iter()
            .chain([0, 0x7f, 0, 0, 0, 1, 16])
            .collect::<Vec<u8>>()
    );
    // a non-minimal two-octet encoding of 128 in the push immediate shows
    // through the wire: the prover shape [push(128) push(0) sign] encodes
    // as count, tag, index, tag with the minimal varuints
    let full = Transcript::<Instruction>::new(
        TranscriptRole::Prover,
        vec![
            Instruction::Push(ValueIndex::new(128)),
            Instruction::Push(ValueIndex::new(0)),
            Instruction::Sign,
        ],
    )
    .unwrap();
    assert_eq!(full.encode(), [3, 0, 0x80, 0x01, 0, 0, 8]);
}

/// the decode rejection matrix
#[test]
fn wire_rejections() {
    // empty input truncates
    assert!(matches!(
        Transcript::<Instruction>::decode(&[], TranscriptRole::Verifier).unwrap_err(),
        Error::Truncated
    ));
    // a count with too few instructions truncates
    let bytes = varuint(2).into_iter().chain([1]).collect::<Vec<u8>>();
    assert!(matches!(
        Transcript::<Instruction>::decode(&bytes, TranscriptRole::Verifier).unwrap_err(),
        Error::Truncated
    ));
    // a non-canonical overlong varuint count rejects
    let bytes = [0x81, 0x00];
    assert!(matches!(
        Transcript::<Instruction>::decode(&bytes, TranscriptRole::Verifier).unwrap_err(),
        Error::NonCanonicalVarint
    ));
    // an unknown tag rejects: the tags 31 and up are outside the table
    let bytes = varuint(1).into_iter().chain([31]).collect::<Vec<u8>>();
    assert!(matches!(
        Transcript::<Instruction>::decode(&bytes, TranscriptRole::Verifier).unwrap_err(),
        Error::UnknownInstruction(31)
    ));
    // a tag above 30 inside a multi-octet varuint rejects as well
    let bytes = varuint(1)
        .into_iter()
        .chain(varuint(129))
        .collect::<Vec<u8>>();
    assert!(matches!(
        Transcript::<Instruction>::decode(&bytes, TranscriptRole::Verifier).unwrap_err(),
        Error::UnknownInstruction(129)
    ));
    // a multi-octet tag above the largest two-octet value rejects as well
    let bytes = varuint(1)
        .into_iter()
        .chain(varuint(300))
        .collect::<Vec<u8>>();
    assert!(matches!(
        Transcript::<Instruction>::decode(&bytes, TranscriptRole::Verifier).unwrap_err(),
        Error::UnknownInstruction(300)
    ));
    // a role id outside the table rejects through the role constructor
    assert!(matches!(
        TranscriptRole::from_id(2).unwrap_err(),
        Error::ReservedRole(2)
    ));
}

/// an over-cap instruction count rejects at decode
#[test]
fn wire_count_cap() {
    let mut bytes = varuint((MAX_INSTRUCTIONS + 1) as u64);
    for _ in 0..=MAX_INSTRUCTIONS {
        bytes.extend(1u64.encode_into());
    }
    let err = Transcript::<Instruction>::decode(&bytes, TranscriptRole::Verifier).unwrap_err();
    assert!(matches!(
        err,
        Error::TooManyInstructions { count, .. } if count == MAX_INSTRUCTIONS + 1
    ));
}

/// the caps export their documented values
#[test]
fn wire_caps() {
    assert_eq!(MAX_INSTRUCTIONS, 256);
    assert_eq!(MAX_STACK_DEPTH, 256);
    assert_eq!(MAX_SQUEEZE_LEN, 1024);
    assert_eq!(MAX_VALUE_LEN, 1024 * 1024);
}

/// a value length over the value cap rejects
#[test]
fn wire_value_cap() {
    assert!(check_value_len(MAX_VALUE_LEN).is_ok());
    assert!(matches!(
        check_value_len(MAX_VALUE_LEN + 1).unwrap_err(),
        Error::ValueTooLarge { len: 1_048_577, .. }
    ));
}

/// trailing octets after the transcript stay in the rest slice
#[test]
fn wire_trailing() {
    let transcript = Transcript::<Instruction>::new(
        TranscriptRole::Verifier,
        vec![
            Instruction::Push(ValueIndex::new(0)),
            Instruction::Push(ValueIndex::new(1)),
            Instruction::CheckPreimage,
        ],
    )
    .unwrap();
    let mut bytes = transcript.encode();
    bytes.push(0xff);
    let (decoded, rest) =
        Transcript::<Instruction>::decode(&bytes, TranscriptRole::Verifier).unwrap();
    assert_eq!(decoded, transcript);
    assert_eq!(rest, [0xff]);
}

/// the wire of one verifier transcript of the pushes and one bare-tag
/// check instruction: the count, then each push tag and immediate, then
/// the bare tag
fn bare_tag_frame(tag: u64, pushes: u32) -> Vec<u8> {
    let mut frame = varuint(1 + u64::from(pushes));
    for index in 0..pushes {
        frame.push(0);
        frame.extend(varuint(u64::from(index)));
    }
    frame.extend(varuint(tag));
    frame
}

/// each verify form of the tags 20 to 30 encodes as a bare tag, and the
/// wire round-trips
#[test]
fn wire_new_bare_tags() {
    let threshold = threshold_pair();
    for (tag, pushes) in [
        (20u64, 2u32),
        (21, 2),
        (22, 3),
        (23, 2),
        (24, 2),
        (25, 2),
        (28, 5),
        (30, 3),
    ] {
        let mut instructions = Vec::new();
        for index in 0..pushes {
            instructions.push(Instruction::Push(ValueIndex::new(index)));
        }
        instructions.push(instruction_of(tag, ValueIndex::new(pushes), threshold));
        let transcript =
            Transcript::<Instruction>::new(TranscriptRole::Verifier, instructions).unwrap();
        assert_eq!(
            transcript.encode(),
            bare_tag_frame(tag, pushes),
            "framing of tag {tag}"
        );
        let bytes = transcript.encode();
        let (decoded, rest) =
            Transcript::<Instruction>::decode(&bytes, TranscriptRole::Verifier).unwrap();
        assert_eq!(decoded, transcript);
        assert_eq!(rest.len(), 0);
    }
}

/// the two threshold instructions frame their immediate operand pair of
/// the minimum and the signer count after the tag, as two canonical
/// varuints, and the wire round-trips
#[test]
fn wire_threshold_immediates() {
    let threshold = threshold_pair();
    for tag in [26u64, 27] {
        let mut instructions = Vec::new();
        for index in 0..7u32 {
            instructions.push(Instruction::Push(ValueIndex::new(index)));
        }
        instructions.push(instruction_of(tag, ValueIndex::new(0), threshold));
        let transcript =
            Transcript::<Instruction>::new(TranscriptRole::Verifier, instructions).unwrap();
        let mut wire = varuint(8);
        for index in 0..7u32 {
            wire.push(0);
            wire.extend(varuint(u64::from(index)));
        }
        wire.extend(varuint(tag));
        wire.extend(varuint(2));
        wire.extend(varuint(3));
        assert_eq!(transcript.encode(), wire, "framing of tag {tag}");
        let bytes = transcript.encode();
        let (decoded, rest) =
            Transcript::<Instruction>::decode(&bytes, TranscriptRole::Verifier).unwrap();
        assert_eq!(decoded, transcript);
        assert_eq!(rest.len(), 0);
    }
}

/// a threshold operand pair outside the rule 1 <= minimum <= signers <=
/// 32 rejects at decode
#[test]
fn wire_threshold_operand_rejections() {
    for tag in [26u64, 27] {
        for (minimum, signers) in [(0u64, 0u64), (3, 2), (1, 33)] {
            let mut bytes = varuint(1);
            bytes.extend(varuint(tag));
            bytes.extend(varuint(minimum));
            bytes.extend(varuint(signers));
            let err =
                Transcript::<Instruction>::decode(&bytes, TranscriptRole::Verifier).unwrap_err();
            assert!(
                matches!(err, Error::InvalidThreshold { .. }),
                "pair ({minimum}, {signers}) of tag {tag}"
            );
            assert_eq!(err.kind(), "InvalidThreshold");
        }
    }
}

/// an immediate operand of a threshold tag that is not a minimal varuint
/// rejects at decode: the operand rule needs the canonical form
#[test]
fn wire_threshold_noncanonical_immediate() {
    let mut bytes = varuint(1);
    bytes.extend(varuint(26));
    bytes.extend([0x81, 0x00]);
    bytes.extend(varuint(2));
    let err = Transcript::<Instruction>::decode(&bytes, TranscriptRole::Verifier).unwrap_err();
    assert!(matches!(err, Error::NonCanonicalVarint));
}

/// a `check_threshold_verify(k, n)` pops 1 + 2n: the transcript of
/// exactly 1 + 2n operands round-trips, and one value short rejects with
/// the underflow error in the constructor and at decode of the same
/// hand-crafted wire
#[test]
fn wire_threshold_pop_count() {
    let (minimum, signers) = threshold_pair();
    let mut full = Vec::new();
    for index in 0..7u32 {
        full.push(Instruction::Push(ValueIndex::new(index)));
    }
    full.push(Instruction::CheckThresholdVerify(minimum, signers));
    let transcript = Transcript::<Instruction>::new(TranscriptRole::Verifier, full).unwrap();
    let bytes = transcript.encode();
    let (decoded, rest) =
        Transcript::<Instruction>::decode(&bytes, TranscriptRole::Verifier).unwrap();
    assert_eq!(decoded, transcript);
    assert_eq!(rest.len(), 0);

    let mut short = Vec::new();
    for index in 0..6u32 {
        short.push(Instruction::Push(ValueIndex::new(index)));
    }
    short.push(Instruction::CheckThresholdVerify(minimum, signers));
    let err = Transcript::<Instruction>::new(TranscriptRole::Verifier, short).unwrap_err();
    assert!(matches!(err, Error::StackUnderflow { instruction: 27 }));

    let mut bytes = varuint(7);
    for index in 0..6u32 {
        bytes.push(0);
        bytes.extend(varuint(u64::from(index)));
    }
    bytes.extend(varuint(27));
    bytes.extend(varuint(2));
    bytes.extend(varuint(3));
    let err = Transcript::<Instruction>::decode(&bytes, TranscriptRole::Verifier).unwrap_err();
    assert!(matches!(err, Error::StackUnderflow { instruction: 27 }));
}

/// a test instruction set of three instructions: `push`, `pop`, and one
/// verifier check
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SmallSet(Instruction);

impl InstructionSet for SmallSet {
    fn from_instruction(instruction: Instruction) -> Option<Self> {
        match instruction {
            Instruction::Push(_) | Instruction::Pop | Instruction::CheckPossessionVerify => {
                Some(Self(instruction))
            }
            _ => None,
        }
    }

    fn to_instruction(self) -> Instruction {
        self.0
    }
}

/// a wire that carries one instruction outside the set rejects with the
/// instruction-not-in-set error at decode, and the full-table decoder
/// accepts the same wire
#[test]
fn wire_instruction_set_rejection() {
    // push(0) push(1) dup check_possession_verify: `dup` is outside SmallSet
    let mut bytes = varuint(4);
    bytes.extend(varuint(0));
    bytes.extend(varuint(0));
    bytes.extend(varuint(0));
    bytes.extend(varuint(1));
    bytes.extend(varuint(2));
    bytes.extend(varuint(30));
    let err = Transcript::<SmallSet>::decode(&bytes, TranscriptRole::Verifier).unwrap_err();
    assert!(matches!(err, Error::InstructionNotInSet { tag: 2 }));
    assert_eq!(err.kind(), "InstructionNotInSet");
    let (decoded, rest) =
        Transcript::<Instruction>::decode(&bytes, TranscriptRole::Verifier).unwrap();
    assert_eq!(decoded.instructions().len(), 4);
    assert_eq!(rest.len(), 0);
}

/// a verifier transcript carrying `prove_possession` rejects with the
/// role mismatch error at decode, and the prover transcript of the same
/// tag decodes and round-trips
#[test]
fn wire_prove_possession_role() {
    let mut bytes = varuint(1);
    bytes.extend(varuint(29));
    let err = Transcript::<Instruction>::decode(&bytes, TranscriptRole::Verifier).unwrap_err();
    assert!(matches!(
        err,
        Error::RoleMismatch {
            role: TranscriptRole::Verifier,
            instruction: 29
        }
    ));
    let transcript = Transcript::<Instruction>::new(
        TranscriptRole::Prover,
        vec![
            Instruction::Push(ValueIndex::new(0)),
            Instruction::Push(ValueIndex::new(1)),
            Instruction::ProvePossession,
        ],
    )
    .unwrap();
    let bytes = transcript.encode();
    let (decoded, rest) =
        Transcript::<Instruction>::decode(&bytes, TranscriptRole::Prover).unwrap();
    assert_eq!(decoded, transcript);
    assert_eq!(rest.len(), 0);
}
