// SPDX-License-Identifier: Apache-2.0

//! Wire round-trip and rejection matrix of the transcript.

use multi_trait::EncodeInto;
use multi_transcript::Error;
use multi_transcript::{
    Command, MAX_COMMANDS, MAX_SQUEEZE_LEN, MAX_STACK_DEPTH, MAX_VALUE_LEN, Transcript,
    TranscriptRole, ValueIndex, check_value_len,
};

const CHECK_TAGS: [u64; 10] = [10, 11, 12, 13, 14, 15, 16, 17, 18, 19];

/// the command of one tag, with the `push` index from the closure counter
fn command_of(tag: u64, index: ValueIndex) -> Command {
    match tag {
        0 => Command::Push(index),
        1 => Command::Pop,
        2 => Command::Dup,
        3 => Command::Over,
        4 => Command::Swap,
        5 => Command::Absorb,
        6 => Command::Squeeze,
        7 => Command::Hash,
        8 => Command::Sign,
        9 => Command::Encapsulate,
        10 => Command::CheckDecapsulate,
        11 => Command::CheckDecapsulateVerify,
        12 => Command::CheckCombinedSignature,
        13 => Command::CheckCombinedSignatureVerify,
        14 => Command::CheckDetachedSignature,
        15 => Command::CheckDetachedSignatureVerify,
        16 => Command::CheckPreimage,
        17 => Command::CheckPreimageVerify,
        18 => Command::CheckMpcith,
        19 => Command::CheckMpcithVerify,
        _ => panic!("tag outside the table: {tag}"),
    }
}

/// the stack effect of one tag, as `(pops, pushes)`
fn effect_of(tag: u64) -> (usize, usize) {
    match tag {
        0 => (0, 1),
        1 => (1, 0),
        2 => (1, 2),
        3 => (2, 3),
        4 => (2, 2),
        5 | 17 => (2, 0),
        6..=9 | 16 => (2, 1),
        10 | 12 | 14 => (3, 1),
        11 | 13 | 15 => (3, 0),
        18 => (4, 1),
        19 => (4, 0),
        _ => panic!("tag outside the table: {tag}"),
    }
}

/// build a transcript around one candidate command so the role rules and
/// the shape check hold: enough pushes satisfy the pop demand of the
/// candidate, the prover closure ends at depth one with a generation
/// command, and the verifier closure carries a check command. Returns
/// `None` for the commands the role set rejects.
fn shaped(role: TranscriptRole, tag: u64, next: &mut u32) -> Option<Transcript> {
    // a command outside the command set of the role has no transcript
    if matches!(
        (role, tag),
        (TranscriptRole::Verifier, 8 | 9) | (TranscriptRole::Prover, 10..=19)
    ) {
        return None;
    }
    let (pops, pushes) = effect_of(tag);
    let is_check = CHECK_TAGS.contains(&tag);
    let mut commands = Vec::new();
    let immediate = ValueIndex::new(*next);
    *next += 1;
    for _ in 0..pops {
        commands.push(Command::Push(ValueIndex::new(*next)));
        *next += 1;
    }
    let mut depth = 0usize;
    let generation = matches!(tag, 8 | 9);
    let skipped = role == TranscriptRole::Verifier && generation;
    if !skipped {
        commands.push(command_of(tag, immediate));
        depth = pushes;
    }
    // close the transcript under the role rules
    match role {
        TranscriptRole::Prover => {
            if generation {
                // the candidate is the generation command and ends at the
                // required depth of one by construction
            } else {
                while depth < 2 {
                    commands.push(Command::Push(ValueIndex::new(*next)));
                    *next += 1;
                    depth += 1;
                }
                // one dup fixes an odd depth, then absorb pairs down to
                // depth two
                if depth % 2 == 1 {
                    commands.push(Command::Dup);
                    depth += 1;
                }
                while depth > 2 {
                    commands.push(Command::Absorb);
                    depth -= 2;
                }
                commands.push(Command::Sign);
            }
        }
        TranscriptRole::Verifier => {
            if !is_check {
                commands.push(Command::Push(ValueIndex::new(*next)));
                *next += 1;
                commands.push(Command::Push(ValueIndex::new(*next)));
                *next += 1;
                commands.push(Command::CheckPreimage);
            }
        }
    }
    Some(Transcript::new(role, commands).unwrap())
}

/// every command of the table round-trips through the wire under both
/// roles it is allowed in
#[test]
fn wire_round_trip_all_commands() {
    for tag in 0u64..20 {
        let mut next: u32 = 0;
        for role in [TranscriptRole::Verifier, TranscriptRole::Prover] {
            if let Some(transcript) = shaped(role, tag, &mut next) {
                let bytes = transcript.encode();
                let (decoded, rest) = Transcript::decode(&bytes, role).unwrap();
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

/// the push immediate is the second varuint inside one command
#[test]
fn wire_push_framing() {
    let transcript = Transcript::new(
        TranscriptRole::Verifier,
        vec![
            Command::Push(ValueIndex::new(127)),
            Command::Push(ValueIndex::new(0)),
            Command::Push(ValueIndex::new(1)),
            Command::CheckPreimage,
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
    let full = Transcript::new(
        TranscriptRole::Prover,
        vec![
            Command::Push(ValueIndex::new(128)),
            Command::Push(ValueIndex::new(0)),
            Command::Sign,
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
        Transcript::decode(&[], TranscriptRole::Verifier).unwrap_err(),
        Error::Truncated
    ));
    // a count with too few commands truncates
    let bytes = varuint(2).into_iter().chain([1]).collect::<Vec<u8>>();
    assert!(matches!(
        Transcript::decode(&bytes, TranscriptRole::Verifier).unwrap_err(),
        Error::Truncated
    ));
    // a non-canonical overlong varuint count rejects
    let bytes = [0x81, 0x00];
    assert!(matches!(
        Transcript::decode(&bytes, TranscriptRole::Verifier).unwrap_err(),
        Error::NonCanonicalVarint
    ));
    // an unknown tag rejects
    let bytes = varuint(1).into_iter().chain([20]).collect::<Vec<u8>>();
    assert!(matches!(
        Transcript::decode(&bytes, TranscriptRole::Verifier).unwrap_err(),
        Error::UnknownCommand(20)
    ));
    // a role id outside the table rejects through the role constructor
    assert!(matches!(
        TranscriptRole::from_id(2).unwrap_err(),
        Error::ReservedRole(2)
    ));
}

/// an over-cap command count rejects at decode
#[test]
fn wire_count_cap() {
    let mut bytes = varuint((MAX_COMMANDS + 1) as u64);
    for _ in 0..=MAX_COMMANDS {
        bytes.extend(1u64.encode_into());
    }
    let err = Transcript::decode(&bytes, TranscriptRole::Verifier).unwrap_err();
    assert!(matches!(
        err,
        Error::TooManyCommands { count, .. } if count == MAX_COMMANDS + 1
    ));
}

/// the caps export their documented values
#[test]
fn wire_caps() {
    assert_eq!(MAX_COMMANDS, 256);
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
    let transcript = Transcript::new(
        TranscriptRole::Verifier,
        vec![
            Command::Push(ValueIndex::new(0)),
            Command::Push(ValueIndex::new(1)),
            Command::CheckPreimage,
        ],
    )
    .unwrap();
    let mut bytes = transcript.encode();
    bytes.push(0xff);
    let (decoded, rest) = Transcript::decode(&bytes, TranscriptRole::Verifier).unwrap();
    assert_eq!(decoded, transcript);
    assert_eq!(rest, [0xff]);
}
