// SPDX-License-Identifier: Apache-2.0

//! Wire roundtrip and rejection matrix of the program container.

use multi_transcript::{
    Instruction, MAX_CHALLENGE_LEN, MAX_ID_LEN, MAX_INSTRUCTIONS, MAX_LABEL_LEN, MAX_PUBLIC_INPUTS,
    MAX_VALUE_LEN, PROVER_PROGRAM_SIGIL, Program, ProgramRole, VERIFIER_PROGRAM_SIGIL,
    check_value_len, public_input_id,
};

/// a minimal unsigned-varint encoding for hand-crafted wire bytes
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

/// a minimal varbytes framing for hand-crafted wire bytes
fn varbytes(field: &[u8]) -> Vec<u8> {
    let mut out = varuint(field.len() as u64);
    out.extend_from_slice(field);
    out
}

/// one wire instruction: the tag and the varbytes argument blob
fn wire_instruction(tag: u64, args: &[u8]) -> Vec<u8> {
    let mut out = varuint(tag);
    out.extend(varbytes(args));
    out
}

/// the public-input block of the full verifier fixture: the three
/// context values and one key-material value
fn full_public_inputs() -> Vec<Vec<u8>> {
    vec![
        b"cryptid".to_vec(),
        b"2".to_vec(),
        b"0".to_vec(),
        b"key-material".to_vec(),
    ]
}

/// a verifier program carrying every verifier-side instruction, zoo
/// instructions included, over the public-input form of the three
/// context values
fn full_verifier_instructions() -> Vec<Instruction> {
    vec![
        Instruction::Open,
        Instruction::Absorb {
            data_id: public_input_id(0),
        },
        Instruction::Absorb {
            data_id: public_input_id(1),
        },
        Instruction::Absorb {
            data_id: public_input_id(2),
        },
        Instruction::Absorb {
            data_id: b"statement".to_vec(),
        },
        Instruction::Challenge {
            label: b"sign-message".to_vec(),
            out_len: 32,
        },
        Instruction::CheckSignature {
            key_id: b"key".to_vec(),
            label: b"sign-message".to_vec(),
        },
        Instruction::CheckEvidence {
            slot_id: b"slot".to_vec(),
        },
        Instruction::VerifyFamily {
            family_id: 1,
            material_ids: b"material".to_vec(),
        },
        Instruction::CheckFreshness,
        Instruction::CheckPath,
        Instruction::CheckKey,
        Instruction::PushData {
            path: b"/entry/subject".to_vec(),
        },
        Instruction::PushProof {
            path: b"/proofs/entry".to_vec(),
            expected_type: b"multisig".to_vec(),
        },
        Instruction::PushVladSignature,
        Instruction::CheckCombinedSignature {
            key_id: public_input_id(3),
        },
        Instruction::CheckDetachedSignature {
            key_id: public_input_id(3),
        },
        Instruction::And {
            first: 15,
            second: 16,
        },
    ]
}

/// a push-only prover program
fn full_prover_instructions() -> Vec<Instruction> {
    vec![Instruction::Push {
        data_id: b"value".to_vec(),
    }]
}

#[test]
fn verifier_program_roundtrips() {
    let program = Program::new_with_public_inputs(
        ProgramRole::Verifier,
        full_verifier_instructions(),
        full_public_inputs(),
    )
    .expect("valid");
    let bytes = program.encode();
    assert_eq!(Program::decode(&bytes).expect("roundtrip"), program);
    assert_eq!(Program::decode(&bytes).expect("roundtrip").encode(), bytes);
}

#[test]
fn prover_program_roundtrips() {
    let program = Program::new(ProgramRole::Prover, full_prover_instructions()).expect("valid");
    let bytes = program.encode();
    assert_eq!(Program::decode(&bytes).expect("roundtrip"), program);
}

#[test]
fn empty_program_side_rules() {
    let program =
        Program::new(ProgramRole::Prover, Vec::new()).expect("a prover program with no pushes yet");
    let bytes = program.encode();
    assert_eq!(Program::decode(&bytes).expect("roundtrip"), program);
    let error = Program::new(ProgramRole::Verifier, Vec::new())
        .expect_err("a verifier absorb list starts with the three context values");
    assert_eq!(error.kind(), "AbsorbPrefixMismatch");
}

#[test]
fn canonical_wire_prefixes() {
    // the verifier sigil is the four octets `91 80 c1 06`, the verifier
    // role encodes `0x00`: sigil, role, count, and three absorbed
    // context-value ids as the prefix rule's structural minimum
    let program = full_context_only_verifier().expect("valid");
    assert_eq!(
        program.encode(),
        vec![
            0x91, 0x80, 0xc1, 0x06, 0x00, 0x03, 0x00, 0x02, 0x01, 0x61, 0x00, 0x02, 0x01, 0x62,
            0x00, 0x02, 0x01, 0x63,
        ]
    );
    // the prover sigil is the four octets `90 80 c1 06` with role `0x01`:
    // sigil, role, count, one push of the data id `value`
    let program = Program::new(ProgramRole::Prover, full_prover_instructions()).expect("valid");
    assert_eq!(
        program.encode(),
        vec![
            0x90, 0x80, 0xc1, 0x06, 0x01, 0x01, 0x0a, 0x06, 0x05, 0x76, 0x61, 0x6c, 0x75, 0x65,
        ]
    );
}

/// a three-absorb verifier program over the opaque ids `a`, `b`, `c`
fn full_context_only_verifier() -> Result<Program, multi_transcript::Error> {
    Program::new(
        ProgramRole::Verifier,
        vec![
            Instruction::Absorb {
                data_id: b"a".to_vec(),
            },
            Instruction::Absorb {
                data_id: b"b".to_vec(),
            },
            Instruction::Absorb {
                data_id: b"c".to_vec(),
            },
        ],
    )
}

#[test]
fn program_digest_follows_the_wire() {
    let program = Program::new_with_public_inputs(
        ProgramRole::Verifier,
        full_verifier_instructions(),
        full_public_inputs(),
    )
    .expect("valid");
    assert_eq!(program.digest().len(), 32);
    let other = Program::new(ProgramRole::Prover, full_prover_instructions()).expect("valid");
    assert_ne!(program.digest(), other.digest());
}

#[test]
fn unknown_sigils_reject() {
    for sigil in [0u64, 0xd0_1330, 0xd0_1331, 0xd0_4000, 0xd0_4002, 0xd0_4012] {
        let mut bytes = varuint(sigil);
        bytes.extend(varuint(0));
        bytes.extend(varuint(0));
        let error = Program::decode(&bytes).expect_err("a foreign sigil rejects");
        assert_eq!(error.kind(), "UnknownSigil");
    }
}

#[test]
fn sigil_role_disagreement_rejects() {
    let mut bytes = varuint(VERIFIER_PROGRAM_SIGIL);
    bytes.extend(varuint(1));
    bytes.extend(varuint(0));
    let error = Program::decode(&bytes).expect_err("a role against its sigil rejects");
    assert_eq!(error.kind(), "SigilRoleMismatch");

    let mut bytes = varuint(PROVER_PROGRAM_SIGIL);
    bytes.extend(varuint(0));
    bytes.extend(varuint(0));
    let error = Program::decode(&bytes).expect_err("a role against its sigil rejects");
    assert_eq!(error.kind(), "SigilRoleMismatch");
}

#[test]
fn non_canonical_varuints_reject() {
    // the role `1` overlong-encoded as two octets
    let mut bytes = varuint(PROVER_PROGRAM_SIGIL);
    bytes.extend([0x81, 0x00]);
    bytes.extend(varuint(0));
    let error = Program::decode(&bytes).expect_err("a padded varuint rejects");
    assert_eq!(error.kind(), "NonCanonicalVarint");
}

#[test]
fn too_many_instructions_reject() {
    // overfull at the cap check, before any instruction parses
    let mut bytes = varuint(VERIFIER_PROGRAM_SIGIL);
    bytes.extend(varuint(0));
    bytes.extend(varuint(MAX_INSTRUCTIONS as u64 + 1));
    let error = Program::decode(&bytes).expect_err("an overfull count rejects");
    assert_eq!(error.kind(), "TooManyInstructions");

    let overfull = Program::new(
        ProgramRole::Verifier,
        vec![Instruction::CheckKey; MAX_INSTRUCTIONS + 1],
    );
    assert_eq!(
        overfull.expect_err("above the cap").kind(),
        "TooManyInstructions"
    );
}

#[test]
fn truncation_rejects() {
    let mut bytes = varuint(VERIFIER_PROGRAM_SIGIL);
    bytes.extend(varuint(0));
    bytes.extend(varuint(1));
    bytes.push(0x04); // an argument-less tag, then the input ends
    let error = Program::decode(&bytes).expect_err("a cut-off blob rejects");
    assert_eq!(error.kind(), "Truncated");

    let error = Program::decode(&varuint(VERIFIER_PROGRAM_SIGIL)).expect_err("no framing");
    assert_eq!(error.kind(), "Truncated");

    // a claimed blob length that overruns the input
    let mut bytes = varuint(VERIFIER_PROGRAM_SIGIL);
    bytes.extend(varuint(0));
    bytes.extend(varuint(1));
    bytes.push(0x00); // absorb
    bytes.extend(varbytes(&[0x42, 0x42]));
    bytes.pop(); // the blob claims two octets, one remains
    let error = Program::decode(&bytes).expect_err("an overrun blob rejects");
    assert_eq!(error.kind(), "Truncated");
}

#[test]
fn trailing_octets_reject() {
    let program = Program::new(ProgramRole::Prover, full_prover_instructions()).expect("valid");
    let mut bytes = program.encode();
    bytes.push(0x00);
    let error = Program::decode(&bytes).expect_err("trailing octets reject");
    assert_eq!(error.kind(), "TrailingBytes");
}

#[test]
fn unknown_and_removed_tags_reject() {
    for tag in [2u64, 17, 255, 9_876] {
        let mut bytes = varuint(VERIFIER_PROGRAM_SIGIL);
        bytes.extend(varuint(0));
        bytes.extend(varuint(1));
        bytes.extend(wire_instruction(tag, &[]));
        let error = Program::decode(&bytes).expect_err("an unknown tag rejects");
        assert_eq!(error.kind(), "UnknownInstruction");
    }
    // a defined tag on the wrong side rejects at decode, the same way an
    // unknown tag does
    let mut bytes = varuint(VERIFIER_PROGRAM_SIGIL);
    bytes.extend(varuint(0));
    bytes.extend(varuint(1));
    bytes.extend(wire_instruction(10, &varbytes(b"value"))); // push, on the verifier side
    let error = Program::decode(&bytes).expect_err("a wrong-side tag rejects");
    assert_eq!(error.kind(), "SideMismatch");
}

#[test]
fn side_rules_reject_cross_side_instructions() {
    // a verifier program must not carry push
    let error = Program::new(
        ProgramRole::Verifier,
        vec![Instruction::Push {
            data_id: b"value".to_vec(),
        }],
    )
    .expect_err("push is prover-side");
    assert_eq!(error.kind(), "SideMismatch");

    // a prover program must not carry challenge, absorb, or any check
    for instruction in [
        Instruction::Absorb {
            data_id: b"statement".to_vec(),
        },
        Instruction::Challenge {
            label: b"sign-message".to_vec(),
            out_len: 32,
        },
        Instruction::CheckFreshness,
        Instruction::CheckSignature {
            key_id: b"key".to_vec(),
            label: b"sign-message".to_vec(),
        },
        Instruction::VerifyFamily {
            family_id: 1,
            material_ids: b"material".to_vec(),
        },
    ] {
        let error =
            Program::new(ProgramRole::Prover, vec![instruction]).expect_err("verifier only");
        assert_eq!(error.kind(), "SideMismatch");
    }

    // the same rule on the wire, where the sigil names the side
    let mut bytes = varuint(PROVER_PROGRAM_SIGIL);
    bytes.extend(varuint(1));
    bytes.extend(varuint(1));
    let mut args = varbytes(b"sign-message");
    args.extend(varuint(32));
    bytes.extend(wire_instruction(1, &args));
    let error = Program::decode(&bytes).expect_err("a verifier instruction on the prover side");
    assert_eq!(error.kind(), "SideMismatch");

    // `absorb` is verifier only: the producer builder traces the absorb
    // list instead
    let absorb = Instruction::Absorb {
        data_id: b"protocol".to_vec(),
    };
    Program::new(
        ProgramRole::Verifier,
        vec![
            absorb,
            Instruction::Absorb {
                data_id: b"version".to_vec(),
            },
            Instruction::Absorb {
                data_id: b"sponge-mode".to_vec(),
            },
        ],
    )
    .expect("absorb on the verifier side");
}

#[test]
fn identifier_caps_reject() {
    let over = vec![0u8; MAX_ID_LEN + 1];
    let under = vec![0u8; MAX_ID_LEN];
    let verifier_side = |instruction| {
        Program::new(ProgramRole::Verifier, vec![instruction]).expect_err("over the cap")
    };
    for error in [
        verifier_side(Instruction::Absorb {
            data_id: over.clone(),
        }),
        // `push` caps the same way from the prover side
        Program::new(
            ProgramRole::Prover,
            vec![Instruction::Push {
                data_id: over.clone(),
            }],
        )
        .expect_err("over the cap"),
        // the zoo paths and key ids cap as data ids
        verifier_side(Instruction::PushData { path: over.clone() }),
        verifier_side(Instruction::CheckCombinedSignature {
            key_id: over.clone(),
        }),
        verifier_side(Instruction::CheckDetachedSignature {
            key_id: over.clone(),
        }),
        verifier_side(Instruction::CheckEvidence {
            slot_id: over.clone(),
        }),
        verifier_side(Instruction::CheckSignature {
            key_id: over,
            label: b"label".to_vec(),
        }),
    ] {
        assert_eq!(
            error.kind(),
            "IdTooLarge",
            "every id field caps the same way"
        );
    }
    Program::new(
        ProgramRole::Verifier,
        vec![
            Instruction::Absorb { data_id: under },
            Instruction::Absorb {
                data_id: b"version".to_vec(),
            },
            Instruction::Absorb {
                data_id: b"sponge-mode".to_vec(),
            },
        ],
    )
    .expect("the cap itself fits");
}

#[test]
fn label_caps_reject() {
    let over = vec![0u8; MAX_LABEL_LEN + 1];
    for instruction in [
        Instruction::Challenge {
            label: over.clone(),
            out_len: 32,
        },
        Instruction::CheckSignature {
            key_id: b"key".to_vec(),
            label: over,
        },
    ] {
        let error =
            Program::new(ProgramRole::Verifier, vec![instruction]).expect_err("over the cap");
        assert_eq!(error.kind(), "LabelTooLarge");
    }
}

#[test]
fn squeeze_cap_rejects() {
    let context = || {
        vec![
            Instruction::Absorb {
                data_id: b"protocol".to_vec(),
            },
            Instruction::Absorb {
                data_id: b"version".to_vec(),
            },
            Instruction::Absorb {
                data_id: b"sponge-mode".to_vec(),
            },
        ]
    };
    let mut over = context();
    over.push(Instruction::Challenge {
        label: b"sign-message".to_vec(),
        out_len: MAX_CHALLENGE_LEN + 1,
    });
    let error = Program::new(ProgramRole::Verifier, over).expect_err("an over-cap squeeze rejects");
    assert_eq!(error.kind(), "ChallengeTooLarge");
    let mut under = context();
    under.push(Instruction::Challenge {
        label: b"sign-message".to_vec(),
        out_len: MAX_CHALLENGE_LEN,
    });
    Program::new(ProgramRole::Verifier, under).expect("the cap itself fits");
}

#[test]
fn malformed_argument_framing_rejects() {
    // an argument blob carrying octets beyond the stated fields
    let mut args = varbytes(b"statement");
    args.extend(varbytes(b"extra"));
    let mut bytes = varuint(VERIFIER_PROGRAM_SIGIL);
    bytes.extend(varuint(0));
    bytes.extend(varuint(1));
    bytes.extend(wire_instruction(0, &args));
    let error = Program::decode(&bytes).expect_err("extra argument octets reject");
    assert_eq!(error.kind(), "MalformedArguments");

    // an argument-less instruction with a non-empty blob
    let mut bytes = varuint(VERIFIER_PROGRAM_SIGIL);
    bytes.extend(varuint(0));
    bytes.extend(varuint(1));
    bytes.extend(wire_instruction(4, &[0x00]));
    let error = Program::decode(&bytes)
        .expect_err("an argument-less instruction with a non-empty blob rejects");
    assert_eq!(error.kind(), "MalformedArguments");
}

#[test]
fn malformed_field_framing_rejects() {
    // challenge without its out-length field
    let mut bytes = varuint(VERIFIER_PROGRAM_SIGIL);
    bytes.extend(varuint(0));
    bytes.extend(varuint(1));
    bytes.extend(wire_instruction(1, &varbytes(b"sign-message")));
    let error = Program::decode(&bytes).expect_err("a missing argument field rejects");
    assert_eq!(error.kind(), "MalformedArguments");

    // verify-family without its material ids
    let mut bytes = varuint(VERIFIER_PROGRAM_SIGIL);
    bytes.extend(varuint(0));
    bytes.extend(varuint(1));
    bytes.extend(wire_instruction(9, &varuint(1)));
    let error = Program::decode(&bytes).expect_err("a missing argument field rejects");
    assert_eq!(error.kind(), "MalformedArguments");
}

#[test]
fn value_cap_helper_bounds_run_values() {
    check_value_len(MAX_VALUE_LEN).expect("the cap itself fits");
    let error = check_value_len(MAX_VALUE_LEN + 1).expect_err("above the cap");
    assert_eq!(error.kind(), "ValueTooLarge");
}

#[test]
fn decode_path_caps_reject() {
    // a 257-octet data id on the wire rejects
    let mut bytes = varuint(VERIFIER_PROGRAM_SIGIL);
    bytes.extend(varuint(0));
    bytes.extend(varuint(1));
    bytes.extend(wire_instruction(0, &varbytes(&[0u8; MAX_ID_LEN + 1])));
    let error = Program::decode(&bytes).expect_err("an over-cap id rejects at decode");
    assert_eq!(error.kind(), "IdTooLarge");

    // a 129-octet label on the wire
    let mut args = varbytes(&[0u8; MAX_LABEL_LEN + 1]);
    args.extend(varuint(32));
    let mut bytes = varuint(VERIFIER_PROGRAM_SIGIL);
    bytes.extend(varuint(0));
    bytes.extend(varuint(1));
    bytes.extend(wire_instruction(1, &args));
    let error = Program::decode(&bytes).expect_err("an over-cap label rejects at decode");
    assert_eq!(error.kind(), "LabelTooLarge");

    // a 1025-octet out-length on the wire
    let mut args = varbytes(b"label");
    args.extend(varuint(MAX_CHALLENGE_LEN as u64 + 1));
    let mut bytes = varuint(VERIFIER_PROGRAM_SIGIL);
    bytes.extend(varuint(0));
    bytes.extend(varuint(1));
    bytes.extend(wire_instruction(1, &args));
    let error = Program::decode(&bytes).expect_err("an over-cap squeeze rejects at decode");
    assert_eq!(error.kind(), "ChallengeTooLarge");
}

#[test]
fn non_canonical_varuints_reject_at_every_position() {
    // an overlong sigil: a trailing zero group after the verifier sigil
    let mut bytes = vec![0x91, 0x80, 0xc1, 0x86, 0x00];
    bytes.extend(varuint(0));
    bytes.extend(varuint(0));
    let error = Program::decode(&bytes).expect_err("a padded sigil rejects");
    assert_eq!(error.kind(), "NonCanonicalVarint");

    // an overlong instruction count: the count one padded to two octets
    let mut bytes = varuint(VERIFIER_PROGRAM_SIGIL);
    bytes.extend(varuint(0));
    bytes.extend([0x81, 0x00]);
    let error = Program::decode(&bytes).expect_err("a padded count rejects");
    assert_eq!(error.kind(), "NonCanonicalVarint");

    // an overlong tag
    let mut bytes = varuint(VERIFIER_PROGRAM_SIGIL);
    bytes.extend(varuint(0));
    bytes.extend(varuint(1));
    bytes.extend([0x81, 0x00]);
    bytes.push(0x00);
    let error = Program::decode(&bytes).expect_err("a padded tag rejects");
    assert_eq!(error.kind(), "NonCanonicalVarint");

    // an overlong argument-blob length behind the tag
    let mut bytes = varuint(VERIFIER_PROGRAM_SIGIL);
    bytes.extend(varuint(0));
    bytes.extend(varuint(1));
    bytes.push(0x00);
    bytes.extend([0x81, 0x00]);
    bytes.push(0x42);
    let error = Program::decode(&bytes).expect_err("a padded blob length rejects");
    assert_eq!(error.kind(), "NonCanonicalVarint");

    // a trailing-continuation varuint that ends the input
    let bytes = vec![0x91, 0x80, 0xc1, 0x86];
    let error = Program::decode(&bytes).expect_err("a cut-off varuint rejects");
    assert_eq!(error.kind(), "Truncated");
}

#[test]
fn canonical_ranks_above_argument_framing() {
    // a non-minimal varuint inside an argument blob surfaces as the
    // canonical error, not the argument-framing error
    let mut bytes = varuint(VERIFIER_PROGRAM_SIGIL);
    bytes.extend(varuint(0));
    bytes.extend(varuint(1));
    bytes.extend(wire_instruction(0, &[0x81, 0x00, 0x42]));
    let error = Program::decode(&bytes).expect_err("a padded length inside a blob");
    assert_eq!(error.kind(), "NonCanonicalVarint");

    // the same inside the verify-family family id
    let mut bytes = varuint(VERIFIER_PROGRAM_SIGIL);
    bytes.extend(varuint(0));
    bytes.extend(varuint(1));
    bytes.extend(wire_instruction(9, &[0x81, 0x00, 0x00]));
    let error = Program::decode(&bytes).expect_err("a padded family id");
    assert_eq!(error.kind(), "NonCanonicalVarint");
}

#[test]
fn decode_path_side_rules_reject() {
    // a prover program must not carry open, check-path, check-key, or
    // check-evidence on the wire
    let cases = [
        (3u64, Vec::new()),
        (5u64, Vec::new()),
        (6u64, Vec::new()),
        (8u64, varbytes(b"slot")),
    ];
    for (tag, args) in cases {
        let mut bytes = varuint(PROVER_PROGRAM_SIGIL);
        bytes.extend(varuint(1));
        bytes.extend(varuint(1));
        bytes.extend(wire_instruction(tag, &args));
        let error = Program::decode(&bytes).expect_err("a verifier instruction on the prover side");
        assert_eq!(error.kind(), "SideMismatch");
    }
}

#[test]
fn prover_roundtrip_is_byte_exact() {
    let program = Program::new(ProgramRole::Prover, full_prover_instructions()).expect("valid");
    let bytes = program.encode();
    let decoded = Program::decode(&bytes).expect("roundtrip");
    assert_eq!(decoded.encode(), bytes);
}

#[test]
fn cap_boundaries_accept() {
    Program::new(
        ProgramRole::Verifier,
        vec![
            Instruction::Absorb {
                data_id: b"protocol".to_vec(),
            },
            Instruction::Absorb {
                data_id: b"version".to_vec(),
            },
            Instruction::Absorb {
                data_id: b"sponge-mode".to_vec(),
            },
            Instruction::Challenge {
                label: vec![0u8; MAX_LABEL_LEN],
                out_len: 32,
            },
        ],
    )
    .expect("the label cap itself fits");
}

#[test]
fn mid_container_truncation_rejects() {
    // the count claims two instructions; the input carries one
    let mut bytes = varuint(VERIFIER_PROGRAM_SIGIL);
    bytes.extend(varuint(0));
    bytes.extend(varuint(2));
    bytes.extend(wire_instruction(0, &varbytes(b"x")));
    let error = Program::decode(&bytes).expect_err("a count above the carried instructions");
    assert_eq!(error.kind(), "Truncated");
}

#[test]
fn decode_level_validation_rules_reject() {
    // a verifier program carries the three context absorps
    let mut bytes = varuint(VERIFIER_PROGRAM_SIGIL);
    bytes.extend(varuint(0));
    bytes.extend(varuint(0));
    let error = Program::decode(&bytes).expect_err("an absorb-less verifier program rejects");
    assert_eq!(error.kind(), "AbsorbPrefixMismatch");

    // an open is the first instruction when carried, on the decode path too
    let mut bytes = varuint(VERIFIER_PROGRAM_SIGIL);
    bytes.extend(varuint(0));
    bytes.extend(varuint(2));
    bytes.extend(wire_instruction(0, &varbytes(b"protocol")));
    bytes.extend(wire_instruction(3, &[]));
    let error = Program::decode(&bytes).expect_err("a late open rejects at decode");
    assert_eq!(error.kind(), "OpenNotFirst");

    // an and verdict whose operand is not a check rejects at decode
    let mut bytes = varuint(VERIFIER_PROGRAM_SIGIL);
    bytes.extend(varuint(0));
    bytes.extend(varuint(4));
    for id in [
        b"protocol".as_slice(),
        b"version".as_slice(),
        b"sponge-mode".as_slice(),
    ] {
        bytes.extend(wire_instruction(0, &varbytes(id)));
    }
    let mut args = varuint(0);
    args.extend(varuint(1));
    bytes.extend(wire_instruction(11, &args));
    let error = Program::decode(&bytes).expect_err("a non-check and operand rejects at decode");
    assert_eq!(error.kind(), "InvalidAndReference");

    // a zero-value trailing block is not a well-formed public-input block
    let mut bytes = varuint(VERIFIER_PROGRAM_SIGIL);
    bytes.extend(varuint(0));
    bytes.extend(varuint(0));
    bytes.extend(varuint(0));
    let error = Program::decode(&bytes).expect_err("a zero-value block rejects");
    assert_eq!(error.kind(), "TrailingBytes");

    // an overfull block count rejects at decode, before the values parse
    let mut bytes = varuint(VERIFIER_PROGRAM_SIGIL);
    bytes.extend(varuint(0));
    bytes.extend(varuint(0));
    bytes.extend(varuint(MAX_PUBLIC_INPUTS as u64 + 1));
    let error = Program::decode(&bytes).expect_err("an overfull block rejects");
    assert_eq!(error.kind(), "TooManyPublicInputs");
}

#[test]
fn trailing_octets_after_a_block_reject() {
    let program = Program::new_with_public_inputs(
        ProgramRole::Verifier,
        vec![
            Instruction::Open,
            Instruction::Absorb {
                data_id: public_input_id(0),
            },
            Instruction::Absorb {
                data_id: public_input_id(1),
            },
            Instruction::Absorb {
                data_id: public_input_id(2),
            },
        ],
        vec![b"a".to_vec(), b"b".to_vec(), b"c".to_vec()],
    )
    .expect("valid");
    let mut bytes = program.encode();
    bytes.push(0);
    let error = Program::decode(&bytes).expect_err("octets after the block reject");
    assert_eq!(error.kind(), "TrailingBytes");
}

#[test]
fn roles_resolve_from_wire_ids() {
    assert_eq!(ProgramRole::from_id(0), Some(ProgramRole::Verifier));
    assert_eq!(ProgramRole::from_id(1), Some(ProgramRole::Prover));
    assert_eq!(ProgramRole::from_id(2), None);
}
