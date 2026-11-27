# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-11-26

### Added

- The program container of the statement sponge: the wire layer a
  Multi-Proof verifier executes. Two forms share one wire shape, the
  prover program and the verifier program, and they pair into one
  two-stage run: a prover run absorbs its absorb steps, deposits pushed
  values, and seals its run state for handoff, and a verifier run opens
  the sealed run state, re-traces the same absorb history, squeezes the
  challenges, and runs the check instructions.
- `Program`, `ProgramRole`, and the two side sigils
  `PROVER_PROGRAM_SIGIL` and `VERIFIER_PROGRAM_SIGIL`. A program encodes
  the sigil, the role, the instruction count, and one tagged,
  varbytes-framed argument blob per `Instruction`. The encoding is
  canonical: every varuint is minimal-length, and `Program::decode`
  rejects every deviation from the rules — an unknown sigil, a role that
  disagrees with its sigil, a non-canonical varuint, an unknown or
  removed instruction tag, an instruction outside its side's set, a
  violated cap, and trailing octets all reject before any instruction
  executes.
- The instruction set `Instruction`: the absorb, challenge, seal, open,
  check, and push instructions (`Absorb`, `Challenge`, `Seal`, `Open`,
  `CheckFreshness`, `CheckPath`, `CheckKey`, `CheckSignature`,
  `CheckEvidence`, `VerifyFamily`, and `Push`), with the per-instruction
  cap check (`check_caps`) and the value-length cap (`check_value_len`).
- The caps `MAX_ID_LEN`, `MAX_LABEL_LEN`, `MAX_VALUE_LEN`,
  `MAX_CHALLENGE_LEN`, and `MAX_INSTRUCTIONS`.
- The program digest and the pinning surface. `program_digest` is
  blake3-256 by default and SHA2-256 under the `fips` feature.
  `ProgramDescriptor` carries a program and its digest, and
  `ProgramDescriptor::check` recomputes the digest over the
  descriptor's program bytes and rejects a mismatch before execution.
- The wire layer boundary: the crate carries no domain strings and no
  host assumptions, and it executes nothing. The executor, the
  derivation of prover programs, and the run context that resolves data
  ids live with the Multi-Proof implementation; this crate pins their
  shared wire, the caps, and the policy pinning surface.

### Notes

- The crate takes the `multi-transcript` name from the absorb-challenge
  transcript member of the multi-proof workspace, which renamed to
  `multi-sponge` at 0.3.0; this crate starts at 0.1.0 with the
  program-container role.

[0.1.0]: https://github.com/cryptidtech/multi-transcript/releases/tag/v0.1.0
