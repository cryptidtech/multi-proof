# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 0.10.x  | :white_check_mark: |
| 0.8.x   | :white_check_mark: |
| 0.7.x   | :white_check_mark: |
| older   | :x: |

`0.10.x` is the line of `multi-proof`, `0.8.x` the line of
`multi-sponge`, and `0.7.x` the line of `multi-transcript`.

## Reporting a Vulnerability

Report vulnerabilities by email to dwg@linuxprogrammer.org. Do not file public issues in this repo.

## Scope of This Document

This document describes the security model of the 0.10.0 design of the
`multi-proof` workspace.

The `multi-proof` crate gives the generic Multiproof container. A
Multiproof holds its sigil, its purpose, its proof family, its public
values, its verifier transcript, and its prover transcript. The two
transcripts share one table of public values. The crate also gives the
`Stack`, `Context`, `CryptoProvider`, and `Verdict` traits.

The `multi-transcript` crate gives the stack instruction set, the prover
and verifier transcript rules, the static stack-shape check, and the
transcript wire. The
`multi-sponge` crate gives the digest transcript. The `multi-mpcith`
crate gives the MPC-in-the-head proof engine; that crate is
unsupported, and `crates/multi-mpcith/README.md` carries the notice and
the open audit findings it lists. The open audit findings of the crate
are:

- MP-01 (High): the Fiat-Shamir transform of the crate does not bind
  the statement and the circuit into the seed.
- MP-03 (Medium): the `pqc` profile of the crate sits below the
  post-quantum soundness target.
- MP-08 (Low): the prover of the crate leaves its secret shares in
  place after the protocol rounds.
- MP-09 (Low): the prover of the crate carries secret-dependent
  branches.
- MP-10 (Low): the verifier of the crate performs all work before it
  rejects.
- MP-11 (Info): the hash framing of the protocol carries no length
  prefix.

The crate `multi-proof` does not interpret a purpose, a family, or a
reference. A Context implementation gives them meaning. `provenance-log`
is the reference Context implementation. This document states the rules
that the workspace enforces, and the rules that a Context implementation
must enforce.

## Decode Caps and Canonical Encoding

The decoder enforces these caps on untrusted wire data. The caps mitigate
CWE-400 (Uncontrolled Resource Consumption).

- A transcript holds at most 256 instructions.
- A Multiproof holds at most 256 public values.
- One public value holds at most 1 MiB.
- The stack depth is at most 256 values.
- A reference holds at most 256 bytes of UTF-8.
- `MAX_DECODED_SIZE` stays the bound on the total decoded size. The
  decoder checks it before it allocates, and the `Builder` checks it
  before it builds: a sealed-form build seals the purpose and the
  family and rejects a container above the cap.
- The list counts bind before allocation. The reader of the sealed form
  bounds its list preallocation by the remaining input, so a claimed
  count never allocates beyond the bounded body, and the count caps of
  the value table and of each transcript reject above 256 before the
  open accepts the container.
- The readable form rejects an encoded string above its encoded-size
  cap before the base decode, and a readable table above its value
  count before any entry decodes.
- Four `CryptoProvider` calls take a `context` byte string of 0 to 255
  opaque bytes. The engine selects the context. A context above 255
  bytes is a typed error.

The decoder checks each count and each length claim before it allocates
memory. A value that exceeds a cap returns a named error. The decoder does
not panic on oversized input.

The encoding is canonical. Each Multiproof has exactly one wire form.

- Every varuint must be minimal. A non-minimal varuint rejects.
- Trailing bytes after the prover transcript reject.
- An unknown instruction tag rejects.
- An unknown public value tag rejects.
- A retired container sigil rejects with `RemovedSigil`. Old wire data
  cannot enter the verification path.
- The container version must be `66`. Version `65` and any other
  version reject with `UnknownContainerVersion`. No compatibility path
  exists.
- An instruction outside the engine's set rejects.
- The first public value is a canonical varuint that names the sigil of
  the transcript hash function. It must name a hash function with the
  `multihash` tag in the `multi-codec` table. The builder defaults it
  to the SHA2-512 sigil `0x13`. A container with no first public value,
  or a first public value that is not a known multihash sigil, rejects.

Decode runs the same validation as the `Builder`. A Multiproof that breaks
a rule in this document cannot exist in memory.

## Transcript Rules and the Static Stack-Shape Check

A Multiproof holds a verifier transcript and a prover transcript. The
two transcripts share one table of public values.

- A verifier transcript holds at least one check. An empty verifier
  transcript does not decode.
- A prover transcript is empty, or it holds at least one generation
  instruction. `sign`, `encapsulate`, and `prove_possession` are
  generation instructions.
- A prover transcript cannot hold a check.
- A verifier transcript cannot hold `sign`, `encapsulate`, or
  `prove_possession`.
- The order of the instructions is free.
- An empty prover transcript is for an object that needs no proof data.
  No proof data is made in-process for such an object.

The decoder runs a static stack-shape check on each transcript.

- Each transcript starts from an empty Stack.
- A transcript that underflows the Stack rejects at decode.
- A transcript that exceeds the stack depth cap rejects at decode.
- A prover transcript ends with 1 to `E::MAX_PROOF_VALUES` values on the
  Stack. Those values are the proof data.

The shape is static. A plain check pushes one value when it passes and
when it fails. A pass stops the run. Thus the stack shape of each instruction
does not depend on the data.

## Bounded Evaluation and Guaranteed Termination

The transcript language is not Turing complete.

- It has no jump, no loop, no call, and no recursion.
- The only data-dependent control flow is the early stop after a passed
  plain check.
- A transcript holds at most 256 instructions. Each instruction runs at most one
  time. Thus every run halts.
- The static analysis of the stack shape is exact.

Halting is not the same as low cost. The worst-case cost of a run has a
bound, but that bound can be high. Some instructions are expensive. For
example, `check_mpcith` runs the MPC-in-the-head verifier, and `hash` can
read a public value of 1 MiB. A Context implementation must budget for the
worst-case cost of a transcript that it accepts.

## Verifier-Chosen Transcripts

A verifier transcript comes from policy. It never comes from proof data.
For example, in `provenance-log` a name-path node binds a lock by its
content address, and the entry carries each lock that it evaluates. The
lock supplies the verifier transcript. The lock that authorizes an entry is the committed
lock of the reserved `/entry` node. The old lock therefore checks a
proposal that changes that lock.

The prover cannot choose the checks that the verifier runs. Proof data
enters a verifier run only through a reference. The verifier transcript
pushes the proof data onto the Stack. Only the checks give the proof data
a meaning.

A Context implementation must not run a verifier transcript that it takes
from the proof data under test. A Context implementation must not run a
prover transcript during verification.

## The Reference Contract for a Context

A public value is bytes or a reference. The Context resolves each
reference. The crate `multi-proof` checks only the form of a reference:
validated UTF-8 with a 256-byte cap.

A Context implementation must obey these rules.

- A reference resolves to one value, or it fails. A reference that does
  not resolve is an error. It does not resolve to empty bytes.
- A plain key name must resolve against the committed state. An entry
  cannot replace the key that authorizes it.
- A name that reads a user node of the proposed state must be explicit.
  In `provenance-log`, such a name starts with `/ctx/proposed/`.

The committed-state rule is the main defense against key substitution. An
attacker that writes a new key in an entry cannot use that key to
authorize the same entry.

## The Same-Run Squeeze Rule and Checks Without Context

The provider checks of a container take no context argument. Nothing on
the wire binds a check to one committed state: a check binds only to the
data its operands carry. The binding duty is the same-run squeeze rule.
A prover signs the challenge of its own run, and a verifier derives the
same challenge from the transcript it runs, so every check of one run
binds to whatever the consumer bound that run to. A check over operands
that a different run produced binds to nothing.

A Context implementation must resolve the names of a verifier run and
the keys behind every key handle against one committed state, and it
must not reuse the derived challenge of one run inside another run.
`provenance-log` is the reference for that binding: its authorization
and binding runs resolve under their committed lock and reject a check
over a foreign message.

## The Squeeze-Only Sign Rule and Key Handles

`sign` accepts only a value that a squeeze produced in the same run. The
Context tags each squeeze output. `sign` rejects a value without the tag.
Thus a prover transcript cannot push chosen bytes and sign them. A prover
transcript cannot make the producer a signing oracle.

No secret enters a Stack. `sign` and `check_decapsulate` name a key
through a key handle. The CryptoProvider resolves the key handle to the
secret key that it holds. The secret stays in the CryptoProvider.

No secret enters a Stack, a container, a log line, or an error message.
The crate itself carries no secret material: no container, no stack
value, and no wire form of this crate holds a secret. A CryptoProvider
implementation that holds secret key material owns its hygiene, and the
`provenance-log` provider is the reference for that hygiene.

## Check and Verify-Form Semantics

Each check has two forms: a plain check and a verify form.

The CryptoProvider gives the result type of a plain check. The result
type implements Verdict. The Context decides what a plain check pushes.

In `provenance-log`, a plain check works as follows.

- A failed plain check pushes `Failed`, increments the check count, and
  continues.
- A passed plain check pushes `Success(count)` and stops the run. The
  value of `count` is the check count before the pass.
- A check count above 256 is an error.

A Context implementation must give a verify form these semantics.

- A failed verify form is an evaluation error. The run stops.
- A passed verify form pushes nothing, and the run continues.

The check count orders competing results. In `provenance-log`, a lower
check count wins. Thus the first check of a verifier transcript has the
highest rank.

An instruction error or a stack violation is an evaluation error. A failure
never changes into a pass.

A no-pass outcome is not a pass. The result of a run that reached the
end of its transcript without a passed check carries no authorization.
`provenance-log` requires a verified result of `Some` for its
authorization and binding runs; a caller that reads a no-pass outcome as
success fails open. The run-semantics document of `multi-transcript`
(`crates/multi-transcript/SEMANTICS.md`) carries the same rule and the
full outcome contract.

## Unknown Instructions Fail Closed

`Instruction` is `#[non_exhaustive]`. An unknown instruction tag rejects at
decode. A decoder also rejects an instruction outside its engine's set.
The interpreter has a wildcard arm. That arm fails closed. Thus a
new instruction that an old interpreter does not know cannot pass.

## The Mock Possession Generator

The `mock-possession` feature adds `MockGenerator`. Its sigil is the
private-use `mock-kem-pop` codec, `0xd04018` on the wire. Its proof is
empty, and its `verify` returns true for every input. The generator
serves only the mock codec: a key of a real ML-KEM public key codec
rejects. The generator is for tests and for development networks only:
a build with the feature on without debug assertions is a compile
error, and a default build does not include it. The CI runs the
mock-possession tests only in a debug build and rejects the feature in
a release build. A consumer with a `fips` or `cnsa2` build rejects the
mock generator even when `mock-possession` is on. A production log
entry must never use a mock generator.

## Topics That Move to provenance-log

`provenance-log` owns the codec allowlists.

`provenance-log` owns the gate-pending suites.

`provenance-log` owns the one-time state of stateful keys.

## No Liveness Claim

A Multiproof proves a statement about data. Nothing in these crates
guarantees delivery of a Multiproof, availability of a log, or acceptance
of an entry. Evaluation is protocol machinery. A Context implementation
expresses policy above these checks.

## Memory Safety

- Unsafe code is denied and, on the default build, forbidden. The
  workspace manifests set `unsafe_code = "deny"` in their
  `[lints.rust]` tables, and without the `vbare` feature the crate
  roots of `multi-proof` and `multi-transcript` additionally use
  `#![forbid(unsafe_code)]`; `multi-sponge` forbids unconditionally,
  and `multi-mpcith` keeps only the manifest `deny`.
  The one deviation is the generated schema code of the sealed wire
  forms, which carries the `unsafe` trait implementations of the wire
  markers; each generated module is one scoped
  `#[allow(unsafe_code, missing_docs, clippy::all, clippy::pedantic,
  clippy::nursery)]` exemption, and no hand-written code carries the
  exemption. The `vbare` build keeps the manifest `deny` and the
  allowance scoped to the generated module.
- Secrets never enter Multiproof values, Stack values, or logs. A
  Multiproof carries public values, a verifier transcript, and a prover
  transcript. A key handle names a secret key, but it does not contain
  the secret key.
- Multiproof equality is not constant time. A Multiproof carries no secret
  material, so timing leakage over the comparison exposes nothing secret.
  Use `PartialEq` directly.

## CI Trust Model

The CI runs on self-hosted runners. Those runners execute code from
branches of this same repository, so a pushed branch builds on them
with repository-scoped permissions. The `if:` guards exclude forked
pull requests: a fork pull request never runs on the self-hosted pool.
The maintainers accept the remaining same-repository trust risk
(this records the accepted risk of audit finding XC-11).
