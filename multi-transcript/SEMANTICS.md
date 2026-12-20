# Run semantics of the stack instructions

This document states the run semantics of the stack instruction set of
`multi-transcript` for the instruction tags 0 to 19. The crate itself
executes nothing: it carries the instruction wire, the role rules, the
caps, and the static shape check. An interpreter of the instruction set
implements the rules of this document. One interpreter exists in every engine that defines its own
instruction set over the same table. The interpreter of `provenance-log`
is the only interpreter today.

The instruction tags 0 to 19 keep one meaning and one encoding in every
engine. One instruction added later obeys the same rule.

## 1. The instruction table

Each instruction is one tag and, for `push` only, one immediate
operand. The operand is the zero-based index of one public value of the
enclosing container. The stack notation puts the top of the stack on
the right.

| Tag | Instruction | Stack effect | Runs in |
|----:|-------------|--------------|---------|
| 0 | `push(i)` | `-- v` | both |
| 1 | `pop` | `v --` | both |
| 2 | `dup` | `v -- v v` | both |
| 3 | `over` | `a b -- a b a` | both |
| 4 | `swap` | `a b -- b a` | both |
| 5 | `absorb` | `label data --` | both |
| 6 | `squeeze` | `label len -- challenge` | both |
| 7 | `hash` | `data codec -- digest` | both |
| 8 | `sign` | `challenge key-handle -- signature` | prover |
| 9 | `encapsulate` | `plaintext public-key -- sealed` | prover |
| 10 | `check_decapsulate` | `sealed expected key-handle -- result` | verifier |
| 11 | `check_decapsulate_verify` | `sealed expected key-handle --` | verifier |
| 12 | `check_combined_signature` | `signature expected-msg public-key -- result` | verifier |
| 13 | `check_combined_signature_verify` | same, result form dropped | verifier |
| 14 | `check_detached_signature` | `signature msg public-key -- result` | verifier |
| 15 | `check_detached_signature_verify` | same, result form dropped | verifier |
| 16 | `check_preimage` | `preimage digest -- result` | verifier |
| 17 | `check_preimage_verify` | same, result form dropped | verifier |
| 18 | `check_mpcith` | `proof seed public-key circuit-steps -- result` | verifier |
| 19 | `check_mpcith_verify` | same, result form dropped | verifier |

A tag 10 to 19 instruction is a check. Tags 8 and 9 are generation
instructions. The verify form of a check pops the same operands, pushes
nothing, and treats a failed condition as a run error instead of a
check result.

## 2. Run state and lifecycle

- A run starts with an empty stack, a fresh transcript state, and a
  check count of 0. An interpreter rejects a caller stack that is not
  empty.
- A run runs once. A second run of the same run object is an error.
- The transcript state initializes under the domain the interpreter
  defines. The conformance vectors of section 10 pin no transcript byte
  output, so the domain stays a property of the interpreter.
- A run walks the instructions of the transcript in order and stops on
  the first pass of a plain check, or on an error.

## 3. Value kinds

The stack holds one of four value kinds:

- **bytes**: a byte string. Produced by `push`, `hash`, `sign`,
  `encapsulate`, or a provider output.
- **challenge**: the byte string of one `squeeze` of the same run. The
  kind records the provenance; no other path produces it.
- **failure**: the result of one plain check that failed.
- **success with a count**: the result of one plain check that passed,
  with the check count at the pass.

A byte operand accepts both the bytes kind and the challenge kind. The
challenge operand of `sign` accepts only the challenge kind. A failure
or success value as a byte operand is the operand-not-bytes error. Each
value that enters the run carries at most the value cap of section 7,
as the wire layer caps each public value and each reference name before
a run.

## 4. Operand reads

Each instruction pops its operands from the top of the stack, in the
reverse order of the stack notation: the rightmost named operand comes
off the stack first.

- `absorb` pops the data, then the label.
- `squeeze` pops the length, then the label.
- `hash` pops the codec, then the data.
- `sign` pops the key handle, then the challenge.
- `encapsulate` pops the public key, then the plaintext.
- `check_decapsulate[_verify]` pop the key handle, the expected
  plaintext, and the sealed box, in that order.
- `check_combined_signature[_verify]` pop the public key, the expected
  message, and the signature.
- `check_detached_signature[_verify]` pop the public key, the message,
  and the signature.
- `check_preimage[_verify]` pop the digest, then the preimage.
- `check_mpcith[_verify]` pop the circuit steps, the public key, the
  seed, and the proof.

A pop from an empty stack, or a depth above the cap, is a
stack-violation error. The static shape check of the wire layer rejects
an underflow before a run, and the run reenforces the cap. Each value
that enters the run carries at most the value cap of section 7: the
wire layer caps each public value and each reference name before a
run.

## 5. Instruction rules

### 5.1 `push(i)`

The immediate `i` names a public value of the container value table.
The interpreter resolves the value:

- A table entry of literal bytes pushes a bytes value with those bytes.
- A table entry of a reference pushes the bytes the name binds to.
  The interpreter resolves the name through its reference bindings and
  its context. A name with no binding stops the run. Each engine states
  its own result for that stop: the interpreter of `provenance-log`
  states the unresolved-reference error, and the conformance harness
  resolves the vectors on that result.
- An index outside the table is an error at run time. The container
  decoder rejects it before a run as well.

### 5.2 `pop`, `dup`, `over`, `swap`

These instructions act on the stack kinds alone. `pop` removes the top
value, `dup` copies it, `over` copies the second value to the top, and
`swap` exchanges the top two values.

### 5.3 `absorb`

`absorb` pops the data and the label and absorbs the pair into the
transcript state under the label. The instruction pushes nothing.

### 5.4 `squeeze`

`squeeze` pops the length, then the label, and pushes a challenge
value. The rules:

- The length operand is a byte string that must decode as one
  canonical minimal-length unsigned varuint. A different form is the
  invalid-squeeze-length error.
- 0 is a valid length and gives an empty challenge.
- A length above the squeeze cap of 1024 octets is the
  squeeze-too-large error.
- The challenge is exactly the requested number of octets.
- The run consumes and advances the transcript state at each `squeeze`,
  so two `squeeze` instructions of one run give two different
  challenges.

### 5.5 `hash`

`hash` pops the codec, then the data, and pushes the digest bytes. The
rules:

- The codec operand is a byte string that must decode as one canonical
  minimal-length unsigned varuint, the numeric codec of the `multihash`
  table. A different form is the invalid-codec error.
- The provider hashes the data with the function the codec names and
  returns the digest bytes as one bytes value.

### 5.6 `sign`

`sign` pops the key handle, then the challenge, and pushes the
signature bytes. The rules:

- The challenge operand must be a challenge value that a `squeeze` of
  the same run produced. A bytes value there is the
  operand-not-challenge error.
- The provider signs the challenge over the key that the handle names.
- A verifier transcript carries no `sign`. The wire layer rejects it.
- An empty prover transcript does not run, and a prover transcript
  carries at least one generation instruction.

### 5.7 `encapsulate`

`encapsulate` pops the public key, then the plaintext, and pushes the
sealed bytes. The provider seals the plaintext to the public key.

### 5.8 The checks

Each check hands its operands to the provider and gets a check result.
The provider decides the cryptographic truth:

- `check_decapsulate[_verify]`: the provider opens the sealed box with
  the key that the key-handle names and compares the plaintext with the
  expected bytes.
- `check_combined_signature[_verify]`: the provider checks the combined
  signature under the public key, and the message that the signature
  carries must equal the expected message byte for byte.
- `check_detached_signature[_verify]`: the provider checks the detached
  signature over the message under the public key.
- `check_preimage[_verify]`: the provider hashes the preimage and
  compares the result with the digest. The provider derives the hash
  function from the digest.
- `check_mpcith[_verify]`: the provider checks the proof of the circuit
  relation that the circuit steps describe, for the public key, with
  the seed as its Fiat-Shamir seed.

## 6. Run flow

- A **plain check** that passes pushes a success value with the current
  check count and stops the run. The count is the number of plain
  checks that failed before the pass.
- A **plain check** that fails adds 1 to the count and pushes a failure
  value. The run continues.
- A **verify form** that passes pushes nothing and does not change the
  count. The run continues.
- A **verify form** that fails stops the run with the verify-failed
  error.
- A failed provider call stops the run with a provider error. A
  provider error is not a check failure and adds nothing to the count.
- One failed plain check that would raise the count above 256 stops the
  run with the check-count-cap error. The count may reach 256.

The rank of a successful run is its check count. A lower count is a
better rank. In a list of plain checks, the count is the position of
the check that passed. Each verify form is a guard: it passes or stops
the run, and it never changes the rank.

## 7. Caps

| Cap | Value |
|-----|------:|
| Instructions in one transcript | 256 |
| Depth of the run stack | 256 |
| Octets of one stack value | 1048576 |
| Octets of one squeeze | 1024 |
| Check count of one run | 256 |

The run enforces the squeeze cap and the check-count cap. The wire
layer enforces the instruction cap, the static shape check, the value
cap on each public value and each reference name before a run, and,
for a prover transcript, an end depth of exactly one value.

## 8. Run outcomes

A run of a verifier transcript gives one of:

- a pass with a check count: a plain check passed;
- the result no pass: the run reached the end of the transcript with no
  pass. Each engine states what no pass means. The interpreter of
  `provenance-log` reports a verified run of no pass;
- a stop in an error of one error kind.

A run of a prover transcript gives one of:

- the proof data: the run reached the end of a transcript that carries
  no plain check, and the stack holds exactly one bytes value;
- a stop in an error of one error kind. A run that reached a pass is
  the proof-data error, because a prover run produces proof data and
  does not check it.

## 9. Error kinds

Each error stops the run. The verify-failed error and the
unresolved-reference error keep their own kinds, because each engine
states its own result for both rules.

| Kind | Stops the run when |
|------|--------------------|
| `stack-violation` | a pop misses a value, or a push crosses the depth cap |
| `operand-not-bytes` | a byte operand holds a failure or success value |
| `operand-not-challenge` | the challenge operand of `sign` holds another value kind |
| `verify-failed` | a verify form fails |
| `unresolved-reference` | a `push` reference has no binding. Each engine states its own result for the stop; the conformance harness resolves the vectors on the unresolved-reference error |
| `invalid-squeeze-length` | the length operand of `squeeze` does not decode as one canonical varuint |
| `squeeze-too-large` | the length operand of `squeeze` exceeds 1024 octets |
| `invalid-codec` | the codec operand of `hash` does not decode as one canonical varuint |
| `check-count-cap` | a failed plain check would raise the count above 256 |
| `provider` | a provider call fails |
| `proof-data` | a prover run reached a pass |
| `proof-shape` | a prover run ends without exactly one bytes value |
| `already-run` | the same run object runs a second time |
| `public-value-index` | a `push` immediate is outside the public value table |
| `unknown-instruction` | the interpreter meets an instruction tag it does not know |

An engine may merge two kinds into one reported kind when its outcome
type has no finer form. Each row name has the matching `ErrorKind`
variant of the conformance module of the same meaning, in upper camel
form: `stack-violation` is `StackViolation`, and so on. The expected
outcome `Reject` of a vector names instead the `kind()` string of the
wire error that the transcript rejects with, because that rejection is
a wire-layer fact.

## 10. Conformance vectors

The `conformance` feature of the crate carries the shared vectors. Each
interpreter proves the semantics with the same vectors.

A vector holds:

- the name of the case it covers;
- the role of the transcript;
- the public value table, each entry literal bytes or a reference name;
- the instructions in run order;
- the reference bindings, each name with its byte string;
- the scripted result of each check, consumed in instruction order: a
  pass, a failure, or a provider error;
- the scripted byte-string output of each generation instruction,
  consumed in instruction order;
- the expected outcome: a pass with a count, no pass, an error kind,
  proof bytes, or a decode rejection of one `kind()` string.

The vector scripts consume lazily. A run that stops before an
instruction consumes nothing from it, so a vector may carry a script
for a check the run never reaches.

The harness of one interpreter follows these steps:

1. Bind each reference name of the vector to its byte string.
2. Build the public value table. A literal entry keeps its bytes; a
   reference entry keeps the bytes of its binding, and a reference
   entry with no binding stays unresolved until the run.
3. Build the transcript. A vector with a decode rejection must reject
   here, with the expected `kind()` string.
4. Run the transcript with a provider that returns the scripted check
   results and the scripted generation outputs in order. A scripted
   provider error makes the provider call fail.
5. Compare the outcome with the expected outcome.

The permitted reference names of the vectors are:

- `/conformance/value-0`
- `/conformance/absent`

`/conformance/value-0` is the one name a vector binds, and
`/conformance/absent` is the name no vector binds, so the
unresolved-reference case names it. An interpreter may bind each
permitted name to the byte string of the vector before the run.

The vectors of `vectors()` cover these cases, one vector per name:

- `first-plain-check-passes`
- `second-plain-check-passes`
- `verify-form-passes-before-plain-check`
- `verify-form-fails`
- `no-plain-check-passes`
- `verifier-with-only-verify-forms`
- `sign-without-challenge`
- `prover-ends-with-two-values`
- `static-stack-underflow`
- `unresolved-reference`
- `two-squeezes`
- `provider-error`
- `prover-signs-challenge`
- `bound-reference-pushes`

Two vectors of the table are extra beyond the minimum case list:
`prover-signs-challenge` proves the proof-bytes outcome of a successful
prover run, and `bound-reference-pushes` proves a `push` of a bound
reference.
