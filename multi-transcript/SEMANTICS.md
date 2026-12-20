# Run semantics of the stack instructions

This document states the run semantics of the stack instruction set of
`multi-transcript` for the instruction tags 0 to 30. The crate itself
executes nothing: it carries the instruction wire, the role rules, the
caps, and the static shape check. An interpreter of the instruction set
implements the rules of this document. One interpreter exists in every engine that defines its own
instruction set over the same table. The interpreter of `provenance-log`
is the only interpreter today.

The instruction tags 0 to 30 keep one meaning and one encoding in every
engine. One instruction added later obeys the same rule.

## 1. The instruction table

Each instruction is one tag and, for `push` only, one immediate
operand, and, for the two threshold instructions, one immediate operand
pair. The operand is the zero-based index of one public value of the
enclosing container. The operand pair of tags 26 and 27 is the minimum
`k` and the signer count `n` of the threshold rule. The stack notation
puts the top of the stack on the right.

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
| 20 | `check_eq_verify` | `a b --` | verifier |
| 21 | `check_ne_verify` | `a b --` | verifier |
| 22 | `check_range_verify` | `value low high --` | verifier |
| 23 | `check_prefix_verify` | `list prefix --` | verifier |
| 24 | `check_in_set_verify` | `value set --` | verifier |
| 25 | `check_member_verify` | `member group --` | verifier |
| 26 | `check_threshold(k, n)` | `message sig_1 key_1 ... sig_n key_n -- result` | verifier |
| 27 | `check_threshold_verify(k, n)` | same, result form dropped | verifier |
| 28 | `check_group_threshold_verify` | `signatures message group key-name minimum --` | verifier |
| 29 | `prove_possession` | `challenge key-handle -- proof` | prover |
| 30 | `check_possession_verify` | `message proof public-key --` | verifier |

A tag 10 to 28 and 30 instruction is a check. Tags 8, 9, and 29 are
generation instructions. The tags 20 to 25 and 28 and 30 exist as verify
forms only: the tags 20 to 25 compare operands, and the tags 28 and 30
carry no plain form to pair with. A prover carries tag 29 and rejects
every check; a verifier carries every check and rejects tag 29. The
verify form of a check pops the same operands, pushes nothing, and
treats a failed condition as a run error instead of a check result.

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
challenge operand of `sign` and of `prove_possession` accepts only the
challenge kind. A failure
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
- `check_eq_verify` and `check_ne_verify` pop the two byte values; the
  two bytes compare as a pair, so the pop order carries no meaning.
- `check_range_verify` pops `high`, then `low`, then `value`.
- `check_prefix_verify` pops the prefix, then the list.
- `check_in_set_verify` pops the set, then the value.
- `check_member_verify` pops the group, then the member.
- Tags 26 and 27 pop, from the last slot to the first, the key and then
  the signature of each slot, and then the message.
- `check_group_threshold_verify` pops the minimum, then the key name,
  then the group, then the message, then the pair list.
- `prove_possession` pops the key handle, then the challenge, like
  `sign`.
- `check_possession_verify` pops the public key, then the proof, then
  the message.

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

The tags 20 to 24 make no provider call: the interpreter compares the
operands itself, as section 5.9 states. The tags 25, 26, 27, 28, and 30
consult the membership source of section 5.10 or the provider, as
sections 5.10 to 5.14 state.

### 5.9 The operand checks of tags 20 to 24

The interpreter decides the result of each of these checks from the
operands alone. No provider call happens and no script result
applies.

- `check_eq_verify` passes when the two byte values are equal.
- `check_ne_verify` passes when the two byte values differ.
- `check_range_verify` reads three byte values that each decode as one
  canonical minimal-length varuint, and passes when
  `low <= value <= high` holds. The range test is inclusive at both
  bounds. A value that does not decode is the invalid-operand error.
- `check_prefix_verify` pops the canonical list `prefix` and the
  canonical list `list`, and passes when each item of `prefix` equals
  the item of `list` at its position. A prefix longer than the list
  fails. An empty prefix passes over any list.
- `check_in_set_verify` pops the set and the value, and passes when the
  set holds the value.

The canonical list form is the wire form of a byte string operand: the
item count as one canonical varuint, then each item as one varuint
length and its bytes. The set form is a canonical list in ascending
byte order with no item twice. A list operand that is not a canonical
list, an unordered set, and a set with one item twice are each the
invalid-operand error. The invalid-operand error is a run error and not
a verify failure: the run stops, and no check result enters the count.

### 5.10 `check_member_verify` and the membership source

`check_member_verify` pops the group, then the member, and consults the
membership source the engine supplies. The source states, for the
member and the group, whether the member is in the group. A statement
of membership makes the check pass, and a statement of no membership
makes the check fail. A source that cannot answer the lookup stops the
run with the provider error.

### 5.11 The threshold checks of tags 26 and 27

The immediate operand pair carries the minimum `k` and the signer count
`n` as two canonical varuints, and the wire rule
`1 <= k <= n <= 32` rejects every other pair at decode. The
instruction pops `1 + 2n` values: the message, then `n` slots, each one
signature and the key handle of its signer.

The rules of one run of the check:

- The signature operand of a slot may be the empty byte string; an
  empty signature is an absent slot. The run skips an absent slot and
  makes no provider call for it.
- Before it calls the provider, the run compares the keys of the slots.
  Two slots that carry the same key stop the run with the
  duplicate-key error, and no provider call of the check has run at
  that point.
- The run hands each non-absent slot to the provider in slot order,
  first to last, and the provider states whether the detached
  signature verifies over the message under the key that the handle
  names. The run stops at a provider error.
- A one-time leaf that a slot consumed stays consumed when the
  threshold as a whole fails.
- The check passes when at least `k` non-absent slots verify, and
  fails otherwise.

The plain form of tag 26 pushes its result under the run flow of
section 6: a pass stops the run, and a failure adds 1 to the count and
pushes a failure value. The verify form of tag 27 pushes nothing and
treats the unmet minimum as the verify-failed error.

### 5.12 `check_group_threshold_verify`

`check_group_threshold_verify` pops the minimum, the key name, the
group, the message, and the pair list. The operands:

- The pair list is a canonical list of pairs: the pair count as one
  varuint, then each pair as one length-prefixed member and one
  length-prefixed canonical list of the signatures of the member. The
  pairs sit in ascending member byte order, no member appears twice,
  and the list carries at most 32 pairs. A different order, a member
  twice, and more than 32 pairs are each the invalid-operand error.
- The minimum operand is a byte string that decodes as one canonical
  varuint of at least 1. A different form is the invalid-operand error.
- The engine reads the keys of each member under the key name through
  its key table.

A pair is valid when every part holds: the member is in the group
under the membership source of section 5.10, the key table holds keys
of the member under the key name, the signature count meets the
engine's requirement, and each signature verifies over the message
under the key of the member's key set at the same position. The
signature at a position verifies against the key at that position, and
never against another key of the set.

The run consults the membership source, then the key table, then the
provider for the signatures of each pair, in pair order. A membership
lookup that cannot answer and a failed provider call each stop the run
with the provider error. A member with no key under the key name
states no keys: the pair is not valid, and the check fails; it is not
a run error. One invalid pair fails the check.

The check passes when every pair is valid and the pair count is greater
than or equal to the minimum. One invalid pair fails the check. The
verify form pushes nothing and treats the failed check as the
verify-failed error.

### 5.13 `prove_possession`

`prove_possession` pops the key handle, then the challenge, and pushes
the proof bytes of the possession of the key that the handle names.
The rules:

- The challenge operand must be a challenge value that a `squeeze` of
  the same run produced. A bytes value there is the
  operand-not-challenge error, as for `sign`.
- The provider selects the generator of the proof for the algorithm of
  the key. The proof starts with the canonical varuint sigil of its
  generator, and the sigil names the generator that section 5.14
  checks with. For a signature generator, the proof is one Multisig,
  and the Multisig sigil is the generator sigil; the proof carries no
  second prefix.
- A verifier transcript carries no `prove_possession`. The wire layer
  rejects it.

### 5.14 `check_possession_verify`

`check_possession_verify` pops the public key, the proof, and the
message, and asks the provider whether the proof verifies. The rules:

- The proof is a byte string that starts with the canonical varuint
  sigil of its generator. A proof whose sigil does not decode is the
  invalid-operand error.
- The engine accepts the generators of its own table. A generator that
  the provider does not accept makes the check fail.
- The provider checks the proof with the generator the sigil names and
  the public key and message. A verifying proof makes the check pass,
  and a proof that does not verify makes the check fail. A failed
  provider call stops the run.

The verify form pushes nothing and treats the failed check as the
verify-failed error.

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
| `invalid-operand` | an operand the run reads in a canonical form is not in that form: a canonical varuint, a canonical list, an ascending set, a canonical pair list inside its cap, or a canonical sigil |
| `duplicate-key` | two slots of one threshold check carry the same key |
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
  pass, a failure, or a provider error; a threshold check consumes one
  entry per non-absent signature slot, and a group-threshold check
  consumes one entry per pair of its pair list, in pair order;
- the scripted result of each membership lookup, consumed in
  instruction order: a statement of membership, a statement of no
  membership, or an unavailable source; a group-threshold check
  consumes one entry per pair of its pair list, in pair order;
- the scripted member keys, each entry one member with one key name
  and its public keys; a key lookup with no entry for its member and
  name finds no keys;
- the scripted result of each possession check, consumed in
  instruction order: a verifying proof, a proof that does not verify,
  or a provider error;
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
   results, the scripted membership results, and the scripted
   generation outputs in order, and that answers each key lookup
   through the scripted key table and each possession check through
   the scripted possession results. A scripted provider error and an
   unavailable membership source make the provider call fail.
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
- `check-eq-verify-passes`
- `check-eq-verify-fails`
- `check-ne-verify-passes`
- `check-ne-verify-fails`
- `check-range-verify-passes-at-low`
- `check-range-verify-passes-at-high`
- `check-range-verify-fails-below-low`
- `check-range-verify-fails-above-high`
- `check-range-verify-noncanonical-value`
- `check-prefix-verify-passes-equal-lists`
- `check-prefix-verify-passes-longer-list`
- `check-prefix-verify-passes-empty-prefix`
- `check-prefix-verify-fails-shorter-list`
- `check-prefix-verify-fails-differing-item`
- `check-prefix-verify-noncanonical-operand`
- `check-in-set-verify-passes`
- `check-in-set-verify-fails`
- `check-in-set-verify-unordered-set`
- `check-in-set-verify-duplicate-item`
- `check-member-verify-passes`
- `check-member-verify-fails`
- `membership-source-unavailable`
- `check-threshold-plain-passes`
- `check-threshold-plain-under-minimum`
- `check-threshold-plain-duplicate-keys`
- `check-threshold-plain-provider-error`
- `check-threshold-verify-passes`
- `check-threshold-verify-fails`
- `check-group-threshold-verify-passes`
- `check-group-threshold-verify-fails-minimum-unmet`
- `check-group-threshold-verify-fails-nonmember`
- `check-group-threshold-verify-fails-member-without-key`
- `check-group-threshold-verify-fails-signature`
- `check-group-threshold-verify-unordered-pairs`
- `check-group-threshold-verify-duplicate-member`
- `check-group-threshold-verify-too-many-pairs`
- `check-group-threshold-verify-zero-minimum`
- `prove-possession-without-challenge`
- `prover-proves-possession`
- `check-possession-verify-passes`
- `check-possession-verify-fails`
- `check-possession-verify-undecodable-sigil`

Two vectors of the table are extra beyond the minimum case list:
`prover-signs-challenge` proves the proof-bytes outcome of a successful
prover run, and `bound-reference-pushes` proves a `push` of a bound
reference. Several vectors of the tags 20 to 30 pin a boundary of their
rule on more than the one case, so each name names its subcase.
