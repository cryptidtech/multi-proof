# Schemas

The VBARE schemas of `multi-proof-wire`. The Rust side lives in `src`.

The build script compiles each file `v<version>.bare` of each folder into one Rust module of `OUT_DIR`. The module of `transcript/v1.bare` is `transcript_v1`, and the module of `multiproof/v1.bare` is `multiproof_v1`: one module per folder and version, the folder and the version joined by an underscore.

A sealed message is the schema version as a little-endian `u16` of two bytes, and then the BARE body. The `Versioned` envelope of the type frames the message, and the `vbare` runtime rejects a truncated input, trailing bytes, a varuint that is not in its shortest form, a varuint above 64 bits, and an unknown version header. The versions of each type start at `v1.bare`. A released version file stays unchanged. A change of a type adds the next version file.

The schema of the `multiproof` folder is self-contained: it carries its own copy of the `Instruction` union and of the `Transcript` type that the `transcript` folder defines, because a schema file holds no cross-folder copy. The copies follow the `transcript` folder, so one change of the instruction table is one new `transcript` version, and the next `multiproof` version carries the changed copies.

The repository commits the schemas and not the generated code.

## transcript

The folder holds the VBARE form of the Multiproof transcript.

### `v1`

The top-level type `Transcript` is the ordered instruction list of one Multiproof, in one field:

| Field | Type | Meaning |
| --- | --- | --- |
| `instructions` | `list<Instruction>` | the transcript instructions, in run order |

The `Instruction` union holds one member per tag of the instruction table, tags 0 to 30. The union tag of a member equals the wire tag of the instruction, and the member name mirrors the Rust variant of `multi-transcript`. `Push` carries one field, and the two threshold instructions carry two fields each; every other member carries no value.

| Member | Tag | Fields | Meaning |
| --- | --- | --- | --- |
| `Push` | 0 | `index: uint` | the zero-based index of a public value of the enclosing Multiproof |
| `Pop` | 1 | — | remove the top value |
| `Dup` | 2 | — | copy the top value |
| `Over` | 3 | — | copy the second value to the top |
| `Swap` | 4 | — | exchange the top two values |
| `Absorb` | 5 | — | absorb `data` under `label` into the transcript state |
| `Squeeze` | 6 | — | squeeze 64 challenge octets under `label` |
| `Hash` | 7 | — | multihash `data` with the hash codec of `codec` |
| `Sign` | 8 | — | sign the challenge over the key that the handle names |
| `Encapsulate` | 9 | — | seal `plaintext` to `public-key` |
| `CheckDecapsulate` | 10 | — | open `sealed` and compare the plaintext with `expected` |
| `CheckDecapsulateVerify` | 11 | — | the verify form of `CheckDecapsulate` |
| `CheckCombinedSignature` | 12 | — | check a combined signature under `public-key` |
| `CheckCombinedSignatureVerify` | 13 | — | the verify form of `CheckCombinedSignature` |
| `CheckDetachedSignature` | 14 | — | check a detached signature over `msg` |
| `CheckDetachedSignatureVerify` | 15 | — | the verify form of `CheckDetachedSignature` |
| `CheckPreimage` | 16 | — | hash `preimage` and compare the result with `digest` |
| `CheckPreimageVerify` | 17 | — | the verify form of `CheckPreimage` |
| `CheckMpcith` | 18 | — | check an MPC-in-the-head proof of the circuit relation |
| `CheckMpcithVerify` | 19 | — | the verify form of `CheckMpcith` |
| `CheckEqVerify` | 20 | — | the two byte values are equal |
| `CheckNeVerify` | 21 | — | the two byte values differ |
| `CheckRangeVerify` | 22 | — | canonical varuints in range `low <= value <= high` |
| `CheckPrefixVerify` | 23 | — | each item of `prefix` equals the item of `list` at its position |
| `CheckInSetVerify` | 24 | — | the canonically ordered set `set` holds `value` |
| `CheckMemberVerify` | 25 | — | the membership source states that `member` is in `group` |
| `CheckThreshold` | 26 | `minimum: uint`, `signers: uint` | a minimum of the `n` detached signatures verify over the message |
| `CheckThresholdVerify` | 27 | `minimum: uint`, `signers: uint` | the verify form of `CheckThreshold` |
| `CheckGroupThresholdVerify` | 28 | — | a minimum of the members of `group` signed `message` |
| `ProvePossession` | 29 | — | a proof of possession of the key that the handle names |
| `CheckPossessionVerify` | 30 | — | the proof of possession of `public-key` verifies over `message` |

`minimum` is the minimum signer count and `signers` is the signer count of the operand pair, with `1 <= minimum <= signers <= 32` under the `multi-transcript` rule. The wire carries both as plain BARE `uint` values, because the pair rule is a semantic of the owner crate and not a wire rule.

| Item | Value |
| --- | --- |
| Folder | `transcript` |
| Versions | `v1.bare` |
| Types | `Instruction`, `Transcript` |
| Owner crate | `multi-transcript` |
| Uses | The sealed bytes are content-addressed for hashing, signed, stored, and sent. |

## multiproof

The folder holds the VBARE form of the Multiproof container.

### `v1`

The top-level type `Multiproof` is the container of one Multiproof:

| Field | Type | Meaning |
| --- | --- | --- |
| `purpose` | `data` | the sealed VBARE bytes of the purpose value type of the consumer |
| `family` | `data` | the sealed VBARE bytes of the family value type of the consumer |
| `public_values` | `list<PublicValue>` | the public values, in index order; index `i` names entry `i` |
| `verifier` | `Transcript` | the transcript of the run without generated proof data |
| `prover` | `Transcript` | the transcript of the run under a prover role; a missing prover is the empty list |

The `PublicValue` union holds one member per tag of the multiformats wire of the container, the same two tags as the multiformats value forms:

| Member | Tag | Payload | Meaning |
| --- | --- | --- | --- |
| `Bytes` | 0 | `data` | one value in bytes |
| `Reference` | 1 | `str` | the reference name of one value |

The rule of public value 0: the first public value is a `Bytes` member whose content is the BARE `uint` bytes of the hash codec of the run, equal to the multiformats varuint bytes of the same code. Every consumer reads the codec from that entry, and the hash instructions of the transcripts interpret the `codec` operand against it.

The schema carries its own copy of the `Instruction` union and of the `Transcript` type of the `transcript` folder, with the same member list, tags, and fields. No separate document section exists for the copy.

| Item | Value |
| --- | --- |
| Folder | `multiproof` |
| Versions | `v1.bare` |
| Types | `PublicValue`, `Multiproof` |
| Owner crate | `multi-proof` |
| Uses | The sealed bytes are content-addressed for hashing, signed, stored, and sent. |
