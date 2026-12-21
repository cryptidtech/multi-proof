# Schemas

The VBARE schemas of `multi-transcript`. The Rust side lives in
`src/serde/vbare`.

The build script compiles each file `v<version>.bare` of each folder
into one Rust module of `OUT_DIR`. The module of `transcript/v1.bare`
is `transcript_v1`: one module per folder and version, the folder and
the version joined by an underscore.

A sealed message is the schema version as a little-endian `u16` of two
bytes, and then the BARE body. The `Versioned` envelope of the type
frames the message, and the `vbare` runtime rejects a truncated input,
trailing bytes, a varuint that is not in its shortest form, a varuint
above 64 bits, and an unknown version header. The versions of each type
start at `v1.bare`. A released version file stays unchanged. A change
of a type adds the next version file.

## transcript

The versioned BARE schema of the Multiproof transcript. The union tag
of an `Instruction` member equals the wire tag of the same instruction
of the `multi-transcript` instruction table, so the union member list
and the tags below must not change. `Push` carries the zero-based index
of a public value of the enclosing Multiproof. `CheckThreshold` and
`CheckThresholdVerify` carry their immediate operand pair of the
minimum signer count and the signer count. Every other member carries
no value.
