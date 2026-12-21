# Schemas

The VBARE schemas of `multi-proof`. The Rust side lives in
`src/serde/vbare`.

The build script compiles each file `v<version>.bare` of each folder
into one Rust module of `OUT_DIR`. The module of `multiproof/v1.bare`
is `multiproof_v1`: one module per folder and version, the folder and
the version joined by an underscore.

A sealed message is the schema version as a little-endian `u16` of two
bytes, and then the BARE body. The `Versioned` envelope of the type
frames the message, and the `vbare` runtime rejects a truncated input,
trailing bytes, a varuint that is not in its shortest form, a varuint
above 64 bits, and an unknown version header. The versions of each type
start at `v1.bare`. A released version file stays unchanged. A change
of a type adds the next version file.

## multiproof

The versioned BARE schema of the Multiproof container. The schema is
self-contained: it carries its own copy of the `Instruction` union and
of the `Transcript` type that the `transcript` folder of
`multi-transcript` defines, because a schema file holds no cross-crate
copy. The copies follow the instruction table of `multi-transcript`
one member and one tag at a time, and a test of this crate pins the
equality of the two union definitions, so the copies never drift.
