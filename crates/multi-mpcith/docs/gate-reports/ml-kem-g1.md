<!-- SPDX-License-Identifier: Apache-2.0 -->

# Gate G1 — ML-KEM key generation feasibility

Decision: **FAIL**. Both `ml-kem-768-vg-v1` and `ml-kem-1024-vg-v1` stay
registered but inactive (`GatePending`). The measured circuit size makes a
KKW18 proof at the default parameter point about two orders of magnitude
larger than the 2 MB gate cap, and larger than the 16 MiB family proof cap
itself, so the engine refuses the circuit before any proof work. Fail-closed
publishing holds: an entry cannot publish a public key of these codec
classes, unchanged from before this report.

## Measured circuit size

The circuits live in `multi-mpcith/src/ml_kem.rs` and build the
`ML-KEM.KeyGen_internal(d, z) -> ek` relation of FIPS 203 over the 64-byte
seed witness. The gate counts come from the allocation-free tally walk that
`circuit_gate_stats` performs; the same walk is pinned in
`multi-mpcith/tests/kat/ml_kem_kat.rs`, and the pin test fails if the counts
drift.

| Suite | Inputs | AND gates | Total gates | Outputs |
|-------|-------:|----------:|------------:|--------:|
| ML-KEM-768 | 512 | 34,032,564 | 80,258,276 | 9,472 |
| ML-KEM-1024 | 512 | 57,281,280 | 133,813,224 | 12,544 |

Every gate count exceeds the engine cap `CAP_GATES = 2^20` by over twenty
times for ML-KEM-768 and by a factor of over one hundred for ML-KEM-1024.
`shape::validate` rejects the circuits with `InvalidCircuit("gate count
exceeds the engine cap")` before the engine clones anything; the slow
known-answer test pins this refusal. No proof, challenge expansion, or
witness materialization runs at this size.

## Parameters

The parameter point is the family default `KkwParams::picnic3_l1`:
`(N, M, tau) = (16, 250, 36)`. No smaller `(N, tau)` point reaches a
different decision: the response blocks dominate the proof size, and the
packed broadcast message of one checked repetition alone already exceeds
the 2 MB gate cap by about two times (see the table below), so shrinking
`tau` changes nothing material.

## Proof-size arithmetic

The proof framing is `multi-mpcith/src/proof.rs`. A proof carries a
22-byte header, the 32-byte Fiat-Shamir digest, one instance-tree opening of
at most `tau * log2(256) = 36 * 8 = 288` entries of 36 bytes, one 32-byte
`Cv` value per unchecked repetition (`M - tau = 214`), and one response
block per checked repetition.

One response block holds the party-tree opening (`2 + 4 * 36 = 146` bytes),
the packed auxiliary bits when the opened party is not the last one
(`ceil(AND / 8)` bytes), the packed masked key (64 bytes), the packed
broadcast message (`ceil((AND + outputs) / 8)` bytes), and a 32-byte party
commitment.

The broadcast message and the auxiliary bits alone give the lower bound of
the response block; both are far past every cap:

| Suite | Broadcast message (B) | Auxiliary bits (B) | Response block, with and without aux (B) |
|-------|----------------------:|-------------------:|-----------------------------------------|
| ML-KEM-768 | 4,255,255 | 4,254,071 | 8,509,568 / 4,255,497 |
| ML-KEM-1024 | 7,161,728 | 7,160,160 | 14,322,130 / 7,161,970 |

Thirty-six checked repetitions multiply these; together with the fixed
framing the totals are:

| Suite | Proof size, lower bound | Proof size, upper bound | Against the 2 MB gate cap | Against the 16 MiB family cap |
|-------|------------------------:|------------------------:|--------------------------:|------------------------------:|
| ML-KEM-768 | 153,204,798 B (~146 MiB) | 306,361,722 B (~292 MiB) | 73x to 146x over | 9x to 18x over |
| ML-KEM-1024 | 257,837,826 B (~246 MiB) | 515,613,954 B (~492 MiB) | 123x to 246x over | 15x to 31x over |

The lower bound assumes every opened party is the last party of the
sixteen-party tree, so no auxiliary bit block rides along, and carries only
the 2-byte length prefix of the instance-tree opening; the true minimum adds
a nonempty instance-tree opening whose length depends on how the digest
clusters the checked repetitions, from a few entries up to the 288-entry
bound, immaterial at this scale. The upper bound assumes every checked
repetition carries the auxiliary block and the 288-entry instance opening.
The true value sits inside the band and every point in it fails. The family proof cap `MAX_PROOF_BYTES = 16 MiB` rejects the framed
proof with `ProofTooLarge` before the verifier does anything else.

## Measured wall-clock times

No prove or verify time is measurable, because the engine refuses the
circuit at installation; the times do not exist at the default parameter
point on this or any other machine. The recorded timing is the release-mode
gate-accounting walk (`multi-mpcith/benches/verify_cost.rs`, criterion,
10 samples) over one full circuit emission. The walk is an allocation-free
counter pass, so its cost bounds the gate-emission share of any real
proving walk from below and says nothing about the mask or message work a
real prover adds:

| Suite | Tally walk |
|-------|-----------:|
| ML-KEM-768 | 9.75 ms |
| ML-KEM-1024 | 19.18 ms |

The wall-clock cap of the gate rule therefore never registered: there is
nothing to verify, and the cap question only opens with a proof framework
that fits this circuit size.

## Circuit-faithfulness security argument

The circuit must compute exactly the FIPS 203 key generation to prove a
real key publication. The evidence:

1. **Reference byte equality.** For three fixed `(d, z)` seed witnesses and
   both suites, `evaluate_keygen` returns the same 1,184- or 1,568-byte
   encoded public key as the `ml-kem = 0.3` crate's `from_seed`. The slow
   known-answer test also derives the public key from the same seed through
   the multi-key view and gets equal bytes. Six blake3 digests of the
   encoded keys are pinned, so any semantic drift moves a pin.
2. **Witness-domain behavior.** A flipped bit inside the `d` domain changes
   the derived key; a flipped bit inside the `z` domain leaves the encoded
   key equal, because only `d` feeds the gates. The witness layout matches
   the multi-key view, which stores ML-KEM private keys as `d || z`.
3. **Component oracles.** The NTT, the base-case products, the centered
   binomial sampler, `SampleNTT`, and the Keccak permutation all carry
   unit tests against independent plain-integer models recomputed with
   explicit modular arithmetic, and the sponge tests pin SHA3-512, SHAKE128,
   and SHAKE256 outputs against the `sha3` crate, including the five-block
   extended output of the SampleNTT pool.
4. **Output encoding.** The statement equals the encoded public key bit
   stream in wire order: `t_hat` coefficient bits ascend in the `12c + b`
   coefficient enumeration and `rho` closes the stream. The structural test
   pins the one-to-wire relationship: the output wires are one strictly
   ascending, contiguous run of real XOR gates above the body, every output
   XOR takes the shared constant-false wire as one leg, and the byte packing
   through `mpc::pack_bits_lsb` matches the witness convention.
5. **Sampler determinism.** The rejection sampler draws from a fixed
   840-byte pool of 560 candidates per call. The accepted count sits far
   above the required 256 with overwhelming probability (a Chernoff bound
   puts the pool exhaustion probability below `2^-109` per call), and a pool
   that does exhaust pads the remaining coefficients with zeros, so the
   circuit keeps a loop-free shape and a deterministic size at all times.

## What would change the decision

The decision flips only when a proof of this circuit fits the cap: a batch
or streaming proof framework, a smaller `N` with a correspondingly large
`tau`, or a completely different repetition structure that moves the
per-party broadcast out of the per-instance payload. Until such a change
lands and re-measures under this gate, publishing an ML-KEM public key
through the registry stays impossible, which is the fail-closed family
behavior this gate preserves.