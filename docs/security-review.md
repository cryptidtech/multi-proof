# Multi-Proof Security Review

> **Design note (2026-12-15):** this review audits the 0.4.0 tree at
> commit `7f68a48`, and the 2026-11-29 note below carries it to the 0.5.0
> design. The 0.6.0 design replaces six boundaries: B2 Statement-rule gate, B4 Context
> binding, B7 Transcript and two-stage run boundary, B9 Program container
> and pin boundary, B10 Policy, declaration, ladder boundary, and B11 Host
> run-context boundary. The review body stays unchanged as the audit
> record. This includes its historical WACC text.

This report records the security design review and the code audit of the multi-proof workspace, its member crates, and its two integration boundaries.

> **Design note (2026-11-29):** the audit body is a version-stamped snapshot of the
> reported branch and commit. The two-stage handoff it describes carried
> the sealed-checkpoint pairing; the design since replaced that pairing
> with the deposit-table handoff (a fail-closed `Open` loads the paired
> prover run's deposit table), and the transcript's checkpoint and
> sealing API is removed with its findings (`F-6A-1` covers a checkpoint
> surface that no longer exists). Read the body as the record of the
> audited state, not of the current release.

## 1. Scope and Method

### Scope

- The audit covers the multi-proof workspace on branch `feat/hardening` at commit `7f68a48`: the root crate `multi-proof 0.4.0`, and the members `multi-sponge 0.3.0`, `multi-transcript 0.1.0`, and `multi-mpcith 0.3.0`.
- The audit also covers the integration boundaries of two sibling repositories: `provenance-log` on branch `feat/hardening`, and `multi-vlad` on branch `master`.
- The remediation scope is report-only. Each confirmed fault carries a remediation recommendation instead of a fix. The audit changes no production code, no tests, and no metadata.

### Method

- The audit reads only. It changes only this report and scratch evidence outside the repository.
- Every claim cites a file, a symbol, and the line range of the audited tree. Line numbers drift without note.
- Proof-of-concept experiments live in a scratch crate outside the repository that path-depends on the workspace. PoC work uses test fixtures only. The audit uses, generates, and records no secret material.
- The audit exercises `mpcith`, `compat`, and `fips` features as needed.

### Severity rubric

| Band | Rule |
|------|------|
| Critical | Untrusted input alone defeats a core guarantee: possession, freshness, path or key binding, one-time key use, fail-closed decode, or challenge integrity. |
| High | The fault weakens a core guarantee in a composition the shipped code permits, through the documented public APIs, without preconditions beyond the documented entry points. A documented deferral does not lower the band. |
| Medium | The defect exposes a security weakness with no bypass shown inside a shipped composition. It covers cap gaps, attacker-forced DoS amplification, and cross-repository definition drift that misleads a safe independent integration. |
| Low | Hardening gaps, latent invariants, exported but unused policy surfaces, minor resource nits, and supply-chain or configuration concerns. |
| Informational | Documented residual deferrals, documentation corrections, and quality notes with no direct weakness. |

Severity measures the defect as it exists in the present composition. Both sides of one log use the log's own `update_content` composer consistently, so the `update_content` drift starts in Medium until the audit shows a shipped path that bypasses a guarantee.

### Confidence

| Level | Meaning |
|-------|---------|
| Confirmed | A reproduction or a direct code path exists. |
| Strong | Several independent citations support the fault. |
| Tentative | One citation supports the fault, and no reproduction exists. |

### Finding record

Every confirmed finding carries: a stable id, a title, the severity band, the confidence, the STRIDE class, the trust boundary, the location with file and symbol, the violated guarantee, the description, the attack sketch, the evidence, the remediation recommendation, and the prior-audit cross-reference when one exists.

### Citation and freeze rules

- The prior-audit baseline is `multi-proof-plans/security-audit.md` and `required-fixes.md`: finding ids `C1` through `C15` against commit `e13762c`, with three archived rejections. Each prior id gets one disposition: `Resolved`, `Still present`, `Superseded`, `Rejected (archived)`, or `Uncertain` with a recorded reason. A row that awaits its analysis keeps a provisional verdict.
- Old boundary ids map to this report as: old `B-10` (supply chain) to `B13`, old `B-11` (features) to `B12`, and old `B-9` (wasm relay) retired with the removed wasm surface.
- The `components/` directory holds untracked build-cache leftovers of the removed wasm surface. The audit records that fact and audits no content there.

## 2. Assets and Adversary Model

### Assets

- The core guarantees: possession, freshness, path and key binding, one-time key use, fail-closed decode, and challenge integrity.
- Secret key material and its isolation from containers.
- One-time key state, carried by the `SignStateGuard` state and its shared-log-state replacement on the integration boundary.
- Policy and declaration integrity: registry, allowlists, declarations, program pins.
- Log correctness on the provenance-log boundary: linkage, genesis, and replay.

### Adversary

- The attacker holds no credentials and reaches only network inputs.
- The attacker controls every prover-supplied field and every program container that rides entry content as untrusted bytes.
- The audit treats the host composition as trusted. Supply-chain drift is an integrity surface.
- The wasm guest language of the earlier review no longer exists. Program containers and the executor take its place.

The STRIDE analysis of section 4 re-derives this model against the 0.4.0 surface.

## 3. Trust-Boundary Map

| ID | Boundary | Key evidence |
|----|----------|--------------|
| B1 | Wire decode | `Multiproof::try_decode_from` (`src/multiproof.rs:349-431`), strict `TryFrom` (`:330-347`), caps (`:76-95`), null container (`:286-302`) |
| B2 | Statement policy | `validate_statement` (`src/role.rs:373-561`), canonical helpers (`:266-325`), proof cap (`:548-557`) |
| B3 | Proof family | `verify_proof` (`src/verifier.rs:554-571`), `src/signature.rs` low-`s` and bounds, `src/xeddsa.rs` point rules |
| B4 | Freshness and record | `src/freshness.rs` (`FRESHNESS_DOMAIN:76`, framing `:154-168`), `src/update.rs` composer and checks |
| B5 | Secret key | `src/prover.rs`. No secret type enters containers (SECURITY.md memory-safety claims) |
| B6 | One-time state | `SignStateGuard` (`src/verifier.rs:573-765`), record sites in `src/signature.rs:439-473` |
| B7 | Transcript and two-stage runs | `multi-sponge` duplex and seal, `src/host.rs` transcript ops and pairing (`:93-105`, `:1584`, `:1685-1736`, `:1832-1932`) |
| B8 | MPCitH engine | `multi-mpcith/src/{engine,proof,seed_tree,hash,shape,params}.rs`, `src/mpcith.rs`, `engine_family_verification` (`src/host.rs:2296-2317`) |
| B9 | Program containers and pins | `multi-transcript/src/{descriptor,program,instruction,wire}.rs`, `derive_prover_program` (`src/program.rs:592-630`) and the verifier-side `derive` (`src/program.rs:664`) |
| B10 | Policy, declaration, ladder | `src/policy.rs` select (`:80-94`), `src/declaration.rs` root pattern (`:206-221`, digest `:421-433`), `src/ladder.rs` (`:98-150`) |
| B11 | Host executor run surface | `src/host.rs` ops and caps (`:15-43`, `:112-119`, `:252-281`), record guard (`:846-854`), check-count and evidence ops |
| B12 | Feature configuration | `Cargo.toml` features, cfg sites, unification effects |
| B13 | Supply chain | lockfiles, KAT pins, `cargo audit`, `.github/workflows/rust.yml`, examples and benches as claim-surface reads |
| B14 | Use-case integration | The sibling call sites the use-case audit covers (record composition, guard persistence, VLAD form) |

## 4. STRIDE Analysis

The tables below carry one row per STRIDE class per boundary. Dispositions are `Mitigated` with a citation, `Open` with a candidate id, or `Not applicable` with a reason. Candidate ids (`CN1` upward) are open themes. A later code audit verifies each one, and the findings section resolves the confirmed set.

### B1 Container wire boundary

Claimed properties:

- Fail-closed decode enforces pre-allocation-bounded caps and the 16 MiB container cap (provenance-specifications/multi-proof.md:393-399, src/multiproof.rs:84-95).
- The strict `TryFrom` rejects trailing bytes, and retired sigils decode as named errors, not as missing sigils (src/multiproof.rs:50-66, :336-345).
- The container string form inherits the strict byte decode (src/multiproof.rs:98), over the external multibase layer of the `multi-util` dependency (Cargo.toml:45).

| Class | Scenario | Disposition | Evidence |
|---|---|---|---|
| Spoofing | A forged header purpose or class dispatches a wrong gate | Mitigated | Every consumer re-consults purpose and codec (src/verifier.rs:245, :437, :463-467), and `evidence_decode` reports the header only (src/host.rs:1322-1324) |
| Tampering | Non-canonical framing or trailing bytes decode again later | Mitigated | `TrailingBytes` (src/multiproof.rs:336-345) and canonical re-encode rules downstream (src/signature.rs:410-424) |
| Repudiation | The null-container exemption accepts a decode without statement rules | Mitigated | The exemption skips `validate_statement` at decode only (src/multiproof.rs:424-428), and every verify path re-gates (src/verifier.rs:244, :436, src/host.rs:1536) |
| Information disclosure | The purpose report exposes site-local band ids | Not applicable | The report reads the header only (src/host.rs:1310-1324) |
| Denial of service | Decode amplification | Mitigated | Count check before allocation (:380-382), cumulative in-loop check (:398-405), payload cap (:409-415), and 16 MiB per-value and total caps |
| Elevation of privilege | An untyped null container flows into attribute views | Mitigated | The null value is the exact default, and the views reject it (src/views.rs:207-211, src/multiproof.rs:286-302) |

Residual: a single attribute value absorbs up to 16 MiB into the canonical transcript (CN1), and the string decode pre-parses through the permissive multibase layer (CN8).

### B2 Statement-rule gate

Claimed properties:

- Purpose-then-allowlist ordering runs before any verification work, and codec consults fail closed (src/verifier.rs:447-480).
- GatePending suites fail closed, family and registry pairing holds, and sponge mode binds to the active build (src/role.rs:384-398, :528-540).
- Role names stay bounded at 64 bytes, and the suite payload cap applies to prover-role containers (src/role.rs:438-443, :494-498, :548-557).

| Class | Scenario | Disposition | Evidence |
|---|---|---|---|
| Spoofing | A wrong purpose gains admission | Mitigated | `PurposeMismatch` (src/verifier.rs:456-458) and the per-purpose allowlist |
| Tampering | Unbounded algorithm-name or comment values shape the canonical absorb | Open (CN1) | `role.rs:494-498` documents no length bound, and the values ride the absorb (src/statement.rs:142-160, :107-123) |
| Repudiation | A null container skips mandatory attributes | Mitigated | The skip stays decode-only (src/multiproof.rs:424-428), and consumers re-validate |
| Information disclosure | Site-local raw ids appear in reports | Not applicable | Documented meaning (src/host.rs:1310-1317) |
| Denial of service | A verifier-role container escapes the per-suite proof cap | Open (CN2) | The proof cap consults the prover role only (src/role.rs:548-557), and the verifier-role payload bound is the transcript-crate program cap, a distinct mechanism (src/role.rs:544-547) |
| Elevation of privilege | A gate-pending suite acts as active | Mitigated | GatePending rejects closed (src/role.rs:528-530, src/prover.rs:296-300) |

Residual: value-length freedom inside the absorb list is the availability surface (CN1, CN2).

### B3 Proof-family payload boundary

Claimed properties:

- Family payloads decode completely, reject trailing bytes, and re-encode canonically (src/signature.rs:406-424).
- Low-s enforcement normalizes with the `s' = n - s` rule (src/signature.rs:230-242, src/prover.rs:385, orders :87-104).
- XEdDSA enforces canonical `u` and the full point-validation lift matrix (src/xeddsa.rs:106-128).

| Class | Scenario | Disposition | Evidence |
|---|---|---|---|
| Spoofing | A proof speaks for a key the statement does not publish | Mitigated | The key must equal the public-key attribute and match the codec (src/signature.rs:448-456) |
| Tampering | Malleable or non-canonical framing survives decode | Mitigated | Trailing rejection (:410-415) and the re-encode rule (:416-424) |
| Repudiation | A high-s re-serialization re-verifies | Mitigated | `require_low_s` (src/signature.rs:461) |
| Information disclosure | Secret key material enters containers | Not applicable | Only proofs and advanced keys leave, and no secret type enters a payload (src/prover.rs:346-365) |
| Denial of service | An oversized family payload | Mitigated | Suite caps for the prover role (src/registry.rs:32-47, :604-611) |
| Elevation of privilege | Small-order or mixed-order XEdDSA public keys | Mitigated | Canonical `u` plus the lift matrix (src/xeddsa.rs:106-128) |

Residual, regraded by the low-s code audit: the claim carries no verifier-side low-s bound for secp256k1 is refuted. The only shipped secp256k1 statement codec (`es256k-msig-v1`) rides the bound table with its half-order constants (`src/signature.rs:212`), and `require_low_s` enforces the bound unconditionally (`:461`) with the tests pinning both sides (`:738`, `:743-747`). The stale comments at `src/signature.rs:458-460`, `:257-259`, and `src/prover.rs:410-411` claim the old form and await repair (CN7).

### B4 Context binding

Claimed properties (freshness, path, key):

- Freshness v3 folds the whole pending record including the host-owned `log_vlad` and `update_content` (src/freshness.rs:76, :154-168, SECURITY.md:84-90).
- The path check requires a subject and compares carried position attributes only, by design (src/update.rs:176-214, :37-46).
- The key check binds the published key for the proof-of-possession kind (src/update.rs:252-291).

| Class | Scenario | Disposition | Evidence |
|---|---|---|---|
| Spoofing | Old evidence replays at a new position | Mitigated | The freshness attribute must equal the derived digest (src/freshness.rs:194-204) |
| Tampering | Evidence re-binds to a foreign record | Mitigated | The digest folds every record field including the host-owned values (src/freshness.rs:154-168, record guard src/host.rs:846-854) |
| Repudiation | Uncarried position attributes escape the comparison | Open, documented (CN9) | The check compares carried attributes only (src/update.rs:189-205), and uncarried fields bind transitively through the freshness digest |
| Information disclosure | — | Not applicable | The binding checks leak no extra state |
| Denial of service | — | Not applicable | The checks run linear over attributes |
| Elevation of privilege | Authorization-kind evidence claims a key it does not prove | Mitigated by design | The possession kind requires the published key (src/update.rs:257-260), and the authorization kind binds the actor key over the same fresh digest |

Residual: binding of uncarried attributes rests on the freshness digest alone (CN9, documented).

### B5 Prover core

Claimed properties:

- The placeholder challenge equals the final challenge because the absorb history excludes the family payload (src/transcript.rs:37-44, src/prover.rs:226-232).
- Registry and allowlist consults precede signature work (src/prover.rs:296-314).
- The rebuild re-runs full validation, and stateful keys return the advanced key (src/prover.rs:374-380, :389-405).

| Class | Scenario | Disposition | Evidence |
|---|---|---|---|
| Spoofing | Placeholder and final challenge diverge | Mitigated | Proof-free absorb rule (src/transcript.rs:37-44, src/prover.rs:351, :367-370) |
| Tampering | Secret material rides the container | Not applicable | The payload holds only signed, challenge, and advanced material (src/prover.rs:346-365) |
| Repudiation | — | Not applicable | Prover-side boundary |
| Information disclosure | — | Not applicable | No secret content in the output payload |
| Denial of service | — | Not applicable | Single-sign flow |
| Elevation of privilege | The prover signs an unauthorized suite | Mitigated | Unknown and GatePending suites fail closed before signature work (src/prover.rs:296-300) |

Residual: stateful leaf loss is an operational caller duty (src/prover.rs:77-81, documented).

### B6 One-time key state

Claimed properties:

- Reuse and regression rejection run per declared key, record precedes verification, and failure rolls back (src/verifier.rs:634-646, :654-661, src/signature.rs:463-475).
- Export merges only, and consumed state never shrinks (src/verifier.rs:685-740).
- Winner selection applies reuse rejection before the rungs (src/ladder.rs:129-150).

| Class | Scenario | Disposition | Evidence |
|---|---|---|---|
| Spoofing | A one-time leaf replays across entries | Mitigated at the guard, with a composition seam: the record keys on key-material bytes and the consumed query reads the declared wire bytes, so the documented selection composition misses the record (F-4B-1, exported surface unused by shipped callers). | Record and consumed query (src/verifier.rs:634-646, :671-675, src/ladder.rs:133-139) |
| Tampering | An attacker-trimmed record imports | Mitigated | Import appends only, and duplicate key or position, truncation, and trailing bytes reject (src/verifier.rs:712-740) |
| Repudiation | A rollback hides a consumed leaf | Not applicable | Rollback runs on verify failure only (src/signature.rs:471-474) |
| Information disclosure | — | Not applicable | The state carries key positions only |
| Denial of service | Huge claimed counts ride an import blob | Mitigated | Import pre-allocates nothing, each entry consumes at least 2 bytes, and truncation rejects (src/verifier.rs:714-734) |
| Elevation of privilege | A stateful verify runs without a guard | Mitigated | `StatefulKeyUnguarded` fires before crypto work (src/signature.rs:437-441), and the program runs thread guards (src/host.rs:2073, :2231-2234) |

Residual: the declared-slot surface passes no guard (src/host.rs:1536), so stateful codecs fail closed there (CN3). The boundary audit extends the residual to the integration: the committed record does not cross the decode boundary (F-7A-2) and the acceptance-gate merge drops the advance duty the replay enforces (F-7A-3), so the C6 duty stays open at the integration.

### B7 Transcript and two-stage run boundary

Claimed properties:

- One namespace carries one run shape, and script and program operations stay disjoint (src/host.rs:426-439, :492-506).
- Host-owned record fields compare before any check, and a rejected guard consumes no check (src/host.rs:846-854, :1505-1509).
- Seal and open pair only blobs the host framed itself, and program runs pair on absorb equality (src/host.rs:1242-1268, :1283-1299, :1917-1927, :1942-1957).
- Programs are pinned by digest, declared-slot check instructions reject in policy runs, and the squeeze must be `sign-message` and 32 bytes (multi-transcript/src/descriptor.rs:19-29, src/verifier.rs:295-341).
- Engine proofs bind to caller-supplied FS material, and the suite layer owns the coupling (multi-mpcith lib.rs:10-34, src/host.rs:2186-2245).

| Class | Scenario | Disposition | Evidence |
|---|---|---|---|
| Spoofing | A seal replays across runs | Mitigated | Open requires equality with the host-recorded seal (src/host.rs:1286, :1946-1957) |
| Tampering | Attacker-supplied instructions ride a canonical run | Mitigated | Canonical programs reject stage and check steps (src/program.rs:447-452), role and sigil disagreement rejects at decode, and the pin digest gates (multi-transcript/src/descriptor.rs:19-29) |
| Repudiation | A governing run bypasses the statement gate through its own trace | Open, documented (CN4) | `check_sig` trusts the run trace (src/host.rs:1442-1467), and SECURITY.md:294-322 records the residual |
| Information disclosure | Reporting operations read purpose and registry data | Not applicable | Intended read-only reporting (src/host.rs:1322, :2330-2356) |
| Denial of service | Script-driven absorb and squeeze amplification | Mitigated | The cap set (src/host.rs:252-281) and `MAX_INSTRUCTIONS` 256 (multi-transcript/src/program.rs:23) |
| Elevation of privilege | An undeclared evidence slot gains admission through an earlier slot | Mitigated | First-admitting logic with no cursor, and undeclared evidence consumes no check (src/host.rs:1505-1548, :2101-2168, provenance-specifications/provenance-logs.md:555-560) |

Residual: the engine-level digest coupling stays an engine caveat for the suite layer (CN5).

### B8 MPCitH engine boundary

Claimed properties:

- Decode is fail-closed and canonical-only, with a soundness gate at 2^-128 (multi-mpcith/src/shape.rs, multi-mpcith/src/params.rs).
- Engine proofs bind to the FS seed and the statement digest, and the suite layer derives both (src/host.rs:2262-2278, :2297-2317).
- Caps bound the decode and the work.

| Class | Scenario | Disposition | Evidence |
|---|---|---|---|
| Spoofing | An attacker-chosen circuit reaches the engine arm through the run datum | Open (CN10) | The run-datum resolution serves attacker-reachable caller-supplied, deposited, and canonical-label values (src/host.rs:1627-1664, src/program.rs:274-316), `CircuitSteps::check` is self-consistency only (src/mpcith.rs:151-160), and the framed steps material is never compared to the resolved material (src/program.rs:664-701). Reachable only when a deployed verifier program names such a datum, and the policy path cannot carry `VerifyFamily` (src/verifier.rs:295-304). |
| Tampering | Binding inputs substitute into the engine | Mitigated | The suite layer derives and validates both bindings internally (src/host.rs:2262-2278, :2297-2317), and the host requires the recorded squeeze to equal the replayed binding (src/program.rs:417-427, :536-547) |
| Repudiation | State or proof replay | Not applicable | The engine is stateless, and one-time state lives in the host-boundary layers |
| Information disclosure | Cross-part-set ambiguity in the blake3 part stream | Open, low, re-verified (CN15) | The part stream carries no length separators (multi-mpcith/src/hash.rs:74-83), shape and FS coupling block exploitation in practice, and the executed PoC pins any framing flip rejecting at the re-derived binding |
| Denial of service | Malformed proof, seed tree, or gate flood | Mitigated, with the parse audit's allocation note: the opening count reserves its capacity after its count read and before any entry read (F-6B-1) | The 16 MiB proof cap (multi-mpcith/src/proof.rs:29), minimal-form canonical material, and a fail-closed tree opening (multi-mpcith/src/seed_tree.rs:215-249) |
| Elevation of privilege | Draw-budget or label abuse | Mitigated | Challenge draws beyond the budget reject with `ChallengeMismatch` (multi-mpcith/src/hash.rs:71, :157-171), and challenge label equality is enforced (multi-mpcith/src/engine.rs:479-483) |

Residual: the engine trusts the calling suite for binding, and the run path anchors the circuit to the run datum alone with no external pin (CN10). `state_positions` accepts unbacked framing by design (multi-mpcith/src/engine.rs:498-502, :876-892), and no in-repo caller enforces the documented after-verification ordering (SECURITY.md:446-448) (CN14).

### B9 Program container and pin boundary

Claimed properties:

- The descriptor digest pin rejects before execution (multi-transcript/src/descriptor.rs:53-63, src/verifier.rs:257-262).
- Strict wire decode carries instruction caps and role and side rules (multi-transcript/src/program.rs:23-37, instruction.rs:103-108).

| Class | Scenario | Disposition | Evidence |
|---|---|---|---|
| Spoofing | A malicious verifier program reaches execution | Mitigated | The policy consult runs `descriptor.check()` first (src/verifier.rs:257-262), and policy programs may carry no check instruction |
| Tampering | A program substitutes in the delegated run paths | Open, composition-residual (CN4) | Host dispatch, the container two-stage path, and the log replay trust program provenance (src/host.rs:1848-1932, provenance-log/src/container.rs:535, :557-565) instead of a descriptor pin |
| Repudiation | A run's program execution goes unattributed | Not applicable | Program containers carry no logging or acknowledgment duty, and run attribution rests on the transcript pairing the host checks (src/host.rs:1914-1927) |
| Information disclosure | Digest codec drift between builds | Mitigated | The fips-switched digest rejects pins made in the other configuration (multi-transcript/src/descriptor.rs:15-29) |
| Denial of service | Wire bombs through counts, ids, labels, or challenge values | Mitigated | The decode cap set (multi-transcript/src/program.rs:23-37) and the host re-bind (src/host.rs:252-269) |
| Elevation of privilege | A prover-side instruction appears in a verifier program | Mitigated | The side rule and the host reject (multi-transcript/src/instruction.rs:103-108, src/host.rs:1910-1911) |

Residual: pin coverage is entrypoint-only, and the delegated composition paths lean on the governing-run trust model (CN4).

### B10 Policy, declaration, ladder boundary

Claimed properties:

- The declaration digest stays stable across builds (src/declaration.rs:407-415).
- Prefix policy selection is pure and complete (src/policy.rs:74-95).
- Ladder ordering is canonical, and reuse rejection runs first (src/ladder.rs:100-150).

| Class | Scenario | Disposition | Evidence |
|---|---|---|---|
| Spoofing | Ladder tie or order manipulation | Mitigated | The rung order is fixed, and every full tie picks the earlier candidate (src/ladder.rs:100-122) |
| Tampering | A declaration digest substitutes | Mitigated | blake3 stays fixed in every build and never follows fips (src/declaration.rs:407-415) |
| Information disclosure | Class or flag byte confusion | Mitigated | Strict varuint reads in minimal form reject unknown values (src/declaration.rs:400-405, :64-70) |
| Denial of service | Slot or entry floods | Mitigated | Construct-level and wire-level bounds (src/declaration.rs:60-63, :395-405). The container audit re-checks the runtime coverage of every cap (CN16). |
| Elevation of privilege | Policy consult ambiguity | Mitigated | Longest prefix, the earlier-entry tie, and the canonical default program on no match (src/policy.rs:74-95, :101-107) |
| Repudiation | — | Not applicable | Declarations carry no logging or state behavior |

Residual: the registry still classifies every KEM suite GatePending, so the engine-family pairing rides the site-local path (the composition surface of CN10).

### B11 Host run-context boundary

Claimed properties:

- Host work stays bounded, and the record guard runs before any check (src/host.rs:846-854, :252-281).
- Challenge pairing and consumed-count honesty hold, and the two-stage handoff pairs on checkpoints.

| Class | Scenario | Disposition | Evidence |
|---|---|---|---|
| Spoofing | Attacker-served values route to the engine or family checks | Open through the engine arm (CN10). The run audit records the silent skip on the signed-challenge arm: the key binding runs only for a non-empty material ids field (F-5A-2) | The engine arm resolves the run datum (src/host.rs:2240-2283), while the signed-challenge arm checks key binding (:2205-2222) |
| Tampering | Absorb history diverges between paired runs | Mitigated | Checkpoint equality against the opened seal, and the host frames every seal (src/host.rs:1850-1856, :1914-1927, :1942-1958) |
| Repudiation | One-time state double-charges or commits phantom consumption | Mitigated in the guard, with the run audit's conformancy note: the count carries the declared check position only on the conformant feed the host does not enforce (F-5A-1, CN3) | Consumed-count rules, and the probe guard isolates before merge (src/host.rs:822-832, :1505-1548, provenance-log/src/proposal.rs:558-587) |
| Information disclosure | Squeeze or challenge spoofing | Mitigated | `check_sig` requires 32 bytes equal to the namespace squeeze, and label and length must match (src/host.rs:1449-1467, :1762-1778) |
| Denial of service | Unbounded absorb or squeeze | Mitigated | Every resolved value caps at 1 MiB (src/host.rs:1745-1755) with bounded exemptions (src/program.rs:88-97), and the sponge primitive stays uncapped by design |
| Elevation of privilege | A forged record enters the checks | Mitigated | The record guard precedes every check and consumes nothing (src/host.rs:1428-1436, src/freshness.rs:35-45) |

Residual: stateful codecs reject as unguarded through `check_sig` (src/host.rs:1465, src/verifier.rs:543-545), so they fail closed. CN3 carries the declared-slot seam.

### B12 Feature-configuration boundary

Claimed properties:

- Build features switch digests and coercions consistently (`unsafe_code` denied).
- Caps and predicates follow the build.

| Class | Scenario | Disposition | Evidence |
|---|---|---|---|
| Spoofing | — | Not applicable | Features carry no identity semantics |
| Tampering | Compat predicate drift (prior C10) | Open, narrowed (CN11) | `is_signature_codec` ORs the compat list without a gate (src/signature.rs:124-128), while the pipeline purpose consult gates it (src/verifier.rs:244-246) and pairing re-validates |
| Repudiation | — | Not applicable | Features carry no logging or state behavior |
| Information disclosure | Cross-build pin or digest confusion | Mitigated | fips switches exactly the pin and suite digest codecs and rejects across builds, and the declaration digest stays deliberately fixed (multi-transcript/src/descriptor.rs:15-29, src/declaration.rs:409-413) |
| Denial of service | Cap unification drift | Mitigated | The engine gate cap stays below the wire-decode cap with documented headroom (multi-mpcith/src/shape.rs:13, src/mpcith.rs:73-80) |
| Elevation of privilege | The engine feature is absent and an open path remains | Mitigated | No-engine rejects closed in dispatch and derivation (src/host.rs:2281-2282, src/program.rs:686-691) |

Residual: the prior cap-coverage note stands for declaration and shape caps (CN16). The unification residual now carries two staged findings beside CN11: the root's declaration digest (F-4B-4) and the multi-sponge member's checkpoint codecs (F-6A-1) both resolve only under caller feature unification, and both fail closed.

### B13 Supply-chain boundary

Claimed properties:

- The lockfile is tracked and pinned, and KAT anchors are committed constants (src/signature.rs:80-100, multi-mpcith/src/params.rs:19-22).
- CI is reproducible, and the advisory posture is declared.

| Class | Scenario | Disposition | Evidence |
|---|---|---|---|
| Spoofing | A vulnerable dependency rides the runtime graph | Open (CN12) | The lock pins the graph but carries `crypto-bigint` 0.5.5 (RUSTSEC-2026-0387), `sad-rsa` 0.2.3 (RUSTSEC-2026-0583), and `heapless` 0.9.3 (nine unsound advisories) through `multi-key` and `multi-sig` 3.0, and the manifest carries no `[advisories]` enforcement |
| Tampering | CI actions drift | Open (CN12) | `actions/checkout@v4` is tag-only, and the toolchain action floats `@stable` on three build jobs (.github/workflows/rust.yml:19-22, :41-44, :85-87, :118-121) |
| Repudiation | — | Not applicable | The layer carries no logging surface |
| Information disclosure | KAT or constant drift | Mitigated | Curve orders and half-orders are pinned constants, and engine pin tests encode reference peaks (src/signature.rs:80-100, multi-mpcith/src/params.rs:19-22) |
| Denial of service | Claim-surface explosion | Mitigated | Examples and benches compile only under their features and carry no runtime weight |
| Elevation of privilege | — | Not applicable | Build configuration cannot elevate a runtime identity |

Residual: every vulnerable crate enters through the upstream `multi-key`/`multi-sig` stack, and no workspace path exercises the named weaknesses directly, so the lockfile alone is not a policy (CN12).

### B14 Use-case integration boundary

Claimed properties:

- Two-stage pairing authorizes, governing locks succeed in order, and consumption commits only after replay succeeds (provenance-log/src/container.rs:511-588, provenance-log/src/log.rs:788-805).
- Freshness composes from the host-owned record, and the VLAD signs verifier containers only (multi-vlad/src/vlad.rs:82-100).

| Class | Scenario | Disposition | Evidence |
|---|---|---|---|
| Spoofing | An entry bypasses authorization | Mitigated, with the identity-seam note (F-7B-6) | Pairing rejects non-`SignedChallenge` locks, requires role and family forms, validates statements, and re-checks a canonical signature when the lock program carries no family check (provenance-log/src/container.rs:511-588, provenance-log/src/log.rs:749, :774-777). An entry can claim a different record VLAD than the log identifier at the acceptance gate (F-7B-6) |
| Tampering | Freshness composition drifts on `update_content` semantics | Open as a doc bug (CN13) | The specification and the log compose the ops region only, while the multi-proof doc comment names ops, locks, and unlock, and the reconciliation resolved the authority (provenance-specifications/specifications/provenance-logs.md:392-397, provenance-log/src/proposal.rs:113-131, src/freshness.rs:35-45, F-7A-1) |
| Repudiation | One-time state reuses or commits phantom consumption | Mitigated in process, open at the decode boundary (F-7A-2) | Probe-guard verify-then-merge with committed-record reuse rejection, and consumption commits only after full replay succeeds (provenance-log/src/proposal.rs:578-587, provenance-log/src/log.rs:788-805). The wire carries no record, the decoded log resets it to empty, and the gate import drops the advance duty the replay enforces (F-7A-2, F-7A-3) |
| Information disclosure | A caller supplies `update_content` or `log_vlad` | Mitigated | The host derives both from the composed pending entry, and a caller-supplied record with differing values rejects through the record guard (src/freshness.rs:35-45, provenance-log/src/log.rs:582-583) |
| Denial of service | Replay or fork work amplifies | Mitigated | Replay runs under the caps, and append replays a candidate clone before commit (provenance-log/src/log.rs:730-734, :787-800) |
| Elevation of privilege | A VLAD genesis spoof | Mitigated at the form check, open at the mounted-container seam (F-7B-1, F-7B-2) | `check_container_form` fails closed on the three prefix varuints before signing state, and stateful VLAD keys return the advanced state (multi-vlad/src/vlad.rs:82-100, :355-376). No site compares the mounted first lock to the signed container, and one public constructor reaches signing state unchecked (F-7B-1, F-7B-2) |

Residual: lock programs ride entry content only for later entries, and the first authorization gates under the site's `first_lock`, consistent with the governing-run residual (CN4). The boundary audit adds the integration residuals: the mounted first lock is never compared to the container the VLAD signed (F-7B-1), the null VLAD identifier is accepted (F-7B-3), and an entry can claim a different record VLAD (F-7B-6).

### Consolidated candidate themes

| Id | Boundary | Theme |
|----|----------|-------|
| CN1 | B1, B2 | Unbounded `comment` and `algorithm-name` values ride the canonical absorb up to the 16 MiB caps. Availability theme. PoC-confirmed with exact numbers: a container at the 16 MiB wire cap (16,777,133 bytes) absorbs 16,777,132 bytes into `attributes` and the same into `statement`, 246,723 sponge permutations, 2.00 times the wire bytes, and both lists are exempt from the run-layer value cap. |
| CN2 | B2 | Verifier-role containers escape the per-suite proof cap. Availability theme. PoC-confirmed: an 8 MiB verifier-role container decodes and validates where the prover twin rejects with `ProofTooLarge`. |
| CN3 | B6, B11 | Stateful codecs are unusable on the declared-slot surface. Fail-closed capability seam. The run audit staged the count-semantics note F-5A-1 on the same seam: the count carries the declared check position only on the conformant feed the host does not enforce. |
| CN4 | B7, B9, B14 | The governing run trusts its own trace and composition-provenance programs without a pin. Documented residual. |
| CN5 | B7, B8 | The engine statement-digest coupling rests on the suite layer. The derivation audit verified the coupling on this surface: both binding inputs derive from one immutable container in one call chain, and the caveat stands only at the direct engine boundary outside this repo. |
| CN6 | B2, B10 | A policy-pinned program may derive its challenge over a non-canonical absorb set. Config-integrity residual. The derivation audit verified the program side: the descriptor pin binds the full canonical wire form, so a pinned program derives over exactly the absorb set its pinned bytes name, the family check binds the derived challenge, and the residual is the site's config-integrity decision. |
| CN7 | B3 | secp256k1 carries no verifier-side low-s bound. `compat` builds only. The low-s code audit regrades this refuted: the only shipped secp256k1 statement codec is `es256k-msig-v1`, its half-order bound row sits in the bound table (`src/signature.rs:212`), the bound enforces unconditionally (`:461`), and the tests pin both sides. What remains is the stale comment claim the record flags for repair. |
| CN8 | B1 | The string form pre-parses through the permissive multibase layer. Verified minor: string and byte ingest agree on the container bytes, and the multibase layer accepts spelling variants. |
| CN9 | B4 | The path check compares carried attributes only. Documented design gap. The path-check audit grades it mitigated with the documented residual: the transitive binding through the freshness digest closes the replay window, and the carried-only rest is by design (`SECURITY.md:84-90`). |
| CN10 | B8, B11 | The engine-family run path anchors the circuit to the run datum with no external pin. Potential bypass through a deployed engine-family program. The engine audit staged the accessor-side note F-6B-2 in the same file: the exported `CircuitSteps` accessors unwrap a decode that rejects gate counts the construction path accepts. |
| CN11 | B12 | The compat list reaches the family predicate without a build gate. Prior C10, narrowed. PoC-confirmed in the default build at the public `verify_proof` step: every shipped entry consults before verification, so only direct `verify_proof` callers skip the consult. |
| CN12 | B13 | Vulnerable transitive dependencies, no advisory enforcement, unpinned CI actions, and CI commands that run without `--locked`. |
| CN13 | B14, B4 | The multi-proof `update_content` doc comment contradicts the specification and the log code. Doc bug with an interop hazard. The boundary reconciliation resolves it: the authority and the log code agree on the ops-only proposal content, the drift lives at three multi-proof doc sites, and the defect is documentation only (F-7A-1). |
| CN14 | B8 | The engine `state_positions` accepts unbacked proof framing by design, and the documented after-verification consumption ordering has no in-repo wiring. Integration duty. The engine audit re-verified at depth and by execution: the read is deterministic, distinct, and accepts tampered opening material, while the same bytes reject at verify, and the duplicate gate of the read is unreachable defensive code (F-6B-3). |
| CN15 | B8 | The blake3 part stream carries no length separators. Hardening. The engine audit re-verified at depth and by execution: the binding re-derives the challenge digest over the parsed parts, and any framing flip rejects at verify. |
| CN16 | B10, B8 | The container and member audits re-check the runtime enforcement of every declaration and shape cap. Carried prior item. |

Hypothesis resolution: H-N1 confirmed (CN1, PoC-confirmed with exact numbers), H-N2 refuted (PoC-confirmed with the import probes), H-N3 confirmed (PoC-confirmed on the absorb set, CN9 mitigated with the documented residual), H-N4 refuted on the verifier side with the config residual remaining on the program surface (CN6), H-N5 refuted (PoC-confirmed), H-N6 mitigated with a caveat (CN5, re-verified at depth by the derivation audit and at the engine seeding boundary, PoC-confirmed at the engine), H-N7 confirmed as a composition design fact (CN4, re-verified at depth and by execution), H-N8 confirmed present and mitigated in practice (CN15, re-verified at depth and by execution), H-N9 confirmed as designed (CN14, re-verified at depth and by execution), H-N10 refuted at the run layer (re-verified by execution), H-N11 confirmed as a doc bug (CN13, resolved at depth by the boundary reconciliation: the authority and the code agree on the ops-only proposal content and three multi-proof doc sites drift), H-N12 refuted (PoC-confirmed: the surface is unused and its rules hold, re-graded at the integration: the shipped log accepts the first verifying proposal in arrival order), H-N13 refuted by design with the documented residual (CN4, re-verified by execution, compensated on every shipped integration path), H-N14 refuted (re-verified by execution), H-N15 mitigated except CN11 (PoC-confirmed at the public step). The pipeline and state audits re-verified H-N2, H-N3, H-N4, and H-N12 at depth, the derivation audit re-verified H-N6 at depth, the engine and member audits re-verified H-N6, H-N8, and H-N9 at depth, the run audit re-verified H-N7, H-N10, H-N13, and H-N14 at depth and by execution, and the boundary audits resolved C6 and CN13 in place, re-graded H-N12 at the integration, and compensated H-N13 on the shipped paths. The remaining owning audits re-verify the rest.

## 5. Prior-Audit Dispositions

The prior audit (`multi-proof-plans/security-audit.md`, audited commit `e13762c`, 2026-10-14) recorded fifteen findings against the pre-rebuild surface and archived three rejected hypotheses. The 0.4.0 rebuild removed the wasm guests, the relay, and the serde bridge. Each row below carries the reviewed evidence and a disposition. Every owning audit confirmed and graded its rows, and the frozen verdicts below cross-reference the findings of section 6.

| Id | Pri sev | Original finding | Current quick evidence | Provisional disposition |
|----|---------|------------------|------------------------|-------------------------|
| C1 | Medium | Human-readable serde decode ran without the count and size caps | No `src/serde` module and no serde dependency or feature anywhere in the root manifest. The only ingest surfaces are the wire decode, the builder, and the string form, all strict | Superseded, confirmed |
| C2 | Medium | `Multiproof::try_from` discarded trailing bytes | The strict `TryFrom` rejects a nonzero remainder (`src/multiproof.rs:340-346`) and every ingest path uses it: wire, string form, builder round trip, and all host evidence sites (`src/host.rs:1323`, `:1360`, `:1395`, `:1415`, `:1433`, `:1464`, `:1524`, `:2379`, `src/verifier.rs:406`) | Resolved, confirmed |
| C3 | Low | Rejected in archive: `MAX_DECODED_SIZE` accounting excludes the header | `start_len` covers the whole input under the comment "Track total consumed bytes to enforce MAX_DECODED_SIZE" (`src/multiproof.rs:353-354`), so the archived refutation stands on the live wire surface | Rejected (archived), confirmed |
| C4 | Low | Docs described a `[patch.crates-io]` pin the manifest lacks | No `[patch]` section in any manifest, no `.cargo/config.toml`, and SECURITY.md states the root manifest carries none (`SECURITY.md:201-206`) | Resolved, confirmed |
| C5 | Medium | Cargo.lock files were untracked | `Cargo.lock` is tracked at commit `7f68a48`. The CI story carries one residue: the workflow jobs run `cargo check`, `cargo test`, `cargo build`, and `cargo clippy` without `--locked` (`.github/workflows/rust.yml:19-127`), and CN12 tracks the residue | Resolved, confirmed |
| C6 | Medium | `SignStateGuard` is process-local, so cross-session leaf reuse is invisible | SECURITY.md (`:412-437`) documents the residual and the shared-log-state duty, and `export`/`import` move guard state across processes. The boundary audit resolves the owning review: the exported surface is unchanged, and the log-side corollary stages the carriage gap F-7A-2 and the gate merge gap F-7A-3 | Still present (documented residual), re-verified in place |
| C7 | Medium | `compat` authorized classic codecs build-wide with no documentation | The manifest documents `compat = []` as the classic-codec authorization switch, and SECURITY.md names the feature-unification caveat | Resolved |
| C8 | Medium | Raw engine export lacked suite-layer digest coupling | `engine_family_verification` derives both binding inputs internally (`src/host.rs:2296-2317`). The engine audit re-verified the resolution on the engine side: the binding inputs reach the engine only as opaque constructor values and the squeeze cross-check precedes the install | Resolved, re-verified |
| C9 | Low | `CAP_UNSET` rows skipped the per-suite proof cap | The compile-time invariant `registry_caps_complete` forces `CAP_UNSET` rows GatePending and validation rejects every GatePending statement in both roles (`src/registry.rs:589-612`, `src/role.rs:528-530`). Dispatch rejects the Mpcith family outright (`src/verifier.rs:567-569`). The PoC pins both suite classes (`ml-kem-768-vg-v1`, `sntrup-761-vg-v1` rejecting `UnsupportedSuite` in both roles) | Resolved, confirmed |
| C10 | Medium | Compat codecs reached key publication unconditioned | `authorize_key_publication` gates the compat list behind the feature (`src/allowlist.rs:161-170`), the consult sites (`src/verifier.rs:245`, `:437`, `:465`) verify it, and the PoC pins the consult rejecting the compat codec. The one remaining seam is the public `verify_proof` step with no consult (CN11, Low) | Resolved, confirmed |
| C11 | Low | Two policy predicates lacked production call sites | `SuiteRoles::allows` has its production call site (`src/role.rs:538`), and `is_kem_pop_codec` (`src/allowlist.rs:120`) carries shipped consistency tests (`tests/registry.rs:105`, `:179`, `:332-341`), which the prior audit accepted in place of a call site | Resolved, confirmed |
| C12 | Low | Guest relay trusted host verdicts and carried test-only caps | Commit `32fc39e` removed the wasm surface, and `components/` holds untracked build debris only | Resolved |
| C13 | Medium | Live transcript derived `Clone` with no seal transition | The live `Multisponge` is not `Clone`, `seal` consumes it, and only the sealed state clones (`multi-sponge/src/lib.rs:249-288`). The derivation audit re-verified the record at citation precision, including the private sponge module and the three seal-transition tests (`multi-sponge/tests/transcript.rs:301-316`, `:324-351`, `:356-374`) | Resolved, re-verified |
| C14 | Low | Rejected in archive: non-constant-time comparison over freshness inputs | The compared operands are public evidence data and host-owned record values only (`src/freshness.rs:130-168`, `:194-204`), so the archived refutation stands | Rejected (archived), confirmed |
| C15 | Low | Rejected in archive: the `multi-key` floor could resolve lower | The floor stays `multi-key = "3.0"` and the lockfile pins `multi-key v3.0.0` (Cargo.lock:1454-1458), so the refutation stands | Rejected (archived), confirmed |

Disposition state: confirmed verdicts stand for C1, C2, C3, C4, C5, C9, C10, C11, C14, and C15. The derivation audit re-verified C13 in place, and the engine audit re-verified C8's engine-side resolution in place. The boundary audit resolved C6 in place with the corollaries F-7A-2 and F-7A-3, and C7 and C12 stand resolved by their owning audits.

## 6. Findings

The triage froze 31 findings on the audited tree (`src` at `7f68a48`, integration reads at provenance-log `0535e18` and multi-vlad `b585466`). Two independent scorers banded every finding blind to the other, and the one disagreement (F-4B-1) froze by adjudication over both verdicts, with the deciding rationale in the finding block. The bands: Critical 0, High 2, Medium 8, Low 15, Informational 6. Eight findings name a sibling repository as the primary fix site and carry the attribution in their blocks. The executed PoC battery of the appendix drives 25 experiments over the cited sites, and the findings without an experiment carry the source-verified facts both scorers confirmed.

### Critical

None. No untrusted input defeats a core guarantee through a shipped composition without a downstream fail-closed gate: each high-band finding ends at a documented integration defect with the acceptance path bounded, and no candidate met the band.

### High

#### F-7A-2 The committed consumption record does not survive decode, so the cross-instance half of P-2 stays open

- Band: High.
- Confidence: Confirmed (both scorers).
- STRIDE: Tampering (replay of consumed one-time state across the decode boundary and across processes).
- Boundary: B6, with the external half at the integration shared log state.
- Location: the carriage `provenance-log/src/log.rs:164-168` and the equality exclusion `:171-183`, the wire writer `:217-239`, the decoder reset `:313-314`, the verify borrow `:735` and `:754`, the gate seed and commit `:766-806`, the export and import APIs `src/verifier.rs:685-740`, and the acceptance criterion P-2 in `multi-proof-plans/completion-plan.md` (two verifier instances with shared state cannot accept leaf `i` twice).
- Violated guarantee: P-2. The in-process half is implemented and consistent, and the record never crosses the wire, so two instances that decode the same log bytes share one empty record.
- Description: the log carries the committed one-time consumption record as a process-local field the wire never writes. The decoder rebuilds the log with an empty record and the equality contract excludes the record from log content, so every load boundary silently resets the one-time state.
- Attack sketch: process A appends an entry whose verified containers consume one-time state `S` and commits the record in memory. Process B, or process A after a restart, decodes the log and holds an empty record, so `try_append` on a proposal reusing `S` passes the reuse check at the empty seed and the append admits it. A stateful signer that rolls back is undetected after any load boundary, and the same holds for racing processes.
- Evidence: PoC `p7_f7a2_consumption_record_does_not_survive_a_decode_round_trip` (the 25-experiment battery). The record is reconstructible in memory through the verify walk (`provenance-log/src/log.rs:663-677`, exposed at `provenance-log/src/pairs.rs:299`), but no shipped operation performs the reconstruction and nothing documents it.
- Remediation: encode the canonical record as a length-framed trailing section of the log wire, or ship a restore API that parses the blob through `OneTimePairs::parse` and rejects malformed bytes at every decode site, and expose or commit the rebuilt record from verify. Update the decode reset and the equality contract to match. Fix site provenance-log.
- Prior cross-reference: C6 (log-side corollary), P-2, F-7A-3.

#### F-7B-1 No site compares the mounted first lock to the container the VLAD signed

- Band: High.
- Confidence: Confirmed (both scorers).
- STRIDE: Tampering and elevation of privilege.
- Boundary: B14, with a B1 component.
- Location: the specification MUST `provenance-specifications/specifications/vlad.md:263-266`, the independent builder inputs `provenance-log/src/log.rs:851-858`, the accepting builder `:899-935`, the verify pass governing by the first lock alone `:749`, and the comment-only consumption of the VLAD identity bytes `provenance-log/src/container.rs:293-309`, with zero call sites of `Vlad::message()` in provenance-log.
- Violated guarantee: the VLAD specification, a provenance log built on a VLAD MUST verify that the bytes of its first-lock container equal `vlad.message()` byte for byte. No code in the integration performs the comparison. The B14 claimed property that the VLAD signs verifier containers only covers the VLAD ingest and not the log's mounted container.
- Description: a log takes the VLAD and the first lock as independent values and governs the verify pass by the mounted container alone. The signature the VLAD holds commits a container no shipped reading ever consults, so the genesis anti-forgery story (the verifier container is the signed root lock) is inert at the only surface that matters.
- Attack sketch: a deployer or assembler mounts any container as the governing first lock: a container whose framed program admits weaker declaration slots, different evidence classes, or a different canonical program. The executed experiment signs a VLAD over container `A`, mounts container `B`, and the log builds and fully verifies.
- Evidence: PoC `p7_f7b1_log_mounts_a_first_lock_the_vlad_never_signed` (the 25-experiment battery).
- Remediation: enforce both specification MUSTs where the log builds and verifies: reject a mounted first lock whose canonical bytes differ from `vlad.message()`, and reject the null VLAD identifier (F-7B-3). Correct the multi-vlad doc passages that claim the plog seeds its first lock from `vlad.message()`. Enforcement owned by provenance-log and the doc correction by multi-vlad.
- Prior cross-reference: none (new).

### Medium

#### F-4B-1 The guard record convention and the selection query convention use different key byte strings (keyspace seam)

- Band: Medium (frozen by adjudication over the two scorer verdicts, scorer A Medium and scorer B High).
- Confidence: Confirmed (both scorers).
- STRIDE: Tampering of a selection verdict.
- Boundaries: B6, B10.
- Location: the record site `src/signature.rs:463-475` (key-material bytes) against the query contract `src/ladder.rs:43-48` and `:133-139` (canonical Multikey wire bytes, `src/signature.rs:492-499`), with the one-key-one-record property at `src/verifier.rs:586-588` and the dependency framing in multi-key 3.0.0 (`src/mk.rs:291-302` wire form versus the family data views at `src/views/xmss.rs:269-273`).
- Violated guarantee: `SECURITY.md:461-468` (a reuse drops out of the selection and an all-reuse set reports `LadderExhausted`) and `src/ladder.rs:31-36` (the selection reads the reuse state the verification itself writes).
- Description: the guard records key-material bytes while the documented selection query reads canonical wire bytes, so the reuse rejection of the documented composition never fires: the consumed candidate ranks, and `LadderExhausted` is unobtainable in that composition.
- Attack sketch: a site composing selection per `SECURITY.md:461-468` feeds `declared_public_key` output into `Candidate.declared_key`, the wire-keyed query reads no record, and the ladder ranks a candidate the site already consumed. For the Ed25519 probe key the wire form ran 40 bytes against 32 material bytes. No shipped path reaches the surface (`select_winner` is exported and unused, the H-N12 refutation), and the per-winner guard verification still rejects the replayed leaf (`StatefulLeafReuse`), so the exposure is the selection-layer admission guarantee, fail-closed downstream.
- Evidence: PoC `f4b1_record_query_keyspace_seam_breaks_reuse_admission` (the 25-experiment battery).
- Remediation: carry the record-key bytes the guard holds as a dedicated candidate field for the query, or re-key the surface on material bytes with the query doc and `SECURITY.md` sites aligned. Do not re-key the record site toward wire bytes: that direction admits a differently framed encoding of one key at the guard itself.
- Prior cross-reference: none (new).

#### F-3B-1 Verifier-role containers escape the per-suite proof cap and are proof-verified by the role-blind pipeline (CN2)

- Band: Medium.
- Confidence: Confirmed (both scorers).
- STRIDE: Denial of service (resource-bound erosion), Tampering (spec invariant unenforced).
- Boundaries: B2, B12.
- Location: `src/role.rs:548-557` (the role-gated cap clause), the role-blind pipeline `src/verifier.rs:236-267`, `:169-187`, `:432-439`, `:447-480`, `:554-571`, and the 16 MiB bound `src/multiproof.rs:95` with `src/signature.rs:396-479` and `src/xeddsa.rs:332`.
- Violated guarantee: per-suite caps as a verification-work bound (`src/role.rs:517-519`, `SECURITY.md:115-117`). Spec divergence: `multi-proof.md:557` and `:1123-1126` (the unqualified role rule) versus `SECURITY.md:57` (prover-scoped).
- Description: the suite cap consults the prover role only and the pipeline is role-blind, so a verifier-role container rides the 16 MiB proof bound into a full proof verification where the prover twin rejects at the suite cap.
- Attack sketch: an attacker replays a statement of a public log position, sets role `verifier`, and carries up to 16 MiB payload: decode, gate, and binding checks pass, and `verify_proof` spends up to 16 MiB parse plus one crypto verify per container, 64x to 4096x the suite caps. The role rides the transcript, so the signature fails and the erosion is the availability margin, not a forgery.
- Evidence: PoC `cn2_verifier_role_payload_escapes_suite_cap` (the 25-experiment battery).
- Remediation: enforce the suite cap on both roles with a documented verifier-role proof-material bound, or reconcile the spec and `SECURITY.md` and name the wire-level bound that replaces the role-gated clause.
- Prior cross-reference: CN2.

#### F-7B-3 The null VLAD is a valid wire-encodable identifier with constant subject bytes

- Band: Medium.
- Confidence: Confirmed (both scorers).
- STRIDE: Spoofing at the identity layer.
- Boundary: B14.
- Location: the null exemption `multi-vlad/src/vlad.rs:164-175` and the Null impl `:288-303`, the presence-only identifier check `provenance-log/src/log.rs:899-935`, the specification MUST `provenance-specifications/specifications/vlad.md:267-268`, and the fixture aliasing pattern `provenance-log/src/pairs.rs:354`.
- Violated guarantee: a provenance log MUST reject the null VLAD as its identifier. The plog builder accepts it because the `MissingVlad` check cannot distinguish a null value from an unset one.
- Description: every null-VLAD log aliases the same constant subject bytes at the identity layer, and a second log adopts the subject without holding any key, since the sentinel carries no signature and no container.
- Attack sketch: identity correlation that trusts subject equality accepts two distinct logs as one. Freshness still binds each log's own positions, so the exposure is correlation pressure, not position data.
- Evidence: PoC `p7_f7b3_null_identity_round_trips_on_the_wire` (the 25-experiment battery), and every shipped plog fixture composes over the constant null identity.
- Remediation: enforce the specification MUST where the log accepts its identifier, and make the wire decode of the null sentinel an explicit opt-in. Enforcement owned by provenance-log and decode policy by multi-vlad.
- Prior cross-reference: none (new).

#### F-3A-2 Key-purpose value rule unenforced: validated containers diverge in canonical statement bytes (CN1-adjacent)

- Band: Medium.
- Confidence: Confirmed (both scorers).
- STRIDE: Tampering, Repudiation.
- Boundary: B1.
- Location: `src/role.rs:400-560` (no presence, form, or range rule for `AttrId::KeyPurpose`), the spec bound `multi-proof.md:474-476` (the value is a varuint key purpose of 0..3), and the absorb site `src/program.rs:107-121`.
- Violated guarantee: the single canonical accepted form for a spec-bounded value set.
- Description: two spellings of one key-purpose attribute both validate into different canonical statement bytes, so one logical key purpose carries two plausible byte records.
- Attack sketch: value bytes `[0x01]` and `[0x81, 0x01]` both decode into validated containers whose canonical statements differ: a re-canonicalizing relay or log layer produces two plausible records for one key purpose, and a proof pinned to one spelling fails at the other. Availability and repudiation seam, no forgery.
- Evidence: PoC `f3a2_key_purpose_value_rule_missing_divergent_statements` (the 25-experiment battery).
- Remediation: add the canonical varuint decode with the 0..3 range check for `AttrId::KeyPurpose` in `validate_statement`.
- Prior cross-reference: none (new, CN1-adjacent).

#### F-7A-3 The acceptance gate drops the advance duty the replay enforces, so an admitted entry can fail its own replay

- Band: Medium.
- Confidence: Confirmed (both scorers).
- STRIDE: Tampering (stateful rollback accepted by the admission path).
- Boundary: B6, with the B3 mechanism.
- Location: the gate `provenance-log/src/proposal.rs:558-589` (the fresh unseeded probe at `:564`, the duplication-only check `:573-582`, the additive import `:584-588`), the growth-only import `src/verifier.rs:698-704`, the advance rule `src/verifier.rs:634-646`, the replay seeding `provenance-log/src/log.rs:611-616`, and the pairing guard `provenance-log/src/container.rs:511-588`.
- Violated guarantee: the one-guard semantics of `SECURITY.md:427-428` (a leaf index below a consumed one rejects) survive neither the probe-per-container pattern nor the additive import, while the replay reproduces them inside each seeded pairing. The admission predicate and the replay predicate are different sets over the same bytes.
- Description: the gate enforces duplication only and imports additively, so two compositions of the same one-time state disagree on the advance rule, with the fail-closed direction at the shipped commit.
- Attack sketch: a proposal consuming leaf `l` below the committed highest `h` passes the gate. The shipped `try_append` additionally replays the candidate clone before commit and rejects there with `VerifyFailed`, so the live reach is the exported gate and Builder commit composition a site may drive without the pre-commit replay, and the record that commits after the gate keeps its advance-gapped shape.
- Evidence: source-verified at the cited sites, with the reach correction recorded by scorer A and verified in the tree at `provenance-log/src/log.rs:766-816`.
- Remediation: enforce advance at the merge: compare the probe export per key against the committed highest before the import, or seed each container pipeline guard with a copy of the committed record and roll back the container positions after a failed verification. Fix site provenance-log.
- Prior cross-reference: C6, P-2, H-N13, F-7A-2.

#### F-7B-2 One public construction surface reaches a signed non-null VLAD without the container-form check

- Band: Medium.
- Confidence: Confirmed (both scorers).
- STRIDE: Tampering.
- Boundaries: B14 and B1.
- Location: `multi-vlad/src/vlad.rs:145-148` (the const constructor, no validation) behind the doc `:136-144`, the checked signing paths `:359`, `:380`, `:487`, the wire decode `:277-293`, and the serde paths `serde/de.rs:51` and `:59-60`.
- Violated guarantee: the B14 mitigation (the container-form check before signing state) holds on every Builder, wire, and serde path except the constructor the doc names as intended for direct signing-view callers.
- Description: one public construction surface reaches a signed, non-null VLAD without the container-form check, so the invalid value rides into every consumer that does not re-decode.
- Attack sketch: a caller that signs a Multisig through a signing view directly wraps it with `Vlad::new`: the value rides the wire encode with no validation, and only a re-decode or the opt-in validate flags it. No in-repo caller uses the surface, which limits reachability to external callers the API invites.
- Evidence: PoC `p7_f7b2_const_constructor_bypasses_the_container_form_check` (the 25-experiment battery).
- Remediation: make the constructor validating, or make it private behind a documented `new_unchecked` with an explicit safety contract. Fix site multi-vlad.
- Prior cross-reference: none (new).

#### F-7A-1 The multi-proof update_content doc sites contradict the specification and the code

- Band: Medium.
- Confidence: Confirmed (both scorers).
- STRIDE: Information disclosure as contract drift.
- Boundary: B4, with the external half at the integration position binding.
- Location: the authority `provenance-specifications/specifications/provenance-logs.md:392-397` (ops only, container regions and proofs map excluded), the composing implementation `provenance-log/src/proposal.rs:113-131`, the correct secondary definition `provenance-specifications/specifications/multi-proof.md:634-640`, and the three drift sites `src/freshness.rs:35-45`, `:113-118`, and `multi-proof.md:863-867`.
- Violated guarantee: the doc-level integration contract that both sides compose the same update bytes. The code is ops-only and the authority is ops-only, and three multi-proof doc sites name ops, locks, and unlock while citing the same authority.
- Description: an integrator implementing `PositionContext` from a drifted site composes the freshness over a different input set, and two deployments that follow the drift verify nothing outside the drifted pair. A composition that binds container bytes builds an unlock fixed point no implementation can compose. The shipped code agrees with the authority, so the defect is documentation.
- Attack sketch: none at runtime. The interop hazard is composition drift across independently written implementations.
- Evidence: the reconciliation covered every site in the sibling trees, with both scorer verdicts.
- Remediation: rewrite the three drift sites to the ops-region definition with the authority citation, and pin both boundary extremes of `update_content` with a conformance test over an entry with a nonempty proofs map.
- Prior cross-reference: CN13 (owning reconciliation), H-N11.

#### F-3A-1 Non-minimal varuint forms accepted in structural container fields

- Band: Medium.
- Confidence: Confirmed (both scorers).
- STRIDE: Tampering (canonical-form weakening).
- Boundary: B1.
- Location: `src/attribute.rs:161-168` (the u8 id decode), `src/multiproof.rs:358-376` (the header, version, and count fields), and the unsigned-varint decoder `decode.rs:70-101` (the wrap loses high bits silently and `NotMinimal` fires on a zero trailing byte only).
- Violated guarantee: the single canonical accepted form (`multi-proof.md:370-373`).
- Description: non-minimal varuint spellings of two-byte ids and 10-byte u64 forms decode to the same logical container with different wire bytes, and the canonical re-encode emits only the minimal form, so two wire forms map to one logical container.
- Attack sketch: attribute id `0x02` accepts at least 63 two-byte spellings and every u64 structural field accepts 10-byte spellings with silent high-bit loss: decode accepts what the encoder never emits, which breaks the byte-for-byte premise of raw-bytes hashing, log-record repudiation, and any re-canonicalizing relay.
- Evidence: PoC `f3a1_nonminimal_varuint_fields_accept_twin_encodings` (the 25-experiment battery).
- Remediation: reject non-minimal varuint forms at every structural decode through u64 accumulation plus a shift and range guard, or pin the accepted spelling set in the spec and reject the remainder.
- Prior cross-reference: none (new).

### Low

#### F-3A-3 Decoded container exposes mutable `comment` and `attributes` past the validated state

- Band: Low.
- Confidence: Strong (both scorers).
- STRIDE: Tampering (invariant weakening).
- Boundary: B1 and the B2 seam.
- Location: `src/multiproof.rs:131-133` (`pub comment`, `pub attributes`) against the structural-null exemption invariant `src/multiproof.rs:294-301`.
- Violated guarantee: the validated state is not preserved under the crate public mutation API without an explicit revalidation. Every in-repo consumer re-gates and the structural fields stay crate-private, so this is hardening.
- Description: a decoded container carries public `comment` and `attributes` fields that mutation can move away from the validated state.
- Attack sketch: no in-repo bypass: mutation followed by use reaches a re-gate at every shipped consumer.
- Evidence: source-verified with both scorer verdicts.
- Remediation: make the fields private behind accessors, or document the revalidation duty per mutable field.
- Prior cross-reference: none (new).

#### F-3A-4 Mandatory context presence accepts an empty value

- Band: Low.
- Confidence: Strong (both scorers).
- STRIDE: Information disclosure, policy weakening.
- Boundary: B1.
- Location: `src/role.rs:405-410` (the mandatory set) with no value rule for `AttributeId::Context`, against the spec `multi-proof.md:478-481`.
- Violated guarantee: mandatory-set completeness reduces to a zero-byte value where a site event key path is also empty.
- Description: presence-only enforcement accepts an empty context value, and the path check then compares an empty context against an empty event path.
- Attack sketch: reachable only through a site event with an empty path: no bypass in a shipped composition.
- Evidence: source-verified with both scorer verdicts.
- Remediation: require a non-empty context value of at least one byte in the key-publication rule set.
- Prior cross-reference: none (new).

#### F-3B-2 Compat predicate is live at the public `verify_proof` step in a default build (CN11)

- Band: Low.
- Confidence: Confirmed (both scorers).
- STRIDE: Elevation of privilege (configuration posture).
- Boundary: B12.
- Location: `src/signature.rs:124-126` (the ungated OR), `src/verifier.rs:554-571` (the public step with no consult), and `src/role.rs:355-361`.
- Violated guarantee: policy gating before crypto for callers that drive the public step directly. Every shipped pipeline entry consults first.
- Description: in a default build the compat predicate stays live at the public step, so a compat-suite container verifies through the step with a signature-layer refusal instead of the policy error.
- Attack sketch: `verify_authorization_pop` rejects `NonPqAuthorization` while `verify_proof` on the same container fails at the signature layer: the residual narrows to the prior C10 and CN11 surface.
- Evidence: PoC `cn11_compat_reach_at_public_verify_proof` (the 25-experiment battery).
- Remediation: document the `validate_statement` and `authorize_purpose` precondition on `verify_proof`, or re-consult the allowlist inside it.
- Prior cross-reference: C10 and CN11 (narrowed).

#### F-3B-3 StatementView revalidation contract is trait-level and unenforceable for factory-supplied views

- Band: Low.
- Confidence: Strong (both scorers).
- STRIDE: Tampering (documented invariant not enforced).
- Boundary: B12.
- Location: `src/views.rs:169-180` (the trait docs), `src/views/statement.rs:25-52` (built-in enforcement), and `src/views/builder.rs:248-252` with `:427-440` (the caller-supplied factory).
- Violated guarantee: a deployment-supplied `StatementView` can return mutants that never revalidate, while the built-in impl enforces the contract. No built-in impact.
- Description: the revalidation contract for statement views is trait-level prose and unenforceable against factory-supplied views.
- Attack sketch: the shipped factory path is where a site-supplied view can return unrevalidated mutants: no bypass of any built-in verification.
- Evidence: PoC `statement_view_mutations_revalidate` (the built-in side, the 25-experiment battery) plus source verification of the factory path.
- Remediation: restate the contract as built-in-impl-only in the trait docs, or expose a crate-internal revalidation helper.
- Prior cross-reference: none (new).

#### F-4B-2 Guard import accepts record shapes its own state machine can never produce

- Band: Low.
- Confidence: Confirmed (both scorers).
- STRIDE: Tampering of the persisted record shape.
- Boundary: B6.
- Location: `src/verifier.rs:712-740` (import, the zero-position loop at `:723-729`), the `as usize` cast over u64 at `:757-759`, and the canonical contract of `:698-711` with the ascending export doc `:678-685`.
- Violated guarantee: the canonical-form contract of the import (a duplicate key or position in the blob is malformed, and by extension the export canonical shapes).
- Description: zero-position, empty-key, and descending rows import without rejection, and the zero-position key persists into the export.
- Attack sketch: the reach requires a hostile site-owned record store, and a zero-position row answers false in the reuse query, so no admission error follows directly.
- Evidence: PoC `f4b2_guard_import_accepts_noncanonical_shapes` (the 25-experiment battery).
- Remediation: reject a position count of zero, empty key bytes, and non-ascending positions, or mirror the declaration re-encode check with a `usize::try_from` for the length cast.
- Prior cross-reference: none (new, sharpening the H-N2 refutation).

#### F-4B-3 Guard export, import, and the consumption query carry no test in the workspace

- Band: Low.
- Confidence: Confirmed (both scorers).
- STRIDE: coverage gap on the persistence boundary.
- Boundary: B6.
- Location: `src/verifier.rs:685-696` (export), `:712-740` (import), `:671-675` (query).
- Violated guarantee: `SECURITY.md:453-458` pins canonical export, merge-never-drops, and all-or-nothing import with no workspace test pinning any of the three, and the executed H-N2 refutation rides the disposition instead of an assertion.
- Description: the guard persistence surface carries no test in the workspace.
- Attack sketch: none direct. The gap is how F-4B-2 survived, and the keyspace seam of F-4B-1 sits between the tested halves.
- Evidence: the double-scorer verification of the zero-call and zero-test grep.
- Remediation: add unit tests for canonical export order, merge against an overlapping live guard, truncation, trailing bytes, duplicate keys, duplicate positions, and direct query cases.
- Prior cross-reference: none (new).

#### F-4B-4 Workspace feature unification silently decides the availability of the declared digests

- Band: Low.
- Confidence: Confirmed (both scorers).
- STRIDE: Denial of service through dependency feature drift.
- Boundary: B12.
- Location: `src/declaration.rs:421-433` and `src/freshness.rs:132` with the root manifest `Cargo.toml:38` (`multi-hash = "4.0"` with `default-features = false`) and no manifest edge enabling `multi-hash/blake3`.
- Violated guarantee: the digest availability of `src/declaration.rs:322-334` and `SECURITY.md:209-213`.
- Description: the declared blake3 digests are available today only through feature unification with another dependency default features, so a lockfile refresh flips the construction to a runtime failure. The errors fail closed, so no wrong digest reaches a pin.
- Attack sketch: no adversary input: a dependency refresh that resolves multi-key 3.2.0, whose manifest drops the multi-hash default features, makes `declaration_digest` return `UnsupportedHash` at runtime.
- Evidence: scorer-confirmed with the transitive feature read of both manifests.
- Remediation: declare the needed multi-hash codec features in the root manifest, or pin a build-time or test-time assertion, so a transitive feature flip stops the build instead of failing statements at runtime.
- Prior cross-reference: H-N15 territory, recorded alongside F-6A-1 and F-4B-5 (the unification pair).

#### F-4A-1 The convenience verification entries and the pipeline entries diverge in check order and the module doc compresses the split

- Band: Low.
- Confidence: Confirmed (both scorers).
- STRIDE: Information disclosure on the entry surface (operator signal drift).
- Boundaries: B2 and B3.
- Location: `src/verifier.rs:447-480` (the convenience entry with no event binding checks), the pipeline order `:244-248` and `:436-438`, and the compressed module doc `:17-21`.
- Violated guarantee: `SECURITY.md:82-95` assigns the binding duties to `verify_evidence` alone, and the module doc states both readings of the entry split at once.
- Description: the two verification entry surfaces run different check orders over the same statement set, and the module doc compresses the split.
- Attack sketch: an integrator classifying rejections by error kind sees different error identities for identical bytes across the surfaces, and one reading only the compressed claim can ship event verification through the convenience entries, which never run `check_path` or `check_key`.
- Evidence: source-verified with both scorer verdicts.
- Remediation: reword `src/verifier.rs:17-21` to the exact three-way split, and optionally hoist `validate_statement` to the head of the convenience entry.
- Prior cross-reference: none (new).

#### F-5A-1 The run check count equals the declared position only on a conformant feed the host does not enforce

- Band: Low.
- Confidence: Confirmed (both scorers).
- STRIDE: Tampering of the count feeding the winner rules (repudiation at the log layer).
- Boundaries: B11 and B6.
- Location: `src/host.rs:1484-1494` (the first-admitting slot match with no cursor), `:1496-1504` (the count-to-position claim scoped to the conformant call order), `:2101-2168` (the program-run accumulation), and the first-slot admission `src/verifier.rs:396-419` with `src/declaration.rs:279-294`.
- Violated guarantee: `SECURITY.md:348-349` (the run check count is the count the winner rules compare) holds only for a conformant feed nothing binds.
- Description: the count equals the declared position only when the host feeds calls in declaration order with conformant content, and the in-code docs disclose the assumption.
- Attack sketch: a host feeds a winner blob ahead of its declared position and the first-admitting slot backs the verdict with a low count, or pads the run with junk blobs for a high count: the consequence lands in the log winner comparison, which the shipped log does not perform (the H-N12 grade).
- Evidence: source-verified with both scorer verdicts.
- Remediation: enforce conformancy where the count is born, with a declaration cursor on `ScriptContext`, or return the matched slot index beside the count so the winner rules compare the position directly.
- Prior cross-reference: CN3 and CN4 (adjacent).

#### F-5B-1 The exported `sign_message_challenge` helper skips the challenge-label and length guards of its pipeline twin

- Band: Low.
- Confidence: Confirmed (both scorers).
- STRIDE: Tampering at a future-acceptance seam.
- Boundary: B7 at the B3 semantics.
- Location: `src/verifier.rs:499-530` (the composition loop), `src/program.rs:388-397` and `:431-443` (the suite fork), and the public re-export `src/lib.rs:336`.
- Violated guarantee: the challenge-label and 32-octet rules of `src/verifier.rs:281-283` and the suite rule of `src/program.rs:435-443` apply to the pipeline twin and not to the exported helper, against the invariant `SECURITY.md:156-166`.
- Description: the exported composition helper squeezes a challenge outside the suite rules its pipeline twin enforces.
- Attack sketch: an integration calls the helper over a prepared transcript for an MPCitH-family statement and the helper squeezes a 32-byte challenge over the MPCitH absorb history: the challenge pairs to nothing shipped today (`verify_proof` rejects the family), so the seam opens only if a future family check accepts a caller-derived challenge.
- Evidence: source-verified with both scorer verdicts.
- Remediation: in the `Challenge` arm, require the label to equal the statement suite challenge label and the length to equal 32, and pin the refusal with an MPCitH-statement test.
- Prior cross-reference: none (new).

#### F-6B-1 The proof opening list reserves its capacity before any entry validation

- Band: Low.
- Confidence: Confirmed (both scorers).
- STRIDE: Denial of service (transient allocation amplification).
- Boundary: B8.
- Location: `multi-mpcith/src/proof.rs:309-320` (the u16 count at `:310`, the reserve at `:311`, the first entry read at `:313-318`) against the validated pattern `:208-214`.
- Violated guarantee: the count-before-allocation discipline the same parser applies everywhere else, and the proportionality note of the B8 DoS mitigation.
- Description: the proof opening list reserves capacity for a full u16 count before any entry validation, the one count of the parser that allocates before reading.
- Attack sketch: a 58-byte framed proof declares 65535 openings and a successful challenge expansion reserves about 2.36 MB before the first read refuses: transient, repeatable, freed at the refusal, and inside the surface the 16 MiB cap already serves.
- Evidence: source-verified with both scorer verdicts, with the arithmetic in the audit notes.
- Remediation: bound the count against the unread region before reserving, or reserve lazily behind the per-entry refusal.
- Prior cross-reference: none (new, tightening the B8 row).

#### F-6B-2 The exported descriptor accessors unwrap a decode that rejects what construction accepts

- Band: Low.
- Confidence: Confirmed (both scorers).
- STRIDE: Denial of service (latent panic on an exported surface).
- Boundaries: B8 and B14.
- Location: `src/mpcith.rs:126-138` (`new` with the AND-gate rule only), the accessors `params()` at `:208-217` and `circuit()` at `:220-234` (expect on the capture), the gate-count rejection `:311-321`, and `CAP_GATES` at `:73-80`.
- Violated guarantee: the accessor contract that the material of a constructed descriptor always decodes, and the rule that rejection paths return errors.
- Description: a descriptor built over more than 2,097,152 gates constructs fine and panics at the first accessor call, because the capture rejects the gate count `new` never applied.
- Attack sketch: an independent integrator under the default `mpcith` feature constructs the oversized descriptor and its first accessor panics the process: no shipped caller reaches it, since the engine path drives the accessors through decode of already-capped canonical material (`src/host.rs:2302-2309`).
- Evidence: source-verified with both scorer verdicts.
- Remediation: apply `CAP_GATES` inside `CircuitSteps::new`, or convert the accessors to return `Result`.
- Prior cross-reference: CN10-adjacent.

#### F-6A-1 The multi-sponge member resolves no checkpoint codec without caller-side feature unification

- Band: Low.
- Confidence: Confirmed (both scorers).
- STRIDE: none adversary-reachable, member configuration integrity.
- Boundary: B12.
- Location: `multi-sponge/Cargo.toml:19` and `:23` (the hash edge with no family features), the documented contract `multi-sponge/src/lib.rs:48-51`, and the registry fact that multi-hash 4.0.0 defines `fips = []`.
- Violated guarantee: the documented checkpoint contract over every codec of `HASH_CODECS`. In a lone-member build every codec request fails and the member battery fails.
- Description: the member declares the hash dependency with no family features, and the `fips` edge enables nothing, so its documented support and its own tests hold only under caller-side feature unification.
- Attack sketch: no attacker: a lone release of the member fails its documented example and tests unless an unrelated dependency unifies the family features. The workspace build succeeds through the multi-key unification.
- Evidence: reproduced by execution in the audit (12 default-build failures and 14 with the feature, recorded in the audit notes).
- Remediation: declare the hash-family features the API requires, or gate the codec tests on the family presence, following the multi-transcript optional-dependency pattern.
- Prior cross-reference: F-4B-4 (the unification pair).

#### F-7B-4 The advanced-key contract places the whole one-time-slot duty on callers

- Band: Low.
- Confidence: Strong (both scorers).
- STRIDE: Repudiation (rollback).
- Boundary: B14.
- Location: `multi-vlad/src/vlad.rs:366-385` (the persistence MUST) with the genesis advance `:430-444` and `:460-489`, against the multi-proof duty `SECURITY.md:419-437` and the guard story `src/verifier.rs:606-652`.
- Violated guarantee: none in code. The crate records nothing of the producer duty: two genesis installs from one root key each claim leaf 0, and an advanced key regresses when the caller feeds the original again.
- Description: the advanced-key contract places the whole one-time-slot duty on callers without a documented producer side.
- Attack sketch: misuse requires the consumer side, which is the shared-log-state duty C6 tracks as open. The site rejects only when the committed record is imported and enforced.
- Evidence: source-verified with both scorer verdicts.
- Remediation: document the producer duty beside the container rule in the genesis docs, and pin the intended guard-key correlation (tree-root identity) in the multi-proof record. Fix site multi-vlad docs.
- Prior cross-reference: CN3, C6.

#### F-7B-6 An entry can claim a different record VLAD than the log identifier

- Band: Low.
- Confidence: Confirmed (both scorers).
- STRIDE: Spoofing at the identity seam, with a B4 component.
- Boundary: B14.
- Location: the gate composition `provenance-log/src/proposal.rs:376` over the record chain `:181-196`, the replay composition `provenance-log/src/log.rs:564` and `:582`, and the entry field `provenance-log/src/entry.rs:444-446`.
- Violated guarantee: the specification equality `provenance-specifications/specifications/vlad.md:385-386` binds the genesis entry vlad field to the VLAD. The gate composes records from the entry-claimed VLAD while the replay composes from the log VLAD.
- Description: an entry can claim a different record VLAD than the log identifier, and the acceptance gate trusts the claim while the replay refuses it.
- Attack sketch: a hostile entry drives the gate subject with attacker-chosen bytes at the same positions: the replay refuses a genuinely divergent claim and consumption commits only after replay succeeds, so the live exposure is gate-side consistency and identity-correlation pressure, not persistence.
- Evidence: source-verified with both scorer verdicts.
- Remediation: bind the entry VLAD field to the log VLAD at the acceptance gate per the specification equality. Fix site provenance-log.
- Prior cross-reference: none (new).

### Informational

#### F-4B-5 The fips section of SECURITY.md omits the declaration digest from the fixed blake3 list

- Band: Informational.
- Confidence: Confirmed (both scorers).
- STRIDE: none.
- Boundary: B12.
- Location: `src/declaration.rs:407-433` against `SECURITY.md:366-387`.
- Violated guarantee: documentation completeness only. The declaration digest is fixed blake3 in every build and interop succeeds across feature builds in both directions.
- Description: the fips section of `SECURITY.md` omits the declaration digest from the fixed blake3 list.
- Attack sketch: none. The evidence behind a declaration still runs the sponge-mode gate independently.
- Evidence: executed byte-identical digest `f71d6aa578b529086a7c6cd1a5c39bb16fcceef757cb8174b52bab4c8d60578b` across the default build and the feature build.
- Remediation: add one sentence to the fips section naming the declaration digest as a third fixed blake3 use.
- Prior cross-reference: none (new).

#### F-4A-2 The prover-side low-s doc comment contradicts the bound table it describes

- Band: Informational.
- Confidence: Confirmed (both scorers).
- STRIDE: none at runtime.
- Boundary: B3.
- Location: `src/signature.rs:458-460` (the stale comment above the unconditional `require_low_s` at `:461`), `src/prover.rs:407-419`, and the `normalize_low_s` doc `:257-259`, against the bound table `:209-212` and the tests `:738` and `:743-747`.
- Violated guarantee: documentation accuracy only. The code and the tests pin the correct bound.
- Description: three comment clauses claim secp256k1 carries no verifier-side low-s bound, while the bound table holds the `es256k-msig-v1` row and the verifier enforces it unconditionally.
- Attack sketch: the false claim invites a future regression of the canonicalization defense, not a current one.
- Evidence: source-verified with both scorer verdicts, and the CN7 regrade stands as recorded.
- Remediation: replace the three comment clauses with the bound-table view.
- Prior cross-reference: CN7 and the B3 residual (regraded refuted).

#### F-5A-2 The signed-challenge arm skips its key-material binding silently when the material ids field is empty

- Band: Informational.
- Confidence: Confirmed (both scorers).
- STRIDE: Tampering of a compositional binding with no bypass.
- Boundaries: B11 and B9.
- Location: `src/host.rs:2205-2222` (the silent skip over resolve and the reason comparison on an empty ids field), the contract `:2172-2179`, and the strict mpcith arm `:2259-2277`.
- Violated guarantee: none at the native layer: the family proof verifies against the statement own key regardless, and the non-empty scoping is the documented contract.
- Description: the signed-challenge arm skips its key-material binding silently when the material ids field is empty, and a mis-composed program and a relaxed program look identical at the run.
- Attack sketch: a governing program intending the material binding ships with an empty field and the omission is invisible.
- Evidence: source-verified with both scorer verdicts.
- Remediation: fail closed on the empty arm, or record an explicit no-material-bound reason.
- Prior cross-reference: CN10-adjacent.

#### F-5B-2 The empty-consult fallback wording says `default_program` while the code runs the canonical suite derivation

- Band: Informational.
- Confidence: Confirmed (both scorers).
- STRIDE: specification-code divergence.
- Boundaries: B10 and B7.
- Location: `SECURITY.md:266`, `src/verifier.rs:152-159` and `:211-212`, and `src/policy.rs:15-17`.
- Violated guarantee: the empty-consult fallback wording names `default_program` while the code runs the family-forking derivation. The behavior fails closed.
- Description: the wording drift would send a cross-implementation to a refusal of every XEdDSA statement or to a second code path.
- Attack sketch: none in-tree: the drift is interop-facing wording only.
- Evidence: source-verified with both scorer verdicts.
- Remediation: align the four wordings to the canonical suite-program derivation.
- Prior cross-reference: none (new).

#### F-6B-3 The engine duplicate-rejection checks are unreachable defensive code and the public doc states them as behavior

- Band: Informational.
- Confidence: Confirmed (both scorers).
- STRIDE: specification-code divergence (doc overstatement).
- Boundary: B8.
- Location: the single derivation source `multi-mpcith/src/proof.rs:203-205` with the dedup-by-construction filter `:353-367`, the verify-side duplicate gate `multi-mpcith/src/engine.rs:426-433`, and the read duplicate gate `:520-522` behind the API doc `:497-508`.
- Violated guarantee: none at runtime. The API doc states a malformed-proof rule no framed proof can trigger, and the module tests pin the reachable read rules (`multi-mpcith/src/engine.rs:837-908`).
- Description: the duplicate-rejection gates of the engine are unreachable defensive code while the API doc states them as behavior.
- Attack sketch: none. Fail-closed direction.
- Evidence: source-verified with both scorer verdicts.
- Remediation: state the invariant in the doc (the list is distinct by construction and the checks are defense in depth), or reword the API doc to the reachable refusals.
- Prior cross-reference: CN14.

#### F-7B-5 The RootPattern error variant names a genesis duty that no code path can report

- Band: Informational.
- Confidence: Confirmed (both scorers).
- STRIDE: none (process hygiene).
- Boundary: B14.
- Location: `multi-vlad/src/error.rs:50-65` with the single test `:92-99`.
- Violated guarantee: the dead-code discipline. The variant claims it stays reserved for the genesis first-lock duty and no path returns it.
- Description: an auditor searching for root-pattern enforcement lands on the F-7B-1 seam instead of an enforcement site.
- Attack sketch: none.
- Evidence: source-verified with both scorer verdicts.
- Remediation: remove the variant and fold its doc into `ContainerForm`, or implement the named duty. Fix site multi-vlad.
- Prior cross-reference: none (new).

## 7. Rejected Hypotheses

The design review refuted these candidate hypotheses in section 4. Each row states the hypothesis and the reason, in the form of the prior audit's section 4.5. The owning code audits re-verify each refutation before the findings freeze.

| Id | Hypothesis | Reason |
|----|------------|--------|
| H-N2 | The guard-import key-count varuint amplifies allocation (`src/verifier.rs:716`) | Import pre-allocates nothing, every entry consumes at least 2 bytes, and truncation, duplicate keys or positions, and trailing bytes reject (`src/verifier.rs:712-740`) |
| H-N4 | A policy-pinned program derives its challenge over a non-canonical absorb set (`policy_run_challenge`, `src/verifier.rs:290-341`) | The run rejects check instructions, gates the squeeze on `sign-message` and 32 bytes, and pins the program by digest (`src/verifier.rs:260`, `:295-341`, `multi-transcript/src/descriptor.rs:19-29`), so the network attacker cannot force the divergence. The config-substitution residual stays open as CN6 |
| H-N5 | The structurally-null container exemption reaches a verdict without validation (`src/multiproof.rs:286-302`) | The exemption skips `validate_statement` at decode only (`src/multiproof.rs:424-428`), and every consumer re-gates (`src/verifier.rs:244`, `:436`, `src/host.rs:1536`) |
| H-N10 | The sponge absorbs an unbounded value history (`multi-sponge/src/lib.rs:189-194`) | The run layer caps every resolved value at 1 MiB with bounded exemptions (`src/host.rs:1745-1755`, `src/program.rs:88-97`), and the primitive carries no cap by documented design |
| H-N12 | `ladder::select_winner` is a generally exported attack surface (`src/lib.rs:385`) | The rungs compare site-derived evidence facts only and terminate deterministically with reuse rejection first (`src/ladder.rs:93-150`), and no sibling integration calls it |
| H-N13 | A raw host caller bypasses the statement gate outside the log's composition (`container.rs:526-533` compensates) | The host-owned record values derive from the entry and the record guard precedes every check (`src/freshness.rs:35-45`, `src/host.rs:1428-1436`), so the residual is the documented governing-run note (`SECURITY.md:294-322`), tracked as CN4, not a bypass |
| H-N14 | A stateful codec verifies through run-context `check-sig` with no guard (`src/host.rs:1449-1466`) | `check_sig` passes no guard and the family rule rejects stateful codecs without one before crypto work (`src/host.rs:1465`, `src/verifier.rs:543-545`), so the path fails closed |

## 8. Residual Risk Register

| Residual | Status |
|----------|--------|
| Shared-log-state deferral for the process-local `SignStateGuard` | Still present as documented (`SECURITY.md:412-437`), re-verified in place, with the integration corollaries F-7A-2 and F-7A-3 (C6 disposition) |
| Completion-plan item P-2: record binding to committed log data | Split disposition: the in-process half is implemented and PoC-verified (H-N2), and the cross-instance half stays open as F-7A-2 (High), the record lost at every decode boundary |
| Governing-run statement-gate residual for raw host callers | Documented (`SECURITY.md:294-322`), tracked as CN4, graded by the host-executor audit |
| Host responsibility list for composed records and run inputs | Design review confirms the record guard and composition derive at `src/freshness.rs:35-45` and `src/host.rs:1428-1436`. Graded by the run audit as F-5A-1 and F-5A-2 |

## 9. Recommendations

The recommendations roll the remediation sketches of the findings into one program, in priority order. Eight findings name a sibling tree as the primary fix site, and the rest recommend changes to the audited tree or its documents. The finding blocks of section 6 carry the full recommendation per finding.

| # | Recommendation | Findings | Fix site |
|---|----------------|----------|----------|
| 1 | Restore the consumption record across the wire and the decode boundary: encode the record as a framed trailing log section, or ship a restore API over `OneTimePairs::parse` and expose the record rebuilt from verify | F-7A-2 | provenance-log |
| 2 | Enforce the genesis anti-forgery MUSTs where the log builds and verifies: reject a first lock whose canonical bytes differ from the VLAD-signed container, and reject the null identifier | F-7B-1, F-7B-3 | provenance-log, with the multi-vlad doc correction for F-7B-1 |
| 3 | Align the acceptance gate with the replay: enforce the advance rule at the record merge, and bind the entry vlad field to the log identifier | F-7A-3, F-7B-6 | provenance-log |
| 4 | Validate in the const VLAD constructor, or expose it behind a documented unchecked contract | F-7B-2 | multi-vlad |
| 5 | Reconcile the guard record and the selection query on one key byte string: carry the material-byte key on the candidate, or re-key the query | F-4B-1 | multi-proof |
| 6 | Enforce the per-suite cap on both roles, or reconcile the spec, the code, and `SECURITY.md` on a documented verifier-role bound | F-3B-1 | multi-proof |
| 7 | Enforce the canonical-form rules at decode: reject non-minimal varuint spellings, and add the key-purpose presence, form, and range rule | F-3A-1, F-3A-2 | multi-proof |
| 8 | Tighten the guard persistence boundary: reject non-canonical import shapes, and pin export, import, merge, and query with unit tests | F-4B-2, F-4B-3 | multi-proof |
| 9 | Rewrite the composition-contract documents: the three `update_content` drift sites, the module doc of the entry split, and the fips digest list | F-7A-1, F-4A-1, F-4B-5 | multi-proof src, with the multi-proof.md site in the sibling specifications tree |
| 10 | Harden the validated-state and policy surfaces: private mutable container fields or a documented revalidation duty, a non-empty context value rule, the built-in-impl-only view contract, and the policy consult at the public `verify_proof` step | F-3A-3, F-3A-4, F-3B-3, F-3B-2 | multi-proof |
| 11 | Guard the run and helper seams: a declaration cursor for the count, the challenge label and length rules in the exported helper, and a fail-closed empty material binding | F-5A-1, F-5A-2, F-5B-1 | multi-proof |
| 12 | Remove the resource and configuration surprises: bound the opening-list reserve against the unread region, apply `CAP_GATES` in `CircuitSteps::new`, and declare the multi-hash codec features in the manifests | F-6B-1, F-6B-2, F-4B-4, F-6A-1 | multi-proof workspace, F-6B-1 and F-6B-2 in multi-mpcith, F-6A-1 in multi-sponge |
| 13 | Repair the stale documentation: the low-s comments, the fallback wording, the engine doc overstatement, and the unrealizable error variant | F-4A-2, F-5B-2, F-6B-3, F-7B-5 | multi-proof, F-6B-3 in multi-mpcith, F-7B-5 in multi-vlad |
| 14 | Document the producer duty beside the advanced-key container rule, and pin the guard-key correlation in the record | F-7B-4 | multi-vlad docs, with the multi-proof record pin |

## 10. Appendix

### Audited commit ids

| Repository | Branch | Audited commit |
|------------|--------|----------------|
| multi-proof | feat/hardening | `7f68a48` |
| provenance-log | feat/hardening | `0535e18` |
| multi-vlad | master | `b585466` |
| provenance-specifications | main | `39944a6` |

### Verification battery

| Command | Result | Notes |
|---------|--------|-------|
| `cargo test --workspace` | Pass | 36 test binaries, 599 tests |
| `cargo test --features fips,compat` | Pass | 23 test binaries, 469 tests |
| `cargo test --no-default-features` | Pass | 23 test binaries, 425 tests |
| `cargo check --all-features --all-targets` | Pass | no warnings |
| `cargo audit` | Completed with findings | 2 vulnerabilities and 9 allowed warnings. The advisory scan below holds the details. |

The battery ran from the workspace root at commit `7f68a48`.

### Advisory scan

| Crate (locked version) | Advisory | Class | Pull chain | Patched in |
|-------------------------|----------|-------|------------|------------|
| `crypto-bigint` 0.5.5 | RUSTSEC-2026-0387: timing variability in operations intended to be constant-time | vulnerability | `elliptic-curve` 0.13.8, `bls12_381_plus`, `blstrs_plus`, `blsful` 4.1.0, `multi-key` and `multi-sig` 3.0 | 0.7.6 and above (the lockfile also carries 0.7.10 on another path) |
| `sad-rsa` 0.2.3 | RUSTSEC-2026-0583: panics during RSA private-key construction (severity 5.3) | vulnerability | `multi-key` 3.0 | 0.10.4 and above |
| `heapless` 0.9.3 | RUSTSEC-2026-0574 through RUSTSEC-2026-0582: nine unsound advisories | allowed warnings | `elliptic-curve-tools`, `vsss-rs` 6.0.1, `blsful` 4.1.0, `multi-key` and `multi-sig` 3.0 | 0.9.4 and above |

The root manifest carries no `[advisories]` allowlist section. All three crates enter through the `multi-key`/`multi-sig` dependency family.

### Evidence inventory

Gathered at commit `7f68a48`. All paths are relative to `/home/user/Projects/cryptid/multi-proof`. Line references target the frozen trees of the table above.

#### Public API entry points (root crate)

| Symbol | Location | Role |
|---|---|---|
| `Multiproof::try_decode_from` | src/multiproof.rs:352 | Cap-guarded wire decode. Enforces `CONTAINER_VERSION`, `MAX_ATTRIBUTES`, `MAX_DECODED_SIZE`, `TrailingBytes`. |
| `Multiproof` accessors `payload` / `proof_codec` / `set_payload` / `validate_statement` | src/multiproof.rs:164 / :181 / :209 / :237 | Container access and the statement-rule self-check |
| `verify_key_publication_pop` | src/verifier.rs:97 | Key-publication POP verification |
| `verify_authorization_pop` | src/verifier.rs:123 | Log-event-authorization POP verification |
| `verify_evidence` | src/verifier.rs:169 | Evidence verification against a proposed update |
| `verify` | src/verifier.rs:236 | Full pipeline: statement rules, allowlist, freshness, path and key binding, policy select, `verify_proof` (verifier.rs:237-262) |
| `verify_declaration` | src/verifier.rs:390 | Ordered declared-slot run under a governing declaration |
| `freshness_gate` | src/verifier.rs:432 | `pub(crate)` freshness gate, called from `verify_evidence` (verifier.rs:178) and the host (src/host.rs:2380) |
| `verify_statement` | src/verifier.rs:447 | Private statement-rule core |
| `sign_message_challenge` | src/verifier.rs:499 | Canonical sign-message challenge derivation |
| `verify_proof` | src/verifier.rs:554 | Family dispatch and one-time guard recording |
| `SignStateGuard` and `new` | src/verifier.rs:606 and :616 | Stateful one-time leaf guard |
| `SignStateGuard::record` | src/verifier.rs:634 | Leaf-use record. Rejects reuse and regression. |
| `SignStateGuard::rollback` | src/verifier.rs:654 | Records a rollback on a failed path |
| `SignStateGuard::consumed_position` | src/verifier.rs:671 | Consumed-position query |
| `SignStateGuard::export` / `import` | src/verifier.rs:685 and :712 | State export and guarded import (`StatefulGuardInvalid`) |
| `CreatedPop`, `create_key_publication_pop` | src/prover.rs:63 and :92 | Key-publication POP creation |
| `create_authorization_pop` | src/prover.rs:116 | Authorization POP with the allowlist consult before signature work (prover.rs:104-114) |
| `create_site_local_pop` | src/prover.rs:219 | Site-local family POP |
| `run_prover_program` | src/host.rs:1685 | Prover script run |
| `run_verifier_program` | src/host.rs:1832 | Verifier script run |
| `update_position` | src/host.rs:2405 | Host position update through the freshness gate at host.rs:2380 |
| `ScriptContext` and `new` | src/host.rs:722 and :767 | Capped executor run context |
| `Candidate`, `select_winner` | src/ladder.rs:50 and :129 | Ladder winner selection, `LadderExhausted` on an empty ladder |
| `ProgramPolicy`, `Policy::select` | src/policy.rs:48 and :80 | Prefix-longest-match program consult |
| `Declaration::validate_root_pattern` | src/declaration.rs:247 | Declaration shape check (`RootPatternMismatch`) |
| `declaration_digest` | src/declaration.rs:421 | 32-octet declaration digest |
| `Builder::try_build` / `try_build_encoded` | src/builder.rs:237 and :214 | Statement construction |
| `update::check_path` / `check_key` | src/update.rs:176 and :252 | Path and key binding checks |
| `freshness::derive_freshness` / `check_freshness` | src/freshness.rs:130, :178, :194 | Position-derived freshness binding |
| `allowlist` predicates and gates | src/allowlist.rs:106, :113, :120, :136, :161, :185 | Codec class predicates and the fail-closed purpose gates |
| `role::validate_statement` | src/role.rs:373 | Header, suite, family, and purpose validation with the per-suite payload cap (role.rs:520-557) |
| `statement::canonical_statement` / `statement_digest` | src/statement.rs:142 and :204 | Canonical challenge input construction |
| `registry::suite_for_name` / `suite_for_key_codec` / `suite_for_proof_codec` | src/registry.rs:619, :629, :639 | Suite lookups. GatePending rows reject with `UnsupportedSuite`. |
| `mpcith::CircuitSteps::new` / `check` / `decode` | src/mpcith.rs:126, :151, :183 | Circuit capture, self-check, and capped decode |
| `mpcith::encode_verifier_payload` / `decode_verifier_payload` / `statement_bits` | src/mpcith.rs:573, :596, :641 | Verifier-side mpcith payload plumbing |

#### Resource caps

| Cap or check | Value | Location | Runs before the work |
|---|---|---|---|
| `CONTAINER_VERSION` gate | 64 | src/multiproof.rs:76, check :363 | Yes, before any field decode |
| `MAX_ATTRIBUTES` | 256 | src/multiproof.rs:84, check :380-382 | Yes, before the attribute fill |
| `MAX_DECODED_SIZE` | 16 MiB | src/multiproof.rs:95, checks :398-405 and :409-415 | Yes, per attribute and before the payload |
| Per-`Varbytes` cap (external `DEFAULT_MAX`) | 16 MiB | src/multiproof.rs:93, applied at :389 and :408 | Yes, inside `Varbytes::try_decode_from` |
| Per-suite prover payload caps | `CAP_PQ_SIG` 256 KiB, `CAP_COMPAT_SIG` 4 KiB, `CAP_XEDDSA` 4 KiB, `CAP_ML_KEM` 2 MiB, `CAP_FRODOKEM` 4 MiB | src/registry.rs:35-47, enforced at role.rs:549-556 | Yes, before any proof work. Prover containers only. |
| `CAP_UNSET` sentinel | 0 | src/registry.rs:32 | Registry build invariant forbids active uncapped rows (registry.rs:589-597, assertion :611) |
| `LABEL_CAP` | 128 | src/host.rs:252, checks :1174 and :1211 | Yes |
| `SCRIPT_ABSORB_CAP` | 1 MiB | src/host.rs:256, checks :927, :994, :1174 | Yes |
| `SCRIPT_CHALLENGE_CAP` | 1024 | src/host.rs:259, check :1211 | Yes |
| `TRANSCRIPT_NAME_CAP` | 128 | src/host.rs:265, check :1128 | Yes |
| `KVP_KEY_CAP` | 256 | src/host.rs:269, check :900-901 | Yes |
| `PSTACK_CAP` | 256 | src/host.rs:272, check :892 | Yes |
| `CHECK_FAIL_CAP` | 256 | src/host.rs:278, checks :824, :833, :862, :874 | Yes, before each check operation |
| `LOG_CAP` | 64 KiB | src/host.rs:281, check :1104 | Yes |
| `MAX_CHALLENGE_BYTES` | 4096 | multi-sponge/src/lib.rs:93, check :208-213 | Yes, before the duplex frames |
| transcript `MAX_INSTRUCTIONS` | 256 | multi-transcript/src/program.rs:23, checks :128 and :200-204 | Yes, before the instruction fills |
| transcript `MAX_ID_LEN` | 256 | multi-transcript/src/program.rs:26, check instruction.rs:280-288 | Yes, per argument |
| transcript `MAX_LABEL_LEN` | 128 | multi-transcript/src/program.rs:29, check instruction.rs:291-299 | Yes |
| transcript `MAX_CHALLENGE_LEN` | 1024 | multi-transcript/src/program.rs:32, check instruction.rs:302-310 | Yes |
| transcript `MAX_VALUE_LEN` | 1 MiB | multi-transcript/src/program.rs:37, `check_value_len` :48-56 | Yes, before the value absorb |
| mpcith `MAX_PROOF_BYTES` | 16 MiB | multi-mpcith/src/proof.rs:29, check :168-172 | Yes, before the framing parse |
| mpcith `CAP_GATES` | 1 << 20 | multi-mpcith/src/shape.rs:13, check :109 | Yes, before gate-octet parsing |
| root mpcith local decode cap | 2 << 20, above the engine cap by design | src/mpcith.rs:80, check :316 | Yes. A test pins the rejection before any gate octet parses (src/mpcith.rs:946-947). |
| mpcith `EXPAND_BLOCK_BUDGET` | 1024 | multi-mpcith/src/hash.rs:71, check :158-161 | Yes, challenge draw budget to `ChallengeMismatch` |
| declaration `MAX_SLOTS` / `MAX_SLOT_ENTRIES` | 256 / 256 | src/declaration.rs:49 and :52, checks :191, :121, :352 | Yes, before slot processing |

#### Error taxonomy

| Enum | Location | Variants |
|---|---|---|
| `Error` (umbrella, multi-proof) | src/error.rs:11 | `Attributes`, `Multiproof`, `Multicodec`, `Multiutil`, `Multitrait`, `Multikey`, `Multisig`, `Multisponge`, `Multihash`, `MultiTranscript`, `Utf8`, all through `#[from]` |
| `MultiproofError` | src/error.rs:76 | `MissingSigil`, `UnknownSigil`, `RemovedSigil`, `UnknownContainerVersion`, `ReservedRole`, `ReservedFamily`, `ReservedPurpose`, `MissingPositionAttribute`, `DuplicateAttribute`, `TooManyAttributes`, `InputTooLarge`, `TrailingBytes`, `MissingRoleName`, `UnexpectedRoleName`, `UnexpectedSchemeSuite`, `UnsupportedProofCodec`, `InvalidProofPayload`, `KeyAlgorithmMismatch`, `MissingAttribute`, `InvalidRoleName`, `InvalidSchemeSuite`, `InvalidAttribute`, `UnsupportedSuite`, `RoleNotAllowed`, `FamilyMismatch`, `ProofTooLarge`, `FreshnessMismatch`, `SpongeModeMismatch`, `NonPqAuthorization`, `NonPqKeyPublication`, `CodecMismatch`, `PurposeMismatch`, `StatefulKeyUnguarded`, `StatefulLeafReuse`, `StatefulLeafRegression`, `PositionAttributeMismatch`, `PathBindingMismatch`, `KeyBindingMismatch`, `InvalidPublishedKey`, `InvalidDeclaration`, `RootPatternMismatch`, `LadderExhausted`, `StatefulGuardInvalid` |
| `AttributesError` | src/error.rs:379 | `InvalidAttributeValue`, `InvalidAttributeName` |
| `multi_sponge::Error` | multi-sponge/src/error.rs:9 | `UnsupportedHash`, `ChallengeTooLarge`, `UnknownMode`, `Multihash` |
| `multi_transcript::Error` | multi-transcript/src/error.rs:13 | `UnknownSigil`, `SigilRoleMismatch`, `NonCanonicalVarint`, `TooManyInstructions`, `UnknownInstruction`, `SideMismatch`, `Truncated`, `TrailingBytes`, `MalformedArguments`, `IdTooLarge`, `LabelTooLarge`, `ChallengeTooLarge`, `ValueTooLarge`, `DigestMismatch` |
| `multi_mpcith::Error` | multi-mpcith/src/error.rs:15 | `InvalidParams`, `InvalidCircuit`, `InvalidWitness`, `InvalidStatement`, `ProofTooLarge`, `MalformedProof`, `OpeningMismatch`, `ChallengeMismatch`, `CommitmentMismatch`, `OutputMismatch`, `Multihash` |

Fail-closed guarantee carriers: `TrailingBytes` (src/error.rs:145), `UnsupportedProofCodec` (src/error.rs:163), `FreshnessMismatch` (src/error.rs:234), `RemovedSigil` (src/error.rs:97), `UnknownContainerVersion` (src/error.rs:102), `UnsupportedSuite` (src/error.rs:198, the rejection path for `SuiteStatus::GatePending`), `NonPqAuthorization` and `NonPqKeyPublication` (src/error.rs:247 and :256), `StatefulLeafReuse`, `StatefulLeafRegression`, `PathBindingMismatch`, `KeyBindingMismatch`, `RootPatternMismatch` (src/error.rs:312), `LadderExhausted` (src/error.rs:316), `StatefulGuardInvalid` (src/error.rs:320), and mpcith `ChallengeMismatch` (the recomputed Fiat-Shamir gate, multi-mpcith/src/error.rs:45-49). `GatePending` itself is a `SuiteStatus` variant (src/registry.rs:56), not an error variant.

#### Test inventory

| Test file | `#[test]` | Pins |
|---|---:|---|
| tests/allowlist.rs | 6 | Key-path program-policy selection, prefix policy, longest-prefix order, ties |
| tests/compat.rs | 14 | Classic-codec round trips. The whole file is `cfg(feature = "compat")` (tests/compat.rs:14). |
| tests/custom_codec_tests.rs | 12 | Site-local proof systems (`Codec::Identity` registry-free statements) |
| tests/edge_case_tests.rs | 19 | Edge cases across container and statement surfaces |
| tests/key_publication_gate.rs | 17 | Key-publication codec gate including non-PQ rejections |
| tests/mpcith.rs | 5 | mpcith family end-to-end coupling. Whole file `cfg(feature = "mpcith")` (tests/mpcith.rs:11), fips block :43. |
| tests/multiproof.rs | 17 | Multiproof wire serialization |
| tests/pipeline.rs | 8 | Uniform `verify_evidence` pipeline for both purposes |
| tests/pop_signature.rs | 42 | Signature-family round trips and rejections with 12 `cfg(compat)` blocks. The slow-tests gate sits at :385 before the XMSS test at :387. |
| tests/pop_statement.rs | 5 | Cross-attribute statement rules firing named errors |
| tests/pop_xeddsa.rs | 15 | XEdDSA family round trip and rejections |
| tests/proptest_tests.rs | 11 | Property-based generation of valid statements |
| tests/registry.rs | 20 | Registry rows, pairing, lookups, per-class caps, cap-status invariant |
| tests/role.rs | 14 | Header tables, site-local bands, reserved bands, suite-cap enforcement |
| tests/transcript.rs | 16 | Transcript protocol integration, fips block :378 |
| tests/views.rs | 18 | View-layer reads, mutations, codec dispatch |
| tests/kat/freshness.rs | 3 | Freshness KAT vectors |
| tests/kat/scheme_suite.rs | 3 | Registry-wide KAT over committed literals |
| tests/kat/signature.rs | 4 | Signature KAT, fips segment :341 |
| tests/kat/transcript.rs | 6 | Transcript challenge KAT, fips segment :99, in-source hex vectors between regen markers |
| tests/kat/xeddsa_kat.rs | 4 | XEdDSA KAT, fips segment :178 |
| tests/kat/kat_regen.rs | 0 | Regeneration driver under env `MULTIPROOF_KAT_REGEN` (tests/kat/kat_regen.rs:35) |

Five KAT targets live in the root manifest (Cargo.toml:57-75): `transcript_kat`, `freshness_kat`, `scheme_suite_kat`, `signature_kat`, `xeddsa_kat`. The vectors are in-source, not separate data files.

Member tests: multi-sponge transcript.rs (21 tests, relative assertions across both sponge modes), multi-sponge kat/transcript_kat.rs (2, framing KAT, fips segment :74), multi-sponge fips_tests.rs (4, whole-file fips gate), multi-transcript wire.rs (27, program-container wire round trip and rejection matrix), multi-mpcith engine.rs (9, public API round trip), multi-mpcith kat/engine_kat.rs (5, prover byte-output KAT), multi-mpcith kat/ml_kem_kat.rs (8, ML-KEM keygen gate-count KAT).

Feature-gated claims: `compat` gates the whole of tests/compat.rs and 12 blocks of tests/pop_signature.rs. `mpcith` gates tests/mpcith.rs. `fips` gates the KAT segments in five root test files and multi-sponge fips_tests.rs. `slow-tests` gates one XMSS round trip (tests/pop_signature.rs:385-387).

#### Toolchain

| Fact | Value |
|---|---|
| rustc | 1.100.0 (0ef1bc386 2026-11-09) |
| cargo | 1.100.0 (3acc79c0c 2026-11-05) |
| cargo-audit | 0.23.0 at /home/user/.cargo/bin/cargo-audit |
| Root crate | multi-proof 0.4.0, edition 2024, `rust-version 1.99` (Cargo.toml:1-6), `unsafe_code = "deny"` (Cargo.toml:94) |
| Members | `multi-sponge` 0.3.0, `multi-mpcith` 0.3.0, `multi-transcript` 0.1.0 |

### PoC reproduction instructions

The audit experiments run in a scratch package at `/tmp/opencode/audit-poc`, outside the repository, path-depending on the multi-proof workspace (`multi-proof`, `multi-sponge`, `multi-transcript`, the `multi-mpcith` member, and the sibling `multi-vlad` and `provenance-log` trees the boundary experiments drive), edition 2024. The package manifest patches the unpublished sibling members onto the path packages the direct dependencies name, so one graph resolves. Run with `cargo test` in that directory. The package stays out of version control.

| Test id | Candidate | Result |
|---------|-----------|--------|
| `f3a1_nonminimal_varuint_fields_accept_twin_encodings` | F-3A-1 | Confirmed |
| `f3a2_key_purpose_value_rule_missing_divergent_statements` | F-3A-2 | Confirmed |
| `cn1_maximal_algorithm_name_absorb_cost` | CN1 | Confirmed: 16,777,133 wire bytes, 16,777,132 absorbed bytes per list, 246,723 permutations, 2.00 times the wire bytes |
| `gatepending_and_cap_unset_suites_reject` | C9 | Confirmed |
| `cn2_verifier_role_payload_escapes_suite_cap` | CN2 | Confirmed |
| `cn11_compat_reach_at_public_verify_proof` | CN11 | Confirmed |
| `h_n5_null_container_exempt_only_at_decode` | H-N5 | Confirmed refutation |
| `statement_view_mutations_revalidate` | F-3B-3 (built-in side) | Confirmed |
| `hn3_freshness_absorb_set_complete` | H-N3 | Confirmed |
| `hn2_guard_export_round_trip_and_import_all_or_nothing` | H-N2 | Confirmed refutation |
| `f4b2_guard_import_accepts_noncanonical_shapes` | F-4B-2 | Confirmed |
| `f4b1_record_query_keyspace_seam_breaks_reuse_admission` | F-4B-1 | Confirmed |
| `hn12_ladder_reuse_rejects_first_and_ties_terminate` | H-N12 | Confirmed refutation |
| `f4c_prover_placeholder_payload_free_absorb` | Prover soundness | Confirmed |
| `hn7_consult_pin_gates_the_run` | H-N7 | Confirmed |
| `hn10_run_caps_bound_script_values` | H-N10 | Confirmed refutation |
| `hn13_record_guard_and_handoff_fail_closed` | H-N13 | Confirmed refutation |
| `hn14_stateful_check_sig_fails_closed_unguarded` | H-N14 | Confirmed refutation |
| `hn6_engine_binding_inputs_stay_opaque_and_fail_closed` | H-N6 (CN5) | Confirmed |
| `hn9_state_positions_read_is_deterministic_distinct_and_accepts_unbacked_framing` | H-N9 (CN14) | Confirmed |
| `hn8_cv_binding_rederives_and_rejects_any_framing_mutation` | H-N8 (CN15) | Confirmed |
| `p7_f7b1_log_mounts_a_first_lock_the_vlad_never_signed` | F-7B-1 | Confirmed |
| `p7_f7b3_null_identity_round_trips_on_the_wire` | F-7B-3 | Confirmed |
| `p7_f7b2_const_constructor_bypasses_the_container_form_check` | F-7B-2 | Confirmed |
| `p7_f7a2_consumption_record_does_not_survive_a_decode_round_trip` | F-7A-2 | Confirmed |

All 25 experiments pass against the audited tree with default features. The last seven drive the sibling members and trees directly: the engine experiments add the multi-mpcith member dependency, and the boundary experiments add the multi-vlad and provenance-log dependencies. The full finding records with evidence and remediation sketches live in the findings section.
