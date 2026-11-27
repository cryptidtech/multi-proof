# Multi-Proof Security Review

This report records the security design review and the code audit of the multi-proof workspace, its member crates, and its two integration boundaries.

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

The prior audit (`multi-proof-plans/security-audit.md`, audited commit `e13762c`, 2026-10-14) recorded fifteen findings against the pre-rebuild surface and archived three rejected hypotheses. The 0.4.0 rebuild removed the wasm guests, the relay, and the serde bridge. Each row below carries the reviewed evidence and a disposition. The container and statements audit confirmed the rows it owns, the remaining owning audits still review their rows, and the triage pass fixes the final values.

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

Disposition state: confirmed verdicts stand for C1, C2, C3, C4, C5, C9, C10, C11, C14, and C15. The derivation audit re-verified C13 in place, and the engine audit re-verified C8's engine-side resolution in place. The rows C6, C7, and C12 await their owning audits' final review and the triage pass.

## 6. Findings

Findings carry five bands. Each band lists its findings in priority order.

### Critical

(None confirmed yet.)

### High

(None confirmed yet.)

### Medium

(None confirmed yet.)

### Low

(None confirmed yet.)

### Informational

(None confirmed yet.)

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
| Shared-log-state deferral for the process-local `SignStateGuard` | (Pending audit) |
| Completion-plan item P-2: record binding to committed log data | (Pending audit) |
| Governing-run statement-gate residual for raw host callers | Documented (`SECURITY.md:294-322`), tracked as CN4, graded by the host-executor audit |
| Host responsibility list for composed records and run inputs | Design review confirms the record guard and composition derive at `src/freshness.rs:35-45` and `src/host.rs:1428-1436`. Full grading by the host-executor audit |

## 9. Recommendations

(Pending triage.)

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

All 25 experiments pass against the audited tree with default features. The last seven drive the sibling members and trees directly: the engine experiments add the multi-mpcith member dependency, and the boundary experiments add the multi-vlad and provenance-log dependencies. The full finding records with evidence and remediation sketches live in the triage worksheet, and the findings section carries the confirmations after the triage pass.
