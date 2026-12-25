# Multi-MPCitH — Unsupported

The `multi-mpcith` crate is **unsupported**. The crate stays in the
workspace because the engine experiments continue, but the December
2026 security audit of the workspace carries open findings against it,
and no release of the crate fixes them. The crate has shipped no
release with these findings open; its manifest stays on the dependency
majors of the audited head, and the workspace ships it to no registry.

Do not depend on the crate and do not ship proofs it produces. The
findings below can change which proofs a verifier accepts:

| Finding | Severity | Summary |
| ------- | -------- | ------- |
| MP-01 | High | The Fiat-Shamir transform does not bind the statement and the circuit into the seed. The binding duty rests with the caller, and only the docs state it. |
| MP-03 | Medium | The `pqc` profile sits below the post-quantum soundness target, and the binding inputs stay 32 octets. |
| MP-08 | Low | The prover does not zeroize its secret shares after the protocol rounds. |
| MP-09 | Low | The prover carries secret-dependent branches, and the code makes no constant-time claim. |
| MP-10 | Low | The verifier performs all work before it rejects, so a failed run costs one full verify. |
| MP-11 | Info | The hash framing of the protocol carries no length prefix. |

The workspace README and the workspace security policy carry the
unsupported notice beside this file. A fix release of this crate
updates this file first.
