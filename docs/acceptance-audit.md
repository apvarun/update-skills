# V1 acceptance audit

Evidence below refers to named tests in `test/core.test.mjs`. A passing test covers the stated fixture, not every possible environment. Regressions for untrusted configuration and content, unattended updates, interruption, recovery, and cleanup are in `test/safety.test.mjs`. On macOS, the suite passed on Node 22.20.0 and 24.22.3 with the optional real Snyk fixture skipped. The pinned Snyk 0.5.17 fixture separately passed on macOS against a local mock service. Linux and Windows matrix results are not available: this checkout has no Git remote and the local Docker daemon is unavailable.

| Criterion | Evidence | Status |
| --- | --- | --- |
| AC01: two of five | SDK applies only two selected candidates and records both baselines | Covered by review selection and SDK application in the same five-skill fixture |
| AC02: read-only commands | inspection commands preserve installed content and skills lockfile | Covered for project and global fixtures |
| AC03: modified skill blocked | plans freeze reviewed commits and block locally modified skills | Covered |
| AC04: shared symlink grouped | discovery groups aliases and preserves distinct identical names | Covered; Windows symlink test may skip without privileges |
| AC05: unchanged subtree | local Git checks skill subtree rather than repository commits | Covered |
| AC06: failed fetch unknown | private source authentication failures and timeouts remain unknown | Covered |
| AC07: suspicious command evidence | changed audit identifies introduced behavior without executing candidate scripts | Covered |
| AC08: policy block performs no writes | new high-confidence credential upload is blocked before any write | Covered for installation and baseline state |
| AC09: scanner failure unknown | Snyk scanner failures and offline mode remain unknown without running a scanner | Covered |
| AC10: mismatch and recovery | transaction revalidates plans and recovers after a digest mismatch | Covered |
| AC11: dedupe does not delete | unknown check, evidence-backed audit and reporting-only dedupe | Covered |
| AC12: non-TTY requires selection | CLI refuses noninteractive update and emits JSON envelope | Covered |
| AC13: JSON and exit codes | JSON reports validate against the published schema and show unknown source errors; check threshold returns findings exit code and invalid arguments emit JSON; CLI emits schema-valid reports for recovery failure, policy block, and unsupported scanner | Covered for representative cases of codes 0–6; not every command and failure mode |
| AC14: audit does not execute skill scripts | changed audit identifies introduced behavior without executing candidate scripts; optional real pinned Snyk scanner fixture | Covered for built-in audit and opt-in real scanner fixture against a local mock |
| AC15: identical names distinguishable | identically named skills from different sources retain distinct identities | Covered |
| AC16: concurrent writers serialized | different state roots cannot update the same installation concurrently | Covered |

Release remains blocked on green cross-platform CI and closing the coverage gaps above. The package is not published. The README documents provenance, backend, and recovery limitations.

## P0 feature review

| Requirement | Evidence and limitation |
| --- | --- |
| Discovery and canonical identity | `src/index.ts` groups resolved paths and reports configured missing installations. Real Windows junction behavior remains unverified. |
| Provenance and Git resolution | Explicit source records and the pinned backend's public inventory supply provenance; incomplete records remain untracked. Remote fetch is shallow and bounded but fetches repository objects rather than only a skill subtree. |
| Content comparison | Deterministic manifests, immutable commits, and subtree comparison are exercised by the digest and local Git tests. |
| Interactive selection | `src/tui.ts` and the five-candidate selection test cover selection; the real PTY fixture is POSIX-only. |
| Change summaries and diffs | `src/diff.ts` and its test cover bounded diffs, binary files, and ambiguous names. |
| Local modification protection | Plans and transactions check baseline and installed digests; modified skills are blocked. Staged updates retain the displaced original, including an edit injected at the swap boundary. |
| Security rules and policy | SEC001–SEC010 have implementations; heuristic matches are not confirmed advisories. Scanner failures remain unknown. |
| Backend integration | `skills` is pinned to 1.8.1 and staged output is verified. Supported managed installations require matching source and topology; other cases fail closed. |
| Backup, verification, recovery | Transaction and recovery tests cover backups, digest mismatch, metadata, and rollback. Recovery is best effort and refuses intervening changes. |
| JSON and exit codes | The versioned schema and representative exit-code fixtures cover the contract; output redaction cannot guarantee detection of every secret. |
| Exact duplicates | Digest groups and read-only behavior are covered by dedupe tests. |
| Offline and dry run | Remote offline cache and dry-run tests cover their respective paths. Managed lockfile updates are blocked offline. |

The optional Snyk adapter, similarity reporting, SARIF export, and recovery command are implemented and tested. The manual release workflow runs the CI matrix and prepares an npm artifact, but has not run on GitHub. A public schema, beta publication, and green Linux/Windows CI remain unverified or incomplete; no release has been published.
