# V1 acceptance audit

Evidence below refers to named tests in `test/core.test.mjs`. A passing test covers the stated fixture, not every possible environment. On macOS, the suite passed on Node 22.20.0 and 24.22.3 with the optional real Snyk fixture skipped. The pinned Snyk 0.5.17 fixture separately passed on macOS against a local mock service. Linux and Windows matrix results are not available: this checkout has no Git remote and the local Docker daemon is unavailable.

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
