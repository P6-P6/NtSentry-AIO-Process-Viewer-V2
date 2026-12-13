# NtSentry AIO Process Viewer V3 — version 3.0.0

This release replaces the earlier candidate's user-writable privileged quarantine design. It also changes cross-process verification, recovery, scan evidence, and the default review layout. The package is a local release candidate, with the validation limits below stated explicitly.

## Principal changes

| Area | V3 behavior |
|---|---|
| Privileged actions | One-shot installed helper, fixed protected installation, independent native confirmation, bounded typed requests |
| Quarantine authority | Administrator-owned per-user ProgramData vault; dashboard/environment paths have no authority |
| Restore fidelity | Hash/size, original owner/DACL, creation/write timestamps, supported attributes and bounded download provenance |
| Interrupted work | Flushed action journals, copy/removal outcome metadata, startup rollback and recovery review |
| Process comparisons | Signed native/WOW64 file references at actual per-process module addresses |
| Redirect evidence | Relocation-aware sampled target-prefix comparison, with explicit evidence and limitations |
| Signature cache | Content verification per file per scan; unchanged timestamps cannot retain a stale valid result |
| Usability | Review-first filtering, technical columns hidden by default, evidence labels, nonblocking action thread |
| Reliability | Bounded module-snapshot retry, recoverable scan-panic handling, serialized local log writes |

## Validation

Local toolchain: Rust 1.95.0 MSVC on Windows 11 x64, with real WOW64 child processes. `VALIDATION.json` in the release records the final executable hash and measured runs.

- Default suite: 95 library tests, 23 headless dashboard tests, and 9 live-system tests passed. Two security tests and two service tests are explicitly ignored by default.
- Elevated security suite: both tests passed, including medium-integrity denial and a protected-vault round trip with service rollback/restoration. The fixture preserves original security, timestamps and Zone.Identifier.
- Elevated service suite: both tests passed using throwaway services.
- Total distinct tests exercised: **131**, with zero failures in the completed validation run.
- Native and real WOW64 child-process scans passed.
- Target-prefix modification/relocation and timestamp-preserving signature-cache replacement regressions passed.
- The PE readers survived 10,000 deterministic malformed-input mutations without a panic.
- Clippy with warnings treated as errors and the optimized release build passed.

The final release CLI completed in 6.23 seconds with restricted access (36.8 MiB sampled peak working set) and 10.79 seconds elevated (31.5 MiB). These are individual local runs over roughly 250 processes, not benchmark averages. Elevated ntdll coverage was 230 complete, 17 unreadable, 4 excluded and zero partial/unsupported processes.

The rendered dashboard completed its initial scans, used 136.1 MiB, and closed with exit code zero and empty stderr. Its three-second idle sample used 0.07% of total host CPU capacity. Raw host reports/screenshots are excluded from distributables. Neither these short checks nor the test suite constitute an extended soak test.

`Package-Release.ps1` packages the executable, installer, full source, documentation and SHA-256 manifests. Every archived entry is read back and hash-verified; existing packages are never overwritten. CI uses the same packaging script.

## Operation and migration

Run the viewer directly. Run `Install-NtSentry.ps1` only when ready to install the trusted helper for privileged actions. No persistent service is installed. Existing dashboard settings/baselines/logs remain compatible in the profile data folder.

Legacy quarantine entries remain identifiable and available to unelevated sessions. They are not imported into the protected vault and cannot authorize an elevated restore. Protected entries are authoritative only after verification of their actual vault origin and filesystem permissions.

Service restore includes the recorded startup configuration; starting a stopped ordinary service is a separate explicit action. Boot/System drivers cannot be disabled/quarantined here and driver startup is refused.

## Remaining release limits

This build is not code-signed or independently security-audited. Installed UAC interactions have not been treated as end-to-end deployment validation; the privileged core was exercised through isolated real ACL/vault/service fixtures. The host's product helper and permanent vault were not installed by the tests.

There is no measured malware detection rate or false-positive rate. Testing used safe crafted data and benign processes. Only one Windows build was exercised locally; a hosted CI configuration is included but hosted results are not claimed.

The scanner cannot establish a clean machine, read every protected process, or resist an administrator/kernel attacker. Target-prefix checks are deliberately scoped, and sampling is not atomic. Baselines remain user-writable. Crash/forced-exit cleanup of suspended threads remains a limitation. Restoration is not a complete NTFS backup for arbitrary streams, EFS or filesystem-specific metadata.
