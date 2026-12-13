# NtSentry V3 security design

## Boundary and threat model

The privileged file-action boundary is intended to resist a medium-integrity process running as the same Windows user, with arbitrary control of that user's profile and dashboard data. The attacker is not assumed to control an administrator/SYSTEM token, protected Program Files/ProgramData ancestors, or the kernel. Code signing and an independent audit remain necessary for stronger release assurance.

The dashboard is not a source of privileged restore instructions. It submits a bounded action request; the installed elevated helper independently validates the request and shows its own native confirmation. A request's caller identifiers select a vault account after PID/creation-time and token checks; they are not authorization. No command-line action is authorized merely because it came from a dashboard process.

## Installed helper

- `Program Files\NtSentry-V3\ntsentry.exe`, resolved by Windows known-folder APIs.
- The helper refuses protected action mode from another path or from an installation with an untrusted owner, writable path, reparse point, null DACL, or unsupported effective ACE.
- Installation accepts no destination argument. The executable is staged into the fixed protected directory and renamed into place after a flushed copy.
- There is no permanent privileged service, generic script execution endpoint, arbitrary output filename, or caller-selected data-directory parameter.
- Requests use a strict serialized enum, reject unknown fields, are limited to 8,000 decoded bytes and have an exact hexadecimal command-line representation.
- Native helper confirmation is the authority for the actual target/action. It occurs before target mutation; the normal UAC mechanism also applies when launched from an unelevated viewer.

## Protected storage

- `ProgramData\NtSentry-V3\<user SID>`, independent of environment overrides.
- Explicit protected ACLs: SYSTEM/Administrators full access; the named user read access. Payload masking is obfuscation, not encryption.
- Ownership and all effective allow ACEs are inspected. Inherit-only entries do not grant current-object access. Unknown ACE types fail closed. Trusted ancestors must not allow untrusted deletion of children, permission changes or ownership takeover; the vault/helper leaf additionally forbids untrusted data/attribute writes.
- Directory handles retain `FILE_LIST_DIRECTORY` access and deny delete sharing from the drive root down for the duration of an operation. Attribute-only handles were found insufficient by a real rename test and are not used as the protection.
- The source file and verified backup/manifest remain locked against writes and replacement while copying and removing the original. Source removal uses the same handle that provided the verified bytes.
- Restore targets must be ordinary existing local paths with an existing parent chain. Exclusive create-new prevents overwriting an existing file. Directory ancestors remain pinned throughout restoration.

## Restoration and recovery

Protected manifests carry the exact original path, hash, size, owner/DACL, supported attributes, timestamps, provenance stream and prior service configuration. The runtime entry is read from verified protected storage. Legacy profile manifests never become trusted through a serialized `protected` flag.

Restoration scopes SeRestorePrivilege to the file creation operation and restores its previous token state afterward. Original security is applied at exclusive file creation. If writing metadata fails, the helper attempts to remove the incomplete destination through its own handle, and the verified protected backup remains. A deletion-cleanup failure is explicit and journaled; it is not reported as success.

A per-vault exclusive lock serializes helper actions across processes and is released by Windows on process termination. An operation record is flushed before mutation. Outcome updates use a flushed temporary record followed by replacement. Pending/failed records are retained for review.

Service quarantine saves configuration, stops and disables, then quarantines. If removal fails while the original remains, startup rollback is attempted. Recovery never rewrites a service that now points at a different binary/type and never enables it when the original file fails the recorded hash check. A process termination cannot be undone; a stopped service/driver is never restarted automatically.

## Detector assurance

Cross-process ntdll checks use independently signature-verified files, actual module addresses, native/WOW64 image identity, relocation normalization and supported declared function overrides. Unreadable ranges are excluded from byte comparisons and counted as partial coverage. A signed redirect target's 64-byte prefix is compared separately; this does not validate the rest of its module or establish intent.

The signature cache uses file content, not just size/time. Within a scan it retains one signature snapshot per file; each scan starts a fresh snapshot and hashes each observed file. File signatures, memory reads and target execution are not an atomic system snapshot.

Direct byte observations and heuristic indicators are labeled separately. Severity communicates review priority, not a measured probability of malware. There are no automatic remediation decisions.

## Validation boundaries

Local tests cover genuine Windows calls, medium-integrity permission denial, pathname replacement, metadata/payload corruption, original security/timestamp/provenance restoration, protected-vault service rollback, native and WOW64 child scans, target-prefix relocation handling, timestamp-preserving replacement, and 10,000 deterministic PE mutations. They do not constitute a coverage-guided fuzz campaign or a malicious-sample evaluation.

The installed UAC interaction and deployment are supplied for explicit user installation; local fixture tests do not imply the product was installed on this host. Full Windows-version compatibility, forced-termination suspension recovery, malicious-sample accuracy and independent security review remain outside this validation.
