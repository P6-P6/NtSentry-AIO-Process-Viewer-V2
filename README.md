# NtSentry AIO Process Viewer V3

Windows x64 process inspection, userland integrity checks, and confirmed system actions. Version **3.0.0** adds protected quarantine, a narrowly scoped administrator helper, action recovery and stronger cross-process checks to V2. Scans are read-only; a finding never triggers quarantine or termination automatically.

See the [V3 release notes](RELEASE-V3.md) and [security design](SECURITY-DESIGN.md) for the exact scope and checks.

## Screenshots

These were taken in demo mode (`ntsentry.exe --demo`) on the V2 layout; V3 adds an Evidence column and starts the findings list at Medium severity. The programs, user, paths and findings are made up, and the flagged entries are staged to show what each kind of finding looks like.

![Processes and findings](docs/screenshots/1-processes.png)

| | |
|---|---|
| ![Process tree](docs/screenshots/2-process-tree.png) **Process tree** | ![Services](docs/screenshots/3-services.png) **Services** |
| ![Startup entries](docs/screenshots/4-startup.png) **Startup entries** | ![Connections](docs/screenshots/5-connections.png) **Connections** |

## What changed in V3

- Administrator-owned, per-user quarantine under the Windows ProgramData known folder.
- A one-shot installed helper for quarantine, protected restore, and service changes. The helper checks its own installation permissions and asks its own native confirmation.
- Protected action journals, service configuration rollback on failed quarantine, and a recovery review flow.
- Original owner/DACL, creation/write times, safe file attributes and bounded `Zone.Identifier` preservation for protected restores.
- Native **and WOW64** ntdll comparisons against Microsoft-signed files, using each process's actual module addresses.
- Relocation-aware 64-byte redirect-target checks. Modified target prefixes are reported separately from signature-based heuristics.
- File-content signature cache validation at every scan boundary. File size and timestamps alone cannot preserve an old valid result.
- Structured complete/partial/unreadable/excluded/unsupported coverage in JSON reports.
- Evidence labels and limitations in finding details; a focused default review view with technical columns available on demand.
- A separate action thread, so an administrator prompt does not block live refresh, plus serialized scan/action log writes within each instance.

## Run and install

Extract the release ZIP. Run `ntsentry.exe` to use the portable viewer and scanners.

For protected file and service actions, run `Install-NtSentry.ps1` and approve Windows administrator access. It copies this executable to the Windows Program Files known folder under `NtSentry-V3`, using administrator/SYSTEM write permissions and ordinary-user read/execute permissions. It installs no permanent Windows service and creates no startup entry.

Close any installed NtSentry windows/helpers before updating. The portable viewer can continue using the installed helper. Installation failure preserves an existing installed executable and reports the staged file's location.

The protected vault is created on the first approved protected action, under `ProgramData\NtSentry-V3\<requesting user SID>`. Its owner is Administrators; only Administrators and SYSTEM can change it. The requesting user can read their own vault. The vault's location is resolved through Windows, not `NTSENTRY_DATA` or an input request path.

The helper verifies owners and effective allow ACEs along its trusted path. Existing junctions, symbolic links, weak permissions, unsupported ACL forms, traversal, alternate-stream input paths, ambiguous device names and overlong protected-operation paths are refused. Unsupported configurations fail explicitly instead of silently weakening protection.

## Review findings

The dashboard starts at Medium severity for review. Change the minimum severity to Low or Info to inspect all observations. Right-click headers to show technical columns, including module, RVA and expected/observed bytes. Existing saved column choices are respected.

Select a finding to inspect its evidence basis and limitations. **Observed bytes** means a byte difference or redirect was directly observed; it does not mean malware was proven. **Rule-based indicator** means a location, lineage, signature or configuration rule produced the observation.

The local ntdll result describes NtSentry's own mapping. Cross-process coverage is shown separately. A partial, unreadable or unsupported process has not received a complete check, even if the findings list is empty.

Tabs contain processes, services, drivers, startup entries, network connections and quarantine. Sorting, filtering, process trees, multi-selection, copy, file properties, themes and tray behavior remain available. VirusTotal lookup computes a local hash and opens its page only when requested; it does not upload the file.

## File and service actions

- Process actions recheck PID and creation time. Idle, System, critical processes and the controlling process are refused.
- Quarantine binds the helper's approval to the selected file hash. It holds the source and ancestor directories, verifies and locks the backup, and deletes through the source handle.
- Completion metadata distinguishes confirmed original removal from a retained copy after failure.
- Protected restore reads authoritative metadata from the protected vault, checks hash and length, and creates a new file exclusively. Existing files are never overwritten and missing destination directories are not created implicitly.
- Protected restores preserve the recorded owner/DACL, creation/write times, supported attributes and an original download-zone stream up to 8 KiB.
- Service quarantine records prior configuration, stops the item, disables it and quarantines its file. If quarantine fails while the original remains, it attempts startup-configuration rollback. A stopped service is not restarted implicitly.
- Restoring a service file also restores its recorded startup configuration. Use the separate **Start** action to start an ordinary service after explicit approval. Driver startup is refused. Boot/System-start drivers cannot be disabled or quarantined here; shared service hosts and Microsoft's own files cannot be quarantined.

A process termination or service stop cannot always be undone. The helper's journal records actions before mutation, including failures and partial outcomes.

Use **File > Review interrupted protected actions** to inspect pending/failed records. The helper can restore recorded service startup configuration only when the original file exists and matches the recorded hash. Process/file interruptions require review of the original location and Quarantine tab; they are never repaired blindly.

Legacy user-writable quarantine entries are kept and identified as legacy. They are never restored with administrator rights, and they are never imported automatically into trusted storage. A normal unelevated session may restore a legacy entry where its Windows permissions permit it.

## Detection scope

The ntdll scanner enumerates each process's modules and selects matching native or 32-bit references by image identity. It normalizes loader relocations and recognizes supported declared Windows function overrides. Unknown builds or unsupported layouts are reflected in coverage. It does not assume that every process maps ntdll at NtSentry's address or use NtSentry's potentially instrumented code as the cross-process reference.

Resolved redirect targets are attributed to image-backed or anonymous memory. An on-disk signature is distinct from target-prefix evidence. A validly signed target matching the exact process executable is Low; a merely neighboring DLL gets no ownership exemption. A differing sampled target prefix is High and still requires investigation: legitimate instrumentation can also change code.

The module audit remains scoped to signed hosts and risky DLL locations; it is not a complete injected-memory detector. Process, persistence and driver checks remain explainable heuristics. `lsass.exe` is deliberately excluded from memory inspection. Protected processes can remain unreadable even with elevation.

Authenticode verification uses offline Windows policy; it does not perform live revocation checks. Signature snapshots are content-verified once per file per scan and refreshed for the next scan. Sampling is not atomic with the target's execution.

## Reports and local data

Settings, UI state, baselines and the local findings log remain under `%LOCALAPPDATA%\NtSentry`, or `NTSENTRY_DATA` when explicitly set. This override has no authority over the protected helper or vault.

Full JSON inventory tables respect hidden columns, including the hidden-by-default process command line. Complete scan findings and metadata are still exported: column visibility is not general-purpose secret redaction. Reports can contain private file paths, startup commands and network endpoints. CSV cells are guarded against common spreadsheet formula prefixes.

The findings log rotates at 16 MiB. It is an ordinary user-controlled diagnostic log; the protected action journal is the authority for privileged action/recovery state. Running several dashboard instances is not a distributed transaction system.

## Build and validate

Requires a compatible stable Rust MSVC toolchain, Visual Studio C++ build tools and the Windows SDK. Validated locally with Rust 1.95.0 on Windows 11 x64.

```powershell
.\build.ps1 fetch
.\build.ps1 clippy
.\build.ps1 test
.\build.ps1 release
.\Package-Release.ps1
```

Run the following from an elevated developer shell:

```powershell
.\build.ps1 security-test
.\build.ps1 service-test
```

Security tests impersonate a medium-integrity restricted token and create isolated `NtSentryV3-Test-*` directories in ProgramData. They verify write/permission denial, protected file restoration and failure rollback using a throwaway service with a harmless invalid executable. Service tests create and remove only their own temporary services. Tests never modify another process's memory or run malicious samples.

Headless CLI output files are created new and never overwritten:

```powershell
ntsentry.exe --scan NEW-report.json
ntsentry.exe --capture-baseline NEW-capture.json
```

Demo mode opens the dashboard on made-up processes, services, startup entries, connections and findings, for screenshots and walkthroughs. Nothing on the PC is listed or scanned for the tables, every action is refused (the protected helper is never started), and settings live in a separate `NtSentry-demo` folder under `%TEMP%`, so the real findings log, settings and quarantine are never read or changed:

```powershell
ntsentry.exe --demo
```

Release builds through `build.ps1 release` map local folder paths to neutral names, so the executable does not contain the builder's user-profile path.

The packaging script creates a new `dist/NtSentry-V3.zip` containing the executable, installer, source, documentation and hashes. It verifies every archived file against the staged bytes and refuses to overwrite an existing package. An optional `-ValidationPath` accepts a local validation record only when its version and executable hash match.

The Windows CI workflow runs tests, administrator tests when available, Clippy and a release build, then uploads the verified package. Hosted execution remains separate from local validation.

## Practical limits

This is a userland diagnostic tool with scoped evidence, not a clean-machine guarantee. Administrator/kernel compromise, protected-process blind spots and unsampled code remain outside its assurance. Baselines and dashboard settings remain user-writable. An abrupt dashboard crash can leave dashboard-suspended threads suspended; orderly exit resumes them.

Protected restoration preserves the main file data and the metadata listed above. It is not a complete NTFS backup system for arbitrary alternate streams, EFS, compression, reparse points or filesystem-specific metadata. Code signing, a multi-version Windows test matrix and measured malware detection/false-positive rates remain release-validation work beyond this local build.
