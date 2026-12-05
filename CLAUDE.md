# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

Kalkan is a personal antivirus for Windows 10/11 x64, written in C# / .NET 10. It runs **next to** Windows Defender as an extra layer. The project is delivered in 8 phases (roadmap in README.md). The user has authorised continuing automatically: finish, test and report each phase (in Turkish), then start the next without asking, until all 8 are done.

### Non-negotiable product rules (from the user's spec)
- Never disable Windows Defender or conflict with it. Kalkan never registers itself as an AV in Windows Security Center and never changes security settings.
- Never permanently delete a file without explicit user confirmation. Detections go to quarantine first, and only when `--quarantine` is given. Only `Malicious` verdicts are moved: `Suspicious` files, files under `C:\Windows` and Microsoft-signed files are only reported.
- Minimise false positives on system files (`C:\Windows`, Microsoft-signed binaries).
- Download updates over HTTPS only and verify their integrity (hash or signature).
- Never send user files or personal data anywhere. Cloud lookups may send only the hash, and only when explicitly enabled in settings.
- Never use real malware. Tests use EICAR (assembled in memory at runtime, never committed whole) or Kalkan's own harmless test signature (`kalkan testfile`).
- Language: user-facing text, comments, docs, ADRs and commit messages are in **Turkish**. Identifiers (types, members, files) are in **English**.

## Commands

```powershell
dotnet build Kalkan.slnx
dotnet test Kalkan.slnx
dotnet test Kalkan.slnx --filter "FullyQualifiedName~TrustTests"        # one class
dotnet test Kalkan.slnx --filter "FullyQualifiedName~HeuristicEngineTests.Packed_writable_code"  # one test
dotnet run --project src/Kalkan.Cli -- scan <path> [--json] [--quarantine] [--no-clamav] [--no-yara] [--no-heuristic]
./build/Get-NativeDeps.ps1 [-IncludeClamAV]   # downloads yara_x_capi.dll (+ ClamAV) into /native, pinned SHA-256
```

- `Directory.Build.props` sets `TreatWarningsAsErrors` and `AnalysisLevel=latest-recommended`, so any analyzer warning (CA1305, CA1720, CA1806, CA1822, …) breaks the build. Fix the warning; don't suppress it.
- Package versions are central (`Directory.Packages.props`). The solution file is `Kalkan.slnx`.
- Tests: xUnit v3 (VSTest runner) with Shouldly. Use `TestContext.Current.CancellationToken` and `Assert.SkipUnless` for environment-dependent tests.

### Smart App Control: verify in CI, not locally
Smart App Control on the dev machine blocks the locally built **unsigned** Kalkan DLLs (error `0x800711C7`), so local test runs may fail to load them (ADR 0006). The authoritative build/test is GitHub Actions (`.github/workflows/ci.yml`, private repo `mehmetsahinasilturk/kalkan`). The usual loop is: build locally to catch compile and analyzer errors, then push and watch CI with `gh run watch`. In Git Bash, `gh` needs `/c/Program Files/GitHub CLI` on PATH. If `KALKAN_SIGN_THUMBPRINT` is set, `Directory.Build.targets` Authenticode-signs outputs in `obj\` before they are copied to `bin\` (docs/signing.md).

### CI jobs
- `build-test`:
  - Downloads the native deps and builds Release.
  - Starts a test `clamd` on 127.0.0.1 whose database holds only the EICAR and harmless test signatures (`build/Start-TestClamd.ps1`).
  - Runs tests with `KALKAN_REQUIRE_NATIVE=1`, so YARA tests fail instead of being skipped.
  - Runs a CLI smoke test that checks exit codes, the JSON report and a quarantine/restore round trip.
  - Runs a service smoke test: install, start, pause/resume, real-time detection of a harmless test file dropped in Downloads, stop, uninstall.
- `live-update`: runs a real `kalkan update` against YARA Forge, freshclam and MalwareBazaar. It is `continue-on-error`.
- `signing-plumbing`: signs with a throwaway self-signed certificate and asserts that the outputs are signed.

### Environment variables
| Variable | Purpose |
|---|---|
| `KALKAN_HOME` | Data directory. Default `%LOCALAPPDATA%\Kalkan` for the CLI and `%ProgramData%\Kalkan` (SYSTEM + Administrators ACL) for the service; it holds `settings.json` (service only), `kalkan.db`, `quarantine\`, `rules\`, `clamav\db\` and `logs\`. |
| `KALKAN_CLAMD` | clamd endpoint. Loopback only; real-clamd tests run only when this is set. |
| `KALKAN_REQUIRE_NATIVE` | When `1`, a missing YARA-X native library fails tests instead of skipping them. |
| `KALKAN_EICAR_DIR` | Opt-in on-disk EICAR test. Needs a Defender exclusion that the user adds themself. |
| `KALKAN_ABUSECH_AUTH_KEY` | abuse.ch key. Otherwise the key is stored with DPAPI via `update set-key`. Never log it. |
| `KALKAN_FRESHCLAM` | Path to the freshclam executable. |

## Architecture

Projects (`src/`):
- **Kalkan.Core**: models, `IScanEngine`, `FileEnumerator`, hashing, `ScanOrchestrator`, `VerdictAggregator`, and the trust abstractions.
- **Kalkan.Engines**: the engine implementations and `AuthenticodeTrustProvider`.
- **Kalkan.Storage**: SQLite via Microsoft.Data.Sqlite. It holds hash signatures, scan history, the quarantine index and update state; schema migrations live in `DatabaseSchema.cs`. It also contains the encrypted `QuarantineVault` (AES-256-CTR, `.kq` files).
- **Kalkan.Updater**: `SecureDownloader` (HTTPS only), `UpdateRunner`, and the YARA Forge, MalwareBazaar and freshclam sources.
- **Kalkan.Runtime**: code shared by CLI and service (internal; visible to `kalkan`, `kalkan-service`, tests): `AppPaths`, `EngineSetup`, `KalkanSettings`/`SettingsStore`, `QuarantinePolicy`, and the IPC contract (`Ipc/`: `ServiceClient`, `IpcRequest/Response`).
- **Kalkan.Service**: `kalkan-service.exe` (LocalSystem Windows service): `ProtectionCore` (engines, pause, scans, event log), `RealtimeMonitor` (FileSystemWatcher + debounce + bounded queue), `MaintenanceWorker` (scheduled scan, auto update), `PipeServer` (named pipe `kalkan-service`, JSON lines; read commands open to all, pause/resume/scan/update/set-settings need an elevated admin, Network SID denied), `UpdateJob`. `AutoQuarantine` defaults to false; pause is time-limited. See ADR 0010.
- **Kalkan.Cli**: the `kalkan.exe` front end; `kalkan service ...` installs the service via `sc.exe` and talks to it over the pipe.

- **Kalkan.UI**: `kalkan-ui.exe` (WPF + WinForms `NotifyIcon`, `net10.0-windows`, code-only `Program`/`App`, no App.xaml). MVVM view-models in `ViewModels/` behind `IServiceGateway`/`IScanRunner`/`IQuarantineService`; `ServiceMonitor` polls the service every 3 s (first poll silent); `RegistryIntegration` writes the context menu and autostart under HKCU only; scans run in-process as the user, pause/update/settings go through the pipe (admin). Single instance via `Local\Kalkan.UI.*` mutex/event. The test project therefore targets `net10.0-windows`. See ADR 0011.

- **Phase 7 (ADR 0012)**: in `Kalkan.Service`, `RansomwareDetector` (pure, sliding-window scoring, alert-only: never kills/deletes), `EntropySampler`, `ActivityMonitor` (watchers → bounded drop-oldest channel), `UsbMonitor` (5 s polling of `Removable` drives; first poll marks existing drives known). `ProtectionCore.ReportRansomware`/`HandleUsbInsertedAsync` emit `ransomware`/`usb` events (UI notifies on `ransomware`). Scan cache: `IScanCache` (Core) set post-init via `ScanOrchestrator.UseCache`; `SqliteScanCache` (Storage, schema v3 `scan_cache`) keyed by path+length+mtime+stamp (`ScanCacheStamp`: version, engines, update state, rule/db dir fingerprints); only clean, non-failed results recorded. Settings: `Ransomware`, `Usb`, `Performance`.
- **Phase 8 (ADR 0013)**: `Kalkan.Updater/SelfUpdate/SelfUpdater` (HTTPS manifest `{version,url,sha256,size,notes}`, only strictly higher versions, SHA-256 check, zip-slip-safe extract, every file verified against `SHA256SUMS.txt`, unlisted files rejected); CLI `self-update [--download] [--manifest-url]`, env `KALKAN_SELFUPDATE_URL`; it never installs, only stages under `<root>\selfupdate`. Packaging: `build/New-Package.ps1` (self-contained win-x64 → `dist/`), `build/package/Install-Kalkan.ps1` / `Uninstall-Kalkan.ps1`; CI job `package` installs, updates and uninstalls on the runner.
- **Web protection (ADR 0014)**: `Kalkan.Updater/Web` (`DomainParser`, `WebFilter` with suffix match and `ProtectedDomains` that are never blocked, `WebListStore` under `AppPaths.WebDirectory`, `WebListUpdater` per-source isolated, `BrowserExtensionBuilder` → Chrome/Edge MV3 extension with DNR rules + `webNavigation` block page). CLI `kalkan web update|check|status|extension`. The service `UpdateJob` also refreshes web lists (`Updates.WebLists`) and, if `Updates.WebExtensionDirectory` is set (`kalkan service web-extension <dir>`), rewrites the extension there. No proxy/DNS/hosts/policy changes, ever. Release workflow `.github/workflows/release.yml` (tag `v*`) publishes the package zip + `kalkan-update.json` (repo is public so `self-update` works).

Later phases add no placeholder projects ahead of their phase.

### Scan pipeline (spans Core + Engines + Cli)
1. `FileEnumerator` → a bounded `Channel<string>` (backpressure) → N consumers.
2. Each file is opened with shared access, and its SHA-256 is computed **once** and shared by all engines.
3. Engines run in `EngineCost` order:
   - Cheap: Hash.
   - Medium: Heuristic.
   - Expensive: ClamAV, YARA.

   A definite detection skips the remaining engines. Each engine has its own timeout and exception isolation. Out-of-scope files come back as `EngineResultKind.NotScanned`, not as errors.
4. `VerdictAggregator.Aggregate`: a `Detected` result → Malicious. Otherwise `Suspicious` scores are summed and compared to a threshold of 60.
5. Trust layer, applied only to Malicious/Suspicious candidates so clean files never pay for signature checks. `IFileTrustProvider` evaluates the file, then `VerdictAggregator.ApplyTrust` adjusts the verdict:
   - Suspicious + any valid signature → Clean.
   - Malicious + Microsoft-signed → Suspicious, keeping the detection name. These files are never auto-quarantined.
6. `FileScanResult` (verdict, findings, note, trust) is passed to the CLI reports (`ConsoleReport`, `JsonReport`). The JSON schema version stays 1, and changes may only **add** fields.

### Engine notes
- **Hash**: built-in signatures (EICAR, harmless test signature) cannot be overridden by user lists.
- **ClamAV** (GPL): runs as a **separate `clamd` process** reached over loopback TCP only, so the GPL does not affect Kalkan's license (ADR 0003). Kalkan does not start clamd itself.
- **YARA-X 1.25.0**: called through its C API via `LibraryImport` (`Engines/Yara/Native`). Each rule file is compiled in its own namespace, so a broken file drops only itself. Rule metadata: `score`, `severity`, `threat_name`.
- **Heuristic** (`Engines/Heuristics`): `PeAnalyzer` uses `System.Reflection.PortableExecutable` with bounds-checked import parsing. Rules only add scores, and no single rule should reach 60 on its own. Real System32 files must stay below the threshold.
- **Trust** (`Engines/Trust`): `WinVerifyTrust` checks the embedded signature first and falls back to the Windows catalog (SHA256, then SHA1). It does no network revocation checks. A file counts as Microsoft-signed when the signer is `O=Microsoft Corporation` and the root name contains "Microsoft Root".

### Updater
- Every source validates before it activates.
- YARA Forge rules must compile in YARA-X. `RuleDirectorySwitcher` keeps the previous version as `yara-forge.previous` for `update rollback`.
- freshclam: updates are detected by comparing a file snapshot before and after the run, and the version is read from the CVD header (not parsed from output text).

### Tests (`tests/Kalkan.Tests`)
Folders mirror the projects (Core, Engines, Storage, Updater, Cli, Integration). Helpers in `TestSupport`:
- `FakeEngine` and `FakeClamdServer`
- `FakeHttpHandler`
- `TempDirectory`
- `TestTargets` (in-memory scan targets)
- `TestSamples` (EICAR assembly, deterministic random bytes)
- `TestPeBuilder`, which builds synthetic PE32+ images for heuristic tests

CLI tests run in-process.

## Docs
Design decisions are recorded as ADRs in `docs/adr/`, written in Turkish and numbered (`NNNN-topic.md`). Add an ADR for each significant design choice in a phase. Keep `README.md` (status line, options table, known limitations, roadmap) and `THIRD-PARTY-NOTICES.md` up to date when a phase lands.
