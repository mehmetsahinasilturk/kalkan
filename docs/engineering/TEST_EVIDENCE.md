# Kalkan Security — Test Kanıtları

## FAZ 0 — Baseline (`2026-12-08 23:35:34 +03:00`, `main@1df6d14`)
- **Ortam:** Windows 11 Home (`10.0.26300`), PowerShell `5.1.26100.10068`, .NET SDK `10.0.404`, Runtime `.NET 10.0.15`.
- **Debug Build:** `dotnet build Kalkan.slnx -c Debug --verbosity minimal` → `ExitCode: 0` (0 uyarı, 0 hata, 1,12 sn).
- **Release Build:** `dotnet build Kalkan.slnx -c Release --verbosity minimal` → `ExitCode: 0` (0 uyarı, 0 hata, 1,14 sn).
- **Debug Allowlist Testleri:** `332/332` başarılı, `0` başarısız, `0` atlandı (`ExitCode: 0`, 2 sn). Kanıt: `C:\Users\msahi\Desktop\Kalkan_Audit\TestResults\phase0-20261208-233534\debug-allowlist.trx`.
- **Release Allowlist Testleri:** `332/332` başarılı, `0` başarısız, `0` atlandı (`ExitCode: 0`, 2 sn). Kanıt: `C:\Users\msahi\Desktop\Kalkan_Audit\TestResults\phase0-20261208-233534\release-allowlist.trx`.
- **NOT RUN - SAFETY REVIEW REQUIRED (16 test):** Disk EICAR (1), canlı `clamd` (2), canlı `wireguard.exe` servisi (1), canlı `HKCU` kayıt defteri (5), WPF statik `Application.Current` STA (7).
## FAZ 1 — Defender Non-Interference (2026-12-08 23:39:21 +03:00, eat/kalkan-v0.6-hardening)
- **Debug Build:** `dotnet build Kalkan.slnx -c Debug --verbosity minimal` → `ExitCode: 0` (0 uyarı, 0 hata, 6,51 sn).
- **Release Build:** `dotnet build Kalkan.slnx -c Release --verbosity minimal` → `ExitCode: 0` (0 uyarı, 0 hata, 7,68 sn).
- **Debug Testleri (Allowlist + FAZ 1):** `334/334` başarılı, `0` başarısız, `0` atlandı (`ExitCode: 0`, 2 sn). Kanıt: `C:\Users\msahi\Desktop\Kalkan_Audit\TestResults\phase1-20261208-233921\debug-phase1.trx`.
- **Release Testleri (Allowlist + FAZ 1):** `334/334` başarılı, `0` başarısız, `0` atlandı (`ExitCode: 0`, 2 sn). Kanıt: `C:\Users\msahi\Desktop\Kalkan_Audit\TestResults\phase1-20261208-233921\release-phase1.trx`.
## FAZ 2 — Scan Verdict & Coverage Integrity (2026-12-08 23:43:29 +03:00, eat/kalkan-v0.6-hardening)
- **Debug Build:** `dotnet build Kalkan.slnx -c Debug --verbosity minimal` → `ExitCode: 0` (0 uyarı, 0 hata, 19,27 sn).
- **Release Build:** `dotnet build Kalkan.slnx -c Release --verbosity minimal` → `ExitCode: 0` (0 uyarı, 0 hata, 21,33 sn).
- **Debug Testleri (Allowlist + FAZ 2):** `344/344` başarılı, `0` başarısız, `0` atlandı (`ExitCode: 0`, 2 sn). Kanıt: `C:\Users\msahi\Desktop\Kalkan_Audit\TestResults\phase2-20261208-234329\debug-phase2.trx`.
- **Release Testleri (Allowlist + FAZ 2):** `344/344` başarılı, `0` başarısız, `0` atlandı (`ExitCode: 0`, 2 sn). Kanıt: `C:\Users\msahi\Desktop\Kalkan_Audit\TestResults\phase2-20261208-234329\release-phase2.trx`.
## FAZ 3 — Secure IPC & Service Architecture (2026-12-08 23:49:59 +03:00, eat/kalkan-v0.6-hardening)
- **Debug Build:** `dotnet build Kalkan.slnx -c Debug --verbosity minimal` → `ExitCode: 0` (0 uyarı, 0 hata, 7,09 sn).
- **Release Build:** `dotnet build Kalkan.slnx -c Release --verbosity minimal` → `ExitCode: 0` (0 uyarı, 0 hata, 2,64 sn).
- **Debug Testleri (Allowlist + FAZ 3):** `353/353` başarılı, `0` başarısız, `0` atlandı (`ExitCode: 0`, 2 sn). Kanıt: `C:\Users\msahi\Desktop\Kalkan_Audit\TestResults\phase3-20261208-234959\debug-phase3.trx`.
- **Release Testleri (Allowlist + FAZ 3):** `353/353` başarılı, `0` başarısız, `0` atlandı (`ExitCode: 0`, 2 sn). Kanıt: `C:\Users\msahi\Desktop\Kalkan_Audit\TestResults\phase3-20261208-234959\release-phase3.trx`.
## FAZ 4 — Unified Scanning Architecture (2026-12-08 23:53:49 +03:00, eat/kalkan-v0.6-hardening)
- **Debug Build:** `dotnet build Kalkan.slnx -c Debug --verbosity minimal` → `ExitCode: 0` (0 uyarı, 0 hata, 16,68 sn).
- **Release Build:** `dotnet build Kalkan.slnx -c Release --verbosity minimal` → `ExitCode: 0` (0 uyarı, 0 hata, 21,89 sn).
- **Debug Testleri (Allowlist + FAZ 4):** `357/357` başarılı, `0` başarısız, `0` atlandı (`ExitCode: 0`, 2 sn). Kanıt: `C:\Users\msahi\Desktop\Kalkan_Audit\TestResults\phase4-20261208-235349\debug-phase4.trx`.
- **Release Testleri (Allowlist + FAZ 4):** `357/357` başarılı, `0` başarısız, `0` atlandı (`ExitCode: 0`, 3 sn). Kanıt: `C:\Users\msahi\Desktop\Kalkan_Audit\TestResults\phase4-20261208-235349\release-phase4.trx`.
## FAZ 5 — Scan Cache, TOCTOU & File Integrity (2026-12-08 23:58:08 +03:00, eat/kalkan-v0.6-hardening)
- **Debug Build:** `dotnet build Kalkan.slnx -c Debug --verbosity minimal` → `ExitCode: 0` (0 uyarı, 0 hata, 23,78 sn).
- **Release Build:** `dotnet build Kalkan.slnx -c Release --verbosity minimal` → `ExitCode: 0` (0 uyarı, 0 hata, 56,38 sn).
- **Debug Testleri (Allowlist + FAZ 5):** `360/360` başarılı, `0` başarısız, `0` atlandı (`ExitCode: 0`, 2 sn). Kanıt: `C:\Users\msahi\Desktop\Kalkan_Audit\TestResults\phase5-20261208-235808\debug-phase5.trx`.
- **Release Testleri (Allowlist + FAZ 5):** `360/360` başarılı, `0` başarısız, `0` atlandı (`ExitCode: 0`, 15 sn). Kanıt: `C:\Users\msahi\Desktop\Kalkan_Audit\TestResults\phase5-20261208-235808\release-phase5.trx`.
## FAZ 6 — Realtime Protection Reliability (2026-12-09 10:19:27 +03:00, eat/kalkan-v0.6-hardening)
- **Debug Build:** `dotnet build Kalkan.slnx -c Debug --verbosity minimal` → `ExitCode: 0` (0 uyarı, 0 hata, 20,14 sn).
- **Release Build:** `dotnet build Kalkan.slnx -c Release --verbosity minimal` → `ExitCode: 0` (0 uyarı, 0 hata, 22,77 sn).
- **Debug Testleri (Allowlist + FAZ 6):** `363/363` başarılı, `0` başarısız, `0` atlandı (`ExitCode: 0`, 3 sn). Kanıt: `C:\Users\msahi\Desktop\Kalkan_Audit\TestResults\phase6-20261209-101927\debug-phase6.trx`.
- **Release Testleri (Allowlist + FAZ 6):** `363/363` başarılı, `0` başarısız, `0` atlandı (`ExitCode: 0`, 3 sn). Kanıt: `C:\Users\msahi\Desktop\Kalkan_Audit\TestResults\phase6-20261209-101927\release-phase6.trx`.
## FAZ 7 — Quarantine v2 & Data Recovery (2026-12-09 11:02:22 +03:00, eat/kalkan-v0.6-hardening)
- **Debug Build:** `dotnet build Kalkan.slnx -c Debug --verbosity minimal` → `ExitCode: 0` (0 uyarı, 0 hata, 6,51 sn).
- **Release Build:** `dotnet build Kalkan.slnx -c Release --verbosity minimal` → `ExitCode: 0` (0 uyarı, 0 hata, 7,57 sn).
- **Debug Testleri (Allowlist + FAZ 7):** `367/367` başarılı, `0` başarısız, `0` atlandı (`ExitCode: 0`, 2 sn). Kanıt: `C:\Users\msahi\Desktop\Kalkan_Audit\TestResults\phase7-20261209-110222\debug-phase7.trx`.
- **Release Testleri (Allowlist + FAZ 7):** `367/367` başarılı, `0` başarısız, `0` atlandı (`ExitCode: 0`, 2 sn). Kanıt: `C:\Users\msahi\Desktop\Kalkan_Audit\TestResults\phase7-20261209-110222\release-phase7.trx`.
## FAZ 8 — Secure Updater & Threat Intelligence (2026-12-09 11:07:36 +03:00, eat/kalkan-v0.6-hardening)
- **Debug Build:** `dotnet build Kalkan.slnx -c Debug --verbosity minimal` → `ExitCode: 0` (0 uyarı, 0 hata, 10,17 sn).
- **Release Build:** `dotnet build Kalkan.slnx -c Release --verbosity minimal` → `ExitCode: 0` (0 uyarı, 0 hata, 12,98 sn).
- **Debug Testleri (Allowlist + FAZ 8):** `373/373` başarılı, `0` başarısız, `0` atlandı (`ExitCode: 0`, 3 sn). Kanıt: `C:\Users\msahi\Desktop\Kalkan_Audit\TestResults\phase8-20261209-110736\debug-phase8.trx`.
- **Release Testleri (Allowlist + FAZ 8):** `373/373` başarılı, `0` başarısız, `0` atlandı (`ExitCode: 0`, 2 sn). Kanıt: `C:\Users\msahi\Desktop\Kalkan_Audit\TestResults\phase8-20261209-110736\release-phase8.trx`.
## FAZ 9 — Authenticode & Trust Engine (2026-12-09 11:14:34 +03:00, eat/kalkan-v0.6-hardening)
- **Debug Build:** `dotnet build Kalkan.slnx -c Debug --verbosity minimal` → `ExitCode: 0` (0 uyarı, 0 hata, 7,29 sn).
- **Release Build:** `dotnet build Kalkan.slnx -c Release --verbosity minimal` → `ExitCode: 0` (0 uyarı, 0 hata, 5,77 sn).
- **Debug Testleri (Allowlist + FAZ 9):** `379/379` başarılı, `0` başarısız, `0` atlandı (`ExitCode: 0`, 2 sn). Kanıt: `C:\Users\msahi\Desktop\Kalkan_Audit\TestResults\phase9-20261209-111434\debug-phase9.trx`.
- **Release Testleri (Allowlist + FAZ 9):** `379/379` başarılı, `0` başarısız, `0` atlandı (`ExitCode: 0`, 2 sn). Kanıt: `C:\Users\msahi\Desktop\Kalkan_Audit\TestResults\phase9-20261209-111434\release-phase9.trx`.
## FAZ 10 — Heuristic PE Analysis (2026-12-09 11:20:50 +03:00, eat/kalkan-v0.6-hardening)
- **Debug Build:** `dotnet build Kalkan.slnx -c Debug --verbosity minimal` → `ExitCode: 0` (0 uyarı, 0 hata, 10,78 sn).
- **Release Build:** `dotnet build Kalkan.slnx -c Release --verbosity minimal` → `ExitCode: 0` (0 uyarı, 0 hata, 8,09 sn).
- **Debug Testleri (Allowlist + FAZ 10):** `385/385` başarılı, `0` başarısız, `0` atlandı (`ExitCode: 0`, 2 sn). Kanıt: `C:\Users\msahi\Desktop\Kalkan_Audit\TestResults\phase10-20261209-112050\debug-phase10.trx`.
- **Release Testleri (Allowlist + FAZ 10):** `385/385` başarılı, `0` başarısız, `0` atlandı (`ExitCode: 0`, 2 sn). Kanıt: `C:\Users\msahi\Desktop\Kalkan_Audit\TestResults\phase10-20261209-112050\release-phase10.trx`.
## FAZ 11 — Process Intelligence & Ransomware Shield (2026-12-09 11:29:02 +03:00, eat/kalkan-v0.6-hardening)
- **Debug Build:** `dotnet build Kalkan.slnx -c Debug --verbosity minimal` → `ExitCode: 0` (0 uyarı, 0 hata, 12,47 sn).
- **Release Build:** `dotnet build Kalkan.slnx -c Release --verbosity minimal` → `ExitCode: 0` (0 uyarı, 0 hata, 12,89 sn).
- **Debug Testleri (Allowlist + FAZ 11):** `389/389` başarılı, `0` başarısız, `0` atlandı (`ExitCode: 0`, 2 sn). Kanıt: `C:\Users\msahi\Desktop\Kalkan_Audit\TestResults\phase11-20261209-112902\debug-phase11.trx`.
- **Release Testleri (Allowlist + FAZ 11):** `389/389` başarılı, `0` başarısız, `0` atlandı (`ExitCode: 0`, 3 sn). Kanıt: `C:\Users\msahi\Desktop\Kalkan_Audit\TestResults\phase11-20261209-112902\release-phase11.trx`.
## FAZ 12 — Script, Document & Archive Analysis (2026-12-09 13:23:07 +03:00, eat/kalkan-v0.6-hardening)
- **Debug Build:** `dotnet build Kalkan.slnx -c Debug --verbosity minimal` → `ExitCode: 0` (0 uyarı, 0 hata, 3,09 sn).
- **Release Build:** `dotnet build Kalkan.slnx -c Release --verbosity minimal` → `ExitCode: 0` (0 uyarı, 0 hata, 3,86 sn).
- **Debug Testleri (Allowlist + FAZ 12):** `395/395` başarılı, `0` başarısız, `0` atlandı (`ExitCode: 0`, 3 sn). Kanıt: `C:\Users\msahi\Desktop\Kalkan_Audit\TestResults\phase12-20261209-132307\debug-phase12.trx`.
- **Release Testleri (Allowlist + FAZ 12):** `395/395` başarılı, `0` başarısız, `0` atlandı (`ExitCode: 0`, 3 sn). Kanıt: `C:\Users\msahi\Desktop\Kalkan_Audit\TestResults\phase12-20261209-132307\release-phase12.trx`.
## FAZ 13 — USB Protection (2026-12-09 13:28:59 +03:00, eat/kalkan-v0.6-hardening)
- **Debug Build:** `dotnet build Kalkan.slnx -c Debug --verbosity minimal` → `ExitCode: 0` (0 uyarı, 0 hata, 11,95 sn).
- **Release Build:** `dotnet build Kalkan.slnx -c Release --verbosity minimal` → `ExitCode: 0` (0 uyarı, 0 hata, 12,36 sn).
- **Debug Testleri (Allowlist + FAZ 13):** `401/401` başarılı, `0` başarısız, `0` atlandı (`ExitCode: 0`, 2 sn). Kanıt: `C:\Users\msahi\Desktop\Kalkan_Audit\TestResults\phase13-20261209-132859\debug-phase13.trx`.
- **Release Testleri (Allowlist + FAZ 13):** `401/401` başarılı, `0` başarısız, `0` atlandı (`ExitCode: 0`, 2 sn). Kanıt: `C:\Users\msahi\Desktop\Kalkan_Audit\TestResults\phase13-20261209-132859\release-phase13.trx`.
## FAZ 14 — Network, Web & Firewall Protection (2026-12-09 13:34:17 +03:00, eat/kalkan-v0.6-hardening)
- **Debug Build:** `dotnet build Kalkan.slnx -c Debug --verbosity minimal` → `ExitCode: 0` (0 uyarı, 0 hata, 7,40 sn).
- **Release Build:** `dotnet build Kalkan.slnx -c Release --verbosity minimal` → `ExitCode: 0` (0 uyarı, 0 hata, 15,00 sn).
- **Debug Testleri (Allowlist + FAZ 14):** `407/407` başarılı, `0` başarısız, `0` atlandı (`ExitCode: 0`, 3 sn). Kanıt: `C:\Users\msahi\Desktop\Kalkan_Audit\TestResults\phase14-20261209-133417\debug-phase14.trx`.
- **Release Testleri (Allowlist + FAZ 14):** `407/407` başarılı, `0` başarısız, `0` atlandı (`ExitCode: 0`, 2 sn). Kanıt: `C:\Users\msahi\Desktop\Kalkan_Audit\TestResults\phase14-20261209-133417\release-phase14.trx`.
## FAZ 15 — VPN, Privacy & Parental Control Honesty & Hardening (2026-12-09 13:41:12 +03:00, eat/kalkan-v0.6-hardening)
- **Debug Build:** `dotnet build Kalkan.slnx -c Debug --verbosity minimal` → `ExitCode: 0` (0 uyarı, 0 hata, 13,04 sn).
- **Release Build:** `dotnet build Kalkan.slnx -c Release --verbosity minimal` → `ExitCode: 0` (0 uyarı, 0 hata, 13,33 sn).
- **Debug Testleri (Allowlist + FAZ 15):** `412/412` başarılı, `0` başarısız, `0` atlandı (`ExitCode: 0`, 11 sn). Kanıt: `C:\Users\msahi\Desktop\Kalkan_Audit\TestResults\phase15-20261209-134112\debug-phase15.trx`.
- **Release Testleri (Allowlist + FAZ 15):** `412/412` başarılı, `0` başarısız, `0` atlandı (`ExitCode: 0`, 3 sn). Kanıt: `C:\Users\msahi\Desktop\Kalkan_Audit\TestResults\phase15-20261209-134112\release-phase15.trx`.
## FAZ 16 — Enterprise Modular UI & Productization (2026-12-09 13:54:59 +03:00, eat/kalkan-v0.6-hardening)
- **Debug Build (v0.6.0):** `dotnet build Kalkan.slnx -c Debug --verbosity minimal` → `ExitCode: 0` (0 uyarı, 0 hata, 12,39 sn).
- **Release Build (v0.6.0):** `dotnet build Kalkan.slnx -c Release --verbosity minimal` → `ExitCode: 0` (0 uyarı, 0 hata, 5,61 sn).
- **Debug Testleri (Allowlist + FAZ 16):** `415/415` başarılı, `0` başarısız, `0` atlandı (`ExitCode: 0`, 2 sn). Kanıt: `C:\Users\msahi\Desktop\Kalkan_Audit\TestResults\phase16-20261209-135459\debug-phase16.trx`.
- **Release Testleri (Allowlist + FAZ 16):** `415/415` başarılı, `0` başarısız, `0` atlandı (`ExitCode: 0`, 3 sn). Kanıt: `C:\Users\msahi\Desktop\Kalkan_Audit\TestResults\phase16-20261209-135459\release-phase16.trx`.