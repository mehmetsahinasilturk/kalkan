# Kalkan Security — Master Engineering Plan

**Başlangıç Sürümü:** v0.5.0 (`main@1df6d14`)
**Geliştirme Dalı:** `feat/kalkan-v0.6-hardening`
**Hedef:** Windows 10/11 x64 için güvenilir, test edilebilir, Defender ile uyumlu kurumsal Endpoint Protection Platform (EPP).

## Faz Yol Haritası ve Bağımlılıklar

| Faz | Ad | Bağımlılık | Öncelik | Durum |
| :--- | :--- | :--- | :--- | :--- |
| FAZ 0 | Baseline & Project Revalidation | — | P0 | COMPLETE |
| FAZ 1 | Windows Defender Non-Interference | FAZ 0 | P0 | COMPLETE |
| FAZ 2 | Scan Verdict & Coverage Integrity | FAZ 1 | P1 | NOT_STARTED |
| FAZ 3 | Secure IPC & Service Architecture | FAZ 2 | P1 | NOT_STARTED |
| FAZ 4 | Unified Scanning Architecture | FAZ 3 | P0 | NOT_STARTED |
| FAZ 5 | Scan Cache, TOCTOU & File Integrity | FAZ 2, 4 | P1 | NOT_STARTED |
| FAZ 6 | Realtime Protection Reliability | FAZ 5 | P1 | NOT_STARTED |
| FAZ 7 | Quarantine v2 & Data Recovery | FAZ 3 | P1 | NOT_STARTED |
| FAZ 8 | Secure Updater & Threat Intelligence | FAZ 1 | P1 | NOT_STARTED |
| FAZ 9 | Authenticode & Trust Engine | FAZ 2 | P1 | NOT_STARTED |
| FAZ 10 | Heuristic PE Analysis | FAZ 9 | P2 | NOT_STARTED |
| FAZ 11 | Process Intelligence & Ransomware Shield | FAZ 3, 6 | P1 | NOT_STARTED |
| FAZ 12 | Script, Document & Archive Analysis | FAZ 2, 10 | P2 | NOT_STARTED |
| FAZ 13 | USB Protection | FAZ 4 | P2 | NOT_STARTED |
| FAZ 14 | Network, Web & Firewall Protection | FAZ 3 | P2 | NOT_STARTED |
| FAZ 15 | VPN, Privacy & Parental Control Honesty & Hardening | FAZ 3 | P0/P1 | NOT_STARTED |
| FAZ 16 | Enterprise Modular UI & Productization | FAZ 1–15 | P2 | NOT_STARTED |

## Tamamlanma Koşulu
Her faz yalnızca **Kod Onayı = PASS**, **Test Onayı = PASS** ve **Güvenlik Onayı = PASS** olduğunda `COMPLETE` kabul edilir.