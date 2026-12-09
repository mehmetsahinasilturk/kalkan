# FAZ 3 — SECURE IPC & SERVICE ARCHITECTURE

**Durum:** COMPLETE (3/3 PASS — Debug/Release 353/353, `phase3-20261208-234959`)
**Tarih:** 2026-12-08

## Kapsam
- `PipeServer.Start()` ilk boru örneğini `PipeOptions.FirstPipeInstance` ile açar (pipe-squatting koruması).
- `PipeServer` eşzamanlı bağlantı dağıtımı `SemaphoreSlim(MaxInstances)` ve 5 sn bağlantı zaman aşımı ile yavaş-istemci yerel DoS'a karşı sertleştirildi.
- `ServiceClient.ReadLineAsync` 4 KB `ArrayPool<byte>` tamponlu okuma + `IpcJson.MaxMessageBytes` korumasına geçirildi.
- `IpcCommands.Scan` yol sayısı en fazla 64 ile sınırlandırıldı.
- `tests\Kalkan.Tests\Service\IpcSecurityTests.cs` eklendi.