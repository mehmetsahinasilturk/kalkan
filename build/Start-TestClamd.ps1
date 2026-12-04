<#
.SYNOPSIS
    Testler için yalnızca test imzalarıyla çalışan bir clamd başlatır (CI ve yerel deneme).

.DESCRIPTION
    Gerçek ClamAV imza veritabanı (~200 MB, freshclam) İNDİRİLMEZ. Bunun yerine iki satırlık bir .hdb
    (MD5:boyut:ad) veritabanı oluşturulur:
      - EICAR standart test dosyası (yayımlanmış MD5 özeti)
      - Kalkan'ın zararsız test dosyası (özet, verilen dosyadan hesaplanır)
    Böylece clamd saniyeler içinde açılır, gerçek zararlı yazılım kullanılmaz ve yalnızca 127.0.0.1 dinlenir.

.PARAMETER ClamAvDirectory
    clamd.exe'nin bulunduğu klasör (build/Get-NativeDeps.ps1 -IncludeClamAV -> native\clamav).

.PARAMETER HarmlessTestFile
    'kalkan testfile' ile üretilmiş zararsız test dosyası.

.PARAMETER WorkDirectory
    Yapılandırma, veritabanı ve günlük için çalışma klasörü.

.OUTPUTS
    Hazır olduğunda "127.0.0.1:<port>" yazar.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $ClamAvDirectory,
    [Parameter(Mandatory)] [string] $HarmlessTestFile,
    [Parameter(Mandatory)] [string] $WorkDirectory,
    [int] $Port = 3310,
    [int] $TimeoutSeconds = 90
)

$ErrorActionPreference = 'Stop'

$clamd = Join-Path $ClamAvDirectory 'clamd.exe'
if (-not (Test-Path $clamd)) { throw "clamd.exe bulunamadı: $clamd" }
if (-not (Test-Path $HarmlessTestFile)) { throw "Zararsız test dosyası bulunamadı: $HarmlessTestFile" }

$dbDir = Join-Path $WorkDirectory 'db'
New-Item -ItemType Directory -Force $dbDir | Out-Null

# EICAR: eicar.org'un yayımladığı 68 baytlık standart dosyanın MD5'i. İçeriğin kendisi burada yok.
$eicarMd5 = '44d88612fea8a8f36de82e1278abb02f'
$harmless = Get-Item $HarmlessTestFile
$harmlessMd5 = (Get-FileHash -Algorithm MD5 $harmless.FullName).Hash.ToLowerInvariant()

Set-Content -Path (Join-Path $dbDir 'kalkan-test.hdb') -Encoding ascii -Value @(
    "${eicarMd5}:68:Eicar-Test-Signature",
    "${harmlessMd5}:$($harmless.Length):Kalkan.Test.Harmless"
)

$log = Join-Path $WorkDirectory 'clamd.log'
$conf = Join-Path $WorkDirectory 'clamd.conf'
Set-Content -Path $conf -Encoding ascii -Value @(
    "TCPSocket $Port",
    'TCPAddr 127.0.0.1',
    "DatabaseDirectory $dbDir",
    "LogFile $log",
    'LogVerbose yes',
    'Foreground yes',
    'StreamMaxLength 100M',
    'MaxThreads 12'
)

$process = Start-Process -FilePath $clamd -ArgumentList "--config-file=`"$conf`"" -PassThru -WindowStyle Hidden
Write-Host "clamd başlatıldı (PID $($process.Id)), hazır olması bekleniyor..."

$deadline = (Get-Date).AddSeconds($TimeoutSeconds)
while ((Get-Date) -lt $deadline) {
    if ($process.HasExited) {
        if (Test-Path $log) { Get-Content $log | Write-Host }
        throw "clamd beklenmedik şekilde kapandı (çıkış kodu $($process.ExitCode))."
    }

    try {
        $client = [System.Net.Sockets.TcpClient]::new('127.0.0.1', $Port)
        try {
            $stream = $client.GetStream()
            $ping = [System.Text.Encoding]::ASCII.GetBytes("zPING`0")
            $stream.Write($ping, 0, $ping.Length)
            $buffer = New-Object byte[] 16
            $read = $stream.Read($buffer, 0, $buffer.Length)
            $reply = [System.Text.Encoding]::ASCII.GetString($buffer, 0, $read).TrimEnd([char]0)
            if ($reply -eq 'PONG') {
                Write-Host "clamd hazır: 127.0.0.1:$Port"
                "127.0.0.1:$Port"
                return
            }
        }
        finally { $client.Dispose() }
    }
    catch { Start-Sleep -Milliseconds 500 }
}

if (Test-Path $log) { Get-Content $log | Write-Host }
throw "clamd $TimeoutSeconds saniyede hazır olmadı."
