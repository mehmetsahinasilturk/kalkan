<#
.SYNOPSIS
    Kalkan'ın yerel bağımlılıklarını resmi sürümlerinden indirir ve SHA-256 ile doğrular.

.DESCRIPTION
    - YARA-X C API (yara_x_capi.dll, BSD-3-Clause): her zaman indirilir -> native\yara-x\
    - ClamAV (GPLv2, ayrı süreç): yalnızca -IncludeClamAV verilirse -> native\clamav\
      Kalkan ClamAV'ı kendi sürecine yüklemez; clamd.exe ayrı çalışır (ADR 0003).

    Kurallar:
    - Yalnızca HTTPS kullanılır.
    - Her arşivin SHA-256 özeti bu betikte sabitlenmiştir (GitHub sürüm sayfasındaki "digest" değeri).
      Özet uyuşmazsa dosya silinir ve betik hata ile durur. Sürüm yükseltmek için sürüm ve özet birlikte değiştirilir.
    - İndirilen arşivler, betiğin kendi klasöründen ayrı geçici bir klasöre açılır.

.EXAMPLE
    ./build/Get-NativeDeps.ps1
    ./build/Get-NativeDeps.ps1 -IncludeClamAV
#>
[CmdletBinding()]
param(
    [switch] $IncludeClamAV,
    [string] $Destination = (Join-Path (Split-Path -Parent $PSScriptRoot) 'native')
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$deps = @(
    @{
        Name    = 'yara-x'
        Version = '1.25.0'
        Url     = 'https://github.com/VirusTotal/yara-x/releases/download/v1.25.0/yara-x-capi-v1.25.0-x86_64-pc-windows-msvc.zip'
        Sha256  = '62a4072ffea85875f3df15a7c7dca1a115b4bc4db0fd54896e11bd8efa6881c1'
        Files   = @('yara_x_capi.dll', 'yara_x.h')
        Enabled = $true
    },
    @{
        Name    = 'clamav'
        Version = '1.5.5'
        Url     = 'https://github.com/Cisco-Talos/clamav/releases/download/clamav-1.5.5/clamav-1.5.5.win.x64.zip'
        Sha256  = '90169f5e551010bfbd0208b50d9b2fa8988ef396cccbd46b0cc8cae03e22a4a4'
        Files   = @('*')
        Enabled = [bool]$IncludeClamAV
    }
)

foreach ($dep in $deps | Where-Object { $_.Enabled }) {
    $target = Join-Path $Destination $dep.Name
    $marker = Join-Path $target '.version'

    if ((Test-Path $marker) -and ((Get-Content $marker -Raw).Trim() -eq "$($dep.Version) $($dep.Sha256)")) {
        Write-Host "$($dep.Name) $($dep.Version) zaten hazır: $target"
        continue
    }

    if (-not $dep.Url.StartsWith('https://')) { throw "Yalnızca HTTPS kabul edilir: $($dep.Url)" }

    $work = Join-Path ([System.IO.Path]::GetTempPath()) ("kalkan-native-" + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Force $work | Out-Null
    try {
        $archive = Join-Path $work 'package.zip'
        Write-Host "İndiriliyor: $($dep.Url)"
        Invoke-WebRequest -Uri $dep.Url -OutFile $archive -UseBasicParsing

        $actual = (Get-FileHash -Algorithm SHA256 $archive).Hash.ToLowerInvariant()
        if ($actual -ne $dep.Sha256) {
            throw "SHA-256 uyuşmuyor ($($dep.Name)): beklenen $($dep.Sha256), gelen $actual. Dosya kullanılmadı."
        }
        Write-Host "SHA-256 doğrulandı: $actual"

        $extract = Join-Path $work 'extract'
        Expand-Archive -Path $archive -DestinationPath $extract -Force

        # Arşiv tek bir üst klasör içeriyorsa onun içini al.
        $root = $extract
        $children = @(Get-ChildItem $extract)
        if ($children.Count -eq 1 -and $children[0].PSIsContainer) { $root = $children[0].FullName }

        if (Test-Path $target) { Remove-Item -Recurse -Force $target }
        New-Item -ItemType Directory -Force $target | Out-Null
        foreach ($pattern in $dep.Files) {
            Copy-Item -Path (Join-Path $root $pattern) -Destination $target -Recurse -Force
        }

        Set-Content -Path $marker -Value "$($dep.Version) $($dep.Sha256)" -Encoding ascii
        Write-Host "$($dep.Name) $($dep.Version) -> $target"
    }
    finally {
        Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
    }
}
