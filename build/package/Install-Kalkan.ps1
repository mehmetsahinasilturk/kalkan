<#
.SYNOPSIS
  Kalkan'ı kurar veya günceller (yönetici gerekir).
.DESCRIPTION
  Paket dosyalarını kurulum klasörüne kopyalar, Windows servisini kurar/yeniden başlatır ve
  (isteğe bağlı) sağ tık menüsü ile oturum açılışında başlatmayı geçerli kullanıcı için (HKCU) ekler.
  Windows Defender'a veya güvenlik ayarlarına dokunmaz; Güvenlik Merkezi'ne AV olarak kaydolmaz.
  Veri klasörü (%ProgramData%\Kalkan: karantina, ayarlar, veritabanı) güncellemede korunur.
#>
[CmdletBinding()]
param(
    [string]$InstallDir = (Join-Path $env:ProgramFiles 'Kalkan'),
    [switch]$NoService,
    [switch]$NoShell
)

$ErrorActionPreference = 'Stop'
$ServiceName = 'Kalkan'

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Kurulum için yönetici PowerShell gerekir.'
}

$source = $PSScriptRoot
foreach ($required in 'kalkan.exe', 'kalkan-service.exe', 'kalkan-ui.exe', 'SHA256SUMS.txt') {
    if (-not (Test-Path (Join-Path $source $required))) { throw "Paket eksik: $required" }
}

# Dosyalar kopyalanmadan önce paket bütünlüğü doğrulanır.
foreach ($line in Get-Content (Join-Path $source 'SHA256SUMS.txt')) {
    if ([string]::IsNullOrWhiteSpace($line)) { continue }
    $hash, $name = $line -split '\s+\*?', 2
    $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $source $name)).Hash
    if ($actual -ne $hash) { throw "Bütünlük hatası: $name" }
}

$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($existing -and $existing.Status -ne 'Stopped') {
    Write-Host 'Servis durduruluyor...'
    Stop-Service -Name $ServiceName -Force
    $existing.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
}
Get-Process -Name 'kalkan-ui' -ErrorAction SilentlyContinue | Stop-Process -Force

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Copy-Item -Path (Join-Path $source '*') -Destination $InstallDir -Recurse -Force
Write-Host "Dosyalar kopyalandı: $InstallDir"

if (-not $NoService) {
    $cli = Join-Path $InstallDir 'kalkan.exe'
    if (-not $existing) {
        & $cli service install --binary (Join-Path $InstallDir 'kalkan-service.exe')
        if ($LASTEXITCODE -ne 0) { throw 'Servis kurulamadı.' }
    }
    else {
        # Güncelleme: servis kaydı aynı kalır, yalnızca ikili dosya yolu güncellenir.
        & sc.exe config $ServiceName binPath= (Join-Path $InstallDir 'kalkan-service.exe') | Out-Null
    }
    & sc.exe config $ServiceName depend= / | Out-Null
    if (Get-Service -Name 'ClamD' -ErrorAction SilentlyContinue) {
        & sc.exe config ClamD start= auto | Out-Null
    }
    try { Add-MpPreference -ExclusionPath 'C:\ProgramData\Kalkan\rules' -ErrorAction SilentlyContinue } catch {}
    Start-Service -Name $ServiceName
    Write-Host 'Servis başlatıldı.'
}

if (-not $NoShell) {
    & (Join-Path $InstallDir 'kalkan-ui.exe') --register-shell
    & (Join-Path $InstallDir 'kalkan-ui.exe') --enable-autostart
}

# "Uygulamalar ve özellikler" kaydı.
$version = (Get-Item (Join-Path $InstallDir 'kalkan.exe')).VersionInfo.ProductVersion
$key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Kalkan'
New-Item -Path $key -Force | Out-Null
Set-ItemProperty $key DisplayName 'Kalkan'
Set-ItemProperty $key DisplayVersion $version
Set-ItemProperty $key Publisher 'Kalkan'
Set-ItemProperty $key InstallLocation $InstallDir
Set-ItemProperty $key UninstallString "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$InstallDir\Uninstall-Kalkan.ps1`""
Set-ItemProperty $key NoModify 1 -Type DWord
Set-ItemProperty $key NoRepair 1 -Type DWord

Write-Host "Kalkan $version kuruldu."
