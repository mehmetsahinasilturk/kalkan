<#
.SYNOPSIS
  Kalkan'ı kaldırır (yönetici gerekir). Veri klasörü yalnızca -RemoveData ile silinir.
.DESCRIPTION
  Karantinadaki dosyalar kullanıcı verisidir; varsayılan olarak SİLİNMEZ.
#>
[CmdletBinding()]
param(
    [string]$InstallDir = $PSScriptRoot,
    [switch]$RemoveData
)

$ErrorActionPreference = 'Stop'
$ServiceName = 'Kalkan'

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Kaldırma için yönetici PowerShell gerekir.'
}

$ui = Join-Path $InstallDir 'kalkan-ui.exe'
if (Test-Path $ui) {
    Get-Process -Name 'kalkan-ui' -ErrorAction SilentlyContinue | Stop-Process -Force
    & $ui --unregister-shell
    & $ui --disable-autostart
}

$service = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($service) {
    if ($service.Status -ne 'Stopped') {
        Stop-Service -Name $ServiceName -Force
        $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
    }
    & sc.exe delete $ServiceName | Out-Null
}

Remove-Item 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Kalkan' -Recurse -Force -ErrorAction SilentlyContinue

if ($RemoveData) {
    Remove-Item (Join-Path $env:ProgramData 'Kalkan') -Recurse -Force -ErrorAction SilentlyContinue
}
else {
    Write-Host "Veri klasörü korundu: $(Join-Path $env:ProgramData 'Kalkan')"
}

# Çalışan betik kendi klasörünü silemez; klasör kısa bir gecikmeyle ayrı süreçte silinir.
$escaped = $InstallDir.Replace("'", "''")
Start-Process powershell.exe -WindowStyle Hidden -ArgumentList '-NoProfile', '-Command', "Start-Sleep 2; for (`$i=0; `$i -lt 10 -and (Test-Path -LiteralPath '$escaped'); `$i++) { Remove-Item -LiteralPath '$escaped' -Recurse -Force -ErrorAction SilentlyContinue; Start-Sleep 1 }"
Write-Host 'Kalkan kaldırıldı.'
