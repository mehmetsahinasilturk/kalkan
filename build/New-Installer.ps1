<#
.SYNOPSIS
  Kalkan için profesyonel Inno Setup kurulum dosyasını (dist\Kalkan-<sürüm>-Setup-x64.exe) üretir.
.DESCRIPTION
  Önce build\New-Package.ps1 ile self-contained çıktıyı ve SHA256SUMS.txt dosyasını hazırlar,
  ardından Inno Setup 6 (ISCC.exe) ile tek dosya kurulum sihirbazını derler.
#>
[CmdletBinding()]
param(
    [string]$Configuration = 'Release',
    [switch]$SkipPublish
)

$ErrorActionPreference = 'Stop'
$buildDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$repo = (Resolve-Path (Join-Path $buildDir '..')).Path
$dist = Join-Path $repo 'dist'
$stage = Join-Path $dist 'stage'

if (-not $SkipPublish -or -not (Test-Path (Join-Path $stage 'kalkan-ui.exe'))) {
    Write-Host '1/2 Dağıtım paketi hazırlanıyor (New-Package.ps1)...' -ForegroundColor Cyan
    & (Join-Path $buildDir 'New-Package.ps1') -Configuration $Configuration -Output $dist
    if ($LASTEXITCODE -ne 0) { throw 'New-Package.ps1 başarısız oldu.' }
}

$version = (Get-Item (Join-Path $stage 'kalkan.exe')).VersionInfo.ProductVersion.Split('+')[0]

$candidates = @(
    (Get-Command iscc.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -ErrorAction SilentlyContinue),
    (Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6\ISCC.exe'),
    (Join-Path $env:ProgramFiles 'Inno Setup 6\ISCC.exe'),
    (Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 6\ISCC.exe')
) | Where-Object { $_ -and (Test-Path $_) }

$iscc = $candidates | Select-Object -First 1
if (-not $iscc) {
    Write-Warning 'Inno Setup 6 (ISCC.exe) bulunamadı.'
    Write-Host 'Kurmak için şu komutu çalıştırın, ardından bu betiği tekrar deneyin:' -ForegroundColor Yellow
    Write-Host '  winget install --id JRSoftware.InnoSetup -e' -ForegroundColor White
    exit 1
}

$iss = Join-Path $buildDir 'installer\KalkanSetup.iss'
Write-Host "2/2 Inno Setup kurulum dosyası derleniyor (v$version)..." -ForegroundColor Cyan
& $iscc "/DAppVersion=$version" "/DStageDir=$stage" "/DOutputDir=$dist" $iss
if ($LASTEXITCODE -ne 0) { throw 'ISCC.exe kurulum dosyasını derleyemedi.' }

$exe = Join-Path $dist "Kalkan-$version-Setup-x64.exe"
$hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $exe).Hash.ToLowerInvariant()
Write-Host "Hazır: $exe" -ForegroundColor Green
Write-Host "SHA-256: $hash" -ForegroundColor Green