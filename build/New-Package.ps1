<#
.SYNOPSIS
  Dağıtım paketini üretir: dist\kalkan-<sürüm>-win-x64.zip ve dist\kalkan-update.json.
.DESCRIPTION
  Üç uygulamayı (kalkan, kalkan-service, kalkan-ui) kendi içinde .NET çalışma zamanıyla (self-contained) yayımlar,
  yerel bağımlılıkları (yara_x_capi.dll) ekler, SHA256SUMS.txt üretir ve zip'ler.
  KALKAN_SIGN_THUMBPRINT tanımlıysa derleme sırasında dosyalar imzalanır (docs/signing.md).
  Gerçek ağ erişimi yoktur; Get-NativeDeps.ps1 önceden çalışmış olmalıdır.
#>
[CmdletBinding()]
param(
    [string]$Configuration = 'Release',
    [string]$Output,
    [string]$BaseUrl = 'https://github.com/mehmetsahinasilturk/kalkan/releases/latest/download'
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$repo = (Resolve-Path (Join-Path $root '..')).Path
if (-not $Output) { $Output = Join-Path $repo 'dist' }
$Output = [IO.Path]::GetFullPath($Output)
$stage = Join-Path $Output 'stage'
if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
New-Item -ItemType Directory -Force -Path $stage | Out-Null

foreach ($project in 'Kalkan.Cli', 'Kalkan.Service', 'Kalkan.UI') {
    & dotnet publish (Join-Path $repo "src\$project\$project.csproj") -c $Configuration -r win-x64 --self-contained true -o $stage -p:DebugType=None -p:DebugSymbols=false
    if ($LASTEXITCODE -ne 0) { throw "$project yayımlanamadı." }
}

$native = Join-Path $repo 'native\yara-x\yara_x_capi.dll'
if (Test-Path $native) { Copy-Item $native $stage -Force }
else { Write-Warning 'yara_x_capi.dll yok (build\Get-NativeDeps.ps1 çalıştırılmadı); YARA motoru pakette olmayacak.' }

Copy-Item (Join-Path $repo 'build\package\*.ps1') $stage -Force
foreach ($doc in 'LICENSE', 'THIRD-PARTY-NOTICES.md', 'README.md') {
    $path = Join-Path $repo $doc
    if (Test-Path $path) { Copy-Item $path $stage -Force }
}

$version = (Get-Item (Join-Path $stage 'kalkan.exe')).VersionInfo.ProductVersion.Split('+')[0]

# SHA256SUMS.txt: her dosya (kendisi hariç), "özet  göreli\yol" biçiminde.
$lines = Get-ChildItem $stage -Recurse -File | Where-Object { $_.Name -ne 'SHA256SUMS.txt' } | Sort-Object FullName | ForEach-Object {
    $relative = $_.FullName.Substring($stage.Length + 1)
    '{0}  {1}' -f (Get-FileHash -Algorithm SHA256 -LiteralPath $_.FullName).Hash.ToLowerInvariant(), $relative
}
Set-Content -Path (Join-Path $stage 'SHA256SUMS.txt') -Value $lines -Encoding ascii

$zipName = "kalkan-$version-win-x64.zip"
$zip = Join-Path $Output $zipName
if (Test-Path $zip) { Remove-Item $zip -Force }
Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zip -CompressionLevel Optimal

$zipHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $zip).Hash.ToLowerInvariant()
$manifest = [ordered]@{
    version = $version
    url     = "$BaseUrl/$zipName"
    sha256  = $zipHash
    size    = (Get-Item $zip).Length
    notes   = "Kalkan $version"
}
$manifest | ConvertTo-Json | Set-Content -Path (Join-Path $Output 'kalkan-update.json') -Encoding utf8

Write-Host "Paket: $zip"
Write-Host "SHA-256: $zipHash"
