param(
    [string]$Version = "0.5.0"
)

$ErrorActionPreference = "Stop"
$root    = $PSScriptRoot
$distDir = "$root\dist"
$zipPath = "$distDir\Kalkan-v$Version-win-x64.zip"
$exeOut  = "$distDir\Kalkan-v$Version-Setup-x64.exe"

$iscc = @(
    (Get-Command iscc.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source),
    "C:\Program Files (x86)\Inno Setup 6\ISCC.exe",
    "C:\Program Files\Inno Setup 6\ISCC.exe",
    "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe"
) | Where-Object { ($_) -and (Test-Path "$_") } | Select-Object -First 1

if (-not ($iscc)) {
    throw "Inno Setup 6 (ISCC.exe) bulunamadi."
}

New-Item -ItemType Directory -Path "$distDir" -Force | Out-Null
if (Test-Path "$zipPath") { Remove-Item -Path "$zipPath" -Force }
if (Test-Path "$exeOut")  { Remove-Item -Path "$exeOut"  -Force }

Write-Host ("1/3 — Kalkan v" + "$Version" + " (UI, Service, CLI) derleniyor...") -ForegroundColor Cyan
$stageDir = "$env:TEMP\KalkanStageBuild"
if (Test-Path "$stageDir") { Remove-Item -Path "$stageDir" -Recurse -Force }
New-Item -ItemType Directory -Path "$stageDir\ui","$stageDir\service","$stageDir\cli_tmp" -Force | Out-Null

dotnet publish "$root\src\Kalkan.UI\Kalkan.UI.csproj" -c Release -r win-x64 --self-contained false -o "$stageDir\ui"
dotnet publish "$root\src\Kalkan.Service\Kalkan.Service.csproj" -c Release -r win-x64 --self-contained false -o "$stageDir\service"
dotnet publish "$root\src\Kalkan.Cli\Kalkan.Cli.csproj" -c Release -r win-x64 --self-contained false -o "$stageDir\cli_tmp"

Get-ChildItem -Path "$stageDir\cli_tmp" -File | ForEach-Object {
    $hedef = "$stageDir\service\" + ($_.Name)
    if ((-not (Test-Path "$hedef")) -or (($_.Name) -like "kalkan.*")) {
        Copy-Item -Path ($_.FullName) -Destination "$hedef" -Force
    }
}
Remove-Item -Path "$stageDir\cli_tmp" -Recurse -Force
Compress-Archive -Path "$stageDir\*" -DestinationPath "$zipPath" -Force

Write-Host "2/3 — Inno Setup paketi hazirlaniyor..." -ForegroundColor Cyan
$tmpWork = "$env:TEMP\KalkanInnoBuild"
if (Test-Path "$tmpWork") { Remove-Item -Path "$tmpWork" -Recurse -Force }
New-Item -ItemType Directory -Path "$tmpWork" -Force | Out-Null

$icoPath = "$tmpWork\kalkan.ico"
$existingIco = Get-ChildItem -Path "$root\src" -Filter "*.ico" -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
if ($existingIco) {
    Copy-Item -Path ($existingIco.FullName) -Destination "$icoPath" -Force
} else {
    Add-Type -AssemblyName System.Drawing
    $bmp = New-Object System.Drawing.Bitmap(256, 256)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.Clear([System.Drawing.Color]::Transparent)
    $pts = [System.Drawing.PointF[]]@(
        [System.Drawing.PointF]::new(128, 16),
        [System.Drawing.PointF]::new(224, 52),
        [System.Drawing.PointF]::new(208, 156),
        [System.Drawing.PointF]::new(128, 240),
        [System.Drawing.PointF]::new(48, 156),
        [System.Drawing.PointF]::new(32, 52)
    )
    $brush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(255, 16, 185, 129))
    $pen   = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(255, 11, 15, 25), 10)
    $g.FillPolygon($brush,($pts))
    $g.DrawPolygon($pen,($pts))

    $msPng = New-Object System.IO.MemoryStream
    $bmp.Save($msPng, [System.Drawing.Imaging.ImageFormat]::Png)
    $pngBytes = $msPng.ToArray()
    $msPng.Dispose(); $pen.Dispose(); $brush.Dispose(); $g.Dispose(); $bmp.Dispose()

    $fs = [System.IO.File]::Create("$icoPath")
    $bw = New-Object System.IO.BinaryWriter($fs)
    $bw.Write([UInt16]0); $bw.Write([UInt16]1); $bw.Write([UInt16]1)
    $bw.Write([Byte]0); $bw.Write([Byte]0); $bw.Write([Byte]0); $bw.Write([Byte]0)
    $bw.Write([UInt16]1); $bw.Write([UInt16]32)
    $bw.Write([UInt32]$pngBytes.Length); $bw.Write([UInt32]22)
    $bw.Write($pngBytes)
    $bw.Close(); $fs.Close()
}

$isccDir = Split-Path "$iscc"
$turkishIsl = "$isccDir\Languages\Turkish.isl"
$langLine = if (Test-Path "$turkishIsl") { 'Name: "turkish"; MessagesFile: "compiler:Languages\Turkish.isl"' } else { 'Name: "english"; MessagesFile: "compiler:Default.isl"' }

$issPath = "$tmpWork\kalkan.iss"
$iss = @"
[Setup]
AppId={{8D6B4F3A-4C92-4F55-9A1D-040000000001}
AppName=Kalkan Güvenlik Merkezi
AppVersion=$Version
DefaultDirName={commonpf64}\Kalkan
DefaultGroupName=Kalkan Güvenlik Merkezi
OutputDir=$distDir
OutputBaseFilename=Kalkan-v$Version-Setup-x64
SetupIconFile=$icoPath
UninstallDisplayIcon={app}\ui\kalkan-ui.exe
Compression=lzma2
SolidCompression=yes
PrivilegesRequired=admin
WizardStyle=modern
CloseApplications=force

[Languages]
$langLine

[Tasks]
Name: "desktopicon"; Description: "Masaüstü kısayolu oluştur"; GroupDescription: "Ek görevler:"
Name: "autostart"; Description: "Windows açılışında sistem tepsisinde başlat"; GroupDescription: "Ek görevler:"
Name: "shellmenu"; Description: "Sağ tık menüsüne 'Kalkan ile tara' ekle"; GroupDescription: "Ek görevler:"

[Files]
Source: "$stageDir\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\Kalkan Güvenlik Merkezi"; Filename: "{app}\ui\kalkan-ui.exe"
Name: "{commondesktop}\Kalkan Güvenlik Merkezi"; Filename: "{app}\ui\kalkan-ui.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\service\kalkan.exe"; Parameters: "service install"; Flags: runhidden waituntilterminated
Filename: "sc.exe"; Parameters: "config Kalkan start= auto"; Flags: runhidden waituntilterminated
Filename: "sc.exe"; Parameters: "failure Kalkan reset= 86400 actions= restart/5000/restart/15000/restart/60000"; Flags: runhidden waituntilterminated
Filename: "sc.exe"; Parameters: "failureflag Kalkan 1"; Flags: runhidden waituntilterminated
Filename: "{sys}\cmd.exe"; Parameters: "/c sc config Kalkan depend= / >nul 2>&1 & (sc query ClamD >nul 2>&1 && sc config ClamD start= auto || exit /b 0)"; Flags: runhidden waituntilterminated
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -Command ""Add-MpPreference -ExclusionPath 'C:\ProgramData\Kalkan\rules' -ErrorAction SilentlyContinue"""; Flags: runhidden waituntilterminated
Filename: "{app}\service\kalkan.exe"; Parameters: "service start"; Flags: runhidden waituntilterminated
Filename: "{app}\ui\kalkan-ui.exe"; Parameters: "--enable-autostart"; Tasks: autostart; Flags: runhidden waituntilterminated runasoriginaluser
Filename: "{app}\ui\kalkan-ui.exe"; Parameters: "--register-shell"; Tasks: shellmenu; Flags: runhidden waituntilterminated runasoriginaluser
Filename: "{app}\ui\kalkan-ui.exe"; Description: "Kalkan Güvenlik Merkezi'ni başlat"; Flags: nowait postinstall skipifsilent runasoriginaluser

[UninstallRun]
Filename: "{app}\ui\kalkan-ui.exe"; Parameters: "--disable-autostart"; Flags: runhidden waituntilterminated skipifdoesntexist; RunOnceId: "KalkanDisableAuto"
Filename: "{app}\ui\kalkan-ui.exe"; Parameters: "--unregister-shell"; Flags: runhidden waituntilterminated skipifdoesntexist; RunOnceId: "KalkanUnregShell"
Filename: "sc.exe"; Parameters: "stop Kalkan"; Flags: runhidden waituntilterminated; RunOnceId: "KalkanStopSvc"
Filename: "taskkill.exe"; Parameters: "/F /IM kalkan-ui.exe"; Flags: runhidden waituntilterminated; RunOnceId: "KalkanKillUi"
Filename: "taskkill.exe"; Parameters: "/F /IM kalkan-service.exe"; Flags: runhidden waituntilterminated; RunOnceId: "KalkanKillSvc"
Filename: "sc.exe"; Parameters: "delete Kalkan"; Flags: runhidden waituntilterminated; RunOnceId: "KalkanDelSvc"

[Code]
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
begin
  Exec('sc.exe', 'stop Kalkan', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec('taskkill.exe', '/F /IM kalkan-ui.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec('taskkill.exe', '/F /IM kalkan-service.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(800);
  Result := '';
end;
"@

[System.IO.File]::WriteAllText("$issPath",($iss),[System.Text.UTF8Encoding]::new($true))
& "$iscc" "$issPath"
if ($LASTEXITCODE -ne 0) { throw "Inno Setup derlemesi basarisiz (kod: $LASTEXITCODE)" }

Remove-Item -Path "$stageDir","$tmpWork" -Recurse -Force -ErrorAction SilentlyContinue
Unblock-File -Path "$exeOut" -ErrorAction SilentlyContinue

Write-Host "`n3/3 — Kurulum paketi hazir:" -ForegroundColor Green
Get-Item "$exeOut" | Select-Object Name, @{N='SizeMB';E={[math]::Round($_.Length/1MB,2)}}, LastWriteTime