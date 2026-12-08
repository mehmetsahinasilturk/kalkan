; Kalkan Profesyonel Kurulum Paketi (Inno Setup 6)
; Derlemek için: .\build\New-Installer.ps1

#ifndef AppVersion
  #define AppVersion "0.3.0"
#endif
#ifndef StageDir
  #define StageDir "..\..\dist\stage"
#endif
#ifndef OutputDir
  #define OutputDir "..\..\dist"
#endif

[Setup]
AppId={{9B4E7F2A-81C4-4D63-A5F1-7C3E2A9B1D04}
AppName=Kalkan
AppVersion={#AppVersion}
AppVerName=Kalkan {#AppVersion}
AppPublisher=Kalkan Project
DefaultDirName={autopf}\Kalkan
DefaultGroupName=Kalkan
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir={#OutputDir}
OutputBaseFilename=Kalkan-{#AppVersion}-Setup-x64
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
SetupIconFile=..\..\src\Kalkan.UI\Assets\kalkan.ico
UninstallDisplayIcon={app}\kalkan-ui.exe
CloseApplications=yes

[Languages]
Name: "turkish"; MessagesFile: "compiler:Languages\Turkish.isl"

[Tasks]
Name: "installservice"; Description: "Kalkan gerçek zamanlı koruma servisini kur ve başlat"; GroupDescription: "Koruma Bileşenleri:"
Name: "shellmenu"; Description: "Dosya ve klasör sağ tık menüsüne 'Kalkan ile tara' ekle"; GroupDescription: "Windows Entegrasyonu:"
Name: "autostart"; Description: "Windows açılışında sistem tepsisinde başlat"; GroupDescription: "Windows Entegrasyonu:"
Name: "desktopicon"; Description: "Masaüstüne Kalkan kısayolu oluştur"; GroupDescription: "Kısayollar:"

[Files]
Source: "{#StageDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\Kalkan Güvenlik Merkezi"; Filename: "{app}\kalkan-ui.exe"
Name: "{autodesktop}\Kalkan Güvenlik Merkezi"; Filename: "{app}\kalkan-ui.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\kalkan.exe"; Parameters: "service install --binary ""{app}\kalkan-service.exe"""; Flags: runhidden waituntilterminated; Tasks: installservice; StatusMsg: "Kalkan koruma servisi kuruluyor..."
Filename: "{sys}\sc.exe"; Parameters: "config Kalkan binPath= ""{app}\kalkan-service.exe"""; Flags: runhidden waituntilterminated; Tasks: installservice
Filename: "{sys}\cmd.exe"; Parameters: "/c sc config Kalkan depend= / >nul 2>&1 & (sc query ClamD >nul 2>&1 && sc config ClamD start= auto || exit /b 0)"; Flags: runhidden waituntilterminated; Tasks: installservice
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -Command ""Add-MpPreference -ExclusionPath 'C:\ProgramData\Kalkan\rules' -ErrorAction SilentlyContinue"""; Flags: runhidden waituntilterminated; Tasks: installservice
Filename: "{sys}\sc.exe"; Parameters: "start Kalkan"; Flags: runhidden waituntilterminated; Tasks: installservice; StatusMsg: "Kalkan koruma servisi başlatılıyor..."
Filename: "{app}\kalkan-ui.exe"; Parameters: "--register-shell"; Flags: runhidden waituntilterminated postinstall; Tasks: shellmenu; StatusMsg: "Sağ tık menüsü kaydediliyor..."
Filename: "{app}\kalkan-ui.exe"; Parameters: "--enable-autostart"; Flags: runhidden waituntilterminated postinstall; Tasks: autostart
Filename: "{app}\kalkan-ui.exe"; Description: "Kalkan Güvenlik Merkezi'ni şimdi başlat"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "{sys}\taskkill.exe"; Parameters: "/IM kalkan-ui.exe /F"; Flags: runhidden waituntilterminated; RunOnceId: "KillUi"
Filename: "{app}\kalkan-ui.exe"; Parameters: "--unregister-shell"; Flags: runhidden waituntilterminated; RunOnceId: "UnregShell"
Filename: "{app}\kalkan-ui.exe"; Parameters: "--disable-autostart"; Flags: runhidden waituntilterminated; RunOnceId: "DisableAutostart"
Filename: "{sys}\sc.exe"; Parameters: "stop Kalkan"; Flags: runhidden waituntilterminated; RunOnceId: "StopSvc"
Filename: "{sys}\sc.exe"; Parameters: "delete Kalkan"; Flags: runhidden waituntilterminated; RunOnceId: "DelSvc"

[Code]
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
begin
  // Yükseltme sırasında dosya kilidini önlemek için çalışan arayüzü ve servisi durdurur.
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/IM kalkan-ui.exe /F', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\sc.exe'), 'stop Kalkan', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(1500);
  Result := '';
end;