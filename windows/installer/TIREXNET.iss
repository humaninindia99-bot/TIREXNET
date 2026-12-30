; TIREXNET Windows installer (Inno Setup 6). Compile with:
;   ISCC.exe /DSourceDir=<stage dir> /DOutputDir=<out dir> /DAppVersion=1.0.0 TIREXNET.iss
#ifndef SourceDir
  #error SourceDir must be defined
#endif
#ifndef OutputDir
  #define OutputDir "."
#endif
#ifndef AppVersion
  #define AppVersion "1.0.0"
#endif
; Target architecture: x64 (default, unchanged), x86 or arm64.
;   ISCC.exe /DArch=x86 ...  /  /DArch=arm64 ...
#ifndef Arch
  #define Arch "x64"
#endif
#if Arch == "x64"
  #define ArchAllowed "x64compatible"
  #define Arch64BitMode "x64compatible"
#elif Arch == "arm64"
  #define ArchAllowed "arm64"
  #define Arch64BitMode "arm64"
#else
  #define ArchAllowed "x86compatible"
  #define Arch64BitMode ""
#endif

[Setup]
AppId={{6F0B8E52-7A3D-4C1E-9B57-A1B2C3D4E5F6}
AppName=TIREXNET
AppVersion={#AppVersion}
AppPublisher=TIREXNET
DefaultDirName={autopf}\TIREXNET
DefaultGroupName=TIREXNET
DisableProgramGroupPage=yes
OutputDir={#OutputDir}
OutputBaseFilename=TIREXNET-Windows-{#Arch}-Setup
Compression=lzma2/max
SolidCompression=yes
ArchitecturesAllowed={#ArchAllowed}
#if Arch64BitMode != ""
ArchitecturesInstallIn64BitMode={#Arch64BitMode}
#endif
PrivilegesRequired=admin
ChangesAssociations=yes
MinVersion=10.0
WizardStyle=modern
UninstallDisplayIcon={app}\TIREXNET.exe
SetupIconFile={#SourceDir}\TIREXNET.ico
WizardImageFile=assets\wizard-large.bmp
WizardSmallImageFile=assets\wizard-small.bmp
LicenseFile={#SourceDir}\THIRD_PARTY_NOTICES.md
CloseApplications=yes
RestartApplications=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a &desktop shortcut"; GroupDescription: "Shortcuts:"
Name: "startupicon"; Description: "Start TIREXNET minimized to the tray when I sign in to Windows"; GroupDescription: "Startup:"; Flags: unchecked

[Files]
Source: "{#SourceDir}\app\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#SourceDir}\engines\*"; DestDir: "{app}\engines"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#SourceDir}\licenses\*"; DestDir: "{app}\licenses"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#SourceDir}\THIRD_PARTY_NOTICES.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\README.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\TIREXNET"; Filename: "{app}\TIREXNET.exe"; IconFilename: "{app}\TIREXNET.exe"
Name: "{group}\Uninstall TIREXNET"; Filename: "{uninstallexe}"
Name: "{autodesktop}\TIREXNET"; Filename: "{app}\TIREXNET.exe"; IconFilename: "{app}\TIREXNET.exe"; Tasks: desktopicon

[Registry]
; tirexnet:// links (browsers, chat apps, Run dialog) open TIREXNET, which imports them. Machine-wide, removed on uninstall.
Root: HKLM; Subkey: "Software\Classes\tirexnet"; ValueType: string; ValueName: ""; ValueData: "URL:TIREXNET Share Link"; Flags: uninsdeletekey
Root: HKLM; Subkey: "Software\Classes\tirexnet"; ValueType: string; ValueName: "URL Protocol"; ValueData: ""
Root: HKLM; Subkey: "Software\Classes\tirexnet\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: """{app}\TIREXNET.exe"",0"
Root: HKLM; Subkey: "Software\Classes\tirexnet\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\TIREXNET.exe"" ""%1"""
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "TIREXNET"; ValueData: """{app}\TIREXNET.exe"""; Tasks: startupicon; Flags: uninsdeletevalue

[Run]
Filename: "{app}\TIREXNET.exe"; Description: "Launch TIREXNET"; Flags: nowait postinstall skipifsilent

[UninstallRun]
; Removes leftovers of an interrupted session (routes, the WireGuard tunnel service, orphaned engine processes, system proxy).
Filename: "{app}\TIREXNET.exe"; Parameters: "--cleanup"; Flags: runhidden waituntilterminated; RunOnceId: "TirexCleanup"

[UninstallDelete]
; Only application-owned machine state is removed. Per-user profiles and settings (%APPDATA%\TIREXNET) are kept on purpose.
Type: filesandordirs; Name: "{commonappdata}\TIREXNET"
Type: filesandordirs; Name: "{userappdata}\TIREXNET"
Type: filesandordirs; Name: "{app}"

[Code]
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if (CurUninstallStep = usPostUninstall) and (not UninstallSilent) then
    MsgBox('TIREXNET was removed.' + #13#10 + 'TIREXNET and its local profiles/settings under %APPDATA%\TIREXNET were removed.', mbInformation, MB_OK);
end;
