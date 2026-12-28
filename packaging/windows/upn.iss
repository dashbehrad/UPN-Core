; UPN Windows Installer (Inno Setup)
[Setup]
AppName=UPN — Ultimate Private Network
AppVersion=1.0.1
DefaultDirName={autopf}\UPN
DefaultGroupName=UPN
OutputBaseFilename=UPN-Setup-x64
SetupIconFile=dist\upn-logo.ico
Compression=lzma2
SolidCompression=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin

[Files]
Source: "dist\upn-desktop.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "dist\upn.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "dist\upnd.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "dist\wintun.dll"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\UPN"; Filename: "{app}\upn-desktop.exe"
Name: "{autodesktop}\UPN"; Filename: "{app}\upn-desktop.exe"

[Registry]
; Register upn:// URL protocol handler
Root: HKCR; Subkey: "upn"; ValueType: string; ValueName: ""; ValueData: "URL:UPN Configuration Protocol"; Flags: uninsdeletekey
Root: HKCR; Subkey: "upn"; ValueType: string; ValueName: "URL Protocol"; ValueData: ""
Root: HKCR; Subkey: "upn\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\upn-desktop.exe"" ""%1"""
; Register .upn file association
Root: HKCR; Subkey: ".upn"; ValueType: string; ValueName: ""; ValueData: "UPNConfigFile"; Flags: uninsdeletekey
Root: HKCR; Subkey: "UPNConfigFile\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\upn-desktop.exe"" ""%1"""

[Run]
; Launch the core and the desktop app as the interactive user (not elevated):
; an elevated upnd creates its IPC named pipe at high integrity, which blocks
; the normal (medium-integrity) desktop app from connecting.
Filename: "{app}\upnd.exe"; Flags: nowait runhidden runasoriginaluser
Filename: "{app}\upn-desktop.exe"; Description: "Launch UPN"; Flags: nowait postinstall skipifsilent runasoriginaluser

[UninstallRun]
Filename: "taskkill.exe"; Parameters: "/F /IM upn-desktop.exe"; Flags: runhidden; RunOnceId: "KillDesktop"
Filename: "taskkill.exe"; Parameters: "/F /IM upnd.exe"; Flags: runhidden; RunOnceId: "KillCore"

[Code]
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ExecOk: Boolean;
  ResultCode: Integer;
begin
  { Stop running UPN processes before replacing the binaries and so an old
    upnd.exe instance (possibly elevated by a previous release) cannot hold
    the IPC mutex and named pipe. }
  ExecOk := Exec('taskkill.exe', '/F /IM upn-desktop.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  ExecOk := Exec('taskkill.exe', '/F /IM upnd.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Result := '';
end;
