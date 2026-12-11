; Inno Setup 6 script -> dist\GhostPaper-Setup.exe (per-user install, no admin needed)
[Setup]
AppName=GhostPaper
AppVersion=1.4
DefaultDirName={autopf}\GhostPaper
DefaultGroupName=GhostPaper
PrivilegesRequired=lowest
OutputDir=..\dist
OutputBaseFilename=GhostPaper-Setup
Compression=lzma2
SolidCompression=yes
SetupIconFile=ghostpaper.ico
UninstallDisplayIcon={app}\GhostPaper.exe

[Files]
Source: "..\dist\GhostPaper\*"; DestDir: "{app}"; Flags: recursesubdirs ignoreversion

[Icons]
Name: "{group}\GhostPaper"; Filename: "{app}\GhostPaper.exe"
Name: "{group}\GhostPaper (full-screen kiosk)"; Filename: "{app}\GhostPaper.exe"; Parameters: "--kiosk"
Name: "{autodesktop}\GhostPaper"; Filename: "{app}\GhostPaper.exe"

[Run]
Filename: "{app}\GhostPaper.exe"; Description: "Launch GhostPaper"; Flags: nowait postinstall skipifsilent
; Workspace data lives in %LOCALAPPDATA%\GhostPaper and is intentionally NOT removed on uninstall.
