[Setup]
AppId=io.github.xiaoyumuxi.lumi
AppName=Lumi
AppVersion={#Version}
DefaultDirName={localappdata}\Programs\Lumi
ArchitecturesAllowed=x64os
ArchitecturesInstallIn64BitMode=x64os
PrivilegesRequired=lowest
UninstallDisplayIcon={app}\Lumi.exe
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
[Files]
Source: "{#SourceDir}\*"; DestDir: "{app}"; Flags: recursesubdirs createallsubdirs ignoreversion
[Icons]
Name: "{userprograms}\Lumi"; Filename: "{app}\Lumi.exe"
