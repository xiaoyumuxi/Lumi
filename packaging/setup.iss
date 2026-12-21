[Setup]
AppId=io.github.xiaoyumuxi.lumi
AppName=Lumi
AppVersion={#Version}
DefaultDirName={localappdata}\Programs\Lumi
ArchitecturesAllowed=x64os
ArchitecturesInstallIn64BitMode=x64os
PrivilegesRequired=lowest
; NSH 0.10 preserves root uninsNNN.exe/.dat/.msg when absent from the payload.
; Keep the existing uninstall log on upgrades; both builders reserve these names.
UninstallFilesDir={app}
SetupIconFile={#SourceDir}\nsh\icon.ico
UninstallDisplayIcon={app}\Lumi.exe
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
[Files]
Source: "{#SourceDir}\*"; DestDir: "{app}"; Flags: recursesubdirs createallsubdirs ignoreversion
[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
[Icons]
Name: "{userprograms}\Lumi"; Filename: "{app}\Lumi.exe"
Name: "{userdesktop}\Lumi"; Filename: "{app}\Lumi.exe"; Tasks: desktopicon

[Code]
{ The NSH per-user uninstaller is not a trusted elevation broker. Keep the
  signed app available for UAC cleanup; never run per-user code as admin, or
  remove a shared driver. Upgrades and other users' installs are unaffected. }
function InitializeUninstall(): Boolean;
var
  Image, Prefix, Sid: String;
begin
  Result := True;
  Prefix := '"C:\Program Files\LumiTun\lumi-tun-helper.exe" --service ';
  if not RegQueryStringValue(HKLM64, 'SYSTEM\CurrentControlSet\Services\LumiTunService',
                             'ImagePath', Image) then Exit;
  if CompareText(Copy(Image, 1, Length(Prefix)), Prefix) <> 0 then Exit;
  Sid := Copy(Image, Length(Prefix) + 1, Length(Image));
  if not RegKeyExists(HKU, Sid) then Exit;
  Log('Lumi TUN still installed; service removal requires separate UAC approval.');
  Result := SuppressibleMsgBox(
    'Lumi TUN is still installed. To remove it, cancel and use Lumi Settings > TUN before uninstalling. Continue and keep the system service?',
    mbConfirmation, MB_YESNO or MB_DEFBUTTON2, IDNO) = IDYES;
end;

function FileAttributes(Path: String): Cardinal;
  external 'GetFileAttributesW@kernel32.dll stdcall';

function PlainDirectory(Path: String): Boolean;
begin
  { Directory bit set, reparse bit clear. Invalid attributes also fail. }
  Result := (FileAttributes(Path) and $410) = $10;
end;

procedure RemoveKnownCopy(OldPath, NewPath: String);
var
  Digest: String;
begin
  { No trusted historical manifest: never infer ownership from a name alone. }
  if ((FileAttributes(OldPath) and $410) <> 0) or
     ((FileAttributes(NewPath) and $410) <> 0) then Exit;
  Digest := GetSHA256OfFile(NewPath);
  if (Length(Digest) = 64) and (GetSHA256OfFile(OldPath) = Digest) then
    DeleteFile(OldPath);
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  App, Legacy: String;
begin
  if CurStep <> ssPostInstall then Exit;
  App := ExpandConstant('{app}');
  Legacy := App + '\ui';
  if not PlainDirectory(App) or not PlainDirectory(Legacy) then Exit;
  try
    RemoveKnownCopy(Legacy + '\Lumi.exe', App + '\Lumi-ui.exe');
    if PlainDirectory(Legacy + '\nsh') then begin
      RemoveKnownCopy(Legacy + '\nsh\app.json', App + '\nsh\app.json');
      RemoveDir(Legacy + '\nsh');
    end;
    RemoveDir(Legacy); { empty only }
  except
    Log('Leaving inaccessible legacy UI files in place: ' + GetExceptionMessage);
  end;
end;
