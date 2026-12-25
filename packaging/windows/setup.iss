; Installateur Windows : application et ligne de commande, pour l'utilisateur courant, sans droits
; administrateur. Construit par scripts/installer.sh, qui définit Version, Target et Arch.

[Setup]
AppId={{6E0B6C0B-3B1D-4F0E-9B7A-5D2C8E1F4A73}
AppName=NetworkUtility
AppVersion={#Version}
AppPublisher=NetworkUtility
AppPublisherURL=https://github.com/cclngit/NetworkUtility
DefaultDirName={localappdata}\Programs\NetworkUtility
DefaultGroupName=NetworkUtility
DisableProgramGroupPage=yes
DisableDirPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed={#Arch}
ArchitecturesInstallIn64BitMode={#Arch}
MinVersion=10.0
ChangesEnvironment=yes
CloseApplications=force
RestartApplications=no
UninstallDisplayIcon={app}\netutil-gui.exe
SourceDir=..\..
OutputDir=.
OutputBaseFilename=netutil-{#Version}-{#Target}-setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern

[Languages]
Name: "fr"; MessagesFile: "compiler:Languages\French.isl"
Name: "en"; MessagesFile: "compiler:Default.isl"

[CustomMessages]
fr.Desktop=Créer un raccourci sur le Bureau
en.Desktop=Create a desktop shortcut
fr.Launch=Ouvrir NetworkUtility
en.Launch=Open NetworkUtility

[Tasks]
Name: "desktop"; Description: "{cm:Desktop}"; Flags: unchecked

[Files]
Source: "dist\netutil.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "dist\netutil-gui.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "LICENSE"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\NetworkUtility"; Filename: "{app}\netutil-gui.exe"
Name: "{userdesktop}\NetworkUtility"; Filename: "{app}\netutil-gui.exe"; Tasks: desktop

[Run]
Filename: "{app}\netutil-gui.exe"; Description: "{cm:Launch}"; Flags: nowait postinstall skipifsilent
; Mise à jour lancée par l'application : la rouvrir.
Filename: "{app}\netutil-gui.exe"; Flags: nowait; Check: IsUpdate

[Code]
const
  EnvironmentKey = 'Environment';

function IsUpdate: Boolean;
begin
  Result := ExpandConstant('{param:UPDATE|0}') = '1';
end;

{ Retire le dossier du PATH de l'utilisateur, puis l'y ajoute si demandé. }
procedure SetPath(Add: Boolean);
var
  Path, Dir: String;
  At: Integer;
begin
  if not RegQueryStringValue(HKCU, EnvironmentKey, 'Path', Path) then
    Path := '';
  Dir := ExpandConstant('{app}');
  Path := ';' + Path + ';';
  At := Pos(';' + Uppercase(Dir) + ';', Uppercase(Path));
  if (At > 0) = Add then
    exit;
  if Add then
    Path := Path + Dir
  else
    Delete(Path, At, Length(Dir) + 1);
  while (Length(Path) > 0) and (Path[1] = ';') do
    Delete(Path, 1, 1);
  while (Length(Path) > 0) and (Path[Length(Path)] = ';') do
    Delete(Path, Length(Path), 1);
  StringChangeEx(Path, ';;', ';', True);
  RegWriteExpandStringValue(HKCU, EnvironmentKey, 'Path', Path);
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
    SetPath(True);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
    SetPath(False);
end;
