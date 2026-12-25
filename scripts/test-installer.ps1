# Installe, met a jour puis desinstalle NetworkUtility. Appele par test-installer.sh, dans la CI.
param([string]$Setup, [string]$Version)
$ErrorActionPreference = 'Stop'
if ($Setup -match '^/([a-z])/') { $Setup = $Setup -replace '^/([a-z])/', '$1:/' }
$dir = "$env:LOCALAPPDATA\Programs\NetworkUtility"
function Get-UserPath { (Get-Item HKCU:\Environment).GetValue('Path', '', 'DoNotExpandEnvironmentNames') }
function Invoke-Setup($file, $options) {
    $p = Start-Process $file $options -PassThru
    if (-not $p.WaitForExit(120000)) { throw "$file ne se termine pas" }
    if ($p.ExitCode -ne 0) { throw "$file : code $($p.ExitCode)" }
}
$before = Get-UserPath

Invoke-Setup $Setup '/VERYSILENT /NORESTART'
$said = & "$dir\netutil.exe" --version
if ($said -ne "netutil $Version") { throw "version annoncee : $said" }
if ((Get-UserPath) -split ';' -notcontains $dir) { throw 'dossier absent du PATH' }

# Mise a jour, application ouverte : elle doit etre fermee, remplacee, puis rouverte.
$old = Start-Process "$dir\netutil-gui.exe" -PassThru
Start-Sleep 5
if ($old.HasExited) { throw "l'application s'est fermee seule : code $($old.ExitCode)" }
Invoke-Setup $Setup '/SILENT /NORESTART /UPDATE=1'
Start-Sleep 5
$new = @(Get-Process netutil-gui -ErrorAction SilentlyContinue)
if (-not $old.HasExited) { throw "l'ancienne application tourne encore" }
if ($new.Count -ne 1) { throw "application non rouverte ($($new.Count))" }
if (@((Get-UserPath) -split ';' -eq $dir).Count -ne 1) { throw 'dossier en double dans le PATH' }
$new | Stop-Process -Force
Start-Sleep 1

Invoke-Setup "$dir\unins000.exe" '/VERYSILENT /NORESTART'
Start-Sleep 3
if (Test-Path "$dir\netutil.exe") { throw 'programme encore present' }
if ((Get-UserPath).Trim(';') -ne $before.Trim(';')) { throw "PATH modifie : $(Get-UserPath)" }
