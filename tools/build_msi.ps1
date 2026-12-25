# Build dist\halvard-<version>-x64.msi. Needs: dotnet tool install --global wix --version 5.0.2 ; wix extension add -g WixToolset.Util.wixext/5.0.2 ; wix extension add -g WixToolset.UI.wixext/5.0.2
# Optional signing: -PfxPath cert.pfx -PfxPassword (env HALVARD_PFX_PASSWORD) uses signtool (Windows SDK). An unsigned MSI works but shows "Unknown publisher".
param([string]$PfxPath = "", [string]$TimestampUrl = "http://timestamp.digicert.com")
$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
$env:Path += ";$env:USERPROFILE\.dotnet\tools;$env:USERPROFILE\.cargo\bin"
Set-Location $root
$ver = (python -c "import sys; sys.path.insert(0,'src'); import halvard; print(halvard.__version__)").Trim()
if ($ver -notmatch '^\d+\.\d+\.\d+$') { throw "version '$ver' is not a.b.c" }
$hostLine = (rustc -vV | Select-String '^host:').ToString()
if ($hostLine -notmatch 'x86_64-pc-windows-msvc') { throw "Build Halvard Guard with the MSVC toolchain (x86_64-pc-windows-msvc). Install Visual Studio Build Tools, then: rustup default stable-x86_64-pc-windows-msvc. Current: $hostLine" }
Push-Location native\halvard-svc; cargo build --release --target x86_64-pc-windows-msvc; if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }; Pop-Location
$exe = Join-Path $root "native\halvard-svc\target\x86_64-pc-windows-msvc\release\halvard-svc.exe"
if (-not (Test-Path $exe)) { $exe = Join-Path $root "native\halvard-svc\target\release\halvard-svc.exe" }
if (-not (Test-Path $exe)) { throw "halvard-svc.exe was not produced" }
$tray = Join-Path $root "native\halvard-svc\target\x86_64-pc-windows-msvc\release\halvard-tray.exe"
if (-not (Test-Path $tray)) { $tray = Join-Path $root "native\halvard-svc\target\release\halvard-tray.exe" }
if (-not (Test-Path $tray)) { throw "halvard-tray.exe was not produced" }
New-Item -ItemType Directory -Force dist | Out-Null
$msi = Join-Path $root "dist\halvard-$ver-x64.msi"
$named = Join-Path $root "dist\Halvard-$ver.msi"
wix build -arch x64 -ext WixToolset.Util.wixext -ext WixToolset.UI.wixext -bindpath native\installer -d Version=$ver -d ExePath=$exe -d TrayPath=$tray native\installer\halvard.wxs -o $msi
if ($LASTEXITCODE -ne 0) { throw "wix build failed" }
if ($PfxPath) {
  $st = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" | Sort-Object FullName | Select-Object -Last 1
  if (-not $st) { throw "signtool not found (install the Windows SDK)" }
  & $st.FullName sign /fd sha256 /tr $TimestampUrl /td sha256 /f $PfxPath /p $env:HALVARD_PFX_PASSWORD $msi
  if ($LASTEXITCODE -ne 0) { throw "signing failed" }
}
Copy-Item $msi $named -Force
Get-Item $msi, $named | Select-Object Name, @{n = "MB"; e = { [math]::Round($_.Length / 1MB, 2) } }
