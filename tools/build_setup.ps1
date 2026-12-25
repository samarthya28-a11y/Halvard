# Build dist\HalvardSetup.exe. One file: setup wizard, console, brochure, whitepaper, and halvard-svc.exe.
# Needs Python 3.11+ with PyInstaller, and the Rust MSVC toolchain (x86_64-pc-windows-msvc; cargo on PATH or in ~\.cargo\bin). Visual Studio Build Tools provide the linker. MinGW and dlltool are not required.
$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
$env:Path += ";$env:USERPROFILE\.cargo\bin;$env:USERPROFILE\.local\bin"
Set-Location $root
$env:CARGO_TARGET_DIR = Join-Path $root "native\halvard-svc\target"
$env:PYTHONPATH = "src"
$hostLine = (rustc -vV | Select-String '^host:').ToString()
if ($hostLine -notmatch 'x86_64-pc-windows-msvc') { throw "Build Halvard Guard with the MSVC toolchain (x86_64-pc-windows-msvc). Install Visual Studio Build Tools, then: rustup default stable-x86_64-pc-windows-msvc. Current: $hostLine" }
python -m halvard.product documents
if ($LASTEXITCODE -ne 0) { throw "could not write the brochure and whitepaper" }
Push-Location native\halvard-svc
cargo build --release --target x86_64-pc-windows-msvc
if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }
Pop-Location
$svc = Join-Path $env:CARGO_TARGET_DIR "x86_64-pc-windows-msvc\release\halvard-svc.exe"
if (-not (Test-Path $svc)) { $svc = Join-Path $env:CARGO_TARGET_DIR "release\halvard-svc.exe" }
if (-not (Test-Path $svc)) { throw "halvard-svc.exe was not produced" }
python -m pip install --disable-pip-version-check pyinstaller
python -m PyInstaller --noconfirm --clean --name HalvardSetup --onefile --windowed --paths src `
  --hidden-import halvard.product.wizard `
  --hidden-import halvard.product.console `
  --hidden-import halvard.product.documents `
  --hidden-import halvard.product.reports `
  --hidden-import halvard.product.soak `
  --add-data "publish;publish" `
  --add-binary "$svc;guard" `
  tools\setup_entry.py
if ($LASTEXITCODE -ne 0) { throw "PyInstaller failed" }
Get-Item (Join-Path $root "dist\HalvardSetup.exe") | Select-Object FullName, @{n = "MB"; e = { [math]::Round($_.Length / 1MB, 2) } }
