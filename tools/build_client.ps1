param([string]$BuildRoot = "$env:LOCALAPPDATA\AuthsvcBuild")
$ErrorActionPreference = 'Stop'
$CodeRoot = Split-Path $PSScriptRoot -Parent
if (-not (Test-Path "$BuildRoot\Scripts\python.exe")) {
    py -3.14 -m venv $BuildRoot
    if ($LASTEXITCODE -ne 0) { throw 'Cannot create private build environment' }
}
$Python = "$BuildRoot\Scripts\python.exe"
$Lock = Join-Path $CodeRoot 'deps\requirements-client-build.lock'
if (Test-Path $Lock) {
    & $Python -m pip install -r $Lock
} else {
    & $Python -m pip install 'pyinstaller==6.22.3'
}
if ($LASTEXITCODE -ne 0) { throw 'Build dependency installation failed' }
Push-Location $CodeRoot
try {
    & $Python -m PyInstaller --noconfirm --clean client_exe.spec
    if ($LASTEXITCODE -ne 0) { throw 'Client executable build failed' }
    [System.IO.File]::WriteAllLines($Lock, [string[]](& $Python -m pip freeze))
    & $Python -c 'import platform; print(platform.python_version()); print(platform.platform())'
    Get-FileHash dist\AuthSvcClient.exe -Algorithm SHA256
} finally { Pop-Location }
