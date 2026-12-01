# Reproducible build script for NetBaseline Windows executable
$ErrorActionPreference = "Stop"

$Python = ".\venv\Scripts\python.exe"
$PyInstaller = ".\venv\Scripts\pyinstaller.exe"

if (-not (Test-Path $Python)) {
    throw "Virtual environment not found at .\venv. Create it and install requirements.txt first."
}

Write-Host "Running NetBaseline unit tests..." -ForegroundColor Cyan
& $Python -m unittest discover -s tests -v

Write-Host "Building NetBaseline.exe with PyInstaller..." -ForegroundColor Cyan
& $PyInstaller NetBaseline.spec --noconfirm

$ExePath = "dist\NetBaseline.exe"
if (-not (Test-Path $ExePath)) {
    throw "Build failed: $ExePath was not created."
}

$Hash = (Get-FileHash $ExePath -Algorithm SHA256).Hash
$Version = (& $Python -c "import version; print(version.APP_VERSION)").Trim()
$ChecksumFile = "dist\NetBaseline-v$Version-SHA256.txt"
"$Hash  NetBaseline.exe" | Out-File -FilePath $ChecksumFile -Encoding ascii

Write-Host "Build complete!" -ForegroundColor Green
Write-Host "  Executable : $ExePath"
Write-Host "  SHA-256    : $Hash ($ChecksumFile)"
