# AIPS installer for Windows. Read it before you run it: it's short.
#
# What it does:
#   1. finds Python 3.11 or newer (and tells you how to get it if it's missing);
#   2. installs AIPS into its own folder, %USERPROFILE%\.aips (nothing else on your computer changes);
#   3. adds that folder to your PATH so the `aips` command works in any new terminal;
#   4. runs `aips start`, which turns on protection for Claude Code (it asks first).
#
# Uninstall: run `aips stop`, then delete %USERPROFILE%\.aips.
# Testing: set AIPS_SOURCE to a local folder or zip, and AIPS_NO_PATH=1 to leave your PATH alone.

$ErrorActionPreference = "Stop"
$Source = if ($env:AIPS_SOURCE) { $env:AIPS_SOURCE } else {
    "https://github.com/harshithkala2-debug/autonomous-infrastructure-protection-system/archive/refs/heads/main.zip" }
$Home_ = Join-Path $env:USERPROFILE ".aips"
$Venv = Join-Path $Home_ "venv"

function Find-Python {
    foreach ($c in @(@("py", "-3"), @("python"), @("python3"))) {
        try {
            $exe = $c[0]; $pre = @($c | Select-Object -Skip 1)
            $v = & $exe @pre -c "import sys; print('%d.%d' % sys.version_info[:2])" 2>$null
            if ($LASTEXITCODE -eq 0 -and $v) {
                $parts = $v.Trim().Split(".")
                if ([int]$parts[0] -eq 3 -and [int]$parts[1] -ge 11) { return ,$c }
            }
        } catch { }
    }
    return $null
}

Write-Host "Installing AIPS..." -ForegroundColor Cyan
$py = Find-Python
if (-not $py) {
    Write-Host ""
    Write-Host "AIPS needs Python 3.11 or newer, and it isn't installed." -ForegroundColor Yellow
    Write-Host "Get it from https://www.python.org/downloads/ and tick 'Add python.exe to PATH' in the installer."
    Write-Host "Then open a new PowerShell window and run this installer again."
    exit 1
}
$exe = $py[0]; $pre = @($py | Select-Object -Skip 1)

New-Item -ItemType Directory -Force -Path $Home_ | Out-Null
if (-not (Test-Path (Join-Path $Venv "Scripts\python.exe"))) {
    & $exe @pre -m venv $Venv
    if ($LASTEXITCODE -ne 0) { Write-Host "Could not create the AIPS folder at $Venv" -ForegroundColor Red; exit 1 }
}
$VPy = Join-Path $Venv "Scripts\python.exe"
& $VPy -m pip install --quiet --disable-pip-version-check --upgrade --force-reinstall $Source
if ($LASTEXITCODE -ne 0) { Write-Host "Downloading AIPS failed. Check your internet connection and try again." -ForegroundColor Red; exit 1 }

$Scripts = Join-Path $Venv "Scripts"
if (-not $env:AIPS_NO_PATH) {
    $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if (-not $userPath) { $userPath = "" }
    if (-not ($userPath.Split(";") -contains $Scripts)) {
        [Environment]::SetEnvironmentVariable("Path", (($userPath.TrimEnd(";") + ";" + $Scripts).TrimStart(";")), "User")
    }
}
if (-not ($env:Path.Split(";") -contains $Scripts)) { $env:Path = "$Scripts;$env:Path" }

Write-Host "AIPS $(& (Join-Path $Scripts 'aips.exe') version) installed." -ForegroundColor Green
Write-Host ""
& (Join-Path $Scripts "aips.exe") start
