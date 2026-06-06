# =============================================================================
#  NetShield — Windows Installer
#  Installs NetShield inside WSL2 (Ubuntu) for full Linux functionality,
#  OR sets up a Windows-native dev environment with --dry-run mode.
# =============================================================================

param(
    [switch]$WSL,          # Install into WSL2 Ubuntu
    [switch]$NativeOnly,   # Windows-only (no iptables, dry-run only)
    [string]$Interface = "Ethernet"
)

function Write-Header { param($msg)
    Write-Host "`n==> $msg" -ForegroundColor Cyan -NoNewline
    Write-Host ""
}
function Write-Info    { param($msg) Write-Host "[INFO]  $msg" -ForegroundColor Blue }
function Write-Ok      { param($msg) Write-Host "[OK]    $msg" -ForegroundColor Green }
function Write-Warning { param($msg) Write-Host "[WARN]  $msg" -ForegroundColor Yellow }
function Write-Err     { param($msg) Write-Host "[ERROR] $msg" -ForegroundColor Red; exit 1 }

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$InstallDir = Split-Path -Parent $ScriptDir

Write-Header "NetShield Installer for Windows"
Write-Info "Install directory: $InstallDir"

# ---------------------------------------------------------------------------
# WSL2 path
# ---------------------------------------------------------------------------
if ($WSL) {
    Write-Header "Installing into WSL2 (Ubuntu)"

    # Check WSL is available
    $wslCheck = wsl --status 2>&1
    if ($LASTEXITCODE -ne 0) {
        Write-Info "Installing WSL2 + Ubuntu..."
        wsl --install -d Ubuntu
        Write-Warning "WSL2 installed. Please restart your machine and re-run this script."
        exit 0
    }
    Write-Ok "WSL2 available"

    # Convert Windows path to WSL path
    $WslPath = ($InstallDir -replace "\\", "/") -replace "^([A-Za-z]):", { "/mnt/$($_.Groups[1].Value.ToLower())" }

    Write-Info "Running Linux installer inside WSL..."
    wsl bash -c "cd '$WslPath' && sudo bash scripts/install.sh"
    Write-Ok "NetShield installed in WSL2"
    Write-Host ""
    Write-Host "  Start NetShield in WSL:" -ForegroundColor White
    Write-Host "    wsl bash -c 'cd $WslPath && sudo python main.py start'" -ForegroundColor Gray
    exit 0
}

# ---------------------------------------------------------------------------
# Windows-native (dev / dry-run only)
# ---------------------------------------------------------------------------
Write-Header "Windows Native Setup (dry-run mode)"
Write-Warning "iptables is not available on Windows."
Write-Warning "NetShield will run in --dry-run mode (packet capture + detection only, no blocking)."

Set-Location $InstallDir

# Check Python
Write-Header "Checking Python"
try {
    $pyVersion = python --version 2>&1
    Write-Ok "Found: $pyVersion"
} catch {
    Write-Err "Python not found. Install Python 3.9+ from https://python.org"
}

# Virtual environment
Write-Header "Creating virtual environment"
python -m venv .venv
if ($LASTEXITCODE -ne 0) { Write-Err "Failed to create virtual environment" }
Write-Ok "Virtual environment created"

# Activate and install
Write-Header "Installing Python packages"
& ".venv\Scripts\python.exe" -m pip install --upgrade pip --quiet
& ".venv\Scripts\pip.exe" install -r requirements.txt
Write-Ok "Python packages installed"

# Directories
Write-Header "Creating runtime directories"
New-Item -ItemType Directory -Force -Path "logs", "models" | Out-Null
Write-Ok "Directories created"

# Train model
Write-Header "Training ML model"
Write-Info "This takes 2-5 minutes..."
& ".venv\Scripts\python.exe" main.py train
Write-Ok "Model trained"

# Summary
Write-Host ""
Write-Host "============================================" -ForegroundColor Green
Write-Host "  NetShield Windows Setup Complete!" -ForegroundColor Green
Write-Host "============================================" -ForegroundColor Green
Write-Host ""
Write-Host "  Run (dry-run, no iptables):" -ForegroundColor White
Write-Host "    .venv\Scripts\python.exe main.py --dry-run start" -ForegroundColor Gray
Write-Host ""
Write-Host "  Run tests:" -ForegroundColor White
Write-Host "    .venv\Scripts\python.exe -m pytest tests/ -v" -ForegroundColor Gray
Write-Host ""
Write-Host "  Full Linux deployment:" -ForegroundColor White
Write-Host "    cd docker && docker compose up -d" -ForegroundColor Gray
Write-Host ""
Write-Warning "For production IDS, deploy on Linux (see scripts/install.sh) or Docker."
