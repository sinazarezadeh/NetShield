#!/usr/bin/env bash
# =============================================================================
#  NetShield — macOS Installer (Development / Testing only)
#  Note: iptables is not available on macOS.
#        Use --dry-run or run inside Docker/Lima/UTM with Linux.
# =============================================================================
set -euo pipefail

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
BLUE='\033[0;34m'; BOLD='\033[1m'; RESET='\033[0m'

info()    { echo -e "${BLUE}[INFO]${RESET}  $*"; }
success() { echo -e "${GREEN}[OK]${RESET}    $*"; }
warn()    { echo -e "${YELLOW}[WARN]${RESET}  $*"; }
error()   { echo -e "${RED}[ERROR]${RESET} $*" >&2; exit 1; }
header()  { echo -e "\n${BOLD}${BLUE}==> $*${RESET}"; }

INSTALL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$INSTALL_DIR"

header "NetShield macOS Installer (Dev Mode)"
warn "iptables is not available on macOS."
warn "NetShield will run in --dry-run mode. Use Docker for production."
echo ""

# ---------------------------------------------------------------------------
# Homebrew
# ---------------------------------------------------------------------------
header "Checking Homebrew"
if ! command -v brew &>/dev/null; then
    info "Installing Homebrew…"
    /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
fi
success "Homebrew available"

# ---------------------------------------------------------------------------
# System deps
# ---------------------------------------------------------------------------
header "Installing dependencies via Homebrew"
brew install libpcap python@3.11 || true
success "libpcap + Python installed"

# ---------------------------------------------------------------------------
# Python environment
# ---------------------------------------------------------------------------
header "Setting up Python environment"
PYTHON=$(command -v python3.11 || command -v python3)
"$PYTHON" -m venv .venv
source .venv/bin/activate
pip install --upgrade pip --quiet
pip install -r requirements.txt
success "Python packages installed"

# ---------------------------------------------------------------------------
# Directories & model
# ---------------------------------------------------------------------------
header "Creating runtime directories"
mkdir -p logs models
success "Directories created"

header "Training ML model"
info "This takes 2–5 minutes…"
python main.py train
success "Model trained"

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------
echo ""
echo -e "${BOLD}${GREEN}NetShield (macOS dev mode) ready!${RESET}"
echo ""
echo -e "  ${BOLD}Run with dry-run (no iptables):${RESET}"
echo -e "    source .venv/bin/activate"
echo -e "    python main.py --dry-run start --interface en0"
echo ""
echo -e "  ${BOLD}Run full IDS (Docker + Linux):${RESET}"
echo -e "    cd docker && docker compose up -d"
echo ""
warn "For production deployment, use Docker or a Linux VM."
