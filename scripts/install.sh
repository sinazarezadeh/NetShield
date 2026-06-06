#!/usr/bin/env bash
# =============================================================================
#  NetShield — Linux Installer
#  Supports: Ubuntu/Debian, RHEL/CentOS/Rocky/Fedora, Arch Linux
# =============================================================================
set -euo pipefail

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
BLUE='\033[0;34m'; BOLD='\033[1m'; RESET='\033[0m'

info()    { echo -e "${BLUE}[INFO]${RESET}  $*"; }
success() { echo -e "${GREEN}[OK]${RESET}    $*"; }
warn()    { echo -e "${YELLOW}[WARN]${RESET}  $*"; }
error()   { echo -e "${RED}[ERROR]${RESET} $*" >&2; exit 1; }
header()  { echo -e "\n${BOLD}${BLUE}==> $*${RESET}"; }

# ---------------------------------------------------------------------------
# Root check
# ---------------------------------------------------------------------------
[[ $EUID -eq 0 ]] || error "This installer must be run as root. Use: sudo bash $0"

INSTALL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$INSTALL_DIR"

header "NetShield Installer"
info "Install directory: $INSTALL_DIR"
info "Date: $(date)"

# ---------------------------------------------------------------------------
# Detect distro
# ---------------------------------------------------------------------------
header "Detecting Linux distribution"

if command -v apt-get &>/dev/null; then
    DISTRO="debian"
    info "Detected: Debian / Ubuntu family"
elif command -v dnf &>/dev/null; then
    DISTRO="rhel"
    info "Detected: RHEL / Fedora / Rocky family"
elif command -v pacman &>/dev/null; then
    DISTRO="arch"
    info "Detected: Arch Linux"
else
    warn "Unknown distro — attempting generic installation"
    DISTRO="unknown"
fi

# ---------------------------------------------------------------------------
# System dependencies
# ---------------------------------------------------------------------------
header "Installing system dependencies"

case "$DISTRO" in
    debian)
        apt-get update -qq
        apt-get install -y --no-install-recommends \
            iptables libpcap-dev libpcap0.8 \
            python3 python3-pip python3-venv \
            tcpdump curl
        ;;
    rhel)
        dnf install -y \
            iptables libpcap-devel \
            python3 python3-pip \
            tcpdump curl
        ;;
    arch)
        pacman -Sy --noconfirm \
            iptables libpcap \
            python python-pip \
            tcpdump curl
        ;;
    *)
        warn "Skipping automatic package installation."
        warn "Please ensure iptables, libpcap, python3, pip are installed manually."
        ;;
esac
success "System dependencies installed"

# ---------------------------------------------------------------------------
# Python virtual environment
# ---------------------------------------------------------------------------
header "Setting up Python virtual environment"

PYTHON=$(command -v python3 || command -v python)
PYTHON_VERSION=$("$PYTHON" --version 2>&1 | awk '{print $2}')
info "Using Python $PYTHON_VERSION"

"$PYTHON" -m venv .venv
# shellcheck disable=SC1091
source .venv/bin/activate

pip install --upgrade pip --quiet
success "Virtual environment created at .venv/"

# ---------------------------------------------------------------------------
# Python packages
# ---------------------------------------------------------------------------
header "Installing Python packages"
pip install -r requirements.txt
success "Python packages installed"

# ---------------------------------------------------------------------------
# Runtime directories
# ---------------------------------------------------------------------------
header "Creating runtime directories"
mkdir -p logs models
chmod 755 logs models
success "Directories created: logs/ models/"

# ---------------------------------------------------------------------------
# Train ML model
# ---------------------------------------------------------------------------
header "Training ML detection model"
info "This will take 2–5 minutes depending on your CPU…"
python main.py train --epochs 50 --samples 50000
success "Model trained and saved to models/netshield_model.h5"

# ---------------------------------------------------------------------------
# Systemd service (optional)
# ---------------------------------------------------------------------------
header "Systemd service installation"

INTERFACE=$(ip route | awk '/default/ {print $5; exit}')
info "Detected default interface: ${INTERFACE:-eth0}"
INTERFACE="${INTERFACE:-eth0}"

SERVICE_FILE="/etc/systemd/system/netshield.service"
cat > "$SERVICE_FILE" << EOF
[Unit]
Description=NetShield AI Intrusion Detection System
After=network.target
Wants=network.target

[Service]
Type=simple
User=root
WorkingDirectory=$INSTALL_DIR
ExecStart=$INSTALL_DIR/.venv/bin/python $INSTALL_DIR/main.py start --interface $INTERFACE
ExecStop=/bin/kill -SIGTERM \$MAINPID
Restart=on-failure
RestartSec=5s
StandardOutput=journal
StandardError=journal
SyslogIdentifier=netshield

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
success "Systemd service installed: $SERVICE_FILE"

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------
echo ""
echo -e "${BOLD}${GREEN}╔══════════════════════════════════════════════╗${RESET}"
echo -e "${BOLD}${GREEN}║     NetShield Installation Complete!         ║${RESET}"
echo -e "${BOLD}${GREEN}╚══════════════════════════════════════════════╝${RESET}"
echo ""
echo -e "  ${BOLD}Start manually:${RESET}"
echo -e "    source .venv/bin/activate"
echo -e "    sudo python main.py start --interface $INTERFACE"
echo ""
echo -e "  ${BOLD}Start as service:${RESET}"
echo -e "    sudo systemctl enable --now netshield"
echo -e "    sudo journalctl -u netshield -f"
echo ""
echo -e "  ${BOLD}Test mode (no iptables):${RESET}"
echo -e "    python main.py --dry-run start --interface $INTERFACE"
echo ""
warn "Remember to add your management IP to the whitelist in config/netshield.yaml"
warn "before enabling auto_block!"
echo ""
