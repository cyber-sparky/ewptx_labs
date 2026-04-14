#!/usr/bin/env bash
set -euo pipefail

# ──────────────────────────────────────────────────
# eWPTX Basic Lab - Setup & Launch Script
# ──────────────────────────────────────────────────

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

LAB_NAME="eWPTX Basic Lab"
COMPOSE_FILE="docker-compose.yml"

log_info()  { echo -e "${CYAN}[INFO]${NC} $1"; }
log_ok()    { echo -e "${GREEN}[OK]${NC}   $1"; }
log_warn()  { echo -e "${YELLOW}[WARN]${NC} $1"; }
log_fail()  { echo -e "${RED}[FAIL]${NC} $1"; }

cd "$(dirname "$0")"
SCRIPT_DIR="$(pwd)"

echo ""
echo -e "${CYAN}════════════════════════════════════════════════${NC}"
echo -e "${CYAN}  ${LAB_NAME} - Setup & Launch${NC}"
echo -e "${CYAN}════════════════════════════════════════════════${NC}"
echo ""

# ── 1. Check Docker ────────────────────────────────
check_docker() {
    log_info "Checking Docker installation..."

    if ! command -v docker &>/dev/null; then
        log_fail "Docker is not installed."
        echo ""
        echo "  Install Docker on Kali/Debian/Ubuntu:"
        echo "    sudo apt update && sudo apt install -y docker.io"
        echo "    sudo systemctl enable docker --now"
        echo "    sudo usermod -aG docker \$USER"
        echo "    (log out and back in after usermod)"
        echo ""
        exit 1
    fi
    log_ok "Docker binary found: $(which docker)"

    if ! docker info &>/dev/null; then
        log_warn "Docker daemon is not running or you lack permissions."
        echo ""
        if command -v systemctl &>/dev/null; then
            echo "  Try: sudo systemctl start docker"
        else
            echo "  Try: sudo service docker start"
        fi
        echo "  Or run this script with sudo: sudo ./setup.sh"
        echo ""
        exit 1
    fi
    log_ok "Docker daemon is running"
}

check_compose() {
    log_info "Checking Docker Compose..."

    if docker compose version &>/dev/null; then
        COMPOSE_CMD="docker compose"
        log_ok "Docker Compose plugin found: $(docker compose version --short 2>/dev/null || echo 'v2+')"
    elif command -v docker-compose &>/dev/null; then
        COMPOSE_CMD="docker-compose"
        log_ok "docker-compose found: $(docker-compose --version 2>/dev/null)"
    else
        log_fail "Docker Compose is not installed."
        echo ""
        echo "  Install on Kali/Debian/Ubuntu:"
        echo "    sudo apt install -y docker-compose"
        echo ""
        exit 1
    fi
}

# ── 2. Check lab files ──────────────────────────────
check_files() {
    log_info "Checking lab files..."

    local required_files=(
        "docker-compose.yml"
        "webapp/Dockerfile"
        "webapp/app.py"
        "webapp/waf.py"
        "webapp/requirements.txt"
        "api/Dockerfile"
        "api/app.py"
        "api/requirements.txt"
        "internal/Dockerfile"
        "internal/app.py"
        "internal/requirements.txt"
        "db/init.sql"
    )

    local missing=0
    for f in "${required_files[@]}"; do
        if [[ ! -f "$SCRIPT_DIR/$f" ]]; then
            log_fail "Missing: $f"
            missing=1
        fi
    done

    if [[ $missing -eq 1 ]]; then
        echo ""
        log_fail "Some lab files are missing. Re-clone the repository."
        exit 1
    fi
    log_ok "All required files present ($(echo ${#required_files[@]}) checked)"
}

# ── 3. Check ports ──────────────────────────────────
check_ports() {
    log_info "Checking if required ports are available..."

    local ports=(8080 8081)
    local blocked=0

    for port in "${ports[@]}"; do
        if ss -tlnp 2>/dev/null | grep -q ":${port} " || \
           netstat -tlnp 2>/dev/null | grep -q ":${port} " || \
           lsof -i ":${port}" &>/dev/null; then
            log_warn "Port $port is already in use"
            blocked=1
        fi
    done

    if [[ $blocked -eq 1 ]]; then
        log_warn "Some ports are in use. The lab may fail to start."
        log_warn "Stop conflicting services or change ports in docker-compose.yml"
        echo ""
        read -p "  Continue anyway? [y/N] " -n 1 -r
        echo ""
        if [[ ! $REPLY =~ ^[Yy]$ ]]; then
            exit 1
        fi
    else
        log_ok "Ports 8080, 8081 are available"
    fi
}

# ── 4. Build and start ──────────────────────────────
build_and_start() {
    log_info "Building containers (this may take 2-5 minutes on first run)..."
    echo ""

    $COMPOSE_CMD build --no-cache 2>&1 | tail -5

    echo ""
    log_info "Starting containers..."
    $COMPOSE_CMD up -d

    echo ""
    log_info "Waiting for MySQL to initialize (30 seconds)..."
    sleep 30

    log_info "Checking container health..."
    local running
    running=$($COMPOSE_CMD ps --format '{{.State}}' 2>/dev/null | grep -c "running" || \
              $COMPOSE_CMD ps | grep -c "Up" || echo "0")

    if [[ "$running" -ge 3 ]]; then
        log_ok "All containers are running"
    else
        log_warn "Some containers may not be healthy. Check with: $COMPOSE_CMD ps"
    fi
}

# ── 5. Print access info ────────────────────────────
print_info() {
    echo ""
    echo -e "${GREEN}════════════════════════════════════════════════${NC}"
    echo -e "${GREEN}  ${LAB_NAME} is READY${NC}"
    echo -e "${GREEN}════════════════════════════════════════════════${NC}"
    echo ""
    echo -e "  Web App:  ${CYAN}http://localhost:8080${NC}"
    echo -e "  REST API: ${CYAN}http://localhost:8081/api/v1${NC}"
    echo ""
    echo -e "  Manage:"
    echo -e "    Stop:    ${YELLOW}$COMPOSE_CMD down${NC}"
    echo -e "    Restart: ${YELLOW}$COMPOSE_CMD restart${NC}"
    echo -e "    Reset:   ${YELLOW}$COMPOSE_CMD down -v && $COMPOSE_CMD up -d${NC}"
    echo -e "    Logs:    ${YELLOW}$COMPOSE_CMD logs -f${NC}"
    echo ""
    echo -e "  Challenges: 13 flags | Difficulty: BASIC"
    echo -e "  See ${CYAN}README.md${NC} for challenge details"
    echo ""
}

# ── Main ─────────────────────────────────────────────
main() {
    case "${1:-start}" in
        start|up)
            check_docker
            check_compose
            check_files
            check_ports
            build_and_start
            print_info
            ;;
        stop|down)
            check_compose
            log_info "Stopping lab..."
            $COMPOSE_CMD down
            log_ok "Lab stopped"
            ;;
        reset)
            check_compose
            log_info "Resetting lab (destroying all data)..."
            $COMPOSE_CMD down -v
            log_info "Rebuilding..."
            $COMPOSE_CMD up --build -d
            sleep 30
            log_ok "Lab reset complete"
            print_info
            ;;
        status)
            check_compose
            $COMPOSE_CMD ps
            ;;
        logs)
            check_compose
            $COMPOSE_CMD logs -f "${2:-}"
            ;;
        *)
            echo "Usage: $0 {start|stop|reset|status|logs [service]}"
            exit 1
            ;;
    esac
}

main "$@"
