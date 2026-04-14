#!/usr/bin/env bash
set -euo pipefail

# ──────────────────────────────────────────────────
# eWPTX INSANE Lab - Setup & Launch Script
# ──────────────────────────────────────────────────

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

LAB_NAME="eWPTX INSANE Lab"
COMPOSE_FILE="docker-compose.yml"

log_info()  { echo -e "${CYAN}[INFO]${NC} $1"; }
log_ok()    { echo -e "${GREEN}[OK]${NC}   $1"; }
log_warn()  { echo -e "${YELLOW}[WARN]${NC} $1"; }
log_fail()  { echo -e "${RED}[FAIL]${NC} $1"; }

cd "$(dirname "$0")"
SCRIPT_DIR="$(pwd)"

echo ""
echo -e "${RED}════════════════════════════════════════════════${NC}"
echo -e "${RED}  ${LAB_NAME} - Setup & Launch${NC}"
echo -e "${RED}════════════════════════════════════════════════${NC}"
echo ""

check_docker() {
    log_info "Checking Docker installation..."
    if ! command -v docker &>/dev/null; then
        log_fail "Docker is not installed."
        echo "  Install: sudo apt update && sudo apt install -y docker.io docker-compose"
        echo "  Then:    sudo systemctl enable docker --now"
        exit 1
    fi
    log_ok "Docker binary found"
    if ! docker info &>/dev/null; then
        log_fail "Docker daemon not running. Try: sudo systemctl start docker"
        exit 1
    fi
    log_ok "Docker daemon is running"
}

check_compose() {
    log_info "Checking Docker Compose..."
    if docker compose version &>/dev/null; then
        COMPOSE_CMD="docker compose"
        log_ok "Docker Compose plugin found"
    elif command -v docker-compose &>/dev/null; then
        COMPOSE_CMD="docker-compose"
        log_ok "docker-compose found"
    else
        log_fail "Docker Compose not installed. Try: sudo apt install -y docker-compose"
        exit 1
    fi
}

check_files() {
    log_info "Checking lab files..."
    local required_files=(
        "docker-compose.yml"
        "nginx/nginx.conf" "nginx/Dockerfile"
        "webapp/Dockerfile" "webapp/app.py" "webapp/requirements.txt"
        "auth-svc/Dockerfile" "auth-svc/app.py" "auth-svc/requirements.txt"
        "api-gateway/Dockerfile" "api-gateway/server.js" "api-gateway/package.json"
        "pdf-service/Dockerfile" "pdf-service/app.py" "pdf-service/requirements.txt"
        "webhook-svc/Dockerfile" "webhook-svc/app.py" "webhook-svc/requirements.txt"
        "internal-vault/Dockerfile" "internal-vault/app.py" "internal-vault/requirements.txt"
        "db/init.sql" "db/mongo-init.js"
    )
    local missing=0
    for f in "${required_files[@]}"; do
        if [[ ! -f "$SCRIPT_DIR/$f" ]]; then
            log_fail "Missing: $f"
            missing=1
        fi
    done
    if [[ $missing -eq 1 ]]; then
        log_fail "Some files are missing. Re-clone the repository."
        exit 1
    fi
    log_ok "All required files present (${#required_files[@]} checked)"
}

check_ports() {
    log_info "Checking required ports..."
    local ports=(80 9080 3000 9000)
    local blocked=0
    for port in "${ports[@]}"; do
        if ss -tlnp 2>/dev/null | grep -q ":${port} " || \
           lsof -i ":${port}" &>/dev/null 2>&1; then
            log_warn "Port $port is already in use"
            blocked=1
        fi
    done
    if [[ $blocked -eq 1 ]]; then
        log_warn "Some ports are in use. Continue anyway? [y/N]"
        read -p "  " -n 1 -r; echo ""
        [[ ! $REPLY =~ ^[Yy]$ ]] && exit 1
    else
        log_ok "Ports 80, 9080, 3000, 9000 are available"
    fi
}

check_resources() {
    log_info "Checking system resources..."
    local mem_mb
    if command -v free &>/dev/null; then
        mem_mb=$(free -m | awk '/^Mem:/{print $2}')
        if [[ "$mem_mb" -lt 4000 ]]; then
            log_warn "Only ${mem_mb}MB RAM. INSANE lab needs ~6GB. Performance may suffer."
        else
            log_ok "RAM: ${mem_mb}MB"
        fi
    fi
    local disk_gb
    disk_gb=$(df -BG . 2>/dev/null | awk 'NR==2{print $4}' | tr -d 'G' || echo "10")
    if [[ "$disk_gb" -lt 8 ]]; then
        log_warn "Only ${disk_gb}GB free. Need ~8GB for 10 container images."
    else
        log_ok "Disk: ${disk_gb}GB free"
    fi
}

build_and_start() {
    log_info "Building 10 containers (this may take 5-15 minutes on first run)..."
    echo ""
    $COMPOSE_CMD build 2>&1 | tail -15
    echo ""
    log_info "Starting all containers..."
    $COMPOSE_CMD up -d
    echo ""
    log_info "Waiting for MySQL + MongoDB + Redis to initialize (60 seconds)..."
    local i=0
    while [[ $i -lt 60 ]]; do
        printf "\r  [%-60s] %ds/60s" "$(printf '#%.0s' $(seq 1 $i))" "$i"
        sleep 1
        ((i++))
    done
    echo ""

    local running
    running=$($COMPOSE_CMD ps | grep -c "Up" || echo "0")
    if [[ "$running" -ge 8 ]]; then
        log_ok "All containers are running ($running services)"
    else
        log_warn "Some containers may not be healthy:"
        $COMPOSE_CMD ps
        echo ""
        log_warn "If a service failed, check logs: $COMPOSE_CMD logs <service-name>"
    fi
}

print_info() {
    echo ""
    echo -e "${GREEN}════════════════════════════════════════════════${NC}"
    echo -e "${GREEN}  ${LAB_NAME} is READY${NC}"
    echo -e "${GREEN}════════════════════════════════════════════════${NC}"
    echo ""
    echo -e "  Via Nginx:    ${CYAN}http://localhost${NC}         (port 80)"
    echo -e "  Direct Web:   ${CYAN}http://localhost:9080${NC}"
    echo -e "  API Gateway:  ${CYAN}http://localhost:3000/api/v3${NC}"
    echo -e "  Auth/OAuth:   ${CYAN}http://localhost:9000${NC}"
    echo -e "  WebSocket:    ${CYAN}ws://localhost:3000/api/v3/ws${NC}"
    echo ""
    echo -e "  Credentials:  shadow_root / shadowroot2024!"
    echo -e "                admin_ops / adminpass2024"
    echo -e "                dev_user / devpass123"
    echo ""
    echo -e "  Manage:"
    echo -e "    Stop:    ${YELLOW}$COMPOSE_CMD down${NC}"
    echo -e "    Reset:   ${YELLOW}$COMPOSE_CMD down -v && $COMPOSE_CMD up --build -d${NC}"
    echo -e "    Logs:    ${YELLOW}$COMPOSE_CMD logs -f [service]${NC}"
    echo ""
    echo -e "  Challenges: 25+ flags | Difficulty: ${RED}INSANE${NC}"
    echo -e "  See ${CYAN}README.md${NC} for kill chains and flag details"
    echo ""
}

main() {
    case "${1:-start}" in
        start|up)
            check_docker; check_compose; check_files; check_ports; check_resources
            build_and_start; print_info ;;
        stop|down)
            check_compose; log_info "Stopping..."; $COMPOSE_CMD down; log_ok "Stopped" ;;
        reset)
            check_compose; log_info "Full reset (destroying all data)..."
            $COMPOSE_CMD down -v; $COMPOSE_CMD up --build -d; sleep 60
            log_ok "Reset complete"; print_info ;;
        status) check_compose; $COMPOSE_CMD ps ;;
        logs)   check_compose; $COMPOSE_CMD logs -f "${2:-}" ;;
        *)      echo "Usage: $0 {start|stop|reset|status|logs [service]}"; exit 1 ;;
    esac
}

main "$@"
