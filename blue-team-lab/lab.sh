#!/usr/bin/env bash
# ADCTF Blue-Team Lab controller (no docker compose required).
set -euo pipefail

LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOGS="$LAB_DIR/logs"
NET="adlab"
SUBNET="172.28.0.0/24"
VICTIM="adlab-victim"
SENSOR="adlab-sensor"
ATTACKER="adlab-attacker"
DEFENDER="adlab-defender"
VICTIM_IP="172.28.0.10"
ATTACKER_IP="172.28.0.20"
DEFENDER_IP="172.28.0.30"
SENSOR_IP="172.28.0.40"

log() { echo "[lab] $*"; }
die() { echo "[lab] ERROR: $*" >&2; exit 1; }

usage() {
    cat <<'EOF'
ADCTF Blue-Team Lab

Usage: ./lab.sh <command> [args]

Commands:
  up                 Build images and start the lab (cleans logs)
  down               Stop and remove lab containers + network
  reset              down + up (fresh logs)
  status             Show containers, network, log sizes, alert summary
  demo               Run all attacks (SQLi, brute force, reverse shell) and show alerts
  attack <kind>      Run one attack inside attacker container:
                       sqli | brute | revshell | all
  alerts             Print the alert summary from logs/alerts/alerts.jsonl
  logs [svc] [opts]  docker logs of a service (victim|sensor|attacker|defender)
  shell [svc]        Open a shell in a service container (default: attacker)
  help               Show this help

Environment:
  KEEP_LOGS=1 ./lab.sh up    keep existing log files instead of wiping them

Host logs: ./logs/{nginx,app,audit,alerts,attack}
Web UI   : http://127.0.0.1:8080 (bound to localhost only)
EOF
}

need_docker() {
    command -v docker >/dev/null 2>&1 || die "docker not found"
    docker info >/dev/null 2>&1 || die "docker daemon not reachable (or permission denied)"
}

prepare_logs() {
    mkdir -p "$LOGS"/{nginx,app,audit,alerts,attack}
    chmod 777 "$LOGS" "$LOGS"/{nginx,app,audit,alerts,attack}
}

clean_logs() {
    prepare_logs
    find "$LOGS" -mindepth 1 -maxdepth 1 -type f -delete 2>/dev/null || true
    rm -rf "$LOGS"/nginx/* "$LOGS"/app/* "$LOGS"/audit/* "$LOGS"/alerts/* "$LOGS"/attack/* 2>/dev/null || true
    chmod 777 "$LOGS"/{nginx,app,audit,alerts,attack}
}

ensure_network() {
    if ! docker network inspect "$NET" >/dev/null 2>&1; then
        docker network create --subnet "$SUBNET" "$NET" >/dev/null
    fi
}

build_images() {
    log "Building images (cached layers are reused)..."
    local svc
    for svc in victim sensor attacker defender; do
        docker build -q -t "adlab/$svc" "$LAB_DIR/$svc" >/dev/null
    done
}

remove_containers() {
    local c
    for c in "$DEFENDER" "$ATTACKER" "$SENSOR" "$VICTIM"; do
        if docker ps -a --format '{{.Names}}' | grep -qx "$c"; then
            docker stop -t 2 "$c" >/dev/null 2>&1 || true
            docker rm -f "$c" >/dev/null 2>&1 || true
        fi
    done
}

summarize_alerts() {
    local f="$LOGS/alerts/alerts.jsonl"
    if [ ! -s "$f" ]; then
        echo "  (no alerts yet)"
        return 0
    fi
    python3 - "$f" <<'PY'
import collections
import json
import sys

path = sys.argv[1]
records = []
with open(path, encoding="utf-8") as fh:
    for line in fh:
        line = line.strip()
        if not line:
            continue
        try:
            records.append(json.loads(line))
        except ValueError:
            pass
if not records:
    print("  (no alerts yet)")
    raise SystemExit(0)

counts = collections.Counter((r.get("rule", "?"), r.get("severity", "?")) for r in records)
print(f"  total alerts: {len(records)}")
for (rule, sev), n in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0][0])):
    print(f"  {n:3d}  {sev.upper():8s}  {rule}")
print()
for r in records:
    ev = r.get("evidence") or {}
    print(
        f"  {r.get('ts', '')} [{str(r.get('severity', '')).upper():8s}] "
        f"{r.get('rule', ''):22s} src={r.get('src_ip', '')} {r.get('summary', '')}"
    )
    detail = ev.get("cmdline") or ev.get("decoded") or ev.get("uri") or ev.get("q")
    if detail:
        print(f"       evidence: {str(detail)[:220]}")
PY
}

cmd_up() {
    need_docker
    remove_containers
    ensure_network

    if [ "${KEEP_LOGS:-0}" = "1" ]; then
        prepare_logs
        log "Keeping existing logs (KEEP_LOGS=1)"
    else
        clean_logs
    fi

    build_images

    log "Starting victim web server..."
    docker run -d --name "$VICTIM" --network "$NET" --ip "$VICTIM_IP" \
        -p 127.0.0.1:8080:80 \
        -v "$LOGS:/logs" \
        "adlab/victim" >/dev/null

    local cid
    cid="$(docker inspect -f '{{.Id}}' "$VICTIM")"

    log "Starting exec sensor (ftrace, privileged + pid=host)..."
    docker run -d --name "$SENSOR" --network "$NET" --ip "$SENSOR_IP" \
        --privileged --pid=host \
        -e "TARGET_CID=$cid" -e "TARGET_LABEL=$VICTIM" \
        -v "$LOGS:/logs" \
        -v /sys/kernel/tracing:/sys/kernel/tracing \
        "adlab/sensor" >/dev/null

    log "Starting defender..."
    docker run -d --name "$DEFENDER" --network "$NET" --ip "$DEFENDER_IP" \
        -v "$LOGS:/logs" \
        "adlab/defender" >/dev/null

    log "Starting attacker..."
    docker run -d --name "$ATTACKER" --network "$NET" --ip "$ATTACKER_IP" \
        -v "$LAB_DIR/attacks:/attacks:ro" \
        -v "$LOGS:/logs" \
        "adlab/attacker" >/dev/null

    local ok=0 i
    for i in $(seq 1 60); do
        if curl -fsS --max-time 1 http://127.0.0.1:8080/health >/dev/null 2>&1; then
            ok=1
            break
        fi
        sleep 0.25
    done
    if [ "$ok" -ne 1 ]; then
        docker logs --tail 30 "$VICTIM" >&2 2>&1 || true
        die "victim web server did not become ready on 127.0.0.1:8080"
    fi

    sleep 1
    local c
    for c in "$VICTIM" "$SENSOR" "$DEFENDER" "$ATTACKER"; do
        if [ "$(docker inspect -f '{{.State.Running}}' "$c" 2>/dev/null || echo false)" != "true" ]; then
            echo "--- logs for $c ---" >&2
            docker logs --tail 30 "$c" >&2 2>&1 || true
            die "container $c is not running"
        fi
    done

    echo
    echo "Lab is up:"
    echo "  Vulnerable web : http://127.0.0.1:8080  (inside lab: http://$VICTIM_IP)"
    echo "  Attacker shell : ./lab.sh shell attacker   (or: docker exec -it $ATTACKER bash)"
    echo "  Defender logs  : ./lab.sh logs defender -f"
    echo "  Host logs      : $LOGS/{nginx,app,audit,alerts,attack}"
    echo
    echo "Next: ./lab.sh demo   (or: ./lab.sh attack sqli|brute|revshell)"
}

cmd_down() {
    need_docker
    remove_containers
    docker network rm "$NET" >/dev/null 2>&1 || true
    log "Lab stopped."
}

cmd_reset() {
    cmd_down
    KEEP_LOGS=0 cmd_up
}

cmd_status() {
    need_docker
    echo "== Containers =="
    docker ps -a --filter "name=adlab-" \
        --format 'table {{.Names}}\t{{.Status}}\t{{.Networks}}\t{{.Ports}}'
    echo
    echo "== Network =="
    docker network inspect "$NET" --format '{{.Name}} {{.IPAM.Config}}' 2>/dev/null || echo "(not created)"
    echo
    echo "== Log files =="
    local f
    for f in nginx/access.log nginx/error.log app/app.log audit/audit.log \
             alerts/alerts.jsonl attack/revshell_session.log; do
        if [ -f "$LOGS/$f" ]; then
            printf '  %-32s %s lines\n' "$f" "$(wc -l < "$LOGS/$f")"
        fi
    done
    echo
    echo "== Alert summary =="
    summarize_alerts
}

cmd_attack() {
    need_docker
    local kind="${1:-all}"
    local script
    case "$kind" in
        sqli) script="sqli.sh" ;;
        brute|bruteforce) script="bruteforce.sh" ;;
        revshell|reverse|reverse_shell) script="reverse_shell.sh" ;;
        all) script="run_all.sh" ;;
        *) die "unknown attack '$kind' (use: sqli | brute | revshell | all)" ;;
    esac
    if [ "$(docker inspect -f '{{.State.Running}}' "$ATTACKER" 2>/dev/null || echo false)" != "true" ]; then
        die "attacker container is not running; run ./lab.sh up first"
    fi
    docker exec "$ATTACKER" "/attacks/$script"
}

cmd_demo() {
    cmd_attack all
    log "Waiting for defender to process events..."
    sleep 2
    echo
    echo "================ ALERTS ================"
    summarize_alerts
    echo "========================================"
}

cmd_logs() {
    need_docker
    local svc="${1:-defender}"
    shift || true
    docker logs --tail 100 "$@" "adlab-$svc"
}

cmd_shell() {
    need_docker
    local svc="${1:-attacker}"
    docker exec -it "adlab-$svc" "${2:-sh}"
}

if [ "$#" -eq 0 ]; then
    usage
    exit 0
fi

cmd="$1"
shift
case "$cmd" in
    up) cmd_up ;;
    down) cmd_down ;;
    reset) cmd_reset ;;
    status) cmd_status ;;
    alerts) need_docker; summarize_alerts ;;
    logs) cmd_logs "$@" ;;
    attack) cmd_attack "$@" ;;
    demo) cmd_demo ;;
    shell) cmd_shell "$@" ;;
    help|-h|--help) usage ;;
    *) echo "Unknown command: $cmd" >&2; echo; usage; exit 1 ;;
esac
