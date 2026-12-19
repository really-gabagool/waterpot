#!/usr/bin/env bash
# =============================================================================
# WATERPOT automated deployment (Ubuntu 22.04/24.04, Debian 12)
#
#   sudo ./deploy.sh install [options]     fresh VPS -> running honeypot
#   sudo ./deploy.sh status                containers, firewall, self-test
#   sudo ./deploy.sh update                rebuild + restart after code/config edits
#   sudo ./deploy.sh uninstall             stop and remove (keeps logs/ and data/)
#
# install options:
#   --admin-ip IP[,IP]   who may reach the admin SSH port (default: the IP you
#                        are connected from right now). Tailscale: 100.64.0.0/10
#   --ssh-port N         new admin SSH port (default 52222)
#   --sensor-name NAME   sensor id written into every log line (default: hostname)
#   --utility "NAME"     fictional utility name (default: random fictional name)
#   --skip-ssh-move      admin SSH is already off port 22 (e.g. Tailscale-only)
#   --no-ufw             don't touch the host firewall for the admin port
#   --new-persona        regenerate the station identity even if one exists
#   --yes                don't ask questions (the SSH lockout check still runs)
#
# Port 22 is handed to Cowrie, so your real SSH has to move. The script adds
# the new port next to 22, then WAITS until it sees you log in on the new port
# from a second terminal. If that doesn't happen within 10 minutes, everything
# is rolled back automatically, so you can't lock yourself out.
# =============================================================================
set -Eeuo pipefail

INSTALL_DIR=/opt/waterpot
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SSH_DROPIN=/etc/ssh/sshd_config.d/00-waterpot.conf
ROLLBACK_UNIT=waterpot-ssh-rollback
STATE_FILE=/etc/waterpot.deploy

ADMIN_IP="" SSH_PORT=52222 SENSOR_NAME="" UTILITY="" SKIP_SSH=0 NO_UFW=0 NEW_PERSONA=0 YES=0

c_ok=$'\e[32m' c_warn=$'\e[33m' c_err=$'\e[31m' c_b=$'\e[1m' c_0=$'\e[0m'
step() { printf '\n%s==> %s%s\n' "$c_b" "$*" "$c_0"; }
ok()   { printf '%s  ok%s  %s\n' "$c_ok" "$c_0" "$*"; }
warn() { printf '%s  !!%s  %s\n' "$c_warn" "$c_0" "$*"; }
die()  { printf '%s  xx  %s%s\n' "$c_err" "$*" "$c_0" >&2; exit 1; }
trap 'die "failed at line $LINENO: $BASH_COMMAND"' ERR

confirm() {
  [ "$YES" = 1 ] && return 0
  local a; read -r -p "  $1 [y/N] " a; [[ "$a" =~ ^[Yy] ]]
}

need_root() { [ "$(id -u)" = 0 ] || die "run as root: sudo $0 <command>"; }

ssh_unit() {
  if systemctl list-unit-files ssh.service >/dev/null 2>&1 && systemctl cat ssh.service >/dev/null 2>&1; then
    echo ssh; else echo sshd; fi
}

# Ubuntu 22.10+: ssh.socket (owned by systemd, PID 1) can hold :22 from a
# generator config built at the last daemon-reload, whatever sshd_config says.
release_ssh_socket() {
  if systemctl list-unit-files ssh.socket >/dev/null 2>&1 &&
     { systemctl is-enabled ssh.socket >/dev/null 2>&1 || systemctl is-active ssh.socket >/dev/null 2>&1; }; then
    [ -f /etc/waterpot.ssh-socket-was-enabled ] || touch /etc/waterpot.ssh-socket-was-enabled
    systemctl disable --now ssh.socket >/dev/null 2>&1 || true
  fi
  rm -f /etc/systemd/system/ssh.service.d/00-socket.conf
  systemctl daemon-reload
  systemctl enable ssh.service >/dev/null 2>&1 || true
}

port_owner() { ss -Hltnp "sport = :$1" 2>/dev/null | grep -o 'users:(([^)]*' | head -1 | sed 's/users:((//'; }

listening() { ss -Hltn "sport = :$1" 2>/dev/null | grep -q LISTEN; }

public_ip() { ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}'; }

# --------------------------------------------------------------------- checks
preflight() {
  step "Preflight"
  command -v ss >/dev/null || { apt-get update -qq && apt-get install -y -qq iproute2 >/dev/null; }
  . /etc/os-release
  case "$ID" in ubuntu|debian) ok "$PRETTY_NAME" ;; *) die "unsupported OS: $PRETTY_NAME (Ubuntu/Debian only)";; esac
  local mem; mem=$(awk '/MemTotal/{print int($2/1024)}' /proc/meminfo)
  [ "$mem" -ge 3000 ] && ok "${mem} MB RAM" || warn "${mem} MB RAM - 4 GB recommended (Zeek is the big one)"
  local disk; disk=$(df -Pm / | awk 'NR==2{print $4}')
  [ "$disk" -ge 15000 ] && ok "${disk} MB free disk" || warn "${disk} MB free - pcap ring + logs want ~15 GB+"

  if [ -z "$ADMIN_IP" ]; then
    ADMIN_IP="${SSH_CLIENT:-}"; ADMIN_IP="${ADMIN_IP%% *}"
    # sudo clears SSH_CLIENT; fall back to the login record of this terminal
    [ -n "$ADMIN_IP" ] || ADMIN_IP="$(who -m 2>/dev/null | sed -n 's/.*(\([0-9a-fA-F.:]*\)).*/\1/p')"
    if [ -z "$ADMIN_IP" ]; then  # exactly one SSH client connected? use it
      local peers; peers=$(ss -Htn state established '( sport = :22 )' 2>/dev/null | awk '{print $4}' | sed 's/:[0-9]*$//; s/^\[//; s/\]$//' | sort -u)
      [ "$(echo "$peers" | grep -c .)" = 1 ] && ADMIN_IP="$peers"
    fi
    [ -n "$ADMIN_IP" ] || die "couldn't detect your IP; pass --admin-ip"
    warn "admin access will be limited to ${ADMIN_IP} (the IP you're connected from)."
    warn "if your home IP changes you'll need the provider console. Consider --admin-ip with a range or Tailscale."
  fi
  ok "admin source: $ADMIN_IP"
  [ -n "$SENSOR_NAME" ] || SENSOR_NAME="$(hostname -s)"
  ok "sensor name: $SENSOR_NAME"
  [[ "$SSH_PORT" =~ ^[0-9]+$ ]] && [ "$SSH_PORT" -ge 1024 ] && [ "$SSH_PORT" -le 65535 ] || die "bad --ssh-port"
  if [ "$SKIP_SSH" = 1 ]; then
    local real; real=$(mkdir -p /run/sshd; sshd -T 2>/dev/null | awk '$1=="port" && $2!=22 {print $2; exit}')
    [ -n "$real" ] && SSH_PORT="$real"
    if ss -Hltnp 'sport = :22' 2>/dev/null | grep -q sshd; then
      die "--skip-ssh-move given but sshd still listens on 22 (Cowrie needs it)"
    fi
    ok "admin SSH stays on ${SSH_PORT}"
  fi
  for p in 80 443 502 5900 20256 44818 23; do
    if listening "$p"; then die "port $p is already in use on the host: $(ss -Hltnp "sport = :$p" | head -1)"; fi
  done
  ok "honeypot ports free"
}

# ------------------------------------------------------------------- packages
install_packages() {
  step "Packages"
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq ca-certificates curl python3 rsync iproute2 ufw jq >/dev/null
  ok "base packages"
  if ! command -v docker >/dev/null || ! docker compose version >/dev/null 2>&1; then
    . /etc/os-release
    install -m 0755 -d /etc/apt/keyrings
    curl -fsSL "https://download.docker.com/linux/${ID}/gpg" -o /etc/apt/keyrings/docker.asc
    chmod a+r /etc/apt/keyrings/docker.asc
    echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/${ID} ${VERSION_CODENAME} stable" \
      > /etc/apt/sources.list.d/docker.list
    apt-get update -qq
    apt-get install -y -qq docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin >/dev/null
    ok "docker installed ($(docker --version | cut -d, -f1))"
  else
    ok "docker present ($(docker --version | cut -d, -f1))"
  fi
  python3 -c 'import tomllib' 2>/dev/null || die "python3 >= 3.11 required (tomllib)"
}

# ------------------------------------------------------------------- files
install_files() {
  step "Files -> $INSTALL_DIR"
  if [ "$SRC_DIR" != "$INSTALL_DIR" ]; then
    mkdir -p "$INSTALL_DIR"
    # never overwrite an existing (personalized) config or logs
    rsync -a --exclude logs/ --exclude data/ --exclude .env --exclude config/site.toml \
      "$SRC_DIR"/ "$INSTALL_DIR"/
    [ -f "$INSTALL_DIR/config/site.toml" ] || cp "$SRC_DIR/config/site.toml" "$INSTALL_DIR/config/site.toml"
    ok "copied"
  else
    ok "already running from $INSTALL_DIR"
  fi
  chmod +x "$INSTALL_DIR"/deploy.sh "$INSTALL_DIR"/host/*.sh "$INSTALL_DIR"/tools/*.py "$INSTALL_DIR"/sensor/zeek/*.sh
}

persona() {
  step "Station persona"
  local args=("$INSTALL_DIR/config/site.toml" --sensor-name "$SENSOR_NAME")
  [ -n "$UTILITY" ] && args+=(--utility "$UTILITY")
  [ "$NEW_PERSONA" = 1 ] && args+=(--force)
  python3 "$INSTALL_DIR/tools/persona.py" "${args[@]}" | sed 's/^/  /'
}

# ------------------------------------------------------------------- admin ssh
ssh_rollback_script() {
  cat > /usr/local/sbin/waterpot-ssh-rollback <<EOF
#!/bin/sh
# Restores the original SSH configuration (installed by WATERPOT deploy.sh)
rm -f $SSH_DROPIN
[ -f /etc/ssh/sshd_config.waterpot.bak ] && cp /etc/ssh/sshd_config.waterpot.bak /etc/ssh/sshd_config
if [ -f /etc/waterpot.ssh-socket-was-enabled ]; then
  # sessions survive: ssh.service uses KillMode=process
  systemctl disable --now ssh.service
  systemctl enable --now ssh.socket
  rm -f /etc/waterpot.ssh-socket-was-enabled
else
  systemctl restart $(ssh_unit)
fi
command -v ufw >/dev/null && ufw allow 22/tcp >/dev/null 2>&1 || true
logger -t waterpot "SSH configuration rolled back"
EOF
  chmod 700 /usr/local/sbin/waterpot-ssh-rollback
}

move_ssh() {
  step "Admin SSH -> port $SSH_PORT"
  if [ "$SKIP_SSH" = 1 ]; then ok "skipped (--skip-ssh-move)"; return; fi
  if ! listening 22 && listening "$SSH_PORT"; then ok "already moved"; return; fi
  if ! listening 22; then ok "nothing listening on 22"; return; fi

  local unit; unit=$(ssh_unit)
  [ -f /etc/ssh/sshd_config.waterpot.bak ] || cp /etc/ssh/sshd_config /etc/ssh/sshd_config.waterpot.bak
  ssh_rollback_script

  # Phase 1: listen on 22 AND the new port
  sed -i -E 's/^[[:space:]]*Port[[:space:]]/#waterpot# &/' /etc/ssh/sshd_config
  for f in /etc/ssh/sshd_config.d/*.conf; do
    [ -e "$f" ] && [ "$f" != "$SSH_DROPIN" ] && sed -i -E 's/^[[:space:]]*Port[[:space:]]/#waterpot# &/' "$f"
  done
  printf '# managed by WATERPOT deploy.sh\nPort 22\nPort %s\n' "$SSH_PORT" > "$SSH_DROPIN"
  mkdir -p /run/sshd && chmod 0755 /run/sshd
  sshd -t || { /usr/local/sbin/waterpot-ssh-rollback; die "sshd config test failed - rolled back"; }

  # Ubuntu 22.10+ socket activation ignores Port; switch to the plain service
  release_ssh_socket

  if [ "$NO_UFW" = 0 ]; then
    IFS=',' read -ra ips <<< "$ADMIN_IP"
    for ip in "${ips[@]}"; do ufw allow from "$ip" to any port "$SSH_PORT" proto tcp comment waterpot-admin >/dev/null; done
  fi

  # dead-man switch: auto-rollback in 10 minutes unless we cancel it
  systemctl stop "$ROLLBACK_UNIT.timer" >/dev/null 2>&1 || true
  systemd-run --quiet --unit "$ROLLBACK_UNIT" --on-active=600 /usr/local/sbin/waterpot-ssh-rollback
  systemctl restart "$unit"
  sleep 2
  listening "$SSH_PORT" || { /usr/local/sbin/waterpot-ssh-rollback; systemctl stop "$ROLLBACK_UNIT.timer" || true; die "sshd not listening on $SSH_PORT - rolled back"; }
  ok "sshd now on 22 and $SSH_PORT (auto-rollback armed: 10 min)"

  local ip; ip=$(public_ip)
  cat <<MSG

  ${c_b}Open a SECOND terminal now and log in on the new port:${c_0}

      ssh -p ${SSH_PORT} $(logname 2>/dev/null || echo root)@${ip}

  Keep this session open. I'll continue as soon as I see that login.
  If your provider has a cloud firewall (DigitalOcean, AWS...), allow TCP ${SSH_PORT}
  from your IP there too, or the login will hang.
MSG
  local waited=0 seen="" flt="" ip_
  IFS=',' read -ra ips_ <<< "$ADMIN_IP"
  for ip_ in "${ips_[@]}"; do flt="${flt:+$flt or }dst $ip_"; done
  while [ $waited -lt "${WATERPOT_SSH_WAIT:-570}" ]; do
    seen=$(ss -Htn state established "( sport = :$SSH_PORT ) and ( $flt )" 2>/dev/null | head -1 || true)
    [ -n "$seen" ] && break
    sleep 3; waited=$((waited + 3))
    [ $((waited % 60)) = 0 ] && printf '  ...still waiting (%ss)\n' "$waited"
  done
  if [ -z "$seen" ]; then
    /usr/local/sbin/waterpot-ssh-rollback
    systemctl stop "$ROLLBACK_UNIT.timer" >/dev/null 2>&1 || true
    die "no login seen on port $SSH_PORT - SSH configuration rolled back. Fix the cloud firewall and re-run."
  fi
  ok "login seen on $SSH_PORT: $(echo "$seen" | awk '{print $4}')"

  # Phase 2: drop 22
  printf '# managed by WATERPOT deploy.sh\nPort %s\n' "$SSH_PORT" > "$SSH_DROPIN"
  sshd -t
  release_ssh_socket            # daemon-reload so no generated socket keeps :22
  systemctl restart "$unit"
  sleep 2
  if listening 22; then         # one more pass: whoever still holds 22
    warn "something still on 22 ($(port_owner 22)) - releasing it"
    systemctl stop ssh.socket >/dev/null 2>&1 || true
    # A stale sshd listener (left over from socket activation) isn't the
    # service's main PID, so restarts don't touch it. Stopping a listener
    # never drops open sessions; they're separate processes.
    local main pid
    main=$(systemctl show -p MainPID --value "$unit" 2>/dev/null || echo 0)
    for pid in $(ss -Hltnp 'sport = :22' 2>/dev/null | grep -o '"sshd",pid=[0-9]*' | grep -o '[0-9]*$' | sort -u); do
      if [ "$pid" != "$main" ]; then
        warn "stopping stale sshd listener pid $pid"
        kill -TERM "$pid" 2>/dev/null || true
      fi
    done
    sleep 2
  fi
  systemctl stop "$ROLLBACK_UNIT.timer" >/dev/null 2>&1 || true
  if listening 22; then
    listening "$SSH_PORT" && warn "you are safe: SSH answers on BOTH 22 and ${SSH_PORT}"
    printf '  port 22 owner : %s\n' "$(port_owner 22)"
    printf '  sshd -T ports : %s\n' "$(sshd -T 2>/dev/null | grep -Ei '^(port|listenaddress) ' | tr '\n' ' ')"
    grep -rnEi '^[[:space:]]*(Port|ListenAddress)[[:space:]]' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/ 2>/dev/null | sed 's/^/  config        : /'
    die "port 22 is still taken - send the lines above; re-run install once it's free"
  fi
  ok "port 22 released for Cowrie; auto-rollback disarmed"
}

host_firewall() {
  step "Host firewall (admin port only - honeypot ports are published by Docker)"
  if [ "$NO_UFW" = 1 ]; then ok "skipped (--no-ufw)"; return; fi
  IFS=',' read -ra ips <<< "$ADMIN_IP"
  for ip in "${ips[@]}"; do ufw allow from "$ip" to any port "$SSH_PORT" proto tcp comment waterpot-admin >/dev/null; done
  if ip link show tailscale0 >/dev/null 2>&1; then
    ufw allow in on tailscale0 comment waterpot-tailscale >/dev/null
    ok "tailscale0 detected - allowed"
  fi
  ufw default deny incoming >/dev/null
  ufw default allow outgoing >/dev/null
  ufw delete allow 22/tcp >/dev/null 2>&1 || true
  ufw delete allow OpenSSH >/dev/null 2>&1 || true
  ufw --force enable >/dev/null
  ok "ufw: deny incoming, allow ${SSH_PORT}/tcp from ${ADMIN_IP}"
}

# ------------------------------------------------------------------- docker
docker_config() {
  step "Docker daemon (userland-proxy off -> real source IPs)"
  local want="$INSTALL_DIR/host/daemon.json" cur=/etc/docker/daemon.json
  mkdir -p /etc/docker
  if [ -s "$cur" ]; then
    local merged; merged=$(jq -s '.[1] * .[0] | ."userland-proxy" = false' "$cur" "$want")  # your settings win
    if [ "$merged" != "$(jq . "$cur")" ]; then
      cp "$cur" "$cur.bak.$(date +%s)"
      echo "$merged" > "$cur"
      systemctl restart docker
      ok "merged into existing daemon.json (backup kept)"
    else
      ok "already configured"
    fi
  else
    cp "$want" "$cur"; systemctl restart docker; ok "installed"
  fi
}

dirs_and_env() {
  step "Directories and capture interface"
  cd "$INSTALL_DIR"
  mkdir -p logs/cowrie logs/zeek logs/pcap data/redis data/gateway data/cowrie-dl
  chown 10001:10001 logs; chown -R 10001:10001 data/gateway
  chown -R 999:999 data/redis
  chmod 1777 logs/cowrie data/cowrie-dl          # cowrie image uid varies by version
  chown -R root:root logs/zeek logs/pcap
  chmod 750 logs data
  local iface; iface=$(ip -4 route show default | awk '{print $5; exit}')
  [ -f .env ] || cp .env.example .env
  sed -i "s/^ZEEK_IFACE=.*/ZEEK_IFACE=${iface}/" .env
  sed -i "s/^PCAP_EXCLUDE=.*/PCAP_EXCLUDE=port ${SSH_PORT} or port 41641/" .env
  ok "capture on ${iface}; your admin traffic (port ${SSH_PORT}) excluded from pcap"
}

compose_up() {
  step "Build and start (first build takes a few minutes - Zeek compiles the ICS parsers)"
  cd "$INSTALL_DIR"
  docker compose build --pull 2>&1 | tail -n 3 | sed 's/^/  /'
  docker compose up -d --remove-orphans 2>&1 | sed 's/^/  /'
  ok "stack up"
}

egress_lock() {
  step "Container egress lock-down"
  install -m 0644 "$INSTALL_DIR/host/waterpot-firewall.service" /etc/systemd/system/waterpot-firewall.service
  sed -i "s#/opt/waterpot#${INSTALL_DIR}#" /etc/systemd/system/waterpot-firewall.service
  systemctl daemon-reload
  systemctl enable waterpot-firewall.service >/dev/null 2>&1
  systemctl restart waterpot-firewall.service
  ok "applied (re-applied automatically after reboot / docker restart)"
}

selftest() {
  step "Self-test"
  sleep 5
  local ip; ip=$(public_ip)
  cd "$INSTALL_DIR"
  if python3 tools/selftest.py "$ip" | sed 's/^/  /'; then ok "all services answering on $ip"
  else warn "some checks failed - see above; 'docker compose logs <service>' for details"; fi
  echo "  (this ran from the VPS itself; repeat from another machine for the real view)"
}

summary() {
  local ip; ip=$(public_ip)
  cat > "$STATE_FILE" <<EOF
installed=$(date -u +%FT%TZ)
dir=$INSTALL_DIR
ssh_port=$SSH_PORT
admin_ip=$ADMIN_IP
sensor=$SENSOR_NAME
EOF
  cat <<EOF

${c_b}WATERPOT is live.${c_0}

  admin ssh      ssh -p ${SSH_PORT} $(logname 2>/dev/null || echo root)@${ip}     (only from ${ADMIN_IP})
  logs           ${INSTALL_DIR}/logs/   (JSON per device, cowrie/, zeek/, pcap/)
  quick intel    python3 ${INSTALL_DIR}/tools/summarize.py ${INSTALL_DIR}/logs --hours 24 --exclude ${ADMIN_IP}
  status         sudo ${INSTALL_DIR}/deploy.sh status
  after edits    sudo ${INSTALL_DIR}/deploy.sh update

  Pull logs from your analysis box (don't push from the honeypot):
    rsync -az -e 'ssh -p ${SSH_PORT}' root@${ip}:${INSTALL_DIR}/logs/ ./waterpot-${SENSOR_NAME}/
EOF
}

# ------------------------------------------------------------------- commands
cmd_install() {
  need_root
  preflight
  confirm "Install WATERPOT to ${INSTALL_DIR} and move admin SSH to ${SSH_PORT}?" || die "aborted"
  install_packages
  install_files
  persona
  move_ssh
  host_firewall
  docker_config
  dirs_and_env
  compose_up
  egress_lock
  selftest
  summary
}

cmd_update() {
  need_root
  cd "$INSTALL_DIR"
  [ "$SRC_DIR" != "$INSTALL_DIR" ] && install_files
  python3 tools/persona.py config/site.toml | sed 's/^/  /'   # keeps persona, re-syncs cowrie.env
  docker compose build 2>&1 | tail -n 2
  docker compose up -d --remove-orphans
  systemctl restart waterpot-firewall.service
  selftest
}

cmd_status() {
  need_root
  trap - ERR; set +e          # status reports problems, it doesn't abort on them
  if [ ! -f "$INSTALL_DIR/docker-compose.yml" ]; then
    die "not installed in $INSTALL_DIR - run: sudo ./deploy.sh install"
  fi
  cd "$INSTALL_DIR" || exit 1
  step "Containers"
  if [ -z "$(docker compose ps -q 2>/dev/null)" ]; then
    warn "no containers running - install didn't finish, or the stack is down"
    warn "finish/repair with: sudo $INSTALL_DIR/deploy.sh install   (safe to re-run)"
  else
    docker compose ps --format 'table {{.Service}}\t{{.State}}\t{{.Status}}'
  fi
  step "Egress lock"
  if iptables -S DOCKER-USER 2>/dev/null | grep -q br-waterpot; then ok "active"
  else warn "NOT active (normal until the stack is up; then: systemctl restart waterpot-firewall)"; fi
  step "Admin SSH"
  if [ -f "$STATE_FILE" ]; then grep -E 'ssh_port|admin_ip' "$STATE_FILE" | sed 's/^/  /'
  else warn "install summary not written yet (install didn't reach the end)"; fi
  printf '  sshd listening: %s\n' "$(ss -Hltnp 2>/dev/null | grep '"sshd"' | awk '{print $4}' | tr '\n' ' ')"
  step "Log volume"
  if [ -d logs ]; then du -sh logs/* 2>/dev/null | sed 's/^/  /'; else warn "no logs/ yet"; fi
  step "Persona"; python3 tools/persona.py config/site.toml --show | sed 's/^/  /'
  printf '  cowrie image  : %s\n' "$(docker compose images cowrie --format '{{.Repository}}:{{.Tag}} {{.ID}}' 2>/dev/null | head -1)"
  if [ -n "$(docker compose ps -q 2>/dev/null)" ]; then selftest; fi
}

cmd_uninstall() {
  need_root
  confirm "Stop and remove the WATERPOT containers and firewall unit? (logs/ and data/ are kept)" || die "aborted"
  cd "$INSTALL_DIR" && docker compose down --remove-orphans || true
  systemctl disable --now waterpot-firewall.service >/dev/null 2>&1 || true
  rm -f /etc/systemd/system/waterpot-firewall.service; systemctl daemon-reload
  iptables -S DOCKER-USER 2>/dev/null | grep br-waterpot | sed 's/^-A/-D/' | while read -r r; do eval "iptables $r" || true; done
  ok "removed. Admin SSH stays on its port; to restore port 22 run /usr/local/sbin/waterpot-ssh-rollback"
}

main() {
  local cmd="${1:-}"; shift || true
  while [ $# -gt 0 ]; do
    case "$1" in
      --admin-ip) ADMIN_IP="$2"; shift ;;
      --ssh-port) SSH_PORT="$2"; shift ;;
      --sensor-name) SENSOR_NAME="$2"; shift ;;
      --utility) UTILITY="$2"; shift ;;
      --skip-ssh-move) SKIP_SSH=1 ;;
      --no-ufw) NO_UFW=1 ;;
      --new-persona) NEW_PERSONA=1 ;;
      --yes|-y) YES=1 ;;
      -h|--help) sed -n '2,27p' "$0"; exit 0 ;;
      *) die "unknown option $1 (see --help)" ;;
    esac
    shift
  done
  [ -f "$STATE_FILE" ] && [ "$cmd" != install ] && SSH_PORT=$(sed -n 's/^ssh_port=//p' "$STATE_FILE")
  case "$cmd" in
    install) cmd_install ;;
    update) cmd_update ;;
    status) cmd_status ;;
    uninstall) cmd_uninstall ;;
    *) sed -n '2,27p' "$0"; exit 1 ;;
  esac
}

# allow `source deploy.sh` for testing
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then main "$@"; fi
