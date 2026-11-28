#!/usr/bin/env bash
# Linux Server Edge agent installer.
#
# The portal made this script for one server. Its token works once, and only until it
# expires (15 minutes to 24 hours, picked in the portal). A copy found later is useless.
# It installs WireGuard, nftables and salt-minion, makes this box's own keys (the
# private keys never leave it), registers with the portal and brings the tunnel up.
# After that, Salt applies the firewall policy and routes you set in the portal.
set -euo pipefail

PORTAL=__PORTAL__
TOKEN=__TOKEN__
SERVER_NAME=__NAME__
MINION_ID=__MINION__
HUB_IP=__HUB_IP__
SALT_VERSION=__SALT_VERSION__
IFACE=lse0

say() { printf '\033[1;36m[lse]\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m[lse] %s\033[0m\n' "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "Run me with sudo (curl ... | sudo bash)."
. /etc/os-release
[ "${ID:-}" = ubuntu ] || die "This agent is for Ubuntu (this box says ${ID:-unknown})."
case "${VERSION_ID:-}" in
  20.04|22.04|24.04|2[4-9].*|[3-9][0-9].*) ;;
  *) die "Ubuntu 20.04 or newer, please (this is ${VERSION_ID:-unknown})." ;;
esac
if [ -e /etc/lse/agent.json ] && [ "${LSE_FORCE:-}" != 1 ]; then
  die "This box is already enrolled. Run 'sudo lse-agent uninstall' first, or LSE_FORCE=1 to re-enroll."
fi

say "Enrolling ${SERVER_NAME} as ${MINION_ID}"
export DEBIAN_FRONTEND=noninteractive
say "Updating the box first (apt full-upgrade). Old packages are how boxes die young."
apt-get update -qq
apt-get -y -qq -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold full-upgrade >/dev/null
say "Installing WireGuard, nftables, unattended-upgrades and friends"
apt-get install -y -qq wireguard-tools nftables curl ca-certificates python3 iproute2 iputils-ping \
  unattended-upgrades openssh-server picocom >/dev/null
# Security updates from now on, every day, by themselves.
printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' \
  > /etc/apt/apt.conf.d/20auto-upgrades

say "Adding the Salt Project repository (salt-minion ${SALT_VERSION})"
install -d -m 755 /etc/apt/keyrings
curl -fsSL https://packages.broadcom.com/artifactory/api/security/keypair/SaltProjectKey/public \
  -o /etc/apt/keyrings/salt-archive-keyring.pgp
curl -fsSL https://github.com/saltstack/salt-install-guide/releases/latest/download/salt.sources \
  -o /etc/apt/sources.list.d/salt.sources
printf 'Package: salt-*\nPin: version %s.*\nPin-Priority: 1001\n' "$SALT_VERSION" > /etc/apt/preferences.d/salt-pin-1001
apt-get update -qq
apt-get install -y -qq salt-minion >/dev/null

say "Configuring salt-minion (it only ever talks to the hub, over the tunnel)"
install -d -m 755 /etc/salt/minion.d
cat > /etc/salt/minion.d/lse.conf <<EOF
# Managed by Linux Server Edge. The master is the hub's tunnel address.
id: ${MINION_ID}
master: ${HUB_IP}
acceptance_wait_time: 10
acceptance_wait_time_max: 60
startup_states: highstate
schedule:
  lse_highstate:
    function: state.highstate
    minutes: 30
    splay: 300
EOF
echo "${MINION_ID}" > /etc/salt/minion_id
systemctl enable salt-minion >/dev/null 2>&1 || true
systemctl restart salt-minion
for _ in $(seq 1 30); do [ -s /etc/salt/pki/minion/minion.pub ] && break; sleep 1; done
[ -s /etc/salt/pki/minion/minion.pub ] || die "salt-minion didn't make its key. See: journalctl -u salt-minion"

say "Making this box's WireGuard key"
install -d -m 700 /etc/wireguard
if [ ! -s /etc/wireguard/${IFACE}.key ]; then
  (umask 077; wg genkey > /etc/wireguard/${IFACE}.key)
fi

say "Registering with ${PORTAL}"
install -d -m 700 /etc/lse
PORTAL="$PORTAL" TOKEN="$TOKEN" IFACE="$IFACE" python3 - <<'PY'
import json, os, socket, subprocess, sys, urllib.request, urllib.error
iface = os.environ["IFACE"]
priv = open(f"/etc/wireguard/{iface}.key").read().strip()
pub = subprocess.run(["wg", "pubkey"], input=priv, capture_output=True, text=True, check=True).stdout.strip()
release = ""
for line in open("/etc/os-release"):
    if line.startswith("PRETTY_NAME="):
        release = line.split("=", 1)[1].strip().strip('"')
body = json.dumps({"token": os.environ["TOKEN"], "hostname": socket.gethostname(), "os_release": release,
                   "wg_pubkey": pub, "salt_pubkey": open("/etc/salt/pki/minion/minion.pub").read(),
                   "ssh_hostkey": open("/etc/ssh/ssh_host_ed25519_key.pub").read().strip()
                   if os.path.exists("/etc/ssh/ssh_host_ed25519_key.pub") else ""}).encode()
req = urllib.request.Request(os.environ["PORTAL"] + "/agent/register", body, {"Content-Type": "application/json"})
try:
    with urllib.request.urlopen(req, timeout=30) as resp:
        cfg = json.load(resp)
except urllib.error.HTTPError as exc:
    try:
        reason = json.load(exc).get("error", "")
    except ValueError:
        reason = ""
    sys.exit(f"[lse] The portal said no ({exc.code}): {reason}")
conf = f"""# Managed by Linux Server Edge. Salt keeps this file up to date.
[Interface]
PrivateKey = {priv}
Address = {cfg['tunnel_ip']}/32
# Routes are set by lse-net (Salt), not by wg-quick, so a bad policy can be rolled back.
Table = off
PostUp = ip route replace {cfg['tunnel_net']} dev %i

[Peer]
PublicKey = {cfg['hub_pubkey']}
Endpoint = {cfg['endpoint']}
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = {cfg['keepalive']}
"""
fd = os.open(f"/etc/wireguard/{iface}.conf", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w") as fh:
    fh.write(conf)
agent = {"portal": os.environ["PORTAL"], "server_id": cfg["server_id"], "minion_id": cfg["minion_id"],
         "tunnel_ip": cfg["tunnel_ip"], "hub_ip": cfg["hub_ip"], "secret": cfg["agent_secret"]}
fd = os.open("/etc/lse/agent.json", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w") as fh:
    json.dump(agent, fh, indent=1)
print(f"[lse] Registered: tunnel address {cfg['tunnel_ip']}, hub {cfg['endpoint']}")
PY

say "Installing lse-agent (status, check-in, uninstall)"
cat > /usr/local/sbin/lse-agent <<'AGENT'
#!/usr/bin/env bash
# Linux Server Edge agent helper: status | checkin | uninstall
set -euo pipefail
cmd="${1:-status}"
case "$cmd" in
  status)
    wg show lse0 2>/dev/null || echo "lse0 is down"
    ping -c1 -W2 "$(python3 -c 'import json;print(json.load(open("/etc/lse/agent.json"))["hub_ip"])')" >/dev/null \
      && echo "hub: reachable" || echo "hub: NOT reachable"
    systemctl is-active salt-minion >/dev/null && echo "salt-minion: running" || echo "salt-minion: stopped" ;;
  checkin)
    python3 - <<'PY'
import json, urllib.request
a = json.load(open("/etc/lse/agent.json"))
release = next((l.split("=", 1)[1].strip().strip('"') for l in open("/etc/os-release") if l.startswith("PRETTY_NAME=")), "")
req = urllib.request.Request(a["portal"] + "/agent/checkin", json.dumps({"os_release": release}).encode(),
                             {"Content-Type": "application/json", "X-LSE-Server": str(a["server_id"]),
                              "X-LSE-Secret": a["secret"]})
urllib.request.urlopen(req, timeout=20).read()
PY
    ;;
  uninstall)
    [ "$(id -u)" = 0 ] || { echo "Run with sudo." >&2; exit 1; }
    systemctl disable --now lse-checkin.timer wg-quick@lse0 salt-minion lse-net 2>/dev/null || true
    ip link del lse1 2>/dev/null || true
    nft delete table inet lse 2>/dev/null || true
    nft delete table ip lse_nat 2>/dev/null || true
    rm -f /etc/wireguard/lse0.conf /etc/wireguard/lse0.key /etc/salt/minion.d/lse.conf /etc/salt/minion_id
    rm -rf /etc/lse /var/lib/lse /etc/salt/pki/minion
    rm -f /etc/systemd/system/lse-checkin.* /etc/systemd/system/lse-net.service /usr/local/sbin/lse-net
    systemctl daemon-reload
    echo "Agent removed. salt-minion is still installed (apt remove salt-minion if you want it gone)."
    rm -f /usr/local/sbin/lse-agent ;;
  *) echo "usage: lse-agent status|checkin|uninstall" >&2; exit 2 ;;
esac
AGENT
chmod 755 /usr/local/sbin/lse-agent
cat > /etc/systemd/system/lse-checkin.service <<'EOF'
[Unit]
Description=Linux Server Edge check-in
After=network-online.target
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/lse-agent checkin
EOF
cat > /etc/systemd/system/lse-checkin.timer <<'EOF'
[Unit]
Description=Linux Server Edge check-in every 5 minutes
[Timer]
OnBootSec=1min
OnUnitActiveSec=5min
RandomizedDelaySec=30
[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload
systemctl enable --now lse-checkin.timer >/dev/null

say "Bringing the tunnel up"
systemctl enable --now wg-quick@${IFACE} >/dev/null
for _ in $(seq 1 20); do ping -c1 -W2 "$HUB_IP" >/dev/null 2>&1 && break; sleep 1; done
if ping -c1 -W2 "$HUB_IP" >/dev/null 2>&1; then
  say "Hub ${HUB_IP} answers. Salt applies this server's policy in a minute or two."
else
  say "The tunnel is up but the hub doesn't answer yet. Check UDP to the hub endpoint and 'sudo lse-agent status'."
fi
systemctl restart salt-minion
if [ -f /var/run/reboot-required ]; then
  say "The upgrade wants a reboot. The tunnel comes back by itself afterwards (sudo reboot when it suits you)."
fi
say "Done. Welcome to the hive, ${SERVER_NAME}."
