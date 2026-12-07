#!/usr/bin/env bash
# Disposable Ubuntu CI only. Each namespace has loopback and local veths only.
set -euo pipefail
tmp=$(mktemp -d)
chmod 755 "$tmp"
cleanup() {
  for n in staff gw services admin; do
    ip netns pids "rdc-$n" 2>/dev/null | xargs -r kill || true
    ip netns del "rdc-$n" 2>/dev/null || true
  done
  rm -rf /etc/netns/rdc-staff "$tmp"
}
for n in staff gw services admin; do
  [[ ! -e /run/netns/rdc-$n && ! -e /etc/netns/rdc-$n ]] || exit 1
done
trap cleanup EXIT
for n in staff gw services admin; do
  ip netns add "rdc-$n"
  ip -n "rdc-$n" link set lo up
done
link() {
  ip link add "rdc-$1" type veth peer name "rdc-$2"
  ip link set "rdc-$1" netns "rdc-$1"
  ip link set "rdc-$2" netns rdc-gw
  ip -n "rdc-$1" addr add "$3" dev "rdc-$1"
  ip -n rdc-gw addr add "$4" dev "rdc-$2"
  ip -n "rdc-$1" link set "rdc-$1" up
  ip -n rdc-gw link set "rdc-$2" up
  ip -n "rdc-$1" route add default via "${4%/*}"
}
link staff lan 10.76.10.100/24 10.76.10.1/24
link services svc 10.76.11.10/24 10.76.11.1/24
ip -n rdc-services addr add 10.76.11.20/24 dev rdc-services
link admin mgmt 192.168.50.2/24 192.168.50.1/24
ip netns exec rdc-gw sysctl -qw net.ipv4.ip_forward=1
ip netns exec rdc-gw nft -f - <<'NFT'
table inet hq {
 chain forward {
  type filter hook forward priority 0; policy drop;
  ct state established,related accept
  iifname "rdc-lan" ip daddr 10.76.11.10 udp dport {53,123} accept
  iifname "rdc-lan" ip daddr 10.76.11.10 tcp dport 53 accept
  iifname "rdc-lan" ip daddr 10.76.11.20 tcp dport 443 accept
 }
}
NFT
PYTHONPATH=scripts:tests python3 - "$tmp" <<'PY'
import sys
from pathlib import Path
from test_connectivity_provision import setup
from connectivity_hq import render
_, plan, config = setup()
assert plan['answers']['private_network']=='10.76.0.0/16'
for name, data in render(plan,config,'hq.agency.example','vmbr4').items():
    (Path(sys.argv[1])/name).write_text(data)
PY
# A disposable CA exercises TLS validation inside CI only. Production uses a public chain.
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=HQ-test-CA -keyout "$tmp/ca.key" -out "$tmp/ca.pem" 2>/dev/null
openssl req -new -newkey rsa:2048 -nodes -subj /CN=hq.agency.example -keyout "$tmp/privkey.pem" -out "$tmp/test.csr" 2>/dev/null
echo 'subjectAltName=DNS:hq.agency.example' > "$tmp/ext"
openssl x509 -req -in "$tmp/test.csr" -CA "$tmp/ca.pem" -CAkey "$tmp/ca.key" -CAcreateserial -days 1 -extfile "$tmp/ext" -out "$tmp/fullchain.pem"
mkdir -p /etc/netns/rdc-staff
echo 'nameserver 10.76.11.10' > /etc/netns/rdc-staff/resolv.conf
sed -i "s|/etc/rdc-hq/|$tmp/|g" "$tmp/nginx.conf"
echo "events {} http { include $tmp/nginx.conf; }" > "$tmp/nginx-main.conf"
ip netns exec rdc-admin python3 -m http.server 8006 --bind 192.168.50.2 >"$tmp/admin.log" 2>&1 &
install -m 644 "$tmp/unbound.conf" /etc/unbound/rdc-hq-ci.conf
install -m 644 "$tmp/chrony.conf" /etc/chrony/rdc-hq-ci.conf
ip netns exec rdc-services unbound -d -c /etc/unbound/rdc-hq-ci.conf &
ip netns exec rdc-services chronyd -x -d -f /etc/chrony/rdc-hq-ci.conf &
ip netns exec rdc-services nginx -c "$tmp/nginx-main.conf" -g 'daemon off;' &
for i in {1..15}; do
  if ip netns exec rdc-admin curl -fsS http://192.168.50.2:8006/ >/dev/null &&
    ip netns exec rdc-staff env SSL_CERT_FILE="$tmp/ca.pem" python3 "$tmp/staff-check.py" --uplink-disconnected; then exit 0; fi
  sleep 1
done
exit 1
