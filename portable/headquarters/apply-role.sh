#!/bin/sh
# Apply only inside a dedicated, console-prepared HQ guest.
set -eu
cd "$(dirname "$0")"
role=${1:-}
case "$role" in naming-time|test-target) ;; *) echo "Use naming-time or test-target"; exit 2;; esac
[ "$(id -u)" -eq 0 ] || { echo "Run inside the dedicated guest as root"; exit 2; }
address=$(awk '/addresses:/ {gsub(/[][]/,"",$2);print $2}' "$role-netplan.yaml")
ip -4 -o addr show | awk '{print $4}' | grep -Fxq "$address" || { echo "Configure and verify guest address $address first"; exit 1; }
echo "Apply $role configuration on $(hostname) ($address). Existing role configs are saved locally."
printf 'Type the role name to continue: '
read -r approval
[ "$approval" = "$role" ] || exit 1
backup=$(mktemp -d /root/rdc-hq-config.XXXXXX)
echo "Previous files: $backup"
if [ "$role" = naming-time ]; then
    command -v unbound-checkconf >/dev/null
    command -v chronyd >/dev/null
    unbound-checkconf "$PWD/unbound.conf"
    candidate=$(mktemp /etc/chrony/rdc-check.XXXXXX.conf)
    install -m 644 chrony.conf "$candidate"
    chronyd -p -f "$candidate" >/dev/null
    rm -f "$candidate"
    cp -p /etc/unbound/unbound.conf "$backup/unbound.conf"
    cp -p /etc/chrony/chrony.conf "$backup/chrony.conf"
    install -m 644 unbound.conf /etc/unbound/unbound.conf
    install -m 644 chrony.conf /etc/chrony/chrony.conf
    systemctl enable unbound chrony
    systemctl restart unbound chrony
    chronyc tracking
else
    test -s /etc/rdc-hq/fullchain.pem
    test -s /etc/rdc-hq/privkey.pem
    command -v nginx >/dev/null
    chmod 600 /etc/rdc-hq/privkey.pem
    dest=/etc/nginx/sites-enabled/rdc-hq.conf
    if [ -e "$dest" ]; then cp -pL "$dest" "$backup/previous.conf"; fi
    if [ -e /etc/nginx/sites-enabled/default ]; then mv /etc/nginx/sites-enabled/default "$backup/default"; fi
    install -m 644 nginx.conf "$dest"
    if ! nginx -t; then
        rm -f "$dest"
        if [ -f "$backup/previous.conf" ]; then cp "$backup/previous.conf" "$dest"; fi
        if [ -L "$backup/default" ] || [ -e "$backup/default" ]; then mv "$backup/default" /etc/nginx/sites-enabled/default; fi
        exit 1
    fi
    systemctl enable --now nginx
    systemctl reload nginx
fi
echo "Local role configured. Continue with the staff-device check in START-HERE.md."
