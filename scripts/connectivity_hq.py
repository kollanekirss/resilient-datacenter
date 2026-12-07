"""Render a site-specific local headquarters kit from the saved connectivity plan."""
import ipaddress
import json
import re
import tempfile
from pathlib import Path

from connectivity_plan import validate
from connectivity_state import load, NAME
from portable_plan import domain, require
from portable_state import lock
from connectivity_operations import saved_settings


def render(plan, config, hostname, bridge):
    validate(plan)
    require(domain(hostname) and len(hostname) < 230, 'Enter a DNS hostname under your institution-owned public domain.')
    answers = plan['answers']
    require(re.fullmatch(r'[a-zA-Z][a-zA-Z0-9_-]{0,14}', bridge) and
            bridge not in {v for k, v in answers.items() if k.endswith('_bridge')},
            'Use a distinct dedicated staff bridge.')
    network = ipaddress.ip_network(answers['private_network'])
    require(ipaddress.ip_address(config['management_address']) not in network,
            'Reserved HQ addresses overlap the management address.')
    staff, services = list(network.subnets(new_prefix=24))[10:12]
    dns, target = str(services[10]), str(services[20])
    roles = {vm['role']: vm['id'] for vm in config['vms']}
    site = answers['site']
    settings = dict(hostname=hostname, dns=dns, target=target, staff=str(staff),
                    management=config['management_address'], site=site)
    files = {'site.json': json.dumps(settings, indent=2),
             'staff-check.py': (Path(__file__).resolve().parents[1]/'portable/headquarters/staff-check.py').read_text()}
    files['field-check.py'] = (Path(__file__).resolve().parents[1]/'portable/headquarters/field-check.py').read_text()
    files['apply-role.sh'] = (Path(__file__).resolve().parents[1]/'portable/headquarters/apply-role.sh').read_text()
    files['unbound.conf'] = f'''server:
    interface: {dns}
    access-control: 0.0.0.0/0 refuse
    access-control: {staff} allow
    access-control: {services} allow
    local-zone: "." refuse
    local-zone: "{hostname}." redirect
    local-data: "{hostname}. 30 IN A {target}"
'''
    files['chrony.conf'] = f'''bindaddress {dns}
allow {staff}
allow {services}
local stratum 10
driftfile /var/lib/chrony/chrony.drift
'''
    files['nginx.conf'] = f'''server {{
    listen {target}:443 ssl;
    server_name {hostname};
    ssl_certificate /etc/rdc-hq/fullchain.pem;
    ssl_certificate_key /etc/rdc-hq/privkey.pem;
    default_type text/plain;
    location = / {{ return 200 "{site} headquarters online\\n"; }}
    location ~ "^/health/([0-9a-f]{{16}})$" {{ return 200 "{site} $1\\n"; }}
    location / {{ return 404; }}
}}
'''
    for role, address in [('naming-time', dns), ('test-target', target)]:
        files[role+'-netplan.yaml'] = f'''network:
  version: 2
  ethernets:
    REPLACE_WITH_CONSOLE_INTERFACE:
      dhcp4: false
      dhcp6: false
      accept-ra: false
      addresses: [{address}/24]
      routes:
        - to: {staff}
          via: {services[1]}
'''
    files['START-HERE.md'] = f'''# {site} local headquarters

Prepared for plan {plan['revision']}, node {answers['node']}. Each numbered step ends with a check. Stop if it fails.

1. From an independent administrator device verify Proxmox at {config['management_address']}:8006 with the edge stopped. Confirm that {staff} and {services} do not overlap any local network. Prepare an isolated staff switch/AP on bridge {bridge} with no Proxmox host address, IPv6 autoconfiguration, upstream router or second DHCP server. Verify management still works.
2. On the console install Ubuntu Server 24.04 amd64 on naming-time VM {roles['naming-time']} and test-target VM {roles['test-target']} using verified institution-approved media. For the live installer provide at least 3 GiB RAM to each and at least 16 GiB disk before installation. Use only its own blank disk. During preparation install unbound and chrony on naming-time, nginx on test-target. Provide packages from staged media or a temporary maintenance connection and remove that connection afterwards. Check console login and package versions. Prepare a valid publicly trusted certificate for {hostname}, with full chain and matching private key, before the exercise. Check its validity on the actual staff devices.
3. At the OPNsense console for VM {roles['opnsense']}, identify interfaces by Proxmox MAC. Add a fifth VirtIO NIC for {bridge}, initially disconnected. Assign services ({answers['services_bridge']}) {services[1]}/24 and staff ({bridge}) {staff[1]}/24. Leave WAN and partner disconnected. Preserve independent management. On the staff interface enable IPv4 DHCP {staff[100]}–{staff[199]}, router {staff[1]}, DNS and NTP {dns}. Disable IPv6 router advertisements, DHCPv6 and forwarding on these LANs for this IPv4 profile. Remove broad LAN/floating pass rules and check automatic anti-lockout access applies only to the independent administration network. In the staff interface rules allow DHCP to the local DHCP server, TCP/UDP 53 and UDP 123 to {dns}, and TCP 443 to {target}. Deny and log other staff traffic including access to the firewall and management. Allow replies through state tracking. Check rule order and clear stale staff states before attaching staff. Keep WAN disconnected throughout activation.
4. Connect the two Linux guests only to {answers['services_bridge']}. From their consoles replace the interface placeholder in the matching Netplan file with the observed name. Disable conflicting DHCP/cloud-init network configuration. Install the file as mode 0600 under /etc/netplan/, use netplan try, and verify addresses and return routes to {staff}. Connect OPNsense's services and staff NICs only after policy review. Confirm the independent administrator can still open Proxmox.
5. Copy this kit to the dedicated naming-time guest and run sudo sh apply-role.sh naming-time after preparing the clock. For manual application, replace /etc/unbound/unbound.conf and /etc/chrony/chrony.conf with the supplied files on the dedicated guest. Set its clock from a trusted source before isolation. Run unbound-checkconf and chronyd -p, then systemctl enable --now unbound chrony and systemctl restart unbound chrony. Verify with chronyc tracking and a DNS query to {dns}. Disconnected time tracks the server clock; its accuracy depends on preparation and drift.
6. On test-target place the prepared fullchain.pem and root-only privkey.pem in /etc/rdc-hq/. Run sudo sh apply-role.sh test-target from the copied kit. For manual application, install nginx.conf as /etc/nginx/sites-enabled/rdc-hq.conf and disable the packaged default site. Run nginx -t, then systemctl enable --now nginx and systemctl reload nginx. Verify the HTTPS listener on {target}. The target answers a fresh per-request challenge.
7. Physically unplug the HQ WAN. Disable mobile data, secondary Wi-Fi and VPN on the staff device. Rejoin the staff LAN, renew DHCP, and verify the assigned DNS is {dns}. Open https://{hostname}/ with ordinary certificate validation. On a staff computer with Python 3 copy staff-check.py and site.json together and run python3 staff-check.py --uplink-disconnected. Save its JSON output and separately record who observed the physical disconnection. From the independent admin device check Proxmox is still reachable at the same time. Repeat after rebooting DNS and the test VM with WAN still unplugged. A generated kit alone provides no live acceptance evidence.
'''
    return files


def menu(folder, plan, input_fn, output_fn):
    host = input_fn('Institution-owned test hostname covered by your prepared certificate: ').strip().lower()
    bridge = input_fn('Dedicated staff bridge name (separate from all four planned bridges): ').strip()
    folder = Path(folder)
    with lock(folder):
        require(load(folder/NAME) == plan, 'Reopen the current plan.')
        config = saved_settings(folder, plan)
        require(config is not None, 'Complete the host check and save VM settings first.')
        files = render(plan, config, host, bridge)
        output_fn(files['site.json'])
        output_fn('Prepare local HQ configuration and console instructions. No remote changes. Next: install and check each role using START-HERE.md.')
        if input_fn('Type PREPARE to write the local kit: ').strip() != 'PREPARE':
            return
        dest = folder/'headquarters'
        require(not dest.exists() and not dest.is_symlink(), 'Existing HQ kit retained. Inspect it before changing the site plan.')
        with tempfile.TemporaryDirectory(dir=folder) as temp:
            stage = Path(temp)/'kit'
            stage.mkdir(mode=0o700)
            for name, content in files.items():
                (stage/name).write_text(content)
            stage.rename(dest)
        output_fn(f'Kit prepared at {dest}. Open START-HERE.md. Live activation and staff checks are pending.')
