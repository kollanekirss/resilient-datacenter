"""Run on the staff network after isolating its uplink; Python standard library only."""
import http.client
import ipaddress
import json
import secrets
import socket
import ssl
import struct
import sys
import time
from pathlib import Path


def check(settings):
    host = settings['hostname']
    dns = settings['dns']
    target = settings['target']
    # A fresh random name avoids cached DNS evidence. Only the canonical hostname
    # is used for HTTPS so the institution's existing certificate covers it.
    nonce = secrets.token_hex(8)
    query = nonce + '.' + host
    for name in (query, host):
        addresses = {entry[4][0] for entry in socket.getaddrinfo(name, 443, socket.AF_INET, socket.SOCK_STREAM)}
        if addresses != {target}:
            raise ValueError(f'{name} resolved to {addresses}, expected {target}')

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as clock:
        clock.settimeout(4)
        clock.connect((dns, 123))
        stamp = secrets.token_bytes(8)
        clock.send(b'\x23' + bytes(39) + stamp)
        reply = clock.recv(512)
        if (len(reply) < 48 or reply[24:32] != stamp or reply[0] & 7 != 4
                or reply[0] >> 6 == 3 or not 1 <= reply[1] <= 15):
            raise ValueError('Local NTP response is invalid or unsynchronised')
        seconds = struct.unpack('!I', reply[40:44])[0] - 2208988800
        if abs(seconds - time.time()) > 120:
            raise ValueError('Local clock differs from staff device by over two minutes')

    with socket.create_connection((host, 443), timeout=5) as raw:
        local_ip = raw.getsockname()[0]
        if ipaddress.ip_address(local_ip) not in ipaddress.ip_network(settings['staff']):
            raise ValueError('Run the probe from the staff subnet')
        if raw.getpeername()[0] != target:
            raise ValueError('Unexpected HTTPS peer')
        with ssl.create_default_context().wrap_socket(raw, server_hostname=host) as tls:
            tls.sendall(f'GET /health/{nonce} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n'.encode())
            response = http.client.HTTPResponse(tls)
            response.begin()
            if response.status != 200 or response.read(257) != (settings['site']+' '+nonce+'\n').encode():
                raise ValueError('Unexpected test-service response')
    try:
        admin = socket.create_connection((settings['management'], 8006), timeout=3)
    except (TimeoutError, ConnectionRefusedError):
        pass
    else:
        admin.close()
        raise ValueError('Staff can reach Proxmox management')
    return {'staff_ip': local_ip, 'hostname': host, 'test_ip': target, 'local_time_server': dns,
            'https': 'verified', 'management_tcp_8006': 'unreachable', 'uplink': 'operator-disconnected'}


if __name__ == '__main__':
    if sys.argv[1:] != ['--uplink-disconnected']:
        sys.exit('Disconnect WAN, disable other uplinks/VPNs and pass --uplink-disconnected.')
    try:
        print(json.dumps(check(json.loads(Path(__file__).with_name('site.json').read_text())), indent=2))
    except (OSError, ValueError, http.client.HTTPException) as error:
        sys.exit(f'HQ check failed: {error}')
