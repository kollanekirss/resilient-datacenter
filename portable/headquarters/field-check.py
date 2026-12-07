"""Use on an enrolled field computer with tailscale CLI and system HTTPS trust."""
import argparse
import http.client
import json
import secrets
import subprocess
import time
from pathlib import Path


def check(site, gateway, regions):
    nonce = secrets.token_hex(8)
    connection = http.client.HTTPSConnection(site['hostname'], timeout=8)
    try:
        connection.connect()
        if connection.sock.getpeername()[0] != gateway:
            raise ValueError('Field DNS did not direct HTTPS to the selected overlay gateway')
        connection.request('GET', '/health/' + nonce)
        response = connection.getresponse()
        if response.status != 200 or response.read(257) != (site['site']+' '+nonce+'\n').encode():
            raise ValueError('HQ challenge response did not match')
    finally:
        connection.close()
    status = json.loads(subprocess.check_output(['tailscale','status','--json'],timeout=8))
    if status['BackendState'] != 'Running':
        raise ValueError('Field client is not running')
    peer = next((p for p in (status.get('Peer') or {}).values() if gateway in p.get('TailscaleIPs', [])), None)
    if not peer or peer.get('CurAddr') or peer.get('Relay') not in regions:
        raise ValueError('Expected gateway and private DERP path were not observed')
    return {'field_node_key':status['Self']['PublicKey'], 'gateway_node_key':peer['PublicKey'],
            'field_addresses':status['Self']['TailscaleIPs'], 'relay':peer['Relay'],
            'hostname':site['hostname'],'site':site['site']}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('stage', choices=['before','after'])
    parser.add_argument('--gateway', required=True, help='Institutional gateway overlay IP')
    parser.add_argument('--relay', action='append', required=True, help='Approved domestic DERP region code')
    parser.add_argument('--baseline', type=Path, required=True)
    args = parser.parse_args()
    site = json.loads(Path(__file__).with_name('site.json').read_text())
    baseline = json.loads(args.baseline.read_text()) if args.stage=='after' else None
    start = time.monotonic()
    while True:
        try:
            result = check(site,args.gateway,args.relay)
            break
        except (OSError,ValueError,subprocess.SubprocessError,http.client.HTTPException):
            if time.monotonic()-start >= 60:
                raise
            time.sleep(1)
    if baseline is None:
        with args.baseline.open('x') as out:
            json.dump(result,out)
    elif any(result[key]!=baseline[key] for key in ('field_node_key','gateway_node_key','field_addresses','hostname','site')):
        raise SystemExit('Enrollment or HQ identity differs from baseline')
    print(json.dumps(dict(result,stage=args.stage,probe_seconds=round(time.monotonic()-start,2))))
