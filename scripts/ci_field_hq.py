"""One previously enrolled field client reaches the rendered HQ service after cold restart."""
import json
import secrets
import shutil
import subprocess
import sys
import time
from pathlib import Path

import ci_national_network as domestic
import ci_regional_network as network
from ci_national_contract import cut_rules
from connectivity_hq import render

HOST = 'hq.north.ci.test'
FIELD = 'north-user'
EDGE = 'north-service'


def ns(name, *args):
    return ['ip', 'netns', 'exec', name, *args]


def hq_service(nodes):
    # Use the same site renderer as the deployment wizard.
    sys.path.insert(0, str(network.SOURCE/'tests'))
    from test_connectivity_provision import setup
    _, plan, config = setup()
    kit = render(plan, config, HOST, 'vmbr4')
    settings = json.loads(kit['site.json'])
    folder = network.ROOT/'hq-target'
    folder.mkdir()
    network.issue(HOST, folder)
    network.run('ip', 'netns', 'add', 'hq-target')
    network.run('ip', 'link', 'add', 'hq-edge', 'type', 'veth', 'peer', 'name', 'hq-target0')
    for ns_name, link, address in [(EDGE,'hq-edge','10.76.11.1'),('hq-target','hq-target0',settings['target'])]:
        network.run('ip','link','set',link,'netns',ns_name)
        network.run('ip','-n',ns_name,'addr','add',address+'/24','dev',link)
        network.run('ip','-n',ns_name,'link','set',link,'up')
    network.run('ip','-n','hq-target','link','set','lo','up')
    for filename in ('site.json', 'field-check.py'):
        (folder/filename).write_text(kit[filename])
    server = kit['nginx.conf'].replace('/etc/rdc-hq/fullchain.pem',str(folder/'tls.crt')).replace('/etc/rdc-hq/privkey.pem',str(folder/'tls.key'))
    conf = folder/'nginx.conf'
    conf.write_text('events {} http {\n'+server+'\n}')
    network.spawn('hq-target',ns('hq-target','nginx','-c',str(conf),'-g','daemon off;'))
    network.spawn('hq-field-gateway',ns(EDGE,'socat',
        'TCP4-LISTEN:443,bind='+nodes[EDGE]['address']+',reuseaddr,fork','TCP4:'+settings['target']+':443'))
    return settings


def field_check(stage):
    folder = network.ROOT/'hq-target'
    args = [sys.executable, str(folder/'field-check.py'), stage, '--gateway',
            network.NODES[EDGE]['address'], '--baseline', str(folder/'baseline.json')]
    for name, relay in domestic.RELAYS.items():
        if name.startswith('north-'):
            args.extend(['--relay', 'rdc'+str(relay['region_id'])])
    # Each lab client uses a dedicated socket; the operator probe uses the CLI
    # configured for that device. Keep the same installed command interface.
    cli = folder/'tailscale'
    cli.write_text(f'#!/bin/sh\nexec {network.ROOT}/tailscale --socket={network.NODES[FIELD]["folder"]}/tailscale.sock "$@"\n')
    cli.chmod(0o700)
    import os
    result = network.run(*ns(FIELD, 'env', 'PATH='+str(folder)+':'+os.environ['PATH'], *args), timeout=90)
    print(result, flush=True)


def exercise():
    nodes = domestic.prepare(lambda entries:{HOST:entries[EDGE]['address']})
    hq_service(nodes)
    domestic.cut()
    field_check("before")
    relay_before = domestic.peer_relay(FIELD,EDGE)
    # Destroy the device's network stack. Only its persistent disk state and
    # prepared resolver settings survive. Apply the cut before starting its daemon.
    field = nodes[FIELD]
    field['process'].terminate()
    field['process'].wait(timeout=15)
    network.run('ip','netns','del',FIELD)
    config_dir = Path('/etc/netns')/FIELD
    shutil.rmtree(config_dir)
    network.namespace(FIELD,4)
    (config_dir/'hosts').write_text('127.0.0.1 localhost\n')
    (config_dir/'resolv.conf').write_text('nameserver '+domestic.DNS+'\noptions timeout:1 attempts:1\n')
    allowed = [domestic.DNS,*[v['address'] for v in network.CONTROLLERS.values()],
               *[v['address'] for v in domestic.RELAYS.values()]]
    network.run(*ns(FIELD,'nft','-f','-'),input=cut_rules(allowed))
    started = time.monotonic()
    domestic.restart(FIELD)
    field_check("after")
    relay_after = domestic.peer_relay(FIELD,EDGE)
    if not (relay_before.startswith('north-relay-') and relay_after.startswith('north-relay-')):
        raise RuntimeError('Field session used an unexpected relay')
    if domestic.canary(FIELD) or not domestic.canary():
        raise RuntimeError('Outside-region negative control is invalid')
    print(json.dumps(dict(field_device=FIELD,service=HOST,retained_enrollment=True,
        relay_before=relay_before,relay_after=relay_after,foreign_canary_blocked=True,
        restart_to_https_seconds=round(time.monotonic()-started,2))),flush=True)


if __name__ == '__main__':
    try:
        exercise()
    finally:
        network.cleanup()
