import json
import pytest
from test_connectivity_provision import setup
from connectivity_hq import render


def test_local_kit_uses_site_addresses_and_no_external_resolution():
    _, plan, config = setup()
    files = render(plan, config, 'hq.agency.ee', 'vmbr4')
    settings = json.loads(files['site.json'])
    assert settings['dns'] in files['unbound.conf']
    assert f'IN A {settings["target"]}' in files['unbound.conf']
    assert 'local-zone: "." refuse' in files['unbound.conf']
    assert 'pool ' not in files['chrony.conf']
    assert 'ssl_certificate_key' in files['nginx.conf']
    assert 'BEGIN PRIVATE KEY' not in ''.join(files.values())
    compile(files['staff-check.py'], 'staff-check.py', 'exec')


def test_shared_staff_and_management_bridge_refused():
    _, plan, config = setup()
    with pytest.raises(ValueError, match='distinct'):
        render(plan, config, 'hq.agency.ee', plan['answers']['management_bridge'])
