from pathlib import Path

import pytest

from azazel_nexus_runtime import hardening, decoy_evidence
from test_continuity_evidence import fixture
from test_redirect_policy_guard import check

ROOT = Path(__file__).resolve().parents[2]


def test_web_only_package():
    files = dict(hardening.packaged_unit_files())
    old = 'azazel-decoy-ssh.socket'
    assert old not in files
    assert not (ROOT / 'packaging/systemd' / old).exists()
    assert old not in (ROOT / 'packaging/install.sh').read_text()
    service = files['azazel-decoy.service']
    assert old not in service
    assert '/var/lib/azazel/decoy-state' not in service
    for key in ('After', 'Requires', 'Sockets'):
        assert key + '=azazel-decoy-http.socket' in service.splitlines()
    assert 'ListenStream=18080' in files['azazel-decoy-http.socket'].splitlines()
    for name, text in files.items():
        assert (ROOT / 'packaging/systemd' / name).read_text() == text


@pytest.mark.parametrize('bind', ['00000000', '0100007F', '0' * 32])
def test_legacy_listener_withdraws_evidence(tmp_path, bind):
    sample, shape = fixture(tmp_path)
    net = tmp_path / '1/net'
    (net / 'tcp').write_text('header\n0: 00000000:46A0 00000000:0000 0A\n')
    path = net / ('tcp6' if len(bind) == 32 else 'tcp')
    with path.open('a') as stream:
        if path.name == 'tcp6':
            stream.write('header\n')
        stream.write('1: ' + bind + ':2FBE 00000000:0000 0A\n')
    assert not decoy_evidence.observe(proc=tmp_path, wan_file=shape, decoy_uid=88).holds
    proof = tmp_path / 'proof'
    proof.write_text('old')
    decoy_evidence._wait_for_refresh(lambda _: None, [], published=True, proc=tmp_path,
                                     out=proof, witness=sample, wan_file=shape)
    assert not proof.exists()
