# Copyright (c) 2026, Orion Poplawski <orion@nwra.com>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import base64
import io
from xml.etree import ElementTree as ET

import pytest
from ansible.module_utils.basic import AnsibleModule
from ansible_collections.community.internal_test_tools.tests.unit.plugins.modules.utils import (
    AnsibleExitJson,
    AnsibleFailJson,
    exit_json,
    fail_json,
    set_module_args,
)
from ansible_collections.pfsensible.core.plugins.module_utils import module_base
from ansible_collections.pfsensible.core.plugins.module_utils.pfsense import PFSenseModule
from ansible_collections.pfsensible.wireguard.plugins.modules import (
    pfsense_wireguard_peer as peer,
    pfsense_wireguard_settings as settings,
    pfsense_wireguard_tunnel as tunnel,
)

PRIVATE = base64.b64encode(bytes(range(32))).decode()
PUBLIC = base64.b64encode(bytes(range(32, 64))).decode()
PSK = base64.b64encode(bytes(range(64, 96))).decode()
ROOT = "installedpackages/wireguard"


class Appliance:
    def __init__(self, monkeypatch):
        self.xml = (
            b"<pfsense><installedpackages><package><name>WireGuard</name>"
            b"<configurationfile>wireguard.xml</configurationfile></package></installedpackages></pfsense>"
        )
        self.writes = 0
        self.applied = []
        self.apply_status = 0
        monkeypatch.setattr(module_base, "PFSenseModule", self.open_config)
        monkeypatch.setattr(AnsibleModule, "exit_json", exit_json)
        monkeypatch.setattr(AnsibleModule, "fail_json", fail_json)
        monkeypatch.setattr(AnsibleModule, "run_command", self.run_command)

    def open_config(self, module):
        helper = PFSenseModule.__new__(PFSenseModule)
        helper.module = module
        helper.root = self.root()
        helper.debug = io.StringIO()

        def write_config(descr):
            self.writes += 1
            self.xml = ET.tostring(helper.root)

        def phpshell(command, debug=True):
            assert not debug and self.writes > len(self.applied)
            self.applied.append(command)
            return 0, f"\nPFSENSIBLE_WIREGUARD_STATUS={self.apply_status}\n", ""

        helper.write_config = write_config
        helper.phpshell = phpshell
        return helper

    def root(self):
        return ET.fromstring(self.xml)

    def run_command(self, args, data):
        assert args == ["/usr/bin/wg", "pubkey"]
        assert data == PRIVATE + "\n"
        return 0, PUBLIC + "\n", ""

    @staticmethod
    def run(module, **params):
        with set_module_args(params), pytest.raises((AnsibleExitJson, AnsibleFailJson)) as result:
            module.main()
        return result.value.args[0]

    def check(self, module, **params):
        snapshot = self.xml, self.writes, list(self.applied)
        result = self.run(module, **params, _ansible_check_mode=True, _ansible_diff=True)
        assert snapshot == (self.xml, self.writes, self.applied)
        return result


@pytest.fixture
def appliance(monkeypatch):
    return Appliance(monkeypatch)


def test_tunnel(appliance):
    args = dict(name="tun_wg0", privatekey=PRIVATE, descr="Site VPN", addresses=[dict(address="192.0.2.5/24", descr="IPv4"), dict(address="2001:db8::5/64")])
    check = appliance.check(tunnel, **args)
    assert check["changed"] and check["public_key"] == PUBLIC
    assert check["diff"]["before"] == {}
    assert check["diff"]["after"]["listenport"] == "51820"
    assert check["diff"]["after"]["privatekey"] == "[redacted]"
    created = appliance.run(tunnel, **args)
    assert created["changed"] and PRIVATE not in str(created)
    assert created["diff"] == check["diff"]
    saved = appliance.root().find(f"{ROOT}/tunnels/item")
    assert saved.findtext("privatekey") == PRIVATE
    assert saved.findtext("descr") == "Site VPN"
    assert saved.findtext("listenport") == "51820"
    assert [row.findtext("address") for row in saved.findall("addresses/row")] == ["192.0.2.5", "2001:db8::5"]
    assert saved.findtext("addresses/row/descr") == "IPv4"
    assert 'wg_tunnel_sync(["tun_wg0"]' in appliance.applied[-1]
    assert not appliance.check(tunnel, **args)["changed"]
    check = appliance.check(tunnel, name="tun_wg0", listenport=51821, enabled=False, addresses=[])
    assert check["changed"] and check["diff"]["before"]["listenport"] == "51820"
    assert check["diff"]["after"]["addresses"] == ""
    assert check["diff"]["after"]["enabled"] == "no"
    assert appliance.run(tunnel, name="tun_wg0", listenport=51821, enabled=False, addresses=[])["changed"]
    assert appliance.root().findtext(f"{ROOT}/tunnels/item/listenport") == "51821"
    assert not appliance.run(tunnel, name="tun_wg0", listenport=51821, enabled=False, addresses=[])["changed"]
    assert appliance.run(peer, tun="tun_wg0", publickey=PUBLIC, presharedkey=PSK)["changed"]
    check = appliance.check(tunnel, name="tun_wg0", state="absent")
    assert check["changed"] and PRIVATE not in str(check) and PSK not in str(check)
    tunnel_diff, peer_diff = check["diff"]
    assert tunnel_diff["before"]["name"] == "tun_wg0" and tunnel_diff["after"] == {}
    assert peer_diff == {"before": {"publickey": PUBLIC, "tun": "tun_wg0"}, "after": {"publickey": PUBLIC, "tun": "unassigned"}}
    deleted = appliance.run(tunnel, name="tun_wg0", state="absent")
    assert deleted["changed"] and PRIVATE not in str(deleted)
    assert deleted["diff"] == check["diff"]
    assert appliance.root().findtext(f"{ROOT}/peers/item/tun") == "unassigned"
    assert "wg_tunnel_sync(null" in appliance.applied[-1]
    assert not appliance.run(tunnel, name="tun_wg0", state="absent")["changed"]


def test_peer(appliance):
    for name in ("tun_wg0", "tun_wg1"):
        assert appliance.run(tunnel, name=name, privatekey=PRIVATE)["changed"]
    args = dict(
        tun="tun_wg0", publickey=PUBLIC, endpoint="example.test", presharedkey=PSK, persistentkeepalive=25, allowedips=[dict(address="198.51.100.5/24")]
    )
    check = appliance.check(peer, **args)
    assert check["changed"] and check["diff"]["before"] == {}
    assert check["diff"]["after"]["port"] == "51820"
    assert PSK not in str(check)
    created = appliance.run(peer, **args)
    assert created["changed"] and PSK not in str(created)
    assert created["diff"] == check["diff"]
    assert appliance.run(peer, tun="tun_wg1", publickey=PUBLIC)["changed"]
    assert not appliance.check(peer, **args)["changed"]
    saved = appliance.root().find(f"{ROOT}/peers/item[tun='tun_wg0']")
    assert saved.findtext("port") == "51820"
    assert saved.findtext("persistentkeepalive") == "25"
    assert saved.findtext("allowedips/row/address") == "198.51.100.0"
    rotated = appliance.check(peer, tun="tun_wg0", publickey=PUBLIC, presharedkey=PRIVATE)
    assert rotated["changed"] and PSK not in str(rotated) and PRIVATE not in str(rotated)
    assert rotated["diff"]["before"]["presharedkey"] == "[redacted]"
    assert rotated["diff"]["after"]["presharedkey"] == "[redacted, changed]"

    args = dict(tun="tun_wg0", publickey=PUBLIC, endpoint="", presharedkey="", enabled=False, allowedips=[])
    check = appliance.check(peer, **args)
    assert check["changed"] and check["diff"]["before"]["endpoint"] == "example.test"
    assert "endpoint" not in check["diff"]["after"] and "port" not in check["diff"]["after"]
    assert check["diff"]["after"]["allowedips"] == ""
    clear = appliance.run(peer, **args)
    assert clear["changed"] and PSK not in str(clear)
    assert clear["diff"] == check["diff"]
    saved = appliance.root().find(f"{ROOT}/peers/item[tun='tun_wg0']")
    assert saved.find("endpoint") is None and saved.find("port") is None
    assert saved.findtext("enabled") == "no"
    assert not saved.findall("allowedips/row")
    check = appliance.check(peer, tun="tun_wg0", publickey=PUBLIC, state="absent")
    assert check["changed"] and check["diff"]["after"] == {}
    assert appliance.run(peer, tun="tun_wg0", publickey=PUBLIC, state="absent")["diff"] == check["diff"]
    assert appliance.root().findtext(f"{ROOT}/peers/item/tun") == "tun_wg1"


def test_settings_and_assigned_tunnel(appliance):
    check = appliance.check(settings, enable=True, hide_peers=True)
    assert check["changed"] and check["diff"] == {"before": {}, "after": {"enable": "on", "hide_peers": "yes"}}
    assert appliance.run(settings, enable=True, hide_peers=True)["changed"]
    check = appliance.check(settings, resolve_interval=0, hide_peers=False)
    assert check["changed"] and check["diff"]["before"]["hide_peers"] == "yes"
    assert check["diff"]["after"] == {"enable": "on", "hide_peers": "no", "resolve_interval": "0"}
    assert appliance.run(settings, resolve_interval=0, hide_peers=False)["diff"] == check["diff"]
    assert not appliance.check(settings, resolve_interval=0, hide_peers=False)["changed"]
    saved = appliance.root().find(f"{ROOT}/config")
    assert saved.findtext("enable") == "on"
    assert saved.findtext("hide_peers") == "no"
    assert saved.findtext("resolve_interval") == "0"
    assert appliance.run(tunnel, name="tun_wg0", privatekey=PRIVATE)["changed"]
    root = appliance.root()
    ET.SubElement(ET.SubElement(ET.SubElement(root, "interfaces"), "opt1"), "if").text = "tun_wg0"
    appliance.xml = ET.tostring(root)
    assert appliance.run(settings, enable=False)["failed"]
    assert appliance.run(tunnel, name="tun_wg0", state="absent")["failed"]
    assert appliance.run(tunnel, name="tun_wg0", enabled=False)["failed"]
    assert appliance.writes == 3


def test_apply_failure_reports_saved_configuration(appliance):
    appliance.apply_status = 32
    result = appliance.run(settings, enable=True)
    assert result["failed"] and result["changed"] and result["wireguard_status"] == 32
    assert appliance.root().findtext(f"{ROOT}/config/enable") == "on"
