# Copyright (c) 2026, Orion Poplawski <orion@nwra.com>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: pfsense_wireguard_tunnel
short_description: Manage a WireGuard tunnel on pfSense
version_added: '0.1.0'
description:
  - Create, update, or remove a tunnel in the pfSense WireGuard package.
  - Assigned tunnels use addresses configured on the pfSense interface.
  - Deleting a tunnel leaves its peers in the configuration as unassigned.
attributes:
  check_mode:
    description: Predict configuration changes without saving or applying them.
    support: full
  diff_mode:
    description: Show changes to the tunnel and any peers it unassigns. Private keys are redacted.
    support: full
options:
  name:
    description: WireGuard device name in the form C(tun_wg0).
    type: str
    required: true
  descr:
    description: Single-line tunnel description.
    type: str
  enabled:
    description: Whether the tunnel is enabled. Defaults to true on creation.
    type: bool
  listenport:
    description: UDP listen port. Defaults to the first unused WireGuard port starting at 51820 on creation.
    type: int
  privatekey:
    description:
      - Base64-encoded WireGuard private key. Required when creating a tunnel.
      - Generate it with C(wg genkey) and store it in Ansible Vault.
      - The corresponding public key is derived on pfSense.
    type: str
  mtu:
    description: Tunnel MTU. Defaults to 1420 on creation.
    type: int
  addresses:
    description: Addresses for an unassigned tunnel. Use an empty list to clear them.
    type: list
    elements: dict
    suboptions:
      address:
        description: IPv4 or IPv6 interface address with a CIDR prefix.
        type: str
        required: true
      descr:
        description: Address description.
        type: str
  state:
    description: Whether the tunnel should exist.
    type: str
    choices: [present, absent]
    default: present
requirements:
  - pfSense with the pfSense-pkg-WireGuard package installed
author: Orion Poplawski (@opoplawski)
"""

EXAMPLES = r"""
- name: Configure a WireGuard tunnel
  pfsensible.wireguard.pfsense_wireguard_tunnel:
    name: tun_wg0
    descr: Site VPN
    privatekey: "{{ vault_wireguard_private_key }}"
    listenport: 51820
    addresses:
      - address: 192.0.2.1/24
      - address: 2001:db8::1/64
"""

RETURN = r"""
public_key:
  description: Public key of the tunnel.
  returned: When the tunnel is present
  type: str
"""

import re

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.pfsensible.wireguard.plugins.module_utils.wireguard import (
    PACKAGE,
    PACKAGE_PATH,
    SYNC_ALL,
    WG,
    YES_NO,
    PFSenseWireGuardItemModule,
    address_options,
    assigned_tunnels,
    parse_address_rows,
    valid_key,
    validate_key,
    validate_description,
    validate_port,
)


class PFSenseWireGuardTunnelModule(PFSenseWireGuardItemModule):
    @staticmethod
    def get_argument_spec():
        return dict(
            name=dict(type="str", required=True),
            descr=dict(type="str"),
            enabled=dict(type="bool"),
            listenport=dict(type="int"),
            privatekey=dict(type="str", no_log=True),
            mtu=dict(type="int"),
            addresses=address_options(),
            state=dict(type="str", choices=["present", "absent"], default="present"),
        )

    def __init__(self, module):
        super().__init__(
            module,
            package=PACKAGE,
            name="pfsense_wireguard_tunnel",
            root="wireguard/tunnels",
            create_root=True,
            node="item",
            key="name",
            update_php=SYNC_ALL,
            arg_route={
                "descr": {"validate": validate_description},
                "addresses": {"parse": parse_address_rows},
                "privatekey": {"validate": validate_key},
                "listenport": {"validate": validate_port},
            },
            bool_values={"enabled": YES_NO},
        )

    def _validate_params(self):
        super()._validate_params()
        name = self.params["name"]
        if not re.fullmatch(r"tun_wg(?:0|[1-9][0-9]{0,4})", name) or int(name[6:]) >= 32768:
            self.module.fail_json(msg="Tunnel name must be between tun_wg0 and tun_wg32767.")
        if name in assigned_tunnels(self.pfsense) and (self.params["state"] == "absent" or self.params.get("enabled") is False):
            self.module.fail_json(msg=f"Cannot disable or delete assigned WireGuard tunnel {name}.")
        if self.params.get("mtu") is not None and self.params["mtu"] < 1:
            self.module.fail_json(msg="MTU must be positive.")

    def _create_target(self):
        self.obj.setdefault("enabled", "yes")
        self.obj.setdefault("descr", "")
        self.obj.setdefault("mtu", "1420")
        if "listenport" not in self.obj:
            used = {int(elt.text) for elt in self.root_elt.findall("item/listenport") if elt.text and elt.text.isdecimal()}
            port = next((port for port in range(51820, 65536) if port not in used), None)
            if port is None:
                self.module.fail_json(msg="No automatically allocated WireGuard listen port is available.")
            self.obj["listenport"] = str(port)
        return super()._create_target()

    def _add(self):
        private_key = self.obj.get("privatekey")
        if self.target_elt is None and private_key is None:
            self.module.fail_json(msg="privatekey is required when creating a tunnel.")
        if private_key is not None:
            existing_private = self.target_elt.findtext("privatekey") if self.target_elt is not None else None
            existing_public = self.target_elt.findtext("publickey") if self.target_elt is not None else None
            if private_key != existing_private or not valid_key(existing_public):
                rc, stdout, _stderr = self.module.run_command([WG, "pubkey"], data=private_key + "\n")
                public_key = stdout.strip()
                if rc or not valid_key(public_key):
                    self.module.fail_json(msg="Unable to derive the WireGuard tunnel public key.", rc=rc)
                self.obj["publickey"] = public_key
        super()._add()

    def _post_remove_target_elt(self):
        diffs = [self.diff]
        for peer in self.pfsense.root.findall(f"{PACKAGE_PATH}/peers/item"):
            assignment = peer.find("tun")
            if assignment is not None and assignment.text == self.obj["name"]:
                before = {"publickey": peer.findtext("publickey"), "tun": assignment.text}
                assignment.text = "unassigned"
                diffs.append({"before": before, "after": dict(before, tun=assignment.text)})
        if len(diffs) > 1:
            self.result["diff"] = diffs

    def _run_post(self):
        super()._run_post()
        if self.params["state"] == "present":
            self.result["public_key"] = self.target_elt.findtext("publickey")
            if self.result["changed"]:
                self.update_php = f'$status = wg_tunnel_sync(["{self.obj["name"]}"], true, true);'


def main():
    module = AnsibleModule(argument_spec=PFSenseWireGuardTunnelModule.get_argument_spec(), supports_check_mode=True)
    tunnel = PFSenseWireGuardTunnelModule(module)
    tunnel.run(module.params)
    tunnel.commit_changes()


if __name__ == "__main__":
    main()
