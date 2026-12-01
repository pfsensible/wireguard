# Copyright (c) 2026, Orion Poplawski <orion@nwra.com>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: pfsense_wireguard_peer
short_description: Manage a WireGuard peer on pfSense
version_added: '0.1.0'
description:
  - Create, update, or remove a peer in the pfSense WireGuard package.
  - A peer is identified by its tunnel and public key.
attributes:
  check_mode:
    description: Predict configuration changes without saving or applying them.
    support: full
  diff_mode:
    description: Show the peer configuration before and after the task. Pre-shared keys are redacted.
    support: full
options:
  tun:
    description: Name of the WireGuard tunnel or C(unassigned).
    type: str
    required: true
  publickey:
    description: Base64-encoded WireGuard public key of the peer.
    type: str
    required: true
  descr:
    description: Single-line peer description.
    type: str
  enabled:
    description: Whether the peer is enabled. Defaults to true on creation.
    type: bool
  endpoint:
    description: Remote hostname or IP address. Use an empty string to clear the endpoint and port for a roaming peer.
    type: str
  port:
    description: Remote UDP port. Defaults to 51820 when a static endpoint is first configured.
    type: int
  persistentkeepalive:
    description: Persistent keepalive interval in seconds. Use zero to turn it off.
    type: int
  presharedkey:
    description: Base64-encoded pre-shared key. Use an empty string to clear it.
    type: str
  allowedips:
    description: Allowed IPv4 or IPv6 networks. Use an empty list to clear them.
    type: list
    elements: dict
    suboptions:
      address:
        description: IPv4 or IPv6 network in CIDR notation.
        type: str
        required: true
      descr:
        description: Network description.
        type: str
  state:
    description: Whether the peer should exist.
    type: str
    choices: [present, absent]
    default: present
requirements:
  - pfSense with the pfSense-pkg-WireGuard package installed
author: Orion Poplawski (@opoplawski)
"""

EXAMPLES = r"""
- name: Configure a WireGuard peer
  pfsensible.wireguard.pfsense_wireguard_peer:
    tun: tun_wg0
    publickey: "{{ branch_wireguard_public_key }}"
    descr: Branch office
    endpoint: branch.example.net
    persistentkeepalive: 25
    allowedips:
      - address: 198.51.100.0/24
      - address: 2001:db8:1::/48
"""

RETURN = r""" # """

import ipaddress
import re

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.pfsensible.wireguard.plugins.module_utils.wireguard import (
    PACKAGE,
    PACKAGE_PATH,
    YES_NO,
    PFSenseWireGuardItemModule,
    address_options,
    parse_address_rows,
    valid_key,
    validate_description,
    validate_port,
)


class PFSenseWireGuardPeerModule(PFSenseWireGuardItemModule):
    @staticmethod
    def get_argument_spec():
        return dict(
            tun=dict(type="str", required=True),
            publickey=dict(type="str", required=True, no_log=False),
            descr=dict(type="str"),
            enabled=dict(type="bool"),
            endpoint=dict(type="str"),
            port=dict(type="int"),
            persistentkeepalive=dict(type="int"),
            presharedkey=dict(type="str", no_log=True),
            allowedips=address_options(),
            state=dict(type="str", choices=["present", "absent"], default="present"),
        )

    def __init__(self, module):
        super().__init__(
            module,
            package=PACKAGE,
            name="pfsense_wireguard_peer",
            root="wireguard/peers",
            create_root=True,
            node="item",
            key="publickey",
            update_php="wg_resync(); $status = ['ret_code' => 0];",
            arg_route={
                "descr": {"validate": validate_description},
                "allowedips": {"parse": parse_address_rows},
                "port": {"validate": validate_port},
                "endpoint": {"parse": PFSenseWireGuardPeerModule._parse_endpoint, "validate": PFSenseWireGuardPeerModule._validate_endpoint},
            },
            bool_values={"enabled": YES_NO},
        )

    @staticmethod
    def _parse_endpoint(_module, param, params, obj):
        if params[param]:
            obj[param] = params[param]

    @staticmethod
    def _validate_endpoint(_module, value):
        if not value:
            return
        try:
            if "%" in value:
                raise ValueError()
            ipaddress.ip_address(value)
        except ValueError:
            hostname = value[:-1] if value.endswith(".") else value
            label = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
            if len(hostname) > 253 or not re.fullmatch(rf"{label}(?:\.{label})*", hostname):
                raise ValueError("Endpoint must be an IPv4 address, IPv6 address, or hostname.")

    def _validate_params(self):
        super()._validate_params()
        if not valid_key(self.params["publickey"]):
            self.module.fail_json(msg="Expected a WireGuard public key encoded as 32 bytes in base64.")
        if self.params["state"] == "absent":
            return
        tunnel = self.params["tun"]
        if tunnel != "unassigned" and not any(elt.text == tunnel for elt in self.pfsense.root.findall(f"{PACKAGE_PATH}/tunnels/item/name")):
            self.module.fail_json(msg=f"WireGuard tunnel {tunnel!r} does not exist.")
        preshared_key = self.params.get("presharedkey")
        if preshared_key and not valid_key(preshared_key):
            self.module.fail_json(msg="Expected a WireGuard pre-shared key encoded as 32 bytes in base64.")
        keepalive = self.params.get("persistentkeepalive")
        if keepalive is not None and not 0 <= keepalive <= 65535:
            self.module.fail_json(msg="Persistent keepalive must be between 0 and 65535 seconds.")

    def _find_target(self):
        # The same key may be used by peers on different tunnels.
        matches = [elt for elt in self.elements if elt.findtext("tun") == self.params["tun"] and elt.findtext("publickey") == self.obj["publickey"]]
        if len(matches) > 1:
            self.module.fail_json(msg=f"Multiple peers have this public key on {self.params['tun']}.")
        return matches[0] if matches else None

    def _add(self):
        endpoint = self.params.get("endpoint")
        if endpoint is None and self.target_elt is not None:
            endpoint = self.target_elt.findtext("endpoint")
        if not endpoint and self.params.get("port") is not None:
            self.module.fail_json(msg="An endpoint is required when setting a peer port.")
        if endpoint and "port" not in self.obj and (self.target_elt is None or not self.target_elt.findtext("port")):
            self.obj["port"] = "51820"
        super()._add()

    def _create_target(self):
        self.obj.setdefault("enabled", "yes")
        self.obj.setdefault("descr", "")
        self.obj.setdefault("persistentkeepalive", "0")
        self.obj.setdefault("presharedkey", "")
        return super()._create_target()

    def _get_params_to_remove(self):
        remove = super()._get_params_to_remove()
        if self.params.get("endpoint") == "":
            remove.extend(("endpoint", "port"))
        return remove

    def _run_post(self):
        super()._run_post()
        if not self.result["changed"]:
            return
        tunnel = self.params["tun"]
        # Only use valid device names in PHP, including when deleting stale peer entries.
        if re.fullmatch(r"tun_wg[0-9]+", tunnel):
            self.update_php = f'$status = wg_tunnel_sync(["{tunnel}"], true, true);'


def main():
    module = AnsibleModule(argument_spec=PFSenseWireGuardPeerModule.get_argument_spec(), supports_check_mode=True)
    peer = PFSenseWireGuardPeerModule(module)
    peer.run(module.params)
    peer.commit_changes()


if __name__ == "__main__":
    main()
