# Copyright (c) 2026, Orion Poplawski <orion@nwra.com>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: pfsense_wireguard_settings
short_description: Configure global WireGuard settings on pfSense
version_added: '0.1.0'
description:
  - Change WireGuard package settings and manage the service state.
  - Omitted settings keep their current values.
attributes:
  check_mode:
    description: Predict configuration changes without saving or applying them.
    support: full
  diff_mode:
    description: Show the package settings before and after the task.
    support: full
options:
  enable:
    description: Whether the WireGuard service is enabled.
    type: bool
  keep_conf:
    description: Whether to keep WireGuard settings when the package is deinstalled.
    type: bool
  resolve_interval:
    description: DNS re-resolution interval for peer endpoints, in seconds. Use zero to disable periodic resolution.
    type: int
  resolve_interval_track:
    description: Whether to use the firewall alias hostname resolution interval.
    type: bool
  interface_group:
    description: Which tunnels belong to the WireGuard interface group.
    type: str
    choices: [all, unassigned, none]
  hide_secrets:
    description: Whether the WireGuard GUI hides private and pre-shared keys by default.
    type: bool
  hide_peers:
    description: Whether the WireGuard GUI hides peers on the tunnel list by default.
    type: bool
requirements:
  - pfSense with the pfSense-pkg-WireGuard package installed
author: Orion Poplawski (@opoplawski)
"""

EXAMPLES = r"""
- name: Enable the WireGuard service
  pfsensible.wireguard.pfsense_wireguard_settings:
    enable: true
    resolve_interval: 300
"""

RETURN = r""" # """

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.pfsensible.core.plugins.module_utils.module_config_base import PFSenseModuleConfigBase
from ansible_collections.pfsensible.wireguard.plugins.module_utils.wireguard import (
    PACKAGE,
    SYNC_ALL,
    YES_NO,
    WireGuardApply,
    assigned_tunnels,
)

APPLY_SETTINGS = f"""
if (wg_is_service_enabled() != wg_is_service_running()) {{
    wg_resync();
    $action = wg_is_service_enabled() ? 'start' : 'stop';
    exec($wgg['wg_daemon'] . ' ' . $action, $output, $rc);
    $status = ['ret_code' => $rc];
}} else {{
    {SYNC_ALL}
}}
"""


class PFSenseWireGuardSettingsModule(WireGuardApply, PFSenseModuleConfigBase):
    @staticmethod
    def get_argument_spec():
        return dict(
            enable=dict(type="bool"),
            keep_conf=dict(type="bool"),
            resolve_interval=dict(type="int"),
            resolve_interval_track=dict(type="bool"),
            interface_group=dict(type="str", choices=["all", "unassigned", "none"]),
            hide_secrets=dict(type="bool"),
            hide_peers=dict(type="bool"),
        )

    def __init__(self, module):
        super().__init__(
            module,
            package=PACKAGE,
            name="pfsense_wireguard_settings",
            root="wireguard",
            create_root=True,
            node="config",
            update_php=APPLY_SETTINGS,
            bool_values={
                "enable": ("off", "on"),
                "keep_conf": YES_NO,
                "resolve_interval_track": YES_NO,
                "hide_secrets": YES_NO,
                "hide_peers": YES_NO,
            },
        )

    def _validate_params(self):
        super()._validate_params()
        if self.params.get("enable") is False:
            tunnel_names = {elt.text for elt in self.root_elt.findall("tunnels/item/name")}
            if tunnel_names & assigned_tunnels(self.pfsense):
                self.module.fail_json(msg="Cannot disable WireGuard while a tunnel is assigned to a pfSense interface.")
        interval = self.params.get("resolve_interval")
        if interval is not None and interval < 0:
            self.module.fail_json(msg="The endpoint resolution interval must be zero or greater.")


def main():
    module = AnsibleModule(argument_spec=PFSenseWireGuardSettingsModule.get_argument_spec(), supports_check_mode=True)
    settings = PFSenseWireGuardSettingsModule(module)
    settings.run(module.params)
    settings.commit_changes()


if __name__ == "__main__":
    main()
