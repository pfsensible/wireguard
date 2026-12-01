# Copyright (c) 2026, Orion Poplawski <orion@nwra.com>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import ipaddress
import re

from ansible_collections.pfsensible.core.plugins.module_utils.module_base import PFSenseModuleBase

YES_NO = ("no", "yes")
# pfSense registers the display name from info.xml and stores settings under wireguard.
PACKAGE = "WireGuard"
PACKAGE_PATH = "installedpackages/wireguard"
WG = "/usr/bin/wg"
PHP_INIT = """
global $wgg;
require_once('functions.inc');
require_once('wireguard/includes/wg.inc');
wg_globals();
"""
SYNC_ALL = "$status = wg_tunnel_sync(null, true, true);"
SECRET_FIELDS = ("privatekey", "presharedkey")


def validate_port(_module, value):
    if not 1 <= value <= 65535:
        raise ValueError("WireGuard ports must be between 1 and 65535.")


def valid_key(value):
    return re.fullmatch(r"[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]=", value or "") is not None


def validate_key(_module, value):
    if not valid_key(value):
        raise ValueError("Expected a WireGuard key encoded as 32 bytes in base64.")


def validate_description(_module, value):
    if "\r" in value or "\n" in value:
        raise ValueError("WireGuard descriptions must be on a single line.")


def parse_address_rows(module, param, params, obj):
    rows = []
    for item in params[param]:
        address = item["address"]
        try:
            if "/" not in address or not address.rsplit("/", 1)[1].isdigit() or "%" in address:
                raise ValueError()
            if param == "addresses":
                interface = ipaddress.ip_interface(address)
                ip, prefix = interface.ip, interface.network.prefixlen
            else:
                network = ipaddress.ip_network(address, strict=False)
                ip, prefix = network.network_address, network.prefixlen
        except ValueError:
            module.module.fail_json(msg=f"Invalid CIDR address {address!r} in {param}.")
        rows.append({"address": str(ip), "mask": str(prefix), "descr": item.get("descr") or ""})
    obj[param] = {"row": rows}


def address_options():
    return dict(
        type="list",
        elements="dict",
        options=dict(address=dict(type="str", required=True), descr=dict(type="str")),
    )


def assigned_tunnels(pfsense):
    return {elt.text for elt in pfsense.root.findall("interfaces/*/if") if elt.text}


class WireGuardApply:
    """Apply saved XML through the package and check the PHP result."""

    def _update(self):
        command = (
            PHP_INIT
            + self.update_php
            + """
echo "\\nPFSENSIBLE_WIREGUARD_STATUS=" . ($status['ret_code'] ?? -1) . "\\n";
"""
        )
        rc, stdout, _stderr = self.pfsense.phpshell(command, debug=False)
        status = re.search(r"(?m)^PFSENSIBLE_WIREGUARD_STATUS=(-?\d+)$", stdout)
        if rc or status is None or int(status.group(1)):
            self.module.fail_json(
                msg="WireGuard configuration was saved, but the package could not apply it.",
                changed=True,
                rc=rc,
                wireguard_status=int(status.group(1)) if status else None,
            )
        return 0, "", ""


class PFSenseWireGuardItemModule(WireGuardApply, PFSenseModuleBase):
    """Shared handling for the package's tunnel and peer items."""

    def _copy_and_add_target(self):
        super()._copy_and_add_target()
        self.diff["after"] = self.pfsense.element_to_dict(self.target_elt)

    def format_cli_field(self, after, field, *args, **kwargs):
        # A saved secret may differ from every value Ansible knows to mask.
        if field in SECRET_FIELDS:
            return ""
        return super().format_cli_field(after, field, *args, **kwargs)

    def _run_post(self):
        before, after = self.diff["before"], self.diff["after"]
        for entry in (before, after):
            for field in ("addresses", "allowedips"):
                value = entry.get(field)
                if isinstance(value, str) and not value.strip():
                    entry[field] = ""
        for field in SECRET_FIELDS:
            previous, current = before.get(field), after.get(field)
            if previous:
                before[field] = "[redacted]"
            if current:
                after[field] = "[redacted, changed]" if previous and current != previous else "[redacted]"
