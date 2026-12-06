# Ansible Collection - pfsensible.wireguard

This is a set of modules to allow you to configure WireGuard on pfSense firewalls with ansible.

## Installation using ansible galaxy

This collection requires ansible-core 2.14 or later.

To install:

```
ansible-galaxy collection install pfsensible.wireguard
```

Optionally, you can specify the path of the collection installation with the `-p` option.

```
ansible-galaxy collection install pfsensible.wireguard -p ./collections
```

Additionally, you can set the `collections_paths` option in your `ansible.cfg` file to automatically designate install locations.

```ini
# ansible.cfg
[defaults]
collections_paths=collections
```

## Configuration

Current versions of ansible should automatically detect the version of Python on the pfSense system.  If Python discovery fails, you can set
ansible_python_interpreter in your playbook or hosts vars, e.g.:

```
ansible_python_interpreter: /usr/local/bin/python3.11
```

Modules must run as root in order to make changes to the system.  By default pfSense does not have sudo capability so `become` will not work.  You can install it with:
```
  - name: "Install packages"
    package:
      name:
        - pfSense-pkg-sudo
      state: present
```
and then configure sudo so that your user has permission to use sudo.

This package assumes that the WireGuard pfSense package has been installed.
```
  - name: Install WireGuard
    package:
      name:
        - pfSense-pkg-WireGuard
      state: present
```

## Modules
The following modules are currently available:

- [pfsense_wireguard_settings](plugins/modules/pfsense_wireguard_settings.py) manages the service and package settings.
- [pfsense_wireguard_tunnel](plugins/modules/pfsense_wireguard_tunnel.py) manages tunnels by device name.
- [pfsense_wireguard_peer](plugins/modules/pfsense_wireguard_peer.py) manages peers by tunnel and public key.

Create the tunnel before its peers, then enable the WireGuard service.
For assigned tunnels, configure the addresses, firewall rules, and routing in pfSense.

Removing a tunnel unassigns its peers. Remove the peer first if you also want it deleted.
Interface assignments must be removed before the corresponding tunnel can be disabled or deleted.

Run your playbook with `--check --diff` to preview changes to the managed WireGuard
configuration without saving or applying them. Tunnel deletion previews include any
peer assignments that would change. The diff shows key changes with redacted values.

See the [pfSense WireGuard package source](https://github.com/pfsense/FreeBSD-ports/tree/devel/net/pfSense-pkg-WireGuard)
for the XML schema and service apply routines.

### Generate a tunnel private key

On a trusted machine with the WireGuard `wg` utility installed, generate a key for the new tunnel.
The command creates a file readable only by your user and protects an existing key file from being overwritten.

```sh
(umask 077 && set -C && wg genkey > tun_wg0.key)
```

Store the single base64 line from `tun_wg0.key` in Ansible Vault as `vault_wireguard_private_key`,
then pass it to the tunnel module.

```yaml
- name: Create the WireGuard tunnel
  pfsensible.wireguard.pfsense_wireguard_tunnel:
    name: tun_wg0
    privatekey: "{{ vault_wireguard_private_key }}"
```

The module returns the corresponding `public_key` for configuring remote peers. To derive it
before creating the tunnel, run `wg pubkey < tun_wg0.key`. See the [WireGuard key generation guide](https://www.wireguard.com/quickstart/#key-generation).

## License

GPLv3.0 or later
