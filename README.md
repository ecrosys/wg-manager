# WireGuard peer manager

A small Python 3 command-line tool for administering peers on an existing Linux WireGuard `wg0` interface. It uses only the Python standard library and the official `wg` command. Use `wg_manager.py` for English output or `wg_manager_es.py` for Spanish output.

[Documentación en español](README.es.md)

## Features

- `list`: list managed users and existing unmanaged peers.
- `pool`: show subnets, reserved and available addresses, and suggested addresses.
- `add`: create a peer, generate its key pair and client profile, and apply the peer without bringing down the interface.
- `update`: change a managed user's name, description or expiration date without changing keys.
- `delete`: revoke a managed peer after confirmation.
- `expire`: revoke managed peers whose expiration date has passed; suitable for a separately configured scheduler.

## Requirements and behavior

Run as root on Linux with Python 3 and WireGuard tools installed. The tool expects `/etc/wireguard/wg0.conf` to describe `wg0`, with exactly one IPv4 and one IPv6 interface address. It preserves existing unmanaged peers and reserves their addresses, but does not import or manage them. It checks that active and persistent peer settings agree and refuses configurations with `SaveConfig = true`.

The tool stores its JSON registry, generated client profiles, and backups in `/var/lib/wg-manager` with restrictive permissions. Backups contain the server's private configuration and generated profiles contain client private keys: keep them confidential and transfer profiles securely. The tool does not configure routing, forwarding, firewall rules, NAT, DNS infrastructure, or cron; these must already be set up and validated separately.

Changes to peers are applied to the live interface and persisted in `wg0.conf`. Backups are made before peer changes; on a handled error the tool attempts to restore the previous configuration and peer state. An abrupt interruption or an external editor may still leave mismatched state; inspect and recover from backups before proceeding. Locking only coordinates instances of this tool.

## Examples

Replace `vpn.example.com:443` and the DNS addresses with values appropriate for your server. These are examples, not ready-to-use settings.

```sh
sudo python3 wg_manager.py list
sudo python3 wg_manager.py pool
sudo python3 wg_manager.py add phone --endpoint vpn.example.com:443 --dns 1.1.1.1,2606:4700:4700::1111 --description 'Example phone' --expires 2030-12-31
sudo python3 wg_manager.py update phone --name phone-new --description 'Updated description' --expires 2031-06-30
sudo python3 wg_manager.py update phone-new --expires ''
sudo python3 wg_manager.py delete phone-new
sudo python3 wg_manager.py expire
```

`add` and `delete` ask for confirmation; enter `y` or `yes` to confirm in the English version. In the Spanish version, enter `s`, `si` or `sí`. `expire` is noninteractive and revokes all managed users whose expiration date is earlier than the current UTC date. A date remains valid through the end of that UTC day. Expiration occurs only when `expire` runs; the tool does not install a scheduled task. `active` means enabled, not necessarily connected. Deleting a local profile does not remove copies already delivered to a client.
