#!/usr/bin/env python3
"""Local WireGuard peer manager. Read README.md before use."""
import argparse
import datetime as dt
import fcntl
import hashlib
import ipaddress
import json
import locale
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

# Keep command-line messages in English regardless of the host locale.
os.environ['LC_ALL'] = 'C'
os.environ['LANGUAGE'] = 'C'
locale.setlocale(locale.LC_ALL, 'C')

CONFIG = Path('/etc/wireguard/wg0.conf')
STATE = Path('/var/lib/wg-manager')
INTERFACE = 'wg0'


def command(*args, input=None):
    p = subprocess.run(args, input=input, text=True, capture_output=True)
    if p.returncode:
        raise RuntimeError(f'{args[0]} failed: {p.stderr.strip()}')
    return p.stdout.strip()


def atomic(path, data):
    path = Path(path)
    fd, tmp = tempfile.mkstemp(prefix='.' + path.name + '.', dir=path.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8', newline='\n') as f:
            os.fchmod(f.fileno(), 0o600)
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def sections(text):
    blocks = re.split(r'(?im)(?=^[ \t]*\[(?:Interface|Peer)\][ \t]*$)', text)
    return [b for b in blocks if b.strip()]


def value(block, key):
    matches = re.findall(r'(?im)^\s*' + re.escape(key) + r'\s*=\s*([^#\n]+)', block)
    if len(matches) > 1:
        raise ValueError('Duplicate entry: ' + key)
    return matches[0].strip() if matches else None


def parse_config(text):
    blocks = sections(text)
    if not blocks or not re.match(r'\s*\[Interface\]', blocks[0], re.I):
        raise ValueError('Expected an initial Interface section')
    if (value(blocks[0], 'SaveConfig') or '').lower() == 'true':
        raise ValueError('SaveConfig=true can overwrite changes; review required')
    addresses = (value(blocks[0], 'Address') or '').split(',')
    interfaces = [ipaddress.ip_interface(x.strip()) for x in addresses if x.strip()]
    if len(interfaces) != 2 or {x.version for x in interfaces} != {4, 6}:
        raise ValueError('Exactly one IPv4 and one IPv6 interface address are required')
    peers = {}
    for block in blocks[1:]:
        if not re.match(r'\s*\[Peer\]', block, re.I):
            raise ValueError('Unsupported section')
        key = value(block, 'PublicKey')
        allowed = value(block, 'AllowedIPs')
        if not key or not allowed or key in peers:
            raise ValueError('Peer has no key or addresses, or has a duplicate key')
        peers[key] = (block, tuple(sorted(str(ipaddress.ip_network(x.strip(), strict=False)) for x in allowed.split(','))))
    return blocks[0], interfaces, peers


def load_registry():
    path = STATE / 'users.json'
    data = json.loads(path.read_text(encoding='utf-8')) if path.exists() else {'version': 1, 'users': []}
    if data.get('version') != 1 or not isinstance(data.get('users'), list):
        raise ValueError('Incompatible JSON registry')
    return data


def live_peers():
    result = {}
    for line in command('wg', 'show', INTERFACE, 'allowed-ips').splitlines():
        key, ips = line.split('\t', 1)
        result[key] = tuple(sorted(str(ipaddress.ip_network(x, strict=False)) for x in ips.split()))
    return result


def validate(peers, data):
    if {k: v[1] for k, v in peers.items()} != live_peers():
        raise ValueError('Active and persistent peers differ; no changes will be made')
    names, keys = set(), set()
    for user in data['users']:
        if user['name'] in names or user['public_key'] in keys:
            raise ValueError('Registry contains duplicate names or keys')
        names.add(user['name']); keys.add(user['public_key'])
        if user['status'] == 'active':
            ips = tuple(sorted([user['ipv4'] + '/32', user['ipv6'] + '/128']))
            if user['public_key'] not in peers or peers[user['public_key']][1] != ips:
                raise ValueError('Registry and configuration do not match for ' + user['name'])


def pool(interfaces, peers):
    reserved = [ipaddress.ip_network(ip) for _, ips in peers.values() for ip in ips]
    result = {}
    for interface in interfaces:
        net = interface.network
        occupied = [r for r in reserved if r.version == net.version and r.overlaps(net)]
        occupied.append(ipaddress.ip_network(str(interface.ip)))
        intervals = []
        lo, hi = int(net.network_address), int(net.broadcast_address)
        if net.version == 4 and net.prefixlen < 31:
            lo += 1; hi -= 1
        elif net.version == 6:
            lo += 1
        for item in occupied:
            a, b = max(lo, int(item.network_address)), min(hi, int(item.broadcast_address))
            if a <= b: intervals.append((a, b))
        merged = []
        for a, b in sorted(intervals):
            if merged and a <= merged[-1][1] + 1:
                merged[-1] = (merged[-1][0], max(merged[-1][1], b))
            else: merged.append((a, b))
        candidate = lo
        for a, b in merged:
            if candidate < a: break
            candidate = max(candidate, b + 1)
        total = max(0, hi - lo + 1)
        taken = sum(b - a + 1 for a, b in merged)
        result[net.version] = (str(net), taken, total - taken, str(ipaddress.ip_address(candidate)) if candidate <= hi else None)
    return result


def date_arg(value):
    if value in (None, ''): return None
    return dt.date.fromisoformat(value).isoformat()


def single_line(value, label):
    if not value.strip() or '\n' in value or '\r' in value:
        raise ValueError(label + ' must be a single non-empty line')
    return value


def confirm(message):
    return input(message + ' [y/N]: ').strip().lower() in ('y', 'yes')


def backup(text, data):
    directory = STATE / 'backups'
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    stamp = dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ')
    atomic(directory / (stamp + '.conf'), text)
    atomic(directory / (stamp + '.json'), json.dumps(data, ensure_ascii=False, indent=2) + '\n')
    return stamp


def save_registry(data):
    atomic(STATE / 'users.json', json.dumps(data, ensure_ascii=False, indent=2) + '\n')


def get_user(data, name):
    return next((u for u in data['users'] if u['name'] == name), None)


def remove_peer(text, key):
    return ''.join(b for b in sections(text) if not (re.match(r'\s*\[Peer\]', b, re.I) and value(b, 'PublicKey') == key))


def apply_change(old_text, new_text, old_data, new_data, user, adding):
    backup(old_text, old_data)
    key = user['public_key']
    addresses = user['ipv4'] + '/32,' + user['ipv6'] + '/128'
    changed = False
    try:
        if adding:
            command('wg', 'set', INTERFACE, 'peer', key, 'allowed-ips', addresses)
        else:
            command('wg', 'set', INTERFACE, 'peer', key, 'remove')
        changed = True
        atomic(CONFIG, new_text)
        save_registry(new_data)
    except Exception as error:
        errors = []
        for action in (lambda: atomic(CONFIG, old_text), lambda: save_registry(old_data),
                       lambda: command('wg', 'set', INTERFACE, 'peer', key, *(['remove'] if adding else ['allowed-ips', addresses])) if changed else None):
            try: action()
            except Exception as e: errors.append(str(e))
        raise RuntimeError(f'Error: {error}; rollback errors: {errors}') from error


def main():
    parser = argparse.ArgumentParser(description='Manage wg0 peers')
    sub = parser.add_subparsers(dest='action', required=True)
    sub.add_parser('list'); sub.add_parser('pool'); sub.add_parser('expire')
    add = sub.add_parser('add'); add.add_argument('name'); add.add_argument('--description', default=''); add.add_argument('--expires'); add.add_argument('--endpoint', required=True); add.add_argument('--dns', required=True)
    delete = sub.add_parser('delete'); delete.add_argument('name')
    update = sub.add_parser('update'); update.add_argument('name'); update.add_argument('--name', dest='new_name'); update.add_argument('--description'); update.add_argument('--expires', help='YYYY-MM-DD or an empty string to remove it')
    args = parser.parse_args()
    if os.geteuid() != 0: raise ValueError('Run as root')
    os.umask(0o077)
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (STATE / 'lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        text = CONFIG.read_text(encoding='utf-8')
        head, interfaces, peers = parse_config(text)
        data = load_registry()
        validate(peers, data)
        if args.action == 'list':
            for u in data['users']:
                print(f"{u['name']} | {u['ipv4']} | {u['ipv6']} | {u['status']} | {u['created']} | {u.get('expires') or '-'} | {u.get('description', '')}")
            known = {u['public_key'] for u in data['users']}
            for key, (_, ips) in peers.items():
                if key not in known: print(f"unmanaged ({key}) | {', '.join(ips)} | active | creation and expiration unknown")
            return
        available = pool(interfaces, peers)
        if args.action == 'pool':
            for version, (net, used, free, next_ip) in sorted(available.items()):
                print(f'IPv{version} {net}: assigned/reserved={used}, available={free}, next={next_ip or "none"}')
            for key, (_, ips) in peers.items(): print(f'  {key}: {", ".join(ips)}')
            return
        if args.action == 'add':
            single_line(args.name, 'Name')
            single_line(args.endpoint, 'Endpoint')
            single_line(args.dns, 'DNS')
            if get_user(data, args.name): raise ValueError('Name already exists')
            expires = date_arg(args.expires)
            if expires and dt.date.fromisoformat(expires) < dt.datetime.now(dt.timezone.utc).date(): raise ValueError('Expiration date is in the past')
            ip4, ip6 = available[4][3], available[6][3]
            if not ip4 or not ip6: raise ValueError('No addresses available in the pool')
            if not confirm(f'Create {args.name} with {ip4} and {ip6}'): return
            private = command('wg', 'genkey')
            public = command('wg', 'pubkey', input=private + '\n')
            server_public = command('wg', 'show', INTERFACE, 'public-key')
            ident = hashlib.sha256(public.encode()).hexdigest()[:16]
            profile = STATE / (ident + '.conf')
            if profile.exists(): raise ValueError('Profile file already exists')
            user = {'name': args.name, 'description': args.description, 'public_key': public, 'ipv4': ip4, 'ipv6': ip6, 'status': 'active', 'created': dt.datetime.now(dt.timezone.utc).isoformat(), 'expires': expires, 'profile': str(profile)}
            updated = json.loads(json.dumps(data)); updated['users'].append(user)
            profile_text = f'[Interface]\nPrivateKey = {private}\nAddress = {ip4}/32, {ip6}/128\nDNS = {args.dns}\n\n[Peer]\nPublicKey = {server_public}\nEndpoint = {args.endpoint}\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n'
            atomic(profile, profile_text)
            try:
                block = f'\n[Peer]\nPublicKey = {public}\nAllowedIPs = {ip4}/32, {ip6}/128\n'
                apply_change(text, text.rstrip() + '\n' + block, data, updated, user, True)
            except Exception:
                profile.unlink(missing_ok=True); raise
            print('Protected profile:', profile)
            return
        if args.action == 'update':
            user = get_user(data, args.name)
            if not user: raise ValueError('User does not exist')
            if args.new_name is not None:
                single_line(args.new_name, 'Name')
                if args.new_name != args.name and get_user(data, args.new_name): raise ValueError('Duplicate name')
                user['name'] = args.new_name
            if args.description is not None: user['description'] = args.description
            if args.expires is not None: user['expires'] = date_arg(args.expires)
            save_registry(data); print('Metadata updated'); return
        if args.action == 'delete':
            user = get_user(data, args.name)
            if not user: raise ValueError('User does not exist or is unmanaged')
            if not confirm('Delete ' + args.name): return
            targets = [user]
        else:
            today = dt.datetime.now(dt.timezone.utc).date()
            targets = [u for u in data['users'] if u['status'] == 'active' and u.get('expires') and dt.date.fromisoformat(u['expires']) < today]
        for user in targets:
            updated = json.loads(json.dumps(data))
            item = get_user(updated, user['name'])
            if args.action == 'delete': updated['users'].remove(item)
            else: item['status'] = 'expired'
            if user['status'] == 'active':
                new_text = remove_peer(text, user['public_key'])
                apply_change(text, new_text, data, updated, user, False)
                text = new_text
            else: save_registry(updated)
            profile = Path(user['profile'])
            if profile.parent != STATE: raise ValueError('Invalid profile path; review manually')
            profile.unlink(missing_ok=True)
            data = updated
            print(('Deleted: ' if args.action == 'delete' else 'Expired: ') + user['name'])


if __name__ == '__main__':
    try: main()
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as e:
        print('Error:', e, file=sys.stderr); sys.exit(1)
