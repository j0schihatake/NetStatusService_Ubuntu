#!/usr/bin/python3
"""Read local firewall state. Does not change rules or prove Internet reachability."""
import argparse
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import time


def run(args):
    result = subprocess.run(args, capture_output=True, text=True, timeout=15,
                            env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C', 'LANG': 'C'})
    if result.returncode:
        raise RuntimeError(result.stderr.strip()[:200] or args[0] + ' failed')
    return result.stdout


def guard_interfaces(document):
    """Recognize the two-rule local_access_guard previously installed on this host.

    Unknown/more complicated chains are not reported as verified.
    """
    entries = document.get('nftables', [])
    chains = [e['chain'] for e in entries if 'chain' in e]
    if not any(c.get('family') == 'inet' and c.get('name') == 'forward' and
               c.get('hook') == 'forward' and isinstance(c.get('prio'), int) and c['prio'] < 0 for c in chains):
        return set()
    rules = [e['rule'] for e in entries if 'rule' in e and e['rule'].get('chain') == 'forward']
    if len(rules) != 2:
        return set()
    first = rules[0].get('expr', [])
    first_match = [x['match'] for x in first if 'match' in x]
    if len(first_match) != 1 or not any('return' in x for x in first):
        return set()
    match = first_match[0]
    if match.get('left') != {'ct': {'key': 'state'}} or match.get('op') != 'in':
        return set()
    right = match.get('right')
    states = right.get('set') if isinstance(right, dict) else None
    if not isinstance(states, list) or not all(isinstance(x, str) for x in states) or set(states) != {'established', 'related'}:
        return set()
    second = rules[1].get('expr', [])
    matches = [x['match'] for x in second if 'match' in x]
    if len(matches) != 1 or not any('drop' in x for x in second):
        return set()
    match = matches[0]
    if match.get('left') != {'meta': {'key': 'iifname'}} or match.get('op') not in ('==', 'in'):
        return set()
    right = match.get('right')
    if isinstance(right, str):
        return {right}
    if isinstance(right, dict) and isinstance(right.get('set'), list) and all(isinstance(x, str) for x in right['set']):
        return set(right['set'])
    return set()


def audit():
    checks, notes = {}, []
    try:
        text = run(['/usr/sbin/ufw', 'status', 'verbose'])
        checks['ufw_active'] = bool(re.search(r'^Status: active$', text, re.M))
        checks['default_deny_incoming'] = bool(re.search(r'^Default: (deny|reject) \(incoming\)', text, re.M))
        checks['no_user_allow_in_rules'] = not bool(re.search(r'\b(?:ALLOW|LIMIT) IN\b', text))
        defaults = Path('/etc/default/ufw').read_text()
        checks['ufw_ipv6_enabled'] = bool(re.search(r'^IPV6=yes$', defaults, re.M))
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
        checks['ufw_readable_and_active'] = False
        notes.append(str(error))
    try:
        document = json.loads(run(['/usr/sbin/nft', '-j', 'list', 'table', 'inet', 'local_access_guard']))
        covered = guard_interfaces(document)
        links = json.loads(run(['/usr/sbin/ip', '-j', 'link', 'show']))
        external = {x['ifname'].split('@', 1)[0] for x in links if 'UP' in x.get('flags', []) and
                    not x['ifname'].startswith(('lo', 'docker', 'br-', 'veth', 'virbr', 'vboxnet'))}
        checks['container_forward_guard_recognized'] = bool(covered)
        checks['external_interfaces_covered'] = bool(external) and external <= covered
        if external - covered:
            notes.append('Interfaces not covered by the recognized forwarding guard: ' + ', '.join(sorted(external - covered)))
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as error:
        checks['container_forward_guard_readable'] = False
        notes.append(str(error))
    return {'version': 1, 'timestamp': time.time(), 'checks': checks, 'notes': notes,
            'scope': 'Local configuration check only; no external probe; does not detect all tunnels or malware'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--snapshot', type=Path)
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error('Run with sudo to read the actual firewall rules')
    report = audit()
    if args.snapshot:
        if args.snapshot != Path('/run/netwatch/firewall.json'):
            parser.error('Only /run/netwatch/firewall.json is supported')
        directory = args.snapshot.parent
        directory.mkdir(mode=0o755, exist_ok=True)
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise SystemExit('Untrusted snapshot directory')
        fd, temporary = tempfile.mkstemp(prefix='.firewall-', dir=directory)
        try:
            with os.fdopen(fd, 'w') as stream:
                json.dump(report, stream, ensure_ascii=False, indent=2)
                stream.write('\n')
            os.chmod(temporary, 0o644)
            os.replace(temporary, args.snapshot)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
