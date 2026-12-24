import importlib.util
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


netwatch = load('netwatch')
audit = load('firewall_audit')


class SocketTests(unittest.TestCase):
    def test_outgoing_https_is_not_reported_as_inbound(self):
        rows = netwatch.parse_sockets('tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n'
                                     'tcp ESTAB 0 0 10.1.1.2:50123 1.1.1.1:443\n')
        self.assertEqual(netwatch.possible_inbound(rows), set())

    def test_accepted_connection_matches_listening_port(self):
        rows = netwatch.parse_sockets('tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n'
                                     'tcp ESTAB 0 0 10.1.1.2:22 198.51.100.5:50123\n')
        self.assertEqual(len(netwatch.possible_inbound(rows)), 1)

    def test_loopback_and_ipv4_mapped_loopback_are_local(self):
        rows = netwatch.parse_sockets('tcp LISTEN 0 128 [::]:8080 [::]:*\n'
                                     'tcp ESTAB 0 0 [::ffff:127.0.0.1]:8080 [::ffff:127.0.0.1]:50123\n')
        self.assertFalse(netwatch.possible_inbound(rows))
        local = netwatch.parse_sockets('tcp LISTEN 0 128 127.0.0.1:8080 0.0.0.0:*\n')
        self.assertFalse(netwatch.exposed_listeners(local))

    def test_ipv6_and_malformed_rows(self):
        rows = netwatch.parse_sockets('tcp LISTEN 0 128 [::]:3389 [::]:*\ninvalid\n')
        self.assertIn(('tcp', '::', 3389), netwatch.exposed_listeners(rows))


class LogTests(unittest.TestCase):
    def test_month_cleanup_only_removes_old_owned_log_names(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ('events-2026-11.jsonl', 'events-2026-11.jsonl.1',
                         'events-2026-12.jsonl', 'events-2027-01.jsonl', 'notes.txt', 'firewall.json'):
                (root / name).write_text('keep or delete')
            log = netwatch.EventLog(root)
            log.cleanup('2026-12')
            self.assertFalse((root / 'events-2026-11.jsonl').exists())
            self.assertFalse((root / 'events-2026-11.jsonl.1').exists())
            for name in ('events-2026-12.jsonl', 'events-2027-01.jsonl', 'notes.txt', 'firewall.json'):
                self.assertTrue((root / name).exists())

    def test_log_is_bounded_and_mode_private(self):
        with tempfile.TemporaryDirectory() as directory:
            log = netwatch.EventLog(directory, max_bytes=1)
            for number in range(6):
                log.write('test', {'n': number})
            logs = list(Path(directory).glob('events-*'))
            self.assertEqual(len(logs), 3)
            self.assertTrue(all(p.stat().st_mode & 0o777 == 0o600 for p in logs))


class FirewallTests(unittest.TestCase):
    def test_missing_and_stale_snapshots_never_mean_safe(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'snapshot.json'
            self.assertEqual(netwatch.firewall_snapshot(path)['state'], 'unknown')
            path.write_text(json.dumps({'timestamp': time.time() - 1000, 'checks': {'a': True}}))
            with patch.object(Path, 'lstat', return_value=type('Stat', (), {
                'st_mode': 0o100644, 'st_uid': 0, 'st_size': 100})()):
                self.assertEqual(netwatch.firewall_snapshot(path)['state'], 'stale')

    def test_guard_does_not_accept_unknown_or_more_permissive_chain(self):
        self.assertFalse(audit.guard_interfaces({'nftables': []}))
        doc = {'nftables': [
            {'chain': {'family': 'inet', 'name': 'forward', 'hook': 'forward', 'prio': -10}},
            {'rule': {'chain': 'forward', 'expr': [
                {'match': {'left': {'ct': {'key': 'state'}}, 'op': 'in',
                           'right': {'set': ['established', 'related']}}}, {'return': None}]}},
            {'rule': {'chain': 'forward', 'expr': [
                {'match': {'left': {'meta': {'key': 'iifname'}}, 'op': '==',
                           'right': {'set': ['wlp2s0', 'enp4s0']}}}, {'drop': None}]}}]}
        self.assertEqual(audit.guard_interfaces(doc), {'wlp2s0', 'enp4s0'})
        doc['nftables'][1]['rule']['expr'][0]['match']['right']['set'].append('new')
        self.assertFalse(audit.guard_interfaces(doc))


class MonitorTests(unittest.TestCase):
    def test_unchanged_state_does_not_generate_repeated_log_writes(self):
        class FakeLog:
            def __init__(self): self.events = []
            def write(self, *args): self.events.append(args)
        log = FakeLog()
        monitor = netwatch.Monitor(log, notifications=False)
        for _ in range(100): monitor.update('remote_sessions', [])
        self.assertEqual(len(log.events), 1)
        monitor.update('remote_sessions', [{'session': 'remote-test'}])
        self.assertEqual(len(log.events), 2)


if __name__ == '__main__':
    unittest.main()
