#!/usr/bin/env python3
import datetime as dt
import gzip
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('netwatch', ROOT / 'netwatch.py')
mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)


def t(s):
    return dt.datetime.fromisoformat(s + '+00:00')


def create(path, data, mtime=None):
    path.write_bytes(data)
    path.chmod(0o600)
    if mtime is not None:
        os.utime(path, (mtime.timestamp(), mtime.timestamp()))


def record(instant, kind='listeners', details=None):
    return (json.dumps({'time': instant.isoformat(), 'kind': kind, 'level':'info',
                        'details': details}) + '\n').encode()


class LogTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.now = t('2027-01-01T12:00:00')
        self.log = mod.EventLog(self.root, clock=lambda: self.now)

    def test_first_write_after_new_year_keeps_previous_month(self):
        self.now = t('2026-12-31T23:59:59')
        self.log.write('started', {'secret': '192.0.2.7'})
        create(self.root / 'events-2026-12.jsonl.1', record(self.now), mtime=self.now)
        self.now = t('2027-01-01T00:00:01')
        self.log.write('listeners', ['192.0.2.222'])
        result = mod.history(self.log, limit=2)
        self.assertEqual(sum(x['count'] for x in result['counts']), 3)
        self.assertEqual(result['recent'][0]['time'], self.now.isoformat())
        self.assertNotIn('192.0.2', json.dumps(result))
        self.assertTrue((self.root / 'events-2026-12-31.jsonl').exists())
        self.assertTrue((self.root / 'events-2027-01-01.jsonl').exists())
        self.assertTrue((self.root / 'events-2026-12.jsonl.1').exists())

    def test_rolling_cutoff_and_valid_old_names(self):
        before = t('2026-12-01T23:59:00')
        early = t('2026-12-02T00:00:00')
        late = t('2026-12-02T13:00:00')
        names = {
            'events-2026-12-01.jsonl.3': (before, before),
            'events-2026-12-02.jsonl': (early, early),
            'events-2026-12-02.jsonl.1': (late, late),
            'events-2026-10.jsonl.2': (t('2026-10-20T10:00:00'), before),
            'events-2026-11.jsonl': (t('2026-11-30T23:00:00'), before),
            'events-2026-12.jsonl': (before, before),
            'events-2026-44-20.jsonl': (before, before),
            'events-2026-10.jsonl.3': (before, before),  # not a legacy NetWatch shard
            'events-2026-10-22.jsonl': (before, self.now),  # formerly touched, preserve
            'unrelated.txt': (before, before),
        }
        for name, (stamp, mtime) in names.items():
            create(self.root / name, record(stamp), mtime)
        (self.root / 'events-2026-11-01.jsonl').symlink_to('unrelated.txt')
        self.log.cleanup()
        for name in ('events-2026-12-01.jsonl.3', 'events-2026-10.jsonl.2', 'events-2026-11.jsonl'):
            self.assertFalse((self.root / name).exists(), name)
        for name in set(names) - {'events-2026-12-01.jsonl.3', 'events-2026-10.jsonl.2', 'events-2026-11.jsonl'}:
            self.assertTrue((self.root / name).exists(), name)
        self.assertTrue((self.root / 'events-2026-11-01.jsonl').is_symlink())
        r = mod.history(self.log)
        self.assertEqual(sum(x['count'] for x in r['counts']), 1)
        self.assertEqual(r['recent'][0]['time'], late.isoformat())

    def test_many_size_rotations_and_restart_never_discard_events(self):
        for n in range(12):
            log = mod.EventLog(self.root, max_bytes=1, clock=lambda: self.now)
            log.write('listeners', {'ordinal': n})
        paths = list(self.root.glob('events-*.jsonl*'))
        self.assertEqual(len(paths), 12)
        self.assertTrue(all(p.stat().st_mode & 0o777 == 0o600 for p in paths))
        self.assertEqual(sorted(json.loads(p.read_text())['details']['ordinal'] for p in paths), list(range(12)))
        r = mod.history(self.log, limit=3)
        self.assertEqual(r['counts'][0]['count'], 12)
        self.assertEqual(len(r['recent']), 3)
        self.assertFalse(r['partial'])

    def test_history_merges_bash_archive_and_json_but_never_exports_values(self):
        legacy = self.root / 'legacy'
        (legacy / 'archive').mkdir(parents=True)
        with gzip.open(legacy / 'archive' / 'netwatch-2026-12.log.gz', 'wt') as f:
            f.write('2026-12-20T16:00:00+06:00 INBOUND tcp SECRET 198.51.100.245\n')
        (legacy / 'netwatch.log').write_text('2027-01-01T12:00:00+00:00 NEIGHBOR host.example\n')
        self.log.write('remote_sessions', [{'host': '10.9.8.7', 'password': 'keep-this-out'}])
        self.log.write('system user supplied 192.0.2.99 secret', {})
        r = mod.history(self.log, legacy)
        kinds = {x['kind'] for x in r['counts']}
        self.assertEqual(kinds, {'possible_inbound', 'network_neighbor', 'remote_sessions', 'other'})
        for private in ('SECRET', '198.51.100.245', 'host.example', '10.9.8.7', 'keep-this-out', '192.0.2.99'):
            self.assertNotIn(private, json.dumps(r))
        self.assertFalse(r['partial'])

    def test_history_returns_explicit_partial_result(self):
        p = self.root / 'events-2027-01-01.jsonl'
        create(p, b'garbage\n' + record(self.now))
        (self.root / 'events-2027-01-01.jsonl.2').symlink_to(p)
        r = mod.history(self.log)
        self.assertEqual(r['invalid_records'], 1)
        self.assertEqual(r['unreadable_files'], 1)
        self.assertTrue(r['partial'])
        r = mod.history(self.log, budget=11)
        self.assertTrue(r['byte_limit_reached'])
        self.assertTrue(r['partial'])

    def test_short_append_is_rolled_back(self):
        self.log.write('started', {})
        path = self.root / 'events-2027-01-01.jsonl'
        original = path.read_bytes()
        real_write = os.write
        def write_short(fd, value):
            return real_write(fd, value[:9])
        with patch.object(mod.os, 'write', side_effect=write_short):
            with self.assertRaises(OSError):
                self.log.write('listeners', {})
        self.assertEqual(path.read_bytes(), original)
        self.log.write('listeners', {})
        self.assertEqual(len(path.read_bytes().splitlines()), 2)

    def test_process_retries_same_observation_after_log_failure(self):
        class Flaky:
            events=[]
            attempts=0
            def write(self, kind, value, level):
                self.attempts += 1
                if self.attempts == 1:
                    raise OSError('private endpoint should not be printed')
                self.events.append((kind, value, level))
        log = Flaky()
        monitor = mod.Monitor(log, notifications=False)
        monitor.update('listeners', ['x'])
        monitor.update('listeners', ['x'])
        monitor.update('listeners', ['x'])
        self.assertEqual(log.events, [('listeners', ['x'], 'info')])
        self.assertEqual(log.attempts, 2)

    def test_cli_in_isolated_python_and_explicit_empty_history(self):
        base = ['/usr/bin/python3', '-I', str(ROOT / 'netwatch.py'), '--log-dir', str(self.root)]
        r = subprocess.run(base + ['--history'], capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(r.stdout)['source_status'], 'no_matching_log_files')
        subprocess.run(base + ['--append-legacy', '--alert'], input='WIFI private-ssid\n',
                       capture_output=True, text=True, check=True)
        r = subprocess.run(base + ['--history'], capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(r.stdout)['recent'][0]['kind'], 'wifi')
        self.assertNotIn('private-ssid', r.stdout)


if __name__ == '__main__':
    unittest.main()
