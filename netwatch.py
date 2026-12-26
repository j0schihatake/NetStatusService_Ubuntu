#!/usr/bin/python3
"""Local network observation; absence of alerts is not proof of no intrusion."""
import argparse
from collections import Counter
from contextlib import contextmanager
import datetime as dt
import fcntl
import gzip
import hashlib
import importlib.util
import pwd
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import threading
import time
import zlib

REMOTE_UNITS = ('ssh.service', 'ssh.socket', 'sshd.service',
                'gnome-remote-desktop.service', 'xrdp.service', 'x11vnc.service')
KNOWN_REMOTE_PORTS = {22, 3389, 5900, 5901}
DAY_NAME = re.compile(r'events-(\d{4}-\d{2}-\d{2})\.jsonl(?:\.[1-9]\d{0,8})?\Z')
MONTH_NAME = re.compile(r'events-(\d{4}-\d{2})\.jsonl(?:\.[12])?\Z')
TEXT_ARCHIVE = re.compile(r'netwatch-(\d{4}-\d{2})\.log(?:\.gz)?\Z')
RETENTION = dt.timedelta(days=30)
MAX_LINE_BYTES = 256 * 1024
DEFAULT_HISTORY_BUDGET = 256 * 1024 * 1024
KNOWN_EVENT_KINDS = frozenset({'started', 'stopped', 'listeners', 'possible_inbound',
    'remote_sessions', 'services', 'active_remote_services', 'firewall',
    'socket_collection_error', 'security_collection_error', 'confirmed_remote_service','network_routes','network_dns','network_forwarding','network_proxy','network_configuration_unavailable'})
LEGACY_EVENT_KINDS = {
    'START': 'started', 'STOP': 'stopped', 'BASELINE': 'baseline', 'HEARTBEAT': 'heartbeat',
    'ROTATE': 'rotation', 'INBOUND': 'possible_inbound', 'SYN-RECV': 'syn_received',
    'NEW LISTEN': 'listener_added', 'LAN peer': 'lan_peer', 'DOCKER-DNS': 'docker_dns',
    'WIFI': 'wifi', 'BT CONNECT': 'bluetooth_connected', 'BT DISCONNECT': 'bluetooth_disconnected',
    'BT PAIRED': 'bluetooth_paired', 'BT UNPAIRED': 'bluetooth_unpaired', 'BT ADAPTER': 'bluetooth_adapter',
    'USB ATTACH': 'usb_attached', 'USB DETACH': 'usb_detached',
    'INPUT ATTACH': 'input_attached', 'INPUT DETACH': 'input_detached',
    'LINK REMOVED': 'link_removed', 'LINK': 'link', 'NEIGHBOR': 'network_neighbor',
}
KNOWN_EVENT_KINDS |= frozenset(LEGACY_EVENT_KINDS.values())


def command(args):
    result = subprocess.run(args, capture_output=True, text=True, timeout=4,
                            env={**os.environ, 'LC_ALL': 'C', 'LANG': 'C'})
    if result.returncode:
        raise RuntimeError(args[0] + ' failed: ' + result.stderr.strip()[:160])
    return result.stdout


def endpoint(value):
    host, port = value.rsplit(':', 1)
    host = host.strip('[]').split('%', 1)[0]
    return host, int(port) if port.isdigit() else None


def address(value):
    try:
        result = ipaddress.ip_address(value)
        return result.ipv4_mapped if isinstance(result, ipaddress.IPv6Address) and result.ipv4_mapped else result
    except ValueError:
        return None


def parse_sockets(text):
    rows = []
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 6 or fields[0] not in ('tcp', 'udp'):
            continue
        try:
            local, peer = endpoint(fields[4]), endpoint(fields[5])
        except (ValueError, IndexError):
            continue
        rows.append((fields[0], fields[1], *local, *peer))
    return rows


def exposed_listeners(rows):
    result = set()
    for proto, state, host, port, _, _ in rows:
        ip = address(host)
        if port is not None and (state == 'LISTEN' or proto == 'udp') and not (ip and ip.is_loopback):
            result.add((proto, host, port))
    return result


def possible_inbound(rows):
    """Port matching is a heuristic, not authoritative packet direction."""
    listeners = [(host, port) for proto, state, host, port, _, _ in rows
                 if proto == 'tcp' and state == 'LISTEN']
    result = set()
    for proto, state, local, port, remote, remote_port in rows:
        peer = address(remote)
        if proto != 'tcp' or state != 'ESTAB' or not peer or peer.is_loopback:
            continue
        for bound, server_port in listeners:
            if port == server_port and (bound in ('*', '0.0.0.0', '::') or bound == local):
                result.add((local, port, remote, remote_port))
                break
    return result


def utc_now():
    return dt.datetime.now(dt.timezone.utc)


def record_time(value):
    try:
        t = dt.datetime.fromisoformat(value)
        if t.tzinfo is not None and t.utcoffset() is not None:
            return t.astimezone(dt.timezone.utc)
    except (TypeError, ValueError, OverflowError):
        pass
    return None


def month_end(value):
    try:
        first = dt.date.fromisoformat(value + '-01')
        return dt.date(first.year + (first.month == 12), first.month % 12 + 1, 1)
    except ValueError:
        return None


def legacy_message_kind(message):
    return next((kind for prefix, kind in LEGACY_EVENT_KINDS.items()
                 if message == prefix or message.startswith(prefix + ' ')), 'other')


class EventLog:
    """Private append-only shards. Rollover never overwrites a history segment."""
    def __init__(self, directory, max_bytes=10 * 1024 * 1024, clock=utc_now, create=True):
        self.directory = Path(directory)
        if create:
            self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.max_bytes = max_bytes
        self.clock = clock

    @contextmanager
    def directory_fd(self):
        fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            info = os.fstat(fd)
            if info.st_uid != os.geteuid() or info.st_mode & 0o022:
                raise PermissionError('Log directory must belong to this account and not be writable by other users')
            yield fd
        finally:
            os.close(fd)

    @staticmethod
    @contextmanager
    def locked(fd, shared=False):
        # Compatible with the installed monitor's existing .lock file.
        flags = os.O_RDONLY if shared else os.O_RDWR | os.O_CREAT
        lock = os.open('.lock', flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=fd)
        try:
            info = os.fstat(lock)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_nlink != 1 or info.st_mode & 0o022):
                raise PermissionError('Invalid NetWatch lock file')
            deadline = time.monotonic() + 5
            action = (fcntl.LOCK_SH if shared else fcntl.LOCK_EX) | fcntl.LOCK_NB
            while True:
                try:
                    fcntl.flock(lock, action)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError('NetWatch log lock busy')
                    time.sleep(0.05)
            yield
        finally:
            os.close(lock)

    def _prune(self, fd, now):
        cutoff = now - RETENTION
        for name in os.listdir(fd):
            day, month = DAY_NAME.fullmatch(name), MONTH_NAME.fullmatch(name)
            try:
                if day:
                    expiry = dt.datetime.combine(dt.date.fromisoformat(day[1]) + dt.timedelta(days=1),
                                                 dt.time(), dt.timezone.utc)
                elif month:
                    end = month_end(month[1])
                    if not end:
                        continue
                    # Old names used local calendar months: preserve all plausible
                    # time-zone offsets, plus a newer mtime, before removing a shard.
                    expiry = dt.datetime.combine(end, dt.time(), dt.timezone.utc) + dt.timedelta(hours=24)
                else:
                    continue
            except (ValueError, OverflowError):
                continue
            try:
                info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                if (stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                        and info.st_nlink == 1 and expiry <= cutoff
                        and info.st_mtime <= cutoff.timestamp()):
                    os.unlink(name, dir_fd=fd)
            except FileNotFoundError:
                continue

    def cleanup(self):
        now = self.clock().astimezone(dt.timezone.utc)
        with self.directory_fd() as fd, self.locked(fd):
            self._prune(fd, now)

    def write(self, kind, details, level='info'):
        now = self.clock().astimezone(dt.timezone.utc)
        event = {'time': now.isoformat(timespec='seconds'), 'level': level, 'kind': kind, 'details': details}
        # ASCII serialization accepts even non-UTF8 system name surrogates.
        payload = (json.dumps(event, ensure_ascii=True, separators=(',', ':')) + '\n').encode('ascii')
        if len(payload) > MAX_LINE_BYTES:
            raise ValueError('NetWatch event exceeds the maximum record size')
        with self.directory_fd() as fd, self.locked(fd):
            base = f'events-{now.date().isoformat()}.jsonl'
            for index in range(100000):
                path = base if index == 0 else base + f'.{index}'
                part = os.open(path, os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK,
                               0o600, dir_fd=fd)
                try:
                    info = os.fstat(part)
                    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1
                            or info.st_mode & 0o077):
                        raise PermissionError('Refusing an unsafe NetWatch log file')
                    size = info.st_size
                    # After an interrupted prior write, keep its bytes but don't
                    # concatenate them with the next valid JSON record.
                    sep = b'\n' if size and os.pread(part, 1, size - 1) != b'\n' else b''
                    if size and size + len(sep) + len(payload) > self.max_bytes:
                        continue
                    record = sep + payload
                    try:
                        if os.write(part, record) != len(record):
                            raise OSError('Short NetWatch log write')
                    except OSError:
                        os.ftruncate(part, size)
                        raise
                    return
                finally:
                    os.close(part)
            raise OSError('Too many NetWatch shards for this UTC day; no history deleted')


class ReadBudget(Exception):
    pass


def consume_history(path, cutoff, latest, counts, state, budget, kind_filter, text=False):
    flag = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(path, flag)
    with os.fdopen(fd, 'rb') as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1:
            raise PermissionError('History path must be a regular private file owned by this account')
        stream = gzip.GzipFile(fileobj=source, mode='rb') if path.name.endswith('.gz') else source
        try:
            while True:
                size = min(MAX_LINE_BYTES + 1, budget - state['read_bytes'] + 1)
                binary = stream.readline(size)
                if not binary:
                    return
                state['read_bytes'] += len(binary)
                if state['read_bytes'] > budget:
                    raise ReadBudget
                if len(binary) > MAX_LINE_BYTES:
                    state['invalid_records'] += 1
                    # Discard the remainder of a single overlong record, still budgeted.
                    while binary and not binary.endswith(b'\n'):
                        binary = stream.readline(min(MAX_LINE_BYTES, budget - state['read_bytes'] + 1))
                        state['read_bytes'] += len(binary)
                        if state['read_bytes'] > budget:
                            raise ReadBudget
                    continue
                if text:
                    timestamp, _, message = binary.decode('utf-8', 'replace').partition(' ')
                    kind = legacy_message_kind(message.rstrip('\r\n'))
                    level = 'unknown'
                else:
                    try:
                        data = json.loads(binary)
                    except (ValueError, UnicodeError, RecursionError):
                        state['invalid_records'] += 1
                        continue
                    if not isinstance(data, dict):
                        state['invalid_records'] += 1
                        continue
                    timestamp = data.get('time')
                    kind, level = data.get('kind'), data.get('level')
                    if not isinstance(kind, str) or kind not in KNOWN_EVENT_KINDS:
                        kind = 'other'
                    if not isinstance(level, str) or level not in ('info', 'warning', 'error'):
                        level = 'unknown'
                t = record_time(timestamp)
                if t is None:
                    state['invalid_records'] += 1
                    continue
                if not cutoff <= t <= state['until'] or (kind_filter and kind != kind_filter):
                    continue
                counts[(t.date().isoformat(), kind)] += 1
                latest.append((t, kind, level))
        finally:
            if stream is not source:
                stream.close()


def history(log, legacy_directory=None, days=30, limit=100, kind=None, budget=DEFAULT_HISTORY_BUDGET):
    """Bounded reader. Deliberately exports no endpoint, host, message or details."""
    now = log.clock().astimezone(dt.timezone.utc)
    cutoff = now - dt.timedelta(days=days)
    state = {'until': now, 'read_bytes': 0, 'invalid_records': 0, 'unreadable_files': 0,
             'file_limit_reached': False, 'byte_limit_reached': False, 'files_read': 0}
    counts = Counter()
    candidates = []
    try:
        with log.directory_fd() as fd:
            for name in os.listdir(fd):
                day, month = DAY_NAME.fullmatch(name), MONTH_NAME.fullmatch(name)
                if day:
                    try:
                        date = dt.date.fromisoformat(day[1])
                    except ValueError:
                        continue
                    if cutoff.date() <= date <= now.date():
                        candidates.append((log.directory / name, False))
                elif month and month_end(month[1]) and month[1] >= (cutoff - dt.timedelta(days=1)).strftime('%Y-%m'):
                    candidates.append((log.directory / name, False))
    except FileNotFoundError:
        pass
    # Support original Bash archives explicitly, without editing them.
    legacy_directory = Path(legacy_directory) if legacy_directory else log.directory
    if legacy_directory.is_dir() and not legacy_directory.is_symlink():
        current = legacy_directory / 'netwatch.log'
        if current.exists() or current.is_symlink():
            candidates.append((current, True))
        archive = legacy_directory / 'archive'
        if archive.is_dir() and not archive.is_symlink():
            for path in archive.iterdir():
                month = TEXT_ARCHIVE.fullmatch(path.name)
                if month and month_end(month[1]) and month[1] >= (cutoff - dt.timedelta(days=1)).strftime('%Y-%m'):
                    candidates.append((path, True))
    # Prefer newest shards if a limit is reached. The counts are marked partial
    # rather than silently presented as the complete 30-day history.
    def order(item):
        path, text = item
        m = DAY_NAME.fullmatch(path.name)
        segment = int(path.suffix[1:]) if m and path.suffix[1:].isdigit() else 0
        # For old calendar files the unsuffixed file is newest.
        prior = -int(path.suffix[1:]) if not m and path.suffix[1:].isdigit() else 0
        return (path.name[7:17] if m else (now.date().isoformat() if path.name == 'netwatch.log'
                else re.search(r'\d{4}-\d{2}', path.name)[0] + '-31'), segment, prior)
    candidates.sort(key=order, reverse=True)
    state['selected_files'] = len(candidates)
    state['file_limit_reached'] = len(candidates) > 5000
    # Keep a fixed-size min-heap of most recent events across all shards.
    import heapq
    heap_items = []
    class Newest:
        def append(self, event):
            if len(heap_items) < limit:
                heapq.heappush(heap_items, event)
            elif event > heap_items[0]:
                heapq.heapreplace(heap_items, event)
    for path, text in candidates[:5000]:
        try:
            consume_history(path, cutoff, Newest(), counts, state, budget, kind, text)
            state['files_read'] += 1
        except ReadBudget:
            state['byte_limit_reached'] = True
            break
        except (OSError, EOFError, zlib.error):
            state['unreadable_files'] += 1
    state['until'] = now.isoformat()
    state['since'] = cutoff.isoformat()
    state['source_status'] = 'present' if candidates else 'no_matching_log_files'
    state['partial'] = bool(state['invalid_records'] or state['unreadable_files']
                            or state['byte_limit_reached'] or state['file_limit_reached'])
    state['counts'] = [{'day_utc': day, 'kind': kind, 'count': n} for (day, kind), n in sorted(counts.items())]
    state['recent'] = [{'time': t.isoformat(), 'kind': k, 'level': l}
                       for t, k, l in sorted(heap_items, reverse=True)]
    return state


def remote_sessions():
    sessions = []
    for line in command(['/usr/bin/loginctl', 'list-sessions', '--no-legend', '--no-pager']).splitlines():
        session = line.split()[0]
        if not re.fullmatch(r'[A-Za-z0-9._-]+', session):
            continue
        text = command(['/usr/bin/loginctl', 'show-session', session, '-p', 'Remote',
                        '-p', 'Name', '-p', 'Service', '-p', 'RemoteHost', '-p', 'State'])
        props = dict(x.split('=', 1) for x in text.splitlines() if '=' in x)
        if props.get('Remote') == 'yes':
            sessions.append({'session': session, **props})
    return sessions


def service_states():
    states = {}
    for user, units in ((False, REMOTE_UNITS + ('ufw.service', 'local-access-guard.service')),
                        (True, ('gnome-remote-desktop.service', 'gnome-remote-desktop-headless.service'))):
        argv = ['/usr/bin/systemctl'] + (['--user'] if user else [])
        argv += ['show', '--no-pager', '-p', 'Id', '-p', 'LoadState', '-p', 'ActiveState', '-p', 'UnitFileState', *units]
        result = subprocess.run(argv, capture_output=True, text=True, timeout=5)
        if not result.stdout.strip():
            raise RuntimeError('Cannot read ' + ('user' if user else 'system') + ' service states')
        for block in result.stdout.split('\n\n'):
            props = dict(x.split('=', 1) for x in block.splitlines() if '=' in x)
            if props.get('Id'):
                states[('user:' if user else 'system:') + props['Id']] = props
    return states


def firewall_snapshot(path='/run/netwatch/firewall.json', now=None):
    now = time.time() if now is None else now
    file = Path(path)
    try:
        info = file.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            return {'state': 'untrusted', 'reason': 'Snapshot must be a root-owned regular file without group/other write access'}
        if info.st_size > 65536:
            return {'state': 'untrusted', 'reason': 'Snapshot too large'}
        data = json.loads(file.read_text())
        age = now - float(data['timestamp'])
        if not math.isfinite(age) or age < -60 or age > 180:
            return {'state': 'stale', 'reason': 'Privileged firewall verification is older than three minutes'}
        if not isinstance(data.get('checks'), dict) or not data['checks']:
            raise ValueError('Missing firewall checks')
        return {'state': 'local_checks_passed' if all(v is True for v in data['checks'].values()) else 'attention',
                'checks': data['checks'], 'notes': data.get('notes', [])}
    except FileNotFoundError:
        return {'state': 'unknown', 'reason': 'Privileged firewall audit is not installed/running'}
    except (OSError, ValueError, KeyError, TypeError):
        return {'state': 'unknown', 'reason': 'Cannot validate privileged firewall snapshot'}


NETWORK_QUERIES={
 'network_routes': (['/usr/bin/ip','-j','route','show','table','all'],['/usr/bin/ip','-j','-6','route','show','table','all'],['/usr/bin/ip','-j','rule','show'],['/usr/bin/ip','-j','-6','rule','show']),
 'network_dns': (['/usr/bin/resolvectl','dns'],['/usr/bin/resolvectl','domain'],['/usr/bin/resolvectl','default-route']),
 'network_forwarding': (['/usr/sbin/sysctl','-n','net.ipv4.ip_forward','net.ipv6.conf.all.forwarding'],),
 'network_proxy': (['/usr/bin/gsettings','get','org.gnome.system.proxy','mode'],['/usr/bin/gsettings','get','org.gnome.system.proxy','autoconfig-url'],*tuple(['/usr/bin/gsettings','get','org.gnome.system.proxy.'+scheme,key] for scheme in ('http','https','ftp','socks') for key in ('host','port'))),
}
def network_config():
    """Local read-only snapshot; persist digests, never command output or proxy credentials."""
    result={}
    for category,queries in NETWORK_QUERIES.items():
        try:
            values=[]
            for argv in queries:
                text=command(argv)
                if category=='network_routes':
                    rows=json.loads(text)
                    if not isinstance(rows,list):
                        raise ValueError('bad route data')
                    normalized=[{k:v for k,v in row.items() if k not in {'expires','cache','used','age','lastuse','error'}} for row in rows]
                    values.append(sorted(json.dumps(row,sort_keys=True) for row in normalized))
                else:
                    values.append(text.strip())
            result[category]=hashlib.sha256(json.dumps(values,sort_keys=True).encode()).hexdigest()
        except (OSError,ValueError,TypeError,AttributeError,RuntimeError,subprocess.TimeoutExpired):
            result[category]=None
    return result


def notified_units(path='/var/log/processwatch-agent/notified-remote-units.json', now=None):
    """Match only root-owned, fresh, explicitly alerted unit starts.
    No marker, permission failure or uncertainty must suppress an alert.
    """
    now=time.time() if now is None else now
    try:
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'r',encoding='utf-8') as f:
            st=os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode&0o022 or st.st_size>4096:
                return set()
            data=json.load(f)
        if not isinstance(data,dict):
            return set()
        return {k for k,t in data.items() if isinstance(k,str) and type(t) in (float,int) and math.isfinite(t) and 0<=now-t<=90}
    except (OSError,ValueError,TypeError):
        return set()


def queue_module():
    # NetWatch's installed release runs python3 -I.
    spec=importlib.util.spec_from_file_location('watch_queue',Path(__file__).with_name('watch_queue.py'))
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Monitor:
    def __init__(self, log, notifications=True, sound=True, volume=70, repeat=60, sound_categories=None, repeats=2, outbox=None, queue_api=None):
        self.log = log
        self.notifications = notifications
        self.outbox=outbox
        self.queue_api=queue_api
        self.previous = {}
        self.last_notice = {}
        self.sound=sound
        self.volume=volume
        self.repeat=repeat
        self.sound_categories=sound_categories or set()
        self.repeats=repeats
        self.last_log_error = -1000.0

    def update(self, category, value, level='info', notice=None):
        if self.previous.get(category, object()) == value:
            return
        if not self.persist(category, value, level):
            return
        self.previous[category] = value
        if notice and self.notifications:
            now=time.monotonic()
            key=(category,hashlib.sha256(json.dumps(value,sort_keys=True,default=str).encode()).hexdigest())
            self.last_notice={k:v for k,v in self.last_notice.items() if now-v<self.repeat}
            if now-self.last_notice.get(key,-100000)>=self.repeat:
                self.last_notice[key]=now
                if self.outbox is not None:
                    try:
                        event=self.queue_api.make_event(
                            'Netwatch','Netwatch: изменение сети',notice,
                            critical=level=='critical',
                            sound=self.sound and os.geteuid()!=0 and
                                  (not self.sound_categories or category in self.sound_categories),
                            volume=self.volume,repeats=self.repeats,key=key[1])
                        self.outbox.submit(event)
                    except (OSError,ValueError,TypeError) as exc:
                        print('Notification intent failed; event log preserved: '+type(exc).__name__,
                              file=sys.stderr)

    def persist(self, category, value, level='info'):
        try:
            self.log.write(category, value, level)
            return True
        except (OSError, ValueError) as exc:
            current = time.monotonic()
            if current - self.last_log_error >= 60:
                self.last_log_error = current
                print('NetWatch log append failed; will retry: ' + type(exc).__name__, file=sys.stderr)
            return False

    def sockets(self):
        rows = parse_sockets(command(['/usr/bin/ss', '-H', '-a', '-t', '-u', '-n']))
        listeners = sorted(exposed_listeners(rows))
        previous = set(tuple(x) for x in self.previous.get('listeners', []))
        # TCP LISTEN is a socket state; UDP bindings are not proof of a server.
        dangerous = [x for x in listeners if (x[0]=='tcp' or x[2] in KNOWN_REMOTE_PORTS) and x not in previous]
        self.update('listeners', listeners, 'critical' if dangerous else 'info',
                    'Новый нелокальный слушатель: '+', '.join('%s/%s'%(x[0],x[2]) for x in dangerous[:20]) + ('; ещё: '+str(len(dangerous)-20) if len(dangerous)>20 else '') if dangerous else None)
        incoming = sorted(possible_inbound(rows))
        new_incoming=set(incoming)-set(tuple(x) for x in self.previous.get('possible_inbound',[]))
        self.update('possible_inbound', incoming, 'critical' if new_incoming else 'info',
                    'Новое возможное входящее TCP-соединение. Направление не доказано; подробности в журнале.' if new_incoming else None)

    def security(self):
        sessions = remote_sessions()
        previous_sessions={x.get('session') for x in self.previous.get('remote_sessions',[])}
        new_sessions={x.get('session') for x in sessions}-previous_sessions
        self.update('remote_sessions', sessions, 'critical' if new_sessions else 'info',
                    'Обнаружен новый удалённый сеанс входа. Проверь журнал Netwatch.' if new_sessions else None)
        services = service_states()
        active = sorted(k for k, v in services.items() if v.get('ActiveState') == 'active' and
                        not k.endswith(('ufw.service', 'local-access-guard.service')))
        self.update('services', services)
        newly_active=set(active)-set(self.previous.get('active_remote_services',[]))
        # A recently delivered ProcessWatch request for this exact unit can be
        # followed by a log-only confirmation. A baseline, unknown match,
        # listener, and remote session always remain independent observations.
        matched=notified_units() & newly_active if 'active_remote_services' in self.previous else set()
        uncovered=newly_active-matched
        if matched:
            self.persist('confirmed_remote_service', sorted(matched), 'critical')
        self.update('active_remote_services', active, 'critical' if newly_active else 'info',
                    'Запущена служба удалённого доступа: '+', '.join(sorted(uncovered)) if uncovered else None)
        firewall = firewall_snapshot()
        state = firewall['state']
        notice = None
        if state == 'attention':
            notice = 'Проверка firewall обнаружила отклонение. Смотри журнал Netwatch.'
        elif state in ('unknown', 'stale', 'untrusted'):
            notice = 'Полная проверка firewall недоступна или устарела. Это не подтверждение закрытой сети.'
        self.update('firewall', firewall, 'critical' if state=='attention' else 'info' if state=='local_checks_passed' else 'warning', notice)
        config=network_config()
        self.update('network_configuration_unavailable',sorted(k for k,v in config.items() if v is None),'warning' if any(v is None for v in config.values()) else 'info')
        for category,digest in config.items():
            if digest is None:
                continue
            changed=category in self.previous and self.previous[category]!=digest
            self.update(category,digest,'critical' if changed else 'info',
                        'Подтверждено изменение: '+category if changed else None)



def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--log-dir', default=str(Path.home() / '.local/state/netwatch'))
    parser.add_argument('--interval', type=float, default=3)
    parser.add_argument('--once', action='store_true')
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--cleanup', action='store_true')
    modes.add_argument('--history', action='store_true', help='output redacted history as JSON (no network payloads)')
    modes.add_argument('--append-legacy', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--legacy-dir', type=Path)
    parser.add_argument('--days', type=int, default=30)
    parser.add_argument('--limit', type=int, default=100)
    parser.add_argument('--kind', choices=sorted(KNOWN_EVENT_KINDS | {'other'}))
    parser.add_argument('--budget-mib', type=int, default=256)
    parser.add_argument('--alert', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--no-notify', action='store_true')
    parser.add_argument('--no-sound', action='store_true')
    parser.add_argument('--sound-repeats',type=int,default=2,choices=range(1,4))
    parser.add_argument('--sound-categories',default='',help='Comma-separated event categories; empty means all critical')
    parser.add_argument('--alert-volume', type=int, default=70, choices=range(1,101), metavar='1..100')
    parser.add_argument('--alert-repeat', type=int, default=60, choices=range(1,601), metavar='1..600')
    args = parser.parse_args(argv)
    if not math.isfinite(args.interval) or not 1 <= args.interval <= 60:
        parser.error('interval must be 1..60 seconds')
    os.umask(0o077)
    if not 1 <= args.days <= 30 or not 1 <= args.limit <= 1000 or not 1 <= args.budget_mib <= 1024:
        parser.error('history bounds: days 1..30, limit 1..1000, budget 1..1024 MiB')
    log = EventLog(args.log_dir, create=not args.history)
    if args.history:
        try:
            result = history(log, args.legacy_dir, args.days, args.limit, args.kind, args.budget_mib * 1024**2)
        except (OSError, ValueError) as exc:
            print('NetWatch history unavailable: ' + type(exc).__name__, file=sys.stderr)
            return 1
        print(json.dumps(result, ensure_ascii=True))
        return 2 if result['partial'] else 0
    if args.cleanup:
        log.cleanup()
        return 0
    if args.append_legacy:
        message = sys.stdin.buffer.read(MAX_LINE_BYTES + 1)
        if len(message) > MAX_LINE_BYTES:
            parser.error('maximum legacy record size exceeded')
        line = message.decode('utf-8', 'replace').rstrip('\r\n')
        log.write(legacy_message_kind(line), {'message': line}, 'warning' if args.alert else 'info')
        return 0
    # flock does not accumulate a global list of process launches.
    with (log.directory / '.monitor.lock').open('a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print('Netwatch is already running')
            return 0
        stop = threading.Event()
        for signum in (signal.SIGTERM, signal.SIGINT):
            signal.signal(signum, lambda *_: stop.set())
        outbox = module = None
        if not args.no_notify:
            try:
                module=queue_module()
                outbox=module.Outbox(log.directory/'notification-outbox.sqlite3',
                                     pwd.getpwuid(os.geteuid()))
            except (OSError,ImportError,ValueError) as exc:
                print('Notification queue unavailable; capture continues: '+type(exc).__name__,file=sys.stderr)
        monitor = Monitor(log,not args.no_notify,not args.no_sound,args.alert_volume,args.alert_repeat,
                          set(filter(None,args.sound_categories.split(','))),args.sound_repeats,
                          outbox=outbox,queue_api=module)
        try:
            monitor.persist('started', {'interval': args.interval, 'implementation': 'python-netwatch',
                                  'limitations': 'No intrusion-free guarantee; no external reachability test'})
            print('Netwatch started; state changes only; full firewall status requires root audit', flush=True)
            next_security = 0
            while not stop.is_set():
                try:
                    monitor.sockets()
                    monitor.update('socket_collection_error', None)
                except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as error:
                    monitor.update('socket_collection_error', str(error), 'warning')
                if time.monotonic() >= next_security:
                    try:
                        monitor.security()
                        monitor.update('security_collection_error', None)
                    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as error:
                        monitor.update('security_collection_error', str(error), 'warning')
                    next_security = time.monotonic() + 30
                if args.once:
                    print(json.dumps(monitor.previous, ensure_ascii=False, indent=2))
                    return 0
                stop.wait(args.interval)
            monitor.persist('stopped', {})
        finally:
            if outbox is not None:
                outbox.close()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
