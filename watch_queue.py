#!/usr/bin/python3
"""Durable, user-session-only shared ProcessWatch/NetWatch notification queue.

No notification is an approval.  Capture never waits on the desktop bus or
sound; the outbox worker retains unacknowledged requests in private storage.
This module is identical in both repositories; the broker runs once.
"""
import argparse
import hashlib
import html
import json
import os
import pwd
import queue
import re
import sqlite3
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path

SERVICE = 'org.j0schi.WatchQueue'
OBJECT = '/org/j0schi/WatchQueue'
NOTIFY_SERVICE = 'org.freedesktop.Notifications'
NOTIFY_OBJECT = '/org/freedesktop/Notifications'
DISPLAY_SECONDS = 30
BATCH = 16
MAX_REQUEST = 4 * 1024 * 1024
ICON = {'ProcessWatch': 'utilities-system-monitor', 'Netwatch': ''}
ID_PATTERN = re.compile(r'^[a-f0-9]{32}$')
MAX_BODY = 16000


def connect_db(path):
    path = Path(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.parent.is_symlink() or path.is_symlink():
        raise ValueError('refusing symlinked queue storage')
    conn = sqlite3.connect(path, timeout=1)
    os.chmod(path, 0o600)
    conn.row_factory = sqlite3.Row
    conn.execute('PRAGMA synchronous=FULL')
    return conn


def validate_event(e):
    if not isinstance(e, dict) or set(e) != {'id', 'source', 'title', 'body',
            'level', 'sound', 'volume', 'repeats', 'key'}:
        raise ValueError('invalid event fields')
    if not isinstance(e['id'], str) or not ID_PATTERN.fullmatch(e['id']):
        raise ValueError('invalid event id')
    if e['source'] not in ICON or e['level'] not in ('normal', 'critical'):
        raise ValueError('invalid source or urgency')
    for k, limit in [('title', 512), ('body', MAX_BODY), ('key', 128)]:
        if not isinstance(e[k], str) or len(e[k]) > limit or '\x00' in e[k]:
            raise ValueError('invalid ' + k)
    if type(e['sound']) is not bool or type(e['volume']) is not int or not 1 <= e['volume'] <= 100:
        raise ValueError('invalid sound')
    if type(e['repeats']) is not int or not 1 <= e['repeats'] <= 3:
        raise ValueError('invalid repeats')
    return e


def make_event(source, title, body, *, critical=False, sound=False,
               volume=70, repeats=2, key=''):
    # Existing display text is already bounded; full detail stays in source logs.
    e = {'id': uuid.uuid4().hex, 'source': source, 'title': title[:512],
         'body': body[:MAX_BODY], 'level': 'critical' if critical else 'normal',
         'sound': bool(critical and sound), 'volume': volume, 'repeats': repeats,
         'key': key[:128]}
    return validate_event(e)


def canonical(e):
    return json.dumps(e, ensure_ascii=True, sort_keys=True, separators=(',', ':'))


def fingerprint(e):
    # A caller may distinguish otherwise identical notices for distinct
    # network state transitions with a hash.  Never merge different urgency.
    return hashlib.sha256(canonical({k:v for k,v in e.items() if k != 'id'}).encode()).hexdigest()


class QueueStore:
    """Single-threaded SQLite broker store; receipts make retries idempotent."""
    def __init__(self, path):
        self.db = connect_db(path)
        with self.db:
            self.db.executescript("""
                CREATE TABLE IF NOT EXISTS groups(
                  seq INTEGER PRIMARY KEY AUTOINCREMENT, fingerprint TEXT NOT NULL,
                  event TEXT NOT NULL, count INTEGER NOT NULL DEFAULT 1,
                  shown_count INTEGER NOT NULL DEFAULT 0, state TEXT NOT NULL DEFAULT 'pending',
                  owner TEXT, nid INTEGER, deadline REAL, shown_at REAL, closed_at REAL);
                CREATE TABLE IF NOT EXISTS receipts(
                  id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, group_seq INTEGER NOT NULL
                    REFERENCES groups(seq));
                CREATE UNIQUE INDEX IF NOT EXISTS only_one_active
                  ON groups(state) WHERE state='active';
                CREATE INDEX IF NOT EXISTS group_pending ON groups(state,seq);
                CREATE INDEX IF NOT EXISTS group_fingerprint ON groups(fingerprint,state);
            """)

    def submit(self, entries):
        if not isinstance(entries, list) or not 1 <= len(entries) <= BATCH:
            raise ValueError('invalid batch size')
        for e in entries:
            validate_event(e)
        result = []
        with self.db:
            for e in entries:
                fp = fingerprint(e)
                prior = self.db.execute('SELECT * FROM receipts WHERE id=?', (e['id'],)).fetchone()
                if prior:
                    if prior['fingerprint'] != fp:
                        raise ValueError('event ID reused with different content')
                    seq = prior['group_seq']
                else:
                    row = self.db.execute(
                        "SELECT seq FROM groups WHERE fingerprint=? AND state IN ('pending','active') ORDER BY seq LIMIT 1",
                        (fp,)).fetchone()
                    if row:
                        seq = row['seq']
                        self.db.execute('UPDATE groups SET count=count+1 WHERE seq=?', (seq,))
                    else:
                        seq = self.db.execute('INSERT INTO groups(fingerprint,event) VALUES (?,?)',
                                              (fp,canonical(e))).lastrowid
                    self.db.execute('INSERT INTO receipts VALUES (?,?,?)', (e['id'],fp,seq))
                row = self.db.execute('SELECT state,shown_at FROM groups WHERE seq=?', (seq,)).fetchone()
                result.append({'id': e['id'], 'state': row['state'], 'shown_at': row['shown_at']})
        return result

    def active(self):
        return self.db.execute("SELECT * FROM groups WHERE state='active'").fetchone()

    def first(self):
        return self.db.execute("SELECT * FROM groups WHERE state='pending' ORDER BY seq LIMIT 1").fetchone()

    def reserve(self, seq, owner):
        # Record before Notify. If a crash loses the returned ID, do not
        # blindly open a second banner on the same notification daemon.
        with self.db:
            self.db.execute("UPDATE groups SET state='active',owner=?,nid=NULL,deadline=NULL WHERE seq=? AND state='pending'",
                            (owner,seq))

    def shown(self, seq, nid, deadline, wall, count):
        with self.db:
            self.db.execute('UPDATE groups SET nid=?,deadline=?,shown_at=?,shown_count=? WHERE seq=?',
                            (nid,deadline,wall,count,seq))

    def replace(self, seq, nid, count):
        with self.db:
            self.db.execute('UPDATE groups SET nid=?,shown_count=? WHERE seq=?', (nid,count,seq))

    def requeue(self, seq):
        with self.db:
            self.db.execute("UPDATE groups SET state='pending',owner=NULL,nid=NULL,deadline=NULL,shown_count=0 WHERE seq=?",
                            (seq,))

    def close(self, seq, wall):
        with self.db:
            self.db.execute("UPDATE groups SET state='closed',closed_at=? WHERE seq=?", (wall,seq))

    def prune_closed(self, cutoff):
        with self.db:
            self.db.execute("DELETE FROM receipts WHERE group_seq IN (SELECT seq FROM groups WHERE state='closed' AND closed_at<?)", (cutoff,))
            self.db.execute("DELETE FROM groups WHERE state='closed' AND closed_at<?", (cutoff,))

    def close_db(self):
        self.db.close()


class NotificationEngine:
    """Deterministic queue state machine; no desktop bus is needed for tests."""
    def __init__(self, store, desktop, *, clock=time.monotonic, wall=time.time,
                 play=lambda e: None, warn=lambda message: None):
        self.store, self.desktop = store, desktop
        self.clock, self.wall, self.play, self.warn = clock,wall,play,warn
        self.last_warning = None

    def _warn(self, message):
        if self.last_warning != message:
            self.last_warning = message
            self.warn(message)

    def tick(self):
        # Identity contains both D-Bus session ID and unique notification
        # owner, preventing a stale ID from closing another daemon's banner.
        identity = self.desktop.identity()
        active = self.store.active()
        if active and identity != active['owner']:
            if identity is None:
                # Can't prove the old daemon is gone yet; keep evidence.
                return
            self.store.requeue(active['seq'])
            active = None
        if identity is None:
            return
        locked = self.desktop.locked()
        if locked is None:
            # GNOME lock state unavailable; wait, don't silently expire alerts.
            return
        if active:
            if active['nid'] is None:
                self._warn('Notification ID uncertain; retaining queue until daemon identity changes')
                return
            if locked or self.clock() >= active['deadline']:
                try:
                    self.desktop.close(identity, active['nid'])
                except Exception:
                    self._warn('Notification close failed; no next item displayed')
                    return
                if locked:
                    self.store.requeue(active['seq'])
                else:
                    self.store.close(active['seq'], self.wall())
                self.last_warning = None
                active = None
            elif active['count'] > active['shown_count']:
                try:
                    nid = self.desktop.show(identity, json.loads(active['event']), active['count'], active['nid'])
                except Exception:
                    self._warn('Notification replacement failed; retaining current ID')
                    return
                if nid != active['nid']:
                    # Spec requires same ID for a replacement. Do not allow a
                    # nonconforming server to leave an unknown extra notification.
                    try:
                        self.desktop.close(identity, nid)
                    except Exception:
                        self._warn('Unexpected replacement ID could not be closed')
                    return
                self.store.replace(active['seq'], nid, active['count'])
                self.last_warning = None
                return
            else:
                return
        if locked:
            return
        row = self.store.first()
        if not row:
            return
        self.store.reserve(row['seq'], identity)
        event = json.loads(row['event'])
        try:
            nid = self.desktop.show(identity, event, row['count'], 0)
            if type(nid) is not int or not 0 < nid < 2**32:
                raise ValueError('invalid notification ID')
        except Exception:
            # A D-Bus timeout may have occurred after the server created a
            # notification. Without a valid ID we cannot safely show another.
            self._warn('Notify did not yield an ID; retaining queue until daemon identity changes')
            return
        self.store.shown(row['seq'], nid, self.clock()+DISPLAY_SECONDS, self.wall(), row['count'])
        self.last_warning = None
        if event['sound']:
            self.play(event)

    def notification_closed(self, identity, nid, reason):
        # No ActionInvoked handlers, no privileged operations, no approval.
        active = self.store.active()
        if active and active['owner']==identity and active['nid']==nid and reason in (1,2,3,4):
            self.store.close(active['seq'], self.wall())
            return True
        return False


class DBusDesktop:
    def __init__(self, bus):
        import dbus
        self.bus = bus
        self.dbus = dbus
        self.daemon = dbus.Interface(bus.get_object('org.freedesktop.DBus','/org/freedesktop/DBus'),
                                     'org.freedesktop.DBus')
        self.bus_id = str(self.daemon.GetId(timeout=1))

    def identity(self):
        try:
            return self.bus_id+'|'+str(self.daemon.GetNameOwner(NOTIFY_SERVICE, timeout=1))
        except self.dbus.DBusException:
            return None

    def locked(self):
        try:
            owner = self.daemon.GetNameOwner('org.gnome.ScreenSaver',timeout=1)
            service = self.bus.get_object(str(owner),'/org/gnome/ScreenSaver',
                                          follow_name_owner_changes=False)
            return bool(service.GetActive(dbus_interface='org.gnome.ScreenSaver',timeout=1))
        except self.dbus.DBusException:
            return None

    def interface(self, identity):
        if not identity.startswith(self.bus_id+'|'):
            raise ValueError('different session bus')
        # Call this exact unique owner, never an unrelated replacement daemon.
        obj = self.bus.get_object(identity.split('|',1)[1], NOTIFY_OBJECT)
        return self.dbus.Interface(obj, NOTIFY_SERVICE)

    def show(self, identity, event, count, replaces):
        d = self.dbus
        body = html.escape(event['body'])
        if count > 1:
            body += '\nПовторений: ' + str(count)
        hints = d.Dictionary({'urgency': d.Byte(2 if event['level']=='critical' else 1),
                         'suppress-sound': d.Boolean(True)},signature='sv')
        return int(self.interface(identity).Notify(event['source'],d.UInt32(replaces),ICON[event['source']],
                  html.escape(event['title']),body,d.Array([],signature='s'),hints,d.Int32(0),timeout=2))

    def close(self, identity, nid):
        try:
            self.interface(identity).CloseNotification(self.dbus.UInt32(nid),timeout=2)
        except self.dbus.DBusException as exc:
            # Protocol permits an empty error if ID no longer exists. Only
            # accept exact known "not found" replies, never transport failures.
            if exc.get_dbus_name() != 'org.freedesktop.DBus.Error.Failed' or (
                    exc.get_dbus_message().strip().lower() not in
                    ('','notification does not exist','unknown notification','notification not found')):
                raise


def play_sound(e):
    """Sound settings match the previous two watchers; never run as root."""
    if os.geteuid()==0:
        return
    def audio():
        path='/usr/share/sounds/Yaru/stereo/dialog-warning.oga'
        if not Path(path).is_file():
            path='/usr/share/sounds/freedesktop/stereo/dialog-warning.oga'
        try:
            for i in range(e['repeats']):
                if i:
                    time.sleep(.3)
                r=subprocess.run(['/usr/bin/paplay','--volume='+str(round(65536*e['volume']/100)),path],
                                 stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=3)
                if r.returncode:
                    break
        except (OSError,subprocess.SubprocessError):
            pass
    threading.Thread(target=audio,daemon=True,name='watch-queue-sound').start()


def notify_broker(db_path):
    import dbus
    import dbus.service
    from dbus.mainloop.glib import DBusGMainLoop
    from gi.repository import GLib
    DBusGMainLoop(set_as_default=True)
    bus = dbus.SessionBus()
    desktop = DBusDesktop(bus)
    # D-Bus name is exclusive; no competing broker or queued acquisition.
    name = dbus.service.BusName(SERVICE, bus=bus, do_not_queue=True)
    store = QueueStore(db_path)
    engine = NotificationEngine(store,desktop,play=play_sound,
                                warn=lambda s: print('WatchQueue:',s,flush=True))

    class Receiver(dbus.service.Object):
        @dbus.service.method(SERVICE,in_signature='s',out_signature='s',sender_keyword='sender')
        def Submit(self, encoded, sender=None):
            if int(desktop.daemon.GetConnectionUnixUser(sender,timeout=1))!=os.geteuid():
                raise dbus.exceptions.DBusException('wrong session uid')
            if len(encoded) > MAX_REQUEST:
                raise ValueError('request too large')
            result = store.submit(json.loads(str(encoded)))
            return canonical(result)

    receiver = Receiver(name,OBJECT)
    def closed(nid,reason,sender=None):
        if engine.notification_closed(desktop.bus_id+'|'+str(sender),int(nid),int(reason)):
            GLib.idle_add(lambda: (tick(),False)[1])
    bus.add_signal_receiver(closed, signal_name='NotificationClosed',
                            dbus_interface=NOTIFY_SERVICE,path=NOTIFY_OBJECT,sender_keyword='sender')
    next_prune = [0.]
    def tick():
        try:
            if time.monotonic() >= next_prune[0]:
                store.prune_closed(time.time()-30*86400)
                next_prune[0] = time.monotonic()+3600
            engine.tick()
        except (sqlite3.Error,ValueError,OSError,dbus.DBusException) as exc:
            engine._warn('Queue state unavailable: '+type(exc).__name__)
        return True
    GLib.timeout_add(500,tick)
    loop=GLib.MainLoop()
    disconnected=[False]
    def lost_bus(_connection):
        disconnected[0]=True
        loop.quit()
    bus.call_on_disconnection(lost_bus)
    try:
        loop.run()
    finally:
        store.close_db()
    if disconnected[0]:
        raise SystemExit(1)  # user unit retries on a new session bus



def send_batch(entries, account):
    """Run a local session-bus client as the monitored user, outside capture."""
    env = {'PATH':'/usr/bin:/bin','HOME':account.pw_dir,
           'XDG_RUNTIME_DIR':'/run/user/'+str(account.pw_uid),
           'DBUS_SESSION_BUS_ADDRESS':'unix:path=/run/user/%d/bus'%account.pw_uid,
           'PYTHONDONTWRITEBYTECODE':'1'}
    kwargs = {}
    if os.geteuid()==0:
        kwargs.update(user=account.pw_uid, group=account.pw_gid,
                      extra_groups=os.getgrouplist(account.pw_name,account.pw_gid))
    elif os.geteuid()!=account.pw_uid:
        raise PermissionError('queue transport must be same user')
    r=subprocess.run(['/usr/bin/python3','-I',str(Path(__file__).resolve()),'--client'],
                     input=canonical(entries),text=True, capture_output=True, timeout=4,
                     check=True, env=env,**kwargs)
    return json.loads(r.stdout)


def client():
    import dbus
    data=sys.stdin.read(MAX_REQUEST+1)
    if len(data)>MAX_REQUEST:
        raise ValueError('request too large')
    bus=dbus.SessionBus()
    obj=bus.get_object(SERVICE,OBJECT)
    result=obj.Submit(data,dbus_interface=SERVICE,timeout=3)
    sys.stdout.write(str(result))


class Outbox:
    """A producer worker: no D-Bus, subprocess or sound waits in capture.

    Durable entries survive restart or missing session. The thread serializes
    incoming intents to disk before delivery; graceful shutdown drains memory.
    Raw watcher logs are independently preserved if storage itself fails.
    """
    def __init__(self,path,account,*,transport=send_batch,on_displayed=None, warn=None):
        self.path=Path(path)
        self.account=account
        self.transport=transport
        self.on_displayed=on_displayed or (lambda metadata,wall: None)
        self.warn=warn or (lambda s: print('WatchQueue outbox:',s,file=sys.stderr,flush=True))
        self.incoming=queue.SimpleQueue()
        self.wake=threading.Event()
        self.stopping=threading.Event()
        self.thread=threading.Thread(target=self._run,daemon=True,name='watch-queue-outbox')
        self.thread.start()

    def submit(self,event,metadata=None):
        validate_event(event)
        self.incoming.put((dict(event),dict(metadata or {})))
        self.wake.set()

    def _open(self):
        db=connect_db(self.path)
        with db:
            db.execute("""CREATE TABLE IF NOT EXISTS outbox(
                seq INTEGER PRIMARY KEY AUTOINCREMENT,id TEXT NOT NULL UNIQUE,
                event TEXT NOT NULL,metadata TEXT NOT NULL,accepted INTEGER NOT NULL DEFAULT 0)""")
        return db

    def _run(self):
        db=None
        unpersisted=[]
        last_warning=None
        while True:
            self.wake.clear()
            while True:
                try:
                    unpersisted.append(self.incoming.get_nowait())
                except queue.Empty:
                    break
            try:
                if db is None:
                    db=self._open()
                with db:
                    for event,meta in unpersisted:
                        db.execute('INSERT OR IGNORE INTO outbox(id,event,metadata) VALUES (?,?,?)',
                                   (event['id'],canonical(event),canonical(meta)))
                unpersisted.clear()
                if self.stopping.is_set() and self.incoming.empty():
                    break
                rows=db.execute('SELECT * FROM outbox ORDER BY accepted,seq LIMIT ?', (BATCH,)).fetchall()
                if rows:
                    result=self.transport([json.loads(x['event']) for x in rows],self.account)
                    expected={r['id']:r for r in rows}
                    if {r['id'] for r in result} != set(expected):
                        raise ValueError('invalid broker receipt set')
                    with db:
                        for receipt in result:
                            row=expected[receipt['id']]
                            if receipt['state'] not in ('pending','active','closed'):
                                raise ValueError('invalid broker state')
                            t=receipt.get('shown_at')
                            if type(t) in (float,int) and receipt['state'] in ('active','closed'):
                                self.on_displayed(json.loads(row['metadata']),float(t))
                                db.execute('DELETE FROM outbox WHERE id=?',(row['id'],))
                            else:
                                db.execute('UPDATE outbox SET accepted=1 WHERE id=?',(row['id'],))
                last_warning=None
            except (OSError,subprocess.SubprocessError,sqlite3.Error,ValueError,KeyError,TypeError) as exc:
                message=type(exc).__name__
                if message!=last_warning:
                    self.warn('retained pending notification: '+message)
                    last_warning=message
            if self.stopping.is_set() and not unpersisted and self.incoming.empty():
                break
            self.wake.wait(1)
        if db is not None:
            db.close()

    def close(self,timeout=5):
        self.stopping.set()
        self.wake.set()
        self.thread.join(timeout)
        if self.thread.is_alive():
            self.warn('outbox shutdown incomplete; source logs remain')
        return not self.thread.is_alive()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--client', action='store_true')
    parser.add_argument('--broker', action='store_true')
    parser.add_argument('--state',type=Path)
    args=parser.parse_args()
    os.umask(0o077)
    if args.client and not args.broker:
        client()
    elif args.broker and not args.client:
        if os.geteuid()==0:
            parser.error('broker must run in user session, not root')
        state=args.state or Path(os.environ.get('XDG_STATE_HOME',Path.home()/'.local/state'))/'watch-notification-queue/queue.sqlite3'
        notify_broker(state)
    else:
        parser.error('select --client or --broker')


if __name__=='__main__':
    main()
