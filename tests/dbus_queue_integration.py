#!/usr/bin/python3
"""Opt-in integration test, MUST run under fresh dbus-run-session.
Uses only a fake notification daemon and fake GNOME lock service.
Waits for the actual 30 second deadline (roughly 35 seconds total).
"""
import dbus
import dbus.service
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from dbus.mainloop.glib import DBusGMainLoop
from gi.repository import GLib

ROOT=Path(__file__).resolve().parents[1]
N='org.freedesktop.Notifications'
P='/org/freedesktop/Notifications'
L='org.gnome.ScreenSaver'
LP='/org/gnome/ScreenSaver'
Q='org.j0schi.WatchQueue'
QP='/org/j0schi/WatchQueue'

def fake():
    DBusGMainLoop(set_as_default=True)
    bus=dbus.SessionBus()
    notifications=dbus.service.BusName(N,bus=bus,do_not_queue=True)
    screensaver=dbus.service.BusName(L,bus=bus,do_not_queue=True)
    class Lock(dbus.service.Object):
        active=True
        @dbus.service.method(L,in_signature='',out_signature='b')
        def GetActive(self):return self.active
        @dbus.service.method(L,in_signature='b',out_signature='')
        def TestLock(self,value):self.active=bool(value)
    lock=Lock(screensaver,LP)
    class Fake(dbus.service.Object):
        active=None
        serial=0
        operations=[]
        @dbus.service.signal(N,signature='uu')
        def NotificationClosed(self,nid,reason):pass
        @dbus.service.method(N,in_signature='susssasa{sv}i',out_signature='u')
        def Notify(self,app,replaces,icon,summary,body,actions,hints,timeout):
            replaces=int(replaces)
            if replaces:
                assert self.active==replaces, 'invalid replacement'
                nid=replaces
            else:
                assert self.active is None, 'multiple simultaneous notifications'
                self.serial+=1;nid=self.serial
            self.active=nid
            assert not list(actions) and int(timeout)==0
            self.operations.append(dict(op='notify',app=str(app),id=nid,replaces=replaces,
                                        body=str(body),urgency=int(hints['urgency']),t=time.monotonic()))
            return dbus.UInt32(nid)
        @dbus.service.method(N,in_signature='u',out_signature='')
        def CloseNotification(self,nid):
            assert self.active==int(nid), 'wrong notification id closed'
            self.active=None
            self.operations.append(dict(op='close',id=int(nid),t=time.monotonic()))
            self.NotificationClosed(nid,dbus.UInt32(3))
        @dbus.service.method(N,in_signature='',out_signature='s')
        def TestSnapshot(self):
            return json.dumps(self.operations)
        @dbus.service.method(N,in_signature='',out_signature='')
        def TestDismiss(self):
            nid=self.active;assert nid is not None
            self.active=None
            self.operations.append(dict(op='manual',id=nid,t=time.monotonic()))
            self.NotificationClosed(dbus.UInt32(nid),dbus.UInt32(2))
    daemon=Fake(notifications,P)
    GLib.MainLoop().run()


def wait_for(fn,limit,desc):
    deadline=time.monotonic()+limit
    while time.monotonic()<deadline:
        try:
            value=fn()
            if value:return value
        except dbus.DBusException:
            pass
        time.sleep(.1)
    raise AssertionError('timeout: '+desc)


def integration():
    # Running on the actual user bus is forbidden. dbus-run-session exports
    # a private /tmp socket rather than the normal /run/user/<uid>/bus.
    address=os.environ.get('DBUS_SESSION_BUS_ADDRESS','')
    assert address.startswith('unix:path=/tmp/dbus-'),address
    bus=dbus.SessionBus()
    assert not bus.name_has_owner(N)
    with tempfile.TemporaryDirectory(prefix='watchqueue-dbus-test-') as temp:
        processes=[]
        def run(args):
            p=subprocess.Popen(['/usr/bin/python3','-I',*args],
                stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,text=True)
            processes.append(p);return p
        def finish(p):
            p.terminate()
            try:p.wait(timeout=5)
            except subprocess.TimeoutExpired:p.kill();p.wait()
        def event(idx,source,body,critical=False):
            return dict(id=f'{idx:032x}',source=source,title='Synthetic',body=body,
                        level='critical' if critical else 'normal',sound=False,
                        volume=70,repeats=2,key='')
        try:
            run([str(Path(__file__).resolve()),'--fake'])
            wait_for(lambda:bus.name_has_owner(N),5,'fake notification service')
            d=dbus.Interface(bus.get_object(N,P),N)
            lock=dbus.Interface(bus.get_object(L,LP),L)
            state=str(Path(temp)/'queue.sqlite3')
            def start_broker():
                p=run([str(ROOT/'watch_queue.py'),'--broker','--state',state])
                wait_for(lambda:bus.name_has_owner(Q),5,'queue service')
                return p
            broker=start_broker()
            def submit(events):
                result=subprocess.run(['/usr/bin/python3','-I',str(ROOT/'watch_queue.py'),'--client'],
                            input=json.dumps(events),text=True,capture_output=True,check=True,timeout=5)
                return json.loads(result.stdout)
            def snapshot():return json.loads(str(d.TestSnapshot()))
            p1=event(1,'ProcessWatch','critical sample',True)
            n1=event(2,'Netwatch','network sample')
            p2=event(3,'ProcessWatch','next process')
            assert len(submit([p1,n1,p2]))==3
            time.sleep(1.2);assert snapshot()==[], 'queued notices displayed while locked'
            lock.TestLock(False)
            wait_for(lambda:len(snapshot())>=1,5,'first notice')
            first=snapshot()[0]
            assert first['app']=='ProcessWatch' and first['urgency']==2
            dup=event(4,'ProcessWatch','critical sample',True)
            submit([dup]);wait_for(lambda:len(snapshot())>=2,5,'coalesced replacement')
            second=snapshot()[1]
            assert second['id']==first['id'] and second['replaces']==first['id'] and 'Повторений: 2' in second['body']
            # Restart only the queue; the displayed fake notification remains.
            finish(broker);wait_for(lambda:not bus.name_has_owner(Q),5,'broker released name')
            broker=start_broker()
            time.sleep(1.2);assert len(snapshot())==2,'broker restart duplicated notice'
            wait_for(lambda:len(snapshot())>=4,35,'real 30-second timeout and next notice')
            events=snapshot()
            assert events[2]['op']=='close' and events[2]['id']==first['id']
            elapsed=events[2]['t']-first['t']
            assert 29.9<=elapsed<=32.0,elapsed
            assert events[3]['app']=='Netwatch' and events[3]['urgency']==1
            d.TestDismiss();wait_for(lambda:len(snapshot())>=6,5,'manual dismissal advanced queue')
            assert snapshot()[5]['app']=='ProcessWatch'
            lock.TestLock(True);wait_for(lambda:len(snapshot())>=7,5,'lock retained active item')
            assert snapshot()[-1]['op']=='close'
            time.sleep(.8);assert len(snapshot())==7
            lock.TestLock(False);wait_for(lambda:len(snapshot())>=8,5,'unlock resumed retained item')
            assert snapshot()[7]['app']=='ProcessWatch'
            d.TestDismiss();time.sleep(.8)
            assert snapshot()[-1]['op']=='manual'
            print('PASS: private D-Bus FIFO, same-ID replacement/count, real CloseNotification after %.3f seconds, lock/unlock, restart, manual close, urgency; no live desktop.'%elapsed)
        finally:
            for p in reversed(processes):
                if p.poll() is None:finish(p)
                if p.stderr:
                    err=p.stderr.read()
                    if err:print(err,file=sys.stderr)

if __name__=='__main__':
    if '--fake' in sys.argv:fake()
    else:integration()
