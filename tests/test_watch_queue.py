"""No live desktop, network, logs or privileged operations in these tests."""
from pathlib import Path
import importlib.util
import pwd
import os
import sqlite3
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

spec=importlib.util.spec_from_file_location('watch_queue',Path(__file__).resolve().parents[1]/'watch_queue.py')
q=importlib.util.module_from_spec(spec);spec.loader.exec_module(q)


class Desktop:
    def __init__(self):
        self.owner='test-bus|:1.1';self.lock=False
        self.active={};self.operations=[];self.next=3;self.fail=False;self.fail_show=False
    def identity(self):return self.owner
    def locked(self):return self.lock
    def show(self,owner,e,count,replaces):
        if self.fail_show:raise OSError('ambiguous notify')
        assert owner==self.owner
        if replaces:
            assert replaces in self.active
            nid=replaces
        else:
            assert not self.active, 'two simultaneous notifications'
            self.next+=1;nid=self.next
        self.active[nid]=e['id']
        self.operations.append(('show',e['source'],nid,count,replaces))
        return nid
    def close(self,owner,nid):
        assert owner==self.owner
        if self.fail:raise OSError('temporarily unavailable')
        self.active.pop(nid,None)
        self.operations.append(('close',nid))


class QueueTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.path=Path(self.tmp.name)/'queue.db'
        self.store=q.QueueStore(self.path)
        self.desktop=Desktop()
        self.now=0.;self.sounds=[]
        self.engine=q.NotificationEngine(self.store,self.desktop,clock=lambda:self.now,
                                         wall=lambda:1000+self.now,play=self.sounds.append)
    def tearDown(self):
        self.store.close_db();self.tmp.cleanup()
    def add(self,source='ProcessWatch',body='example',**kw):
        e=q.make_event(source,'Notice',body,**kw)
        self.store.submit([e]);return e
    def test_fifo_both_producers_exact_30_seconds(self):
        p=self.add(critical=True,sound=True);n=self.add('Netwatch')
        self.engine.tick();nid=self.store.active()['nid']
        self.assertEqual(len(self.desktop.active),1)
        self.assertEqual(len(self.sounds),1)
        self.now=29.999;self.engine.tick()
        self.assertEqual(len(self.desktop.operations),1)
        self.now=30;self.engine.tick()
        self.assertEqual(self.desktop.operations[1],('close',nid))
        self.assertEqual(self.desktop.operations[2][1],'Netwatch')
        self.assertEqual(self.store.submit([p])[0]['state'],'closed')
        self.assertEqual(self.store.submit([n])[0]['state'],'active')
    def test_manual_close_only_correct_id_and_sender(self):
        self.add();n=self.add('Netwatch')
        self.engine.tick();nid=self.store.active()['nid']
        self.engine.notification_closed('test-bus|:1.99',nid,2)
        self.engine.notification_closed(self.desktop.owner,nid+2,2)
        self.assertEqual(self.store.active()['nid'],nid)
        self.desktop.active.pop(nid)
        self.engine.notification_closed(self.desktop.owner,nid,2)
        self.engine.tick()
        self.assertEqual(self.store.submit([n])[0]['state'],'active')
    def test_coalesce_counts_and_durable_receipt_no_deadline_extension(self):
        a=self.add();b=self.add();self.store.submit([a,b])
        self.engine.tick();nid=self.store.active()['nid']
        self.assertEqual(self.desktop.operations[0][-2],2)
        self.now=20;self.add();self.engine.tick()
        self.assertEqual(self.desktop.operations[-1],('show','ProcessWatch',nid,3,nid))
        self.assertEqual(self.store.active()['deadline'],30)
        self.now=30;self.engine.tick();self.assertIsNone(self.store.active())
    def test_restart_recovers_same_notification_and_fifo(self):
        self.add();n=self.add('Netwatch');self.engine.tick()
        old=self.store.active()['nid'];self.store.close_db()
        self.store=q.QueueStore(self.path)
        self.engine=q.NotificationEngine(self.store,self.desktop,clock=lambda:self.now)
        self.now=29;self.engine.tick();self.assertEqual(len(self.desktop.operations),1)
        self.now=30;self.engine.tick();self.assertEqual(self.desktop.operations[1],('close',old))
        self.assertEqual(self.store.submit([n])[0]['state'],'active')
    def test_lock_and_no_gui_keep_unprocessed(self):
        p=self.add();self.desktop.lock=True;self.engine.tick()
        self.assertIsNone(self.store.active())
        self.desktop.lock=False;self.desktop.owner=None;self.engine.tick()
        self.assertIsNone(self.store.active())
        self.desktop.owner='test-bus|:1.1';self.engine.tick()
        nid=self.store.active()['nid']
        self.desktop.lock=True;self.now=10;self.engine.tick()
        self.assertEqual(self.desktop.operations[-1],('close',nid))
        self.assertEqual(self.store.submit([p])[0]['state'],'pending')
        self.desktop.lock=False;self.now=500;self.engine.tick()
        self.assertEqual(self.store.active()['deadline'],530)
    def test_close_failure_does_not_show_next(self):
        self.add();self.add('Netwatch');self.engine.tick()
        self.desktop.fail=True;self.now=30;self.engine.tick()
        self.assertEqual(len(self.desktop.operations),1)
        self.desktop.fail=False;self.engine.tick()
        self.assertEqual(self.desktop.operations[-1][1],'Netwatch')
    def test_daemon_restart_never_closes_old_id_on_new_owner(self):
        self.add();self.engine.tick();old=self.store.active()['nid']
        self.desktop.active.clear();self.desktop.owner='other-bus|:1.1'
        self.now=80;self.engine.tick()
        self.assertEqual(self.desktop.operations[-1][0],'show')
        self.assertNotEqual(self.store.active()['nid'],old)
    def test_ambiguous_notify_fails_closed_until_new_daemon(self):
        self.add();self.add('Netwatch');self.desktop.fail_show=True;self.engine.tick()
        self.assertIsNone(self.store.active()['nid'])
        self.desktop.fail_show=False;self.engine.tick()
        self.assertEqual(self.desktop.operations,[])
        self.desktop.owner='new-bus|:1.2';self.engine.tick()
        self.assertEqual(self.desktop.operations[-1][1],'ProcessWatch')
    def test_retention_only_closed(self):
        self.add();self.engine.tick();self.now=30;self.engine.tick()
        p=self.add('Netwatch');self.store.prune_closed(999999)
        self.assertEqual(self.store.submit([p])[0]['state'],'pending')
        self.assertEqual(self.store.db.execute('SELECT count(*) FROM groups').fetchone()[0],1)


class ProducerTests(unittest.TestCase):
    def test_nonblocking_capture_and_restart_preserves_outbox(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'outbox.db'; started=threading.Event(); release=threading.Event()
            def offline(entries,account):
                started.set();release.wait(3);raise OSError('no session')
            account=pwd.getpwuid(os.geteuid())
            out=q.Outbox(path,account,transport=offline,warn=lambda s:None)
            one=q.make_event('ProcessWatch','hello','world')
            two=q.make_event('Netwatch','hello','other')
            out.submit(one);self.assertTrue(started.wait(2))
            t=time.monotonic();out.submit(two)
            self.assertLess(time.monotonic()-t,.1)
            release.set();self.assertTrue(out.close())
            with sqlite3.connect(path) as db:
                self.assertEqual(db.execute('SELECT count(*) FROM outbox').fetchone()[0],2)
            done=threading.Event();seen=[]
            def online(entries,account):
                seen.extend(e['id'] for e in entries);done.set()
                return [{'id':e['id'],'state':'active','shown_at':time.time()} for e in entries]
            out=q.Outbox(path,account,transport=online,warn=lambda s:None)
            self.assertTrue(done.wait(2));self.assertTrue(out.close())
            self.assertEqual(seen,[one['id'],two['id']])
            with sqlite3.connect(path) as db:
                self.assertEqual(db.execute('SELECT count(*) FROM outbox').fetchone()[0],0)


if __name__=='__main__':
    unittest.main()
