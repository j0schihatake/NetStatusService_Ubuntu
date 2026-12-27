import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, Mock

spec=importlib.util.spec_from_file_location('netwatch',Path(__file__).resolve().parents[1]/'netwatch.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class Log:
    def __init__(self):self.events=[]
    def write(self,*args):self.events.append(args)

class Alerts(unittest.TestCase):
    def make_monitor(self,log,**kwargs):
        return m.Monitor(log,outbox=Mock(),queue_api=m.queue_module(),**kwargs)

    def test_distinct_critical_not_dropped_and_sound_failure_nonfatal(self):
        log=Log(); mon=self.make_monitor(log,repeats=1)
        with patch.object(m.os,'geteuid',return_value=1000),patch.object(m.subprocess,'run',side_effect=[Mock(),OSError(),Mock(),Mock()]) as run:
            mon.update('listeners',[['tcp','0.0.0.0',1234]],'critical','new socket')
            mon.update('listeners',[['tcp','0.0.0.0',1234]],'critical','new socket')
            mon.update('listeners',[['tcp','192.0.2.1',1234]],'critical','new socket')
            run.assert_not_called()
            self.assertEqual(mon.outbox.submit.call_count,2)
            self.assertTrue(mon.outbox.submit.call_args.args[0]['sound'])
        self.assertEqual(len(log.events),2)

    def test_disk_events_outlive_notification_dedup_and_delivery_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            log = m.EventLog(directory)
            mon = self.make_monitor(log, sound=False)
            with patch.object(m.time, 'monotonic', return_value=125):
                mon.update('listeners', ['one'], 'critical', 'new socket')
                mon.update('listeners', [], 'info')
                mon.update('listeners', ['one'], 'critical', 'new socket')
                self.assertEqual(mon.outbox.submit.call_count, 1)
                mon.outbox.submit.side_effect = OSError('synthetic queue unavailable')
                mon.update('listeners', ['two'], 'warning', 'queue unavailable')
            paths = list(Path(directory).glob('events-*.jsonl'))
            rows = [json.loads(line) for p in paths for line in p.read_text().splitlines()]
            self.assertEqual([(r['level'], r['details']) for r in rows], [
                ('critical', ['one']), ('info', []),
                ('critical', ['one']), ('warning', ['two']),
            ])

    def test_root_never_plays_sound(self):
        with patch.object(m.os,'geteuid',return_value=0),patch.object(m.subprocess,'run') as run:
            mon=self.make_monitor(Log())
            mon.update('remote_sessions',['test'],'critical','new session')
            run.assert_not_called()
            self.assertFalse(mon.outbox.submit.call_args.args[0]['sound'])

    def test_exact_unit_confirmation_suppresses_duplicate_only(self):
        log=Log();mon=self.make_monitor(log,sound=False)
        mon.previous['active_remote_services']=[]
        active={'system:ssh.service':{'ActiveState':'active'},'system:xrdp.service':{'ActiveState':'active'}}
        with patch.object(m,'remote_sessions',return_value=[]),patch.object(m,'service_states',return_value=active),patch.object(m,'firewall_snapshot',return_value={'state':'local_checks_passed'}),patch.object(m,'notified_units',return_value={'system:ssh.service'}),patch.object(m,'network_config',return_value={}),patch.object(m.subprocess,'run') as run:
            mon.security()
        run.assert_not_called()
        self.assertEqual(mon.outbox.submit.call_count,1)
        self.assertIn('system:xrdp.service',mon.outbox.submit.call_args.args[0]['body'])
        self.assertNotIn('system:ssh.service',mon.outbox.submit.call_args.args[0]['body'])
        self.assertIn(('confirmed_remote_service',['system:ssh.service'],'critical'),log.events)

    def test_local_configuration_state_hash_and_change(self):
        log=Log();mon=self.make_monitor(log,sound=False)
        with patch.object(m,'remote_sessions',return_value=[]),patch.object(m,'service_states',return_value={}),patch.object(m,'firewall_snapshot',return_value={'state':'local_checks_passed'}),patch.object(m,'network_config',side_effect=[{'network_dns':'first'},{'network_dns':'second'}]),patch.object(m.subprocess,'run') as run:
            mon.security()
            self.assertEqual(mon.outbox.submit.call_count,0)
            mon.security()
            run.assert_not_called()
            self.assertEqual(mon.outbox.submit.call_count,1)
        self.assertIn(('network_dns','second','critical'),log.events)
        with patch.object(m,'command',return_value='private-configuration-value'):
            result=m.network_config()
            self.assertIsNone(result['network_routes'])
            self.assertEqual(len(result['network_proxy']),64)
            self.assertNotIn('private-configuration-value',json.dumps(result))

    def test_new_listener_actual_tcp_not_just_known_ports(self):
        log=Log();mon=self.make_monitor(log,sound=False)
        fake='tcp LISTEN 0 128 0.0.0.0:12345 0.0.0.0:*\n'
        with patch.object(m,'command',return_value=fake),patch.object(m.subprocess,'run') as run:
            mon.sockets()
            run.assert_not_called()
            self.assertEqual(mon.outbox.submit.call_count,1)
            self.assertIn('12345',mon.outbox.submit.call_args.args[0]['body'])
            mon.sockets()
            self.assertEqual(mon.outbox.submit.call_count,1)
