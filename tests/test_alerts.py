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
    def test_distinct_critical_not_dropped_and_sound_failure_nonfatal(self):
        log=Log(); mon=m.Monitor(log,repeats=1)
        with patch.object(m.os,'geteuid',return_value=1000),patch.object(m.subprocess,'run',side_effect=[Mock(),OSError(),Mock(),Mock()]) as run:
            mon.update('listeners',[['tcp','0.0.0.0',1234]],'critical','new socket')
            mon.update('listeners',[['tcp','0.0.0.0',1234]],'critical','new socket')
            mon.update('listeners',[['tcp','192.0.2.1',1234]],'critical','new socket')
            self.assertEqual(run.call_count,4)
        self.assertEqual(len(log.events),2)

    def test_root_never_plays_sound(self):
        with patch.object(m.os,'geteuid',return_value=0),patch.object(m.subprocess,'run') as run:
            m.Monitor(Log()).update('remote_sessions',['test'],'critical','new session')
            self.assertEqual(run.call_count,1)

    def test_exact_unit_confirmation_suppresses_duplicate_only(self):
        log=Log();mon=m.Monitor(log,sound=False)
        mon.previous['active_remote_services']=[]
        active={'system:ssh.service':{'ActiveState':'active'},'system:xrdp.service':{'ActiveState':'active'}}
        with patch.object(m,'remote_sessions',return_value=[]),patch.object(m,'service_states',return_value=active),patch.object(m,'firewall_snapshot',return_value={'state':'local_checks_passed'}),patch.object(m,'notified_units',return_value={'system:ssh.service'}),patch.object(m,'network_config',return_value={}),patch.object(m.subprocess,'run') as run:
            mon.security()
        self.assertEqual(run.call_count,1)
        self.assertIn('system:xrdp.service',run.call_args.args[0][-1])
        self.assertNotIn('system:ssh.service',run.call_args.args[0][-1])
        self.assertIn(('confirmed_remote_service',['system:ssh.service'],'critical'),log.events)

    def test_local_configuration_state_hash_and_change(self):
        log=Log();mon=m.Monitor(log,sound=False)
        with patch.object(m,'remote_sessions',return_value=[]),patch.object(m,'service_states',return_value={}),patch.object(m,'firewall_snapshot',return_value={'state':'local_checks_passed'}),patch.object(m,'network_config',side_effect=[{'network_dns':'first'},{'network_dns':'second'}]),patch.object(m.subprocess,'run') as run:
            mon.security()
            self.assertEqual(run.call_count,0)
            mon.security()
            self.assertEqual(run.call_count,1)
        self.assertIn(('network_dns','second','critical'),log.events)
        with patch.object(m,'command',return_value='private-configuration-value'):
            result=m.network_config()
            self.assertIsNone(result['network_routes'])
            self.assertEqual(len(result['network_proxy']),64)
            self.assertNotIn('private-configuration-value',json.dumps(result))

    def test_new_listener_actual_tcp_not_just_known_ports(self):
        log=Log();mon=m.Monitor(log,sound=False)
        fake='tcp LISTEN 0 128 0.0.0.0:12345 0.0.0.0:*\n'
        with patch.object(m,'command',return_value=fake),patch.object(m.subprocess,'run') as run:
            mon.sockets()
            self.assertEqual(run.call_count,1)
            self.assertIn('12345',run.call_args.args[0][-1])
            mon.sockets()
            self.assertEqual(run.call_count,1)
