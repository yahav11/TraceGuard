import contextlib
import copy
import io
import json
from pathlib import Path
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch
from brute_force_detector import BruteForceDetector
import detector
import storage


class EventTimeTests(unittest.TestCase):
    def setUp(self):
        self.d=BruteForceDetector()
        self.t=datetime(2026,12,18,tzinfo=timezone.utc)
        self.ip='192.0.2.1'
    def send(self, seconds, ip=None):
        return self.d.process_failed_login(ip or self.ip,self.t+timedelta(seconds=seconds))
    def test_chronological(self):
        for n in range(20): r=self.send(n)
        self.assertEqual(r['current_severity'],'MEDIUM')
        self.assertEqual(self.d.latest_attempt[self.ip],self.t+timedelta(seconds=19))
    def test_fifty_identical_timestamps(self):
        for _ in range(50): r=self.send(1)
        self.assertEqual(r['current_severity'],'HIGH')
        self.assertEqual(len(self.d.login_attempts[self.ip]),50)
        self.assertEqual(r['incident']['total_attempts'],50)
    def test_late_insertion_order_and_duplicates(self):
        for n in [10,20,15,15,12,19]: self.send(n)
        self.assertEqual(list(self.d.login_attempts[self.ip]),[self.t+timedelta(seconds=n) for n in [10,12,15,15,19,20]])
        self.assertEqual(self.d.active_incidents[self.ip]['last_seen'],self.t+timedelta(seconds=20))
    def test_inclusive_boundary(self):
        self.send(60);self.send(30)
        self.assertEqual(len(self.d.login_attempts[self.ip]),2)
        self.send(61)
        self.assertEqual(list(self.d.login_attempts[self.ip]),[self.t+timedelta(seconds=60),self.t+timedelta(seconds=61)])
    def test_original_false_positive_and_no_mutation(self):
        for n in [60,61,62,63]: self.send(n)
        before=copy.deepcopy(self.d.__dict__)
        with self.assertLogs('brute_force_detector',level='WARNING') as logs: r=self.send(0)
        self.assertEqual(self.d.__dict__,before)
        self.assertIsNone(r['incident'])
        self.assertEqual(r['current_severity'],'NONE')
        self.assertNotIn(self.ip,''.join(logs.output))
    def test_independent_ips(self):
        self.send(100);self.send(0,'192.0.2.2');self.send(1,'192.0.2.2')
        self.assertEqual(len(self.d.login_attempts['192.0.2.2']),2)
        self.assertEqual(self.d.latest_attempt[self.ip],self.t+timedelta(seconds=100))
    def test_late_escalation_and_watchlist_monotonic(self):
        for n in range(19): self.send(n)
        r=self.send(5)
        self.assertEqual(r['event_type'],'ESCALATED')
        self.assertEqual(r['incident']['last_seen'],self.t+timedelta(seconds=18))
        expiry=self.d.watchlist[self.ip]['expires_at']
        first=r['incident']['first_seen']
        for _ in range(30): r=self.send(6)
        self.assertEqual(r['incident']['severity'],'HIGH')
        self.assertEqual(r['incident']['first_seen'],first)
        self.assertEqual(self.d.watchlist[self.ip]['expires_at'],expiry)
        self.assertEqual(self.d.watchlist[self.ip]['last_seen'],self.t+timedelta(seconds=18))
    def test_closed_incident_not_reopened(self):
        for _ in range(20): self.send(10)
        self.d.close_inactive_incidents(self.t+timedelta(seconds=1810))
        before=copy.deepcopy(self.d.__dict__)
        with self.assertLogs('brute_force_detector',level='WARNING'): self.send(9)
        self.assertEqual(self.d.__dict__,before)
        r=self.send(1811)
        self.assertIsNone(r['incident'])
        for _ in range(4): r=self.send(1811)
        self.assertEqual(r['event_type'],'NEW')
    def test_restart_reference_without_window_restoration(self):
        self.d.restore_active_incidents([dict(source_ip=self.ip,id=1,first_seen=self.t.isoformat(),last_seen=(self.t+timedelta(seconds=20)).isoformat(),total_attempts=19,severity='LOW')])
        r=self.send(10)
        self.assertEqual(r['window_attempts'],1)
        self.assertEqual(r['incident']['last_seen'],self.t+timedelta(seconds=20))
    def test_persisted_history_and_original_log(self):
        events=[dict(ip=self.ip,timestamp=(self.t+timedelta(seconds=n)).isoformat(),path='/login',login_result='FAILED',get={},post=[]) for n in list(range(19))+[5]+[6]*30]
        with tempfile.TemporaryDirectory() as tmp:
            log=Path(tmp)/'events.jsonl';db=Path(tmp)/'isolated.db'
            content='\n'.join(json.dumps(e) for e in events)+'\n';log.write_text(content)
            with patch.object(storage,'DB_PATH',str(db)),patch.object(detector,'save_alert'),contextlib.redirect_stdout(io.StringIO()):
                detector.monitor_logs(str(log),True)
                history=storage.get_incident_history(1)
                self.assertEqual([h['event_type'] for h in history],['NEW','ESCALATED','ESCALATED'])
                self.assertEqual([h['timestamp'] for h in history],[(self.t+timedelta(seconds=n)).isoformat() for n in [4,18,18]])
                self.assertEqual([h['total_attempts'] for h in history],[5,20,50])
                with contextlib.closing(storage.get_connection()) as connection:
                    self.assertEqual(connection.execute('SELECT last_seen FROM incidents').fetchone()[0],(self.t+timedelta(seconds=18)).isoformat())
            self.assertEqual(log.read_text(),content)
