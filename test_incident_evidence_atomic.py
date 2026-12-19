"""Atomic incident/evidence tests; all storage and source records are temporary."""
from contextlib import closing, redirect_stdout
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import io
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
import detector
import storage
from brute_force_detector import BruteForceDetector


class IncidentEvidenceAtomicTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        p=patch.object(storage,'DB_PATH',str(self.root/'isolated.db'));p.start();self.addCleanup(p.stop)
        storage.initialize_database()
        self.engine=BruteForceDetector();self.ids={}
        self.time=datetime(2026,12,18,tzinfo=timezone.utc)

    def event(self,seconds=0,ip='192.0.2.1'):
        return dict(ip=ip,timestamp=(self.time+timedelta(seconds=seconds)).isoformat(),
                    path='/login',get={},post=[],login_result='FAILED')

    def fail_evidence(self):
        with storage.detection_transaction() as db:
            db.execute("CREATE TRIGGER evidence_failure BEFORE INSERT ON incident_evidence BEGIN SELECT RAISE(ABORT, 'evidence failure'); END")

    def snapshot(self):
        with closing(storage.get_connection()) as db:
            return {t:db.execute('SELECT * FROM '+t+' ORDER BY rowid').fetchall() for t in
                    ['incidents','incident_history','incident_evidence','watchlist']}

    def send(self,event=None):
        return detector.persist_failed_login(self.engine,self.ids,event or self.event())

    def test_signature_success(self):
        event=self.event();event['get']={'custom':'<script>'}
        incident=detector.persist_signature_incident(event,'XSS')
        rows=self.snapshot()
        self.assertEqual(len(rows['incidents']),1)
        self.assertEqual(rows['incident_history'][0][1:3],(incident,'NEW'))
        self.assertEqual(json.loads(rows['incident_evidence'][0][1]),{'get.custom':'<script>'})

    def test_signature_evidence_failure_removes_incident_and_new_history(self):
        self.fail_evidence();before=self.snapshot()
        event=self.event();event['get']={'custom':'<script>'}
        with self.assertRaises(sqlite3.IntegrityError):detector.persist_signature_incident(event,'XSS')
        self.assertEqual(self.snapshot(),before)

    def test_brute_force_success_publishes_only_committed_state(self):
        for _ in range(5):result=self.send()
        incident_id=self.ids['192.0.2.1']
        self.assertEqual(result['incident_id'],incident_id)
        self.assertEqual(self.engine.active_incidents['192.0.2.1']['total_attempts'],5)
        rows=self.snapshot()
        self.assertEqual(rows['incidents'][0][6],5)
        self.assertEqual(rows['incident_history'][0][2],'NEW')
        self.assertEqual(json.loads(rows['incident_evidence'][0][1]),{'login_result':'FAILED'})

    def test_failed_new_incident_does_not_publish_fifth_attempt(self):
        for _ in range(4):self.send()
        self.fail_evidence();before=self.snapshot();memory=deepcopy(self.engine.__dict__);ids=dict(self.ids)
        with self.assertRaises(sqlite3.IntegrityError):self.send()
        self.assertEqual(self.snapshot(),before)
        self.assertEqual(self.engine.__dict__,memory)
        self.assertEqual(self.ids,ids)
        with storage.detection_transaction() as db:db.execute('DROP TRIGGER evidence_failure')
        result=self.send()
        self.assertEqual(result['incident']['total_attempts'],5)
        self.assertEqual(result['event_type'],'NEW')

    def test_escalation_and_watchlist_rollback_at_both_thresholds(self):
        for threshold in [20,50]:
            with self.subTest(threshold=threshold):
                ip='192.0.2.'+str(threshold)
                for _ in range(threshold-1):self.send(self.event(ip=ip))
                self.fail_evidence();before=self.snapshot();memory=deepcopy(self.engine.__dict__);ids=dict(self.ids)
                with self.assertRaises(sqlite3.IntegrityError):self.send(self.event(seconds=1,ip=ip))
                self.assertEqual(self.snapshot(),before)
                self.assertEqual(self.engine.__dict__,memory)
                self.assertEqual(self.ids,ids)
                with storage.detection_transaction() as db:db.execute('DROP TRIGGER evidence_failure')
                result=self.send(self.event(seconds=1,ip=ip))
                self.assertEqual(result['incident']['total_attempts'],threshold)
                self.assertEqual(result['event_type'],'ESCALATED')
                history=storage.get_incident_history(self.ids[ip])
                self.assertEqual(history[-1]['total_attempts'],threshold)
                self.assertEqual(self.engine.watchlist[ip]['severity'],'MEDIUM' if threshold==20 else 'HIGH')

    def test_failed_ordinary_update_keeps_counters_and_evidence(self):
        for _ in range(6):self.send()
        self.fail_evidence();before=self.snapshot();memory=deepcopy(self.engine.__dict__)
        with self.assertRaises(sqlite3.IntegrityError):self.send(self.event(seconds=1))
        self.assertEqual(self.snapshot(),before)
        self.assertEqual(self.engine.__dict__,memory)

    def test_monitor_failure_does_not_publish_alert_or_memory(self):
        events=[self.event() for _ in range(5)]
        log=self.root/'events.jsonl';log.write_text('\n'.join(json.dumps(e) for e in events)+'\n')
        self.fail_evidence()
        with patch.object(detector,'BruteForceDetector',return_value=self.engine),patch.object(detector,'save_alert') as alert,redirect_stdout(io.StringIO()):
            with self.assertRaises(sqlite3.IntegrityError):detector.monitor_logs(str(log),True)
        alert.assert_not_called()
        self.assertEqual(len(self.engine.login_attempts['192.0.2.1']),4)
        self.assertEqual(self.engine.active_incidents,{})
        self.assertEqual(self.snapshot()['incidents'],[])
    def test_evidence_failure_also_rolls_back_event_time_closure(self):
        for _ in range(5):self.send()
        for _ in range(4):self.send(self.event(seconds=1799,ip='192.0.2.2'))
        self.fail_evidence();before=self.snapshot();memory=deepcopy(self.engine.__dict__);ids=dict(self.ids)
        with self.assertRaises(sqlite3.IntegrityError):self.send(self.event(seconds=1800,ip='192.0.2.2'))
        self.assertEqual(self.snapshot(),before)
        self.assertEqual(self.engine.__dict__,memory)
        self.assertEqual(self.ids,ids)
        self.assertEqual(storage.get_incident_history(ids['192.0.2.1'])[-1]['event_type'],'NEW')
