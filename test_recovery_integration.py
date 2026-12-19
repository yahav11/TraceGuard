"""End-to-end recovery tests on temporary append-only sources and databases."""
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


class RecoveryIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);self.log=self.root/'source.jsonl';self.log.touch()
        self.db=self.root/'fresh.db';p=patch.object(storage,'DB_PATH',str(self.db));p.start();self.addCleanup(p.stop)
        self.t=datetime(2026,12,18,tzinfo=timezone.utc);self.source=str(self.log.resolve())
    def event(self,sec=0,ip='192.0.2.1',**extra):
        event=dict(ip=ip,timestamp=(self.t+timedelta(seconds=sec)).isoformat(),path='/login',get={},post=[],login_result='FAILED')
        event.update(extra);return event
    def append(self,events):
        with self.log.open('a',encoding='utf-8') as f:
            for event in events:f.write(json.dumps(event)+'\n')
    def run_detector(self,engine=None):
        engine=engine or BruteForceDetector()
        with patch.object(detector,'BruteForceDetector',return_value=engine),patch.object(detector,'save_alert'),redirect_stdout(io.StringIO()):
            detector.monitor_logs(str(self.log),True)
        return engine
    def rows(self,table):
        with closing(storage.get_connection()) as db:return db.execute('SELECT * FROM '+table+' ORDER BY rowid').fetchall()
    def checkpoint(self):
        with closing(storage.get_connection()) as db:return storage.get_checkpoint(db,self.source)
    def trigger(self,table,action):
        with storage.detection_transaction() as db:
            db.execute('CREATE TRIGGER injected BEFORE '+action+' ON '+table+" BEGIN SELECT RAISE(ABORT,'injected failure'); END")
    def snapshot(self):
        return {t:self.rows(t) for t in ['incidents','incident_history','incident_evidence','watchlist','brute_force_state','brute_force_attempts','log_checkpoint','log_generation']}

    def test_four_to_five_across_restart(self):
        self.append([self.event()]*4);first=self.run_detector()
        self.assertEqual(len(first.login_attempts['192.0.2.1']),4);self.assertEqual(self.rows('incidents'),[])
        self.append([self.event(1)]);second=self.run_detector()
        self.assertEqual(second.active_incidents['192.0.2.1']['total_attempts'],5)
        self.assertEqual(len(self.rows('brute_force_attempts')),5)
        self.assertEqual(self.rows('incident_history')[0][2:6:3],('NEW',5))

    def test_nineteen_twenty_and_fortynine_fifty(self):
        self.append([self.event()]*19);self.run_detector()
        self.append([self.event(1)]);self.run_detector()
        ident=self.rows('incidents')[0][0]
        self.assertEqual(self.rows('incidents')[0][3],'MEDIUM')
        self.append([self.event(2)]*29);self.run_detector()
        self.append([self.event(3)]);engine=self.run_detector()
        row=self.rows('incidents')[0]
        self.assertEqual((row[0],row[3],row[6]),(ident,'HIGH',50))
        self.assertEqual([r[2] for r in self.rows('incident_history')],['NEW','ESCALATED','ESCALATED'])
        self.assertEqual(self.rows('watchlist')[0][-1],'HIGH')
        self.assertEqual(len(engine.login_attempts['192.0.2.1']),50)

    def test_downtime_appends_and_repeated_restart_no_duplicates(self):
        self.append([self.event()]*4);self.run_detector()
        self.append([self.event(2),self.event(3,get={'custom':'<script>'})])
        self.run_detector();before=self.snapshot()
        self.run_detector();self.run_detector()
        self.assertEqual(self.snapshot(),before)
        self.assertEqual(len(self.rows('incidents')),2)
        self.assertEqual(len(self.rows('brute_force_attempts')),6)
        self.assertEqual(self.checkpoint()['byte_offset'],self.log.stat().st_size)

    def test_record_atomicity_failure_then_recovery(self):
        self.append([self.event()]*4);self.run_detector()
        self.append([self.event(1,get={'custom':'<script>'})])
        self.trigger('incident_evidence','INSERT');before=self.snapshot();engine=BruteForceDetector()
        with self.assertRaises(sqlite3.IntegrityError):self.run_detector(engine)
        self.assertEqual(self.snapshot(),before)
        self.assertEqual(len(engine.login_attempts['192.0.2.1']),4)
        self.assertEqual(engine.active_incidents,{})
        with storage.detection_transaction() as db:db.execute('DROP TRIGGER injected')
        self.run_detector();self.assertEqual(len(self.rows('incidents')),2)
        self.assertEqual(self.rows('incidents')[0][6],5)
        self.assertEqual(self.checkpoint()['record_sequence'],5)

    def test_checkpoint_failure_rolls_back_all_effects(self):
        self.append([self.event()]*4);self.run_detector()
        self.append([self.event(1)]);self.trigger('log_checkpoint','UPDATE');before=self.snapshot()
        with self.assertRaises(sqlite3.IntegrityError):self.run_detector()
        self.assertEqual(self.snapshot(),before)
        with storage.detection_transaction() as db:db.execute('DROP TRIGGER injected')
        self.run_detector();self.assertEqual(self.rows('incidents')[0][6],5)

    def test_legacy_database_refused_without_modification(self):
        storage.initialize_database();storage.create_incident('Brute Force','192.0.2.1','LOW',self.t.isoformat(),total_attempts=5)
        before=self.db.read_bytes();self.append([self.event()])
        with self.assertRaisesRegex(RuntimeError,'Legacy database'):self.run_detector()
        self.assertEqual(self.db.read_bytes(),before)
        with closing(storage.get_connection()) as db:
            self.assertIsNone(storage.get_metadata(db));self.assertIsNone(storage.get_checkpoint(db,self.source))

    def test_complete_invalid_records_checkpointed_partial_record_deferred(self):
        with self.log.open('ab') as f:f.write(b'not JSON\n'+json.dumps(self.event()).encode()[:-1])
        with self.assertLogs('parser',level='WARNING'):self.run_detector()
        self.assertEqual(self.checkpoint()['byte_offset'],9)
        self.assertEqual(self.rows('brute_force_attempts'),[])
        with self.log.open('ab') as f:f.write(b'}\n')
        self.run_detector();self.assertEqual(len(self.rows('brute_force_attempts')),1)

    def test_truncation_and_replacement_are_errors(self):
        self.append([self.event()]);self.run_detector();before=self.snapshot()
        original=self.log.read_bytes();self.log.write_bytes(b'')
        with self.assertRaisesRegex(RuntimeError,'truncated'):self.run_detector()
        self.assertEqual(self.snapshot(),before)
        self.log.write_bytes(original)
        replacement=self.root/'replacement';replacement.write_bytes(original)
        replacement.replace(self.log)
        with self.assertRaisesRegex(RuntimeError,'identity'):self.run_detector()
        self.assertEqual(self.snapshot(),before)

    def test_same_inode_rewrite_detected_by_prefix_digest(self):
        self.append([self.event()]);self.run_detector()
        original=self.log.read_bytes();self.log.write_bytes(original.replace(b'/login',b'/other'))
        with self.assertRaisesRegex(RuntimeError,'prefix changed'):self.run_detector()

    def test_inclusive_window_and_late_events_after_restart(self):
        self.append([self.event(60),self.event(61),self.event(62),self.event(63)])
        self.run_detector();self.append([self.event(33)])
        engine=self.run_detector();self.assertEqual(engine.active_incidents['192.0.2.1']['total_attempts'],5)
        before=len(self.rows('brute_force_attempts'));self.append([self.event(0)])
        with self.assertLogs('brute_force_detector',level='WARNING'):self.run_detector()
        self.assertEqual(len(self.rows('brute_force_attempts')),before)
        self.assertEqual(self.rows('incidents')[0][6],5)

    def test_historical_backlog_inactivity_watchlist_and_closure_restored(self):
        self.append([self.event()]*20);self.run_detector()
        self.append([self.event(60)]*5+[self.event(1900)])
        engine=self.run_detector()
        self.assertEqual(self.rows('incidents')[0][7],'CLOSED')
        self.assertEqual(self.rows('incidents')[0][6],25)
        self.assertEqual(self.rows('incident_history')[-1][2],'CLOSED')
        self.assertEqual(self.rows('watchlist')[0][-1],'MEDIUM')
        marker=engine.closed_through['192.0.2.1']
        self.append([self.event(1890)])
        with self.assertLogs('brute_force_detector',level='WARNING'):restored=self.run_detector()
        self.assertEqual(restored.closed_through['192.0.2.1'],marker)
        self.assertEqual(len(self.rows('incidents')),1)

    def test_mode_and_source_binding_mismatch_rejected(self):
        self.append([self.event()]);self.run_detector()
        before=self.snapshot()
        with self.assertRaises(ValueError):
            detector.monitor_logs(str(self.log),False)
        self.assertEqual(self.snapshot(),before)

    def test_mixed_timezone_inputs_store_canonical_watchlist_times(self):
        event=self.event(timestamp='2026-12-18T02:00:00+02:00')
        self.append([event]*20);self.run_detector()
        self.assertTrue(self.rows('watchlist')[0][1].endswith('+00:00'))
        self.assertTrue(self.rows('incidents')[0][4].endswith('+00:00'))
    def test_live_backlog_processed_before_wallclock_cleanup(self):
        # Historical burst must reach HIGH before EOF wall-clock cleanup closes it.
        self.append([self.event()]*50)
        engine=BruteForceDetector()
        with patch.object(detector,'BruteForceDetector',return_value=engine),patch.object(detector,'save_alert'),patch.object(detector.time,'sleep',side_effect=StopIteration),redirect_stdout(io.StringIO()):
            with self.assertRaises(StopIteration):detector.monitor_logs(str(self.log),False)
        row=self.rows('incidents')[0]
        self.assertEqual((row[3],row[6],row[7]),('HIGH',50,'CLOSED'))
        self.assertEqual([r[2] for r in self.rows('incident_history')],['NEW','ESCALATED','ESCALATED','CLOSED'])
        self.assertEqual(self.checkpoint()['record_sequence'],50)
        self.assertEqual(len(self.rows('brute_force_attempts')),50)
        self.assertIn('192.0.2.1',engine.closed_through)

    def test_live_downtime_resume_preserves_subthreshold_window(self):
        self.t=datetime.now(timezone.utc)
        self.append([self.event()]*4)
        for _ in range(2):
            with patch.object(detector,'save_alert'),patch.object(detector.time,'sleep',side_effect=StopIteration),redirect_stdout(io.StringIO()):
                with self.assertRaises(StopIteration):detector.monitor_logs(str(self.log),False)
            if not self.rows('incidents'):
                self.append([self.event(1)])
        self.assertEqual(self.rows('incidents')[0][6],5)
        self.assertEqual(len(self.rows('brute_force_attempts')),5)

    def test_failed_record_keeps_watchlist_and_reference_at_committed_values(self):
        self.append([self.event()]*19);self.run_detector()
        self.append([self.event(1)]);self.trigger('log_checkpoint','UPDATE')
        before=self.snapshot();engine=BruteForceDetector()
        with self.assertRaises(sqlite3.IntegrityError):self.run_detector(engine)
        self.assertEqual(self.snapshot(),before)
        self.assertEqual(engine.active_incidents['192.0.2.1']['total_attempts'],19)
        self.assertNotIn('192.0.2.1',engine.watchlist)
        with storage.detection_transaction() as db:db.execute('DROP TRIGGER injected')
        restored=self.run_detector();self.assertEqual(restored.active_incidents['192.0.2.1']['total_attempts'],20)
        self.assertEqual(self.rows('watchlist')[0][-1],'MEDIUM')

    def test_copied_database_bound_to_original_source(self):
        self.append([self.event()]);self.run_detector();before=self.snapshot()
        copied=self.root/'other.jsonl';copied.write_bytes(self.log.read_bytes())
        with self.assertRaises(ValueError):
            with redirect_stdout(io.StringIO()):detector.monitor_logs(str(copied),True)
        self.assertEqual(self.snapshot(),before)

    def test_first_record_after_inactivity_counts_in_new_lifecycle(self):
        self.append([self.event()]*5);self.run_detector()
        self.append([self.event(1900)]*4);engine=self.run_detector()
        self.assertEqual(len(engine.login_attempts['192.0.2.1']),4)
        self.assertEqual(len(self.rows('incidents')),1)
        self.append([self.event(1900)]);engine=self.run_detector()
        self.assertEqual(len(self.rows('incidents')),2)
        self.assertEqual(self.rows('incidents')[-1][6],5)
        self.assertEqual(self.rows('incidents')[0][7],'CLOSED')
