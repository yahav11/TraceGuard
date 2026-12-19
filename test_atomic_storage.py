from contextlib import closing
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4
import storage as s

TABLES=['incidents','incident_history','incident_evidence','watchlist','recovery_metadata',
        'log_generation','log_checkpoint','brute_force_state','brute_force_attempts']

class AtomicStorageTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        p=patch.object(s,'DB_PATH',str(Path(self.tmp.name)/'atomic.db'));p.start();self.addCleanup(p.stop)
        s.initialize_database();self.gen=str(uuid4());self.ip='192.0.2.1'
        self.t='2026-12-18T00:00:00+00:00';self.later='2026-12-18T00:00:01+00:00'
        with s.detection_transaction() as db:
            s.initialize_metadata(db,'test','source',0)
            s.register_generation(db,'source',self.gen,0,'file',0)
            s.set_checkpoint(db,'source',self.gen,0,0,0)
            s.save_state(db,'source',self.ip,30_000_000)
        self.incident=s.create_incident('Brute Force',self.ip,'LOW',self.t,total_attempts=5)
        s.save_incident_evidence(self.incident,{},'Brute Force')
        s.save_watchlist_entry(self.ip,self.t,self.t,'2026-12-19T00:00:00+00:00','MEDIUM')

    def snapshot(self):
        with closing(s.get_connection()) as db:
            return {t:db.execute('SELECT * FROM '+t+' ORDER BY rowid').fetchall() for t in TABLES}

    def effects(self,db):
        s.update_incident_in_transaction(db,self.incident,'HIGH',self.later,50)
        s.create_incident_in_transaction(db,'XSS',self.ip,'N/A',self.later)
        s.save_incident_evidence_in_transaction(db,self.incident,{},'Brute Force')
        s.save_watchlist_entry_in_transaction(db,self.ip,self.t,self.later,'2026-12-19T00:00:01+00:00','HIGH')
        s.save_state(db,'source',self.ip,31_000_000)
        s.add_attempt(db,'source',self.ip,self.gen,0,1,31_000_000)
        s.set_checkpoint(db,'source',self.gen,100,1,1)

    def trigger(self,table,operation='INSERT'):
        with s.detection_transaction() as db:
            db.execute('CREATE TRIGGER injected_failure BEFORE '+operation+' ON '+table+" BEGIN SELECT RAISE(ABORT, 'injected failure'); END")

    def test_successful_atomic_commit(self):
        with s.detection_transaction() as db:self.effects(db)
        rows=self.snapshot()
        self.assertEqual(len(rows['incidents']),2)
        self.assertEqual(len(rows['incident_history']),3)
        self.assertEqual(rows['incidents'][0][3],'HIGH')
        self.assertEqual(rows['incidents'][0][6],50)
        self.assertEqual(len(rows['brute_force_attempts']),1)
        self.assertEqual(rows['log_checkpoint'][0][2:4],(100,1))
        self.assertEqual(rows['watchlist'][0][-1],'HIGH')

    def test_rollback_at_each_database_stage(self):
        for table,op in [('incident_history','INSERT'),('incident_evidence','INSERT'),('watchlist','INSERT'),('brute_force_attempts','INSERT'),('log_checkpoint','UPDATE')]:
            with self.subTest(table=table):
                self.trigger(table,op);before=self.snapshot()
                with self.assertRaises(sqlite3.IntegrityError):
                    with s.detection_transaction() as db:self.effects(db)
                self.assertEqual(self.snapshot(),before)
                with s.detection_transaction() as db:db.execute('DROP TRIGGER injected_failure')

    def test_error_after_all_effects_rolls_back_every_table(self):
        before=self.snapshot()
        with self.assertRaises(RuntimeError):
            with s.detection_transaction() as db:
                self.effects(db)
                raise RuntimeError('after checkpoint')
        self.assertEqual(self.snapshot(),before)

    def test_idle_closure_without_checkpoint_advancement(self):
        before=self.snapshot()['log_checkpoint']
        with s.detection_transaction() as db:
            self.assertTrue(s.close_incident_in_transaction(db,self.incident,self.later))
            s.save_state(db,'source',self.ip,30_000_000,1_900_000_000)
        rows=self.snapshot()
        self.assertEqual(rows['incidents'][0][7],'CLOSED')
        self.assertEqual(rows['incident_history'][-1][2],'CLOSED')
        self.assertEqual(rows['log_checkpoint'],before)
        self.assertEqual(rows['brute_force_state'][0][-1],1_900_000_000)

    def test_idle_closure_failure_rolls_back_marker_and_history(self):
        before=self.snapshot()
        with self.assertRaises(RuntimeError):
            with s.detection_transaction() as db:
                s.save_state(db,'source',self.ip,30_000_000,1_900_000_000)
                s.close_incident_in_transaction(db,self.incident,self.later)
                raise RuntimeError('closure failure')
        self.assertEqual(self.snapshot(),before)

    def test_internal_effects_are_not_visible_until_commit(self):
        with closing(s.get_connection()) as db:
            db.execute('BEGIN IMMEDIATE')
            self.effects(db)
            with closing(s.get_connection()) as observer:
                self.assertEqual(observer.execute('SELECT total_attempts FROM incidents WHERE id=?',(self.incident,)).fetchone()[0],5)
                self.assertEqual(observer.execute('SELECT COUNT(*) FROM brute_force_attempts').fetchone()[0],0)
            db.rollback()

    def test_supplied_connection_remains_open(self):
        with closing(s.get_connection()) as db:
            with s.detection_transaction(db):self.effects(db)
            self.assertFalse(db.in_transaction)
            self.assertEqual(db.execute('SELECT COUNT(*) FROM brute_force_attempts').fetchone()[0],1)

    def test_nested_public_wrapper_is_rejected_and_outer_rolled_back(self):
        before=self.snapshot()
        with self.assertRaises(ValueError):
            with s.detection_transaction() as db:
                self.effects(db)
                s.close_incident(self.incident,self.later)
        self.assertEqual(self.snapshot(),before)

    def test_active_supplied_transaction_is_not_implicitly_owned(self):
        with closing(s.get_connection()) as db:
            db.execute('BEGIN')
            with self.assertRaises(ValueError):
                with s.detection_transaction(db):pass
            self.assertTrue(db.in_transaction)
            db.rollback()

    def test_internals_require_transaction(self):
        with closing(s.get_connection()) as db:
            for call in [lambda:s.create_incident_in_transaction(db,'XSS',self.ip,'N/A',self.t),
                         lambda:s.update_incident_in_transaction(db,self.incident,'HIGH',self.t,50),
                         lambda:s.close_incident_in_transaction(db,self.incident,self.t),
                         lambda:s.save_incident_evidence_in_transaction(db,self.incident,{},'Brute Force'),
                         lambda:s.save_watchlist_entry_in_transaction(db,self.ip,self.t,self.t,self.later,'HIGH'),
                         lambda:s.record_incident_history_in_transaction(db,self.incident,'NEW',self.t,'LOW',5)]:
                with self.assertRaises(ValueError):call()

    def test_public_compatibility_and_peak_severity(self):
        self.assertTrue(s.update_incident(self.incident,'HIGH',self.later,50))
        self.assertTrue(s.update_incident(self.incident,'LOW',self.later,51))
        self.assertEqual([h['event_type'] for h in s.get_incident_history(self.incident)],['NEW','ESCALATED'])
        self.assertEqual(self.snapshot()['incidents'][0][3],'HIGH')
        self.assertFalse(s.save_watchlist_entry(self.ip,self.t,self.t,self.later,'LOW'))
        self.assertTrue(s.close_incident(self.incident,self.later))
        self.assertFalse(s.close_incident(self.incident,self.later))
        self.assertFalse(s.update_incident(self.incident,'HIGH',self.later,52))
    def test_commit_failure_rolls_back_all_effects(self):
        with s.detection_transaction() as db:
            db.execute('CREATE TABLE deferred_parent (id INTEGER PRIMARY KEY)')
            db.execute('CREATE TABLE deferred_child (id INTEGER REFERENCES deferred_parent(id) DEFERRABLE INITIALLY DEFERRED)')
        before=self.snapshot()
        with closing(s.get_connection()) as db:
            with self.assertRaises(sqlite3.IntegrityError):
                with s.detection_transaction(db):
                    self.effects(db)
                    db.execute('INSERT INTO deferred_child VALUES (99)')
            self.assertFalse(db.in_transaction)
            self.assertEqual(db.execute('SELECT COUNT(*) FROM deferred_child').fetchone()[0],0)
        self.assertEqual(self.snapshot(),before)

    def test_base_exception_rolls_back_and_resets_boundary(self):
        before=self.snapshot()
        with self.assertRaises(KeyboardInterrupt):
            with s.detection_transaction() as db:
                self.effects(db)
                raise KeyboardInterrupt()
        self.assertEqual(self.snapshot(),before)
        with s.detection_transaction() as db:
            self.assertTrue(db.in_transaction)
