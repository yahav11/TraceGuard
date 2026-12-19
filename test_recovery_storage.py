"""Temporary-database tests for the recovery foundation; no runtime replay."""
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3
import tempfile
import unittest
from uuid import uuid4
from unittest.mock import patch
import storage as r


class RecoveryStorageTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/'fresh.db'
        self.patch=patch.object(r,'DB_PATH',str(self.path));self.patch.start();self.addCleanup(self.patch.stop)
        r.initialize_database()
        self.db=r.get_connection();self.addCleanup(self.db.close)
        self.db.execute('BEGIN IMMEDIATE')
        self.source='collector';self.gen=str(uuid4());self.ip='192.0.2.1'
        r.initialize_metadata(self.db,'test',self.source,0)
        r.register_generation(self.db,self.source,self.gen,0,'dev:1,inode:2',0)
        r.set_checkpoint(self.db,self.source,self.gen,0,0,0)
    def state(self,ref=40_000_000,closed=None):
        r.save_state(self.db,self.source,self.ip,ref,closed)
    def attempt(self,n,ts):
        return r.add_attempt(self.db,self.source,self.ip,self.gen,n*100,n,ts)

    def test_schema_and_metadata_idempotent_no_invented_checkpoint(self):
        self.db.rollback()
        r.initialize_database();r.initialize_database()
        self.assertIsNone(r.get_metadata(self.db))
        self.assertIsNone(r.get_checkpoint(self.db,self.source))
        names={row[0] for row in self.db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertTrue({'recovery_metadata','log_generation','log_checkpoint','brute_force_state','brute_force_attempts'}<=names)
        self.assertIsNotNone(self.db.execute("SELECT name FROM sqlite_master WHERE name='bf_attempts_window'").fetchone())

    def test_binding_and_identity(self):
        r.initialize_metadata(self.db,'test',self.source,1)
        self.assertEqual(r.validate_identity(self.db,'test',self.source)['schema_version'],1)
        for mode,source in [('live',self.source),('test','other')]:
            with self.assertRaises(ValueError):r.validate_identity(self.db,mode,source)
        with self.assertRaises(ValueError):r.initialize_metadata(self.db,'live','different',0)

    def test_exact_microseconds(self):
        for dt in [datetime(1960,1,1,0,0,0,123456,tzinfo=timezone.utc),datetime(9998,1,1,0,0,0,999999,tzinfo=timezone(timedelta(hours=3))),datetime(1970,1,1,tzinfo=timezone.utc)]:
            self.assertEqual(r.us_to_datetime(r.datetime_to_us(dt)),dt)
        with self.assertRaises(ValueError):r.datetime_to_us(datetime(2026,1,1))
        with self.assertRaises(ValueError):r.us_to_datetime(1.5)

    def test_duplicates_and_deterministic_order(self):
        self.state()
        for n,ts in [(3,35_000_000),(1,30_000_000),(2,30_000_000)]:self.attempt(n,ts)
        rows=r.get_attempts(self.db,self.source,self.ip)
        self.assertEqual([x['record_sequence'] for x in rows],[1,2,3])
        self.assertEqual(len({x['attempt_id'] for x in rows}),3)
        with self.assertRaises(sqlite3.IntegrityError):self.attempt(1,30_000_000)

    def test_inclusive_pruning_and_retained_state(self):
        self.state()
        for n,ts in [(1,10_000_000),(2,10_000_001),(3,40_000_000)]:self.attempt(n,ts)
        self.assertEqual(r.prune_attempts(self.db,self.source,self.ip),0)
        self.state(40_000_001)
        self.assertEqual(r.prune_attempts(self.db,self.source,self.ip),1)
        self.assertEqual([x['record_sequence'] for x in r.get_attempts(self.db,self.source,self.ip)],[2,3])
        self.assertEqual(len(r.get_states(self.db,self.source)),1)

    def test_reference_and_closure_monotonicity(self):
        self.state(closed=100_000_000)
        with self.assertRaises(ValueError):self.state(39_000_000)
        with self.assertRaises(ValueError):self.state(closed=99_000_000)
        self.state(41_000_000)
        self.assertEqual(r.get_states(self.db,self.source)[0]['closed_through_us'],100_000_000)

    def test_attempt_admission_range(self):
        self.state()
        for value in [9_999_999,40_000_001]:
            with self.assertRaises(ValueError):self.attempt(1,value)
        with self.assertRaises(ValueError):r.add_attempt(self.db,self.source,'192.0.2.2',self.gen,1,1,20_000_000)

    def test_checkpoint_and_generation_order(self):
        r.set_checkpoint(self.db,self.source,self.gen,100,1,1)
        for offset,seq in [(99,2),(101,0),(101,1),(100,2)]:
            with self.assertRaises(ValueError):r.set_checkpoint(self.db,self.source,self.gen,offset,seq,2)
        second=str(uuid4());r.register_generation(self.db,self.source,second,1,'new file',2)
        r.register_generation(self.db,self.source,second,1,'new file',3)
        r.set_checkpoint(self.db,self.source,second,0,1,2)
        with self.assertRaises(ValueError):r.set_checkpoint(self.db,self.source,self.gen,100,1,3)
        with self.assertRaises(ValueError):r.register_generation(self.db,self.source,str(uuid4()),3,'gap',3)
        with self.assertRaises(ValueError):r.register_generation(self.db,self.source,second,1,'changed',3)

    def test_mutators_do_not_commit_and_rollback_all_effects(self):
        self.state();self.attempt(1,20_000_000)
        self.db.execute("INSERT INTO incidents (attack_type,source_ip,severity,first_seen,last_seen) VALUES ('Brute Force',?,'LOW','t','t')",(self.ip,))
        r.set_checkpoint(self.db,self.source,self.gen,100,1,1)
        self.assertTrue(self.db.in_transaction)
        self.db.rollback()
        self.assertIsNone(r.get_metadata(self.db))
        for table in ['incidents','log_generation','log_checkpoint','brute_force_state','brute_force_attempts']:
            self.assertEqual(self.db.execute('SELECT COUNT(*) FROM '+table).fetchone()[0],0)
        with self.assertRaises(ValueError):r.save_state(self.db,self.source,self.ip,0)

    def test_foreign_keys_constraints_and_types(self):
        self.state()
        with self.assertRaises(sqlite3.IntegrityError):r.add_attempt(self.db,self.source,self.ip,str(uuid4()),0,1,20_000_000)
        with self.assertRaises(sqlite3.IntegrityError):self.db.execute("INSERT INTO brute_force_state VALUES ('missing','192.0.2.1',0,NULL)")
        for v in [True,1.5,'1',2**63]:
            with self.assertRaises(ValueError):r.set_checkpoint(self.db,self.source,self.gen,v,0,0)
        with self.assertRaises(ValueError):r.register_generation(self.db,self.source,'not-a-uuid',1,'file',0)

    def test_commit_reopen_restores_without_detection_effects(self):
        self.state()
        for n in range(1,5):self.attempt(n,40_000_000)
        r.set_checkpoint(self.db,self.source,self.gen,500,4,1);self.db.commit()
        with closing(r.get_connection()) as other:
            self.assertEqual(len(r.get_attempts(other,self.source,self.ip)),4)
            self.assertEqual(r.get_checkpoint(other,self.source)['record_sequence'],4)
            self.assertEqual(other.execute('SELECT COUNT(*) FROM incidents').fetchone()[0],0)

    def test_threshold_window_counts_survive_reopen(self):
        for count in [4,19,49]:
            with self.subTest(count=count):
                self.db.execute('DELETE FROM brute_force_attempts');self.state()
                for n in range(1,count+1):self.attempt(n,40_000_000)
                self.db.commit()
                with closing(r.get_connection()) as other:
                    self.assertEqual(len(r.get_attempts(other,self.source,self.ip)),count)
                self.db.execute('BEGIN IMMEDIATE');self.attempt(count+1,40_000_000)
                self.assertEqual(len(r.get_attempts(self.db,self.source,self.ip)),count+1)

    def test_legacy_compatibility_preserves_existing_rows(self):
        self.db.rollback()
        incident=r.create_incident('Brute Force',self.ip,'LOW','2026-12-18T00:00:00+00:00',total_attempts=5)
        r.save_watchlist_entry(self.ip,'a','a','b','HIGH')
        r.save_incident_evidence(incident,{},'Brute Force')
        tables=['incidents','incident_history','incident_evidence','watchlist']
        before={t:self.db.execute('SELECT * FROM '+t).fetchall() for t in tables}
        # Simulate an actual legacy schema by removing only empty recovery tables.
        for t in ['brute_force_attempts','brute_force_state','log_checkpoint','log_generation','recovery_metadata']:
            self.db.execute('DROP TABLE '+t)
        self.db.commit();r.initialize_database();r.initialize_database()
        self.assertEqual(before,{t:self.db.execute('SELECT * FROM '+t).fetchall() for t in tables})
        self.assertIsNone(r.get_metadata(self.db));self.assertIsNone(r.get_checkpoint(self.db,self.source))
        self.db.execute('BEGIN IMMEDIATE')
        with self.assertRaises(ValueError):r.initialize_metadata(self.db,'test',self.source,0)

    def test_explicit_baseline_is_not_inferred(self):
        self.db.rollback();self.db.execute('BEGIN IMMEDIATE')
        r.initialize_metadata(self.db,'test',self.source,0,'explicit_baseline')
        r.register_generation(self.db,self.source,self.gen,0,'file',0)
        self.assertIsNone(r.get_checkpoint(self.db,self.source))
        r.set_checkpoint(self.db,self.source,self.gen,1234,0,0)
        self.assertEqual(r.get_checkpoint(self.db,self.source)['byte_offset'],1234)

    def test_new_version_rejected_without_commit(self):
        self.db.execute('UPDATE recovery_metadata SET schema_version=2')
        with self.assertRaises(ValueError):r.initialize_recovery_schema(self.db)
        with self.assertRaises(ValueError):r.validate_identity(self.db,'test',self.source)

    def test_test_live_isolation(self):
        other=sqlite3.connect(':memory:');self.addCleanup(other.close)
        other.execute('PRAGMA foreign_keys=ON');other.execute('BEGIN')
        r.initialize_recovery_schema(other);r.initialize_metadata(other,'live','live-collector',0)
        self.assertEqual(r.get_metadata(self.db)['mode'],'test')
        self.assertEqual(r.get_metadata(other)['mode'],'live')
        self.assertIsNone(r.get_checkpoint(other,self.source))

    def test_processed_attempt_cannot_be_reinserted_after_pruning(self):
        self.state();self.attempt(1,10_000_000)
        r.set_checkpoint(self.db,self.source,self.gen,150,1,1)
        self.state(50_000_000);r.prune_attempts(self.db,self.source,self.ip)
        with self.assertRaises(ValueError):self.attempt(1,20_000_000)
        with self.assertRaises(ValueError):
            r.add_attempt(self.db,self.source,self.ip,self.gen,100,2,20_000_000)
        self.attempt(2,20_000_000)

    def test_foreign_keys_required_and_initial_checkpoint_explicit(self):
        self.db.execute('DELETE FROM log_checkpoint')
        with self.assertRaises(ValueError):
            r.set_checkpoint(self.db,self.source,self.gen,100,1,1)
        other=sqlite3.connect(':memory:');self.addCleanup(other.close)
        other.execute('BEGIN')
        with self.assertRaises(ValueError):r.initialize_recovery_schema(other)
