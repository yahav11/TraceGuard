"""Exercise an unmodified copy of the actual CLI in a disposable repository."""
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent


class DetectorCLITests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.app = self.root/'app'
        self.app.mkdir()
        self.cwd = self.root/'other-working-directory'
        self.cwd.mkdir()
        for name in ['detector.py','storage.py','parser.py',
                     'brute_force_detector.py','detection_rules.py']:
            shutil.copyfile(ROOT/name, self.app/name)

    def run_cli(self, *args):
        return subprocess.run([sys.executable, '-B', str(self.app/'detector.py'), *args],
                              cwd=self.cwd, capture_output=True, text=True,
                              encoding='utf-8', timeout=15,
                              env=dict(os.environ, PYTHONIOENCODING='utf-8'))

    def test_help_executes_real_entry_point(self):
        result=self.run_cli('--help')
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertIn('--mode',result.stdout)
        self.assertIn('test',result.stdout)
        self.assertIn('live',result.stdout)
        self.assertFalse(list(self.app.glob('*.db')))
        self.assertNotIn('Traceback',result.stderr)

    def test_invalid_mode_executes_real_entry_point(self):
        result=self.run_cli('--mode','invalid')
        self.assertEqual(result.returncode,2,result.stderr)
        self.assertIn('invalid choice',result.stderr)
        self.assertNotIn('Traceback',result.stderr)
        self.assertFalse(list(self.app.glob('*.db')))

    def test_controlled_test_mode_from_other_directory(self):
        event=dict(ip='192.0.2.1',timestamp='2026-12-18T10:00:00+00:00',
                   path='/test',get={'name':'<script>'},post=[])
        (self.app/'test_requests.jsonl').write_text(json.dumps(event)+'\n',encoding='utf-8')
        result=self.run_cli('--mode','test')
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertIn('Selected mode: test',result.stdout)
        self.assertIn(str((self.app/'test_requests.jsonl').resolve()),result.stdout)
        self.assertIn(str((self.app/'traceguard_test.db').resolve()),result.stdout)
        db=self.app/'traceguard_test.db'
        self.assertTrue(db.is_file())
        connection=sqlite3.connect(db)
        try:
            self.assertEqual(connection.execute('SELECT attack_type,source_ip FROM incidents').fetchall(),[('XSS','192.0.2.1')])
            self.assertEqual(connection.execute('SELECT COUNT(*) FROM incident_history').fetchone()[0],1)
        finally:
            connection.close()
        self.assertFalse((self.app/'traceguard.db').exists())
        self.assertFalse(list(self.cwd.glob('*.db')))

    def test_import_does_not_parse_arguments_or_monitor(self):
        code='''
import argparse
import storage
from unittest.mock import patch
original = storage.DB_PATH
with patch.object(argparse.ArgumentParser, 'parse_args', side_effect=AssertionError('argument parsing on import')), patch.object(storage, 'initialize_database', side_effect=AssertionError('storage initialized on import')), patch('builtins.open', side_effect=AssertionError('log opened on import')):
    import detector
assert storage.DB_PATH == original
print('import safe')
'''
        result=subprocess.run([sys.executable,'-B','-c',code,'--mode','invalid'],
                              cwd=self.app,capture_output=True,text=True,timeout=15)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertIn('import safe',result.stdout)
        self.assertFalse(list(self.app.glob('*.db')))
