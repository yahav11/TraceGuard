"""Configuration tests never run monitoring or open real live logs."""
import contextlib
import importlib.util
import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import detector
import storage


class DetectorConfigurationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.addCleanup(setattr, storage, 'DB_PATH', storage.DB_PATH)
        root_patch = patch.object(detector, 'ROOT', self.root)
        root_patch.start()
        self.addCleanup(root_patch.stop)
        monitor_patch = patch.object(detector, 'monitor_logs')
        self.monitor = monitor_patch.start()
        self.addCleanup(monitor_patch.stop)
        self.output = io.StringIO()

    def invoke(self, args):
        with contextlib.redirect_stdout(self.output), contextlib.redirect_stderr(self.output):
            detector.main(args)

    def test_default_test_mode(self):
        log = self.root/'test_requests.jsonl'
        log.write_text('', encoding='utf-8')
        self.invoke([])
        self.monitor.assert_called_once_with(str(log.resolve()), True)
        self.assertEqual(storage.DB_PATH, str((self.root/'traceguard_test.db').resolve()))

    def test_explicit_test_mode(self):
        log = self.root/'test_requests.jsonl'
        log.write_text('', encoding='utf-8')
        self.invoke(['--mode', 'test'])
        self.monitor.assert_called_once_with(str(log.resolve()), True)
        self.assertIn('Selected mode: test', self.output.getvalue())

    def test_live_mode_pairing_and_absolute_log(self):
        live_log = self.root/'structured-live.jsonl'
        live_log.write_text('', encoding='utf-8')
        self.assertEqual(detector.MODE_CONFIG['live'],
                         ('/var/log/traceguard/requests.jsonl', 'traceguard.db'))
        # Substitute only the live log for a temporary absolute path.
        with patch.dict(detector.MODE_CONFIG, {'live': (str(live_log), 'traceguard.db')}):
            self.invoke(['--mode', 'live'])
        self.monitor.assert_called_once_with(str(live_log.resolve()), False)
        self.assertEqual(storage.DB_PATH, str((self.root/'traceguard.db').resolve()))
        self.assertIn(str(live_log.resolve()), self.output.getvalue())
        self.assertIn(storage.DB_PATH, self.output.getvalue())

    def test_invalid_mode(self):
        with self.assertRaises(SystemExit) as error:
            self.invoke(['--mode', 'invalid'])
        self.assertEqual(error.exception.code, 2)
        self.monitor.assert_not_called()

    def test_path_resolution_independent_of_cwd(self):
        log = self.root/'test_requests.jsonl'
        log.write_text('', encoding='utf-8')
        old_cwd = Path.cwd()
        with tempfile.TemporaryDirectory() as elsewhere:
            try:
                os.chdir(elsewhere)
                self.invoke(['--mode', 'test'])
            finally:
                os.chdir(old_cwd)
        self.monitor.assert_called_once_with(str(log.resolve()), True)
        self.assertEqual(storage.DB_PATH, str((self.root/'traceguard_test.db').resolve()))

    def test_missing_log_does_not_modify_database(self):
        db = self.root/'traceguard_test.db'
        db.write_bytes(b'unchanged synthetic sentinel')
        original_path = storage.DB_PATH
        with patch.object(storage, 'initialize_database') as initialize:
            with self.assertRaises(SystemExit) as error:
                self.invoke([])
        self.assertEqual(error.exception.code, 2)
        initialize.assert_not_called()
        self.monitor.assert_not_called()
        self.assertEqual(storage.DB_PATH, original_path)
        self.assertEqual(db.read_bytes(), b'unchanged synthetic sentinel')
        self.assertIn('Cannot read selected test log', self.output.getvalue())

    def test_unreadable_log_does_not_initialize(self):
        with patch.object(Path, 'open', side_effect=PermissionError('unreadable')):
            with patch.object(storage, 'initialize_database') as initialize:
                with self.assertRaises(SystemExit):
                    self.invoke([])
        initialize.assert_not_called()
        self.monitor.assert_not_called()

    def test_database_configured_before_monitoring(self):
        (self.root/'test_requests.jsonl').write_text('', encoding='utf-8')
        expected = str((self.root/'traceguard_test.db').resolve())
        self.monitor.side_effect = lambda *args: self.assertEqual(storage.DB_PATH, expected)
        self.invoke([])

    def test_import_has_no_configuration_side_effects(self):
        source = Path(detector.__file__)
        original_path = storage.DB_PATH
        spec = importlib.util.spec_from_file_location('detector_import_check', source)
        module = importlib.util.module_from_spec(spec)
        with patch('argparse.ArgumentParser.parse_args', side_effect=AssertionError('parsed on import')):
            with patch.object(storage, 'initialize_database') as initialize:
                spec.loader.exec_module(module)
        initialize.assert_not_called()
        self.assertEqual(storage.DB_PATH, original_path)
