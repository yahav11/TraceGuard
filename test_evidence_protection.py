import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import mock_open, patch
import detector
import storage


class EvidenceProtectionTests(unittest.TestCase):
    def test_actual_matched_unknown_field_only(self):
        event={'path':'/test','get':{'custom_input':'<script>alert(1)</script>','q':'innocent'},'post':{'file':'ordinary'}}
        self.assertEqual(storage.build_detection_evidence(event,'XSS'),{'get.custom_input':'<script>alert(1)</script>'})

    def test_attack_specific_evidence(self):
        event={'path':'/test','get':{'custom_sql':'select * from table','custom_xss':'<script>'}}
        self.assertEqual(storage.build_detection_evidence(event,'SQL Injection'),{'get.custom_sql':'select * from table'})

    def test_path_based_match(self):
        evidence=storage.build_detection_evidence({'path':'/../../etc/passwd','get':{}},'Path Traversal')
        self.assertEqual(evidence,{'path':'/../../etc/passwd'})

    def test_sensitive_match_is_redacted_not_detection_suppressed(self):
        for name in ['password','user_password','sessionToken','csrf_token','Authorization','api-key','clientSecret','pwd']:
            with self.subTest(name=name):
                evidence=storage.build_detection_evidence({'path':'/login','post':{name:'<script>PRIVATE_VALUE'}},'XSS')
                self.assertEqual(evidence,{'post.'+name:'[REDACTED: sensitive field]'})

    def test_known_secret_copied_into_other_field(self):
        event={'path':'/test','post':{'password':'PRIVATE_VALUE','custom':'<script>PRIVATE_VALUE'}}
        result=json.dumps(storage.build_detection_evidence(event,'XSS'))
        self.assertNotIn('PRIVATE_VALUE',result)
        self.assertIn('<script>',result)

    def test_path_query_and_embedded_secrets(self):
        event={'path':'/../test?access_token=PRIVATE_TOKEN&password=PRIVATE_PASSWORD&x=ok'}
        result=json.dumps(storage.build_detection_evidence(event,'Path Traversal'))
        self.assertNotIn('PRIVATE_TOKEN',result);self.assertNotIn('PRIVATE_PASSWORD',result)
        self.assertIn('../test',result)
        self.assertNotIn('PRIVATE_TOKEN',storage.safe_request_path(event['path']))
        result=json.dumps(storage.build_detection_evidence({'path':'/test','get':{'custom':'<script> password=PRIVATE_PASSWORD Bearer PRIVATE_TOKEN'}},'XSS'))
        self.assertNotIn('PRIVATE_TOKEN',result);self.assertNotIn('PRIVATE_PASSWORD',result)

    def test_bounded_evidence_retains_late_signature(self):
        for field in ['path','get']:
            event={'path':'/test','get':{}}
            if field=='path':event['path']='/'+'a'*10000+'<script>'
            else:event['get']={'long':'a'*10000+'<script>'}
            result=json.dumps(storage.build_detection_evidence(event,'XSS')).encode()
            self.assertLessEqual(len(result),storage.EVIDENCE_MAX_BYTES)
            self.assertIn(b'<script>',result)
        event={'path':'/test','get':{str(n):'<script>'+'\u2603'*10000 for n in range(30)}}
        result=storage.build_detection_evidence(event,'XSS')
        self.assertLessEqual(len(json.dumps(result).encode()),storage.EVIDENCE_MAX_BYTES)
        self.assertLessEqual(len(result),storage.EVIDENCE_MAX_FIELDS+1)

    def test_brute_force_outcome_only(self):
        self.assertEqual(storage.build_detection_evidence({'post':{'password':'PRIVATE_VALUE'},'login_result':'FAILED'},'Brute Force'),{'login_result':'FAILED'})

    def test_safe_alert_logging(self):
        opened=mock_open()
        with patch('builtins.open',opened):
            detector.save_alert('XSS',12)
            detector.save_alert('Brute Force',13,'HIGH')
            with self.assertRaises(ValueError):detector.save_alert('{"password":"PRIVATE_VALUE"}')
        lines=''.join(call.args[0] for call in opened().write.call_args_list)
        self.assertNotIn('PRIVATE_VALUE',lines)
        self.assertEqual([json.loads(line) for line in lines.splitlines()],
                         [dict(attack_type='XSS',incident_id=12,severity='N/A'),dict(attack_type='Brute Force',incident_id=13,severity='HIGH')])

    def test_monitor_persists_safe_matched_evidence_and_no_raw_console(self):
        event=dict(ip='192.0.2.1',timestamp='2026-12-18T00:00:00+00:00',
                   path='/test?token=PRIVATE_TOKEN',get={'custom':'<script>','password':'PRIVATE_PASSWORD'})
        normal=dict(event,get={'password':'PRIVATE_PASSWORD'})
        with tempfile.TemporaryDirectory() as tmp:
            log=Path(tmp)/'events.jsonl';db=Path(tmp)/'isolated.db'
            log.write_text(json.dumps(event)+'\n'+json.dumps(normal)+'\n')
            output=io.StringIO()
            with patch.object(storage,'DB_PATH',str(db)),patch.object(detector,'save_alert') as alert,contextlib.redirect_stdout(output):
                detector.monitor_logs(str(log),True)
                with contextlib.closing(storage.get_connection()) as conn:
                    evidence=json.loads(conn.execute('SELECT evidence FROM incident_evidence').fetchone()[0])
                    self.assertEqual(evidence,{'get.custom':'<script>'})
                    self.assertNotIn('PRIVATE_TOKEN',conn.execute('SELECT request_path FROM incidents').fetchone()[0])
            self.assertNotIn('PRIVATE_PASSWORD',output.getvalue());self.assertNotIn('PRIVATE_TOKEN',output.getvalue())
            alert.assert_called_once_with('XSS',1)
            self.assertIn('PRIVATE_PASSWORD',log.read_text())
