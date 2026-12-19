import contextlib
import copy
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import detector
import storage
from parser import parse_json_log
from brute_force_detector import BruteForceDetector


def valid():
    return dict(ip='192.0.2.1', timestamp='2026-12-18T10:00:00+00:00',
                path='/login', get={}, post=[], login_result='FAILED')


class EventValidationTests(unittest.TestCase):
    def rejected(self, event, raw=False):
        with self.assertLogs('parser', level='WARNING') as logs:
            self.assertIsNone(parse_json_log(event if raw else json.dumps(event)))
        self.assertNotIn('PRIVATE_SENTINEL', ''.join(logs.output))

    def test_invalid_json(self):
        self.rejected('{PRIVATE_SENTINEL', True)

    def test_non_objects(self):
        for value in [[], None, 'PRIVATE_SENTINEL', 1, True]:
            with self.subTest(value=value): self.rejected(value)

    def test_missing_fields(self):
        for key in ['ip', 'timestamp', 'path']:
            event=valid(); del event[key]; self.rejected(event)

    def test_required_field_types(self):
        for key in ['ip', 'timestamp', 'path']:
            for value in [None, [], {}, 42, True, '', '   ']:
                event=valid();event[key]=value;self.rejected(event)

    def test_invalid_timestamps(self):
        for value in ['PRIVATE_SENTINEL','2026-99-99','2026-12-18T10:00:00','2026-12-18']:
            event=valid();event['timestamp']=value;self.rejected(event)

    def test_invalid_ip(self):
        event=valid();event['ip']='PRIVATE_SENTINEL';self.rejected(event)

    def test_empty_and_optional_containers(self):
        for params in [{}, []]:
            event=valid();event.update(get=params,post=params)
            self.assertEqual(parse_json_log(json.dumps(event)),event)
        event=valid();del event['get'];del event['post'];del event['login_result']
        self.assertEqual(parse_json_log(json.dumps(event)),event)

    def test_invalid_containers(self):
        for key in ['get','post']:
            for value in [None,'PRIVATE_SENTINEL',False,1,['x']]:
                event=valid();event[key]=value;self.rejected(event)

    def test_authentication_contract(self):
        for value in [None,False,[],{},'PRIVATE_SENTINEL']:
            event=valid();event['login_result']=value;self.rejected(event)
        event=valid();event['login_result']='SUCCESS'
        self.assertEqual(parse_json_log(json.dumps(event)),event)

    def test_existing_fixtures(self):
        for line in (Path(detector.__file__).parent/'test_requests.jsonl').read_text().splitlines():
            if line.strip(): self.assertIsNotNone(parse_json_log(line))

    def run_events(self, events, following=False):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);log=root/'events.jsonl';db=root/'isolated.db'
            log.write_text('\n'.join(json.dumps(e) for e in events)+'\n',encoding='utf-8')
            engine=BruteForceDetector()
            with patch.object(storage,'DB_PATH',str(db)), patch.object(detector,'BruteForceDetector',return_value=engine), patch.object(detector,'save_alert'):
                with contextlib.redirect_stdout(io.StringIO()), self.assertLogs('parser',level='WARNING'):
                    detector.monitor_logs(str(log), True)
                with contextlib.closing(storage.get_connection()) as connection:
                    counts={t:connection.execute('SELECT COUNT(*) FROM '+t).fetchone()[0] for t in ['incidents','incident_history','incident_evidence','watchlist']}
            if following:
                self.assertEqual(counts,dict(incidents=1,incident_history=1,incident_evidence=1,watchlist=0))
            else:
                self.assertTrue(all(v==0 for v in counts.values()))
            self.assertEqual(dict(engine.login_attempts),{})
            self.assertEqual(engine.active_incidents,{})
            self.assertEqual(engine.closed_incidents,[])
            self.assertEqual(engine.watchlist,{})

    def test_malformed_signature_and_authentication_no_state_changes(self):
        signature=valid();signature['get']={'name':'<script>PRIVATE_SENTINEL'};del signature['ip']
        authentication=valid();authentication['path']=None
        self.run_events([signature]+[authentication]*55)

    def test_valid_event_after_malformed(self):
        bad=valid();del bad['path']
        good=valid();del good['login_result'];good['get']={'name':'<script>'}
        self.run_events([bad,good],following=True)
