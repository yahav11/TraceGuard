from contextlib import closing
import json
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.request import urlopen
from http.server import ThreadingHTTPServer
from datetime import datetime, timedelta, timezone
import storage
import dashboard

class DashboardTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.old = storage.DB_PATH
        self.path = Path(self.tmp.name)/'isolated.db'
        storage.DB_PATH = str(self.path)
        storage.initialize_database()
        self.now = datetime.now(timezone.utc)
    def tearDown(self):
        storage.DB_PATH = self.old
        self.tmp.cleanup()
    def incident(self):
        return storage.create_incident('XSS','192.0.2.1','N/A',self.now.isoformat())
    def test_empty(self):
        self.assertEqual(dashboard.snapshot(self.path)['stats'],[0,0,0,0])
    def test_statistics_history_evidence(self):
        i=self.incident()
        storage.save_incident_evidence(i,{'get':{'name':'<script>alert(1)</script>','password':'secret'}},'XSS')
        d=dashboard.snapshot(self.path)
        self.assertEqual(d['stats'],[1,1,0,0])
        self.assertEqual(d['distribution']['XSS'],1)
        self.assertEqual(d['incidents'][0]['history'][0]['event_type'],'NEW')
        self.assertNotIn('secret',d['incidents'][0]['evidence'])
        self.assertIn('<script>',d['incidents'][0]['evidence'])
        self.assertNotIn('innerHTML',(dashboard.ROOT/'static/dashboard.js').read_text(encoding='utf-8'))
        storage.close_incident(i,self.now.isoformat())
        self.assertEqual(dashboard.snapshot(self.path)['stats'],[1,0,1,0])
    def test_watchlist(self):
        for ip,delta in [('192.0.2.1',1),('192.0.2.2',-1)]:
            storage.save_watchlist_entry(ip,self.now.isoformat(),self.now.isoformat(),(self.now+timedelta(hours=delta)).isoformat(),'HIGH')
        self.assertEqual(len(dashboard.snapshot(self.path)['watchlist']),1)
    def test_migration_idempotent(self):
        i=self.incident()
        with closing(storage.get_connection()) as db:
            db.execute('DROP TABLE incident_evidence')
            db.commit()
        storage.initialize_database()
        storage.initialize_database()
        self.assertEqual(dashboard.snapshot(self.path)['incidents'][0]['id'],i)
        self.assertEqual(dashboard.snapshot(self.path)['incidents'][0]['evidence'],'Evidence unavailable')
    def test_http_loading(self):
        server=ThreadingHTTPServer(('127.0.0.1',0),dashboard.handler(self.path,True))
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:
            base='http://127.0.0.1:'+str(server.server_port)
            with urlopen(base) as response:
                self.assertIn(b'TraceGuard',response.read())
                self.assertIn("object-src 'none'",response.headers['Content-Security-Policy'])
            with urlopen(base+'/api/dashboard') as response:
                self.assertTrue(json.load(response)['test_mode'])
        finally:
            server.shutdown();server.server_close();thread.join()
    def test_authentication_evidence(self):
        i=storage.create_incident('Brute Force','192.0.2.1','LOW',self.now.isoformat(),total_attempts=5)
        storage.save_incident_evidence(i,{'post':{'password':'secret'},'authorization':'secret'},'Brute Force')
        self.assertEqual(json.loads(dashboard.snapshot(self.path)['incidents'][0]['evidence']),{'login_result':'FAILED'})


