"""Offline, loopback-only, read-only TraceGuard dashboard."""
import argparse
import json
import sqlite3
from pathlib import Path
from contextlib import closing
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = Path(__file__).resolve().parent
CATEGORIES = ['Brute Force', 'SQL Injection', 'XSS', 'Command Injection', 'Path Traversal']


def snapshot(database):
    with closing(sqlite3.connect(Path(database).resolve().as_uri() + '?mode=ro', uri=True, timeout=2)) as db:
        db.row_factory = sqlite3.Row
        db.execute('BEGIN')
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        def rows(table):
            return [dict(r) for r in db.execute('SELECT * FROM ' + table)] if table in tables else []
        incidents = rows('incidents')
        histories = rows('incident_history')
        evidence = {r['incident_id']: r['evidence'] for r in rows('incident_evidence')}
        now = datetime.now(timezone.utc)
        def utc(value):
            result = datetime.fromisoformat(value.replace('Z', '+00:00'))
            return result.replace(tzinfo=timezone.utc) if result.tzinfo is None else result.astimezone(timezone.utc)
        watchlist = []
        for r in rows('watchlist'):
            try:
                if utc(r['expires_at']) > now:
                    watchlist.append(r)
            except (ValueError, TypeError):
                pass
        for r in incidents:
            r['severity'] = r['severity'] if r['attack_type'] == 'Brute Force' else 'N/A'
            r['evidence'] = evidence.get(r['id'], 'Evidence unavailable')
            r['history'] = sorted([h for h in histories if h['incident_id'] == r['id']], key=lambda h: (utc(h['timestamp']), h['id']))
            if r['attack_type'] != 'Brute Force':
                for h in r['history']:
                    h['severity'] = 'N/A'
        incidents.sort(key=lambda r: (utc(r['first_seen']), r['id']), reverse=True)
        return dict(incidents=incidents, watchlist=watchlist,
                    stats=[len(incidents), sum(r['status']=='ACTIVE' for r in incidents), sum(r['status']=='CLOSED' for r in incidents), len(watchlist)],
                    distribution={c:sum(r['attack_type']==c for r in incidents) for c in CATEGORIES}, refreshed=now.isoformat())


def handler(database, test_mode):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            routes = {'/': ('templates/index.html', 'text/html'), '/static/dashboard.css': ('static/dashboard.css','text/css'), '/static/dashboard.js': ('static/dashboard.js','text/javascript')}
            status = 200
            if self.path == '/api/dashboard':
                mime = 'application/json'
                try:
                    data = snapshot(database)
                    data['test_mode'] = test_mode
                    body = json.dumps(data).encode()
                except (sqlite3.Error, ValueError, OSError):
                    status, body = 503, b'{"error":"Database unavailable. Verify the configured path and schema."}'
            elif self.path in routes:
                file, mime = routes[self.path]
                body = (ROOT/file).read_bytes()
            else:
                status, mime, body = 404, 'text/plain', b'Not found'
            self.send_response(status)
            self.send_header('Content-Type', mime + '; charset=utf-8')
            self.send_header('Cache-Control','no-store')
            self.send_header('X-Content-Type-Options','nosniff')
            self.send_header('Content-Security-Policy', "default-src 'self'; object-src 'none'; frame-ancestors 'none'")
            self.end_headers()
            self.wfile.write(body)
    return Handler


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--database', default=str(ROOT/'traceguard.db'))
    parser.add_argument('--test-mode', action='store_true')
    parser.add_argument('--port', type=int, default=8000)
    args = parser.parse_args()
    test_mode = args.test_mode or Path(args.database).name == 'traceguard_test.db'
    print('TraceGuard: http://127.0.0.1:' + str(args.port))
    ThreadingHTTPServer(('127.0.0.1', args.port), handler(args.database, test_mode)).serve_forever()
