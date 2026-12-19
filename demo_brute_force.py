"""Isolated synthetic classroom demo; no network authentication requests.

Ubuntu: python3 demo_brute_force.py
Open the printed loopback dashboard URL manually. Press Enter to begin.
Use --auto --exit-after-demo for a noninteractive verification run.
"""
import argparse
from contextlib import closing
from datetime import datetime, timezone
import json
from pathlib import Path
import queue
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parent
DEMO_IP = '192.0.2.50'  # Documentation-only address, never contacted.
STAGES = ((5, 'LOW'), (20, 'MEDIUM'), (50, 'HIGH'))


def append_failures(log_path, count, timestamp):
    """Append complete synthetic collector records, without credentials."""
    event = dict(ip=DEMO_IP, timestamp=timestamp.isoformat(), method='POST',
                 path='/demo/login', get={}, post=[], login_result='FAILED')
    with Path(log_path).open('a', encoding='utf-8') as log:
        for _ in range(count):
            log.write(json.dumps(event) + '\n')
        log.flush()


def verify_stage(database, expected_count, expected_severity, incident_id=None):
    """Read only: assert detection effects, never insert or repair records."""
    with closing(sqlite3.connect(Path(database).resolve().as_uri()+'?mode=ro', uri=True)) as db:
        db.execute('BEGIN')
        rows = db.execute('''SELECT id, severity, total_attempts, status FROM incidents
            WHERE attack_type='Brute Force' AND source_ip=?''', (DEMO_IP,)).fetchall()
        if len(rows) != 1:
            raise AssertionError('Expected exactly one demo Brute Force incident')
        ident, severity, count, status = rows[0]
        if incident_id is not None and ident != incident_id:
            raise AssertionError('Demo incident ID changed')
        if (severity, count, status) != (expected_severity, expected_count, 'ACTIVE'):
            raise AssertionError('Incident has not reached the expected stage')
        history = db.execute('''SELECT event_type, severity, total_attempts
            FROM incident_history WHERE incident_id=? ORDER BY id''', (ident,)).fetchall()
        expected = [('NEW','LOW',5), ('ESCALATED','MEDIUM',20), ('ESCALATED','HIGH',50)]
        if history != expected[:next(i+1 for i,stage in enumerate(STAGES) if stage[0]==expected_count)]:
            raise AssertionError('Unexpected demo escalation history')
        watch = db.execute('SELECT severity, expires_at FROM watchlist WHERE source_ip=?', (DEMO_IP,)).fetchone()
        if expected_count == 5:
            if watch is not None:
                raise AssertionError('LOW stage must not enter watchlist')
        elif watch is None or watch[0] != expected_severity or datetime.fromisoformat(watch[1]) <= datetime.now(timezone.utc):
            raise AssertionError('Expected active demo watchlist entry')
        evidence = db.execute('SELECT evidence FROM incident_evidence WHERE incident_id=?', (ident,)).fetchone()
        if evidence is None or json.loads(evidence[0]) != {'login_result':'FAILED'}:
            raise AssertionError('Missing credential-free authentication evidence')
        return ident


def stop_process(process):
    if process is not None and process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port', type=int, default=8001)
    parser.add_argument('--stage-delay', type=int, choices=range(6,11), default=7,
                        help='Seconds for each dashboard stage (6-10, default 7)')
    parser.add_argument('--auto', action='store_true', help='Begin without waiting for Enter')
    parser.add_argument('--exit-after-demo', action='store_true', help='Stop demo services after verification')
    args = parser.parse_args(argv)
    if not 1 <= args.port <= 65535:
        parser.error('port must be between 1 and 65535')
    directory = Path(tempfile.mkdtemp(prefix='traceguard-demo-')).resolve()
    log = directory/'demo_requests.jsonl'
    database = directory/'traceguard_demo.db'
    log.touch(exist_ok=False)
    worker = dashboard = None
    ready = queue.Queue()
    print('Synthetic demo directory:', directory, flush=True)
    print('Demo database:', database, flush=True)
    print('No existing project logs or databases will be used.', flush=True)
    worker_code = '''import sys
sys.path.insert(0, sys.argv[1])
import detector, storage
storage.DB_PATH = sys.argv[3]
detector.monitor_logs(sys.argv[2], False)
'''
    try:
        worker = subprocess.Popen([sys.executable,'-B','-u','-c',worker_code,
                                   str(ROOT),str(log),str(database)], cwd=directory,
                                  stdout=subprocess.PIPE,stderr=subprocess.STDOUT,
                                  text=True,encoding='utf-8')
        def capture():
            with (directory/'detector-output.log').open('w',encoding='utf-8') as output:
                for line in worker.stdout:
                    output.write(line);output.flush()
                    if 'Monitoring started...' in line:
                        ready.put(True)
            ready.put(False)
        reader = threading.Thread(target=capture,daemon=True)
        reader.start()
        try:
            started = ready.get(timeout=15)
        except queue.Empty:
            raise RuntimeError('Detector startup timed out; inspect detector-output.log')
        if not started:
            raise RuntimeError('Detector failed to start; inspect detector-output.log')
        with (directory/'dashboard-output.log').open('w',encoding='utf-8') as output:
            dashboard = subprocess.Popen([sys.executable,'-B','-u',str(ROOT/'dashboard.py'),
                                          '--database',str(database),'--test-mode','--port',str(args.port)],
                                         cwd=directory,stdout=output,stderr=subprocess.STDOUT)
        url = 'http://127.0.0.1:'+str(args.port)
        deadline = time.monotonic()+10
        while True:
            if dashboard.poll() is not None:
                raise RuntimeError('Dashboard failed to start; choose another --port')
            try:
                with urlopen(url+'/api/dashboard',timeout=1) as response:
                    data = json.load(response)
                    if data.get('test_mode') and data.get('stats') == [0,0,0,0]:
                        break
            except OSError:
                pass
            if time.monotonic() > deadline:
                raise RuntimeError('Dashboard startup timed out')
            time.sleep(.1)
        print('Open manually:', url, '(TEST MODE)', flush=True)
        if not args.auto:
            input('Press Enter when the dashboard is ready. ')
        previous = 0
        ident = None
        first_event_time = datetime.now(timezone.utc)
        for count,severity in STAGES:
            timestamp = datetime.now(timezone.utc)
            if (timestamp-first_event_time).total_seconds() > 30:
                raise RuntimeError('Demo was delayed beyond the 30-second window. Restart for a fresh demo.')
            append_failures(log,count-previous,timestamp)
            deadline = time.monotonic()+3
            while True:
                if worker.poll() is not None:
                    raise RuntimeError('Detector stopped unexpectedly; inspect detector-output.log')
                try:
                    ident = verify_stage(database,count,severity,ident)
                    break
                except AssertionError:
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(.1)
            print(f'Verified incident #{ident}: {count} attempts, {severity}; '
                  f'watchlist {"active" if count >= 20 else "not active"}.', flush=True)
            previous = count
            time.sleep(args.stage_delay)
        print('Verified: one incident, NEW -> ESCALATED -> ESCALATED, active HIGH watchlist.',flush=True)
        if not args.exit_after_demo:
            print('Dashboard remains available. Press Ctrl+C to stop demo services.',flush=True)
            while True:
                if dashboard.poll() is not None or worker.poll() is not None:
                    raise RuntimeError('A demo service stopped unexpectedly')
                time.sleep(1)
    except KeyboardInterrupt:
        print('\nStopping demo services.',flush=True)
    finally:
        stop_process(dashboard)
        stop_process(worker)
        if worker is not None:
            reader.join(timeout=5)
            worker.stdout.close()
        print('Demo artifacts retained at:',directory,flush=True)


if __name__ == '__main__':
    main()
