"""E03. One local SQLite ledger per simulated cluster. No external actions."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import sqlite3
import time

from collect import Parser, count, digest, encode, fields, require

OBJECTS = ('instance', 'site', 'upstream', 'rule', 'isolated_cache')
FINGERPRINTS = ('artifact', 'policy', 'business', 'resolution', 'certificate')
CHECKS = ('healthy', 'synced', 'headroom', 'default_limit', 'default_quota')
TTL = 30


class Blocked(Exception):
    pass


def baseline():
    return {**dict.fromkeys(CHECKS, True), **{k: digest(k) for k in FINGERPRINTS}}


def valid(checks):
    fields(checks, ' '.join(CHECKS + FINGERPRINTS))
    return all(checks[k] is True for k in CHECKS) and all(
        isinstance(checks[k], str) and re.fullmatch('[a-f0-9]{64}', checks[k])
        for k in FINGERPRINTS)


class Ledger:
    def __init__(self, directory, clock=time.monotonic):
        self.path = Path(directory) / 'session.sqlite'
        require(not self.path.is_symlink())
        self.clock = clock

    @contextmanager
    def transaction(self, event, token=None):
        # SQLite has its own lease. Never start it inside a file-coordinator fixture.
        if any(os.path.lexists(self.path.parent / name)
               for name in ('ledger', 'state/ledger', 'change-v1.pending')):
            raise Blocked
        db = sqlite3.connect(self.path, isolation_level=None)
        try:
            db.execute('BEGIN IMMEDIATE')
            db.execute('CREATE TABLE IF NOT EXISTS lease(id INTEGER PRIMARY KEY, state TEXT)')
            db.execute('CREATE TABLE IF NOT EXISTS log(run TEXT, generation INTEGER, event TEXT, state TEXT)')
            row = db.execute('SELECT state FROM lease WHERE id=1').fetchone()
            s = json.loads(row[0]) if row else dict(phase='idle', generation=0)
            now = self.clock()
            expired = False
            if token is not None:
                if (s.get('run'), s['generation']) != token or s['phase'] in ('released', 'isolated'):
                    raise Blocked
                if not 0 <= now - s['heartbeat'] < TTL:
                    expired = True
                    event = 'expired'
                    s.update(phase='isolated', verified=0)
            if not expired:
                yield s
            s['heartbeat'] = now
            text = encode(s)
            db.execute('INSERT OR REPLACE INTO lease VALUES(1,?)', (text,))
            db.execute('INSERT INTO log VALUES(?,?,?,?)', (s['run'], s['generation'], event, text))
            db.commit()
            if expired:
                raise Blocked
        finally:
            db.close()

    def state(self):
        if not self.path.is_file():
            raise Blocked
        db = sqlite3.connect(self.path)
        try:
            row = db.execute('SELECT state FROM lease WHERE id=1').fetchone()
            if not row:
                raise Blocked
            return json.loads(row[0])
        finally:
            db.close()

    def claim(self, run, *, authorized, entry):
        require(re.fullmatch(r'run-[0-9a-f]{16}', run))
        if authorized is not True or entry != '307':
            raise Blocked
        with self.transaction('claim') as s:
            if s['phase'] not in ('idle', 'released'):
                raise Blocked
            generation = s['generation'] + 1
            s.clear()
            s.update(run=run, generation=generation, phase='precheck', intents=[], live={},
                     undone=[], before=None, verified=0)
        return run, generation

    def precheck(self, token, checks):
        with self.transaction('precheck', token) as s:
            if s['phase'] != 'precheck':
                raise Blocked
            if valid(checks):
                s.update(before=checks, phase='execute')
            else:
                s.update(phase='isolated')
        if s['phase'] == 'isolated':
            raise Blocked

    def heartbeat(self, token):
        with self.transaction('heartbeat', token):
            pass

    def intent(self, token, kind, before_ref):
        require(kind in OBJECTS and before_ref == 'absent:' + kind)
        with self.transaction('intent', token) as s:
            if s['phase'] != 'execute' or any(i['kind'] == kind for i in s['intents']):
                raise Blocked
            s['intents'].append(dict(kind=kind, owner=s['run'], before_ref=before_ref,
                                     inverse='remove_owned'))

    def apply(self, token, kind):
        with self.transaction('apply', token) as s:
            if (s['phase'] != 'execute' or not s['intents'] or kind in s['live']
                    or s['intents'][-1]['kind'] != kind):
                raise Blocked
            s['live'][kind] = s['run']

    def stop(self, token, reason='finish'):
        require(reason in ('finish', 'lost', 'timeout'))
        with self.transaction(reason, token) as s:
            if s['phase'] != 'execute' and reason == 'finish':
                raise Blocked
            s.update(phase='restore' if reason == 'finish' else 'isolated', verified=0)

    def takeover(self, token, *, confirmed_stopped):
        if confirmed_stopped is not True or not self.path.is_file():
            raise Blocked
        with self.transaction('recovery_only') as s:
            if ((s.get('run'), s['generation']) != token or s['phase'] == 'released'
                    or not s.get('before') and (s.get('intents') or s.get('live'))):
                raise Blocked
            # A crash between claim and precheck cannot have any effects.
            if s['before'] is None:
                s['before'] = baseline()
            s.update(generation=s['generation'] + 1, phase='restore', verified=0)
        return s['run'], s['generation']

    def undo_one(self, token):
        with self.transaction('undo', token) as s:
            if s['phase'] != 'restore':
                raise Blocked
            remaining = len(s['intents']) - len(s['undone'])
            if remaining:
                item = s['intents'][remaining - 1]
                kind = item['kind']
                if (item['owner'] != s['run'] or s['live'].get(kind, s['run']) != s['run']
                        or item['inverse'] != 'remove_owned' or item['before_ref'] != 'absent:' + kind):
                    s.update(phase='isolated')
                else:
                    s['live'].pop(kind, None)
                    s['undone'].append(kind)
            if remaining <= 1 and s['phase'] != 'isolated':
                s.update(phase='recheck')
        if s['phase'] == 'isolated':
            raise Blocked
        return s['phase'] == 'restore'

    def recheck(self, token, checks):
        with self.transaction('recheck', token) as s:
            if s['phase'] != 'recheck':
                raise Blocked
            if s['live'] or checks != s['before'] or not valid(checks):
                s.update(phase='isolated', verified=0)
            else:
                s['verified'] += 1
                if s['verified'] == 2:
                    s.update(phase='released')
        if s['phase'] == 'isolated':
            raise Blocked
        return s

    def restore(self, token, observe):
        while self.undo_one(token):
            pass
        self.recheck(token, observe())
        return self.recheck(token, observe())


def main():
    parser = Parser(allow_abbrev=False)
    parser.add_argument('action', choices=('drill', 'interrupt', 'recover', 'status'))
    parser.add_argument('--directory', required=True, type=Path)
    parser.add_argument('--run', default='run-0000000000000001')
    parser.add_argument('--generation', type=int)
    parser.add_argument('--confirmed-stopped', action='store_true')
    args = parser.parse_args()
    try:
        ledger = Ledger(args.directory)
        if args.action == 'status':
            state = ledger.state()
        elif args.action == 'recover':
            token = ledger.takeover((args.run, count(args.generation)),
                                    confirmed_stopped=args.confirmed_stopped)
            state = ledger.restore(token, baseline)
        else:
            token = ledger.claim(args.run, authorized=True, entry='307')
            ledger.precheck(token, baseline())
            for kind in OBJECTS:
                ledger.intent(token, kind, 'absent:' + kind)
                ledger.apply(token, kind)
            ledger.stop(token, 'lost' if args.action == 'interrupt' else 'finish')
            state = ledger.state() if args.action == 'interrupt' else ledger.restore(token, baseline)
        print(encode(dict(mode='simulation', release_lock=False, state=state)), end='')
        return 0
    except (Blocked, OSError, sqlite3.Error):
        print('{"error":"blocked"}')
        return 3
    except (ValueError, KeyError, TypeError):
        print('{"error":"invalid_input"}')
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
