"""G4.1 disposable local file drill. No transport or caller-selected file targets."""
from contextlib import contextmanager
from dataclasses import dataclass, field
import fcntl
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import time

from collect import count, digest, encode, require, sha256
from session import Blocked, TTL, baseline

TARGETS = ('edge', 'dns')
INITIAL = b'0 init 0 released 0 -\n'
LOG = 'change-v1.jsonl'
COORD = 'f7ba00db9951386228d7242121f70c81867031da5820134982442cb7af46af0d'
FILES = {'state', LOG, *TARGETS, *(name + '.before' for name in TARGETS)}


def guard(ok):
    if not ok:
        raise Blocked('recovery required')


def run_id(run):
    require(isinstance(run, str) and re.fullmatch(r'run-[0-9a-f]{16}', run))
    return run


def line(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()


def image(run, target, revision):
    # Revert the fixture payload at a new revision. Never restore a revision counter.
    return line(dict(owner=run, target=target, revision=revision,
                     payload='sample-B' if revision == 2 else 'sample-A'))


def plan(run, seq, target, now):
    guard(target in TARGETS)
    return dict(seq=seq, target=target, owner=run, target_sha256=digest([run, target]),
                before_ref=target + '.before', before_sha256=sha256(image(run, target, 1)),
                after_sha256=sha256(image(run, target, 2)), inverse='restore_new_revision',
                restored_sha256=sha256(image(run, target, 3)), deadline=now + TTL)


def regular(path, *, fence=None):
    info = path.lstat()
    guard(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
          and stat.S_IMODE(info.st_mode) == 0o600)
    if fence is None:
        guard(info.st_nlink == 1)
    else:
        guard(info.st_nlink == 2 and os.path.samestat(info, fence.lstat()))


def read(path):
    regular(path)
    return path.read_bytes()


def persist(path, data, *, create=False, fence=None):
    if not create:
        regular(path, fence=fence)
    flags = os.O_WRONLY | os.O_NOFOLLOW | (os.O_CREAT | os.O_EXCL if create else os.O_APPEND)
    with os.fdopen(os.open(path, flags, 0o600), 'wb') as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


@contextmanager
def sandbox(run):
    """Provision one owner and two disposable objects in a new private directory."""
    run_id(run)
    with tempfile.TemporaryDirectory(prefix='g4-', dir='/tmp') as directory:
        root = Path(directory)
        for target in TARGETS:
            for name in (target, target + '.before'):
                persist(root / name, image(run, target, 1), create=True)
        persist(root / LOG, b'', create=True)
        state = root / 'state'
        state.mkdir(mode=0o700)
        source = Path(__file__).with_name('coordinator.sh').read_bytes()
        guard(sha256(source) == COORD)
        persist(state / 'coordinator.sh', source, create=True)
        persist(state / 'ledger', INITIAL, create=True)
        yield root


@dataclass
class State:
    run: str = ''
    generation: int = 0
    owner_pid: int = 0
    heartbeat: int = 0
    phase: str = 'idle'
    head: str = '-'
    actions: list = field(default_factory=list)
    applied: int = 0
    undoing: bool = False
    verified: list = field(default_factory=list)
    checks: int = 0

    @property
    def pending(self):
        return len(self.actions) - len(self.verified)

    def expected(self):
        result = dict(baseline(), residue=0)
        for target in TARGETS:
            revision = 3 if target in self.verified else 1
            result[target] = dict(ctrl=revision, agent=revision)
        return result

    def accept(self, event, data, now, pid):
        """Replay the same closed transition table on append and on every reopen."""
        guard(self.phase != 'released' and count(now) >= self.heartbeat and count(pid) > 0)
        if event == 'claim':
            guard(self.phase == 'idle')
            self.run = run_id(data['run'])
            self.phase = 'held'
            expected = dict(run=self.run, baseline=baseline())
        elif event == 'takeover':
            guard(self.phase != 'idle')
            expected = dict(stopped_pid=self.owner_pid, confirmed_stopped=True)
            self.phase = 'recovering'
            self.checks = 0
        else:
            guard(self.phase in ('held', 'recovering') and pid == self.owner_pid)
            guard(event == 'isolate' or now - self.heartbeat < TTL)
            if event == 'isolate':
                guard(data['reason'] in ('lost', 'expired', 'mismatch'))
                expected = dict(reason=data['reason'])
                self.phase = 'isolated'
                self.checks = 0
            elif event == 'intent':
                guard(self.phase == 'held' and self.applied == len(self.actions))
                guard(all(a['target'] != data['target'] for a in self.actions))
                expected = plan(self.run, self.applied + 1, data['target'], now)
                self.actions.append(expected)
            elif event == 'applied':
                guard(self.phase == 'held' and self.applied < len(self.actions))
                action = self.actions[self.applied]
                guard(now < action['deadline'])
                self.applied += 1
                expected = dict(seq=self.applied, observed=action['after_sha256'])
            elif event in ('undo', 'verified'):
                guard(self.phase == 'recovering' and self.pending > 0)
                action = self.actions[self.pending - 1]
                if event == 'undo':
                    guard(not self.undoing)
                    self.undoing = True
                    expected = dict(seq=self.pending, observed=action['after_sha256'])
                else:
                    guard(self.undoing or self.pending > self.applied)
                    key = 'restored_sha256' if self.undoing else 'before_sha256'
                    expected = dict(seq=self.pending, observed=action[key])
                    self.verified.append(action['target'] if self.undoing else None)
                    self.undoing = False
            else:
                guard(event == 'recheck' and self.phase == 'recovering' and self.pending == 0)
                expected = self.expected()
                self.checks += 1
                if self.checks == 2:
                    self.phase = 'released'
        guard(line(data) == line(expected))
        if event in ('claim', 'takeover'):
            self.generation += 1
            self.owner_pid = pid
        self.heartbeat = now
        row = line(dict(version=1, run=self.run, origin_generation=1, generation=self.generation,
                        pid=pid, time=now, event=event, data=data, previous=self.head))
        self.head = sha256(row)
        # The existing Bash parser rejects change-v1 even for explicit `recover`.
        phase = 'released' if self.phase == 'released' else 'change-v1'
        anchor = f'{self.generation} {self.run} {pid} {phase} {now} {self.head}\n'.encode()
        return row, anchor


class Journal:
    def __init__(self, directory, clock=lambda: int(time.time())):
        self.root = Path(directory)
        require(self.root.parent == Path('/tmp') and re.fullmatch(r'g4-[a-z0-9_]{8}', self.root.name))
        self.state = self.root / 'state'
        self.ledger = self.state / 'ledger'
        self.fence = self.root / 'change-v1.pending'
        self.clock = clock

    def _load(self, *, releasing=False):
        guard({p.name for p in self.state.iterdir()} == {'coordinator.sh', 'ledger'})
        guard(sha256(read(self.state / 'coordinator.sh')) == COORD)
        state = State()
        anchors = bytearray(INITIAL)
        for raw in read(self.root / LOG).splitlines(keepends=True):
            e = json.loads(raw)
            row, anchor = state.accept(e['event'], e['data'], e['time'], e['pid'])
            guard(row == raw)
            anchors.extend(anchor)
        fenced = releasing or state.phase not in ('idle', 'released')
        expected = FILES | {self.fence.name} if fenced else FILES
        names = {p.name for p in self.root.iterdir()}
        guard(names in (expected, expected | {'next'}))
        regular(self.ledger, fence=self.fence if fenced else None)
        guard(self.ledger.read_bytes() == anchors)
        return state

    @contextmanager
    def _locked(self):
        try:
            info = self.root.lstat()
            guard(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
                  and stat.S_IMODE(info.st_mode) == 0o700)
            fd = os.open(self.state, os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                info = os.fstat(fd)
                guard(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700)
                work_fd = os.open(self.root, os.O_DIRECTORY | os.O_NOFOLLOW)
                try:
                    yield self._load(), work_fd
                finally:
                    os.close(work_fd)
            finally:
                os.close(fd)
        except (OSError, KeyError, TypeError, ValueError, RecursionError) as exc:
            raise Blocked('invalid input or unavailable journal') from exc

    @contextmanager
    def _session(self, token, *, takeover=False):
        with self._locked() as (s, fd):
            require(type(token) is tuple and len(token) == 2 and count(token[1]) > 0)
            guard((run_id(token[0]), token[1]) == (s.run, s.generation))
            guard(s.phase not in ('idle', 'released'))
            if not takeover:
                guard(s.phase != 'isolated' and s.owner_pid == os.getpid())
                self._fresh(s)
            yield s, fd

    def _record(self, s, event, data, *, now=None):
        now = self.clock() if now is None else now
        if event not in ('claim', 'takeover', 'isolate'):
            self._fresh(s, now=now)
        row, anchor = s.accept(event, data, now, os.getpid())
        persist(self.root / LOG, row)
        persist(self.ledger, anchor, fence=self.fence)
        guard(self._load(releasing=s.phase == 'released') == s)

    def _fresh(self, s, *, now=None):
        now = self.clock() if now is None else now
        if now - s.heartbeat >= TTL:
            self._record(s, 'isolate', dict(reason='expired'), now=now)
        guard(0 <= now - s.heartbeat < TTL and s.phase != 'isolated')

    def _observe(self, s):
        """Validate even previously undone objects before allowing any further change."""
        result = {}
        try:
            for target in TARGETS:
                original = read(self.root / (target + '.before'))
                guard(original == image(s.run, target, 1))
                actual = read(self.root / target)
                revisions = {1}
                for a in s.actions:
                    if a['target'] == target:
                        if a['seq'] > s.pending:
                            revisions = {3} if target in s.verified else {1}
                        elif s.undoing and a['seq'] == s.pending:
                            revisions = {2, 3}
                        else:
                            revisions = {2} if a['seq'] <= s.applied else {1, 2}
                guard(actual in [image(s.run, target, revision) for revision in revisions])
                result[target] = sha256(actual)
        except (Blocked, OSError):
            self._record(s, 'isolate', dict(reason='mismatch'))
            raise Blocked('object mismatch')
        return result

    def _replace(self, s, fd, target, revision):
        staged = self.root / 'next'
        persist(staged, image(s.run, target, revision), create=True)
        self._fresh(s)
        actual = self._observe(s)
        guard(actual[target] == sha256(image(s.run, target, revision - 1)))
        # Observation and replay can both outlast the lease. Check time last, under flock.
        guard(self._load() == s and s.owner_pid == os.getpid())
        self._fresh(s)
        os.replace(staged, self.root / target)
        os.fsync(fd)
        observed = self._observe(s)[target]
        guard(observed == sha256(image(s.run, target, revision)))
        return observed

    def claim(self, run):
        with self._locked() as (s, fd):
            guard(s.phase == 'idle' and not os.path.lexists(self.root / 'next'))
            for target in TARGETS:
                guard(read(self.root / target) == read(self.root / (target + '.before'))
                      == image(run_id(run), target, 1))
            # Bash checks ledger's link count under the same flock before reading its tail.
            # This directory entry survives truncation to an earlier released record.
            os.link(self.ledger, self.fence, follow_symlinks=False)
            os.fsync(fd)
            self._record(s, 'claim', dict(run=run, baseline=baseline()))
            return run, s.generation

    def apply(self, token, seq, target):
        with self._session(token) as (s, fd):
            guard(s.phase == 'held' and 1 <= count(seq) <= s.applied + 1 and target in TARGETS)
            self._observe(s)
            if seq <= s.applied:
                guard(s.actions[seq - 1]['target'] == target)
                return 0
            guard(len(s.actions) == s.applied)
            now = self.clock()
            self._record(s, 'intent', plan(s.run, seq, target, now), now=now)
            observed = self._replace(s, fd, target, 2)
            self._record(s, 'applied', dict(seq=seq, observed=observed))
            return 1

    def lost(self, token):
        with self._session(token) as (s, _):
            self._record(s, 'isolate', dict(reason='lost'))

    def _check_stage(self, s):
        staged = self.root / 'next'
        if not os.path.lexists(staged):
            return None
        guard(s.pending and (s.undoing or s.pending > s.applied))
        target = s.actions[s.pending - 1]['target']
        revision = 3 if s.undoing else 2
        guard(read(staged) == image(s.run, target, revision))
        guard(read(self.root / target) == image(s.run, target, revision - 1))
        return staged

    def takeover(self, token, *, confirmed_stopped):
        guard(confirmed_stopped is True)
        with self._session(token, takeover=True) as (s, _):
            self._check_stage(s)
            self._record(s, 'takeover', dict(stopped_pid=s.owner_pid, confirmed_stopped=True))
            return s.run, s.generation

    def restore(self, token):
        writes = 0
        with self._session(token) as (s, fd):
            guard(s.phase == 'recovering')
            actual = self._observe(s)
            staged = self._check_stage(s)
            if staged is not None:
                staged.unlink()
                os.fsync(fd)
            while s.pending:
                self._fresh(s)
                a = s.actions[s.pending - 1]
                observed = actual[a['target']]
                if observed == a['after_sha256']:
                    if not s.undoing:
                        self._record(s, 'undo', dict(seq=s.pending, observed=observed))
                    observed = self._replace(s, fd, a['target'], 3)
                    writes += 1
                self._record(s, 'verified', dict(seq=s.pending, observed=observed))
                actual = self._observe(s)
        return writes

    def recheck(self, token, observation):
        with self._session(token) as (s, fd):
            guard(s.phase == 'recovering' and not s.pending)
            self._observe(s)
            try:
                matches = line(observation) == line(s.expected())
            except (TypeError, ValueError, RecursionError):
                matches = False
            if os.path.lexists(self.root / 'next') or not matches:
                self._record(s, 'isolate', dict(reason='mismatch'))
                raise Blocked('recheck mismatch')
            self._record(s, 'recheck', observation)
            if s.phase == 'released':
                # Both streams have been synced and replayed with the fence still in place.
                self.fence.unlink()
                os.fsync(fd)
                guard(self._load() == s)
            return s.phase

    def status(self):
        with self._locked() as (s, _):
            return dict(mode='fixture', release_lock=False, run=s.run, generation=s.generation,
                        phase=s.phase, pending=s.pending, checks=s.checks, head=s.head)


if __name__ == '__main__':
    run = 'run-0000000000000001'
    with sandbox(run) as root:
        journal = Journal(root)
        token = journal.claim(run)
        for seq, target in enumerate(TARGETS, start=1):
            journal.apply(token, seq, target)
        token = journal.takeover(token, confirmed_stopped=True)
        writes = [journal.restore(token), journal.restore(token)]
        for _ in range(2):
            journal.recheck(token, dict(baseline(), residue=0, edge=dict(ctrl=3, agent=3),
                                        dns=dict(ctrl=3, agent=3)))
        print(encode(dict(journal.status(), restore_writes=writes)), end='')
