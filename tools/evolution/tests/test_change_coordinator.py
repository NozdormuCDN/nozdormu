"""Local driver only. The two contenders are real Bash processes, not Python models."""
from hashlib import sha256
import os
from pathlib import Path
import select
import subprocess as sp
import tempfile
import unittest


HERE = Path(__file__).resolve().parents[1]
DEV = HERE.parents[2]
OLD = HERE / 'coordinator.sh'
NEW = HERE / 'change_coordinator.sh'
COORD = 'f7ba00db9951386228d7242121f70c81867031da5820134982442cb7af46af0d'
ENV = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'TMPDIR': '.'}
RUN = 'run-1234567890abcdef'
FACTS = ('healthy synced headroom default-limit default-quota artifact-A policy-A '
         'business-A resolution-A certificate-A residue=0\n')


def image(target, revision, owner=RUN):
    value = 'B' if revision == 2 else 'A'
    return f'{owner} {target} ctrl={revision} agent={revision} payload={value}\n'


class Coordinator(unittest.TestCase):
    def setUp(self):
        self.fixture()

    def fixture(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix='g4-', dir=DEV)))
        self.state = self.root / 'state'
        self.state.mkdir(mode=0o700)
        self.ledger = self.state / 'ledger'
        self.script = self.state / 'coordinator.sh'
        source = OLD.read_bytes()
        self.assertEqual(sha256(source).hexdigest(), COORD)
        self.script.write_bytes(source)
        self.script.chmod(0o600)
        # Preserve all ledger, lock, ownership, generation and digest logic.
        self.legacy = ['bash', '-c', source.decode().replace('/var/lib/nozdormu-evolution', 'state')
                       .replace('nozdormu-client', '$(hostname -s)'), 'coordinator.sh']
        self.new = ['bash', str(NEW)]
        self.old('init')
        self.log = self.root / 'change-v1.log'
        self.witness = self.root / 'change-v1.heads'
        self.fence = self.root / 'change-v1.pending'
        self.edge = self.root / 'edge'
        self.dns = self.root / 'dns'
        self.facts = self.root / 'facts'
        for path, data in [(self.log, ''), (self.witness, ''), (self.facts, FACTS),
                           (self.edge, image('edge', 1)), (self.dns, image('dns', 1)),
                           (self.root/'edge.before', image('edge', 1)),
                           (self.root/'dns.before', image('dns', 1))]:
            path.write_text(data)
            path.chmod(0o600)
        self.initial = self.ledger.read_bytes()

    def call(self, cmd, data='', code=0):
        r = sp.run(cmd, cwd=self.root, input=data, env=ENV, capture_output=True, text=True, timeout=8)
        if code is None:
            self.assertNotEqual(r.returncode, 0, r)
        else:
            self.assertEqual(r.returncode, code, r)
        return r.stdout

    def old(self, *args, **kw):
        return self.call(self.legacy + list(args), **kw)

    def reject(self, *args):
        before = self.ledger.read_bytes(), self.log.read_bytes()
        self.assertEqual(self.call(self.new + list(args), code=None), '')
        self.assertEqual(before, (self.ledger.read_bytes(), self.log.read_bytes()))

    def fenced(self):
        before = self.ledger.read_bytes()
        self.assertEqual(self.ledger.stat().st_nlink, 2)
        self.assertTrue(self.ledger.samefile(self.fence))
        gen = before.splitlines()[-1].split()[0].decode()
        for args in [('status',), ('claim', 'other'), ('recover', RUN, gen, 'confirmed-stopped')]:
            self.assertEqual(self.old(*args, data=self.old_data(int(gen)+1), code=2), '')
            self.assertEqual(self.ledger.read_bytes(), before)

    @staticmethod
    def old_data(gen):
        d = 'a'*64
        return f'{gen} baseline {d} 0\n' + f'{gen} recheck {d} 0\n'*2

    @staticmethod
    def cleanup_process(p):
        if p.poll() is None:
            p.kill()
        p.communicate(timeout=5)

    def spawn(self, cmd):
        p = sp.Popen(cmd, cwd=self.root, env=ENV, stdin=sp.PIPE, stdout=sp.PIPE,
                     stderr=sp.PIPE, text=True, bufsize=1)
        self.addCleanup(self.cleanup_process, p)
        return p

    def ack(self, p):
        self.assertTrue(select.select([p.stdout], [], [], 6)[0], 'missing acknowledgement')
        line = p.stdout.readline()
        if not line:
            self.fail(f'unexpected exit {p.wait(3)}: {p.stderr.read()}')
        return line.strip().split()

    def start(self, args, generation, phase):
        self.p = self.spawn(self.new + args)
        self.g = str(generation)
        row = self.ack(self.p)
        self.assertEqual(row, [self.g, phase, str(self.p.pid), self.head()])

    def head(self):
        return self.ledger.read_text().splitlines()[-1].split()[-1]

    def claim(self, previous=0):
        self.start(['claim', RUN, str(previous)], previous+1, 'held')

    def recovery_args(self):
        gen, run, pid, _, _, head = self.ledger.read_text().splitlines()[-1].split()
        return ['recover', run, gen, pid, head, 'confirmed-stopped']

    def recover(self):
        args = self.recovery_args()
        self.start(args, int(args[2])+1, 'recovering')

    def send(self, cmd, expected=None):
        print(self.g, cmd, file=self.p.stdin, flush=True)
        ack = self.ack(self.p)
        self.assertEqual(ack[:2], [self.g, expected or cmd.split()[0]])
        self.assertEqual(ack[-1], self.head())
        return ack

    def crash(self):
        self.p.kill()
        self.assertEqual(self.p.wait(4), -9)
        self.fenced()

    def stop(self, cmd=''):
        out, err = self.p.communicate(cmd, timeout=6)
        self.assertNotEqual(self.p.returncode, 0, (out, err))
        self.assertEqual(out, '')
        self.fenced()

    def apply(self, n, target, confirm=True):
        ticket = self.send(f'intent {n} {target}')[-1]
        self.assertEqual(ticket, sha256(self.log.read_bytes().splitlines(keepends=True)[-1]).hexdigest())
        self.assertEqual(ticket, self.witness.read_text().splitlines()[-1])
        self.send(f'commit {n} {ticket}')
        self.assertEqual((self.root/target).read_text(), image(target, 2))
        if confirm:
            self.send(f'confirm {n} {ticket}')

    def reverse(self, n, target, verify=True):
        action = self.send('restore', 'undo')
        self.assertEqual(action[2], str(n))
        self.send(f'revert {n} {action[-1]}')
        self.assertEqual((self.root/target).read_text(), image(target, 3))
        if verify:
            self.send('restore')

    def release(self):
        inodes = [p.stat().st_ino for p in [self.edge, self.dns]]
        for _ in range(2):
            self.assertEqual(self.send('restore', 'restored')[2], '0')
        self.assertEqual([p.stat().st_ino for p in [self.edge, self.dns]], inodes)
        self.send('recheck')
        self.send('recheck')
        self.assertTrue(self.fence.exists())
        self.send('release '+self.head(), 'released')
        self.assertEqual(self.p.wait(5), 0)
        self.assertFalse(self.fence.exists())
        self.assertEqual(self.ledger.stat().st_nlink, 1)
        self.assertIn(f'{self.g} {RUN} ', self.old('status'))
        self.assertIn(' released ', self.old('status'))

    def snapshot(self):
        result = {}
        for path in [self.root, *self.root.rglob('*')]:
            st = path.lstat()
            result[path.relative_to(self.root)] = (st.st_ino, st.st_nlink, st.st_mode,
                                                   st.st_mtime_ns, st.st_ctime_ns,
                                                   path.read_bytes() if path.is_file() else None)
        return result

    def reconcile(self, expected, origin='1', run=RUN, extra=()):
        code = {'released': 0, 'invalid': 2, 'busy': 3, 'recovery-required': 3, 'isolated': 4}[expected]
        output = '' if expected == 'invalid' else expected + '\n'
        if expected in ('released', 'recovery-required'):
            last = self.log.read_bytes().splitlines(keepends=True)[-1]
            gen = last.split()[2].decode()
            output = f'{origin} {expected} {gen} {sha256(last).hexdigest()}\n'
        before = self.snapshot()
        for _ in range(2):
            cmd = ['bash', str(NEW), 'reconcile', run, origin, *extra]
            self.assertEqual(self.call(cmd, data='1 tick\n', code=code), output)
            self.assertEqual(self.snapshot(), before)

    def test_reconcile_forward_inverse_and_final_recheck_interruptions(self):
        self.claim()
        self.reconcile('busy')
        ticket = self.send('intent 1 dns')[-1]
        self.send('commit 1 ' + ticket)
        self.crash()
        self.reconcile('recovery-required')
        self.recover()
        self.reverse(1, 'dns', verify=False)
        self.crash()
        self.reconcile('recovery-required')
        restored = self.dns.stat().st_ino
        self.recover()
        self.send('restore')
        self.send('recheck')
        self.send('recheck')
        self.crash()
        self.reconcile('recovery-required')
        self.recover()
        self.release()
        self.reconcile('released')
        self.assertEqual(self.dns.stat().st_ino, restored)
        self.assertEqual(self.dns.read_text(), image('dns', 3))

    def test_reconcile_release_boundaries_without_ack(self):
        for point, expected in [('    sync "$ledger"', 'isolated'),
                                ('            fresh', 'isolated'),
                                ('            rm "$fence"', 'released'),
                                ('            links=1', 'released')]:
            with self.subTest(point=point):
                self.fixture()
                self.old('claim', 'previous', data=self.old_data(1))
                self.claim(1)
                self.apply(1, 'edge')
                self.crash()
                folder = Path(self.enterContext(tempfile.TemporaryDirectory(dir=DEV)))
                probe = folder / 'tools/evolution/change_coordinator.sh'
                probe.parent.mkdir(parents=True)
                text = NEW.read_text()
                self.assertEqual(text.count(point + '\n'), 1)
                cut = 'if [[ $1 == release ]]; then kill -KILL "$$"; fi' if 'ledger' in point else 'kill -KILL "$$"'
                probe.write_text(text.replace(point + '\n', point + '\n' + cut + '\n'))
                self.new = ['bash', str(probe)]
                self.recover()
                self.reverse(1, 'edge')
                self.send('recheck')
                self.send('recheck')
                out, _ = self.p.communicate(f'{self.g} release {self.head()}\n', timeout=6)
                self.assertEqual((self.p.returncode, out), (-9, ''))
                self.assertIn(' released ', self.ledger.read_text().splitlines()[-1])
                self.reconcile(expected, '2')
                if expected == 'isolated':
                    self.fenced()
                else:
                    self.assertIn('4 released', self.old('claim', RUN, data=self.old_data(4)))
                    self.reconcile('released', '2')
                    self.reconcile('isolated', '4')

    def test_reconcile_preserves_original_release_across_legacy_recovery(self):
        self.claim()
        self.stop()
        self.recover()
        self.release()
        later = self.spawn(self.legacy + ['claim', 'later'])
        self.assertEqual(self.ack(later), ['3', 'held'])
        self.reconcile('busy')
        later.communicate(timeout=4)
        self.assertEqual(later.returncode, 3)
        self.reconcile('released')
        self.old('recover', 'later', '3', 'confirmed-stopped', data=self.old_data(4).split('\n', 1)[1])
        self.reconcile('released')
        valid = self.ledger.read_bytes()
        for damaged in (valid[:-1], valid.replace(b'3 later ', b'5 later '),
                        valid.replace(b'4 later ', b'4 other '), valid + b'bad\n'):
            self.ledger.write_bytes(damaged)
            self.reconcile('isolated')

    def test_reconcile_missing_or_conflicting_release_evidence(self):
        self.reconcile('isolated')
        self.claim()
        self.apply(1, 'edge')
        self.crash()
        self.fence.unlink()
        self.reconcile('isolated')
        self.fence.hardlink_to(self.ledger)
        self.recover()
        self.reverse(1, 'edge')
        self.release()
        for path in (self.witness, self.log, self.ledger, self.facts, self.edge, self.dns,
                     self.root / 'edge.before'):
            with self.subTest(path=path.name):
                data = path.read_bytes()
                path.write_bytes(data[:-1])
                self.reconcile('isolated')
                path.write_bytes(data)
        self.reconcile('released')
        self.reconcile('isolated', run='run-0000000000000000')
        self.reconcile('isolated', '2')
        self.reconcile('invalid', '01')
        self.reconcile('invalid', '../state')
        self.reconcile('invalid', extra=('release',))
        (self.root / 'next').touch(mode=0o600)
        self.reconcile('isolated')

    def test_reconcile_unwritten_intent_and_invalid_stage(self):
        self.claim()
        self.send('intent 1 edge')
        self.crash()
        self.reconcile('recovery-required')
        stage = self.root / 'next'
        stage.touch(mode=0o600)
        self.reconcile('isolated')
        stage.write_text(image('edge', 2))
        self.reconcile('recovery-required')
        self.edge.write_text(image('edge', 3))
        self.reconcile('isolated')

    def test_two_live_entrances_both_directions_and_generation_continuity(self):
        ino = self.ledger.stat().st_ino
        p = self.spawn(self.legacy + ['claim', 'legacy'])
        self.assertEqual(self.ack(p), ['1', 'held'])
        self.assertEqual(self.call(self.new + ['claim', RUN, '0'], code=3), 'busy\n')
        p.communicate(self.old_data(1), timeout=6)
        self.assertEqual(p.returncode, 0)
        old_bytes = self.ledger.read_bytes()
        self.reject('claim', RUN, '0')
        self.claim(1)
        self.assertEqual(self.old('claim', 'legacy2', code=3), 'busy\n')
        self.assertEqual(self.call(self.new + ['claim', RUN, '1'], code=3), 'busy\n')
        self.send('tick')
        self.apply(1, 'edge')
        self.stop()
        self.assertIn(' lost ', self.log.read_text().splitlines()[-1])
        args = self.recovery_args()
        for i, bad in [(1, 'run-0000000000000000'), (2, '1'), (3, '0'), (4, '0'*64), (5, 'yes')]:
            self.reject(*args[:i], bad, *args[i+1:])
        self.recover()
        self.reverse(1, 'edge')
        self.release()
        self.assertIn('4 released', self.old('claim', 'after', data=self.old_data(4)))
        self.assertEqual(self.ledger.stat().st_ino, ino)
        self.assertTrue(self.ledger.read_bytes().startswith(old_bytes))

    def test_kill_after_durable_intent_before_write(self):
        self.claim()
        self.apply(1, 'edge')
        inode = self.dns.stat().st_ino
        self.send('intent 2 dns')
        self.crash()
        self.recover()
        self.send('restore')
        self.reverse(1, 'edge')
        self.release()
        self.assertEqual(self.dns.stat().st_ino, inode)
        self.assertEqual(self.dns.read_text(), image('dns', 1))

    def test_kill_after_write_and_again_after_inverse(self):
        self.claim()
        self.apply(1, 'edge')
        self.apply(2, 'dns', confirm=False)
        self.crash()
        stale = self.recovery_args()
        self.recover()
        self.reverse(2, 'dns', verify=False)
        self.crash()
        inode = self.dns.stat().st_ino
        self.reject(*stale)
        self.recover()
        self.send('restore')
        self.reverse(1, 'edge')
        self.release()
        self.assertEqual(self.dns.stat().st_ino, inode)
        rows = [line.split() for line in self.log.read_text().splitlines()]
        self.assertEqual([r[7] for r in rows if r[6] == 'undo'], ['2', '1'])
        self.assertEqual([r[7] for r in rows if r[6] == 'verified'], ['2', '1'])
        self.assertEqual([r[2] for r in rows if r[6] == 'takeover'], ['2', '3'])

    def test_old_complete_release_truncation_and_intermediate_pair_rollback(self):
        for cut in ('ledger', 'log', 'both', 'matched', 'partial', 'witness'):
            with self.subTest(cut=cut):
                self.fixture()
                self.old('claim', 'previous', data=self.old_data(1))
                released = self.ledger.read_bytes()
                self.claim(1)
                held, claim = self.ledger.read_bytes(), self.log.read_bytes()
                self.apply(1, 'edge')
                self.crash()
                args = self.recovery_args()
                if cut in ('ledger', 'both'):
                    os.truncate(self.ledger, len(released))
                if cut in ('log', 'both'):
                    os.truncate(self.log, 0)
                if cut == 'matched':
                    os.truncate(self.ledger, len(held))
                    os.truncate(self.log, len(claim))
                    args = self.recovery_args()
                if cut == 'partial':
                    os.truncate(self.log, self.log.stat().st_size-1)
                if cut == 'witness':
                    os.truncate(self.witness, self.witness.stat().st_size-65)
                self.fenced()
                self.reject('claim', RUN, '1')
                self.reject(*args)
                self.assertEqual(self.edge.read_text(), image('edge', 2))

    def test_private_inventory_and_old_facts_are_mandatory(self):
        for damage in ('extra', 'script', 'mode', 'link', 'before', 'owner', 'prefix', 'nul', 'age'):
            with self.subTest(damage=damage):
                self.fixture()
                if damage == 'extra':
                    (self.state/'.extra').touch()
                if damage == 'script':
                    self.script.write_bytes(self.script.read_bytes()+b'\n')
                if damage == 'mode':
                    self.script.chmod(0o640)
                if damage == 'link':
                    self.dns.unlink()
                    self.dns.symlink_to('dns.before')
                if damage == 'before':
                    (self.root/'edge.before').write_text(image('edge', 3))
                if damage == 'owner':
                    self.edge.write_text(image('edge', 1, 'another'))
                if damage == 'prefix':
                    self.ledger.write_bytes(b'bad\n'+self.initial)
                if damage == 'nul':
                    self.ledger.write_bytes(self.initial.replace(b'init', b'i\0nit'))
                if damage == 'age':
                    self.old('claim', 'previous', code=3)
                self.reject('claim', RUN, '0' if damage != 'age' else '1')
                self.assertFalse(self.fence.exists())

    def test_wrong_link_count_or_replaced_marker_or_inode(self):
        for damage in ('extra', 'different', 'inode'):
            with self.subTest(damage=damage):
                self.fixture()
                self.claim()
                self.crash()
                args = self.recovery_args()
                extra = Path(self.enterContext(tempfile.TemporaryDirectory(dir=DEV)))/'extra'
                if damage == 'inode':
                    self.ledger.rename(extra)
                    self.ledger.write_bytes(extra.read_bytes())
                    self.ledger.chmod(0o600)
                    self.fence.unlink()
                    self.fence.hardlink_to(self.ledger)
                else:
                    extra.hardlink_to(self.ledger)
                    if damage == 'different':
                        self.fence.unlink()
                        self.fence.write_bytes(self.ledger.read_bytes())
                        self.fence.chmod(0o600)
                self.reject(*args)
                self.assertEqual(self.old('status', code=2), '')

    def test_recovering_never_inherits_recheck_or_write_authority(self):
        self.claim()
        self.apply(1, 'edge')
        self.crash()
        self.recover()
        self.stop('2 recheck\n')
        self.recover()
        self.stop('3 intent 2 dns\n')
        self.recover()
        self.reverse(1, 'edge')
        self.send('recheck')
        self.crash()
        self.recover()
        self.send('recheck')
        self.stop(f'5 release {self.head()}\n')
        self.recover()
        self.send('recheck')
        self.send('recheck')
        self.crash()
        self.recover()
        self.stop(f'7 release {self.head()}\n')
        self.recover()
        self.release()

    def test_reverse_rearms_only_with_new_ticket_after_owner_exit(self):
        self.claim()
        self.apply(1, 'dns')
        self.crash()
        self.recover()
        stale = self.send('restore', 'undo')[-1]
        self.crash()
        self.recover()
        self.stop(f'3 revert 1 {stale}\n')
        self.assertEqual(self.dns.read_text(), image('dns', 2))
        self.recover()
        self.reverse(1, 'dns')
        self.release()
        self.assertEqual(self.log.read_text().count(' resume '), 1)

    def test_recheck_uses_fresh_files_not_assertions(self):
        self.claim()
        self.apply(1, 'edge')
        self.crash()
        for field in ('agent', 'residue', 'artifact', 'revision', 'before', 'staged'):
            with self.subTest(field=field):
                self.recover()
                if field == 'agent':
                    self.reverse(1, 'edge')
                self.send('recheck')
                path, value = {
                    'agent': (self.edge, image('edge', 3).replace('agent=3', 'agent=2')),
                    'residue': (self.facts, FACTS.replace('residue=0', 'residue=1')),
                    'artifact': (self.facts, FACTS.replace('artifact-A', 'artifact-B')),
                    'revision': (self.dns, image('dns', 3)),
                    'before': (self.root/'edge.before', image('edge', 3)),
                    'staged': (self.root/'next', image('edge', 3))}[field]
                old = path.read_text() if path.exists() else None
                path.write_text(value)
                path.chmod(0o600)
                self.stop(f'{self.g} recheck\n')
                if old is None:
                    path.unlink()
                else:
                    path.write_text(old)
        self.recover()
        self.release()

    def test_no_inverse_for_third_state_or_rollback_of_confirmed_change(self):
        self.claim()
        self.apply(1, 'edge')
        self.apply(2, 'dns')
        self.crash()
        args = self.recovery_args()
        for bad in [image('edge', 1), image('edge', 3), image('edge', 2, 'other'), 'not-an-image\n']:
            self.edge.write_text(bad)
            self.reject(*args)
            self.assertEqual(self.dns.read_text(), image('dns', 2))
            self.fenced()

    def test_reject_unbounded_or_noncanonical_records_and_stale_tokens(self):
        for cmd in ['1 tick\x00\n', '1 tick '+'a'*200+'\n', '1 tick  \n', '1 intent 1 ../dns\n',
                    '1 intent 2 dns\n', '0 intent 1 edge\n', '1 recheck '+('a'*64)+' 0\n']:
            with self.subTest(cmd=cmd[:30]):
                self.fixture()
                self.claim()
                self.stop(cmd)
                self.assertEqual(self.edge.read_text(), image('edge', 1))
                self.assertEqual(self.dns.read_text(), image('dns', 1))

    def test_write_ack_requires_intent_anchor_and_actual_readback(self):
        for point in ('wrong-ticket', 'before-write', 'changed-anchor', 'changed-log', 'before-undo'):
            with self.subTest(point=point):
                self.fixture()
                self.claim()
                ticket = self.send('intent 1 edge')[-1]
                self.send('tick')
                cmd = f'1 commit 1 {ticket}\n'
                if point == 'wrong-ticket':
                    cmd = '1 commit 1 '+'0'*64+'\n'
                elif point == 'before-write':
                    cmd = f'1 confirm 1 {ticket}\n'
                elif point == 'changed-anchor':
                    os.truncate(self.ledger, len(self.initial))
                elif point == 'changed-log':
                    raw = self.log.read_bytes()
                    self.log.write_bytes(raw.replace(b'ref=edge.before', b'ref=invalid.ref'))
                else:
                    self.send(cmd[2:].strip())
                    self.crash()
                    self.recover()
                    undo = self.send('restore', 'undo')[-1]
                    os.truncate(self.ledger, len(self.initial))
                    self.stop(f'2 revert 1 {undo}\n')
                    self.assertEqual(self.edge.read_text(), image('edge', 2))
                    continue
                self.stop(cmd)
                self.assertEqual(self.edge.read_text(), image('edge', 1))

    def test_real_lease_partial_frame_and_unrenewable_intent(self):
        # Run concurrent clocks: a stalled sender and a live sender ticking <10s.
        import time
        self.claim()
        stalled = self.p
        first = self.root
        stalled.stdin.write('1 ti')
        stalled.stdin.flush()
        self.fixture()
        self.claim()
        ticket = self.send('intent 1 edge')[-1]
        start = time.monotonic()
        for elapsed in (7, 14, 21, 28):
            time.sleep(max(0, start+elapsed-time.monotonic()))
            self.send('tick')
        self.assertEqual(stalled.wait(6), 3)
        self.assertIn(' lost ', (first/'change-v1.log').read_text().splitlines()[-1])
        self.assertTrue((first/'change-v1.pending').samefile(first/'state/ledger'))
        time.sleep(max(0, start+31-time.monotonic()))
        self.stop(f'1 commit 1 {ticket}\n')
        self.assertEqual(self.edge.read_text(), image('edge', 1))
        self.recover()
        self.send('restore')
        self.release()

    def test_real_log_append_failure_never_acknowledges_intent(self):
        import resource
        self.claim()
        size = self.log.stat().st_size
        resource.prlimit(self.p.pid, resource.RLIMIT_FSIZE, (size, size))
        before = self.ledger.read_bytes()
        self.stop('1 intent 1 edge\n')
        self.assertEqual(self.log.stat().st_size, size)
        self.assertEqual(self.ledger.read_bytes(), before)
        self.assertEqual(self.edge.read_text(), image('edge', 1))

    def check_torn_stage(self, inverse):
        import resource
        self.claim()
        if inverse:
            self.apply(1, 'dns')
            self.crash()
            self.recover()
            ticket = self.send('restore', 'undo')[-1]
            command = 'revert'
        else:
            ticket = self.send('intent 1 dns')[-1]
            command = 'commit'
        resource.prlimit(self.p.pid, resource.RLIMIT_FSIZE, (0, 0))
        self.stop(f'{self.g} {command} 1 {ticket}\n')
        stage = self.root / 'next'
        self.assertEqual(stage.read_bytes(), b'')
        self.assertEqual(self.dns.read_text(), image('dns', 2 if inverse else 1))
        paths = [self.ledger, self.log, self.witness, stage, self.dns, self.edge]
        before = [p.read_bytes() for p in paths]
        args = self.recovery_args()
        for _ in range(2):
            self.assertEqual(self.call(self.new + args, code=None), '')
            self.fenced()
            self.assertEqual([p.read_bytes() == data for p, data in zip(paths, before)],
                             [True] * len(paths), [p.name for p in paths])

    def test_torn_commit_stage_rejects_without_takeover(self):
        self.check_torn_stage(False)

    def test_torn_revert_stage_rejects_without_takeover(self):
        self.check_torn_stage(True)

    def test_stage_left_by_interruption_is_not_an_observation(self):
        self.claim()
        self.send('intent 1 edge')
        self.crash()
        staged = self.root/'next'
        staged.write_text(image('edge', 2))
        staged.chmod(0o600)
        inode = self.edge.stat().st_ino
        self.recover()
        self.assertFalse(staged.exists())
        self.send('restore')
        self.release()
        self.assertEqual(inode, self.edge.stat().st_ino)
