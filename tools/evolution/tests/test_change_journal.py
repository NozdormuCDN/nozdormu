"""G4.1 process deaths and real file replacements in disposable directories only."""
import fcntl
import json
import multiprocessing as mp
import os
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

from change_journal import Blocked, INITIAL, Journal, LOG, TTL, baseline, image, line, sandbox, sha256

RUN = 'run-1111111111111111'
OTHER = 'run-2222222222222222'


def observation(edge=3, dns=1):
    return dict(baseline(), residue=0, edge=dict(ctrl=edge, agent=edge), dns=dict(ctrl=dns, agent=dns))


def compete(root, barrier):
    barrier.wait(timeout=5)
    try:
        Journal(root).claim(RUN)
    except Blocked:
        raise SystemExit(3)


def interrupt(root, point):
    journal = Journal(root)
    if point == 'verified':
        token = journal.takeover((RUN, 1), confirmed_stopped=True)
        action = lambda: journal.restore(token)
    else:
        token = journal.claim(RUN)
        journal.apply(token, 1, 'edge')
        action = lambda: journal.apply(token, 2, 'dns')
    record = journal._record

    def abort(s, event, data, **kwargs):
        if event == point:
            os._exit(17)
        record(s, event, data, **kwargs)
        if point == 'before' and event == 'intent':
            os._exit(17)

    with patch.object(journal, '_record', abort):
        action()


class ChangeJournal(unittest.TestCase):
    def setUp(self):
        self.root = self.enterContext(sandbox(RUN))
        self.j = Journal(self.root)

    def events(self):
        return [json.loads(row) for row in (self.root / LOG).read_bytes().splitlines()]

    def legacy(self, root, *args, generation=0):
        source = (root / 'state' / 'coordinator.sh').read_bytes()
        self.assertEqual(sha256(source),
                         'f7ba00db9951386228d7242121f70c81867031da5820134982442cb7af46af0d')
        script = source.decode().replace('/var/lib/nozdormu-evolution', str(root / 'state'))
        script = script.replace('nozdormu-client', '$(hostname -s)')
        digest = 'a' * 64
        gen = generation + 1
        prefix = f'{gen} baseline {digest} 0\n' if args[0] == 'claim' else ''
        return subprocess.run(['bash', '-c', script, 'coordinator.sh', *args], timeout=5,
                              env={'PATH': '/usr/bin:/bin'}, capture_output=True, text=True,
                              input=prefix + f'{gen} recheck {digest} 0\n' * 2)

    def assert_fenced(self, root, generation):
        ledger = root / 'state' / 'ledger'
        self.assertEqual(ledger.stat().st_nlink, 2)
        self.assertTrue(ledger.samefile(root / 'change-v1.pending'))
        before = ledger.read_bytes()
        for args in [('status',), ('claim', OTHER), ('recover', RUN, str(generation), 'confirmed-stopped')]:
            result = self.legacy(root, *args, generation=generation)
            self.assertEqual(result.returncode, 2, result)
            self.assertEqual(result.stdout, '')
            self.assertEqual(ledger.read_bytes(), before)

    @staticmethod
    def cleanup_worker(process):
        if process.is_alive():
            process.kill()
        process.join(5)
        process.close()

    def crash(self, point):
        process = mp.Process(target=interrupt, args=(self.root, point))
        process.start()
        self.addCleanup(self.cleanup_worker, process)
        process.join(10)
        self.assertEqual(process.exitcode, 17)
        self.assertRaises(Blocked, self.j.claim, RUN)

    def test_competing_claims(self):
        barrier = mp.Barrier(2)
        workers = [mp.Process(target=compete, args=(self.root, barrier)) for _ in range(2)]
        for p in workers:
            p.start()
            self.addCleanup(self.cleanup_worker, p)
        for p in workers:
            p.join(10)
        self.assertCountEqual([p.exitcode for p in workers], [0, 3])
        self.assertEqual([r['event'] for r in self.events()], ['claim'])

    def test_replacement_and_reverse_order(self):
        token = self.j.claim(RUN)
        for seq, target in enumerate(('edge', 'dns'), start=1):
            path = self.root / target
            before = path.stat().st_ino
            self.assertEqual(self.j.apply(token, seq, target), 1)
            self.assertNotEqual(before, path.stat().st_ino)
            self.assertEqual(path.read_bytes(), image(RUN, target, 2))
            self.assertEqual(self.j.apply(token, seq, target), 0)
            self.assertRaises(Blocked, self.j.apply, token, seq, 'dns' if seq == 1 else 'edge')
        token = self.j.takeover(token, confirmed_stopped=True)
        self.assertRaises(Blocked, self.j.recheck, token, observation(3, 3))
        self.assertEqual(self.j.restore(token), 2)
        with patch('os.replace', side_effect=AssertionError):
            self.assertEqual(self.j.restore(token), 0)
        self.assertEqual([r['data']['seq'] for r in self.events() if r['event'] == 'verified'], [2, 1])
        for target in ('edge', 'dns'):
            self.assertEqual((self.root / target).read_bytes(), image(RUN, target, 3))
            self.assertEqual((self.root / (target + '.before')).read_bytes(), image(RUN, target, 1))
        self.assertEqual(self.j.recheck(token, observation(3, 3)), 'recovering')
        self.assertEqual(self.j.recheck(token, observation(3, 3)), 'released')
        self.assertRaises(Blocked, self.j.takeover, token, confirmed_stopped=True)

    def test_death_before_write_skips_untouched_object(self):
        self.crash('before')
        self.assertEqual(self.events()[-1]['event'], 'intent')
        before = (self.root / 'dns').stat().st_ino
        token = self.j.takeover((RUN, 1), confirmed_stopped=True)
        self.assertEqual(self.j.restore(token), 1)
        self.assertEqual(before, (self.root / 'dns').stat().st_ino)
        self.assertEqual(self.j.recheck(token, observation()), 'recovering')
        self.assertEqual(self.j.recheck(token, observation()), 'released')

    def test_death_after_write_then_death_after_inverse(self):
        self.crash('applied')
        self.assert_fenced(self.root, 1)
        self.assertEqual(self.events()[-1]['event'], 'intent')
        self.assertEqual((self.root / 'dns').read_bytes(), image(RUN, 'dns', 2))
        self.crash('verified')
        self.assert_fenced(self.root, 2)
        self.assertEqual(self.events()[-1]['event'], 'undo')
        self.assertEqual((self.root / 'dns').read_bytes(), image(RUN, 'dns', 3))
        before = (self.root / 'dns').stat().st_ino
        self.assertRaises(Blocked, self.j.takeover, (RUN, 1), confirmed_stopped=True)
        self.assertRaises(Blocked, self.j.takeover, (RUN, 2), confirmed_stopped=False)
        token = self.j.takeover((RUN, 2), confirmed_stopped=True)
        self.assertEqual(token, (RUN, 3))
        self.assertEqual([self.j.restore(token), self.j.restore(token)], [1, 0])
        self.assertEqual(before, (self.root / 'dns').stat().st_ino)
        for phase in ('recovering', 'released'):
            self.assertEqual(self.j.recheck(token, observation(3, 3)), phase)
        self.assertEqual([e['data']['seq'] for e in self.events() if e['event'] == 'undo'], [2, 1])

    def test_lost_and_stale_generation(self):
        token = self.j.claim(RUN)
        self.j.apply(token, 1, 'edge')
        self.j.lost(token)
        self.assertRaises(Blocked, self.j.apply, token, 2, 'dns')
        self.assertRaises(Blocked, self.j.claim, RUN)
        for invalid in [None, (RUN,), [RUN, 1], (OTHER, 1), (RUN, 2), (RUN, True), (RUN, 1.0)]:
            self.assertRaises(Blocked, self.j.takeover, invalid, confirmed_stopped=True)
        for invalid in (False, 'true', 1, None):
            self.assertRaises(Blocked, self.j.takeover, token, confirmed_stopped=invalid)
        new = self.j.takeover(token, confirmed_stopped=True)
        self.assertRaises(Blocked, self.j.restore, token)
        self.assertRaises(Blocked, self.j.apply, new, 2, 'dns')
        self.assertEqual(self.j.restore(new), 1)

    def test_timeout_never_transfers_ownership(self):
        now = [100]
        j = Journal(self.root, lambda: now[0])
        token = j.claim(RUN)
        now[0] += TTL
        self.assertRaises(Blocked, j.apply, token, 1, 'edge')
        self.assertEqual(j.status()['phase'], 'isolated')
        self.assertRaises(Blocked, j.claim, RUN)
        self.assertRaises(Blocked, j.takeover, token, confirmed_stopped=False)
        new = j.takeover(token, confirmed_stopped=True)
        self.assertEqual(j.restore(new), 0)

    def test_invalid_stage_rejected_before_takeover(self):
        for inverse in (False, True):
            with self.subTest(inverse=inverse), sandbox(RUN) as root:
                journal = Journal(root)
                token = journal.claim(RUN)
                if inverse:
                    journal.apply(token, 1, 'edge')
                    token = journal.takeover(token, confirmed_stopped=True)
                with patch('os.replace', side_effect=OSError), self.assertRaises(Blocked):
                    if inverse:
                        journal.restore(token)
                    else:
                        journal.apply(token, 1, 'edge')
                staged = root / 'next'
                current = root / 'edge'
                original = current.read_bytes()
                complete = staged.read_bytes()
                for stage, actual in [(b'', original), (complete, complete)]:
                    staged.write_bytes(stage)
                    current.write_bytes(actual)
                    paths = [journal.ledger, root / LOG, staged, current, root / 'dns']
                    before = [path.read_bytes() for path in paths]
                    for _ in range(2):
                        self.assertRaises(Blocked, journal.takeover, token, confirmed_stopped=True)
                        self.assertEqual([path.read_bytes() for path in paths], before)
                        self.assert_fenced(root, token[1])
                current.write_bytes(original)
                new = journal.takeover(token, confirmed_stopped=True)
                self.assertEqual(new[1], token[1] + 1)
                self.assertEqual([journal.restore(new), journal.restore(new)], [int(inverse), 0])

    def test_deadline_checked_again_before_replace(self):
        now = [100]
        j = Journal(self.root, lambda: now[0])
        token = j.claim(RUN)
        replace = j._replace

        def delayed(*args):
            now[0] += TTL
            return replace(*args)

        with patch.object(j, '_replace', delayed):
            self.assertRaises(Blocked, j.apply, token, 1, 'edge')
        self.assertEqual((self.root / 'edge').read_bytes(), image(RUN, 'edge', 1))
        self.assertEqual(j.status()['phase'], 'isolated')
        token = j.takeover(token, confirmed_stopped=True)
        self.assertEqual(j.restore(token), 0)
        self.assertFalse((self.root / 'next').exists())
        self.assertEqual(j.status()['pending'], 0)

    def test_expiry_during_final_observation_blocks_apply_and_restore(self):
        for undo in (False, True):
            with self.subTest(undo=undo), sandbox(RUN) as root:
                now = [100]
                j = Journal(root, lambda: now[0])
                token = j.claim(RUN)
                if undo:
                    j.apply(token, 1, 'edge')
                    token = j.takeover(token, confirmed_stopped=True)
                observe = j._observe

                def delayed(s):
                    result = observe(s)
                    if (root / 'next').exists():
                        now[0] += TTL
                    return result

                with patch.object(j, '_observe', delayed), patch('os.replace', side_effect=AssertionError):
                    if undo:
                        self.assertRaises(Blocked, j.restore, token)
                    else:
                        self.assertRaises(Blocked, j.apply, token, 1, 'edge')
                self.assertEqual((root / 'edge').read_bytes(), image(RUN, 'edge', 2 if undo else 1))
                self.assertEqual(j.status()['phase'], 'isolated')
                last = json.loads((root / LOG).read_bytes().splitlines()[-1])
                self.assertEqual(last['data'], dict(reason='expired'))
                self.assert_fenced(root, token[1])
                new = j.takeover(token, confirmed_stopped=True)
                self.assertEqual([j.restore(new), j.restore(new)], [int(undo), 0])
                self.assertFalse((root / 'next').exists())

    def test_expiry_during_readback_isolates_unconfirmed_write(self):
        now = [100]
        j = Journal(self.root, lambda: now[0])
        token = j.claim(RUN)
        observe = j._observe

        def delayed(s):
            result = observe(s)
            if result['edge'] == sha256(image(RUN, 'edge', 2)):
                now[0] += TTL
            return result

        with patch.object(j, '_observe', delayed):
            self.assertRaises(Blocked, j.apply, token, 1, 'edge')
        self.assertEqual([row['event'] for row in self.events()], ['claim', 'intent', 'isolate'])
        self.assertEqual(j.status()['phase'], 'isolated')
        new = j.takeover(token, confirmed_stopped=True)
        self.assertEqual([j.restore(new), j.restore(new)], [1, 0])

    def test_generation_replayed_after_final_observation(self):
        token = self.j.claim(RUN)
        observe = self.j._observe

        def superseded(s):
            result = observe(s)
            if (self.root / 'next').exists():
                # Inject another valid generation while the caller still has its stale snapshot.
                self.j._record(self.j._load(), 'takeover', dict(stopped_pid=s.owner_pid, confirmed_stopped=True))
            return result

        with patch.object(self.j, '_observe', superseded), patch('os.replace', side_effect=AssertionError):
            self.assertRaises(Blocked, self.j.apply, token, 1, 'edge')
        self.assertEqual(self.j.status()['generation'], 2)
        self.assertEqual((self.root / 'edge').read_bytes(), image(RUN, 'edge', 1))
        self.assertEqual(self.j.restore((RUN, 2)), 0)

    def test_intent_fsync_failure_blocks_replacement_and_release(self):
        token = self.j.claim(RUN)
        with patch('os.fsync', side_effect=OSError), patch('os.replace', side_effect=AssertionError):
            self.assertRaises(Blocked, self.j.apply, token, 1, 'edge')
        self.assertRaises(Blocked, self.j.takeover, token, confirmed_stopped=True)
        self.assertEqual((self.root / 'edge').read_bytes(), image(RUN, 'edge', 1))
        self.assertIn(b' change-v1 ', (self.root / 'state' / 'ledger').read_bytes().splitlines()[-1])

    def test_changed_script_or_extra_state_entry_blocks_claim(self):
        state = self.root / 'state'
        (state / 'unexpected').touch()
        self.assertRaises(Blocked, self.j.claim, RUN)
        (state / 'unexpected').unlink()
        (state / 'coordinator.sh').chmod(0o640)
        self.assertRaises(Blocked, self.j.claim, RUN)
        (state / 'coordinator.sh').chmod(0o600)
        with (state / 'coordinator.sh').open('ab') as script:
            script.write(b'\n')
        self.assertRaises(Blocked, self.j.claim, RUN)
        self.assertEqual(self.events(), [])

    def test_unexpected_state_quarantines_before_any_inverse(self):
        for name in ('edge', 'edge.before'):
            with self.subTest(name=name), sandbox(RUN) as root:
                j = Journal(root)
                token = j.claim(RUN)
                j.apply(token, 1, 'edge')
                j.apply(token, 2, 'dns')
                (root / name).write_bytes(image(OTHER, 'edge', 2))
                token = j.takeover(token, confirmed_stopped=True)
                self.assertRaises(Blocked, j.restore, token)
                self.assertEqual(j.status()['phase'], 'isolated')
                self.assertEqual((root / 'dns').read_bytes(), image(RUN, 'dns', 2))
                self.assertRaises(Blocked, j.recheck, token, observation(3, 3))

    def test_strict_targets_preimages_and_links(self):
        self.assertRaises(Blocked, self.j.claim, OTHER)
        token = self.j.claim(RUN)
        for seq, target in [(True, 'edge'), (2, 'dns'), (1, '../edge'), (0, 'edge')]:
            self.assertRaises(Blocked, self.j.apply, token, seq, target)
        path = self.root / 'edge.before'
        path.unlink()
        path.symlink_to('edge')
        self.assertRaises(Blocked, self.j.apply, token, 1, 'edge')
        self.assertEqual(self.j.status()['phase'], 'isolated')
        self.assertEqual((self.root / 'edge').read_bytes(), image(RUN, 'edge', 1))

    def test_rechecks_bind_invariants_revisions_and_residue(self):
        for diff in [dict(residue=1), dict(healthy=1), dict(policy='0'*64), dict(extra=True),
                     dict(edge=dict(ctrl=3, agent=2)), dict(dns=dict(ctrl=2, agent=2))]:
            with self.subTest(diff=diff), sandbox(RUN) as root:
                j = Journal(root)
                token = j.claim(RUN)
                j.apply(token, 1, 'edge')
                token = j.takeover(token, confirmed_stopped=True)
                j.restore(token)
                j.recheck(token, observation())
                self.assertRaises(Blocked, j.recheck, token, dict(observation(), **diff))
                self.assertEqual(j.status()['phase'], 'isolated')
                self.assertRaises(Blocked, j.recheck, token, observation())
                new = j.takeover(token, confirmed_stopped=True)
                self.assertEqual(j.recheck(new, observation()), 'recovering')

    def test_truncated_tail_and_invalid_recovery_input(self):
        for damage in ('partial', 'whole', 'anchor', 'reference', 'sequence', 'generation', 'extra'):
            with self.subTest(damage=damage), sandbox(RUN) as root:
                j = Journal(root)
                token = j.claim(RUN)
                j.apply(token, 1, 'edge')
                log = root / LOG
                rows = log.read_bytes().splitlines(keepends=True)
                if damage == 'partial':
                    log.write_bytes(b''.join(rows)[:-1])
                elif damage == 'whole':
                    log.write_bytes(b''.join(rows[:-1]))
                elif damage == 'anchor':
                    anchor = root / 'state' / 'ledger'
                    anchor.write_bytes(anchor.read_bytes()[:-1])
                else:
                    intent = json.loads(rows[1])
                    if damage == 'generation':
                        intent['generation'] = True
                    else:
                        intent['data'].update({'reference': dict(before_ref='../dns'),
                                               'sequence': dict(seq=False), 'extra': dict(extra=1)}[damage])
                    rows[1] = line(intent)
                    log.write_bytes(b''.join(rows))
                self.assertRaises(Blocked, j.takeover, token, confirmed_stopped=True)
                self.assertRaises(Blocked, j.claim, RUN)
                self.assertEqual((root / 'edge').read_bytes(), image(RUN, 'edge', 2))

    def test_legacy_script_cannot_bypass_unfinished_change(self):
        self.assertEqual(self.legacy(self.root, 'status').returncode, 0)
        with self.j._locked():
            self.assertEqual(self.legacy(self.root, 'claim', OTHER).stdout, 'busy\n')
        fd = os.open(self.root / 'state', os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assertRaises(Blocked, self.j.claim, RUN)
        finally:
            os.close(fd)
        ledger = self.root / 'state' / 'ledger'
        inode = ledger.stat().st_ino
        token = self.j.claim(RUN)
        self.j.apply(token, 1, 'edge')
        self.j.lost(token)
        self.assert_fenced(self.root, 1)
        token = self.j.takeover(token, confirmed_stopped=True)
        self.j.restore(token)
        self.j.recheck(token, observation())
        self.assert_fenced(self.root, 2)
        self.assertEqual(self.j.recheck(token, observation()), 'released')
        self.assertEqual(ledger.stat().st_nlink, 1)
        self.assertFalse(self.j.fence.exists())
        self.assertEqual(self.legacy(self.root, 'status').returncode, 0)
        result = self.legacy(self.root, 'claim', OTHER, generation=2)
        self.assertEqual(result.returncode, 0, result)
        self.assertEqual(result.stdout.splitlines(), ['3 held', '3 held', '3 checked', '3 released'])
        self.assertEqual(ledger.stat().st_ino, inode)

    def test_cut_to_old_released_record_cannot_reopen_legacy_entry(self):
        for cut in ('ledger', 'log', 'both'):
            with self.subTest(cut=cut), sandbox(RUN) as root:
                j = Journal(root)
                token = j.claim(RUN)
                j.apply(token, 1, 'edge')
                if cut != 'log':
                    os.truncate(j.ledger, len(INITIAL))
                    self.assertEqual(j.ledger.read_bytes(), INITIAL)
                if cut != 'ledger':
                    os.truncate(root / LOG, 0)
                self.assert_fenced(root, 1 if cut == 'log' else 0)
                self.assertRaises(Blocked, j.status)
                self.assertRaises(Blocked, j.claim, RUN)
                self.assertRaises(Blocked, j.takeover, token, confirmed_stopped=True)
                self.assertEqual((root / 'edge').read_bytes(), image(RUN, 'edge', 2))

    def test_fence_is_required_before_claim_and_until_release_is_durable(self):
        with patch('os.fsync', side_effect=OSError):
            self.assertRaises(Blocked, self.j.claim, RUN)
        self.assertEqual(self.events(), [])
        self.assert_fenced(self.root, 0)
        self.assertRaises(Blocked, self.j.status)
        with sandbox(RUN) as root:
            j = Journal(root)
            token = j.claim(RUN)
            j.apply(token, 1, 'edge')
            token = j.takeover(token, confirmed_stopped=True)
            j.restore(token)
            j.recheck(token, observation())
            with patch.object(Path, 'unlink', side_effect=OSError):
                self.assertRaises(Blocked, j.recheck, token, observation())
            self.assertIn(b' released ', j.ledger.read_bytes().splitlines()[-1])
            self.assert_fenced(root, 2)
            self.assertRaises(Blocked, j.status)

    def test_unexpected_ledger_links_never_authorize_a_write(self):
        token = self.j.claim(RUN)
        extra = self.enterContext(sandbox(OTHER)) / 'unexpected'
        extra.hardlink_to(self.j.ledger)
        self.assertRaises(Blocked, self.j.apply, token, 1, 'edge')
        self.j.fence.unlink()
        self.j.fence.write_bytes(self.j.ledger.read_bytes())
        self.j.fence.chmod(0o600)
        self.assertRaises(Blocked, self.j.apply, token, 1, 'edge')
        self.assertEqual([row['event'] for row in self.events()], ['claim'])
