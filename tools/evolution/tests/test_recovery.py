import hashlib
import json
import multiprocessing as mp
import os
from pathlib import Path
import socket
import subprocess as sp
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from session import Blocked, Ledger, OBJECTS, TTL, baseline
import vm_round as vm

RUN = 'run-1111111111111111'


def claim(ledger):
    return ledger.claim(RUN, authorized=True, entry='307')


def compete(directory, barrier):
    ledger = Ledger(directory)
    barrier.wait(timeout=10)
    try:
        claim(ledger)
    except Blocked:
        raise SystemExit(3)


def crash(directory, recovering):
    ledger = Ledger(directory)
    if recovering:
        token = ledger.takeover((RUN, 1), confirmed_stopped=True)
        ledger.undo_one(token)
    else:
        token = claim(ledger)
        ledger.precheck(token, baseline())
        for kind in OBJECTS:
            ledger.intent(token, kind, 'absent:' + kind)
            ledger.apply(token, kind)
    os._exit(17)


class Recovery(unittest.TestCase):
    def setUp(self):
        self.directory = self.enterContext(tempfile.TemporaryDirectory())
        self.ledger = Ledger(self.directory)

    def test_concurrent_claim(self):
        barrier = mp.Barrier(4)
        processes = [mp.Process(target=compete, args=(self.directory, barrier)) for _ in range(4)]
        for p in processes:
            p.start()
        for p in processes:
            p.join(15)
        self.assertCountEqual([p.exitcode for p in processes], [0, 3, 3, 3])

    def test_exit_and_second_crash(self):
        ledger = self.ledger
        for recovering in (False, True):
            p = mp.Process(target=crash, args=(self.directory, recovering))
            p.start()
            p.join(15)
            self.assertEqual(p.exitcode, 17)
            self.assertRaises(Blocked, claim, ledger)
        self.assertRaises(Blocked, ledger.takeover, (RUN, 1), confirmed_stopped=True)
        self.assertRaises(Blocked, ledger.takeover, (RUN, 2), confirmed_stopped=False)
        token = ledger.takeover((RUN, 2), confirmed_stopped=True)
        self.assertRaises(Blocked, ledger.heartbeat, (RUN, 2))
        self.assertRaises(Blocked, ledger.apply, token, 'rule')
        state = ledger.restore(token, baseline)
        self.assertEqual(state['undone'], list(reversed(OBJECTS)))
        self.assertEqual(state['live'], {})
        self.assertEqual(state['verified'], 2)
        self.assertEqual(claim(ledger), (RUN, 4))

    def test_interrupted_before_precheck(self):
        token = claim(self.ledger)
        new = self.ledger.takeover(token, confirmed_stopped=True)
        self.assertRaises(Blocked, self.ledger.precheck, token, baseline())
        self.assertRaises(Blocked, self.ledger.precheck, new, baseline())
        self.assertEqual(self.ledger.restore(new, baseline)['verified'], 2)

    def test_expiry_fences_actions(self):
        clock = [1]
        ledger = Ledger(self.directory, lambda: clock[0])
        token = claim(ledger)
        ledger.precheck(token, baseline())
        ledger.intent(token, 'site', 'absent:site')
        clock[0] += TTL
        self.assertRaises(Blocked, claim, ledger)
        self.assertRaises(Blocked, ledger.apply, token, 'site')
        self.assertEqual(ledger.state()['phase'], 'isolated')
        new = ledger.takeover(token, confirmed_stopped=True)
        self.assertRaises(Blocked, ledger.undo_one, token)
        self.assertEqual(ledger.restore(new, baseline)['phase'], 'released')

    def test_isolate_recheck_and_repeat(self):
        ledger = self.ledger
        token = claim(ledger)
        ledger.precheck(token, baseline())
        ledger.stop(token, 'lost')
        self.assertRaises(Blocked, ledger.stop, token)
        token = ledger.takeover(token, confirmed_stopped=True)
        ledger.undo_one(token)
        self.assertEqual(ledger.recheck(token, baseline())['phase'], 'recheck')
        self.assertRaises(Blocked, claim, ledger)
        self.assertRaises(Blocked, ledger.recheck, token, dict(baseline(), default_limit=False))
        self.assertRaises(Blocked, claim, ledger)
        token = ledger.takeover(token, confirmed_stopped=True)
        self.assertEqual(ledger.restore(token, baseline)['phase'], 'released')
        self.assertRaises(Blocked, ledger.takeover, token, confirmed_stopped=True)

    def test_authority_and_order(self):
        ledger = self.ledger
        for auth, entry in [(False, '307'), (True, '301')]:
            self.assertRaises(Blocked, ledger.claim, RUN, authorized=auth, entry=entry)
        token = claim(ledger)
        self.assertRaises(Blocked, ledger.apply, token, 'rule')
        ledger.precheck(token, baseline())
        self.assertRaises(Blocked, ledger.apply, token, 'rule')
        self.assertRaises(ValueError, ledger.intent, token, 'rule', 'raw')
        ledger.stop(token, 'timeout')
        self.assertRaises(Blocked, ledger.heartbeat, token)
        self.assertRaises(Blocked, claim, ledger)


class ClockAttributionAndPreBaselineRecovery(unittest.TestCase):
    IDENTITY = '4' * 32
    ROW = f'{IDENTITY} 1700000000 1700003077 -0.020000000 14 10 377'

    def setUp(self):
        self.events = []

    def record(self, event, **fields):
        self.events.append(dict(event=event, **fields))

    def check_rejection(self, raw, expected, previous=None, **kwargs):
        self.events.clear()
        with self.assertRaisesRegex(ValueError, '^' + expected + '$'):
            vm.observe_clock(lambda: raw, self.record, 305, 0, previous, **kwargs)
        self.assertEqual(len(self.events), 1)
        result = self.events[0]
        self.assertEqual(
            (result['event'], result['reason'], result['role'], result['scan'], result['sample']),
            ('clock_rejected', expected, 305, 0, 1 if previous is None else 2),
        )
        self.assertNotIn(self.IDENTITY, json.dumps(result))
        self.assertNotIn('raw-marker', json.dumps(result))

    def test_observe_clock_exact_boundaries_and_progress(self):
        first = vm.observe_clock(lambda: self.ROW, self.record, 305, 0, max_rtt_ms=5000)
        self.assertEqual(first[1]['system_ms'], -20.0)
        self.assertEqual(first[1]['poll_s'], 1024)
        newer = self.ROW.replace('1700000000', '1700000001').replace('-0.020', '0.020')
        second = vm.observe_clock(lambda: newer, self.record, 305, 0, first, max_rtt_ms=5000)
        self.assertEqual(second[1]['system_ms'], 20.0)
        self.assertEqual([e['event'] for e in self.events], ['clock', 'clock'])
        self.assertEqual([e['sample'] for e in self.events], [1, 2])

    def test_observe_clock_fine_grained_failures_and_redaction(self):
        for pos, value, reason in [
            (0, 'raw-marker', 'instance'),
            (1, 'x', 'epoch'),
            (2, '1699999999', 'future_reference'),
            (2, '1700003078', 'stale_reference'),
            (3, '0.020000001', 'offset'),
            (3, 'nan', 'offset_format'),
            (3, '1e30', 'offset_format'),
            (4, '0', 'stratum'),
            (4, '15', 'stratum'),
            (5, '-1', 'poll'),
            (5, '11', 'poll'),
            (6, '0', 'reach'),
            (6, '400', 'reach'),
            (6, '388', 'reach'),
        ]:
            with self.subTest(pos=pos, value=value):
                fields = self.ROW.split()
                fields[pos] = value
                self.check_rejection(' '.join(fields), reason)
        self.check_rejection(self.ROW + ' raw-marker', 'field_count')

        first = vm.observe_clock(lambda: self.ROW, self.record, 305, 0)
        self.check_rejection(self.ROW, 'reference_not_advanced', first)
        self.check_rejection(self.ROW.replace(self.IDENTITY, '1' * 32), 'instance_changed', first)

        for err, reason in [
            (sp.CalledProcessError(3, ['raw-marker'], stderr='raw-marker'), 'transport_exit'),
            (sp.TimeoutExpired('raw-marker', 7), 'transport_timeout'),
            (OSError('raw-marker'), 'transport_io'),
        ]:
            def fail_read():
                raise err
            self.events.clear()
            with self.assertRaisesRegex(ValueError, '^' + reason + '$'):
                vm.observe_clock(fail_read, self.record, 305, 0)
            self.assertEqual(self.events[0]['reason'], reason)
            self.assertNotIn('raw-marker', json.dumps(self.events))

        # Probe timing / RTT failures must be attributed before offset checks.
        for payload, reason in [
            ((self.ROW, 200, 100), 'probe_clock_regression'),
            ((self.ROW, 1_000_000, 50_000_000), 'probe_rtt_exceeded'),
            ((self.ROW, -1, 10), 'probe_timestamp_invalid'),
            ((self.ROW, 10), 'probe_result_shape'),
            (123, 'probe_result_type'),
        ]:
            self.events.clear()
            with self.assertRaisesRegex(ValueError, '^' + reason + '$'):
                vm.observe_clock(lambda: payload, self.record, 305, 0, max_rtt_ms=40)
            self.assertEqual(self.events[0]['reason'], reason)

    def test_snapshot_distinguishes_probe_rtt_regression_and_drift(self):
        with self.assertRaisesRegex(ValueError, 'clock observation window: invalid_timestamp'):
            vm.snapshot(['nan', 'no'], 3, 1, 99, 101)
        with self.assertRaisesRegex(ValueError, 'clock observation window: probe_clock_regression'):
            vm.snapshot(['100', 'no'], 3, 1, 101, 99)
        with self.assertRaisesRegex(ValueError, 'clock observation window: probe_rtt_exceeded'):
            vm.snapshot(['100', 'no'], 3, 1, 97, 100)
        with self.assertRaisesRegex(ValueError, 'clock observation window: clock_drift'):
            vm.snapshot(['105', 'no'], 3, 1, 99, 101)

    def test_pre_baseline_interruption_and_repeated_recovery_on_coordinator(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            os.chmod(root, 0o700)
            script = root / 'coordinator.sh'
            src = (Path(__file__).resolve().parents[1] / 'coordinator.sh').read_text()
            script.write_text(src.replace(vm.STATE, folder).replace(
                'nozdormu-client', socket.gethostname().split('.')[0]))
            sp.run(['bash', script, 'init'], check=True)
            digest_a = hashlib.sha256(b'role-a').hexdigest()
            digest_b = hashlib.sha256(b'role-b').hexdigest()

            def start(*args):
                p = sp.Popen(['bash', script, *args], stdin=sp.PIPE, stdout=sp.PIPE, text=True)
                self.addCleanup(p.stdout.close)
                self.addCleanup(p.stdin.close)
                self.addCleanup(p.wait, timeout=3)
                self.addCleanup(lambda: p.kill() if p.poll() is None else None)
                return p

            c1 = start('claim', 'prebase-run')
            self.assertEqual(c1.stdout.readline(), '1 held\n')
            for _ in range(5):
                print('1 tick', file=c1.stdin, flush=True)
                self.assertEqual(c1.stdout.readline(), '1 held\n')
            c1.stdin.close()
            self.assertEqual(c1.stdout.readline(), '1 isolated\n')
            self.assertEqual(c1.wait(timeout=3), 3)
            self.assertEqual((root / 'ledger').read_text().splitlines()[-1].split()[5], '-')

            # First recovery interrupted after first recheck (saves digest_a, phase=checked).
            r1 = start('recover', 'prebase-run', '1', 'confirmed-stopped')
            self.assertEqual(r1.stdout.readline(), '2 recovering\n')
            print('2 tick', file=r1.stdin, flush=True)
            self.assertEqual(r1.stdout.readline(), '2 recovering\n')
            print(f'2 recheck {digest_a} 0', file=r1.stdin, flush=True)
            self.assertEqual(r1.stdout.readline(), '2 checked\n')
            r1.stdin.close()
            self.assertEqual(r1.stdout.readline(), '2 isolated\n')
            self.assertEqual(r1.wait(timeout=3), 3)

            # Stale generation or missing confirmed-stopped must not mutate ledger.
            before_stale = (root / 'ledger').read_bytes()
            for bad_args in (('recover', 'prebase-run', '1', 'confirmed-stopped'),
                             ('recover', 'prebase-run', '2')):
                res = sp.run(['bash', script, *bad_args], input='', text=True, capture_output=True, timeout=3)
                self.assertEqual(res.returncode, 3)
            self.assertEqual((root / 'ledger').read_bytes(), before_stale)

            # Dynamic G_tail=2 recovery still requires two fresh rechecks to release.
            r2 = start('recover', 'prebase-run', '2', 'confirmed-stopped')
            self.assertEqual(r2.stdout.readline(), '3 recovering\n')
            print(f'3 recheck {digest_a} 0', file=r2.stdin, flush=True)
            self.assertEqual(r2.stdout.readline(), '3 checked\n')
            print(f'3 recheck {digest_a} 0', file=r2.stdin, flush=True)
            self.assertEqual(r2.stdout.readline(), '3 released\n')
            self.assertEqual(r2.wait(timeout=3), 0)
            status = sp.run(['bash', script, 'status'], text=True, capture_output=True, check=True)
            self.assertIn(' released ', status.stdout)

            # Drift after interruption isolates instead of replacing baseline.
            c2 = start('claim', 'drift-run')
            self.assertEqual(c2.stdout.readline(), '4 held\n')
            c2.stdin.close()
            self.assertEqual(c2.stdout.readline(), '4 isolated\n')
            self.assertEqual(c2.wait(timeout=3), 3)
            r3 = start('recover', 'drift-run', '4', 'confirmed-stopped')
            self.assertEqual(r3.stdout.readline(), '5 recovering\n')
            print(f'5 recheck {digest_a} 0', file=r3.stdin, flush=True)
            self.assertEqual(r3.stdout.readline(), '5 checked\n')
            print(f'5 recheck {digest_b} 0', file=r3.stdin, flush=True)
            self.assertEqual(r3.stdout.readline(), '5 isolated\n')
            self.assertEqual(r3.wait(timeout=3), 3)
