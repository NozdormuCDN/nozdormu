import multiprocessing as mp
import os
import tempfile
import unittest

from session import Blocked, Ledger, OBJECTS, TTL, baseline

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
