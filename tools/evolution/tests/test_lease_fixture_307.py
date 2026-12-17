import json
import unittest

from lease_fixture_307 import run_local


class InvoiceLease(unittest.TestCase):
    def exercise(self, case):
        report = run_local(case)
        print('LEASE', json.dumps(report, sort_keys=True), flush=True)
        self.assertEqual(report['forced'], [])
        self.assertEqual(report['residual'], [])
        self.assertLess(report['elapsed_s'], 30)
        self.assertEqual(report['exits']['manager'], 0)
        # Normal cleanup also closes the observer input; it has no finish verb.
        self.assertEqual(report['exits']['sampler'], 3)
        if case != 'bad_first':
            self.assertEqual(report['staged'], 1)
            self.assertFalse(report['extra_output'])
            self.assertEqual(report['exits']['invoice'], 0 if case == 'normal' else 3)
            self.assertEqual(report['completed'], int(case == 'normal'))
            self.assertLess(report['active_to_reap_s'], 30)
        return report

    def test_manager_exit(self):
        r = self.exercise('exit')
        self.assertEqual(r['stop'], 'lease_lost')
        self.assertFalse(r['manager_alive_at_stop'])
        self.assertLess(r['active_to_reap_s'], 3)

    def test_still_open_but_silent(self):
        r = self.exercise('silent')
        self.assertEqual(r['stop'], 'lease_lost')
        self.assertTrue(r['manager_alive_at_stop'])
        self.assertTrue(7 < r['active_to_reap_s'] < 10)

    def test_wrong_generation(self):
        r = self.exercise('wrong')
        self.assertEqual(r['stop'], 'lease_lost')
        self.assertTrue(r['manager_alive_at_stop'])
        self.assertLess(r['active_to_reap_s'], 3)

    def test_complete(self):
        r = self.exercise('normal')
        self.assertEqual(r['stop'], 'complete')
        self.assertGreaterEqual(r['active_to_reap_s'], 5)

    def test_wrong_initial_generation_never_starts_worker(self):
        r = self.exercise('bad_first')
        self.assertNotIn('invoice', r['pids'])
        self.assertEqual((r['staged'], r['completed']), (0, 0))

    def test_fast_acks_cannot_finish(self):
        self.assertEqual(self.exercise('prefill')['stop'], 'early_or_late_ack')

    def test_only_fixed_cases(self):
        with self.assertRaises(ValueError):
            run_local('other')
