import unittest

from collect import ROOT, read
from soak import simulate


class Soak(unittest.TestCase):
    def setUp(self):
        self.doc = read(ROOT/'scenarios/soak.json')

    def replay(self):
        return simulate(self.doc, None)

    def test_virtual_windows(self):
        run = self.replay()
        self.assertEqual(run, self.replay())
        self.assertEqual(run['measurement'], 'blocked')
        self.assertEqual(run['status'], 'simulated')
        self.assertEqual([s['at_s'] for s in run['samples']], list(range(30, 7201, 30)))
        self.assertEqual(run['target_req_s'], 600)
        self.assertEqual(len(run['events']), 4)
        self.assertEqual(run['events'][1]['interruption_s'], [7290, 7320])
        self.assertGreater(run['events'][-1]['during']['disk_bytes'], self.doc['budget']['disk_bytes'])
        self.assertTrue(all(all(e['checks'].values()) for e in run['events']))

    def test_rss_strict_boundary_and_errors(self):
        self.doc['end']['rss_bytes'] = 110000000
        self.assertFalse(self.replay()['rss_review'])
        self.doc['end']['rss_bytes'] += 1
        self.assertEqual(self.replay()['status'], 'review')
        self.doc['unexpected_failures'] = 1
        self.assertEqual(self.replay()['status'], 'failed')

    def test_isolate_after_failed_recovery(self):
        self.doc['faults'][0].update(lost_revisions=1, residual=['cache', 'certificate', 'dns', 'queue'])
        run = self.replay()
        self.assertEqual(run['status'], 'failed')
        self.assertEqual(len(run['events']), 1)
        first = run['events'][0]
        self.assertTrue(first['isolated'])
        self.assertEqual(first['over_budget'], ['queue'])
        self.assertFalse(any(first['checks'].values()))

    def test_budget_and_sampling(self):
        self.doc['budget']['disk_bytes'] -= 400000000
        self.assertEqual(self.replay()['over_budget'], ['disk_bytes'])
        self.doc['interval_s'] = 31
        with self.assertRaises(ValueError):
            self.replay()
