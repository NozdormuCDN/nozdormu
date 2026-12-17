import unittest

from collect import ROOT, read
from compare import compare


class Comparison(unittest.TestCase):
    def setUp(self):
        self.doc = read(ROOT / 'fixtures/compare.json')
        self.pairs = self.doc['pairs']

    def result(self):
        return compare(self.doc, 'a'*64)['comparison']

    def test_identity_reproducible(self):
        result = self.result()
        self.assertEqual(result, self.result())
        self.assertEqual(result['status'], 'passed')
        self.assertEqual(result['metrics']['throughput']['ci95'], [0, 0])
        self.assertFalse(result['metrics']['p99_us']['improved'])

    def test_clear_regression(self):
        for p in self.pairs[6:]:
            p['b'].update(requests=90, responses=90)
        self.assertEqual(self.result()['status'], 'failed')

    def test_boundaries_and_improvement(self):
        for p in self.pairs[6:]:
            p['b'].update(requests=95, responses=95, p99_us=110)
        self.assertEqual(self.result()['status'], 'passed')
        for p in self.pairs[6:]:
            p['b']['p99_us'] = 80
        self.assertTrue(self.result()['metrics']['p99_us']['improved'])

    def test_crossing(self):
        for p in self.pairs[6:9]:
            p['b']['p99_us'] = 120
        out = self.result()
        self.assertEqual(out['status'], 'uncertain')
        self.assertEqual(out['metrics']['p99_us']['ci95'], [0, .2])

    def test_missing_and_zero(self):
        self.pairs[-1]['a']['p99_us'] = 0
        out = self.result()
        self.assertEqual(out['pairs'][-1]['changes']['p99_us'], dict(kind='absolute', value=100))
        self.assertEqual(out['status'], 'uncertain')
        self.pairs.pop()
        self.assertEqual(self.result()['status'], 'uncertain')
        self.pairs[-1]['a']['timeouts'] = None
        self.assertIn('timeouts', self.result()['missing'])

    def test_noisy_aa(self):
        for p in self.pairs[:6]:
            p['b'].update(requests=104, responses=104)
        self.assertEqual(self.result()['status'], 'uncertain')

    def test_invalid_pair_does_not_mask_failure(self):
        self.doc['target'] = 100
        for p in self.pairs:
            p['a']['sent_rps'] = p['b']['sent_rps'] = 102
        self.assertEqual(self.result()['status'], 'passed')
        self.pairs[0]['b'].update(sent_rps=103, contention=True, errors=1, responses=99)
        self.doc['authorized'] = False
        out = self.result()
        self.assertEqual(out['status'], 'failed')
        self.assertEqual(out['hard_failures'], ['errors'])
        self.assertEqual(out['pairs'][0]['excluded'], ['contention', 'load_drift'])

    def test_missing_even_with_enough_good_pairs(self):
        from copy import deepcopy
        self.doc['target'] = 100
        for pair in self.pairs:
            pair['a']['sent_rps'] = pair['b']['sent_rps'] = 100
        extra = deepcopy(self.pairs[-2])
        extra['b'].update(sent_rps=97, p99_us=None)
        self.pairs.append(extra)
        out = self.result()
        self.assertEqual(out['status'], 'uncertain')
        self.assertEqual(out['pairs'][-1]['excluded'], ['load_drift', 'p99_us'])

    def test_blocked_not_selected_and_order(self):
        self.doc['corpus'] = False
        self.assertEqual(self.result()['status'], 'blocked')
        self.doc['selected'] = False
        self.assertEqual(self.result()['status'], 'not_applicable')
        self.pairs[0]['order'] = 'BA'
        with self.assertRaises(ValueError):
            self.result()
