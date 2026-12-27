from pathlib import Path
import tempfile
import unittest

import collect as c


class Collection(unittest.TestCase):
    def setUp(self):
        self.doc = c.read(c.ROOT / 'fixtures/collect.json')

    def collect(self):
        return c.collect(self.doc, 'b'*64)

    def test_schema_and_index(self):
        result = self.collect()
        self.assertEqual(result['issues'], [])
        row = result['record']
        self.assertEqual(row['actual'], 100)
        self.assertIsNone(row['rss_bytes'])
        self.assertFalse(row['release_lock'])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / row['run_id']
            c.save_run(path, self.doc, result)
            index = c.read(path / 'index.json')
            self.assertEqual(index[row['evidence_path']], row['evidence_sha256'])
            for key, sha in index.items():
                self.assertEqual(sha, c.sha256((path / key).read_bytes()))
            with self.assertRaises(FileExistsError):
                c.save_run(path, self.doc, result)

    def test_breaks(self):
        for change, reason in [({'ms': 500}, 'duplicate'), ({'ms': 499}, 'clock_regression'),
                               ({'ms': 2000}, 'gap'), ({'origin': 0}, 'reset'),
                               ({'generation': 2}, 'restart'), ({'dns_prom': None}, 'missing')]:
            with self.subTest(reason=reason):
                self.doc['samples'][-1].update(change)
                out = self.collect()
                self.assertEqual(out['events'][-1]['break_reason'], reason)
                self.assertIsNone(out['record']['origin_delta'])
                self.assertIsNone(out['events'][-1]['delta'])
                self.setUp()

    def test_skew(self):
        self.assertIsNone(self.collect()['convergence_ms'])
        self.doc['timing']['skew_ms'] = 3
        self.assertEqual(self.collect()['convergence_ms'], [27, 33])
        self.doc['timing']['same_clock'] = True
        self.assertEqual(self.collect()['convergence_ms'], [30, 30])

    def test_reconcile(self):
        self.doc['client']['errors'] = 1
        self.doc['samples'][-1]['origin'] += 1
        self.doc['samples'][-1]['sites'][0]['status_2xx'] -= 1
        self.assertEqual(set(self.collect()['issues']), {'client_denominator', 'hot_origin',
                                                        'server_status_counts', 'unexpected_failures'})

    def test_reject_raw_and_labels(self):
        for change in [dict(address='private.invalid'), dict(edge_prom='metric{run_id="x"} 2'),
                       dict(ms=True)]:
            self.doc['samples'][0].update(change)
            with self.assertRaises(ValueError):
                self.collect()
            self.setUp()
