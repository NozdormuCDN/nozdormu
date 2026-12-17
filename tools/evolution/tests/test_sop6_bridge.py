from copy import deepcopy
import unittest

from adapters.sop6_bridge import compare_fixture, fixture_plan
from collect import ROOT, digest, read
from scenario import parse
from test_live_metrics import fixture


# Golden fixture digests only. They are not external approval or a live pin.
FIXTURE_PINS = {
    'shield': '5908a7e0630414d6e71d32df5b8058a76d9f79f3d5d93495c1b9602ea6fcd2e3',
    'direct': 'abc882ebbbe98ff350730a295947654a3e9de2dd7d8983877f42e4d4a70d5911',
}


class Sop6Bridge(unittest.TestCase):
    def prepare(self, scenario='shield'):
        raw, binding, inputs, _ = fixture()
        self.args = dict(raw=raw, binding=binding, inputs=inputs, scenario=scenario, interval_ms=15000)
        plan = fixture_plan(**self.args)
        pin = FIXTURE_PINS[scenario]
        self.assertEqual(digest(plan), pin)
        self.args['plan_sha256'] = pin
        doc = self.doc = read(ROOT / 'fixtures/compare.json')
        doc.update(version=2, sop=6, scenario=scenario, pair_sha256=plan['pair_sha256'],
                   fixed=plan['fixed'], plan_sha256=pin)
        summary = parse(read(ROOT / 'fixtures/sop6.json'), digest('fixture'))
        self.assertEqual(summary['measurement'], 'blocked')
        metrics = next(r['metrics'] for r in summary['records'] if r['key'] == scenario).copy()
        origin = metrics.pop('origin_delta')
        for pair in doc['pairs']:
            for key in ('a', 'b'):
                sample = read(ROOT / 'fixtures/collect.json')
                sample.update(config_sha256=plan['fixed'], interval_ms=15000)
                sample['client'].update(requests=64, responses=64, warmup_ms=20000, target=None)
                for i, point in enumerate(sample['samples']):
                    point.update(ms=i*15000, edge_prom=f'nozdormu_edge_requests_total {32*i}',
                                 origin=4 + (origin if i == 2 else 0))
                    point['sites'][0].update(requests_total=32*i, status_2xx=32*i)
                pair[key] = dict(**metrics, plan_sha256=pin, sample=sample, expected_negative=0,
                                 wrong_content=0, revision_regressions=0, contention=False, saturated=False)
        return doc['pairs'][-1]['b']

    def result(self):
        result = compare_fixture(self.doc, digest('fixture'), **self.args)
        self.assertFalse(result['release_lock'])
        self.assertEqual(result['measurement'], 'blocked')
        self.assertEqual(result['raw_input_sha256'], digest(self.doc))
        return result['comparison']

    def test_matrix_to_e02_to_v2_no_capacity(self):
        for name, origin in [('shield', 1), ('direct', 64)]:
            self.prepare(name)
            out = self.result()
            self.assertEqual(out['status'], 'passed')
            self.assertEqual(out['expected_origin_delta'], origin)
            self.assertFalse(out['capacity_evaluated'])
            self.assertEqual(out['scope'], 'correctness_and_latency_only')
            self.assertEqual(out['metrics']['throughput']['status'], 'not_evaluated')
            self.assertNotIn('ci95', out['metrics']['throughput'])
            self.assertEqual(out['metrics']['p99_us']['ci95'], [0, 0])
            row = out['pairs'][-1]['b']
            counts = [row[k] for k in ('cold_keys', 'concurrency', 'requests', 'responses', 'correct',
                                       'origin_delta', 'origin_segment')]
            self.assertEqual(counts, [1, 64, 64, 64, 64, origin, 0])
            print('SOP6', name, 'fixture_pin', out['plan_sha256'], 'counts', counts,
                  out['status'], out['scope'], 'capacity_evaluated', out['capacity_evaluated'])

    def test_only_measured_origin_and_correct_denominators(self):
        for key, value in [('origin_delta', 0), ('origin_delta', 2), ('correct', 63),
                           ('concurrency', 63), ('cold_keys', 2)]:
            side = self.prepare()
            if key == 'origin_delta':
                side['sample']['samples'][-1]['origin'] = 4 + value
            else:
                side[key] = value
            out = self.result()
            self.assertEqual(out['status'], 'failed')
            self.assertIn(key, out['hard_failures'])
            print('SOP6 shield', key, value, out['status'], out['hard_failures'])
        side = self.prepare('direct')
        side['sample']['samples'][-1]['origin'] = 5
        self.assertEqual(self.result()['hard_failures'], ['origin_delta'])

    def test_break_with_good_suffix_and_six_good_pairs(self):
        for reason, patch in [('reset', dict(origin=1)), ('missing', dict(origin=None)),
                              ('restart', dict(generation=2)), ('gap', dict(ms=16000))]:
            self.prepare()
            pairs = self.doc['pairs']
            pairs.append(deepcopy(pairs[-2]))
            samples = pairs[-1]['a']['sample']['samples']
            samples[1].update(patch)
            if reason == 'restart':
                samples[2].update(patch)
            out = self.result()
            self.assertEqual(out['status'], 'uncertain')
            side = out['pairs'][-1]['a']
            self.assertGreater(side['origin_segment'], 0)
            self.assertIsNone(side['origin_delta'])
            self.assertIn('origin_segment', out['missing'])
            print('SOP6', reason, 'segment', side['origin_segment'], 'delta', side['origin_delta'], out['status'])

    def test_known_error_precedes_unknown_and_saturation(self):
        self.prepare()
        side = self.doc['pairs'][0]['a']
        side.update(saturated=True, correct=63)
        side['sample']['samples'][1]['origin'] = None
        out = self.result()
        self.assertEqual(out['status'], 'failed')
        self.assertIn('correct', out['hard_failures'])

    def test_reject_spoofed_pin_matrix_and_row(self):
        self.prepare()
        self.args['plan_sha256'] = digest('unregistered')
        with self.assertRaisesRegex(ValueError, 'plan_digest'):
            self.result()
        self.prepare()
        self.args['inputs']['6/shield']['input_sha256'] = digest('drift')
        with self.assertRaisesRegex(ValueError, 'matrix_digest'):
            self.result()
        for patch in [dict(origin_delta=1), dict(origin_segment=0), dict(plan_sha256=digest('other')),
                      dict(stub_ms=1)]:
            self.prepare().update(patch)
            with self.assertRaises(ValueError):
                self.result()

    def test_revision_regression_cannot_be_reported_as_a_clean_segment_break(self):
        side = self.prepare()
        side['sample']['samples'][1]['edge']['applied_rev'] = 2
        for declared in (0, None, 1):
            side['revision_regressions'] = declared
            result = self.result()
            self.assertEqual(result['status'], 'failed')
            self.assertIn('revision_regressions', result['hard_failures'])

    def test_reject_e02_disagreement_and_window_drift(self):
        for patch in [dict(config_sha256=digest('different')), dict(interval_ms=30000)]:
            self.prepare()['sample'].update(patch)
            with self.assertRaises(ValueError):
                self.result()
        sample = self.prepare()['sample']
        sample['samples'][-1]['sites'][0]['requests_total'] = 63
        with self.assertRaisesRegex(ValueError, 'e02_counts'):
            self.result()
        sample = self.prepare()['sample']
        sample['samples'][-1]['ms'] -= 1
        with self.assertRaises(ValueError):
            self.result()
