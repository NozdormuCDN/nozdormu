from copy import deepcopy
import unittest

from collect import ROOT, digest, read
from compare import compare


class FrozenOrigin(unittest.TestCase):
    def prepare(self, scenario='shield', expected=1, **changes):
        self.plan = dict(sop=6, scenario=scenario, pair_sha256='b'*64, fixed='c'*64,
                         factor='implementation', target=64, window_ms=1000,
                         expected_origin_delta=expected)
        self.plan.update(changes)
        self.pin = digest(self.plan)
        self.doc = read(ROOT / 'fixtures/compare.json')
        self.doc.update(version=2, scenario=scenario, sop=self.plan['sop'], plan_sha256=self.pin,
                        fixed='c'*64, pair_sha256='b'*64, target=64)
        self.pairs = self.doc['pairs']
        for pair in self.pairs:
            for side in ('a', 'b'):
                pair[side].update(plan_sha256=self.pin, requests=64, responses=64, correct=64,
                                  concurrency=64, cold_keys=1, origin_segment=0, sent_rps=64,
                                  origin_delta=1 if scenario == 'shield' else 37)

    def result(self):
        return compare(self.doc, 'a'*64, plan=self.plan, plan_sha256=self.pin)['comparison']

    def test_legacy_zero_only(self):
        self.prepare()
        doc = read(ROOT / 'fixtures/compare.json')
        doc['pairs'][0]['a'].update(origin_delta=1, saturated=True)
        self.assertEqual(compare(doc, 'a'*64)['comparison']['hard_failures'], ['origin_delta'])
        with self.assertRaises(ValueError):
            compare(doc, 'a'*64, plan=self.plan, plan_sha256=self.pin)

    def test_exact_frozen_counts_and_evidence(self):
        for scenario, expected in [('shield', 1), ('direct', 37)]:
            self.prepare(scenario, expected)
            out = self.result()
            self.assertEqual(out['status'], 'passed')
            self.assertEqual(out['plan_sha256'], self.pin)
            self.assertEqual(out['input_sha256'], digest(self.doc))
            self.assertEqual(out['expected_origin_delta'], expected)
            self.assertEqual(out['pairs'][0]['b']['origin_delta'], expected)
            self.assertFalse(out['release_lock'])
            self.pairs[-1]['b']['origin_delta'] += 1
            self.assertEqual(self.result()['hard_failures'], ['origin_delta'])

    def test_no_self_certification_or_mutable_plan(self):
        self.prepare('direct', 36)
        self.assertEqual(self.result()['status'], 'failed')
        for kwargs in ({}, {'plan': self.plan}, {'plan_sha256': self.pin}):
            with self.assertRaises(ValueError):
                compare(self.doc, 'a'*64, **kwargs)
        self.plan['expected_origin_delta'] = 37
        self.doc['plan_sha256'] = digest(self.plan)
        for pair in self.pairs:
            for side in ('a', 'b'):
                pair[side]['plan_sha256'] = self.doc['plan_sha256']
        with self.assertRaises(ValueError):
            self.result()

    def test_reject_unapproved_contracts_even_when_pinned(self):
        for change in [dict(sop=2), dict(scenario='hot'), dict(scenario='cold'),
                       dict(expected=2), dict(expected=0), dict(expected=True), dict(expected=None),
                       dict(scenario='direct', expected=65), dict(scenario='direct', expected=[1, 64])]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.prepare(**change)
                self.result()

    def test_reject_binding_drift_and_inline_expectations(self):
        for change in [dict(scenario='direct'), dict(pair_sha256='d'*64), dict(fixed='e'*64),
                       dict(target=65), dict(factor='policy'), dict(expected_origin_delta=1)]:
            self.prepare()
            self.doc.update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.result()
        for change in [dict(plan_sha256='f'*64), dict(window_ms=999), dict(expected_origin_delta=1),
                       dict(origin_segment=False), dict(origin_delta=True), dict(origin_delta=-1)]:
            self.prepare()
            self.pairs[0]['b'].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.result()

    def test_shield_denominators_and_corresponding_correctness(self):
        for key, value in [('requests', 63), ('responses', 63), ('correct', 63), ('correct', 65),
                           ('cold_keys', 2), ('concurrency', 63), ('expected_negative', 1),
                           ('wrong_content', 1), ('origin_delta', 0), ('origin_delta', 2)]:
            self.prepare()
            self.pairs[-1]['a'][key] = value
            with self.subTest(key=key, value=value):
                out = self.result()
                self.assertEqual(out['status'], 'failed')
                self.assertIn(key, out['hard_failures'])

    def test_all_phases_and_sides_even_if_excluded_and_interrupted(self):
        for index in (0, -1):
            for side in ('a', 'b'):
                self.prepare()
                self.pairs[index][side].update(origin_delta=2, wrong_content=1, origin_segment=1,
                                               saturated=True, contention=True, sent_rps=60)
                out = self.result()
                self.assertEqual(out['status'], 'failed')
                self.assertEqual(out['hard_failures'], ['origin_delta', 'wrong_content'])
                self.assertIn('load_drift', out['pairs'][index]['excluded'])

    def test_missing_or_interrupted_even_with_six_good_pairs(self):
        for key, value in [('origin_segment', 1), ('origin_segment', None), ('origin_delta', None),
                           ('correct', None), ('concurrency', None), ('responses', None)]:
            self.prepare()
            self.pairs.append(deepcopy(self.pairs[-2]))
            self.pairs[-1]['b'][key] = value
            out = self.result()
            self.assertEqual(out['status'], 'uncertain')
            self.assertIn(key, out['missing'])
            del self.pairs[-1]['b'][key]
            with self.assertRaises(ValueError):
                self.result()

    def test_fixed_count_and_window_cannot_estimate_throughput(self):
        for scenario, count in [('direct', 37), ('shield', 1)]:
            self.prepare(scenario, count)
            out = self.result()
            self.assertFalse(out['capacity_evaluated'])
            self.assertEqual(out['scope'], 'correctness_and_latency_only')
            self.assertEqual(out['metrics']['throughput']['status'], 'not_evaluated')
            self.assertNotIn('ci95', out['metrics']['throughput'])
            self.assertTrue(all(p['changes']['throughput']['value'] == 0 for p in out['pairs']))
