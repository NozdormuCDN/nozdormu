import hashlib
import json
from pathlib import Path
import unittest

from adapters import live_metrics as m
from collect import ROOT, digest
import performance
from runner import sha256


def _h(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


def _base_counters(**over):
    d = {
        'requests': 1000, 'responses': 1000, 'errors': 0, 'timeouts': 0, 'correct': 1000,
        'delivered_bytes': 1_000_000, 'origin_bytes': 100_000,
        'cpu_us': 10_000, 'read_bytes': 4096, 'write_bytes': 4096, 'alloc_bytes': 65536,
    }
    d.update(over)
    return d


class G5FormalTests(unittest.TestCase):
    def test_mixed_frozen_scenario_and_fixture_preserved(self):
        raw_frozen = (ROOT / 'scenarios/mixed_frozen.json').read_bytes()
        spec = m.frozen(raw_frozen, sha256(raw_frozen))
        self.assertEqual(spec['source'], 'frozen')
        self.assertTrue(spec['edge303_split'])
        self.assertTrue(spec['sop7_physical_io_required'])
        self.assertEqual(spec['histogram_us'], [1000, 10000, 100000, 300000, 1000000, 5000000])
        self.assertIn('edge303_front', spec['role_budgets'])
        self.assertIn('edge303_worker', spec['role_budgets'])
        self.assertEqual(m.role_budget(spec, 'edge303_front')['rss_bytes'],
                         spec['role_budgets']['edge303_front']['rss_bytes'])
        self.assertEqual(m.role_budget(spec, 'shield')['rss_bytes'], 1073741824)
        self.assertEqual(m.p99_budget(spec, scope='simultaneous', key='h1'), 100000)
        self.assertEqual(m.p99_budget(spec, scope='simultaneous', key='full'), 300000)
        self.assertEqual(m.p99_budget(spec, scope='simultaneous', key='revision'), 300000)
        self.assertEqual(m.p99_budget(spec, scope='simultaneous', key='rotation'), 5000000)
        self.assertEqual(m.p99_budget(spec, scope='3/h1:full:classical', key='3/h1:full:classical'), 300000)
        self.assertEqual(m.p99_budget(spec, scope='8/revision', key='8/revision'), 100000)
        self.assertEqual(m.p99_budget(spec, scope='8/revision', key='events'), 300000)
        self.assertEqual(m.p99_budget(spec, scope='8/rotation', key='8/rotation'), 100000)
        self.assertEqual(m.p99_budget(spec, scope='8/rotation', key='events'), 5000000)
        self.assertEqual(m.p99_budget(spec, scope='8/h1', key='8/h1'), 100000)
        self.assertEqual(m.p99_budget(spec, scope='8/h1', key='events'), 1000000)

        try:
            from test_live_metrics import fixture
        except ModuleNotFoundError:
            from tests.test_live_metrics import fixture
        _, _, inputs, _ = fixture()
        grid = m.matrix(spec, inputs)
        self.assertEqual(grid['cells']['3/h1:full:classical']['budget']['p99_us'], 300000)
        self.assertEqual(grid['cells']['2/peak']['budget']['p99_us'], 100000)

        bad_default = json.loads(raw_frozen)
        bad_default['p99_tiers']['default_us'] = 300000
        bad_bytes = json.dumps(bad_default).encode()
        with self.assertRaises(ValueError):
            m.frozen(bad_bytes, sha256(bad_bytes))

        bad_bound = json.loads(raw_frozen)
        bad_bound['p99_tiers']['by_key']['full'] = 250000
        bad_bytes2 = json.dumps(bad_bound).encode()
        with self.assertRaises(ValueError):
            m.frozen(bad_bytes2, sha256(bad_bytes2))

        raw_fix = (ROOT / 'scenarios/mixed.json').read_bytes()
        fix = m.frozen(raw_fix, sha256(raw_fix))
        self.assertEqual(fix['source'], 'fixture')
        self.assertNotIn('p99_tiers', fix)
        bad_fix = json.loads(raw_fix)
        bad_fix['p99_tiers'] = spec['p99_tiers']
        bad_fix_bytes = json.dumps(bad_fix).encode()
        with self.assertRaises(ValueError):
            m.frozen(bad_fix_bytes, sha256(bad_fix_bytes))

    def test_edge303_split_attribution_single_counted_denominators(self):
        roles_ok = {
            'edge303': _base_counters(requests=500, responses=500, correct=500, delivered_bytes=50000, origin_bytes=10000),
            'edge303_worker': _base_counters(requests=500, responses=500, correct=500, delivered_bytes=50000, origin_bytes=10000),
            'edge303_front': _base_counters(requests=0, responses=0, correct=0, delivered_bytes=0, origin_bytes=0,
                                            cpu_us=2500, alloc_bytes=12000),
        }
        self.assertTrue(m.verify_edge303_split(roles_ok, require_split=True))

        # Double-counting front + worker into edge303 must be rejected
        roles_bad = dict(roles_ok)
        roles_bad['edge303'] = _base_counters(requests=1000, responses=1000, correct=1000, delivered_bytes=100000, origin_bytes=20000)
        with self.assertRaises(ValueError):
            m.verify_edge303_split(roles_bad, require_split=True)

        # Missing split when required must fail
        with self.assertRaises(ValueError):
            m.verify_edge303_split({'edge303': roles_ok['edge303']}, require_split=True)

    def test_candidate_forward_proof_and_sop7_physical_io(self):
        proof = {
            'pid': 12345,
            'binary_sha256': _h('edge-b-prime'),
            'holds_active_write_lock': True,
            'delta_batches_applied': 2,
            'snapshot_persisted': True,
            'purge_watermarks_moved_count': 4097,
            'rev_range': [10, 12],
            'outcome': 'ok',
        }
        m.verify_candidate_forward_proof(proof, candidate_b_binary_sha256=_h('edge-b-prime'))
        with self.assertRaises(ValueError):
            m.verify_candidate_forward_proof(proof, candidate_b_binary_sha256=_h('edge-a-prime'))
        with self.assertRaises(ValueError):
            m.verify_candidate_forward_proof({**proof, 'purge_watermarks_moved_count': 0})

        phys = {
            'device': 'vda1',
            'block_device_read_sectors': 128,
            'block_device_write_sectors': 64,
            'sector_bytes': 512,
            'page_cache_excluded': True,
            'exclusion_method': 'direct_io',
        }
        io_res = performance._verify_sop7_physical_io('7/cold', phys)
        self.assertEqual(io_res['physical_read_bytes'], 128 * 512)
        self.assertTrue(io_res['page_cache_excluded'])
        with self.assertRaises(ValueError):
            performance._verify_sop7_physical_io('7/cold', {**phys, 'page_cache_excluded': False})
        with self.assertRaises(ValueError):
            performance._verify_sop7_physical_io('7/cold', {**phys, 'block_device_read_sectors': 0})
