import unittest
from copy import deepcopy

from adapters import live_metrics as m
from collect import digest, encode, sha256


def fixture():
    raw = m.EXAMPLE.read_bytes()
    spec = m.frozen(raw, sha256(raw))
    inputs = {}
    for name, n, key, group in m.strata(spec):
        protocol = key.split('-')[0] if n == 9 else key.split(':')[0] if n == 3 else 'h1'
        if n == 1:
            protocol = 'tcp'
        unit = {1: 'bit/s', 9: 'query/s'}.get(n, 'req/s')
        if n == 8 and key != 'revision':
            unit = 'conn/s'
            if key != 'rotation':
                protocol = key
        if group == 'large' or 'handshake' in key:
            unit = 'object/s' if group == 'large' else 'conn/s'
        inputs[name] = dict(input_sha256=digest(name), protocol=protocol, cache='cold' if n == 6 else 'hot',
                            expected_origin=(1 if key == 'shield' else 64) if n == 6 else 0,
                            roles=list(m.ROLES), ceiling=100, unit=unit,
                            concurrency=64 if n == 6 else 8 if key == 'parallel' else 1,
                            warmup_ms=20000, window_ms=30000)
    binding = dict(version=1, candidate='B', window='2h', run_id='run-' + '1'*16, generation=11,
                   pair_sha256=digest('pair'), freeze_sha256=sha256(raw), matrix_sha256=digest(m.matrix(spec, inputs)))
    rates = dict(http=160000, dns=60000, large=1200, events=12)
    windows = [dict(start_ms=i*300000, end_ms=(i+1)*300000, errors=0, over_budget=False, saturated=False,
                    backlog_growth=False, actual={k: v//12 for k,v in rates.items()}) for i in range(3)]
    record = dict(version=1, source='fixture', task='G5.2', status='passed', candidate='A',
                  mode='simultaneous', unit=dict(m.UNITS), per_hour=rates, windows=windows,
                  evidence_sha256=digest(windows), **{k: v for k, v in binding.items() if k.endswith('_sha256')})
    binding['calibration_sha256'] = sha256(encode(record).encode())
    return raw, binding, inputs, record


class LiveMetrics(unittest.TestCase):
    def setUp(self):
        self.raw, self.binding, self.inputs, self.record = fixture()
        self.spec = m.frozen(self.raw, self.binding['freeze_sha256'])

    def test_matrix_seed_units_and_input_lock(self):
        result = m.matrix(self.spec, self.inputs)
        self.assertEqual({int(k.split('/')[0]) for k in result['cells']}, set(range(1, 10)))
        self.assertEqual(len(result['cells']), 53)
        self.assertEqual(result['comparison']['resamples'], 10000)
        with self.assertRaises(ValueError):
            m.frozen(self.raw + b' ', self.binding['freeze_sha256'])
        for name, key, value in [('3/h3:range:pqc', 'unit', 'req/s'), ('6/shield', 'expected_origin', 0),
                                 ('6/direct', 'unit', 'query/s'), ('8/h3', 'protocol', 'h1'),
                                 ('8/rotation', 'unit', 'req/s'), ('9/dot', 'protocol', 'tcp'), ('5/meas', 'warmup_ms', 1000)]:
            bad = deepcopy(self.inputs)
            bad[name][key] = value
            with self.assertRaises(ValueError):
                m.matrix(self.spec, bad)

    def test_rate_contract_and_targets(self):
        rates = m.calibration(self.spec, self.binding, self.record)
        end = m.cumulative(self.spec, rates, 240)
        self.assertEqual((end['revision'], end['rotation'], end['shield']), (7, 7, 30720))
        self.assertEqual(sum(end[k] for k in m.GROUPS['http']), 192000)
        self.assertEqual(m.cumulative(self.spec, rates, 2880)['rotation'], 86)
        for patch in [dict(version=2), dict(source='frozen'), dict(status='uncertain'), dict(mode='isolated'),
                      dict(matrix_sha256=digest(1)), dict(pair_sha256=digest(2)), dict(windows=[]),
                      dict(unit=dict(m.UNITS, dns='req/s')), dict(per_hour=dict(rates, events=0)),
                      dict(per_hour=dict(rates, http=True)), dict(per_hour=dict(rates, dns=None))]:
            with self.subTest(patch=patch), self.assertRaises(ValueError):
                m.calibration(self.spec, self.binding, dict(self.record, **patch))
        for k, v in [('start_ms', 1), ('saturated', True), ('errors', 1), ('over_budget', True)]:
            bad = deepcopy(self.record)
            bad['windows'][1][k] = v
            with self.assertRaises(ValueError):
                m.calibration(self.spec, self.binding, bad)

    def test_frozen_thresholds_and_non_finite(self):
        for key, value in [('windows', {'2h': 1}), ('load_pct', 61), ('drift_pct', 3),
                           ('heartbeat_s', 11), ('lease_s', 31), ('max_offset_us', 20001)]:
            raw = encode(dict(self.spec, **{key: value})).encode()
            with self.assertRaises(ValueError):
                m.frozen(raw, sha256(raw))
        bad = self.raw.replace(b'"h3": 12', b'"h3": NaN')
        with self.assertRaises(ValueError):
            m.frozen(bad, sha256(bad))

    def test_resource_denominators(self):
        row = dict.fromkeys(m.COUNTERS.split(), 0)
        self.assertEqual(set(m.resources(row).values()), {None})
        row.update(requests=10, responses=10, correct=10, delivered_bytes=2**31, cpu_us=2000000,
                   origin_bytes=2**29, alloc_bytes=200, read_bytes=500, write_bytes=80)
        self.assertEqual(m.resources(row), dict(cpu_s_per_10k_correct=2000, cpu_s_per_gib=1,
                         alloc_bytes_per_request=20, read_bytes_per_gib=250, write_bytes_per_gib=40,
                         origin_bytes_per_delivered=.25))
        row.update(errors=1)
        with self.assertRaisesRegex(ValueError, 'request_denominator'):
            m.resources(row)

    def test_summary_requires_all_counts_and_skip_ledger(self):
        refs = {k: digest(k) for k in 'candidate_sha256 rules_sha256 recommended_sha256 coverage_sha256 corpus_sha256'.split()}
        data = dict(**refs, version=1, files=319, listed=4950, executed=4950, passed=4950,
                    stages=4956, failed=0, skipped=0, skip_ledger_sha256=digest([]))
        raw = encode(data).encode()
        self.assertFalse(m.ftw(raw, sha256(raw), refs, encode([]).encode())['release_lock'])
        with self.assertRaisesRegex(ValueError, 'skip_ledger'):
            m.ftw(raw, sha256(raw), refs, b'[1]')
        for key, value in [('skipped', 1), ('files', 318), ('stages', 4950), ('executed', 0),
                           ('corpus_sha256', digest('changed')), ('skip_ledger_sha256', None)]:
            raw = encode(dict(data, **{key: value})).encode()
            with self.assertRaises(ValueError):
                m.ftw(raw, sha256(raw), refs, encode([]).encode())
