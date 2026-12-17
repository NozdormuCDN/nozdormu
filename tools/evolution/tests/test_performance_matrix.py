"""Offline synthetic originals. Exercise all nine SOP adapters and the real bootstrap."""
from collections import Counter
import json
import unittest

from adapters import live_metrics as m
from adapters.baselines import GROUP
from collect import digest, encode, sha256
import performance_matrix
from test_calibrate import synthetic
from test_performance import series


def packed(doc):
    return encode(doc).encode()


def details(scope, row, spec):
    n = row['requests']
    if row['unit'] in ('bit/s', 'conn/s'):
        row['codes'] = dict(verified=n, unexpected=0)
    if scope.startswith('1/'):
        row.update(delivered_bytes=120, details=dict(bytes_sent=120))
    elif scope.startswith('3/'):
        _, kind, profile = scope.split(':')
        obj = None
        if kind in ('full', 'range'):
            r = spec['range']
            start, end = (r['start'], r['end']) if kind == 'range' else (0, r['object_bytes'] - 1)
            row['delivered_bytes'] = n * (end - start + 1)
            if kind == 'range':
                row['codes'] = {'206': n, 'unexpected': 0}
            obj = dict(bytes=row['delivered_bytes'], range_start=start, range_end=end, digest_matches=n)
        row['details'] = dict(negotiated=GROUP[profile], object=obj,
                              full_handshakes={'handshake': n, 'reuse': 0}.get(kind))
    elif scope.startswith('4/'):
        row['details'] = dict(fields=n, actions=n, scores=n, semantics=n)
    elif scope == '7/eviction':
        row['details'] = dict(evicted_per_30s=[1]*20)
    elif scope == '7/cold':
        row['delivered_bytes'] = n * 262144
        row['details'] = dict(objects=16000, object_bytes=262144, batch=128, passes=2, calibration_ms=5000,
                              calibration_keys=50, distinct_keys=n+50, bytes=row['delivered_bytes'])
    elif scope == '8/revision':
        row['details'] = dict(updates=[dict(revision=i, commit_ms=i*5000, visible_ms=i*5000+1) for i in range(1, 6)])
    elif scope == '8/rotation':
        row['details'] = dict(old_sha256=digest(0), new_sha256=digest(1), old=500, old_completed=500,
                              new=500, new_valid=500, residual=0, duplicates=0, visible_ms=1)
    elif scope.startswith('8/'):
        row['details'] = dict(switches=[dict(existing=100, completed=100, new=150, accepted=150, resets=0,
                              retries=0, timeouts=0, forced=0, misrouted=0, wrong=0, visible_ms=i) for i in range(1, 5)])


def bundle():
    raw, binding, inputs, a, b, cp, ce = synthetic()
    spec = m.frozen(raw, sha256(raw))
    for scope, ms in [('7/eviction', 600000), ('7/cold', 15000), ('8/rotation', 20000)]:
        inputs[scope]['window_ms'] = ms
    binding['matrix_sha256'] = digest(m.matrix(spec, inputs))
    cp = packed(dict(json.loads(cp), matrix_sha256=binding['matrix_sha256']))
    ce = json.dumps(dict(json.loads(ce), plan_sha256=sha256(cp))).encode()
    plans, evidence = {}, {}
    clock = 200000000
    for i, (scope, cell) in enumerate(inputs.items(), 1):
        plan, rows = series((raw, binding, inputs, a, b, cp, ce), scope)
        for j, row in enumerate(rows):
            run = row['run_id'] = f'run-{i*100+j:016x}'
            plan[row['phase']][(j % 12)//2][row['side']] = run
            details(scope, row, spec)
            start = clock + cell['warmup_ms']
            end = start + cell['window_ms']
            row.update(warmup_start_ms=clock, start_ms=start, end_ms=end)
            clock = end
            for role, (first, last) in row['roles'].items():
                if role in ('client', row['service']):
                    last['totals']['delivered_bytes'] = row['delivered_bytes']
                row['roles'][role] = [dict(first, ms=t) for t in range(start, end, 30000)] + [dict(last, ms=end)]
        plans[scope] = packed(plan)
        evidence[scope] = json.dumps(dict(version=1, plan_sha256=digest(plan), rounds=rows)).encode()
    return dict(raw=raw, inputs=inputs, a=a, b=b, calibration_plan_raw=cp, calibration_evidence_raw=ce,
                plans=plans, evidence=evidence)


def pinned(base):
    plan = json.loads(base['plans']['2/peak'])
    reg = {k: plan[k] for k in ('pair_sha256', 'matrix_sha256', 'freeze_sha256', 'factor',
                                 'calibration_plan_sha256', 'calibration_evidence_sha256')}
    reg.update(version=1, run_id='run-'+'b'*16, plans={k: sha256(v) for k, v in base['plans'].items()})
    seal = dict(version=1, run_id=reg['run_id'], registration_sha256=digest(reg),
                evidence={k: sha256(v) for k, v in base['evidence'].items()})
    return dict(base, registration_raw=packed(reg), seal_raw=packed(seal),
                registration_sha256=digest(reg), seal_sha256=digest(seal))


class PerformanceMatrix(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = bundle()

    def setUp(self):
        self.data = dict(self.base, plans=self.base['plans'].copy(), evidence=self.base['evidence'].copy())

    def change(self, scope, edit):
        plan = json.loads(self.data['plans'][scope])
        doc = json.loads(self.data['evidence'][scope])
        edit(plan, doc['rounds'])
        self.data['plans'][scope] = packed(plan)
        self.data['evidence'][scope] = json.dumps(dict(doc, plan_sha256=digest(plan))).encode()

    def replay(self):
        return performance_matrix.replay(**pinned(self.data))

    def test_full_denominator_and_modes(self):
        result = self.replay()
        self.assertEqual((result['offline_status'], result['measurement'], result['release_lock']),
                         ('passed', 'blocked', False), result['failed'] + result['uncertain'])
        cells = {c['scope']: c for c in result['cells']}
        self.assertEqual((result['required_cells'], result['observed_rounds']), (53, 1272))
        self.assertEqual(Counter(s[0] for s in cells), dict(zip('123456789', (2, 2, 22, 10, 1, 2, 2, 5, 7))))
        self.assertTrue(all(c['valid_pairs'] == dict(aa=6, ab=6) for c in cells.values()))
        self.assertEqual(cells['2/peak']['metrics']['throughput']['ci95'], [0, 0])
        self.assertEqual(set(cells['2/steady-co']['metrics']), {'completion_rate', 'p99_us'})
        self.assertFalse(cells['2/steady-co']['capacity_evaluated'])
        for scope in ('6/direct', '6/shield'):
            self.assertFalse(cells[scope]['capacity_evaluated'])
            self.assertEqual(cells[scope]['metrics']['throughput']['status'], 'not_evaluated')

    def test_external_pins_and_exact_coverage(self):
        args = pinned(self.data)
        for key in ('registration_raw', 'seal_raw', 'calibration_plan_raw', 'calibration_evidence_raw'):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'digest'):
                performance_matrix.replay(**dict(args, **{key: args[key]+b' '}))
        with self.assertRaisesRegex(ValueError, 'pair_digest'):
            performance_matrix.replay(**dict(args, a=args['b'], b=args['a']))
        for key in ('plans', 'evidence'):
            changed = self.data[key].copy()
            changed['1/parallel'] += b' '
            with self.assertRaisesRegex(ValueError, 'digest'):
                performance_matrix.replay(**dict(args, **{key: changed}))
            changed['unregistered'] = changed.pop('9/doh')
            with self.assertRaisesRegex(ValueError, 'matrix_coverage'):
                performance_matrix.replay(**pinned(dict(self.data, **{key: changed})))
        for key in ('plans', 'evidence'):
            del self.data[key]['9/doh']
        with self.assertRaisesRegex(ValueError, 'matrix_coverage'):
            self.replay()

    def test_run_reuse_even_in_missing_slot(self):
        def reuse(plan, rows):
            plan['aa'][0]['A'] = json.loads(self.data['plans']['1/parallel'])['aa'][0]['A']
            rows.pop(0)
        self.change('1/single', reuse)
        with self.assertRaisesRegex(ValueError, 'duplicate_run'):
            self.replay()

    def test_cross_cell_substitution_and_round_identity(self):
        for key in ('plans', 'evidence'):
            self.data[key]['1/parallel'] = self.data[key]['1/single']
        with self.assertRaisesRegex(ValueError, 'cell_binding'):
            self.replay()
        self.setUp()
        self.change('1/parallel', lambda p, rows: rows[0].update(candidate='B'))
        with self.assertRaisesRegex(ValueError, 'round_identity'):
            self.replay()

    def test_registration_seal_and_same_calibration(self):
        args = pinned(self.data)
        seal = json.loads(args['seal_raw'])
        for key, value in [('registration_sha256', digest(0)), ('run_id', 'run-'+'c'*16)]:
            changed = dict(seal, **{key: value})
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'registration'):
                performance_matrix.replay(**dict(args, seal_raw=packed(changed), seal_sha256=digest(changed)))
        self.change('1/parallel', lambda plan, rows: plan.update(calibration_evidence_sha256=digest(0)))
        with self.assertRaisesRegex(ValueError, 'evidence_digest'):
            self.replay()

    def test_overlap_with_distinct_ids(self):
        def overlap(plan, rows):
            rows[0]['warmup_start_ms'] -= 1
        self.change('1/parallel', overlap)
        with self.assertRaisesRegex(ValueError, 'round_overlap'):
            self.replay()

    def test_single_regression_and_crossing_are_not_pooled(self):
        def slower(rows):
            for row in rows:
                if row['candidate'] == 'B':
                    row['latency_us'][0]['us'] = 111
        self.change('6/direct', lambda p, rows: slower(rows))
        self.change('8/h3', lambda p, rows: slower(rows[:18]))
        self.change('9/udp-static', lambda p, rows: rows[-1].update(client307_saturated_ms=1))
        result = self.replay()
        self.assertEqual(result['offline_status'], 'failed')
        self.assertEqual(result['failed'], ['6/direct'])
        self.assertEqual(result['uncertain'], ['8/h3', '9/udp-static'])
        cells = {c['scope']: c for c in result['cells']}
        self.assertEqual(cells['8/h3']['metrics']['p99_us']['ci95'], [0, .11])
        self.assertEqual(cells['8/h3']['metric_reasons'], ['p99_us:boundary'])
        self.assertEqual(cells['9/udp-static']['valid_pairs'], dict(aa=6, ab=5))

    def test_noise_blocks_regression_but_not_business_failure(self):
        def noisy(plan, rows):
            for row in rows[:12]:
                if row['side'] == 'B':
                    row['latency_us'][0]['us'] = 106
        def regression(plan, rows):
            for row in rows[12:]:
                if row['side'] == 'B':
                    row['latency_us'][0]['us'] = 111
        self.change('2/peak', noisy)
        self.change('6/shield', regression)
        self.change('9/dot', lambda p, rows: rows.pop())
        result = self.replay()
        self.assertEqual(result['offline_status'], 'uncertain')
        self.assertEqual(result['aa_blockers'], ['2/peak'])
        self.assertEqual(result['uncertain'], ['2/peak', '9/dot'])
        self.assertEqual(result['failed'], ['6/shield'])
        self.change('2/steady-co', lambda p, rows: rows[0].update(wrong_content=1, contention_ms=1))
        result = self.replay()
        self.assertEqual(result['offline_status'], 'failed')
        self.assertEqual(result['failed'], ['2/steady-co', '6/shield'])
        cells = {c['scope']: c for c in result['cells']}
        self.assertEqual(cells['2/steady-co']['excluded'][0]['reasons'], ['contention_ms', 'wrong_content'])
        self.assertEqual(cells['9/dot']['excluded'][0]['reasons'], ['missing_round'])
        self.assertEqual(cells['6/shield']['metric_reasons'], ['p99_us:regression'])
