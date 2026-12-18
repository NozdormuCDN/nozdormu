"""Synthetic observations only; exercise the real calibration and comparison APIs."""
import unittest

from adapters import live_metrics as m
from collect import digest, encode, sha256
import performance
from test_calibrate import synthetic


def series(base, scope='2/peak', sizes=None, pairs=6):
    raw, binding, inputs, a, b, cp, ce = base
    spec = m.frozen(raw, sha256(raw))
    cell = m.matrix(spec, inputs)['cells'][scope]
    dns = scope.startswith('9/')
    service = 'dns' if dns else 'edge303'
    fixed = scope.startswith('6/')
    fetcher = 'shield' if scope == '6/shield' else service
    steady = scope == '2/steady-co'
    plan = dict(version=1, source='fixture', scope=scope, service=service, factor='implementation',
                mode='fixed64' if fixed else 'steady' if steady else 'peak', aa=[], ab=[],
                pair_sha256=digest([a, b]), matrix_sha256=binding['matrix_sha256'],
                freeze_sha256=sha256(raw), calibration_plan_sha256=sha256(cp),
                calibration_evidence_sha256=sha256(ce))
    rows = []
    for phase in ('aa', 'ab'):
        for i in range(pairs):
            ids = {}
            plan[phase].append(ids)
            for side in ('AB', 'BA')[i % 2]:
                run = ids[side] = f'run-{len(rows):016x}'
                candidate = 'A' if phase == 'aa' else side
                n = sizes(phase, side, i) if sizes else 64 if fixed else 1920 if steady else 1000
                start = len(rows) * 50000 + 20000
                origin = cell['expected_origin']
                roles = {}
                for role in cell['roles']:
                    served = n if role in (service, 'client') or (fixed and role == fetcher) else 0
                    if role == 'origin':
                        served = origin
                    totals = dict.fromkeys(m.COUNTERS.split(), 0)
                    snap = dict(ms=start, instance=digest([run, role]), segment=0, totals=totals,
                                gauges=dict(rss_bytes=10, queue=0, fd=2, disk_free_bytes=2**32))
                    values = dict(totals, requests=served, responses=served, correct=served,
                                  delivered_bytes=2**30 if served else 0, read_bytes=200, write_bytes=50,
                                  origin_bytes=2**30 if fixed and role == fetcher else 0,
                                  alloc_bytes=3000, cpu_us={'origin': 3000000, 'client': 2000000}.get(role, 1000000))
                    roles[role] = [snap, dict(snap, ms=start+30000, totals=values,
                                               gauges=dict(snap['gauges'], rss_bytes=20))]
                details = None
                if scope == '5/meas':
                    details = dict(object_hits=n//2, bytes=2**30, byte_hits=2**28)
                if dns:
                    details = dict(policy='default', rate_limited=0, answers=dict(rrset=n, ttl=n, signature=n))
                rows.append(dict(run_id=run, phase=phase, side=side, candidate=candidate,
                                 version_sha256=digest(a if candidate == 'A' else b), cell_sha256=digest(cell),
                                 service=service, unit=cell['unit'], input_sha256=cell['input_sha256'],
                                 concurrency=cell['concurrency'], protocol=cell['protocol'], cache=cell['cache'],
                                 warmup_start_ms=start-20000, start_ms=start, end_ms=start+30000,
                                 requests=n, responses=n, correct=n, errors=0, timeouts=0, wrong_content=0,
                                 revision_regressions=0, residuals=0, origin_delta=origin, delivered_bytes=2**30,
                                 cold_keys=1 if fixed else None, codes={'NOERROR' if dns else '200': n, 'unexpected': 0},
                                 details=details, client307_saturated_ms=0, contention_ms=0, roles=roles,
                                 latency_basis='co_corrected' if steady else 'observed',
                                 latency_us=[dict(us=100, n=n)], co_added=0))
    return plan, rows


class Performance(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = synthetic()

    def replay(self, plan, rows, **extra):
        raw, _, inputs, a, b, cp, ce = self.base
        p = encode(plan).encode()
        e = encode(dict(version=1, plan_sha256=sha256(p), rounds=rows)).encode()
        args = dict(raw=raw, inputs=inputs, a=a, b=b, calibration_plan_raw=cp, calibration_evidence_raw=ce,
                    plan_raw=p, evidence_raw=e, plan_sha256=sha256(p), evidence_sha256=sha256(e))
        args.update(extra)
        return performance.replay(**args)

    def test_actual_counts_boundaries_and_role_costs(self):
        plan, rows = series(self.base, sizes=lambda phase, side, i: 1000 if side == 'A' else
                            1030 if phase == 'aa' else 950)
        for row in rows:
            if row['side'] == 'B':
                row['latency_us'][0]['us'] = 105 if row['phase'] == 'aa' else 110
        r = self.replay(plan, rows)
        self.assertEqual((r['offline_status'], r['measurement'], r['release_lock']), ('passed', 'blocked', False))
        self.assertEqual(r['valid_pairs'], dict(aa=6, ab=6))
        self.assertEqual(r['metrics']['throughput']['aa_median_absolute'], .03)
        self.assertEqual(r['metrics']['throughput']['ci95'], [-.05, -.05])
        self.assertEqual(r['metrics']['p99_us']['ci95'], [.10, .10])
        self.assertEqual(r['comparison']['seed'], 20260401)
        self.assertEqual(r['comparison']['resamples'], 10000)
        a = r['pairs'][0]['a']
        self.assertEqual(a['throughput'], 1000 / 30)
        edge = a['roles']['edge303']
        self.assertEqual((edge['rss_median_bytes'], edge['rss_peak_bytes']), (15, 20))
        self.assertEqual(edge['disk_free_min_bytes'], 2**32)
        self.assertEqual(edge['ratios'], dict(cpu_s_per_10k_correct=10, cpu_s_per_gib=1,
                         alloc_bytes_per_request=3, read_bytes_per_gib=200, write_bytes_per_gib=50,
                         origin_bytes_per_delivered=0))
        self.assertEqual(a['roles']['client']['ratios']['cpu_s_per_gib'], 2)
        self.assertEqual(set(a['roles']['origin']['ratios'].values()), {None})

    def test_fixed64_not_capacity_and_real_origin(self):
        plan, rows = series(self.base, '6/shield')
        result = self.replay(plan, rows)
        self.assertEqual(result['offline_status'], 'passed')
        self.assertFalse(result['capacity_evaluated'])
        self.assertEqual(result['metrics']['throughput']['status'], 'not_evaluated')
        self.assertEqual(result['pairs'][0]['a']['roles']['origin']['ratios']['cpu_s_per_10k_correct'], 30000)
        rows[0]['roles']['shield'][1]['totals']['origin_bytes'] -= 1
        rows[0]['origin_delta'] = 0
        rows[1]['cold_keys'] = 2
        r = self.replay(plan, rows)
        self.assertEqual(r['offline_status'], 'failed')
        self.assertIn('origin_delta', r['hard_failures'])
        self.assertIn('cold_batch', r['hard_failures'])
        self.assertIn('origin:bytes', r['hard_failures'])

    def test_polygraph_denominators_and_repeatability(self):
        plan, rows = series(self.base, '5/meas')
        r = self.replay(plan, rows)
        self.assertEqual(digest(r), digest(self.replay(plan, rows)))
        self.assertEqual(r['pairs'][0]['a']['details'], dict(dhr_pct=50, bhr_pct=25))
        rows[0]['details'] = {}
        self.assertIn('details_mismatch', self.replay(plan, rows)['hard_failures'])

    def test_steady_replays_calibrated_target_co_and_drift(self):
        plan, rows = series(self.base, '2/steady-co', sizes=lambda p, s, i: 1958 if i else 1959)
        rows[2].update(co_added=42, latency_us=[dict(us=100, n=1980), dict(us=200, n=20)])
        r = self.replay(plan, rows)
        self.assertEqual(r['target'], 64)
        self.assertFalse(r['capacity_evaluated'])
        self.assertIn('completion_rate', r['metrics'])
        self.assertNotIn('throughput', r['metrics'])
        self.assertEqual(r['valid_pairs'], dict(aa=5, ab=5))
        self.assertEqual(r['pairs'][0]['excluded'], ['load_drift'])
        self.assertEqual(r['pairs'][1]['b']['p99_us'], 100)
        self.assertEqual(r['offline_status'], 'uncertain')

    def test_unexpected_peer_and_role_denominator(self):
        plan, rows = series(self.base)
        rows[0]['roles']['edge304'][1]['totals'].update(requests=1, responses=1, correct=1)
        rows[1]['roles']['client'][1]['totals']['delivered_bytes'] -= 1
        rows[2]['roles']['edge303'][1]['totals']['correct'] -= 1
        result = self.replay(plan, rows)
        self.assertEqual(result['offline_status'], 'failed')
        self.assertIn('edge304:unexpected_traffic', result['hard_failures'])
        self.assertIn('client:denominator', result['hard_failures'])
        self.assertIsNone(result['pairs'][1]['b']['roles']['edge303']['ratios'])

    def test_dns_answers_not_edge_totals(self):
        plan, rows = series(self.base, '9/dot')
        r = self.replay(plan, rows)
        self.assertEqual(r['offline_status'], 'passed')
        roles = r['pairs'][0]['a']['roles']
        self.assertEqual(roles['dns']['ratios']['cpu_s_per_10k_correct'], 10)
        self.assertIsNone(roles['edge303']['ratios']['cpu_s_per_10k_correct'])
        rows[0]['details']['answers']['ttl'] -= 1
        self.assertIn('details_mismatch', self.replay(plan, rows)['hard_failures'])

    def test_missing_round_and_each_phase_restart(self):
        plan, rows = series(self.base, pairs=7)
        self.assertEqual(rows[14]['side'], 'A')
        del rows[1]
        r = self.replay(plan, rows)
        self.assertEqual(r['valid_pairs'], dict(aa=6, ab=7))
        self.assertEqual(r['offline_status'], 'uncertain')
        self.assertEqual(r['pairs'][0]['excluded'], ['missing_round'])
        rows.reverse()
        with self.assertRaises(ValueError):
            self.replay(plan, rows)

    def test_reject_unpinned_or_relabelled_inputs(self):
        plan, rows = series(self.base)
        for extra in (dict(plan_sha256=digest(0)), dict(evidence_sha256=digest(1)),
                      dict(calibration_evidence_raw=b'{}'), dict(a=self.base[4], b=self.base[3])):
            with self.subTest(field=next(iter(extra))), self.assertRaises(ValueError):
                self.replay(plan, rows, **extra)
        for change in (dict(side='B'), dict(candidate='B'), dict(version_sha256=digest(self.base[4])),
                       dict(latency_basis='co_corrected'), dict(protocol='h2'), dict(concurrency=2), dict(cache='cold'),
                       dict(service='edge304'), dict(input_sha256=digest('other')), dict(unit='bit/s'),
                       dict(run_id=rows[1]['run_id']), dict(status='passed')):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.replay(plan, [dict(rows[0], **change), *rows[1:]])
        plan['aa'][1]['A'] = plan['aa'][0]['A']
        with self.assertRaisesRegex(ValueError, 'duplicate_run'):
            self.replay(plan, rows)

    def test_segments_resets_windows_and_incomplete_latency(self):
        plan, rows = series(self.base)
        rows[0]['roles']['origin'][1]['segment'] = 1
        rows[2]['roles']['client'][0]['totals']['read_bytes'] = 500
        rows[4]['roles']['edge303'][1]['instance'] = digest('new')
        rows[6]['roles']['edge303'][1]['ms'] -= 1
        rows[8]['warmup_start_ms'] += 1
        rows[10]['latency_us'][0]['n'] -= 1
        r = self.replay(plan, rows)
        self.assertEqual(r['valid_pairs'], dict(aa=0, ab=6))
        self.assertEqual(r['offline_status'], 'uncertain')
        for pair, reason in zip(r['pairs'], ('origin:segment', 'client:reset', 'edge303:restart',
                                           'edge303:sample_gap', 'window', 'latency_denominator')):
            self.assertIn(reason, pair['excluded'])

    def test_failure_survives_invalid_pair_and_budget(self):
        plan, rows = series(self.base)
        rows[0].update(wrong_content=1, client307_saturated_ms=1, contention_ms=1)
        rows[1]['roles']['origin'][1]['gauges']['fd'] = 4097
        rows[2]['roles']['edge303'][1]['totals']['cpu_us'] = 27000001
        r = self.replay(plan, rows)
        self.assertEqual(r['offline_status'], 'failed')
        self.assertEqual(set(r['hard_failures']), {'wrong_content', 'origin:fd', 'edge303:cpu_us'})
        self.assertTrue({'client307_saturated_ms', 'contention_ms'} <= set(r['pairs'][0]['excluded']))

    def test_noise_zero_baseline_crossing_and_regression(self):
        plan, rows = series(self.base)
        for row in rows:
            if row['candidate'] == 'B':
                row['latency_us'][0]['us'] = 111
        r = self.replay(plan, rows)
        self.assertEqual(r['offline_status'], 'failed')
        for row in rows[12:18]:
            row['latency_us'][0]['us'] = 100
        self.assertIn('boundary', self.replay(plan, rows)['metrics']['p99_us']['reasons'])
        for row in rows[:12]:
            if row['side'] == 'B':
                row['latency_us'][0]['us'] = 106
        rows[12]['latency_us'][0]['us'] = 0
        r = self.replay(plan, rows)
        self.assertEqual(r['offline_status'], 'uncertain')
        self.assertEqual(set(r['metrics']['p99_us']['reasons']), {'aa_noise', 'ab_zero_baseline', 'ab_insufficient'})

    def test_missing_measurements_not_repaired_by_six_good_pairs(self):
        plan, rows = series(self.base, '6/shield', pairs=7)
        rows[0]['roles']['origin'][1]['segment'] = 1
        rows[-1]['latency_us'].clear()
        result = self.replay(plan, rows)
        self.assertEqual(result['valid_pairs'], dict(aa=6, ab=6))
        self.assertEqual(result['offline_status'], 'uncertain')
        self.assertFalse(result['capacity_evaluated'])

    def test_fixed_and_steady_modes_cannot_be_relabelled_as_peak(self):
        for scope in ('2/steady-co', '6/direct', '6/shield'):
            plan, rows = series(self.base, scope)
            plan['mode'] = 'peak'
            with self.subTest(scope=scope), self.assertRaises(ValueError):
                self.replay(plan, rows)

    def test_direct_origin_count_is_independent_of_shield(self):
        plan, rows = series(self.base, '6/direct')
        result = self.replay(plan, rows)
        self.assertEqual(result['offline_status'], 'passed')
        self.assertNotIn('throughput', result['pairs'][0]['changes'])
        rows[0]['roles']['shield'][1]['totals'].update(requests=64, responses=64, correct=64)
        self.assertIn('shield:unexpected_traffic', self.replay(plan, rows)['hard_failures'])

    def test_cold_read_bytes_checked_against_delivery(self):
        plan, rows = series(self.base, '7/cold')
        row = rows[0]
        row['details'] = dict(objects=16000, object_bytes=262144, batch=128, passes=2,
                              calibration_ms=5000, calibration_keys=50, distinct_keys=1050,
                              bytes=row['responses'] * 262144)
        hard = set()
        cell = dict(self.base[2]['7/cold'], window_ms=15000)
        performance._business(plan['scope'], cell, {}, row, hard)
        self.assertEqual(hard, {'object_bytes'})

    def test_tiered_p99_enforcement_in_performance_replay(self):
        from copy import deepcopy
        from collect import ROOT
        raw_frozen = (ROOT / 'scenarios/mixed_frozen.json').read_bytes()
        spec = m.frozen(raw_frozen, sha256(raw_frozen))
        _, binding, inputs, a, b, cp, ce = self.base
        # Build minimal frozen calibration plan/evidence via test_calibrate logic
        mat_sha = digest(m.matrix(spec, inputs))
        for scope, expected_limit in [('3/h1:full:classical', 300000), ('2/peak', 100000)]:
            plan, rows = series(self.base, scope)
            cell = m.matrix(spec, inputs)['cells'][scope]
            # Verify _round enforces p99_budget(spec, scope=scope, key=scope)
            row_ok = deepcopy(rows[0])
            row_ok['cell_sha256'] = digest(cell)
            row_ok['latency_us'] = [dict(us=expected_limit, n=row_ok['responses'])]
            if scope.startswith('3/'):
                r = spec['range']
                row_ok['delivered_bytes'] = row_ok['responses'] * r['object_bytes']
                row_ok['details'] = dict(negotiated='X25519', full_handshakes=None,
                                         object=dict(bytes=row_ok['delivered_bytes'], range_start=0,
                                                     range_end=r['object_bytes'] - 1, digest_matches=row_ok['responses']))
                for rk in ('client', 'edge303'):
                    row_ok['roles'][rk][1]['totals']['delivered_bytes'] = row_ok['delivered_bytes']
            for rk in ('edge303_front', 'edge303_worker'):
                row_ok['roles'][rk] = deepcopy(row_ok['roles']['edge303'])
            if scope.startswith('3/'):
                row_ok['roles']['edge303_front'][1]['totals'].update(requests=0, responses=0, correct=0,
                                                                     delivered_bytes=0, origin_bytes=0)
            res_ok = performance._round(row_ok, plan, cell, spec, None, 0)
            self.assertNotIn('p99_budget', res_ok['hard_failures'])

            row_bad = deepcopy(row_ok)
            row_bad['latency_us'] = [dict(us=expected_limit + 1, n=row_bad['responses'])]
            res_bad = performance._round(row_bad, plan, cell, spec, None, 0)
            self.assertIn('p99_budget', res_bad['hard_failures'])
