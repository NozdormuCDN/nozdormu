"""Only synthetic statistics. No clocks, endpoints or live tasks."""
import json
import unittest
from copy import deepcopy

from adapters import live_metrics as m
import calibrate as c
from collect import digest, encode, sha256
from runner import REPOSITORIES
from test_live_metrics import fixture
from test_live_soak import simulate


LOW = dict(http=96000, dns=28800, large=1200, events=8)
HIGH = dict(http=144000, dns=57600, large=1440, events=10)
TOP = dict(http=172800, dns=72000, large=1680, events=12)


def lock(name):
    return dict(repositories={repo: dict(head=digest([name, repo]), clean=True,
                source_sha256=digest([repo, name]), manifest_sha256=digest(repo),
                lock_sha256=digest(repo)) for repo in REPOSITORIES})


def counts(sent, unit, origin=0):
    n = sum(sent)
    return dict(unit=unit, requests=n, responses=n, correct=n, errors=0, timeouts=0,
                histogram=[n, 0, 0, 0, 0], origin_delta=origin, sent_30s=sent)


def rows(scope, target, spec, cell, i):
    if scope != c.MIX:
        unit = cell['unit']
        size = target['rate'] * 30
        if unit == 'bit/s':
            size = size * 10 // 8
            return {scope: dict(bytes_sent=size, bytes_received=size,
                                transfers=counts([1]*10, 'transfer'))}
        origin = size * 10 // 64 * cell['expected_origin'] if scope.startswith('6/') else 0
        data = {scope: counts([size] * 10, unit, origin)}
        if scope.startswith('8/'):
            data['events'] = counts([0]*9+[1], 'event/h')
        return data
    data = {}
    for group, weights in spec['weights'].items():
        rate = target[group]
        for key, weight in weights.items():
            if group == 'events':
                slots = [120*n//rate for n in (1, 3) if 120*n//rate <= 30]
                if key == 'rotation':
                    slots = [240//rate]
                sent = [int(t in slots) for t in range(i*10+1, i*10+11)]
            else:
                batch = 64 if key == 'shield' else 1
                totals = [t*rate*weight//(12000*batch)*batch for t in range(i*10, i*10+11)]
                sent = [b-a for a, b in zip(totals, totals[1:])]
            origin = sum(sent) if key == 'cold' else sum(sent)//64 if key == 'shield' else 0
            data[key] = counts(sent, dict(http='req/s', dns='query/s', large='object/s',
                                          events='event/h')[group], origin)
    return data


def synthetic():
    raw, binding, inputs, _ = fixture()
    a, b = lock('A'), lock('B')
    spec = m.frozen(raw, binding['freeze_sha256'])
    ladders = {name: [dict(rate=32, events=12)] if name.startswith('8/') else [dict(rate=32)]
               for name in sorted(inputs)}
    ladders['2/steady-co'].append(dict(rate=64))
    ladders[c.MIX] = [LOW, HIGH, TOP]
    plan = dict(version=1, source='fixture', run_id='run-'+'a'*16, pair_sha256=digest([a,b]),
                freeze_sha256=sha256(raw), matrix_sha256=binding['matrix_sha256'], ladders=ladders)
    binding.update(pair_sha256=plan['pair_sha256'])
    rounds = []
    end = 0
    for candidate, version in [('A', a), ('B', b)]:
        for scope, steps in ladders.items():
            cell = inputs.get(scope)
            for target in steps if candidate == 'A' else [HIGH if scope == c.MIX else steps[-1]]:
                windows = []
                rounds.append(dict(scope=scope, candidate=candidate, version_sha256=digest(version),
                                   target=target.copy(), warmup_start_ms=end, windows=windows))
                end += cell['warmup_ms'] if cell else 60000
                for i in range(3):
                    samples = [dict(end_ms=end+30000*t, cpu_us=1, rss_bytes=10, io_bytes=0,
                                    alloc_bytes=0, fd=4, queue=0, disk_free_bytes=2**31) for t in range(1,11)]
                    roles = {k: dict(queue_start=0, samples=samples) for k in m.ROLES}
                    windows.append(dict(start_ms=end, end_ms=end+300000, roles=roles,
                                        rows=rows(scope, target, spec, cell, i),
                                        client307_saturated_ms=int(target == TOP and i == 2)))
                    end += 300000
    evidence = dict(version=1, source='fixture', run_id=plan['run_id'], plan_sha256=digest(plan), rounds=rounds)
    return raw, binding, inputs, a, b, encode(plan).encode(), json.dumps(evidence).encode()


class Replay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = synthetic()

    def setUp(self):
        raw, binding, inputs, a, b, plan, evidence = self.base
        self.binding = binding.copy()
        self.args = dict(raw=raw, inputs=deepcopy(inputs), a=deepcopy(a), b=deepcopy(b),
                         plan_raw=plan, plan_sha256=sha256(plan), evidence_raw=evidence,
                         evidence_sha256=sha256(evidence))
        self.doc = json.loads(evidence)
        self.rounds = self.doc['rounds']
        self.low, self.high, self.top, self.b = [row for row in self.rounds if row['scope'] == c.MIX]
        self.last = self.b['windows'][-1]

    def seal(self):
        raw = json.dumps(self.doc).encode()
        self.args.update(evidence_raw=raw, evidence_sha256=sha256(raw))

    def reject(self, reason='.'):
        self.seal()
        with self.assertRaisesRegex(ValueError, reason):
            c.replay(**self.args)


class Positive(Replay):
    def test_last_complete_before_saturation(self):
        result = c.replay(**self.args)
        self.assertEqual((result['measurement'], result['source'], result['release_lock']),
                         ('blocked', 'fixture', False))
        self.assertEqual(len(result['cells']), 53)
        self.assertEqual(result['cells']['2/steady-co'], dict(rate=64))
        self.assertEqual(result['record']['per_hour'], HIGH)
        self.assertEqual(result['record']['evidence_sha256'], self.args['evidence_sha256'])
        self.assertEqual([x['issues'] for x in result['audit'] if x['issues']],
                         [[dict(window=3, limits=['client307_saturated'])]])
        self.assertEqual([w['actual']['events'] for w in result['record']['windows']], [0, 1, 1])

    def test_legacy_window_and_discrete_g1(self):
        result = c.replay(**self.args)
        self.binding.update(calibration_sha256=result['calibration_sha256'])
        for name, expected in [('2h', 6), ('24h', 72)]:
            self.binding.update(window=name)
            w = c.checked_window(self.binding, **self.args)
            self.assertEqual(w.rates, HIGH)
            totals = result['g1_totals'][name]
            self.assertEqual((totals['rotation'], totals['revision']), (expected, expected))
            self.assertEqual(totals['shield'] % 64, 0)
            self.assertEqual(totals['full'], 864 * (1 if name == '2h' else 12))
            if name == '2h':
                report = simulate(w, 240).result()
                self.assertEqual(report['valid'], 240)
                self.assertEqual(report['sent'], totals)
            self.assertEqual(w.result()['measurement'], 'blocked')

    def test_p99_and_drift_inclusive_boundaries(self):
        for i, shift in enumerate([-192, 192]):
            data = self.rounds[0]['windows'][i]
            data['roles']['client']['samples'][0]['cpu_us'] = 27000000
            data = next(r for r in self.rounds if r['scope'] == '2/peak')['windows'][i]
            row = counts([960+shift]+[960]*9, 'req/s')
            data['rows']['2/peak'] = row
            n = row['requests']
            row['histogram'] = [0, 0, n-n//100, n//100, 0]
        self.seal()
        self.assertEqual(c.replay(**self.args)['record']['per_hour'], HIGH)

    def test_limit_below_top_preserves_audit(self):
        self.high['windows'][2]['roles']['client']['samples'][1]['cpu_us'] = 27000001
        self.rounds.remove(self.top)
        self.b['target'] = LOW
        for a, b in zip(self.low['windows'], self.b['windows']):
            b['rows'] = a['rows']
        self.seal()
        result = c.replay(**self.args)
        self.assertEqual(result['record']['per_hour'], LOW)
        self.assertEqual([r['issues'] for r in result['audit'] if r['issues']],
                         [[dict(window=3, limits=['client:cpu_us'])]])

    def test_all_steps_pass(self):
        self.top['windows'][2]['client307_saturated_ms'] = 0
        self.b['target'] = TOP
        for a, b in zip(self.top['windows'], self.b['windows']):
            b['rows'] = a['rows']
        self.seal()
        self.assertEqual(c.replay(**self.args)['record']['per_hour'], TOP)


class Negative(Replay):
    def test_digest_and_identity(self):
        for key in ('raw', 'plan_raw', 'evidence_raw'):
            with self.subTest(key=key), self.assertRaises(ValueError):
                c.replay(**dict(self.args, **{key:self.args[key]+b' '}))
        self.doc['plan_sha256'] = digest(1)
        self.reject()

    def test_matrix_drift(self):
        self.args['inputs']['2/peak']['input_sha256'] = digest('other')
        self.reject('matrix_digest')

    def test_missing_version_pair(self):
        del self.args['a']['repositories'][REPOSITORIES[0]]
        self.reject()

    def test_version_swap(self):
        self.b['version_sha256'] = self.high['version_sha256']
        self.reject('round_identity')

    def test_plan_steps(self):
        p = json.loads(self.args['plan_raw'])
        for bad in ([LOW, LOW], [HIGH, LOW], [dict(LOW, http=180001)], [dict(LOW, events=0)], []):
            p['ladders'][c.MIX] = bad
            self.args.update(plan_raw=encode(p).encode(), plan_sha256=digest(p))
            self.doc.update(plan_sha256=digest(p))
            with self.subTest(steps=bad):
                self.reject()

    def test_declared_r_rejected(self):
        self.doc['per_hour'] = TOP
        self.reject()

    def test_missing_mix_not_sum_of_cells(self):
        self.rounds[:] = [r for r in self.rounds if r['scope'] != c.MIX]
        self.reject('round_identity')

    def test_skipped_step(self):
        self.rounds.remove(self.high)
        self.reject('round_target')

    def test_omitted_failure(self):
        self.rounds.remove(self.top)
        self.reject('round_identity')

    def test_continued_after_limit(self):
        self.high['windows'][1]['client307_saturated_ms'] = 1
        self.reject('round_identity')

    def test_first_step_failed(self):
        self.low['windows'][2]['client307_saturated_ms'] = 1
        self.reject('no_stable_target')

    def test_b_missing(self):
        self.rounds.pop()
        self.reject('missing_round')

    def test_b_lower_target(self):
        self.b['target'] = LOW
        self.reject('round_target')

    def test_missing_isolated(self):
        self.rounds.pop(0)
        self.reject('round_identity')

    def test_replayed_time(self):
        self.b['warmup_start_ms'] = 0
        self.reject('round_overlap')

    def test_missing_window_in_failed_round(self):
        self.top['windows'].pop(0)
        self.reject()

    def test_bad_duration_or_gap(self):
        for field in ('start_ms', 'end_ms'):
            self.last[field] += 1
            self.reject('window_gap')
            self.last[field] -= 1

    def test_missing_sample(self):
        self.last['roles']['client']['samples'].pop()
        self.reject()

    def test_client_saturation(self):
        self.last['client307_saturated_ms'] = 1
        self.reject('no_stable_target')

    def test_missing_saturation(self):
        del self.last['client307_saturated_ms']
        self.reject()

    def test_role_budgets(self):
        sample = self.last['roles']['edge303']['samples'][-1]
        for key, value in dict(cpu_us=27000001, queue=129, rss_bytes=2**30, disk_free_bytes=1,
                               fd=4097, alloc_bytes=2**33, io_bytes=2**32).items():
            old, sample[key] = sample[key], value
            with self.subTest(key=key):
                self.reject('no_stable_target')
            sample[key] = old

    def test_backlog_below_budget(self):
        self.last['roles']['client']['samples'][-1]['queue'] = 1
        self.reject('no_stable_target')

    def test_p99_tail(self):
        row = self.last['rows']['full']
        row['histogram'] = [row['requests']-1, 0, 0, 1, 0]
        self.reject('no_stable_target')

    def test_histogram_denominator(self):
        self.last['rows']['h2']['histogram'][0] -= 1
        self.reject('histogram')

    def test_bad_counts(self):
        row = self.last['rows']['h3']
        for v in (True, None, 0, -1, 1.0):
            row['correct'] = v
            self.reject()

    def test_business_error_cannot_fall_back(self):
        row = self.top['windows'][2]['rows']['full']
        row.update(errors=1, responses=row['responses']-1, correct=row['correct']-1)
        self.reject('business_failure')

    def test_origin_not_faked(self):
        self.last['rows']['shield']['origin_delta'] = 0
        self.reject('origin')

    def test_not_simultaneous(self):
        sent = self.last['rows']['dot']['sent_30s']
        sent[0], sent[1] = 0, sent[0]+sent[1]
        self.reject('simultaneity')

    def test_component_drift_even_if_group_equal(self):
        rows = self.last['rows']
        for key, sign in [('h1', 1), ('h2', -1)]:
            sent = rows[key]['sent_30s']
            sent[0] += sign*29
            rows[key] = counts(sent, 'req/s')
        self.reject('no_stable_target')

    def test_event_phase(self):
        self.last['rows']['revision'], self.last['rows']['rotation'] = (
            self.last['rows']['rotation'], self.last['rows']['revision'])
        self.reject('event_phase')

    def test_switch_without_actual_transition(self):
        row = next(r for r in self.rounds if r['scope'] == '8/h3')
        row['windows'][0]['rows']['events'] = counts([0]*10, 'event/h')
        self.reject('operation_coverage')

    def test_link_bytes_not_requests(self):
        self.rounds[0]['windows'][0]['rows']['1/parallel']['bytes_received'] -= 1
        self.reject('link_bytes')

    def test_raw_round_cannot_be_replayed(self):
        self.rounds.append(self.b)
        self.reject('extra_round')

    def test_unsealed_source(self):
        self.doc['source'] = 'frozen'
        self.reject()

    def test_isolated_drift_just_outside(self):
        r = next(r for r in self.rounds if r['scope'] == '2/peak')
        for shift in (-193, 193):
            r['windows'][0]['rows']['2/peak'] = counts([960+shift]+[960]*9, 'req/s')
            self.reject('no_stable_target.*drift')

    def test_missing_counters(self):
        del self.last['rows']['range']['timeouts']
        self.reject()

    def test_zero_denominator_is_not_performance_limit(self):
        self.top['windows'][0]['rows']['h1'] = counts([0]*10, 'req/s')
        self.reject('simultaneity|missing_denominator')

    def test_checked_window_requires_raw_ladder_and_b(self):
        result = c.replay(**self.args)
        self.binding.update(calibration_sha256=result['calibration_sha256'])
        with self.assertRaises(TypeError):
            c.live_soak.Window(self.args['raw'], self.binding, self.args['inputs'], encode(result['record']).encode())
        for key in ('plan_raw', 'evidence_raw'):
            with self.subTest(key=key), self.assertRaises(ValueError):
                c.checked_window(self.binding, **dict(self.args, **{key: b''}))
        self.rounds.remove(self.b)
        self.seal()
        with self.assertRaisesRegex(ValueError, 'missing_round'):
            c.checked_window(self.binding, **self.args)

    def test_legacy_record_from_different_evidence(self):
        self.binding.update(calibration_sha256=c.replay(**self.args)['calibration_sha256'])
        self.last['roles']['ctrl']['samples'][0]['fd'] = 5
        self.seal()
        with self.assertRaisesRegex(ValueError, 'calibration_digest'):
            c.checked_window(self.binding, **self.args)

    def test_g1_cannot_reuse_calibration_run(self):
        self.binding.update(run_id=self.doc['run_id'], calibration_sha256=c.replay(**self.args)['calibration_sha256'])
        with self.assertRaisesRegex(ValueError, 'duplicate_run'):
            c.checked_window(self.binding, **self.args)

    def test_unregistered_origin_cannot_bypass_check(self):
        cell = self.args['inputs']['2/peak']
        cell.update(cache='mixed', expected_origin=None)
        plan = json.loads(self.args['plan_raw'])
        spec = m.frozen(self.args['raw'], plan['freeze_sha256'])
        plan['matrix_sha256'] = digest(m.matrix(spec, self.args['inputs']))
        self.args.update(plan_raw=encode(plan).encode(), plan_sha256=digest(plan))
        self.doc['plan_sha256'] = digest(plan)
        self.reject('expected_origin')

    def test_actual_load_cannot_exceed_registered_ceiling_within_drift(self):
        plan = json.loads(self.args['plan_raw'])
        plan['ladders']['2/peak'] = [dict(rate=100)]
        self.args.update(plan_raw=encode(plan).encode(), plan_sha256=digest(plan))
        self.doc['plan_sha256'] = digest(plan)
        for row in self.rounds:
            if row['scope'] == '2/peak':
                row['target'] = dict(rate=100)
                for w in row['windows']:
                    w['rows']['2/peak'] = counts([3001]*10, 'req/s')
        self.reject('ceiling')

    def test_tiered_p99_frozen_pass_and_violations(self):
        from collect import ROOT
        raw_frozen = (ROOT / 'scenarios/mixed_frozen.json').read_bytes()
        spec = m.frozen(raw_frozen, sha256(raw_frozen))
        _, _, inputs, a, b, _, _ = self.base
        ladders = {name: [dict(rate=32, events=12)] if name.startswith('8/') else [dict(rate=32)]
                   for name in sorted(inputs)}
        ladders[c.MIX] = [HIGH]
        plan = dict(version=1, source='frozen', run_id='run-' + 'b'*16, pair_sha256=digest([a, b]),
                    freeze_sha256=sha256(raw_frozen), matrix_sha256=digest(m.matrix(spec, inputs)),
                    ladders=ladders)

        def make_proof(idx):
            return dict(pid=1000 + idx, binary_sha256=digest('b-bin'), holds_active_write_lock=True,
                        delta_batches_applied=1, snapshot_persisted=True, purge_watermarks_moved_count=5,
                        rev_range=[idx, idx + 1], outcome='ok')

        def make_counts(sent, unit, origin=0, bucket_idx=2):
            n = sum(sent)
            hist = [0] * (len(spec['histogram_us']) + 1)
            hist[bucket_idx] = n
            return dict(unit=unit, requests=n, responses=n, correct=n, errors=0, timeouts=0,
                        histogram=hist, origin_delta=origin, sent_30s=sent)

        def build_rounds():
            rounds, end, idx = [], 0, 1
            for candidate, version in [('A', a), ('B', b)]:
                for scope in [*sorted(inputs), c.MIX]:
                    cell = inputs.get(scope)
                    target = ladders[scope][-1]
                    windows = []
                    r = dict(scope=scope, candidate=candidate, version_sha256=digest(version),
                             target=target.copy(), warmup_start_ms=end, windows=windows)
                    if candidate == 'B' and (scope == c.MIX or scope.startswith('8/')):
                        r['forward_execution_proof'] = make_proof(idx)
                        idx += 1
                    rounds.append(r)
                    end += cell['warmup_ms'] if cell else 60000
                    for i in range(3):
                        samples = [dict(end_ms=end+30000*t, cpu_us=1, rss_bytes=10, io_bytes=0,
                                        alloc_bytes=0, fd=4, queue=0, disk_free_bytes=2**31) for t in range(1, 11)]
                        roles_list = m.ROLES if scope == c.MIX else set(cell['roles']) | {'client'}
                        roles_map = {}
                        for rk in roles_list:
                            roles_map[rk] = dict(queue_start=0, samples=deepcopy(samples))
                            if rk == 'edge303':
                                for sk in m.SPLIT_303_ROLES:
                                    roles_map[sk] = dict(queue_start=0, samples=deepcopy(samples))
                        w_rows = rows(scope, target, spec, cell, i)
                        for k, v in list(w_rows.items()):
                            if scope == '1/parallel' or scope == '1/single':
                                v['transfers']['histogram'] = [v['transfers']['responses'], 0, 0, 0, 0, 0, 0]
                            elif isinstance(v, dict) and 'histogram' in v:
                                tier_us = m.p99_budget(spec, scope=scope, key=k)
                                b_idx = spec['histogram_us'].index(tier_us)
                                v['histogram'] = make_counts(v['sent_30s'], v['unit'], v['origin_delta'], b_idx)['histogram']
                        windows.append(dict(start_ms=end, end_ms=end+300000, roles=roles_map,
                                            rows=w_rows, client307_saturated_ms=0))
                        end += 300000
            return rounds

        plan_raw = encode(plan).encode()
        ev = dict(version=1, source='frozen', run_id=plan['run_id'], plan_sha256=sha256(plan_raw), rounds=build_rounds())
        ev_raw = json.dumps(ev).encode()
        res = c.replay(raw_frozen, inputs, a, b, plan_raw, ev_raw,
                       plan_sha256=sha256(plan_raw), evidence_sha256=sha256(ev_raw))
        self.assertEqual(res['source'], 'frozen')
        self.assertEqual(res['record']['per_hour'], HIGH)

        # Ordinary key exceeding 100 ms (300 ms) must fail
        ev_bad = deepcopy(ev)
        mix_a = next(r for r in ev_bad['rounds'] if r['scope'] == c.MIX and r['candidate'] == 'A')
        h1_row = mix_a['windows'][0]['rows']['h1']
        h1_row['histogram'] = [0, 0, 0, h1_row['responses'], 0, 0, 0]
        bad_raw = json.dumps(ev_bad).encode()
        with self.assertRaisesRegex(ValueError, 'no_stable_target.*p99_us'):
            c.replay(raw_frozen, inputs, a, b, plan_raw, bad_raw,
                     plan_sha256=sha256(plan_raw), evidence_sha256=sha256(bad_raw))

        # Tiered key exceeding its tier (full > 300 ms -> 1000 ms) must fail
        ev_bad2 = deepcopy(ev)
        full_a = next(r for r in ev_bad2['rounds'] if r['scope'] == '3/h1:full:classical' and r['candidate'] == 'A')
        f_row = full_a['windows'][0]['rows']['3/h1:full:classical']
        f_row['histogram'] = [0, 0, 0, 0, f_row['responses'], 0, 0]
        bad_raw2 = json.dumps(ev_bad2).encode()
        with self.assertRaisesRegex(ValueError, 'no_stable_target.*p99_us'):
            c.replay(raw_frozen, inputs, a, b, plan_raw, bad_raw2,
                     plan_sha256=sha256(plan_raw), evidence_sha256=sha256(bad_raw2))

        # 8/h1 data request exceeding 100 ms must fail even though 8/h1:events allows 1000 ms
        ev_bad3 = deepcopy(ev)
        h1_8 = next(r for r in ev_bad3['rounds'] if r['scope'] == '8/h1' and r['candidate'] == 'A')
        d_row = h1_8['windows'][0]['rows']['8/h1']
        d_row['histogram'] = [0, 0, 0, d_row['responses'], 0, 0, 0]
        bad_raw3 = json.dumps(ev_bad3).encode()
        with self.assertRaisesRegex(ValueError, 'no_stable_target.*p99_us'):
            c.replay(raw_frozen, inputs, a, b, plan_raw, bad_raw3,
                     plan_sha256=sha256(plan_raw), evidence_sha256=sha256(bad_raw3))
