"""E04: frozen, ordered A/A then A/B fixture comparison."""
from random import Random
import re
from statistics import median

from collect import cli, count, digest, fields, number, require

SEED = 20260401
RESAMPLES = 10000
LIMITS = {'throughput': (-0.05, 0.03), 'p99_us': (0.10, 0.05)}
HARD = ('errors', 'timeouts', 'wrong_content', 'revision_regressions', 'residuals')
BINDING = 'sop scenario pair_sha256 fixed factor target'


def interval(values):
    rng = Random(SEED)
    samples = sorted(median(rng.choices(values, k=len(values))) for _ in range(RESAMPLES))
    return [samples[249], samples[9749]]


def summarize(pairs, key):
    limit, noise_limit = LIMITS[key]
    result = {}
    reasons = []
    for phase in ('aa', 'ab'):
        changes = [p['changes'][key] for p in pairs if p['phase'] == phase and not p['excluded']]
        relative = [d['value'] for d in changes if d['kind'] == 'relative']
        if len(relative) != len(changes):
            reasons.append(phase + '_zero_baseline')
        if len(relative) < 6:
            reasons.append(phase + '_insufficient')
        if phase == 'aa':
            noise = median(map(abs, relative)) if relative else None
            result['aa_median_absolute'] = noise
            if noise is not None and noise > noise_limit:
                reasons.append('aa_noise')
        elif relative:
            result['median'] = median(relative)
            if len(relative) >= 6:
                result['ci95'] = interval(relative)
    status = 'uncertain'
    improved = False
    if not reasons:
        lo, hi = result['ci95']
        if key == 'throughput':
            passed, failed, improved = lo >= limit, hi < limit, lo > 0
        else:
            passed, failed, improved = hi <= limit, lo > limit, hi < 0
        if passed:
            status = 'passed'
        elif failed:
            status = 'failed'
            reasons.append('regression')
        else:
            reasons.append('boundary')
    return dict(**result, status=status, improved=improved, reasons=reasons)


def frozen_origin(doc, plan, plan_sha256):
    # The caller supplies the pre-registered pin separately, never from a round.
    fields(plan, BINDING + ' window_ms expected_origin_delta')
    require(digest(plan) == plan_sha256 == doc['plan_sha256'])
    for key in BINDING.split():
        require(type(plan[key]) is type(doc[key]) and plan[key] == doc[key])
    require(count(plan['sop']) == 6 and plan['scenario'] in ('direct', 'shield'))
    require(isinstance(plan['pair_sha256'], str) and re.fullmatch('[a-f0-9]{64}', plan['pair_sha256']))
    require(count(plan['window_ms']) > 0)
    expected = count(plan['expected_origin_delta'])
    require(1 <= expected <= 64 and (plan['scenario'] == 'direct' or expected == 1))
    return expected


def round_metrics(row, target, hard, missing, excluded, *, expected, plan_sha256, window_ms):
    keys = 'requests responses window_ms sent_rps p99_us expected_negative saturated contention '
    keys += 'origin_delta ' + ' '.join(HARD)
    if plan_sha256 is not None:
        keys += ' plan_sha256 origin_segment concurrency cold_keys correct'
    fields(row, keys)
    if plan_sha256 is not None:
        require(row['plan_sha256'] == plan_sha256)
        # E02 increments segment on gaps, resets, restarts or missing samples.
        if row['origin_segment'] is None or count(row['origin_segment']) != 0:
            missing.add('origin_segment')
        require(row['window_ms'] is None or row['window_ms'] == window_ms)
    for key, value in expected.items():
        if row[key] is None:
            missing.add(key)
        else:
            actual = count(row[key])
            if value is not None and actual != value:
                hard.add(key)
    for key in ('p99_us', 'sent_rps'):
        if row[key] is not None:
            number(row[key])
        elif key == 'p99_us' or target is not None:
            missing.add(key)
    for key in ('saturated', 'contention'):
        if row[key] is None:
            missing.add(key)
        else:
            require(type(row[key]) is bool)
            if row[key]:
                excluded.add(key)
    if target is not None and row['sent_rps'] is not None:
        if abs(row['sent_rps'] - target) > target * .02:
            excluded.add('load_drift')
    req, res, ms = row['requests'], row['responses'], row['window_ms']
    if None not in (req, res, row['errors'], row['timeouts']):
        if req != res + row['errors'] + row['timeouts']:
            hard.add('unaccounted_requests')
    if res is not None and row['expected_negative'] is not None:
        require(row['expected_negative'] <= res)
    if not ms:
        missing.add('window_ms')
    return dict(throughput=res * 1000 / ms if ms and res is not None else None,
                p99_us=row['p99_us'])


def compare(doc, manifest, *, plan=None, plan_sha256=None):
    keys = 'version selected authorized corpus recoverable fixed factor target pairs'
    expected = dict.fromkeys(HARD, 0)
    expected.update(requests=None, responses=None, window_ms=None, expected_negative=None)
    window_ms = None
    if plan is None:
        fields(doc, keys)
        require(count(doc['version']) == 1 and plan_sha256 is None)
        expected['origin_delta'] = 0
    else:
        fields(doc, keys + ' sop scenario pair_sha256 plan_sha256')
        require(count(doc['version']) == 2)
        expected.update(origin_delta=frozen_origin(doc, plan, plan_sha256), requests=64,
                        responses=64, correct=64, expected_negative=0, concurrency=64, cold_keys=1)
        window_ms = plan['window_ms']
    for key in ('selected', 'authorized', 'corpus', 'recoverable'):
        require(type(doc[key]) is bool)
    require(isinstance(doc['fixed'], str) and re.fullmatch('[a-f0-9]{64}', doc['fixed']))
    require(doc['factor'] in ('implementation', 'policy'))
    target = doc['target']
    require(target is None or number(target) > 0)
    require(isinstance(doc['pairs'], list))
    hard, missing = set(), set()
    pairs = []
    seen_ab = False
    index = 0
    for pair in doc['pairs']:
        fields(pair, 'phase order a b')
        phase = pair['phase']
        require(phase in ('aa', 'ab') and not (seen_ab and phase == 'aa'))
        if phase == 'ab' and not seen_ab:
            seen_ab = True
            index = 0
        require(pair['order'] == ('AB', 'BA')[index % 2])
        index += 1
        excluded, unknown = set(), set()
        a, b = [round_metrics(pair[k], target, hard, unknown, excluded, expected=expected,
                              plan_sha256=plan_sha256, window_ms=window_ms) for k in ('a', 'b')]
        missing.update(unknown)
        changes = {}
        for key in LIMITS:
            x, y = a[key], b[key]
            if None not in (x, y):
                changes[key] = dict(kind='relative' if x else 'absolute',
                                    value=(y - x) / x if x else y - x)
        pairs.append(dict(**pair, changes=changes, a_metrics=a, b_metrics=b,
                          excluded=sorted(excluded | unknown)))
    metrics = {'p99_us': summarize(pairs, 'p99_us')}
    if plan is None:
        metrics['throughput'] = summarize(pairs, 'throughput')
    else:
        # With exactly 64 completions in a fixed window, equal rates are tautological.
        metrics['throughput'] = dict(status='not_evaluated', improved=False,
                                     reasons=['fixed_count_and_window'])
    blockers = [k for k in ('authorized', 'corpus', 'recoverable') if not doc[k]]
    statuses = {m['status'] for m in metrics.values()}
    if hard:
        status = 'failed'
    elif not doc['selected']:
        status = 'not_applicable'
    elif blockers:
        status = 'blocked'
    elif missing or any('aa_noise' in m['reasons'] for m in metrics.values()):
        status = 'uncertain'
    elif 'failed' in statuses:
        status = 'failed'
    elif 'uncertain' in statuses:
        status = 'uncertain'
    else:
        status = 'passed'
    if status != 'passed':
        for metric in metrics.values():
            metric['improved'] = False
    comparison = dict(status=status, seed=SEED, resamples=RESAMPLES, limits=LIMITS,
                      hard_failures=sorted(hard), missing=sorted(missing), blockers=blockers,
                      pairs=pairs, metrics=metrics, target=target, factor=doc['factor'],
                      fixed=doc['fixed'], manifest_sha256=manifest, input_sha256=digest(doc),
                      mode='fixture', release_lock=False)
    if plan is not None:
        comparison.update(scope='correctness_and_latency_only', capacity_evaluated=False,
                          sop=plan['sop'], scenario=plan['scenario'], pair_sha256=plan['pair_sha256'],
                          plan_sha256=plan_sha256, expected_origin_delta=expected['origin_delta'])
    return dict(status=status, comparison=comparison)


if __name__ == '__main__':
    raise SystemExit(cli(compare))
