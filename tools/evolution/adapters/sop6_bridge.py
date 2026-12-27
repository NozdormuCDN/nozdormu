"""Offline SOP6: bind G5.1 cells and project whole E02 windows into E04 v2."""
from adapters.live_metrics import check, frozen, matrix
from adapters.summaries import checksum
from collect import collect, count, digest, fields, require
from compare import compare

OBSERVED = ('plan_sha256 concurrency cold_keys correct expected_negative wrong_content '
            'revision_regressions saturated contention')


def fixture_plan(raw, binding, inputs, scenario, interval_ms):
    spec = frozen(raw, binding['freeze_sha256'])
    require(spec['source'] == 'fixture' and scenario in ('direct', 'shield'))
    checksum(binding['pair_sha256'])
    grid = matrix(spec, inputs)
    check(digest(grid) == binding['matrix_sha256'], 'matrix_digest')
    name = '6/' + scenario
    cell = grid['cells'][name]
    require(cell['unit'] == 'req/s' and 0 < count(interval_ms) <= cell['window_ms'])
    fixed = digest(dict(freeze_sha256=binding['freeze_sha256'], matrix_sha256=binding['matrix_sha256'],
                        cell=name, interval_ms=interval_ms, cold_keys=1, stub_ms=50, jitter_ms=10))
    return dict(sop=6, scenario=scenario, pair_sha256=binding['pair_sha256'], fixed=fixed,
                factor='implementation', target=None, window_ms=cell['window_ms'],
                expected_origin_delta=cell['expected_origin'])


def _side(side, manifest, plan, warmup_ms, interval_ms):
    fields(side, OBSERVED + ' sample stub_ms jitter_ms')
    require((count(side['stub_ms']), count(side['jitter_ms'])) == (50, 10))
    sample = side['sample']
    require(sample['interval_ms'] == interval_ms and sample['config_sha256'] == plan['fixed'])
    result = collect(sample, manifest)
    row = result['record']
    require(row['warmup_ms'] == warmup_ms and row['target'] is None)
    # E02 assumes hot traffic. Only v2 can adjudicate a nonzero origin. Unknown
    # window/client values must survive as null; do not select a clean suffix.
    issues = set(result['issues']) - {'hot_origin', 'unknown_window_or_client'}
    if row['errors'] or row['timeouts']:
        issues.discard('unexpected_failures')  # preserved as E04 hard errors
    check(not issues, 'e02_counts')
    out = {key: side[key] for key in OBSERVED.split()}
    # A segment break cannot hide a known decrease, even if the side reports zero.
    revisions = [event['revision'] for event in result['events']]
    observed = sum(b < a for a, b in zip(revisions, revisions[1:]))
    if observed:
        declared = out['revision_regressions']
        out['revision_regressions'] = observed if declared is None else max(count(declared), observed)
    for key in ('requests', 'responses', 'errors', 'timeouts', 'p99_us', 'window_ms', 'origin_delta'):
        out[key] = row[key]
    out.update(origin_segment=result['events'][-1]['segment'], sent_rps=row['actual'],
               residuals={None: None, 'clean': 0, 'residual': 1}[row['cleanup']])
    return out


def compare_fixture(doc, manifest, *, raw, binding, inputs, scenario, interval_ms, plan_sha256):
    plan = fixture_plan(raw, binding, inputs, scenario, interval_ms)
    check(digest(plan) == plan_sha256, 'plan_digest')
    warmup = inputs['6/' + scenario]['warmup_ms']
    pairs = []
    require(isinstance(doc['pairs'], list))
    for pair in doc['pairs']:
        fields(pair, 'phase order a b')
        sides = {key: _side(pair[key], manifest, plan, warmup, interval_ms) for key in ('a', 'b')}
        pairs.append(dict(pair, **sides))
    result = compare(dict(doc, pairs=pairs), manifest, plan=plan, plan_sha256=plan_sha256)
    result.update(raw_input_sha256=digest(doc), measurement='blocked', release_lock=False)
    return result
