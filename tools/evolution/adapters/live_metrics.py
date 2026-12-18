"""G5.1. Only sanitized counters and plans. No transport or traffic generation."""
import json
from pathlib import Path

from adapters import baselines, summaries
from collect import ROOT, count, digest, fields, read, require
from compare import LIMITS, RESAMPLES, SEED
from runner import sha256, unique_object

EXAMPLE = Path(__file__).resolve().parents[1] / 'scenarios/mixed.json'
FORMAL_EXAMPLE = Path(__file__).resolve().parents[1] / 'scenarios/mixed_frozen.json'
ROLES = ('ctrl', 'dns', 'edge303', 'edge304', 'shield', 'origin', 'client')
SPLIT_303_ROLES = ('edge303_front', 'edge303_worker')
DENOMINATOR_KEYS = ('requests', 'responses', 'correct', 'errors', 'timeouts', 'delivered_bytes', 'origin_bytes')
GROUPS = {
    'http': ('h1', 'h2', 'h3', 'hot', 'cold', 'shield', *summaries.MATRIX[4]),
    'dns': summaries.DNS, 'large': ('full', 'range'), 'events': ('revision', 'rotation'),
}
UNITS = dict(http='req/h', dns='query/h', large='object/h', events='event/h')
WINDOWS = {'2h': 240, '24h': 2880}
BUDGET = ('p99_us rss_bytes cpu_us_per_interval fd queue disk_free_bytes_min '
          'io_bytes_per_interval alloc_bytes_per_interval')
COUNTERS = ('requests responses errors timeouts correct delivered_bytes origin_bytes '
            'cpu_us read_bytes write_bytes alloc_bytes')


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def frozen(raw, expected):
    """Expected is supplied independently by the owner of the frozen inputs."""
    check(sha256(raw) == expected, 'freeze_digest')
    spec = json.loads(raw, object_pairs_hook=unique_object)
    template = read(EXAMPLE)
    require(spec.get('source') in ('fixture', 'frozen'))
    if spec['source'] == 'fixture':
        fields(spec, ' '.join(template))
    else:
        allowed_extra = {'role_budgets', 'edge303_split', 'sop7_physical_io_required', 'p99_tiers'}
        require(set(template) <= set(spec) <= set(template) | allowed_extra)
        if 'edge303_split' in spec:
            require(type(spec['edge303_split']) is bool)
        if 'sop7_physical_io_required' in spec:
            require(type(spec['sop7_physical_io_required']) is bool)
    require(tuple(count(spec[k]) for k in ('version', 'interval_s', 'load_pct', 'drift_pct',
            'rss_review_pct')) == (1, 30, 60, 2, 10) and digest(spec['windows']) == digest(WINDOWS))
    for key in ('event_order', 'key_distribution', 'sop', 'range'):
        check(digest(spec[key]) == digest(template[key]), 'fixed_' + key)
    for key in ('seed', 'warmup_s', 'max_offset_us', 'heartbeat_s', 'lease_s'):
        require(count(spec[key]) > 0)
    require(spec['max_offset_us'] <= 20000 and spec['heartbeat_s'] <= 10
            and spec['heartbeat_s'] < spec['lease_s'] <= 30)
    fields(spec['budget'], BUDGET)
    for value in spec['budget'].values():
        require(count(value) > 0)
    bounds = spec['histogram_us']
    require(isinstance(bounds, list) and bounds == sorted(set(bounds)) and
            all(count(v) > 0 for v in bounds) and spec['budget']['p99_us'] in bounds)
    if 'role_budgets' in spec:
        rb = spec['role_budgets']
        require(isinstance(rb, dict) and set(ROLES) <= set(rb) <= set(ROLES) | set(SPLIT_303_ROLES))
        for role_name, b in rb.items():
            fields(b, BUDGET)
            for value in b.values():
                require(count(value) > 0)
            require(b['p99_us'] in bounds)
    if 'p99_tiers' in spec:
        tiers = spec['p99_tiers']
        fields(tiers, 'default_us by_key by_scope_key')
        require(count(tiers['default_us']) > 0 and tiers['default_us'] in bounds
                and tiers['default_us'] == spec['budget']['p99_us'])
        for map_name in ('by_key', 'by_scope_key'):
            mapping = tiers[map_name]
            require(isinstance(mapping, dict))
            for k, v in mapping.items():
                require(isinstance(k, str) and bool(k) and count(v) > 0 and v in bounds)
    for key in ('weights', 'concurrency', 'ceiling_per_hour'):
        fields(spec[key], ' '.join(GROUPS))
    for group, names in GROUPS.items():
        weights = spec['weights'][group]
        fields(weights, ' '.join(names))
        require(all(count(v) for v in weights.values()) and sum(weights.values()) == 100)
        require(count(spec['concurrency'][group]) and count(spec['ceiling_per_hour'][group]))
    require(spec['weights']['events'] == dict(revision=50, rotation=50))
    require(spec['concurrency']['http'] >= 64)
    return spec


def role_budget(spec, role):
    """Return per-role resource budget if configured, else shared default budget."""
    rb = spec.get('role_budgets')
    if rb and role in rb:
        return rb[role]
    return spec['budget']


def p99_budget(spec, *, scope=None, key=None, service=None):
    """Return tiered P99 budget for (scope, key) when configured, else legacy role/default budget."""
    if 'p99_tiers' in spec:
        tiers = spec['p99_tiers']
        if scope is not None and key is not None:
            sk = f'{scope}:{key}'
            if sk in tiers['by_scope_key']:
                return tiers['by_scope_key'][sk]
        if scope is not None and scope in tiers['by_scope_key']:
            return tiers['by_scope_key'][scope]
        if key is not None and key in tiers['by_key']:
            return tiers['by_key'][key]
        return tiers['default_us']
    return role_budget(spec, service)['p99_us'] if service else spec['budget']['p99_us']


def verify_edge303_split(roles_dict, *, require_split=False):
    """Enforce split edge303_front + edge303_worker resource attribution with single-counted edge303 denominators."""
    has_front = 'edge303_front' in roles_dict
    has_worker = 'edge303_worker' in roles_dict
    if require_split and 'edge303' in roles_dict:
        check(has_front and has_worker, 'edge303_split_missing')
    if not (has_front or has_worker):
        return False
    check(has_front and has_worker and 'edge303' in roles_dict, 'edge303_split_incomplete')
    edge_tot = roles_dict['edge303']['totals'] if 'totals' in roles_dict['edge303'] else roles_dict['edge303']
    worker_tot = roles_dict['edge303_worker']['totals'] if 'totals' in roles_dict['edge303_worker'] else roles_dict['edge303_worker']
    for k in DENOMINATOR_KEYS:
        check(edge_tot[k] == worker_tot[k], 'edge303_double_counting')
    return True


def verify_candidate_forward_proof(proof, *, candidate_b_binary_sha256=None):
    """D1.4 4-part forward-execution proof for B' on revision-bearing scenes."""
    fields(proof, 'pid binary_sha256 holds_active_write_lock delta_batches_applied '
                  'snapshot_persisted purge_watermarks_moved_count rev_range outcome')
    require(count(proof['pid']) > 1 and proof['outcome'] == 'ok')
    summaries.checksum(proof['binary_sha256'])
    if candidate_b_binary_sha256 is not None:
        check(proof['binary_sha256'] == candidate_b_binary_sha256, 'candidate_binary_mismatch')
    check(proof['holds_active_write_lock'] is True, 'candidate_write_lock')
    check(count(proof['delta_batches_applied']) >= 1, 'candidate_delta_batches')
    check(proof['snapshot_persisted'] is True, 'candidate_snapshot_persisted')
    check(count(proof['purge_watermarks_moved_count']) >= 1, 'candidate_purge_move')
    rev_range = proof['rev_range']
    require(isinstance(rev_range, list) and len(rev_range) == 2
            and count(rev_range[0]) < count(rev_range[1]))
    return proof


def strata(spec):
    for sop, keys in spec['sop'].items():
        n = int(sop)
        if n == 3:
            keys = [f'{p}:{kind}:{profile}' for kind in keys for p in baselines.TOOLS
                    if kind != 'reuse' or p != 'h1' for profile in baselines.GROUP]
        elif n in summaries.MATRIX:
            keys = summaries.MATRIX[n]
        for key in keys:
            group = 'dns' if n == 9 else 'events' if key in GROUPS['events'] else (
                'large' if n == 3 and key.split(':')[1] in GROUPS['large'] else 'http')
            name = f'{sop}/{key}'
            yield name, n, key, group


def matrix(spec, inputs):
    """Expand nine benign strata. Inputs bind per-cell material, not sample results."""
    catalog = read(ROOT / 'scenarios/catalog.json')
    require([row['sop'] for row in catalog] == list(range(1, 10)))
    cells = {}
    for name, n, key, group in strata(spec):
        entry = inputs[name]
        fields(entry, 'input_sha256 protocol cache expected_origin unit ceiling concurrency warmup_ms window_ms roles')
        summaries.checksum(entry['input_sha256'])
        require(entry['cache'] in ('hot', 'cold', 'mixed', 'none'))
        require(entry['protocol'] in ('tcp', 'h1', 'h2', 'h3', 'udp', 'dot', 'doh', 'control'))
        require(entry['unit'] in ('bit/s', 'req/s', 'query/s', 'conn/s', 'event/h', 'object/s'))
        require(isinstance(entry['roles'], list) and entry['roles'] and len(set(entry['roles'])) == len(entry['roles'])
                and set(entry['roles']) <= set(ROLES))
        for k in ('ceiling', 'concurrency', 'warmup_ms', 'window_ms'):
            require(count(entry[k]) > 0)
        if entry['expected_origin'] is not None:
            count(entry['expected_origin'])
        if entry['cache'] == 'hot':
            require(entry['expected_origin'] == 0)
        if n == 1:
            require(entry['protocol'] == 'tcp')
            require(entry['unit'] == 'bit/s' and entry['concurrency'] == (1 if key == 'single' else 8))
        if n == 2:
            require(entry['protocol'] == 'h1' and entry['unit'] == 'req/s')
        if n in (4, 5, 6, 7):
            require(entry['unit'] == 'req/s')
        if n == 8:
            require(entry['unit'] == ('req/s' if key == 'revision' else 'conn/s'))
            if key in ('h1', 'h2', 'h3'):
                require(entry['protocol'] == key)
        if n == 5:
            require((entry['warmup_ms'], entry['window_ms']) == (20000, 30000))
        if n == 6:
            require(entry['cache'] == 'cold' and entry['concurrency'] == 64 and
                    1 <= count(entry['expected_origin']) <= 64)
        if key == 'shield':
            require(entry['expected_origin'] == 1)
        if n == 3:
            unit = {'handshake': 'conn/s', 'reuse': 'req/s', 'range': 'object/s', 'full': 'object/s'}
            require(entry['protocol'] == key.split(':')[0] and entry['unit'] == unit[key.split(':')[1]])
        if n == 9:
            require(entry['unit'] == 'query/s' and entry['protocol'] == key.split('-')[0])
        cell_budget = (
            {**spec['budget'], 'p99_us': p99_budget(spec, scope=name, key=name)}
            if 'p99_tiers' in spec else spec['budget']
        )
        cells[name] = dict(**entry, group=group, seed=spec['seed'], budget=cell_budget)
    require(set(inputs) == set(cells))
    return dict(cells=cells, catalog_sha256=digest(catalog), mix_sha256=digest(spec),
                comparison=dict(limits=LIMITS, seed=SEED, resamples=RESAMPLES, min_pairs=6))


def calibration(spec, binding, record):
    fields(record, 'version source task status pair_sha256 freeze_sha256 matrix_sha256 candidate '
           'mode unit per_hour windows evidence_sha256')
    require(count(record['version']) == 1 and record['source'] == spec['source'])
    for key in ('pair_sha256', 'freeze_sha256', 'matrix_sha256'):
        summaries.checksum(binding[key])
        check(record[key] == binding[key], 'calibration_' + key)
    summaries.checksum(record['evidence_sha256'])
    require(record['task'] == 'G5.2' and record['status'] == 'passed' and record['candidate'] == 'A'
            and record['mode'] == 'simultaneous' and record['unit'] == UNITS)
    rates = record['per_hour']
    fields(rates, ' '.join(GROUPS))
    for group, rate in rates.items():
        check(0 < count(rate) <= spec['ceiling_per_hour'][group], 'rate')
    windows = record['windows']
    require(isinstance(windows, list) and len(windows) == 3)
    end = None
    for w in windows:
        fields(w, 'start_ms end_ms actual errors over_budget saturated backlog_growth')
        start = count(w['start_ms'])
        require((end is None or start == end) and count(w['end_ms']) - start == 300000)
        end = w['end_ms']
        require(count(w['errors']) == 0 and w['over_budget'] is False and
                w['saturated'] is False and w['backlog_growth'] is False)
        fields(w['actual'], ' '.join(GROUPS))
        for group, rate in rates.items():
            sent = count(w['actual'][group])
            if group == 'events':
                i = (start - windows[0]['start_ms']) // 300000
                require(sent == (i + 1) * rate // 12 - i * rate // 12)
            else:
                require(abs(sent * 12 - rate) * 100 <= 2 * rate)
    require(sum(w['actual']['events'] for w in windows) > 0)
    # One observable control transition at most per 30 s under 0.6 R.
    require(rates['events'] <= 200)
    check(all(cumulative(spec, rates, 240).values()), 'missing_coverage')
    return rates


def cumulative(spec, rates, intervals):
    """Cumulative integer targets prevent drift. One shield batch is indivisible."""
    require(count(intervals) <= WINDOWS['24h'])
    totals = {}
    for group, weights in spec['weights'].items():
        n = rates[group] * intervals * 30 * 60
        if group == 'events':
            events = n // 360000
            totals.update(revision=(events + 1) // 2, rotation=events // 2)
            continue
        for key, weight in weights.items():
            batch = 64 if key == 'shield' else 1
            totals[key] = n * weight // (36000000 * batch) * batch
    return totals


def delta(before, after):
    require(set(before) == set(after))
    result = {k: count(after[k]) - count(before[k]) for k in before}
    check(all(v >= 0 for v in result.values()), 'counter_reset')
    return result


def reconcile(row):
    req, res, errors, timeouts = (count(row[k]) for k in ('requests', 'responses', 'errors', 'timeouts'))
    check(req == res + errors + timeouts, 'request_denominator')
    check(count(row['correct']) == res and not errors and not timeouts, 'business_failure')


def resources(counters):
    summaries.counters(counters, COUNTERS)
    reconcile(counters)
    cpu = counters['cpu_us'] / 1000000
    delivered = counters['delivered_bytes']
    gib = delivered / 2**30
    def ratio(a, b):
        return a / b if b else None
    return dict(cpu_s_per_10k_correct=ratio(cpu * 10000, counters['correct']),
                cpu_s_per_gib=ratio(cpu, gib), alloc_bytes_per_request=ratio(counters['alloc_bytes'], counters['requests']),
                read_bytes_per_gib=ratio(counters['read_bytes'], gib), write_bytes_per_gib=ratio(counters['write_bytes'], gib),
                origin_bytes_per_delivered=ratio(counters['origin_bytes'], delivered))


def ftw(raw, expected_sha256, binding, skip_ledger):
    """Validate an already sanitized external summary. Never loads or runs a corpus."""
    check(sha256(raw) == expected_sha256, 'summary_digest')
    result = json.loads(raw, object_pairs_hook=unique_object)
    fields(binding, 'candidate_sha256 rules_sha256 recommended_sha256 coverage_sha256 corpus_sha256')
    fields(result, 'version files listed executed passed stages failed skipped skip_ledger_sha256 ' + ' '.join(binding))
    for key, value in binding.items():
        summaries.checksum(result[key])
        require(result[key] == value)
    check(sha256(skip_ledger) == result['skip_ledger_sha256'] and
          json.loads(skip_ledger, object_pairs_hook=unique_object) == [], 'skip_ledger')
    keys = 'version files listed executed passed stages failed skipped'.split()
    check([count(result[k]) for k in keys] == [1, 319, 4950, 4950, 4950, 4956, 0, 0], 'ftw_counts')
    return dict(status='needs_verification', summary_sha256=expected_sha256, release_lock=False)


def verify_details(spec, key, row, details):
    """Additional checks absent from the original offline summaries."""
    completed = count(row['responses'])
    if key in GROUPS['large']:
        fields(details, 'bytes range_start range_end digest_matches')
        obj = spec['range']
        start, end = (obj['start'], obj['end']) if key == 'range' else (0, obj['object_bytes'] - 1)
        check(count(details['range_start']) == start and count(details['range_end']) == end and
              count(details['bytes']) == completed * (end - start + 1) and
              count(details['digest_matches']) == completed, 'object_mismatch')
    elif key in summaries.MATRIX[4]:
        summaries.counters(details, 'fields actions scores semantics')
        check(all(n == completed for n in details.values()), 'body_mismatch')
    elif key in summaries.DNS:
        summaries.counters(details, 'rrset ttl signature')
        check(all(n == completed for n in details.values()), 'dns_mismatch')
    else:
        require(details is None)
