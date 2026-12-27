"""G5.2 offline replay of pinned, sanitized statistics. Never a release decision."""
import json

from adapters import live_metrics as metrics
from adapters.live_metrics import GROUPS, ROLES, check, reconcile
from adapters.summaries import counters
from change_journal import run_id
from collect import count, digest, fields, require, sha256
import live_soak
from release.verify_evidence import verify_pair
from runner import unique_object

MIX = 'simultaneous'
INTERVAL = 'end_ms cpu_us io_bytes alloc_bytes rss_bytes fd queue disk_free_bytes'
BINDING = 'freeze_sha256 matrix_sha256 pair_sha256'
ROW_UNITS = dict(http='req/s', dns='query/s', large='object/s', events='event/h')


def read_pinned(raw, expected, reason):
    check(sha256(raw) == expected, reason)
    return json.loads(raw, object_pairs_hook=unique_object)


def _ladder(scope, steps, cell, spec):
    require(isinstance(steps, list) and steps)
    limits = spec['ceiling_per_hour'] if scope == MIX else {'rate': cell['ceiling']}
    if scope.startswith('8/'):
        # Operations have a verified event denominator *as well as* req/s or conn/s.
        limits['events'] = spec['ceiling_per_hour']['events']
    previous = dict.fromkeys(limits, 0)
    for target in steps:
        fields(target, ' '.join(limits))
        for key, limit in limits.items():
            require(0 < count(target[key]) <= limit and target[key] >= previous[key])
        check(target != previous, 'ladder_order')
        if 'events' in target:
            require(4 <= target['events'] <= 200)  # at least one observed event in 15 min
        previous = target


def _resources(rows, roles, budget_or_spec, queues, limits, start_ms, *, require_edge303_split=False):
    allowed = set(roles)
    if 'edge303' in allowed:
        if require_edge303_split:
            allowed |= set(metrics.SPLIT_303_ROLES)
        elif 'edge303_front' in rows or 'edge303_worker' in rows:
            require('edge303_front' in rows and 'edge303_worker' in rows)
            allowed |= set(metrics.SPLIT_303_ROLES)
    fields(rows, ' '.join(sorted(allowed)))
    for role, row in rows.items():
        budget = metrics.role_budget(budget_or_spec, role) if 'budget' in budget_or_spec else budget_or_spec
        fields(row, 'queue_start samples')
        start = count(row['queue_start'])
        check(start == queues.get(role, start), 'queue_gap')
        samples = row['samples']
        require(isinstance(samples, list) and len(samples) == 10)
        if start > budget['queue']:
            limits.add(role + ':queue')
        for slot, sample in enumerate(samples, 1):
            counters(sample, INTERVAL)
            check(sample['end_ms'] == start_ms + slot * 30000, 'sample_gap')
            require(sample['rss_bytes'] > 0)
            for key in ('cpu_us', 'io_bytes', 'alloc_bytes'):
                if sample[key] > budget[key + '_per_interval']:
                    limits.add(role + ':' + key)
            for key in ('rss_bytes', 'fd', 'queue'):
                if sample[key] > budget[key]:
                    limits.add(role + ':' + key)
            if sample['disk_free_bytes'] < budget['disk_free_bytes_min']:
                limits.add(role + ':disk')
        queues[role] = samples[-1]['queue']
        if queues[role] > start:
            limits.add(role + ':backlog')


def _counts(row, unit, spec, limits, *, scope=None, key=None):
    fields(row, 'unit requests responses correct errors timeouts histogram origin_delta sent_30s')
    check(row['unit'] == unit, 'unit')
    reconcile(row)
    count(row['origin_delta'])
    sent = row['sent_30s']
    require(isinstance(sent, list) and len(sent) == 10)
    check(sum(map(count, sent)) == row['requests'], 'client_count')
    hist, bounds = row['histogram'], spec['histogram_us']
    require(isinstance(hist, list) and len(hist) == len(bounds) + 1)
    check(sum(map(count, hist)) == row['responses'], 'histogram')
    within = sum(hist[:bounds.index(metrics.p99_budget(spec, scope=scope, key=key)) + 1])
    if within * 100 < 99 * row['responses']:
        limits.add('p99_us')
    return row['requests']


def _drift(actual, target, limits):
    if abs(actual - target) * 100 > 2 * target:
        limits.add('drift')


def _events(rate, i, phase=None):
    def total(t):
        n = rate * t // 120
        if phase is None:
            return n
        return (n + int(phase == 'revision')) // 2
    return [total(t + 1) - total(t) for t in range(10*i, 10*i + 10)]


def _mixed(rows, target, spec, i, limits):
    fields(rows, ' '.join(k for keys in GROUPS.values() for k in keys))
    actual = {}
    for group, keys in GROUPS.items():
        rate = target[group]
        total = 0
        for key in keys:
            row = rows[key]
            n = _counts(row, ROW_UNITS[group], spec, limits, scope=MIX, key=key)
            total += n
            origin = n if key == 'cold' else n // 64 if key == 'shield' else 0
            check(row['origin_delta'] == origin, 'origin')
            sent = row['sent_30s']
            if group == 'events':
                check(sent == _events(rate, i, key), 'event_phase')
                continue
            batch = 64 if key == 'shield' else 1
            require(all(v % batch == 0 for v in sent))
            weight = spec['weights'][group][key]
            totals = [rate * weight * t // (12000 * batch) * batch
                      for t in range(10*i, 10*i+11)]
            # Shared 30s slots distinguish concurrent streams from sequential peaks.
            for value, before, after in zip(sent, totals, totals[1:]):
                check(bool(value) == (after > before), 'simultaneity')
            planned = totals[-1] - totals[0]
            check(n > 0 and planned > 0, 'missing_denominator')
            _drift(n, planned, limits)
        if group != 'events':
            check(total * 12 <= spec['ceiling_per_hour'][group], 'ceiling')
            _drift(total * 12, rate, limits)
        actual[group] = total
    return actual


def _isolated(scope, cell, rows, target, spec, i, limits):
    fields(rows, scope + (' events' if 'events' in target else ''))
    row = rows[scope]
    if cell['unit'] == 'bit/s':
        # Transfer latency is per completed transfer, never per bit.
        fields(row, 'bytes_sent bytes_received transfers')
        n = count(row['bytes_sent'])
        check(n > 0 and n == count(row['bytes_received']), 'link_bytes')
        check(_counts(row['transfers'], 'transfer', spec, limits, scope=scope, key=scope) > 0, 'missing_denominator')
        check(not row['transfers']['origin_delta'], 'origin')
        check(n * 8 <= cell['ceiling'] * 300, 'ceiling')
        _drift(n * 8, target['rate'] * 300, limits)
        return
    n = _counts(row, cell['unit'], spec, limits, scope=scope, key=scope)
    check(n > 0, 'missing_denominator')
    check(n <= cell['ceiling'] * 300, 'ceiling')
    _drift(n, target['rate'] * 300, limits)
    expected = cell['expected_origin']
    if scope.startswith('6/'):
        require(n % 64 == 0)
        expected *= n // 64
    check(row['origin_delta'] == expected, 'origin')
    if 'events' in target:
        event = rows['events']
        _counts(event, 'event/h', spec, limits, scope=scope, key='events')
        check(event['sent_30s'] == _events(target['events'], i) and not event['origin_delta'],
              'operation_coverage')


def _round(row, scope, cell, target, candidate, lock, spec, previous_end):
    base_keys = {'scope', 'candidate', 'version_sha256', 'target', 'warmup_start_ms', 'windows'}
    require(isinstance(row, dict) and base_keys <= set(row) <= base_keys | {'forward_execution_proof'})
    revision_bearing = (scope == MIX or scope.startswith('8/'))
    if candidate == 'B' and revision_bearing and (spec['source'] == 'frozen' or 'forward_execution_proof' in row):
        require('forward_execution_proof' in row)
        metrics.verify_candidate_forward_proof(row['forward_execution_proof'])
    elif 'forward_execution_proof' in row:
        require(row['forward_execution_proof'] is None)
    check(row['scope'] == scope and row['candidate'] == candidate and
          row['version_sha256'] == lock, 'round_identity')
    check(digest(row['target']) == digest(target), 'round_target')
    warmup = count(row['warmup_start_ms'])
    check(warmup >= previous_end, 'round_overlap')
    end = warmup + (spec['warmup_s'] * 1000 if scope == MIX else cell['warmup_ms'])
    roles = ROLES if scope == MIX else set(cell['roles']) | {'client'}
    windows = row['windows']
    require(isinstance(windows, list) and len(windows) == 3)
    queues, summary, issues = {}, [], []
    require_split = bool(spec.get('edge303_split')) and (scope == MIX or 'edge303' in roles)
    for i, w in enumerate(windows):
        fields(w, 'start_ms end_ms rows roles client307_saturated_ms')
        start = count(w['start_ms'])
        check(start == end and count(w['end_ms']) == start + 300000, 'window_gap')
        end = w['end_ms']
        limits = set()
        require(count(w['client307_saturated_ms']) <= 300000)
        if w['client307_saturated_ms']:
            limits.add('client307_saturated')
        _resources(w['roles'], roles, spec, queues, limits, start, require_edge303_split=require_split)
        if scope == MIX:
            actual = _mixed(w['rows'], target, spec, i, limits)
        else:
            _isolated(scope, cell, w['rows'], target, spec, i, limits)
        if limits:
            issues.append(dict(window=i+1, limits=sorted(limits)))
        elif scope == MIX:
            summary.append(dict(start_ms=start, end_ms=end, actual=actual, errors=0,
                                over_budget=False, saturated=False, backlog_growth=False))
    return end, issues, summary


def replay(raw, inputs, a, b, plan_raw, evidence_raw, *, plan_sha256, evidence_sha256):
    """Pins come from independent registration and sealing, never from the evidence."""
    plan = read_pinned(plan_raw, plan_sha256, 'plan_digest')
    fields(plan, BINDING + ' version source run_id ladders')
    require(count(plan['version']) == 1)
    run_id(plan['run_id'])
    spec = metrics.frozen(raw, plan['freeze_sha256'])
    check(plan['source'] == spec['source'], 'source')
    fields(inputs, ' '.join(name for name, *_ in metrics.strata(spec)))
    grid = metrics.matrix(spec, inputs)
    check(digest(grid) == plan['matrix_sha256'], 'matrix_digest')
    try:
        pair = verify_pair(a, b)
    except (KeyError, TypeError, AttributeError) as exc:
        raise ValueError('missing_pair') from exc
    check(pair == plan['pair_sha256'], 'pair_digest')
    cells = grid['cells']
    for cell in cells.values():
        check(cell['expected_origin'] is not None, 'expected_origin')
        if cell['unit'] == 'bit/s':
            check(cell['expected_origin'] == 0, 'expected_origin')
    scopes = [*sorted(cells), MIX]
    fields(plan['ladders'], ' '.join(scopes))
    for scope in scopes:
        _ladder(scope, plan['ladders'][scope], cells.get(scope), spec)
    evidence = read_pinned(evidence_raw, evidence_sha256, 'evidence_digest')
    fields(evidence, 'version plan_sha256 run_id source rounds')
    require(count(evidence['version']) == 1 and evidence['plan_sha256'] == plan_sha256
            and evidence['run_id'] == plan['run_id'] and evidence['source'] == spec['source'])
    rounds = evidence['rounds']
    require(isinstance(rounds, list))
    audit, selected = [], {}
    end = 0
    for candidate, lock in [('A', digest(a)), ('B', digest(b))]:
        for scope in scopes:
            steps = plan['ladders'][scope] if candidate == 'A' else [selected[scope]]
            for target in steps:
                check(len(audit) < len(rounds), 'missing_round')
                row = rounds[len(audit)]
                end, issues, summary = _round(row, scope, cells.get(scope), target,
                                              candidate, lock, spec, end)
                audit.append(dict(scope=scope, candidate=candidate, target=target, issues=issues))
                if issues:
                    check(candidate == 'A' and scope in selected,
                          f'no_stable_target:{candidate}:{scope}:{issues}')
                    break  # next raw row must be the next scope, never a retry
                if candidate == 'A':
                    selected[scope] = target
                    if scope == MIX:
                        chosen_windows = summary
    check(len(audit) == len(rounds), 'extra_round')
    binding = {key: plan[key] for key in BINDING.split()}
    record = dict(**binding, version=1, source=spec['source'], task='G5.2', status='passed',
                  candidate='A', mode=MIX, unit=dict(metrics.UNITS), per_hour=selected.pop(MIX),
                  windows=chosen_windows, evidence_sha256=evidence_sha256)
    rates = metrics.calibration(spec, binding, record)
    return dict(source=spec['source'], measurement='blocked', release_lock=False,
                run_id=plan['run_id'], plan_sha256=plan_sha256, audit=audit, cells=selected, record=record,
                calibration_sha256=digest(record),
                g1_totals={name: metrics.cumulative(spec, rates, n) for name, n in metrics.WINDOWS.items()})


def checked_window(binding, raw, inputs, a, b, plan_raw, evidence_raw, *, plan_sha256, evidence_sha256):
    """Do not take a caller-declared R or calibration record at this boundary."""
    return live_soak.Window(raw, binding, inputs, a, b, plan_raw, evidence_raw,
                            plan_sha256=plan_sha256, evidence_sha256=evidence_sha256)
