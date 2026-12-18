"""G5.3: one pre-registered cell, local sanitized observations only."""
from statistics import median

import calibrate
import compare
from adapters import live_metrics as m, summaries
from adapters.baselines import GROUP
from adapters.live_metrics import check
from change_journal import run_id
from collect import count, digest, fields, require

GAUGES = 'rss_bytes queue fd disk_free_bytes'
BUSINESS = 'requests responses correct errors timeouts delivered_bytes'
PHASES = ('aa', 'ab')


def _latency(row, co, excluded):
    # Exact microsecond frequencies, not a mean of interval percentiles.
    check(row['latency_basis'] == ('co_corrected' if co else 'observed'), 'latency_basis')
    histogram = row['latency_us']
    require(isinstance(histogram, list))
    total = row['responses'] + count(row['co_added'])
    require(co or not row['co_added'])
    previous, seen, p99 = -1, 0, None
    for bucket in histogram:
        summaries.counters(bucket, 'us n')
        require(bucket['us'] > previous and bucket['n'] > 0)
        previous = bucket['us']
        seen += bucket['n']
        if p99 is None and seen * 100 >= 99 * total:
            p99 = previous
    if not row['responses'] or seen != total:
        excluded.add('latency_denominator')
        return None
    return p99


def _role(role, samples, start, end, budget, hard, excluded):
    require(isinstance(samples, list))
    broken = set()
    previous = None
    for sample in samples:
        fields(sample, 'ms segment instance totals gauges')
        summaries.checksum(sample['instance'])
        summaries.counters(sample['totals'], m.COUNTERS)
        gauges = sample['gauges']
        summaries.counters(gauges, GAUGES)
        if not gauges['rss_bytes']:
            broken.add('missing_rss')
        for key in ('rss_bytes', 'queue', 'fd'):
            if gauges[key] > budget[key]:
                hard.add(role + ':' + key)
        if gauges['disk_free_bytes'] < budget['disk_free_bytes_min']:
            hard.add(role + ':disk_free_bytes')
        if count(sample['segment']):
            broken.add('segment')
        ms = count(sample['ms'])
        if previous is None:
            if ms != start:
                broken.add('baseline')
        else:
            if previous['ms'] >= end or ms != min(previous['ms'] + 30000, end):
                broken.add('sample_gap')
            if sample['instance'] != previous['instance']:
                broken.add('restart')
            try:
                step = m.delta(previous['totals'], sample['totals'])
            except ValueError:
                broken.add('reset')
            else:
                if not broken:
                    try:
                        m.reconcile(step)
                    except ValueError as exc:
                        hard.add(role + ':' + str(exc))
                    if not step['correct'] and step['delivered_bytes']:
                        hard.add(role + ':unverified_bytes')
                    step['io_bytes'] = step['read_bytes'] + step['write_bytes']
                    for key in ('cpu_us', 'io_bytes', 'alloc_bytes'):
                        if step[key] > budget[key + '_per_interval']:
                            hard.add(role + ':' + key)
        previous = sample
    if len(samples) < 2 or samples[-1]['ms'] != end:
        broken.add('incomplete')
    if broken:
        excluded.update(role + ':' + reason for reason in broken)
        return None
    totals = m.delta(samples[0]['totals'], samples[-1]['totals'])
    try:
        ratios = m.resources(totals)
    except ValueError as exc:
        hard.add(role + ':' + str(exc))
        ratios = None  # never divide by unverified deliveries
    rss = [s['gauges']['rss_bytes'] for s in samples]
    return dict(instance=samples[0]['instance'], totals=totals, ratios=ratios,
                rss_median_bytes=median(rss), rss_peak_bytes=max(rss),
                queue_peak=max(s['gauges']['queue'] for s in samples),
                fd_peak=max(s['gauges']['fd'] for s in samples),
                disk_free_min_bytes=min(s['gauges']['disk_free_bytes'] for s in samples))


def _business(scope, cell, spec, row, hard):
    sop, key = scope.split('/')
    n = int(sop)
    for name in compare.HARD:
        if count(row[name]):
            hard.add(name)
    for name in BUSINESS.split():
        count(row[name])
    try:
        m.reconcile(row)
    except ValueError as exc:
        hard.add(str(exc))
    if count(row['origin_delta']) != cell['expected_origin']:
        hard.add('origin_delta')
    if n == 6 and (row['requests'] != 64 or row['correct'] != 64 or count(row['cold_keys']) != 1):
        hard.add('cold_batch')
    if n != 6:
        require(row['cold_keys'] is None)
    detail = row['details']
    if n == 1:
        summaries.counters(detail, 'bytes_sent')
        if detail['bytes_sent'] != row['delivered_bytes']:
            hard.add('link_bytes')
        detail = None
    if n == 3:
        _, kind, profile = key.split(':')
        fields(detail, 'negotiated full_handshakes object')
        if detail['negotiated'] != GROUP[profile]:
            hard.add('negotiation')
        if kind in ('handshake', 'reuse'):
            if count(detail['full_handshakes']) != (row['responses'] if kind == 'handshake' else 0):
                hard.add('handshakes')
        else:
            require(detail['full_handshakes'] is None)
        key, detail = kind, detail['object']
    if n == 9:
        fields(detail, 'policy rate_limited answers')
        if detail['policy'] != 'default' or count(detail['rate_limited']):
            hard.add('dns_policy_or_limit')
        detail = detail['answers']
    code = ('NOERROR' if n == 9 else '206' if key == 'range' else
            'verified' if cell['unit'] in ('bit/s', 'conn/s') else '200')
    fields(row['codes'], code + ' unexpected')
    if count(row['codes'][code]) != row['responses'] or count(row['codes']['unexpected']):
        hard.add('response_codes')
    if n in (5, 7, 8):
        # Existing adapters own the SOP-specific event and cache counts.
        projection = dict(row, key=key, metrics=detail, warmup_ms=cell['warmup_ms'], window_ms=cell['window_ms'])
        if n == 5 and not row['responses']:
            return {}
        try:
            _, _, failed, extra = summaries.CHECKS[n](projection, {})
        except ValueError:
            hard.add('details_mismatch')
            return {}
        if failed or n == 5 and detail['bytes'] != row['delivered_bytes']:
            hard.add('business_mismatch')
        if scope == '7/cold' and extra['logical_bytes'] != row['delivered_bytes']:
            hard.add('object_bytes')
        return extra
    try:
        m.verify_details(spec, key, row, detail)
    except ValueError:
        hard.add('details_mismatch')
        return {}
    if key in m.GROUPS['large'] and detail['bytes'] != row['delivered_bytes']:
        hard.add('object_bytes')
    return {}


def _verify_sop7_physical_io(scope, phys):
    fields(phys, 'device block_device_read_sectors block_device_write_sectors sector_bytes '
                 'page_cache_excluded exclusion_method')
    require(isinstance(phys['device'], str) and bool(phys['device']) and '/' not in phys['device'])
    read_sec = count(phys['block_device_read_sectors'])
    write_sec = count(phys['block_device_write_sectors'])
    sec_bytes = count(phys['sector_bytes'])
    require(sec_bytes > 0)
    if scope == '7/cold':
        require(read_sec > 0)
    else:
        require(read_sec + write_sec > 0)
    require(phys['page_cache_excluded'] is True)
    require(phys['exclusion_method'] in ('direct_io', 'drop_caches_plus_reopen', 'o_direct'))
    return dict(
        device=phys['device'],
        physical_read_bytes=read_sec * sec_bytes,
        physical_write_bytes=write_sec * sec_bytes,
        page_cache_excluded=True,
        exclusion_method=phys['exclusion_method'],
    )


def _round(row, plan, cell, spec, target, previous_end):
    keys = ('run_id phase side candidate version_sha256 cell_sha256 input_sha256 service unit '
            'protocol cache concurrency warmup_start_ms start_ms end_ms roles client307_saturated_ms contention_ms '
            'latency_basis latency_us co_added origin_delta cold_keys codes details ' + BUSINESS)
    base_keys = set(keys.split()) | set(compare.HARD)
    opt_keys = {'forward_execution_proof', 'sop7_physical_io'}
    require(isinstance(row, dict) and base_keys <= set(row) <= base_keys | opt_keys)
    scope = plan['scope']
    if row['candidate'] == 'B' and scope.startswith('8/') and (
            spec['source'] == 'frozen' or 'forward_execution_proof' in row):
        require('forward_execution_proof' in row)
        m.verify_candidate_forward_proof(row['forward_execution_proof'])
    elif 'forward_execution_proof' in row:
        require(row['forward_execution_proof'] is None)
    check(row['cell_sha256'] == digest(cell) and row['input_sha256'] == cell['input_sha256']
          and count(row['concurrency']) == cell['concurrency'] and row['service'] == plan['service']
          and all(row[k] == cell[k] for k in ('protocol', 'cache', 'unit')), 'round_cell')
    start, end = count(row['start_ms']), count(row['end_ms'])
    warmup = count(row['warmup_start_ms'])
    check(previous_end <= warmup < start < end, 'round_overlap')
    hard, excluded = set(), set()
    if start - warmup != cell['warmup_ms'] or end - start != cell['window_ms']:
        excluded.add('window')
    for key in ('client307_saturated_ms', 'contention_ms'):
        if count(row[key]):
            excluded.add(key)
    extra = _business(scope, cell, spec, row, hard)
    sop7_blocked = False
    if scope in ('7/eviction', '7/cold'):
        phys = row.get('sop7_physical_io')
        if phys is not None:
            try:
                extra.update(_verify_sop7_physical_io(scope, phys))
            except ValueError:
                hard.add('sop7_physical_io_invalid')
        elif spec['source'] == 'frozen' or spec.get('sop7_physical_io_required'):
            sop7_blocked = True
    p99 = _latency(row, scope == '2/steady-co', excluded)
    if p99 is not None and p99 > m.p99_budget(spec, scope=scope, key=scope, service=plan['service']):
        hard.add('p99_budget')
    expected_roles = set(cell['roles']) | {'client'}
    require_split = bool(spec.get('edge303_split')) and 'edge303' in expected_roles
    if 'edge303' in expected_roles:
        if require_split or 'edge303_front' in row['roles'] or 'edge303_worker' in row['roles']:
            expected_roles |= set(m.SPLIT_303_ROLES)
    fields(row['roles'], ' '.join(sorted(expected_roles)))
    roles = {role: _role(role, samples, start, end, m.role_budget(spec, role), hard, excluded)
             for role, samples in row['roles'].items()}
    if 'edge303_front' in roles or 'edge303_worker' in roles:
        if roles.get('edge303') and roles.get('edge303_front') and roles.get('edge303_worker'):
            try:
                m.verify_edge303_split(roles, require_split=require_split)
            except ValueError:
                hard.add('edge303:double_counting')
    for role in ('client', plan['service']):
        if roles[role] and any(roles[role]['totals'][k] != row[k] for k in BUSINESS.split()):
            hard.add(role + ':denominator')
    for role in ('edge303', 'edge304', 'dns'):
        if role != plan['service'] and roles.get(role) and roles[role]['totals']['requests']:
            hard.add(role + ':unexpected_traffic')
    if roles.get('origin') and roles['origin']['totals']['requests'] != row['origin_delta']:
        hard.add('origin:denominator')
    sources = [roles[k] for k in ('edge303', 'edge304', 'shield') if k in roles]
    if roles.get('origin') and all(sources):
        if sum(s['totals']['origin_bytes'] for s in sources) != roles['origin']['totals']['delivered_bytes']:
            hard.add('origin:bytes')
    if scope == '6/direct' and roles.get('shield') and roles['shield']['totals']['requests']:
        hard.add('shield:unexpected_traffic')
    if scope == '6/shield' and roles.get('shield') and roles['shield']['totals']['correct'] != 64:
        hard.add('shield:denominator')
    ms = end - start
    sent, done = row['requests'], row['correct']
    if cell['unit'] == 'bit/s':
        sent, done = row['details']['bytes_sent'] * 8, row['delivered_bytes'] * 8
    if sent * 1000 > cell['ceiling'] * ms:
        excluded.add('ceiling')
    if target and abs(sent * 1000 - target * ms) * 100 > 2 * target * ms:
        excluded.add('load_drift')
    if not row['requests'] or not done:
        excluded.add('missing_denominator')
    label = {'peak': 'throughput', 'steady': 'completion_rate', 'fixed64': 'batch_rate'}[plan['mode']]
    out = dict(run_id=row['run_id'], candidate=row['candidate'], version_sha256=row['version_sha256'],
               warmup_start_ms=warmup, start_ms=start, end_ms=end, roles=roles,
               counts={k: row[k] for k in (BUSINESS + ' origin_delta').split()},
               sent_rate=sent * 1000 / ms, p99_us=p99, completed_units=done, details=extra,
               completion_fraction=row['correct'] / row['requests'] if row['requests'] else None,
               hard_failures=sorted(hard), excluded=sorted(excluded), **{label: done * 1000 / ms})
    if sop7_blocked:
        out['sop7_blocked'] = True
    return out


def _pairs(plan, rows, cell, spec, locks, target, calibration_run):
    require(isinstance(rows, list))
    used = {calibration_run}
    end = index = 0
    for phase in PHASES:
        schedule = plan[phase]
        require(isinstance(schedule, list))
        for i, ids in enumerate(schedule):
            fields(ids, 'A B')
            order = ('AB', 'BA')[i % 2]
            results, changes = {}, {}
            excluded, hard = set(), set()
            for side in order:
                run = run_id(ids[side])
                check(run not in used, 'duplicate_run')
                used.add(run)
                if index == len(rows) or rows[index]['run_id'] != run:
                    excluded.add('missing_round')
                    results[side] = None
                    continue
                row = rows[index]
                index += 1
                candidate = 'A' if phase == 'aa' else side
                check(row['phase'] == phase and row['side'] == side and row['candidate'] == candidate
                      and row['version_sha256'] == locks[candidate], 'round_identity')
                result = _round(row, plan, cell, spec, target, end)
                end = result['end_ms']
                results[side] = result
                hard.update(result['hard_failures'])
                excluded.update(result['excluded'])
            if not excluded and not hard:
                for key in compare.LIMITS:
                    if key == 'throughput' and plan['mode'] == 'fixed64':
                        continue
                    # Equal frozen durations cancel; integer differences preserve exact boundaries.
                    field = 'completed_units' if key == 'throughput' else key
                    x, y = (results[side][field] for side in 'AB')
                    changes[key] = dict(kind='relative' if x else 'absolute',
                                        value=(y - x) / x if x else y - x)
            yield dict(phase=phase, order=order, runs=ids, a=results['A'], b=results['B'],
                       changes=changes, excluded=sorted(excluded | hard), hard_failures=sorted(hard))
    check(index == len(rows), 'unexpected_round_or_order')


def replay(raw, inputs, a, b, calibration_plan_raw, calibration_evidence_raw,
           plan_raw, evidence_raw, *, plan_sha256, evidence_sha256):
    """Caller pins registration and the complete ordered series independently."""
    plan = calibrate.read_pinned(plan_raw, plan_sha256, 'plan_digest')
    fields(plan, calibrate.BINDING + ' version source scope service factor mode aa ab '
           'calibration_plan_sha256 calibration_evidence_sha256')
    require(count(plan['version']) == 1 and plan['factor'] in ('implementation', 'policy'))
    doc = calibrate.read_pinned(evidence_raw, evidence_sha256, 'evidence_digest')
    fields(doc, 'version plan_sha256 rounds')
    check(count(doc['version']) == 1 and doc['plan_sha256'] == plan_sha256, 'registration')
    spec = m.frozen(raw, plan['freeze_sha256'])
    check(spec['source'] == plan['source'], 'source')
    grid = m.matrix(spec, inputs)
    check(digest(grid) == plan['matrix_sha256'], 'matrix_digest')
    scope = plan['scope']
    require(scope in grid['cells'])
    cell = grid['cells'][scope]
    service, mode = plan['service'], plan['mode']
    require(service in cell['roles'] and service in (('dns',) if scope.startswith('9/') else ('edge303', 'edge304')))
    require(cell['expected_origin'] is not None)
    require(not cell['expected_origin'] or 'origin' in cell['roles'])
    require(scope != '6/shield' or 'shield' in cell['roles'])
    require(mode in ('peak', 'steady', 'fixed64') and (mode == 'fixed64') == scope.startswith('6/'))
    require(scope != '2/peak' or mode == 'peak')
    require(scope != '2/steady-co' or mode == 'steady')
    cal = calibrate.replay(raw, inputs, a, b, calibration_plan_raw, calibration_evidence_raw,
                           plan_sha256=plan['calibration_plan_sha256'],
                           evidence_sha256=plan['calibration_evidence_sha256'])
    check(all(cal['record'][k] == plan[k] for k in calibrate.BINDING.split()), 'calibration_binding')
    target = cal['cells'][scope]['rate'] if mode == 'steady' else None
    locks = dict(A=digest(a), B=digest(b))
    pairs = list(_pairs(plan, doc['rounds'], cell, spec, locks, target, cal['run_id']))
    hard = sorted({reason for pair in pairs for reason in pair['hard_failures']})
    valid = {phase: sum(p['phase'] == phase and not p['excluded'] for p in pairs) for phase in PHASES}
    stats = {'p99_us': compare.summarize(pairs, 'p99_us')}
    if mode != 'fixed64':
        stats['throughput'] = compare.summarize(pairs, 'throughput')
    if mode == 'steady':
        stats['completion_rate'] = stats.pop('throughput')
        for pair in pairs:
            if 'throughput' in pair['changes']:
                pair['changes']['completion_rate'] = pair['changes'].pop('throughput')
    # Only observed invalid conditions can be excluded without losing evidence.
    invalid = {'client307_saturated_ms', 'contention_ms', 'load_drift', 'ceiling'}
    missing = any(set(p['excluded']) - invalid for p in pairs)
    sop7_blocked = any(
        (p['a'] and p['a'].get('sop7_blocked')) or (p['b'] and p['b'].get('sop7_blocked'))
        for p in pairs
    )
    statuses = {v['status'] for v in stats.values()}
    if hard:
        status = 'failed'
    elif sop7_blocked:
        status = 'blocked'
    elif missing or any('aa_noise' in v['reasons'] for v in stats.values()):
        status = 'uncertain'
    elif 'failed' in statuses:
        status = 'failed'
    else:
        status = 'uncertain' if 'uncertain' in statuses else 'passed'
    if mode == 'fixed64':
        stats['throughput'] = dict(status='not_evaluated', reasons=['fixed_count_and_window'])
    for metric in stats.values():
        metric.pop('improved', None)  # no benefit claim from a single offline cell
    return dict(offline_status=status, measurement='blocked', release_lock=False,
                source=plan['source'], scope=scope, service=service, cell=cell, factor=plan['factor'],
                mode=mode, target=target, capacity_evaluated=mode == 'peak',
                plan_sha256=plan_sha256, evidence_sha256=evidence_sha256,
                calibration_sha256=cal['calibration_sha256'], pair_sha256=plan['pair_sha256'],
                matrix_sha256=plan['matrix_sha256'], freeze_sha256=plan['freeze_sha256'],
                comparison=grid['comparison'], valid_pairs=valid, hard_failures=hard,
                pairs=pairs, metrics=stats)
