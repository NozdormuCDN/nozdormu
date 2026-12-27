"""G5.3 offline matrix replay. Both index pins must come from outside the bundle."""
import calibrate
import performance
from adapters import live_metrics as m
from adapters.live_metrics import check
from change_journal import run_id
from collect import count, digest, fields, sha256
from release.verify_evidence import verify_pair


def _summary(result, used, intervals):
    totals = dict.fromkeys(performance.PHASES, 0)
    excluded = []
    for pair in result['pairs']:
        phase = pair['phase']
        totals[phase] += 1
        # Reserve even missing/invalid slots; an omission cannot free a run ID.
        for side in pair['order']:
            run = pair['runs'][side]
            check(run not in used, 'duplicate_run')
            used.add(run)
            row = pair[side.lower()]
            if row is not None:
                intervals.append((row['warmup_start_ms'], row['end_ms']))
        if pair['excluded']:
            excluded.append(dict(phase=phase, number=totals[phase], runs=pair['runs'],
                                 reasons=pair['excluded'], hard_failures=pair['hard_failures']))
    reasons = [f'{key}:{reason}' for key, metric in result['metrics'].items()
               if metric['status'] in ('uncertain', 'failed') for reason in metric['reasons']]
    keys = ('scope service mode target capacity_evaluated plan_sha256 evidence_sha256 '
            'offline_status valid_pairs hard_failures metrics')
    return dict(unit=result['cell']['unit'], total_pairs=totals, excluded=excluded, metric_reasons=reasons,
                **{k: result[k] for k in keys.split()})


def replay(raw, inputs, a, b, calibration_plan_raw, calibration_evidence_raw,
           registration_raw, seal_raw, plans, evidence, *, registration_sha256, seal_sha256):
    """plans and evidence map each exact matrix scope to original JSON bytes."""
    reg = calibrate.read_pinned(registration_raw, registration_sha256, 'registration_digest')
    seal = calibrate.read_pinned(seal_raw, seal_sha256, 'seal_digest')
    fields(reg, calibrate.BINDING + ' version run_id factor calibration_plan_sha256 '
           'calibration_evidence_sha256 plans')
    fields(seal, 'version run_id registration_sha256 evidence')
    run = run_id(reg['run_id'])
    check(count(reg['version']) == count(seal['version']) == 1 and seal['run_id'] == run
          and seal['registration_sha256'] == registration_sha256, 'registration')
    spec = m.frozen(raw, reg['freeze_sha256'])
    grid = m.matrix(spec, inputs)
    check(digest(grid) == reg['matrix_sha256'], 'matrix_digest')
    check(verify_pair(a, b) == reg['pair_sha256'], 'pair_digest')
    scopes = sorted(grid['cells'])
    for mapping in (reg['plans'], seal['evidence'], plans, evidence):
        check(isinstance(mapping, dict) and set(mapping) == set(scopes), 'matrix_coverage')
    cal = calibrate.read_pinned(calibration_plan_raw, reg['calibration_plan_sha256'], 'calibration_plan_digest')
    check(sha256(calibration_evidence_raw) == reg['calibration_evidence_sha256'], 'calibration_evidence_digest')
    check(run != run_id(cal['run_id']), 'duplicate_run')
    used = {run, cal['run_id']}
    cells, intervals, calibrations = [], [], set()
    for scope in scopes:
        # replay validates both calibration pins against the same original bytes,
        # including the pair, frozen matrix, selected rates and B verification.
        result = performance.replay(raw, inputs, a, b, calibration_plan_raw, calibration_evidence_raw,
                                    plans[scope], evidence[scope], plan_sha256=reg['plans'][scope],
                                    evidence_sha256=seal['evidence'][scope])
        check(result['scope'] == scope and result['factor'] == reg['factor'], 'cell_binding')
        calibrations.add(result['calibration_sha256'])
        cells.append(_summary(result, used, intervals))
    check(len(calibrations) == 1, 'calibration_binding')
    intervals.sort()
    check(all(x[1] <= y[0] for x, y in zip(intervals, intervals[1:])), 'round_overlap')
    failed = [c['scope'] for c in cells if c['offline_status'] == 'failed']
    blocked = [c['scope'] for c in cells if c['offline_status'] == 'blocked']
    uncertain = [c['scope'] for c in cells if c['offline_status'] == 'uncertain']
    aa_blockers = [c['scope'] for c in cells if any(reason.startswith('aa_')
                   for metric in c['metrics'].values() for reason in metric['reasons'])]
    if any(c['hard_failures'] for c in cells):
        status = 'failed'
    elif blocked:
        status = 'blocked'
    elif aa_blockers:
        status = 'uncertain'
    elif failed:
        status = 'failed'
    else:
        status = 'uncertain' if uncertain else 'passed'
    out = dict(offline_status=status, measurement='blocked', release_lock=False,
               source=spec['source'], run_id=run, factor=reg['factor'],
               registration_sha256=registration_sha256, seal_sha256=seal_sha256,
               calibration_sha256=calibrations.pop(), comparison=grid['comparison'],
               required_cells=len(scopes), observed_rounds=len(intervals), cells=cells,
               failed=failed, uncertain=uncertain, aa_blockers=aa_blockers,
               **{key: reg[key] for key in calibrate.BINDING.split()})
    if blocked:
        out['blocked'] = blocked
    return out
