"""E13 deterministic virtual clock; no I/O beyond the fixture CLI."""
from collect import cli, count, fields, require

FAULTS = ('component_down', 'snapshot_unreadable', 'origin_timeout', 'disk_exhausted')
CHECKS = ('revision', 'cache', 'certificate', 'dns')


def exceeded(sample, budget):
    return sorted(key for key in budget if sample[key] > budget[key])


def simulate(doc, manifest):
    fields(doc, 'version mode stable_req_s load_pct duration_s interval_s budget baseline end unexpected_failures faults')
    require(doc['mode'] == 'simulation' and count(doc['version']) == 1)
    require(tuple(count(doc[k]) for k in ('load_pct', 'duration_s', 'interval_s')) == (60, 7200, 30))
    rate = count(doc['stable_req_s']) * 60 / 100
    require(rate > 0)
    start, end, budget = (doc[k] for k in ('baseline', 'end', 'budget'))
    for sample in (start, end, budget):
        fields(sample, 'rss_bytes disk_bytes queue cpu_pct')
        for value in sample.values():
            count(value)
        require(sample['rss_bytes'] and sample['cpu_pct'] <= 100)
    errors = count(doc['unexpected_failures'])
    samples = []
    violations = set()
    # Interpolate the registered warm/end levels over equal-load virtual intervals.
    steps = doc['duration_s'] // doc['interval_s']
    for i in range(steps):
        levels = {k: start[k] + (end[k] - start[k]) * i // (steps - 1) for k in budget}
        violations.update(exceeded(levels, budget))
        samples.append(dict(at_s=(i + 1) * doc['interval_s'], req_s=rate,
                            errors=errors if i == steps - 1 else 0, **levels))
    growth = end['rss_bytes'] - start['rss_bytes']
    review = growth * 10 > start['rss_bytes']
    events = []
    now = doc['duration_s']
    faults = doc['faults']
    require(isinstance(faults, list) and len(faults) == len(FAULTS))
    for name, fault in zip(FAULTS, faults):
        fields(fault, 'kind duration_s recovery_s lost_revisions residual')
        require(name == fault['kind'] and count(fault['duration_s']) > 0)
        residual = fault['residual']
        require(isinstance(residual, list) and all(k in (*CHECKS, *budget) for k in residual)
                and len(set(residual)) == len(residual))
        lost = count(fault['lost_revisions'])
        # Each fault runs against a fresh copy. No real files, clocks or network.
        during = dict(end)
        unavailable = {'component_down': ['revision', 'dns'], 'snapshot_unreadable': ['revision', 'certificate'],
                       'origin_timeout': ['cache'], 'disk_exhausted': ['cache', 'revision']}[name]
        if name == 'disk_exhausted':
            during['disk_bytes'] = budget['disk_bytes'] + 1
        else:
            during['queue'] = budget['queue'] + 1
        recovered = dict(end)
        for k in residual:
            if k in budget:
                recovered[k] = budget[k] + 1
        checks = {k: k not in residual and not (k == 'revision' and lost) for k in CHECKS}
        over = exceeded(recovered, budget)
        isolated = bool(over or not all(checks.values()))
        restore = now + fault['duration_s']
        finish = restore + count(fault['recovery_s'])
        events.append(dict(kind=name, interruption_s=[now, restore], recovery_s=finish - restore,
                           unavailable=unavailable, during=during, after=recovered, over_budget=over,
                           checks=checks, lost_revisions=lost, isolated=isolated))
        now = finish
        if isolated:
            break
    failed = bool(errors or violations or events[-1]['isolated'])
    return dict(mode='simulation', measurement='blocked', release_lock=False, target_req_s=rate,
                samples=samples, events=events, over_budget=sorted(violations), rss_review=review,
                rss_growth_pct=100 * growth / start['rss_bytes'], unexpected_failures=errors,
                status='failed' if failed else 'review' if review else 'simulated')


if __name__ == '__main__':
    raise SystemExit(cli(simulate))
