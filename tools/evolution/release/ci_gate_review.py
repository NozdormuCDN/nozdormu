"""Compare G3.3 declarations to pinned v1 runs. No cross-cell or frozen gate total."""
from release.ci_inventory import STATES
from release.raw_review import SIDES


# Only these commands have comparable individual v1 records. None proves an xtask run.
CI_CHECKS = {'fmt': 'fmt', 'clippy_all_targets_all_features': 'clippy', 'doc': 'doc', 'policy': 'policy'}
NO_EXECUTION = {'tests': 'selected_exact_runs_only', 'doctest': 'listing_only',
                'external_deny': 'availability_probe_only', 'xtask_ci': 'no_total_command_receipt'}


def _compare_cells(claim, run, receipt):
    issues = []
    if not isinstance(claim, dict) or set(claim) != {'run_id', 'index_sha256', 'cells'}:
        return ['invalid_side_declaration']
    for key in ('run_id', 'index_sha256'):
        if claim[key] != run[key]:
            issues.append(key + '_mismatch')
    cells = claim['cells']
    if not isinstance(cells, dict):
        return [*issues, 'invalid_cells_declaration']
    if cells.keys() - receipt.keys():
        issues.append('unexpected_feature_cell')
    for variant, expected in receipt.items():
        if variant not in cells:
            issues.append(variant + ':missing_cell')
            continue
        row = cells[variant]
        if not isinstance(row, dict) or row.keys() != expected.keys():
            issues.append(variant + ':invalid_cell_fields')
            continue
        for key, value in expected.items():
            if key == 'targets' and isinstance(row[key], dict):
                if row[key].keys() != value.keys():
                    issues.append(variant + ':target_set_mismatch')
                for target in sorted(value.keys() & row[key].keys()):
                    if row[key][target] != value[target]:
                        issues.append(f'{variant}:{target}:outcomes_mismatch')
            elif type(row[key]) is not type(value) or row[key] != value:
                issues.append(f'{variant}:{key}_mismatch')
    return issues


def reconcile(gates, raw, *, authorized_gates=None, limited_auth_pin=None):
    result = {}
    for name, gate in gates.items():
        kind, _, repo = name.partition('_')
        if kind not in ('ci', 'workspace'):
            continue
        if (authorized_gates is not None and name in authorized_gates
                and gate.get('status') == 'blocked' and gate.get('authorized_limited') is True
                and gate.get('authorization_sha256') == limited_auth_pin):
            result[name] = dict(
                status='blocked',
                authorized_limited=True,
                authorization_sha256=limited_auth_pin,
                totals='authorized_limited_blocked',
                declared={k: gate[k] for k in ('listed', 'passed', 'failed', 'skipped', 'unknown', 'exit')},
                sides={},
            )
            continue
        sides = {}
        declaration = gate.get('ordinary_cells')
        item = result[name] = dict(status='blocked', totals='unverifiable_unit_unspecified',
                                  declared={k: gate[k] for k in ('listed', 'passed', 'failed', 'skipped', 'unknown', 'exit')},
                                  sides=sides)
        allowed = item['declared'].keys() | {'ordinary_cells'}
        if kind == 'ci':
            allowed.add('steps')
        if gate.keys() - allowed:
            item['gate_fields'] = 'unexpected_unverified_fields'
        if isinstance(declaration, dict) and declaration.keys() - set(SIDES):
            item['declaration_error'] = 'unexpected_side'
        for side in SIDES:
            d = sides[side] = dict(declaration_issues=[])
            issues = d['declaration_issues']
            if 'ordinary_cells' not in gate:
                issues.append('missing_itemized_declaration')
            elif not isinstance(declaration, dict):
                issues.append('invalid_itemized_declaration')
            elif side not in declaration:
                issues.append('missing_declared_side')
            run = raw.get('ci', {}).get(side)
            if run is None:
                d['originals'] = raw.get('ci_errors', {}).get(side, 'no_bound_ci_receipt')
                d['ordinary_all_green'] = 'unverifiable_without_receipt'
                if not issues:
                    issues.append('not_compared_without_receipt')
                continue
            d.update(originals='prefreeze_replay_only', run_id=run['run_id'], index_sha256=run['index_sha256'])
            receipt = run['repositories'][repo]
            if not issues:
                issues.extend(_compare_cells(declaration[side], run, receipt['ordinary_cells']))
            # Facts about this replay, not a judgement that every prefreeze item is mandatory.
            d['ordinary_nonpasses'] = {
                variant: {k: c[k] for k in STATES if k != 'passed' and c[k]}
                for variant, c in receipt['cells'].items() if c['listed'] != c['passed']}
            d['ordinary_all_green'] = ('contradicted_for_replayed_ordinary_cells' if d['ordinary_nonpasses']
                                       else 'ordinary_cells_only_not_frozen_gate')
            d['doctests_not_run'] = {v: c['doctests_not_run'] for v, c in receipt['cells'].items()}
            if kind == 'ci':
                steps = d['steps'] = {}
                for step, key in CI_CHECKS.items():
                    rc = receipt['steps'][key]
                    reason = ('recorded_step_timeout' if rc is None else 'recorded_step_exit_mismatch'
                              if rc != gate['steps'][step] else 'standalone_command_only')
                    steps[step] = dict(declared_exit=gate['steps'][step], recorded_exit=rc, reason=reason)
                for step, why in NO_EXECUTION.items():
                    steps[step] = dict(declared_exit=gate['steps'][step], recorded_exit=None, reason=why)
                steps['external_deny']['availability_exit'] = receipt['steps']['deny_available']
    return result
