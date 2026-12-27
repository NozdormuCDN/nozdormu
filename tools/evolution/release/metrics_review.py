"""Cross-check G5 statistics, independently of build/CI evidence. Never attest measurements."""
import json
from pathlib import Path

from collect import count, digest, fields, require
from runner import unique_object
from release import build_pair as bp, verify_evidence as evidence
from release.raw_review import RAW_ERRORS


def _original(root, name, pin):
    raw = evidence.checked(root, name, bp._pin(pin))
    require((root / name).stat().st_nlink == 1)
    return raw


def _decode(raw):
    return json.loads(raw, object_pairs_hook=unique_object)


def _matrix(root, pins, common, cal, runs):
    import performance_matrix

    registration_pin, seal_pin = pins
    registration = _original(root, 'registration.json', registration_pin)
    seal = _original(root, 'seal.json', seal_pin)
    reg, sealed = _decode(registration), _decode(seal)
    require(reg['run_id'] == runs['G5.3'] and reg['calibration_plan_sha256'] == cal['plan_sha256']
            and reg['calibration_evidence_sha256'] == cal['record']['evidence_sha256'])
    plans, observations = {}, {}
    reserved = set(runs.values())
    # Both series use the same observer's monotonic milliseconds, including warmup.
    calibration_evidence = common[-1]
    end = _decode(calibration_evidence)['rounds'][-1]['windows'][-1]['end_ms']
    for scope in cal['cells']:
        # Only replay-derived matrix names, never file names supplied by a seal.
        plans[scope] = _original(root, f'cells/{scope}/plan.json', reg['plans'][scope])
        observations[scope] = _original(root, f'cells/{scope}/evidence.json', sealed['evidence'][scope])
        plan = _decode(plans[scope])
        for phase in ('aa', 'ab'):
            require(all(reserved.isdisjoint(pair.values()) for pair in plan[phase]))
        require(all(count(row['warmup_start_ms']) >= end for row in _decode(observations[scope])['rounds']))
    matrix = performance_matrix.replay(*common, registration, seal, plans, observations,
                                       registration_sha256=registration_pin, seal_sha256=seal_pin)
    require(matrix['calibration_sha256'] == cal['calibration_sha256'])
    return matrix


def _compare(gates, matrix):
    cells = matrix['cells']
    scopes = [cell['scope'] for cell in cells if cell['capacity_evaluated']]
    expected = dict(noninferiority=matrix['required_cells'], business=matrix['observed_rounds'])
    for n in range(1, 10):
        expected[f'sop{n}'] = sum(cell['scope'].startswith(f'{n}/') for cell in cells)
    mismatches = [name for name, n in expected.items() if gates[name]['listed'] != n]
    replay_pin = digest(matrix)
    for name in ('noninferiority', 'business'):
        if gates[name].get('replay_sha256') != replay_pin:
            mismatches.append(name + ':replay')
    if gates['noninferiority'].get('capacity_scopes') != scopes:
        mismatches.append('noninferiority:capacity')
    return mismatches


def review(sidecar, *, a, b, freeze, gates, calibration_pins, matrix_pins):
    report = dict(status='blocked', calibration='blocked_missing', matrix='blocked_missing',
                  blockers=['measurement_unverified', 'origin_unverified', 'sop_and_device_unverified'])
    if not calibration_pins:
        report['blockers'].append('missing_external_calibration_pins')
    if not matrix_pins:
        report['blockers'].append('missing_external_matrix_pins')
    if not calibration_pins:
        return report
    try:
        import calibrate

        require(isinstance(sidecar, Path))
        root = sidecar / 'metrics'
        bp._absolute(root)
        binding = freeze['metrics']
        fields(binding, 'mixed_sha256 inputs_sha256 matrix_sha256')
        plan_pin, evidence_pin = calibration_pins
        mixed = _original(root, 'mixed.json', binding['mixed_sha256'])
        inputs = _decode(_original(root, 'inputs.json', binding['inputs_sha256']))
        plan = _original(root, 'calibration-plan.json', plan_pin)
        rounds = _original(root, 'calibration-evidence.json', evidence_pin)
        common = (mixed, inputs, a, b, plan, rounds)
        cal = calibrate.replay(*common, plan_sha256=plan_pin, evidence_sha256=evidence_pin)
        runs = freeze['runs']
        require(cal['run_id'] == runs['G5.2'] and cal['record']['matrix_sha256'] == binding['matrix_sha256'])
        require(cal['record']['pair_sha256'] == freeze['pair_sha256'])
        report.update(source=cal['source'], calibration_replay=cal)
        if cal['source'] == 'fixture':
            report['blockers'].append('fixture_only')
        gate = gates['G5.2']['calibration']
        if gate['listed'] != len(cal['cells']) + 1 or gate.get('replay_sha256') != digest(cal):
            report['calibration'] = 'blocked_summary_mismatch'
        else:
            report['calibration'] = 'blocked_origin_unverified'
    except RAW_ERRORS:
        report['calibration'] = 'blocked_missing_or_inconsistent_originals'
        return report
    if not matrix_pins:
        return report
    try:
        matrix = _matrix(root, matrix_pins, common, cal, runs)
        report['matrix_replay'] = matrix
        mismatches = _compare(gates['G5.3'], matrix)
        if matrix['offline_status'] != 'passed':
            report['blockers'].append('matrix_' + matrix['offline_status'])
            mismatches.append('noninferiority:verdict')
        if any(cell['hard_failures'] for cell in matrix['cells']):
            mismatches.append('business:hard_failures')
        report['mismatches'] = mismatches
        report['matrix'] = 'blocked_summary_mismatch' if mismatches else 'blocked_origin_unverified'
    except RAW_ERRORS:
        report['matrix'] = 'blocked_missing_or_inconsistent_originals'
    return report
