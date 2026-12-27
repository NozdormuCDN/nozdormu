"""Offline G3.2 replay and G3.4 evidence review. index-sha256 must come from outside the bundle."""

import json
from pathlib import Path
import re

from collect import count, digest, fields, read, require
from runner import Parser, REPOSITORIES, encode, sha256, unique_object
from release import ci_inventory as ci

MAIN = REPOSITORIES[:3]
VM_TASKS = ('G4.2', 'G4.3', 'G2.3', 'G5.2', 'G5.3', 'G1.2', 'G1.3')
LOCAL = {'G3.3': ('builds', 'mapping', 'release_features', 'redb', 'pg_live', 'ftw',
                  *('ci_' + r for r in MAIN), *('workspace_' + r for r in REPOSITORIES))}
GATES = {**LOCAL, 'G4.2': ('old_reads_new', 'new_reads_old', 'mixed', 'isolation'),
         'G4.3': ('single_edge_rollback',), 'G2.3': ('h1', 'h2', 'h3'),
         'G5.2': ('calibration',), 'G5.3': ('noninferiority', 'business', 'device',
                                         *(f'sop{i}' for i in range(1, 10))),
         'G1.2': ('soak_2h',), 'G1.3': ('soak_24h',)}


def checksum(value):
    require(isinstance(value, str) and re.fullmatch('[a-f0-9]{64}', value))
    return value


def checked(root, name, expected):
    path = root / name
    require(path.resolve() == path and path.is_relative_to(root) and path.is_file())
    data = path.read_bytes()
    require(sha256(data) == checksum(expected))
    return data


def verify_development(root, index):
    fields(index, 'version task run_id source files')
    require(index['source'] == 'offline-snapshot' and count(index['version']) == 1)
    names = {'inputs.json', 'inventory.json', 'result.json', 'report.md',
             *(f'raw/{repo}.json' for repo in REPOSITORIES)}
    require(set(index['files']) == names)
    for name in sorted(names):
        if not (root / name).exists():
            raise ci.CIReceiptError('missing_ci_original:' + name)
        checked(root, name, index['files'][name])
    inputs = read(root / 'inputs.json')
    require(inputs['run_id'] == index['run_id'] and inputs['release_features'] is None)
    raw = {repo: read(root / f'raw/{repo}.json') for repo in REPOSITORIES}
    inventory, result = ci.summarize(inputs, raw)
    for name, text in [('inventory.json', encode(inventory)), ('result.json', encode(result)),
                       ('report.md', ci.markdown(inventory, result))]:
        require((root / name).read_bytes() == text.encode())
    return result


def verify_pair(a, b):
    require(a != b)
    for lock in (a, b):
        require(set(lock['repositories']) == set(REPOSITORIES))
        for repo in lock['repositories'].values():
            require(repo['clean'] is True and re.fullmatch('[a-f0-9]{40}|[a-f0-9]{64}', repo['head']))
            for key in ('lock_sha256', 'source_sha256', 'manifest_sha256'):
                checksum(repo[key])
    return digest([a, b])


def verify_recovery(row, previous):
    fields(row, 'coordinator generation start_ns stop_ns checks released_ns state holder_exited residuals')
    require(count(row['coordinator']) == 307 and count(row['generation']) > previous[0])
    require(previous[1] < count(row['start_ns']) < count(row['stop_ns']))
    t = row['stop_ns']
    require(isinstance(row['checks'], list) and len(row['checks']) == 2)
    for check in row['checks']:
        fields(check, 'at_ns exit residuals restored_sha256')
        require(t < count(check['at_ns']) and count(check['exit']) == count(check['residuals']) == 0)
        t = check['at_ns']
    require(t < count(row['released_ns']) and row['state'] == 'released')
    require(row['holder_exited'] is True and count(row['residuals']) == 0)
    return row['generation'], row['released_ns']


SOAK_WINDOWS = {'soak_2h': 240, 'soak_24h': 2880}
METRICS_REQUIRED = {
    'calibration': 54,
    'noninferiority': 53,
    'business': 1272,
    'device': 1,
    'sop1': 2,
    'sop2': 2,
    'sop3': 22,
    'sop4': 10,
    'sop5': 1,
    'sop6': 2,
    'sop7': 2,
    'sop8': 5,
    'sop9': 7,
}
DEPENDENCY_BLOCKED_UPSTREAM = {
    'G5.3': ('G5.2',),
    'G1.2': ('G5.2', 'G5.3'),
    'G1.3': ('G5.2', 'G5.3', 'G1.2'),
}
TIMED_FIELDS = 'listed passed failed skipped unknown exit version run_id generation clock '
SWITCH_ERRORS = ('errors misroutes unexpected_closes resets forced_closes timeouts retries '
                 'reconnects fallbacks wrong_bodies')


def verify_soak(name, obs, recovery):
    fields(obs, TIMED_FIELDS + 'measurement sample_ns restoration')
    measurement, restoration = obs['measurement'], obs['restoration']
    for span in (measurement, restoration):
        fields(span, 'start_ns stop_ns')
    start, stop = count(measurement['start_ns']), count(measurement['stop_ns'])
    require(recovery['start_ns'] < start < stop <= recovery['stop_ns']
            <= count(restoration['start_ns']) < count(restoration['stop_ns'])
            < recovery['checks'][0]['at_ns'])
    intervals = SOAK_WINDOWS[name]
    samples = obs['sample_ns']
    require(isinstance(samples, list) and len(samples) == intervals + 1 and obs['listed'] == intervals)
    # Baseline plus exact endpoints on one integer clock, not rounded elapsed seconds.
    for i, sample in enumerate(samples):
        require(count(sample) == start + i * 30_000_000_000)
    require(samples[-1] == stop)


def verify_transfer(name, row, generation, connections):
    fields(row, 'start finish expected_bytes expected_sha256 completed_sha256 retries errors')
    require(count(row['retries']) == count(row['errors']) == 0)
    require(checksum(row['completed_sha256']) == checksum(row['expected_sha256']))
    start, finish = row['start'], row['finish']
    for point in (start, finish):
        fields(point, 'at_ns protocol connection_sha256 stream_sha256 generation shard handshakes bytes')
        require(point['protocol'] == name and count(point['generation']) == generation)
        require(count(point['handshakes']) == 1)
        count(point['shard'])
    connection = checksum(start['connection_sha256'])
    require(connection not in connections and finish['connection_sha256'] == connection)
    connections.add(connection)
    require(finish['stream_sha256'] == checksum(start['stream_sha256']) and finish['shard'] == start['shard'])
    require(count(start['bytes']) < count(finish['bytes']) == count(row['expected_bytes']))
    return count(start['at_ns']), count(finish['at_ns'])


def verify_switches(name, obs, recovery, connections):
    fields(obs, TIMED_FIELDS + 'switches auto_retry auto_reconnect allow_fallback')
    require(all(obs[k] is False for k in ('auto_retry', 'auto_reconnect', 'allow_fallback')))
    trials = obs['switches']
    require(isinstance(trials, list) and len(trials) >= 3)
    total, previous_end, previous_generation = 0, recovery['start_ns'], 0
    for trial in trials:
        fields(trial, 'at_ns old_generation new_generation existing new same_connection_and_stream '
               'new_completed inflight opened ' + SWITCH_ERRORS)
        require(all(count(trial[k]) == 0 for k in SWITCH_ERRORS.split()))
        switch = count(trial['at_ns'])
        old, new = count(trial['old_generation']), count(trial['new_generation'])
        require(0 < old < new and old >= previous_generation)
        previous_generation = new
        last = switch
        for key, denominator, completed, generation in (
                ('inflight', 'existing', 'same_connection_and_stream', old),
                ('opened', 'new', 'new_completed', new)):
            rows = trial[key]
            require(isinstance(rows, list) and len(rows) >= 100)
            require(count(trial[denominator]) == len(rows) == count(trial[completed]))
            for row in rows:
                start, finish = verify_transfer(name, row, generation, connections)
                if key == 'inflight':
                    require(previous_end < start < switch < finish and row['start']['bytes'] > 0)
                else:
                    require(switch < start < finish and row['start']['bytes'] == 0)
                last = max(last, finish)
            total += len(rows)
        previous_end = last
    require(previous_end <= recovery['stop_ns'] and total == obs['listed'])


def verify_gate(name, obs, *, run_id=None, recovery=None, connections=None):
    # A nonempty exit-zero denominator alone never authenticates a task without an adapter.
    require(count(obs['listed']) == count(obs['passed']) > 0)
    for field in ('failed', 'skipped', 'unknown', 'exit'):
        require(count(obs[field]) == 0)
    if name == 'ftw':
        require(obs['listed'] == 4950 and count(obs['files']) == 319 and count(obs['stages']) == 4956)
        require(count(obs['skip_ledger']) == 0)
        for key in ('rules', 'config', 'overrides', 'corpus'):
            checksum(obs[key + '_sha256'])
    elif name == 'pg_live':
        from release.raw_review import PG_VARIANTS, SIDES
        require(obs['listed'] == len(SIDES) * len(PG_VARIANTS))
        fields(obs, 'listed passed failed skipped unknown exit isolated schema_created committed notified')
        require(all(obs[k] is True for k in ('isolated', 'schema_created', 'committed', 'notified')))
    elif name.startswith('ci_'):
        require(set(obs['steps']) == {'fmt', 'clippy_all_targets_all_features', 'tests', 'doctest',
                                     'doc', 'policy', 'external_deny', 'xtask_ci'})
        require(all(count(rc) == 0 for rc in obs['steps'].values()))
    elif name in GATES['G2.3'] or name in SOAK_WINDOWS:
        require(isinstance(run_id, str) and re.fullmatch(r'run-[A-Za-z0-9-]+', run_id))
        verify_recovery(recovery, (0, 0))
        first, second = recovery['checks']
        require(checksum(first['restored_sha256']) == second['restored_sha256'])
        require(count(obs.get('version')) == 1 and obs.get('clock') == 'vm307-monotonic-ns')
        require(obs.get('run_id') == run_id and count(obs.get('generation')) == recovery['generation'])
        if name in SOAK_WINDOWS:
            verify_soak(name, obs, recovery)
        else:
            verify_switches(name, obs, recovery, connections if connections is not None else set())
    elif name in ('calibration', 'noninferiority', 'business'):
        keys = 'listed passed failed skipped unknown exit'
        if 'replay_sha256' in obs:
            checksum(obs['replay_sha256'])
            fields(obs, keys + ' replay_sha256' + (' capacity_scopes' if name == 'noninferiority' else ''))
            if name == 'noninferiority':
                require(isinstance(obs['capacity_scopes'], list))
        elif name == 'noninferiority':
            fields(obs, keys + ' throughput_scope capacity_evaluated')
            require(obs['throughput_scope'] == 'measured_completions' and obs['capacity_evaluated'] is True)
        else:
            fields(obs, keys)
    else:
        return 'missing_task_contract'
    return 'missing_independent_raw_review'


def final_review(root, index, *, sidecar=None, manifest_sha256=None,
                 calibration_pins=None, matrix_pins=None):
    fields(index, 'version task run_id pair_sha256 freeze_sha256 files')
    require(count(index['version']) == 2 and index['task'] == 'G3.4')
    keys = {'A.json', 'B.json', 'freeze.json', *(f'raw/{t}.json' for t in GATES)}
    require(keys == set(index['files']))
    for key in keys:
        checked(root, key, index['files'][key])
    a, b = read(root / 'A.json'), read(root / 'B.json')
    pair = verify_pair(a, b)
    require(index['pair_sha256'] == pair and index['freeze_sha256'] == index['files']['freeze.json'])
    freeze = read(root / 'freeze.json')
    require(freeze['pair_sha256'] == pair and set(freeze['runs']) == set(GATES))
    previous = (0, count(freeze['frozen_ns']))
    runs, blockers = set(), {}
    pg_listed = None
    ci_gates = {}
    metrics_gates = {}
    for task, names in GATES.items():
        data = read(root / f'raw/{task}.json')
        require(data['task'] == task and data['pair_sha256'] == pair)
        require(data['freeze_sha256'] == index['freeze_sha256'] and count(data['exit']) == 0)
        run = data['run_id']
        require(run == freeze['runs'][task] and run not in runs and re.fullmatch(r'run-[A-Za-z0-9-]+', run))
        runs.add(run)
        require(data['source'] == ('vm307' if task in VM_TASKS else 'frozen-build'))
        if task in VM_TASKS:
            previous = verify_recovery(data['recovery'], previous)
            require(all(c['restored_sha256'] == digest(a) for c in data['recovery']['checks']))
        require(set(data['gates']) == set(names))
        if task in ('G5.2', 'G5.3'):
            metrics_gates[task] = data['gates']
        if task == 'G3.3':
            pg_listed = data['gates']['pg_live']['listed']
            ci_gates = data['gates']
        connections = set()  # Client instances are unique across all three protocols in this run.
        for name in names:
            blockers[name] = verify_gate(name, data['gates'][name], run_id=run,
                                         recovery=data.get('recovery'), connections=connections)
    # Review separate originals only after every required task has passed structural checks.
    from release import ci_gate_review, metrics_review, raw_review
    if sidecar is not None:
        require(not sidecar.is_relative_to(root) and not root.is_relative_to(sidecar))
    raw = raw_review.review(sidecar, a=a, b=b, freeze_bytes=checked(root, 'freeze.json', index['freeze_sha256']),
                            manifest_sha256=manifest_sha256, pg_listed=pg_listed)
    raw['ci_gates'] = ci_gate_review.reconcile(ci_gates, raw)
    raw['metrics'] = metrics_review.review(sidecar, a=a, b=b, freeze=freeze, gates=metrics_gates,
                                           calibration_pins=calibration_pins, matrix_pins=matrix_pins)
    return {'task': 'G3.4', 'pair_sha256': pair, 'status': 'blocked', 'blockers': blockers, 'raw_review': raw,
            'recommend_release': False, 'release_lock': False, 'manual_review_only': True}


_ALLOWED_LIMITED_AUTH_GATES = {
    'ftw',
    *(f'ci_{r}' for r in MAIN),
    *(f'workspace_{r}' for r in REPOSITORIES),
}
_TERMINAL_LEDGER_STATES = {
    'claim_aborted', 'aborted_pre_baseline', 'recovery_interrupted',
    'failed+isolated', 'failed+released', 'passed+released',
    'accepted', 'incomplete_window', 'stopped', 'blocked',
}


def _check_no_self_ref(obj, forbidden_pin):
    if isinstance(obj, dict):
        for k, v in obj.items():
            require(k not in ('contract_freeze_sha256', 'retry_run_ids'))
            _check_no_self_ref(v, forbidden_pin)
    elif isinstance(obj, list):
        for v in obj:
            _check_no_self_ref(v, forbidden_pin)
    elif isinstance(obj, str):
        require(obj != forbidden_pin)


def verify_run_ledger(ledger_bytes, *, pre_claim_pins_path, freeze_head_pin, required_run_ids):
    pre_claim_pins_path = Path(pre_claim_pins_path)
    require(pre_claim_pins_path.is_file() and not pre_claim_pins_path.is_symlink())
    pins_doc = json.loads(pre_claim_pins_path.read_bytes().decode('utf-8'), object_pairs_hook=unique_object)
    fields(pins_doc, 'version genesis_sha256 pins')
    require(count(pins_doc['version']) == 1)
    genesis_pin = checksum(pins_doc['genesis_sha256'])
    require(isinstance(pins_doc['pins'], dict))
    lines = ledger_bytes.decode('utf-8').splitlines()
    require(len(lines) >= 2)
    prev = '0' * 64
    seen_freeze_head = False
    run_terminal = {}
    for idx, line in enumerate(lines):
        row = json.loads(line, object_pairs_hook=unique_object)
        require(isinstance(row, dict))
        for k in ('seq', 'event', 'run_id', 'phase', 'prev_sha256', 'entry_sha256'):
            require(k in row)
        require(count(row['seq']) == idx and row['prev_sha256'] == prev)
        payload = {k: v for k, v in row.items() if k != 'entry_sha256'}
        entry_pin = checksum(row['entry_sha256'])
        require(digest(payload) == entry_pin)
        if idx == 0:
            require(row['event'] == 'genesis' and entry_pin == genesis_pin)
        if row['event'] in ('pre_claim_pin', 'claim') or 'pre_claim_pin' in row:
            rid = row['run_id']
            require(rid in pins_doc['pins'])
            require(row.get('pre_claim_pin') == row['prev_sha256'] == checksum(pins_doc['pins'][rid]))
        if entry_pin == freeze_head_pin:
            seen_freeze_head = True
        if row.get('state') in _TERMINAL_LEDGER_STATES:
            run_terminal[row['run_id']] = row['state']
        prev = entry_pin
    require(seen_freeze_head)
    require(set(required_run_ids) <= set(run_terminal))
    return {'entries': len(lines), 'genesis_sha256': genesis_pin, 'tail_sha256': prev, 'run_states': run_terminal}


def verify_in_service_mapping(mapping, pair_sha256):
    fields(mapping, 'version pair_sha256 coordinator nodes')
    require(count(mapping['version']) == 1 and mapping['pair_sha256'] == pair_sha256)
    require(isinstance(mapping['nodes'], dict))
    for node_id in ('301', '302', '303', '304', '305', '307'):
        require(node_id in mapping['nodes'])
    cli_node = mapping['nodes']['307']
    for binary in ('nozdormu-cli', 'nozctl'):
        require(binary in cli_node)
        checksum(cli_node[binary]['sha256'])
    return mapping


def verify_gate_v3(name, obs, *, run_id=None, recovery=None, connections=None,
                   authorized_gates=None, limited_auth_pin=None, task=None):
    if obs.get('status') == 'blocked' and obs.get('authorized_limited') is True:
        require(authorized_gates is not None and name in authorized_gates and limited_auth_pin is not None)
        require(obs.get('authorization_sha256') == limited_auth_pin)
        for field_name in ('listed', 'passed', 'failed', 'skipped', 'unknown'):
            require(count(obs[field_name]) == 0)
        require(count(obs['exit']) == 3)
        return 'authorized_limited_blocked'
    if obs.get('status') == 'blocked' and (
        obs.get('incomplete_calibration') is True or obs.get('incomplete_matrix') is True
    ):
        require(name in METRICS_REQUIRED)
        if name == 'calibration':
            require(task in (None, 'G5.2'))
            require(obs.get('incomplete_calibration') is True and obs.get('incomplete_matrix') is not True)
        else:
            require(task in (None, 'G5.3'))
            require(obs.get('incomplete_matrix') is True and obs.get('incomplete_calibration') is not True)
        require(isinstance(run_id, str) and re.fullmatch(r'run-[A-Za-z0-9-]+', run_id))
        verify_recovery(recovery, (0, 0))
        first, second = recovery['checks']
        require(checksum(first['restored_sha256']) == second['restored_sha256'])
        expected_req = METRICS_REQUIRED[name]
        require(count(obs['required']) == expected_req)
        completed = count(obs['listed'])
        require(0 <= completed < expected_req and count(obs['passed']) == completed)
        for field_name in ('failed', 'skipped', 'unknown'):
            require(count(obs[field_name]) == 0)
        require(count(obs['exit']) == 3)
        return 'incomplete_metrics_blocked'
    if obs.get('status') == 'blocked' and obs.get('dependency_blocked') is True:
        require(name in GATES['G5.3'] or name in SOAK_WINDOWS)
        if task is not None:
            require(task in DEPENDENCY_BLOCKED_UPSTREAM and name in GATES[task])
        require(obs.get('incomplete_calibration') is not True
                and obs.get('incomplete_matrix') is not True
                and obs.get('incomplete_window') is not True)
        for field_name in ('listed', 'passed', 'failed', 'skipped', 'unknown'):
            require(count(obs[field_name]) == 0)
        require(count(obs['exit']) == 3)
        return 'dependency_blocked'
    if name in SOAK_WINDOWS and obs.get('status') == 'blocked' and obs.get('incomplete_window') is True:
        require(isinstance(run_id, str) and re.fullmatch(r'run-[A-Za-z0-9-]+', run_id))
        verify_recovery(recovery, (0, 0))
        first, second = recovery['checks']
        require(checksum(first['restored_sha256']) == second['restored_sha256'])
        require(count(obs['exit']) == 3 and count(obs['failed']) == 0 and count(obs['unknown']) == 0)
        completed = count(obs['listed'])
        require(0 <= completed < SOAK_WINDOWS[name] and count(obs['passed']) == completed)
        samples = obs['sample_ns']
        start = count(obs['measurement']['start_ns'])
        stop = count(obs['measurement']['stop_ns'])
        require(isinstance(samples, list) and len(samples) == completed + 1)
        for i, sample in enumerate(samples):
            require(count(sample) == start + i * 30_000_000_000)
        require(samples[-1] == stop)
        return 'incomplete_window_blocked'
    if name in SOAK_WINDOWS and count(obs.get('version', 1)) == 2:
        require(isinstance(run_id, str) and re.fullmatch(r'run-[A-Za-z0-9-]+', run_id))
        verify_recovery(recovery, (0, 0))
        first, second = recovery['checks']
        require(checksum(first['restored_sha256']) == second['restored_sha256'])
        require(obs.get('clock') == 'CLOCK_MONOTONIC_RAW')
        require(obs.get('run_id') == run_id and count(obs.get('generation')) == recovery['generation'])
        require(count(obs['listed']) == count(obs['passed']) > 0)
        for f in ('failed', 'skipped', 'unknown', 'exit'):
            require(count(obs[f]) == 0)
        verify_soak(name, obs, recovery)
        return 'missing_independent_raw_review'
    return verify_gate(name, obs, run_id=run_id, recovery=recovery, connections=connections)


def final_review_v3(root, index, *, sidecar=None, manifest_sha256=None,
                    capture_binding_manifest=None, contract_freeze_pin=None,
                    run_ledger_pin=None, pre_claim_pins=None,
                    calibration_pins=None, matrix_pins=None,
                    capture=None, cargo_locks=None):
    fields(index, 'version task run_id pair_sha256 contract_freeze_sha256 files')
    require(count(index['version']) == 3 and index['task'] == 'G3.4')
    require(sidecar is not None and manifest_sha256 is not None)
    require(capture_binding_manifest is not None and contract_freeze_pin is not None)
    require(run_ledger_pin is not None and pre_claim_pins is not None)
    cf_pin = checksum(contract_freeze_pin)
    rl_pin = checksum(run_ledger_pin)
    required_files = {
        'A.json', 'B.json', 'A_candidate.json', 'B_candidate.json',
        'contract_freeze.json', 'in_service_mapping.json', 'run_ledger.jsonl',
        *(f'raw/{t}.json' for t in GATES),
    }
    file_keys = set(index['files'])
    require(required_files <= file_keys)
    require(file_keys <= (required_files | {'limited_experimental_authorization.json'}))
    for key in sorted(file_keys):
        checked(root, key, index['files'][key])
    require(index['contract_freeze_sha256'] == index['files']['contract_freeze.json'] == cf_pin)
    a_bytes = checked(root, 'A.json', index['files']['A.json'])
    b_bytes = checked(root, 'B.json', index['files']['B.json'])
    require(a_bytes == checked(root, 'A_candidate.json', index['files']['A_candidate.json']))
    require(b_bytes == checked(root, 'B_candidate.json', index['files']['B_candidate.json']))
    a, b = read(root / 'A.json'), read(root / 'B.json')
    pair = verify_pair(a, b)
    require(index['pair_sha256'] == pair)
    cf_bytes = checked(root, 'contract_freeze.json', cf_pin)
    contract_freeze = json.loads(cf_bytes.decode('utf-8'), object_pairs_hook=unique_object)
    _check_no_self_ref(contract_freeze, cf_pin)
    fields(contract_freeze, 'version pair_sha256 g33_build_run_id capture_binding_sha256 '
                            'prefreeze_spec_sha256 in_service_mapping_sha256 run_ledger_head_sha256 '
                            'limited_auth_sha256 metrics runs frozen_ns')
    require(count(contract_freeze['version']) == 3 and contract_freeze['pair_sha256'] == pair)
    checksum(contract_freeze['prefreeze_spec_sha256'])
    require(checksum(contract_freeze['in_service_mapping_sha256']) == index['files']['in_service_mapping.json'])
    mapping = verify_in_service_mapping(read(root / 'in_service_mapping.json'), pair)
    limited_auth_pin = contract_freeze['limited_auth_sha256']
    authorized_gates = set()
    if limited_auth_pin is not None:
        limited_auth_pin = checksum(limited_auth_pin)
        require('limited_experimental_authorization.json' in file_keys)
        auth_bytes = checked(root, 'limited_experimental_authorization.json', limited_auth_pin)
        auth_doc = json.loads(auth_bytes.decode('utf-8'), object_pairs_hook=unique_object)
        fields(auth_doc, 'version pair_sha256 authorized_gates reason release_lock recommend_release')
        require(count(auth_doc['version']) == 1 and auth_doc['pair_sha256'] == pair)
        require(auth_doc['release_lock'] is False and auth_doc['recommend_release'] is False)
        authorized_gates = set(auth_doc['authorized_gates'])
        require(authorized_gates and authorized_gates <= _ALLOWED_LIMITED_AUTH_GATES)
    else:
        require('limited_experimental_authorization.json' not in file_keys)
    from release import capture_review, ci_gate_review, metrics_review, raw_review
    cap_binding = capture_review.verify_capture_binding_manifest(capture_binding_manifest, pair_sha256=pair)
    require(contract_freeze['capture_binding_sha256'] == cap_binding['capture_binding_sha256'])
    require(contract_freeze['g33_build_run_id'] == cap_binding['g33_build_run_id'])
    require(set(contract_freeze['runs']) == set(GATES))
    ledger_bytes = checked(root, 'run_ledger.jsonl', rl_pin)
    ledger_summary = verify_run_ledger(
        ledger_bytes,
        pre_claim_pins_path=pre_claim_pins,
        freeze_head_pin=checksum(contract_freeze['run_ledger_head_sha256']),
        required_run_ids=contract_freeze['runs'].values(),
    )
    previous = (0, count(contract_freeze['frozen_ns']))
    runs, blockers, task_blockers = set(), {}, {}
    pg_listed = None
    ci_gates = {}
    metrics_gates = {}
    for task, names in GATES.items():
        data = read(root / f'raw/{task}.json')
        require(data['task'] == task and data['pair_sha256'] == pair)
        require(data['contract_freeze_sha256'] == cf_pin)
        run = data['run_id']
        require(run == contract_freeze['runs'][task] and run not in runs and re.fullmatch(r'run-[A-Za-z0-9-]+', run))
        runs.add(run)
        require(data['source'] == ('vm307' if task in VM_TASKS else 'frozen-build'))
        recovery = data.get('recovery')
        claimed_307 = data.get('claimed_307')
        if task in VM_TASKS:
            if claimed_307 is False or recovery is None:
                require(claimed_307 is False and recovery is None and task in DEPENDENCY_BLOCKED_UPSTREAM)
            else:
                previous = verify_recovery(recovery, previous)
                require(all(c['restored_sha256'] == digest(a) for c in recovery['checks']))
        require(set(data['gates']) == set(names))
        if task in ('G5.2', 'G5.3'):
            metrics_gates[task] = data['gates']
        if task == 'G3.3':
            pg_listed = data['gates']['pg_live']['listed']
            ci_gates = data['gates']
        connections = set()
        for name in names:
            blockers[name] = verify_gate_v3(
                name,
                data['gates'][name],
                run_id=run,
                recovery=recovery,
                connections=connections,
                authorized_gates=authorized_gates,
                limited_auth_pin=limited_auth_pin,
                task=task,
            )
        gate_statuses = [blockers[n] for n in names]
        task_blockers[task] = gate_statuses
        if recovery is None and task in VM_TASKS:
            require(all(s == 'dependency_blocked' for s in gate_statuses))
        if 'dependency_blocked' in gate_statuses:
            require(task in DEPENDENCY_BLOCKED_UPSTREAM)
            require(all(s == 'dependency_blocked' for s in gate_statuses))
            upstream_blocked = any(
                s in ('incomplete_metrics_blocked', 'incomplete_window_blocked', 'dependency_blocked')
                for up_task in DEPENDENCY_BLOCKED_UPSTREAM[task]
                for s in task_blockers[up_task]
            )
            require(upstream_blocked)
        if any(s in ('authorized_limited_blocked', 'incomplete_window_blocked',
                     'incomplete_metrics_blocked', 'dependency_blocked') for s in gate_statuses):
            require(count(data['exit']) in (0, 3))
        else:
            require(count(data['exit']) == 0)
    require(not sidecar.is_relative_to(root) and not root.is_relative_to(sidecar))
    if capture is not None:
        capture = capture.resolve()
        require(not capture.is_relative_to(root) and not root.is_relative_to(capture))
    raw = raw_review.review_v3(
        sidecar,
        a=a,
        b=b,
        contract_freeze_bytes=cf_bytes,
        manifest_sha256=manifest_sha256,
        pg_listed=pg_listed,
        capture=capture,
        cargo_locks=cargo_locks,
        limited_auth_pin=limited_auth_pin,
        expected_approved_inputs_sha256=cap_binding['approved_inputs_sha256'],
        expected_capture_binding_sha256=cap_binding['capture_binding_sha256'],
    )
    if 'capture' in raw.get('builds', {}):
        capture_review.verify_capture_binding_manifest(
            capture_binding_manifest,
            pair_sha256=pair,
            receipts=raw['builds']['capture'],
        )
    raw['ci_gates'] = ci_gate_review.reconcile(
        ci_gates,
        raw,
        authorized_gates=authorized_gates,
        limited_auth_pin=limited_auth_pin,
    )
    raw['metrics'] = metrics_review.review(
        sidecar,
        a=a,
        b=b,
        freeze=contract_freeze,
        gates=metrics_gates,
        calibration_pins=calibration_pins,
        matrix_pins=matrix_pins,
    )
    g52_incomplete = blockers['calibration'] == 'incomplete_metrics_blocked'
    g53_incomplete = any(
        blockers[n] in ('incomplete_metrics_blocked', 'dependency_blocked')
        for n in GATES['G5.3']
    )
    if g52_incomplete:
        require(calibration_pins is None)
    if g53_incomplete:
        require(matrix_pins is None)
    if calibration_pins is not None:
        require(raw['metrics']['calibration'] == 'blocked_origin_unverified')
    if matrix_pins is not None:
        require(raw['metrics']['matrix'] == 'blocked_origin_unverified')
    return {
        'task': 'G3.4',
        'version': 3,
        'pair_sha256': pair,
        'contract_freeze_sha256': cf_pin,
        'capture_binding_sha256': cap_binding['capture_binding_sha256'],
        'run_ledger_tail_sha256': ledger_summary['tail_sha256'],
        'in_service_mapping_nodes': sorted(mapping['nodes']),
        'status': 'blocked',
        'blockers': blockers,
        'raw_review': raw,
        'recommend_release': False,
        'release_lock': False,
        'manual_review_only': True,
    }


def verify(directory, pin, *, sidecar=None, manifest_sha256=None,
           capture_binding_manifest=None, contract_freeze_pin=None,
           run_ledger_pin=None, pre_claim_pins=None,
           calibration_pins=None, matrix_pins=None,
           capture=None, cargo_locks=None):
    root = directory.resolve()
    require(not directory.is_symlink())
    require(root.resolve() == root and root.is_dir())
    checked(root, 'index.json', pin)
    index = read(root / 'index.json')
    require(index['run_id'] == root.name and re.fullmatch(r'run-[A-Za-z0-9-]+', root.name))
    if index['task'] == 'G3.2':
        require(sidecar is None and manifest_sha256 is None and calibration_pins is None and matrix_pins is None)
        require(capture_binding_manifest is None and contract_freeze_pin is None and
                run_ledger_pin is None and pre_claim_pins is None and
                capture is None and cargo_locks is None)
        return verify_development(root, index)
    if count(index.get('version', 2)) == 3:
        return final_review_v3(
            root,
            index,
            sidecar=sidecar,
            manifest_sha256=manifest_sha256,
            capture_binding_manifest=capture_binding_manifest,
            contract_freeze_pin=contract_freeze_pin,
            run_ledger_pin=run_ledger_pin,
            pre_claim_pins=pre_claim_pins,
            calibration_pins=calibration_pins,
            matrix_pins=matrix_pins,
            capture=capture,
            cargo_locks=cargo_locks,
        )
    require(capture_binding_manifest is None and contract_freeze_pin is None and
            run_ledger_pin is None and pre_claim_pins is None and
            capture is None and cargo_locks is None)
    return final_review(root, index, sidecar=sidecar, manifest_sha256=manifest_sha256,
                        calibration_pins=calibration_pins, matrix_pins=matrix_pins)


def main():
    parser = Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--index-sha256', required=True)
    parser.add_argument('--sidecar', type=Path, help='G3.4: independent absolute directory of raw records')
    parser.add_argument('--manifest-sha256', help='G3.4: externally approved SHA-256 of sidecar manifest.json')
    parser.add_argument('--capture-binding-manifest', type=Path, help='G3.4 v3: capture_binding_manifest.json')
    parser.add_argument('--contract-freeze-pin', help='G3.4 v3: external SHA-256 of contract_freeze.json')
    parser.add_argument('--run-ledger-pin', help='G3.4 v3: external SHA-256 of run_ledger.jsonl')
    parser.add_argument('--pre-claim-pins', type=Path, help='G3.4 v3: external PRE_CLAIM_PINS JSON path')
    parser.add_argument('--capture', type=Path, help='G3.4 v3: private capture dir (defaults to <sidecar>/capture)')
    parser.add_argument('--cargo-locks', type=Path, help='G3.4 v3: root containing {A,B}/<repo>/Cargo.lock (defaults to <sidecar>/cargo_locks)')
    parser.add_argument('--calibration-pins', nargs=2, metavar=('PLAN', 'EVIDENCE'), help='G5.2 external SHA-256s')
    parser.add_argument('--matrix-pins', nargs=2, metavar=('REGISTRATION', 'SEAL'), help='G5.3 external SHA-256s')
    args = parser.parse_args()
    try:
        result = verify(args.directory, args.index_sha256, sidecar=args.sidecar, manifest_sha256=args.manifest_sha256,
                        capture_binding_manifest=args.capture_binding_manifest,
                        contract_freeze_pin=args.contract_freeze_pin,
                        run_ledger_pin=args.run_ledger_pin,
                        pre_claim_pins=args.pre_claim_pins,
                        calibration_pins=args.calibration_pins, matrix_pins=args.matrix_pins,
                        capture=args.capture, cargo_locks=args.cargo_locks)
        print(encode(result), end='')
        return 3
    except (ValueError, TypeError, KeyError, OSError, RecursionError, AttributeError):
        print('{"status":"invalid_evidence","recommend_release":false}')
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
