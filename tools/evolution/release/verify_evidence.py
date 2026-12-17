"""Offline G3.2 replay and G3.4 evidence review. index-sha256 must come from outside the bundle."""

from pathlib import Path
import re

from collect import count, digest, fields, read, require
from runner import Parser, REPOSITORIES, encode, sha256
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


def verify(directory, pin, *, sidecar=None, manifest_sha256=None,
           calibration_pins=None, matrix_pins=None):
    root = directory.resolve()
    require(not directory.is_symlink())
    require(root.resolve() == root and root.is_dir())
    checked(root, 'index.json', pin)
    index = read(root / 'index.json')
    require(index['run_id'] == root.name and re.fullmatch(r'run-[A-Za-z0-9-]+', root.name))
    if index['task'] == 'G3.2':
        require(sidecar is None and manifest_sha256 is None and calibration_pins is None and matrix_pins is None)
        return verify_development(root, index)
    return final_review(root, index, sidecar=sidecar, manifest_sha256=manifest_sha256,
                        calibration_pins=calibration_pins, matrix_pins=matrix_pins)


def main():
    parser = Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--index-sha256', required=True)
    parser.add_argument('--sidecar', type=Path, help='G3.4: independent absolute directory of raw records')
    parser.add_argument('--manifest-sha256', help='G3.4: externally approved SHA-256 of sidecar manifest.json')
    parser.add_argument('--calibration-pins', nargs=2, metavar=('PLAN', 'EVIDENCE'), help='G5.2 external SHA-256s')
    parser.add_argument('--matrix-pins', nargs=2, metavar=('REGISTRATION', 'SEAL'), help='G5.3 external SHA-256s')
    args = parser.parse_args()
    try:
        result = verify(args.directory, args.index_sha256, sidecar=args.sidecar, manifest_sha256=args.manifest_sha256,
                        calibration_pins=args.calibration_pins, matrix_pins=args.matrix_pins)
        print(encode(result), end='')
        return 3
    except (ValueError, TypeError, KeyError, OSError, RecursionError, AttributeError):
        print('{"status":"invalid_evidence","recommend_release":false}')
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
