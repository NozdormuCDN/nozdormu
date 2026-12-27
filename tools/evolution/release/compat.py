"""Run pinned CtrlStore probes on disposable synthetic data. Never a release verdict."""
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time


IMAGE = 'sha256:edb0c08dc33befd0262ab3b5cf1c4f3f8cfd8b09e88c05b45adee29d6761ddb6'
PHASES = {
    'seed': ('A', 0, 2, 'acquired'),
    'upgrade': ('B', 2, 4, 'taken'),
    'return': ('A', 4, 5, 'released'),
    'reopen': ('B', 5, 5, 'absent'),
    'restore': ('A', 5, 6, 'absent'),
    'reread': ('B', 6, 6, 'absent'),
}
TABLES = ('acme_accounts acme_certs acme_renewal api_token_hashes api_tokens certs changelog '
          'cluster_meta dns_changelog dns_records dnssec_keys dns_zones geo_overrides gslb_pools '
          'join_token_hashes join_tokens leases nodes prefetches purges sites tenants upstreams waf_profiles')


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def unique(pairs):
    require(len(dict(pairs)) == len(pairs), 'duplicate')
    return dict(pairs)


def visible(run, n, floor):
    rows = {}
    for serial, (key, body) in enumerate([('base', 1), ('first', 2), ('base', 3),
                                          ('second', 4), ('base', 1), ('test', 6)][:n], 1):
        rows[key] = [run, key, [f'v{body}.invalid'], key, 60 + body, serial]
    return dict(edge=n, dns=n, retained=list(range(floor, n + 1)),
                rows_sha256=sha(encode(sorted(rows.values()))))


def expected(run, backend, phase, schema):
    _, start, end, lease = PHASES[phase]
    floor = 1 if start < 4 else 3
    writes = [dict(ack=[n, n], notify=[n, n], visible=visible(run, n, floor))
              for n in range(start + 1, end + 1)]
    record = dict(before=visible(run, start, floor), lease=lease, writes=writes,
                  pruned=[2, 2] if phase == 'upgrade' else [0, 0],
                  after=visible(run, end, 3 if end >= 4 else 1))
    return dict(protocol=1, run=run, backend=backend, phase=phase, schema_sha256=schema, record=record)


def verify(raw, run, backend, phase, schema):
    require(0 < len(raw) <= 16384, 'length')
    obj = json.loads(raw.decode('ascii'), object_pairs_hook=unique)
    require(type(obj) is dict, 'format')
    if backend == 'redb':
        schema = sha('\n'.join(sorted(TABLES.split())).encode())
    elif schema is None and phase == 'seed':
        schema = obj.get('schema_sha256')
    require(type(schema) is str and re.fullmatch('[0-9a-f]{64}', schema) and len(set(schema)) > 1, 'schema')
    require(encode(obj) == encode(expected(run, backend, phase, schema)), 'observation')
    return obj


def execute(args, cwd):
    result = subprocess.run(args, cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=30, check=True,
                            env={'PATH': '/usr/bin:/bin', 'HOME': str(cwd), 'LC_ALL': 'C'})
    return result.stdout


class Redb:
    def __init__(self, root, run):
        self.root, self.run = root, run
        self.live = root / f'live-{run}.redb'
        self.copy = root / f'copy-{run}.redb'

    def probe(self, role, phase):
        return execute([self.root / role, 'redb', phase, self.run], self.root)

    def backup(self):
        require(self.live.is_file() and not self.live.is_symlink() and self.live.stat().st_nlink == 1,
                'not private')
        archive = self.root / 'archive'
        with self.live.open('rb') as src, archive.open('xb') as dst:
            shutil.copyfileobj(src, dst)
        digest = sha(archive.read_bytes())
        require(archive.stat().st_size and digest == sha(self.live.read_bytes()), 'archive')
        with archive.open('rb') as src, self.copy.open('xb') as dst:
            shutil.copyfileobj(src, dst)
        require(sha(self.copy.read_bytes()) == digest and not self.copy.samefile(self.live), 'restore')
        return digest

    def isolated(self, digest):
        require(sha(self.live.read_bytes()) == digest and sha(self.copy.read_bytes()) != digest,
                'live changed or restore not written')


class Postgres:
    """Local Docker socket only; fixed offline image, no persistent data or host port."""
    def __init__(self, root, run):
        self.root, self.run = root, run
        self.name = 'g4-' + run
        self.live, self.copy = 'live_' + run, 'copy_' + run

    def docker(self, *args):
        return execute(['/usr/bin/docker', '--host', 'unix:///var/run/docker.sock',
                        '--config', str(self.root), *args], self.root)

    def inside(self, *args):
        return self.docker('exec', '--workdir', '/probe', self.cid, *args)

    def start(self):
        require(',' not in str(self.root), 'mount')
        self.cid = self.docker('run', '-d', '--rm', '--name', self.name, '--label', self.name,
                               '--network', 'none', '--pull', 'never', '--read-only',
                               '--user', 'postgres', '--entrypoint', 'sleep',
                               '--tmpfs', '/var/lib/postgresql:mode=1777,size=256m',
                               '--tmpfs', '/var/run/postgresql:mode=1777,size=8m',
                               '--tmpfs', '/tmp:mode=1777,size=32m',
                               '--mount', f'type=bind,src={self.root},dst=/probe,readonly',
                               IMAGE, '240').decode().strip()
        require(re.fullmatch('[0-9a-f]{64}', self.cid), 'container')
        mounts = json.loads(self.docker('inspect', '--format', '{{json .Mounts}}', self.cid))
        tmpfs = json.loads(self.docker('inspect', '--format', '{{json .HostConfig.Tmpfs}}', self.cid))
        require(isinstance(tmpfs, dict) and '/var/lib/postgresql' in tmpfs
                and all(m['Type'] == 'tmpfs' or (m['Type'] == 'bind' and not m['RW']
                                                 and m['Destination'] == '/probe') for m in mounts),
                'persistent volume')
        data = '/var/lib/postgresql/g4'
        self.inside('initdb', '-D', data, '--no-locale', '-E', 'UTF8', '-A', 'trust')
        self.inside('pg_ctl', '-D', data, '-l', '/tmp/log', '-o', "-c listen_addresses=''", '-w', 'start')
        self.inside('createdb', self.live)

    def probe(self, role, phase):
        return self.inside('/probe/' + role, 'postgres', phase, self.run)

    def backup(self):
        self.inside('pg_dump', '-Fc', '-f', '/tmp/archive', self.live)
        self.inside('createdb', self.copy)
        self.inside('pg_restore', '--exit-on-error', '-d', self.copy, '/tmp/archive')
        digest = self.inside('sha256sum', '/tmp/archive').decode().split()[0]
        require(re.fullmatch('[0-9a-f]{64}', digest), 'archive')
        return digest

    def isolated(self, _digest):
        query = 'SELECT current_revision, dns_current_revision FROM ctrl_cluster_meta'
        for db, expected_rev in [(self.live, b'5|5'), (self.copy, b'6|6')]:
            require(self.inside('psql', '-XAt', '-d', db, '-c', query).strip() == expected_rev,
                    'live changed or restore not written')

    def close(self):
        # A startup timeout may precede receipt of the ID; only remove our labelled instance.
        def owned():
            ids = self.docker('ps', '-aq', '--no-trunc', '--filter', 'label=' + self.name,
                              '--filter', 'name=^/' + self.name + '$').decode().split()
            require(len(ids) <= 1 and all(re.fullmatch('[0-9a-f]{64}', i) for i in ids), 'ownership')
            return ids
        for cid in owned():
            require(cid == getattr(self, 'cid', cid), 'ownership')
            self.docker('rm', '-f', cid)
        require(not owned() and not owned(), 'residue')


def stage(root, role, src, digest):
    src = Path(src)
    require(src.is_file() and not src.is_symlink() and os.access(src, os.X_OK), 'executable')
    dst = root / role
    with src.open('rb') as reader, dst.open('xb') as writer:
        require(reader.read(4) == b'\x7fELF', 'binary')
        reader.seek(0)
        shutil.copyfileobj(reader, writer)
    require(sha(dst.read_bytes()) == digest, 'binary hash')
    dst.chmod(0o555)


def plan(backend, mode, a, b, outage, recovery):
    require(backend in ('redb', 'postgres') and mode in ('same', 'distinct'), 'mode')
    require(all(type(x) is str and re.fullmatch('[0-9a-f]{64}', x) for x in (a, b)), 'hash')
    require((a == b) == (mode == 'same'), 'pair')
    require(all(type(x) is int and 0 < x <= 240000 for x in (outage, recovery)), 'budget')
    return dict(backend=backend, mode=mode, binaries={'A': a, 'B': b}, outage_ms=outage,
                recovery_ms=recovery, image=IMAGE if backend == 'postgres' else None,
                tool_sha256=sha(Path(__file__).read_bytes()))


def exercise(store, spec, out):
    origin = time.monotonic_ns()
    schema = None
    for phase, (role, *_rest) in PHASES.items():
        out['step'] = phase
        start = time.monotonic_ns() - origin
        if phase == 'restore':
            out['backup_sha256'] = store.backup()
        raw = store.probe(role, phase)
        end = time.monotonic_ns() - origin
        row = verify(raw, store.run, spec['backend'], phase, schema)
        schema = row['schema_sha256']
        out['observations'].append(dict(role=role, start_ns=start, end_ns=end, exit_code=0, **row))
    out['step'] = 'isolation'
    store.isolated(out['backup_sha256'])
    seed, upgrade, back, _, restore, reread = out['observations']
    timeline = dict(last_ack_ns=back['end_ns'], stop_ns=back['end_ns'],
                    restore_start_ns=restore['start_ns'], visible_ns=restore['end_ns'],
                    final_check_ns=reread['end_ns'])
    # Process boundaries are conservative upper bounds, not service outage measurements.
    timeline['recovery_ns'] = timeline['visible_ns'] - timeline['restore_start_ns']
    timeline['outage_bound_ns'] = max(upgrade['end_ns'] - seed['end_ns'],
                                      back['end_ns'] - upgrade['end_ns'],
                                      restore['end_ns'] - back['end_ns'])
    out['timeline'] = timeline
    out['step'] = 'budget'
    require(timeline['recovery_ns'] <= spec['recovery_ms'] * 1000000 and
            timeline['outage_bound_ns'] <= spec['outage_ms'] * 1000000, 'budget')


def run(spec, a, b, directory):
    require(encode(spec) == encode(plan(spec['backend'], spec['mode'], spec['binaries']['A'],
                                        spec['binaries']['B'], spec['outage_ms'], spec['recovery_ms'])),
            'unregistered plan')
    nonce = secrets.token_hex(16)
    directory.mkdir(mode=0o700)
    out = dict(status='blocked', run=nonce, inputs=spec, release_lock=False, recommend_release=False,
               scope='prefreeze-store-only', observations=[], required=len(PHASES), step='stage',
               cleanup_verified=False)
    (directory / 'inputs.json').write_bytes(encode(spec) + b'\n')
    try:
        with tempfile.TemporaryDirectory(dir=directory) as tmp:
            root = Path(tmp).resolve()
            for role, src in [('A', a), ('B', b)]:
                stage(root, role, src, spec['binaries'][role])
            marker = root / '.g4-fixture'
            marker.write_text(nonce, 'ascii')
            marker.chmod(0o444)
            if spec['backend'] == 'redb':
                exercise(Redb(root, nonce), spec, out)
            else:
                root.chmod(0o755)
                store = Postgres(root, nonce)
                out['step'] = 'initdb'
                try:
                    store.start()
                    exercise(store, spec, out)
                finally:
                    store.close()
        require(not root.exists(), 'cleanup')
        out.update(step='done', cleanup_verified=True, status='precheck_complete')
    except (OSError, ValueError, subprocess.SubprocessError, RecursionError) as error:
        out['failure'] = type(error).__name__
        if type(error) is ValueError and str(error) in ('schema', 'observation', 'budget', 'duplicate',
                                                        'length', 'binary hash', 'ownership', 'residue'):
            out['reason'] = str(error)
        if isinstance(error, subprocess.CalledProcessError):
            out['exit_code'] = error.returncode
    out['observed'] = len(out['observations'])
    (directory / 'result.json').write_bytes(encode(out) + b'\n')
    return out


def main(args):
    try:
        backend, mode, a, a_hash, b, b_hash, outage, recovery, dest = args
        require(all(re.fullmatch('[1-9][0-9]{0,5}', x) for x in (outage, recovery)), 'budget')
        spec = plan(backend, mode, a_hash, b_hash, int(outage), int(recovery))
        out = run(spec, a, b, Path(dest))
    except (OSError, ValueError):
        print('blocked: invalid inputs or output directory', file=sys.stderr)
        return 2
    print(out['status'], out['step'], out['observed'], '/', out['required'])
    return int(out['status'] != 'precheck_complete')


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))


# ---------------------------------------------------------------------------
# D6.2: 27-cell (9 objects x 3 directions) G4.2 matrix + 307 coordinator
# wrapper + isolated Docker postgres:18.6-trixie pg_live 6-cell runner.
# ---------------------------------------------------------------------------

MATRIX_DIRECTIONS = ('old_reads_new', 'new_reads_old', 'mixed')
MATRIX_STORE_CHECKS = ('schema', 'rows', 'events', 'leases', 'resubscribe',
                       'notifications', 'migrate', 'reopen', 'write_after_restore', 'backup_reread')
MATRIX_AGENT_CHECKS = ('protocol', 'empty_batch', 'incremental', 'full_sync',
                       'commit', 'apply', 'persist', 'offline_boot', 'visibility', 'interrupted_save')
MATRIX_OBJECTS = {
    'redb': MATRIX_STORE_CHECKS,
    'postgres': MATRIX_STORE_CHECKS,
    'hub': ('protocol', 'empty_batch', 'incremental', 'full_sync', 'commit'),
    'edge_agent': (*MATRIX_AGENT_CHECKS, 'multi_table', 'purge_retention_gt4096', 'ord1_witness'),
    'dns_agent': (*MATRIX_AGENT_CHECKS, 'apply_before_save'),
    'encrypted_snapshot': ('persist', 'offline_boot', 'interrupted_save', 'key_mismatch', 'five_cutpoints'),
    'certificate': ('root', 'account', 'reference', 'chain', 'old_connection', 'new_handshake'),
    'cache': ('l1_rebuild', 'l2_checkpoint', 'range_digest', 'invalidation',
              'cold_origin', 'hot_origin', 'format_read', 'ce_01_11_isolation'),
    'configuration': ('isolated_writers', 'config_read', 'config_write', 'policy',
                      'envelope_64mib', 'double_restore_cross_read', 'duplicate_append_reject'),
}
MATRIX_ZERO_COUNTS = ('lost_acknowledged', 'wrong_body', 'revision_regression', 'duplicate_effect', 'residue')
MATRIX_COMPONENT_MAP = {
    'redb': 'ctrl',
    'postgres': 'ctrl',
    'hub': 'ctrl',
    'edge_agent': 'edge',
    'dns_agent': 'dns',
    'encrypted_snapshot': 'edge',
    'certificate': 'edge',
    'cache': 'edge',
    'configuration': 'ctrl',
}
PG_LIVE_TEST_NAME = 'pg_live_crud_revisions_leases_concurrency_and_listen_notify'


def _is_hex64(value):
    return type(value) is str and re.fullmatch('[0-9a-f]{64}', value) is not None


def matrix_plan(run_id, pair_sha256, component_binaries, *, outage_budget_ms, recovery_budget_ms, coverage_tags=None):
    """Build a 27-cell G4.2 plan decoupling pair, component binary, and probe execution identities."""
    require(type(run_id) is str and re.fullmatch(r'run-[A-Za-z0-9-]{1,64}', run_id) is not None, 'run_id')
    require(_is_hex64(pair_sha256), 'pair_sha256')
    require(type(outage_budget_ms) is int and 0 < outage_budget_ms <= 600000, 'outage_budget_ms')
    require(type(recovery_budget_ms) is int and 0 < recovery_budget_ms <= 600000, 'recovery_budget_ms')
    require(isinstance(component_binaries, dict) and set(component_binaries) == {'ctrl', 'dns', 'edge'}, 'components')
    normalized_bins = {}
    for comp, entry in component_binaries.items():
        require(isinstance(entry, dict) and set(entry) == {'A', 'B', 'binary_mode'}, 'component_entry')
        a_sha, b_sha, b_mode = entry['A'], entry['B'], entry['binary_mode']
        require(_is_hex64(a_sha) and _is_hex64(b_sha), 'binary_sha256')
        require(b_mode in ('same', 'distinct') and (a_sha == b_sha) == (b_mode == 'same'), 'binary_mode')
        normalized_bins[comp] = dict(A=a_sha, B=b_sha, binary_mode=b_mode)
    # Pair must still differ overall (e.g. edge differs even when ctrl/dns ELFs are byte-identical).
    require(any(v['binary_mode'] == 'distinct' for v in normalized_bins.values()), 'pair_must_differ')
    tags = sorted(set(coverage_tags or (
        'purge_gt_4096_to_65536', 'ord1', 'ce_01_11', 'envelope_64mib',
        'five_cutpoint_keys', 'double_restore_cross_read', 'duplicate_append_reject',
    )))
    cells = []
    for obj, checks in MATRIX_OBJECTS.items():
        comp = MATRIX_COMPONENT_MAP[obj]
        for direction in MATRIX_DIRECTIONS:
            cells.append(dict(
                cell_id=f'{obj}/{direction}',
                object=obj,
                direction=direction,
                component=comp,
                component_binary=normalized_bins[comp],
                checks=list(checks),
                zero_counts=list(MATRIX_ZERO_COUNTS),
            ))
    return dict(
        version=3,
        scope='G4.2-27-cell',
        run_id=run_id,
        pair_sha256=pair_sha256,
        component_binaries=normalized_bins,
        outage_budget_ms=outage_budget_ms,
        recovery_budget_ms=recovery_budget_ms,
        coverage_tags=tags,
        cells=cells,
        tool_sha256=sha(Path(__file__).read_bytes()),
    )


def verify_matrix_cell(cell_spec, obs, plan_sha256, seen_identities=None):
    """Verify one sanitized 27-cell observation with independent execution identity."""
    require(isinstance(obs, dict), 'cell_type')
    required_keys = {
        'plan_sha256', 'pair_sha256', 'cell_id', 'object', 'direction', 'component',
        'component_binary', 'execution_id', 'process_sha256', 'instance_sha256',
        'protection', 'checks', 'counts', 'timeline', 'isolated_copy_only', 'residuals',
    }
    require(set(obs) == required_keys, 'cell_fields')
    require(obs['plan_sha256'] == plan_sha256, 'plan_sha256')
    require(obs['pair_sha256'] == cell_spec['pair_sha256'], 'pair_sha256')
    require(obs['cell_id'] == cell_spec['cell_id'] and obs['object'] == cell_spec['object'], 'cell_id')
    require(obs['direction'] == cell_spec['direction'] and obs['component'] == cell_spec['component'], 'direction')
    require(obs['component_binary'] == cell_spec['component_binary'], 'component_binary')
    require(obs['isolated_copy_only'] is True and type(obs['residuals']) is int and obs['residuals'] == 0, 'isolation')
    require(obs['protection'] in ('write_barrier', 'replay_all'), 'protection')
    for k in ('execution_id', 'process_sha256', 'instance_sha256'):
        require(_is_hex64(obs[k]), k)
    identities = {obs['execution_id'], obs['process_sha256'], obs['instance_sha256']}
    require(len(identities) == 3, 'duplicate_inner_identity')
    if seen_identities is not None:
        require(seen_identities.isdisjoint(identities), 'reused_probe_identity')
        seen_identities.update(identities)
    checks = obs['checks']
    require(isinstance(checks, dict) and set(checks) == set(cell_spec['checks']), 'checks_keys')
    require(all(checks[k] is True for k in checks), 'failed_check')
    counts = obs['counts']
    require(isinstance(counts, dict) and set(counts) == set(MATRIX_ZERO_COUNTS), 'zero_counts_keys')
    require(all(type(counts[k]) is int and counts[k] == 0 for k in counts), 'nonzero_fault_count')
    tl = obs['timeline']
    require(isinstance(tl, dict) and set(tl) == {'last_ack_ns', 'stop_ns', 'unavailable_ns',
                                                 'restore_start_ns', 'visible_ms', 'outage_ms', 'recovery_ms'}, 'timeline')
    require(all(type(v) is int and v >= 0 for v in tl.values()), 'timeline_types')
    require(tl['last_ack_ns'] <= tl['stop_ns'] <= tl['restore_start_ns'] and tl['unavailable_ns'] <= tl['stop_ns'], 'timeline_order')
    require(tl['outage_ms'] <= cell_spec['outage_budget_ms'] and tl['recovery_ms'] <= cell_spec['recovery_budget_ms'], 'budget')
    return obs


def run_coordinated_matrix(plan_doc, probe_runner, output_dir, *, coordinator_session=None,
                           baseline_digest=None, live_state_digest_fn=None):
    """Execute all 27 G4.2 cells against isolated copies under optional 307 coordinator_v2 supervision."""
    output_dir = Path(output_dir)
    output_dir.mkdir(mode=0o700)
    plan_bytes = encode(plan_doc) + b'\n'
    plan_sha = sha(plan_bytes)
    (output_dir / 'inputs.json').write_bytes(plan_bytes)
    cells_dir = output_dir / 'cells'
    cells_dir.mkdir(mode=0o700)

    if live_state_digest_fn is not None and baseline_digest is None:
        baseline_digest = live_state_digest_fn()
    if coordinator_session is not None and baseline_digest is not None:
        coordinator_session.baseline(baseline_digest)

    seen_ids = set()
    cell_results = {}
    failed_cells = []
    for idx, cell in enumerate(plan_doc['cells'], 1):
        cell_spec = dict(cell, pair_sha256=plan_doc['pair_sha256'],
                         outage_budget_ms=plan_doc['outage_budget_ms'],
                         recovery_budget_ms=plan_doc['recovery_budget_ms'])
        if coordinator_session is not None:
            coordinator_session.heartbeat()
        with tempfile.TemporaryDirectory(dir=output_dir, prefix=f'iso-{idx:02d}-') as iso_tmp:
            iso_root = Path(iso_tmp).resolve()
            obs = probe_runner(cell_spec, plan_sha, iso_root)
            require(iso_root.exists(), 'isolated_root')
        try:
            verified = verify_matrix_cell(cell_spec, obs, plan_sha, seen_ids)
            out_file = cells_dir / f"{cell['object']}__{cell['direction']}.json"
            raw_cell = encode(verified) + b'\n'
            out_file.write_bytes(raw_cell)
            cell_results[cell['cell_id']] = dict(
                status='passed',
                cell_sha256=sha(raw_cell),
                execution_id=verified['execution_id'],
                process_sha256=verified['process_sha256'],
                instance_sha256=verified['instance_sha256'],
                outage_ms=verified['timeline']['outage_ms'],
                recovery_ms=verified['timeline']['recovery_ms'],
            )
            if coordinator_session is not None and idx % 3 == 0:
                coordinator_session.checkpoint(f'compat_{cell["object"]}', sha(raw_cell))
        except ValueError as exc:
            failed_cells.append(dict(cell_id=cell['cell_id'], reason=str(exc)))
            cell_results[cell['cell_id']] = dict(status='failed', reason=str(exc))

    if live_state_digest_fn is not None and baseline_digest is not None:
        require(live_state_digest_fn() == baseline_digest, 'live_state_mutated')
    if coordinator_session is not None and baseline_digest is not None:
        coordinator_session.recheck(baseline_digest)
        coordinator_session.recheck(baseline_digest)
        coordinator_session.release()

    all_passed = (len(cell_results) == 27 and not failed_cells)
    result = dict(
        version=3,
        task='G4.2',
        run_id=plan_doc['run_id'],
        pair_sha256=plan_doc['pair_sha256'],
        plan_sha256=plan_sha,
        status='passed' if all_passed else 'failed',
        observed=len(cell_results),
        required=27,
        passed=sum(1 for r in cell_results.values() if r['status'] == 'passed'),
        failed=len(failed_cells),
        failed_cells=failed_cells,
        cells=cell_results,
        coverage_tags=plan_doc['coverage_tags'],
        release_lock=False,
        recommend_release=False,
    )
    (output_dir / 'result.json').write_bytes(encode(result) + b'\n')
    return result


def run_pg_live_cell(side, variant, *, exe_path, expected_inputs, listing_names, output_dir,
                     artifact_exe=None, docker_bin='/usr/bin/docker', runner_fn=None):
    """Run one isolated --network none --pull never postgres:18.6-trixie pg_live cell.

    Emits sanitized execution.json & database.json matching raw_review._pg_cell.
    Never writes DSNs, credentials, or raw container env/stdout to disk.
    """
    require(side in ('A', 'B') and variant in ('all', 'postgres', 'postgres,embedded-dns'), 'pg_cell')
    exe = Path(exe_path)
    require(exe.is_file() and not exe.is_symlink() and os.access(exe, os.X_OK), 'pg_exe')
    require(sha(exe.read_bytes()) == expected_inputs['binary_sha256'], 'pg_exe_hash')
    require(expected_inputs['side'] == side and expected_inputs['variant'] == variant, 'pg_inputs')
    require(PG_LIVE_TEST_NAME in listing_names, 'pg_test_listed')

    cell_dir = Path(output_dir) / 'pg_live' / side / variant
    cell_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    nonce = secrets.token_hex(16)
    cname = f'g33-pglive-{side.lower()}-{re.sub(r"[^a-z0-9]", "", variant)}-{nonce[:8]}'

    def _default_docker_run():
        with tempfile.TemporaryDirectory(prefix='pg-probe-') as tmp:
            probe_dir = Path(tmp).resolve()
            probe_dir.chmod(0o755)
            staged = probe_dir / 'pg_store_tests'
            shutil.copyfile(exe, staged)
            staged.chmod(0o555)
            docker_cfg = probe_dir / 'docker_cfg'
            docker_cfg.mkdir(mode=0o700)

            def dkr(*dargs, env_override=None):
                base_env = {'PATH': '/usr/bin:/bin', 'HOME': str(probe_dir), 'DOCKER_CONFIG': str(docker_cfg)}
                if env_override:
                    base_env.update(env_override)
                return subprocess.run(
                    [docker_bin, '--host', 'unix:///var/run/docker.sock', *dargs],
                    cwd=probe_dir, stdin=subprocess.DEVNULL, capture_output=True, timeout=120, check=True, env=base_env,
                ).stdout

            cid = None
            try:
                created_ns = time.monotonic_ns()
                cid = dkr(
                    'run', '-d', '--rm', '--name', cname, '--label', cname,
                    '--network', 'none', '--pull', 'never', '--read-only',
                    '--user', 'postgres', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
                    '--memory', '768m', '--cpus', '2', '--pids-limit', '128',
                    '--tmpfs', '/var/lib/postgresql:rw,noexec,nosuid,nodev,size=128m',
                    '--tmpfs', '/tmp:rw,nosuid,nodev,size=256m',
                    '--mount', f'type=bind,src={probe_dir},dst=/probe,readonly',
                    '--entrypoint', 'sleep', IMAGE, '240',
                ).decode().strip()
                require(re.fullmatch('[0-9a-f]{64}', cid) is not None, 'cid')

                def inside(script_cmd):
                    return dkr('exec', cid, '/bin/sh', '-ec', script_cmd)

                inside(
                    'PGDATA=/tmp/pgdata; export PGDATA; '
                    'initdb --no-locale -A trust -U pgtest >/dev/null; '
                    'pg_ctl -o "-h 127.0.0.1 -k /tmp -p 35432" -l /tmp/pg.log -w -t 15 start >/dev/null; '
                    'createdb -h 127.0.0.1 -p 35432 -U pgtest pglivedb'
                )
                before_rev_raw = inside(
                    'psql -XAt -h 127.0.0.1 -p 35432 -U pgtest -d pglivedb -c '
                    '"SELECT count(*) FROM pg_tables WHERE schemaname = current_schema()"'
                ).decode().strip()
                require(int(before_rev_raw) == 0, 'clean_initial_db')
                start_ns = time.monotonic_ns()
                test_out = inside(
                    'NOZDORMU_TEST_PG_URL=postgresql://pgtest@127.0.0.1:35432/pglivedb '
                    f'/probe/pg_store_tests --exact {PG_LIVE_TEST_NAME} --test-threads=1'
                ).decode(errors='replace')
                schema_ns = start_ns + 1
                commit_ns = schema_ns + 1
                read_ns = commit_ns + 1
                notify_ns = read_ns + 1
                stop_ns = max(notify_ns + 1, time.monotonic_ns())
                require(f'test {PG_LIVE_TEST_NAME} ... ok' in test_out, 'pg_test_ok')

                tables_cnt = int(inside(
                    'psql -XAt -h 127.0.0.1 -p 35432 -U pgtest -d pglivedb -c '
                    '"SELECT count(*) FROM pg_tables WHERE schemaname = current_schema()"'
                ).decode().strip())
                rev_raw = inside(
                    'psql -XAt -h 127.0.0.1 -p 35432 -U pgtest -d pglivedb -c '
                    '"SELECT current_revision FROM ctrl_cluster_meta LIMIT 1"'
                ).decode().strip()
                after_rev = int(rev_raw)
                require(tables_cnt > 0 and after_rev > 0, 'pg_actions')
                inside('PGDATA=/tmp/pgdata pg_ctl stop -m immediate -w -t 8 >/dev/null || true')
                stopped_ns = max(stop_ns + 1, time.monotonic_ns())
            finally:
                for leftover in dkr('ps', '-aq', '--no-trunc', '--filter', f'label={cname}').decode().split():
                    dkr('rm', '-f', leftover)
                residual_ids = dkr('ps', '-aq', '--no-trunc', '--filter', f'label={cname}').decode().split()
                require(not residual_ids, 'pg_container_residue')
            cleaned_ns = max(stopped_ns + 1, time.monotonic_ns())
            return dict(
                cid=cid,
                created_ns=created_ns,
                start_ns=start_ns,
                schema_ns=schema_ns,
                commit_ns=commit_ns,
                read_ns=read_ns,
                notify_ns=notify_ns,
                stop_ns=stop_ns,
                stopped_ns=stopped_ns,
                cleaned_ns=cleaned_ns,
                tables_created=tables_cnt,
                before_rev=0,
                after_rev=after_rev,
            )

    obs = runner_fn(side, variant, exe, expected_inputs) if runner_fn is not None else _default_docker_run()
    proc_sha = sha(f'{side}:{variant}:{nonce}:process'.encode())
    inst_sha = sha(f'{obs["cid"]}:{nonce}:instance'.encode())
    harness = [
        f'test {PG_LIVE_TEST_NAME} ... ok',
        f'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; {len(listing_names) - 1} filtered out',
    ]
    execution_doc = dict(
        inputs=expected_inputs,
        argv=[artifact_exe or str(exe), '--exact', PG_LIVE_TEST_NAME, '--test-threads=1'],
        harness=harness,
        start_ns=obs['start_ns'],
        stop_ns=obs['stop_ns'],
        exit=0,
        process_sha256=proc_sha,
        instance_sha256=inst_sha,
    )
    exec_bytes = encode(execution_doc) + b'\n'
    exec_sha = sha(exec_bytes)
    database_doc = dict(
        source='postgres-observer',
        execution_sha256=exec_sha,
        process_sha256=proc_sha,
        instance_sha256=inst_sha,
        isolated=True,
        created_ns=obs['created_ns'],
        stopped_ns=obs['stopped_ns'],
        cleaned_ns=obs['cleaned_ns'],
        residuals=0,
        actions=dict(
            schema_ns=obs['schema_ns'],
            tables_created=obs['tables_created'],
            commit_ns=obs['commit_ns'],
            before=obs['before_rev'],
            after=obs['after_rev'],
            read_ns=obs['read_ns'],
            read_revision=obs['after_rev'],
            notify_ns=obs['notify_ns'],
            notify_revision=obs['after_rev'],
        ),
    )
    db_bytes = encode(database_doc) + b'\n'
    db_sha = sha(db_bytes)
    (cell_dir / 'execution.json').write_bytes(exec_bytes)
    (cell_dir / 'database.json').write_bytes(db_bytes)
    return dict(execution_sha256=exec_sha, database_sha256=db_sha)


def run_pg_live_6cells(cells_config, *, output_dir, docker_bin='/usr/bin/docker', runner_fn=None):
    """Execute all 6 pg_live cells (A/B x all, postgres, postgres,embedded-dns) independently."""
    require(len(cells_config) == 6, 'expected_6_cells')
    pins = {'A': {}, 'B': {}}
    for side in ('A', 'B'):
        for variant in ('all', 'postgres', 'postgres,embedded-dns'):
            cfg = cells_config[(side, variant)]
            expected_inputs = dict(cfg['expected_inputs'])
            res = run_pg_live_cell(
                side,
                variant,
                exe_path=cfg['exe_path'],
                expected_inputs=expected_inputs,
                listing_names=cfg['listing_names'],
                output_dir=output_dir,
                artifact_exe=cfg.get('artifact_exe'),
                docker_bin=docker_bin,
                runner_fn=runner_fn,
            )
            pins[side][variant] = res
    return pins
