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
