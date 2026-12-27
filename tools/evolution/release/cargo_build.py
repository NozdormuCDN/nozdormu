"""G3.2 build side. Only the isolated Cargo target and private cache are writable."""

import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import time

from runner import CTRL, REPOSITORIES, WORKSPACE, encode, git, sha256

HOST = 'x86_64-unknown-linux-gnu'
RUST = '1.99.0'
MAIN = REPOSITORIES[:3]
LOCKED = ['--locked', '--offline']
FEATURES = {'default': [], 'all': ['--all-features']}
CTRL_FEATURES = {name: ['--features', name] for name in
                 ('postgres', 'embedded-dns', 'postgres,embedded-dns')}
MATRIX = {repo: FEATURES | (CTRL_FEATURES if repo == CTRL else {}) for repo in REPOSITORIES}


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def sources(root, dest=None):
    records = {}
    for name in REPOSITORIES:
        repo = root / name
        paths = [repo / f for f in ('Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml',
                 'clippy.toml', 'rustfmt.toml', 'deny.toml', '.cargo/config.toml')]
        paths.extend(p for p in (repo / 'crates').rglob('*')
                     if p.suffix in ('.rs', '.tmpl') or p.name in ('Cargo.toml', 'mode_parity.txt'))
        if name == 'lers':
            paths.append(repo / 'examples/lers.example.toml')
            for vector in ['lers-crypto/tests/fixtures/rfc9881', 'lers-proto/tests/fixtures/trust-anchor-ids']:
                paths.extend((repo / 'crates' / vector).glob('*.pem'))
        files = {}
        for p in paths:
            if p.resolve() != p:
                raise ValueError('symlink in build inputs')
            if not p.is_file():
                continue
            rel = str(p.relative_to(repo))
            files[rel] = digest(p)
            if dest:
                target = dest / name / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(p, target)
        records[name] = files
    return records


def prepare(work, source_root=WORKSPACE):
    snapshot = work / 'source'
    inputs = sources(source_root, snapshot)
    if inputs != sources(snapshot) or inputs != sources(source_root):
        raise ValueError('input drift during snapshot')
    records = {}
    for name, files in inputs.items():
        records[name] = {'head': git(source_root / name, 'rev-parse', 'HEAD').strip().decode(),
                         'source_sha256': sha256(encode(files).encode()),
                         'manifests': {p: h for p, h in files.items() if not p.endswith(('.rs', '.pem', '.tmpl'))},
                         'toolchain': RUST, 'features': MATRIX[name]}
    # Do not copy the user's Cargo config, credential files, or package-cache state.
    shutil.copytree(Path.home() / '.cargo/registry', work / 'cargo/registry', symlinks=True)
    cache = work / 'cargo/registry/cache'
    if (cache / 'mirrors.tuna.tsinghua.edu.cn-4dc01642fd091eda').is_dir():
        # This identifies the existing sparse cache. Networking remains disabled.
        (work / 'cargo/config.toml').write_text(
            "[source.crates-io]\nreplace-with = 'mirror'\n[source.mirror]\n"
            "registry = 'sparse+https://mirrors.tuna.tsinghua.edu.cn/crates.io-index/'\n")
    (work / 'targets').mkdir()
    return records


# G3-primary compare.json: Debian ca-certificates 20250419+deb13u1, not local additions.
PUBLIC_ROOTS = Path('/usr/share/ca-certificates/mozilla')
PUBLIC_ROOTS_SHA256 = 'fb57126d3da920beaba783bb93c9492c9ef7e5e4f6f9df91a68caeb6d6594193'


def libtest_trust():
    if PUBLIC_ROOTS.resolve(strict=True) != PUBLIC_ROOTS:
        raise ValueError('unexpected public CA directory')
    files = sorted(PUBLIC_ROOTS.iterdir())
    if not files or any(p.is_symlink() or not p.is_file() or p.suffix != '.crt' for p in files):
        raise ValueError('invalid public CA inputs')
    fingerprint = sha256(encode({p.name: digest(p) for p in files}).encode())
    if fingerprint != PUBLIC_ROOTS_SHA256:
        raise ValueError('public CA inputs changed; review required')
    return dict(version=1, SSL_CERT_DIR=str(PUBLIC_ROOTS), count=len(files), public_bundle_sha256=fingerprint)


def run(work, repo, args, cwd='', timeout=1200):
    target = work / 'targets' / repo
    target.mkdir(exist_ok=True)
    cmd = ['bwrap', '--die-with-parent', '--unshare-all', '--new-session', '--clearenv',
           '--ro-bind', '/usr', '/usr', '--symlink', 'usr/bin', '/bin', '--symlink', 'usr/lib', '/lib',
           '--symlink', 'usr/lib64', '/lib64', '--dev', '/dev', '--proc', '/proc', '--tmpfs', '/tmp',
           '--ro-bind', work / 'source', '/src', '--chdir', str(Path('/src') / repo / cwd)]
    trust = None
    if args[0].startswith('/target/debug/deps/'):
        # Direct libtest listing and selected cases need neither toolchain nor host configuration.
        trust = libtest_trust()
        cmd.extend(['--ro-bind', target, '/target'])
        env = {'HOME': '/tmp', 'TMPDIR': '/tmp', 'PATH': '/usr/bin', 'CARGO_NET_OFFLINE': 'true',
               'SSL_CERT_DIR': trust['SSL_CERT_DIR']}
    else:
        rust = Path.home() / '.rustup/toolchains' / f'{RUST}-{HOST}'
        cmd.extend(['--ro-bind', '/etc/alternatives', '/etc/alternatives', '--ro-bind', rust, '/rust',
                    '--bind', work / 'cargo', '/cargo', '--bind', target, '/target'])
        env = {'HOME': '/tmp', 'PATH': '/rust/bin:/usr/bin', 'CARGO_HOME': '/cargo',
               'CARGO_NET_OFFLINE': 'true', 'CARGO_TARGET_DIR': '/target', 'CARGO_BUILD_JOBS': '16',
               'CARGO_INCREMENTAL': '0', 'CARGO_PROFILE_DEV_DEBUG': '0', 'RUSTDOCFLAGS': '-D warnings'}
    for key, value in env.items():
        cmd.extend(['--setenv', key, value])
    start = time.monotonic_ns()
    try:
        proc = subprocess.run([*cmd, '--', *args], stdin=subprocess.DEVNULL, capture_output=True,
                              timeout=timeout, env={'PATH': '/usr/bin'})
        code, output = proc.returncode, proc.stdout
    except subprocess.TimeoutExpired:
        code, output = None, b''
    record = {'argv': args, 'exit': code, 'duration_ns': time.monotonic_ns() - start}
    if trust is not None:
        if libtest_trust() != trust:
            raise ValueError('public CA inputs changed during test')
        record['trust'] = trust
    return record, output


def target_id(package, target):
    return '/'.join([package, target['kind'][0], target['name']])


def metadata(doc):
    features = {n['id']: n['features'] for n in doc['resolve']['nodes']}
    expected, filtered, docs, members = [], [], [], {}
    for p in doc['packages']:
        if p['id'] not in doc['workspace_members']:
            continue
        active = features[p['id']]
        members[p['name']] = {'features': active, 'available': sorted(p['features'])}
        for t in p['targets']:
            key = target_id(p['name'], t)
            if t['test']:
                missing = set(t.get('required-features', [])) - set(active)
                (filtered if missing else expected).append(key)
            if t['doctest']:
                docs.append(key)
    return {'expected': sorted(expected), 'filtered_targets': sorted(filtered),
            'doctests': sorted(docs), 'members': members}


def compile_cell(work, repo, flags):
    meta, data = run(work, repo, ['cargo', 'metadata', *LOCKED, '--format-version', '1',
                                 '--filter-platform', HOST, *flags])
    cell = {'metadata': meta, 'artifacts': {}}
    if meta['exit'] != 0:
        return cell
    doc = json.loads(data)
    cell.update(metadata(doc))
    packages = {p['id']: p['name'] for p in doc['packages'] if p['id'] in doc['workspace_members']}
    build, data = run(work, repo, ['cargo', 'test', *LOCKED, '--workspace', *flags,
                                  '--no-run', '--message-format=json'])
    cell['build'] = build
    if build['exit'] != 0:
        return cell
    for item in map(json.loads, data.splitlines()):
        if item['reason'] != 'compiler-artifact' or not item['profile']['test'] or not item['executable']:
            continue
        key = target_id(packages[item['package_id']], item['target'])
        exe = item['executable']
        if key in cell['artifacts'] or not re.fullmatch(r'/target/debug/deps/[\w-]+', exe):
            raise ValueError('duplicate or invalid test executable')
        binary = work / 'targets' / repo / exe.removeprefix('/target/')
        if binary.resolve() != binary:
            raise ValueError('invalid binary')
        cell['artifacts'][key] = {'exe': exe, 'sha256': digest(binary)}
    return cell


def check_commands(repo, members):
    fmt_members = [arg for name in sorted(members) for arg in ('-p', name)]
    commands = {'fmt': ['cargo', 'fmt', *fmt_members, '--', '--check'],
                'check': ['cargo', 'check', *LOCKED, '--workspace', '--all-targets', '--all-features']}
    if repo in MAIN:
        commands.update(
            clippy=['cargo', 'clippy', *LOCKED, '--workspace', '--all-targets', '--all-features',
                    '--', '-D', 'warnings'],
            doc=['cargo', 'doc', *LOCKED, '--workspace', '--no-deps', '--all-features'],
            policy=['cargo', 'run', *LOCKED, '--package', 'xtask', '--', 'deny'],
            deny_available=['cargo', 'deny', '--version'])
    return commands


def checks(work, repo, members):
    return {name: run(work, repo, args)[0] for name, args in check_commands(repo, members).items()}


def list_docs(work, repo, flags):
    step, out = run(work, repo, ['cargo', 'test', *LOCKED, '--workspace', *flags,
                                 '--doc', '--', '--list'])
    if step['exit'] == 0:
        lines = out.decode().splitlines()
        if not all(re.fullmatch(r'[\w: ()/.,#<>;-]+', line) or not line for line in lines):
            raise ValueError('unexpected doctest output')
        step['stdout'] = lines
    return step
