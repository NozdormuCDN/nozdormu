"""G3.3 offline prefreeze diagnostics. No deployment, release lock or live claims."""
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
import tomllib

from collect import digest, fields, read, require
from runner import REPOSITORIES, encode, unique_object

TARGET = 'x86_64-unknown-linux-gnu'
RUST = Path(pwd.getpwuid(os.getuid()).pw_dir) / '.rustup/toolchains' / ('1.99.0-' + TARGET)
BINS = {'nozdormu-ctrl': 'nozdormu-ctrl', 'nozdormu-cli': 'nozdormu-ctrl',
        'nozdormu-dns': 'nozdormu-dns', 'nozdormu-edge': 'nozdormu-edge'}
XTASK_REPOS = {'nozdormu-ctrl', 'nozdormu-edge', 'nozdormu-dns', 'lers'}
SCOPE = 'change switches policy corpus sop resources recovery source_review'
ARCHIVE = 'distribution.tar'
EPOCH = 946684800
LOGICAL_ROOT = '/build'
REGISTRY = 'registry+https://github.com/rust-lang/crates.io-index'
VENDOR_ARGS = ['--config', 'source.crates-io.replace-with="offline"',
               '--config', 'source.offline.directory="/vendor"']
SANDBOX = ['/usr/bin/bwrap', '--unshare-all', '--die-with-parent', '--new-session',
           '--ro-bind', '/usr', '/usr', '--symlink', 'usr/lib', '/lib',
           '--symlink', 'usr/lib64', '/lib64', '--symlink', 'usr/bin', '/bin',
           '--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp', '--clearenv']


def _pin(value):
    require(isinstance(value, str) and re.fullmatch('[a-f0-9]{64}', value) and value != '0' * 64)
    return value


def _absolute(path):
    require(path.is_absolute() and path.resolve(strict=True) == path and path.is_dir())


def _hash(path):
    require(path.is_file() and not path.is_symlink())
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def _run(argv, timeout=30):
    # Even the launcher gets no caller PATH, compiler flags, Git settings or credentials.
    return subprocess.run(argv, cwd='/', env={}, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          timeout=timeout, check=True).stdout


def _git(repo, *args):
    return _run([*SANDBOX, '--ro-bind', repo, '/repo', '--chdir', '/repo',
                 '--setenv', 'GIT_ALLOW_PROTOCOL', '', '--setenv', 'GIT_NO_LAZY_FETCH', '1',
                 '--setenv', 'GIT_NO_REPLACE_OBJECTS', '1', '--', '/usr/bin/git',
                 '--no-optional-locks', '-c', 'core.fsmonitor=false', '-c',
                 'core.hooksPath=/dev/null', *args])


def _clean_tree(repo):
    _absolute(repo / '.git')
    head = _git(repo, 'rev-parse', '--verify', 'HEAD^{commit}').decode().strip()
    require(re.fullmatch('[0-9a-f]{40}(?:[0-9a-f]{24})?', head))
    tree = {}
    for entry in _git(repo, 'ls-tree', '-rz', head).split(b'\0')[:-1]:
        attrs, path = entry.decode().split('\t', 1)
        mode, kind, oid = attrs.split()
        require(kind == 'blob' and mode in ('100644', '100755') and len(oid) == len(head))
        tree[path] = (mode, oid)
    index = _git(repo, 'ls-files', '--stage', '-z').split(b'\0')[:-1]
    require(index == [f'{m} {oid} 0\t{p}'.encode() for p, (m, oid) in sorted(tree.items())])
    return head, tree


def _files(repo, tree=None, *, source_copy=False, vendor_source=False):
    # Enumerate ignored files too. Git status alone can miss skip-worktree or stale outputs.
    records = {}
    for directory, dirs, files in os.walk(repo, onerror=_raise):
        base = Path(directory)
        if tree is not None and base == repo:
            dirs.remove('.git')
        for name in dirs:
            path = base / name
            require(not path.is_symlink() and name != '.git')
            if name == 'target':
                # Published cc source modules are not Cargo build directories.
                require(vendor_source and tree is None and not source_copy and
                        path.relative_to(repo).as_posix() in (
                            'cc-1.12.0/src/target', 'cc-1.13.0/src/target', 'cc-1.14.0/src/target') and
                        {p.name for p in path.iterdir()} == {'apple.rs', 'generated.rs', 'llvm.rs', 'parser.rs'} and
                        all(stat.S_ISREG(p.lstat().st_mode) for p in path.iterdir()))
        for name in files:
            path = base / name
            relative = path.relative_to(repo).as_posix()
            info = path.lstat()
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
            if base.name == '.cargo' and name.startswith('config'):
                if vendor_source and tree is None and not source_copy:
                    require(name == 'config.toml' and len(Path(relative).parts) == 3)
                    with path.open('rb') as stream:
                        require(isinstance(tomllib.load(stream), dict))
                else:
                    require((tree is not None or source_copy) and repo.name in XTASK_REPOS
                            and relative == '.cargo/config.toml')
                    with path.open('rb') as stream:
                        require(tomllib.load(stream) == {'alias': {'xtask': 'run --package xtask --'}})
            mode = '100755' if info.st_mode & 0o111 else '100644'
            if tree is not None:
                require(relative in tree)
                algorithm = hashlib.sha256 if len(tree[relative][1]) == 64 else hashlib.sha1
                blob = algorithm(f'blob {info.st_size}\0'.encode(), usedforsecurity=False)
                with path.open('rb') as stream:
                    hashlib.file_digest(stream, lambda: blob)
                require(tree[relative] == (mode, blob.hexdigest()))
            records[relative] = [mode, _hash(path)]
    if tree is not None:
        require(records.keys() == tree.keys())
    return records


def _raise(error):
    raise error


def _dependencies(table):
    for key, value in table.items():
        if key in ('dependencies', 'dev-dependencies', 'build-dependencies', 'replace'):
            for name, spec in value.items():
                if isinstance(spec, dict):
                    require('git' not in spec)
                    if 'path' in spec:
                        yield spec.get('package', name), spec['path']
        elif key == 'patch':
            for patches in value.values():
                yield from _dependencies({'dependencies': patches})
        elif isinstance(value, dict):
            yield from _dependencies(value)


def _registry(locks):
    packages = {}
    for package in locks:
        if 'source' in package:
            require(package['source'] == REGISTRY)
            key = package['name'] + '@' + package['version']
            require(key not in packages)
            packages[key] = _pin(package['checksum'])
    return packages


def _inventory(root):
    _absolute(root)
    require({p.name for p in root.iterdir()} == set(REPOSITORIES))
    repos, manifests = {}, {}
    for name in REPOSITORIES:
        repo = root / name
        head, tree = _clean_tree(repo)
        files = _files(repo, tree)
        require({'Cargo.toml', 'Cargo.lock'} <= files.keys())
        locks = tomllib.loads((repo / 'Cargo.lock').read_text('utf-8'))['package']
        require(locks)
        cargo = {p: v[1] for p, v in files.items() if Path(p).name == 'Cargo.toml'}
        for path in cargo:
            manifest = repo / path
            manifests[manifest] = tomllib.loads(manifest.read_text('utf-8'))
        release = manifests[repo / 'Cargo.toml'].get('profile', {}).get('release', {})
        repos[name] = dict(head=head, files_sha256=digest(files), lock_sha256=files['Cargo.lock'][1],
                           release_profile=release, external_packages=_registry(locks),
                           manifests=cargo, path_dependencies=[])
    for manifest, data in sorted(manifests.items()):
        relative = manifest.relative_to(root)
        for package, path in _dependencies(data):
            require(isinstance(path, str) and not Path(path).is_absolute())
            destination = Path(os.path.normpath(manifest.parent / path)) / 'Cargo.toml'
            require(destination in manifests and manifests[destination]['package']['name'] == package)
            repos[relative.parts[0]]['path_dependencies'].append(
                [str(relative), package, str(destination.relative_to(root))])
    for owner, peer, required in [('nozdormu-ctrl', 'nozdormu-dns', 'nozdormu-dns-wire'),
                                  ('nozdormu-dns', 'nozdormu-ctrl', 'nozdormu-proto')]:
        require(any(package == required and path == f'{peer}/crates/{required}/Cargo.toml'
                    for _, package, path in repos[owner]['path_dependencies']))
    for binary, repo in BINS.items():
        package = root / repo / 'crates' / binary / 'Cargo.toml'
        require(manifests[package]['package']['name'] == binary)
    return repos


def _vendor(directory, expected, sources):
    _absolute(directory)
    actual = _files(directory, vendor_source=True)
    require(digest(actual) == _pin(expected))
    required = {}
    for repos in sources.values():
        for repo in repos.values():
            for key, checksum in repo['external_packages'].items():
                require(required.setdefault(key, checksum) == checksum)
    contents = {}
    for relative, (_, sha) in actual.items():
        top, child = relative.split('/', 1)
        contents.setdefault(top, {})[child] = sha
    seen = set()
    for top, files in contents.items():
        package = directory / top
        require('Cargo.toml' in files and '.cargo-checksum.json' in files)
        meta = tomllib.loads((package / 'Cargo.toml').read_text('utf-8'))['package']
        key = meta['name'] + '@' + meta['version']
        require(key in required and key not in seen)
        if top in ('cc-1.12.0', 'cc-1.13.0', 'cc-1.14.0'):
            require(key == 'cc@' + top.split('-', 1)[1])
        seen.add(key)
        checks = json.loads((package / '.cargo-checksum.json').read_bytes(), object_pairs_hook=unique_object)
        fields(checks, 'package files')
        del files['.cargo-checksum.json']
        require(checks['package'] == required[key] and checks['files'] == files)
    require(seen == required.keys() and seen)
    return expected


def _tools():
    paths = [Path('/usr/bin') / name for name in ('bwrap', 'git', 'gcc', 'ld', 'as', 'ar')]
    paths += [RUST / 'bin' / name for name in ('rustc', 'cargo')]
    paths += [p for p in (RUST / 'lib').glob('*.so*') if p.is_file()]
    paths += list((RUST / 'lib/rustlib' / TARGET / 'lib').glob('*.rlib'))
    paths += [Path('/usr/lib/x86_64-linux-gnu') / name for name in
              ('libc.so.6', 'libm.so.6', 'libgcc_s.so.1', 'crti.o', 'crtn.o', 'Scrt1.o')]
    versions = {}
    for tool in ('gcc', 'ld', 'ar'):
        versions[tool] = _run(['/usr/bin/' + tool, '--version']).decode().splitlines()[0]
    for tool in ('rustc', 'cargo'):
        version = _run([RUST / 'bin' / tool, '-vV']).decode()
        require(version.startswith(tool + ' 1.99.0 ') and 'host: ' + TARGET in version)
        versions[tool] = version
    return dict(versions=versions, files={p.name: _hash(p.resolve(strict=True)) for p in paths})


def _environment(base):
    # With --target, RUSTFLAGS skips host build scripts. Host and target share this triple.
    return {'PATH': '/rust/bin:/usr/bin', 'LC_ALL': 'C', 'TZ': 'UTC', 'HOME': base + '/work/home',
            'CARGO_HOME': base + '/work/cargo', 'CARGO_TARGET_DIR': base + '/work/target',
            'CARGO_BUILD_JOBS': '1', 'CARGO_INCREMENTAL': '0', 'CARGO_NET_OFFLINE': 'true', 'RUSTC': '/rust/bin/rustc',
            'SOURCE_DATE_EPOCH': str(EPOCH), 'CC': '/usr/bin/gcc', 'AR': '/usr/bin/ar',
            'CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER': '/usr/bin/gcc',
            'CFLAGS': f'-march=x86-64 -ffile-prefix-map={base}=/src',
            'RUSTFLAGS': (f'--remap-path-prefix={base}=/src -Ctarget-cpu=x86-64 -Clinker=/usr/bin/gcc '
                          '-Cllvm-args=--rng-seed=20260401 -Cllvm-args=--threads=1')}


def _cargo(repo, vendored):
    args = ['/rust/bin/cargo', 'build', '--locked', '--offline', '--release', '--jobs=1',
            '--target', TARGET, '--message-format=json']
    for binary, owner in BINS.items():
        if repo == owner:
            args.extend(['--package', binary, '--bin', binary])
    if repo == 'nozdormu-ctrl':
        args.extend(['--features', 'nozdormu-ctrl/postgres'])
    return args + (VENDOR_ARGS if vendored else [])


def prepare(root, scope, *, vendor=None, vendor_sha256=None):
    """Produce a review proposal only. Approval must be supplied out of band."""
    _absolute(root)
    require({p.name for p in root.iterdir()} == {'A', 'B'})
    fields(scope, 'origin ' + SCOPE)
    require(scope['origin'] in ('fixture', 'owner-reviewed-offline'))
    for key in SCOPE.split():
        _pin(scope[key])
    inputs = {side: _inventory(root / side) for side in ('A', 'B')}
    require((vendor is None) == (vendor_sha256 is None))
    if vendor is not None:
        require(not vendor.is_relative_to(root) and not root.is_relative_to(vendor))
        _vendor(vendor, vendor_sha256, inputs)
    if scope['origin'] == 'owner-reviewed-offline':
        for repos in inputs.values():
            paths = {row[2] for row in repos['nozdormu-ctrl']['path_dependencies']}
            for suffix in ('wire', 'geo', 'dnssec', 'gslb', 'server'):
                require(f'nozdormu-dns/crates/nozdormu-dns-{suffix}/Cargo.toml' in paths)
    commands = {r: _cargo(r, vendor is not None) for r in BINS.values()}
    recipe = dict(vendor_sha256=vendor_sha256, target=TARGET, profile='release',
                  features='defaults+nozdormu-ctrl/postgres', feature_source='cargo:compiler-artifact',
                  logical_root=LOGICAL_ROOT, environment=_environment(LOGICAL_ROOT), commands=commands,
                  archive='ustar-sorted-0755', implementation_sha256=_hash(Path(__file__)))
    return dict(mode='prefreeze', scope=dict(scope), sources=inputs, recipe=recipe, tools=_tools())


def _verify_copy(root, inventory):
    require({p.name for p in root.iterdir()} == set(REPOSITORIES))
    for name in REPOSITORIES:
        _absolute(root / name)
        require(digest(_files(root / name, source_copy=True)) == inventory[name]['files_sha256'])


def _artifacts(messages, binaries, base):
    features = {}
    for line in messages.splitlines():
        event = json.loads(line, object_pairs_hook=unique_object)
        if event['reason'] != 'compiler-artifact' or not event.get('executable'):
            continue
        binary = event['target']['name']
        require(binary in binaries and binary not in features)
        expected = base + '/work/target/' + TARGET + '/release/' + binary
        require(event['fresh'] is False and event['target']['kind'] == ['bin'] and
                event['executable'] == expected and expected in event['filenames'] and
                event['profile']['test'] is False and event['manifest_path'] ==
                f'{base}/src/{BINS[binary]}/crates/{binary}/Cargo.toml')
        features[binary] = sorted(event['features'])
        if binary == 'nozdormu-ctrl':
            require('postgres' in features[binary] and 'embedded-dns' not in features[binary])
    require(features.keys() == set(binaries))
    return features


# Capture only reviewed Cargo artifacts. In particular build-script-executed
# contains environment values, and compiler-message may contain source text.
_ALLOCATORS = ('mimalloc', 'libmimalloc-sys')
_CAPTURE_ERRORS = (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError, RecursionError)


def _artifact_lines(messages, repo, *, artifacts_only=False):
    lines, libs, finished = [], {p: [] for p in _ALLOCATORS}, False
    binaries = [b for b in BINS if BINS[b] == repo]
    out = f'{LOGICAL_ROOT}/work/target/'
    outputs = (out + 'release/', out + TARGET + '/release/')
    for line in messages.splitlines(keepends=True):
        require(not finished and line.endswith(b'\n'))
        event = json.loads(line.decode(), object_pairs_hook=unique_object)
        if artifacts_only:
            require(event['reason'] == 'compiler-artifact')
        if event['reason'] == 'build-finished':
            fields(event, 'reason success')
            require(event['success'] is True)
            finished = True
            continue
        if event['reason'] in ('compiler-message', 'build-script-executed'):
            continue
        require(event['reason'] == 'compiler-artifact')
        fields(event, 'reason package_id manifest_path target profile features filenames executable fresh')
        target = event['target']
        fields(target, 'kind crate_types name src_path edition doc doctest test' +
               (' required-features' if 'required-features' in target else ''))
        fields(event['profile'], 'opt_level debuginfo debug_assertions overflow_checks test')
        profile = event['profile']
        require(type(event['fresh']) is bool and profile['test'] is False and
                all(type(target[k]) is bool for k in ('doc', 'doctest', 'test')) and
                all(type(profile[k]) is bool for k in ('debug_assertions', 'overflow_checks')) and
                profile['opt_level'] in ('0', '1', '2', '3', 's', 'z') and
                type(profile['debuginfo']) in (type(None), int, str) and
                profile['debuginfo'] in (None, 0, 1, 2, 'line-tables-only', 'line-directives-only'))
        for values in (event['features'], target['kind'], target['crate_types'], target.get('required-features', [])):
            require(isinstance(values, list) and len(set(values)) == len(values) and
                    all(re.fullmatch(r'[\w.+:-]+', v) for v in values))
        require(re.fullmatch(r'[\w.-]+', target['name']) and target['edition'] in ('2015', '2018', '2021', '2024'))
        manifest, package = event['manifest_path'], event['package_id']
        require(manifest.endswith('/Cargo.toml') and manifest.startswith(('/vendor/', LOGICAL_ROOT + '/src/')))
        root = manifest.removesuffix('/Cargo.toml')
        require(target['src_path'].startswith(root + '/'))
        require(isinstance(event['filenames'], list) and event['filenames'] and
                len(set(event['filenames'])) == len(event['filenames']) and
                all(f.startswith(outputs) for f in event['filenames']))
        for path in (manifest, target['src_path'], *event['filenames']):
            require(re.fullmatch(r'/[\w./+-]+', path) and str(Path(path)) == path and '..' not in Path(path).parts)
        if manifest.startswith('/vendor/'):
            match = re.fullmatch(re.escape(REGISTRY) + r'#([\w-]+)@([\w.+-]+)', package)
            require(match and root == f'/vendor/{match[1]}-{match[2]}')
        else:
            require(root.removeprefix(LOGICAL_ROOT + '/src/').split('/')[0] in REPOSITORIES)
            require(re.fullmatch(re.escape('path+file://' + root) + r'#[\w.+@-]+', package))
        name = target['name']
        require(target['kind'] and target['crate_types'])
        if event['executable'] is not None or target['kind'] == ['bin']:
            root = f'{LOGICAL_ROOT}/src/{repo}/crates/{name}'
            require(name in binaries and target['kind'] == target['crate_types'] == ['bin']
                    and event['fresh'] is False and manifest == root + '/Cargo.toml'
                    and target['src_path'] == root + '/src/main.rs'
                    and re.fullmatch(re.escape('path+file://' + root) + r'#\d+\.\d+\.\d+', package)
                    and event['filenames'] == [event['executable']] == [outputs[1] + name]
                    and event['profile']['opt_level'] == '3')
        for lib in _ALLOCATORS:
            if name == lib.replace('-', '_') and target['kind'] == ['lib']:
                require(re.fullmatch(re.escape(REGISTRY + '#' + lib) + r'@\d+\.\d+\.\d+', package)
                        and target['crate_types'] == ['lib'] and event['profile']['opt_level'] == '3'
                        and manifest.startswith('/vendor/') and target['src_path'] == root + '/src/lib.rs')
                libs[lib].append(event)
        lines.append(line)
    if not artifacts_only:
        require(finished)
    return b''.join(lines), libs


def _library_suffix(event):
    name = event['target']['name']
    prefix = f'{LOGICAL_ROOT}/work/target/{TARGET}/release/deps/lib{name}-'
    suffix, = [f[len(prefix):-5] for f in event['filenames'] if f.startswith(prefix) and f.endswith('.rlib')]
    require(re.fullmatch('[a-f0-9]{16}', suffix))
    require(set(event['filenames']) <= {prefix + suffix + ext for ext in ('.rlib', '.rmeta')})
    return suffix


def _unit(release, package, stem, suffix, features, child=None):
    relative = f'.fingerprint/{package}-{suffix}/{stem}'
    path = release / relative
    _absolute(path.parent)
    source = path.with_name(stem + '.json')
    require(stat.S_ISREG(source.lstat().st_mode) and source.stat().st_size <= 1 << 20)
    data = source.read_bytes()
    unit = json.loads(data, object_pairs_hook=unique_object)
    require(unit['local'][0]['CheckDepInfo']['dep_info'] ==
            f'{TARGET}/release/.fingerprint/{package}-{suffix}/dep-{stem}')
    require(json.loads(unit['features']) == sorted(features))
    # Do not export rustflags, environment, dep-info text or unrelated dependencies.
    record = dict(unit=relative + '.json', unit_sha256=hashlib.sha256(data).hexdigest(), features=sorted(features))
    if child:
        edges = [d[3] for d in unit['deps'] if d[1] == child]
        require(len(edges) == 1 and type(edges[0]) is int)
        record.update(child=child, fingerprint=edges[0])
    if stem.startswith('lib-'):
        require(stat.S_ISREG(path.lstat().st_mode) and path.stat().st_size == 16)
        short = path.read_bytes()
        require(re.fullmatch(b'[0-9a-f]{16}', short))
        record.update(short=short.decode(), short_sha256=hashlib.sha256(short).hexdigest())
    return record


def _bindings(release, bins, libs):
    records, missing = {}, []
    deps = release / 'deps'
    for package, events in libs.items():
        if len(events) != 1:
            missing.append(package + (':ambiguous-event' if events else ':missing-event'))
            continue
        try:
            reason = ':library-filenames'
            event = events[0]
            name = package.replace('-', '_')
            suffix = _library_suffix(event)
            reason = ':library-fingerprint'
            row = _unit(release, package, 'lib-' + name, suffix, event['features'],
                        'libmimalloc_sys' if package == 'mimalloc' else None)
            reason = ':dep-info'
            _absolute(deps)
            info = deps / f'{name}-{suffix}.d'
            require(stat.S_ISREG(info.lstat().st_mode) and info.stat().st_size <= 1 << 20)
            data = info.read_bytes()
            target, inputs = data.split(b'\n', 1)[0].decode().split(': ', 1)
            require(target == f'{LOGICAL_ROOT}/work/target/{TARGET}/release/deps/{info.name}' and
                    event['target']['src_path'] in inputs.split())
            records[package] = dict(row, package_id=event['package_id'], fresh=event['fresh'],
                                    dep_info_sha256=hashlib.sha256(data).hexdigest())
        except _CAPTURE_ERRORS:
            missing.append(package + reason)
    for binary, item in bins.items():
        try:
            reason = ':deps-binary'
            _absolute(deps)
            stem = binary.replace('-', '_') + '-'
            suffix, = [p.name[len(stem):] for p in deps.glob(stem + '*')
                       if re.fullmatch(stem + '[a-f0-9]{16}', p.name) and not p.is_symlink()
                       and p.stat().st_size == item['bytes'] and _hash(p) == item['sha256']]
            reason = ':bin-fingerprint'
            records[binary] = dict(_unit(release, binary, 'bin-' + binary, suffix, item['features'], 'mimalloc'),
                                   deps_binary='deps/' + stem + suffix)
        except _CAPTURE_ERRORS:
            missing.append(binary + reason)
    for name in (*bins, 'mimalloc'):
        child = 'libmimalloc-sys' if name == 'mimalloc' else 'mimalloc'
        if name in records and child in records and records[name]['fingerprint'] != int.from_bytes(
                bytes.fromhex(records[child]['short']), 'little'):
            missing.append(name + ':wrong-edge')
    return records, missing


def _seal(path, data):
    with open(path, 'xb', opener=lambda name, flags: os.open(name, flags, 0o600)) as stream:
        require(stream.write(data) == len(data))
        stream.flush()
        os.fchmod(stream.fileno(), 0o400)
        os.fsync(stream.fileno())
    pin = hashlib.sha256(data).hexdigest()
    require(_hash(path) == pin)
    return pin


def _capture(directory, raw, release, repo, inputs_sha256, source, command, messages, features):
    try:
        artifacts, libs = _artifact_lines(messages, repo)
    except _CAPTURE_ERRORS:
        return dict(capture_missing=['invalid-or-unsupported-cargo-stream'])
    require(repo in BINS.values() and command in (_cargo(repo, False), _cargo(repo, True)))
    require(release.parts[-3:] == ('target', TARGET, 'release') and directory.name == raw.name)
    stage = directory / repo
    stage.mkdir(mode=0o700)
    pin = _seal(stage / 'compiler-artifact.jsonl', artifacts)
    bins = {b: dict(features=features[b], bytes=(raw / b).stat().st_size, sha256=_hash(raw / b))
            for b in BINS if BINS[b] == repo}
    units, missing = _bindings(release, bins, libs)
    manifest = dict(round=raw.name, repository=repo, inputs_sha256=inputs_sha256, lock_sha256=source['lock_sha256'],
                    command=command, target=TARGET, target_sha256=digest(str(release.parents[1])),
                    stdout_sha256=hashlib.sha256(messages).hexdigest(), stdout_bytes=len(messages),
                    artifacts_sha256=pin, artifacts_bytes=len(artifacts), exit_code=0, build_finished=True,
                    bins=bins, units=units, missing=missing)
    receipt = _seal(stage / 'stage.json', encode(manifest).encode())
    return dict(capture_sha256=receipt, capture_missing=missing, stdout_bytes=len(messages))


def _pack(raw):
    with tarfile.open(raw / ARCHIVE, 'x', format=tarfile.USTAR_FORMAT) as archive:
        for binary in sorted(BINS):
            entry = tarfile.TarInfo(binary)
            entry.mode, entry.mtime, entry.size = 0o755, EPOCH, (raw / binary).stat().st_size
            with (raw / binary).open('rb') as stream:
                archive.addfile(entry, stream)


def _build(source, raw, inventory, vendor, vendor_sha256, capture=None, inputs_sha256=None):
    if capture is not None:
        require(re.fullmatch('[AB]-[12]', raw.name) and source.name == raw.name[0])
        _pin(inputs_sha256)
        capture = capture / raw.name
        capture.mkdir(mode=0o700)
    raw.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(prefix='g3-', dir=raw) as tmp:
        run = Path(tmp)
        src, work = run / 'src', run / 'work'
        shutil.copytree(source, src, symlinks=True, ignore=shutil.ignore_patterns('.git'))
        _verify_copy(src, inventory)
        work.mkdir()
        for name in ('home', 'cargo', 'target'):
            (work / name).mkdir()
        # Each build has its own mounts. Keep physical paths distinct without
        # putting a random directory name in Cargo's rustflags fingerprint.
        base = LOGICAL_ROOT
        args = [*SANDBOX, '--ro-bind', RUST, '/rust', '--ro-bind', src, base + '/src',
                '--bind', work, base + '/work']
        if vendor is not None:
            snapshot = run / 'vendor'
            shutil.copytree(vendor, snapshot, symlinks=True)
            require(digest(_files(snapshot, vendor_source=True)) == vendor_sha256)
            args += ['--ro-bind', snapshot, '/vendor']
        for key, value in _environment(base).items():
            args += ['--setenv', key, value]
        target = work / 'target'
        release = target / TARGET / 'release'
        require(not any(target.iterdir()))
        features, cargo_messages = {}, {}
        for repo in dict.fromkeys(BINS.values()):
            binaries = [b for b in BINS if BINS[b] == repo]
            require(not any(os.path.lexists(release / b) for b in binaries))
            command = _cargo(repo, vendor is not None)
            messages = _run([*args, '--chdir', base + '/src/' + repo, '--', *command], 1800)
            found = _artifacts(messages, binaries, base)
            if capture is not None:
                require(all(re.fullmatch(r'[\w.+:-]+', f) for flags in found.values() for f in flags))
            features.update(found)
            cargo_messages[repo] = dict(exit_code=0, stdout_sha256=hashlib.sha256(messages).hexdigest())
            for binary in binaries:
                executable = release / binary
                require(executable.resolve(strict=True) == executable and executable.is_file()
                        and executable.stat().st_mode & 0o111)
                with executable.open('rb') as stream:
                    require(stream.read(4) == b'\x7fELF')
                shutil.copyfile(executable, raw / binary)
                (raw / binary).chmod(0o755)
            if capture is not None:
                cargo_messages[repo].update(_capture(capture, raw, release, repo, inputs_sha256,
                                                     inventory[repo], command, messages, features))
        _verify_copy(src, inventory)
        _pack(raw)
        return dict(root_sha256=digest(str(run)), target_sha256=digest(str(target)),
                    features=features, cargo=cargo_messages,
                    sha256={p: _hash(raw / p) for p in (*BINS, ARCHIVE)})


def _equal(left, right):
    with left.open('rb') as a, right.open('rb') as b:
        while True:
            block = a.read(1 << 20)
            if block != b.read(1 << 20):
                return False
            if not block:
                return True


def build_pair(root, output, scope, *, approved_sha256, vendor=None, vendor_sha256=None,
               capture=None, candidate_output=None):
    """Run four serial builds. Both positive and negative diagnostics remain blocked."""
    _absolute(output.parent)
    _absolute(root)
    require(output.name not in ('', '..') and not output.is_relative_to(root))
    if vendor is not None:
        require(not output.is_relative_to(vendor.resolve()))
    output.mkdir(mode=0o700)
    result = dict(mode='prefreeze', frozen=False, recommend_release=False, runs={}, differences={},
                  blockers=['live-A-unverified', 'recovery-unverified', 'CI-unverified',
                            'native-closure-unverified', 'scope-unverified'])
    try:
        proposal = prepare(root, scope, vendor=vendor, vendor_sha256=vendor_sha256)
        require(digest(proposal) == _pin(approved_sha256))
        (output / 'inputs.json').write_text(encode(proposal), encoding='utf-8')
        result['inputs_sha256'] = approved_sha256
        if scope['origin'] == 'fixture':
            result['blockers'].append('fixture-only')
        if vendor is None and any(repo['external_packages'] for repos in proposal['sources'].values()
                                  for repo in repos.values()):
            result['blockers'].append('offline-dependencies-unavailable')
            return result
        if proposal['scope']['origin'] == 'owner-reviewed-offline' and capture is None:
            result['blockers'].append('capture-required')
            return result
        options = {}
        if capture is not None:
            require(proposal['scope']['origin'] == 'owner-reviewed-offline')
            _absolute(capture.parent)
            info = capture.parent.stat()
            require(info.st_uid == os.getuid() and not info.st_mode & 0o077 and capture.name not in ('', '..'))
            for other in (output, root, vendor, RUST, Path('/usr')):
                if other is not None:
                    require(not capture.is_relative_to(other) and not other.is_relative_to(capture))
            capture.mkdir(mode=0o700)
            options = dict(capture=capture, inputs_sha256=approved_sha256)
        for side in ('A', 'B'):
            runs = result['runs'][side] = []
            first, second = [output / f'{side}-{i}' for i in (1, 2)]
            for raw in (first, second):
                runs.append(_build(root / side, raw, proposal['sources'][side], vendor, vendor_sha256, **options))
                if capture is not None and any(r['capture_missing'] for r in runs[-1]['cargo'].values()):
                    result['blockers'].append('incomplete-capture')
                    return result
            require(runs[0]['features'] == runs[1]['features'])
            result['differences'][side] = [name for name in (*BINS, ARCHIVE)
                                           if runs[0]['sha256'][name] != runs[1]['sha256'][name]
                                           or not _equal(first / name, second / name)]
        for key in ('root_sha256', 'target_sha256'):
            require(len({run[key] for runs in result['runs'].values() for run in runs}) == 4)
        final = prepare(root, scope, vendor=vendor, vendor_sha256=vendor_sha256)
        require(digest(final) == approved_sha256)
        result['byte_identical'] = not any(result['differences'].values())
        if not result['byte_identical']:
            result['blockers'].append('different-builds')
        if candidate_output is not None and result['byte_identical']:
            cands = emit_candidate_locks(root, candidate_output)
            result['pair_sha256'] = cands['pair_sha256']
        return result
    except Exception as error:
        result['blockers'].append('incomplete-' + type(error).__name__)
        if isinstance(error, subprocess.CalledProcessError):
            result['exit_code'] = error.returncode
        raise
    finally:
        (output / 'result.json').write_text(encode(result), encoding='utf-8')


def emit_candidate_locks(root, out_dir):
    """Emit A_candidate.json, B_candidate.json, and pair_sha256 without mutating frozen A/B."""
    _absolute(root)
    require({p.name for p in root.iterdir()} == {'A', 'B'})
    out_dir = Path(out_dir)
    _absolute(out_dir.parent)
    require(out_dir.name not in ('', '..') and not out_dir.is_relative_to(root))
    if out_dir.exists():
        _absolute(out_dir)
    else:
        out_dir.mkdir(mode=0o700)
    locks = {}
    for side in ('A', 'B'):
        inv = _inventory(root / side)
        locks[side] = {
            'repositories': {
                name: {
                    'clean': True,
                    'head': row['head'],
                    'lock_sha256': row['lock_sha256'],
                    'source_sha256': row['files_sha256'],
                    'manifest_sha256': row['manifests']['Cargo.toml'],
                }
                for name, row in inv.items()
            }
        }
    require(locks['A'] != locks['B'])
    pair_sha256 = digest([locks['A'], locks['B']])
    (out_dir / 'A_candidate.json').write_text(encode(locks['A']), encoding='utf-8')
    (out_dir / 'B_candidate.json').write_text(encode(locks['B']), encoding='utf-8')
    return {
        'A_candidate': str(out_dir / 'A_candidate.json'),
        'B_candidate': str(out_dir / 'B_candidate.json'),
        'A_candidate_sha256': digest(locks['A']),
        'B_candidate_sha256': digest(locks['B']),
        'pair_sha256': pair_sha256,
    }


ROLES = {'301': 'nozdormu-ctrl', '302': 'nozdormu-dns', '303': 'nozdormu-edge',
         '304': 'nozdormu-edge', '305': 'nozdormu-edge', '306': 'origin-script',
         '307': 'client-tools'}


def check_preimage(output, record, *, approved_sha256, record_sha256):
    """Cross-check a separately pinned, sanitized read-back receipt, never a live attestation."""
    _absolute(output)
    inputs = read(output / 'inputs.json')
    result = read(output / 'result.json')
    require(digest(inputs) == _pin(approved_sha256) == result['inputs_sha256'])
    require(inputs['mode'] == result['mode'] == 'prefreeze' and result['byte_identical'] is True
            and result['frozen'] is False and result['differences'] == {'A': [], 'B': []})
    require(digest(record) == _pin(record_sha256))
    fields(record, 'origin inputs_sha256 result_sha256 exclusive_generation evidence_sha256 hard_failures '
                   'ctrl_dns_revision dns_revision roles recovery_sha256')
    require(record['result_sha256'] == digest(result))
    require(record['origin'] == inputs['scope']['origin'] and record['inputs_sha256'] == approved_sha256)
    require(record['recovery_sha256'] == inputs['scope']['recovery'])
    _pin(record['evidence_sha256'])
    for key in ('exclusive_generation', 'ctrl_dns_revision', 'dns_revision'):
        require(type(record[key]) is int and record[key] > 0)
    require(record['hard_failures'] == [] and record['ctrl_dns_revision'] == record['dns_revision'])
    fields(record['roles'], ' '.join(ROLES))
    first, second = result['runs']['A']
    require(first['root_sha256'] != second['root_sha256'] and first['target_sha256'] != second['target_sha256'])
    require(first['features'] == second['features'] and first['sha256'] == second['sha256'])
    require(set(first['features']) == set(BINS) and set(first['sha256']) == {*BINS, ARCHIVE})
    for name in (*BINS, ARCHIVE):
        for run in ('A-1', 'A-2'):
            _absolute(output / run)
            require(_hash(output / run / name) == first['sha256'][name])
    instances = set()
    for role, artifact in ROLES.items():
        item = record['roles'][role]
        fields(item, 'artifact instance_sha256 running_sha256 expected_sha256 feature_sha256 '
                     'policy_sha256 switches_sha256 preimage_sha256 readback_sha256')
        require(item['artifact'] == artifact)
        for key in item.keys() - {'artifact'}:
            _pin(item[key])
        require(item['instance_sha256'] not in instances)
        instances.add(item['instance_sha256'])
        require(item['policy_sha256'] == inputs['scope']['policy'] and
                item['switches_sha256'] == inputs['scope']['switches'])
        require(item['expected_sha256'] == item['running_sha256'] == item['preimage_sha256']
                == item['readback_sha256'])
        if artifact in BINS:
            require(item['running_sha256'] == first['sha256'][artifact] and
                    item['feature_sha256'] == digest(first['features'][artifact]))
    return dict(mode='prefreeze', receipt_consistent=True, live_verified=False, recovery_verified=False,
                record_sha256=record_sha256, frozen=False, recommend_release=False)
