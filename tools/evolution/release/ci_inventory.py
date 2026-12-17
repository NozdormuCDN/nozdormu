"""G3.2 offline development inventory. From tools/evolution:
python3 -B -m release.ci_inventory --run-id run-20261216-1
Exit 3 = development evidence only (never a release lock); 2 = invalid input.
"""

from collections import Counter
import json
from pathlib import Path
import re
from tempfile import TemporaryDirectory

from collect import count, digest, require
from runner import CTRL, Parser, REPOSITORIES, WORKSPACE, encode, sha256
from release import cargo_build as cargo
from release.cases import EARLY, classify, execute

ROOT = WORKSPACE / 'release-gaps/prefreeze/G3.2'
STATES = 'passed failed ignored filtered conditional_return timeout not_started'.split()


class CIReceiptError(ValueError):
    """Safe diagnostic reason built from verifier-owned step/slot names."""


def step(record, args):
    require(record['argv'] == args and count(record['duration_ns']) > 0)
    code = record['exit']
    require(code is None or type(code) is int)
    return code == 0


def analyze_cell(repo, flags, cell):
    require(step(cell['metadata'], ['cargo', 'metadata', *cargo.LOCKED, '--format-version', '1',
                                    '--filter-platform', cargo.HOST, *flags]))
    require(step(cell['build'], ['cargo', 'test', *cargo.LOCKED, '--workspace', *flags,
                                 '--no-run', '--message-format=json']))
    targets = cell['artifacts']
    require(targets and sorted(targets) == sorted(cell['expected']))
    require(not set(targets).intersection(cell['filtered_targets']))
    require({k.split('/')[0] for k in targets} == set(cell['members']))
    counts = Counter(dict.fromkeys(STATES, 0))
    details = {}
    binaries = set()
    for key, artifact in targets.items():
        exe = artifact['exe']
        stem = re.escape(key.split('/')[-1].replace('-', '_'))
        require(exe not in binaries and re.fullmatch(r'/target/debug/deps/' + stem + '-[a-f0-9]{16}', exe))
        require(re.fullmatch('[a-f0-9]{64}', artifact['sha256']))
        binaries.add(exe)
        result = classify(repo, key, artifact)
        if result is None:
            details[key] = None
        else:
            details[key], totals = result
            counts.update(totals)
    listed = sum(counts.values())
    unknown = sum(v is None for v in details.values())
    require(listed or unknown)
    require(unknown or counts['passed'] + counts['failed'] + counts['timeout'] > 0)
    counts.update(listed=listed, unexecuted=listed-counts['passed']-counts['failed'],
                  unknown_targets=unknown, targets=len(targets), filtered_targets=len(cell['filtered_targets']))
    docs = cell['doc_list']
    ok = step(docs, ['cargo', 'test', *cargo.LOCKED, '--workspace', *flags, '--doc', '--', '--list'])
    if ok:
        names = [line[:-6] for line in docs['stdout'] if line.endswith(': test')]
        summaries = [int(line.split()[0]) for line in docs['stdout']
                     if re.fullmatch(r'\d+ tests?, 0 benchmarks', line)]
        require(len(summaries) >= len(cell['doctests']) and sum(summaries) == len(set(names)) == len(names))
        counts.update(doctests_listed=len(names), doctests_not_run=len(names))
    else:
        counts.update(unknown_doc_cells=1)
    return {'counts': dict(counts), 'targets': details, 'doctests': names if ok else None}


def allocator(work, repo):
    args = ['cargo', 'metadata', *cargo.LOCKED, '--format-version', '1', '--filter-platform',
            cargo.HOST, '--all-features']
    record, data = cargo.run(work, repo, args)
    require(step(record, args))
    meta = json.loads(data)
    packages = [p for p in meta['packages'] if p['name'] in ('libmimalloc-sys', 'mimalloc')]
    result = []
    for p in packages:
        parents = [node['id'] for node in meta['resolve']['nodes'] if p['id'] in node['dependencies']]
        result.append({'name': p['name'], 'version': p['version'], 'license': p['license'],
                       'crates_io': p['source'] == 'registry+https://github.com/rust-lang/crates.io-index',
                       'id': sha256(p['id'].encode()), 'parents': sorted(sha256(s.encode()) for s in parents)})
    return dict(record, packages=result)


def verify_allocator(packages):
    require(len(packages) == 2)
    sys, wrapper = sorted(packages, key=lambda p: p['name'])
    require((sys['name'], sys['version']) == ('libmimalloc-sys', '0.1.49'))
    require((wrapper['name'], wrapper['version']) == ('mimalloc', '0.1.52'))
    require(all(p['crates_io'] is True and p['license'] == 'MIT' for p in packages))
    require(sys['parents'] == [wrapper['id']] and sys['id'] != wrapper['id'])


def summarize(inputs, raw):
    require(inputs['source'] == 'offline-snapshot' and inputs['task'] == 'G3.2')
    require(set(inputs['repositories']) == set(raw) == set(REPOSITORIES))
    totals = Counter()
    rows, checks = {}, {}
    for repo, matrix in cargo.MATRIX.items():
        record = inputs['repositories'][repo]
        require(record['features'] == matrix and record['toolchain'] == cargo.RUST)
        require(all(re.fullmatch('[0-9a-f]{64}', record['manifests'][k]) for k in ('Cargo.toml', 'Cargo.lock')))
        data = raw[repo]
        require(data['inputs_sha256'] == digest(inputs) and data['repository'] == repo)
        if set(data['cells']) != set(matrix):
            raise CIReceiptError(f'recorded_feature_set_mismatch:{repo}')
        rows[repo] = {}
        for variant, flags in matrix.items():
            cell = data['cells'][variant]
            row = analyze_cell(repo, flags, cell)
            rows[repo][variant] = row
            totals.update(row['counts'])
        for (target, name) in EARLY:
            if target.split('/')[0].startswith(repo):
                require((rows[repo]['all']['targets'].get(target) or {}).get(name) == 'conditional_return')
        commands = cargo.check_commands(repo, data['cells']['all']['members'])
        checks[repo] = {}
        for key, args in commands.items():
            if key not in data['checks']:
                raise CIReceiptError(f'missing_recorded_step:{repo}:{key}')
            rec = data['checks'][key]
            try:
                step(rec, args)
            except (KeyError, TypeError, ValueError):
                raise CIReceiptError(f'invalid_recorded_step:{repo}:{key}') from None
            checks[repo][key] = rec['exit']
        if set(commands) != set(data['checks']):
            raise CIReceiptError(f'unexpected_recorded_step:{repo}')
        if repo in cargo.MAIN:
            require(step(data['allocator'], data['cells']['all']['metadata']['argv']))
            verify_allocator(data['allocator']['packages'])
    blockers = ['prefreeze', 'release_features_unmapped', 'xtask_ci_unverified:3',
                'external_deny_unverified:3', 'workspace_regression_incomplete:6',
                'pg_live_unverified', 'pebble_ignored', 'ftw_unverified', 'doctests_not_run']
    blockers.extend('source_drift:' + repo for repo in inputs['drift'])
    blockers.extend(f'{repo}:{key}' for repo in checks for key, rc in checks[repo].items() if rc != 0)
    return rows, {'task': 'G3.2', 'run_id': inputs['run_id'], 'status': 'blocked',
                  'release_lock': False, 'recommend_release': False, 'counts': dict(totals),
                  'checks': checks, 'blockers': blockers, 'inputs_sha256': digest(inputs)}


def markdown(rows, result):
    lines = ['# G3.2 · prefreeze · blocked', '', '各特性独立计数，不是唯一用例数。条件早退未启动，不计通过。',
             '|仓|特性|目标|列出|通过|失败|未执行|过滤|忽略|条件早退|超时|未知目标|doctest 未跑|',
             '|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|']
    for repo, matrix in rows.items():
        for variant, row in matrix.items():
            c = row['counts']
            vals = [c.get(k, '?') for k in ('targets', 'listed', 'passed', 'failed', 'unexecuted',
                    'filtered', 'ignored', 'conditional_return', 'timeout', 'unknown_targets', 'doctests_not_run')]
            lines.append('|' + '|'.join(map(str, [repo, variant, *vals])) + '|')
    return '\n'.join(lines + ['', '阻塞：' + '、'.join(result['blockers']), '',
                             '检查退出码：', '```json', encode(result['checks']).strip(), '```', ''])


def save(out, inputs, raw):
    rows, result = summarize(inputs, raw)
    files = {'inputs.json': encode(inputs), 'inventory.json': encode(rows),
             'result.json': encode(result), 'report.md': markdown(rows, result)}
    files.update({f'raw/{repo}.json': encode(data) for repo, data in raw.items()})
    index = {'version': 1, 'task': 'G3.2', 'run_id': inputs['run_id'], 'source': inputs['source'],
             'files': {name: sha256(text.encode()) for name, text in files.items()}}
    out.mkdir(mode=0o700)
    (out / 'raw').mkdir()
    for name, text in dict(files, **{'index.json': encode(index)}).items():
        with (out / name).open('x') as stream:
            stream.write(text)
    return digest(index)


def package(work, run_id, records, raw, source_root=WORKSPACE):
    snap = cargo.sources(work / 'source')
    live = cargo.sources(source_root)
    require(all(digest(files) == records[repo]['source_sha256'] for repo, files in snap.items()))
    versions = {}
    for cmd in ['rustc', 'cargo']:
        rec, out = cargo.run(work, CTRL, [cmd, '--version'])
        require(rec['exit'] == 0 and out.decode().startswith(f'{cmd} {cargo.RUST} '))
        versions[cmd] = out.decode().strip()
    inputs = {'source': 'offline-snapshot', 'task': 'G3.2', 'run_id': run_id, 'versions': versions,
              'target': cargo.HOST, 'repositories': records, 'release_features': None,
              'feature_source': 'G3.2 development matrix; Cargo metadata for active features',
              'isolation': 'bwrap --unshare-all --clearenv; read-only source; private target and Cargo cache',
              'drift': {r: digest(live[r]) for r in snap if live[r] != snap[r]},
              'guards': [{'target': t, 'name': n, 'location': loc} for (t, n), loc in EARLY.items()]}
    if source_root != WORKSPACE:
        inputs['source_root'] = str(source_root)
    for repo, data in raw.items():
        data.update(repository=repo, inputs_sha256=digest(inputs))
        if repo in cargo.MAIN:
            data['allocator'] = allocator(work, repo)
    return inputs, raw


def collect(work, run_id, source_root=WORKSPACE):
    records = cargo.prepare(work, source_root=source_root)
    raw = {}
    for repo, matrix in cargo.MATRIX.items():
        cells = {}
        for variant, flags in matrix.items():
            cell = cells[variant] = cargo.compile_cell(work, repo, flags)
            require(cell.get('build', {}).get('exit') == 0)
            for key, artifact in cell['artifacts'].items():
                execute(work, repo, key, artifact)
            cell['doc_list'] = cargo.list_docs(work, repo, flags)
        raw[repo] = dict(cells=cells, checks=cargo.checks(work, repo, cells['all']['members']))
    return package(work, run_id, records, raw, source_root=source_root)


def main():
    parser = Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--run-id', required=True)
    parser.add_argument('--source-root', type=Path, default=WORKSPACE)
    parser.add_argument('--output-dir', type=Path, default=ROOT)
    args = parser.parse_args()
    run_id = args.run_id
    if not re.fullmatch(r'run-[A-Za-z0-9-]{1,64}', run_id):
        return 2
    try:
        source_root = args.source_root.resolve(strict=True)
        require(source_root == args.source_root and source_root.is_dir())
        out_root = args.output_dir.resolve()
        require(out_root == args.output_dir)
        out_root.mkdir(parents=True, exist_ok=True)
        require(out_root.resolve() == out_root and not (out_root / run_id).exists())
        with TemporaryDirectory(prefix='g32-') as directory:
            inputs, raw = collect(Path(directory), run_id, source_root=source_root)
            print('index_sha256:', save(out_root / run_id, inputs, raw))
        return 3
    except (OSError, ValueError, TypeError, KeyError):
        print('inventory unavailable or incomplete; no release evidence')
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
