"""E01 离线单场景回放（Python ≥ 3.11 标准库和本地 Git，无需 Rust）。

六仓并列，在 nozdormu-ctrl/tools/evolution/ 下复现：
  python3 -B -m unittest discover -s tests -v
  python3 -B runner.py plan --dry-run --fixture fixtures/edge-one.json
  python3 -B runner.py replay --fixture fixtures/edge-one.json
  python3 -B runner.py replay --fixture fixtures/edge-one.json --output-dir /tmp/new-e01

最后一条仅作示例，须换成已有临时父目录中的新目录。只写 manifest.json、
result.json、report.md；默认只读。manifest_sha256 按 manifest.json 原字节计算。
样例 result 摘录（预热 10 不属于有效 100 请求；模拟计数缺省为 null）：
  {"source":"fixture","requests_per_second":500.0,"p99_ms":0.3,
   "errors":0,"origin_delta":0,"parse":"passed",
   "measurement":"not_evaluated","ab":"not_evaluated"}

退出 0 离线动作成功；2 输入/合同错误；3 本地前置阻塞。逐仓对照 HEAD 文件，
仅容许 tools/evolution/的开发改动；未构建、不生成可发布锁。证据只适用于本次摘要。
"""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

if sys.version_info < (3, 11):
    sys.exit(3)

import tomllib

WORKSPACE = Path(__file__).resolve().parents[3]
CTRL = 'nozdormu-ctrl'
REPOSITORIES = (CTRL, 'nozdormu-edge', 'nozdormu-dns', 'zephrys', 'dredge', 'lers')
OUTPUTS = ('manifest.json', 'result.json', 'report.md')
TOOLCHAIN = 'rust-toolchain.toml'


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def encode(value):
    return json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n'


def git(repo, *args):
    # Never inherit a caller's Git worktree, tracing, credential or transport settings.
    return subprocess.run(
        ['git', '--no-optional-locks', '-c', 'core.fsmonitor=false',
         '-c', 'core.hooksPath=/dev/null', '-C', repo, *args],
        env={'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': '/dev/null',
             'GIT_ALLOW_PROTOCOL': '', 'GIT_NO_LAZY_FETCH': '1', 'GIT_NO_REPLACE_OBJECTS': '1'},
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        check=True,
    ).stdout


def working_tree(repo):
    changes = git(repo, 'status', '--porcelain=v1', '-z', '--no-renames',
                  '--untracked-files=all', '--ignore-submodules=all')
    counts = {'staged': 0, 'unstaged': 0, 'untracked': 0}
    tool_only = True
    for item in changes.split(b'\0'):
        if not item:
            continue
        if item.startswith(b'?? '):
            counts['untracked'] += 1
        else:
            counts['staged'] += item[:1] != b' '
            counts['unstaged'] += item[1:2] != b' '
        if repo.name != CTRL or not item[3:].startswith(b'tools/evolution/'):
            tool_only = False
    return counts, tool_only


def inspect_repo(repo):
    issues = []
    record = {'issues': issues, 'toolchain': None, 'files': {}}
    if repo.is_symlink() or not (repo / '.git').exists():
        issues.append('missing_repository')
        return record
    try:
        head = git(repo, 'rev-parse', '--verify', 'HEAD').strip().decode('ascii')
        if not re.fullmatch('[0-9a-f]{40}|[0-9a-f]{64}', head):
            raise ValueError
        record['head'] = head
        counts, tool_only = working_tree(repo)
        record['status'] = counts
        if any(counts.values()):
            issues.append('dirty_tool_only' if tool_only else 'dirty')

        names = ['Cargo.toml', 'Cargo.lock', TOOLCHAIN, 'rust-toolchain']
        tracked = git(repo, 'ls-tree', '--name-only', head, '--', *names).splitlines()
        for name in names:
            path = repo / name
            expected = None
            if name.encode() in tracked:
                expected = sha256(git(repo, 'cat-file', 'blob', f'{head}:{name}'))
            if path.is_symlink() or (path.exists() and not path.is_file()):
                issues.append('invalid:' + name)
                continue
            if not path.exists():
                if expected or name.startswith('Cargo') or (
                    name == TOOLCHAIN and repo.name not in ('dredge', 'zephrys')
                ):
                    issues.append('missing:' + name)
                continue
            data = path.read_bytes()
            actual = sha256(data)
            record['files'][name] = {'sha256': actual, 'head_sha256': expected}
            if actual != expected:
                issues.append('digest_drift:' + name)
            if name == TOOLCHAIN:
                channel = tomllib.loads(data.decode())['toolchain']['channel']
                if channel == '1.99.0':
                    record['toolchain'] = channel
                else:
                    issues.append('unexpected_toolchain')
            elif name == 'rust-toolchain':
                issues.append('unexpected_toolchain_file')
    except (OSError, subprocess.CalledProcessError, ValueError, KeyError, TypeError):
        issues.append('metadata_unavailable')
    return record


def unique_object(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError('duplicate field')
    return fields


def parse_fixture(raw):
    doc = json.loads(raw.decode('utf-8'), object_pairs_hook=unique_object)
    required = {'version', 'source', 'units', 'scenarios'}
    if not isinstance(doc, dict) or set(doc) - {'simulated'} != required:
        raise ValueError('fixture fields')
    if type(doc['version']) is not int or doc['version'] != 1 or doc['source'] != 'fixture':
        raise ValueError('fixture version or source')
    if doc['units'] != {'elapsed': 'ms', 'latency': 'us'}:
        raise ValueError('invalid units')
    items = doc['scenarios']
    if not isinstance(items, list) or len(items) != 1:
        raise ValueError('expected one scenario')
    scene = items[0]
    latency = ('p50_us', 'p95_us', 'p99_us', 'max_us')
    fields = {'requests', 'concurrency', 'warmup', 'elapsed_ms', *latency}
    if not isinstance(scene, dict) or set(scene) != fields | {'name'}:
        raise ValueError('scenario fields')
    if scene['name'] != 'cache_hit_l1_s3fifo_h2':
        raise ValueError('unknown scenario')
    simulated = doc.get('simulated', {})
    if not isinstance(simulated, dict) or set(simulated) - {'errors', 'origin_delta'}:
        raise ValueError('simulated fields')
    for value in [*(scene[k] for k in fields), *simulated.values()]:
        if type(value) is not int or not 0 <= value < 2**63:
            raise ValueError('invalid counter')
    if not all(scene[k] for k in ('requests', 'concurrency', 'elapsed_ms')):
        raise ValueError('missing denominator')
    if any(scene[a] > scene[b] for a, b in zip(latency, latency[1:])):
        raise ValueError('invalid percentiles')
    if 'errors' in simulated and simulated['errors'] > scene['requests']:
        raise ValueError('invalid error count')
    return scene, simulated


def report(result):
    rows = ['# E01 offline replay', '', '| Field | Value |', '| --- | --- |']
    for key, value in result.items():
        rows.append(f"| {key} | {value if value is not None else 'unknown'} |")
    return '\n'.join(rows) + '\n'


def save(directory, manifest, result):
    # mkdir is the exclusivity check. Never open an existing file for writing.
    directory.mkdir(mode=0o700)
    for name, text in zip(OUTPUTS, (encode(manifest), encode(result), report(result))):
        with (directory / name).open('x', encoding='utf-8') as stream:
            stream.write(text)


class Parser(argparse.ArgumentParser):
    def error(self, message):
        # argparse normally echoes arbitrary argument values, including file paths.
        self.exit(2, 'invalid arguments; see --help\n')


def repositories():
    repos = {name: inspect_repo(WORKSPACE / name) for name in REPOSITORIES}
    blockers = {name: rec['issues'] for name, rec in repos.items()
                if set(rec['issues']) - {'dirty_tool_only'}}
    return repos, blockers


def main(argv=None):
    parser = Parser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
                    allow_abbrev=False)
    parser.add_argument('mode', choices=('plan', 'replay'))
    parser.add_argument('--dry-run', action='store_true')
    parser.add_argument('--fixture', required=True, type=Path)
    parser.add_argument('--output-dir', type=Path)
    args = parser.parse_args(argv)
    plan = args.mode == 'plan'
    if plan != args.dry_run or (plan and args.output_dir):
        parser.error('incompatible options')
    try:
        if args.fixture.is_symlink() or not args.fixture.is_file():
            raise OSError
        raw = args.fixture.read_bytes()
        scene, simulated = parse_fixture(raw)
    except (ValueError, RecursionError):
        print(encode({'error': 'invalid_fixture'}), end='')
        return 2
    except OSError:
        print(encode({'error': 'fixture_unavailable'}), end='')
        return 3

    repos, blockers = repositories()
    manifest = {
        'repositories': repos, 'release_lock': False,
        'build': {'status': 'not_built', 'features': None, 'artifact_sha256': None},
        'scenario_version': 1, 'fixture_sha256': sha256(raw),
        'runner_sha256': sha256(Path(__file__).read_bytes()),
    }
    digest = sha256(encode(manifest).encode())
    output = {'mode': args.mode, 'manifest': manifest, 'manifest_sha256': digest,
              'blockers': blockers}
    if plan or blockers:
        output.update(scenario=scene, simulated=simulated, expected_outputs=OUTPUTS,
                      changes=[])
    else:
        result = {
            'manifest_sha256': digest, 'source': 'fixture', 'parse': 'passed',
            'measurement': 'not_evaluated', 'ab': 'not_evaluated', **scene,
            'requests_per_second': scene['requests'] * 1000 / scene['elapsed_ms'],
            'p99_ms': scene['p99_us'] / 1000, 'errors': simulated.get('errors'),
            'origin_delta': simulated.get('origin_delta'),
        }
        output['result'] = result
        if args.output_dir:
            try:
                save(args.output_dir, manifest, result)
            except FileExistsError:
                print(encode({'error': 'output_conflict'}), end='')
                return 2
            except OSError:
                print(encode({'error': 'output_unavailable'}), end='')
                return 3
    print(encode(output), end='')
    return 3 if blockers else 0


if __name__ == '__main__':
    sys.exit(main())
