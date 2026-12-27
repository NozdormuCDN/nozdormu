"""Offline E01 acceptance checks. Run with -B from tools/evolution/."""

from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import runner

FIXTURE = Path(runner.__file__).parent / 'fixtures/edge-one.json'
MARKER = 'sensitive-example.invalid'


class ReplayTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.fixture = self.root / (MARKER + '.json')
        self.fixture.write_bytes(FIXTURE.read_bytes())
        self.doc = json.loads(self.fixture.read_bytes())
        self.out = self.root / MARKER
        self.status = {}
        self.committed = {
            'Cargo.toml': b'[workspace]\n', 'Cargo.lock': b'version = 4\n',
            'rust-toolchain.toml': b'[toolchain]\nchannel = "1.99.0"\n',
        }
        for name in runner.REPOSITORIES:
            repo = self.root / name
            (repo / '.git').mkdir(parents=True)
            for filename, data in self.committed.items():
                (repo / filename).write_bytes(data)
        self.enterContext(patch.object(runner, 'WORKSPACE', self.root))
        self.enterContext(patch.object(runner, 'git', self.git))

    def git(self, repo, command, *args):
        if command == 'rev-parse':
            return b'f' * 40 + b'\n'
        if command == 'status':
            return self.status.get(repo.name, b'')
        if command == 'ls-tree':
            return '\n'.join(self.committed).encode()
        if command == 'cat-file':
            return self.committed[args[-1].split(':')[1]]
        self.fail('unexpected Git operation')

    def invoke(self, *args, code=0):
        stdout, stderr = StringIO(), StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            actual = runner.main([*args, '--fixture', str(self.fixture)])
        self.assertEqual(actual, code)
        self.assertEqual(stderr.getvalue(), '')
        self.assertNotIn(MARKER, stdout.getvalue())
        self.assertNotIn(str(self.root), stdout.getvalue())
        return json.loads(stdout.getvalue())

    def snapshot(self):
        return {p.relative_to(self.root): p.read_bytes() if p.is_file() else None
                for p in self.root.rglob('*')}

    def invalid(self):
        self.fixture.write_text(json.dumps(self.doc))
        self.invoke('replay', '--output-dir', str(self.out), code=2)
        self.assertFalse(self.out.exists())

    def test_read_only_plan_and_replay(self):
        before = self.snapshot()
        plan = self.invoke('plan', '--dry-run')
        replay = self.invoke('replay')
        self.assertEqual(before, self.snapshot())
        self.assertEqual(plan['changes'], [])
        self.assertEqual(plan['expected_outputs'], ['manifest.json', 'result.json', 'report.md'])
        self.assertEqual(plan['manifest'], replay['manifest'])
        self.assertEqual(len(plan['manifest']['repositories']), 6)
        self.assertFalse(plan['manifest']['release_lock'])
        self.assertEqual(plan['manifest']['build']['status'], 'not_built')
        self.assertEqual(plan['manifest']['fixture_sha256'], sha256(FIXTURE.read_bytes()).hexdigest())
        self.assertEqual(replay, self.invoke('replay'))
        result = replay['result']
        expected = dict(requests=100, concurrency=4, warmup=10, elapsed_ms=200,
                        p50_us=100, p95_us=200, p99_us=300, max_us=400,
                        source='fixture', parse='passed', requests_per_second=500,
                        p99_ms=0.3, errors=0, origin_delta=0, measurement='not_evaluated',
                        ab='not_evaluated')
        for key, value in expected.items():
            self.assertEqual(result[key], value)

    def test_recompute_and_unknown_counters(self):
        self.doc['scenarios'][0].update(elapsed_ms=500, warmup=99, p99_us=350)
        del self.doc['simulated']
        self.fixture.write_text(json.dumps(self.doc))
        result = self.invoke('replay', '--output-dir', str(self.out))['result']
        self.assertEqual(result['requests_per_second'], 200)
        self.assertEqual(result['p99_ms'], 0.35)
        for key in ('errors', 'origin_delta'):
            self.assertIsNone(result[key])
            self.assertIn(f'| {key} | unknown |', (self.out / 'report.md').read_text())

    def test_saved_evidence_and_conflict(self):
        before = self.snapshot()
        args = ('replay', '--output-dir', str(self.out))
        replay = self.invoke(*args)
        after = self.snapshot()
        for name in ('manifest.json', 'result.json', 'report.md'):
            self.assertNotIn(MARKER.encode(), after.pop(Path(MARKER, name)))
        self.assertIsNone(after.pop(Path(MARKER)))
        self.assertEqual(after, before)
        manifest = (self.out / 'manifest.json').read_bytes()
        self.assertEqual(json.loads(manifest), replay['manifest'])
        self.assertEqual(sha256(manifest).hexdigest(), replay['result']['manifest_sha256'])
        result = json.loads((self.out / 'result.json').read_bytes())
        self.assertEqual(result, replay['result'])
        markdown = (self.out / 'report.md').read_text().splitlines()
        for name, value in result.items():
            self.assertIn(f'| {name} | {value} |', markdown)
        saved = self.snapshot()
        self.invoke(*args, code=2)
        self.assertEqual(self.snapshot(), saved)

    def test_missing_repos_and_digest_drift(self):
        (self.root / 'lers').rename(self.root / 'absent')
        (self.root / 'dredge/Cargo.lock').write_text(MARKER)
        (self.root / 'zephrys/Cargo.toml').unlink()
        replay = self.invoke('replay', '--output-dir', str(self.out), code=3)
        self.assertEqual(replay['blockers'], {'lers': ['missing_repository'],
                                             'dredge': ['digest_drift:Cargo.lock'],
                                             'zephrys': ['missing:Cargo.toml']})
        self.assertNotIn('result', replay)
        self.assertFalse(self.out.exists())
        self.assertFalse(replay['manifest']['release_lock'])

    def test_status_counts_and_dirty_exception(self):
        self.status[runner.CTRL] = b'?? tools/evolution/runner.py\0'
        rec = self.invoke('replay')['manifest']['repositories'][runner.CTRL]
        self.assertEqual(rec['issues'], ['dirty_tool_only'])
        self.status[runner.CTRL] += b'MM ' + MARKER.encode() + b'\0'
        blocked = self.invoke('plan', '--dry-run', code=3)
        self.assertEqual(blocked['blockers'], {runner.CTRL: ['dirty']})
        status = blocked['manifest']['repositories'][runner.CTRL]['status']
        self.assertEqual(status, {'staged': 1, 'unstaged': 1, 'untracked': 1})

    def test_tool_prefix_is_ctrl_only(self):
        self.status[runner.CTRL] = b'?? tools/evolution/schema/v1.json\0'
        self.invoke('replay')
        self.status['lers'] = self.status[runner.CTRL]
        self.status[runner.CTRL] = b'?? tools/evolution-extra/file\0'
        self.assertEqual(len(self.invoke('replay', code=3)['blockers']), 2)

    def test_toolchain_redaction(self):
        (self.root / runner.CTRL / runner.TOOLCHAIN).write_text(
            f'[toolchain]\nchannel = "{MARKER}"\n')
        blocked = self.invoke('replay', code=3)
        self.assertIn('unexpected_toolchain', blocked['blockers'][runner.CTRL])

    def test_wrong_units(self):
        self.doc['units']['latency'] = 'ms'
        self.invalid()

    def test_truncated(self):
        self.fixture.write_bytes(FIXTURE.read_bytes()[:-3])
        self.invoke('plan', '--dry-run', code=2)

    def test_zero_elapsed(self):
        self.doc['scenarios'][0]['elapsed_ms'] = 0
        self.invalid()

    def test_duplicate_scenario(self):
        self.doc['scenarios'] *= 2
        self.invalid()

    def test_unknown_version(self):
        self.doc['version'] = 2
        self.invalid()

    def test_duplicate_key(self):
        self.fixture.write_bytes(b'{"version":2,' + FIXTURE.read_bytes()[1:])
        self.invoke('replay', code=2)

    def test_bad_scene_values(self):
        for key, value in [('requests', True), ('p99_us', 10), ('warmup', -1),
                           ('name', MARKER), ('extra', MARKER)]:
            with self.subTest(key=key):
                self.doc = json.loads(FIXTURE.read_bytes())
                self.doc['scenarios'][0][key] = value
                self.invalid()

    def test_missing_fixture(self):
        self.fixture.unlink()
        self.invoke('replay', code=3)

    def test_cli_contract_and_redaction(self):
        for args in (['plan'], ['replay', '--dry-run'], ['plan', '--dry-run', '--output-dir', MARKER],
                     ['replay', '--unexpected', MARKER]):
            err = StringIO()
            with redirect_stderr(err), self.assertRaises(SystemExit) as failed:
                runner.main([*args, '--fixture', str(self.fixture)])
            self.assertEqual(failed.exception.code, 2)
            self.assertNotIn(MARKER, err.getvalue())
        self.assertFalse(self.out.exists())


class NetworkSentinel(unittest.TestCase):
    def test_only_read_only_git_no_sockets(self):
        run = subprocess.run

        def local_git(cmd, **kwargs):
            self.assertEqual(cmd[0], 'git')
            self.assertIn('--no-optional-locks', cmd)
            self.assertIn(cmd[cmd.index('-C') + 2], ('rev-parse', 'status', 'ls-tree', 'cat-file'))
            self.assertEqual(kwargs['env']['GIT_ALLOW_PROTOCOL'], '')
            self.assertEqual(kwargs['env']['GIT_NO_LAZY_FETCH'], '1')
            return run(cmd, **kwargs)

        for target in ('socket.socket', 'socket.getaddrinfo', 'socket.create_connection'):
            self.enterContext(patch(target, side_effect=AssertionError('network access')))
        self.enterContext(patch('subprocess.run', side_effect=local_git))
        for args in (['plan', '--dry-run'], ['replay']):
            with redirect_stdout(StringIO()) as output:
                code = runner.main([*args, '--fixture', str(FIXTURE)])
            self.assertIn(code, (0, 3))  # A checkout may be incomplete or dirty.
            self.assertEqual(len(json.loads(output.getvalue())['manifest']['repositories']), 6)
