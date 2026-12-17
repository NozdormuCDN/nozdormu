"""Inert stage fixtures. No toolchain, Git, subprocess or archive imports."""
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from collect import digest, read
from runner import CTRL, encode, sha256
from release import build_pair as bp, raw_review as rr

DNS = 'nozdormu-dns'
CLI = 'nozdormu-cli'
LIB = 'mimalloc'
SYS = 'libmimalloc-sys'
REPOS = (CTRL, DNS, 'nozdormu-edge')
RELEASE = f'/build/work/target/{bp.TARGET}/release/'
VERSIONS = {LIB: '0.1.52', SYS: '0.1.49'}
SHORT = {LIB: '0102030405060708', SYS: 'ffeeddccbbaa9988'}


def line(event):
    return b'  ' + json.dumps(event, separators=(',', ':')).encode() + b' \r\n'


def fixture(release, repo):
    deps = release / 'deps'
    deps.mkdir(exist_ok=True, parents=True)
    events = []
    for package in (SYS, LIB, *(b for b in bp.BINS if bp.BINS[b] == repo)):
        lib = package in SHORT
        name = package.replace('-', '_') if lib else package
        tag = digest(package)[:16]
        folder = f'.fingerprint/{package}-{tag}'
        stem = ('lib-' if lib else 'bin-') + name
        directory = release / folder
        directory.mkdir(parents=True, exist_ok=True)
        features = {CTRL: ['default', 'postgres'], LIB: ['default']}.get(package, [])
        child = SYS if package == LIB else LIB
        edges = [] if package == SYS else [[0, child.replace('-', '_'), False,
                                           int.from_bytes(bytes.fromhex(SHORT[child]), 'little')]]
        unit = dict(features=json.dumps(features), declared_features='["unused"]', deps=edges,
                    local=[dict(CheckDepInfo=dict(dep_info=f'{bp.TARGET}/release/{folder}/dep-{stem}'))])
        (directory / (stem + '.json')).write_text(encode(unit))
        if lib:
            root = f'/vendor/{package}-{VERSIONS[package]}'
            pid = f'{bp.REGISTRY}#{package}@{VERSIONS[package]}'
            executable, files = None, [RELEASE + f'deps/lib{name}-{tag}.rlib']
            (directory / stem).write_text(SHORT[package])
            info = f'{name}-{tag}.d'
            (deps / info).write_text(f'{RELEASE}deps/{info}: {root}/src/lib.rs\n# env-dep:OMIT-ME\n')
        else:
            root = f'/build/src/{repo}/crates/{name}'
            pid = f'path+file://{root}#0.1.0'
            executable, files = RELEASE + name, [RELEASE + name]
            binary = release / name
            binary.write_bytes(b'\x7fELF' + name.encode())
            binary.chmod(0o700)
            (deps / (name.replace('-', '_') + '-' + tag)).hardlink_to(binary)
        kind = ['lib' if lib else 'bin']
        target = dict(name=name, kind=kind, crate_types=kind, doc=True, doctest=False, test=True,
                      edition='2024', src_path=root + ('/src/lib.rs' if lib else '/src/main.rs'))
        profile = dict(test=False, opt_level='3', debug_assertions=False, overflow_checks=False, debuginfo=0)
        events.append(dict(reason='compiler-artifact', package_id=pid, manifest_path=root + '/Cargo.toml',
                           target=target, profile=profile, features=features, filenames=files,
                           executable=executable, fresh=lib and package == SYS))
    return events


class BuildCapture(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory(dir=Path(__file__).resolve().parent)
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.root, self.output, self.capture = [self.base / n for n in ('root', 'builds', 'private')]
        for side in 'AB':
            (self.root / side).mkdir(parents=True)
        self.stage = self.capture / 'A-1' / CTRL
        self.source = {repo: dict(lock_sha256=digest(repo), external_packages={}) for repo in REPOS}
        self.scope = dict(origin='owner-reviewed-offline')
        self.proposal = dict(scope=self.scope, sources=dict(A=self.source, B=self.source),
                             recipe=dict(commands={r: bp._cargo(r, False) for r in REPOS}, vendor_sha256=None))
        self.streams, self.artifacts = {}, {}
        self.change = lambda events, release: None
        self.fail = None
        self.finish = line(dict(reason='build-finished', success=True))

    def fake_run(self, argv, timeout):
        work = Path(argv[argv.index('--bind') + 1])
        release = work / 'target' / bp.TARGET / 'release'
        repo = Path(argv[argv.index('--chdir') + 1]).name
        self.assertEqual(argv[argv.index('--') + 1:], self.proposal['recipe']['commands'][repo])
        if repo != CTRL and self.capture.exists() and self.finish:
            previous = REPOS[REPOS.index(repo) - 1]
            if self.stage.exists():
                self.assertTrue((self.capture / work.parents[1].name / previous / 'stage.json').is_file())
        if repo == self.fail:
            raise subprocess.CalledProcessError(101, ['synthetic'], output=b'OMIT-ME')
        events = fixture(release, repo)
        if repo == CTRL:
            self.change(events, release)
        self.artifacts[repo] = b''.join(map(line, events))
        self.streams[repo] = (line(dict(reason='compiler-message', message='OMIT-ME')) +
                              line(dict(reason='build-script-executed', env=[['X', 'OMIT-ME']])) +
                              self.artifacts[repo] + self.finish)
        return self.streams[repo]

    def pair(self, enabled=True):
        with (patch.object(bp, 'prepare', return_value=self.proposal), patch.object(bp, '_verify_copy'),
              patch.object(bp, '_run', side_effect=self.fake_run),
              patch.object(subprocess, 'run', side_effect=AssertionError('unexpected subprocess'))):
            self.result = bp.build_pair(self.root, self.output, self.scope, approved_sha256=digest(self.proposal),
                                        **(dict(capture=self.capture) if enabled else {}))
        if not self.result['runs']:
            return
        self.run1 = self.result['runs']['A'][0]
        self.receipt = self.run1['cargo'][CTRL]

    def review(self, name='A-1', repo=CTRL):
        return rr.review_capture(self.capture, self.proposal, self.result, name, repo)

    def test_serial_raw_bytes_private_edges_and_unchanged_blockers(self):
        self.pair()
        self.assertTrue(self.result['byte_identical'])
        self.assertFalse(self.result['frozen'] or self.result['recommend_release'])
        self.assertEqual(self.result['blockers'], ['live-A-unverified', 'recovery-unverified', 'CI-unverified',
                                                   'native-closure-unverified', 'scope-unverified'])
        for name in ('A-1', 'A-2', 'B-1', 'B-2'):
            self.assertEqual({p.name for p in (self.output / name).iterdir()}, {*bp.BINS, bp.ARCHIVE})
            for repo in REPOS:
                path = self.capture / name / repo
                self.assertEqual(path.stat().st_mode & 0o777, 0o700)
                self.assertEqual((path / 'compiler-artifact.jsonl').read_bytes(), self.artifacts[repo])
                stage = read(path / 'stage.json')
                self.assertEqual(stage['stdout_sha256'], sha256(self.streams[repo]))
                self.assertEqual(stage['missing'], [])
                self.assertTrue(stage['units'][SYS]['fresh'])
                self.assertFalse(stage['units'][LIB]['fresh'])
                self.assertEqual(self.review(name, repo)['artifacts_sha256'], sha256(self.artifacts[repo]))
        for path in self.base.rglob('*'):
            if path.is_file():
                self.assertNotIn(b'OMIT-ME', path.read_bytes())
        self.assertNotIn('registry+', encode(self.result))
        self.assertNotIn('compiler-artifact', encode(self.result))

    def test_round_repo_pin_and_relabelled_manifest(self):
        self.pair()
        path = self.stage / 'stage.json'
        stage = read(path)
        for key, value in dict(round='B-1', repository=DNS, target='other', inputs_sha256=digest(1),
                               target_sha256=digest(2), command=bp._cargo(DNS, False), stdout_sha256=digest(3),
                               lock_sha256=digest(4), exit_code=False, build_finished=False).items():
            with self.subTest(field=key):
                path.unlink()
                self.receipt['capture_sha256'] = bp._seal(path, encode(dict(stage, **{key: value})).encode())
                with self.assertRaises(ValueError):
                    self.review()

    def test_changed_or_missing_artifacts_and_wrong_run_features(self):
        self.pair()
        self.run1['features'][CLI] = ['postgres']
        with self.assertRaises(ValueError):
            self.review()
        self.run1['features'][CLI] = []
        path = self.stage / 'compiler-artifact.jsonl'
        path.unlink()
        with self.assertRaises(ValueError):
            self.review()
        bp._seal(path, self.artifacts[CTRL].replace(b'\r\n', b'\n'))
        with self.assertRaises(ValueError):
            self.review()

    def test_ambiguous_and_missing_lib_events_keep_bytes_only(self):
        def change(events, release):
            events.pop(0)
            events.append(events[0])
        self.change = change
        self.pair()
        self.assertEqual(self.receipt['capture_missing'], ['mimalloc:ambiguous-event', 'libmimalloc-sys:missing-event'])
        self.assertEqual((self.stage / 'compiler-artifact.jsonl').read_bytes(), self.artifacts[CTRL])
        with self.assertRaises(ValueError):
            self.review()

    def test_library_features_do_not_come_from_declared_features(self):
        def change(events, release):
            events[1]['features'] = ['unused']
        self.change = change
        self.pair()
        self.assertIn('mimalloc:library-fingerprint', self.receipt['capture_missing'])
        with self.assertRaises(ValueError):
            self.review()

    def test_dep_info_must_match_target_and_versioned_source(self):
        def change(events, release):
            for path in (release / 'deps').glob('*.d'):
                text = path.read_text()
                if path.name.startswith('mimalloc-'):
                    text = text.replace(bp.TARGET, 'other-target')
                else:
                    text = text.replace('/vendor/', '/vendor/another/')
                path.write_text(text)
        self.change = change
        self.pair()
        self.assertEqual(self.receipt['capture_missing'], [LIB + ':dep-info', SYS + ':dep-info'])
        self.assertNotIn('byte_identical', self.result)

    def test_wrong_short_and_duplicate_binary_digest(self):
        def change(events, release):
            path = next((release / '.fingerprint').glob('libmimalloc-sys-*/lib-libmimalloc_sys'))
            path.write_text('0011223344556677')
            (release / 'deps/nozdormu_cli-aaaaaaaaaaaaaaaa').hardlink_to(release / CLI)
        self.change = change
        self.pair()
        self.assertEqual(self.receipt['capture_missing'], [CLI + ':deps-binary', LIB + ':wrong-edge'])

    def test_invalid_or_sensitive_artifact_is_not_written(self):
        self.change = lambda events, _: events[0].update(env='OMIT-ME')
        self.pair()
        self.assertFalse(self.stage.exists())
        self.assertIn('incomplete-capture', self.result['blockers'])
        self.assertNotIn('byte_identical', self.result)
        self.assertEqual(self.receipt['capture_missing'], ['invalid-or-unsupported-cargo-stream'])
        self.assertNotIn('capture_sha256', self.receipt)

    def test_failed_or_absent_finish_unknown_reason_and_repeated_keys(self):
        for stream in (b'', line(dict(reason='build-finished', success=False)), self.finish * 2,
                       line(dict(reason='other')) + self.finish, self.finish.rstrip(),
                       b'{"reason":"build-finished","success":false,"success":true}\n'):
            with self.subTest(size=len(stream)), self.assertRaises(ValueError):
                bp._artifact_lines(stream, CTRL)

    def test_nonzero_later_stage_keeps_only_prior_closed_stage(self):
        self.fail = DNS
        with self.assertRaises(subprocess.CalledProcessError):
            self.pair()
        result = read(self.output / 'result.json')
        self.assertEqual(result['exit_code'], 101)
        self.assertNotIn('byte_identical', result)
        self.assertEqual(result['runs']['A'], [])
        self.assertEqual((self.stage / 'compiler-artifact.jsonl').read_bytes(), self.artifacts[CTRL])
        self.assertFalse((self.stage.parent / DNS).exists())
        self.assertNotIn('OMIT-ME', encode(result))

    def test_library_wrong_suffix_even_with_new_pins(self):
        self.pair()
        path = self.stage / 'stage.json'
        stage = read(path)
        stage['units'][LIB]['unit'] = '.fingerprint/mimalloc-aaaaaaaaaaaaaaaa/lib-mimalloc.json'
        path.unlink()
        self.receipt['capture_sha256'] = bp._seal(path, encode(stage).encode())
        with self.assertRaises(ValueError):
            self.review()

    def test_wrong_repository_bin_and_duplicate_executable(self):
        release = self.base / 'fixture'
        events = fixture(release, CTRL)
        with self.assertRaises(ValueError):
            bp._artifact_lines(b''.join(map(line, events)) + self.finish, DNS)
        with self.assertRaises(ValueError):
            bp._artifacts(b''.join(map(line, events + [events[-1]])), [CTRL, CLI], bp.LOGICAL_ROOT)

    def test_capture_write_failure_never_closes_stage(self):
        seal = bp._seal
        def fail(path, data):
            if path.name == 'stage.json':
                raise OSError('fixture')
            return seal(path, data)
        with patch.object(bp, '_seal', side_effect=fail), self.assertRaises(OSError):
            self.pair()
        self.assertFalse((self.stage / 'stage.json').exists())
        self.assertEqual(set(self.streams), {CTRL})
        result = read(self.output / 'result.json')
        self.assertIn('incomplete-OSError', result['blockers'])
        self.assertNotIn('byte_identical', result)

    def test_no_reuse_or_overwrite(self):
        self.capture.mkdir()
        old = self.capture / 'saved'
        old.write_bytes(b'preserve')
        with self.assertRaises(FileExistsError):
            self.pair()
        self.assertEqual(old.read_bytes(), b'preserve')
        self.assertFalse(self.streams)

    def test_refuse_shared_parent_and_symlinked_unit(self):
        self.base.chmod(0o755)
        self.addCleanup(self.base.chmod, 0o700)
        with self.assertRaises(ValueError):
            self.pair()
        self.assertFalse(self.capture.exists())
        self.base.chmod(0o700)
        self.output = self.base / 'another-build'
        def change(events, release):
            info = next((release / 'deps').glob('mimalloc-*.d'))
            other = info.rename(info.with_suffix('.old'))
            info.symlink_to(other)
        self.change = change
        self.pair()
        self.assertIn('mimalloc:dep-info', self.receipt['capture_missing'])

    def test_excludes_distribution_tree(self):
        self.capture = self.output / 'private'
        with self.assertRaises(ValueError):
            self.pair()
        self.assertFalse(self.capture.exists())

    def test_owner_requires_capture_before_compiling(self):
        self.pair(False)
        self.assertFalse(self.streams)
        self.assertIn('capture-required', self.result['blockers'])
        self.assertNotIn('byte_identical', read(self.output / 'result.json'))

    def test_vendor_target_exception_is_exact_and_vendor_only(self):
        vendor = self.base / 'vendor'
        target = vendor / 'cc-1.14.0/src/target'
        target.mkdir(parents=True)
        for name in ('apple', 'generated', 'llvm', 'parser'):
            (target / (name + '.rs')).write_bytes(b'')
        self.assertEqual(len(bp._files(vendor, vendor_source=True)), 4)
        for options in ({}, {'source_copy': True}, {'source_copy': True, 'vendor_source': True}):
            with self.assertRaises(ValueError):
                bp._files(vendor, **options)
        extra = target / 'more.rs'
        extra.touch()
        with self.assertRaises(ValueError):
            bp._files(vendor, vendor_source=True)
        extra.unlink()
        (target / 'llvm.rs').unlink()
        with self.assertRaises(ValueError):
            bp._files(vendor, vendor_source=True)
        (target / 'llvm.rs').symlink_to('parser.rs')
        with self.assertRaises(ValueError):
            bp._files(vendor, vendor_source=True)
        (target / 'llvm.rs').unlink()
        (target / 'llvm.rs').touch()
        (vendor / 'cc-1.14.0').rename(vendor / 'cc-99.0.0')
        with self.assertRaises(ValueError):
            bp._files(vendor, vendor_source=True)

    def test_legacy_fixture_without_capture(self):
        self.scope['origin'] = 'fixture'
        self.pair(False)
        self.assertFalse(self.capture.exists())
        self.assertEqual(self.receipt.keys(), {'exit_code', 'stdout_sha256'})
