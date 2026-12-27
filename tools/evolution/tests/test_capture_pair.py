"""End-to-end synthetic records; no Cargo or external process; temporary files are private."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from collect import digest, read
from runner import CTRL, REPOSITORIES, encode, sha256
from release import build_pair as bp, raw_review as rr
import test_build_capture as capture
import test_raw_review as raw

VERSIONS = capture.VERSIONS


def pair_fixture(root):
    builds = root / 'builds'
    vendor = root / 'vendor'
    vendor.mkdir()
    sources, trees, locks, lockfiles = {}, {}, {}, {}
    for side in rr.SIDES:
        (root / 'src' / side).mkdir(parents=True)
        sources[side], trees[side], repos, lockfiles[side] = {}, {}, {}, {}
        locks[side] = dict(repositories=repos)
        for repo in REPOSITORIES:
            names = [b for b in bp.BINS if bp.BINS[b] == repo]
            external = {f'{k}@{v}': digest(k) for k, v in VERSIONS.items()} if names else {}
            text = 'version = 4\n' + ''.join(f'[[package]]\nname="{b}"\nversion="0.1.0"\n' for b in names)
            if names:
                text += ''.join(f'[[package]]\nname="{k}"\nversion="{v}"\nsource="{bp.REGISTRY}"\n'
                                f'checksum="{digest(k)}"\n' for k, v in VERSIONS.items())
                lockfiles[side][repo] = text.encode()
            lock_pin = sha256(text.encode())
            root_manifest = digest([side, repo])
            tree = trees[side][repo] = {'Cargo.lock': ['100644', lock_pin], 'Cargo.toml': ['100644', root_manifest]}
            manifests = {'Cargo.toml': root_manifest}
            for name in names:
                path = f'crates/{name}/Cargo.toml'
                manifests[path] = digest(name)
                tree[path] = ['100644', manifests[path]]
            common = dict(head=digest([side, repo])[:40], lock_sha256=lock_pin)
            repos[repo] = dict(**common, manifest_sha256=root_manifest, source_sha256=digest(tree))
            sources[side][repo] = dict(**common, files_sha256=digest(tree), external_packages=external,
                                       manifests=manifests)
    recipe = dict(target=bp.TARGET, profile='release', features='defaults+nozdormu-ctrl/postgres',
                  archive='ustar-sorted-0755', logical_root=bp.LOGICAL_ROOT, environment=bp._environment(bp.LOGICAL_ROOT),
                  commands={r: bp._cargo(r, True) for r in capture.REPOS}, vendor_sha256=digest({}),
                  implementation_sha256=bp._hash(Path(bp.__file__)), feature_source='cargo:compiler-artifact')
    scope = dict(origin='owner-reviewed-offline', **{k: digest(k) for k in bp.SCOPE.split()})
    tools = dict(versions={k: v + '\nhost: ' + bp.TARGET for k, v in raw.VERSIONS.items()},
                 files={k: digest(k) for k in raw.VERSIONS})
    inputs = dict(mode='prefreeze', recipe=recipe, sources=sources, scope=scope, tools=tools)

    def fake_run(argv, timeout):
        work = Path(argv[argv.index('--bind') + 1])
        repo = Path(argv[argv.index('--chdir') + 1]).name
        events = capture.fixture(work / 'target' / bp.TARGET / 'release', repo)
        for event in events:
            if not event['executable']:
                event['fresh'] = repo != CTRL
        return b''.join(capture.line(e) for e in events + [dict(reason='build-finished', success=True)])

    with (patch.object(bp, 'prepare', return_value=inputs), patch.object(bp, '_verify_copy'),
          patch.object(bp, '_run', side_effect=fake_run)):
        bp.build_pair(root / 'src', builds, scope, approved_sha256=digest(inputs), vendor=vendor,
                      vendor_sha256=digest({}), capture=root / 'capture')
    pins = dict(inputs_sha256=digest(inputs), result_sha256=bp._hash(builds / 'result.json'))
    return dict(pins=pins, locks=locks, trees=trees, cargo_locks=lockfiles)


def revise(root, args, change, slot='A-1', repo=CTRL):
    side, i = slot.split('-')
    builds = root / 'builds'
    stage = root / 'capture' / slot / repo
    result = read(builds / 'result.json')
    rec = result['runs'][side][int(i) - 1]['cargo'][repo]
    row = read(stage / 'stage.json')
    lines = stage / 'compiler-artifact.jsonl'
    events = [json.loads(line) for line in lines.read_bytes().splitlines()]
    change(row, events)
    artifacts = b''.join(map(capture.line, events))
    msg = artifacts + capture.line(dict(reason='build-finished', success=True))
    lines.unlink()
    row['artifacts_sha256'] = bp._seal(lines, artifacts)
    row['artifacts_bytes'] = len(artifacts)
    rec['stdout_sha256'] = row['stdout_sha256'] = sha256(msg)
    row['stdout_bytes'] = rec['stdout_bytes'] = len(msg)
    (stage / 'stage.json').unlink()
    rec['capture_sha256'] = bp._seal(stage / 'stage.json', encode(row).encode())
    args['pins']['result_sha256'] = raw.put(builds / 'result.json', result)


def change_version(row, events):
    e = next(e for e in events if e['target']['name'] == 'mimalloc')
    row['units']['mimalloc']['package_id'] = e['package_id'] = bp.REGISTRY + '#mimalloc@9.9.9'
    e['manifest_path'] = '/vendor/mimalloc-9.9.9/Cargo.toml'
    e['target']['src_path'] = '/vendor/mimalloc-9.9.9/src/lib.rs'


def change_bin_id(row, events):
    e = next(e for e in events if e['target']['name'] == CTRL)
    e['package_id'] = e['package_id'].split('#')[0] + '#8.8.8'


def change_vendor(row, events):
    e = next(e for e in events if e['target']['name'] == 'mimalloc')
    e['manifest_path'] = '/vendor/another-1.0.0/Cargo.toml'
    e['target']['src_path'] = '/vendor/another-1.0.0/src/lib.rs'


def change_features(row, events):
    e = next(e for e in events if e['target']['name'] == 'mimalloc')
    e['features'] = row['units']['mimalloc']['features'] = ['default', 'secure']


def change_length(row, events):
    row['bins'][CTRL]['bytes'] += 1


class CapturePair(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory(dir=Path(__file__).resolve().parent)
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.args = pair_fixture(self.root)

    def receive(self):
        from release.capture_review import review_capture_pair
        return review_capture_pair(self.root / 'capture', self.root / 'builds', **self.args)

    def rejected(self, change):
        revise(self.root, self.args, change)
        with self.assertRaises(ValueError):
            self.receive()

    def test_twelve_pinned_receipts_without_release_claim(self):
        rows = self.receive()
        self.assertEqual(set(rows), {'A-1', 'A-2', 'B-1', 'B-2'})
        for repos in rows.values():
            self.assertEqual(set(repos), set(capture.REPOS))
            for receipt in repos.values():
                self.assertEqual(set(receipt), {'capture_sha256', 'artifacts_sha256'})

    def test_wrong_byte_length(self):
        self.rejected(change_length)

    def test_wrong_registry_version(self):
        self.rejected(change_version)

    def test_wrong_path_version(self):
        self.rejected(change_bin_id)

    def test_wrong_vendor_package_directory(self):
        self.rejected(change_vendor)

    def test_different_library_features_within_side(self):
        self.rejected(change_features)

    def test_local_stage_not_a_completed_pair(self):
        builds = self.root / 'builds'
        inputs = read(builds / 'inputs.json')
        result = read(builds / 'result.json')
        result['byte_identical'] = False
        del result['runs']['B']
        rr.review_capture(self.root / 'capture', inputs, result, 'A-1', CTRL)  # one locally consistent row
        self.args['pins']['result_sha256'] = raw.put(builds / 'result.json', result)
        with self.assertRaises(ValueError):
            self.receive()

    def test_missing_receipt_is_not_coverage(self):
        builds = self.root / 'builds'
        result = read(builds / 'result.json')
        rec = result['runs']['B'][1]['cargo'][CTRL]
        del rec['capture_sha256']
        rec['capture_missing'] = ['invalid-or-unsupported-cargo-stream']
        self.args['pins']['result_sha256'] = raw.put(builds / 'result.json', result)
        with self.assertRaises(ValueError):
            self.receive()

    def test_fresh_of_a_reused_library_is_not_cross_round_identity(self):
        def cold(row, events):
            e = next(e for e in events if e['target']['name'] == 'mimalloc')
            row['units']['mimalloc']['fresh'] = e['fresh'] = False
        revise(self.root, self.args, cold, slot='A-2', repo=capture.DNS)
        self.assertEqual(len(self.receive()), 4)

    def test_stale_external_result_pin(self):
        old = self.args['pins']['result_sha256']
        revise(self.root, self.args, change_length)
        self.args['pins']['result_sha256'] = old
        with self.assertRaises(ValueError):
            self.receive()

    def test_wrong_raw_cargo_lock(self):
        self.args['cargo_locks']['A'][CTRL] += b'\n'
        with self.assertRaises(ValueError):
            self.receive()

    def test_missing_last_stage(self):
        (self.root / 'capture/B-2' / capture.REPOS[-1] / 'compiler-artifact.jsonl').unlink()
        with self.assertRaises(ValueError):
            self.receive()

    def test_round_replay_rejected_even_with_new_stage_pin(self):
        revise(self.root, self.args, lambda row, _: row.update(round='A-2'))
        with self.assertRaises(ValueError):
            self.receive()

    def test_explicit_review_required_even_if_all_receipts_are_stripped(self):
        builds = self.root / 'builds'
        args = self.args
        for stripped in (False, True):
            if stripped:
                result = read(builds / 'result.json')
                for runs in result['runs'].values():
                    for run in runs:
                        for rec in run['cargo'].values():
                            for key in ('capture_sha256', 'capture_missing', 'stdout_bytes'):
                                del rec[key]
                args['pins']['result_sha256'] = raw.put(builds / 'result.json', result)
                with self.assertRaises(ValueError):
                    self.receive()
            with self.assertRaises(ValueError):
                rr.review_builds(builds, args['pins'], locks=args['locks'], trees=args['trees'])

    def test_bundle_whitelists_all_levels(self):
        for name in ('builds', 'capture', 'capture/B-1', 'capture/A-2/' + CTRL):
            extra = self.root / name / 'extra'
            extra.touch()
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.receive()
            extra.unlink()

    def test_wrong_target_or_path_even_with_new_pins(self):
        for name in ('other/release', bp.TARGET + '/debug', bp.TARGET + '/release/../release'):
            def change(row, events):
                event = next(e for e in events if e['executable'])
                event['executable'] = f'/build/work/target/{name}/' + event['target']['name']
                event['filenames'] = [event['executable']]
            with self.subTest(name=name):
                self.rejected(change)

    def test_wrong_registry_dependency_even_with_matching_manifest(self):
        def change(row, events):
            event = dict(events[0], package_id=bp.REGISTRY + '#other@1.0.0',
                         manifest_path='/vendor/other-1.0.0/Cargo.toml')
            event['target'] = dict(event['target'], name='other', src_path='/vendor/other-1.0.0/src/lib.rs')
            events.append(event)
        self.rejected(change)

    def test_stdout_length_bound_to_receipt(self):
        builds = self.root / 'builds'
        result = read(builds / 'result.json')
        result['runs']['A'][0]['cargo'][CTRL]['stdout_bytes'] += 1
        self.args['pins']['result_sha256'] = raw.put(builds / 'result.json', result)
        with self.assertRaises(ValueError):
            self.receive()

    def test_private_files_cannot_be_hardlinked_or_writable(self):
        stage = self.root / 'capture/A-2' / CTRL / 'stage.json'
        link = self.root / 'link'
        link.hardlink_to(stage)
        with self.assertRaises(ValueError):
            self.receive()
        link.unlink()
        stage.chmod(0o600)
        with self.assertRaises(ValueError):
            self.receive()
