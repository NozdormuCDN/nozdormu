"""Only synthetic, local, dependency-free workspaces. Never run the linked files."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from collect import digest
from release import build_pair as bp


def git(repo, *args):
    subprocess.run(['/usr/bin/git', '-C', repo, '-c', 'core.hooksPath=/dev/null',
                    '-c', 'user.name=fixture', '-c', 'user.email=fixture@invalid', *args],
                   check=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                   env={'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': '/dev/null',
                        'GIT_ALLOW_PROTOCOL': '', 'PATH': '/usr/bin'})


def write(path, data):
    path.parent.mkdir(exist_ok=True, parents=True)
    path.write_text(data, encoding='utf-8')


XTASK = '[alias]\nxtask = "run --package xtask --"\n'


def fake(root, divergent=False, thin=False):
    ctrl, dns = 'nozdormu-ctrl', 'nozdormu-dns'
    libs = {ctrl: 'nozdormu-proto', dns: 'nozdormu-dns-wire'}
    for side in ('A', 'B'):
        for name in bp.REPOSITORIES:
            repo = root / side / name
            lto = '"thin"' if thin else 'false'
            write(repo / 'Cargo.toml', '[workspace]\nresolver="2"\nmembers=["crates/*"]\n'
                  f'[profile.release]\nlto={lto}\ncodegen-units=1\nstrip="symbols"\npanic="abort"\n')
            lock = 'version = 4\n'
            packages = [b for b in bp.BINS if bp.BINS[b] == name]
            if name in libs or not packages:
                packages.append(libs.get(name, name))
            for package in packages:
                crate = repo / 'crates' / package
                spec = f'name="{package}"\nversion="0.1.0"\n'
                manifest = '[package]\n' + spec + 'edition="2021"\n'
                lock += '[[package]]\n' + spec
                if package == ctrl:
                    manifest += '[features]\npostgres=[]\nembedded-dns=[]\n'
                if package in libs:
                    other = dns if package == ctrl else ctrl
                    dep = libs[other]
                    manifest += f'[dependencies]\n{dep}={{path="../../../{other}/crates/{dep}"}}\n'
                    lock += f'dependencies=["{dep}"]\n[[package]]\nname="{dep}"\nversion="0.1.0"\n'
                write(crate / 'Cargo.toml', manifest)
                if package in bp.BINS:
                    message = f'"{side}"' if package == ctrl else '"fixture"'
                    if divergent and side == 'B' and package == ctrl:
                        message = 'env!("CARGO_MANIFEST_DIR")'
                    write(crate / 'src/main.rs', f'fn main() {{ println!("{{}}", {message}); }}\n')
                else:
                    write(crate / 'src/lib.rs', 'pub const VALUE: u8 = 1;\n')
            write(repo / 'Cargo.lock', lock)
            if name in ('nozdormu-ctrl', 'nozdormu-edge', 'nozdormu-dns', 'lers'):
                write(repo / '.cargo/config.toml', '# workspace alias\n' + XTASK)
            git(repo, 'init', '-q', '--object-format=' + ('sha256' if name == 'lers' else 'sha1'))
            git(repo, 'add', '.')
            git(repo, 'commit', '-qm', 'fixture')


class BuildPairTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parents[1])
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name) / 'sources'
        self.output = self.root.parent / 'run'
        self.scope = dict(origin='fixture', **{k: digest(k) for k in bp.SCOPE.split()})

    def pair(self, **options):
        proposal = bp.prepare(self.root, self.scope, **options)
        with patch.dict(os.environ, {'RUSTC_WRAPPER': '/invalid', 'RUSTFLAGS': '--invalid',
                                    'CARGO_TARGET_DIR': '/invalid', 'CC': '/invalid'}):
            result = bp.build_pair(self.root, self.output, self.scope, approved_sha256=digest(proposal), **options)
        self.assertEqual(result, json.loads((self.output / 'result.json').read_bytes()))
        self.assertEqual(proposal, json.loads((self.output / 'inputs.json').read_bytes()))
        self.assertEqual(result['mode'], 'prefreeze')
        self.assertFalse(result['frozen'] or result['recommend_release'])
        self.assertIn('live-A-unverified', result['blockers'])
        self.assertFalse((self.output / 'A.json').exists())
        return result

    def test_host_build_script_links_native_code(self):
        name = 'native-probe'
        repo = self.root / name
        crate = repo / 'crates' / name
        package = 'name="native-probe"\nversion="0.1.0"\n'
        write(repo / 'Cargo.toml', '[workspace]\nresolver="2"\nmembers=["crates/*"]\n'
              '[profile.release]\nlto="thin"\ncodegen-units=1\nstrip="symbols"\npanic="abort"\n')
        write(repo / 'Cargo.lock', 'version = 4\n[[package]]\n' + package)
        write(crate / 'Cargo.toml', '[package]\n' + package + 'edition="2021"\n')
        write(crate / 'native.c', 'int native_value(void) { return 42; }\n')
        write(crate / 'build.rs', '''use std::{env, process::Command};
fn main() {
    let obj = format!("{}/native.o", env::var("OUT_DIR").unwrap());
    assert!(Command::new(env::var("CC").unwrap()).args(["-c", "native.c", "-o", &obj])
        .status().unwrap().success());
    println!("cargo:rustc-link-arg={obj}");
}
''')
        write(crate / 'src/main.rs', 'extern "C" { fn native_value() -> i32; }\n'
              'fn main() { assert_eq!(unsafe { native_value() }, 42); }\n')
        inventory = {name: dict(files_sha256=digest(bp._files(repo)))}
        with patch.object(bp, 'REPOSITORIES', [name]), patch.dict(bp.BINS, {name: name}, clear=True):
            result = bp._build(self.root, self.output, inventory, None, None)
        self.assertEqual(result['features'], {name: []})
        self.assertEqual(result['sha256'][name], bp._hash(self.output / name))

    def test_reject_gcc_digest_drift_before_build(self):
        for side in ('A', 'B'):
            (self.root / side).mkdir(parents=True)
        with patch.object(bp, '_inventory', return_value={}):
            proposal = bp.prepare(self.root, self.scope)
            self.assertEqual(proposal['tools']['files']['gcc'], bp._hash(Path('/usr/bin/gcc').resolve()))
            proposal['tools']['files']['gcc'] = digest('different gcc')
            with patch.object(bp, '_build') as build, self.assertRaises(ValueError):
                bp.build_pair(self.root, self.output, self.scope, approved_sha256=digest(proposal))
            build.assert_not_called()
        self.assertFalse((self.output / 'inputs.json').exists())

    def test_independent_thin_release_links_and_ustar(self):
        fake(self.root, thin=True)
        result = self.pair()
        self.assertTrue(result['byte_identical'], result['differences'])
        recipe = json.loads((self.output / 'inputs.json').read_bytes())['recipe']
        self.assertEqual(recipe['logical_root'], '/build')
        self.assertEqual(recipe['environment']['CARGO_BUILD_JOBS'], '1')
        self.assertIn('--rng-seed=20260401', recipe['environment']['RUSTFLAGS'])
        self.assertIn('--threads=1', recipe['environment']['RUSTFLAGS'])
        runs = [run for values in result['runs'].values() for run in values]
        for key in ('root_sha256', 'target_sha256'):
            self.assertEqual(len({run[key] for run in runs}), 4)
        self.assertNotEqual(runs[0]['sha256']['nozdormu-ctrl'], runs[2]['sha256']['nozdormu-ctrl'])
        for run in runs:
            self.assertIn('postgres', run['features']['nozdormu-ctrl'])
            self.assertEqual(set(run['sha256']), {*bp.BINS, bp.ARCHIVE})
        for side in ('A', 'B'):
            first, second = (self.output / f'{side}-{i}' for i in (1, 2))
            for name in (*bp.BINS, bp.ARCHIVE):
                self.assertEqual((first / name).read_bytes(), (second / name).read_bytes())
            with tarfile.open(first / bp.ARCHIVE) as archive:
                self.assertEqual(archive.getnames(), sorted(bp.BINS))
                for entry in archive:
                    self.assertEqual((entry.uid, entry.gid, entry.mode, entry.mtime), (0, 0, 0o755, bp.EPOCH))
                    self.assertEqual(archive.extractfile(entry).read(), (first / entry.name).read_bytes())

    def test_manifest_path_embedded_by_rust_changes_raw_binary_and_tar(self):
        fake(self.root, divergent=True)
        # Fault injection: deliberately break the canonical mount in the second build.
        build = bp._build

        def drift(source, raw, *args):
            with patch.object(bp, 'LOGICAL_ROOT', '/drift' if raw.name == 'B-2' else '/build'):
                return build(source, raw, *args)

        with patch.object(bp, '_build', drift):
            result = self.pair()
        self.assertFalse(result['byte_identical'])
        self.assertEqual(result['differences'], {'A': [], 'B': ['nozdormu-ctrl', bp.ARCHIVE]})
        for i, path in enumerate((b'/build/src/', b'/drift/src/'), 1):
            self.assertIn(path, (self.output / f'B-{i}/nozdormu-ctrl').read_bytes())

    def test_nested_sha256_inventory_and_xtask_only(self):
        root = self.root / 'deep' / 'pair'
        fake(root)
        source = root / 'A'
        inventory = bp._inventory(source)
        for name, record in inventory.items():
            self.assertEqual(len(record['head']), 64 if name == 'lers' else 40)
        copy = self.root / 'copy'
        shutil.copytree(source, copy, ignore=shutil.ignore_patterns('.git'))
        bp._verify_copy(copy, inventory)
        config = source / 'lers/.cargo/config.toml'
        drift = config.read_text() + '# drift\n'
        write(copy / 'lers/.cargo/config.toml', drift)
        with self.assertRaises(ValueError):
            bp._verify_copy(copy, inventory)
        write(config, drift)
        with self.assertRaises(ValueError):
            bp._inventory(source)

    def test_reject_committed_extra_config_or_other_repository(self):
        fake(self.root)
        source = self.root / 'A'
        for name, text in (('dredge', XTASK), ('zephrys', XTASK), ('lers', XTASK + '[build]\njobs=4\n'),
                           ('nozdormu-ctrl', XTASK + 'x="check"\n'), ('nozdormu-edge', '[alias]\nxtask="test"\n')):
            with self.subTest(name=name):
                repo = source / name
                write(repo / '.cargo/config.toml', text)
                git(repo, 'add', '-f', '.cargo/config.toml')
                git(repo, 'commit', '-qm', 'disallowed configuration')
                _, tree = bp._clean_tree(repo)
                with self.assertRaises(ValueError):
                    bp._files(repo, tree)

    def test_config_outside_workspace_root_is_rejected(self):
        repo = self.root / 'lers'
        write(repo / '.cargo/config.toml', XTASK)
        with self.assertRaises(ValueError):
            bp._files(repo)  # vendor mode, even if the directory has an allowed name
        bp._files(repo, source_copy=True)
        for path in ('nested/.cargo/config.toml', '.cargo/config', '.cargo/config.local'):
            write(repo / path, XTASK)
            with self.subTest(path=path), self.assertRaises(ValueError):
                bp._files(repo, source_copy=True)
            (repo / path).unlink()

    def test_dirty_untracked_staged_symlink_target_and_changed_lock(self):
        fake(self.root)
        repo = self.root / 'A' / 'dredge'
        pin = digest(bp.prepare(self.root, self.scope))
        for relative in ('extra', 'target/release/old', 'link'):
            path = repo / relative
            if relative == 'link':
                path.symlink_to('Cargo.toml')
            else:
                write(path, 'old')
            with self.assertRaises(ValueError):
                bp._inventory(self.root / 'A')
            path.unlink()
            if relative.startswith('target/'):
                path.parent.rmdir()
                path.parent.parent.rmdir()
        lock = repo / 'Cargo.lock'
        write(lock, lock.read_text() + '\n')
        with self.assertRaises(ValueError):
            bp._inventory(self.root / 'A')
        git(repo, 'add', 'Cargo.lock')
        with self.assertRaises(ValueError):
            bp._inventory(self.root / 'A')
        git(repo, 'commit', '-qm', 'fixture changed')
        with self.assertRaises(ValueError):
            bp.build_pair(self.root, self.output, self.scope, approved_sha256=pin)
        self.assertEqual(json.loads((self.output / 'result.json').read_bytes())['runs'], {})
        with self.assertRaises(FileExistsError):
            bp.build_pair(self.root, self.output, self.scope, approved_sha256=pin)

    def test_refuse_external_path_unknown_origin_and_caller_command(self):
        fake(self.root)
        for extra in ({'command': ['echo']}, {'origin': 'HEAD'}):
            with self.assertRaises(ValueError):
                bp.prepare(self.root, self.scope | extra)
        repo = self.root / 'A/nozdormu-ctrl'
        manifest = repo / 'crates/nozdormu-ctrl/Cargo.toml'
        write(manifest, manifest.read_text().replace('../../../nozdormu-dns', '/outside'))
        git(repo, 'commit', '-qam', 'fixture invalid')
        with self.assertRaises(ValueError):
            bp.prepare(self.root, self.scope)

    def test_reject_fresh_cargo_artifact_and_missing_output(self):
        binary = 'nozdormu-ctrl'
        executable = f'/test/work/target/{bp.TARGET}/release/{binary}'
        event = dict(reason='compiler-artifact', target=dict(name=binary, kind=['bin']),
                     fresh=True, executable=executable, filenames=[executable], profile=dict(test=False),
                     features=['postgres'], manifest_path=f'/test/src/{binary}/crates/{binary}/Cargo.toml')
        for messages in ('', json.dumps(event)):
            with self.assertRaises(ValueError):
                bp._artifacts(messages, [binary], '/test')

    def test_synthetic_registry_and_vendor_closure(self):
        fake(self.root)
        vendor = self.root.parent / 'vendor'
        crate = vendor / 'mini'
        package = 'name="mini"\nversion="0.1.0"\n'
        write(crate / 'Cargo.toml', '[package]\n' + package + 'edition="2021"\n')
        write(crate / 'src/lib.rs', 'pub const NUMBER: usize = 1;\n')
        checksum = digest('synthetic archive, not a registry download')
        checks = dict(package=checksum, files={p: sha for p, (_, sha) in bp._files(crate).items()})
        write(crate / '.cargo-checksum.json', json.dumps(checks))
        repo = self.root / 'B/nozdormu-edge'
        manifest = repo / 'crates/nozdormu-edge/Cargo.toml'
        write(manifest, manifest.read_text() + '[dependencies]\nmini="=0.1.0"\n')
        lock = repo / 'Cargo.lock'
        write(lock, lock.read_text() + 'dependencies=["mini"]\n[[package]]\n' + package +
              f'source="{bp.REGISTRY}"\nchecksum="{checksum}"\n')
        git(repo, 'commit', '-qam', 'synthetic dependency')
        proposal = bp.prepare(self.root, self.scope)
        missing = bp.build_pair(self.root, self.root.parent / 'missing', self.scope,
                                approved_sha256=digest(proposal))
        self.assertIn('offline-dependencies-unavailable', missing['blockers'])
        self.assertFalse(missing['runs'])
        pin = digest(bp._files(vendor))
        result = self.pair(vendor=vendor, vendor_sha256=pin)
        self.assertTrue(result['byte_identical'])
        with self.assertRaises(ValueError):
            bp._vendor(vendor, digest('drift'), proposal['sources'])
        checks['package'] = digest('different')
        write(crate / '.cargo-checksum.json', json.dumps(checks))
        with self.assertRaises(ValueError):
            bp._vendor(vendor, digest(bp._files(vendor)), proposal['sources'])
        checks['package'] = checksum
        write(crate / '.cargo-checksum.json', json.dumps(checks))
        (crate / 'src/lib.rs').unlink()
        with self.assertRaises(ValueError):
            bp._vendor(vendor, digest(bp._files(vendor)), proposal['sources'])

    def test_receipt_no_live_claim_reject_unreadable_or_ambiguous_preimage(self):
        fake(self.root)
        result = self.pair()
        source = result['runs']['A'][0]
        roles = {}
        for role, artifact in bp.ROLES.items():
            sha = source['sha256'].get(artifact, digest(artifact))
            roles[role] = dict(artifact=artifact, instance_sha256=digest(role), policy_sha256=digest('policy'),
                               feature_sha256=digest(source['features'].get(artifact, [])),
                               running_sha256=sha, expected_sha256=sha, readback_sha256=sha,
                               preimage_sha256=sha, switches_sha256=digest('switches'))
        receipt = dict(origin='fixture', inputs_sha256=result['inputs_sha256'], result_sha256=digest(result),
                       exclusive_generation=1, evidence_sha256=digest('synthetic receipt'), hard_failures=[],
                       ctrl_dns_revision=5, dns_revision=5, roles=roles, recovery_sha256=digest('recovery'))

        def check(data):
            return bp.check_preimage(self.output, data, approved_sha256=result['inputs_sha256'],
                                     record_sha256=digest(data))

        checked = check(receipt)
        self.assertTrue(checked['receipt_consistent'])
        self.assertFalse(checked['live_verified'] or checked['recovery_verified'] or checked['frozen'])
        for change in ({'origin': 'HEAD'}, {'dns_revision': 4}, {'hard_failures': ['failed']},
                       {'roles': {k: v for k, v in roles.items() if k != '307'}}):
            with self.assertRaises(ValueError):
                check(receipt | change)
        for role, change in [('306', {'artifact': 'interpreter'}), ('305', {'readback_sha256': None}),
                             ('304', {'instance_sha256': digest('303')}), ('302', {'running_sha256': digest(1)}),
                             ('301', {'policy_sha256': digest(2)}), ('301', {'feature_sha256': digest(3)})]:
            with self.assertRaises(ValueError):
                check(receipt | {'roles': roles | {role: roles[role] | change}})
        (self.output / 'A-1/nozdormu-edge').write_bytes(b'stale')
        with self.assertRaises(ValueError):
            check(receipt)

    def test_vendor_allows_crate_cargo_config_and_all_three_cc_targets(self):
        fake(self.root)
        vendor = self.root.parent / 'vendor_cc_cfg'
        sources = {'A': {'ctrl': {'external_packages': {}}}, 'B': {'ctrl': {'external_packages': {}}}}

        # 1) Create cc-1.12.0, cc-1.13.0, cc-1.14.0 with src/target/{apple,generated,llvm,parser}.rs
        #    and tokio-rustls-0.26.6 with .cargo/config.toml
        for cc_ver in ('1.12.0', '1.13.0', '1.14.0'):
            cdir = vendor / f'cc-{cc_ver}'
            pkg_toml = f'[package]\nname = "cc"\nversion = "{cc_ver}"\nedition = "2021"\n'
            write(cdir / 'Cargo.toml', pkg_toml)
            write(cdir / 'src/lib.rs', 'pub fn cc() {}\n')
            for mod in ('apple.rs', 'generated.rs', 'llvm.rs', 'parser.rs'):
                write(cdir / f'src/target/{mod}', f'// {mod}\n')
            csum = digest(f'cc-{cc_ver}')
            files_map = {
                rel: bp._hash(cdir / rel)
                for rel in ('Cargo.toml', 'src/lib.rs',
                            *(f'src/target/{mod}' for mod in ('apple.rs', 'generated.rs', 'llvm.rs', 'parser.rs')))
            }
            write(cdir / '.cargo-checksum.json', json.dumps({'package': csum, 'files': files_map}))
            sources['A']['ctrl']['external_packages'][f'cc@{cc_ver}'] = csum
            sources['B']['ctrl']['external_packages'][f'cc@{cc_ver}'] = csum

        tr_dir = vendor / 'tokio-rustls-0.26.6'
        write(tr_dir / 'Cargo.toml', '[package]\nname = "tokio-rustls"\nversion = "0.26.6"\nedition = "2021"\n')
        write(tr_dir / 'src/lib.rs', 'pub fn tls() {}\n')
        write(tr_dir / '.cargo/config.toml', '[alias]\nfmt-unstable = ["fmt"]\n')
        tr_csum = digest('tokio-rustls@0.26.6')
        tr_files = {p: sha for p, (_, sha) in bp._files(tr_dir).items()} if False else {}
        for rel in ('Cargo.toml', 'src/lib.rs', '.cargo/config.toml'):
            tr_files[rel] = bp._hash(tr_dir / rel)
        write(tr_dir / '.cargo-checksum.json', json.dumps({'package': tr_csum, 'files': tr_files}))
        sources['A']['ctrl']['external_packages']['tokio-rustls@0.26.6'] = tr_csum
        sources['B']['ctrl']['external_packages']['tokio-rustls@0.26.6'] = tr_csum

        pin = digest(bp._files(vendor, vendor_source=True))
        self.assertEqual(bp._vendor(vendor, pin, sources), pin)

        # Negative: vendor/.cargo/config.toml at top level or unknown cc-1.15.0/src/target must still reject
        write(vendor / '.cargo/config.toml', '[alias]\nx = "y"\n')
        with self.assertRaises(ValueError):
            bp._files(vendor, vendor_source=True)
        (vendor / '.cargo/config.toml').unlink()
        (vendor / '.cargo').rmdir()

        bad_cc = vendor / 'cc-1.15.0'
        write(bad_cc / 'src/target/apple.rs', '// bad\n')
        with self.assertRaises(ValueError):
            bp._files(vendor, vendor_source=True)
