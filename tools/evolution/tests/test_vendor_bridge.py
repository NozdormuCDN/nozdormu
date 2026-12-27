"""Synthetic lock slots only: two tiny metadata consumers, no Git trees or real packages."""
import gzip
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from collect import digest
from release import build_pair as bp, vendor_bridge as bridge
from runner import sha256


def crate(version, extra=(), identity='sample', top=None):
    raw = io.BytesIO()
    top = top or f'sample-{version}'
    manifest = f'[package]\nname="{identity}"\nversion="{version}"\nedition="2021"\n'
    with tarfile.open(fileobj=raw, mode='w') as archive:
        for name, content, kind in [(top + '/Cargo.toml', manifest.encode(), tarfile.REGTYPE),
                                    (top + '/src/lib.rs', b'// synthetic\n', tarfile.REGTYPE), *extra]:
            member = tarfile.TarInfo(name)
            member.type = kind
            member.size = len(content)
            member.mode = 0o755 if name.endswith('lib.rs') else 0o644
            archive.addfile(member, io.BytesIO(content))
    return gzip.compress(raw.getvalue(), mtime=0)


class VendorBridgeTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.root = self.base / 'lock-fixture'
        self.output = self.base / 'vendor'
        self.inputs = [self.base / 'one', self.base / 'two']
        self.provenance = {}
        for i, side in enumerate('AB'):
            version = f'{i+1}.0.0'
            self.inputs[i].mkdir()
            data = crate(version)
            (self.inputs[i] / f'sample-{version}.crate').write_bytes(data)
            self.provenance['sample@' + version] = digest('synthetic receipt ' + version)
            for name in bp.REPOSITORIES:
                repo = self.root / side / name
                repo.mkdir(parents=True)
                spec = f'name="{name}"\nversion="0.1.0"\n'
                lock = 'version=4\n[[package]]\n' + spec
                if name == 'dredge':
                    (repo / 'src').mkdir()
                    (repo / 'src/lib.rs').write_text('// metadata only\n')
                    (repo / 'Cargo.toml').write_text('[package]\n' + spec + 'edition="2021"\n'
                                                     f'[dependencies]\nsample="={version}"\n')
                    lock += ('dependencies=["sample"]\n[[package]]\nname="sample"\n'
                             f'version="{version}"\nsource="{bp.REGISTRY}"\nchecksum="{sha256(data)}"\n')
                (repo / 'Cargo.lock').write_text(lock)
        self.archive = self.inputs[1] / 'sample-2.0.0.crate'
        self.lock = self.root / 'B/dredge/Cargo.lock'
        self.plan = bridge.proposal(self.root, self.provenance)
        self.pin = digest(self.plan)  # Fixture-only stand-in, never an owner approval.

    def generate(self, output=None):
        return bridge.generate(self.root, self.inputs, output or self.output,
                               provenance=self.provenance, approved_sha256=self.pin)

    def rejected(self, message):
        with self.assertRaisesRegex(ValueError, message):
            self.generate()
        self.assertFalse(self.output.exists())
        self.assertFalse(list(self.base.glob('.vendor-incomplete-*')))

    def test_repeat_generation_reentry_and_original_builder(self):
        before = bp._files(self.root)
        result = self.generate()
        self.assertEqual(result['packages'], 2)
        pin = result['vendor_sha256']
        self.assertEqual(bp._vendor(self.output, pin, self.plan['sources']), pin)
        with self.assertRaises(FileExistsError):
            self.generate()
        other = self.base / 'other'
        self.inputs.reverse()
        self.assertEqual(self.generate(other), result)
        self.assertEqual(bp._files(other), bp._files(self.output))
        self.assertEqual(bp._files(self.output)['sample-1.0.0/src/lib.rs'][0], '100755')
        self.assertEqual(bp._files(self.root), before)
        (self.output / 'sample-2.0.0/src/lib.rs').write_bytes(b'changed')
        with self.assertRaises(ValueError):
            bp._vendor(self.output, pin, self.plan['sources'])

    def test_two_locked_offline_metadata_consumers(self):
        result = self.generate()
        bp._vendor(self.output, result['vendor_sha256'], self.plan['sources'])
        for side, version in [('A', '1.0.0'), ('B', '2.0.0')]:
            data = bp._run([*bp.SANDBOX, '--ro-bind', bp.RUST, '/rust', '--ro-bind', self.output, '/vendor',
                            '--ro-bind', self.root / side / 'dredge', '/project', '--chdir', '/project',
                            '--setenv', 'HOME', '/tmp', '--setenv', 'CARGO_HOME', '/tmp/cargo',
                            '--setenv', 'RUSTC', '/rust/bin/rustc', '--setenv', 'PATH', '/rust/bin:/usr/bin',
                            '--', '/rust/bin/cargo', 'metadata', '--locked', '--offline', '--format-version=1',
                            *bp.VENDOR_ARGS])
            deps = [p for p in json.loads(data)['packages'] if p['source']]
            self.assertEqual([(p['name'], p['version'], p['manifest_path']) for p in deps],
                             [('sample', version, f'/vendor/sample-{version}/Cargo.toml')])

    def test_missing_and_mismatched_bytes_before_decoding(self):
        self.archive.unlink()
        self.rejected('missing archives: sample-2.0.0.crate')
        self.archive.write_bytes(b'wrong')
        with patch.object(bridge, '_unpack', side_effect=AssertionError):
            self.rejected('checksum mismatch: sample-2.0.0.crate')

    def test_unapproved_provenance_and_lock_drift(self):
        key, value = self.provenance.popitem()
        self.rejected('provenance keys')
        self.provenance[key] = digest('other receipt')
        self.rejected('approval mismatch')
        self.provenance[key] = value
        path = self.root / 'A/lers/Cargo.lock'
        path.write_text(path.read_text() + '# byte drift\n')
        self.rejected('approval mismatch')
        path.unlink()
        with self.assertRaises(FileNotFoundError):
            self.generate()
        self.assertFalse(self.output.exists())

    def test_shared_key_conflict_duplicate_and_unknown_source(self):
        lock = self.lock.read_text()
        other = self.root / 'A/lers/Cargo.lock'
        other.write_text(lock)
        self.assertEqual(len(bridge.proposal(self.root, self.provenance)['archives']), 2)
        other.write_text(lock.replace(sha256(self.archive.read_bytes()), digest('other bytes')))
        self.rejected('conflicting lock checksums: sample@2.0.0')
        other.write_text(lock + '[[package]]' + lock.split('[[package]]')[-1])
        self.rejected('duplicate')
        other.write_text(lock.replace(bp.REGISTRY, 'git+unknown'))
        self.rejected('unsupported source')

    def test_duplicate_extra_symlink_and_output_overlap(self):
        self.inputs.append(self.inputs[0])
        self.rejected('duplicate shipment')
        self.inputs.pop()
        extra = self.inputs[0] / self.archive.name
        extra.write_bytes(self.archive.read_bytes())
        self.rejected('duplicate archive')
        extra.rename(self.inputs[0] / 'extra')
        self.rejected('unexpected')
        (self.inputs[0] / 'extra').unlink()
        self.archive.unlink()
        self.archive.symlink_to(self.lock)
        self.rejected('regular file')
        with self.assertRaisesRegex(ValueError, 'inside inputs'):
            self.generate(self.root / 'A/vendor')

    def test_invalid_members_and_identity_leave_no_partial_output(self):
        top = 'sample-2.0.0/'
        for path, kind in [('../outside', tarfile.REGTYPE), (top + '../outside', tarfile.REGTYPE),
                           (top + 'link', tarfile.SYMTYPE), (top + 'hard', tarfile.LNKTYPE),
                           (top + 'pipe', tarfile.FIFOTYPE), (top + 'Cargo.toml', tarfile.REGTYPE),
                           (top + '.cargo-checksum.json', tarfile.REGTYPE), ('identity', None)]:
            with self.subTest(path=path):
                raw = crate('2.0.0', [(path, b'', kind)]) if kind else crate('2.0.0', identity='wrong')
                lock = self.lock.read_text().replace(sha256(self.archive.read_bytes()), sha256(raw))
                self.lock.write_text(lock)
                self.archive.write_bytes(raw)
                self.pin = digest(bridge.proposal(self.root, self.provenance))
                self.rejected('tar entry|identity mismatch')

    def test_invalid_archive_and_interrupted_verification(self):
        with patch.object(bp, '_vendor', side_effect=InterruptedError):
            with self.assertRaises(InterruptedError):
                self.generate()
        self.assertFalse(self.output.exists())
        self.assertFalse(list(self.base.glob('.vendor-incomplete-*')))
        raw = b'not gzip'
        self.lock.write_text(self.lock.read_text().replace(sha256(self.archive.read_bytes()), sha256(raw)))
        self.archive.write_bytes(raw)
        self.pin = digest(bridge.proposal(self.root, self.provenance))
        self.rejected('invalid archive: sample@2.0.0')

    def test_cc_published_source_target_is_allowed_only_in_vendor(self):
        with tempfile.TemporaryDirectory(dir=self.base) as temp:
            base = Path(temp).resolve()
            root = base / 'locks'
            inputs = base / 'archives'
            output = base / 'vendor'
            inputs.mkdir()
            extra = [(f'cc-1.14.0/src/target/{name}', b'// synthetic\n', tarfile.REGTYPE)
                     for name in ('apple.rs', 'generated.rs', 'llvm.rs', 'parser.rs')]
            data = crate('1.14.0', extra, identity='cc', top='cc-1.14.0')
            (inputs / 'cc-1.14.0.crate').write_bytes(data)
            provenance = {'cc@1.14.0': digest('synthetic receipt')}
            for side in 'AB':
                for name in bp.REPOSITORIES:
                    repo = root / side / name
                    repo.mkdir(parents=True)
                    spec = f'name="{name}"\nversion="0.1.0"\n'
                    lock = 'version=4\n[[package]]\n' + spec
                    if name == 'dredge':
                        lock += ('[[package]]\nname="cc"\nversion="1.14.0"\n'
                                 f'source="{bp.REGISTRY}"\nchecksum="{sha256(data)}"\n')
                        (repo / 'Cargo.toml').write_text(
                            '[package]\n' + spec + 'edition="2021"\n[dependencies]\ncc="=1.14.0"\n')
                    (repo / 'Cargo.lock').write_text(lock)
            plan = bridge.proposal(root, provenance)
            result = bridge.generate(root, [inputs], output, provenance=provenance,
                                     approved_sha256=digest(plan))
            self.assertEqual(result['packages'], 1)
            self.assertTrue((output / 'cc-1.14.0/src/target/parser.rs').is_file())
            with self.assertRaises(ValueError):
                bp._files(output / 'cc-1.14.0')

    def test_input_replaced_after_verification(self):
        verify = bp._vendor

        def replace(*args):
            verify(*args)
            new = self.base / 'replacement'
            new.write_bytes(self.archive.read_bytes())
            new.replace(self.archive)

        with patch.object(bp, '_vendor', side_effect=replace):
            self.rejected('inputs changed')
