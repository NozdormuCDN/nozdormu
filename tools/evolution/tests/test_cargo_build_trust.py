"""Exercise cases.execute with a synthetic libtest executable, never a product binary."""
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from release import cargo_build as cargo, cases

TARGET = 'nozdormu-ctrl/test/ctrl_tests'
EXE = '/target/debug/deps/ctrl_tests-0000000000000000'
ALLOWED = 'embedded_dns_config_validation_behavior'
FILTERED = 'daemon_starts_and_drains_embedded_dns_and_resolves_zone'
IGNORED = 'cluster_cert_algorithm_parsing_display_and_serde'
PROBE = f'''#!/usr/bin/python3 -IB
ALLOWED, FILTERED, IGNORED = {ALLOWED!r}, {FILTERED!r}, {IGNORED!r}
PIN = {cargo.PUBLIC_ROOTS_SHA256!r}
''' + r'''
import hashlib, json, os, socket, ssl, sys
from pathlib import Path

roots = Path(os.environ['SSL_CERT_DIR'])
assert roots == Path('/usr/share/ca-certificates/mozilla')
assert os.statvfs(roots).f_flag & os.ST_RDONLY
assert set(os.environ) <= {'PWD', 'PATH', 'HOME', 'TMPDIR', 'LC_CTYPE', 'CARGO_NET_OFFLINE', 'SSL_CERT_DIR'}
assert os.environ['PWD'] == '/src/nozdormu-ctrl'
assert os.environ['CARGO_NET_OFFLINE'] == 'true' and os.environ['HOME'] == os.environ['TMPDIR'] == '/tmp'
assert not any(Path(d).exists() for d in ('/etc', '/cargo', '/home', '/rust', '/root'))
assert [name for _, name in socket.if_nameindex()] == ['lo']
assert not Path('/proc/net/route').read_text().splitlines()[1:]
assert all(os.statvfs(d).f_flag & os.ST_RDONLY for d in ('/src', '/target'))
files = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in roots.iterdir()}
assert len(files) == 148
assert hashlib.sha256((json.dumps(files, sort_keys=True, indent=2)+'\n').encode()).hexdigest() == PIN
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.load_verify_locations(cadata=''.join(p.read_text() for p in sorted(roots.iterdir())))
assert ctx.cert_store_stats()['x509_ca'] > 0 and ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname
if sys.argv[1:] == ['--list']:
    for case in (ALLOWED, FILTERED, IGNORED):
        print(case + ': test')
    print('3 tests, 0 benchmarks')
elif sys.argv[1:] == ['--list', '--ignored']:
    print(IGNORED + ': test\n1 test, 0 benchmarks')
else:
    assert sys.argv[1:] == ['--exact', ALLOWED, '--test-threads=1']
    print('test ' + ALLOWED + ' ... ok')
    print('test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 2 filtered out')
'''


class CargoBuildTrust(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name).resolve()
        (self.work / 'source' / cargo.CTRL).mkdir(parents=True)
        binary = self.work / 'targets' / cargo.CTRL / EXE.removeprefix('/target/')
        binary.parent.mkdir(parents=True)
        binary.write_text(PROBE)
        binary.chmod(0o700)
        self.artifact = dict(exe=EXE, sha256=cargo.digest(binary))

    def execute(self):
        cases.execute(self.work, cargo.CTRL, TARGET, self.artifact)

    def test_real_bwrap_list_ignored_exact_and_parent(self):
        with patch.dict(os.environ, SSL_CERT_DIR='/not-used', SSL_CERT_FILE='/not-used', G3_MARKER='parent'):
            before = dict(os.environ)
            self.execute()
            self.assertEqual(dict(os.environ), before)
        self.assertEqual(self.artifact['list']['exit'], 0)
        states, _ = cases.classify(cargo.CTRL, TARGET, self.artifact)
        self.assertEqual(states, {ALLOWED: 'passed', FILTERED: 'filtered', IGNORED: 'ignored'})
        self.assertEqual(set(self.artifact['runs']), {ALLOWED})
        for rec in (self.artifact['list'], self.artifact['ignored'], self.artifact['runs'][ALLOWED]):
            self.assertEqual(rec['trust'], cargo.libtest_trust())

    def test_bad_inputs_stop_before_launch(self):
        empty = self.work / 'empty'
        empty.mkdir()
        wrong = self.work / 'wrong'
        wrong.mkdir()
        (wrong / 'sample.crt').write_text('not a certificate')
        link = self.work / 'link'
        link.symlink_to(cargo.PUBLIC_ROOTS)
        with patch.object(cargo.subprocess, 'run') as launch:
            for root in (empty, wrong, link, self.work / 'missing'):
                with self.subTest(root=root), patch.object(cargo, 'PUBLIC_ROOTS', root):
                    with self.assertRaises((ValueError, OSError)):
                        self.execute()
                    self.assertNotIn('runs', self.artifact)
            launch.assert_not_called()

    def test_drift_discards_zero_exit(self):
        with patch.object(cargo, 'libtest_trust', side_effect=[cargo.libtest_trust(), {}]):
            with self.assertRaisesRegex(ValueError, 'changed during test'):
                self.execute()
        self.assertNotIn('list', self.artifact)

    def test_build_command_does_not_get_test_roots(self):
        with patch.object(cargo.subprocess, 'run') as launch:
            rec, _ = cargo.run(self.work, cargo.CTRL, ['cargo', 'test', '--locked', '--offline', '--no-run'])
        self.assertNotIn('trust', rec)
        self.assertNotIn('SSL_CERT_DIR', launch.call_args.args[0])
