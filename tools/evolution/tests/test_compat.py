"""Protocol rejection tests; no database, Docker, credentials or external executables."""
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from release import compat as c


RUN = '0' * 32
HASH = c.sha(b'pinned')
SCHEMA = c.sha('\n'.join(sorted(c.TABLES.split())).encode())


class Compatibility(unittest.TestCase):
    def setUp(self):
        self.spec = c.plan('redb', 'same', HASH, HASH, 1000, 1000)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.dest = Path(temp.name) / 'results'

    def test_pair_mode_and_budget_are_explicit(self):
        self.assertEqual(c.plan('redb', 'distinct', HASH, SCHEMA, 1, 1)['mode'], 'distinct')
        for args in [('redb', 'distinct', HASH, HASH, 1, 1), ('postgres', 'same', HASH, SCHEMA, 1, 1),
                     ('pg', 'same', HASH, HASH, 1, 1), ('redb', 'same', HASH.upper(), HASH, 1, 1),
                     ('redb', 'same', HASH, HASH, True, 1), ('redb', 'same', HASH, HASH, 0, 1)]:
            with self.subTest(args=args), self.assertRaises(ValueError):
                c.plan(*args)
        with self.assertRaises(ValueError):
            c.run(dict(self.spec, release_lock=True), '', '', self.dest)
        self.assertFalse(self.dest.exists())

    def test_refuses_reused_destination_and_wrong_binary(self):
        fake = self.dest.parent / 'fake'
        fake.write_bytes(b'\x7fELF')
        fake.chmod(0o700)
        with patch.object(c, 'execute') as execute:
            self.assertEqual(c.run(self.spec, fake, fake, self.dest)['reason'], 'binary hash')
            with self.assertRaises(FileExistsError):
                c.run(self.spec, fake, fake, self.dest)
            execute.assert_not_called()

    def test_missing_fake_duplicate_and_unknown_observations(self):
        valid = c.expected(RUN, 'redb', 'upgrade', SCHEMA)
        data = c.encode(valid)
        for raw in [b'', b'{}', b'{"pass":true}', data + data, b'{"protocol":1,' + data[1:],
                    c.encode(dict(valid, status='green')), c.encode(dict(valid, protocol=True)),
                    c.encode(dict(valid, protocol=1.0)), c.encode(dict(valid, run='1' * 32)),
                    c.encode(dict(valid, schema_sha256=HASH)), c.encode(dict(valid, phase='seed'))]:
            with self.assertRaises(ValueError):
                c.verify(raw, RUN, 'redb', 'upgrade', SCHEMA)

    def test_loss_regression_wrong_row_compression_and_notifications(self):
        for path, value in [(('before', 'edge'), 1), (('before', 'dns'), 3),
                            (('after', 'rows_sha256'), HASH), (('after', 'retained'), [4, 3]),
                            (('writes', 0, 'ack'), [3, 4]), (('writes', 1, 'notify'), [3, 3]),
                            (('writes',), []), (('pruned',), [0, 0]), (('lease',), 'released')]:
            obj = c.expected(RUN, 'redb', 'upgrade', SCHEMA)
            target = obj['record']
            for part in path[:-1]:
                target = target[part]
            target[path[-1]] = value
            with self.subTest(path=path), self.assertRaises(ValueError):
                c.verify(c.encode(obj), RUN, 'redb', 'upgrade', SCHEMA)

    def test_pg_schema_change_or_sentinel_fails(self):
        for phase, actual, prior in [('seed', '0' * 64, None), ('restore', HASH, SCHEMA)]:
            data = c.encode(c.expected(RUN, 'postgres', phase, actual))
            with self.assertRaises(ValueError):
                c.verify(data, RUN, 'postgres', phase, prior)

    def test_real_copy_must_change_without_touching_live(self):
        store = c.Redb(self.dest.parent, RUN)
        store.live.write_bytes(b'fixture')
        digest = store.backup()
        self.assertFalse(store.live.samefile(store.copy))
        with self.assertRaises(ValueError):
            store.isolated(digest)
        store.copy.write_bytes(b'updated')
        store.isolated(digest)
        store.live.write_bytes(b'lost')
        with self.assertRaises(ValueError):
            store.isolated(digest)

    def test_symlink_not_a_private_copy(self):
        store = c.Redb(self.dest.parent, RUN)
        store.copy.write_bytes(b'fixture')
        store.live.symlink_to(store.copy)
        with self.assertRaises(ValueError):
            store.backup()

    def test_successful_exit_without_store_blocks_and_never_retries(self):
        def output(store, role, phase):
            return c.encode(c.expected(store.run, 'redb', phase, SCHEMA))
        with patch.object(c, 'stage'), patch.object(c.Redb, 'probe', output):
            result = c.run(self.spec, '', '', self.dest)
        self.assertEqual((result['status'], result['step'], result['observed']), ('blocked', 'restore', 4))
        self.assertEqual(json.loads((self.dest / 'result.json').read_bytes()), result)

    def test_nonzero_exit_preserves_failure_without_command(self):
        with patch.object(c, 'stage'), patch.object(c, 'execute', side_effect=subprocess.CalledProcessError(7, 'private')):
            result = c.run(self.spec, '', '', self.dest)
        self.assertEqual((result['status'], result['exit_code'], result['observed']), ('blocked', 7, 0))
        self.assertNotIn(b'private', (self.dest / 'result.json').read_bytes())

    def test_pg_start_failure_still_cleans_up(self):
        pg = c.plan('postgres', 'same', HASH, HASH, 1000, 1000)
        with patch.object(c, 'stage'), patch.object(c.Postgres, 'start', side_effect=OSError), \
                patch.object(c.Postgres, 'close') as close:
            result = c.run(pg, '', '', self.dest)
        close.assert_called_once()
        self.assertEqual(result['status'], 'blocked')

    def test_budget_includes_actual_restore_and_no_release_claim(self):
        calls = []

        def output(store, role, phase):
            calls.append((role, phase))
            if phase == 'seed':
                store.live.write_bytes(b'fixture')
            if phase == 'restore':
                store.copy.write_bytes(b'updated')
            return c.encode(c.expected(store.run, 'redb', phase, SCHEMA))

        for budget, status in [(1, 'blocked'), (1000, 'precheck_complete')]:
            calls.clear()
            with patch.object(c, 'stage'), patch.object(c.Redb, 'probe', output), \
                    patch.object(c.time, 'monotonic_ns', side_effect=range(0, 13000000, 1000000)):
                result = c.run(dict(self.spec, outage_ms=budget), '', '', self.dest.with_name(str(budget)))
            self.assertEqual(calls, [('A', 'seed'), ('B', 'upgrade'), ('A', 'return'),
                                     ('B', 'reopen'), ('A', 'restore'), ('B', 'reread')])
            self.assertEqual(result['status'], status)
            self.assertFalse(result['release_lock'] or result['recommend_release'])
            self.assertEqual(result['timeline']['outage_bound_ns'], 4000000)
