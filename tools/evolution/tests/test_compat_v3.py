import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from collect import digest
from release import compat, raw_review
from runner import encode


def _h(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


class _FakeCoordinator:
    def __init__(self):
        self.calls = []
        self.seq = 0

    def baseline(self, d):
        self.calls.append(('baseline', d))

    def heartbeat(self):
        self.calls.append(('heartbeat',))

    def checkpoint(self, label, d):
        self.calls.append(('checkpoint', label, d))

    def recheck(self, d):
        self.calls.append(('recheck', d))

    def release(self):
        self.calls.append(('release',))

    def barrier(self, bid, writers, d):
        self.calls.append(('barrier', bid, tuple(writers), d))

    def intent(self, seq, target, preimage):
        self.seq = seq
        self.calls.append(('intent', seq, target, preimage))
        return _h(f'ticket:{seq}'), _h(f'head:i:{seq}')

    def commit(self, seq, ticket, postimage):
        self.calls.append(('commit', seq, ticket, postimage))
        return _h(f'head:c:{seq}')


class CompatV3Tests(unittest.TestCase):
    def test_27_cell_matrix_plan_and_coordinated_review(self):
        pair_sha = _h('pair-A-prime-B-prime')
        # ctrl & dns ELF binaries unchanged between A' and B'; edge differs by move.patch
        bins = {
            'ctrl': {'A': _h('ctrl-elf'), 'B': _h('ctrl-elf'), 'binary_mode': 'same'},
            'dns': {'A': _h('dns-elf'), 'B': _h('dns-elf'), 'binary_mode': 'same'},
            'edge': {'A': _h('edge-a-elf'), 'B': _h('edge-b-elf'), 'binary_mode': 'distinct'},
        }
        plan = compat.matrix_plan('run-g42-test', pair_sha, bins, outage_budget_ms=5000, recovery_budget_ms=10000)
        self.assertEqual(len(plan['cells']), 27)
        self.assertEqual(len({c['cell_id'] for c in plan['cells']}), 27)

        baseline = _h('live-A-prime-state')
        coord = _FakeCoordinator()

        def probe_runner(cell_spec, plan_sha, iso_root):
            self.assertTrue(iso_root.exists())
            cid = cell_spec['cell_id']
            return {
                'plan_sha256': plan_sha,
                'pair_sha256': cell_spec['pair_sha256'],
                'cell_id': cid,
                'object': cell_spec['object'],
                'direction': cell_spec['direction'],
                'component': cell_spec['component'],
                'component_binary': cell_spec['component_binary'],
                'execution_id': _h(f'exec:{cid}'),
                'process_sha256': _h(f'proc:{cid}'),
                'instance_sha256': _h(f'inst:{cid}'),
                'protection': 'write_barrier',
                'checks': {k: True for k in cell_spec['checks']},
                'counts': {k: 0 for k in compat.MATRIX_ZERO_COUNTS},
                'timeline': {
                    'last_ack_ns': 100,
                    'stop_ns': 200,
                    'unavailable_ns': 150,
                    'restore_start_ns': 250,
                    'visible_ms': 12,
                    'outage_ms': 50,
                    'recovery_ms': 120,
                },
                'isolated_copy_only': True,
                'residuals': 0,
            }

        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td) / 'compat27'
            res = compat.run_coordinated_matrix(
                plan,
                probe_runner,
                out_dir,
                coordinator_session=coord,
                baseline_digest=baseline,
                live_state_digest_fn=lambda: baseline,
            )
            self.assertEqual(res['passed'], 27)
            self.assertEqual(res['failed'], 0)
            self.assertTrue(any(c[0] == 'baseline' for c in coord.calls))
            self.assertEqual(sum(1 for c in coord.calls if c[0] == 'heartbeat'), 27)
            self.assertEqual(sum(1 for c in coord.calls if c[0] == 'checkpoint'), 9)
            self.assertEqual(sum(1 for c in coord.calls if c[0] == 'recheck'), 2)
            self.assertTrue(any(c[0] == 'release' for c in coord.calls))

            review = raw_review.review_compat_27(
                out_dir,
                {
                    'inputs_sha256': res['plan_sha256'],
                    'result_sha256': hashlib.sha256((out_dir / 'result.json').read_bytes()).hexdigest(),
                    'cells': {k: v['cell_sha256'] for k, v in res['cells'].items()},
                },
                pair_sha256=pair_sha,
                component_binaries=bins,
            )
            self.assertEqual(review['observed'], 27)
            self.assertEqual(review['passed'], 27)
            self.assertEqual(review['unique_identities'], 27 * 3)

            # Negative: duplicate execution identity across cells must fail
            dup_path = out_dir / 'cells' / 'redb__new_reads_old.json'
            dup_obs = json.loads(dup_path.read_text(encoding='utf-8'))
            dup_obs['execution_id'] = _h('exec:redb/old_reads_new')
            dup_path.write_text(encode(dup_obs), encoding='utf-8')
            new_pins = {k: v['cell_sha256'] for k, v in res['cells'].items()}
            new_pins['redb/new_reads_old'] = hashlib.sha256(dup_path.read_bytes()).hexdigest()
            with self.assertRaises(ValueError):
                raw_review.review_compat_27(
                    out_dir,
                    {
                        'inputs_sha256': res['plan_sha256'],
                        'result_sha256': hashlib.sha256((out_dir / 'result.json').read_bytes()).hexdigest(),
                        'cells': new_pins,
                    },
                    pair_sha256=pair_sha,
                )

    def test_matrix_plan_rejects_identical_pair_without_any_distinct_component(self):
        bins = {
            'ctrl': {'A': _h('c'), 'B': _h('c'), 'binary_mode': 'same'},
            'dns': {'A': _h('d'), 'B': _h('d'), 'binary_mode': 'same'},
            'edge': {'A': _h('e'), 'B': _h('e'), 'binary_mode': 'same'},
        }
        with self.assertRaises(ValueError):
            compat.matrix_plan('run-bad', _h('p'), bins, outage_budget_ms=1000, recovery_budget_ms=1000)

    def test_pg_live_6_cell_runner_matches_raw_review_pg_cell(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            probe_a = base / 'probe-a'
            probe_b = base / 'probe-b'
            probe_a.write_bytes(b'elf-a')
            probe_b.write_bytes(b'elf-b')
            probe_a.chmod(0o755)
            probe_b.chmod(0o755)
            out_root = base / 'pg_live'
            listing_names = [compat.PG_LIVE_TEST_NAME, 'other_pg_test']

            ci_meta = {}
            cells_cfg = {}
            for side in ('A', 'B'):
                ci_meta[side] = {}
                exe_path = probe_a if side == 'A' else probe_b
                bin_sha = hashlib.sha256(exe_path.read_bytes()).hexdigest()
                for variant in raw_review.PG_VARIANTS:
                    expected_in = {
                        'pair_sha256': _h('pair'),
                        'prefreeze_spec_sha256': _h('prefreeze-spec'),
                        'run_id': 'run-g33-test',
                        'side': side,
                        'ci_run_id': f'run-ci-{side}',
                        'ci_index_sha256': _h(f'ci-idx-{side}'),
                        'source_sha256': _h(f'src-{side}'),
                        'test_sha256': _h(f'test-{side}'),
                        'cell_sha256': _h(f'cell-{side}-{variant}'),
                        'lock_sha256': _h(f'lock-{side}'),
                        'variant': variant,
                        'flags': ['--features', variant] if variant != 'all' else ['--all-features'],
                        'features': sorted(set(variant.split(','))),
                        'target': raw_review.PG_TARGET,
                        'name': compat.PG_LIVE_TEST_NAME,
                        'binary_sha256': bin_sha,
                    }
                    ci_meta[side][variant] = expected_in
                    cells_cfg[(side, variant)] = {
                        'exe_path': exe_path,
                        'expected_inputs': expected_in,
                        'listing_names': listing_names,
                    }

            counter = 0

            def fake_pg_runner(side, variant, exe, expected_inputs):
                nonlocal counter
                counter += 1
                base_ns = counter * 1_000_000
                return dict(
                    cid=f'{counter:064x}',
                    created_ns=base_ns + 10,
                    start_ns=base_ns + 20,
                    schema_ns=base_ns + 30,
                    commit_ns=base_ns + 40,
                    read_ns=base_ns + 50,
                    notify_ns=base_ns + 60,
                    stop_ns=base_ns + 70,
                    stopped_ns=base_ns + 80,
                    cleaned_ns=base_ns + 90,
                    tables_created=22,
                    before_rev=0,
                    after_rev=5,
                )

            pins = compat.run_pg_live_6cells(
                cells_cfg,
                output_dir=out_root,
                runner_fn=fake_pg_runner,
            )
            self.assertEqual(set(pins), {'A', 'B'})
            seen = set()
            for side in ('A', 'B'):
                for variant in raw_review.PG_VARIANTS:
                    artifact = {
                        'exe': str(probe_a if side == 'A' else probe_b),
                        'list': {'stdout': f'{compat.PG_LIVE_TEST_NAME}: test\nother_pg_test: test\n\n2 tests, 0 benchmarks\n'},
                        'ignored': {'stdout': '\n0 tests, 0 benchmarks\n'},
                    }
                    raw_review._pg_cell(out_root / 'pg_live' / side / variant, pins[side][variant], ci_meta[side][variant], artifact, seen)
            self.assertEqual(len(seen), 18)  # 6 cells x 3 independent identities

            # Ensure Docker --network none --pull never isolation args are hardcoded in compat.py
            src = Path(compat.__file__).read_text(encoding='utf-8')
            self.assertIn("'--network', 'none', '--pull', 'never'", src)
            self.assertIn('postgres:18.6-trixie', src)
