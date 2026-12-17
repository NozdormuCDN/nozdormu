"""Read-only v2 verifier with disposable, inert v1 originals (no subprocess)."""
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from collect import digest, read
from release import ci_inventory, verify_evidence as audit
from runner import CTRL, REPOSITORIES, encode, sha256
import test_raw_review as fixtures


class CIGateReview(unittest.TestCase):
    def setUp(self):
        sidecar = self.fixture = fixtures.RawReview()
        self.addCleanup(sidecar.doCleanups)
        sidecar.setUp()
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / 'run-final'
        (self.root / 'raw').mkdir(parents=True)
        self.gates = {name: dict(listed=1, passed=1, failed=0, skipped=0, unknown=0, exit=0)
                      for name in audit.GATES['G3.3']}
        for name, gate in self.gates.items():
            if name.startswith('ci_'):
                gate['steps'] = dict.fromkeys('fmt clippy_all_targets_all_features tests doctest doc policy external_deny xtask_ci'.split(), 0)
        self.gates['ftw'].update(listed=4950, passed=4950, files=319, stages=4956, skip_ledger=0,
                                 **{k+'_sha256': digest(k) for k in ('rules', 'config', 'overrides', 'corpus')})
        self.gates['pg_live'].update(listed=6, passed=6, isolated=True, schema_created=True, committed=True, notified=True)
        self.tasks = {'G3.3': audit.GATES['G3.3'], 'G4.2': (), 'G2.3': ()}
        self.runs = dict(sidecar.manifest['runs'], **{'G2.3': 'run-switch'})
        self.freeze = dict(pair_sha256=sidecar.manifest['pair_sha256'], frozen_ns=1, runs=self.runs)
        sidecar.manifest['freeze_sha256'] = digest(self.freeze)

    def review(self):
        f = self.fixture
        docs = {'A.json': f.locks['A'], 'B.json': f.locks['B'], 'freeze.json': self.freeze}
        for i, task in enumerate(self.tasks, 1):
            data = dict(task=task, run_id=self.runs[task], pair_sha256=self.freeze['pair_sha256'],
                        freeze_sha256=digest(self.freeze), exit=0, gates=self.gates if task == 'G3.3' else {},
                        source='frozen-build' if task == 'G3.3' else 'vm307')
            if task != 'G3.3':
                t = i*10
                checks = [dict(at_ns=t+j, exit=0, residuals=0, restored_sha256=digest(f.locks['A'])) for j in (2, 3)]
                data.update(recovery=dict(coordinator=307, generation=i, start_ns=t, stop_ns=t+1, checks=checks,
                                          released_ns=t+4, state='released', holder_exited=True, residuals=0))
            docs['raw/' + task + '.json'] = data
        index = dict(version=2, task='G3.4', run_id=self.root.name, pair_sha256=self.freeze['pair_sha256'],
                     freeze_sha256=digest(self.freeze), files={k: fixtures.put(self.root/k, v) for k, v in docs.items()})
        with patch.dict(audit.GATES, self.tasks, clear=True):
            result = audit.verify(self.root, fixtures.put(self.root/'index.json', index), sidecar=f.root,
                                  manifest_sha256=fixtures.put(f.root/'manifest.json', f.manifest))
        self.assertEqual((result['status'], result['recommend_release'], result['release_lock']), ('blocked', False, False))
        self.assertEqual(result['blockers']['ci_' + CTRL], 'missing_independent_raw_review')
        self.assertEqual(result['blockers']['workspace_' + CTRL], 'missing_task_contract')
        return result['raw_review']

    def declare(self, repo):
        # Use per-case data in the v1 package just to construct a claimant for a synthetic test.
        result = {}
        for side, pin in self.fixture.manifest['ci'].items():
            run, index = pin['run_id'], pin['index_sha256']
            rows = read(self.fixture.root/'ci'/run/'inventory.json')[repo]
            result[side] = dict(run_id=run, index_sha256=index, cells={})
            for variant, row in rows.items():
                states = [s for names in row['targets'].values() for s in names.values()]
                passed, failed = states.count('passed'), states.count('failed')
                result[side]['cells'][variant] = dict(cell_sha256=pin['inventory'][repo]['cells'][variant],
                    listed=len(states), passed=passed, failed=failed, unexecuted=len(states)-passed-failed,
                    targets={t: digest([run, index, repo, variant, t, v]) for t, v in row['targets'].items()})
        return result

    def reseal(self, side, edit):
        pin = self.fixture.manifest['ci'][side]
        base = self.fixture.root/'ci'/pin['run_id']
        inputs = read(base/'inputs.json')
        raw = {r: read(base/f'raw/{r}.json') for r in REPOSITORIES}
        edit(raw)
        new = inputs['run_id'] + '-new'
        inputs['run_id'] = new
        for item in raw.values():
            item['inputs_sha256'] = digest(inputs)
        pin.update(run_id=new, index_sha256=ci_inventory.save(base.parent/new, inputs, raw))

    def test_legacy_aggregate_is_not_a_case_or_step_total(self):
        raw = self.review()
        self.assertEqual(len(raw['ci_gates']), 9)
        name = 'ci_' + CTRL
        d = raw['ci_gates'][name]
        self.assertEqual(d['totals'], 'unverifiable_unit_unspecified')
        self.assertEqual(d['declared']['listed'], 1)
        for side in ('A', 'B'):
            s = d['sides'][side]
            self.assertEqual(s['declaration_issues'], ['missing_itemized_declaration'])
            self.assertEqual(s['ordinary_nonpasses']['postgres']['conditional_return'], 1)
            self.assertEqual(s['steps']['external_deny']['availability_exit'], 0)
            for key in ('tests', 'xtask_ci', 'doctest', 'external_deny'):
                self.assertIsNone(s['steps'][key]['recorded_exit'])
            self.assertNotIn('steps', raw['ci_gates']['workspace_' + CTRL]['sides'][side])
        self.assertIn('pg_live', raw)
        self.assertIn('stores', raw)
        self.assertEqual(raw['metrics']['matrix'], 'blocked_missing')

    def test_optional_match_does_not_close_gate_or_define_total(self):
        gate = 'workspace_' + CTRL
        self.gates[gate]['ordinary_cells'] = self.declare(CTRL)
        first = self.review()['ci_gates'][gate]
        self.assertEqual(first['sides']['A']['declaration_issues'], [])
        self.assertEqual(first['sides']['B']['declaration_issues'], [])
        self.assertEqual(first['status'], 'blocked')
        self.assertEqual(first, self.review()['ci_gates'][gate])

    def test_wrong_target_feature_and_side_equal_counts(self):
        gate = 'ci_' + CTRL
        rows = self.gates[gate]['ordinary_cells'] = self.declare(CTRL)
        cell = rows['A']['cells']['all']
        target = sorted(cell['targets'])[0]
        cell['targets']['wrong_target'] = cell['targets'].pop(target)
        # Both variants have identical ordinary counts in this input.
        rows['B']['cells']['all'] = deepcopy(rows['B']['cells']['postgres,embedded-dns'])
        rows['B']['run_id'] = rows['A']['run_id']
        d = self.review()['ci_gates'][gate]['sides']
        self.assertIn('all:target_set_mismatch', d['A']['declaration_issues'])
        self.assertIn('run_id_mismatch', d['B']['declaration_issues'])
        self.assertTrue(any(i.endswith(':outcomes_mismatch') for i in d['B']['declaration_issues']))

    def test_wrong_scoped_totals_identity_incomplete_and_bool(self):
        gate = 'workspace_lers'
        rows = self.gates[gate]['ordinary_cells'] = self.declare('lers')
        cell = rows['B']['cells']['all']
        cell.update(listed=2, passed=True, failed=4, unexecuted=2, cell_sha256=digest('wrong'))
        rows['B']['index_sha256'] = rows['A']['index_sha256']
        del rows['B']['cells']['default'], rows['A']
        d = self.review()['ci_gates'][gate]['sides']
        self.assertEqual(d['A']['declaration_issues'], ['missing_declared_side'])
        self.assertCountEqual(d['B']['declaration_issues'], ['index_sha256_mismatch', 'default:missing_cell',
            *('all:'+k+'_mismatch' for k in ('listed', 'passed', 'failed', 'unexecuted', 'cell_sha256'))])

    def test_missing_side_is_not_zero_and_keeps_other_replay(self):
        del self.fixture.manifest['ci']['A']
        raw = self.review()
        d = raw['ci_gates']['workspace_dredge']['sides']
        self.assertEqual(d['A']['originals'], 'missing_ci_side')
        self.assertNotIn('ordinary_nonpasses', d['A'])
        self.assertEqual(d['B']['originals'], 'prefreeze_replay_only')
        self.assertEqual(raw['blockers'], ['missing_or_inconsistent_raw_evidence'])

    def test_duplicate_declared_feature_key_is_not_last_writer_wins(self):
        self.gates['workspace_dredge']['ordinary_cells'] = self.declare('dredge')
        original = fixtures.put

        def put(path, doc):
            if path == self.root/'raw/G3.3.json':
                text = encode(doc).replace('"default": {', '"default": {}, "default": {', 1)
                path.write_bytes(text.encode())
                return sha256(text.encode())
            return original(path, doc)

        with patch.object(fixtures, 'put', put), self.assertRaisesRegex(ValueError, 'duplicate field'):
            self.review()

    def test_reused_run_is_never_summed_or_matched(self):
        pins = self.fixture.manifest['ci']
        pins['A']['run_id'] = pins['B']['run_id']
        raw = self.review()
        self.assertEqual(raw['ci'], {})
        self.assertEqual(raw['ci_errors'], dict(A='reused_ci_run', B='reused_ci_run'))

    def test_failed_or_unstarted_exact_case_and_step_survive(self):
        def change(raw):
            raw[CTRL]['checks']['clippy']['exit'] = 101
            runnable = [a['runs'] for a in raw[CTRL]['cells']['default']['artifacts'].values() if a['runs']]
            runnable[0][next(iter(runnable[0]))]['exit'] = 101
            runnable[1].clear()
        self.reseal('B', change)
        raw = self.review()
        row = raw['ci_gates']['ci_' + CTRL]['sides']['B']
        self.assertEqual(row['ordinary_nonpasses']['default'], {'failed': 1, 'not_started': 1})
        self.assertEqual(row['steps']['clippy_all_targets_all_features'], dict(declared_exit=0, recorded_exit=101,
                                                                            reason='recorded_step_exit_mismatch'))

    def test_unknown_listing_quarantines_side_not_zero(self):
        def change(raw):
            a = raw[CTRL]['cells']['default']['artifacts'][CTRL+'/lib/unit']
            a['list']['exit'] = None
            a['runs'].clear()
        self.reseal('A', change)
        raw = self.review()
        self.assertEqual(raw['ci_errors']['A'], 'unknown_target_listing:'+CTRL+':default')
        self.assertNotIn('A', raw['ci'])
        self.assertIn('B', raw['ci'])

    def test_skips_and_listed_doctest_never_count_as_executed(self):
        def change(raw):
            cell = raw[CTRL]['cells']['default']
            target = CTRL+'/lib/unit'
            a = cell['artifacts'][target]
            name = next(iter(a['runs']))
            a['list']['stdout'] = f'{name}: test\nnot_selected: test\nopt: test\n3 tests, 0 benchmarks'
            a['ignored']['stdout'] = 'opt: test\n1 test, 0 benchmarks'
            a['runs'][name]['harness'][1] = a['runs'][name]['harness'][1].replace('0 filtered out', '2 filtered out')
            cell['doctests'] = [target]
            cell['doc_list']['stdout'] = ['crate_example: test', '1 test, 0 benchmarks']
            # Re-register synthetic inventory independently of the gate. Not an owner pin.
            listings = {t: dict(names=sorted(fixtures.cases.listing(v['list']['stdout'])),
                                ignored=sorted(fixtures.cases.listing(v['ignored']['stdout'])))
                        for t, v in cell['artifacts'].items()}
            meta = {k: cell[k] for k in ('expected', 'filtered_targets', 'doctests', 'members')}
            self.fixture.manifest['ci']['A']['inventory'][CTRL]['cells']['default'] = digest(
                dict(metadata=meta, listings=listings, docs=['crate_example']))
        self.reseal('A', change)
        raw = self.review()
        side = raw['ci_gates']['workspace_'+CTRL]['sides']['A']
        self.assertEqual(side['ordinary_nonpasses']['default'], dict(ignored=1, filtered=1))
        self.assertEqual(side['ordinary_all_green'], 'contradicted_for_replayed_ordinary_cells')
        self.assertEqual(side['doctests_not_run']['default'], 1)
        self.assertEqual(raw['ci']['A']['repositories'][CTRL]['ordinary_cells']['default']['listed'], 4)

    def test_missing_original_and_wrong_independent_pin(self):
        f = self.fixture
        (f.root/'ci/run-ci-A/raw/lers.json').unlink()
        f.manifest['ci']['B']['inventory'][CTRL]['cells']['all'] = digest('other target set')
        raw = self.review()
        self.assertEqual(raw['ci_errors'], dict(A='missing_ci_original:raw/lers.json',
                                                B='independent_cell_mismatch:'+CTRL+':all'))
        self.assertEqual(raw['ci'], {})

    def test_missing_or_wrong_standalone_step_is_named(self):
        pin = self.fixture.manifest['ci']['B']
        base = self.fixture.root/'ci'/pin['run_id']
        index = read(base/'index.json')
        path = f'raw/{CTRL}.json'
        original = read(base/path)
        for kind in ('missing', 'invalid'):
            data = deepcopy(original)
            if kind == 'missing':
                del data['checks']['clippy']
            else:
                data['checks']['clippy']['argv'].remove('--all-targets')
            index['files'][path] = fixtures.put(base/path, data)
            pin['index_sha256'] = fixtures.put(base/'index.json', index)
            raw = self.review()
            self.assertEqual(raw['ci_errors']['B'], f'{kind}_recorded_step:{CTRL}:clippy')
            self.assertIn('A', raw['ci'])
        del self.gates['ci_'+CTRL]['steps']['external_deny']
        with self.assertRaises(ValueError):
            self.review()

    def test_one_bad_ci_does_not_hide_other_pg_cells_or_stores(self):
        f = self.fixture
        f.freeze = encode(self.freeze).encode()
        f.pg_fixture()
        del f.manifest['ci']['A']
        (f.root/'pg_live/B/postgres/database.json').unlink()
        raw = self.review()
        self.assertEqual(raw['blockers'], ['missing_or_inconsistent_raw_evidence'])
        self.assertEqual(raw['ci_errors'], {'A': 'missing_ci_side'})
        self.assertEqual(set(raw['pg_live']['A'].values()), {'blocked_ci_unverified'})
        self.assertEqual(raw['pg_live']['B'], {'all': 'blocked_origin_unverified', 'postgres': 'blocked_inconsistent',
                                               'postgres,embedded-dns': 'blocked_origin_unverified'})
        self.assertEqual(set(raw['stores']), {'redb', 'postgres'})

    def test_absent_or_invalid_ci_map_does_not_hide_stores(self):
        f = self.fixture
        del f.manifest['ci']
        for extension in ({}, {'ci': []}, {'ci': {'third': {}}}):
            with self.subTest(extension=extension), patch.dict(f.manifest, extension):
                raw = self.review()
                self.assertEqual(raw['blockers'], ['missing_or_inconsistent_raw_evidence'])
                self.assertEqual(raw['ci'], {})
                self.assertEqual(set(raw['ci_errors']), {'A', 'B'})
                self.assertEqual(set(raw['stores']), {'redb', 'postgres'})

    def test_wrong_doctest_stream_type_and_ambiguous_step_are_not_receipts(self):
        # Both re-sealed v1 inputs still reproduce their inventories byte-for-byte.
        self.reseal('A', lambda raw: raw[CTRL]['cells']['default']['doc_list'].update(stdout={}))
        self.reseal('B', lambda raw: raw[CTRL]['checks']['clippy'].update(timed_out=True))
        raw = self.review()
        self.assertEqual(raw['ci'], {})
        self.assertEqual(raw['ci_errors'], {'A': f'invalid_doctest_listing:{CTRL}:default',
                                            'B': f'invalid_recorded_step:{CTRL}:clippy'})

    def test_exact_run_extension_or_wrong_trust_type_is_not_a_pass(self):
        from release import cargo_build as cargo
        trust = dict(version=1, count=148, SSL_CERT_DIR=str(cargo.PUBLIC_ROOTS),
                     public_bundle_sha256=cargo.PUBLIC_ROOTS_SHA256)

        def amend(raw, **extra):
            a = raw['lers']['cells']['all']['artifacts']['lers/lib/unit']
            next(iter(a['runs'].values())).update(extra)
        self.reseal('B', lambda raw: amend(raw, trust=trust))
        self.reseal('A', lambda raw: amend(raw, skipped=True))
        raw = self.review()
        self.assertEqual(set(raw['ci']), {'B'})
        self.reseal('B', lambda raw: amend(raw, trust=dict(trust, count=True)))
        self.assertEqual(self.review()['ci'], {})

    def test_gate_extensions_not_mistaken_for_verified_declaration(self):
        gate = self.gates['workspace_lers']
        gate.update(ordinary_cells=self.declare('lers'), steps={'xtask_ci': 0})
        raw = self.review()
        item = raw['ci_gates']['workspace_lers']
        self.assertEqual(item['gate_fields'], 'unexpected_unverified_fields')
        self.assertNotIn('steps', item['sides']['A'])
        self.assertIn('stores', raw)
