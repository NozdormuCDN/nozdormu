"""Tiny, disposable, inert records only. No Cargo, Git, database or VM."""
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from collect import digest, read
from runner import CTRL, REPOSITORIES, encode, sha256
from release import build_pair as bp, cargo_build as cargo, cases, ci_inventory as ci, compat, raw_review as rr


VERSIONS = {tool: f'{tool} {cargo.RUST} (fixture)' for tool in ('cargo', 'rustc')}


def put(path, value):
    path.parent.mkdir(exist_ok=True, parents=True)
    path.write_text(encode(value))
    return digest(value)


def step(*args):
    return dict(argv=list(args), exit=0, duration_ns=1)


def sample_cell(repo, variant, flags):
    features = ['default', 'embedded-dns', 'postgres'] if repo == CTRL else ['default']
    active = features if variant == 'all' else sorted({'default', *variant.split(',')})
    names = {f'{repo}/lib/unit': cases.LOCAL[repo].split()[0]}
    if repo == CTRL:
        names['nozdormu-cli/bin/cli'] = cases.LOCAL[repo].split()[1]
    names.update({t: n for t, n in cases.EARLY if t.startswith(repo)})
    members = {t.split('/')[0]: dict(features=active, available=features) for t in names}
    if repo == CTRL:
        members['nozdormu-cli'] = dict(features=[], available=[])
        members[rr.PG_STORE] = dict(features=[f for f in active if f != 'embedded-dns'],
                                    available=['default', 'postgres'])
    projection = dict(members=members, expected=sorted(names), filtered_targets=[], doctests=[])
    inventory = dict(metadata=projection, listings={t: dict(names=[n], ignored=[]) for t, n in names.items()}, docs=[])
    artifacts = {}
    for target, name in names.items():
        exe = '/target/debug/deps/' + target.split('/')[-1] + '-0123456789abcdef'
        runs = {}
        if (target, name) not in cases.EARLY:
            runs[name] = dict(step(exe, '--exact', name, '--test-threads=1'), harness=[f'test {name} ... ok',
                'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out'])
        artifacts[target] = dict(exe=exe, sha256=digest(exe), runs=runs,
            list=dict(step(exe, '--list'), stdout=f'{name}: test\n1 test, 0 benchmarks'),
            ignored=dict(step(exe, '--list', '--ignored'), stdout='0 tests, 0 benchmarks'))
    if repo == CTRL and 'postgres' not in active:
        inventory['listings'][rr.PG_TARGET]['names'] = []
        artifacts[rr.PG_TARGET]['list']['stdout'] = '0 tests, 0 benchmarks'
    test = ['cargo', 'test', *cargo.LOCKED, '--workspace', *flags]
    cell = dict(**projection, artifacts=artifacts,
        metadata=step('cargo', 'metadata', *cargo.LOCKED, '--format-version', '1', '--filter-platform', cargo.HOST, *flags),
        build=step(*test, '--no-run', '--message-format=json'),
        doc_list=dict(step(*test, '--doc', '--', '--list'), stdout=[]))
    return cell, digest(inventory)


def sample_ci(root, side, trees, lock):
    run = 'run-ci-' + side
    inventory, raw, repos = {}, {}, {}
    for repo, matrix in cargo.MATRIX.items():
        snapshot = {p: v[1] for p, v in trees[repo].items()}
        manifests = {p: h for p, h in snapshot.items() if not p.endswith('.rs')}
        repos[repo] = dict(head=lock['repositories'][repo]['head'], manifests=manifests, toolchain=cargo.RUST,
                           features=matrix, source_sha256=digest(snapshot))
        cells, pins = {}, {}
        for variant, flags in matrix.items():
            cells[variant], pins[variant] = sample_cell(repo, variant, flags)
        inventory[repo] = dict(snapshot=snapshot, cells=pins)
        commands = cargo.check_commands(repo, cells['all']['members'])
        data = raw[repo] = dict(repository=repo, cells=cells, checks={k: step(*v) for k, v in commands.items()})
        if repo in cargo.MAIN:
            data['allocator'] = dict(cells['all']['metadata'], packages=[
                dict(name='libmimalloc-sys', version='0.1.49', id=digest('sys'), parents=[digest('wrapper')],
                     license='MIT', crates_io=True),
                dict(name='mimalloc', version='0.1.52', id=digest('wrapper'), parents=[digest(repo)],
                     license='MIT', crates_io=True)])
    inputs = dict(source='offline-snapshot', task='G3.2', run_id=run, versions=VERSIONS, target=cargo.HOST, drift={},
                  repositories=repos, release_features=None,
                  guards=[dict(target=t, name=n, location=l) for (t, n), l in cases.EARLY.items()])
    for data in raw.values():
        data['inputs_sha256'] = digest(inputs)
    return dict(run_id=run, inventory=inventory, index_sha256=ci.save(root / run, inputs, raw))


def sample_build(root, sources):
    recipe = dict(target=bp.TARGET, profile='release', features='defaults+nozdormu-ctrl/postgres',
                  archive='ustar-sorted-0755', logical_root=bp.LOGICAL_ROOT, environment=bp._environment(bp.LOGICAL_ROOT),
                  commands={r: bp._cargo(r, False) for r in bp.BINS.values()}, vendor_sha256=None,
                  implementation_sha256=bp._hash(Path(bp.__file__)), feature_source='cargo:compiler-artifact')
    scope = dict(origin='owner-reviewed-offline', **{k: digest(k) for k in bp.SCOPE.split()})
    tools = dict(versions={k: v + '\nhost: ' + bp.TARGET for k, v in VERSIONS.items()},
                 files={k: digest(k) for k in VERSIONS})
    inputs = dict(mode='prefreeze', recipe=recipe, sources=sources, scope=scope, tools=tools)
    pin = put(root / 'inputs.json', inputs)
    runs = {'A': [], 'B': []}
    for side in runs:
        for i in (1, 2):
            directory = root / f'{side}-{i}'
            directory.mkdir()
            for name in bp.BINS:
                (directory / name).write_bytes(b'\x7fELF' + (side + name).encode())
            bp._pack(directory)
            runs[side].append(dict(root_sha256=digest(directory.name), target_sha256=digest(directory.name + 'target'),
                features={n: ['default', 'postgres'] if n == CTRL else [] if n == 'nozdormu-cli' else ['default'] for n in bp.BINS},
                cargo={r: dict(exit_code=0, stdout_sha256=digest(r)) for r in bp.BINS.values()},
                sha256={p.name: bp._hash(p) for p in directory.iterdir()}))
    result = dict(mode='prefreeze', frozen=False, recommend_release=False, runs=runs, inputs_sha256=pin,
                  byte_identical=True, differences={'A': [], 'B': []}, blockers=['live-A-unverified',
                  'recovery-unverified', 'CI-unverified', 'native-closure-unverified', 'scope-unverified'])
    return dict(inputs_sha256=pin, result_sha256=put(root / 'result.json', result))


def sample_store(root, backend, locks):
    run = digest(backend)[:32]
    schema = sha256('\n'.join(sorted(compat.TABLES.split())).encode()) if backend == 'redb' else digest('schema')
    spec = compat.plan(backend, 'distinct', digest('probeA'), digest('probeB'), 2, 1)
    observations = [dict(role=role, start_ns=i*1000000, end_ns=(i+1)*1000000, exit_code=0,
                         **compat.expected(run, backend, phase, schema))
                    for i, (phase, (role, *_)) in enumerate(compat.PHASES.items())]
    timeline = dict(last_ack_ns=3000000, stop_ns=3000000, restore_start_ns=4000000, visible_ns=5000000,
                    final_check_ns=6000000, recovery_ns=1000000, outage_bound_ns=2000000)
    result = dict(status='precheck_complete', run=run, inputs=spec, release_lock=False, recommend_release=False,
                  scope='prefreeze-store-only', observations=observations, observed=6, required=6, step='done',
                  cleanup_verified=True, backup_sha256=digest('backup'), timeline=timeline)
    probes = {s: dict(lock_sha256=digest(lock), binary_sha256=digest('probe'+s)) for s, lock in locks.items()}
    return dict(inputs_sha256=put(root / backend / 'inputs.json', spec), schema_sha256=schema,
                result_sha256=put(root / backend / 'result.json', result), probes=probes)


class RawReview(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory(dir=Path(__file__).resolve().parent)
        self.addCleanup(tmp.cleanup)
        self.root = root = Path(tmp.name)
        (root / 'ci').mkdir()
        self.locks, sources, trees, ci_pins = {}, {}, {}, {}
        for side in rr.SIDES:
            trees[side], sources[side], repos = {}, {}, {}
            for repo in REPOSITORIES:
                tree = trees[side][repo] = {p: ['100644', digest([side, repo, p])] for p in ('Cargo.toml', 'Cargo.lock')}
                if repo == CTRL:
                    tree[rr.PG_SOURCE] = ['100644', digest([side, rr.PG_SOURCE])]
                head = digest([side, repo])[:64 if repo == 'lers' else 40]
                common = dict(head=head, lock_sha256=tree['Cargo.lock'][1])
                repos[repo] = dict(**common, clean=True, source_sha256=digest(tree), manifest_sha256=tree['Cargo.toml'][1])
                sources[side][repo] = dict(**common, files_sha256=digest(tree), external_packages={},
                                          manifests={'Cargo.toml': tree['Cargo.toml'][1]})
            self.locks[side] = dict(repositories=repos)
            ci_pins[side] = sample_ci(root / 'ci', side, trees[side], self.locks[side])
        pair = digest(list(self.locks.values()))
        runs = {'G3.3': 'run-builds', 'G4.2': 'run-stores'}
        self.freeze = encode(dict(pair_sha256=pair, frozen_ns=1, runs=runs)).encode()
        self.manifest = dict(origin='owner-reviewed-offline', pair_sha256=pair, freeze_sha256=sha256(self.freeze),
                             runs=runs, trees=trees, builds=sample_build(root / 'builds', sources), ci=ci_pins,
                             stores={k: sample_store(root, k, self.locks) for k in rr.STORES})

    def review(self, pin=None, listed=6):
        actual = put(self.root / 'manifest.json', self.manifest)
        result = rr.review(self.root, a=self.locks['A'], b=self.locks['B'], freeze_bytes=self.freeze,
                           manifest_sha256=pin or actual, pg_listed=listed)
        self.assertEqual('blocked', result['status'])
        self.assertFalse(result['release_lock'] or result['recommend_release'])
        return result

    def rejected(self):
        self.assertEqual(['missing_or_inconsistent_raw_evidence'], self.review()['blockers'])

    def pg_fixture(self):
        # Deliberately share the executable across variants, never the observation.
        pins = self.manifest['pg_live'] = {}
        for i, side in enumerate(rr.SIDES):
            pins[side] = {}
            ci = self.manifest['ci'][side]
            inventory = ci['inventory'][CTRL]
            cells = read(self.root / 'ci' / ci['run_id'] / f'raw/{CTRL}.json')['cells']
            for j, variant in enumerate(rr.PG_VARIANTS):
                cell = cells[variant]
                artifact = cell['artifacts'][rr.PG_TARGET]
                inputs = dict(pair_sha256=self.manifest['pair_sha256'], freeze_sha256=sha256(self.freeze),
                              run_id='run-builds', side=side, ci_run_id=ci['run_id'], ci_index_sha256=ci['index_sha256'],
                              source_sha256=digest(inventory['snapshot']), test_sha256=inventory['snapshot'][rr.PG_SOURCE],
                              lock_sha256=inventory['snapshot']['Cargo.lock'], cell_sha256=inventory['cells'][variant],
                              variant=variant, flags=cargo.MATRIX[CTRL][variant],
                              features=cell['members'][CTRL]['features'], target=rr.PG_TARGET, name=rr.PG_NAME,
                              binary_sha256=artifact['sha256'])
                t = 100*(i+1) + 10*j
                identity = dict(process_sha256=digest(['process', t]), instance_sha256=digest(['instance', t]))
                execution = dict(inputs=inputs, argv=[artifact['exe'], '--exact', rr.PG_NAME, '--test-threads=1'],
                                 exit=0, start_ns=t+1, stop_ns=t+6, **identity, harness=[f'test {rr.PG_NAME} ... ok',
                                 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out'])
                actions = dict(schema_ns=t+2, tables_created=1, commit_ns=t+3, before=0, after=1,
                               read_ns=t+4, read_revision=1, notify_ns=t+5, notify_revision=1)
                database = dict(source='postgres-observer', isolated=True, **identity, execution_sha256=digest(execution),
                                actions=actions, created_ns=t, stopped_ns=t+7, cleaned_ns=t+8, residuals=0)
                directory = self.root / 'pg_live' / side / variant
                pins[side][variant] = dict(execution_sha256=put(directory / 'execution.json', execution),
                                           database_sha256=put(directory / 'database.json', database))

    def test_pg_live_separate_from_ci_and_stores(self):
        missing = self.review()
        self.assertIn('postgres', missing['stores'])
        self.assertEqual(missing['pg_live'], {s: dict.fromkeys(rr.PG_VARIANTS, 'blocked_missing') for s in rr.SIDES})
        self.pg_fixture()
        result = self.review()
        self.assertEqual(result['pg_live'], {s: dict.fromkeys(rr.PG_VARIANTS, 'blocked_origin_unverified')
                                             for s in rr.SIDES})
        self.assertEqual(result['blockers'], missing['blockers'])
        for side in rr.SIDES:
            self.assertIn('pg_live_unverified', result['ci'][side]['blockers'])
        self.assertEqual(self.review(listed=3)['blockers'], ['missing_or_inconsistent_raw_evidence'])
        path = self.root / 'pg_live/B/postgres/database.json'
        db = read(path)
        pins = self.manifest['pg_live']['B']['postgres']
        pins['database_sha256'] = put(path, dict(db, execution_sha256=digest('other execution')))
        self.rejected()
        pins['database_sha256'] = put(path, db)
        path.unlink()
        self.rejected()
        del self.manifest['pg_live']['B']['postgres']
        self.rejected()

    def test_pg_live_pins_original_bytes(self):
        self.pg_fixture()
        for name in ('execution', 'database'):
            with self.subTest(name=name):
                path = self.root / f'pg_live/A/all/{name}.json'
                data = path.read_bytes()
                path.write_bytes(data + b' ')
                self.rejected()
                path.write_bytes(data)

    def test_pg_live_matrix_requires_matching_store_and_list(self):
        cells = read(self.root / 'ci/run-ci-A' / f'raw/{CTRL}.json')['cells']
        rr._pg_matrix(cells)
        for variant in cargo.MATRIX[CTRL]:
            other = 'default' if variant in rr.PG_VARIANTS else 'postgres'
            for key, item in (('members', CTRL), ('members', rr.PG_STORE), ('artifacts', rr.PG_TARGET)):
                with self.subTest(variant=variant, item=item), self.assertRaises(ValueError):
                    wrong = deepcopy(cells)
                    wrong[variant][key][item] = cells[other][key][item]
                    rr._pg_matrix(wrong)

    def test_pg_live_reject_repinned_substitutions(self):
        self.pg_fixture()
        base = self.root / 'pg_live/B/postgres'
        execution = read(base / 'execution.json')
        db = read(base / 'database.json')
        other = read(self.root / 'pg_live/A/all/database.json')
        pins = self.manifest['pg_live']['B']['postgres']

        def reject(run, obs):
            pins['execution_sha256'] = put(base / 'execution.json', run)
            pins['database_sha256'] = put(base / 'database.json', dict(obs, execution_sha256=digest(run)))
            result = self.review()
            self.assertEqual(result['blockers'], ['missing_or_inconsistent_raw_evidence'])
            self.assertEqual(result['pg_live']['B']['postgres'], 'blocked_inconsistent')

        for key, value in execution['inputs'].items():
            with self.subTest(binding=key):
                wrong = digest('wrong') if key.endswith('_sha256') else ['default'] if isinstance(value, list) else 'other'
                reject(dict(execution, inputs=dict(execution['inputs'], **{key: wrong})), db)
        for key, value in dict(exit=False, harness=[], argv=execution['argv'][1:], start_ns=215, stop_ns=215).items():
            with self.subTest(process=key):
                reject(dict(execution, **{key: value}), db)
        for key, value in dict(source='G4.2', isolated=False, residuals=1, stopped_ns=211, cleaned_ns=217,
                               instance_sha256=digest('other'), process_sha256=digest('other'), actions={}).items():
            with self.subTest(database=key):
                reject(execution, dict(db, **{key: value}))
        for key, value in dict(schema_ns=211, tables_created=0, commit_ns=212, before=1, after=True,
                               read_ns=216, read_revision=0, notify_ns=213, notify_revision=2).items():
            with self.subTest(action=key):
                reject(execution, dict(db, actions=dict(db['actions'], **{key: value})))
        for key in ('process_sha256', 'instance_sha256'):
            with self.subTest(reused=key):
                reject(dict(execution, **{key: other[key]}), dict(db, **{key: other[key]}))
        # Even fresh labels, aliases and pins cannot turn a replay into a new observation.
        reject(dict(execution, start_ns=101, stop_ns=106), dict(db, created_ns=100, actions=other['actions']))
        reject(execution, dict(db, actions=dict(env_present=True)))
        reject(execution, read(self.root / 'postgres/result.json'))
        # Copy the same activity into all three B cells even after regenerating process labels.
        for variant in rr.PG_VARIANTS:
            directory = self.root / 'pg_live/B' / variant
            cell_pins = self.manifest['pg_live']['B'][variant]
            cell_run = read(directory / 'execution.json')
            cell_run.update(start_ns=101, stop_ns=106)
            cell_db = dict(other, process_sha256=cell_run['process_sha256'], instance_sha256=cell_run['instance_sha256'],
                           execution_sha256=digest(cell_run))
            cell_pins.update(execution_sha256=put(directory / 'execution.json', cell_run),
                             database_sha256=put(directory / 'database.json', cell_db))
        self.assertEqual(self.review()['pg_live']['B'], dict.fromkeys(rr.PG_VARIANTS, 'blocked_inconsistent'))

    def test_exact_budget_and_all_parts_still_blocked(self):
        result = self.review()
        self.assertIn('prefreeze_records_only', result['blockers'])
        self.assertEqual(result['ci']['A']['counts']['passed'], 20)
        self.assertEqual(len(result['builds']['artifacts']['B']['sha256']), 5)
        for item in result['stores'].values():
            self.assertEqual((item['acknowledgments'], item['notifications'], item['restored_tip']), (12, 12, 6))

    def test_missing_and_wrong_anchor(self):
        self.assertEqual(rr.review(self.root)['blockers'], ['missing_external_manifest_pin', 'missing_frozen_pair_or_freeze'])
        self.assertNotIn('stores', self.review(digest('another manifest')))
        self.freeze += b' '
        self.rejected()

    def test_ci_run_cannot_reuse_another_frozen_task(self):
        self.manifest['runs']['G1.2'] = 'run-ci-A'
        self.freeze = encode(dict(pair_sha256=self.manifest['pair_sha256'], frozen_ns=1,
                                  runs=self.manifest['runs'])).encode()
        del self.manifest['runs']['G1.2']
        self.manifest['freeze_sha256'] = sha256(self.freeze)
        self.rejected()

    def test_ci_failure_survives_later_missing_store(self):
        base = self.root / 'ci/run-ci-A'
        inputs = read(base / 'inputs.json')
        raw = {r: read(base / f'raw/{r}.json') for r in REPOSITORIES}
        raw[CTRL]['checks']['clippy']['exit'] = 101
        inputs['run_id'] = 'run-failed'
        for data in raw.values():
            data['inputs_sha256'] = digest(inputs)
        pin = ci.save(base.parent / 'run-failed', inputs, raw)
        self.manifest['ci']['A'].update(run_id='run-failed', index_sha256=pin)
        (self.root / 'redb/result.json').unlink()
        result = self.review()
        self.assertEqual(result['blockers'], ['missing_or_inconsistent_raw_evidence'])
        self.assertEqual(result['ci']['A']['repositories'][CTRL]['steps']['clippy'], 101)
        self.assertIn(CTRL + ':clippy', result['ci']['A']['blockers'])

    def test_pair_and_probes_cannot_swap(self):
        self.locks['A'], self.locks['B'] = self.locks['B'], self.locks['A']
        self.rejected()
        self.locks['A'], self.locks['B'] = self.locks['B'], self.locks['A']
        probes = self.manifest['stores']['postgres']['probes']
        probes['A'], probes['B'] = probes['B'], probes['A']
        self.rejected()

    def test_independent_source_and_matrix(self):
        ci_pin = self.manifest['ci']['B']['inventory'][CTRL]
        ci_pin['cells']['postgres'] = ci_pin['cells']['default']
        self.rejected()
        ci_pin['cells']['postgres'] = self.manifest['ci']['A']['inventory'][CTRL]['cells']['postgres']
        ci_pin['snapshot']['Cargo.lock'] = digest('wrong lock')
        self.rejected()

    def test_self_consistent_missing_target(self):
        base = self.root / 'ci/run-ci-A'
        inputs = read(base / 'inputs.json')
        raw = {r: read(base / f'raw/{r}.json') for r in REPOSITORIES}
        cell = raw[CTRL]['cells']['default']
        target = next(k for k in cell['expected'] if 'pg_store_tests' in k)
        cell['expected'].remove(target)
        del cell['members'][target.split('/')[0]], cell['artifacts'][target]
        inputs['run_id'] = 'run-altered'
        for data in raw.values():
            data['inputs_sha256'] = digest(inputs)
        pin = ci.save(base.parent / 'run-altered', inputs, raw)
        self.manifest['ci']['A'].update(run_id='run-altered', index_sha256=pin)
        self.rejected()

    def test_wrong_step_even_when_exit_zero(self):
        base = self.root / 'ci/run-ci-A'
        path = f'raw/{CTRL}.json'
        raw, index = read(base / path), read(base / 'index.json')
        raw['checks']['clippy']['argv'].remove('--all-targets')
        index['files'][path] = put(base / path, raw)
        self.manifest['ci']['A']['index_sha256'] = put(base / 'index.json', index)
        self.rejected()

    def test_missing_or_aliased_build(self):
        root = self.root / 'builds'
        path = root / 'B-2' / CTRL
        path.unlink()
        self.rejected()
        path.hardlink_to(root / 'B-1' / CTRL)
        self.rejected()

    def test_two_equal_but_unrelated_archives_even_repinned(self):
        root = self.root / 'builds'
        result = read(root / 'result.json')
        for i, run in enumerate(result['runs']['A'], 1):
            path = root / f'A-{i}' / bp.ARCHIVE
            data = bytearray(path.read_bytes())
            data[518] ^= 1
            path.write_bytes(data)
            run['sha256'][bp.ARCHIVE] = sha256(data)
        self.manifest['builds']['result_sha256'] = put(root / 'result.json', result)
        self.rejected()

    def test_contradictory_store_records(self):
        path = self.root / 'postgres/result.json'
        original = read(path)
        for key, change in [('ack', lambda o: o[2]['record']['writes'][0].update(ack=[5, 4])),
                            ('notification', lambda o: o[4]['record']['writes'][0].update(notify=[6, 5])),
                            ('reread', lambda o: o[5]['record']['before'].update(dns=5)),
                            ('clock', lambda o: o[4].update(start_ns=2999999)),
                            ('role', lambda o: o[1].update(role='A')),
                            ('bool', lambda o: o[3].update(exit_code=False)),
                            ('missing', lambda o: o.pop())]:
            with self.subTest(key=key):
                data = deepcopy(original)
                change(data['observations'])
                self.manifest['stores']['postgres']['result_sha256'] = put(path, data)
                self.rejected()

    def test_same_mode_and_budget(self):
        path = self.root / 'redb/result.json'
        data = read(path)
        pin = self.manifest['stores']['redb']
        spec = data['inputs']
        spec['outage_ms'] = 1
        with self.assertRaises(ValueError):
            rr.replay_store(spec, data, backend='redb', schema_sha256=pin['schema_sha256'])
        spec.update(mode='same', outage_ms=2)
        spec['binaries']['B'] = spec['binaries']['A']
        pin['probes']['B']['binary_sha256'] = spec['binaries']['A']
        pin.update(inputs_sha256=put(path.with_name('inputs.json'), spec), result_sha256=put(path, data))
        self.assertEqual(rr.replay_store(spec, data, backend='redb', schema_sha256=pin['schema_sha256'])['mode'], 'same')
        self.rejected()
