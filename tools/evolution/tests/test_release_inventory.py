from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from collect import digest
from runner import encode
from release import cargo_build as cargo
from release import ci_inventory as ci
from release import verify_evidence as audit
from release.cases import EARLY, classify, execute, listing


class Inventory(unittest.TestCase):
    def setUp(self):
        self.name = 'mixed_som_and_end_of_data'
        self.key = 'dredge/test/mode_parity'
        exe = '/target/debug/deps/mode_parity-0123456789abcdef'
        self.artifact = {
            'exe': exe, 'sha256': 'a'*64,
            'list': dict(argv=[exe, '--list'], exit=0, stdout=self.name + ': test\n\n1 test, 0 benchmarks\n'),
            'ignored': dict(argv=[exe, '--list', '--ignored'], exit=0, stdout='0 tests, 0 benchmarks\n'),
            'runs': {self.name: dict(argv=[exe, '--exact', self.name, '--test-threads=1'], exit=0,
                                     harness=[f'test {self.name} ... ok', 'test result: ok. 1 passed; '
                                              '0 failed; 0 ignored; 0 measured; 0 filtered out'])}}
        self.cell = dict(metadata=dict(argv=['cargo', 'metadata', *cargo.LOCKED, '--format-version',
                                             '1', '--filter-platform', cargo.HOST], exit=0, duration_ns=1),
                         build=dict(argv=['cargo', 'test', *cargo.LOCKED, '--workspace', '--no-run',
                                          '--message-format=json'], exit=0, duration_ns=1),
                         doc_list=dict(argv=['cargo', 'test', *cargo.LOCKED, '--workspace', '--doc', '--', '--list'],
                                       exit=0, duration_ns=1, stdout=['0 tests, 0 benchmarks']),
                         doctests=['dredge/lib/dredge'], members={'dredge': {}}, expected=[self.key],
                         filtered_targets=[], artifacts={self.key: self.artifact})

    def test_real_harness_shape_and_repeat(self):
        first = ci.analyze_cell('dredge', [], self.cell)
        self.assertEqual(first, ci.analyze_cell('dredge', [], self.cell))
        self.assertEqual(first['counts']['passed'], 1)
        self.assertEqual(first['counts']['unexecuted'], 0)

    def test_duplicate_or_truncated_listing(self):
        for text in ('', '0 tests, 0 benchmarks\nfoo', 'foo: test\nfoo: test\n2 tests, 0 benchmarks',
                     'foo: test\n2 tests, 0 benchmarks'):
            with self.assertRaises(ValueError):
                listing(text)

    def test_missing_target_and_empty_matrix(self):
        self.cell['expected'].append('dredge/lib/dredge')
        with self.assertRaises(ValueError):
            ci.analyze_cell('dredge', [], self.cell)
        self.cell.update(expected=[], artifacts={})
        with self.assertRaises(ValueError):
            ci.analyze_cell('dredge', [], self.cell)

    def test_old_binary_never_executed(self):
        with TemporaryDirectory() as directory:
            work = Path(directory)
            binary = work / 'targets/dredge' / self.artifact['exe'][8:]
            binary.parent.mkdir(parents=True)
            binary.write_bytes(b'old binary')
            with self.assertRaises(ValueError):
                execute(work, 'dredge', self.key, self.artifact)

    def test_guards_cannot_be_promoted_by_harness_ok(self):
        for (key, name) in EARLY:
            self.artifact['list']['stdout'] = name + ': test\n1 test, 0 benchmarks'
            self.artifact['runs'] = {name: {'exit': 0}}
            with self.assertRaises(ValueError):
                classify('zephrys', key, self.artifact)
            self.artifact['runs'] = {}
            self.assertEqual(classify('zephrys', key, self.artifact)[0][name], 'conditional_return')

    def test_no_assertion_or_ignored_cannot_pass(self):
        self.artifact['runs'][self.name]['harness'] = []
        with self.assertRaises(ValueError):
            ci.analyze_cell('dredge', [], self.cell)
        self.artifact['ignored']['stdout'] = self.artifact['list']['stdout']
        with self.assertRaises(ValueError):
            ci.analyze_cell('dredge', [], self.cell)

    def test_timeout_and_failure_are_distinct(self):
        for code, state in [(None, 'timeout'), (101, 'failed')]:
            self.artifact['runs'][self.name]['exit'] = code
            result = ci.analyze_cell('dredge', [], self.cell)
            self.assertEqual(result['counts'][state], 1)

    def test_wrong_features_or_unguarded_build(self):
        with self.assertRaises(ValueError):
            ci.analyze_cell('dredge', ['--all-features'], self.cell)
        self.cell['build']['argv'].remove('--locked')
        with self.assertRaises(ValueError):
            ci.analyze_cell('dredge', [], self.cell)

    def test_allocator_exact_edge_and_license(self):
        wrapper = dict(name='mimalloc', version='0.1.52', license='MIT', crates_io=True, id='wrapper')
        sys = dict(name='libmimalloc-sys', version='0.1.49', license='MIT', crates_io=True,
                   id='binding', parents=['wrapper'])
        ci.verify_allocator([wrapper, sys])
        for change in [dict(version='0.1.50'), dict(crates_io=False), dict(license='unknown'),
                       dict(parents=['wrapper', 'other'])]:
            with self.assertRaises(ValueError):
                ci.verify_allocator([wrapper, dict(sys, **change)])


class FinalReview(unittest.TestCase):
    def test_pin_missing_file_and_fixture(self):
        with TemporaryDirectory() as directory:
            root = Path(directory) / 'run-test'
            root.mkdir()
            index = dict(version=1, task='G3.2', run_id=root.name, source='fixture', files={})
            for source in ('fixture', 'offline-snapshot'):
                index['source'] = source
                (root / 'index.json').write_text(encode(index))
                for pin in ('0'*64, digest(index)):
                    with self.assertRaises(ValueError):
                        audit.verify(root, pin)

    def test_recovery_requires_double_check_and_release(self):
        checks = [dict(at_ns=t, exit=0, residuals=0, restored_sha256='a'*64) for t in (5, 6)]
        row = dict(coordinator=307, generation=8, start_ns=3, stop_ns=4, checks=checks,
                   released_ns=7, state='released', holder_exited=True, residuals=0)
        self.assertEqual(audit.verify_recovery(row, (7, 2)), (8, 7))
        for change in [dict(checks=checks[:1]), dict(checks=checks[::-1]), dict(state='isolated'),
                       dict(generation=7), dict(residuals=1), dict(holder_exited=False)]:
            with self.assertRaises(ValueError):
                audit.verify_recovery(dict(row, **change), (7, 2))

    def test_untrusted_all_green_never_approved(self):
        row = dict(listed=4950, passed=4950, failed=0, skipped=0, unknown=0, exit=0,
                   files=319, stages=4956, skip_ledger=0,
                   **{k+'_sha256': 'b'*64 for k in ('rules', 'config', 'overrides', 'corpus')})
        self.assertEqual(audit.verify_gate('ftw', row), 'missing_independent_raw_review')
        for change in [dict(files=318), dict(stages=4955), dict(unknown=None), dict(skipped=1),
                       dict(exit=False), dict(listed=0, passed=0), dict(exit=1)]:
            with self.assertRaises(ValueError):
                audit.verify_gate('ftw', dict(row, **change))

    def test_pg_live_summary_cannot_carry_its_own_proof(self):
        summary = dict(listed=6, passed=6, failed=0, skipped=0, unknown=0, exit=0,
                       isolated=True, schema_created=True, committed=True, notified=True)
        self.assertEqual(audit.verify_gate('pg_live', summary), 'missing_independent_raw_review')
        for listed in (1, 3, 5, 7):
            with self.subTest(listed=listed), self.assertRaises(ValueError):
                audit.verify_gate('pg_live', dict(summary, listed=listed, passed=listed))
        for claims in (dict(env_present=True), dict(harness=['ok']), dict(cells=[{}]*3), dict(probe='G4.2')):
            with self.subTest(claims=claims), self.assertRaises(ValueError):
                audit.verify_gate('pg_live', dict(summary, **claims))

    def test_no_capacity_from_fixed_counts(self):
        with self.assertRaises(ValueError):
            audit.verify_gate('noninferiority', dict(listed=6, passed=6, failed=0, unknown=0,
                              skipped=0, exit=0, throughput_scope='fixed_count', capacity_evaluated=False))

    def test_reject_identical_or_dirty_pair(self):
        repo = dict(head='a'*40, clean=True, source_sha256='1'*64, lock_sha256='2'*64,
                    manifest_sha256='3'*64)
        a = dict(repositories={k: repo for k in cargo.REPOSITORIES})
        b = dict(a, version='B')
        self.assertEqual(audit.verify_pair(a, b), digest([a, b]))
        with self.assertRaises(ValueError):
            audit.verify_pair(a, a)
        repo['clean'] = False
        with self.assertRaises(ValueError):
            audit.verify_pair(a, b)


class TimedGates(unittest.TestCase):
    def setUp(self):
        self.run = 'run-test'
        self.start = 2**54 + 1  # Adjacent integer ns already collide in binary64.
        self.recovery = self.timeline(self.start, 5, self.start + 100)

    @staticmethod
    def timeline(start, generation, stop, restored='a'*64):
        checks = [dict(at_ns=stop+i, exit=0, residuals=0, restored_sha256=restored) for i in (5, 6)]
        return dict(coordinator=307, generation=generation, start_ns=start, stop_ns=stop,
                    checks=checks, released_ns=stop+7, state='released', holder_exited=True, residuals=0)

    def gate(self, n, **extra):
        return dict(version=1, run_id=self.run, generation=self.recovery['generation'],
                    clock='vm307-monotonic-ns', listed=n, passed=n, failed=0, skipped=0,
                    unknown=0, exit=0, **extra)

    def soak(self, n):
        samples = [self.start + 3 + i * 30_000_000_000 for i in range(n+1)]
        stop = samples[-1] + 1
        self.recovery = self.timeline(self.start, self.recovery['generation'], stop)
        return self.gate(n, sample_ns=samples, measurement=dict(start_ns=samples[0], stop_ns=samples[-1]),
                         restoration=dict(start_ns=stop+1, stop_ns=stop+2))

    def switches(self, name, sizes=((100, 100),)*3):
        trials = []
        for i, (existing, new) in enumerate(sizes, 1):
            switch = self.start + 10*i

            def transfers(opened, n):
                rows = []
                for j in range(n):
                    identity = [name, i, opened, j]
                    first = dict(at_ns=switch + (1 if opened else -1), protocol=name,
                                 connection_sha256=digest(identity), stream_sha256=digest([identity, 'stream']),
                                 generation=i+int(opened), shard=j%2, handshakes=1, bytes=0 if opened else 1)
                    rows.append(dict(start=first, finish=dict(first, at_ns=switch+2, bytes=2), expected_bytes=2,
                                     expected_sha256='b'*64, completed_sha256='b'*64, retries=0, errors=0))
                return rows

            trials.append(dict(at_ns=switch, old_generation=i, new_generation=i+1,
                               existing=existing, new=new, same_connection_and_stream=existing, new_completed=new,
                               inflight=transfers(False, existing), opened=transfers(True, new), errors=0,
                               misroutes=0, unexpected_closes=0, resets=0, forced_closes=0, timeouts=0,
                               retries=0, reconnects=0, fallbacks=0, wrong_bodies=0))
        return self.gate(sum(a+b for a, b in sizes), switches=trials, auto_retry=False, auto_reconnect=False,
                         allow_fallback=False)

    def check_gate(self, name, obs):
        return audit.verify_gate(name, obs, run_id=self.run, recovery=self.recovery)

    def reject_changes(self, name, obs, obj, **changes):
        for key, value in changes.items():
            before = obj[key]
            with self.subTest(gate=name, key=key), self.assertRaises(ValueError):
                obj[key] = value
                self.check_gate(name, obs)
            obj[key] = before

    def test_soak_exact_timeline_and_denominator(self):
        for name, n in (('soak_2h', 240), ('soak_24h', 2880)):
            obs = self.soak(n)
            self.assertEqual(self.check_gate(name, obs), 'missing_independent_raw_review')
            samples = obs['sample_ns']
            for bad in (samples[:-1], samples+[samples[-1]+30_000_000_000], samples[::-1],
                        [s-1 for s in samples], [s+1 for s in samples]):
                self.reject_changes(name, obs, obs, sample_ns=bad)
            for bad in (samples[6], samples[8], samples[7]+1, samples[7]-1, float(samples[7]), True):
                self.reject_changes(name, obs, obs, sample_ns=samples[:7]+[bad]+samples[8:])
            self.reject_changes(name, obs, obs['measurement'], start_ns=samples[0]-1, stop_ns=samples[-1]+1)
            self.reject_changes(name, obs, obs['restoration'], start_ns=samples[-1],
                                stop_ns=self.recovery['checks'][0]['at_ns'])
            self.reject_changes(name, obs, self.recovery, start_ns=samples[0], stop_ns=samples[-1]-1)
            self.reject_changes(name, obs, obs, run_id='run-other', generation=4, version=True, clock='utc')
            for count in (n-1, n+1, 240 if n == 2880 else 2880):
                with self.assertRaises(ValueError):
                    self.check_gate(name, self.soak(count))

    def test_soak_missing_context_measurement_or_valid_rechecks(self):
        obs = self.soak(240)
        with self.assertRaises(ValueError):
            audit.verify_gate('soak_2h', obs)
        checks = self.recovery['checks']
        for bad in (checks[:1], checks[::-1], checks[:1]*2):
            self.reject_changes('soak_2h', obs, self.recovery, checks=bad)
        self.reject_changes('soak_2h', obs, checks[1], restored_sha256='b'*64)
        self.reject_changes('soak_2h', obs, self.recovery, released_ns=checks[1]['at_ns'])
        del obs['measurement']
        with self.assertRaises(ValueError):
            self.check_gate('soak_2h', obs)

    def test_soak_reject_shifted_zero_origin_even_with_context(self):
        obs = self.soak(240)
        obs['sample_ns'] = [30_000_000_000*i for i in range(241)]
        obs['measurement'] = dict(start_ns=0, stop_ns=obs['sample_ns'][-1])
        with self.assertRaises(ValueError):
            self.check_gate('soak_2h', obs)

    def test_switches_recount_each_protocol_and_round(self):
        for name in ('h1', 'h2', 'h3'):
            for sizes in (((100, 100),)*3, ((101, 103),)*4):
                obs = self.switches(name, sizes)
                self.assertEqual(self.check_gate(name, obs), 'missing_independent_raw_review')
                for n in (1, 3, 200, 599, obs['listed']+1, float(obs['listed'])):
                    with self.assertRaises(ValueError):
                        self.check_gate(name, dict(obs, listed=n, passed=n))
            for sizes in (((150, 150),)*2, ((99, 100), (101, 100), (100, 100)),
                          ((100, 101), (100, 100), (100, 99))):
                with self.assertRaises(ValueError):
                    self.check_gate(name, self.switches(name, sizes))

    def test_switches_no_replay_or_summary_substitute(self):
        obs = self.switches('h2')
        trials = obs['switches']
        first, second, _ = trials
        self.reject_changes('h2', obs, obs, switches=[first]*3, auto_retry=True,
                            auto_reconnect=True, allow_fallback=True)
        self.reject_changes('h2', obs, second, at_ns=first['at_ns'], existing=99, new=101,
                            same_connection_and_stream=99, new_completed=99, old_generation=1,
                            inflight=[], opened=[second['opened'][0]]*100)
        for key in audit.SWITCH_ERRORS.split():
            self.reject_changes('h2', obs, second, **{key: 1})
        row = second['opened'][-1]
        for point in (row['start'], row['finish']):
            point['connection_sha256'] = first['inflight'][0]['start']['connection_sha256']
        with self.assertRaises(ValueError):
            self.check_gate('h2', obs)

    def test_switches_require_same_owner_stream_progress_and_completion(self):
        obs = self.switches('h3')
        trial = obs['switches'][-1]
        for key in ('inflight', 'opened'):
            row = trial[key][-1]
            self.reject_changes('h3', obs, row, completed_sha256='c'*64, expected_bytes=3, errors=1, retries=1)
            self.reject_changes('h3', obs, row['start'], at_ns=trial['at_ns'], handshakes=0,
                                bytes=0 if key == 'inflight' else 1)
            self.reject_changes('h3', obs, row['finish'], at_ns=trial['at_ns'], protocol='h2',
                                connection_sha256='d'*64, stream_sha256='e'*64, generation=9,
                                shard=9, bytes=1, handshakes=2)

    def test_final_review_blocked_and_no_reuse_between_tasks_or_protocols(self):
        repo = dict(head='a'*40, clean=True, source_sha256='1'*64, lock_sha256='2'*64,
                    manifest_sha256='3'*64)
        a = dict(repositories={k: repo for k in cargo.REPOSITORIES})
        b = dict(a, version='B')
        pair = digest([a, b])
        runs = {task: 'run-'+task.replace('.', '-') for task in audit.GATES}
        freeze = dict(pair_sha256=pair, frozen_ns=1, runs=runs)
        files = {'A.json': a, 'B.json': b, 'freeze.json': freeze}
        plain = dict(listed=1, passed=1, failed=0, skipped=0, unknown=0, exit=0)
        for i, (task, names) in enumerate(audit.GATES.items(), 1):
            self.run = runs[task]
            gates = {name: plain for name in names}
            data = dict(task=task, run_id=self.run, pair_sha256=pair, freeze_sha256=digest(freeze),
                        exit=0, gates=gates, source='vm307' if task in audit.VM_TASKS else 'frozen-build')
            files[f'raw/{task}.json'] = data
            if task in audit.VM_TASKS:
                self.recovery = self.timeline(self.start, i, self.start+100)
                if task == 'G2.3':
                    switches = gates
                    gates.update({name: self.switches(name) for name in names})
                elif task in ('G1.2', 'G1.3'):
                    gates[names[0]] = self.soak(240 if task == 'G1.2' else 2880)
                elif task == 'G5.3':
                    gates['noninferiority'] = dict(plain, throughput_scope='measured_completions', capacity_evaluated=True)
                for check in self.recovery['checks']:
                    check['restored_sha256'] = digest(a)
                data['recovery'] = self.recovery
                self.start = self.recovery['released_ns']+1
            else:
                gates['ftw'] = dict(plain, listed=4950, passed=4950, files=319, stages=4956, skip_ledger=0,
                                    **{k+'_sha256': 'b'*64 for k in ('rules', 'config', 'overrides', 'corpus')})
                gates['pg_live'] = dict(plain, listed=6, passed=6, isolated=True, schema_created=True, committed=True, notified=True)
                steps = 'fmt clippy_all_targets_all_features tests doctest doc policy external_deny xtask_ci'
                for name in names:
                    if name.startswith('ci_'):
                        gates[name] = dict(plain, steps=dict.fromkeys(steps.split(), 0))

        with TemporaryDirectory() as directory:
            root = Path(directory) / 'run-final'
            (root / 'raw').mkdir(parents=True)

            def review(**kwargs):
                for path, doc in files.items():
                    (root / path).write_text(encode(doc))
                index = dict(version=2, task='G3.4', run_id=root.name, pair_sha256=pair,
                             freeze_sha256=digest(freeze), files={k: digest(v) for k, v in files.items()})
                (root / 'index.json').write_text(encode(index))
                return audit.verify(root, digest(index), **kwargs)

            result = review()
            self.assertEqual(result['status'], 'blocked')
            self.assertIs(result['recommend_release'], False)
            self.assertIs(result['release_lock'], False)
            self.assertEqual(result['blockers']['builds'], 'missing_task_contract')
            self.assertEqual(result['blockers']['pg_live'], 'missing_independent_raw_review')
            self.assertEqual(result['raw_review']['pg_live']['B']['postgres'], 'blocked_missing')
            self.assertEqual(result['raw_review']['blockers'], ['missing_external_manifest_pin'])
            with self.assertRaises(ValueError):
                review(sidecar=root / 'raw', manifest_sha256=digest(freeze))
            sidecar = root.parent / 'sidecar'
            sidecar.mkdir()
            (sidecar / 'manifest.json').write_text(encode(freeze))
            self.assertEqual(review(sidecar=sidecar), result)
            inconsistent = review(sidecar=sidecar, manifest_sha256=digest(freeze))
            self.assertEqual(inconsistent['raw_review']['blockers'], ['missing_or_inconsistent_raw_evidence'])
            self.assertEqual(inconsistent['blockers'], result['blockers'])
            for name in ('soak_2h', 'soak_24h', 'h1', 'h2', 'h3'):
                self.assertEqual(result['blockers'][name], 'missing_independent_raw_review')
            # Re-pin the whole bundle each time. The independent-review blocker must
            # never mask invalid task evidence, even after earlier blocked gates.
            def reject_change(obj, key, value):
                saved = obj[key]
                try:
                    obj[key] = value
                    with self.subTest(key=key), self.assertRaises(ValueError):
                        review()
                finally:
                    obj[key] = saved

            short = files['raw/G1.2.json']['gates']['soak_2h']
            long_data = files['raw/G1.3.json']
            long = long_data['recovery']
            reject_change(short['measurement'], 'start_ns', short['sample_ns'][0] - 1)
            reject_change(long_data['gates']['soak_24h']['restoration'], 'stop_ns', long['checks'][0]['at_ns'])
            for name, gate in switches.items():
                with self.subTest(protocol=name):
                    # Keep both counters equal; only recounting the records exposes the lie.
                    reject_change(switches, name, dict(gate, listed=1, passed=1))
                    row = gate['switches'][-1]['inflight'][-1]
                    reject_change(row['finish'], 'stream_sha256', digest('other-stream'))
            self.assertEqual(review(), result)
            previous = files['raw/G1.2.json']['recovery']
            saved_run = runs['G1.3']
            runs['G1.3'] = long_data['run_id'] = long_data['gates']['soak_24h']['run_id'] = runs['G1.2']
            for task in audit.GATES:
                files[f'raw/{task}.json']['freeze_sha256'] = digest(freeze)
            with self.assertRaises(ValueError):
                review()
            runs['G1.3'] = long_data['run_id'] = long_data['gates']['soak_24h']['run_id'] = saved_run
            for task in audit.GATES:
                files[f'raw/{task}.json']['freeze_sha256'] = digest(freeze)
            reject_change(long, 'start_ns', previous['released_ns'])
            row = switches['h3']['switches'][0]['opened'][0]
            used = switches['h1']['switches'][0]['opened'][0]
            for point in ('start', 'finish'):
                row[point]['connection_sha256'] = used[point]['connection_sha256']
            with self.assertRaises(ValueError):
                review()
