"""G3.4 offline cross-check of existing prefreeze records. No release verdict."""
import json
import os
from pathlib import Path
import re
import tarfile

from collect import count, digest, fields, require
from runner import CTRL, REPOSITORIES, sha256, unique_object
from release import build_pair as bp, cargo_build as cargo, compat, verify_evidence as evidence
from release.cases import EARLY, listing
from release.ci_inventory import CIReceiptError

SIDES = ('A', 'B')
STORES = ('redb', 'postgres')


def _json(root, name, pin):
    data = evidence.checked(root, name, bp._pin(pin))
    return json.loads(data, object_pairs_hook=unique_object)


def _sources(lock, sources, trees):
    require(trees.keys() == sources.keys() == set(REPOSITORIES))
    for repo, tree in trees.items():
        row = lock['repositories'][repo]
        source = sources[repo]
        for name, entry in tree.items():
            require(name and not name.startswith('/') and not {'', '.', '..'} & set(name.split('/')))
            require(isinstance(entry, list) and len(entry) == 2 and entry[0] in ('100644', '100755'))
            bp._pin(entry[1])
        require(source['head'] == row['head'])
        require(digest(tree) == source['files_sha256'] == row['source_sha256'])
        require(tree['Cargo.lock'][1] == source['lock_sha256'] == row['lock_sha256'])
        require(tree['Cargo.toml'][1] == row['manifest_sha256'])
        require(source['manifests'] == {k: v[1] for k, v in tree.items() if Path(k).name == 'Cargo.toml'})


def _cell(repo, variant, cell, row):
    # Pin *names* and ignored membership, not just counts or the collector's expected list.
    members = cell['members']
    for member in members.values():
        active, available = member['features'], member['available']
        require(available == sorted(set(available)) and len(set(active)) == len(active))
        require(set(active) <= set(available) and (variant != 'all' or set(active) == set(available)))
    if repo == CTRL and variant != 'all':
        require(set(members[CTRL]['features']) == {'default', *variant.split(',')})
    projection = {k: cell[k] for k in ('members', 'expected', 'filtered_targets', 'doctests')}
    for key in ('expected', 'filtered_targets', 'doctests'):
        require(cell[key] == sorted(set(cell[key])))
    require(not (variant == 'all' and cell['filtered_targets']))
    for key in ('metadata', 'build'):
        fields(cell[key], 'argv exit duration_ns')
    listings = {}
    for target, artifact in cell['artifacts'].items():
        cases = row['targets'][target]
        if cases is None:
            raise CIReceiptError(f'unknown_target_listing:{repo}:{variant}')
        fields(artifact, 'exe sha256 list ignored runs')
        records = [('stdout', artifact[k]) for k in ('list', 'ignored')]
        records.extend(('harness', rec) for rec in artifact['runs'].values())
        for output, record in records:
            fields(record, 'argv exit duration_ns ' + output + (' trust' if 'trust' in record else ''))
            if 'trust' in record:  # The newer direct-libtest adapter also records its public roots.
                trust = record['trust']
                fields(trust, 'version SSL_CERT_DIR count public_bundle_sha256')
                require(count(trust['version']) == 1 and count(trust['count']) > 0
                        and trust['SSL_CERT_DIR'] == str(cargo.PUBLIC_ROOTS)
                        and trust['public_bundle_sha256'] == cargo.PUBLIC_ROOTS_SHA256)
            require(count(record['duration_ns']) > 0)
            if output == 'harness':
                require(isinstance(record[output], list) and all(isinstance(s, str) for s in record[output]))
        listings[target] = {'names': sorted(cases), 'ignored': sorted(n for n in cases if cases[n] == 'ignored')}
    if row['doctests'] is None:
        raise CIReceiptError(f'unknown_doctest_listing:{repo}:{variant}')
    fields(cell['doc_list'], 'argv exit duration_ns stdout')
    stdout = cell['doc_list']['stdout']
    if not isinstance(stdout, list) or not all(isinstance(line, str) for line in stdout):
        raise CIReceiptError(f'invalid_doctest_listing:{repo}:{variant}')
    return digest(dict(metadata=projection, listings=listings, docs=sorted(row['doctests'])))


def review_ci(root, index_sha256, *, lock, trees, inventory, build):
    """v1 replay plus independently registered snapshot and per-cell denominators."""
    bp._absolute(root)
    if not (root / 'index.json').exists():
        raise CIReceiptError('missing_ci_original:index.json')
    index = _json(root, 'index.json', index_sha256)
    require(index['task'] == 'G3.2' and index['run_id'] == root.name)
    result = evidence.verify_development(root, index)
    inputs = _json(root, 'inputs.json', index['files']['inputs.json'])
    rows = _json(root, 'inventory.json', index['files']['inventory.json'])
    require(inputs['versions'] == build['versions'])
    require(inputs['drift'] == {} and inputs['target'] == cargo.HOST)
    require(inputs['guards'] == [dict(target=t, name=n, location=l) for (t, n), l in EARLY.items()])
    require(inventory.keys() == set(REPOSITORIES))
    summary = {}
    for repo, matrix in cargo.MATRIX.items():
        expected = inventory[repo]
        fields(expected, 'snapshot cells')
        record = inputs['repositories'][repo]
        require(record['head'] == lock['repositories'][repo]['head'])
        snapshot = expected['snapshot']
        require(digest(snapshot) == record['source_sha256'])
        require(all(trees[repo][p][1] == h for p, h in snapshot.items()))
        require(record['manifests'] == {p: h for p, h in snapshot.items() if not p.endswith(('.rs', '.pem', '.tmpl'))})
        name = f'raw/{repo}.json'
        raw = _json(root, name, index['files'][name])
        for key, step in raw['checks'].items():  # v1 has already checked the command names and argv.
            if step.keys() != {'argv', 'exit', 'duration_ns'}:
                raise CIReceiptError(f'invalid_recorded_step:{repo}:{key}')
        if expected['cells'].keys() != matrix.keys():
            raise CIReceiptError(f'independent_feature_set_mismatch:{repo}')
        for binary, owner in bp.BINS.items():
            if owner == repo:
                cell = raw['cells']['postgres' if repo == CTRL else 'default']
                require(sorted(cell['members'][binary]['features']) == build['features'][binary])
        ordinary = {}
        for variant, cell in raw['cells'].items():
            row = rows[repo][variant]
            cell_pin = _cell(repo, variant, cell, row)
            if cell_pin != expected['cells'][variant]:
                raise CIReceiptError(f'independent_cell_mismatch:{repo}:{variant}')
            # Keep empty targets and bind identical case names to this exact execution slot.
            targets = {t: digest([root.name, index_sha256, repo, variant, t, states])
                       for t, states in row['targets'].items()}
            ordinary[variant] = dict(cell_sha256=cell_pin, targets=targets,
                                     **{k: row['counts'][k] for k in ('listed', 'passed', 'failed', 'unexecuted')})
        summary[repo] = dict(cells={v: r['counts'] for v, r in rows[repo].items()},
                             steps=result['checks'][repo], ordinary_cells=ordinary)
    return dict(run_id=root.name, index_sha256=index_sha256,
                repositories=summary, blockers=result['blockers'], counts=result['counts'])


def _archive(directory):
    # Compare the entire USTAR stream, including padding and end markers. Never extract.
    with (directory / bp.ARCHIVE).open('rb') as archive:
        for name in sorted(bp.BINS):
            path = directory / name
            entry = tarfile.TarInfo(name)
            entry.size, entry.mode, entry.mtime = path.stat().st_size, 0o755, bp.EPOCH
            require(archive.read(512) == entry.tobuf(tarfile.USTAR_FORMAT))
            with path.open('rb') as binary:
                require(binary.read(4) == b'\x7fELF')
                binary.seek(0)
                while block := binary.read(1 << 20):
                    require(archive.read(len(block)) == block)
            pad = -entry.size % 512
            require(archive.read(pad) == bytes(pad))
        tail = 1024 + (-(archive.tell() + 1024) % tarfile.RECORDSIZE)
        require(archive.read(tail + 1) == bytes(tail))


def _read_regular_bytes(path):
    require(path.resolve(strict=True) == path and path.is_file() and not path.is_symlink())
    require(path.lstat().st_nlink == 1)
    return path.read_bytes()


def _load_cargo_locks(cargo_locks, root):
    if isinstance(cargo_locks, dict):
        return cargo_locks
    locks_root = cargo_locks if cargo_locks is not None else (root / 'cargo_locks' if (root / 'cargo_locks').is_dir() else None)
    if locks_root is None:
        return None
    bp._absolute(locks_root)
    repos = sorted(set(bp.BINS.values()))
    return {
        side: {repo: _read_regular_bytes(locks_root / side / repo / 'Cargo.lock') for repo in repos}
        for side in SIDES
    }


def review_builds(root, pins, *, locks, trees, capture=None, cargo_locks=None, pair_sha256=None):
    bp._absolute(root)
    fields(pins, 'inputs_sha256 result_sha256')
    inputs = _json(root, 'inputs.json', pins['inputs_sha256'])
    result = _json(root, 'result.json', pins['result_sha256'])
    expected_fields = 'mode frozen recommend_release blockers inputs_sha256 runs differences byte_identical'
    if 'pair_sha256' in result:
        expected_fields += ' pair_sha256'
        bp._pin(result['pair_sha256'])
        if pair_sha256 is not None:
            require(result['pair_sha256'] == pair_sha256)
    fields(result, expected_fields)
    require(digest(inputs) == result['inputs_sha256'] == pins['inputs_sha256'])
    require(inputs['mode'] == result['mode'] == 'prefreeze' and inputs['scope']['origin'] == 'owner-reviewed-offline')
    fields(inputs['scope'], 'origin ' + bp.SCOPE)
    for key in bp.SCOPE.split():
        bp._pin(inputs['scope'][key])
    require(result['frozen'] is False and result['recommend_release'] is False)
    require(result['byte_identical'] is True and result['differences'] == {'A': [], 'B': []})
    require(result['blockers'] == ['live-A-unverified', 'recovery-unverified', 'CI-unverified',
                                   'native-closure-unverified', 'scope-unverified'])
    versions = {}
    for tool in ('rustc', 'cargo'):
        version = inputs['tools']['versions'][tool]
        require(version.startswith(f'{tool} {cargo.RUST} ') and 'host: ' + bp.TARGET in version)
        versions[tool] = version.splitlines()[0]
        bp._pin(inputs['tools']['files'][tool])
    recipe = inputs['recipe']
    require(recipe['feature_source'] == 'cargo:compiler-artifact')
    vendor = recipe['vendor_sha256']
    if vendor is not None:
        bp._pin(vendor)
    require(recipe['implementation_sha256'] == bp._hash(Path(bp.__file__)))
    require(recipe['target'] == bp.TARGET and recipe['profile'] == 'release')
    require(recipe['features'] == 'defaults+nozdormu-ctrl/postgres' and recipe['archive'] == 'ustar-sorted-0755')
    require(recipe['logical_root'] == bp.LOGICAL_ROOT and recipe['environment'] == bp._environment(bp.LOGICAL_ROOT))
    require(recipe['commands'] == {r: bp._cargo(r, vendor is not None) for r in bp.BINS.values()})
    fields(inputs['sources'], 'A B')
    fields(result['runs'], 'A B')
    names = {*bp.BINS, bp.ARCHIVE}
    paths, summary = set(), {}
    needs_capture = vendor is not None or capture is not None or cargo_locks is not None
    for side in SIDES:
        sources = inputs['sources'][side]
        _sources(locks[side], sources, trees[side])
        require(vendor is not None or not any(s['external_packages'] for s in sources.values()))
        runs = result['runs'][side]
        require(isinstance(runs, list) and len(runs) == 2)
        for i, run in enumerate(runs, 1):
            directory = root / f'{side}-{i}'
            bp._absolute(directory)
            require({p.name for p in directory.iterdir()} == names == run['sha256'].keys())
            paths.update(bp._pin(run[key]) for key in ('root_sha256', 'target_sha256'))
            require(run['cargo'].keys() == set(bp.BINS.values()) and run['features'].keys() == bp.BINS.keys())
            for rec in run['cargo'].values():
                needs_capture |= rec.keys() != {'exit_code', 'stdout_sha256'}
                require(count(rec['exit_code']) == 0)
                bp._pin(rec['stdout_sha256'])
            for features in run['features'].values():
                require(features == sorted(set(features)) and all(isinstance(f, str) and f for f in features))
            ctrl = run['features'][CTRL]
            require('postgres' in ctrl and 'embedded-dns' not in ctrl)
            for name in names:
                path = directory / name
                require(path.stat(follow_symlinks=False).st_nlink == 1 and bp._hash(path) == run['sha256'][name])
            _archive(directory)
        first, second = runs
        require(first['features'] == second['features'] and first['sha256'] == second['sha256'])
        require(all(bp._equal(root / f'{side}-1' / n, root / f'{side}-2' / n) for n in names))
        summary[side] = dict(versions=versions, sha256=first['sha256'], features=first['features'])
    require(len(paths) == 8)
    report = dict(artifacts=summary, blockers=result['blockers'])
    if needs_capture:
        from release.capture_review import _review_bundle
        require(isinstance(capture, Path) and isinstance(cargo_locks, dict))
        report['capture'] = _review_bundle(capture, root, inputs, result, cargo_locks)
    return report


def review_capture(capture, inputs, result, round_name, repo):
    """Check one private stage against already pinned review_builds inputs/result. Never export events."""
    return _capture_stage(capture, inputs, result, round_name, repo)[0]


def _capture_stage(capture, inputs, result, round_name, repo):
    require(re.fullmatch('[AB]-[12]', round_name) and repo in bp.BINS.values())
    side, index = round_name.split('-')
    run = result['runs'][side][int(index) - 1]
    receipt = run['cargo'][repo]
    fields(receipt, 'exit_code stdout_sha256 stdout_bytes capture_missing capture_sha256')
    directory = capture / round_name / repo
    bp._absolute(directory)
    for path in (capture, directory.parent, directory):
        info = path.stat()
        require(info.st_uid == os.getuid() and info.st_mode & 0o7777 == 0o700)
    require({p.name for p in directory.iterdir()} == {'stage.json', 'compiler-artifact.jsonl'})
    for path in directory.iterdir():
        info = path.lstat()
        require(not path.is_symlink() and path.is_file() and info.st_nlink == 1
                and info.st_uid == os.getuid() and info.st_mode & 0o7777 == 0o400)
    row = _json(directory, 'stage.json', receipt['capture_sha256'])
    fields(row, 'round repository target inputs_sha256 lock_sha256 command target_sha256 stdout_sha256 '
                'stdout_bytes artifacts_sha256 artifacts_bytes exit_code build_finished bins units missing')
    require(row['round'] == round_name and row['repository'] == repo and row['target'] == bp.TARGET)
    command = bp._cargo(repo, inputs['recipe']['vendor_sha256'] is not None)
    require(row['inputs_sha256'] == digest(inputs) == result['inputs_sha256'] and
            row['lock_sha256'] == inputs['sources'][side][repo]['lock_sha256'] and
            row['command'] == inputs['recipe']['commands'][repo] == command)
    require(row['target_sha256'] == run['target_sha256'] and row['stdout_sha256'] == receipt['stdout_sha256'])
    require(count(row['exit_code']) == count(receipt['exit_code']) == 0 and row['build_finished'] is True
            and row['missing'] == receipt['capture_missing'] == [])
    artifacts = evidence.checked(directory, 'compiler-artifact.jsonl', bp._pin(row['artifacts_sha256']))
    require(len(artifacts) == count(row['artifacts_bytes']) < count(row['stdout_bytes'])
            == count(receipt['stdout_bytes']))
    _, libs = bp._artifact_lines(artifacts, repo, artifacts_only=True)
    bins = [b for b in bp.BINS if bp.BINS[b] == repo]
    features = bp._artifacts(artifacts, bins, bp.LOGICAL_ROOT)
    units = row['units']
    require(row['bins'].keys() == set(bins) and units.keys() == {*bins, *libs})
    for unit in units.values():
        bp._pin(unit['unit_sha256'])
    for binary in bins:
        fields(units[binary], 'unit unit_sha256 features child fingerprint deps_binary')
        path = units[binary]['deps_binary']
        require(re.fullmatch('deps/' + binary.replace('-', '_') + '-[0-9a-f]{16}', path))
        require(units[binary]['unit'] == f'.fingerprint/{binary}-{path[-16:]}/bin-{binary}.json')
        item = row['bins'][binary]
        fields(item, 'sha256 features bytes')
        require(item['sha256'] == run['sha256'][binary] and count(item['bytes']) > 0)
        require(item['features'] == features[binary] == run['features'][binary] == units[binary]['features'])
    for package, events in libs.items():
        event, = events
        unit = units[package]
        fields(unit, 'unit unit_sha256 features package_id fresh dep_info_sha256 short short_sha256' +
               (' child fingerprint' if package == 'mimalloc' else ''))
        require(unit['package_id'] == event['package_id'] and unit['fresh'] is event['fresh']
                and unit['features'] == sorted(event['features']))
        suffix = bp._library_suffix(event)
        name = package.replace('-', '_')
        require(unit['unit'] == f'.fingerprint/{package}-{suffix}/lib-{name}.json')
        bp._pin(unit['dep_info_sha256'])
        require(re.fullmatch('[0-9a-f]{16}', unit['short']) and sha256(unit['short'].encode()) == unit['short_sha256'])
    for name in (*bins, 'mimalloc'):
        child = 'libmimalloc-sys' if name == 'mimalloc' else 'mimalloc'
        require(type(units[name]['fingerprint']) is int and units[name]['child'] == child.replace('-', '_') and
                units[name]['fingerprint'] == int.from_bytes(bytes.fromhex(units[child]['short']), 'little'))
    pins = dict(capture_sha256=receipt['capture_sha256'], artifacts_sha256=row['artifacts_sha256'])
    return pins, row, artifacts


def replay_store(spec, result, *, backend, schema_sha256):
    """Recompute the observation chain only. Same-version runs are diagnostic too."""
    fields(result, 'status run inputs release_lock recommend_release scope observations required step '
                   'cleanup_verified backup_sha256 timeline observed')
    require(result['status'] == 'precheck_complete' and result['step'] == 'done')
    require(result['release_lock'] is result['recommend_release'] is False)
    require(result['scope'] == 'prefreeze-store-only' and result['cleanup_verified'] is True)
    require(re.fullmatch('[a-f0-9]{32}', result['run']))
    bp._pin(result['backup_sha256'])
    binaries = spec['binaries']
    plan = compat.plan(backend, spec['mode'], bp._pin(binaries['A']), bp._pin(binaries['B']),
                       spec['outage_ms'], spec['recovery_ms'])
    require(compat.encode(result['inputs']) == compat.encode(spec) == compat.encode(plan))
    obs = result['observations']
    require(count(result['observed']) == count(result['required']) == len(obs) == len(compat.PHASES))
    previous, end, acks, notifications = None, 0, 0, 0
    for (phase, (role, *_)), item in zip(compat.PHASES.items(), obs, strict=True):
        row = item.copy()
        require(row.pop('role') == role and count(row.pop('exit_code')) == 0)
        start, stop = count(row.pop('start_ns')), count(row.pop('end_ns'))
        require(end <= start < stop)
        end = stop
        checked = compat.verify(compat.encode(row), result['run'], backend, phase, schema_sha256)
        require(checked['schema_sha256'] == schema_sha256)
        record = checked['record']
        require(previous is None or record['before'] == previous)
        previous = record['after']
        for write in record['writes']:
            acks += len(write['ack'])
            notifications += len(write['notify'])
    seed, upgrade, back, _, restore, reread = obs
    visible, stopped = restore['end_ns'], back['end_ns']
    recovery = visible - restore['start_ns']
    outage = max(upgrade['end_ns'] - seed['end_ns'], stopped - upgrade['end_ns'], visible - stopped)
    timeline = dict(last_ack_ns=stopped, stop_ns=stopped, restore_start_ns=restore['start_ns'],
                    visible_ns=visible, final_check_ns=reread['end_ns'], recovery_ns=recovery, outage_bound_ns=outage)
    require(compat.encode(timeline) == compat.encode(result['timeline']))
    require(recovery <= spec['recovery_ms'] * 1000000 and outage <= spec['outage_ms'] * 1000000)
    return dict(mode=spec['mode'], phases=len(obs), acknowledgments=acks, notifications=notifications,
                live_tip=restore['record']['before']['edge'], restored_tip=previous['edge'], timeline=timeline)


def review_stores(root, pins, *, locks):
    bp._absolute(root)
    fields(pins, 'redb postgres')
    results, seen = {}, set()
    for backend in STORES:
        pin = pins[backend]
        fields(pin, 'inputs_sha256 result_sha256 schema_sha256 probes')
        fields(pin['probes'], 'A B')
        spec = _json(root, f'{backend}/inputs.json', pin['inputs_sha256'])
        result = _json(root, f'{backend}/result.json', pin['result_sha256'])
        require(spec['mode'] == 'distinct' and result['run'] not in seen)
        seen.add(result['run'])
        for side, probe in pin['probes'].items():
            fields(probe, 'lock_sha256 binary_sha256')
            require(probe['lock_sha256'] == digest(locks[side]))
            require(probe['binary_sha256'] == spec['binaries'][side])
        results[backend] = replay_store(spec, result, backend=backend, schema_sha256=bp._pin(pin['schema_sha256']))
    return results


RAW_ERRORS = (OSError, ValueError, TypeError, KeyError, AttributeError, IndexError, RecursionError, OverflowError)
PG_VARIANTS = ('all', 'postgres', 'postgres,embedded-dns')
PG_STORE = 'nozdormu-ctrl-store'
PG_TARGET = PG_STORE + '/test/pg_store_tests'
PG_NAME = 'pg_live_crud_revisions_leases_concurrency_and_listen_notify'
PG_SOURCE = 'crates/nozdormu-ctrl-store/tests/pg_store_tests.rs'


def _pg_cell(root, pins, expected, artifact, seen):
    fields(pins, 'execution_sha256 database_sha256')
    run = _json(root, 'execution.json', pins['execution_sha256'])
    db = _json(root, 'database.json', pins['database_sha256'])
    fields(run, 'inputs argv harness start_ns stop_ns exit process_sha256 instance_sha256')
    require(run['inputs'] == expected)
    require(run['argv'] == [artifact['exe'], '--exact', PG_NAME, '--test-threads=1'])
    names = listing(artifact['list']['stdout'])
    require(PG_NAME not in listing(artifact['ignored']['stdout']))
    require(count(run['exit']) == 0 and run['harness'] == [f'test {PG_NAME} ... ok',
            'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; '
            f'{len(names)-1} filtered out'])
    fields(db, 'source execution_sha256 process_sha256 instance_sha256 isolated created_ns stopped_ns '
               'cleaned_ns residuals actions')
    require(db['source'] == 'postgres-observer' and db['isolated'] is True)
    require(db['execution_sha256'] == pins['execution_sha256'])
    # Instance and process pseudonyms must be stable across files, not per-cell aliases.
    for key in ('process_sha256', 'instance_sha256'):
        require(bp._pin(db[key]) == run[key])
    actions = db['actions']
    fields(actions, 'schema_ns tables_created commit_ns before after read_ns read_revision notify_ns notify_revision')
    # Hash the activity without its envelope: re-labelling one capture is not another execution.
    identities = {db['process_sha256'], db['instance_sha256'], digest(actions)}
    require(len(identities) == 3 and seen.isdisjoint(identities))
    start, stop = count(run['start_ns']), count(run['stop_ns'])
    require(count(db['created_ns']) < start < count(actions['schema_ns']) < count(actions['commit_ns']))
    require(count(actions['tables_created']) > 0 and count(actions['before']) < count(actions['after']))
    for event in ('read', 'notify'):
        require(actions['commit_ns'] < count(actions[event + '_ns']) < stop)
        require(count(actions[event + '_revision']) == actions['after'])
    require(stop < count(db['stopped_ns']) < count(db['cleaned_ns']) and count(db['residuals']) == 0)
    seen.update(identities)


def _pg_matrix(cells):
    # The test crate is cfg(postgres); neither the parent flags nor the executable alone suffice.
    for variant, cell in cells.items():
        applicable = variant in PG_VARIANTS
        for member in (CTRL, PG_STORE):
            require(('postgres' in cell['members'][member]['features']) == applicable)
        names = listing(cell['artifacts'][PG_TARGET]['list']['stdout'])
        require((PG_NAME in names) == applicable)


def _pg_live(root, manifest, grid, listed, bound_ci, *, freeze_binding=None):
    require(count(listed) == len(SIDES) * len(PG_VARIANTS))
    pins = manifest['pg_live']
    require(isinstance(pins, dict) and pins.keys() <= set(SIDES))
    seen = set()
    bind_key, bind_val = freeze_binding if freeze_binding is not None else ('freeze_sha256', manifest['freeze_sha256'])
    for side in SIDES:
        if side not in pins:
            continue
        if side not in bound_ci:
            grid[side] = dict.fromkeys(PG_VARIANTS, 'blocked_ci_unverified')
            continue
        try:
            require(isinstance(pins[side], dict) and pins[side].keys() <= set(PG_VARIANTS))
            ci = manifest['ci'][side]
            directory = root / 'ci' / ci['run_id']
            index = _json(directory, 'index.json', ci['index_sha256'])
            name = f'raw/{CTRL}.json'
            cells = _json(directory, name, index['files'][name])['cells']
            _pg_matrix(cells)
            inventory = ci['inventory'][CTRL]
        except RAW_ERRORS:
            grid[side] = dict.fromkeys(PG_VARIANTS, 'blocked_inconsistent')
            continue
        for variant in PG_VARIANTS:
            if variant not in pins[side]:
                continue
            try:
                cell = cells[variant]
                artifact = cell['artifacts'][PG_TARGET]
                features = cell['members'][CTRL]['features']
                expected = dict(pair_sha256=manifest['pair_sha256'],
                                run_id=manifest['runs']['G3.3'], side=side, ci_run_id=ci['run_id'],
                                ci_index_sha256=ci['index_sha256'], source_sha256=digest(inventory['snapshot']),
                                test_sha256=bp._pin(inventory['snapshot'][PG_SOURCE]), cell_sha256=inventory['cells'][variant],
                                lock_sha256=bp._pin(inventory['snapshot']['Cargo.lock']),
                                variant=variant, flags=cargo.MATRIX[CTRL][variant], features=features,
                                target=PG_TARGET, name=PG_NAME, binary_sha256=bp._pin(artifact['sha256']))
                expected[bind_key] = bind_val
                _pg_cell(root / 'pg_live' / side / variant, pins[side][variant], expected, artifact, seen)
            except RAW_ERRORS:
                grid[side][variant] = 'blocked_inconsistent'
            else:
                grid[side][variant] = 'blocked_origin_unverified'
    require(all(status == 'blocked_origin_unverified' for cells in grid.values() for status in cells.values()))


def review(root, *, a=None, b=None, freeze_bytes=None, manifest_sha256=None, pg_listed=None,
           capture=None, cargo_locks=None):
    """Read a separate pinned sidecar, never infer pins from the task bundle."""
    report = dict(status='blocked', recommend_release=False, release_lock=False, manual_review_only=True, blockers=[])
    report['pg_live'] = {side: dict.fromkeys(PG_VARIANTS, 'blocked_missing') for side in SIDES}
    if not manifest_sha256:
        report['blockers'].append('missing_external_manifest_pin')
    if not a or not b or not freeze_bytes:
        report['blockers'].append('missing_frozen_pair_or_freeze')
    if report['blockers']:
        return report
    try:
        require(isinstance(root, Path))
        bp._absolute(root)
        manifest = _json(root, 'manifest.json', manifest_sha256)
        keys = 'origin pair_sha256 freeze_sha256 runs trees builds'
        fields(manifest, ' '.join([keys, *(k for k in ('ci', 'stores', 'pg_live') if k in manifest)]))
        require(manifest['origin'] == 'owner-reviewed-offline')
        pair = evidence.verify_pair(a, b)
        require(sha256(freeze_bytes) == manifest['freeze_sha256'])
        freeze = json.loads(freeze_bytes, object_pairs_hook=unique_object)
        require(pair == manifest['pair_sha256'] == freeze['pair_sha256'] and count(freeze['frozen_ns']) > 0)
        require(all(re.fullmatch('run-[A-Za-z0-9-]+', r) for r in manifest['runs'].values()))
        require(manifest['runs'] == {k: freeze['runs'][k] for k in ('G3.3', 'G4.2')})
        locks = {'A': a, 'B': b}
        trees = manifest['trees']
        fields(trees, 'A B')
        require(trees['A'] != trees['B'])
        require(any(a['repositories'][r]['head'] != b['repositories'][r]['head'] for r in REPOSITORIES))
        builds = review_builds(root / 'builds', manifest['builds'], locks=locks, trees=trees,
                               capture=capture, cargo_locks=cargo_locks)
        pins = manifest.get('ci', {})
        ci, errors = {}, {}
        if not isinstance(pins, dict) or pins.keys() - set(SIDES):
            pins, errors = {}, dict.fromkeys(SIDES, 'invalid_ci_side_set')
        report.update(pair_sha256=pair, builds=builds, ci=ci, ci_errors=errors)
        reserved = list(freeze['runs'].values())
        require(len(set(reserved)) == len(reserved))
        runs = [p.get('run_id') for p in pins.values() if isinstance(p, dict)]
        for side in SIDES:
            if side not in pins:
                errors.setdefault(side, 'missing_ci_side')
                continue
            try:
                pin = pins[side]
                fields(pin, 'run_id index_sha256 inventory')
                run = pin['run_id']
                require(re.fullmatch('run-[A-Za-z0-9-]{1,64}', run))
                if run in reserved or runs.count(run) != 1:
                    raise CIReceiptError('reused_ci_run')
                ci[side] = review_ci(root / 'ci' / run, pin['index_sha256'], lock=locks[side],
                                     trees=trees[side], inventory=pin['inventory'], build=builds['artifacts'][side])
            except CIReceiptError as exc:
                errors[side] = str(exc)
            except FileNotFoundError:
                errors[side] = 'missing_ci_original'
            except RAW_ERRORS:
                errors[side] = 'missing_or_inconsistent_ci_originals'
        try:
            report['stores'] = review_stores(root, manifest['stores'], locks=locks)
        except RAW_ERRORS:
            report['stores_error'] = 'missing_or_inconsistent_store_originals'
        if 'pg_live' in manifest:
            _pg_live(root, manifest, report['pg_live'], pg_listed, ci)
        require(not errors and 'stores' in report)
    except RAW_ERRORS:
        report['blockers'].append('missing_or_inconsistent_raw_evidence')
        return report
    report['blockers'].extend(['prefreeze_records_only', 'frozen_ci_execution_unverified',
                               'build_provenance_and_live_mapping_unverified', 'store_isolation_and_cleanup_unverified',
                               'store_probe_origin_and_mixed_versions_unverified'])
    return report


def review_compat_27(root, pins, *, pair_sha256, component_binaries=None):
    """Review 27-cell G4.2 matrix (9 objects x 3 directions) with decoupled pair/binary/execution identity."""
    bp._absolute(root)
    fields(pins, 'inputs_sha256 result_sha256 cells')
    plan_doc = _json(root, 'inputs.json', pins['inputs_sha256'])
    result_doc = _json(root, 'result.json', pins['result_sha256'])
    require(plan_doc['version'] == 3 and plan_doc['scope'] == 'G4.2-27-cell')
    require(plan_doc['pair_sha256'] == pair_sha256 == result_doc['pair_sha256'])
    require(result_doc['plan_sha256'] == pins['inputs_sha256'])
    require(result_doc['task'] == 'G4.2' and result_doc['run_id'] == plan_doc['run_id'])
    require(result_doc['release_lock'] is False and result_doc['recommend_release'] is False)
    if component_binaries is not None:
        require(plan_doc['component_binaries'] == component_binaries)
    expected_plan = compat.matrix_plan(
        plan_doc['run_id'],
        plan_doc['pair_sha256'],
        plan_doc['component_binaries'],
        outage_budget_ms=plan_doc['outage_budget_ms'],
        recovery_budget_ms=plan_doc['recovery_budget_ms'],
        coverage_tags=plan_doc['coverage_tags'],
    )
    # Match canonical cell structure and budgets (allowing tool_sha256 to match current or recorded pin).
    require(plan_doc['cells'] == expected_plan['cells'])
    require(len(plan_doc['cells']) == 27 and count(result_doc['required']) == 27)
    require(isinstance(pins['cells'], dict) and len(pins['cells']) == 27)
    seen_identities = set()
    passed_cells = 0
    for cell in plan_doc['cells']:
        cid = cell['cell_id']
        require(cid in pins['cells'])
        rel = f"cells/{cell['object']}__{cell['direction']}.json"
        obs = _json(root, rel, pins['cells'][cid])
        cell_spec = dict(cell, pair_sha256=plan_doc['pair_sha256'],
                         outage_budget_ms=plan_doc['outage_budget_ms'],
                         recovery_budget_ms=plan_doc['recovery_budget_ms'])
        compat.verify_matrix_cell(cell_spec, obs, pins['inputs_sha256'], seen_identities)
        passed_cells += 1
    require(passed_cells == 27 and count(result_doc['passed']) == 27 and count(result_doc['failed']) == 0)
    return dict(
        status='blocked_origin_unverified',
        observed=27,
        passed=27,
        pair_sha256=pair_sha256,
        component_binaries=plan_doc['component_binaries'],
        coverage_tags=plan_doc['coverage_tags'],
        unique_identities=len(seen_identities),
    )


def review_v3(root, *, a, b, contract_freeze_bytes, manifest_sha256=None, pg_listed=None,
              capture=None, cargo_locks=None, limited_auth_pin=None,
              expected_approved_inputs_sha256=None, expected_capture_binding_sha256=None):
    """v3 sidecar verification bound to contract_freeze.json and optional G3.3 limited authorization."""
    report = dict(status='blocked', recommend_release=False, release_lock=False,
                  manual_review_only=True, blockers=[])
    report['pg_live'] = {side: dict.fromkeys(PG_VARIANTS, 'blocked_missing') for side in SIDES}
    if not manifest_sha256:
        report['blockers'].append('missing_external_manifest_pin')
    if not a or not b or not contract_freeze_bytes:
        report['blockers'].append('missing_frozen_pair_or_contract_freeze')
    if report['blockers']:
        return report
    try:
        require(isinstance(root, Path))
        bp._absolute(root)
        manifest = _json(root, 'manifest.json', manifest_sha256)
        allowed = ('version', 'origin', 'pair_sha256', 'contract_freeze_sha256',
                   'runs', 'trees', 'builds', 'pg_live', 'ci', 'stores', 'compat_27',
                   'limited_auth_sha256', 'capture_binding_sha256', 'prefreeze_spec_sha256')
        require(set(manifest) <= set(allowed))
        for req_k in ('version', 'origin', 'pair_sha256', 'contract_freeze_sha256', 'runs', 'trees', 'builds', 'pg_live'):
            require(req_k in manifest)
        require(count(manifest['version']) == 3 and manifest['origin'] == 'owner-reviewed-offline')
        pair = evidence.verify_pair(a, b)
        require(sha256(contract_freeze_bytes) == manifest['contract_freeze_sha256'])
        contract_freeze = json.loads(contract_freeze_bytes, object_pairs_hook=unique_object)
        require(pair == manifest['pair_sha256'] == contract_freeze['pair_sha256'] and count(contract_freeze['frozen_ns']) > 0)
        if 'capture_binding_sha256' in manifest:
            bp._pin(manifest['capture_binding_sha256'])
            if expected_capture_binding_sha256 is not None:
                require(manifest['capture_binding_sha256'] == expected_capture_binding_sha256)
        if 'prefreeze_spec_sha256' in manifest:
            require(bp._pin(manifest['prefreeze_spec_sha256']) == bp._pin(contract_freeze['prefreeze_spec_sha256']))
        if expected_approved_inputs_sha256 is not None:
            require(manifest['builds']['inputs_sha256'] == expected_approved_inputs_sha256)
        if limited_auth_pin is not None:
            require(manifest.get('limited_auth_sha256') == limited_auth_pin)
        require(all(re.fullmatch('run-[A-Za-z0-9-]+', r) for r in manifest['runs'].values()))
        require(manifest['runs'] == {k: contract_freeze['runs'][k] for k in ('G3.3', 'G4.2')})
        locks = {'A': a, 'B': b}
        trees = manifest['trees']
        fields(trees, 'A B')
        require(trees['A'] != trees['B'])
        require(any(a['repositories'][r]['head'] != b['repositories'][r]['head'] for r in REPOSITORIES))
        capture_dir = capture if capture is not None else (root / 'capture' if (root / 'capture').is_dir() else None)
        locks_dict = _load_cargo_locks(cargo_locks, root)
        builds = review_builds(root / 'builds', manifest['builds'], locks=locks, trees=trees,
                               capture=capture_dir, cargo_locks=locks_dict, pair_sha256=pair)
        report.update(pair_sha256=pair, builds=builds)
        if 'ci' in manifest:
            pins = manifest['ci']
            ci, errors = {}, {}
            reserved = list(contract_freeze['runs'].values())
            for side in SIDES:
                if side not in pins:
                    errors[side] = 'missing_ci_side'
                    continue
                pin = pins[side]
                fields(pin, 'run_id index_sha256 inventory')
                run = pin['run_id']
                require(re.fullmatch('run-[A-Za-z0-9-]{1,64}', run) and run not in reserved)
                ci[side] = review_ci(root / 'ci' / run, pin['index_sha256'], lock=locks[side],
                                     trees=trees[side], inventory=pin['inventory'], build=builds['artifacts'][side])
            report.update(ci=ci, ci_errors=errors)
            require(not errors)
        else:
            report.update(ci={}, ci_errors={})
            require(limited_auth_pin is not None)
        if 'compat_27' in manifest:
            report['compat_27'] = review_compat_27(root / 'compat', manifest['compat_27'], pair_sha256=pair)
        if 'stores' in manifest:
            report['stores'] = review_stores(root, manifest['stores'], locks=locks)
        _pg_live(root, manifest, report['pg_live'], pg_listed, report.get('ci', {}),
                 freeze_binding=('prefreeze_spec_sha256', bp._pin(contract_freeze['prefreeze_spec_sha256'])))
        for side in SIDES:
            for variant in PG_VARIANTS:
                require(report['pg_live'][side][variant] == 'blocked_origin_unverified')
    except RAW_ERRORS:
        report['blockers'].append('missing_or_inconsistent_raw_evidence')
        raise
    report['blockers'].extend(['prefreeze_records_only', 'frozen_ci_execution_unverified',
                               'build_provenance_and_live_mapping_unverified',
                               'store_isolation_and_cleanup_unverified'])
    return report
