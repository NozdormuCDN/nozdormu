import hashlib
import io
import json
from pathlib import Path
import shutil
import subprocess as sp
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import calibrate
from collect import digest
import performance_matrix
from release import build_pair as bp, capture_review as cr, ci_inventory as ci, compat, verify_evidence as ve
from runner import CTRL, REPOSITORIES, encode, sha256
try:
    import test_build_capture as bcap_fix
    import test_capture_pair as cap_fix
    import test_metrics_review as mr_fix
    import test_performance_matrix as pm_fix
    import test_raw_review as raw_fix
except ModuleNotFoundError:
    from tests import (
        test_build_capture as bcap_fix,
        test_capture_pair as cap_fix,
        test_metrics_review as mr_fix,
        test_performance_matrix as pm_fix,
        test_raw_review as raw_fix,
    )


def _put(path: Path, obj) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = encode(obj).encode('utf-8')
    path.write_bytes(raw)
    return sha256(raw)


def _ledger_chain(run_ids, *, freeze_run='P2.5'):
    rows = []
    pins = {}
    prev = '0' * 64
    seq = 0

    def push(event, run_id, phase, **extra):
        nonlocal prev, seq
        body = {'seq': seq, 'event': event, 'run_id': run_id, 'phase': phase, 'prev_sha256': prev, **extra}
        entry_sha = digest(body)
        body['entry_sha256'] = entry_sha
        rows.append(body)
        prev = entry_sha
        seq += 1
        return entry_sha

    genesis_pin = push('genesis', 'run-genesis', 'P2.2')
    freeze_head = genesis_pin
    for task, rid in run_ids.items():
        pin = prev
        pins[rid] = pin
        push('claim', rid, task, pre_claim_pin=pin)
        state = 'passed+released' if task != 'G1.3' else 'passed+released'
        head = push('release', rid, task, state=state)
        if task == 'G3.3':
            freeze_head = head
    freeze_head = push('freeze', 'run-p25-freeze', freeze_run, state='accepted')
    return rows, {'version': 1, 'genesis_sha256': genesis_pin, 'pins': pins}, freeze_head


def _vendored_pair_with_pg_source(root: Path):
    builds = root / 'builds'
    vendor = root / 'vendor'
    vendor.mkdir()
    sources, trees, locks, lockfiles = {}, {}, {}, {}
    for side in raw_fix.rr.SIDES:
        (root / 'src' / side).mkdir(parents=True)
        sources[side], trees[side], repos, lockfiles[side] = {}, {}, {}, {}
        locks[side] = dict(repositories=repos)
        for repo in REPOSITORIES:
            names = [b for b in bp.BINS if bp.BINS[b] == repo]
            external = {f'{k}@{v}': digest(k) for k, v in cap_fix.VERSIONS.items()} if names else {}
            text = 'version = 4\n' + ''.join(f'[[package]]\nname="{b}"\nversion="0.1.0"\n' for b in names)
            if names:
                text += ''.join(f'[[package]]\nname="{k}"\nversion="{v}"\nsource="{bp.REGISTRY}"\n'
                                f'checksum="{digest(k)}"\n' for k, v in cap_fix.VERSIONS.items())
                lockfiles[side][repo] = text.encode()
            lock_pin = sha256(text.encode())
            root_manifest = digest([side, repo])
            tree = trees[side][repo] = {'Cargo.lock': ['100644', lock_pin], 'Cargo.toml': ['100644', root_manifest]}
            if repo == CTRL:
                tree[raw_fix.rr.PG_SOURCE] = ['100644', digest([side, raw_fix.rr.PG_SOURCE])]
            manifests = {'Cargo.toml': root_manifest}
            for name in names:
                path = f'crates/{name}/Cargo.toml'
                manifests[path] = digest(name)
                tree[path] = ['100644', manifests[path]]
            common = dict(head=digest([side, repo])[:40], lock_sha256=lock_pin)
            repos[repo] = dict(**common, clean=True, manifest_sha256=root_manifest, source_sha256=digest(tree))
            sources[side][repo] = dict(**common, files_sha256=digest(tree), external_packages=external,
                                       manifests=manifests)
    recipe = dict(target=bp.TARGET, profile='release', features='defaults+nozdormu-ctrl/postgres',
                  archive='ustar-sorted-0755', logical_root=bp.LOGICAL_ROOT, environment=bp._environment(bp.LOGICAL_ROOT),
                  commands={r: bp._cargo(r, True) for r in bcap_fix.REPOS}, vendor_sha256=digest({}),
                  implementation_sha256=bp._hash(Path(bp.__file__)), feature_source='cargo:compiler-artifact')
    scope = dict(origin='owner-reviewed-offline', **{k: digest(k) for k in bp.SCOPE.split()})
    tools = dict(versions={k: v + '\nhost: ' + bp.TARGET for k, v in raw_fix.VERSIONS.items()},
                 files={k: digest(k) for k in raw_fix.VERSIONS})
    inputs = dict(mode='prefreeze', recipe=recipe, sources=sources, scope=scope, tools=tools)

    def fake_run(argv, timeout):
        work = Path(argv[argv.index('--bind') + 1])
        repo = Path(argv[argv.index('--chdir') + 1]).name
        events = bcap_fix.fixture(work / 'target' / bp.TARGET / 'release', repo)
        for event in events:
            if not event['executable']:
                event['fresh'] = repo != CTRL
        return b''.join(bcap_fix.line(e) for e in events + [dict(reason='build-finished', success=True)])

    with (patch.object(bp, 'prepare', return_value=inputs), patch.object(bp, '_verify_copy'),
          patch.object(bp, '_run', side_effect=fake_run)):
        bp.build_pair(root / 'src', builds, scope, approved_sha256=digest(inputs), vendor=vendor,
                      vendor_sha256=digest({}), capture=root / 'capture')
    pins = dict(inputs_sha256=digest(inputs), result_sha256=bp._hash(builds / 'result.json'))
    return dict(pins=pins, locks=locks, trees=trees, cargo_locks=lockfiles)


class VerifyEvidenceV3Tests(unittest.TestCase):
    def _build_v3_fixture(self, base: Path, *, soak_incomplete=False):
        sidecar_fix = raw_fix.RawReview()
        sidecar_fix.setUp()
        sidecar_fix.pg_fixture()
        self.addCleanup(sidecar_fix.doCleanups)

        cap_root = base / 'cap_work'
        cap_root.mkdir(mode=0o700)
        cap_info = _vendored_pair_with_pg_source(cap_root)

        # Align sidecar_fix builds, capture, cargo_locks, trees, locks, and CI binary features to vendored cap_info
        sidecar = sidecar_fix.root
        for slot in ('A-1', 'A-2', 'B-1', 'B-2'):
            src_slot = cap_root / 'builds' / slot
            dst_slot = sidecar / 'builds' / slot
            if dst_slot.exists():
                for p in dst_slot.iterdir():
                    p.unlink()
            else:
                dst_slot.mkdir(parents=True)
            for p in src_slot.iterdir():
                (dst_slot / p.name).write_bytes(p.read_bytes())
        (sidecar / 'builds' / 'inputs.json').write_bytes((cap_root / 'builds' / 'inputs.json').read_bytes())
        res_doc = json.loads((cap_root / 'builds' / 'result.json').read_text(encoding='utf-8'))
        pair_sha = digest([cap_info['locks']['A'], cap_info['locks']['B']])
        res_doc['pair_sha256'] = pair_sha
        res_sha = _put(sidecar / 'builds' / 'result.json', res_doc)
        sidecar_fix.manifest['builds'] = {
            'inputs_sha256': cap_info['pins']['inputs_sha256'],
            'result_sha256': res_sha,
        }
        sidecar_fix.locks = cap_info['locks']
        sidecar_fix.manifest['trees'] = cap_info['trees']
        sidecar_fix.manifest['pair_sha256'] = pair_sha
        for side in ('A', 'B'):
            ci_pin = sidecar_fix.manifest['ci'][side]
            ci_dir = sidecar / 'ci' / ci_pin['run_id']
            ci_inputs = json.loads((ci_dir / 'inputs.json').read_text(encoding='utf-8'))
            ci_raw = {r: json.loads((ci_dir / f'raw/{r}.json').read_text(encoding='utf-8')) for r in REPOSITORIES}
            for repo in REPOSITORIES:
                snap = {p: v[1] for p, v in cap_info['trees'][side][repo].items()}
                manifests = {p: h for p, h in snap.items() if not p.endswith('.rs')}
                ci_inputs['repositories'][repo]['head'] = cap_info['locks'][side]['repositories'][repo]['head']
                ci_inputs['repositories'][repo]['manifests'] = manifests
                ci_inputs['repositories'][repo]['source_sha256'] = digest(snap)
                ci_pin['inventory'][repo]['snapshot'] = snap
            for r in (CTRL, 'nozdormu-dns', 'nozdormu-edge'):
                cell_name = 'postgres' if r == CTRL else 'default'
                for b, owner in bp.BINS.items():
                    if owner == r:
                        ci_raw[r]['cells'][cell_name]['members'][b]['features'] = (
                            ['default', 'postgres'] if b == CTRL else []
                        )
            for data in ci_raw.values():
                data['inputs_sha256'] = digest(ci_inputs)
            shutil.rmtree(ci_dir, ignore_errors=True)
            ci_pin['index_sha256'] = ci.save(ci_dir, ci_inputs, ci_raw)
            ci_inv = json.loads((ci_dir / 'inventory.json').read_text(encoding='utf-8'))
            for r in (CTRL, 'nozdormu-dns', 'nozdormu-edge'):
                cell_name = 'postgres' if r == CTRL else 'default'
                ci_pin['inventory'][r]['cells'][cell_name] = raw_fix.rr._cell(
                    r, cell_name, ci_raw[r]['cells'][cell_name], ci_inv[r][cell_name],
                )
        shutil.copytree(cap_root / 'capture', sidecar / 'capture')
        for mode_dir in [sidecar / 'capture', *(sidecar / 'capture').iterdir(),
                         *(p for s in (sidecar / 'capture').iterdir() for p in s.iterdir())]:
            mode_dir.chmod(0o700)
        for side in ('A', 'B'):
            for repo, raw_lock in cap_info['cargo_locks'][side].items():
                ldir = sidecar / 'cargo_locks' / side / repo
                ldir.mkdir(parents=True)
                (ldir / 'Cargo.lock').write_bytes(raw_lock)
        sidecar_fix.pg_fixture()
        sidecar_fix.manifest['stores'] = {
            b: raw_fix.sample_store(sidecar, b, cap_info['locks'])
            for b in raw_fix.rr.STORES
        }

        cap_binding_path = base / 'capture_binding_manifest.json'
        cap_meta = cr.emit_capture_binding_manifest(
            sidecar / 'capture',
            sidecar / 'builds',
            output_path=cap_binding_path,
            g33_build_run_id='run-g33-build-1',
            approved_inputs_sha256=cap_info['pins']['inputs_sha256'],
            pair_sha256=pair_sha,
        )
        self.assertEqual(cap_meta['manifest']['stage_count'], 12)

        pair_sha = sidecar_fix.manifest['pair_sha256']
        a_lock = sidecar_fix.locks['A']
        b_lock = sidecar_fix.locks['B']

        # Build limited_experimental_authorization.json for blocked Type 3 gates
        auth_gates = sorted([
            'ftw',
            *(f'ci_{r}' for r in ve.MAIN),
            *(f'workspace_{r}' for r in REPOSITORIES),
        ])
        auth_doc = {
            'version': 1,
            'pair_sha256': pair_sha,
            'authorized_gates': auth_gates,
            'reason': 'offline_no_external_corpus_or_xtask_ci',
            'release_lock': False,
            'recommend_release': False,
        }

        runs = {
            'G3.3': sidecar_fix.manifest['runs']['G3.3'],
            'G4.2': sidecar_fix.manifest['runs']['G4.2'],
            'G4.3': 'run-g43-v3',
            'G2.3': 'run-g23-v3',
            'G5.2': 'run-g52-v3',
            'G5.3': 'run-g53-v3',
            'G1.2': 'run-g12-v3',
            'G1.3': 'run-g13-v3',
        }
        ledger_rows, pre_pins_doc, freeze_head = _ledger_chain(runs)

        prefreeze_spec_sha = digest('prefreeze-spec-v3')
        bundle = base / 'run-g34-v3'
        (bundle / 'raw').mkdir(parents=True)

        auth_pin = _put(bundle / 'limited_experimental_authorization.json', auth_doc)
        a_pin = _put(bundle / 'A.json', a_lock)
        b_pin = _put(bundle / 'B.json', b_lock)
        a_cand_pin = _put(bundle / 'A_candidate.json', a_lock)
        b_cand_pin = _put(bundle / 'B_candidate.json', b_lock)

        mapping_doc = {
            'version': 1,
            'pair_sha256': pair_sha,
            'coordinator': 307,
            'nodes': {
                '301': {'unit': 'nozdormu-ctrl', 'sha256': digest('301')},
                '302': {'unit': 'nozdormu-dns', 'sha256': digest('302')},
                '303': {'unit': 'nozdormu-edge-front+worker', 'sha256': digest('303')},
                '304': {'unit': 'nozdormu-edge', 'sha256': digest('304')},
                '305': {'unit': 'nozdormu-edge', 'sha256': digest('305')},
                '307': {
                    'nozdormu-cli': {'sha256': digest('cli-307')},
                    'nozctl': {'sha256': digest('nozctl-307')},
                },
            },
        }
        mapping_pin = _put(bundle / 'in_service_mapping.json', mapping_doc)

        ledger_text = ''.join(json.dumps(r, sort_keys=True, separators=(',', ':')) + '\n' for r in ledger_rows)
        ledger_path = bundle / 'run_ledger.jsonl'
        ledger_path.write_text(ledger_text, encoding='utf-8')
        ledger_pin = sha256(ledger_path.read_bytes())

        pre_pins_path = base / 'pre_claim_pins.json'
        _put(pre_pins_path, pre_pins_doc)

        contract_freeze = {
            'version': 3,
            'pair_sha256': pair_sha,
            'g33_build_run_id': 'run-g33-build-1',
            'capture_binding_sha256': cap_meta['capture_binding_sha256'],
            'prefreeze_spec_sha256': prefreeze_spec_sha,
            'in_service_mapping_sha256': mapping_pin,
            'run_ledger_head_sha256': freeze_head,
            'limited_auth_sha256': auth_pin,
            'metrics': {
                'mixed_sha256': digest('m'),
                'inputs_sha256': digest('i'),
                'matrix_sha256': digest('x'),
            },
            'runs': runs,
            'frozen_ns': 100,
        }
        cf_pin = _put(bundle / 'contract_freeze.json', contract_freeze)

        # Update sidecar pg_live execution inputs to bind prefreeze_spec_sha256 for v3 non-circular chain
        sidecar = sidecar_fix.root
        for side in ('A', 'B'):
            ci_pin = sidecar_fix.manifest['ci'][side]
            ci_dir = sidecar / 'ci' / ci_pin['run_id']
            ci_idx = json.loads((ci_dir / 'index.json').read_text(encoding='utf-8'))
            raw_ctrl = json.loads((ci_dir / 'raw' / f'{CTRL}.json').read_text(encoding='utf-8'))
            for variant in ('all', 'postgres', 'postgres,embedded-dns'):
                cell = raw_ctrl['cells'][variant]
                art = cell['artifacts']['nozdormu-ctrl-store/test/pg_store_tests']
                inv = ci_pin['inventory'][CTRL]
                pg_dir = sidecar / 'pg_live' / side / variant
                ex = json.loads((pg_dir / 'execution.json').read_text(encoding='utf-8'))
                db = json.loads((pg_dir / 'database.json').read_text(encoding='utf-8'))
                ex['inputs'].pop('freeze_sha256', None)
                ex['inputs']['prefreeze_spec_sha256'] = prefreeze_spec_sha
                ex_sha = _put(pg_dir / 'execution.json', ex)
                db['execution_sha256'] = ex_sha
                db_sha = _put(pg_dir / 'database.json', db)
                sidecar_fix.manifest['pg_live'][side][variant] = {
                    'execution_sha256': ex_sha, 'database_sha256': db_sha,
                }

        v3_manifest = {
            'version': 3,
            'origin': sidecar_fix.manifest['origin'],
            'pair_sha256': pair_sha,
            'contract_freeze_sha256': cf_pin,
            'limited_auth_sha256': auth_pin,
            'runs': sidecar_fix.manifest['runs'],
            'trees': sidecar_fix.manifest['trees'],
            'builds': sidecar_fix.manifest['builds'],
            'ci': sidecar_fix.manifest['ci'],
            'pg_live': sidecar_fix.manifest['pg_live'],
            'stores': sidecar_fix.manifest['stores'],
        }
        manifest_pin = _put(sidecar / 'manifest.json', v3_manifest)

        # Build raw/<task>.json for all GATES
        a_digest = digest(a_lock)
        files_map = {
            'A.json': a_pin,
            'B.json': b_pin,
            'A_candidate.json': a_cand_pin,
            'B_candidate.json': b_cand_pin,
            'contract_freeze.json': cf_pin,
            'in_service_mapping.json': mapping_pin,
            'run_ledger.jsonl': ledger_pin,
            'limited_experimental_authorization.json': auth_pin,
        }

        def make_recovery(idx, gen):
            t0 = 200 + idx * 100
            return {
                'coordinator': 307, 'generation': gen, 'start_ns': t0, 'stop_ns': t0 + 50,
                'checks': [{'at_ns': t0 + 60, 'exit': 0, 'residuals': 0, 'restored_sha256': a_digest},
                           {'at_ns': t0 + 70, 'exit': 0, 'residuals': 0, 'restored_sha256': a_digest}],
                'released_ns': t0 + 80, 'state': 'released', 'holder_exited': True, 'residuals': 0,
            }

        def make_soak_gate(intervals, start_ns, *, incomplete=False):
            count_w = intervals - 1 if incomplete else intervals
            samples = [start_ns + i * 30_000_000_000 for i in range(count_w + 1)]
            out = {
                'version': 2, 'clock': 'CLOCK_MONOTONIC_RAW',
                'listed': count_w, 'passed': count_w, 'failed': 0, 'skipped': 0, 'unknown': 0,
                'exit': 3 if incomplete else 0,
                'measurement': {'start_ns': start_ns, 'stop_ns': samples[-1]},
                'sample_ns': samples,
                'restoration': {'start_ns': start_ns + count_w * 30_000_000_000 + 1,
                                'stop_ns': start_ns + count_w * 30_000_000_000 + 2},
            }
            if incomplete:
                out['status'] = 'blocked'
                out['incomplete_window'] = True
            return out

        def make_switches(name, start_ns, gen):
            trials = []
            prev_gen = 1
            cur = start_ns
            for k in range(3):
                old_g = prev_gen
                new_g = old_g + 1
                sw = cur + 1000
                inflight = []
                opened = []
                for j in range(100):
                    inflight.append({
                        'start': {'at_ns': cur + 10 + j, 'protocol': name, 'connection_sha256': digest(f'c-in-{name}-{k}-{j}'),
                                  'stream_sha256': digest(f's-in-{name}-{k}-{j}'), 'generation': old_g, 'shard': 0, 'handshakes': 1, 'bytes': 10},
                        'finish': {'at_ns': sw + 10 + j, 'protocol': name, 'connection_sha256': digest(f'c-in-{name}-{k}-{j}'),
                                   'stream_sha256': digest(f's-in-{name}-{k}-{j}'), 'generation': old_g, 'shard': 0, 'handshakes': 1, 'bytes': 69},
                        'expected_bytes': 69, 'expected_sha256': digest('obj'), 'completed_sha256': digest('obj'), 'retries': 0, 'errors': 0,
                    })
                    opened.append({
                        'start': {'at_ns': sw + 200 + j, 'protocol': name, 'connection_sha256': digest(f'c-op-{name}-{k}-{j}'),
                                  'stream_sha256': digest(f's-op-{name}-{k}-{j}'), 'generation': new_g, 'shard': 0, 'handshakes': 1, 'bytes': 0},
                        'finish': {'at_ns': sw + 400 + j, 'protocol': name, 'connection_sha256': digest(f'c-op-{name}-{k}-{j}'),
                                   'stream_sha256': digest(f's-op-{name}-{k}-{j}'), 'generation': new_g, 'shard': 0, 'handshakes': 1, 'bytes': 69},
                        'expected_bytes': 69, 'expected_sha256': digest('obj'), 'completed_sha256': digest('obj'), 'retries': 0, 'errors': 0,
                    })
                trials.append({
                    'at_ns': sw, 'old_generation': old_g, 'new_generation': new_g,
                    'existing': 100, 'new': 100, 'same_connection_and_stream': 100, 'new_completed': 100,
                    'inflight': inflight, 'opened': opened,
                    **{err_k: 0 for err_k in ve.SWITCH_ERRORS.split()},
                })
                cur = sw + 600
                prev_gen = new_g
            return {
                'listed': 600, 'passed': 600, 'failed': 0, 'skipped': 0, 'unknown': 0, 'exit': 0,
                'version': 1, 'run_id': runs['G2.3'], 'generation': gen, 'clock': 'vm307-monotonic-ns',
                'auto_retry': False, 'auto_reconnect': False, 'allow_fallback': False, 'switches': trials,
            }, cur

        t_cursor = 1_000_000
        for idx, task in enumerate(ve.GATES):
            gates_obj = {}
            task_exit = 0
            gen = idx + 1
            rec = None
            task_start = t_cursor
            for gname in ve.GATES[task]:
                if task == 'G3.3' and gname in auth_gates:
                    gates_obj[gname] = {
                        'listed': 0, 'passed': 0, 'failed': 0, 'skipped': 0, 'unknown': 0,
                        'exit': 3, 'status': 'blocked', 'authorized_limited': True,
                        'authorization_sha256': auth_pin,
                    }
                    task_exit = 3
                elif gname == 'pg_live':
                    gates_obj[gname] = {
                        'listed': 6, 'passed': 6, 'failed': 0, 'skipped': 0, 'unknown': 0,
                        'exit': 0, 'isolated': True, 'schema_created': True, 'committed': True, 'notified': True,
                    }
                elif gname in ('h1', 'h2', 'h3'):
                    sw_gate, end_t = make_switches(gname, task_start + 1000, gen)
                    gates_obj[gname] = sw_gate
                    t_cursor = max(t_cursor, end_t + 1000)
                elif gname in ve.SOAK_WINDOWS:
                    n_win = ve.SOAK_WINDOWS[gname]
                    inc = soak_incomplete and gname == 'soak_24h'
                    s0 = task_start + 1000
                    g_obj = make_soak_gate(n_win, s0, incomplete=inc)
                    g_obj.update({'run_id': runs[task], 'generation': gen})
                    gates_obj[gname] = g_obj
                    end_t = g_obj['restoration']['stop_ns'] + 100
                    rec = {
                        'coordinator': 307, 'generation': gen,
                        'start_ns': task_start, 'stop_ns': g_obj['measurement']['stop_ns'],
                        'checks': [{'at_ns': end_t, 'exit': 0, 'residuals': 0, 'restored_sha256': a_digest},
                                   {'at_ns': end_t + 10, 'exit': 0, 'residuals': 0, 'restored_sha256': a_digest}],
                        'released_ns': end_t + 20, 'state': 'released', 'holder_exited': True, 'residuals': 0,
                    }
                    t_cursor = end_t + 1000
                    if inc:
                        task_exit = 3
                elif gname == 'noninferiority':
                    gates_obj[gname] = {
                        'listed': 1, 'passed': 1, 'failed': 0, 'skipped': 0, 'unknown': 0,
                        'exit': 0, 'throughput_scope': 'measured_completions', 'capacity_evaluated': True,
                    }
                else:
                    gates_obj[gname] = {'listed': 1, 'passed': 1, 'failed': 0, 'skipped': 0, 'unknown': 0, 'exit': 0}

            if task in ve.VM_TASKS and rec is None:
                stop_t = max(t_cursor, task_start + 500)
                rec = {
                    'coordinator': 307, 'generation': gen, 'start_ns': task_start, 'stop_ns': stop_t,
                    'checks': [{'at_ns': stop_t + 10, 'exit': 0, 'residuals': 0, 'restored_sha256': a_digest},
                               {'at_ns': stop_t + 20, 'exit': 0, 'residuals': 0, 'restored_sha256': a_digest}],
                    'released_ns': stop_t + 30, 'state': 'released', 'holder_exited': True, 'residuals': 0,
                }
                t_cursor = stop_t + 1000

            row = {
                'task': task, 'run_id': runs[task], 'pair_sha256': pair_sha,
                'contract_freeze_sha256': cf_pin, 'exit': task_exit,
                'source': 'vm307' if task in ve.VM_TASKS else 'frozen-build',
                'gates': gates_obj,
            }
            if rec is not None:
                row['recovery'] = rec
            files_map[f'raw/{task}.json'] = _put(bundle / f'raw/{task}.json', row)

        index_doc = {
            'version': 3, 'task': 'G3.4', 'run_id': bundle.name,
            'pair_sha256': pair_sha, 'contract_freeze_sha256': cf_pin, 'files': files_map,
        }
        index_pin = _put(bundle / 'index.json', index_doc)
        return {
            'bundle': bundle, 'index_pin': index_pin, 'sidecar': sidecar, 'manifest_pin': manifest_pin,
            'capture_binding_path': cap_binding_path, 'cf_pin': cf_pin,
            'ledger_pin': ledger_pin, 'pre_pins_path': pre_pins_path,
        }

    def test_v3_verify_dual_recompute_authorized_blocked_exit_3(self):
        with TemporaryDirectory() as td:
            ctx = self._build_v3_fixture(Path(td))
            kwargs = dict(
                sidecar=ctx['sidecar'],
                manifest_sha256=ctx['manifest_pin'],
                capture_binding_manifest=ctx['capture_binding_path'],
                contract_freeze_pin=ctx['cf_pin'],
                run_ledger_pin=ctx['ledger_pin'],
                pre_claim_pins=ctx['pre_pins_path'],
            )
            r1 = ve.verify(ctx['bundle'], ctx['index_pin'], **kwargs)
            r2 = ve.verify(ctx['bundle'], ctx['index_pin'], **kwargs)
            self.assertEqual(encode(r1), encode(r2))
            self.assertEqual(r1['version'], 3)
            self.assertEqual(r1['status'], 'blocked')
            self.assertTrue(r1['manual_review_only'])
            self.assertFalse(r1['release_lock'])
            self.assertFalse(r1['recommend_release'])
            self.assertEqual(r1['blockers']['ftw'], 'authorized_limited_blocked')
            self.assertEqual(r1['blockers']['pg_live'], 'missing_independent_raw_review')
            self.assertIn('307', r1['in_service_mapping_nodes'])

            # CLI main returns exit 3
            with (patch('sys.argv', [
                'verify_evidence', str(ctx['bundle']),
                '--index-sha256', ctx['index_pin'],
                '--sidecar', str(ctx['sidecar']),
                '--manifest-sha256', ctx['manifest_pin'],
                '--capture-binding-manifest', str(ctx['capture_binding_path']),
                '--contract-freeze-pin', ctx['cf_pin'],
                '--run-ledger-pin', ctx['ledger_pin'],
                '--pre-claim-pins', str(ctx['pre_pins_path']),
            ]), patch('sys.stdout', new=io.StringIO())):
                self.assertEqual(ve.main(), 3)

    def test_v3_incomplete_long_window_exits_3_with_blocked(self):
        with TemporaryDirectory() as td:
            ctx = self._build_v3_fixture(Path(td), soak_incomplete=True)
            res = ve.verify(
                ctx['bundle'], ctx['index_pin'],
                sidecar=ctx['sidecar'], manifest_sha256=ctx['manifest_pin'],
                capture_binding_manifest=ctx['capture_binding_path'],
                contract_freeze_pin=ctx['cf_pin'],
                run_ledger_pin=ctx['ledger_pin'], pre_claim_pins=ctx['pre_pins_path'],
            )
            self.assertEqual(res['blockers']['soak_24h'], 'incomplete_window_blocked')
            self.assertEqual(res['status'], 'blocked')

    def test_v3_rejects_self_ref_tampered_ledger_and_unauthorized_gate_exit_2(self):
        with TemporaryDirectory() as td:
            ctx = self._build_v3_fixture(Path(td))
            bundle = ctx['bundle']

            # 1) Wrong pre_claim_pin -> exit 2
            pins_doc = json.loads(ctx['pre_pins_path'].read_text(encoding='utf-8'))
            pins_doc['pins']['run-g43-v3'] = 'a' * 64
            _put(ctx['pre_pins_path'], pins_doc)
            with (patch('sys.argv', [
                'verify_evidence', str(bundle),
                '--index-sha256', ctx['index_pin'],
                '--sidecar', str(ctx['sidecar']),
                '--manifest-sha256', ctx['manifest_pin'],
                '--capture-binding-manifest', str(ctx['capture_binding_path']),
                '--contract-freeze-pin', ctx['cf_pin'],
                '--run-ledger-pin', ctx['ledger_pin'],
                '--pre-claim-pins', str(ctx['pre_pins_path']),
            ]), patch('sys.stdout', new=io.StringIO())):
                self.assertEqual(ve.main(), 2)

        # 2) Self-referential contract_freeze_sha256 inside contract_freeze.json -> exit 2
        with TemporaryDirectory() as td:
            ctx = self._build_v3_fixture(Path(td))
            bundle = ctx['bundle']
            cf = json.loads((bundle / 'contract_freeze.json').read_text(encoding='utf-8'))
            cf['contract_freeze_sha256'] = 'b' * 64
            new_cf_pin = _put(bundle / 'contract_freeze.json', cf)
            idx = json.loads((bundle / 'index.json').read_text(encoding='utf-8'))
            idx['contract_freeze_sha256'] = new_cf_pin
            idx['files']['contract_freeze.json'] = new_cf_pin
            new_idx_pin = _put(bundle / 'index.json', idx)
            with self.assertRaises(ValueError):
                ve.verify(
                    bundle, new_idx_pin,
                    sidecar=ctx['sidecar'], manifest_sha256=ctx['manifest_pin'],
                    capture_binding_manifest=ctx['capture_binding_path'],
                    contract_freeze_pin=new_cf_pin,
                    run_ledger_pin=ctx['ledger_pin'], pre_claim_pins=ctx['pre_pins_path'],
                )

    def test_ci_inventory_cli_accepts_source_root_and_output_dir(self):
        with TemporaryDirectory() as td:
            base = Path(td)
            src = base / 'src'
            out = base / 'out'
            src.mkdir()
            with (patch.object(ci, 'collect', return_value=({'run_id': 'run-test-1'}, {})) as col_mock,
                  patch.object(ci, 'save', return_value='0' * 64) as save_mock,
                  patch('sys.stdout', new=io.StringIO()),
                  patch('sys.argv', ['ci_inventory', '--run-id', 'run-test-1',
                                     '--source-root', str(src), '--output-dir', str(out)])):
                rc = ci.main()
                self.assertEqual(rc, 3)
                col_mock.assert_called_once()
                _, kwargs = col_mock.call_args
                self.assertEqual(kwargs['source_root'], src.resolve())
                save_mock.assert_called_once()
                self.assertEqual(save_mock.call_args[0][0], out.resolve() / 'run-test-1')

    def test_emit_candidate_locks_emits_clean_candidates_without_touching_ab(self):
        with TemporaryDirectory() as td:
            base = Path(td).resolve()
            pair_root = base / 'frozen_pair'
            cand_out = base / 'cands'
            cand_out.mkdir(mode=0o700)
            for side in ('A', 'B'):
                for repo in REPOSITORIES:
                    rdir = pair_root / side / repo
                    rdir.mkdir(parents=True)
                    extra_dep = ''
                    if repo == 'nozdormu-ctrl':
                        extra_dep = 'nozdormu-dns-wire = { path = "../nozdormu-dns/crates/nozdormu-dns-wire" }\n'
                    elif repo == 'nozdormu-dns':
                        extra_dep = 'nozdormu-proto = { path = "../nozdormu-ctrl/crates/nozdormu-proto" }\n'
                        c_dir = rdir / 'crates' / 'nozdormu-dns-wire'
                        c_dir.mkdir(parents=True)
                        (c_dir / 'Cargo.toml').write_text('[package]\nname = "nozdormu-dns-wire"\nversion = "0.1.0"\n', encoding='utf-8')
                    if repo == 'nozdormu-ctrl':
                        p_dir = rdir / 'crates' / 'nozdormu-proto'
                        p_dir.mkdir(parents=True)
                        (p_dir / 'Cargo.toml').write_text('[package]\nname = "nozdormu-proto"\nversion = "0.1.0"\n', encoding='utf-8')
                    for b, owner in bp.BINS.items():
                        if owner == repo:
                            bdir = rdir / 'crates' / b
                            bdir.mkdir(parents=True)
                            (bdir / 'Cargo.toml').write_text(f'[package]\nname = "{b}"\nversion = "0.1.0"\n', encoding='utf-8')
                    (rdir / 'Cargo.toml').write_text(f'[package]\nname = "{repo}"\nversion = "0.1.0"\n[dependencies]\n{extra_dep}', encoding='utf-8')
                    tag = 'b-edge' if (side == 'B' and repo == 'nozdormu-edge') else 'base'
                    (rdir / 'Cargo.lock').write_text(f'[[package]]\nname = "{repo}"\nversion = "0.1.0"\n# {tag}\n', encoding='utf-8')
                    for args in (
                        ['init', '-q'],
                        ['config', 'user.email', 'test@example.invalid'],
                        ['config', 'user.name', 'Test'],
                        ['add', '.'],
                        ['commit', '-q', '-m', f'init {side} {repo}'],
                    ):
                        sp.run(['git', *args], cwd=rdir, check=True, stdout=sp.DEVNULL, stderr=sp.DEVNULL)

            res = bp.emit_candidate_locks(pair_root, cand_out)
            a_cand = json.loads((cand_out / 'A_candidate.json').read_text(encoding='utf-8'))
            b_cand = json.loads((cand_out / 'B_candidate.json').read_text(encoding='utf-8'))
            self.assertEqual(ve.verify_pair(a_cand, b_cand), res['pair_sha256'])
            for side, cand in (('A', a_cand), ('B', b_cand)):
                for repo in REPOSITORIES:
                    self.assertEqual(
                        cand['repositories'][repo]['manifest_sha256'],
                        sha256((pair_root / side / repo / 'Cargo.toml').read_bytes()),
                    )
                    st = sp.run(['git', 'status', '--porcelain'], cwd=pair_root / side / repo,
                                check=True, capture_output=True, text=True).stdout
                    self.assertEqual(st, '')

    def test_v3_comprehensive_vendored_e2e_all_modules(self):
        """E2E v3 check: vendored builds + capture + pg_live + compat_27 + metrics 53-cell + BoundedSlotV2."""
        with TemporaryDirectory() as td:
            base = Path(td).resolve()
            ctx = self._build_v3_fixture(base)
            sidecar = ctx['sidecar']
            bundle = ctx['bundle']
            a_lock = json.loads((bundle / 'A.json').read_text(encoding='utf-8'))
            b_lock = json.loads((bundle / 'B.json').read_text(encoding='utf-8'))
            pair_sha = ve.verify_pair(a_lock, b_lock)

            # 1) Wire 27-cell G4.2 matrix into sidecar/compat
            bins = {
                'ctrl': {'A': digest('c'), 'B': digest('c'), 'binary_mode': 'same'},
                'dns': {'A': digest('d'), 'B': digest('d'), 'binary_mode': 'same'},
                'edge': {'A': digest('ea'), 'B': digest('eb'), 'binary_mode': 'distinct'},
            }
            c_plan = compat.matrix_plan('run-g42-v3', pair_sha, bins, outage_budget_ms=5000, recovery_budget_ms=10000)

            def probe_runner(cell_spec, plan_sha, iso_root):
                cid = cell_spec['cell_id']
                return {
                    'plan_sha256': plan_sha, 'pair_sha256': pair_sha, 'cell_id': cid,
                    'object': cell_spec['object'], 'direction': cell_spec['direction'],
                    'component': cell_spec['component'], 'component_binary': cell_spec['component_binary'],
                    'execution_id': digest(f'e2e-exec:{cid}'), 'process_sha256': digest(f'e2e-proc:{cid}'),
                    'instance_sha256': digest(f'e2e-inst:{cid}'), 'protection': 'write_barrier',
                    'checks': {k: True for k in cell_spec['checks']},
                    'counts': {k: 0 for k in compat.MATRIX_ZERO_COUNTS},
                    'timeline': {'last_ack_ns': 100, 'stop_ns': 200, 'unavailable_ns': 150,
                                 'restore_start_ns': 250, 'visible_ms': 10, 'outage_ms': 25, 'recovery_ms': 60},
                    'isolated_copy_only': True, 'residuals': 0,
                }

            c_res = compat.run_coordinated_matrix(c_plan, probe_runner, sidecar / 'compat')
            compat_pins = {
                'inputs_sha256': c_res['plan_sha256'],
                'result_sha256': sha256((sidecar / 'compat/result.json').read_bytes()),
                'cells': {k: v['cell_sha256'] for k, v in c_res['cells'].items()},
            }

            # 2) Wire 54-item G5.2 calibration + 53-cell G5.3 matrix bound to exact a_lock / b_lock
            d_raw = pm_fix.bundle()
            old_a_d, old_b_d = digest(d_raw['a']), digest(d_raw['b'])
            new_a_d, new_b_d = digest(a_lock), digest(b_lock)
            d_raw['a'], d_raw['b'] = a_lock, b_lock

            def rebind(obj):
                if isinstance(obj, dict):
                    return {k: (pair_sha if k == 'pair_sha256' else rebind(v)) for k, v in obj.items()}
                if isinstance(obj, list):
                    return [rebind(v) for v in obj]
                if obj == old_a_d:
                    return new_a_d
                if obj == old_b_d:
                    return new_b_d
                return obj

            cp_doc = rebind(json.loads(d_raw['calibration_plan_raw']))
            d_raw['calibration_plan_raw'] = pm_fix.packed(cp_doc)
            ce_doc = rebind(json.loads(d_raw['calibration_evidence_raw']))
            ce_doc['plan_sha256'] = sha256(d_raw['calibration_plan_raw'])
            d_raw['calibration_evidence_raw'] = json.dumps(ce_doc).encode()
            for scope in list(d_raw['plans']):
                pl = rebind(json.loads(d_raw['plans'][scope]))
                pl['calibration_plan_sha256'] = sha256(d_raw['calibration_plan_raw'])
                pl['calibration_evidence_sha256'] = sha256(d_raw['calibration_evidence_raw'])
                d_raw['plans'][scope] = pm_fix.packed(pl)
                ev = rebind(json.loads(d_raw['evidence'][scope]))
                ev['plan_sha256'] = sha256(d_raw['plans'][scope])
                d_raw['evidence'][scope] = json.dumps(ev).encode()
            d_pin = pm_fix.pinned(d_raw)

            metrics_dir = sidecar / 'metrics'
            metrics_dir.mkdir(parents=True)
            for key, name in [('raw', 'mixed'), ('registration_raw', 'registration'), ('seal_raw', 'seal'),
                              ('calibration_plan_raw', 'calibration-plan'), ('calibration_evidence_raw', 'calibration-evidence')]:
                (metrics_dir / f'{name}.json').write_bytes(d_pin[key])
            (metrics_dir / 'inputs.json').write_bytes(pm_fix.packed(d_pin['inputs']))
            for scope, plan_bytes in d_pin['plans'].items():
                cdir = metrics_dir / 'cells' / scope
                cdir.mkdir(parents=True)
                (cdir / 'plan.json').write_bytes(plan_bytes)
                (cdir / 'evidence.json').write_bytes(d_pin['evidence'][scope])

            cal = calibrate.replay(d_pin['raw'], d_pin['inputs'], a_lock, b_lock,
                                   d_pin['calibration_plan_raw'], d_pin['calibration_evidence_raw'],
                                   plan_sha256=sha256(d_pin['calibration_plan_raw']),
                                   evidence_sha256=sha256(d_pin['calibration_evidence_raw']))
            mat = performance_matrix.replay(**d_pin)

            # Update contract_freeze, raw/G5.2, raw/G5.3, run_ledger, manifest, index
            cf = json.loads((bundle / 'contract_freeze.json').read_text(encoding='utf-8'))
            cf['metrics'] = {
                'mixed_sha256': sha256(d_pin['raw']),
                'inputs_sha256': digest(d_pin['inputs']),
                'matrix_sha256': mat['matrix_sha256'],
            }
            cf['runs']['G5.2'] = cal['run_id']
            cf['runs']['G5.3'] = mat['run_id']
            cf_pin = _put(bundle / 'contract_freeze.json', cf)

            ledger_rows, pre_pins_doc, freeze_head = _ledger_chain(cf['runs'])
            cf['run_ledger_head_sha256'] = freeze_head
            cf_pin = _put(bundle / 'contract_freeze.json', cf)
            ledger_text = ''.join(json.dumps(r, sort_keys=True, separators=(',', ':')) + '\n' for r in ledger_rows)
            (bundle / 'run_ledger.jsonl').write_text(ledger_text, encoding='utf-8')
            ledger_pin = sha256((bundle / 'run_ledger.jsonl').read_bytes())
            _put(ctx['pre_pins_path'], pre_pins_doc)

            idx = json.loads((bundle / 'index.json').read_text(encoding='utf-8'))
            idx['contract_freeze_sha256'] = cf_pin
            idx['files']['contract_freeze.json'] = cf_pin
            idx['files']['run_ledger.jsonl'] = ledger_pin

            cap_scopes = sorted(set(d_pin['inputs']) - {'2/steady-co', '6/direct', '6/shield'})
            for task_name in ve.GATES:
                raw_path = bundle / 'raw' / f'{task_name}.json'
                row = json.loads(raw_path.read_text(encoding='utf-8'))
                row['contract_freeze_sha256'] = cf_pin
                row['run_id'] = cf['runs'][task_name]
                if task_name == 'G5.2':
                    row['gates'] = {'calibration': mr_fix.green(54, replay_sha256=digest(cal))}
                elif task_name == 'G5.3':
                    row['gates'] = {
                        'noninferiority': mr_fix.green(53, replay_sha256=digest(mat), capacity_scopes=cap_scopes),
                        'business': mr_fix.green(1272, replay_sha256=digest(mat)),
                        'device': mr_fix.green(1),
                        **{f'sop{i}': mr_fix.green(n) for i, n in enumerate((2, 2, 22, 10, 1, 2, 2, 5, 7), 1)},
                    }
                elif task_name in ('G1.2', 'G1.3'):
                    for g in row['gates'].values():
                        g['run_id'] = cf['runs'][task_name]
                idx['files'][f'raw/{task_name}.json'] = _put(raw_path, row)
            idx_pin = _put(bundle / 'index.json', idx)

            manifest = json.loads((sidecar / 'manifest.json').read_text(encoding='utf-8'))
            manifest['contract_freeze_sha256'] = cf_pin
            manifest['compat_27'] = compat_pins
            manifest['capture_binding_sha256'] = sha256(ctx['capture_binding_path'].read_bytes())
            manifest['prefreeze_spec_sha256'] = cf['prefreeze_spec_sha256']
            manifest_pin = _put(sidecar / 'manifest.json', manifest)

            cal_pins = (sha256(d_pin['calibration_plan_raw']), sha256(d_pin['calibration_evidence_raw']))
            mat_pins = (d_pin['registration_sha256'], d_pin['seal_sha256'])

            # A) Canonical SPEC §3.3 CLI flags (auto-discovering sidecar/capture & sidecar/cargo_locks)
            out_a, out_b = io.StringIO(), io.StringIO()
            argv_canon = [
                'verify_evidence', str(bundle),
                '--index-sha256', idx_pin,
                '--sidecar', str(sidecar),
                '--manifest-sha256', manifest_pin,
                '--capture-binding-manifest', str(ctx['capture_binding_path']),
                '--contract-freeze-pin', cf_pin,
                '--run-ledger-pin', ledger_pin,
                '--pre-claim-pins', str(ctx['pre_pins_path']),
                '--calibration-pins', cal_pins[0], cal_pins[1],
                '--matrix-pins', mat_pins[0], mat_pins[1],
            ]
            with patch('sys.argv', argv_canon), patch('sys.stdout', new=out_a):
                self.assertEqual(ve.main(), 3)
            with patch('sys.argv', argv_canon), patch('sys.stdout', new=out_b):
                self.assertEqual(ve.main(), 3)
            self.assertEqual(out_a.getvalue(), out_b.getvalue())
            parsed = json.loads(out_a.getvalue())
            self.assertEqual(parsed['status'], 'blocked')
            self.assertTrue(parsed['manual_review_only'])
            self.assertFalse(parsed['release_lock'] or parsed['recommend_release'])
            self.assertEqual(parsed['raw_review']['compat_27']['passed'], 27)
            self.assertEqual(parsed['raw_review']['metrics']['matrix'], 'blocked_origin_unverified')
            self.assertEqual(parsed['raw_review']['metrics']['calibration'], 'blocked_origin_unverified')
            self.assertEqual(len(parsed['raw_review']['builds']['capture']), 4)

            # B) Explicit --capture & --cargo-locks flags (moved outside sidecar) must match byte-for-byte
            ext_cap = base / 'ext_capture'
            ext_locks = base / 'ext_cargo_locks'
            shutil.move(str(sidecar / 'capture'), str(ext_cap))
            shutil.move(str(sidecar / 'cargo_locks'), str(ext_locks))
            out_c = io.StringIO()
            argv_explicit = argv_canon + ['--capture', str(ext_cap), '--cargo-locks', str(ext_locks)]
            with patch('sys.argv', argv_explicit), patch('sys.stdout', new=out_c):
                self.assertEqual(ve.main(), 3)
            self.assertEqual(out_c.getvalue(), out_a.getvalue())

            # C) Missing capture/cargo_locks when vendor_sha256 != None MUST fail with exit 2
            out_bad = io.StringIO()
            with patch('sys.argv', argv_canon), patch('sys.stdout', new=out_bad):
                self.assertEqual(ve.main(), 2)
            self.assertEqual(json.loads(out_bad.getvalue())['status'], 'invalid_evidence')

    def _run_cli_v3(self, ctx, extra_args=()):
        out = io.StringIO()
        argv = [
            'verify_evidence', str(ctx['bundle']),
            '--index-sha256', ctx['index_pin'],
            '--sidecar', str(ctx['sidecar']),
            '--manifest-sha256', ctx['manifest_pin'],
            '--capture-binding-manifest', str(ctx['capture_binding_path']),
            '--contract-freeze-pin', ctx['cf_pin'],
            '--run-ledger-pin', ctx['ledger_pin'],
            '--pre-claim-pins', str(ctx['pre_pins_path']),
            *extra_args,
        ]
        with patch('sys.argv', argv), patch('sys.stdout', new=out):
            rc = ve.main()
        return rc, json.loads(out.getvalue())

    def _repin_task(self, ctx, task_name, mutator):
        bundle = ctx['bundle']
        raw_path = bundle / 'raw' / f'{task_name}.json'
        doc = json.loads(raw_path.read_text(encoding='utf-8'))
        mutator(doc)
        new_task_pin = _put(raw_path, doc)
        idx = json.loads((bundle / 'index.json').read_text(encoding='utf-8'))
        idx['files'][f'raw/{task_name}.json'] = new_task_pin
        ctx['index_pin'] = _put(bundle / 'index.json', idx)

    def _dep_blocked_gate(self):
        return {
            'listed': 0, 'passed': 0, 'failed': 0, 'skipped': 0, 'unknown': 0,
            'exit': 3, 'status': 'blocked', 'dependency_blocked': True,
        }

    def test_v3_incomplete_metrics_and_dependency_blocked_exit_3_and_negatives_exit_2(self):
        # 1) G5.2 incomplete_metrics_blocked (2/54) + G5.3/G1.2/G1.3 dependency_blocked (claimed_307=False, recovery=None) -> exit 3
        with TemporaryDirectory() as td:
            ctx = self._build_v3_fixture(Path(td))
            self._repin_task(ctx, 'G5.2', lambda d: (
                d.update(exit=3),
                d['gates'].update({
                    'calibration': {
                        'listed': 2, 'passed': 2, 'failed': 0, 'skipped': 0, 'unknown': 0,
                        'required': 54, 'exit': 3, 'status': 'blocked', 'incomplete_calibration': True,
                    },
                }),
            ))
            for t in ('G5.3', 'G1.2', 'G1.3'):
                self._repin_task(ctx, t, lambda d, t=t: (
                    d.pop('recovery', None),
                    d.update(exit=3, claimed_307=False),
                    d['gates'].update({g: self._dep_blocked_gate() for g in ve.GATES[t]}),
                ))
            rc, parsed = self._run_cli_v3(ctx)
            self.assertEqual(rc, 3)
            self.assertEqual(parsed['status'], 'blocked')
            self.assertEqual(parsed['blockers']['calibration'], 'incomplete_metrics_blocked')
            self.assertEqual(parsed['blockers']['noninferiority'], 'dependency_blocked')
            self.assertEqual(parsed['blockers']['soak_2h'], 'dependency_blocked')
            self.assertEqual(parsed['blockers']['soak_24h'], 'dependency_blocked')

            # Negative: passing --calibration-pins on incomplete G5.2 MUST fail with exit 2
            rc_pin, parsed_pin = self._run_cli_v3(ctx, ['--calibration-pins', 'a' * 64, 'b' * 64])
            self.assertEqual(rc_pin, 2)
            self.assertEqual(parsed_pin['status'], 'invalid_evidence')

            # Negative: wrong required denominator on incomplete_metrics_blocked -> exit 2
            self._repin_task(ctx, 'G5.2', lambda d: d['gates']['calibration'].update(required=53))
            rc_req, _ = self._run_cli_v3(ctx)
            self.assertEqual(rc_req, 2)

            # Negative: failed > 0 on incomplete_metrics_blocked -> exit 2
            self._repin_task(ctx, 'G5.2', lambda d: d['gates']['calibration'].update(required=54, failed=1))
            rc_fail, _ = self._run_cli_v3(ctx)
            self.assertEqual(rc_fail, 2)

        # 2) G5.2 passed, G5.3 incomplete_metrics_blocked (10/53), G1.2/G1.3 dependency_blocked -> exit 3, --matrix-pins -> exit 2
        with TemporaryDirectory() as td:
            ctx = self._build_v3_fixture(Path(td))
            self._repin_task(ctx, 'G5.3', lambda d: (
                d.update(exit=3),
                d['gates'].update({
                    g: {
                        'listed': min(2, req - 1) if req > 1 else 0,
                        'passed': min(2, req - 1) if req > 1 else 0,
                        'failed': 0, 'skipped': 0, 'unknown': 0,
                        'required': req, 'exit': 3, 'status': 'blocked', 'incomplete_matrix': True,
                    }
                    for g, req in ve.METRICS_REQUIRED.items() if g in ve.GATES['G5.3']
                }),
            ))
            for t in ('G1.2', 'G1.3'):
                self._repin_task(ctx, t, lambda d, t=t: (
                    d.pop('recovery', None),
                    d.update(exit=3, claimed_307=False),
                    d['gates'].update({g: self._dep_blocked_gate() for g in ve.GATES[t]}),
                ))
            rc, parsed = self._run_cli_v3(ctx)
            self.assertEqual(rc, 3)
            self.assertEqual(parsed['blockers']['noninferiority'], 'incomplete_metrics_blocked')
            self.assertEqual(parsed['blockers']['soak_2h'], 'dependency_blocked')

            # Negative: passing --matrix-pins on incomplete G5.3 MUST fail with exit 2
            rc_mat, parsed_mat = self._run_cli_v3(ctx, ['--matrix-pins', 'a' * 64, 'b' * 64])
            self.assertEqual(rc_mat, 2)
            self.assertEqual(parsed_mat['status'], 'invalid_evidence')

        # 3) Negative: fake dependency_blocked when upstream passed -> exit 2
        with TemporaryDirectory() as td:
            ctx = self._build_v3_fixture(Path(td))
            self._repin_task(ctx, 'G1.3', lambda d: (
                d.pop('recovery', None),
                d.update(exit=3, claimed_307=False),
                d['gates'].update({'soak_24h': self._dep_blocked_gate()}),
            ))
            rc_fake, parsed_fake = self._run_cli_v3(ctx)
            self.assertEqual(rc_fake, 2)
            self.assertEqual(parsed_fake['status'], 'invalid_evidence')

        # 4) Negative: mixed passed + dependency_blocked gates in one task (G5.3) -> exit 2
        with TemporaryDirectory() as td:
            ctx = self._build_v3_fixture(Path(td))
            self._repin_task(ctx, 'G5.2', lambda d: (
                d.update(exit=3),
                d['gates'].update({
                    'calibration': {
                        'listed': 2, 'passed': 2, 'failed': 0, 'skipped': 0, 'unknown': 0,
                        'required': 54, 'exit': 3, 'status': 'blocked', 'incomplete_calibration': True,
                    },
                }),
            ))
            self._repin_task(ctx, 'G5.3', lambda d: (
                d.update(exit=3),
                d['gates'].update({
                    g: (
                        {'listed': 2, 'passed': 2, 'failed': 0, 'skipped': 0, 'unknown': 0, 'exit': 0}
                        if g == 'sop1' else self._dep_blocked_gate()
                    )
                    for g in ve.GATES['G5.3']
                }),
            ))
            rc_mix, parsed_mix = self._run_cli_v3(ctx)
            self.assertEqual(rc_mix, 2)
            self.assertEqual(parsed_mix['status'], 'invalid_evidence')
