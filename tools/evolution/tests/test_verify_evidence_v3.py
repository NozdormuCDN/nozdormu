import hashlib
import io
import json
from pathlib import Path
import subprocess as sp
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from collect import digest
from release import build_pair as bp, capture_review as cr, ci_inventory as ci, verify_evidence as ve
from runner import CTRL, REPOSITORIES, encode, sha256
try:
    import test_capture_pair as cap_fix
    import test_raw_review as raw_fix
except ModuleNotFoundError:
    from tests import test_capture_pair as cap_fix, test_raw_review as raw_fix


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


class VerifyEvidenceV3Tests(unittest.TestCase):
    def _build_v3_fixture(self, base: Path, *, soak_incomplete=False):
        sidecar_fix = raw_fix.RawReview()
        sidecar_fix.setUp()
        sidecar_fix.pg_fixture()
        self.addCleanup(sidecar_fix.doCleanups)

        cap_root = base / 'cap_work'
        cap_root.mkdir(mode=0o700)
        cap_info = cap_fix.pair_fixture(cap_root)

        # Build capture binding manifest from the 12 capture stages
        cap_binding_path = base / 'capture_binding_manifest.json'
        cap_meta = cr.emit_capture_binding_manifest(
            cap_root / 'capture',
            cap_root / 'builds',
            output_path=cap_binding_path,
            g33_build_run_id='run-g33-build-1',
            approved_inputs_sha256=cap_info['pins']['inputs_sha256'],
            pair_sha256=sidecar_fix.manifest['pair_sha256'],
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
            for side in ('A', 'B'):
                for repo in REPOSITORIES:
                    st = sp.run(['git', 'status', '--porcelain'], cwd=pair_root / side / repo,
                                check=True, capture_output=True, text=True).stdout
                    self.assertEqual(st, '')
