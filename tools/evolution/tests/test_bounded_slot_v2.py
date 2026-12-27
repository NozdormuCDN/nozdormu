import hashlib
import json
import os
from pathlib import Path
import subprocess as sp
import time
import unittest

from adapters import live_metrics as m, summaries
from collect import ROOT, digest
import live_soak as ls

WATCHDOG_V2 = ROOT / 'watchdog_307_v2.sh'


def _h(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


def _probe(role: str, t_send: int, rtt: int = 2_000_000):
    return {
        'role': role,
        'clock_domain': 'CLOCK_MONOTONIC_RAW',
        't_send_raw_ns': t_send,
        't_recv_raw_ns': t_send + rtt,
        'vm_raw_ns': t_send + rtt // 2,
        'rho_max': 1e-4,
        'dt_ns': 1_000_000_000,
        'eps_timestamp_ns': 500_000,
        'eps_quantization_ns': 500_000,
    }


def _counters(req=0, cpu=100, mem_r=0, mem_w=0, alloc=0, origin=0, delivered=0):
    return {
        'requests': req, 'responses': req, 'errors': 0, 'timeouts': 0, 'correct': req,
        'delivered_bytes': delivered, 'origin_bytes': origin,
        'cpu_us': cpu, 'read_bytes': mem_r, 'write_bytes': mem_w, 'alloc_bytes': alloc,
    }


def _role_snap(mono_ns, *, role='ctrl', totals=None, drops=0):
    return {
        'mono_raw_ns': mono_ns,
        'instance': _h(f'inst-{role}'),
        'synced': True,
        'offset_us': 100,
        'gauges': {'queue': 1, 'fd': 16, 'rss_bytes': 64 * 1024 * 1024, 'disk_free_bytes': 10_000_000_000, 'connections': 5},
        'totals': totals if totals is not None else _counters(),
        'kernel_net_counters': {k: (drops if k == 'ListenDrops' else 0) for k in ls.KERNEL_DROP_COUNTERS},
    }


def _obs_session(role, start_ns, sample_ns, fd_peak=20, queue_peak=2):
    return {
        'session_id': f'sess-{role}',
        'start_ns': start_ns,
        'sample_ns': sample_ns,
        'boot_id': '11111111-2222-3333-4444-555555555555',
        'pid': 1000 + abs(hash(role)) % 1000,
        'start_time_ticks': 4242,
        'fd_peak': fd_peak,
        'queue_peak': queue_peak,
        'active_connections_peak': 10,
    }


def _mem_fd(unit, baseline_ns, peak_bytes=70 * 1024 * 1024):
    return {
        'unit': unit,
        'fd_id': f'fd:{unit}',
        'baseline_ns': baseline_ns,
        'baseline_bytes': 64 * 1024 * 1024,
        'peak_bytes': peak_bytes,
        'memory_high_events': 0,
    }


def _rates_spec():
    spec = json.loads((ROOT / 'scenarios/mixed_frozen.json').read_text(encoding='utf-8'))
    rates = {
        'http': spec['ceiling_per_hour']['http'],
        'dns': spec['ceiling_per_hour']['dns'],
        'large': spec['ceiling_per_hour']['large'],
        'events': spec['ceiling_per_hour']['events'],
    }
    return spec, rates


def _make_rows(delta_target, spec):
    rows = {}
    bounds = spec['histogram_us']
    p99_idx = bounds.index(spec['budget']['p99_us'])
    for group, keys in m.GROUPS.items():
        unit = ('query/s' if group == 'dns' else 'object/s' if group == 'large'
                else 'event/h' if group == 'events' else 'req/s')
        for k in keys:
            target = delta_target[k]
            if k == 'full':
                unit_bytes = spec['range']['object_bytes']
                details = {'bytes': target * unit_bytes, 'range_start': 0,
                           'range_end': unit_bytes - 1, 'digest_matches': target}
            elif k == 'range':
                r = spec['range']
                unit_bytes = r['end'] - r['start'] + 1
                details = {'bytes': target * unit_bytes, 'range_start': r['start'],
                           'range_end': r['end'], 'digest_matches': target}
            elif k in summaries.MATRIX[4]:
                unit_bytes = 69
                details = {'fields': target, 'actions': target, 'scores': target, 'semantics': target}
            elif k in summaries.DNS:
                unit_bytes = 69
                details = {'rrset': target, 'ttl': target, 'signature': target}
            else:
                unit_bytes = 69
                details = None
            origin_cnt = target if k == 'cold' else (target // 64 if k == 'shield' else 0)
            delivered = target * unit_bytes
            expected_code = ('NOERROR' if group == 'dns' else 'verified' if group == 'events'
                             else '206' if k == 'range' else '200')
            hist = [0] * (len(bounds) + 1)
            hist[p99_idx] = target
            rows[k] = {
                'unit': unit,
                'requests': target, 'responses': target, 'errors': 0, 'timeouts': 0, 'correct': target,
                'expected_negative': 0,
                'origin_delta': origin_cnt,
                'codes': {expected_code: target, 'negative': 0},
                'histogram': hist,
                'details': details,
                '_delivered_bytes': delivered, '_origin_bytes': origin_cnt * unit_bytes,
            }
    return rows


class BoundedSlotV2Tests(unittest.TestCase):
    def test_clock_probe_raw_error_inequality(self):
        res = ls.verify_clock_probe_raw(_probe('ctrl', 1_000_000_000, rtt=4_000_000))
        self.assertLessEqual(res['error_bound_ns'], ls.MAX_CLOCK_ERROR_NS)
        with self.assertRaises(ValueError):
            ls.verify_clock_probe_raw(_probe('ctrl', 1_000_000_000, rtt=40_000_000))
        with self.assertRaises(ValueError):
            bad = _probe('ctrl', 1_000_000_000)
            bad['clock_domain'] = 'CLOCK_REALTIME'
            ls.verify_clock_probe_raw(bad)

    def test_bounded_slot_v2_240_windows_conservation_and_negatives(self):
        spec, rates = _rates_spec()
        freeze_bytes = (ROOT / 'scenarios/mixed_frozen.json').read_bytes()
        freeze_sha = hashlib.sha256(freeze_bytes).hexdigest()
        b_bin_sha = _h('edge-b-prime')
        start_ns = 1_000_000_000_000
        base_slot_roles = {r: _role_snap(start_ns - 500_000_000, role=r) for r in m.ROLES}
        base_slot_roles['edge303_front'] = _role_snap(start_ns - 500_000_000, role='edge303_front')
        base_slot_roles['edge303_worker'] = _role_snap(start_ns - 500_000_000, role='edge303_worker')

        base_obs = {r: _obs_session(r, start_ns - 1_000_000_000, start_ns - 500_000_000)
                    for r in ('ctrl', 'dns', 'edge303_front', 'edge303_worker')}
        base_mem = {'edge303_front': _mem_fd('nozdormu-edge-front.service', start_ns - 500_000_000),
                    'edge303_worker': _mem_fd('nozdormu-edge.service', start_ns - 500_000_000)}

        baseline = {
            'l_ns': start_ns - 510_000_000,
            'u_ns': start_ns - 500_000_000,
            'clock_probes': [_probe(r, start_ns - 505_000_000) for r in m.ROLES],
            'roles': base_slot_roles,
            'obs_sessions': base_obs,
            'memory_peaks': base_mem,
            'revisions': {'ctrl_edge': 1, 'edge303': 1, 'edge304': 1, 'shield': 1, 'ctrl_dns': 1, 'dns': 1},
            'cache_hits': 0,
            'cache_misses': 0,
            'certificate_sha256': _h('cert-0'),
            'active_set': [],
            'obs_context_overhead_ns': 1000,
        }
        binding = {
            'pair_sha256': _h('pair'),
            'matrix_sha256': _h('matrix'),
            'freeze_sha256': freeze_sha,
            'calibration_sha256': _h('cal'),
            'run_id': 'run-0000000000000012',
            'generation': 2,
            'version': 1,
            'window': '2h',
            'candidate': 'B',
        }

        win = ls.BoundedSlotV2Window(
            spec, binding, rates, start_raw_ns=start_ns,
            baseline_slot=baseline, candidate_b_binary_sha256=b_bin_sha,
        )

        cum_totals = {r: dict(_counters()) for r in (*m.ROLES, 'edge303_front', 'edge303_worker')}
        prev_target = m.cumulative(spec, rates, 0)
        cum_rev = 1
        cum_rot = 0
        cum_hits = 0
        cum_misses = 0
        first_window = None

        for idx in range(1, 241):
            cur_target = m.cumulative(spec, rates, idx)
            delta_t = {k: cur_target[k] - prev_target[k] for k in cur_target}
            rows = _make_rows(delta_t, spec)
            http_keys = (*m.GROUPS['http'], *m.GROUPS['large'])
            tot_http = sum(rows[k]['requests'] for k in http_keys)
            tot_dns = sum(rows[k]['requests'] for k in m.GROUPS['dns'])
            tot_client_req = tot_http + tot_dns
            tot_delivered_bytes = sum(rows[k]['_delivered_bytes'] for k in rows if k not in m.GROUPS['events'])
            tot_dns_deliv = sum(rows[k]['_delivered_bytes'] for k in m.GROUPS['dns'])
            e303_keys = ('hot', 'cold', 'full', 'range')
            edge303_req = sum(rows[k]['requests'] for k in e303_keys)
            edge303_deliv = sum(rows[k]['_delivered_bytes'] for k in e303_keys)
            edge303_orig = sum(rows[k]['_origin_bytes'] for k in e303_keys)
            e304_keys = tuple(k for k in http_keys if k not in e303_keys)
            edge304_req = sum(rows[k]['requests'] for k in e304_keys)
            edge304_deliv = sum(rows[k]['_delivered_bytes'] for k in e304_keys)
            shield_req = rows['shield']['requests']
            shield_orig = rows['shield']['_origin_bytes']
            for row_item in rows.values():
                row_item.pop('_delivered_bytes', None)
                row_item.pop('_origin_bytes', None)
            tot_origin_req = rows['cold']['requests'] + (shield_req // 64)
            tot_origin_bytes = edge303_orig + shield_orig

            def snap_roles(ns, advance=False):
                if advance:
                    updates = {
                        'ctrl': (delta_t['revision'] + delta_t['rotation'], 0, 0),
                        'client': (tot_client_req, tot_delivered_bytes, 0),
                        'origin': (tot_origin_req, tot_origin_bytes, 0),
                        'dns': (tot_dns, tot_dns_deliv, 0),
                        'edge303': (edge303_req, edge303_deliv, edge303_orig),
                        'edge304': (edge304_req, edge304_deliv, 0),
                        'shield': (shield_req, 0, shield_orig),
                    }
                    for rname, (rq, dv, og) in updates.items():
                        cum_totals[rname]['requests'] += rq
                        cum_totals[rname]['responses'] += rq
                        cum_totals[rname]['correct'] += rq
                        cum_totals[rname]['delivered_bytes'] += dv
                        cum_totals[rname]['origin_bytes'] += og
                        cum_totals[rname]['cpu_us'] += 100
                    cum_totals['edge303_front']['cpu_us'] += 50
                    cum_totals['edge303_worker'] = dict(cum_totals['edge303'])
                return {r: _role_snap(ns, role=r, totals=dict(cum_totals[r])) for r in cum_totals}

            d_start = start_ns + (idx - 1) * ls.WINDOW_NS
            supp_l = d_start + 14_100_000_000
            supp_u = supp_l + 20_000_000
            prim_l = d_start + 29_100_000_000
            prim_u = prim_l + 20_000_000
            closed_ns = d_start + 30_200_000_000

            supp_roles = snap_roles(supp_l, advance=False)
            prim_roles = snap_roles(prim_l, advance=True)

            cum_rev += delta_t['revision']
            cum_rot += delta_t['rotation']
            cum_hits += delta_t['hot']
            cum_misses += delta_t['cold']

            ev_init = [{'event_id': f'ev-{idx}', 'start_ns': d_start + 100}]
            ev_comp = [{'event_id': f'ev-{idx - 1}', 'done_ns': d_start + 500, 'outcome': 'completed'}] if idx > 1 else []

            win_obj = {
                'index': idx,
                'supplementary': {'l_ns': supp_l, 'u_ns': supp_u, 'closed_ns': supp_u + 5_000_000, 'clock_probes': [_probe(r, supp_l) for r in m.ROLES], 'roles': supp_roles},
                'primary': {'l_ns': prim_l, 'u_ns': prim_u, 'closed_ns': closed_ns, 'clock_probes': [_probe(r, prim_l) for r in m.ROLES], 'roles': prim_roles},
                'obs_sessions': {r: _obs_session(r, start_ns - 1_000_000_000, prim_l, fd_peak=22, queue_peak=3)
                                 for r in ('ctrl', 'dns', 'edge303_front', 'edge303_worker')},
                'memory_peaks': {'edge303_front': _mem_fd('nozdormu-edge-front.service', start_ns - 500_000_000, 72 * 1024 * 1024),
                                 'edge303_worker': _mem_fd('nozdormu-edge.service', start_ns - 500_000_000, 75 * 1024 * 1024)},
                'events': {
                    'initiated': ev_init,
                    'completed': ev_comp,
                    'active_set': [f'ev-{idx}'],
                },
                'checks': {k: 0 for k in ls.CHECKS.split()},
                'certificate_sha256': _h(f'cert-{cum_rot}'),
                'revisions': {
                    'ctrl_edge': cum_rev, 'edge303': cum_rev, 'edge304': cum_rev,
                    'shield': cum_rev, 'ctrl_dns': cum_rev, 'dns': cum_rev,
                },
                'cache_hits': cum_hits,
                'cache_misses': cum_misses,
                'rows': rows,
                'forward_execution_proof': {
                    'pid': 4242, 'binary_sha256': b_bin_sha, 'holds_active_write_lock': True,
                    'delta_batches_applied': 1, 'snapshot_persisted': True,
                    'purge_watermarks_moved_count': 10, 'rev_range': [cum_rev - delta_t['revision'], cum_rev], 'outcome': 'ok',
                } if delta_t['revision'] > 0 else None,
            }
            if first_window is None:
                first_window = json.loads(json.dumps(win_obj))
            self.assertTrue(win.observe_window(win_obj), f'failed at idx={idx}: {win.stop}')
            prev_target = cur_target

        self.assertEqual(win.in_flight, 1)
        self.assertTrue(win.drain_tail({
            'completed': [{'event_id': 'ev-240', 'done_ns': start_ns + 240 * ls.WINDOW_NS + 50, 'outcome': 'completed'}],
            'active_set': [],
        }))
        res = win.result()
        self.assertEqual(res['collector'], 'bounded-slot-v2')
        self.assertEqual(res['status'], 'complete')
        self.assertEqual(res['valid'], 240)
        self.assertTrue(res['drained'])

        # Negatives: active_set conservation mismatch and slot width > 60 ms
        bad_win = ls.BoundedSlotV2Window(
            spec, binding, rates, start_raw_ns=start_ns,
            baseline_slot=baseline, candidate_b_binary_sha256=b_bin_sha,
        )
        bad_w1 = json.loads(json.dumps(first_window))
        bad_w1['events']['active_set'] = []
        self.assertFalse(bad_win.observe_window(bad_w1))
        self.assertEqual(bad_win.stop, 'active_set_conservation_mismatch')

        bad_win2 = ls.BoundedSlotV2Window(
            spec, binding, rates, start_raw_ns=start_ns,
            baseline_slot=baseline, candidate_b_binary_sha256=b_bin_sha,
        )
        bad_w2 = json.loads(json.dumps(first_window))
        bad_w2['primary']['u_ns'] = bad_w2['primary']['l_ns'] + 65_000_000
        self.assertFalse(bad_win2.observe_window(bad_w2))
        self.assertEqual(bad_win2.stop, 'slot_width')

    def test_watchdog_307_v2_clean_stop_and_orphan_free_eof_self_stop(self):
        p1 = sp.Popen(['bash', str(WATCHDOG_V2), '12', '5', '15'], stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.PIPE, text=True)
        p1.stdin.write('12 held 1\n')
        p1.stdin.flush()
        self.assertEqual(p1.stdout.readline().strip(), 'ack 12 held 1')
        wpid = int(p1.stderr.readline().split()[1])
        time.sleep(0.15)
        p1.stdin.write('12 stop\n')
        p1.stdin.flush()
        rc = p1.wait(timeout=5)
        err = p1.stderr.read()
        p1.stdin.close(); p1.stdout.close(); p1.stderr.close()
        self.assertEqual(rc, 0)
        self.assertIn('clean_stop', err)
        with self.assertRaises(ProcessLookupError):
            os.kill(wpid, 0)

        t0 = time.monotonic()
        p2 = sp.Popen(['bash', str(WATCHDOG_V2), '13', '5', '15'], stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.PIPE, text=True)
        p2.stdin.write('13 held 1\n')
        p2.stdin.flush()
        self.assertEqual(p2.stdout.readline().strip(), 'ack 13 held 1')
        wpid2 = int(p2.stderr.readline().split()[1])
        p2.stdin.close()
        rc2 = p2.wait(timeout=10)
        elapsed = time.monotonic() - t0
        err2 = p2.stderr.read()
        p2.stdout.close(); p2.stderr.close()
        self.assertEqual(rc2, 3)
        self.assertLess(elapsed, 5.0)
        self.assertIn('manager_eof', err2)
        with self.assertRaises(ProcessLookupError):
            os.kill(wpid2, 0)
