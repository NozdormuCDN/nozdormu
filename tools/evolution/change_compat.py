"""Offline G4.2 evidence preparation. Never certifies a candidate or opens a store."""
import re

from change_journal import run_id
from collect import count, digest, fields, require

DIRECTIONS = ('new_reads_old', 'old_reads_new', 'mixed')
STORE = 'schema rows events leases resubscribe notifications migrate reopen write_after_restore backup_reread'
AGENT = 'protocol empty_batch incremental full_sync commit apply persist offline_boot visibility interrupted_save'
CHECKS = {
    'redb': STORE,
    'postgres': STORE,
    'hub': 'protocol empty_batch incremental full_sync commit',
    'edge_agent': AGENT + ' multi_table',
    'dns_agent': AGENT + ' apply_before_save',
    'encrypted_snapshot': 'persist offline_boot interrupted_save key_mismatch',
    'certificate': 'root account reference chain old_connection new_handshake',
    'cache': 'l1_rebuild l2_checkpoint range_digest invalidation cold_origin hot_origin format_read',
    'configuration': 'isolated_writers config_read config_write policy',
}
ZERO = 'lost_acknowledged wrong_body revision_regression duplicate_effect residue'


def prepare(run, pair_sha256, *, outage_budget_ms, recovery_budget_ms):
    require(isinstance(pair_sha256, str) and re.fullmatch('[0-9a-f]{64}', pair_sha256))
    return dict(version=1, mode='fixture', run=run_id(run), pair_sha256=pair_sha256,
                outage_budget_ms=count(outage_budget_ms), recovery_budget_ms=count(recovery_budget_ms),
                cells=[dict(component=c, direction=d, checks=checks.split())
                       for c, checks in CHECKS.items() for d in DIRECTIONS])


def evaluate(plan, rows):
    """Check sanitized observations against the pre-registered matrix, including missing cells."""
    fields(plan, 'version mode run pair_sha256 outage_budget_ms recovery_budget_ms cells')
    expected = prepare(plan['run'], plan['pair_sha256'], outage_budget_ms=plan['outage_budget_ms'],
                       recovery_budget_ms=plan['recovery_budget_ms'])
    require(digest(plan) == digest(expected) and type(rows) is list)
    binding = digest(plan)
    seen = {}
    for row in rows:
        fields(row, 'plan_sha256 component direction checks counts protection timeline')
        require(row['plan_sha256'] == binding)
        component, direction = row['component'], row['direction']
        require(isinstance(component, str) and component in CHECKS and direction in DIRECTIONS)
        key = component, direction
        require(key not in seen)
        fields(row['checks'], CHECKS[component])
        fields(row['counts'], ZERO)
        fields(row['timeline'], 'last_ack_ms stop_ms unavailable_ms restore_start_ms visible_ms')
        require(row['protection'] in ('write_barrier', 'replay_all', 'unproven'))
        for value in row['checks'].values():
            require(type(value) is bool)
        for value in row['counts'].values():
            count(value)
        t = row['timeline']
        for value in t.values():
            count(value)
        require(t['last_ack_ms'] <= t['stop_ms'] <= t['restore_start_ms'] <= t['visible_ms']
                and t['unavailable_ms'] <= t['visible_ms'])
        outage = t['visible_ms'] - t['unavailable_ms']
        recovery = t['visible_ms'] - t['restore_start_ms']
        reasons = [name for name in CHECKS[component].split() if not row['checks'][name]]
        reasons.extend(name for name in ZERO.split() if row['counts'][name])
        if row['protection'] == 'unproven':
            reasons.append('unproven')
        if outage > plan['outage_budget_ms']:
            reasons.append('outage_budget_ms')
        if recovery > plan['recovery_budget_ms']:
            reasons.append('recovery_budget_ms')
        seen[key] = dict(reasons=reasons, evidence_sha256=digest(row), outage_ms=outage,
                         recovery_ms=recovery)
    cells = [dict(component=c, direction=d, **seen.get((c, d), dict(reasons=['missing'])))
             for c in CHECKS for d in DIRECTIONS]
    return dict(mode='fixture', release_lock=False, plan_sha256=binding, cells=cells,
                observed=len(seen), required=len(cells),
                status='blocked' if any(c['reasons'] for c in cells) else 'fixture_complete')
