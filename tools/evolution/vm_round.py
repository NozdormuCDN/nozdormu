"""One registered, read-only E03 round. Inputs are reviewed HANDOFF registration fields."""
import argparse
from decimal import Decimal
import hashlib
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import select
import shlex
import subprocess as sp
import time

HOSTS = ('nozdormu-ctrl', 'nozdormu-dns', 'nozdormu-edge-1', 'nozdormu-edge-2',
         'nozdormu-shield', 'nozdormu-origin', 'nozdormu-client')
COORD = 'f7ba00db9951386228d7242121f70c81867031da5820134982442cb7af46af0d'
STATE = '/var/lib/nozdormu-evolution'
SSH = ['ssh', '-T', '-F', '/dev/null', '-oBatchMode=yes', '-oStrictHostKeyChecking=yes',
       '-oUpdateHostKeys=no', '-oClearAllForwardings=yes', '-oForwardAgent=no',
       '-oControlPath=none', '-oConnectTimeout=3', '-oServerAliveInterval=2', '-oServerAliveCountMax=2']


def require(ok, message):
    if not ok:
        raise ValueError(message)


def check_registration(c):
    require(set(c) == {'management', 'data', 'demo', 'api_ca', 'demo_ca', 'body_sha256',
                       'leaf_sha256'}, 'registration fields')
    require(len(c['management']) == 7 and len(c['data']) == 4, 'expected roles 301–307 / 301–304')
    ips = c['management'] + c['data']
    require(len(set(ips)) == 11 and all(str(ipaddress.IPv4Address(ip)) == ip for ip in ips), 'role addresses')
    require(re.fullmatch(r'[a-z0-9]+(?:[.-][a-z0-9]+)+', c['demo']), 'registered DNS name')
    for k in ('api_ca', 'demo_ca'):
        require(re.fullmatch(r'/(?:[\w.-]+/)*[\w.-]+\.crt', c[k]) and '..' not in Path(c[k]).parts, k)
    for k in ('body_sha256', 'leaf_sha256'):
        require(re.fullmatch('[a-f0-9]{64}', c[k]), k)


def remote(ip, script, *args, persistent=False):
    cmd = ['bash', '-euo', 'pipefail', '-c', script, 'round', *args]
    return SSH + ['root@' + ip, shlex.join(cmd if persistent else ['timeout', '7', *cmd])]


def output(cmd):
    return sp.run(cmd, check=True, capture_output=True, timeout=9, text=True).stdout.strip()


# Only aggregate conflict signals; no process arguments, session identities or configs.
ACTIVITY = '''
ssh_sessions=$(ss -Hnt state established '( sport = :22 )' | wc -l); [[ $ssh_sessions == "$1" ]]
names=$(ps -eo comm=)
while read -r name; do
    case $name in wrk|wrk2|h2load|h3bench|dnsperf|iperf3|polygraph-clien|polygraph-client|polygraph-serve|polygraph-server|trex) exit 3;; esac
done <<< "$names"
'''
EXCLUSIVE_QUIET = 'logins=$(who | wc -l); [[ $logins == "$1" ]]\n' + ACTIVITY
QUIET = 'logins=$(who | wc -l); [[ $logins == 0 ]]\n' + ACTIVITY
VERIFIED = f'''[[ $(hostname -s) == nozdormu-client ]]
cd {STATE} || exit 3
[[ $(stat -c %u:%a {STATE}) == "$EUID:700" && ! -L {STATE} ]]
[[ -f coordinator.sh && ! -L coordinator.sh && $(stat -c %u:%a:%h coordinator.sh) == "$EUID:600:1" ]]
[[ $(sha256sum coordinator.sh | cut -d' ' -f1) == {COORD} ]]
shopt -s dotglob nullglob; entries=(*)
[[ ${{#entries[@]}} == 2 && -f ledger && ! -L ledger ]]
units=$(systemctl list-units --no-legend --plain --state=active,activating 'nozdormu-evolution*')
[[ -z $units ]]
'''
SNAP = '''
[[ $(hostname -s) == "$2" ]]
date +%s.%N
awk -v cpu="$(nproc)" '$1>=cpu {exit 1}' /proc/loadavg
awk '/^MemAvailable:/ {ok=($2>262144)} END {exit !ok}' /proc/meminfo
[[ $(df -Pm / | awk 'END{print $4}') -gt 256 ]]
timedatectl show -p NTPSynchronized --value
unit() {
    systemctl is-active --quiet "$1"
    systemctl show -p InvocationID --value "$1" | grep -Ex '[a-f0-9]{32}'
    local pid; pid=$(systemctl show -p MainPID --value "$1"); [[ $pid -gt 1 ]]
    sha256sum "/proc/$pid/exe" | cut -d' ' -f1
}
health() { curl -q --noproxy '*' -fsS --max-time 2 "$@"; }
case $2 in
  nozdormu-ctrl) for s in nozdormu-ctrl postgresql@17-main pebble prometheus; do unit "$s"; done
    health --cacert "$4" "https://$3:8443/healthz";;
  nozdormu-dns) unit nozdormu-dns; health http://localhost:9153/healthz;;
  nozdormu-edge-*|nozdormu-shield) unit nozdormu-edge; health http://localhost:9100/healthz;;
  nozdormu-origin) unit nozdormu-test-origin; [[ $(systemctl is-active nginx || :) == inactive ]]
    [[ $(health -o /dev/null -w '%{http_code}' http://localhost:8080/healthz) == 200 ]];;
  nozdormu-client) for t in curl kdig; do sha256sum "$(command -v "$t")" | cut -d' ' -f1; done
    for t in nozctl wrk wrk2 h2load h3bench dnsperf; do command -v "$t" >/dev/null; done
    features=$(curl -q -V); [[ $features == *HTTP2* && $features == *HTTP3* ]];;
esac
'''
SNAP_303_FRONT_WORKER = '''
[[ $(hostname -s) == nozdormu-edge-1 ]]
date +%s.%N
awk -v cpu="$(nproc)" '$1>=cpu {exit 1}' /proc/loadavg
awk '/^MemAvailable:/ {ok=($2>262144)} END {exit !ok}' /proc/meminfo
[[ $(df -Pm / | awk 'END{print $4}') -gt 256 ]]
timedatectl show -p NTPSynchronized --value
unit_cg() {
    systemctl is-active --quiet "$1"
    systemctl show -p InvocationID --value "$1" | grep -Ex '[a-f0-9]{32}'
    local pid cg peak
    pid=$(systemctl show -p MainPID --value "$1"); [[ $pid -gt 1 ]]
    sha256sum "/proc/$pid/exe" | cut -d' ' -f1
    cg=$(systemctl show -p ControlGroup --value "$1")
    [[ -n $cg && -r "/sys/fs/cgroup${cg}/memory.peak" ]]
    peak=$(cat "/sys/fs/cgroup${cg}/memory.peak"); [[ $peak =~ ^[0-9]+$ && $peak -gt 0 ]]
    echo "$peak"
}
health() { curl -q --noproxy '*' -fsS --max-time 2 "$@"; }
unit_cg nozdormu-edge-front
active_worker=$(systemctl list-units --plain --no-legend --state=active 'nozdormu-edge-worker-gen*.service' 'nozdormu-edge.service' | awk 'NR==1{print $1}')
[[ -n $active_worker ]]
unit_cg "$active_worker"
health http://127.0.0.1:9101/healthz
health http://127.0.0.1:9100/healthz
if drain_json=$(curl -q --noproxy '*' -fsS --max-time 1 http://127.0.0.1:9102/healthz 2>/dev/null); then
    echo "$drain_json"
else
    echo '{"draining":"absent"}'
fi
'''
# The registered object is exactly 69 bytes. Read that many before parsing curl's
# separate write-out record. Only hashes and negotiated metadata leave the client.
HTTP = '''
curl -q --noproxy '*' --proto '=https' --max-time 4 --max-filesize 69 "$1" --cacert "$2" \\
  --resolve "$3:443:$4" -fsS -w '%{http_code} %{http_version} %{ssl_verify_result} %{size_download} %{remote_ip}\\n%{certs}' \\
  "https://$3/static/hello.txt" | {
    head -c 69 | sha256sum | cut -d' ' -f1
    IFS= read -r meta; echo "$meta"
    awk '/-----BEGIN CERTIFICATE-----/{on=1; sub(/^.*-----BEGIN/,"-----BEGIN")} on&&!done{print} /-----END CERTIFICATE-----/{done=1}' |
      openssl x509 -outform DER | sha256sum | cut -d' ' -f1
  }
'''
DNS = '''
kdig +retry=0 +timeout=2 +ignore "$1" +dnssec +norecurse "@$2" "$3" A
'''


ORIGIN_COUNT = """
[[ $(hostname -s) == nozdormu-origin ]]
curl -q --noproxy '*' -fsS --max-time 2 http://127.0.0.1:8080/origin-stats |
    python3 -I -B -c 'import json,sys; print(json.load(sys.stdin)["total_requests"])'
"""


def check_dns(text, name, ips, server, transport):
    require(re.search(r'^;; ->>HEADER<<-.*status: NOERROR[;,]', text, re.M), 'DNS status')
    flags = re.search(r'^;; Flags: ([^;]*);', text, re.M)
    require(flags and 'aa' in flags[1].split() and 'tc' not in flags[1].split(), 'DNS authority/truncation')
    require(re.search(r'^;; From ' + re.escape(server) + r'@53\(' + transport + r'\)', text, re.M),
            'DNS server/transport')
    require(text.count(';; ANSWER SECTION:\n') == 1, 'DNS answer section')
    answer = text.split(';; ANSWER SECTION:\n', 1)[1].split('\n\n', 1)[0]
    rows = [line.split() for line in answer.splitlines()]
    require(len(rows) == 2 and all(len(r) >= 5 and r[0] == name+'.' and r[2] == 'IN' for r in rows)
            and sum(r[3] == 'A' and r[4] in ips for r in rows) == 1
            and sum(r[3:5] == ['RRSIG', 'A'] for r in rows) == 1, 'DNS answer')


def check_front_worker_303(front_health, worker_health, front_cgroup_peak, worker_cgroup_peak,
                           *, expected_rev, draining_health=None, expected_front_sha256=None):
    """Validate 303 F + Worker split unit health and cgroup memory.peak observations."""
    require(isinstance(front_health, dict) and front_health.get('status') == 'ok'
            and front_health.get('role') == 'front', 'front health/role')
    require(isinstance(worker_health, dict) and worker_health.get('status') == 'ok'
            and worker_health.get('role') == 'worker', 'worker health/role')
    require(worker_health.get('connected') is True and worker_health.get('applied_rev') == expected_rev,
            'worker revision/connection')
    require(not worker_health.get('draining_readonly', False) and not worker_health.get('oversize_isolated', False),
            'worker isolated or draining')
    require(type(front_cgroup_peak) is int and front_cgroup_peak > 0, 'front cgroup memory.peak')
    require(type(worker_cgroup_peak) is int and worker_cgroup_peak > 0, 'worker cgroup memory.peak')
    if draining_health is not None and draining_health != {'draining': 'absent'}:
        require(isinstance(draining_health, dict) and draining_health.get('role') == 'worker'
                and draining_health.get('draining_readonly') is True, 'draining worker state')
    if expected_front_sha256 is not None:
        require(re.fullmatch('[0-9a-f]{64}', expected_front_sha256) is not None, 'front sha256')
    return dict(front_role='front', worker_role='worker', applied_rev=expected_rev,
                front_cgroup_peak=front_cgroup_peak, worker_cgroup_peak=worker_cgroup_peak)


def snapshot(rows, i, rev, before, after, *, front_worker=False):
    raw_clock = rows.pop(0)
    try:
        clock = float(raw_clock)
    except ValueError:
        raise ValueError('clock observation window: invalid_timestamp') from None
    if not (math.isfinite(clock) and math.isfinite(before) and math.isfinite(after)):
        raise ValueError('clock observation window: invalid_timestamp')
    if before > after:
        raise ValueError('clock observation window: probe_clock_regression')
    if clock - after < -2 or clock - before > 2:
        if after - before > 2 and before <= clock <= after:
            raise ValueError('clock observation window: probe_rtt_exceeded')
        raise ValueError('clock observation window: clock_drift')
    require(rows[0] in ('yes', 'no'), 'time synchronization flag')
    if i == 2 and front_worker:
        # 2 units (front + worker): each emits (inv32, sha64, cgroup_peak_int), then 3 JSON lines.
        require(len(rows) == 10, 'missing front+worker service/health fields')
        front_inv, front_sha, front_peak_s = rows[1], rows[2], rows[3]
        worker_inv, worker_sha, worker_peak_s = rows[4], rows[5], rows[6]
        for inv, sha_val in ((front_inv, front_sha), (worker_inv, worker_sha)):
            require(re.fullmatch('[0-9a-f]{32}', inv) is not None, 'missing service/tool identity')
            require(re.fullmatch('[0-9a-f]{64}', sha_val) is not None, 'missing service/tool identity')
        require(re.fullmatch('[1-9][0-9]*', front_peak_s) and re.fullmatch('[1-9][0-9]*', worker_peak_s),
                'cgroup memory.peak')
        front_h = json.loads(rows[7])
        worker_h = json.loads(rows[8])
        drain_h = json.loads(rows[9])
        check_front_worker_303(front_h, worker_h, int(front_peak_s), int(worker_peak_s),
                               expected_rev=rev, draining_health=drain_h)
        rows[1:] = [front_inv, front_sha, worker_inv, worker_sha, rev,
                    worker_h.get('lease_epoch', 0), worker_h.get('worker_incarnation', 0)]
        return rev
    fields = rows[1:-1] if i < 5 else rows[1:]
    sizes = (64, 64) if i == 6 else (32, 64) * (4 if i == 0 else 1)
    require(len(fields) == len(sizes) and all(re.fullmatch('[0-9a-f]{'+str(n)+'}', x)
            for x, n in zip(fields, sizes)), 'missing service/tool identity')
    if i < 5:
        data = json.loads(rows.pop())
        require(data['status'] == 'ok', 'unhealthy role')
        if i < 2:
            current = data['revision']; require(type(current) is int and current >= 0, 'revision')
            rows.append(current)
            if i == 0:
                rev = current
            else:
                require(data['zones_count'] > 0 and all(data['protocols'].get(t) is True for t in
                        ('udp', 'tcp', 'dot', 'doh')), 'DNS health')
                rows.append(data['zones_count'])
        else:
            require(data['connected'] is True and data['applied_rev'] == rev, 'Edge revision/connection')
            rows.append(rev)
    return rev


def acknowledged(stream, expected, timeout=6):
    # A partial line is not a heartbeat. readline() after select could block
    # indefinitely on a live SSH connection with a stalled coordinator.
    deadline = time.monotonic() + timeout
    buf = b''
    while len(buf) < len(expected):
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([stream], [], [], remaining)[0]:
            return False
        data = os.read(stream.fileno(), 128)
        if not data:
            return False
        buf += data
        if not expected.startswith(buf):
            return False
    return buf == expected


def observe_clock(read, record, role, scan, previous=None, *, max_offset_ms=20, max_rtt_ms=None):
    """Capture a bounded, typed clock result with fine-grained failure attribution."""
    context = dict(role=role, scan=scan, sample=1 if previous is None else 2)

    def reject(reason, **values):
        record('clock_rejected', **context, reason=reason, **values)
        raise ValueError(reason) from None

    t_send_ns = time.monotonic_ns()
    try:
        result = read()
    except sp.TimeoutExpired:
        reject('transport_timeout')
    except sp.CalledProcessError as exc:
        reject('transport_exit', exit=exc.returncode)
    except (OSError, UnicodeError):
        reject('transport_io')
    t_recv_ns = time.monotonic_ns()

    if isinstance(result, tuple):
        if len(result) != 3:
            reject('probe_result_shape', count=len(result))
        raw, probe_before_ns, probe_after_ns = result
    else:
        raw, probe_before_ns, probe_after_ns = result, t_send_ns, t_recv_ns

    if not isinstance(raw, str):
        reject('probe_result_type')
    if (type(probe_before_ns) is not int or type(probe_after_ns) is not int
            or probe_before_ns < 0 or probe_after_ns < 0):
        reject('probe_timestamp_invalid')
    if probe_before_ns > probe_after_ns:
        reject('probe_clock_regression')
    rtt_ms = (probe_after_ns - probe_before_ns) / 1_000_000
    if max_rtt_ms is not None and rtt_ms > max_rtt_ms:
        reject('probe_rtt_exceeded', rtt_ms=round(rtt_ms, 6), max_rtt_ms=max_rtt_ms)

    parts = raw.split()
    if len(parts) != 7:
        reject('field_count', count=len(parts))
    instance, ref, now, offset, stratum, poll, reach = parts
    if not re.fullmatch('[0-9a-f]{32}', instance):
        reject('instance')
    if not all(re.fullmatch('[0-9]{1,11}', value) for value in (ref, now)):
        reject('epoch')
    if not re.fullmatch(r'-?[0-9]{1,10}\.[0-9]{1,12}', offset):
        reject('offset_format')
    if not re.fullmatch('[0-9]{1,2}', poll) or int(poll) > 10:
        reject('poll')
    if not re.fullmatch('[0-9]{1,2}', stratum) or not 1 <= int(stratum) <= 14:
        reject('stratum')
    if not re.fullmatch('[0-7]{1,3}', reach) or not 1 <= int(reach, 8) <= 255:
        reject('reach')
    period = 2 ** int(poll)
    age = int(now) - int(ref)
    if age < 0:
        reject('future_reference', age_s=age)
    if age > 3 * period + 5:
        reject('stale_reference', age_s=age, poll_s=period)
    ms = Decimal(offset) * 1000
    if abs(ms) > max_offset_ms:
        reject('offset', system_ms=float(ms))
    if previous is not None:
        prior_instance, first = previous
        if instance != prior_instance:
            reject('instance_changed')
        if int(ref) <= first['ref_epoch']:
            reject('reference_not_advanced', delta_s=int(ref) - first['ref_epoch'])
    clock = dict(vm_epoch=int(now), ref_epoch=int(ref), system_ms=round(float(ms), 6),
                 source_stratum=int(stratum), reach_oct=reach, poll_s=period)
    record('clock', **context, invocation=instance, **clock)
    return instance, clock


def verify_direct_child_wait(wait_receipt, *, registration_sha256, earliest_ns, last_ack_ns, wait_elapsed_ns):
    """Verify a direct-child-wait exit receipt recorded after the final coordinator ACK."""
    require(re.fullmatch('[0-9a-f]{64}', registration_sha256 or ''), 'missing or invalid direct child registration pin')
    require(isinstance(wait_receipt, dict)
            and set(wait_receipt) == {'source', 'registration_sha256', 'ack_ns', 'reaped_ns', 'exit_code'},
            'missing or invalid direct child wait receipt')
    ack_ns = wait_receipt['ack_ns']
    reaped_ns = wait_receipt['reaped_ns']
    exit_code = wait_receipt['exit_code']
    require(wait_receipt['source'] == 'direct-child-wait'
            and wait_receipt['registration_sha256'] == registration_sha256
            and type(exit_code) is int and exit_code == 0
            and type(earliest_ns) is int and type(ack_ns) is int and type(reaped_ns) is int
            and type(last_ack_ns) is int and type(wait_elapsed_ns) is int
            and earliest_ns <= ack_ns < reaped_ns
            and last_ack_ns < wait_elapsed_ns,
            'missing or invalid direct child wait after ACK')
    return dict(wait_receipt)


def reap_direct_child(proc, *, registration_sha256, earliest_ns, ack_ns, timeout=6):
    """Wait directly on the spawned child process and verify its direct-child-wait exit receipt."""
    rc = proc.wait(timeout=timeout)
    reaped_ns = time.monotonic_ns()
    wait_receipt = dict(source='direct-child-wait', registration_sha256=registration_sha256,
                        ack_ns=ack_ns, reaped_ns=reaped_ns, exit_code=rc)
    verify_direct_child_wait(wait_receipt, registration_sha256=registration_sha256,
                             earliest_ns=earliest_ns, last_ack_ns=ack_ns, wait_elapsed_ns=reaped_ns)
    return wait_receipt


def verify_wait_projection(data, run, generation, stable, transcript, before):
    """Verify a direct-child exit and ordered, redacted ledger suffix projection."""
    require(type(generation) is int and 0 < generation < 10**15, 'generation')
    require(re.fullmatch(r'[A-Za-z0-9_-]{1,64}', run) and run != 'init', 'run')
    require(all(re.fullmatch('[0-9a-f]{64}', value) for value in (stable, before)), 'pin')
    require(isinstance(data, bytes) and data.endswith(b'\n') and b'\r' not in data, 'framing')
    rows = data[:-1].decode('ascii').split('\n')
    end = rows.pop().split(' ')
    require(len(end) == 8 and end[:6] == ['waited', str(generation), run, '0', str(len(rows)), before]
            and re.fullmatch('[0-9a-f]{64}', end[6]) and end[6] != before, 'exit or ledger binding')
    require(len(rows) == len(transcript) >= 4, 'incomplete transcript')
    phase, digest = 'held', '-'
    previous, gap, scans = None, 0, 0
    for n, (row, (request, ack)) in enumerate(zip(rows, transcript, strict=True), 1):
        require(phase != 'released', 'trailing protocol data')
        if n == 1:
            require(request == 'claim', 'missing claim')
        elif request != f'{generation} tick':
            action = 'baseline' if not scans else 'recheck'
            require(request == f'{generation} {action} {stable} 0', 'unexpected request')
            digest = stable
            phase = ('held', 'checked', 'released')[scans]
            scans += 1
        require(ack == f'{generation} {phase}', 'acknowledgement')
        parts = row.split(' ')
        require(len(parts) == 7 and parts[:5] == ['row', str(n), str(generation), run, phase]
                and re.fullmatch('[1-9][0-9]{0,9}', parts[5]) and parts[6] == digest, 'ledger row')
        epoch = int(parts[5])
        if previous is not None:
            require(0 <= epoch - previous < 30, 'ledger timing')
            gap = max(gap, epoch - previous)
        previous = epoch
    require(scans == 3 and phase == 'released', 'incomplete rechecks')
    require(hashlib.sha256(('\n'.join(rows) + '\n').encode('ascii')).hexdigest() == end[7], 'projection digest')
    return dict(run=run, generation=generation, rows=len(rows), max_gap_seconds=gap,
                ledger_before_sha256=before, ledger_after_sha256=end[6], projection_sha256=end[7],
                wait_exit=int(end[3]), release_accepted=False, status='consistent_terminal_receipt_only')


def run(c, *, exclusive_logins=False, origin_counts=False, front_worker=False):
    check_registration(c)
    require(hashlib.sha256(Path(__file__).with_name('coordinator.sh').read_bytes()).hexdigest() == COORD,
            'local coordinator digest')
    for ip in c['management']:
        require(sp.run(['ssh-keygen', '-F', ip], stdout=sp.DEVNULL).returncode == 0, 'missing existing host trust')
    client = c['management'][-1]
    quiet = EXCLUSIVE_QUIET if exclusive_logins else QUIET
    inventory = VERIFIED + quiet
    status = remote(client, inventory + 'bash coordinator.sh status', '1')
    old = output(status).split(); require(len(old) == 6 and old[3] == 'released', 'not released')
    g = str(int(old[0])+1); run_id = time.strftime('e03-%Y%m%dT%H%M%SZ', time.gmtime())
    reg_pin = hashlib.sha256(json.dumps(c, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    chan = sp.Popen(remote(client, inventory + 'exec bash coordinator.sh claim "$2"', '1', run_id, persistent=True),
                    stdin=sp.PIPE, stdout=sp.PIPE, text=True, bufsize=1)
    earliest_ns = time.monotonic_ns()
    last_ack_ns = earliest_ns

    def ack(expected, cmd=None):
        nonlocal last_ack_ns
        if cmd:
            print(g, cmd, file=chan.stdin, flush=True)
        require(acknowledged(chan.stdout, f'{g} {expected}\n'.encode()),
                'missing coordinator acknowledgement: '+expected)
        last_ack_ns = time.monotonic_ns()

    try:
        ack('held'); phase = 'held'
        def act(i, script, *args):
            ack(phase, 'tick')
            return output(remote(c['management'][i], script, *args))

        def total_requests():
            value = act(5, quiet + ORIGIN_COUNT, '1')
            require(re.fullmatch('[0-9]+', value), 'origin counter')
            return int(value)

        for n in range(3):
            stable = []; rev = None
            for i, host in enumerate(HOSTS):
                snap_script = SNAP_303_FRONT_WORKER if (i == 2 and front_worker) else SNAP
                cmd = remote(c['management'][i], (inventory if i == 6 else quiet) + snap_script,
                             '2' if i == 6 else '1', host, c['data'][0], c['api_ca'])
                ack(phase, 'tick')
                before = time.time()
                rows = output(cmd).splitlines()
                after = time.time()
                require(len(rows) >= 2 and rows[1] in ('yes', 'no'), 'missing clock fields')
                clock = float(rows[0])
                print(f'round={n} vm={301+i} clock=[{clock-after:.4f},{clock-before:.4f}] '
                      f'ntp={rows[1]}', flush=True)
                rev = snapshot(rows, i, rev, before, after, front_worker=front_worker); stable.append(rows)
            digest = hashlib.sha256(json.dumps(stable, separators=(',', ':')).encode()).hexdigest()
            print(f'round={n} revision={rev} dns_revision={stable[1][-2]} zones={stable[1][-1]}', flush=True)
            if n:
                require(digest == baseline, 'seven-role recheck changed')
            else:
                baseline = digest
            for transport in (('UDP', 'TCP') if not n else ('UDP',)):
                time.sleep(1)
                answer = act(6, DNS, '+notcp' if transport == 'UDP' else '+tcp', c['data'][1], c['demo'])
                check_dns(answer, c['demo'], c['data'][2:], c['data'][1], transport)
                print(f'pass round={n} dns={transport} aa A=1 RRSIG(A)=1', flush=True)
            if origin_counts and n:
                start = total_requests()
            for i, edge in enumerate(c['data'][2:], 303):
                for proto, flag in ((('1.1', '--http1.1'), ('2', '--http2'), ('3', '--http3-only')) if not n
                                    else (('2', '--http2'),)):
                    time.sleep(1)
                    rows = act(6, HTTP, flag, c['demo_ca'], c['demo'], edge).splitlines()
                    require(rows == [c['body_sha256'], f'200 {proto} 0 69 {edge}', c['leaf_sha256']], 'HTTPS mismatch')
                    print(f'pass round={n} edge={i} H{proto} 200 TLS=0 bytes=69 body/leaf=matched', flush=True)
            if origin_counts and n:
                end = total_requests()
                require(end >= start, 'origin counter decreased')
                print(f'round={n} origin total_requests={start}->{end} delta={end-start}', flush=True)
            # Check the client inventory again after the last business action.
            act(6, inventory, '2')
            phase = ('held', 'checked', 'released')[n]
            ack(phase, ('recheck' if n else 'baseline') + ' '+digest+' 0')
            print(g, run_id, phase, digest, flush=True)
        wait_receipt = reap_direct_child(chan, registration_sha256=reg_pin,
                                         earliest_ns=earliest_ns, ack_ns=last_ack_ns, timeout=6)
        print('wait:', wait_receipt['source'], f"exit={wait_receipt['exit_code']}",
              f"reg={wait_receipt['registration_sha256'][:12]}", flush=True)
    finally:
        chan.stdin.close()
        try:
            chan.wait(timeout=6)
        except sp.TimeoutExpired:
            chan.kill(); chan.wait()
        chan.stdout.close()
    final = output(status).split()
    require(len(final) == 6 and final[:2] == [g, run_id] and final[3] == 'released' and final[5] == baseline,
            'final status not verified')
    print('status:', ' '.join(final))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('registration', type=Path)
    parser.add_argument('--exclusive-logins', action='store_true',
                        help='explicit exclusive window; require who count to equal the expected SSH count')
    parser.add_argument('--origin-counts', action='store_true',
                        help='read origin total_requests before and after each H2 recheck pair')
    args = parser.parse_args()
    try:
        run(json.loads(args.registration.read_text()), exclusive_logins=args.exclusive_logins,
            origin_counts=args.origin_counts)
    except (ValueError, OSError, KeyError, sp.SubprocessError) as err:
        # Do not print remote stdout/stderr, server data or registration material.
        raise SystemExit('stopped: '+(str(err) if type(err) is ValueError else type(err).__name__)) from None
