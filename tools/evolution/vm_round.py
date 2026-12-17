"""One registered, read-only E03 round. Inputs are reviewed HANDOFF registration fields."""
import argparse
import hashlib
import ipaddress
import json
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


def snapshot(rows, i, rev, before, after):
    clock = float(rows.pop(0))
    require(before <= after and clock-after >= -2 and clock-before <= 2, 'clock observation window')
    require(rows[0] in ('yes', 'no'), 'time synchronization flag')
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


def run(c, *, exclusive_logins=False, origin_counts=False):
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
    chan = sp.Popen(remote(client, inventory + 'exec bash coordinator.sh claim "$2"', '1', run_id, persistent=True),
                    stdin=sp.PIPE, stdout=sp.PIPE, text=True, bufsize=1)

    def ack(expected, cmd=None):
        if cmd:
            print(g, cmd, file=chan.stdin, flush=True)
        require(acknowledged(chan.stdout, f'{g} {expected}\n'.encode()),
                'missing coordinator acknowledgement: '+expected)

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
                cmd = remote(c['management'][i], (inventory if i == 6 else quiet) + SNAP,
                             '2' if i == 6 else '1', host, c['data'][0], c['api_ca'])
                ack(phase, 'tick')
                before = time.time()
                rows = output(cmd).splitlines()
                after = time.time()
                require(len(rows) >= 2 and rows[1] in ('yes', 'no'), 'missing clock fields')
                clock = float(rows[0])
                print(f'round={n} vm={301+i} clock=[{clock-after:.4f},{clock-before:.4f}] '
                      f'ntp={rows[1]}', flush=True)
                rev = snapshot(rows, i, rev, before, after); stable.append(rows)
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
        require(chan.wait(timeout=6) == 0, 'coordinator exit')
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
