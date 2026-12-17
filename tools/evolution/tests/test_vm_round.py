"""No SSH: drive the real local coordinator with synthetic role and business replies."""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import socket
import subprocess as sp
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import vm_round as vm


def dns_answer(name, edge, server, proto):
    return (f';; ->>HEADER<<- opcode: QUERY; status: NOERROR; id: 1\n'
            f';; Flags: qr aa; QUERY: 1; ANSWER: 2\n\n;; ANSWER SECTION:\n'
            f'{name}. 30 IN A {edge}\n{name}. 30 IN RRSIG A 13 ...\n\n'
            f';; From {server}@53({proto}) in 1 ms')


class VmRoundTest(unittest.TestCase):
    def setUp(self):
        self.c = {'management': [f'192.0.2.{i}' for i in range(1, 8)],
                  'data': [f'198.51.100.{i}' for i in range(1, 5)], 'demo': 'demo.invalid',
                  'api_ca': '/mock/api.crt', 'demo_ca': '/mock/demo.crt',
                  'body_sha256': 'b'*64, 'leaf_sha256': 'c'*64}
        folder = tempfile.TemporaryDirectory(); self.addCleanup(folder.cleanup)
        self.script = Path(folder.name) / 'coordinator.sh'
        self.script.write_text(Path(vm.__file__).with_name('coordinator.sh').read_text().replace(
            vm.STATE, folder.name).replace('nozdormu-client', socket.gethostname().split('.')[0]))
        sp.run(['bash', self.script, 'init'], check=True)
        self.observed = []
        self.fail = None
        self.counts = []

    def remote(self, ip, script, *args, persistent=False):
        i = self.c['management'].index(ip)
        self.assertEqual(persistent, 'exec bash coordinator.sh claim' in script)
        if 'coordinator.sh status' in script:
            self.assertEqual(i, 6)
            if self.fail == 'occupied':
                return ['false']
            return ['bash', self.script, 'status']
        if 'exec bash coordinator.sh claim' in script:
            self.assertEqual(i, 6)
            return ['bash', self.script, 'claim', args[1]]
        self.observed.append(i)
        if script.endswith(vm.SNAP):
            self.assertEqual(args[1], vm.HOSTS[i]); self.assertEqual(args[0], '2' if i == 6 else '1')
            if self.fail == 'loss' and i == 0:
                # Closing the claim process is separately covered in test_coordinator.
                return ['false']
            hashes = ['a'*32, 'b'*64] * (4 if i == 0 else 1) if i < 6 else ['a'*64]*2
            if self.fail == 'drift' and self.observed.count(5) == 2 and i == 5:
                hashes[1] = 'f'*64
            rows = [str(time.time()), 'no', *hashes]
            if i < 5:
                rows.append(json.dumps(dict(status='ok', revision=1, zones_count=1,
                      protocols=dict.fromkeys(('udp','tcp','dot','doh'), True), applied_rev=1, connected=True)))
            return ['printf', '%s\n', *rows]
        if script in (vm.QUIET + vm.ORIGIN_COUNT, vm.EXCLUSIVE_QUIET + vm.ORIGIN_COUNT):
            self.assertEqual(i, 5)
            return ['printf', '%s', str(self.counts.pop(0))]
        self.assertEqual(i, 6)
        if script in (vm.VERIFIED + vm.QUIET, vm.VERIFIED + vm.EXCLUSIVE_QUIET):
            self.assertEqual(args, ('2',)); return ['true']
        if script == vm.DNS:
            flag, server, name = args
            return ['printf', '%s', dns_answer(name, self.c['data'][2], server,
                                              'UDP' if flag == '+notcp' else 'TCP')]
        self.assertEqual(script, vm.HTTP)
        proto = {'--http1.1':'1.1', '--http2':'2', '--http3-only':'3'}[args[0]]
        if self.fail == 'fallback' and proto == '3':
            proto = '2'
        return ['printf', '%s\n', self.c['body_sha256'], f'200 {proto} 0 69 {args[-1]}', self.c['leaf_sha256']]

    def execute(self, **opts):
        real = sp.run
        def dispatch(cmd, **kwargs):
            if cmd[0] == 'ssh-keygen':
                return sp.CompletedProcess(cmd, 0)
            self.assertNotIn('ssh', cmd); return real(cmd, **kwargs)
        with patch.object(vm, 'remote', self.remote), patch.object(vm.sp, 'run', dispatch), \
             patch.object(vm.time, 'sleep') as sleep, contextlib.redirect_stdout(io.StringIO()) as log:
            vm.run(self.c, **opts)
        self.assertEqual(sum(call.args == (1,) for call in sleep.call_args_list), 14)
        return log.getvalue()

    def test_baseline_two_fresh_rechecks_then_verified_release(self):
        log = self.execute()
        self.assertEqual(self.observed.count(0), 3)
        self.assertEqual(self.observed.count(5), 3)
        self.assertEqual(log.count('edge=303'), 5); self.assertEqual(log.count('edge=304'), 5)
        self.assertEqual(log.count('dns=UDP'), 3); self.assertEqual(log.count('dns=TCP'), 1)
        self.assertRegex(log, r'status: 1 .* released ')

    def test_exclusive_logins_preserve_process_and_session_checks(self):
        fake = '''who() { seq "$terminals"; }
        ss() { seq "$sessions"; }
        ps() { echo "$name"; }
        sessions=$2; name=$3; terminals=$4
        '''
        for expected, ttys, ssh, name, allow, ok in [
                (1, 1, 1, 'bash', False, False), (1, 1, 1, 'bash', True, True),
                (2, 2, 2, 'bash', True, True), (2, 1, 2, 'bash', True, False),
                (1, 2, 1, 'bash', True, False), (1, 1, 2, 'bash', True, False),
                (1, 1, 1, 'wrk2', True, False), (1, 1, 1, 'polygraph-clien', True, False)]:
            script = fake + (vm.EXCLUSIVE_QUIET if allow else vm.QUIET)
            with self.subTest(ttys=ttys, ssh=ssh, name=name, allow=allow):
                result = sp.run(['bash', '-euo', 'pipefail', '-c', script, 'check', str(expected),
                                 str(ssh), name, str(ttys)])
                self.assertEqual(result.returncode == 0, ok)

    def test_recheck_origin_counts_bracket_both_pairs(self):
        self.counts = [41, 41, 42, 43]
        log = self.execute(exclusive_logins=True, origin_counts=True)
        self.assertIn('total_requests=41->41 delta=0', log)
        self.assertIn('total_requests=42->43 delta=1', log)
        self.assertEqual(self.counts, [])
        self.assertRegex(log, r'status: 1 .* released ')

    def test_origin_counter_decrease_is_not_a_hit(self):
        self.counts = [41, 0]
        with self.assertRaisesRegex(ValueError, 'counter decreased'):
            self.execute(origin_counts=True)
        self.assertIsolated()

    def test_occupied_refuses_to_claim_or_probe(self):
        self.fail = 'occupied'
        with self.assertRaises(sp.CalledProcessError):
            self.execute()
        self.assertEqual(self.observed, [])
        self.assertIn('0 init 0 released', (self.script.parent/'ledger').read_text())

    def test_first_failed_action_isolates_and_stops(self):
        self.fail = 'loss'
        with self.assertRaises(sp.CalledProcessError):
            self.execute()
        self.assertEqual(self.observed, [0]); self.assertIsolated()

    def test_fallback_and_drift_fail_closed(self):
        self.fail = 'fallback'
        with self.assertRaisesRegex(ValueError, 'HTTPS mismatch'):
            self.execute()
        self.assertIsolated()

    def test_second_snapshot_cannot_copy_the_first(self):
        self.fail = 'drift'
        with self.assertRaisesRegex(ValueError, 'recheck changed'):
            self.execute()
        self.assertIsolated()

    def assertIsolated(self):
        self.assertIn(' isolated ', (self.script.parent/'ledger').read_text().splitlines()[-1])

    def test_dns_rejects_wrong_server_transport_authority_or_answer(self):
        addr, name = self.c['data'], self.c['demo']
        text = dns_answer(name, addr[2], addr[1], 'UDP')
        for old, new in [('(UDP)','(TCP)'), (addr[1]+'@53','wrong@53'), ('qr aa','qr'),
                         ('qr aa','qr aa tc'), ('NOERROR','REFUSED'), (addr[2],addr[0]),
                         ('RRSIG A','RRSIG AAAA'), ('ANSWER SECTION','QUESTION SECTION')]:
            with self.subTest(old=old), self.assertRaises(ValueError):
                vm.check_dns(text.replace(old, new), name, addr[2:], addr[1], 'UDP')

    def test_curl_record_separates_binary_body_and_first_certificate(self):
        fake = r'''curl() {
            [[ $1 == -q && "$*" == *"--proto =https"* && "$*" == *"--http3-only"* &&
               "$*" == *"--cacert /mock/demo.crt"* && "$*" == *"--resolve demo.invalid:443:$EDGE"* ]]
            head -c 69 /dev/zero
            printf '200 3 0 69 %s\n' "$EDGE"
            for id in leaf chain; do
                printf 'Cert:-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n' "$id"
            done
        }
        openssl() {
            [[ $* == 'x509 -outform DER' && $(cat) == $'-----BEGIN CERTIFICATE-----\nleaf\n-----END CERTIFICATE-----' ]]
            printf synthetic-leaf
        }
        EDGE=$4
        '''
        edge = self.c['data'][2]
        result = sp.run(['bash', '-euo', 'pipefail', '-c', fake + vm.HTTP, 'probe',
                         '--http3-only', self.c['demo_ca'], self.c['demo'], edge],
                        text=True, check=True, capture_output=True)
        self.assertEqual(result.stdout.splitlines(), [hashlib.sha256(bytes(69)).hexdigest(),
                         '200 3 0 69 '+edge, hashlib.sha256(b'synthetic-leaf').hexdigest()])

    def test_registration_rejects_duplicate_roles_or_extra_commands(self):
        for diff in ({'probe': 'custom'}, {'management': self.c['management'][:1]*7},
                     {'demo': 'demo.invalid/path'}, {'leaf_sha256': 'unknown'}):
            with self.subTest(diff=diff), self.assertRaises(ValueError):
                vm.check_registration(self.c | diff)

    def test_partial_or_wrong_generation_is_not_acknowledged(self):
        for line in (b'1 he', b'2 held\n', b''):
            read, write = os.pipe()
            with os.fdopen(read, 'rb') as source, os.fdopen(write, 'wb', buffering=0) as dest:
                dest.write(line)
                self.assertFalse(vm.acknowledged(source, b'1 held\n', timeout=.02))

    def test_clock_sanity_and_revision_not_performance(self):
        for before, after in [(97,100), (100,103), (101,99)]:
            with self.assertRaisesRegex(ValueError, 'clock observation'):
                vm.snapshot(['100','no'], 3, 1, before, after)
        with self.assertRaisesRegex(ValueError, 'Edge revision'):
            vm.snapshot(['100','no','a'*32,'a'*64,'{"status":"ok","connected":true,"applied_rev":2}'],
                        3, 1, 99, 101)
