"""Management host only. The 307 side is the two unmodified Bash entry points."""
import json
import os
from pathlib import Path
import select
import stat
import subprocess as sp
import sys
import tempfile
from time import monotonic, monotonic_ns, sleep
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import vm_round as vm

GUARD = ROOT / 'watchdog_307.sh'
SAMPLER = ROOT / 'sample_307.sh'
ENV = {'LC_ALL': 'C'}
BASH = ['/bin/bash', '-p']


def owner():
    # Only this process has the ACK writer. No generic data relay.
    if not all(stat.S_ISFIFO(os.fstat(i).st_mode) for i in (0, 1)):
        return 2
    for seq in range(1, 21):
        if not select.select([0], [], [], 12)[0]:
            return 2
        action = os.read(0, 1)
        if not action:
            return 0
        if action not in (b'g', b'b'):
            return 2
        try:
            os.write(1, f'{11 if action == b"g" else 12} held {seq}\n'.encode())
        except BrokenPipeError:
            return 9
    return 2


def proc(pid):
    fields = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()
    return int(fields[1]), int(fields[19]), fields[0]  # parent, start ticks, state


def line(pipe, timeout=2):
    if not select.select([pipe], [], [], timeout)[0]:
        raise TimeoutError('missing evidence')
    data = pipe.readline(128)
    if not data.endswith(b'\n'):
        raise ValueError(f'EOF or partial evidence: {data!r}')
    return data.decode('ascii').rstrip('\n')


def at(deadline):
    sleep(max(0, deadline - monotonic()))


class Watchdog307(unittest.TestCase):
    def setUp(self):
        self.children = {}
        self.ids = {}
        self.events = []
        self.addCleanup(self.close_all)

    def close_all(self):
        # Even on assertion failure, revoke via private pipes only. Never kill.
        for p in self.children.values():
            if p.stdin:
                p.stdin.close()
        for p in self.children.values():
            p.wait(timeout=12)
            p.stdout.close()
            p.stderr.close()

    def remember(self, name, pid, parent):
        ppid, birth, state = proc(pid)
        self.assertEqual(ppid, parent)
        self.assertNotIn(state, ('X', 'Z'))
        self.ids[name] = [pid, birth]

    def spawn(self, name, args, stdin=sp.PIPE):
        p = sp.Popen(args, stdin=stdin, stdout=sp.PIPE, stderr=sp.PIPE, bufsize=0,
                     env=ENV, close_fds=True, start_new_session=True)
        self.children[name] = p
        if stdin != sp.PIPE:
            stdin.close()
        self.remember(name, p.pid, os.getpid())
        return p

    def live_tree(self, guard, names):
        # Bind descendants to the just-started guard before relying on evidence.
        job = proc(names['hash'])[0]
        self.remember('job', job, guard.pid)
        for name in ('hash', 'counter'):
            self.remember(name, names[name], job)
        counter = names['counter']
        children = Path(f'/proc/{counter}/task/{counter}/children')
        deadline = monotonic() + 0.05
        while monotonic() < deadline:
            kids = children.read_text().split()
            if len(kids) == 1 and Path(f'/proc/{kids[0]}/comm').read_text().strip() == 'sleep':
                self.remember('pause', int(kids[0]), counter)
                return
            sleep(0.001)
        self.fail('no live short pause under the counter')

    def recheck(self):
        self.assertTrue(all(p.returncode is not None for p in self.children.values()))
        for pid, _ in self.ids.values():
            # PID reuse is inconclusive, never a target for cleanup.
            with self.assertRaises(FileNotFoundError):
                os.stat(f'/proc/{pid}')
        for p in self.children.values():
            for stream in (p.stdout, p.stderr):
                if not stream.closed:
                    self.assertTrue(select.select([stream], [], [], 0.2)[0])
                    self.assertEqual(os.read(stream.fileno(), 1), b'')
        # Read-only replay after EOF; every unit has one contiguous receipt.
        units = [int(row.split()[1]) for row in self.events if row.startswith('work ')]
        self.assertEqual(units, list(range(1, len(units) + 1)))
        return len(units)

    def measure(self, observations):
        # Separate local clock and measurement of this guard only. Neither the
        # ACK time nor the time a Bash sample reaches stdout is a sample time.
        pid, birth = self.ids['guard']
        path = Path(f'/proc/{pid}/stat')
        index = len(observations)
        if index:
            deadline = observations[0]['actual_ns'] + index * 30_000_000_000
            sleep(max(0, deadline - monotonic_ns()) / 1e9)
        actual = monotonic_ns()
        fields = path.read_text().rsplit(')', 1)[1].split()
        finish = monotonic_ns()
        self.assertEqual((int(fields[1]), int(fields[19])), (os.getpid(), birth))
        if not index:
            deadline = actual
        row = dict(index=index, deadline_ns=deadline, actual_ns=actual, finish_ns=finish,
                   jitter_ns=actual-deadline, cpu_ticks=int(fields[11])+int(fields[12]),
                   rss_pages=int(fields[21]))
        if index:
            previous = observations[-1]['actual_ns']
            row.update(start_ns=previous, elapsed_ns=actual-previous,
                       exact=previous == deadline-30_000_000_000 and actual == deadline)
        observations.append(row)
        print('OBSERVATION', json.dumps(row), flush=True)
        self.assertLess(actual-deadline, 30_000_000_000)  # no catch-up

    def run_case(self, case):
        manager = self.spawn('owner', [sys.executable, '-IBS', __file__, 'owner'])
        sampler = self.spawn('sampler', [*BASH, SAMPLER, '11'], manager.stdout)
        script = GUARD
        if case == 'failure':
            # Fault only in the disposable copy, after two verified digests.
            tmp = tempfile.TemporaryDirectory()
            self.addCleanup(tmp.cleanup)
            script = Path(tmp.name) / 'failed.sh'
            src = GUARD.read_text()
            needle = '        digest=$('
            self.assertEqual(src.count(needle), 1)
            with script.open('x') as out:
                out.write(src.replace(needle, '        (( ++attempt < 3 )) || return 17\n' + needle)
                          .replace('local until_cs digest rc', 'local until_cs digest rc attempt=0'))
        guard = self.spawn('guard', [*BASH, script, '11'], sampler.stdout)
        err = guard.stderr
        t0 = monotonic()
        manager.stdin.write(b'b' if case == 'bad_first' else b'g')
        if case == 'bad_first':
            self.assertEqual(guard.wait(timeout=2), 3)
            self.assertEqual(sampler.wait(timeout=2), 3)
            manager.stdin.close()
            self.assertEqual(manager.wait(timeout=2), 0)
            self.assertEqual([self.recheck(), self.recheck()], [0, 0])
            print('REFUSED first_generation; no output, no job, double EOF', self.ids)
            return
        observations = []
        samples = [line(guard.stdout)]
        self.assertRegex(samples[0], r'^sample 11 1 [1-9]\d* [1-9]\d* \d+$')
        names = dict(line(err).split() for _ in range(2))
        self.assertEqual(set(names), {'hash', 'counter'})
        self.events = [line(err), line(err)]
        self.assertEqual(self.events, ['work 1', 'work 2'])
        self.live_tree(guard, {k: int(v) for k, v in names.items()})
        loss = t0
        sends = [t0]
        count = 2
        if case in ('exit', 'wrong', 'early'):
            loss = monotonic()
            if case == 'exit':
                manager.stdin.close()
                self.assertEqual(manager.wait(timeout=1), 0)
            else:
                manager.stdin.write(b'b' if case == 'wrong' else b'g')
        elif case in ('normal', 'before'):
            if case == 'normal':
                self.measure(observations)
            for seq in range(2, 20 if case == 'normal' else 3):
                if case == 'normal':
                    if (seq - 1) % 6 == 0:
                        self.measure(observations)
                        row = line(guard.stdout).split()
                        self.assertEqual(row[:3], ['sample', '11', str(seq-1)])
                        self.assertEqual(len(row), 8)
                        due = int(samples[0].split()[3]) + (seq-1)//6 * 3000
                        self.assertEqual(int(row[6]), due)
                        self.assertTrue(due <= int(row[3]) <= int(row[7]))
                        observations[-1].update(sampler=' '.join(row), jitter_cs=int(row[3])-due)
                    deadline = observations[0]['actual_ns'] + (seq-1)*5_050_000_000
                    sleep(max(0, deadline - monotonic_ns()) / 1e9)
                else:
                    at(t0 + 7.65)
                sends.append(monotonic())
                manager.stdin.write(b'g')
                row = line(guard.stdout)
                self.assertEqual(row.split()[:3], ['tick', '11', str(seq)])
                self.assertEqual(len(row.split()), 4)
                samples.append(row)
            if case == 'before':
                at(t0 + 8.35)
                loss = monotonic()
                manager.stdin.close()
                self.assertEqual(manager.wait(timeout=1), 0)
            else:
                loss = sends[-1]
        self.assertIn(case, ('exit', 'wrong', 'early', 'silent', 'failure', 'before', 'after', 'normal'))
        deadline = monotonic() + (10 if case in ('silent', 'after') else 2)
        while True:
            row = line(err, max(0, deadline - monotonic()))
            if not row.startswith('work '):
                break
            self.events.append(row)
            count += 1
            self.assertEqual(row, f'work {count}')
        job = self.ids['job'][0]
        joined = f'joined {job} {17 if case == "failure" else 0} 0'
        if case == 'failure':
            self.assertEqual(row, joined)
            self.assertEqual(line(err), 'closing 2')
        else:
            self.assertEqual(row, f'closing {count}')
            if case == 'exit':
                pid, birth = self.ids['pause']
                self.assertEqual(proc(pid)[:2], (self.ids['counter'][0], birth))
                self.assertNotEqual(proc(pid)[2], 'Z')
            self.assertEqual(line(err), joined)
        stop = line(err).split()
        reason, code = {'normal': ('drill_only', 0), 'failure': ('job_failed', 4)}.get(case, ('lost', 3))
        stamps = [int(s.split()[3]) for s in samples]
        self.assertEqual(stop[:-1], ['stopped', str(job), reason, str(count), str(len(samples)), str(stamps[-1])])
        self.assertEqual(guard.wait(timeout=2), code)
        end = monotonic()
        self.assertLessEqual(end - loss, 30)
        self.assertTrue(0 <= int(stop[-1]) - stamps[-1] <= 3000)
        self.assertTrue(all(400 <= b-a < 800 for a, b in zip(stamps, stamps[1:])))
        self.assertTrue(all(4 <= b-a < 8 for a, b in zip(sends, sends[1:])))
        if case in ('exit', 'failure', 'wrong', 'early'):
            self.assertEqual(count, 2)
        if case in ('silent', 'after'):
            self.assertTrue(7.9 <= end-t0 <= 9)
            self.assertGreater(count, 30)
        if case == 'normal':
            self.assertGreater(count, 360)
            self.assertEqual(len(observations), 4)
        if case == 'before':
            self.assertGreater(count, 37)
            self.assertTrue(750 <= stamps[1]-stamps[0] < 800)
            self.assertGreater(int(stop[-1]) - stamps[0], 800)
        alive = manager.poll() is None
        self.assertEqual(alive, case not in ('exit', 'before'))
        if case == 'after':
            self.assertEqual(sampler.wait(timeout=1), 3)
            at(t0 + 8.35)
            manager.stdin.write(b'g')
        manager.stdin.close()
        self.assertEqual(manager.wait(timeout=2), 9 if case == 'after' else 0)
        self.assertEqual(sampler.wait(timeout=2), 3)
        total = monotonic() - loss
        self.assertLessEqual(total, 30)
        first = self.recheck()
        self.assertEqual(first, count)
        sleep(0.3)
        second = self.recheck()
        self.assertEqual(first, second)
        print('RESULT', json.dumps(dict(case=case, pid_start=self.ids, samples=samples, joined=joined,
              observations=observations, measurement="blocked", release_lock=False,
              stop=stop, owner_alive_at_stop=alive, loss_to_wait_s=round(end-loss, 5),
              loss_to_all_s=round(total, 5), elapsed_s=round(end-t0, 5),
              exits={k: p.returncode for k,p in self.children.items()}, checks=[first, second],
              eof_checks=2, residual=0), sort_keys=True))

    def test_owner_exit_with_live_descendant(self): self.run_case('exit')
    def test_open_silent(self): self.run_case('silent')
    def test_wrong_generation(self): self.run_case('wrong')
    def test_wrong_first(self): self.run_case('bad_first')
    def test_early_ack(self): self.run_case('early')
    def test_task_failure(self): self.run_case('failure')
    def test_before_expiry(self): self.run_case('before')
    def test_after_expiry(self): self.run_case('after')
    def test_normal_renewal(self): self.run_case('normal')

    def test_no_evidence_sink(self):
        # Without the evidence reader there can be no successful stop proof.
        sampler = self.spawn('sampler', [*BASH, SAMPLER, '11'])
        guard = self.spawn('guard', [*BASH, GUARD, '11'], sampler.stdout)
        guard.stderr.close()
        sampler.stdin.write(b'11 held 1\n')
        self.assertRegex(line(guard.stdout), r'^sample 11 1 ')
        self.assertEqual(guard.wait(timeout=3), 5)
        sampler.stdin.close()
        self.assertEqual(sampler.wait(timeout=2), 3)
        self.assertEqual(self.recheck(), 0)

    def test_closed_interface(self):
        for args, stdin in [(['11', 'extra'], sp.PIPE), (['0'], sp.PIPE), (['11'], sp.DEVNULL)]:
            p = sp.Popen([*BASH, GUARD, *args], stdin=stdin, stdout=sp.PIPE, stderr=sp.PIPE, env=ENV)
            self.assertEqual(p.communicate(timeout=2), (b'', b''))
            self.assertEqual(p.returncode, 2)

    def test_direct_child_wait_receipt_on_watchdog_exit(self):
        reg_pin = 'a' * 64
        earliest_ns = monotonic_ns()
        # Non-zero exit (bad first generation) must fail direct-child-wait verification.
        manager = self.spawn('owner', [sys.executable, '-IBS', __file__, 'owner'])
        sampler = self.spawn('sampler', [*BASH, SAMPLER, '11'], manager.stdout)
        guard = self.spawn('guard', [*BASH, GUARD, '11'], sampler.stdout)
        manager.stdin.write(b'b')
        ack_ns = monotonic_ns()
        with self.assertRaisesRegex(ValueError, 'direct child'):
            vm.reap_direct_child(guard, registration_sha256=reg_pin,
                                 earliest_ns=earliest_ns, ack_ns=ack_ns, timeout=3)
        self.assertEqual(guard.returncode, 3)
        self.assertEqual(sampler.wait(timeout=2), 3)
        manager.stdin.close()
        self.assertEqual(manager.wait(timeout=2), 0)

        # Clean exit 0 produces a verified direct-child-wait receipt with ack_ns < reaped_ns.
        ok_proc = self.spawn('clean_child', [sys.executable, '-c', 'import sys; sys.exit(0)'])
        ok_ack_ns = monotonic_ns()
        receipt = vm.reap_direct_child(ok_proc, registration_sha256=reg_pin,
                                       earliest_ns=earliest_ns, ack_ns=ok_ack_ns, timeout=3)
        self.assertEqual(receipt['source'], 'direct-child-wait')
        self.assertEqual(receipt['exit_code'], 0)
        self.assertGreater(receipt['reaped_ns'], receipt['ack_ns'])


if __name__ == '__main__':
    if sys.argv[1:] == ['owner']:
        raise SystemExit(owner())
    unittest.main(verbosity=2)
