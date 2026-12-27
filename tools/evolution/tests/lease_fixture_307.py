"""Linux-only, fixed two-stage local invoice drill. No targets, paths or commands as input."""
import os
from pathlib import Path
import select
import signal
import stat
import subprocess
import sys
import time

CASES = ('exit', 'silent', 'wrong', 'normal', 'bad_first', 'prefill')
SCRIPT = Path(__file__).resolve()


def _manager(case):
    # The writer cannot see or signal the worker. Loss starts only after real work.
    print('12 held 1' if case == 'bad_first' else '11 held 1', flush=True)
    if case == 'bad_first':
        return 0
    if sys.stdin.buffer.readline(32) != b'staged\n':
        return 2
    if case == 'exit':
        return 0
    if case == 'wrong':
        print('12 held 2', flush=True)
    if case in ('normal', 'prefill'):
        if case == 'normal':
            time.sleep(5)
        print('11 held 2', flush=True)
    # In particular silent keeps the ACK pipe open until the local owner stops.
    return 0 if sys.stdin.buffer.read(1) == b'' else 2


def _invoice():
    cents = sum(price * qty for price, qty in [(125, 2), (75, 3)])
    print('staged', cents, flush=True)
    # One pending invoice, no queue. EOF cancels; even a stalled owner cannot
    # keep it alive indefinitely. Only a fresh second tick can finish it.
    if _read(sys.stdin.buffer, time.monotonic() + 10) != b'confirmed\n':
        return 3
    print('total', cents + 25, flush=True)
    return 0


def _read(pipe, deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0 or not select.select([pipe], [], [], remaining)[0]:
        return b''
    data = os.read(pipe.fileno(), 128)  # fixed single writes, each below PIPE_BUF
    return data if time.monotonic() < deadline else b''


def run_local(case):
    if type(case) is not str or case not in CASES:
        raise ValueError('unknown fixture')
    children = {}
    forced = []
    start = time.monotonic()
    result = dict(case=case, staged=0, completed=0, stop='no_initial_ack')

    def start_child(name, args, stdin=subprocess.PIPE):
        proc = subprocess.Popen(args, stdin=stdin, stdout=subprocess.PIPE, bufsize=0,
                                env={'LC_ALL': 'C'}, close_fds=True)
        children[name] = proc
        return proc

    python = [sys.executable, '-I', '-B', '-S', SCRIPT]
    try:
        manager = start_child('manager', [*python, case])
        sampler = start_child('sampler', ['/bin/bash', SCRIPT.parents[1] / 'sample_307.sh', '11'], manager.stdout)
        manager.stdout.close()
        first = _read(sampler.stdout, start + 8).split()
        if len(first) == 6 and first[:3] == [b'sample', b'11', b'1']:
            ack = time.monotonic()
            worker = start_child('invoice', [*python, 'invoice'])
            if _read(worker.stdout, ack + 2) != b'staged 475\n':
                raise RuntimeError('invoice not active')
            result.update(staged=1, stop='lease_lost')
            # Conservative loss time: before the manager can exit or stop ACKs.
            active = time.monotonic()
            manager.stdin.write(b'staged\n')
            second = _read(sampler.stdout, ack + 8).split()
            if len(second) == 4 and second[:3] == [b'tick', b'11', b'2']:
                if 400 <= int(second[3]) - int(first[3]) < 800 and 4 <= time.monotonic() - ack < 8:
                    worker.stdin.write(b'confirmed\n')
                    if _read(worker.stdout, ack + 9) != b'total 500\n':
                        raise RuntimeError('invoice not completed')
                    result.update(completed=1, stop='complete')
                else:
                    result['stop'] = 'early_or_late_ack'
            # EOF may arrive before the exiting manager is waitable. Cancel
            # immediately, then verify its own exit before closing its input.
            worker.stdin.close()
            if case == 'exit':
                manager.wait(timeout=1)
            result['manager_alive_at_stop'] = manager.poll() is None
    finally:
        # Cancel work before closing the manager's control pipe. Only reap our
        # direct, fixed children; none can spawn further jobs.
        for name in ('invoice', 'manager', 'sampler'):
            if name not in children:
                continue
            proc = children[name]
            if proc.stdin:
                proc.stdin.close()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                forced.append(name)
                proc.kill()
                proc.wait(timeout=2)
            if name == 'invoice':
                result['active_to_reap_s'] = round(time.monotonic() - active, 4) if result['staged'] else None
                result['extra_output'] = bool(proc.stdout.read())
            proc.stdout.close()
    pids = {k: p.pid for k, p in children.items()}
    result.update(pids=pids, exits={k: p.returncode for k, p in children.items()}, forced=forced,
                  residual=[k for k, pid in pids.items() if Path(f'/proc/{pid}').exists()],
                  elapsed_s=round(time.monotonic() - start, 4))
    return result


if __name__ == '__main__':
    if len(sys.argv) != 2 or not all(stat.S_ISFIFO(os.fstat(fd).st_mode) for fd in (0, 1)):
        raise SystemExit(2)
    signal.alarm(18)
    if sys.argv[1] == 'invoice':
        raise SystemExit(_invoice())
    raise SystemExit(_manager(sys.argv[1]) if sys.argv[1] in CASES else 2)
