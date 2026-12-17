"""Exercise real process locks in a private local directory, never via SSH."""
import socket
import subprocess
import tempfile
import unittest
from pathlib import Path


class CoordinatorTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.script = self.root / 'coordinator.sh'
        source = (Path(__file__).resolve().parents[1] / self.script.name).read_text()
        self.script.write_text(source.replace('/var/lib/nozdormu-evolution', folder.name)
                               .replace('nozdormu-client', socket.gethostname().split('.')[0]))
        self.invoke('init', code=0)

    def invoke(self, *args, code=3):
        result = subprocess.run(['bash', self.script, *args], input='', text=True,
                                capture_output=True, timeout=3)
        self.assertEqual(result.returncode, code, result)
        return result.stdout

    def start(self, *args):
        p = subprocess.Popen(['bash', self.script, *args], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, text=True)
        self.addCleanup(p.stdout.close)
        self.addCleanup(p.stdin.close)
        self.addCleanup(p.wait, timeout=3)
        self.addCleanup(p.kill)
        return p

    def test_exit_requires_explicit_recovery_and_two_rechecks(self):
        owner = self.start('claim', 'one')
        self.assertEqual(owner.stdout.readline(), '1 held\n')
        self.assertEqual(self.invoke('claim', 'two'), 'busy\n')
        owner.kill()
        owner.wait(timeout=3)
        self.assertEqual(self.invoke('claim', 'two'), 'recovery-required\n')
        self.invoke('recover', 'one', '1')
        self.invoke('recover', 'other', '1', 'confirmed-stopped')
        recovery = self.start('recover', 'one', '1', 'confirmed-stopped')
        self.assertEqual(recovery.stdout.readline(), '2 recovering\n')
        recovery.stdin.close()
        self.assertEqual(recovery.wait(timeout=3), 3)
        self.invoke('recover', 'one', '1', 'confirmed-stopped')
        again = self.start('recover', 'one', '2', 'confirmed-stopped')
        self.assertEqual(again.stdout.readline(), '3 recovering\n')
        for phase in ('checked', 'released'):
            print('3 recheck', 'a' * 64, 0, file=again.stdin, flush=True)
            self.assertEqual(again.stdout.readline(), f'3 {phase}\n')
        self.assertEqual(again.wait(timeout=3), 0)
        self.assertIn('released', self.invoke('status', code=0))

    def test_mismatch_and_residue_cannot_release(self):
        for gen, bad in enumerate(['tick', 'recheck ' + 'b'*64 + ' 0',
                                   'recheck ' + 'a'*64 + ' 1'], start=1):
            args = ('claim', 'one') if gen == 1 else ('recover', 'one', str(gen-1), 'confirmed-stopped')
            p = self.start(*args)
            self.assertTrue(p.stdout.readline())
            if gen == 1:
                print('1 baseline', 'a'*64, 0, file=p.stdin, flush=True)
                self.assertEqual(p.stdout.readline(), '1 held\n')
            print(0 if gen == 1 else gen, bad, file=p.stdin, flush=True)
            self.assertEqual(p.wait(timeout=3), 3)
            self.assertIn('isolated', self.invoke('status'))

    def test_timeout_is_not_a_lease_takeover(self):
        self.script.write_text(self.script.read_text().replace('read -r -t 30', 'read -r -t 0.2'))
        p = self.start('claim', 'one')
        self.assertEqual(p.wait(timeout=3), 3)
        self.assertIn('isolated', self.invoke('status'))
        self.assertIn('recovery-required', self.invoke('claim', 'next'))

    def test_refuse_reinit_or_truncated_record(self):
        self.invoke('init', code=1)
        with (self.root / 'ledger').open('a') as out:
            out.write('1 test 42 held')
        self.invoke('claim', 'one')
