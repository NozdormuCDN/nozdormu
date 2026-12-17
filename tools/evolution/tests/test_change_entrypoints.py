"""Cross-check the actual offline entries on the same disposable directories."""
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

import test_change_coordinator as bash
from change_journal import Journal, sandbox
from session import Blocked, Ledger


class ChangeEntrypoints(unittest.TestCase):
    def setUp(self):
        # Keep both location checks intact: the script's base and Journal's parent are /tmp.
        folder = Path(self.enterContext(tempfile.TemporaryDirectory(dir='/tmp')))
        script = folder / 'tools/evolution/change_coordinator.sh'
        script.parent.mkdir(parents=True)
        shutil.copyfile(bash.NEW, script)
        self.enterContext(patch.object(bash, 'NEW', script))
        self.driver = bash.Coordinator()
        self.addCleanup(self.driver.doCleanups)

    def bash_fixture(self):
        with patch.object(bash, 'DEV', Path('/tmp')):
            self.driver.fixture()
        return self.driver

    def reject_sqlite(self, root):
        for directory in (root, root / 'state'):
            with self.subTest(directory=directory.name):
                ledger = Ledger(directory)
                with self.assertRaises(Blocked):
                    ledger.claim(bash.RUN, authorized=True, entry='307')
                self.assertFalse(ledger.path.exists())

    def test_pending_bash_blocks_both_python_entries(self):
        driver = self.bash_fixture()
        driver.claim()
        driver.apply(1, 'edge')
        driver.crash()
        before = driver.snapshot()
        self.assertRaises(Blocked, Journal(driver.root).claim, bash.RUN)
        self.reject_sqlite(driver.root)
        self.assertEqual(driver.snapshot(), before)
        driver.reconcile('recovery-required')
        driver.recover()
        driver.reverse(1, 'edge')
        driver.release()

    def test_pending_journal_blocks_bash_and_sqlite(self):
        root = self.enterContext(sandbox(bash.RUN))
        journal = Journal(root)
        token = journal.claim(bash.RUN)
        journal.apply(token, 1, 'dns')
        journal.lost(token)
        self.driver.root = root
        before = self.driver.snapshot()
        self.assertEqual(self.driver.call(['bash', str(bash.NEW), 'claim', bash.RUN, '1'], code=None), '')
        self.reject_sqlite(root)
        self.assertEqual(self.driver.snapshot(), before)
        recovery = journal.takeover(token, confirmed_stopped=True)
        self.assertEqual([journal.restore(recovery), journal.restore(recovery)], [1, 0])

    def test_pending_sqlite_excluded_by_both_fixture_inventories(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        ledger = Ledger(directory)
        token = ledger.claim(bash.RUN, authorized=True, entry='307')
        ledger.stop(token, 'lost')
        driver = self.bash_fixture()
        root = self.enterContext(sandbox(bash.RUN))
        for location in ('.', 'state'):
            with self.subTest(location=location):
                for fixture in (driver.root, root):
                    shutil.copyfile(ledger.path, fixture / location / ledger.path.name)
                before = driver.snapshot()
                driver.reject('claim', bash.RUN, '0')
                self.assertEqual(driver.snapshot(), before)
                journal = Journal(root)
                self.assertRaises(Blocked, journal.claim, bash.RUN)
                self.assertFalse(journal.fence.exists())
                for fixture in (driver.root, root):
                    (fixture / location / ledger.path.name).unlink()
