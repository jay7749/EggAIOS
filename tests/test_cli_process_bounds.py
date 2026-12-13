# SPDX-License-Identifier: Apache-2.0
"""CLI adapter process cleanup must be bounded and must not mask results (fake processes; zero model calls)."""
import subprocess
import threading
import time
import unittest
from unittest.mock import patch

from egg import providers as p


class StuckProcess:
    """Behaves like a CLI whose process tree ignores termination and whose stdout stays open."""
    pid = 4242
    returncode = None

    def __init__(self, *args, **kwargs):
        self.killed = 0

    def poll(self):
        return None

    def kill(self):
        self.killed += 1

    def wait(self, timeout=None):
        raise subprocess.TimeoutExpired("cli", timeout)

    def communicate(self, timeout=None):
        if timeout is None:
            raise AssertionError("communicate() without timeout can block forever")
        time.sleep(min(timeout, 0.01))
        raise subprocess.TimeoutExpired("cli", timeout)


class ProcessBoundTests(unittest.TestCase):
    def setUp(self):
        killer = patch.object(p.subprocess, "run", return_value=subprocess.CompletedProcess([], 0))
        self.taskkill = killer.start()
        self.addCleanup(killer.stop)

    def test_terminate_does_not_raise_when_process_survives(self):
        process = StuckProcess()
        self.assertFalse(p._terminate(process))
        self.assertGreaterEqual(process.killed, 1)
        if p.os.name == "nt":
            self.assertIsNotNone(self.taskkill.call_args.kwargs.get("timeout"))

    def test_probe_check_returns_timeout_instead_of_hanging_or_raising(self):
        with patch.object(p.subprocess, "Popen", StuckProcess), patch.object(p, "_check_budget"):
            done = {}
            worker = threading.Thread(target=lambda: done.update(value=p._check(["cli", "--version"], timeout=0.3)))
            worker.start()
            worker.join(10)
        self.assertFalse(worker.is_alive(), "_check hung on a process that would not exit")
        self.assertEqual(done["value"], (124, ""))

    def test_engine_probe_survives_stuck_cli(self):
        with patch.object(p.subprocess, "Popen", StuckProcess), patch.object(p, "_check_budget"), \
                patch.object(p, "executable", return_value=["cli"]):
            state = p.probe("codex")
        self.assertFalse(state["ready"])
        self.assertFalse(state["installed"])


if __name__ == "__main__":
    unittest.main()
