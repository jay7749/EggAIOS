# SPDX-License-Identifier: Apache-2.0
"""Read-only Git helper shared by the coordination modules."""
import os
import subprocess


def git(root, *args):
    run = subprocess.run(["git", "--no-optional-locks", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=NUL",
                          "-c", "core.quotepath=false", "-C", str(root), *args], capture_output=True,
                         encoding="utf8", errors="replace", timeout=8,
                         env={k:v for k,v in os.environ.items() if not k.upper().startswith("GIT_")},
                         creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    if run.returncode:
        raise ValueError("Git read failed")
    return run.stdout.rstrip("\r\n")
