# SPDX-License-Identifier: Apache-2.0
"""Public boot identity for differentiating sibling loopback services."""
import hashlib
import os
import secrets
import subprocess
from pathlib import Path


def directory_id(root, state):
    paths=[os.path.normcase(str(Path(p).resolve())) for p in (root,state)]
    return hashlib.sha256("\0".join(paths).encode()).hexdigest()


def boot_identity(root, state):
    info={"instance":secrets.token_hex(16),"pid":os.getpid(),"directory":directory_id(root,state),
          "version":(root/"VERSION").read_text().strip(),"head":None,"dirty":None}
    if (root/".git").exists():
        cmd=["git","--no-optional-locks","-c","core.fsmonitor=false","-c","core.hooksPath=NUL","-C",str(root)]
        env={k:v for k,v in os.environ.items() if not k.upper().startswith("GIT_")}
        try:
            hidden=getattr(subprocess,"CREATE_NO_WINDOW",0)
            head=subprocess.check_output(cmd+["rev-parse","HEAD"],timeout=5,env=env,stderr=subprocess.DEVNULL,creationflags=hidden)
            info["head"]=head.decode("ascii").strip()
            status=subprocess.check_output(cmd+["status","--porcelain"],timeout=8,env=env,stderr=subprocess.DEVNULL,creationflags=hidden)
            info["dirty"]=bool(status)
        except (OSError,ValueError,subprocess.SubprocessError):
            pass
    return info
