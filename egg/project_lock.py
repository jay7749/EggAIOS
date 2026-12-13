# SPDX-License-Identifier: Apache-2.0
"""Exclusive development leases for local and explicitly paired projects."""
import errno
import hashlib
import json
import os
import re
from functools import lru_cache
from pathlib import Path

from .workspace import git

KEY = re.compile(r"[a-f0-9]{64}")


def project_key(root):
    common = git(root, "rev-parse", "--path-format=absolute", "--git-common-dir")
    canonical = os.path.normcase(str(Path(common).resolve()))
    return hashlib.sha256(canonical.encode("utf8")).hexdigest()


@lru_cache(maxsize=1)
def _paired_projects(config_path):
    try:
        path = Path(config_path)
        if not path.is_absolute():
            raise ValueError("relative configuration path")
        config = json.loads(path.read_bytes())
        directory = Path(config["directory"])
        keys = config["projects"]
        if (config.get("schema") != "eggaios-project-lock/v1" or not directory.is_absolute()
                or not isinstance(keys, dict) or not keys or len(keys) > 256
                or any(not isinstance(shared, str) or not KEY.fullmatch(local) or not KEY.fullmatch(shared)
                       for local, shared in keys.items())):
            raise ValueError("invalid shared project map")
    except (OSError, AttributeError, KeyError, TypeError, ValueError) as exc:
        raise OSError(errno.EINVAL, "雙機專案鎖設定無效") from exc
    return directory, keys


def try_lock(directory, key):
    if not KEY.fullmatch(key):
        raise OSError(errno.EINVAL, "專案鎖識別碼無效")
    config_path = os.environ.get("EGG_PROJECT_LOCK_MAP")
    shared_directory, projects = _paired_projects(config_path) if config_path else (None, {})
    shared_key = projects.get(key)
    if shared_key is None:
        directory.mkdir(parents=True, exist_ok=True)
    else:
        directory, key = shared_directory, shared_key
    lease = (directory / (key + ".lock")).open("a+b")
    try:
        if os.name == "nt":
            import msvcrt

            lease.seek(0)
            msvcrt.locking(lease.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(lease.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        lease.close()
        if exc.errno in (errno.EACCES, errno.EAGAIN):
            return None
        raise
    return lease
