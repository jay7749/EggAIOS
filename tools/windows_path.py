# SPDX-License-Identifier: Apache-2.0
"""Manage just the pinned CLI directory in the current Windows user's persistent PATH."""
import ctypes
import os
from pathlib import Path
import subprocess
import threading
import winreg

MACHINE=r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment"
LOCK=threading.Lock()


def registry_path(hive, key):
    with winreg.OpenKey(hive,key) as k:
        try:
            return winreg.QueryValueEx(k,"Path")
        except FileNotFoundError:
            return "",winreg.REG_EXPAND_SZ


def normalized(path):
    return os.path.normcase(os.path.normpath(os.path.expandvars(path.strip().strip('"'))))


def append_directory(value,directory):
    if normalized(str(directory)) in {normalized(v) for v in value.split(";") if v.strip()}:
        return value
    return value+("" if not value or value.endswith(";") else ";")+str(directory)


def publish(directory):
    directory=Path(directory).resolve(strict=True)
    with LOCK:
        before,kind=registry_path(winreg.HKEY_CURRENT_USER,"Environment")
        after=append_directory(before,directory)
        if before==after:
            return False
        if kind not in (winreg.REG_EXPAND_SZ,winreg.REG_SZ):
            raise ValueError("使用者 PATH 類型異常")
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,"Environment",0,winreg.KEY_SET_VALUE) as k:
            winreg.SetValueEx(k,"Path",0,kind,after)
        ctypes.windll.user32.SendMessageTimeoutW(0xffff,0x1a,0,"Environment",2,2000,None)
        return True


def cmd_path(name):
    machine,_=registry_path(winreg.HKEY_LOCAL_MACHINE,MACHINE)
    user,_=registry_path(winreg.HKEY_CURRENT_USER,"Environment")
    dirs=os.path.expandvars(machine+";"+user)
    # where.exe understands PATHEXT and its precedence in CMD; ignore a project's cwd.
    system=Path(os.environ["SystemRoot"])/"System32"
    found=subprocess.run([str(system/"where.exe"),name],cwd=system,
                         env={**os.environ,"PATH":dirs},capture_output=True,timeout=5,
                         creationflags=subprocess.CREATE_NO_WINDOW)
    if found.returncode or not found.stdout.strip():
        return None
    return os.fsdecode(found.stdout.splitlines()[0]) if found.stdout.isascii() else found.stdout.decode("oem",errors="replace").splitlines()[0]
