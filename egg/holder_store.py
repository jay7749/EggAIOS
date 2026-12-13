# SPDX-License-Identifier: Apache-2.0
"""Protected holder secret storage using Windows DPAPI with legacy plaintext audit and compatibility.

Security boundary (C7s):
- On Windows, DPAPI encrypts tokens at rest under the current Windows user account (protecting against plaintext
  disk inspection, offline file copy, and other Windows accounts).
- DPAPI does NOT isolate processes running under the SAME Windows user account: another process under the same
  user with access to the file and binding metadata can still call CryptUnprotectData.
"""
import base64
import ctypes
from ctypes import wintypes
import json
import os
from pathlib import Path
import sys
from typing import Any

CRYPTPROTECT_UI_FORBIDDEN = 0x1


class _DataBlob(ctypes.Structure):
    _fields_ = [
        ("cbData", wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_ubyte)),
    ]


def _make_blob(data: bytes) -> tuple[_DataBlob, Any]:
    if not data:
        buf = (ctypes.c_ubyte * 1)()
        return _DataBlob(0, buf), buf
    buf = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
    return _DataBlob(len(data), buf), buf


def _dpapi_protect(plaintext: bytes, entropy: bytes) -> bytes:
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    in_blob, _in_buf = _make_blob(plaintext)
    ent_blob, _ent_buf = _make_blob(entropy)
    out_blob = _DataBlob()
    ok = crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        None,
        ctypes.byref(ent_blob) if entropy else None,
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise ValueError("Windows DPAPI 加密失敗")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            kernel32.LocalFree(ctypes.cast(out_blob.pbData, ctypes.c_void_p))


def _dpapi_unprotect(ciphertext: bytes, entropy: bytes) -> bytes:
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    in_blob, _in_buf = _make_blob(ciphertext)
    ent_blob, _ent_buf = _make_blob(entropy)
    out_blob = _DataBlob()
    ok = crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        ctypes.byref(ent_blob) if entropy else None,
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise ValueError("工作鎖憑證解密或綁定驗證失敗")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            kernel32.LocalFree(ctypes.cast(out_blob.pbData, ctypes.c_void_p))


def _binding_entropy(purpose: str, binding: str) -> bytes:
    return f"egg-holder-v1:{purpose}:{binding}".encode("utf-8")


def save_protected_holder(
    path: Path,
    metadata: dict[str, Any],
    secret_token: str,
    *,
    purpose: str,
    binding: str,
) -> dict[str, Any]:
    """Persist holder metadata with DPAPI-encrypted secret token (no plaintext token on disk on Windows)."""
    if not isinstance(secret_token, str) or not secret_token:
        raise ValueError("持鎖憑證不可為空白")
    clean_meta = {k: v for k, v in metadata.items() if k != "token"}
    if sys.platform == "win32":
        raw = json.dumps({"token": secret_token, "binding": binding}, ensure_ascii=False).encode("utf-8")
        cipher = _dpapi_protect(raw, _binding_entropy(purpose, binding))
        envelope: dict[str, Any] = {
            **clean_meta,
            "format": "dpapi-v1",
            "purpose": purpose,
            "ciphertext": base64.b64encode(cipher).decode("ascii"),
        }
    else:
        raw = json.dumps({"token": secret_token, "binding": binding}, ensure_ascii=False).encode("utf-8")
        envelope = {
            **clean_meta,
            "format": "chmod600-v1",
            "purpose": purpose,
            "payload": base64.b64encode(raw).decode("ascii"),
        }
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_suffix(f"{path.suffix}.tmp.{os.getpid()}")
    tmp_path.write_text(json.dumps(envelope, ensure_ascii=False, indent=2), encoding="utf-8")
    try:
        os.chmod(tmp_path, 0o600)
    except OSError:
        pass
    os.replace(tmp_path, path)
    return envelope


def load_protected_holder(
    path: Path,
    *,
    purpose: str,
    binding: str,
) -> tuple[dict[str, Any], str, bool]:
    """Load holder metadata and secret token; supports dpapi-v1 and legacy plaintext for recovery."""
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("無效的工作鎖憑證檔格式")
    fmt = data.get("format")
    if fmt == "dpapi-v1":
        if data.get("purpose") != purpose:
            raise ValueError("工作鎖憑證用途與預期不符")
        if sys.platform != "win32":
            raise ValueError("非 Windows 環境無法解密 dpapi-v1 工作鎖憑證")
        try:
            cipher = base64.b64decode(str(data.get("ciphertext") or "").encode("ascii"))
            plain = _dpapi_unprotect(cipher, _binding_entropy(purpose, binding))
            inner = json.loads(plain.decode("utf-8"))
        except ValueError:
            raise
        except Exception as exc:
            raise ValueError("工作鎖憑證解密或綁定驗證失敗") from exc
        if inner.get("binding") != binding or not inner.get("token"):
            raise ValueError("工作鎖憑證解密或綁定驗證失敗")
        return data, str(inner["token"]), False
    if fmt == "chmod600-v1":
        if data.get("purpose") != purpose:
            raise ValueError("工作鎖憑證用途與預期不符")
        inner = json.loads(base64.b64decode(str(data.get("payload") or "").encode("ascii")).decode("utf-8"))
        if inner.get("binding") != binding or not inner.get("token"):
            raise ValueError("工作鎖憑證解密或綁定驗證失敗")
        return data, str(inner["token"]), False
    if isinstance(data.get("token"), str) and data["token"]:
        return data, str(data["token"]), True
    raise ValueError("工作鎖憑證檔缺少可用憑證")


def audit_holder_dir(holder_dir: Path) -> list[dict[str, Any]]:
    """Read-only scan reporting holder files still carrying a plaintext 'token' key without exposing values."""
    if not holder_dir.is_dir():
        return []
    findings: list[dict[str, Any]] = []
    for item in sorted(holder_dir.glob("*.json")):
        try:
            data = json.loads(item.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(data, dict) and isinstance(data.get("token"), str) and data["token"]:
            findings.append(
                {
                    "file": str(item),
                    "task": data.get("task") or data.get("agent") or item.stem,
                    "thread": data.get("thread") or data.get("agent") or "",
                    "format": "legacy-plaintext",
                }
            )
    return findings
