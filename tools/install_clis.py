# SPDX-License-Identifier: Apache-2.0
"""Install pinned official CLIs without requiring PowerShell script execution privileges."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parents[1]
BIN=ROOT/".local/bin"
PACKAGES={
    "agy.exe":("Google LLC","https://storage.googleapis.com/antigravity-public/antigravity-cli/1.5.16-5250855658717184/windows-x64/cli_windows_x64.exe",
               "eaec8e3fc809df032dd8c496a86f6d53351942ec6c5cb7215d04f2c72a85bff8"),
    "grok.exe":("X Corp.","https://x.ai/cli/grok-1.0.92-windows-x86_64.exe",
                "060e51f93743b540e59c5cf9c81c0ce7b48b61c263f09235d981a6ababb1c9d7")}


def validate(exe,publisher,expected):
    with exe.open("rb") as stream:
        if hashlib.file_digest(stream,"sha256").hexdigest()!=expected:
            raise ValueError(f"Hash mismatch: {exe.name}. Existing files are retained.")
    validate_publisher(exe,publisher)


def validate_publisher(exe,publisher):
    # The path is data in a private child environment. This invokes only the OS signature cmdlet.
    script="$s=Get-AuthenticodeSignature -LiteralPath $env:EGG_SIGNED_FILE; if($s.Status -ne 'Valid'){exit 2}; $s.SignerCertificate.GetNameInfo('SimpleName',$false)"
    ps=Path(os.environ["SystemRoot"])/"System32/WindowsPowerShell/v1.0/powershell.exe"
    env={k:v for k,v in os.environ.items() if k.upper()!="PSMODULEPATH"}
    env.update(EGG_SIGNED_FILE=str(exe),PSModulePath=str(ps.parent/"Modules"))
    name=subprocess.check_output([str(ps),"-NoProfile","-NonInteractive","-Command",script],
                                 env=env,timeout=30,text=True)
    if name.strip()!=publisher:
        raise ValueError("Unexpected executable publisher")


def install_native(names):
    if os.name!="nt" or os.environ.get("PROCESSOR_ARCHITECTURE","").upper()!="AMD64":
        raise ValueError("The pinned releases require Windows x64")
    BIN.mkdir(parents=True,exist_ok=True)
    for name in names:
        publisher,url,sha=PACKAGES[name]
        target=BIN/name
        if target.exists():
            validate(target,publisher,sha)
            continue
        with tempfile.TemporaryDirectory(dir=BIN) as temp:
            stage=Path(temp)/name
            subprocess.run(["curl.exe","--proto","=https","--proto-redir","=https","--fail","--location",
                            "--silent","--show-error","--max-time","240",url,"--output",str(stage)],check=True)
            validate(stage,publisher,sha)
            stage.rename(target)
    if __package__:
        from .windows_path import publish
    else:
        from windows_path import publish
    publish(BIN)


def install():
    install_native(PACKAGES)
    gemini=BIN/"gemini"
    manifests=ROOT/"tools/provider-packages"
    if not gemini.exists():
        stage=Path(tempfile.mkdtemp(prefix="gemini-",dir=BIN))
        for name in ("package.json","package-lock.json"):
            shutil.copyfile(manifests/name,stage/name)
        npm=shutil.which("npm.cmd")
        if not npm:
            raise ValueError("npm is required for Gemini CLI")
        entry=Path(npm).parent/"node_modules/npm/bin/npm-cli.js"
        subprocess.run(["node",str(entry),"ci","--registry=https://registry.npmjs.org","--ignore-scripts",
                        "--no-audit","--no-fund"],cwd=stage,check=True,timeout=300)
        stage.rename(gemini)
    if json.loads((gemini/"package-lock.json").read_bytes())!=json.loads((manifests/"package-lock.json").read_bytes()):
        raise ValueError("Gemini lockfile differs from the reviewed release")
    entry=gemini/"node_modules/@google/gemini-cli/bundle/gemini.js"
    version=subprocess.check_output(["node",str(entry),"--version"],text=True,timeout=15).strip()
    if version!="0.71.1":
        raise ValueError("Unexpected Gemini version")
    print("Verified project-local Antigravity, Grok Build and Gemini CLI.")


if __name__=="__main__":
    install()

