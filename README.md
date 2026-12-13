# EggAIOS - multi-AI coordination core (Alpha)

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

> **Status: Alpha `v0.2.0-alpha.1`** - Windows 10/11 - local only - [繁體中文](README.zh-TW.md)
> Companion project: [EggAIOS CLI Console](https://github.com/jay7749/EggAIOS-CLI-Console) (dashboard for your AI CLIs)

When Claude Code, Codex and Antigravity edit the same repository, they overwrite each other, burn tokens re-explaining context, and nobody knows who owns what.
**EggAIOS is the coordination layer between them**: a shared board where each AI must *claim* its files before writing, keeps a heartbeat,
gets reviewed by a *different* AI, and hands work over with a written checkpoint when its quota runs out.

## What works today (verified by `VERIFY.cmd`: 69 offline tests, and `DEMO.cmd`)

- **Task board + exclusive write claims** per scope; a second writer is refused (demo step 6).
- **No self-review**: a cross-review must come from another agent (demo step 8).
- **Agent credentials** stored protected (Windows DPAPI); issuing/rotating needs *your* operator key (wrong key refused, demo step 4).
- **Heartbeats, stale-claim recovery, fencing tokens, port leases**, quota hand-off and written handoffs.
- **Git lock guard + worktree claiming** (`tools/git_lock_guard.py`, `tools/claim_worktree.py`).
- **Quota auto-pause/resume watcher** (`egg/quota_auto_resume.py`, `tools/quota_resume_watcher.py`) - zero AI cost.
- **Everything is a CLI** (`COORD.cmd`), so any AI that can run shell commands can participate. See [docs/AGENT_PLAYBOOK.md](docs/AGENT_PLAYBOOK.md).

## NOT done yet (honest list)

- **A live run with three real AI memberships has not been verified in this release.** The demo and tests use no AI at all; they prove the coordination rules, not autonomous AI behaviour.
- No automatic dispatcher that *launches* the three AIs (the private monorepo has an unfinished one; it is not included).
- No web dashboard in this extraction (the private UI depends on unrelated modules).
- Windows only (`msvcrt`, DPAPI, `.cmd`). Seed agents in `tools/coord.py` are examples - edit them.
- Error messages from the core are mostly in Traditional Chinese (English translation is a good first contribution).
- Test count (69) is a small subset of the private suite: only tests that run without the removed modules were extracted.

## Install and run

Requirements: Windows 10/11 x64, Python 3.12 x64 (`py` launcher), Git.

```bat
INSTALL.cmd   REM isolated .local\venv + hash-pinned dependencies (no admin, no registry)
VERIFY.cmd    REM 69 offline tests
DEMO.cmd      REM 2-agent demo in a temp folder: claim -> progress -> cross-review -> handoff
COORD.cmd status
UNINSTALL.cmd REM removes .local\venv (delete the folder to remove everything)
```

Before real use set your own `EGG_OPERATOR_OVERRIDE_KEY` (see [.env.example](.env.example)). Never commit it.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `py -3.12` not found | Install Python 3.12 x64 with the py launcher. |
| `COORD.cmd` says operator authorization required | Set `EGG_OPERATOR_OVERRIDE_KEY` (or `_FILE`) to a secret you choose and pass `--user-auth`. |
| Claim refused | Someone else holds the scope; check `COORD.cmd status`; stale claims (>10 min without heartbeat) can be recovered with the operator key. |
| Garbled Chinese output | `set PYTHONIOENCODING=utf-8` and use a UTF-8 console (`chcp 65001`). |

## License
Apache License 2.0 - [LICENSE](LICENSE), [NOTICE](NOTICE), [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md). Vendor names are trademarks of their owners.
