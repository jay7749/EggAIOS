# Changelog

## [0.2.0-alpha.1] - 2026-12-13 (Alpha)
First public extraction of the **multi-AI coordination core** from the private EggAIOS monorepo (snapshot of branch `v9/integration` @ `8e9385d`; private history is NOT included).
### Included
- Shared coordination board (SQLite): tasks, exclusive write claims, heartbeats, fencing tokens, port leases, cross-review (no self-review), handoffs, quota hand-off, stale-claim recovery.
- Git lock guard (`tools/git_lock_guard.py`, `tools/claim_worktree.py`), protected credential holder, quota auto-pause/resume watcher.
- `tools/demo_collab.py`, `DEMO.cmd`, 69 offline tests (`VERIFY.cmd`).
### Removed for the public Alpha
- Everything not needed by the core: EggCloud, EggRole/persona/story features, Drive/Discord integrations, cross-machine (peer) dispatch, dashboards, all private evidence and local-path seed data.
### Not done
- Live end-to-end run with three real AI memberships (see README).
