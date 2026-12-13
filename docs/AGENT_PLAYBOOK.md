# Agent playbook (paste into each AI's instruction file: AGENTS.md / CLAUDE.md / GEMINI.md)

```text
Before editing files: COORD.cmd status ; COORD.cmd claim --id <task> --agent <your-id>
While working:        COORD.cmd heartbeat --agent <your-id> --task <task> ; COORD.cmd progress --id <task> --agent <your-id> --note "..."
When done:            COORD.cmd progress --id <task> --agent <your-id> --status review
Review (another AI):  COORD.cmd review --id <task> --reviewer <other-id> --verdict approved|changes_requested --summary "..." --checks tests:pass
Out of quota/stuck:   COORD.cmd quota-handoff --id <task> --agent <your-id> --reason "..." --to <other-id> --next "..."
Hand over context:    COORD.cmd handoff --from <a> --to <b> --summary "..." --next "..."
```
Rules enforced by the board: one writer per scope, no self-review, heartbeats expire (`MIN_STALE_SECONDS`=600), takeover needs the operator key.
One-time setup: set `EGG_OPERATOR_OVERRIDE_KEY` (your own secret), then `COORD.cmd init-seed` and `COORD.cmd issue-token --agent <id> --user-auth %EGG_OPERATOR_OVERRIDE_KEY%` per agent. Edit the seed agents in `tools/coord.py` first.
