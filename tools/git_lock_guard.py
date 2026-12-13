# SPDX-License-Identifier: Apache-2.0
"""CLI wrapper for EggAIOS Git pre-commit lock checks and central integration gate."""
import argparse
import json
from pathlib import Path
import sys

from egg.git_guard import install_pre_commit_hook, verify_integration_gate, verify_staged_commit


def main(argv=None):
    parser = argparse.ArgumentParser(description="EggAIOS Git lock guard and central integration gate")
    sub = parser.add_subparsers(dest="cmd", required=True)

    cs = sub.add_parser("check-staged")
    cs.add_argument("--tree", type=Path, default=Path.cwd())
    cs.add_argument("--claims-dir", type=Path, default=None)
    cs.add_argument("--require-lock", action="store_true")

    ih = sub.add_parser("install-hook")
    ih.add_argument("--tree", type=Path, default=Path.cwd())
    ih.add_argument("--claims-dir", type=Path, default=None)
    ih.add_argument("--require-lock", action="store_true")
    ih.add_argument("--python-exe", default=None)

    vg = sub.add_parser("verify-gate")
    vg.add_argument("--tree", type=Path, default=Path.cwd())
    vg.add_argument("--base", required=True)
    vg.add_argument("--head", required=True)
    vg.add_argument("--claims-dir", type=Path, default=None)
    vg.add_argument("--board-dir", type=Path, default=None)
    vg.add_argument("--task", default=None)
    vg.add_argument("--agent", default=None)
    vg.add_argument("--fencing-token", type=int, default=None)
    vg.add_argument("--expected-tree", type=Path, default=None)

    args = parser.parse_args(argv)
    if args.cmd == "install-hook":
        hook = install_pre_commit_hook(
            args.tree,
            claims_dir=args.claims_dir,
            require_own_lock=args.require_lock,
            python_exe=args.python_exe,
        )
        print(json.dumps({"installed": str(hook)}, ensure_ascii=False))
        return

    if args.cmd == "check-staged":
        result = verify_staged_commit(
            args.tree,
            claims_dir=args.claims_dir,
            require_own_lock=args.require_lock,
        )
    else:
        result = verify_integration_gate(
            args.tree,
            args.base,
            args.head,
            claims_dir=args.claims_dir,
            board_dir=args.board_dir,
            task_id=args.task,
            expected_agent=args.agent,
            expected_fencing_token=args.fencing_token,
            expected_tree=args.expected_tree,
        )

    sys.stdout.buffer.write((json.dumps(result, ensure_ascii=False, indent=2) + "\n").encode("utf8"))
    if not result["allowed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
