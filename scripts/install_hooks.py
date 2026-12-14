#!/usr/bin/env python3
"""Install the vapt-squad guardrail hooks into Claude Code settings.

  python scripts/install_hooks.py --workspace <engagement folder>   # project settings (recommended)
  python scripts/install_hooks.py --user                            # ~/.claude/settings.json
  python scripts/install_hooks.py --workspace <dir> --uninstall

The hooks do nothing outside an engagement folder (no assessment/engagement.json), so a user-level
install is safe. Existing settings and other hooks are kept. Other harnesses (Codex, Gemini CLI,
OpenCode) do not use these hooks: agents there run network commands through scripts/guard.py run.
"""
from __future__ import annotations

import argparse
import json
import shlex
import sys
from pathlib import Path

HOOKS = Path(__file__).resolve().parent / "hooks"
MARK = "vapt-squad"
PRE_MATCHER = "Bash|WebFetch|Read|Grep|Glob|Write|Edit|MultiEdit|NotebookEdit|mcp__.*navigate.*|mcp__.*open_url.*"
POST_MATCHER = "Bash|WebFetch|WebSearch|Write|Edit|MultiEdit|NotebookEdit|mcp__.*"


def python_cmd() -> str:
    """'python3' when it is on PATH (so the same settings work on the host and inside the sealed container,
    where the skill is mounted at the same path), otherwise this interpreter's full path."""
    import os
    import shutil
    return "python3" if os.name != "nt" and shutil.which("python3") else sys.executable


def entry(script: str) -> dict:
    return {"type": "command", "command": f"{shlex.quote(python_cmd())} {shlex.quote(str(HOOKS / script))}",
            "timeout": 30}


def strip_ours(groups: list) -> list:
    out = []
    for g in groups:
        hooks = [h for h in g.get("hooks", []) if MARK not in h.get("command", "") and str(HOOKS) not in h.get("command", "")]
        if hooks:
            out.append({**g, "hooks": hooks})
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--workspace")
    g.add_argument("--user", action="store_true")
    ap.add_argument("--uninstall", action="store_true")
    a = ap.parse_args()
    path = (Path.home() / ".claude" / "settings.json") if a.user else \
        Path(a.workspace).expanduser().resolve() / ".claude" / "settings.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    settings = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    hooks = settings.setdefault("hooks", {})
    for ev in ("PreToolUse", "PostToolUse"):
        hooks[ev] = strip_ours(hooks.get(ev, []))
    if not a.uninstall:
        hooks["PreToolUse"].append({"matcher": PRE_MATCHER, "hooks": [entry("pre_tool_use.py")]})
        hooks["PostToolUse"].append({"matcher": POST_MATCHER, "hooks": [entry("post_tool_use.py")]})
    for ev in ("PreToolUse", "PostToolUse"):
        if not hooks[ev]:
            del hooks[ev]
    if not hooks:
        settings.pop("hooks")
    path.write_text(json.dumps(settings, indent=2) + "\n", encoding="utf-8")
    print(("Removed" if a.uninstall else "Installed") + f" vapt-squad hooks in {path}")
    if not a.uninstall:
        print("Restart Claude Code (or open /hooks) so the new hooks load.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
