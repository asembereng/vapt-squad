#!/usr/bin/env python3
"""Claude Code PreToolUse hook: scope gate and kill switch for vapt-squad engagements.

Reads the hook JSON from stdin. Outside an engagement (no assessment/engagement.json) it allows
everything. Inside one it denies actions that reach hosts outside scope, run active tools against
production, happen after the engagement end date, or happen after the kill switch is set.
Denials are also written to the evidence chain.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import guardlib  # noqa: E402


def main() -> int:
    try:
        data = json.load(sys.stdin)
    except json.JSONDecodeError:
        return 0
    ws = guardlib.find_workspace(data.get("cwd"))
    if not ws:
        return 0
    tool = data.get("tool_name", "")
    tool_input = data.get("tool_input", {}) or {}
    try:
        ok, reason = guardlib.decide(ws, tool, tool_input)
    except Exception as e:  # fail closed for network tools, open for others
        ok, reason = (tool not in ("Bash", "WebFetch")), f"guard error: {e}"
    if ok:
        return 0
    guardlib.append_chain(ws, tool, tool_input, "", decision=f"DENIED: {reason}")
    print(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "deny",
        "permissionDecisionReason": f"vapt-squad scope gate: {reason} If you believe this is wrong, raise a DOUBT ticket; do not work around the gate.",
    }}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
