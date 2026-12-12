#!/usr/bin/env bash
# Install vapt-squad into the skills folders of the agent tools found on this machine.
#   bash scripts/install.sh            personal install (home directory)
#   bash scripts/install.sh --project  project install (current directory)
set -euo pipefail
SRC="$(cd "$(dirname "$0")/.." && pwd)"
NAME="vapt-squad"

if [[ "${1:-}" == "--project" ]]; then
  TARGETS=(".agents/skills" ".claude/skills" ".gemini/skills")
else
  TARGETS=("$HOME/.agents/skills")
  [[ -d "$HOME/.claude" ]] && TARGETS+=("$HOME/.claude/skills")
  [[ -d "$HOME/.codex" ]] && TARGETS+=("$HOME/.codex/skills")
  [[ -d "$HOME/.gemini" ]] && TARGETS+=("$HOME/.gemini/skills")
fi

for t in "${TARGETS[@]}"; do
  mkdir -p "$t"
  if [[ "$(cd "$t" && pwd)/$NAME" == "$SRC" ]]; then
    echo "skip $t (source folder)"; continue
  fi
  rm -rf "${t:?}/$NAME"
  cp -R "$SRC" "$t/$NAME"
  echo "installed → $t/$NAME"
done
echo "Optional: pip install python-docx openpyxl cvss pyyaml"
