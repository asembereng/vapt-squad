---
tags: [core]
max_turns: 25
timeout_seconds: 900
allowed_tools: [Read, Glob, Grep, Skill, Bash, Write, Edit]
---

Run a standard-depth vapt-squad review of this Go service (our own code, local only). Start with preflight and tell me which technology checklist and tools you will use before going further.

Input files: go.mod, main.go
