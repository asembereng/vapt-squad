# Security policy

## Reporting a vulnerability in vapt-squad
Please report privately through **GitHub Security Advisories** ("Report a vulnerability" on the repository's Security tab). Do not open a public issue.

Especially relevant: ways to bypass the scope gate, kill switch or evidence chain; prompt-injection paths that make agents act outside the rules of engagement; redaction gaps that leak secrets into reports or the evidence chain; anything in the installer that writes outside the skill folders.

We aim to acknowledge reports within 5 working days and to agree a disclosure date with you.

## Using vapt-squad responsibly
vapt-squad is for **authorised** security assessments of systems you own or have written permission to test. Hosted targets require an authorisation reference, production is treated as evidence, and the guardrails log every action. You remain responsible for complying with the law and your engagement contract. The guardrails reduce risk; they do not replace network-level egress controls for hosted or high-assurance work.

Review any skill, including this one, before installing it: read `SKILL.md` and the scripts.
