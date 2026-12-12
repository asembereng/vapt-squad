# Running vapt-squad on local or self-hosted models

Use when a client does not allow its code or data to be processed by a cloud AI service (`--data-residency local-model`), or when only anonymised material may leave (`--data-residency redact`).

## What changes and what doesn't

The skill folder, rules, roles, flags, scripts and reports stay the same. Only the model behind the agents changes. The scripts do not call any AI service, so they run fully offline.

## Set-up (summary; check current tool docs, they change often)

1. **Model server** on hardware the client accepts: Ollama, LM Studio or vLLM.
2. **Open-weight coding model** suited to long tool-using sessions. Choose the strongest model the hardware can run at a usable speed; prefer models with long context (64k tokens or more) and good tool calling. Re-evaluate the choice every few months.
3. **Agent harness** that reads `SKILL.md` and can use a local model (for example OpenCode, Goose or Cline; Codex CLI has offered a local-model option through Ollama). Install the skill in the harness's skills folder (see README).
4. Run preflight with `--model ollama:<name>` (or `lmstudio:` / `vllm:`) so the data-residency check passes.
5. Block outbound internet from the machine during the run, except package mirrors if needed, so nothing leaves by accident.

## Hardware guide (rough)

| Hardware | Suitable for |
|---|---|
| Workstation, 64 GB+ unified memory or a 24 GB GPU | Mid-size coding models; `quick` and focused `standard` runs on small/medium codebases; slow |
| Server with one or two 48–80 GB GPUs | Larger models; `standard` and `deep` runs |
| Rented GPU server in a jurisdiction the client accepts | Same as above without buying hardware |

## Making weaker models reliable

Local models are usually weaker than frontier cloud models at long, multi-step security reasoning, and miss subtle business-logic flaws most often. Compensate:

- **Let the scripts and scanners do the mechanical work.** Run SAST, secrets, dependency and IaC scanners first and give agents their output to triage, rather than asking the model to find everything by reading.
- **Smaller task cards**: one endpoint group, one workflow or one module per card.
- **`--validation strict`**: every finding reproduced.
- **Two local models** if available, one for testers and a different one for A13.
- **State it in the report**: "This assessment used a self-hosted model, <name>, at the client's request. Automated analysis of complex business logic is less reliable than with frontier models; the following areas received manual review: …"

## Hybrid: `--data-residency redact`

1. The local model reads the code and writes findings.
2. `scripts/redact.py` produces anonymised copies: code blocks, secrets, emails, IPs, hostnames and any names listed in `assessment/redact-terms.txt` are replaced with placeholders.
3. Only the redacted copies go to a cloud model, for a second opinion on severity, chains and report wording.
4. Cloud output is merged back by A00 on the local side. Nothing from the client's code leaves.
