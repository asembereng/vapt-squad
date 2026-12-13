# Scanners, CodeQL, variant analysis and the CWE crosswalk

## Run scanners first, then think
At the start of Phase 3, A04 (or A00) runs:
```bash
python scripts/run_scanners.py --workspace <ws>            # all available tools for the detected stacks
python scripts/run_scanners.py --workspace <ws> --semgrep-config ./rules-offline   # offline / air-gapped
```
Raw output goes to `assessment/scans/` (SARIF where possible) with `index.md` and `summary.json`. Missing or failed tools are coverage gaps.

Scanner hits are **leads, not findings**. An agent turns a hit into a finding only after confirming it (reachable code path, real data flow, exploitable in this configuration). Record false positives you rejected in the agent report, briefly, so A13 can spot-check them. Do not treat a clean scan as evidence that code is safe.

## Where the scanners run

`run_scanners.py` follows the engagement's sandbox mode (`references/sandbox.md`): in `toolbox` every tool runs in the container and tools missing from the image are coverage gaps; in `none` the tools installed here run, with steps that execute the target's own code skipped unless `--allow-builds` was given (status `skipped`, a coverage gap). Readers are hardened in both modes. `scans/index.md` records the mode, whether build steps ran, and any scanner settings found in the target (suppression files, ignore lists): review those, because a repository can hide its own results.

## CodeQL
Used for Python, JavaScript/TypeScript, C#, Java/Kotlin, Go and Rust with the `security-extended` suites. Interpreted languages and Rust use `--build-mode=none`. For C#, Java/Kotlin and Go the script tries `autobuild`; if the build fails, record a gap: an analysis without a real build misses data flows, so do not accept `build-mode=none` silently for C# or Java.

## Variant analysis (Phase 4)
For every validated finding whose root cause is a code pattern, A04 writes a Semgrep rule at `assessment/rules/F-###.yml` whose `id` starts with the finding id:
```yaml
rules:
  - id: F-301-approval-without-maker-checker
    languages: [python]
    severity: ERROR
    message: Approval set from request.user without refusing self-approval (see F-301)
    patterns:
      - pattern: $OBJ.approved_by = request.user
      - pattern-not-inside: |
          if $OBJ.$PREP == request.user:
              ...
          ...
```
Then `python scripts/variant_scan.py --workspace <ws>` lists every other place the pattern occurs (`scans/variants.md`). Confirm each; add confirmed ones to the finding as further instances (or a new finding if the impact differs). The same rule is reused by `fix_review.py` to prove that a patch fixes every instance.

## CWE crosswalk
`assets/data/cwe-crosswalk.json` maps about 100 common CWEs (including memory-safety CWEs for Rust, Go and native code) to OWASP Top 10 2021, ASVS 4.0.3 chapter, ISO/IEC 27001:2022 Annex A controls, PCI DSS 4.0 requirements and MITRE ATT&CK techniques, at control-family level. The register (`*` columns), the compliance map in the technical report and the SARIF tags use it automatically, so the mapping is the same whichever model ran the engagement.

It is **indicative**: it orients audit work and never certifies compliance. Assessors still cite the specific controls they tested in each finding's `standards`; a finding may override ATT&CK with `attack: [T1078, T1565]`. Extend the file when a CWE you use is missing (`unmapped` in the export tells you which).
