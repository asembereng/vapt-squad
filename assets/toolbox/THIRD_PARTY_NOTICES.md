# Third-party software in the vapt-squad toolbox image

The toolbox image bundles the tools below, unmodified, under their own licences. vapt-squad's own code is MIT. The complete package list with versions and licences is in the image's SBOM, attached to every published image (`docker buildx imagetools inspect <image> --format '{{json .SBOM}}'`). Source code for every Debian package is available from Debian (https://sources.debian.org); for the other tools, from the upstream projects linked below at the version shown.

Recheck this file whenever a version changes (release checklist).

| Tool | Version | Licence | Upstream |
|---|---|---|---|
| Debian 13 "trixie" slim base and packages (Python 3, Node.js, npm, PHP, Composer, git, jq, curl, tini…) | per SBOM | various, per package (see `/usr/share/doc/*/copyright` in the image) | https://www.debian.org |
| Semgrep Community Edition (engine only; registry rules are **not** bundled, their licence forbids redistribution) | 1.189.0 | LGPL-2.1 | https://github.com/semgrep/semgrep |
| Bandit | see `tools.txt` | Apache-2.0 | https://github.com/PyCQA/bandit |
| pip-audit | 2.10.1 | Apache-2.0 | https://github.com/pypa/pip-audit |
| cvss (Python) | 3.6 | LGPL-3.0 | https://github.com/RedHatProductSecurity/cvss |
| Checkov | 3.4.14 | Apache-2.0 | https://github.com/bridgecrewio/checkov |
| Trivy | 0.77.0 | Apache-2.0 | https://github.com/aquasecurity/trivy |
| gitleaks | 8.30.1 | MIT | https://github.com/gitleaks/gitleaks |
| OSV-Scanner | 2.7.1 | Apache-2.0 | https://github.com/google/osv-scanner |
| hadolint | 2.16.1 | GPL-3.0 | https://github.com/hadolint/hadolint |
| Go toolchain | 1.27.5 | BSD-3-Clause | https://go.dev |
| gosec | 2.30.0 | Apache-2.0 | https://github.com/securego/gosec |
| govulncheck (golang.org/x/vuln) | 1.11.0 | BSD-3-Clause | https://go.googlesource.com/vuln |
| cargo-audit | 0.23.0 | Apache-2.0 OR MIT | https://github.com/rustsec/rustsec |
| PHP_CodeSniffer | 3.13.6 | BSD-3-Clause | https://github.com/PHPCSStandards/PHP_CodeSniffer |
| WordPress Coding Standards | 3.4.1 | MIT | https://github.com/WordPress/WordPress-Coding-Standards |
| PHPCSUtils, PHPCSExtra | 1.2.3, 1.5.1 | LGPL-3.0 | https://github.com/PHPCSStandards |
| phpcodesniffer-composer-installer | 1.2.1 | MIT | https://github.com/PHPCSStandards/composer-installer |
| **browser variant only:** Chromium (Debian package) | per SBOM | BSD-3-Clause and others (see `/usr/share/doc/chromium/copyright`) | https://www.chromium.org |
| **browser variant only:** Playwright for Python | 1.66.0 | Apache-2.0 | https://github.com/microsoft/playwright-python |
| **browser variant only:** greenlet | 3.5.6 | MIT AND PSF-2.0 | https://github.com/python-greenlet/greenlet |

Exact Python dependency versions are pinned with hashes in `tools.txt` and `checkov.txt`; PHP versions in `php/composer.lock`.

Not bundled: CodeQL (its licence allows free use only on open-source code; it is planned for the `full` variant, off by default behind `VAPT_ENABLE_CODEQL=1`), Semgrep registry rules, commercial scanners. Tokens for services such as NVD or WPScan come from your environment at run time, never from the image.
