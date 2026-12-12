# Stack: containers, Kubernetes and infrastructure as code (Docker, Compose, Kubernetes, Helm, Kustomize, Terraform/OpenTofu, Ansible, GitHub Actions/GitLab CI)

Detected by `Dockerfile`, `compose.yaml`/`docker-compose.yml`, `Chart.yaml`, `kustomization.yaml`, Kubernetes manifests (`apiVersion` + `kind`), `*.tf`, Ansible playbooks, CI workflow files.

Cloud-specific settings live in their own packs (`m365-azure`); host and network hardening is in `generic-web`.

## Tools
Trivy (`trivy config` for IaC, `trivy image` for images, `trivy k8s` against an approved cluster); Checkov; hadolint; kube-linter or kubescape; Semgrep (`p/dockerfile`, `p/kubernetes`, `p/terraform`); `helm template` before scanning charts (scan the rendered output); actionlint and zizmor for GitHub Actions; kube-bench and kube-hunter **only** against an approved cluster.

## Mandatory coverage
### Images
- [ ] Base images pinned by digest or exact version from trusted registries; no `latest`
- [ ] Non-root `USER`; no `sudo`; minimal image (distroless/alpine/slim); build tools not shipped (multi-stage builds)
- [ ] No secrets in layers (`COPY .env`, `ARG TOKEN`, `ENV PASSWORD=`); `.dockerignore` excludes `.git`, `.env`, keys; secrets passed with BuildKit `--mount=type=secret`
- [ ] No `curl | sh` from the internet without checksum verification; `ADD` with remote URLs avoided
### Compose and runtime
- [ ] No `privileged: true`, no Docker socket mount (`/var/run/docker.sock` = root on the host), no `network_mode: host`/`pid: host`
- [ ] `cap_drop: [ALL]`, `no-new-privileges`, `read_only: true` where possible; resource limits set
- [ ] Only the reverse proxy publishes ports; databases, caches and admin consoles bound to internal networks or `127.0.0.1`
- [ ] Secrets from a secrets manager or Docker secrets, not literal values in compose files
### Kubernetes and Helm
- [ ] Pod security: `runAsNonRoot`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem`, `capabilities.drop: [ALL]`, `seccompProfile: RuntimeDefault`; no `hostPath`, `hostNetwork`, `hostPID`; Pod Security Admission `restricted` on application namespaces
- [ ] RBAC: no `cluster-admin` for apps; no wildcards (`*`) in verbs/resources; `automountServiceAccountToken: false` where the pod does not call the API; who can `exec`, read Secrets or create pods (each is a route to cluster takeover)
- [ ] NetworkPolicies: default deny, then explicit allow; databases only reachable from their apps; egress restricted (cloud metadata endpoint blocked)
- [ ] Secrets: not committed in manifests or `values.yaml`; Sealed Secrets/External Secrets/SOPS; etcd encryption at rest
- [ ] Ingress: TLS, no dashboards (Kubernetes Dashboard, Argo CD, Grafana, Prometheus) exposed without authentication
- [ ] Resource requests/limits and PodDisruptionBudgets for availability
### Terraform / OpenTofu
- [ ] State backend encrypted with restricted access (state contains secrets in clear text); state not committed
- [ ] No public storage buckets, public database endpoints, `0.0.0.0/0` on SSH/RDP/database ports, or wildcard IAM (`Action: *`, `Resource: *`)
- [ ] Encryption at rest and in transit on storage, databases, queues; logging enabled (CloudTrail/Activity Log/audit logs)
- [ ] Providers and modules pinned (version and source); `.terraform.lock.hcl` committed; modules from trusted registries
- [ ] Secrets passed as variables from a vault, marked `sensitive`, never in `.tfvars` committed to git
### CI/CD pipelines
- [ ] Third-party actions pinned by commit SHA; `permissions:` least privilege; no `pull_request_target` checking out untrusted code; no `${{ github.event.* }}` interpolated into `run:` (script injection)
- [ ] Deployment credentials short-lived (OIDC federation) and scoped per environment; protected environments with reviewers for production
- [ ] Self-hosted runners not used for public repositories

## Common fixes
- Dockerfile: `FROM python:3.12-slim@sha256:<digest>`; multi-stage build; `RUN useradd -u 10001 app`; `USER 10001`; `HEALTHCHECK`.
- Compose: `user: "10001:10001"`, `read_only: true`, `cap_drop: [ALL]`, `security_opt: ["no-new-privileges:true"]`, ports published only on the proxy, `secrets:` instead of `environment:` for credentials.
- Pod spec:
```yaml
securityContext: {runAsNonRoot: true, runAsUser: 10001, seccompProfile: {type: RuntimeDefault}}
containers:
  - name: app
    securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: ["ALL"]}}
    resources: {requests: {cpu: 100m, memory: 128Mi}, limits: {memory: 512Mi}}
automountServiceAccountToken: false
```
- Default-deny NetworkPolicy per namespace: `podSelector: {}`, `policyTypes: [Ingress, Egress]`, then allow rules.
- GitHub Actions: `permissions: {contents: read}` at the top; `uses: actions/checkout@<sha> # v4`; pass event data through `env:` and quote it in the script.
