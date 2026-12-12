# Stack: generic web, containers and infrastructure

Applies to every engagement with a web interface, containers or servers, in addition to language-specific packs.

## Tools
Docker/Compose review; Trivy (images, filesystem, IaC); Checkov; hadolint; testssl.sh (approved hosts); nmap/Nuclei (approved hosts only); Lynis or CIS-CAT for hosts.

## Mandatory coverage
- [ ] Containers do not run as root; no `privileged`, no Docker socket mounted, read-only root filesystem where possible
- [ ] Only the reverse proxy is exposed; databases, caches, object-storage consoles, MDM/admin consoles and monitoring UIs are on internal networks
- [ ] Default credentials changed everywhere (databases, MinIO, Grafana, RabbitMQ, Keycloak, MDM)
- [ ] Reverse proxy: TLS 1.2+ only, HSTS, server tokens off, request size limits, timeouts (slowloris)
- [ ] Redis/Memcached require authentication and are not reachable externally
- [ ] Object storage: buckets private, object lock / versioning where records must be immutable
- [ ] SSH: keys only, no root login, list of key holders reviewed
- [ ] Time synchronisation (NTP) for trustworthy logs and timestamps
- [ ] Logs shipped off-host and protected from the application's own credentials

## Common fixes
- Compose: `user: "10001:10001"`, `read_only: true`, `cap_drop: [ALL]`, `security_opt: ["no-new-privileges:true"]`; publish ports only on the proxy.
- Nginx: `server_tokens off; client_max_body_size <limit>; client_body_timeout 10s; client_header_timeout 10s;` plus rate limiting (`limit_req_zone`).
