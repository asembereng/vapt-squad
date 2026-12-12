# Stack: generic web, hosts and network services

Applies to every engagement with a web interface or servers, in addition to language-specific packs. Container images, Compose, Kubernetes, Terraform and CI pipelines are covered by the `containers-iac` pack.

## Tools
testssl.sh, nmap and Nuclei (approved hosts only); Lynis or CIS-CAT for hosts; Burp Suite or OWASP ZAP; Trivy (filesystem).

## Mandatory coverage
- [ ] Only the reverse proxy is exposed; databases, caches, object-storage consoles, MDM/admin consoles and monitoring UIs are on internal networks
- [ ] Default credentials changed everywhere (databases, MinIO, Grafana, RabbitMQ, Keycloak, MDM, routers)
- [ ] Reverse proxy: TLS 1.2+ only, HSTS, server tokens off, request size limits, timeouts (slowloris)
- [ ] Security headers: CSP, `X-Content-Type-Options`, `frame-ancestors`/`X-Frame-Options`, `Referrer-Policy`
- [ ] Redis/Memcached require authentication and are not reachable externally
- [ ] Object storage: buckets private, object lock / versioning where records must be immutable
- [ ] SSH: keys only, no root login, list of key holders reviewed
- [ ] Hosts patched; unnecessary services disabled; host firewall default deny
- [ ] Time synchronisation (NTP) for trustworthy logs and timestamps
- [ ] Logs shipped off-host and protected from the application's own credentials
- [ ] Backups encrypted, stored off-site, and a restore tested

## Common fixes
- Nginx: `server_tokens off; client_max_body_size <limit>; client_body_timeout 10s; client_header_timeout 10s;` plus rate limiting (`limit_req_zone`) and `ssl_protocols TLSv1.2 TLSv1.3;`.
- Headers: `add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always; add_header Content-Security-Policy "default-src 'self'; frame-ancestors 'none'" always; add_header X-Content-Type-Options nosniff always;`.
- SSH: `PasswordAuthentication no`, `PermitRootLogin no`, `AllowUsers <list>`.
