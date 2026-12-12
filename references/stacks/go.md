# Stack: Go (net/http, Gin, Echo, Fiber, chi, gRPC)

Detected by `go.mod`.

## Tools
gosec (`gosec -fmt sarif ./...`); govulncheck (reachability-aware: reports only vulnerable functions the code actually calls); staticcheck; Semgrep (`p/golang`); CodeQL `go` (needs a working build); `go test -race ./...` on the test suite; `go vet`; gitleaks; Trivy for images.

## Mandatory coverage
- [ ] Every handler and gRPC method sits behind authentication middleware or interceptors; check route groups registered outside the protected group, and `grpc.UnaryInterceptor` *and* `StreamInterceptor`
- [ ] Object-level authorization: handlers load records by ID **and** owner/tenant, not by ID alone
- [ ] SQL built with `fmt.Sprintf`/`+` into `db.Query`, `Exec`, `Raw` (GORM `Raw`, `Where` with string concatenation, `Order` with user input)
- [ ] Templates: `text/template` used for HTML, or `template.HTML(...)`/`template.JS(...)` wrapping user data
- [ ] SSRF: `http.Get(userURL)`, webhook/image fetchers without an allow-list; redirects followed to internal addresses and `169.254.169.254`
- [ ] Path traversal: `filepath.Join(base, userInput)` without checking the result stays under `base` (`..`, absolute paths); `http.ServeFile`/`http.Dir` on user paths; zip/tar extraction ("zip slip")
- [ ] Command execution: `exec.Command("sh", "-c", ...)` with user input
- [ ] TLS: `InsecureSkipVerify: true`, `MinVersion` below TLS 1.2, custom `VerifyPeerCertificate` that returns nil
- [ ] Randomness: `math/rand` (or `math/rand/v2`) used for tokens, OTPs, IDs, password resets instead of `crypto/rand`
- [ ] Secret comparison with `==` or `bytes.Equal` instead of `subtle.ConstantTimeCompare` / `hmac.Equal`
- [ ] JWT: algorithm not pinned in the key function (`alg: none`, HS/RS confusion), `exp`/`aud`/`iss` not validated
- [ ] Denial of service: `http.Server` without `ReadHeaderTimeout`/`ReadTimeout`/`WriteTimeout`/`IdleTimeout`; `http.ListenAndServe` with the default server; no `http.MaxBytesReader`; `io.ReadAll` on request bodies; unbounded goroutines or channels per request
- [ ] Integer conversions: `strconv.Atoi` then cast to `int32`/`uint`, or `int64 → int32` on amounts, lengths, indexes (silent wrap-around)
- [ ] Concurrency: maps shared between goroutines without a mutex (crash), races on balances or counters (`go test -race`), check-then-act on the database without a transaction or row lock
- [ ] Errors: `err` ignored (`_ =`) on authorization, signature or database calls; panics on user input not recovered (one request can stop the process if there is no recovery middleware)
- [ ] Error details, stack traces or SQL errors returned to clients; `pprof` (`net/http/pprof` import) or `expvar` exposed on the public listener
- [ ] CORS: `AllowOrigins: ["*"]` with `AllowCredentials: true`, or the request `Origin` reflected
- [ ] Cookies: `Secure`, `HttpOnly`, `SameSite` set; session tokens not in URLs
- [ ] Supply chain: `go.sum` committed; `replace` directives pointing to forks or local paths reviewed; `GOFLAGS=-mod=mod` or `GONOSUMDB`/`GOPRIVATE` settings that skip checksum verification; `//go:generate` and `cgo` code reviewed
- [ ] `unsafe` package and cgo boundaries reviewed like C code

## Common flaws and fixes
**SQL built with `fmt.Sprintf`**
```go
// Bad
rows, err := db.Query(fmt.Sprintf("SELECT * FROM users WHERE email = '%s'", email))
// Good
rows, err := db.QueryContext(ctx, "SELECT id, email FROM users WHERE email = $1", email)
```
For `ORDER BY` columns, map user input to an allow-list of column names; placeholders cannot bind identifiers.

**Hardened server**
```go
srv := &http.Server{
    Addr: ":8443", Handler: mux,
    ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second,
    WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second,
    MaxHeaderBytes: 1 << 20,
    TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12},
}
// per handler: r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
```

**Path traversal**
```go
p := filepath.Join(baseDir, filepath.Clean("/"+name)) // rooted clean removes ..
if !strings.HasPrefix(p, filepath.Clean(baseDir)+string(os.PathSeparator)) { return errForbidden }
```
On Go 1.24+, prefer `os.OpenRoot(baseDir)` and `root.Open(name)`, which refuse escapes, including through symlinks.

**Tokens**: `b := make([]byte, 32); _, _ = rand.Read(b)` from `crypto/rand`; encode with `base64.RawURLEncoding`. Compare with `subtle.ConstantTimeCompare`.

**JWT**: `jwt.Parse(tok, keyFunc, jwt.WithValidMethods([]string{"RS256"}), jwt.WithAudience(aud), jwt.WithIssuer(iss), jwt.WithExpirationRequired())`.

**Integer conversion**: parse with the target size (`strconv.ParseInt(s, 10, 32)`), check the range before casting, and keep money in `int64` minor units or a decimal type, never `float64`.

**Ownership in the query**: `SELECT ... WHERE id = $1 AND org_id = $2` with `org_id` from the authenticated session, never from the request.
