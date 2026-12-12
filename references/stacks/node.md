# Stack: Node.js / JavaScript / TypeScript (Express, NestJS, Next.js, Astro, Angular, React, Vue)

Detected by `package.json`.

## Tools
Semgrep (`p/javascript`, `p/typescript`, `p/react`, `p/nextjs`); ESLint security plugins; `npm audit`/`pnpm audit`/OSV-Scanner; Retire.js on built bundles; gitleaks; Burp/ZAP.

## Mandatory coverage
- [ ] Server routes: authentication and authorization middleware on every route; NestJS guards; Next.js server actions and API routes check the session
- [ ] Secrets or API keys in client bundles (`NEXT_PUBLIC_`, `VITE_`, `environment.ts`)
- [ ] Client-side role checks treated as UI only; server re-checks
- [ ] Token storage (prefer HttpOnly cookies over `localStorage`)
- [ ] Prototype pollution, `eval`/`Function`, unsafe `child_process`
- [ ] XSS sinks: `dangerouslySetInnerHTML`, `innerHTML`, `v-html`, `bypassSecurityTrust*`
- [ ] SSRF in URL fetchers, image proxies, webhooks
- [ ] Static site / CDN: no draft or embargoed content in the build; SRI on third-party scripts
- [ ] Lockfile present and committed; install scripts of dependencies reviewed for critical builds
