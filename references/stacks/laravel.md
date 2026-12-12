# Stack: Laravel / PHP

Detected by `artisan`, `composer.json` with `laravel/framework`.

## Tools
Semgrep (`p/php`, `p/laravel`); Larastan/PHPStan; Enlightn; `composer audit`; gitleaks; Burp/ZAP.

## Mandatory coverage
- [ ] `APP_DEBUG=false`, `APP_KEY` not in the repo, `.env` not web-reachable
- [ ] Every route behind the right middleware (`auth`, `verified`, role/permission); policies/gates called in controllers (`$this->authorize`)
- [ ] Mass assignment: `$fillable` explicit, no `$guarded = []` on sensitive models
- [ ] Raw queries (`DB::raw`, `whereRaw`, `selectRaw`) with user input
- [ ] Blade `{!! !!}` with user data
- [ ] JWT/Sanctum/Passport: token lifetime, revocation, storage (not `localStorage` with a hard-coded client "encryption" key)
- [ ] File uploads (`store`, public disk), signed URLs
- [ ] Queued jobs and scheduled commands touching critical data
- [ ] CORS (`config/cors.php`) pinned to known origins

## Common fixes
- Route-model binding with a policy: `Route::put('/submissions/{submission}', ...)->can('update', 'submission');`
- Tokens in HttpOnly, Secure, SameSite=Strict cookies (Sanctum SPA mode); access tokens 15–60 minutes with rotation.
- `ServerTokens Prod` / `expose_php = Off`.
