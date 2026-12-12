# Stack: WordPress and WooCommerce (core, themes, plugins)

Detected by `wp-config.php`, `wp-config-sample.php`, `wp-content/`, a plugin header (`Plugin Name:`) or a theme header (`Theme Name:` in `style.css`).

Most WordPress compromises come from plugins and themes, not core. Review custom code line by line, and check every third-party plugin's version against known vulnerabilities.

## Tools
Semgrep (`p/php`, plus WordPress rules for nonces, capabilities and escaping); PHP_CodeSniffer with the WordPress Coding Standards security sniffs (`WordPress.Security.*`); `composer audit` where Composer is used; WPScan **only** against approved hosts (it is a network scanner; needs an API token for vulnerability data); WP-CLI (`wp core verify-checksums`, `wp plugin list --update=available`, `wp user list --role=administrator`) on a local copy; gitleaks.

## Mandatory coverage
- [ ] Core, plugins and themes up to date; abandoned plugins (no update for 2+ years, closed on wordpress.org) removed; nulled/pirated themes absent (often backdoored); `wp core verify-checksums` and plugin checksums clean
- [ ] Custom AJAX (`wp_ajax_*`, and especially `wp_ajax_nopriv_*`) and REST routes (`register_rest_route`): every handler checks a capability (`current_user_can`) **and** a nonce (`check_ajax_referer`/`wp_verify_nonce`) for state changes; REST routes have a real `permission_callback` (`__return_true` only for truly public reads)
- [ ] SQL: `$wpdb->query/get_results/get_var` with interpolated variables instead of `$wpdb->prepare()`; `LIKE` without `$wpdb->esc_like()`; `ORDER BY` from user input
- [ ] Output escaping: `echo $_GET[...]`, variables printed without `esc_html`, `esc_attr`, `esc_url`, `wp_kses_post`; shortcodes and widget output
- [ ] Input handling: `$_POST`/`$_REQUEST` used without `sanitize_text_field`, `absint`, `wp_unslash`
- [ ] File uploads: `wp_handle_upload` with allowed MIME types; no executable uploads; `uploads/` refuses PHP execution
- [ ] File inclusion and traversal: `include`/`require` with user input; file read/delete actions with user paths (a classic plugin flaw: delete `wp-config.php` → reinstall takeover)
- [ ] Object injection: `unserialize()`/`maybe_unserialize()` on user input or cookies
- [ ] Privilege escalation: `update_user_meta`/`wp_update_user` with user-supplied role or capabilities; registration that lets users choose a role; `update_option` reachable by low-privilege users (`users_can_register` + `default_role=administrator`)
- [ ] `wp-config.php`: `WP_DEBUG` and `WP_DEBUG_DISPLAY` off in production; unique salts; `DISALLOW_FILE_EDIT` true; `FORCE_SSL_ADMIN`; database user without global privileges; file not web-readable from backups (`wp-config.php.bak`, `.save`, `~`)
- [ ] Exposure: `xmlrpc.php` disabled or limited (brute force amplification, pingback SSRF); user enumeration via `/?author=1` and `/wp-json/wp/v2/users`; directory listing; `readme.html`, `debug.log` in `wp-content`
- [ ] Authentication: MFA for administrators; limited login attempts; application passwords reviewed; number of administrator accounts minimal
- [ ] WooCommerce: prices, discounts and totals recalculated on the server; order status changes only through gateways' verified callbacks (signature checked); customer data access restricted
- [ ] Hosting: PHP version supported; file permissions (`wp-config.php` 400/440, no world-writable directories); backups off the web root

## Common flaws and fixes
**AJAX handler without capability or nonce**
```php
// Bad
add_action('wp_ajax_nopriv_save_settings', 'save_settings');
function save_settings() { update_option('site_mode', $_POST['mode']); }
// Good
add_action('wp_ajax_save_settings', 'save_settings');
function save_settings() {
    check_ajax_referer('save_settings');
    if (!current_user_can('manage_options')) { wp_send_json_error(null, 403); }
    update_option('site_mode', sanitize_key(wp_unslash($_POST['mode'] ?? '')));
    wp_send_json_success();
}
```

**SQL**: `$wpdb->get_results($wpdb->prepare("SELECT * FROM {$wpdb->prefix}orders WHERE user_id = %d AND status = %s", $uid, $status));`

**REST route**: `'permission_callback' => fn() => current_user_can('edit_posts')`.

**Escaping**: escape late, at output: `echo esc_html($title); printf('<a href="%s">', esc_url($link));`.

**wp-config.php**: `define('DISALLOW_FILE_EDIT', true); define('WP_DEBUG', false); define('FORCE_SSL_ADMIN', true);` and generate salts from the official salt service.

**Uploads**: web server rule to deny PHP execution in `wp-content/uploads` (Nginx `location ~* /uploads/.*\.php$ { deny all; }`).
