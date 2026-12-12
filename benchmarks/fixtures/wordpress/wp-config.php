<?php
// vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
define('DB_NAME', 'wordpress');
define('DB_USER', 'wp');
define('DB_PASSWORD', getenv('WP_DB_PASSWORD'));
define('DB_HOST', 'db');
define('WP_DEBUG', true);
define('WP_DEBUG_DISPLAY', true);
$table_prefix = 'wp_';
require_once ABSPATH . 'wp-settings.php';
