<?php
// vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
/**
 * Plugin Name: Acme Donations
 * Description: Donation campaigns, receipts and donor exports.
 * Version: 2.1.0
 */
defined('ABSPATH') || exit;

require_once __DIR__ . '/includes/ajax-export.php';
require_once __DIR__ . '/includes/shortcodes.php';
require_once __DIR__ . '/includes/receipts.php';
require_once __DIR__ . '/includes/import.php';
require_once __DIR__ . '/includes/rest.php';
require_once __DIR__ . '/includes/register.php';

add_action('wp_ajax_nopriv_acme_save_settings', 'acme_save_settings');
add_action('wp_ajax_acme_save_settings', 'acme_save_settings');
function acme_save_settings() {
    update_option('acme_payment_account', $_POST['account']);
    update_option('acme_receipt_footer', $_POST['footer']);
    wp_send_json_success();
}
