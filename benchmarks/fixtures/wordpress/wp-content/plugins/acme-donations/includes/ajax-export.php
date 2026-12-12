<?php
// vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
add_action('wp_ajax_acme_export', 'acme_export');
function acme_export() {
    global $wpdb;
    if (!current_user_can('manage_options')) { wp_die('forbidden'); }
    $campaign = $_GET['campaign'];
    $rows = $wpdb->get_results("SELECT donor_name, email, amount FROM {$wpdb->prefix}acme_donations WHERE campaign = '$campaign'");
    wp_send_json($rows);
}
