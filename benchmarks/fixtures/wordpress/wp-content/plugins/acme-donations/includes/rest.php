<?php
// vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
add_action('rest_api_init', function () {
    register_rest_route('acme/v1', '/donors', [
        'methods' => 'GET',
        'callback' => function () {
            global $wpdb;
            return $wpdb->get_results("SELECT donor_name, email, phone, amount FROM {$wpdb->prefix}acme_donations");
        },
        'permission_callback' => '__return_true',
    ]);
});
