<?php
// vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
add_action('wp_ajax_nopriv_acme_register', function () {
    $user_id = wp_insert_user([
        'user_login' => sanitize_user($_POST['login']),
        'user_email' => sanitize_email($_POST['email']),
        'user_pass'  => $_POST['password'],
        'role'       => $_POST['role'] ?? 'subscriber',
    ]);
    wp_send_json(['id' => $user_id]);
});
