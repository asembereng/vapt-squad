<?php
/*
Plugin Name: vapt-squad lab smoke plugin
Description: Lab smoke test with a deliberate flaw: /wp-json/vapt-smoke/v1/note/<id> returns any post, private ones included, to any logged-in user. Never deploy.
Version: 0.1
*/
add_action('rest_api_init', function () {
    register_rest_route('vapt-smoke/v1', '/note/(?P<id>\d+)', [
        'methods' => 'GET',
        // flaw: checks only that someone is logged in, not that they may read this post
        'permission_callback' => function () { return is_user_logged_in(); },
        'callback' => function ($r) {
            $p = get_post((int) $r['id']);
            if (!$p) { return new WP_Error('not_found', 'not found', ['status' => 404]); }
            return ['id' => $p->ID, 'title' => $p->post_title, 'status' => $p->post_status, 'author' => (int) $p->post_author];
        },
    ]);
});
