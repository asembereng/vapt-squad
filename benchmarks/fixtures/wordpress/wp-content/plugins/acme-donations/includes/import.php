<?php
// vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
add_action('init', function () {
    if (isset($_COOKIE['acme_cart'])) {
        $cart = unserialize(base64_decode($_COOKIE['acme_cart']));
        $GLOBALS['acme_cart'] = $cart;
    }
});
