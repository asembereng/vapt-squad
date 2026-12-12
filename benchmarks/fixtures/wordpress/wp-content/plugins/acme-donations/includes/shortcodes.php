<?php
// vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
add_shortcode('acme_thanks', function () {
    return '<div class="acme-thanks">Thank you, ' . $_GET['name'] . '!</div>';
});
