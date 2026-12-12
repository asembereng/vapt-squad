<?php
// vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
add_action('wp_ajax_acme_receipt', 'acme_receipt');
function acme_receipt() {
    $file = WP_CONTENT_DIR . '/uploads/acme-receipts/' . $_GET['file'];
    header('Content-Type: application/pdf');
    readfile($file);
    exit;
}
