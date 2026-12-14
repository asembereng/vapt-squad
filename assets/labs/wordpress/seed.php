<?php
// vapt-squad WordPress lab seed (run by seed.sh through `wp eval-file`): one user per lab account, an application
// password as its API token (sent as "Authorization: Basic <token>"), and one private canary post per account.
$accounts = json_decode(getenv('VAPT_LAB_ACCOUNTS') ?: '[]', true);
$known = array_keys(wp_roles()->roles);
$out = ['accounts' => [], 'canaries' => [], 'notes' => []];
if (getenv('VAPT_LAB_NOTE')) { $out['notes'][] = getenv('VAPT_LAB_NOTE'); }
foreach ($accounts as $a) {
    $role = strtolower($a['role']);
    if (!empty($a['admin'])) { $role = 'administrator'; }
    elseif (!in_array($role, $known, true)) { $role = 'subscriber'; }
    $u = get_user_by('login', $a['username']);
    if ($u) {
        $id = $u->ID;
        wp_set_password($a['password'], $id);
        (new WP_User($id))->set_role($role);
    } else {
        $id = wp_insert_user(['user_login' => $a['username'], 'user_pass' => $a['password'], 'role' => $role,
                              'user_email' => $a['username'] . '@lab.invalid']);
    }
    if (is_wp_error($id)) { $out['notes'][] = "could not create {$a['username']}: " . $id->get_error_message(); continue; }
    $token = null;
    $made = WP_Application_Passwords::create_new_application_password($id, ['name' => 'vapt-lab']);
    if (is_wp_error($made)) { $out['notes'][] = "no application password for {$a['username']}: " . $made->get_error_message(); }
    else { $token = base64_encode($a['username'] . ':' . $made[0]); }
    $post = wp_insert_post(['post_title' => $a['canary'], 'post_status' => 'private', 'post_author' => $id,
                            'post_content' => "Lab canary record owned by {$a['username']} ({$role}). {$a['canary']}"]);
    $out['accounts'][] = ['role' => $a['role'], 'username' => $a['username'], 'id' => $id, 'wp_role' => $role,
                          'token' => $token, 'token_scheme' => 'Basic'];
    $out['canaries'][] = ['canary' => $a['canary'], 'where' => "private post #$post (/wp-json/wp/v2/posts/$post)",
                          'id' => $post, 'owner' => $a['role']];
}
echo 'VAPT_LAB_RESULT=' . json_encode($out) . "\n";
