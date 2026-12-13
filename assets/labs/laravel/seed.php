<?php
// vapt-squad lab seed for Laravel, run with `php /opt/vapt-lab/seed.php` from the app folder (it boots the app
// itself, so it does not need laravel/tinker). Creates one account per role with a canary
// marker, issues a Sanctum API token when Sanctum is installed, runs the project's own lab seed if it has one,
// and prints one line starting with VAPT_LAB_RESULT= and a JSON object.
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Schema;

require getcwd() . '/vendor/autoload.php';
$app = require getcwd() . '/bootstrap/app.php';
$app->make(Illuminate\Contracts\Console\Kernel::class)->bootstrap();

$accounts = json_decode(getenv('VAPT_LAB_ACCOUNTS'), true);
$userClass = config('auth.providers.users.model', \App\Models\User::class);
$table = (new $userClass)->getTable();
$out = ['accounts' => [], 'canaries' => [], 'notes' => []];
foreach ($accounts as $acc) {
    $attrs = ['name' => $acc['canary'], 'password' => Hash::make($acc['password'])];
    foreach (['is_admin' => (bool) ($acc['admin'] ?? false), 'role' => $acc['role']] as $col => $val) {
        if (Schema::hasColumn($table, $col)) { $attrs[$col] = $val; }
    }
    if (Schema::hasColumn($table, 'organisation_id')) { $attrs['organisation_id'] = $acc['org'] ?? 1; }
    if (Schema::hasColumn($table, 'email_verified_at')) { $attrs['email_verified_at'] = now(); }
    // forceFill: the lab sets columns the app may protect from mass assignment (role, is_admin, organisation_id)
    $user = $userClass::query()->firstOrNew(['email' => $acc['username'] . '@lab.invalid']);
    $user->forceFill($attrs)->save();
    $token = method_exists($user, 'createToken') ? $user->createToken('vapt-lab')->plainTextToken : '';
    $out['accounts'][] = ['role' => $acc['role'], 'username' => $acc['username'] . '@lab.invalid', 'id' => $user->getKey(),
                          'token' => $token];
    $out['canaries'][] = ['canary' => $acc['canary'], 'where' => $table . '.name', 'id' => $user->getKey(), 'owner' => $acc['role']];
}
$hook = getenv('VAPT_LAB_SEED_HOOK');
if ($hook && file_exists($hook)) {
    $ACCOUNTS = $out['accounts'];
    $CANARIES = [];
    require $hook;
    $out['canaries'] = array_merge($out['canaries'], $CANARIES);
    $out['notes'][] = 'ran project seed ' . basename($hook);
}
echo 'VAPT_LAB_RESULT=' . json_encode($out) . PHP_EOL;
