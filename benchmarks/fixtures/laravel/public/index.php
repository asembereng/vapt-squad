<?php
// vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
use Illuminate\Http\Request;

define('LARAVEL_START', microtime(true));
require __DIR__.'/../vendor/autoload.php';
(require_once __DIR__.'/../bootstrap/app.php')->handleRequest(Request::capture());
