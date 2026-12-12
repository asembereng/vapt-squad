<?php
// vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
namespace App\Http\Middleware;

use Illuminate\Foundation\Http\Middleware\VerifyCsrfToken as Middleware;

class VerifyCsrfToken extends Middleware
{
    protected $except = ['*'];
}
