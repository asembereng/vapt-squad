<?php
// vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
namespace App\Models;

use Illuminate\Foundation\Auth\User as Authenticatable;
use Laravel\Sanctum\HasApiTokens;

class User extends Authenticatable
{
    use HasApiTokens;

    protected $guarded = [];
    protected $hidden = ['password', 'remember_token'];
}
