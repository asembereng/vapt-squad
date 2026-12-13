<?php
// vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\HasMany;

class Invoice extends Model
{
    protected $fillable = ['status'];

    public function lines(): HasMany
    {
        return $this->hasMany(InvoiceLine::class);
    }
}
