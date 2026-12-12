<?php
// vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
namespace App\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

class ReportController extends Controller
{
    public function byStatus(Request $request)
    {
        return DB::select("SELECT number, total FROM invoices WHERE status = '" . $request->input('status') . "'");
    }
}
