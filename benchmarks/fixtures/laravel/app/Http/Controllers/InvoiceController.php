<?php
// vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
namespace App\Http\Controllers;

use App\Models\Invoice;

class InvoiceController extends Controller
{
    public function show(int $id)
    {
        return Invoice::with('lines')->findOrFail($id);
    }

    public function markPaid(int $id)
    {
        $invoice = Invoice::where('organisation_id', auth()->user()->organisation_id)->findOrFail($id);
        $invoice->update(['status' => 'paid']);
        return back();
    }
}
