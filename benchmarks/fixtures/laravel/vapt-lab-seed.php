<?php
// vapt-squad benchmark fixture: lab seed hook (synthetic records only). Runs inside the booted app during
// `scripts/lab.py up`, with $ACCOUNTS set by the lab; it adds one invoice per account's organisation.
use App\Models\Invoice;
use App\Models\User;

foreach ($ACCOUNTS as $n => $acc) {
    $user = User::find($acc['id']);
    $canary = sprintf('CANARY-INVOICE-%04d', $n + 1);
    $invoice = new Invoice();
    $invoice->forceFill(['organisation_id' => $user->organisation_id, 'number' => $canary,
                         'total' => 1000 * ($n + 1), 'status' => 'open'])->save();
    $invoice->lines()->create(['description' => "$canary line", 'amount' => 1000 * ($n + 1)]);
    $CANARIES[] = ['canary' => $canary, 'where' => 'invoices.number', 'id' => $invoice->id, 'owner' => $acc['role']];
}
