<?php
// vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
use App\Http\Controllers\InvoiceController;
use App\Http\Controllers\ReportController;
use App\Http\Controllers\UploadController;
use Illuminate\Support\Facades\Route;

Route::middleware('auth:sanctum')->group(function () {
    Route::get('/invoices/{id}', [InvoiceController::class, 'show']);
    Route::get('/reports/status', [ReportController::class, 'byStatus']);
    Route::post('/attachments', [UploadController::class, 'store']);
    Route::put('/profile', fn (\Illuminate\Http\Request $r) => tap($r->user())->update($r->all()));
});
