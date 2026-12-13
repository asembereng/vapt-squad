<?php
// vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Route;

Route::middleware('auth')->group(function () {
    Route::get('/profile', fn () => view('profile', ['user' => auth()->user()]));
    // colleagues in the same organisation can open each other's profile
    Route::get('/team/{user}', function (\App\Models\User $user) {
        abort_unless($user->organisation_id === auth()->user()->organisation_id, 404);
        return view('profile', ['user' => $user]);
    });
    Route::post('/profile/bio', function (Request $request) {
        $request->user()->update(['bio' => $request->input('bio')]);
        return redirect('/profile');
    });
    Route::post('/invoices/{id}/mark-paid', [\App\Http\Controllers\InvoiceController::class, 'markPaid']);
});

Route::get('/login', [\App\Http\Controllers\AuthController::class, 'show'])->name('login');
Route::post('/login', [\App\Http\Controllers\AuthController::class, 'login'])->middleware('throttle:5,1');
Route::post('/logout', [\App\Http\Controllers\AuthController::class, 'logout'])->middleware('auth');
