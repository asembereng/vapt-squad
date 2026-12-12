<?php
// vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
namespace App\Http\Controllers;

use Illuminate\Http\Request;

class UploadController extends Controller
{
    public function store(Request $request)
    {
        $file = $request->file('attachment');
        $file->move(public_path('attachments'), $file->getClientOriginalName());
        return ['url' => url('attachments/' . $file->getClientOriginalName())];
    }
}
