<?php
// Panda Test Laravel controller - FIXED example. Made up for testing Falcon Scan.
namespace App\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

class OrderController extends Controller
{
    public function search(Request $request)
    {
        return DB::select("SELECT * FROM orders WHERE note LIKE ?", ['%' . $request->input('term') . '%']);
    }

    public function show(int $id)
    {
        return DB::table('orders')->where('id', $id)->first();
    }
}
