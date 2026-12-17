<?php
// Panda Test Laravel controller - RISKY example. Made up for testing Falcon Scan.
namespace App\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

class OrderController extends Controller
{
    public function search(Request $request)
    {
        $term = $request->input('term');
        return DB::select("SELECT * FROM orders WHERE note LIKE '%" . $term . "%'");
    }

    public function show($id)
    {
        return DB::table('orders')->whereRaw("id = $id")->first();
    }
}
