<?php
// Panda Test Laravel routes - FIXED example. Made up for testing Falcon Scan.
use Illuminate\Support\Facades\Route;

Route::middleware('auth')->group(function () {
    Route::get('/orders/{id}', [OrderController::class, 'show']);
    Route::post('/orders/search', [OrderController::class, 'search']);
    Route::delete('/admin/users/{id}', [UserController::class, 'destroy'])->middleware('can:delete-users');
});
