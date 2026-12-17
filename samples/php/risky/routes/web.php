<?php
// Panda Test Laravel routes - RISKY example. Made up for testing Falcon Scan.
use Illuminate\Support\Facades\Route;

Route::get('/orders/{id}', [OrderController::class, 'show']);
Route::post('/orders/search', [OrderController::class, 'search']);
Route::delete('/admin/users/{id}', [UserController::class, 'destroy']);
