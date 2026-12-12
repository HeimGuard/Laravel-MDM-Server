<?php

use App\Http\Controllers\Api\V1\FindingController;
use App\Http\Controllers\Api\V1\ReadController;
use Illuminate\Support\Facades\Route;

// The read-only API for people and tools (docs/api.md, /api/v1). The signed endpoints of the agents are routes/agent.php.
Route::prefix('v1')->name('api.v1.')->middleware(['auth:sanctum', 'throttle:120,1'])->controller(ReadController::class)->group(function () {
    Route::get('/', 'index')->name('index');
    Route::get('/devices', 'devices')->name('devices');
    Route::get('/devices/{device}', 'showDevice')->name('device')->whereNumber('device');
    Route::prefix('/devices/{device}')->where(['device' => '[0-9]+'])->group(function () {
        Route::get('/values', 'values');
        Route::get('/values/history', 'valueHistory');
        Route::get('/inventory', 'inventory');
        Route::get('/events', 'deviceEvents');
        Route::get('/findings', 'deviceFindings');
        Route::get('/alerts', 'deviceAlerts');
        Route::get('/commands', 'commands');
        Route::get('/script-runs', 'scriptRuns');
    });
    Route::get('/events', 'events');
    Route::get('/findings', 'findings');
    Route::get('/alerts', 'alerts');
    Route::get('/sites', 'sites');
    Route::get('/neighbours', 'neighbours');
});

// The one write of the API: acknowledging open findings (docs/api.md), as the Security page does it.
Route::prefix('v1')->name('api.v1.')->middleware(['auth:sanctum', 'throttle:30,1'])->group(function () {
    Route::post('/findings/acknowledge', [FindingController::class, 'acknowledge'])->name('findings.acknowledge');
});
