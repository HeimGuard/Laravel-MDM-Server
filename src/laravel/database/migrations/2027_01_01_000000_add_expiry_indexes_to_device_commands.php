<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * The commands of all devices are looked up by their status (the ones that timed out, on every live refresh of the device list)
 * and by when they changed (the failed ones of the last day): without these the whole history is read.
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::table('device_commands', function (Blueprint $table) {
            $table->index('status');
            $table->index('updated_at');
        });
    }

    public function down(): void
    {
        Schema::table('device_commands', function (Blueprint $table) {
            $table->dropIndex(['status']);
            $table->dropIndex(['updated_at']);
        });
    }
};
