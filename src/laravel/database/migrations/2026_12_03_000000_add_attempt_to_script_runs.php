<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * One run is one row for the whole of it: when its detection found something to remediate (manual remediation) and
 * Remediate is pressed, the same row is sent again as the next attempt (agents 1.44.0+) instead of a second row.
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::table('script_runs', function (Blueprint $table) {
            $table->unsignedSmallInteger('attempt')->default(0);
        });
    }

    public function down(): void
    {
        Schema::table('script_runs', function (Blueprint $table) {
            $table->dropColumn('attempt');
        });
    }
};
