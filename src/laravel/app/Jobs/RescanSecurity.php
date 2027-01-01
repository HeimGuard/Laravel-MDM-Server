<?php

namespace App\Jobs;

use App\Support\SecurityInbox;
use App\Support\SecurityScanner;
use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Bus\Dispatchable;
use Illuminate\Queue\InteractsWithQueue;
use Illuminate\Queue\SerializesModels;

/**
 * The rules on every device with an inventory (the "Scan again" button, a rule switched or saved). A job, not the request:
 * with many devices the scan outlasts the 30 seconds of a web request (FatalError "Maximum execution time").
 */
class RescanSecurity implements ShouldQueue
{
    use Dispatchable, InteractsWithQueue, Queueable, SerializesModels;

    /** An interrupted try is tried again, an exception or a timeout fails at once (see FetchSecurityFeedChunk). */
    public int $tries = 3;

    public int $maxExceptions = 1;

    public int $timeout = 1800;

    public function __construct()
    {
        $this->onQueue(SecurityInbox::QUEUE);
    }

    public function handle(): void
    {
        SecurityScanner::scanAll();
    }
}
