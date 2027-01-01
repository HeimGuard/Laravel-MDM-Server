<?php

namespace App\Jobs;

use App\Support\SecurityFeed;
use App\Support\SecurityInbox;
use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Bus\Dispatchable;
use Illuminate\Queue\InteractsWithQueue;
use Illuminate\Queue\SerializesModels;
use SteelAnts\LaravelBoilerplate\Attributes\AllowManualRun;

/** Takes the rules of the security rules feed (every three hours, or on demand from the Security page). */
#[AllowManualRun]
class SyncSecurityFeed implements ShouldQueue
{
    use Dispatchable, InteractsWithQueue, Queueable, SerializesModels;

    /** An interrupted try is tried again, an exception or a timeout fails at once (see FetchSecurityFeedChunk). */
    public int $tries = 3;

    public int $maxExceptions = 1;

    public int $timeout = 300;

    public function __construct(public bool $force = false)
    {
        $this->onQueue(SecurityInbox::QUEUE);
    }

    public function handle(): void
    {
        SecurityFeed::sync($this->force);
    }
}
