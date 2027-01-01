<?php

namespace App\Jobs;

use App\Support\SecurityFeed;
use App\Support\SecurityInbox;
use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Bus\Dispatchable;
use Illuminate\Queue\InteractsWithQueue;
use Illuminate\Queue\SerializesModels;
use Throwable;

/** One step of a security feed sync (see SyncSecurityFeed): the steps of a run follow each other. */
class ApplySecurityFeed implements ShouldQueue
{
    use Dispatchable, InteractsWithQueue, Queueable, SerializesModels;

    /** An interrupted try is tried again, an exception or a timeout fails at once (see FetchSecurityFeedChunk). */
    public int $tries = 3;

    public int $maxExceptions = 1;

    public int $timeout = 900;

    public function __construct(public string $run, public string $version, public int $chunks, public ?string $digest = null)
    {
        $this->onQueue(SecurityInbox::QUEUE);
    }

    public function handle(): void
    {
        SecurityFeed::applyRun($this->run, $this->version, $this->chunks, $this->digest);
    }

    /** A killed or crashed job (a timeout) stops the run too. */
    public function failed(Throwable $e): void
    {
        SecurityFeed::abort($this->run, $e);
    }
}
