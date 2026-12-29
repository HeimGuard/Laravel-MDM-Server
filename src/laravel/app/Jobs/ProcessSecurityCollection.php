<?php

namespace App\Jobs;

use App\Models\Device;
use App\Models\SecurityInventory;
use App\Models\SecurityRule;
use App\Support\SecurityInbox;
use App\Support\SecurityParsers;
use App\Support\SecurityScanner;
use App\Support\SecurityStateMismatch;
use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Bus\Dispatchable;
use Illuminate\Queue\InteractsWithQueue;
use Illuminate\Queue\Middleware\WithoutOverlapping;
use Illuminate\Queue\SerializesModels;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Log;
use Throwable;

/**
 * Processes one collection of a device that SecurityInbox::push put into the cache: the logs are
 * parsed into events, then the inventory and the events are stored and scanned. The payload is
 * dropped from the cache once that worked, so a retry still has it.
 */
class ProcessSecurityCollection implements ShouldQueue
{
    use Dispatchable, InteractsWithQueue, Queueable, SerializesModels;

    /**
     * Not `$tries`: a job released by WithoutOverlapping (another collection of the device runs) counts
     * as an attempt, so a busy device made it fail with MaxAttemptsExceededException without a single
     * real try. Only exceptions count (`$maxExceptions`), the time is bounded by `retryUntil`.
     */
    public int $tries = 0;

    public int $maxExceptions = 3;

    public int $timeout = 300;

    /**
     * Seconds the job may be tried for, from when it was queued. A worker killed in the job (its timeout, a
     * restart of the container) leaves it reserved for `retry_after` (1860 s in the image): with an hour, the
     * second interruption made the third try fail with MaxAttemptsExceededException and the collection was lost.
     */
    public const RETRY_WINDOW = 3 * 3600;

    public function __construct(public int $deviceId, public string $cacheKey)
    {
        $this->onQueue(SecurityInbox::QUEUE);
    }

    public function retryUntil(): \DateTimeInterface
    {
        return now()->addSeconds(self::RETRY_WINDOW);
    }

    /** @return array<int, int> */
    public function backoff(): array
    {
        return [60, 300];
    }

    /** Collections of one device one after another, of different devices side by side. */
    public function middleware(): array
    {
        return [(new WithoutOverlapping('security:'.$this->deviceId))->releaseAfter(30)->expireAfter(360)];
    }

    public function handle(): void
    {
        $body = SecurityInbox::read($this->cacheKey);
        $device = Device::find($this->deviceId);
        if ($body === null || $device === null) {
            // Expired, already processed, or the device is gone.
            Cache::forget($this->cacheKey);

            return;
        }
        $payload = json_decode($body, true);
        if (is_array($payload)) {
            SecurityRule::syncBuiltIn();
            $parsers = SecurityRule::query()->enabled()->parsers()->get()->pluck('definition');
            // Logs only from an agent that is set to send them (security_logs in its config.json), and
            // while the portal takes them: whatever else arrives is dropped.
            $logs = $device->securityLogs && SecurityScanner::logsAllowed();
            $events = $logs ? SecurityParsers::run($payload['logs'] ?? [], $parsers) : [];
            try {
                SecurityScanner::ingest($device, SecurityScanner::normalizeSources($payload['sources'] ?? []) ?? [], SecurityInventory::sanitizeEvents($events));
            } catch (SecurityStateMismatch $e) {
                // Nothing was stored. The agent's next collection is refused with the sources to
                // send whole (SecurityScanner::mismatches); retrying this one would fail again.
                Log::info($e->getMessage());
                // What a partial delta stored is not what the agent has: the source is sent whole the next time.
                SecurityScanner::forgetState($device, $e->source);
                Cache::forget($this->cacheKey);
                $this->fail($e);

                return;
            }
        }
        Cache::forget($this->cacheKey);
    }

    public function failed(?Throwable $exception): void
    {
        Log::warning("Security collection of device {$this->deviceId} failed: ".($exception?->getMessage() ?? 'unknown'));
        Cache::forget($this->cacheKey);
    }
}
