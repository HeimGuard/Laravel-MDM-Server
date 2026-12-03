<?php

namespace App\Services;

use App\Support\SecurityInbox;
use Illuminate\Support\Facades\Queue;
use Throwable;

/**
 * The jobs waiting in the queue of the application, from the driver that holds them. The page of the jobs read the `jobs`
 * table only, so with `QUEUE_CONNECTION=redis` it showed nothing while the Security page counted the waiting collections.
 * `database`: the table (a list with actions, the boilerplate table); `redis`: the lists of the queues, the delayed and the
 * reserved jobs (listed, read only); any other driver: the size of the queues, no list.
 */
class QueueJobsService
{
    /** Rows listed at most per queue and state (a queue of thousands is not a page). */
    public const LIMIT = 200;

    /** The driver of the default connection (`database`, `redis`, `sync`, ...). */
    public static function driver(): string
    {
        return (string) config('queue.connections.'.config('queue.default').'.driver', config('queue.default'));
    }

    /** Whether the waiting jobs are rows of the `jobs` table (the table of the page, Run now, Delete). */
    public static function isDatabase(): bool
    {
        return self::driver() === 'database';
    }

    /** The queues the application uses. */
    public static function queues(): array
    {
        $default = (string) config('queue.connections.'.config('queue.default').'.queue', 'default');

        return array_values(array_unique([$default, 'default', SecurityInbox::QUEUE]));
    }

    /** How many jobs wait (ready, delayed and reserved) in the queues the application uses. */
    public static function waiting(): int
    {
        try {
            return match (self::driver()) {
                'sync', 'null' => 0,
                'redis' => count(self::redisJobs(PHP_INT_MAX)),
                default => array_sum(array_map(fn (string $queue) => (int) Queue::size($queue), self::queues())),
            };
        } catch (Throwable) {
            return 0;
        }
    }

    /**
     * The jobs of the queues in Redis.
     *
     * @return list<array{queue: string, name: string, state: string, available_at: ?int}>
     */
    public static function redisJobs(int $limit = self::LIMIT): array
    {
        $redis = Queue::connection()->getRedis()->connection(config('queue.connections.'.config('queue.default').'.connection'));
        $rows = [];
        foreach (self::queues() as $queue) {
            $key = 'queues:'.$queue;
            foreach ($redis->lrange($key, 0, $limit - 1) ?: [] as $raw) {
                $rows[] = self::describe((string) $raw, $queue, 'waiting', null);
            }
            foreach (['delayed' => 'delayed', 'reserved' => 'running'] as $suffix => $state) {
                foreach ($redis->zrange($key.':'.$suffix, 0, $limit - 1, ['withscores' => true]) ?: [] as $raw => $score) {
                    $rows[] = self::describe((string) $raw, $queue, $state, (int) $score);
                }
            }
        }

        return $rows;
    }

    /** A row of the list from the payload of a job. */
    public static function describe(string $raw, string $queue, string $state, ?int $availableAt): array
    {
        $payload = json_decode($raw, true);

        return [
            'queue' => $queue,
            'name' => is_array($payload) ? (string) ($payload['displayName'] ?? $payload['job'] ?? '?') : '?',
            'state' => $state,
            'available_at' => $availableAt ?? (is_array($payload) && isset($payload['pushedAt']) ? (int) $payload['pushedAt'] : null),
        ];
    }

    /** Deletes the waiting jobs of the queues the application uses (not the table: that is `jobs`). */
    public static function clear(): void
    {
        foreach (self::queues() as $queue) {
            Queue::clear($queue);
        }
    }
}
