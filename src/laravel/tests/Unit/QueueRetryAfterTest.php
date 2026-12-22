<?php

namespace Tests\Unit;

use PHPUnit\Framework\TestCase;

class QueueRetryAfterTest extends TestCase
{
    /** A reserved job is handed to another worker after retry_after (90 s unless set): for every queue it must outlast the longest job. */
    public function test_the_image_gives_every_queue_more_time_than_the_longest_job(): void
    {
        $timeouts = [];
        foreach (glob(__DIR__.'/../../app/Jobs/*.php') as $file) {
            if (preg_match('/public int \$timeout = (\d+);/', (string) file_get_contents($file), $m)) {
                $timeouts[] = (int) $m[1];
            }
        }
        $this->assertNotEmpty($timeouts);
        $dockerfile = (string) file_get_contents(__DIR__.'/../../../docker/Dockerfile');

        foreach (['DB_QUEUE_RETRY_AFTER', 'REDIS_QUEUE_RETRY_AFTER'] as $variable) {
            $this->assertSame(1, preg_match('/^\s+'.$variable.'=(\d+)/m', $dockerfile, $m), $variable.' is not set in the image');
            $this->assertGreaterThan(max($timeouts), (int) $m[1], $variable);
        }
    }
}
