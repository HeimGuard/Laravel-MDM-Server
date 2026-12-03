<?php

namespace Tests\Feature;

use App\Services\JobsService;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\DB;
use Tests\TestCase;

class JobsServiceTest extends TestCase
{
    use RefreshDatabase;

    protected function setUp(): void
    {
        parent::setUp();
        config(['queue.default' => 'database', 'queue.connections.database.driver' => 'database']);
    }

    private function queueJob(array $overrides = []): int
    {
        return DB::table('jobs')->insertGetId(array_merge([
            'queue' => 'default',
            'payload' => json_encode(['uuid' => 'uuid-'.uniqid(), 'displayName' => 'App\\Jobs\\Example']),
            'attempts' => 0,
            'reserved_at' => null,
            'available_at' => now()->getTimestamp(),
            'created_at' => now()->getTimestamp(),
        ], $overrides));
    }

    public function test_counts_waiting_delayed_and_processing_jobs(): void
    {
        $this->queueJob();
        $this->queueJob(['available_at' => now()->addHour()->getTimestamp()]);
        $this->queueJob(['reserved_at' => now()->getTimestamp()]);

        $this->assertSame(['waiting' => 1, 'delayed' => 1, 'processing' => 1], JobsService::counts());
        $this->assertSame(2, JobsService::waitingCount());
        $this->assertSame(1, JobsService::processingCount());
    }

    public function test_lists_finds_and_deletes_a_job(): void
    {
        $id = $this->queueJob();
        $this->queueJob(['reserved_at' => now()->getTimestamp()]);

        $this->assertSame(['waiting', 'processing'], JobsService::jobs()->pluck('status')->all());
        $this->assertSame('App\\Jobs\\Example', JobsService::find((string) $id)['name']);

        JobsService::delete((string) $id);
        $this->assertNull(JobsService::find((string) $id));
    }

    public function test_clear_keeps_the_jobs_a_worker_runs(): void
    {
        $this->queueJob();
        $this->queueJob(['reserved_at' => now()->getTimestamp()]);

        JobsService::clear();

        $this->assertSame(['waiting' => 0, 'delayed' => 0, 'processing' => 1], JobsService::counts());
    }

    public function test_the_sync_driver_only_counts(): void
    {
        config(['queue.default' => 'sync', 'queue.connections.sync.driver' => 'sync']);

        $this->assertFalse(JobsService::listable());
        $this->assertTrue(JobsService::jobs()->isEmpty());
    }

    public function test_failed_jobs_go_through_the_failed_job_provider(): void
    {
        app('queue.failer')->log('database', 'default', json_encode(['uuid' => 'failed-1', 'displayName' => 'App\\Jobs\\Broken']), new \RuntimeException('boom'));

        $this->assertSame(1, JobsService::failedCount());
        $this->assertSame('App\\Jobs\\Broken', JobsService::failed()->first()['name']);
        $this->assertStringContainsString('boom', JobsService::findFailed('failed-1')['exception']);

        JobsService::clearFailed();
        $this->assertSame(0, JobsService::failedCount());
    }
}
