<?php

namespace Tests\Feature;

use App\Models\User;
use App\Services\QueueJobsService;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Tests\TestCase;

class QueueJobsServiceTest extends TestCase
{
    use RefreshDatabase;

    public function test_the_driver_is_the_one_of_the_default_connection(): void
    {
        config(['queue.default' => 'database', 'queue.connections.database.driver' => 'database']);
        $this->assertSame('database', QueueJobsService::driver());
        $this->assertTrue(QueueJobsService::isDatabase());

        config(['queue.default' => 'redis', 'queue.connections.redis.driver' => 'redis']);
        $this->assertSame('redis', QueueJobsService::driver());
        $this->assertFalse(QueueJobsService::isDatabase());
    }

    public function test_a_job_of_redis_is_described_by_its_payload(): void
    {
        $raw = json_encode(['displayName' => 'App\\Jobs\\ProcessSecurityCollection', 'pushedAt' => 1796300000]);

        $this->assertSame(
            ['queue' => 'security', 'name' => 'App\\Jobs\\ProcessSecurityCollection', 'state' => 'waiting', 'available_at' => 1796300000],
            QueueJobsService::describe($raw, 'security', 'waiting', null),
        );
        $this->assertSame(1796309999, QueueJobsService::describe($raw, 'security', 'delayed', 1796309999)['available_at']);
        $this->assertSame('?', QueueJobsService::describe('not json', 'default', 'waiting', null)['name']);
    }

    public function test_the_queues_of_the_application_include_the_security_queue(): void
    {
        $this->assertContains('security', QueueJobsService::queues());
        $this->assertContains('default', QueueJobsService::queues());
    }

    public function test_nothing_waits_without_a_queue(): void
    {
        config(['queue.default' => 'sync', 'queue.connections.sync.driver' => 'sync']);

        $this->assertSame(0, QueueJobsService::waiting());
    }

    public function test_the_page_of_the_jobs_does_not_fail_with_a_driver_that_has_no_table(): void
    {
        $this->withoutVite();
        $admin = User::factory()->create();
        config(['boilerplate.system_admins' => [(string) $admin->id], 'queue.default' => 'sync', 'queue.connections.sync.driver' => 'sync']);

        $this->actingAs($admin)->get('/system/jobs')->assertOk()->assertSee('cannot list its jobs');
        $this->post('/system/jobs/stop')->assertRedirect(route('system.jobs.index'));
    }
}
