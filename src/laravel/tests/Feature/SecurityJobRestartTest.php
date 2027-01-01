<?php

namespace Tests\Feature;

use App\Jobs\ApplySecurityFeed;
use App\Jobs\FetchSecurityFeedChunk;
use App\Jobs\RescanSecurity;
use App\Jobs\SyncSecurityFeed;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

class SecurityJobRestartTest extends TestCase
{
    use RefreshDatabase;

    /** @return array<string, array{0: class-string, 1: array<int, mixed>}> */
    public static function jobs(): array
    {
        return [
            'sync' => [SyncSecurityFeed::class, []],
            'chunk' => [FetchSecurityFeedChunk::class, ['run', 0, []]],
            'apply' => [ApplySecurityFeed::class, ['run', '1', 0]],
            'rescan' => [RescanSecurity::class, []],
        ];
    }

    /** A worker killed in the job (a restart) leaves it with a used up try: the next one runs it instead of failing it. */
    #[DataProvider('jobs')]
    public function test_a_job_interrupted_by_a_restart_is_run_again(string $class, array $arguments): void
    {
        config(['queue.default' => 'database']);
        dispatch(new $class(...$arguments));
        DB::table('jobs')->update(['attempts' => 1]);

        $this->artisan('queue:work', ['--queue' => 'security', '--once' => true, '--sleep' => 0, '--quiet' => true])->run();

        $this->assertSame(0, DB::table('failed_jobs')->count());
        $this->assertSame(0, DB::table('jobs')->where('attempts', '>', 0)->count());
    }
}
