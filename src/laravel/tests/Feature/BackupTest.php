<?php

namespace Tests\Feature;

use App\Livewire\Backup\Restore;
use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\File;
use Livewire\Livewire;
use Tests\TestCase;

/** The backups page: the archives of storage/backups, downloaded and removed by the boilerplate service. */
class BackupTest extends TestCase
{
    use RefreshDatabase;

    private string $dir;

    protected function setUp(): void
    {
        parent::setUp();

        $this->dir = storage_path('backups');
        File::ensureDirectoryExists($this->dir);
        File::put($this->dir.'/2026-10-01_database.zip', 'db');
        File::put($this->dir.'/2026-10-01_storage.zip', 'fs');

        // The secret of the app must never be reachable through a backup name.
        File::put(storage_path('framework/secret-backup-test.txt'), 'secret');
    }

    protected function tearDown(): void
    {
        File::delete([$this->dir.'/2026-10-01_database.zip', $this->dir.'/2026-10-01_storage.zip']);
        File::delete(storage_path('framework/secret-backup-test.txt'));

        parent::tearDown();
    }

    private function admin(): User
    {
        $user = User::factory()->create();
        config(['boilerplate.system_admins' => [(string) $user->id]]);

        return $user->fresh();
    }

    public function test_the_page_lists_the_backups_by_date(): void
    {
        $this->withoutVite()->actingAs($this->admin())
            ->get('/system/backup')
            ->assertOk()
            ->assertSee('2026-10-01_database.zip')
            ->assertSee('2026-10-01_storage.zip');
    }

    public function test_download_stays_inside_the_backups_directory(): void
    {
        $this->actingAs($this->admin());

        $this->get('/system/backup/download/2026-10-01_database.zip')->assertOk();
        $this->get('/system/backup/download/..%2Fframework%2Fsecret-backup-test.txt')->assertNotFound();
        $this->get('/system/backup/download/..')->assertNotFound();
    }

    public function test_restore_refuses_a_date_that_is_not_a_backup_date(): void
    {
        $this->actingAs($this->admin());

        Livewire::test(Restore::class, ['backup_date' => '../../etc'])->assertStatus(404);
    }

    public function test_restore_is_off_when_the_config_says_so(): void
    {
        config(['boilerplate.backup.restore' => false]);
        $this->withoutVite()->actingAs($this->admin());

        // The page hides the restore button, and the component and the service refuse anyway.
        $this->get('/system/backup')->assertOk()->assertDontSee('Restore');
        Livewire::test(Restore::class, ['backup_date' => '2026-10-01'])->assertStatus(404);
    }
}
