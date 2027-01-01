<?php

namespace Tests\Feature;

use App\Livewire\SecurityScan\Page;
use App\Models\Device;
use App\Models\SecurityFinding;
use App\Models\SecurityRule;
use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\DB;
use Livewire\Livewire;
use Tests\TestCase;

/** The Update buttons of the Security page are read for all its findings at once, not device by device. */
class SecurityPageQueriesTest extends TestCase
{
    use RefreshDatabase;

    public function test_the_queries_of_the_page_do_not_grow_with_the_devices(): void
    {
        $this->actingAs(User::factory()->create());
        $rule = SecurityRule::query()->create(SecurityRule::attributesFor([
            'key' => 'org.queries', 'name' => 'old vim', 'severity' => 'high', 'platform' => 'linux', 'source' => 'software',
            'when' => ['all' => [['field' => 'Name', 'op' => 'eq', 'value' => 'vim']]], 'message' => 'x',
        ]) + ['origin' => SecurityRule::CUSTOM]);

        $this->deviceWithFinding($rule, 1);
        // The first render syncs the built-in rules.
        Livewire::test(Page::class);
        $one = $this->queriesOfThePage();

        $this->deviceWithFinding($rule, 2);
        $this->deviceWithFinding($rule, 3);

        $this->assertSame($one, $this->queriesOfThePage());
        $this->assertSame(3, substr_count(Livewire::test(Page::class)->html(), 'wire:click="installFindingUpdate('));
    }

    private function queriesOfThePage(): int
    {
        DB::flushQueryLog();
        DB::enableQueryLog();
        Livewire::test(Page::class);
        DB::disableQueryLog();

        return count(DB::getQueryLog());
    }

    private function deviceWithFinding(SecurityRule $rule, int $number): void
    {
        $device = new Device;
        $device->token = hash('sha256', 'device-'.$number);
        $device->name = 'server-'.$number;
        $device->data = json_encode([
            'machine' => ['Hostname' => 'server-'.$number, 'AgentVersion' => '1.53.7', 'Platform' => 'linux', 'Drives' => []],
            'os_updates' => [['Title' => 'vim 9.1', 'Status' => 'installable']],
        ]);
        $device->save();
        SecurityFinding::query()->create([
            'device_id' => $device->id, 'security_rule_id' => $rule->id, 'fingerprint' => 'vim-'.$number, 'severity' => 'high', 'message' => 'vim is old',
            'details' => ['UpdateCves' => 'CVE-2026-1001', 'UpdatePackages' => 'vim'], 'first_seen_at' => now(), 'last_seen_at' => now(),
        ]);
    }
}
