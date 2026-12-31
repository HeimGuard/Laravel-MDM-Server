<?php

namespace Tests\Feature;

use App\Models\Device;
use App\Models\SecurityFinding;
use App\Models\SecurityRule;
use App\Support\SecurityScanner;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\DB;
use Tests\Concerns\SimulatesSecurityAgent;
use Tests\TestCase;

/** What the rules need to know of a device is read once per scan, not once per rule (thousands of rules of the feed). */
class SecurityScanContextTest extends TestCase
{
    use RefreshDatabase, SimulatesSecurityAgent;

    public function test_a_full_scan_does_not_read_the_inventory_again_for_every_rule(): void
    {
        $device = new Device;
        $device->token = hash('sha256', 'linux');
        $device->name = 'web-01';
        $device->data = json_encode(['machine' => ['Hostname' => 'web-01', 'AgentVersion' => '1.54.2', 'Platform' => 'linux', 'Drives' => []]]);
        $device->save();
        SecurityScanner::ingest($device, SecurityScanner::normalizeSources($this->agentSources('linux', [
            'software' => [['Name' => 'vim', 'Version' => '2:8.2.3995-1ubuntu2.1', 'Source' => 'dpkg', 'SourcePackage' => 'vim', 'Origin' => 'Ubuntu']],
            'os' => [['Id' => 'ubuntu', 'Name' => 'Ubuntu', 'Version' => '22.04', 'Codename' => 'jammy']],
        ])['sources']));

        $reads = function (int $from, int $to) use ($device): int {
            for ($i = $from; $i <= $to; $i++) {
                $when = ['field' => 'SourcePackage', 'op' => 'in', 'value' => ['vim']];
                SecurityRule::query()->create(SecurityRule::attributesFor([
                    'key' => "org.cve-vim-$i", 'name' => "vim $i", 'severity' => 'high', 'platform' => 'linux', 'source' => 'software',
                    'when' => $when, 'select' => $when, 'message' => 'x',
                    'cves' => [['id' => "CVE-2026-500$i", 'severity' => 'high', 'ranges' => [], 'ubuntu' => ['vim' => ['jammy' => ['needed', '']]]]],
                ]) + ['origin' => SecurityRule::CUSTOM]);
            }
            $queries = 0;
            $listen = true;
            DB::listen(function ($query) use (&$queries, &$listen) {
                if ($listen && str_starts_with($query->sql, 'select') && str_contains($query->sql, 'inventory_definitions')) {
                    $queries++;
                }
            });
            // Forget what the last scan looked at, so every rule runs again.
            DB::table('security_inventories')->where('device_id', $device->id)->update(['scanned' => null]);
            SecurityScanner::scan($device->fresh());
            $listen = false;

            return $queries;
        };

        $few = $reads(1, 2);
        $many = $reads(3, 12);

        $this->assertSame($few, $many, 'ten more rules read the inventory no more often');
        $this->assertSame(12, SecurityFinding::query()->open()->where('device_id', $device->id)->whereHas('rule', fn ($rule) => $rule->where('key', 'like', 'org.cve-vim-%'))->count());
    }
}
