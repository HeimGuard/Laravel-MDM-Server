<?php

namespace Tests\Feature;

use App\Models\Device;
use App\Models\SecurityFinding;
use App\Models\SecurityRule;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Tests\Concerns\SignsDeviceRequests;
use Tests\Concerns\SimulatesSecurityAgent;
use Tests\TestCase;

/** vim is uninstalled and only xxd (built from the same source) stays: the finding of vim is closed. */
class SecurityRemovedPackageTest extends TestCase
{
    use RefreshDatabase, SignsDeviceRequests, SimulatesSecurityAgent;

    public function test_the_finding_of_a_removed_package_is_resolved_although_its_source_package_has_another_binary(): void
    {
        config(['queue.default' => 'database']);
        $device = new Device;
        $device->token = hash('sha256', 'linux');
        $device->name = 'web-01';
        $device->data = json_encode(['machine' => ['Hostname' => 'web-01', 'AgentVersion' => '1.54.1', 'Platform' => 'linux', 'Drives' => []]]);
        $device->save();
        $this->registerDeviceKey($device);
        Device::recordHeartbeat($device->id);

        // As the rules of the feed: the source package is vim, xxd alone is not vim.
        $when = ['all' => [['field' => 'SourcePackage', 'op' => 'in', 'value' => ['vim']], ['not' => ['field' => 'Name', 'op' => 'matches', 'value' => '^xxd$']]]];
        SecurityRule::query()->create(SecurityRule::attributesFor([
            'key' => 'org.cve-vim-test', 'name' => 'vim: known vulnerabilities', 'severity' => 'high', 'platform' => 'linux', 'source' => 'software',
            'when' => $when, 'select' => $when, 'message' => 'x',
            'cves' => [['id' => 'CVE-2026-4001', 'severity' => 'high', 'ranges' => [], 'ubuntu' => ['vim' => ['jammy' => ['needed', '']]]]],
        ]) + ['origin' => SecurityRule::CUSTOM]);
        $package = fn (string $name) => ['Name' => $name, 'Version' => '2:8.2.3995-1ubuntu2.1', 'Source' => 'dpkg', 'SourcePackage' => 'vim', 'Origin' => 'Ubuntu'];
        $os = ['Id' => 'ubuntu', 'Name' => 'Ubuntu', 'Version' => '22.04', 'Codename' => 'jammy'];
        $findings = fn () => SecurityFinding::query()->open()->whereHas('rule', fn ($rule) => $rule->where('key', 'org.cve-vim-test'));
        $work = fn () => $this->artisan('queue:work', ['--queue' => 'security,default', '--stop-when-empty' => true, '--sleep' => 0, '--tries' => 1, '--quiet' => true])->run();

        $this->agentSend('linux', ['software' => [$package('vim'), $package('xxd')], 'os' => [$os]])->assertStatus(202);
        $work();
        $this->assertSame(1, $findings()->count());

        $this->agentSend('linux', ['software' => [$package('xxd')], 'os' => [$os]])->assertStatus(202);
        $work();
        $this->assertSame(0, $findings()->count());
    }
}
