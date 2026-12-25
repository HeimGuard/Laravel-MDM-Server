<?php

namespace Tests\Feature;

use App\Livewire\DeviceSecurity;
use App\Models\Device;
use App\Models\SecurityFinding;
use App\Models\SecurityRule;
use App\Models\User;
use App\Services\FindingUpdateService;
use App\Support\SecurityCves;
use App\Support\SecurityScanner;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Livewire\Livewire;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\Concerns\SignsDeviceRequests;
use Tests\Concerns\SimulatesSecurityAgent;
use Tests\TestCase;

/** The running kernel has a fix in a newer one, which the device offers as linux-generic: that is the update of the finding. */
class KernelFindingUpdateTest extends TestCase
{
    use RefreshDatabase, SignsDeviceRequests, SimulatesSecurityAgent;

    public function test_the_offered_meta_package_is_the_update_of_a_kernel_finding(): void
    {
        config(['queue.default' => 'database']);
        $device = new Device;
        $device->token = hash('sha256', 'docker');
        $device->name = 'server-docker01';
        $device->data = json_encode([
            'machine' => ['Hostname' => 'server-docker01', 'AgentVersion' => '1.53.7', 'Platform' => 'linux', 'Drives' => []],
            'os_updates' => array_map(fn ($name) => ['Title' => $name.' 6.8.0-163.163', 'Status' => 'installable'], ['linux-generic', 'linux-headers-generic', 'linux-image-generic', 'linux-libc-dev']),
        ]);
        $device->save();
        $this->registerDeviceKey($device);
        Device::recordHeartbeat($device->id);

        $select = ['field' => 'SourcePackage', 'op' => 'in', 'value' => ['linux', 'linux-signed']];
        SecurityRule::query()->create(SecurityRule::attributesFor([
            'key' => 'org.distro-ubuntu-kernel-noble', 'name' => 'Ubuntu kernel: known vulnerabilities', 'severity' => 'critical', 'platform' => 'linux', 'source' => 'software',
            'when' => $select, 'select' => $select, 'message' => 'x',
            'cves' => [['id' => 'CVE-2026-3001', 'severity' => 'critical', 'ranges' => [], 'ubuntu' => ['linux' => ['noble' => ['released', '6.8.0-163.163']]]]],
        ]) + ['origin' => SecurityRule::CUSTOM]);
        $software = array_map(fn ($name) => ['Name' => $name, 'Version' => '6.8.0-155.155', 'Source' => 'dpkg', 'SourcePackage' => 'linux', 'Origin' => 'Ubuntu'],
            ['linux-image-6.8.0-155-generic', 'linux-modules-6.8.0-155-generic']);
        $os = ['Id' => 'ubuntu', 'Name' => 'Ubuntu', 'Version' => '24.04', 'Codename' => 'noble', 'Kernel' => '6.8.0-155-generic'];
        $this->agentSend('docker', ['software' => $software, 'os' => [$os]])->assertStatus(202);
        $this->artisan('queue:work', ['--queue' => 'security,default', '--stop-when-empty' => true, '--sleep' => 0, '--tries' => 1, '--quiet' => true]);
        $this->actingAs(User::factory()->create());

        $finding = SecurityFinding::query()->open()->whereHas('rule', fn ($rule) => $rule->where('key', 'org.distro-ubuntu-kernel-noble'))->sole();
        $this->assertSame(SecurityCves::STATUSES['update_available'], $finding->details['Status']);
        $this->assertStringContainsString('reboot', $finding->details['Remediation']);
        $this->assertSame(['linux-generic'], array_column(FindingUpdateService::targets($finding), 'id'));
        $this->assertSame('CVE-2026-3001', $device->fresh()->cvesFixedByUpdate('linux-generic'));
        $this->assertNull($device->fresh()->cvesFixedByUpdate('linux-libc-dev'));

        Livewire::test(DeviceSecurity::class, ['deviceId' => $device->id])
            ->call('installFindingUpdate', $finding->id)
            ->assertSet('remediateError', null);
        $this->assertSame(['installUpdate'], $device->commands()->pluck('command')->all());
    }

    /** The fixed kernel is installed (apt upgrade ran), only the restart is missing: nothing to update, the advice is the restart. */
    public function test_an_installed_fixed_kernel_needs_a_restart_not_an_update(): void
    {
        $select = ['field' => 'SourcePackage', 'op' => 'in', 'value' => ['linux', 'linux-signed']];
        $definition = ['key' => 'org.distro-ubuntu-kernel-noble', 'name' => 'Ubuntu kernel', 'severity' => 'critical', 'source' => 'software', 'when' => $select, 'select' => $select,
            'cves' => [['id' => 'CVE-2026-3001', 'severity' => 'critical', 'ranges' => [], 'ubuntu' => ['linux' => ['noble' => ['released', '6.8.0-163.163']]]]]];
        $items = [];
        foreach (['155.155', '163.163'] as $build) {
            $abi = strtok($build, '.');
            $items[] = ['Name' => "linux-image-6.8.0-$abi-generic", 'Version' => "6.8.0-$build", 'Source' => 'dpkg', 'SourcePackage' => 'linux-signed', 'Origin' => 'Ubuntu'];
            $items[] = ['Name' => "linux-modules-6.8.0-$abi-generic", 'Version' => "6.8.0-$build", 'Source' => 'dpkg', 'SourcePackage' => 'linux', 'Origin' => 'Ubuntu'];
        }
        $context = ['release' => 'noble', 'os' => 'ubuntu', 'kernel' => '6.8.0-155-generic'];

        $found = array_values(SecurityScanner::matches($definition, $items, $context));

        $this->assertCount(1, $found);
        $this->assertSame(SecurityCves::STATUSES['restart_required'], $found[0]['item']['Status']);
        $this->assertStringContainsString('restart the device', $found[0]['item']['Remediation']);
        $this->assertStringNotContainsString('apt upgrade', $found[0]['item']['Remediation']);
        $this->assertArrayNotHasKey('UpdateCves', $found[0]['item']);

        // Without the newer kernel on the device it is still the update; after the restart the finding is gone.
        $old = array_values(SecurityScanner::matches($definition, array_slice($items, 0, 2), $context));
        $this->assertSame(SecurityCves::STATUSES['update_available'], $old[0]['item']['Status']);
        $this->assertSame([], SecurityScanner::matches($definition, $items, ['kernel' => '6.8.0-163-generic'] + $context));
    }

    /** @return array<string, array{0: string, 1: string, 2: string, 3: bool}> */
    public static function metaPackages(): array
    {
        return [
            'jammy' => ['linux-modules-extra-5.15.0-208-generic', 'linux-image-generic', '5.15.0.217.182', true],
            'hwe' => ['linux-image-7.0.0-48-generic', 'linux-generic-hwe-24.04', '7.0.0-56.56', true],
            'debian' => ['linux-image-6.1.0-18-amd64', 'linux-image-amd64', '6.1.158-1', true],
            'older series' => ['linux-image-6.11.0-9-generic', 'linux-generic', '6.8.0-163.163', false],
            'same kernel' => ['linux-image-6.8.0-163-generic', 'linux-generic', '6.8.0-163.163', false],
            'other flavour' => ['linux-image-6.8.0-1015-aws', 'linux-generic', '6.8.0-163.163', false],
            'headers only' => ['linux-image-6.8.0-155-generic', 'linux-headers-generic', '6.8.0-163.163', false],
            'not a kernel' => ['linux-libc-dev', 'linux-generic', '6.8.0-163.163', false],
        ];
    }

    #[DataProvider('metaPackages')]
    public function test_which_meta_package_brings_a_newer_kernel(string $package, string $row, string $offered, bool $expected): void
    {
        $this->assertSame($expected, SecurityCves::kernelUpdatedBy($package, $row, $offered));
    }
}
