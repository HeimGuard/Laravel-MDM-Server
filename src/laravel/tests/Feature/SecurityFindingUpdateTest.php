<?php

namespace Tests\Feature;

use App\Livewire\DeviceSecurity;
use App\Livewire\SecurityScan\Page;
use App\Models\Device;
use App\Models\SecurityFinding;
use App\Models\SecurityRule;
use App\Models\User;
use App\Services\FindingUpdateService;
use App\Support\SecurityCves;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Collection;
use Livewire\Livewire;
use Tests\Concerns\SignsDeviceRequests;
use Tests\Concerns\SimulatesSecurityAgent;
use Tests\TestCase;

/** vim of a server: an offered update is the action of its finding, and the finding is closed when the editor is removed. */
class SecurityFindingUpdateTest extends TestCase
{
    use RefreshDatabase, SignsDeviceRequests, SimulatesSecurityAgent;

    private const OLD = '2:8.2.3995-1ubuntu2.36';

    private const NEW = '2:8.2.3995-1ubuntu2.37';

    protected function setUp(): void
    {
        parent::setUp();
        config(['queue.default' => 'database']);
    }

    /** @param  array<int, string>  $offered  titles of the apt updates the device offers */
    private function device(array $offered = []): Device
    {
        $device = new Device;
        $device->token = hash('sha256', 'git');
        $device->name = 'server-git';
        $device->data = json_encode([
            'machine' => ['Hostname' => 'server-git', 'AgentVersion' => '1.53.7', 'Platform' => 'linux', 'Drives' => []],
            'os_updates' => array_map(fn ($title) => ['Title' => $title, 'Status' => 'installable'], $offered),
        ]);
        $device->save();
        $this->registerDeviceKey($device);
        Device::recordHeartbeat($device->id);

        return $device->fresh();
    }

    public function test_a_finding_of_a_container_image_has_the_docker_icon(): void
    {
        $device = $this->device();
        $this->vimRule();
        $rule = SecurityRule::query()->where('key', 'org.cve-vim')->firstOrFail();
        foreach (['docker' => 'mariadb affected', 'dpkg' => 'vim affected'] as $source => $message) {
            SecurityFinding::query()->create([
                'device_id' => $device->id, 'security_rule_id' => $rule->id, 'fingerprint' => $source, 'severity' => 'high',
                'message' => $message, 'details' => ['Source' => $source], 'first_seen_at' => now(), 'last_seen_at' => now(),
            ]);
        }

        $this->assertTrue(SecurityFinding::query()->where('fingerprint', 'docker')->firstOrFail()->isContainer);
        $this->assertFalse(SecurityFinding::query()->where('fingerprint', 'dpkg')->firstOrFail()->isContainer);
        $html = Livewire::actingAs(User::factory()->create())->test(DeviceSecurity::class, ['deviceId' => $device->id])->html();
        $this->assertSame(1, substr_count($html, 'fab fa-docker'));
    }

    private function vimRule(): void
    {
        // As the feed writes it: the source package vim, without the helper xxd (another program).
        $select = ['all' => [
            ['field' => 'SourcePackage', 'op' => 'eq', 'value' => 'vim'],
            ['not' => ['field' => 'Name', 'op' => 'eq', 'value' => 'xxd']],
        ]];
        SecurityRule::query()->create(SecurityRule::attributesFor([
            'key' => 'org.cve-vim', 'name' => 'vim has known vulnerabilities', 'severity' => 'high', 'platform' => 'linux', 'source' => 'software',
            'when' => $select, 'select' => $select, 'message' => 'x',
            'cves' => [['id' => 'CVE-2026-1001', 'severity' => 'high', 'ranges' => [[null, '9.2.0', null]]]],
        ]) + ['origin' => SecurityRule::CUSTOM]);
    }

    /** @param  array<int, string>  $names  the installed binary packages of the source vim */
    private function send(array $names, string $version): void
    {
        $software = array_map(fn ($name) => ['Name' => $name, 'Version' => $version, 'Source' => 'dpkg', 'SourcePackage' => 'vim', 'Origin' => 'Ubuntu'], $names);
        $this->agentSend('git', ['software' => $software, 'os' => [['Id' => 'ubuntu', 'Name' => 'Ubuntu', 'Version' => '22.04', 'Codename' => 'jammy']]])->assertStatus(202);
        $this->artisan('queue:work', ['--queue' => 'security,default', '--stop-when-empty' => true, '--sleep' => 0, '--tries' => 1, '--quiet' => true]);
    }

    private function open(): Collection
    {
        return SecurityFinding::query()->open()->whereHas('rule', fn ($rule) => $rule->where('key', 'org.cve-vim'))->get();
    }

    public function test_an_offered_update_is_the_action_of_the_finding(): void
    {
        $device = $this->device(['vim '.self::NEW, 'vim-common '.self::NEW, 'curl 7.81.0-1ubuntu1.20']);
        $this->vimRule();
        $this->send(['vim', 'vim-common', 'xxd'], self::OLD);
        // After the agent: its signed request is authenticated as the device.
        $this->actingAs(User::factory()->create());

        $finding = $this->open()->sole();
        $this->assertSame(SecurityCves::STATUSES['update_available'], $finding->details['Status']);
        $this->assertSame(['vim', 'vim-common'], array_column(FindingUpdateService::targets($finding), 'id'), 'not curl, not xxd');

        Livewire::test(DeviceSecurity::class, ['deviceId' => $device->id])
            ->assertSee('installFindingUpdate('.$finding->id.')', false)
            ->call('installFindingUpdate', $finding->id)
            ->assertSet('remediateError', null)
            ->assertSee(__('Queued'));
        $this->assertSame(['installUpdate', 'installUpdate'], $device->commands()->pluck('command')->all());
    }

    public function test_without_an_offered_update_there_is_no_button(): void
    {
        $device = $this->device();
        $this->vimRule();
        $this->send(['vim'], self::OLD);
        $this->actingAs(User::factory()->create());

        $finding = $this->open()->sole();
        $this->assertSame([], FindingUpdateService::targets($finding));
        Livewire::test(DeviceSecurity::class, ['deviceId' => $device->id])->assertDontSee('installFindingUpdate', false);
    }

    public function test_the_finding_is_resolved_when_vim_is_removed_and_only_xxd_stays(): void
    {
        $this->device();
        $this->vimRule();
        $this->send(['vim', 'vim-common', 'vim-runtime', 'vim-tiny', 'xxd'], self::OLD);
        $finding = $this->open()->sole();

        $this->send(['xxd'], self::NEW);

        $this->assertCount(0, $this->open(), 'xxd is no editor');
        $this->assertNotNull($finding->fresh()->resolved_at);
    }

    public function test_an_outdated_remote_access_tool_of_windows_has_an_update_button(): void
    {
        $device = new Device;
        $device->token = hash('sha256', 'pc');
        $device->name = 'ASUS-PC';
        $device->data = json_encode([
            'machine' => ['Hostname' => 'ASUS-PC', 'AgentVersion' => '1.53.7', 'Platform' => 'windows', 'Drives' => []],
            'packages_updates' => [['Id' => 'TeamViewer.TeamViewer', 'Version' => '15.85.3', 'Avaliable' => '15.85.6', 'Source' => 'winget', 'Scope' => 'machine']],
        ]);
        $device->save();
        $this->registerDeviceKey($device);
        Device::recordHeartbeat($device->id);

        $this->agentSend('pc', ['software' => [['Name' => 'TeamViewer', 'Version' => '15.85.3', 'Source' => 'registry', 'Running' => true, 'RunUser' => 'SYSTEM', 'Listening' => true]]])->assertStatus(202);
        $this->artisan('queue:work', ['--queue' => 'security,default', '--stop-when-empty' => true, '--sleep' => 0, '--tries' => 1, '--quiet' => true]);
        $this->actingAs(User::factory()->create());

        $finding = SecurityFinding::query()->open()->whereHas('rule', fn ($rule) => $rule->where('key', 'software.remote-access-running-outdated'))->sole();
        $this->assertSame('high', $finding->severity);
        $this->assertSame(['TeamViewer.TeamViewer'], array_column(FindingUpdateService::targets($finding), 'id'));
    }

    public function test_a_restart_into_a_newer_kernel_judges_the_kernel_findings_again(): void
    {
        $device = $this->device();
        $select = ['field' => 'SourcePackage', 'op' => 'in', 'value' => ['linux', 'linux-signed']];
        SecurityRule::query()->create(SecurityRule::attributesFor([
            'key' => 'org.cve-linux', 'name' => 'linux has known vulnerabilities', 'severity' => 'high', 'platform' => 'linux', 'source' => 'software',
            'when' => $select, 'select' => $select, 'message' => 'x',
            'cves' => [['id' => 'CVE-2026-2001', 'severity' => 'high', 'ranges' => [], 'ubuntu' => ['linux' => ['resolute' => ['needed', '']]]]],
        ]) + ['origin' => SecurityRule::CUSTOM]);
        $software = array_map(fn ($build) => ['Name' => "linux-image-7.0.0-$build-generic", 'Version' => "7.0.0-$build.$build", 'Source' => 'dpkg', 'SourcePackage' => 'linux-signed', 'Origin' => 'Ubuntu'], [34, 35]);
        $running = function (int $build) use ($software) {
            $os = ['Id' => 'ubuntu', 'Name' => 'Ubuntu', 'Version' => '26.04', 'Codename' => 'resolute', 'Kernel' => "7.0.0-$build-generic"];
            $this->agentSend('git', ['software' => $software, 'os' => [$os]])->assertStatus(202);
            $this->artisan('queue:work', ['--queue' => 'security,default', '--stop-when-empty' => true, '--sleep' => 0, '--tries' => 1, '--quiet' => true]);
        };
        $packages = fn () => SecurityFinding::query()->open()->where('device_id', $device->id)->whereHas('rule', fn ($rule) => $rule->where('key', 'org.cve-linux'))->sole()->details['PackageNames'];

        $running(34);
        $this->assertSame('linux-image-7.0.0-34-generic', $packages());

        // The restart: only the os item changes, the software does not.
        $running(35);
        $this->assertSame('linux-image-7.0.0-35-generic', $packages());
    }

    public function test_findings_are_grouped_and_a_group_is_updated_at_once(): void
    {
        $this->device(['vim '.self::NEW]);
        $this->vimRule();
        $this->send(['vim'], self::OLD);
        $this->actingAs(User::factory()->create());
        $finding = $this->open()->sole();

        $page = Livewire::test(Page::class)->set('group', 'finding')->assertSee('Update all');
        $page->call('installGroup', md5($finding->security_rule_id.'|'.$finding->title))->assertSet('remediateError', null);

        $this->assertSame(1, $finding->device->commands()->where('command', 'installUpdate')->count());
        Livewire::test(Page::class)->set('group', 'device')->assertSee('server-git');
    }
}
