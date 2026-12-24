<?php

namespace Tests\Feature;

use App\Models\Device;
use App\Models\SecurityFinding;
use App\Models\SecurityInventory;
use App\Models\SecurityRule;
use App\Services\SoftwareWatchService;
use App\Support\SecurityScanner;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Cache;
use Tests\Concerns\SignsDeviceRequests;
use Tests\Concerns\SimulatesSecurityAgent;
use Tests\TestCase;

/** The light re-check of the agent (agents 1.49.0+): the policy lists the software of the open findings, a partial delta closes or opens them. */
class SoftwareWatchTest extends TestCase
{
    use RefreshDatabase, SignsDeviceRequests, SimulatesSecurityAgent;

    private const OS = [['Id' => 'ubuntu', 'Name' => 'Ubuntu', 'Version' => '26.04', 'Codename' => 'resolute', 'Kernel' => '7.0.0-48-generic']];

    protected function setUp(): void
    {
        parent::setUp();
        config(['queue.default' => 'database']);
    }

    private function device(string $token = 'w', string $agent = '1.49.0'): Device
    {
        $device = new Device;
        $device->token = hash('sha256', $token);
        $device->name = "pc-$token";
        $device->data = json_encode(['machine' => ['Hostname' => "pc-$token", 'AgentVersion' => $agent, 'Platform' => 'linux', 'Drives' => [], 'ScriptsEnabled' => true, 'NetworkDiscovery' => 'neighbours', 'Features' => ['scripts' => true, 'network_discovery' => 'neighbours', 'security_logs' => 'off']]]);
        $device->save();
        $this->registerDeviceKey($device);
        Device::recordHeartbeat($device->id);

        return $device->fresh();
    }

    private function runWorker(): void
    {
        $this->artisan('queue:work', ['--queue' => 'security,default', '--stop-when-empty' => true, '--sleep' => 0, '--tries' => 1, '--quiet' => true]);
    }

    private function send(array $inventory, string $token = 'w'): void
    {
        $this->agentSend($token, $inventory)->assertStatus(202);
        $this->runWorker();
    }

    /** CVE-2026-1001 is fixed in libsoup3 3.6.6-1: older builds are affected, an update fixes it. */
    private function rule(): SecurityRule
    {
        $select = ['field' => 'Name', 'op' => 'starts_with', 'value' => 'libsoup'];
        $definition = [
            'key' => 'org.cve-libsoup', 'name' => 'Test', 'severity' => 'medium', 'platform' => 'linux', 'source' => 'software', 'when' => $select, 'select' => $select, 'message' => 'x',
            'cves' => [['id' => 'CVE-2026-1001', 'severity' => 'medium', 'ranges' => [[null, '9.0', null]], 'ubuntu' => ['libsoup3' => ['resolute' => ['released', '3.6.6-1']]]]],
        ];

        return SecurityRule::query()->create(SecurityRule::attributesFor($definition) + ['origin' => SecurityRule::CUSTOM]);
    }

    private function soup(string $version = '3.6.5-1'): array
    {
        return [
            ['Name' => 'libsoup-3.0-0', 'Version' => $version, 'Source' => 'dpkg', 'SourcePackage' => 'libsoup3', 'Origin' => 'Ubuntu'],
            ['Name' => 'libsoup-3.0-common', 'Version' => $version, 'Source' => 'dpkg', 'SourcePackage' => 'libsoup3', 'Origin' => 'Ubuntu'],
        ];
    }

    private function open()
    {
        return SecurityFinding::query()->open()->get();
    }

    public function test_the_policy_lists_the_software_of_open_findings_for_an_agent_that_re_reads_it(): void
    {
        $device = $this->device();
        $this->rule();
        $this->send(['software' => $this->soup(), 'os' => self::OS]);
        $this->assertCount(1, $this->open());

        $policy = $this->signedJson('GET', '/api/device/security/policy', [], 'w')->assertOk()->json();
        $this->assertSame([['dpkg', 'libsoup-3.0-0'], ['dpkg', 'libsoup-3.0-common'], ['os', 'os']], $policy['watch']);
        $this->assertSame(SoftwareWatchService::version($policy['watch']), $policy['watch_version']);
        $this->assertSame(SoftwareWatchService::forDevice($device), $policy['watch']);
    }

    public function test_an_older_agent_and_a_device_without_findings_get_no_watch_list(): void
    {
        $this->device('old', '1.48.0');
        $this->rule();
        $this->send(['software' => $this->soup(), 'os' => self::OS], 'old');
        $this->assertCount(1, $this->open());
        $this->assertArrayNotHasKey('watch', $this->signedJson('GET', '/api/device/security/policy', [], 'old')->assertOk()->json());

        $this->device('new');
        $this->send(['software' => $this->soup('3.6.6-1'), 'os' => self::OS], 'new');
        $this->assertArrayNotHasKey('watch', $this->signedJson('GET', '/api/device/security/policy', [], 'new')->assertOk()->json());
    }

    public function test_the_watch_list_has_only_open_findings_the_most_severe_first_and_at_most_fifty(): void
    {
        $device = $this->device();
        $rule = $this->rule();
        $make = fn (string $name, string $severity, array $extra = []) => SecurityFinding::query()->create([
            'device_id' => $device->id, 'security_rule_id' => $rule->id, 'fingerprint' => md5($name), 'severity' => $severity, 'message' => $name,
            'details' => ['Name' => $name, 'PackageNames' => $name, 'Source' => 'dpkg'], 'first_seen_at' => now(), 'last_seen_at' => now(),
        ] + $extra);
        $make('zlow', 'low');
        $make('acritical', 'critical');
        $make('resolved', 'critical', ['resolved_at' => now()]);
        $make('stale', 'critical', ['stale_at' => now()]);
        SecurityFinding::query()->create([
            'device_id' => $device->id, 'security_rule_id' => $rule->id, 'fingerprint' => md5('app'), 'severity' => 'high', 'message' => 'app',
            'details' => ['Name' => 'Appx App', 'Source' => 'appx'], 'first_seen_at' => now(), 'last_seen_at' => now(),
        ]);
        SecurityFinding::query()->create([
            'device_id' => $device->id, 'security_rule_id' => $rule->id, 'fingerprint' => md5('portable'), 'severity' => 'medium', 'message' => 'p',
            'details' => ['Name' => 'tool', 'Source' => 'portable', 'Path' => 'C:\\Tools\\tool.exe'], 'first_seen_at' => now(), 'last_seen_at' => now(),
        ]);
        Cache::flush();

        $this->assertSame([['dpkg', 'acritical'], ['portable', 'tool', 'C:\\Tools\\tool.exe'], ['dpkg', 'zlow'], ['os', 'os']], SoftwareWatchService::forDevice($device));

        for ($i = 0; $i < 70; $i++) {
            $make(sprintf('pkg%02d', $i), 'medium');
        }
        Cache::flush();
        $watch = SoftwareWatchService::forDevice($device);
        $this->assertCount(SoftwareWatchService::MAX_ITEMS + 1, $watch);
        $this->assertSame(['dpkg', 'acritical'], $watch[0]);
        $this->assertSame(['os', 'os'], end($watch));
    }

    public function test_a_partial_delta_with_the_fixed_version_resolves_the_finding_when_all_the_package_of_the_source_is_fixed(): void
    {
        $this->device();
        $this->rule();
        $this->send(['software' => $this->soup(), 'os' => self::OS]);
        $finding = $this->open()->first();
        $this->assertSame(2, substr_count($finding->details['Packages'], 'libsoup'));

        // One of the two binary packages is updated: the other one still has the CVE, so the finding stays (the siblings are judged with it).
        $this->agentPartial('w', 'software', [$this->soup('3.6.6-1')[0]])->assertStatus(202)->assertJsonMissing(['ack' => ['software' => 'x']]);
        $this->runWorker();
        $this->assertCount(1, $this->open());

        // Cache::add of the throttle: the next one comes after it.
        Cache::forget('mdm.security_partial.'.Device::query()->first()->id);
        $this->agentPartial('w', 'software', [$this->soup('3.6.6-1')[1]])->assertStatus(202);
        $this->runWorker();
        $this->assertCount(0, $this->open());
        $this->assertNotNull($finding->fresh()->resolved_at);
    }

    public function test_a_partial_delta_that_removes_the_package_resolves_the_finding(): void
    {
        $device = $this->device();
        $this->rule();
        $this->send(['software' => $this->soup(), 'os' => self::OS]);

        $this->agentPartial('w', 'software', [], $this->soup())->assertStatus(202);
        $this->runWorker();

        $this->assertCount(0, $this->open());
        $this->assertSame([], $device->securityInventory()->first()->items('software'));
    }

    public function test_a_partial_delta_that_removes_the_program_of_a_plain_rule_resolves_the_finding(): void
    {
        $this->device();
        $when = ['field' => 'Name', 'op' => 'eq', 'value' => 'anydesk'];
        $definition = ['key' => 'remote-anydesk', 'name' => 'AnyDesk', 'severity' => 'medium', 'platform' => 'linux', 'source' => 'software', 'when' => $when, 'message' => '{Name} {Version}'];
        SecurityRule::query()->create(SecurityRule::attributesFor($definition) + ['origin' => SecurityRule::CUSTOM]);
        $anydesk = [['Name' => 'anydesk', 'Version' => '6.4.0', 'Source' => 'dpkg']];
        $this->send(['software' => $anydesk, 'os' => self::OS]);
        $finding = SecurityFinding::query()->open()->where('message', 'anydesk 6.4.0')->firstOrFail();

        $this->agentPartial('w', 'software', [], $anydesk)->assertStatus(202);
        $this->runWorker();

        $this->assertNotNull($finding->fresh()->resolved_at);
    }

    public function test_a_partial_delta_with_a_vulnerable_version_opens_a_finding(): void
    {
        $this->device();
        $this->rule();
        $this->send(['software' => $this->soup('3.6.6-1'), 'os' => self::OS]);
        $this->assertCount(0, $this->open());

        $this->agentPartial('w', 'software', $this->soup('3.6.4-1'))->assertStatus(202);
        $this->runWorker();

        $this->assertCount(1, $this->open());
        $this->assertSame(1, $this->open()->first()->details['CveCount']);
    }

    public function test_a_partial_delta_is_not_acknowledged_and_does_not_move_the_state_of_the_full_ones(): void
    {
        $device = $this->device();
        $this->rule();
        $this->send(['software' => $this->soup(), 'os' => self::OS]);
        $state = $device->securityInventory()->first()->states['software'];

        $this->agentPartial('w', 'software', $this->soup('3.6.6-1'))->assertStatus(202)->assertJson(['ack' => []]);
        $this->runWorker();
        $this->assertSame($state, $device->securityInventory()->first()->states['software']);

        // The agent's next full collection has the same fixed versions as the probe: its delta follows and adds up, nothing is refused.
        $this->send(['software' => $this->soup('3.6.6-1'), 'os' => self::OS]);
        $this->assertNotSame($state, $device->securityInventory()->first()->states['software']);
        $this->assertCount(0, $this->open());
    }

    public function test_a_full_delta_that_does_not_add_up_to_what_a_partial_one_stored_is_sent_whole(): void
    {
        $device = $this->device();
        $this->rule();
        $this->send(['software' => $this->soup(), 'os' => self::OS, 'processes' => []]);

        // The probe saw a fixed version, the agent's own collection says it is not: what the server has does not add up to its state.
        $this->agentPartial('w', 'software', $this->soup('3.6.6-1'))->assertStatus(202);
        $this->runWorker();
        $this->assertCount(0, $this->open());
        $this->send(['software' => [...$this->soup(), ['Name' => 'extra', 'Version' => '1', 'Source' => 'dpkg']], 'os' => self::OS, 'processes' => []]);

        // The job refused it and dropped the stored state: the next collection is asked to send the source whole and then it is the truth.
        $this->assertArrayNotHasKey('software', $device->securityInventory()->first()->states);
        $this->send(['software' => [...$this->soup(), ['Name' => 'extra', 'Version' => '1', 'Source' => 'dpkg']], 'os' => self::OS, 'processes' => []]);
        $this->assertArrayHasKey('software', $device->securityInventory()->first()->states);
        $this->assertCount(1, $this->open(), 'the agent says the old versions are still installed');
    }

    public function test_a_partial_delta_is_for_the_software_and_the_system_only_and_not_too_often(): void
    {
        $this->device();
        $this->send(['software' => $this->soup(), 'os' => self::OS]);

        $this->agentPartial('w', 'processes', [['Name' => 'x', 'Path' => '/x', 'CommandLine' => '/x']])->assertStatus(422);
        $this->agentPartial('w', 'software', $this->soup('3.6.6-1'))->assertStatus(202);
        $this->agentPartial('w', 'software', $this->soup('3.6.6-1'))->assertStatus(429);
        $id = (string) \Illuminate\Support\Str::uuid();
        Cache::forget('mdm.security_partial.'.Device::query()->first()->id);
        $this->agentPartial('w', 'software', $this->soup('3.6.6-1'), [], $id)->assertStatus(202);
        $this->agentPartial('w', 'software', $this->soup('3.6.6-1'), [], $id)->assertStatus(202)->assertJson(['duplicate' => true]);
    }

    public function test_a_partial_delta_of_a_device_without_an_inventory_stores_nothing(): void
    {
        $device = $this->device();
        $this->agentPartial('w', 'software', $this->soup())->assertStatus(202);
        $this->runWorker();

        $this->assertSame(0, SecurityInventory::query()->where('device_id', $device->id)->count());
        $this->assertSame([], SecurityScanner::applyPartial($device, []));
    }
}
