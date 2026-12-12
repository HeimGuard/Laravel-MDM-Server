<?php

namespace Tests\Feature;

use App\Livewire\ProxmoxSettings;
use App\Models\Device;
use App\Models\SecurityEvent;
use App\Models\User;
use App\Services\ProxmoxService;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use Livewire\Livewire;
use Tests\Concerns\SignsDeviceRequests;
use Tests\TestCase;

/** A Proxmox VE host read over its API by the server (ProxmoxService): the values, the inventory and the events it makes. */
class ProxmoxTest extends TestCase
{
    use RefreshDatabase;
    use SignsDeviceRequests;

    private const BASE = 'https://192.168.1.9:8006/api2/json';

    private function host(bool $configured = true): Device
    {
        $device = new Device;
        $device->forceFill(['kind' => 'ping', 'name' => 'pve', 'os' => '', 'token' => hash('sha256', 'pve'), 'ping_address' => '192.168.1.9', 'ping_prefix' => 24]);
        if ($configured) {
            $device->forceFill(['proxmox_token_id' => 'mdm@pve!monitor', 'proxmox_secret' => ProxmoxService::storeSecret('0123-secret-4567')]);
        }
        $device->save();

        return $device->fresh();
    }

    private function fakeApi(array $overrides = []): void
    {
        $now = now()->timestamp;
        Http::fake($overrides + [
            self::BASE.'/cluster/resources' => Http::response(['data' => [
                ['type' => 'node', 'node' => 'pve', 'status' => 'online', 'uptime' => 90061, 'cpu' => 0.25, 'maxcpu' => 8, 'mem' => 4 * 1024 ** 3, 'maxmem' => 16 * 1024 ** 3, 'disk' => 20, 'maxdisk' => 100],
                ['type' => 'qemu', 'vmid' => 100, 'name' => 'web', 'node' => 'pve', 'status' => 'running', 'cpu' => 0.1, 'maxcpu' => 2, 'mem' => 1024 ** 3, 'maxmem' => 2 * 1024 ** 3],
                ['type' => 'lxc', 'vmid' => 101, 'name' => 'db', 'node' => 'pve', 'status' => 'stopped', 'maxcpu' => 1, 'maxmem' => 1024 ** 3],
                ['type' => 'storage', 'storage' => 'local-lvm', 'node' => 'pve', 'status' => 'available', 'disk' => 80, 'maxdisk' => 100],
                ['type' => 'storage', 'storage' => 'gone', 'node' => 'pve', 'status' => 'unknown', 'disk' => 0, 'maxdisk' => 0],
            ]]),
            self::BASE.'/nodes/pve/disks/list*' => Http::response(['data' => [
                ['devpath' => '/dev/sda', 'model' => 'Samsung', 'serial' => 'S1', 'type' => 'ssd', 'size' => 500000000000, 'health' => 'PASSED', 'wearout' => 97, 'used' => 'LVM'],
            ]]),
            self::BASE.'/nodes/pve/apt/update*' => Http::response(['data' => [
                ['Package' => 'pve-manager', 'Title' => 'Proxmox VE', 'OldVersion' => '8.1', 'Version' => '8.2', 'Priority' => 'important', 'Origin' => 'Proxmox'],
            ]]),
            self::BASE.'/nodes/pve/tasks*' => Http::response(['data' => [
                ['upid' => 'UPID:pve:1', 'type' => 'vzdump', 'id' => '100', 'user' => 'root@pam', 'status' => 'OK', 'starttime' => $now - 120, 'endtime' => $now - 60],
                ['upid' => 'UPID:pve:2', 'type' => 'qmstart', 'id' => '101', 'user' => 'root@pam', 'status' => 'start failed: no space', 'starttime' => $now - 50, 'endtime' => $now - 40],
                ['upid' => 'UPID:pve:3', 'type' => 'aptupdate', 'id' => '', 'user' => 'root@pam', 'starttime' => $now - 5],
            ]]),
        ]);
    }

    public function test_a_token_id_as_proxmox_writes_it_is_valid_also_with_an_at_sign_in_the_user_name(): void
    {
        foreach (['mdm@pve!monitor', 'mdm@pve@pam!monitor', 'root@pam!mdm.1'] as $id) {
            $this->assertTrue(ProxmoxService::validTokenId($id), $id);
        }
        foreach (['', 'mdm!monitor', 'mdm@pve', '@pve!x', 'mdm@pve!', 'a b@pam!x', "mdm@pve!x\n"] as $id) {
            $this->assertFalse(ProxmoxService::validTokenId($id), $id);
        }
    }

    public function test_the_host_is_read_into_values_inventory_and_events(): void
    {
        $device = $this->host();
        $this->fakeApi();
        Cache::flush();

        $this->assertTrue(ProxmoxService::poll($device));

        Http::assertSent(fn (Request $request) => $request->hasHeader('Authorization', 'PVEAPIToken=mdm@pve!monitor=0123-secret-4567'));
        $this->assertSame(25.0, $device->latestValue('proxmox.node.cpu', 'pve'));
        $this->assertSame(20.0, $device->latestValue('proxmox.node.disk.used_pct', 'pve'));
        $this->assertSame(80.0, $device->latestValue('proxmox.storage.used_pct', 'pve/local-lvm'));
        $this->assertNull($device->latestValue('proxmox.storage.used_pct', 'pve/gone'));
        $this->assertSame(10.0, $device->latestValue('proxmox.guest.cpu', '100'));
        $this->assertNull($device->latestValue('proxmox.guest.cpu', '101'));
        $this->assertSame(1.0, $device->latestValue('proxmox.updates', 'pve'));

        $device = $device->fresh();
        $this->assertSame(['pve'], array_keys(\App\Services\InventoryService::snapshot($device->getMorphClass(), $device->id, 'proxmox_node')));
        $this->assertSame(['100', '101'], array_map('strval', array_keys(\App\Services\InventoryService::snapshot($device->getMorphClass(), $device->id, 'proxmox_guest'))));
        $this->assertSame('PASSED', \App\Services\InventoryService::snapshot($device->getMorphClass(), $device->id, 'proxmox_disk')['pve:/dev/sda']['data']['health']);
        $this->assertSame('pve-manager 8.2', $device->updates[0]['Title']);

        // The finished tasks are events, the failed one with its own type; the running one is not stored yet.
        $events = SecurityEvent::query()->forDevice($device->id)->where('source_type', 'proxmox')->orderBy('id')->get();
        $this->assertSame(['proxmox_task', 'proxmox_task_failed'], $events->pluck('type')->all());
        $this->assertSame('UPID:pve:2', $events[1]->data['upid']);
        $this->assertStringContainsString('start failed', $events[1]->message);

        // The same tasks again: no new events, and a guest that is gone from the API is gone from the inventory.
        ProxmoxService::poll($device);
        $this->assertSame(2, SecurityEvent::query()->forDevice($device->id)->where('source_type', 'proxmox')->count());
        $this->assertTrue(ProxmoxService::state($device)['ok']);
    }

    public function test_a_refused_token_is_told_and_nothing_is_stored(): void
    {
        $device = $this->host();
        Http::fake([self::BASE.'/cluster/resources' => Http::response('', 401)]);

        $this->assertFalse(ProxmoxService::poll($device));

        $state = ProxmoxService::state($device);
        $this->assertFalse($state['ok']);
        $this->assertSame('Proxmox refused the API token.', $state['error']);
        $this->assertNull($device->latestValue('proxmox.node.cpu', 'pve'));
    }

    public function test_a_permission_the_token_lacks_does_not_stop_the_rest(): void
    {
        $device = $this->host();
        $this->fakeApi([self::BASE.'/nodes/pve/disks/list*' => Http::response('', 403)]);
        Cache::flush();

        $this->assertTrue(ProxmoxService::poll($device));

        $state = ProxmoxService::state($device);
        $this->assertTrue($state['ok']);
        $this->assertNotEmpty($state['notes']);
        $this->assertNull($device->fresh()->diskHealth);
        $this->assertSame(25.0, $device->latestValue('proxmox.node.cpu', 'pve'));
    }

    public function test_a_device_that_is_not_set_up_is_not_read(): void
    {
        Http::fake();
        $this->assertFalse(ProxmoxService::poll($this->host(false)));
        Http::assertNothingSent();
        $this->assertCount(0, ProxmoxService::devices());
        $this->host();
        $this->assertCount(1, ProxmoxService::devices());
    }

    public function test_the_package_list_is_refreshed_with_a_post(): void
    {
        $device = $this->host();
        Http::fake([self::BASE.'/nodes/pve/apt/update' => Http::response(['data' => 'UPID:pve:9'])]);

        $this->assertSame('UPID:pve:9', ProxmoxService::refreshUpdates($device, 'pve'));

        Http::assertSent(fn (Request $request) => $request->method() === 'POST');
        $this->expectException(\RuntimeException::class);
        ProxmoxService::refreshUpdates($device, '../etc');
    }

    public function test_the_secret_is_stored_encrypted_and_no_agent_gets_it(): void
    {
        $device = $this->host();

        $this->assertNotSame('0123-secret-4567', $device->proxmox_secret);
        $this->assertSame('0123-secret-4567', ProxmoxService::secret($device));

        // The agent of the network only pings the device: nothing of Proxmox is in its targets.
        $relay = new Device;
        $relay->token = hash('sha256', 'relay');
        $relay->name = 'nas';
        $relay->data = json_encode(['machine' => ['Hostname' => 'nas', 'AgentVersion' => '1.49.0', 'Platform' => 'linux', 'Drives' => [], 'Networks' => []]]);
        $relay->save();
        $this->assertStringNotContainsString('secret', json_encode(Device::pingTargetsFor($relay->fresh())));
        $this->assertStringNotContainsString('0123', json_encode(Device::pingTargetsFor($relay->fresh())));
    }

    public function test_the_settings_window_saves_validates_and_turns_reading_off(): void
    {
        $this->actingAs(User::factory()->create());
        $device = $this->host(false);
        $this->fakeApi();

        Livewire::test(ProxmoxSettings::class, ['deviceId' => $device->id])
            ->set('tokenId', 'not a token')->set('secret', '0123-secret-4567')->call('save')->assertHasErrors('tokenId');
        $this->assertFalse(ProxmoxService::enabled($device->fresh()));

        Livewire::test(ProxmoxSettings::class, ['deviceId' => $device->id])
            ->set('tokenId', 'mdm@pve!monitor')->call('save')->assertHasErrors('secret');

        // The token is tried on the port of the window.
        Http::fake(['https://192.168.1.9:8007/api2/json/*' => Http::response(['data' => [['type' => 'node', 'node' => 'pve', 'status' => 'online', 'cpu' => 0.1, 'mem' => 1, 'maxmem' => 2]]])]);
        Livewire::test(ProxmoxSettings::class, ['deviceId' => $device->id])
            ->set('tokenId', 'mdm@pve!monitor')->set('secret', '0123-secret-4567')->set('port', 8007)->set('verify', true)->call('save')->assertHasNoErrors();
        $device = $device->fresh();
        $this->assertTrue(ProxmoxService::enabled($device));
        $this->assertSame(8007, (int) $device->proxmox_port);
        $this->assertSame('1', (string) $device->proxmox_verify);

        // A blank secret keeps the stored one.
        Livewire::test(ProxmoxSettings::class, ['deviceId' => $device->id])
            ->assertSet('tokenId', 'mdm@pve!monitor')->assertSet('hasSecret', true)->assertSet('secret', '')
            ->set('port', 8006)->call('save')->assertHasNoErrors();
        $this->assertSame('0123-secret-4567', ProxmoxService::secret($device->fresh()));

        Livewire::test(ProxmoxSettings::class, ['deviceId' => $device->id])->set('tokenId', '')->call('save')->assertHasNoErrors();
        $this->assertFalse(ProxmoxService::enabled($device->fresh()));
        $this->assertNull($device->fresh()->proxmox_secret);
    }

    public function test_the_host_is_shown_like_a_host_with_an_agent(): void
    {
        $device = $this->host();
        $this->fakeApi();
        Cache::flush();

        ProxmoxService::poll($device);
        $device = $device->fresh();

        // The charts of the overview read the values of any host.
        $latest = \App\Support\DeviceUsage::latest($device->id);
        $this->assertSame(25.0, $latest->cpu);
        $this->assertSame(25.0, $latest->memory_percent);
        // The Drives tab: the root file system and the storages of the node.
        $drives = $device->drives;
        $this->assertEqualsCanonicalizing(['/', 'local-lvm'], array_column($drives, 'DriveLetter'));
        $root = collect($drives)->firstWhere('DriveLetter', '/');
        $this->assertSame(100, $root['Size']);
        $this->assertSame(20.0, $root['PercentUsed']);
        // Disk health as an agent reports it.
        $health = $device->diskHealth;
        $this->assertSame('passed', $health['disks'][0]['Health']);
        $this->assertSame('SSD', $health['disks'][0]['MediaType']);
        $this->assertSame(3, $health['disks'][0]['WearPercent']);
        $this->assertTrue($device->showDiskHealth);
        $this->assertFalse($device->diskHealthProblem);
        // The Updates tab: the apt list, installable, with nothing to press (no agent).
        $this->assertSame([['Title' => 'pve-manager 8.2', 'Status' => 'installable']], $device->updates);
        $this->assertNull($device->updateTarget('os', $device->updates[0]));
    }

    public function test_a_cluster_device_is_the_node_it_is_set_to(): void
    {
        $device = $this->host();
        $rows = [
            ['type' => 'node', 'node' => 'a', 'status' => 'online', 'cpu' => 0.1, 'maxcpu' => 4, 'mem' => 1, 'maxmem' => 4, 'disk' => 1, 'maxdisk' => 10],
            ['type' => 'node', 'node' => 'b', 'status' => 'online', 'cpu' => 0.5, 'maxcpu' => 4, 'mem' => 2, 'maxmem' => 4, 'disk' => 5, 'maxdisk' => 10],
        ];

        ProxmoxService::storeResources($device, $rows);
        $this->assertSame(10.0, $device->fresh()->latestValue('cpu'));

        ProxmoxService::set($device->fresh(), 'mdm@pve!monitor', null, 8006, false, 'b');
        ProxmoxService::storeResources($device->fresh(), $rows);
        $this->assertSame(50.0, $device->fresh()->latestValue('cpu'));
        // Both nodes stay in the card, whatever the device is.
        $this->assertSame(10.0, $device->fresh()->latestValue('proxmox.node.cpu', 'a'));
    }

    public function test_the_menu_item_is_not_offered_for_a_device_read_as_a_tplink_switch(): void
    {
        $this->actingAs(User::factory()->create());
        $device = $this->host(false);

        Livewire::test(ProxmoxSettings::class, ['deviceId' => $device->id])->assertOk();
        $this->assertStringContainsString("'proxmox-settings'", file_get_contents(resource_path('views/livewire/device-commands.blade.php')));

        $device->forceFill(['switch_type' => 'tplink', 'switch_user' => 'admin', 'switch_password' => \App\Services\SwitchService::storePassword('x')])->save();
        Livewire::test(ProxmoxSettings::class, ['deviceId' => $device->id])->assertNotFound();
    }

    public function test_a_failed_read_is_an_agent_error_and_the_updates_tab_refreshes_the_list(): void
    {
        $this->actingAs(User::factory()->create());
        $device = $this->host();
        $this->fakeApi();
        Cache::flush();
        ProxmoxService::poll($device);

        // The virtual machines and containers are not shown as services (yet).
        $this->assertSame([], $device->fresh()->services);
        $this->assertSame([], array_filter(\App\Support\SmartAlerts::for($device->fresh()), fn ($alert) => $alert['key'] === 'agent_errors'));

        // The refresh of the package list from the Updates tab.
        Http::fake([self::BASE.'/nodes/pve/apt/update' => Http::response(['data' => 'UPID:pve:9'])]);
        Livewire::test(\App\Livewire\DeviceDetail::class, ['selectedDeviceId' => $device->id])->call('refreshProxmoxPackages')->assertHasNoErrors();
        Http::assertSent(fn (Request $request) => $request->method() === 'POST' && str_ends_with($request->url(), '/nodes/pve/apt/update'));
    }

    public function test_a_failed_read_is_the_same_alert_as_the_errors_of_an_agent(): void
    {
        $device = $this->host();
        $this->fakeApi([self::BASE.'/cluster/resources' => Http::response('', 401)]);
        Cache::flush();

        ProxmoxService::poll($device);

        $alerts = array_values(array_filter(\App\Support\SmartAlerts::for($device->fresh()), fn ($alert) => $alert['key'] === 'agent_errors'));
        $this->assertCount(1, $alerts);
        $this->assertStringContainsString('Proxmox: Proxmox refused the API token.', $alerts[0]['message']);
    }

    private function relay(string $version = '1.50.0'): Device
    {
        $device = new Device;
        $device->token = hash('sha256', 'relay');
        $device->name = 'nas';
        $device->data = json_encode(['machine' => ['Hostname' => 'nas', 'AgentVersion' => $version, 'Platform' => 'linux', 'ScriptsEnabled' => true, 'Drives' => [], 'Networks' => [
            ['Name' => 'eth0', 'Type' => 'lan', 'Connected' => true, 'Status' => 'Up', 'Mac' => 'AA-BB-CC-DD-EE-01', 'IPAddresses' => ['192.168.1.5'], 'Addresses' => [['Address' => '192.168.1.5', 'PrefixLength' => 24]]],
        ]]]);
        $device->save();
        $this->registerDeviceKey($device);
        Device::recordHeartbeat($device->id);

        return $device->fresh();
    }

    public function test_an_agent_in_the_network_reads_the_api_for_the_server_and_the_token_is_sealed_to_it(): void
    {
        $device = $this->host();
        $relay = $this->relay();
        Cache::flush();

        $probe = ProxmoxService::probe($device, $relay);

        $this->assertTrue($probe['tls']);
        $this->assertFalse($probe['verify']);
        $this->assertSame('/api2/json/cluster/resources', $probe['steps'][0]['path']);
        $this->assertStringNotContainsString('0123-secret-4567', json_encode($probe));
        $this->assertTrue(openssl_private_decrypt(base64_decode($probe['headers']), $plain, $this->deviceKey(), OPENSSL_PKCS1_OAEP_PADDING));
        $this->assertSame(['authorization' => 'PVEAPIToken=mdm@pve!monitor=0123-secret-4567'], json_decode($plain, true));
        $this->assertArrayHasKey('probe', Device::pingTargetsFor($relay)[0]);
        // An agent that is too old gets none, and then the server reads.
        $this->assertNull(ProxmoxService::probe($device, $this->relay('1.49.0')));

        // What the agent brought is stored as if the server had asked; the server makes no call.
        Http::fake();
        $now = now()->timestamp;
        $bodies = [
            ['path' => '/api2/json/cluster/resources', 'status' => 200, 'body' => json_encode(['data' => [
                ['type' => 'node', 'node' => 'pve', 'status' => 'online', 'cpu' => 0.5, 'maxcpu' => 8, 'mem' => 4 * 1024 ** 3, 'maxmem' => 16 * 1024 ** 3, 'disk' => 20, 'maxdisk' => 100],
            ]])],
            ['path' => '/api2/json/nodes/pve/tasks?limit=50&since=1', 'status' => 200, 'body' => json_encode(['data' => [
                ['upid' => 'UPID:pve:7', 'type' => 'vzdump', 'id' => '100', 'user' => 'root@pam', 'status' => 'OK', 'starttime' => $now - 120, 'endtime' => $now - 60],
            ]])],
            // Not asked for: dropped.
            ['path' => '/api2/json/access/users', 'status' => 200, 'body' => '{"data":[]}'],
        ];
        $this->assertSame(1, \App\Services\SwitchService::record($relay, [['id' => $device->id, 'status' => 200, 'body' => '', 'bodies' => $bodies]]));
        Http::assertNothingSent();
        $this->assertSame(50.0, $device->latestValue('proxmox.node.cpu', 'pve'));
        $this->assertSame(1, SecurityEvent::query()->forDevice($device->id)->where('source_type', 'proxmox')->count());
        $this->assertTrue(ProxmoxService::agentReads($device->fresh()));
        $this->assertTrue(ProxmoxService::state($device)['ok']);

        // The agent could not reach it: an error of the device, like a failed call.
        Cache::forget('proxmox-agent.'.$device->id);
        $this->assertSame(0, \App\Services\SwitchService::record($relay, [['id' => $device->id, 'status' => 0, 'body' => null, 'error' => 'timed out']]));
        $this->assertFalse(ProxmoxService::state($device)['ok']);
        $this->assertStringContainsString('timed out', ProxmoxService::state($device)['error']);
    }

    public function test_the_server_reads_itself_when_no_agent_does(): void
    {
        $device = $this->host();
        $this->fakeApi();
        Cache::flush();

        // No agent in the network: the job reads.
        $this->assertFalse(ProxmoxService::agentReads($device));
        (new \App\Jobs\PollProxmox($device->id))->handle();
        Http::assertSent(fn (Request $request) => str_ends_with($request->url(), '/cluster/resources'));

        // An agent that brought it lately does: the job does not.
        $this->relay();
        Cache::put('proxmox-agent.'.$device->id, now()->getTimestamp());
        Http::fake();
        (new \App\Jobs\PollProxmox($device->id))->handle();
        Http::assertNothingSent();
    }

    public function test_sync_reads_the_integrations_at_once_where_no_agent_can(): void
    {
        $this->actingAs(User::factory()->create());
        $device = $this->host();
        $this->fakeApi();
        Cache::flush();

        // No agent in the network: the button is enabled and the server reads now, also the slow things.
        $this->assertNull($device->pingNowRefusal());
        Livewire::test(\App\Livewire\DeviceCommands::class, ['selectedDeviceId' => $device->id])->call('pingNow')->assertHasNoErrors();
        Http::assertSent(fn (Request $request) => str_ends_with($request->url(), '/cluster/resources'));
        $this->assertSame(1.0, $device->latestValue('proxmox.updates', 'pve'));

        // A device without an integration and without an agent is still refused.
        $plain = new Device;
        $plain->forceFill(['kind' => 'ping', 'name' => 'plain', 'os' => '', 'token' => hash('sha256', 'plain'), 'ping_address' => '192.168.1.77', 'ping_prefix' => 24])->save();
        Livewire::test(\App\Livewire\DeviceCommands::class, ['selectedDeviceId' => $plain->id])->call('pingNow')->assertHasErrors('command');

        // An agent that can read it for the server gets the command (with the probes) instead, and the server does not read.
        $relay = $this->relay();
        Http::fake();
        Livewire::test(\App\Livewire\DeviceCommands::class, ['selectedDeviceId' => $device->id])->call('pingNow')->assertHasNoErrors();
        Http::assertNothingSent();
        $this->assertSame('pingNow', $relay->commands()->sole()->command);
    }

    public function test_a_node_row_without_the_load_stores_no_zeros_and_says_why(): void
    {
        $device = $this->host();
        $this->fakeApi([self::BASE.'/cluster/resources' => Http::response(['data' => [['type' => 'node', 'node' => 'pve', 'status' => 'online', 'id' => 'node/pve']]])]);
        Cache::flush();

        ProxmoxService::poll($device);

        $this->assertNull($device->latestValue('cpu'));
        $this->assertNull($device->latestValue('memory.total'));
        $this->assertNull($device->latestValue('proxmox.node.cpu', 'pve'));
        $alerts = array_values(array_filter(\App\Support\SmartAlerts::for($device->fresh()), fn ($alert) => $alert['key'] === 'agent_errors'));
        $this->assertStringContainsString('Sys.Audit on /nodes/pve', $alerts[0]['message']);
    }

    public function test_the_token_is_tried_when_it_is_saved_and_what_it_cannot_read_is_said(): void
    {
        $this->actingAs(User::factory()->create());
        $device = $this->host(false);

        // Refused: nothing is saved.
        Http::fake([self::BASE.'/cluster/resources' => Http::response('', 401)]);
        Livewire::test(ProxmoxSettings::class, ['deviceId' => $device->id])
            ->set('tokenId', 'mdm@pve!monitor')->set('secret', '0123-secret-4567')->call('save')->assertHasErrors('secret');
        $this->assertFalse(ProxmoxService::enabled($device->fresh()));

    }

    public function test_a_token_that_cannot_read_the_packages_is_said_once_and_kept_when_saved_again(): void
    {
        $this->actingAs(User::factory()->create());
        $device = $this->host(false);
        $this->fakeApi([self::BASE.'/nodes/pve/apt/update*' => Http::response('', 403)]);
        $component = Livewire::test(ProxmoxSettings::class, ['deviceId' => $device->id])
            ->set('tokenId', 'mdm@pve!monitor')->set('secret', '0123-secret-4567')->call('save');
        $component->assertHasErrors('tokenId');
        $this->assertStringContainsString('/nodes/pve/apt/update', $component->errors()->first('tokenId'));
        $this->assertFalse(ProxmoxService::enabled($device->fresh()));
        $component->call('save')->assertHasNoErrors();
        $this->assertTrue(ProxmoxService::enabled($device->fresh()));
    }

    public function test_the_uptime_of_the_node_is_read_as_its_boot_time_and_shown_like_the_one_of_a_host(): void
    {
        $device = $this->host();
        $this->fakeApi();
        Cache::flush();

        ProxmoxService::poll($device);
        ProxmoxService::poll($device);

        $device = $device->fresh();
        // One sample, not one per minute; the uptime is counted from it.
        $this->assertSame(1, $device->valueDefinitions()->where('key', 'proxmox.node.boot')->first()->samples()->count());
        $this->assertEqualsWithDelta(90061, ProxmoxService::uptime($device), 5);
        $this->assertEqualsWithDelta(90061, $device->uptimeSeconds, 5);
        $this->assertSame('1 day 1 hour', $device->niceUptime);
    }

    public function test_a_ping_device_with_the_cpu_and_memory_of_an_integration_has_no_ping_chart(): void
    {
        $this->actingAs(User::factory()->create());
        $device = $this->host();
        $plain = new Device;
        $plain->forceFill(['kind' => 'ping', 'name' => 'plain', 'os' => '', 'token' => hash('sha256', 'plain'), 'ping_address' => '192.168.1.77', 'ping_prefix' => 24])->save();

        $this->assertTrue($device->hasHostMetrics);
        $this->assertFalse($plain->hasHostMetrics);
        Livewire::test(\App\Livewire\PingMonitor::class, ['deviceId' => $plain->id])->assertSee('Response time');
        Livewire::test(\App\Livewire\PingMonitor::class, ['deviceId' => $device->id])->assertDontSee('Response time')->assertSee('Ping settings');
    }
}
