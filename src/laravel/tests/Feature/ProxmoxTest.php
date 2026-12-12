<?php

namespace Tests\Feature;

use App\Livewire\ProxmoxPanel;
use App\Livewire\ProxmoxSettings;
use App\Models\Device;
use App\Models\SecurityEvent;
use App\Models\User;
use App\Services\ProxmoxService;
use App\Services\SshService;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use Livewire\Livewire;
use Tests\TestCase;

/** A Proxmox VE host read over its API by the server (ProxmoxService): the values, the inventory and the events it makes. */
class ProxmoxTest extends TestCase
{
    use RefreshDatabase;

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
                ['type' => 'node', 'node' => 'pve', 'status' => 'online', 'cpu' => 0.25, 'maxcpu' => 8, 'mem' => 4 * 1024 ** 3, 'maxmem' => 16 * 1024 ** 3, 'disk' => 20, 'maxdisk' => 100],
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

        $overview = ProxmoxService::overview($device);
        $this->assertSame(['pve'], array_column($overview['nodes'], 'name'));
        $this->assertSame(25.0, $overview['nodes'][0]['cpu']);
        $this->assertSame(25.0, $overview['nodes'][0]['mem_pct']);
        $this->assertEqualsCanonicalizing(['100', '101'], array_column($overview['guests'], 'name'));
        $this->assertSame('PASSED', $overview['disks'][0]['health']);
        $this->assertSame('pve-manager', $overview['updates'][0]['package']);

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
        $this->assertSame([], ProxmoxService::overview($device)['disks']);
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

        Livewire::test(ProxmoxSettings::class, ['deviceId' => $device->id])
            ->set('tokenId', 'not a token')->set('secret', '0123-secret-4567')->call('save')->assertHasErrors('tokenId');
        $this->assertFalse(ProxmoxService::enabled($device->fresh()));

        Livewire::test(ProxmoxSettings::class, ['deviceId' => $device->id])
            ->set('tokenId', 'mdm@pve!monitor')->call('save')->assertHasErrors('secret');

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

    public function test_the_panel_shows_what_was_read_and_reads_now(): void
    {
        $this->actingAs(User::factory()->create());
        $device = $this->host();
        $this->fakeApi();
        Cache::flush();

        Livewire::test(ProxmoxPanel::class, ['deviceId' => $device->id])
            ->assertDontSee('pve-manager')
            ->call('readNow')->assertSee('pve-manager')->assertSee('Samsung')->assertSee('local-lvm')->assertSee('vzdump 100');
    }

    private function sshHost(): Device
    {
        $device = $this->host();
        ProxmoxService::generateSshKey($device);

        return $device->fresh();
    }

    protected function tearDown(): void
    {
        SshService::$runner = null;
        parent::tearDown();
    }

    public function test_the_ssh_key_is_an_openssh_rsa_key_and_the_private_half_stays_encrypted(): void
    {
        $pair = SshService::keyPair('test');

        $this->assertStringStartsWith('ssh-rsa ', $pair['public']);
        $blob = base64_decode(explode(' ', $pair['public'])[1], true);
        $this->assertSame('ssh-rsa', substr($blob, 4, 7));
        // The exponent is 65537 (an mpint of 3 bytes after the name).
        $this->assertSame(3, unpack('N', substr($blob, 11, 4))[1]);
        $this->assertSame("\x01\x00\x01", substr($blob, 15, 3));
        $this->assertStringContainsString('PRIVATE KEY', $pair['private']);

        $device = $this->sshHost();
        $this->assertTrue(ProxmoxService::sshEnabled($device));
        $this->assertStringNotContainsString('PRIVATE KEY', (string) $device->proxmox_ssh_key);
        $this->assertStringStartsWith('ssh-rsa ', (string) $device->proxmox_ssh_public);
    }

    public function test_the_upgrade_runs_over_ssh_pins_the_host_key_and_reports_an_event(): void
    {
        $device = $this->sshHost();
        $this->fakeApi();
        Cache::flush();
        $calls = [];
        SshService::$runner = function (array $target, string $command) use (&$calls) {
            $calls[] = [$target, $command];

            return ['exit' => 0, 'output' => $command === 'hostname -s' ? "pve\n" : 'done', 'known_hosts' => '192.168.1.9 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA=='];
        };

        ProxmoxService::upgrade($device, 'pve', 7);

        $this->assertCount(2, $calls);
        $this->assertSame(['host' => '192.168.1.9', 'port' => 22, 'user' => 'root'], array_intersect_key($calls[0][0], array_flip(['host', 'port', 'user'])));
        $this->assertStringContainsString('PRIVATE KEY', $calls[0][0]['key']);
        $this->assertStringContainsString('dist-upgrade', $calls[1][1]);
        $this->assertStringNotContainsString('sudo', $calls[1][1]);
        $event = SecurityEvent::query()->forDevice($device->id)->where('type', 'proxmox_upgrade')->sole();
        $this->assertSame('done', $event->data['output']);
        $this->assertSame('ok', ProxmoxService::upgradeState($device)['status']);
        // The host key of the first connection is pinned: the next run connects with it.
        $this->assertNotNull(ProxmoxService::hostKey($device->fresh()));
        $this->assertStringContainsString('SHA256:', ProxmoxService::hostKey($device->fresh()));
        ProxmoxService::upgrade($device->fresh(), 'pve');
        $this->assertStringContainsString('ssh-ed25519', $calls[2][0]['known_hosts']);
    }

    public function test_an_upgrade_of_another_node_or_a_failed_one_is_reported_and_not_run_blindly(): void
    {
        $device = $this->sshHost();
        $this->fakeApi();
        $commands = [];
        SshService::$runner = function (array $target, string $command) use (&$commands) {
            $commands[] = $command;

            return ['exit' => 0, 'output' => "other\n", 'known_hosts' => ''];
        };

        ProxmoxService::upgrade($device, 'pve');

        // The host at the address is not that node: apt did not run.
        $this->assertSame(['hostname -s'], $commands);
        $this->assertSame('failed', ProxmoxService::upgradeState($device)['status']);
        $this->assertSame(1, SecurityEvent::query()->forDevice($device->id)->where('type', 'proxmox_upgrade_failed')->count());

        // apt fails: a failed event with the end of the output.
        SshService::$runner = fn (array $target, string $command) => $command === 'hostname -s'
            ? ['exit' => 0, 'output' => "pve\n", 'known_hosts' => '']
            : ['exit' => 100, 'output' => 'E: Unable to lock', 'known_hosts' => ''];
        ProxmoxService::upgrade($device->fresh(), 'pve');
        $this->assertSame('E: Unable to lock', SecurityEvent::query()->forDevice($device->id)->where('type', 'proxmox_upgrade_failed')->orderByDesc('id')->first()->data['output']);
    }

    public function test_a_user_other_than_root_uses_sudo_and_nothing_starts_without_a_key(): void
    {
        $device = $this->sshHost();
        ProxmoxService::setSsh($device, 'mdm', 2222);
        $this->fakeApi();
        $seen = [];
        SshService::$runner = function (array $target, string $command) use (&$seen) {
            $seen[] = [$target['user'], $target['port'], $command];

            return ['exit' => 0, 'output' => "pve\n", 'known_hosts' => ''];
        };

        ProxmoxService::upgrade($device->fresh(), 'pve');

        $this->assertSame(['mdm', 2222], [$seen[1][0], $seen[1][1]]);
        $this->assertStringStartsWith('sudo -n sh -c ', $seen[1][2]);

        $this->expectException(\RuntimeException::class);
        ProxmoxService::upgrade($this->host(), 'pve');
    }

    public function test_the_panel_starts_the_upgrade_and_the_settings_make_and_remove_the_key(): void
    {
        $this->actingAs(User::factory()->create());
        $device = $this->host();
        $this->fakeApi();
        Cache::flush();

        // Without a key the panel does not start it.
        Livewire::test(ProxmoxPanel::class, ['deviceId' => $device->id])->call('readNow')->call('upgrade', 'pve')->assertSet('failed', true);

        Livewire::test(ProxmoxSettings::class, ['deviceId' => $device->id])->assertSet('publicKey', '')
            ->call('generateKey')->assertHasNoErrors()->assertSet('sshUser', 'root');
        $device = $device->fresh();
        $this->assertTrue(ProxmoxService::sshEnabled($device));

        SshService::$runner = fn (array $target, string $command) => ['exit' => 0, 'output' => $command === 'hostname -s' ? "pve\n" : 'ok', 'known_hosts' => ''];
        Livewire::test(ProxmoxPanel::class, ['deviceId' => $device->id])->call('upgrade', 'pve')->assertSet('failed', false);
        $this->assertSame(1, SecurityEvent::query()->forDevice($device->id)->where('type', 'proxmox_upgrade')->count());
        // A node that is not there is refused.
        Livewire::test(ProxmoxPanel::class, ['deviceId' => $device->id])->call('upgrade', 'nope')->assertSet('failed', true);

        Livewire::test(ProxmoxSettings::class, ['deviceId' => $device->id])->set('sshUser', 'bad user')->call('generateKey')->assertHasErrors('sshUser');
        Livewire::test(ProxmoxSettings::class, ['deviceId' => $device->id])->call('removeKey');
        $this->assertFalse(ProxmoxService::sshEnabled($device->fresh()));
    }
}
