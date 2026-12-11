<?php

namespace Tests\Feature;

use App\Livewire\ShowDevices;
use App\Models\Device;
use App\Models\DeviceCommand;
use App\Models\User;
use App\Support\AgentScript;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Livewire\Livewire;
use Tests\TestCase;

/** The device list shows the tasks an agent runs now (sent or running), of every kind, on online devices only. */
class DeviceListActivityTest extends TestCase
{
    use RefreshDatabase;

    private function agent(string $name, bool $online): Device
    {
        $device = new Device;
        $device->token = hash('sha256', $name);
        $device->name = $name;
        $device->data = json_encode(['machine' => ['Hostname' => $name, 'AgentVersion' => AgentScript::version(), 'Platform' => 'linux', 'Drives' => [], 'Networks' => []]]);
        $device->save();
        $device->forceFill(['last_seen_at' => $online ? now() : now()->subHour()])->saveQuietly();

        return $device->fresh();
    }

    private function command(Device $device, string $command, string $status, array $params = []): void
    {
        DeviceCommand::create(['device_id' => $device->id, 'command' => $command, 'params' => $params, 'status' => $status, 'issued_by' => null]);
    }

    public function test_a_running_task_of_any_kind_is_shown_with_its_title(): void
    {
        $this->actingAs(User::factory()->create());
        $device = $this->agent('pc', true);
        $this->command($device, 'runScripts', 'running');
        $this->command($device, 'doUpdates', 'sent');
        $this->command($device, 'installUpdate', 'running', ['title' => 'Git']);
        $this->command($device, 'restart', 'queued');

        $row = collect(Livewire::test(ShowDevices::class)->instance()->listData)->get($device->id);

        $this->assertEqualsCanonicalizing(['Run scripts', 'Install updates', 'Update Git'], $row['activity']);
    }

    public function test_a_queued_task_and_an_offline_device_show_nothing(): void
    {
        $this->actingAs(User::factory()->create());
        $online = $this->agent('online', true);
        $offline = $this->agent('offline', false);
        $this->command($online, 'restart', 'queued');
        $this->command($offline, 'doUpdates', 'running');

        $component = Livewire::test(ShowDevices::class);

        $this->assertSame([], $component->instance()->listData[$online->id]['activity']);
        $this->assertSame([], $component->instance()->listData[$offline->id]['activity']);
    }
}
