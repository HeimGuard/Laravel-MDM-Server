<?php

namespace Tests\Feature;

use App\Models\Device;
use App\Models\DeviceCommand;
use App\Models\User;
use App\Support\SmartAlerts;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Tests\Concerns\SignsDeviceRequests;
use Tests\TestCase;

/** A newer image of a container is an update like the others when docker_actions is on: alert, Install all, status. */
class DockerUpdatesTest extends TestCase
{
    use RefreshDatabase, SignsDeviceRequests;

    private const HASH = '6f1ed002ab5595859014ebf0951522d9e6e4e6f58d2ca9d1c1f0f8c5f0b8d2a1';

    private function device(string $dockerActions, array $containers): Device
    {
        $machine = ['Hostname' => 'srv', 'AgentVersion' => '1.48.0', 'Platform' => 'linux', 'RestartRequired' => false, 'Drives' => [],
            'Features' => ['docker_actions' => $dockerActions, 'config_state' => 'signed', 'config_hash' => self::HASH]];
        $device = new Device;
        $device->token = hash('sha256', 'docker-updates');
        $device->data = json_encode(['machine' => $machine, 'docker' => ['containers' => $containers]]);
        $device->save();
        $this->registerDeviceKey($device);
        Device::recordHeartbeat($device->id);

        return $device->fresh();
    }

    private function container(): array
    {
        return ['Name' => 'web', 'Image' => 'nginx:1.25', 'ImageUpdate' => true, 'State' => 'running'];
    }

    public function test_a_pullable_image_is_an_update_alert_with_install_all(): void
    {
        $device = $this->device('on', [$this->container()]);

        $alert = collect(SmartAlerts::for($device))->firstWhere('key', 'updates');

        $this->assertNotNull($alert);
        $this->assertSame('1 update available', $alert['title']);
        $this->assertSame('doUpdates', $alert['action']['command']);
        $this->assertSame(1, count($device->pullableContainerUpdates()));
    }

    public function test_no_alert_while_docker_actions_is_off(): void
    {
        $device = $this->device('off', [$this->container()]);

        $this->assertSame([], $device->pullableContainerUpdates());
        $this->assertNull(collect(SmartAlerts::for($device))->firstWhere('key', 'updates'));
    }

    public function test_install_all_pulls_the_image_and_sends_no_doUpdates_for_containers_only(): void
    {
        $device = $this->device('on', [$this->container()]);

        $this->assertNull($device->installAll(User::factory()->create()));

        $this->assertSame(0, DeviceCommand::query()->where('command', 'doUpdates')->count());
        $pull = $device->pullCommandOf('nginx:1.25');
        $this->assertNotNull($pull);
        $this->assertSame('pullContainerImage', $pull->command);
        $this->assertTrue($pull->active);
    }

    public function test_the_alert_runs_install_all_and_a_second_run_is_refused(): void
    {
        $device = $this->device('on', [$this->container()]);
        $user = User::factory()->create();

        $this->assertNull(SmartAlerts::run($device, 'updates', $user));
        $this->assertNotNull(SmartAlerts::run($device, 'updates', $user));
    }
    public function test_a_source_installs_its_own_updates_and_a_pulled_image_is_not_pulled_again(): void
    {
        $device = $this->device('on', [$this->container()]);
        $user = User::factory()->create();

        $this->assertNull($device->installSection('docker', null, $user));
        $this->assertSame(1, DeviceCommand::query()->where('command', 'pullContainerImage')->count());

        // Pulled, but the container still runs the old image: the update stays, no second pull is queued, only the recreation.
        DeviceCommand::query()->where('command', 'pullContainerImage')->update(['status' => 'succeeded']);
        $this->assertSame(1, count($device->fresh()->pullableContainerUpdates()));
        $this->assertNull($device->fresh()->installSection('docker', null, $user));
        $this->assertSame(1, DeviceCommand::query()->where('command', 'pullContainerImage')->count());
        $this->assertSame(['container' => 'web', 'image' => 'nginx:1.25'], DeviceCommand::query()->where('command', 'recreateContainer')->sole()->params);
    }

    public function test_installing_a_container_pulls_and_the_recreation_follows_the_pull(): void
    {
        $device = $this->device('on', [$this->container()]);
        $user = User::factory()->create();

        $this->assertNull($device->installContainer('web', 'nginx:1.25', $user));
        $this->assertSame(0, DeviceCommand::query()->where('command', 'recreateContainer')->count());

        // The agent reports the pull as done: the container is recreated on it, once.
        DeviceCommand::query()->where('command', 'pullContainerImage')->update(['status' => 'succeeded']);
        $device->fresh()->recreateAfterPull('nginx:1.25');
        $device->fresh()->recreateAfterPull('nginx:1.25');
        $this->assertSame(1, DeviceCommand::query()->where('command', 'recreateContainer')->count());
    }
    public function test_a_recreate_needs_a_pulled_image_and_a_container_that_runs_it(): void
    {
        $device = $this->device('on', [$this->container()]);
        $params = ['container' => 'web', 'image' => 'nginx:1.25'];

        $this->assertSame('Pull the newer image first', $device->commandRefusal('recreateContainer', $params));

        $device->issueCommand('pullContainerImage', ['image' => 'nginx:1.25'], User::factory()->create());
        DeviceCommand::query()->where('command', 'pullContainerImage')->update(['status' => 'succeeded']);
        $this->assertNull($device->fresh()->commandRefusal('recreateContainer', $params));

        $this->assertSame('No such container runs this image on the device', $device->fresh()->commandRefusal('recreateContainer', ['container' => 'db', 'image' => 'nginx:1.25']));
    }

    public function test_recreate_params_are_checked(): void
    {
        $this->assertSame(['container' => 'web_1', 'image' => 'nginx:1.25'], DeviceCommand::sanitizeParams('recreateContainer', ['container' => 'web_1', 'image' => 'nginx:1.25']));
        $this->assertNull(DeviceCommand::sanitizeParams('recreateContainer', ['container' => 'web; rm -rf /', 'image' => 'nginx:1.25']));
        $this->assertNull(DeviceCommand::sanitizeParams('recreateContainer', ['container' => '-web', 'image' => 'nginx:1.25']));
    }

    public function test_a_pull_that_the_container_was_recreated_on_is_used_up(): void
    {
        $device = $this->device('on', [$this->container()]);
        $user = User::factory()->create();
        $device->issueCommand('pullContainerImage', ['image' => 'nginx:1.25'], $user);
        DeviceCommand::query()->where('command', 'pullContainerImage')->update(['status' => 'succeeded']);
        $this->assertSame('succeeded', $device->fresh()->pullCommandOf('nginx:1.25', 'web')->status);

        $device->fresh()->issueCommand('recreateContainer', ['container' => 'web', 'image' => 'nginx:1.25'], $user);
        DeviceCommand::query()->where('command', 'recreateContainer')->update(['status' => 'succeeded']);

        // A newer image of the same tag needs a pull of its own: Install does not only recreate again.
        $this->assertNull($device->fresh()->pullCommandOf('nginx:1.25', 'web'));
        $this->assertSame(['pullContainerImage', ['image' => 'nginx:1.25']], $device->fresh()->containerInstallCall(['Name' => 'web', 'Image' => 'nginx:1.25']));
    }

    public function test_the_next_report_sends_the_recreation_that_the_chain_missed_but_not_after_a_failure(): void
    {
        $device = $this->device('on', [$this->container()]);
        $user = User::factory()->create();
        $device->issueCommand('pullContainerImage', ['image' => 'nginx:1.25'], $user);
        DeviceCommand::query()->where('command', 'pullContainerImage')->update(['status' => 'succeeded']);

        $device->fresh()->recreatePending($user);
        $this->assertSame(1, DeviceCommand::query()->where('command', 'recreateContainer')->count());
        $device->fresh()->recreatePending($user);
        $this->assertSame(1, DeviceCommand::query()->where('command', 'recreateContainer')->count());

        DeviceCommand::query()->where('command', 'recreateContainer')->update(['status' => 'failed', 'message' => 'docker create failed']);
        $device->fresh()->recreatePending($user);
        $this->assertSame(1, DeviceCommand::query()->where('command', 'recreateContainer')->count());
    }

    public function test_a_sensitive_container_is_left_out_of_the_updates(): void
    {
        $device = $this->device('on', [$this->container()]);
        $user = User::factory()->create();
        $device->setContainerSensitive('web', true);
        $device = $device->fresh();

        $this->assertSame([], $device->pullableContainerUpdates());
        $this->assertNull(collect(SmartAlerts::for($device))->firstWhere('key', 'updates'));
        $this->assertNotNull($device->installContainer('web', 'nginx:1.25', $user));
        $device->recreateAfterPull('nginx:1.25');
        $this->assertSame(0, DeviceCommand::query()->count());

        $device->setContainerSensitive('web', false);
        $this->assertNull($device->fresh()->installContainer('web', 'nginx:1.25', $user));
    }
}
