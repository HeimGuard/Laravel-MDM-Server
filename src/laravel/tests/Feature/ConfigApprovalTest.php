<?php

namespace Tests\Feature;

use App\Models\Device;
use App\Models\DeviceCommand;
use App\Support\Signing;
use App\Support\SmartAlerts;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Tests\Concerns\SignsDeviceRequests;
use Tests\TestCase;

/**
 * The approval of the agent's settings (signConfig, agents 1.47.0+) and the Docker actions (pullContainerImage) that the approved
 * settings allow. The agent checks the same things again; these tests pin what the portal sends and when it refuses.
 */
class ConfigApprovalTest extends TestCase
{
    use RefreshDatabase, SignsDeviceRequests;

    private const HASH = '6f1ed002ab5595859014ebf0951522d9e6e4e6f58d2ca9d1c1f0f8c5f0b8d2a1';

    /** An online, signing device with an agent 1.47.0 that reported the given config state, Features and containers. */
    private function device(string $configState = 'signed', array $features = [], array $containers = []): Device
    {
        $device = new Device;
        $device->token = hash('sha256', 'config-approval');
        $device->data = json_encode(['machine' => [
            'Hostname' => 'srv', 'AgentVersion' => '1.47.0', 'Platform' => 'linux', 'RestartRequired' => false, 'Drives' => [],
            'Features' => $features + ['config_state' => $configState, 'config_hash' => self::HASH, 'docker_actions' => 'off'],
        ], 'docker' => ['containers' => $containers]]);
        $device->save();
        $this->registerDeviceKey($device);
        Device::recordHeartbeat($device->id);

        return $device->fresh();
    }

    public function test_the_approval_is_signed_by_the_server_for_this_device_and_hash(): void
    {
        $device = $this->device('unsigned');

        $sent = $device->issueCommand('signConfig', ['hash' => self::HASH]);
        $this->assertNotNull($sent);
        $params = $sent->params;

        // The message the agent rebuilds: device, hash, time and nonce, under the context MDM1-CONFIG.
        $message = $device->id."\n".self::HASH."\n".$params['issued_at']."\n".$params['nonce'];
        $this->assertTrue(Signing::verify(Signing::publicKey(), 'MDM1-CONFIG', $message, $params['signature']));
        $this->assertFalse(Signing::verify(Signing::publicKey(), 'MDM1-CONFIG', $message.'x', $params['signature']));
    }

    public function test_a_hash_that_is_not_hex_is_refused(): void
    {
        $this->assertNull(DeviceCommand::sanitizeParams('signConfig', ['hash' => 'not-a-hash']));
        $this->assertNull(DeviceCommand::sanitizeParams('signConfig', []));
    }

    public function test_an_approval_of_a_config_that_changed_since_the_report_is_refused(): void
    {
        $device = $this->device('unsigned');

        $this->assertNotNull($device->commandRefusal('signConfig', ['hash' => str_repeat('a', 64)]));
        $this->assertNull($device->commandRefusal('signConfig', ['hash' => self::HASH]));
    }

    public function test_a_pull_is_refused_while_docker_actions_is_off(): void
    {
        $container = ['Name' => 'web', 'Image' => 'nginx:1.27', 'ImageUpdate' => true];
        $device = $this->device('signed', ['docker_actions' => 'off'], [$container]);

        $this->assertNotNull($device->commandRefusal('pullContainerImage', ['image' => 'nginx:1.27']));
    }

    public function test_a_pull_is_allowed_for_an_approved_config_with_docker_actions_on_and_only_for_an_image_with_an_update(): void
    {
        $container = ['Name' => 'web', 'Image' => 'nginx:1.27', 'ImageUpdate' => true];
        $device = $this->device('signed', ['docker_actions' => 'on'], [$container]);

        $this->assertNull($device->commandRefusal('pullContainerImage', ['image' => 'nginx:1.27']));
        $this->assertNotNull($device->commandRefusal('pullContainerImage', ['image' => 'redis:7']));
    }

    public function test_an_unapproved_config_shows_an_alert_with_the_hash_to_approve(): void
    {
        $device = $this->device('unsigned');

        $alert = collect(SmartAlerts::for($device))->firstWhere('key', 'config');
        $this->assertNotNull($alert);
        $this->assertSame('signConfig', $alert['action']['command']);
        $this->assertSame(self::HASH, $alert['action']['params']['hash']);
    }

    public function test_an_approved_config_has_no_alert(): void
    {
        $device = $this->device('signed');

        $this->assertNull(collect(SmartAlerts::for($device))->firstWhere('key', 'config'));
    }
}
