<?php

namespace Tests\Feature;

use App\Models\Device;
use App\Models\SecurityFinding;
use App\Models\SecurityRule;
use App\Models\User;
use App\Services\ApiRedactionService;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Tests\TestCase;

/** The API (/api/v1): a user token, GET only except acknowledging findings, and never a secret or a certificate. */
class ReadApiTest extends TestCase
{
    use RefreshDatabase;

    private function device(): Device
    {
        $device = new Device;
        $device->token = hash('sha256', 'read-api-secret-token');
        $device->name = 'web01';
        $device->os = 'Ubuntu 24.04';
        $device->tags = ['servers'];
        $device->public_key = ['kty' => 'EC', 'crv' => 'P-256', 'x' => 'AAAA', 'y' => 'BBBB'];
        $device->data = json_encode(['machine' => ['Hostname' => 'web01', 'AgentVersion' => '1.43.0', 'Platform' => 'linux', 'ServerKeyFingerprint' => 'abcd', 'ApiToken' => 'leak-me', 'Drives' => []]]);
        $device->save();
        $device->recordInventory('service', 'nginx', ['State' => 'running', 'Password' => 'leak-me']);
        $device->recordValues(['cpu' => 12.5]);

        return $device->fresh();
    }

    private function token(): string
    {
        return User::factory()->create()->createToken('test', ['*'])->plainTextToken;
    }

    public function test_it_needs_a_token_and_answers_json(): void
    {
        $this->get('/api/v1/devices')->assertUnauthorized()->assertJsonStructure(['message']);
        $this->withHeader('Authorization', 'Bearer nonsense')->get('/api/v1/devices')->assertUnauthorized();
        // The token of a device is not a token of a user.
        $this->withHeader('Authorization', 'Bearer read-api-secret-token')->get('/api/v1/devices')->assertUnauthorized();
    }

    public function test_it_lists_and_shows_devices_without_secrets(): void
    {
        $device = $this->device();
        $auth = ['Authorization' => 'Bearer '.$this->token()];

        $this->withHeaders($auth)->getJson('/api/v1/devices?tag=servers')
            ->assertOk()->assertJsonPath('data.0.name', 'web01')->assertJsonPath('meta.total', 1);
        $this->withHeaders($auth)->getJson('/api/v1/devices?tag=nothing')->assertOk()->assertJsonPath('meta.total', 0);

        $body = $this->withHeaders($auth)->getJson('/api/v1/devices/'.$device->id)->assertOk()->assertJsonPath('data.report.machine.Hostname', 'web01')->getContent();
        foreach (['leak-me', 'read-api-secret-token', hash('sha256', 'read-api-secret-token'), 'AAAA', 'ServerKeyFingerprint', 'public_key', '"token"'] as $secret) {
            $this->assertStringNotContainsString($secret, $body);
        }
    }

    public function test_a_ping_only_device_has_no_platform_and_is_never_outdated(): void
    {
        $ping = new Device;
        $ping->forceFill(['kind' => 'ping', 'name' => 'printer', 'os' => '', 'token' => hash('sha256', '10.0.0.9'), 'ping_address' => '10.0.0.9', 'ping_prefix' => 24])->save();
        $auth = ['Authorization' => 'Bearer '.$this->token()];

        $this->withHeaders($auth)->getJson('/api/v1/devices/'.$ping->id)
            ->assertOk()->assertJsonPath('data.kind', 'ping')->assertJsonPath('data.platform', null)->assertJsonPath('data.agent_outdated', false);
    }

    public function test_the_inventory_and_values_are_read_without_secrets(): void
    {
        $device = $this->device();
        $auth = ['Authorization' => 'Bearer '.$this->token()];

        $inventory = $this->withHeaders($auth)->getJson("/api/v1/devices/{$device->id}/inventory?kind=service")->assertOk()
            ->assertJsonPath('data.0.name', 'nginx')->assertJsonPath('data.0.data.State', 'running');
        $this->assertStringNotContainsString('leak-me', $inventory->getContent());
        $this->withHeaders($auth)->getJson("/api/v1/devices/{$device->id}/values")->assertOk()->assertJsonPath('data.0.key', 'cpu')->assertJsonPath('data.0.value', 12.5);
        $this->withHeaders($auth)->getJson("/api/v1/devices/{$device->id}/values/history")->assertUnprocessable();
        $this->withHeaders($auth)->getJson("/api/v1/devices/{$device->id}/values/history?key=cpu")->assertOk()->assertJsonCount(1, 'data');
        foreach (['events', 'findings', 'alerts', 'commands', 'script-runs'] as $resource) {
            $this->withHeaders($auth)->getJson("/api/v1/devices/{$device->id}/$resource")->assertOk()->assertJsonStructure(['data', 'meta' => ['page', 'per_page', 'total']]);
        }
        foreach (['events', 'findings', 'alerts', 'sites', 'neighbours'] as $resource) {
            $this->withHeaders($auth)->getJson("/api/v1/$resource")->assertOk()->assertJsonStructure(['data', 'meta']);
        }
        $this->withHeaders($auth)->getJson('/api/v1/devices/999999')->assertNotFound();
    }

    public function test_findings_are_open_by_default_without_the_stale_and_acknowledged_ones(): void
    {
        $device = $this->device();
        $auth = ['Authorization' => 'Bearer '.$this->token()];
        $rule = SecurityRule::create(['kind' => 'detection', 'key' => 'custom.read-api', 'name' => 'Read API', 'severity' => 'high', 'source' => 'software', 'platform' => 'any', 'definition' => ['name' => 'Read API'], 'origin' => 'custom', 'enabled' => true]);
        $make = fn (string $key, array $state) => SecurityFinding::create([
            'device_id' => $device->id, 'security_rule_id' => $rule->id, 'fingerprint' => $key, 'severity' => 'high', 'message' => $key,
            'first_seen_at' => now(), 'last_seen_at' => now(),
        ] + $state);
        $make('live', []);
        $make('stale', ['stale_at' => now()]);
        $make('acknowledged', ['acknowledged_at' => now()]);
        $make('resolved', ['resolved_at' => now()]);

        $messages = fn (string $status) => collect($this->withHeaders($auth)->getJson('/api/v1/findings?status='.$status)->assertOk()->json('data'))->pluck('message')->all();
        $this->assertSame(['live'], collect($this->withHeaders($auth)->getJson('/api/v1/findings')->assertOk()->json('data'))->pluck('message')->all());
        $this->assertSame(['live'], $messages('open'));
        $this->assertCount(4, $this->withHeaders($auth)->getJson('/api/v1/findings?status=all')->json('data'));
        $this->assertSame(['stale'], $messages('stale'));
        $this->assertSame(['resolved'], $messages('resolved'));
    }

    public function test_acknowledging_needs_a_token(): void
    {
        $device = $this->device();
        $this->postJson('/api/v1/findings/acknowledge', ['device_id' => $device->id])->assertUnauthorized();
    }

    public function test_findings_are_acknowledged_by_id_or_device_and_never_without_one_of_them(): void
    {
        $device = $this->device();
        $other = new Device;
        $other->token = hash('sha256', 'other-token');
        $other->name = 'other';
        $other->data = json_encode(['machine' => ['Hostname' => 'other']]);
        $other->save();
        $auth = ['Authorization' => 'Bearer '.$this->token()];
        $rule = SecurityRule::create(['kind' => 'detection', 'key' => 'custom.ack-api', 'name' => 'Ack API', 'severity' => 'high', 'source' => 'software', 'platform' => 'any', 'definition' => ['name' => 'Ack API'], 'origin' => 'custom', 'enabled' => true]);
        $make = fn (Device $on, string $key, array $state = []) => SecurityFinding::create([
            'device_id' => $on->id, 'security_rule_id' => $rule->id, 'fingerprint' => $key, 'severity' => 'high', 'message' => $key,
            'first_seen_at' => now(), 'last_seen_at' => now(),
        ] + $state);
        $a = $make($device, 'a');
        $b = $make($device, 'b');
        $c = $make($other, 'c');
        $resolved = $make($device, 'resolved', ['resolved_at' => now()]);

        // Without a concrete finding or a host nothing is touched, a rule alone is not enough.
        $this->withHeaders($auth)->postJson('/api/v1/findings/acknowledge', [])->assertStatus(422);
        $this->withHeaders($auth)->postJson('/api/v1/findings/acknowledge', ['rule_id' => $rule->id])->assertStatus(422);
        $this->assertNull($a->fresh()->acknowledged_at);

        $this->withHeaders($auth)->postJson('/api/v1/findings/acknowledge', ['device_id' => $device->id, 'dry_run' => true])->assertOk()->assertJsonPath('data.acknowledged', 2);
        $this->assertNull($a->fresh()->acknowledged_at);

        $this->withHeaders($auth)->postJson('/api/v1/findings/acknowledge', ['ids' => [$a->id, $c->id]])->assertOk()->assertJsonPath('data.acknowledged', 2);
        $this->assertNotNull($a->fresh()->acknowledged_at);
        $this->assertNotNull($c->fresh()->acknowledged_at);
        $this->assertNull($b->fresh()->acknowledged_at);

        // One host, narrowed by the rule: the other host and what is resolved already stay as they are.
        $this->withHeaders($auth)->postJson('/api/v1/findings/acknowledge', ['device_id' => $device->id, 'rule_id' => $rule->id])->assertOk()->assertJsonPath('data.acknowledged', 1);
        $this->assertNotNull($b->fresh()->acknowledged_at);
        $this->assertNull($resolved->fresh()->acknowledged_at);

    }

    public function test_it_only_reads(): void
    {
        $device = $this->device();
        $auth = ['Authorization' => 'Bearer '.$this->token()];

        foreach (['post', 'put', 'patch', 'delete'] as $method) {
            $this->withHeaders($auth)->json($method, '/api/v1/devices/'.$device->id)->assertStatus(405);
        }
        $this->assertNotNull(Device::find($device->id));
    }

    public function test_the_redaction_keeps_a_switch_named_after_a_password(): void
    {
        $this->assertSame(['SshPasswordAuthentication' => true], ApiRedactionService::clean(['SshPasswordAuthentication' => true, 'Password' => 'p']));
    }

    public function test_the_redaction_drops_secrets_at_any_depth(): void
    {
        $clean = ApiRedactionService::clean(['Name' => 'x', 'Switch' => ['Password' => 'p', 'Community' => 'public', 'Port' => 3], 'Steps' => [['Secret' => 's', 'Path' => '/']], 'TlsCertificate' => 'pem', 'private_key' => 'k']);

        $this->assertSame(['Name' => 'x', 'Switch' => ['Port' => 3], 'Steps' => [['Path' => '/']]], $clean);
    }

    public function test_a_yes_or_no_named_like_a_secret_is_kept(): void
    {
        $this->assertSame(['SshPasswordAuthentication' => true], ApiRedactionService::clean(['SshPasswordAuthentication' => true]));
        // Only a yes / no: a value under that name would not be handed out.
        $this->assertSame([], ApiRedactionService::clean(['SshPasswordAuthentication' => 'hunter2']));
    }
}
