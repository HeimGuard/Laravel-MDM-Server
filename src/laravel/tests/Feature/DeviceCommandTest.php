<?php

namespace Tests\Feature;

use App\Livewire\DeviceAlerts;
use App\Livewire\DeviceCommands;
use App\Livewire\DeviceDetail;
use App\Livewire\SmartAlerts;
use App\Models\Device;
use App\Models\DeviceCommand;
use App\Models\SecurityFinding;
use App\Models\SecurityRule;
use App\Models\User;
use App\Support\AgentScript;
use App\Support\SecurityCves;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Blade;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Livewire\Livewire;
use SteelAnts\LaravelBoilerplate\Models\Activity;
use Tests\Concerns\SignsDeviceRequests;
use Tests\TestCase;

class DeviceCommandTest extends TestCase
{
    use RefreshDatabase, SignsDeviceRequests;

    /** An online, signing device with the given agent version and report data. */
    private function device(string $version = '1.8.0', array $data = [], string $token = 'secret-token'): Device
    {
        $device = new Device;
        $device->token = hash('sha256', $token);
        $device->data = json_encode(['machine' => ['Hostname' => 'pc', 'AgentVersion' => $version, 'Platform' => 'windows', 'RestartRequired' => false, 'Drives' => []]] + $data);
        $device->save();
        $this->registerDeviceKey($device);
        Device::recordHeartbeat($device->id);

        return $device->fresh();
    }

    public function test_every_command_and_action_is_in_the_audit_log_and_the_history(): void
    {
        $device = $this->device('1.30.0');
        $user = User::factory()->create(['name' => 'Alice']);

        // A command of the system (no user) is audited too.
        $system = $device->issueCommand('sync');
        $this->assertNotNull($system);

        $this->actingAs($user);
        Livewire::test(DeviceCommands::class, ['selectedDeviceId' => $device->id])->call('sendCommandToDevice', 'restart');
        $restart = DeviceCommand::query()->where('command', 'restart')->firstOrFail();
        Livewire::test(DeviceCommands::class, ['selectedDeviceId' => $device->id])->call('cancel', $restart->id);
        Livewire::test(DeviceDetail::class, ['selectedDeviceId' => $device->id])
            ->set('friendlyName', 'Office PC')->call('saveFriendlyName')
            ->call('startEditTags')->set('tagsText', 'office')->call('saveTags');

        $entries = Activity::query()->where('affected_id', $device->id)->orderBy('id')->get();
        $this->assertSame(['command', 'command', 'cancel', 'rename', 'tags'], $entries->pluck('data.action')->all());
        $this->assertSame([$system->id, $restart->id, $restart->id], $entries->take(3)->pluck('data.command_id')->all());
        $this->assertNull($entries[0]->actor_id);
        $this->assertSame([$user->id, $user->id, $user->id, $user->id], $entries->skip(1)->pluck('actor_id')->values()->all());

        // The History is read from the audit log: the commands with their status, the other actions as logged.
        Livewire::test(DeviceDetail::class, ['selectedDeviceId' => $device->id, 'tab' => 'history'])
            ->assertSee(__('Restart'))
            ->assertSee(__('Sync'))
            ->assertSee(__('Cancelled: :command', ['command' => __('Restart')]))
            ->assertSee(__('Renamed :from to :to', ['from' => $device->displayName, 'to' => 'Office PC']))
            ->assertSee(__('Tags: :tags', ['tags' => 'office']))
            ->assertSee('Alice');
    }

    public function test_tracking_agent_reports_progress_and_result(): void
    {
        $device = $this->device();
        $command = $device->issueCommand('doUpdates');
        $this->assertSame('queued', $command->status);

        $this->signedJson('POST', '/api/device/commands/take', [], 'secret-token')
            ->assertExactJson(['commands' => ['doUpdates'], 'tasks' => [['id' => $command->id, 'command' => 'doUpdates', 'params' => []]]]);
        $this->assertSame('sent', $command->fresh()->status);

        $this->signedJson('POST', "/api/device/commands/{$command->id}", ['status' => 'running', 'progress' => 40, 'message' => 'Windows Update: installing KB1'], 'secret-token')
            ->assertOk();
        $this->assertSame(['running', 40, 'Windows Update: installing KB1'], [$command->fresh()->status, $command->fresh()->progress, $command->fresh()->message]);
        // 100 % only once it is done.
        $this->signedJson('POST', "/api/device/commands/{$command->id}", ['status' => 'running', 'progress' => 100], 'secret-token')->assertOk();
        $this->assertSame(99, $command->fresh()->progress);
        $this->assertNotNull($command->fresh()->started_at);

        $this->signedJson('POST', "/api/device/commands/{$command->id}", ['status' => 'succeeded'], 'secret-token')->assertOk();
        $this->assertSame(['succeeded', 100], [$command->fresh()->status, $command->fresh()->progress]);
        $this->assertNotNull($command->fresh()->finished_at);

        // A finished command is not changed anymore, and other devices cannot report it.
        $this->signedJson('POST', "/api/device/commands/{$command->id}", ['status' => 'failed'], 'secret-token')
            ->assertStatus(409)->assertJson(['error' => 'not_running']);
        $this->app['auth']->forgetGuards();
        $this->device('1.8.0', [], 'other-token');
        $this->signedJson('POST', "/api/device/commands/{$command->id}", ['status' => 'failed'], 'other-token')->assertNotFound();
        $this->assertSame('succeeded', $command->fresh()->status);
    }

    public function test_a_failed_command_is_written_to_the_server_log_with_its_reason(): void
    {
        Log::spy();
        $device = $this->device();
        $command = $device->issueCommand('doUpdates');
        $this->signedJson('POST', '/api/device/commands/take', [], 'secret-token')->assertOk();

        $this->signedJson('POST', "/api/device/commands/{$command->id}", ['status' => 'failed', 'message' => 'pip install --upgrade foo: exit 1, ERROR: No matching distribution found for foo'], 'secret-token')->assertOk();

        Log::shouldHaveReceived('warning')->withArgs(fn ($message) => str_contains($message, 'doUpdates')
            && str_contains($message, "failed on device {$device->id}")
            && str_contains($message, 'No matching distribution found for foo'))->once();
    }

    public function test_older_agents_get_names_and_their_commands_end_as_delivered(): void
    {
        $device = $this->device('1.7.3');
        $command = $device->issueCommand('restart');

        $this->signedJson('POST', '/api/device', ['machine' => ['Hostname' => 'pc', 'Drives' => [], 'AgentVersion' => '1.7.3']], 'secret-token')
            ->assertJson(['commands' => ['restart']]);
        $this->assertSame('delivered', $command->fresh()->status);
        $this->assertFalse($command->fresh()->active);
    }

    public function test_duplicates_are_not_queued(): void
    {
        $device = $this->device();

        $this->assertNotNull($device->issueCommand('restart'));
        $this->assertNull($device->issueCommand('restart'));
        // A restart and a shutdown exclude each other.
        $this->assertNull($device->issueCommand('turnOff'));

        $git = ['kind' => 'winget', 'id' => 'Git.Git'];
        $this->assertNotNull($device->issueCommand('installUpdate', $git));
        $this->assertNull($device->issueCommand('installUpdate', $git + ['title' => 'Git']));
        $this->assertNotNull($device->issueCommand('installUpdate', ['kind' => 'winget', 'id' => '7zip.7zip']));
        // All updates after single ones is fine, single ones while all are installed are not.
        $this->assertNotNull($device->issueCommand('doUpdates'));
        $this->assertNull($device->issueCommand('installUpdate', ['kind' => 'winget', 'id' => 'Mozilla.Firefox']));

        $this->assertSame(4, $device->commands()->count());
    }

    public function test_single_updates_need_a_tracking_agent_and_valid_parameters(): void
    {
        $old = $this->device('1.7.3', [], 'old-token');
        $this->assertNull($old->issueCommand('installUpdate', ['kind' => 'winget', 'id' => 'Git.Git']));

        $device = $this->device();
        foreach ([
            ['kind' => 'winget', 'id' => 'Git.Git; Remove-Item C:\\'],
            ['kind' => 'apt', 'id' => '-o APT::Foo'],
            ['kind' => 'shell', 'id' => 'x'],
            ['kind' => 'module', 'id' => 'Az', 'edition' => 'PowerShell 7'],
            ['kind' => 'snap', 'id' => 'firefox', 'user' => 'bob'],
        ] as $params) {
            $this->assertNull($device->issueCommand('installUpdate', $params), json_encode($params));
        }
        $this->assertNull($device->issueCommand('restart', ['force' => true]));
        $this->assertSame(0, $device->commands()->count());

        $command = $device->issueCommand('installUpdate', ['kind' => 'module', 'id' => 'Az.Accounts', 'edition' => 'PowerShell 7', 'version' => '3.0.1', 'title' => 'Az.Accounts']);
        $this->assertSame('module:PowerShell 7:Az.Accounts:', $command->target);
        // The title is only shown in the portal; commands with parameters are not sent by name.
        $this->signedJson('POST', '/api/device/commands/take', [], 'secret-token')
            ->assertExactJson(['commands' => [], 'tasks' => [['id' => $command->id, 'command' => 'installUpdate', 'params' => ['kind' => 'module', 'id' => 'Az.Accounts', 'edition' => 'PowerShell 7', 'version' => '3.0.1']]]]);
    }

    public function test_stale_commands_expire(): void
    {
        $device = $this->device();
        $queued = $device->issueCommand('doUpdates');
        $restart = $device->issueCommand('restart');
        $restart->forceFill(['status' => 'running'])->save();

        $this->travel(DeviceCommand::QUEUE_TTL + 60)->seconds();
        Device::recordHeartbeat($device->id);
        DeviceCommand::expireStale();

        $this->assertSame('expired', $queued->fresh()->status);
        $this->assertSame('expired', $restart->fresh()->status);
        // The restart can be sent again.
        $this->assertNotNull($device->fresh()->issueCommand('restart'));
    }

    public function test_queued_commands_can_be_cancelled_and_the_toolbar_shows_progress(): void
    {
        $user = User::factory()->create();
        $this->actingAs($user);
        $device = $this->device();

        Livewire::test(DeviceCommands::class, ['selectedDeviceId' => $device->id])
            ->call('sendCommandToDevice', 'doUpdates')
            ->call('sendCommandToDevice', 'doUpdates')
            ->assertHasErrors('command')
            ->assertSee('Waiting for the device');
        $command = $device->commands()->sole();
        $command->forceFill(['status' => 'running', 'progress' => 35, 'message' => 'winget upgrade --all'])->save();

        Livewire::test(DeviceCommands::class, ['selectedDeviceId' => $device->id])
            ->assertSee('35 %')
            ->assertSee('winget upgrade --all')
            ->call('cancel', $command->id);
        // A hanging update is given up: it no longer blocks Restart or a new try.
        $this->assertSame('cancelled', $command->fresh()->status);
        $this->assertStringStartsWith('Given up by', $command->fresh()->message);
        $this->assertNotNull($device->issueCommand('doUpdates'));
        // What the agent reports for it later is ignored.
        $this->signedJson('POST', "/api/device/commands/{$command->id}", ['status' => 'succeeded'], 'secret-token')->assertStatus(409);

        $queued = $device->commands()->where('status', 'queued')->sole();
        $this->app['auth']->forgetGuards();
        $this->actingAs($user);
        Livewire::test(DeviceCommands::class, ['selectedDeviceId' => $device->id])->call('cancel', $queued->id);
        $this->assertSame(['cancelled', 'Cancelled by '.$user->name], [$queued->fresh()->status, $queued->fresh()->message]);
    }

    public function test_google_chrome_of_all_users_is_updated_from_googles_msi(): void
    {
        $this->actingAs(User::factory()->create());
        $row = ['Id' => 'Google.Chrome', 'Version' => '156.0.8078.47', 'Avaliable' => '157.0.8103.15', 'Source' => 'google.com/chrome'];
        $old = $this->device('1.25.0', ['packages_updates' => [$row]]);
        $new = $this->device('1.26.0', ['packages_updates' => [$row]], 'chrome-token');

        // By agents 1.26.0+ (Windows), by the version it is updated to; it is its own section of the update list.
        $this->assertNull($old->updateTarget('app', $old->apps_packages_updates[0]));
        $this->assertNull($old->issueCommand('installUpdate', ['kind' => 'chrome', 'id' => '157.0.8103.15']));
        $this->assertSame(['kind' => 'chrome', 'id' => '157.0.8103.15', 'title' => 'Google Chrome 157.0.8103.15'], $new->updateTarget('app', $new->apps_packages_updates[0]));
        $this->assertNotNull($new->issueCommand('installUpdate', ['kind' => 'chrome', 'id' => '157.0.8103.15']));
        $this->assertSame('chrome', $new->updateGroupKey('app', $row));
        $this->assertSame(['chrome'], array_keys($new->appUpdateGroups()));
        // Only a version number is taken as the id.
        $this->assertNull($new->issueCommand('installUpdate', ['kind' => 'chrome', 'id' => '157.0.8103']));
        $this->assertNull($new->issueCommand('installUpdate', ['kind' => 'chrome', 'id' => '1; calc']));
    }

    public function test_one_update_of_the_list_is_installed(): void
    {
        $this->actingAs(User::factory()->create());
        $device = $this->device('1.8.0', [
            'os_updates' => [['Id' => '6f0a4b2e-1c3d-4e5f-8a9b-0c1d2e3f4a5b', 'Title' => 'KB5031455']],
            'packages_updates' => [
                ['Id' => 'Git.Git', 'Version' => '2.40', 'Avaliable' => '2.44', 'Source' => 'winget'],
                ['Id' => 'PowerShell', 'Version' => '7.6.1', 'Avaliable' => '7.6.6', 'Source' => 'github.com/PowerShell'],
            ],
            'module_updates' => [['Name' => 'Pester', 'Version' => '4.10.1', 'Available' => '5.6.1', 'Edition' => 'Windows PowerShell', 'User' => 'alice']],
        ]);

        // PowerShell installed from GitHub is updated from the GitHub release, by agents 1.8.2+.
        $this->assertNull($device->updateTarget('app', $device->apps_packages_updates[1]));
        $this->assertNull($device->issueCommand('installUpdate', ['kind' => 'pwsh', 'id' => '7.6.6']));
        $newer = $this->device('1.8.2', ['packages_updates' => [['Id' => 'PowerShell', 'Version' => '7.6.1', 'Avaliable' => '7.6.6', 'Source' => 'github.com/PowerShell']]], 'newer-token');
        $this->assertSame(['kind' => 'pwsh', 'id' => '7.6.6', 'title' => 'PowerShell 7.6.6'], $newer->updateTarget('app', $newer->apps_packages_updates[0]));
        $this->assertNotNull($newer->issueCommand('installUpdate', ['kind' => 'pwsh', 'id' => '7.6.6']));
        // Windows users' own modules cannot be updated by SYSTEM.
        $this->assertNull($device->updateTarget('module', $device->moduleUpdates[0]));

        Livewire::test(DeviceDetail::class, ['selectedDeviceId' => $device->id, 'tab' => 'updates'])
            ->assertSeeHtml('Install only this update')
            ->call('installUpdate', 'app', 0, 'Mozilla.Firefox')
            ->assertHasErrors('update')
            ->call('installUpdate', 'app', 0, 'Git.Git')
            ->call('installUpdate', 'os', 0, '6f0a4b2e-1c3d-4e5f-8a9b-0c1d2e3f4a5b')
            // Its row looks like a row of "Install all": Queued until the agent runs it (the command and its state in the tooltip), then Installing with its percent.
            ->assertSee('Update Git.Git · Waiting for the device')
            ->assertSeeHtml('<i class="far fa-clock me-1"></i>Queued');
        $device->commands()->where('target', 'like', 'winget%')->update(['status' => 'running', 'progress' => 40]);
        Livewire::test(DeviceDetail::class, ['selectedDeviceId' => $device->id, 'tab' => 'updates'])
            ->assertSee('Installing 40 %');

        $this->assertSame(['winget:Git.Git', 'windows:6f0a4b2e-1c3d-4e5f-8a9b-0c1d2e3f4a5b'], $device->commands()->orderBy('id')->pluck('target')->map(fn ($target) => str_replace(':', '', substr($target, 0, strpos($target, ':'))).':'.explode(':', $target)[2])->all());
    }

    public function test_update_all_reports_the_row_it_is_at(): void
    {
        $device = $this->device('1.22.0', ['packages_updates' => [
            ['Id' => 'Git.Git', 'Version' => '2.40', 'Avaliable' => '2.44', 'Source' => 'winget'],
            ['Id' => 'Node.js', 'Version' => '20', 'Avaliable' => '22', 'Source' => 'winget'],
        ]]);
        $command = $device->issueCommand('doUpdates');
        // Taken by the agent: only a sent or running command takes reports.
        $this->signedJson('POST', '/api/device/commands/take', [], 'secret-token')->assertOk();
        $git = ['kind' => 'winget', 'id' => 'Git.Git'];
        $node = ['kind' => 'winget', 'id' => 'Node.js'];

        // An agent without the fields: every row waits.
        $this->signedJson('POST', "/api/device/commands/{$command->id}", ['status' => 'running', 'progress' => 5], 'secret-token')->assertOk();
        $this->assertSame('queued', Device::updateRowState($command->fresh(), 'winget', $git));

        $this->signedJson('POST', "/api/device/commands/{$command->id}", ['status' => 'running', 'progress' => 20, 'current' => 'winget::Node.js:', 'done' => ['winget::Git.Git:', 7]], 'secret-token')->assertOk();
        $bulk = $command->fresh();
        $this->assertSame(['winget::Node.js:', ['winget::Git.Git:']], [$bulk->current, $bulk->done]);
        $this->assertSame('done', Device::updateRowState($bulk, 'winget', $git));
        $this->assertSame('running', Device::updateRowState($bulk, 'winget', $node));

        // A step that updates a whole group names the group.
        $this->signedJson('POST', "/api/device/commands/{$command->id}", ['status' => 'running', 'current' => 'group:apt', 'done' => []], 'secret-token')->assertOk();
        $this->assertSame('running', Device::updateRowState($command->fresh(), 'apt', ['kind' => 'apt', 'id' => 'curl']));
        $this->assertSame('queued', Device::updateRowState($command->fresh(), 'snap', ['kind' => 'snap', 'id' => 'core']));

        // Nothing is kept once it is finished.
        $this->signedJson('POST', "/api/device/commands/{$command->id}", ['status' => 'succeeded', 'current' => 'group:apt'], 'secret-token')->assertOk();
        $this->assertNull($command->fresh()->current);
    }

    public function test_alert_actions_run_once(): void
    {
        $this->actingAs(User::factory()->create());
        $device = $this->device(AgentScript::version());
        Device::recordHeartbeat($device->id, null, 'ws', ['restart_required' => true]);

        Livewire::test(DeviceAlerts::class, ['selectedDeviceId' => $device->id])
            ->assertSee('Restart required')
            ->call('runAlert', 'restart')
            ->assertHasNoErrors()
            ->call('runAlert', 'restart')
            ->assertHasErrors('alert.restart')
            ->assertSeeHtml('title="Waiting for the device"')
            ->assertSeeHtml('spinner-border');
        $this->assertSame(['restart'], $device->fresh()->queuedCommands);

        // A failed command can be tried again from its alert.
        $device->commands()->update(['status' => 'failed', 'message' => 'Access denied']);
        Device::recordHeartbeat($device->id, null, 'ws', ['restart_required' => false]);
        $failed = $device->commands()->sole();
        Livewire::test(DeviceAlerts::class, ['selectedDeviceId' => $device->id])
            ->assertSee('Restart failed')
            ->assertSee('Access denied')
            ->call('runAlert', 'failed:'.$failed->id);
        $this->assertSame(['restart'], $device->fresh()->queuedCommands);
    }

    public function test_widget_lists_alerts_of_all_devices_and_acts_on_all_once(): void
    {
        $this->actingAs(User::factory()->create());
        $first = $this->device('1.7.0', [], 'token-1');
        $second = $this->device('1.7.0', [], 'token-2');
        $current = $this->device(AgentScript::version(), [], 'token-3');

        Livewire::test(SmartAlerts::class)
            ->assertSee('A newer agent is available')
            ->assertSee($first->displayName)
            ->assertSee('Update agent (2 devices)')
            ->call('runForAll', 'agent')
            ->call('runForAll', 'agent')
            ->call('runAlert', $first->id, 'agent')
            ->assertHasErrors('alert.'.$first->id.'.agent');

        $this->assertSame(1, $first->commands()->count());
        $this->assertSame(1, $second->commands()->count());
        $this->assertSame(0, $current->commands()->count());

        $html = Blade::render('<x-widgets.SmartAlerts :config="$config" />', ['config' => ['severity' => 'danger']]);
        $this->assertStringContainsString('Smart alerts', $html);
    }

    public function test_a_newer_docker_image_is_an_alert_and_the_widget_lists_it(): void
    {
        $this->actingAs(User::factory()->create());
        $device = $this->device(AgentScript::version(), ['docker' => ['containers' => [
            ['Name' => 'web', 'Image' => 'nginx:1.27', 'State' => 'running', 'ImageUpdate' => true],
            ['Name' => 'db', 'Image' => 'mysql:8', 'State' => 'running', 'ImageUpdate' => false],
        ]]]);

        $alert = collect(\App\Support\SmartAlerts::for($device))->firstWhere('key', 'docker_images');
        $this->assertSame('info', $alert['severity']);
        $this->assertSame('nginx:1.27', $alert['message']);
        $this->assertSame('docker', $alert['tab']);

        // The widget filters by severity (warning by default) but lists this one.
        Livewire::test(SmartAlerts::class)->assertSee('1 container image can be updated')->assertSee('nginx:1.27');
    }

    public function test_the_images_of_the_containers_are_updated_on_all_devices_at_once(): void
    {
        $this->actingAs(User::factory()->create());
        $docker = ['docker' => ['containers' => [['Name' => 'web', 'Image' => 'nginx:1.27', 'State' => 'running', 'ImageUpdate' => true]]]];
        $first = $this->device(AgentScript::version(), $docker, 'token-1');
        $second = $this->device(AgentScript::version(), $docker, 'token-2');
        $this->assertSame('updateDockerImages', collect(\App\Support\SmartAlerts::for($first))->firstWhere('key', 'docker_images')['action']['command']);

        Livewire::test(SmartAlerts::class)
            ->assertSee('Update images (2 devices)')
            ->call('runForAll', 'docker_images');

        $this->assertSame(1, $first->commands()->where('command', 'updateDockerImages')->count());
        $this->assertSame(1, $second->commands()->where('command', 'updateDockerImages')->count());
        $this->assertSame('Update Docker images', $first->commands()->first()->label);

        // An agent before 1.47.0 and a device without Docker are refused, not queued.
        $old = $this->device('1.46.0', $docker, 'token-3');
        $this->assertSame('Needs agent 1.47.0 or newer', $old->commandRefusal('updateDockerImages'));
        $none = $this->device(AgentScript::version(), [], 'token-4');
        $this->assertSame('Docker is not installed on this device', $none->commandRefusal('updateDockerImages'));
    }

    public function test_dismissed_alerts_stay_hidden_until_they_change(): void
    {
        $this->actingAs(User::factory()->create());
        $device = $this->device(AgentScript::version(), ['packages_updates' => [['Id' => 'Git.Git', 'Version' => '1', 'Avaliable' => '2', 'Source' => 'winget']]]);

        Livewire::test(DeviceAlerts::class, ['selectedDeviceId' => $device->id])
            ->assertSee('1 update available')
            ->call('dismiss', 'updates')
            ->assertDontSee('1 update available');
        // The widget hides it too, and its action cannot run.
        Livewire::test(SmartAlerts::class, ['minSeverity' => 'info'])->assertDontSee('1 update available');
        Livewire::test(DeviceAlerts::class, ['selectedDeviceId' => $device->id])->call('runAlert', 'updates')->assertHasErrors('alert.updates');

        // Another update: the alert says something new and shows again.
        // The whole report (the lists of it are the inventory of the device, not in the column).
        $data = json_decode(json_encode($device->fresh()->data), true);
        $data['packages_updates'][] = ['Id' => '7zip.7zip', 'Version' => '1', 'Avaliable' => '2', 'Source' => 'winget'];
        $device->forceFill(['data' => json_encode($data)])->saveQuietly();
        Livewire::test(DeviceAlerts::class, ['selectedDeviceId' => $device->id])->assertSee('2 updates available');
        $this->assertSame(0, DB::table('device_alert_dismissals')->count());
    }

    public function test_widget_lists_app_updates_whatever_its_severity_with_one_action_for_all(): void
    {
        $this->actingAs(User::factory()->create());
        $row = fn ($id) => ['Id' => $id, 'Version' => '1', 'Avaliable' => '2', 'Source' => 'winget'];
        $this->device(AgentScript::version(), ['packages_updates' => [$row('Git.Git')]]);
        $this->device(AgentScript::version(), ['packages_updates' => [$row('7zip.7zip')]]);

        // Apps only are an info alert, the default minimum is warning: still listed, with the button for both devices.
        Livewire::test(SmartAlerts::class)
            ->assertSee('1 update available')
            ->assertSee('Install all (2 devices)');
    }

    public function test_an_update_that_fixes_a_finding_has_a_red_shield(): void
    {
        $this->actingAs(User::factory()->create());
        SecurityRule::syncBuiltIn();
        $rule = SecurityRule::query()->detection()->get()->first(fn ($rule) => ! $rule->isEvent);
        $row = fn ($id) => ['Id' => $id, 'Version' => '1', 'Avaliable' => '2', 'Source' => 'winget'];
        $device = $this->device(AgentScript::version(), ['packages_updates' => [$row('Git.Git'), $row('7zip.7zip')]]);
        SecurityFinding::query()->create([
            'device_id' => $device->id, 'security_rule_id' => $rule->id, 'fingerprint' => 'cve', 'severity' => 'high', 'message' => 'Git: known vulnerabilities',
            'details' => ['Status' => SecurityCves::STATUSES['update_available'], 'PackageNames' => 'Git.Git', 'Cves' => 'CVE-2026-1, CVE-2026-2'],
            'occurrences' => 1, 'first_seen_at' => now(), 'last_seen_at' => now(),
        ]);

        $device = $device->fresh();
        $this->assertSame('CVE-2026-1, CVE-2026-2', $device->cvesFixedByUpdate('git.git'));
        $this->assertNull($device->cvesFixedByUpdate('7zip.7zip'));
        $this->assertNull($device->cvesFixedByUpdate(''));
    }

    public function test_an_update_has_a_red_shield_when_the_finding_has_no_fix_for_its_other_cves(): void
    {
        $this->actingAs(User::factory()->create());
        SecurityRule::syncBuiltIn();
        $rule = SecurityRule::query()->detection()->get()->first(fn ($rule) => ! $rule->isEvent);
        $device = $this->device(AgentScript::version(), []);
        SecurityFinding::query()->create([
            'device_id' => $device->id, 'security_rule_id' => $rule->id, 'fingerprint' => 'vim', 'severity' => 'high', 'message' => 'vim: known vulnerabilities',
            'details' => ['Status' => SecurityCves::STATUSES['no_fix'], 'PackageNames' => 'vim, vim-common, xxd', 'Cves' => 'CVE-2026-1, CVE-2026-2',
                'UpdateCves' => 'CVE-2026-1', 'UpdatePackages' => 'vim, vim-common'],
            'occurrences' => 1, 'first_seen_at' => now(), 'last_seen_at' => now(),
        ]);

        $device = $device->fresh();
        $this->assertSame('CVE-2026-1', $device->cvesFixedByUpdate('vim-common'));
        $this->assertNull($device->cvesFixedByUpdate('xxd'), 'its update is not offered');
    }

    public function test_a_cumulative_update_that_fixes_the_missing_msrc_update_has_a_red_shield(): void
    {
        $this->actingAs(User::factory()->create());
        $rule = SecurityRule::query()->create(['kind' => 'detection', 'key' => 'org.msrc-windows-10-0-19045-7807', 'name' => 'Windows 10: the update 10.0.19045.7807 is missing (954 CVEs)',
            'severity' => 'critical', 'source' => 'os', 'platform' => 'windows', 'definition' => ['key' => 'org.msrc-windows-10-0-19045-7807'], 'origin' => 'custom', 'enabled' => true]);
        $device = $this->device(AgentScript::version());
        $this->assertNull($device->cvesFixedByWindowsUpdate('2026-11 Cumulative Update for Windows 10 Version 22H2 (KB5068781)'));

        SecurityFinding::query()->create([
            'device_id' => $device->id, 'security_rule_id' => $rule->id, 'fingerprint' => 'msrc', 'severity' => 'critical',
            'message' => 'Windows 10 is older than 10.0.19045.7807, the update that fixes 954 CVEs: CVE-2026-1', 'occurrences' => 1, 'first_seen_at' => now(), 'last_seen_at' => now(),
        ]);

        $device = $device->fresh();
        $this->assertSame('954 CVEs', $device->cvesFixedByWindowsUpdate('2026-11 Cumulative Update for Windows 10 Version 22H2 (KB5068781)'));
        $this->assertSame('954 CVEs', $device->cvesFixedByWindowsUpdate('2026-11 Security Update for Windows 10 (KB5068782)'));
        // Previews, .NET and the definitions of Defender carry no fix of the missing update.
        $this->assertNull($device->cvesFixedByWindowsUpdate('2026-11 Cumulative Update Preview for Windows 10 (KB1)'));
        $this->assertNull($device->cvesFixedByWindowsUpdate('2026-11 Cumulative Update for .NET Framework 4.8 (KB2)'));
        $this->assertNull($device->cvesFixedByWindowsUpdate('Security Intelligence Update for Microsoft Defender Antivirus - KB2267602'));
    }

    public function test_dismissed_agent_update_shows_again_for_a_newer_release(): void
    {
        $this->actingAs(User::factory()->create());
        $device = $this->device('1.7.3');

        Livewire::test(DeviceAlerts::class, ['selectedDeviceId' => $device->id])
            ->assertSee('A newer agent is available')
            ->call('dismiss', 'agent')
            ->assertDontSee('A newer agent is available');

        // The server serves a newer agent: the dismissal was for the older release.
        Cache::put('agent-version-'.filemtime(AgentScript::path()), '99.0.0', 3600);
        Livewire::test(DeviceAlerts::class, ['selectedDeviceId' => $device->id])
            ->assertSee('A newer agent is available')
            ->assertSee('99.0.0');
        $this->assertSame(0, DB::table('device_alert_dismissals')->count());
    }

    public function test_device_menu_renames_and_has_no_agent_update(): void
    {
        $this->actingAs(User::factory()->create());
        $device = $this->device('1.7.3');

        Livewire::test(DeviceCommands::class, ['selectedDeviceId' => $device->id])
            ->assertSee('Rename')
            ->assertDontSee('Update agent');
        Livewire::test(DeviceDetail::class, ['selectedDeviceId' => $device->id])
            ->dispatch('rename-device')
            ->assertSet('editMode', true);
    }

    public function test_history_shows_what_the_status_does_not_say(): void
    {
        $device = $this->device();
        $make = fn (array $values) => $device->commands()->create(['command' => 'doUpdates'])->forceFill($values);

        $done = $make(['status' => 'succeeded', 'message' => 'Done', 'started_at' => now()->subMinutes(23), 'finished_at' => now()]);
        $this->assertNull($done->resultNote);
        $this->assertSame('23m', $done->duration);
        $this->assertSame('Restart required', $make(['status' => 'succeeded', 'message' => 'Done, restart required'])->resultNote);
        $this->assertSame('winget upgrade: exit 1', $make(['status' => 'failed', 'message' => 'winget upgrade: exit 1'])->resultNote);

        $delivered = $make(['status' => 'delivered']);
        $this->assertSame(['Sent, no result', 'secondary'], [$delivered->statusLabel, $delivered->statusColor]);
        $this->assertNotNull($delivered->statusHint);
        $this->assertNull($delivered->duration);
    }

    public function test_sync_collects_everything_on_agents_that_can(): void
    {
        $this->actingAs(User::factory()->create());
        $old = $this->device('1.8.0', [], 'old-token');
        Livewire::test(DeviceCommands::class, ['selectedDeviceId' => $old->id])
            ->assertSeeHtml('title="Needs agent '.Device::SYNC_VERSION.' or newer"')
            ->call('sendCommandToDevice', 'sync')
            ->assertHasErrors('command');
        $this->assertSame(0, $old->commands()->count());

        $device = $this->device(Device::SYNC_VERSION);
        Livewire::test(DeviceCommands::class, ['selectedDeviceId' => $device->id])
            ->call('sendCommandToDevice', 'sync')
            ->assertHasNoErrors()
            // Already on its way: not queued twice.
            ->call('sendCommandToDevice', 'sync')
            ->assertHasErrors('command')
            ->assertSee('Waiting for the device');
        $command = $device->commands()->sole();
        $this->assertSame(['sync', 'queued'], [$command->command, $command->status]);

        $this->signedJson('POST', '/api/device/commands/take', [], 'secret-token')
            ->assertJson(['commands' => ['sync'], 'tasks' => [['id' => $command->id, 'command' => 'sync']]]);
        $this->assertSame('sent', $command->fresh()->status);
    }
}
