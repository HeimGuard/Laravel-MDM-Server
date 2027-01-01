<?php

namespace App\Models;

use App\Events\DeviceCommandIssued;
use App\Models\Concerns\HasDeviceSettings;
use App\Models\Concerns\HasInventory;
use App\Models\Concerns\HasValue;
use App\Services\ReportInventoryService;
use App\Support\AgentScript;
use App\Support\Audit;
use App\Support\DeviceUsage;
use App\Support\LiveUpdates;
use App\Support\MacVendor;
use App\Support\NetworkMap;
use App\Support\PingUsage;
use App\Support\SecurityCves;
use App\Support\SecurityRules;
use App\Support\ValueRecorder;
use Carbon\CarbonInterval;
use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Database\Eloquent\Relations\HasOne;
use Illuminate\Database\Eloquent\Relations\MorphMany;
use Illuminate\Support\Carbon;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use SteelAnts\LaravelBoilerplate\Types\SettingDataType;

class Device extends Model
{
    use HasDeviceSettings, HasFactory, HasInventory, HasValue;

    private const SENSITIVE_CONTAINER = 'docker.sensitive.';

    /** The settings are read with every device (a few rows each), so reading them costs no query per device. */
    protected $with = ['settings', 'pingValues'];

    public const COMMANDS = DeviceCommand::COMMANDS;

    /** Agents from this version run the same script run again as its next attempt (Remediate of a run that only detected). */
    public const SCRIPT_ATTEMPT_VERSION = '1.44.0';

    /** Agents from this version report the progress and the result of their commands. */
    public const TRACKING_VERSION = '1.8.0';

    /** Agents from this version update PowerShell 7 from its GitHub release (installUpdate "pwsh"). */
    public const PWSH_UPDATE_VERSION = '1.8.2';

    /** Agents from this version update Google Chrome of all users on Windows from Google's MSI (installUpdate "chrome"). */
    public const CHROME_UPDATE_VERSION = '1.26.0';

    /** Agents from this version collect and report everything on request (sync). */
    public const SYNC_VERSION = '1.8.2';

    /** Agents from this version report prefix lengths and send Wake-on-LAN magic packets. */
    public const WAKE_VERSION = '1.9.0';

    /** Agents from this version ping the ping-only devices of their network. */
    public const PING_VERSION = '1.10.0';

    /** Agents that ping a ping-only device on demand (Sync of the device). */
    public const PING_NOW_VERSION = '1.12.0';

    /** Agents from this version report their neighbours (ARP table) and scan networks (network_discovery). */
    public const NETWORK_DISCOVERY_VERSION = '1.16.0';

    /** Agents from this version collect the security inventory (App\Support\SecurityScanner). */
    public const SECURITY_VERSION = '1.17.0';

    /** Agents from this version scan the open ports of an address in their network (port_scan). */
    public const PORT_SCAN_VERSION = '1.18.0';

    /** Agents from this version report and install pip --user and pipx package updates. */
    public const PYTHON_UPDATE_VERSION = '1.19.0';

    /**
     * Agents from this version report the updates of a Node.js and a Python that were installed directly (Windows: nodejs.org and
     * python.org installers, installed by installUpdate `node` / `python`; Linux: reported only) and of the global modules of both
     * (`npm`: npm install --global, `pipglobal`: pip without --user).
     */
    public const RUNTIME_UPDATE_VERSION = '1.43.0';

    /** Agents from this version look for portable programs on a Windows device when file_scan is on in their config.json (Linux: 1.35.0). */
    public const FILE_SCAN_VERSION = '1.34.0';

    public const FILE_SCAN_LINUX_VERSION = '1.35.0';

    /** The approval of config.json (signConfig) and the Docker actions (pullContainerImage) need this agent. */
    public const CONFIG_APPROVAL_VERSION = '1.47.0';

    public const DOCKER_ACTIONS_VERSION = '1.47.0';

    /** Agents that re-read the software of the open findings by themselves between the hourly collections and send it as a partial delta (SoftwareWatchService). */
    public const WATCH_VERSION = '1.49.0';

    /** checkUpdates: reads only the update lists again (Refresh on the Updates tab); older agents get a sync instead. */
    public const CHECK_UPDATES_VERSION = '1.51.0';

    /** recreateContainer (the second step of a container update: the container runs the pulled image). */
    public const RECREATE_VERSION = '1.48.0';

    /** The inventory names the source package of a dpkg package that is not its own source (SourcePackage): without it, the package is. */
    public const SOURCE_PACKAGE_VERSION = '1.24.0';

    /** At most this many ping-only devices per agent. */
    public const MAX_PING_TARGETS = 32;

    /** Seconds each site's agents try a ping-only device in another subnet before the next site does. */
    public const ROUTED_PING_SECONDS = 300;

    /** Interfaces that can wake a machine (a magic packet goes to the network card). */
    public const WAKE_INTERFACE_TYPES = ['lan', 'wifi'];

    /** Interfaces a relay may share a network through (not tunnels, containers or virtual switches). */
    public const RELAY_INTERFACE_TYPES = ['lan', 'wifi', 'bridge'];

    public const TYPE_ICONS = [
        'server' => 'fas fa-server',
        'laptop' => 'fas fa-laptop',
        'desktop' => 'fas fa-desktop',
        'ping' => 'fas fa-network-wired',
    ];

    /** Hypervisor and container names as reported by the agent (systemd-detect-virt naming). */
    public const VIRTUALIZATION_NAMES = [
        'kvm' => 'KVM', 'qemu' => 'QEMU', 'vmware' => 'VMware', 'microsoft' => 'Hyper-V', 'oracle' => 'VirtualBox',
        'xen' => 'Xen', 'parallels' => 'Parallels', 'bhyve' => 'bhyve', 'amazon' => 'Amazon EC2', 'google' => 'Google Cloud',
        'zvm' => 'z/VM', 'powervm' => 'PowerVM', 'acrn' => 'ACRN', 'apple' => 'Apple', 'sre' => 'SRE',
        'docker' => 'Docker', 'podman' => 'Podman', 'lxc' => 'LXC', 'lxc-libvirt' => 'LXC', 'openvz' => 'OpenVZ',
        'systemd-nspawn' => 'systemd-nspawn', 'wsl' => 'WSL', 'rkt' => 'rkt', 'proot' => 'proot', 'pouch' => 'Pouch',
    ];

    /** Seconds without a report after which the REST API connection is shown as inactive (reports come every 5 min). */
    public const REPORT_TIMEOUT = 660;

    /** Seconds without a heartbeat after which the device is considered offline. */
    public const HEARTBEAT_TIMEOUT = 90;

    protected $casts = [
        'last_seen_at' => 'datetime',
        'last_ws_at' => 'datetime',
        'syslog_at' => 'datetime',
        'last_http_at' => 'datetime',
        'live_state_at' => 'datetime',
        'public_key' => 'array',
        'key_registered_at' => 'datetime',
        'tags' => 'array',
        'agent_errors' => 'array',
    ];

    public const MAX_TAGS = 20;

    public const MAX_TAG_LENGTH = 32;

    /** The only command agents that do not sign (before 1.7.0) get: updating to a signing agent. */
    public const LEGACY_COMMANDS = ['updateAgent'];

    /** Live state values the agent may report (anything else is dropped). */
    private const SERVICE_STATES = ['running', 'stopped', 'failed'];

    private const CONTAINER_STATES = ['created', 'running', 'unhealthy', 'paused', 'restarting', 'removing', 'exited', 'dead'];

    /**
     * @param  'ws'|'http'  $channel
     */
    public static function recordHeartbeat(int $id, mixed $metrics = null, string $channel = 'ws', mixed $state = null, bool $announce = true): void
    {
        $values = [
            'last_seen_at' => now(),
            $channel === 'ws' ? 'last_ws_at' : 'last_http_at' => now(),
        ];
        if ($state = self::sanitizeLiveState($state)) {
            // The states of services and containers are inventory (a change is a sample), the rest is the live state.
            $values['live_state'] = json_encode(array_diff_key($state, ['services' => 1, 'containers' => 1]));
            $values['live_state_at'] = now();
        }

        // One UPDATE (atomic, no read-modify-write) through the query builder, so the heartbeat
        // does not touch updated_at (time of the last report) or the report data.
        $updated = static::query()->whereKey($id)->toBase()->update($values);

        if ($updated && $metrics = DeviceUsage::sanitize($metrics)) {
            DeviceUsage::record($id, $metrics);
        }
        if ($updated && is_array($state) && (isset($state['services']) || isset($state['containers']))) {
            ReportInventoryService::applyLiveStates($id, $state);
        }
        // The battery of a laptop (the state the agent sends with the heartbeat).
        if ($updated && is_array($state) && is_int($state['power']['battery'] ?? null)) {
            ValueRecorder::record((new static)->getMorphClass(), $id, [['key' => 'battery.level', 'value' => $state['power']['battery'], 'unit' => '%']]);
        }
        // Inside Reverb the listener announces it itself (see LiveUpdates::fromReverb).
        if ($updated && $announce) {
            LiveUpdates::device($id, 'heartbeat');
        }
    }

    /**
     * A device goes offline by not sending anything: announces the devices whose last heartbeat
     * just passed the timeout (run every minute), so the open pages show it.
     */
    public static function announceNewlyOffline(): int
    {
        $ids = static::query()->whereBetween('last_seen_at', [now()->subSeconds(self::HEARTBEAT_TIMEOUT + 60), now()->subSeconds(self::HEARTBEAT_TIMEOUT)])->pluck('id');
        foreach ($ids as $id) {
            LiveUpdates::device($id, 'offline');
        }

        return $ids->count();
    }

    /**
     * Keeps only known fields and values: {restart_required: bool, services: {name: state},
     * containers: {name: state}}. Returns null when nothing usable is left.
     */
    public static function sanitizeLiveState(mixed $state): ?array
    {
        if (! is_array($state)) {
            return null;
        }

        $clean = [];
        if (array_key_exists('restart_required', $state)) {
            $clean['restart_required'] = filter_var($state['restart_required'], FILTER_VALIDATE_BOOLEAN);
        }
        if (isset($state['power']) && is_array($state['power'])) {
            $battery = $state['power']['battery'] ?? null;
            $clean['power'] = [
                'battery' => is_numeric($battery) ? max(0, min(100, (int) $battery)) : null,
                'plugged' => filter_var($state['power']['plugged'] ?? false, FILTER_VALIDATE_BOOLEAN),
            ];
        }
        foreach (['services' => self::SERVICE_STATES, 'containers' => self::CONTAINER_STATES] as $key => $allowed) {
            if (! isset($state[$key]) || ! is_array($state[$key])) {
                continue;
            }
            $clean[$key] = [];
            foreach (array_slice($state[$key], 0, 2000, true) as $name => $value) {
                if (is_string($name) && $name !== '' && strlen($name) <= 256 && in_array($value, $allowed, true)) {
                    $clean[$key][$name] = $value;
                }
            }
        }

        return $clean === [] ? null : $clean;
    }

    /**
     * Tags from a list or a comma-separated text: trimmed, letters, digits, spaces and ._- only,
     * each once (ignoring case), at most MAX_TAGS.
     *
     * @return array<int, string>
     */
    public static function normalizeTags(array|string|null $tags): array
    {
        $tags = is_array($tags) ? $tags : explode(',', (string) $tags);
        $clean = [];
        foreach ($tags as $tag) {
            $tag = preg_replace('/\s+/u', ' ', trim((string) $tag));
            if ($tag === '' || mb_strlen($tag) > self::MAX_TAG_LENGTH || ! preg_match('/^[\pL\pN _.\-]+$/u', $tag)) {
                continue;
            }
            $clean[mb_strtolower($tag)] ??= $tag;
        }

        return array_slice(array_values($clean), 0, self::MAX_TAGS);
    }

    /** @return array<int, string> */
    public function getTagListAttribute(): array
    {
        return self::normalizeTags($this->tags ?? []);
    }

    public function hasTag(string $tag): bool
    {
        return in_array(mb_strtolower($tag), array_map('mb_strtolower', $this->tagList), true);
    }

    /**
     * Every tag in use, sorted (for filters and the tag pickers).
     *
     * @return array<int, string>
     */
    public static function allTags(bool $agentsOnly = false): array
    {
        $tags = self::normalizeTags(static::query()->whereNotNull('tags')->when($agentsOnly, fn ($query) => $query->where('kind', 'agent'))->pluck('tags')->flatten()->all());
        natcasesort($tags);

        return array_values($tags);
    }

    /**
     * A target of scripts and alerts: every device ("all"), the devices with any of the tags or
     * the listed devices. ['all' => bool, 'tags' => [..], 'devices' => [ids]].
     */
    public static function normalizeTarget(mixed $target): array
    {
        $target = is_array($target) ? $target : [];

        return [
            'all' => filter_var($target['all'] ?? false, FILTER_VALIDATE_BOOLEAN),
            'tags' => self::normalizeTags($target['tags'] ?? []),
            'devices' => array_values(array_unique(array_filter(array_map('intval', (array) ($target['devices'] ?? []))))),
        ];
    }

    public function matchesTarget(array $target): bool
    {
        $target = self::normalizeTarget($target);

        return $target['all']
            || in_array($this->id, $target['devices'], true)
            || collect($target['tags'])->contains(fn (string $tag) => $this->hasTag($tag));
    }

    /** @return Collection<int, Device> */
    public static function targeted(array $target): Collection
    {
        return static::query()->orderBy('id')->get()->filter->matchesTarget($target)->values();
    }

    /** "All devices", "Tags: servers, family · 2 devices" */
    public static function describeTarget(array $target): string
    {
        $target = self::normalizeTarget($target);
        if ($target['all']) {
            return __('All devices');
        }
        $parts = [];
        if ($target['tags'] !== []) {
            $parts[] = __('Tags: :tags', ['tags' => implode(', ', $target['tags'])]);
        }
        if ($target['devices'] !== []) {
            $names = static::query()->whereIn('id', $target['devices'])->get()->map->displayName->all();
            $parts[] = implode(', ', $names);
        }

        return $parts === [] ? __('No devices') : implode(' · ', $parts);
    }

    /** The live state when it is newer than the last report, otherwise null (the report wins). */
    public function getLiveStateAttribute(): ?array
    {
        $value = $this->attributes['live_state'] ?? null;
        if ($value === null || $this->live_state_at === null || ($this->updated_at !== null && $this->live_state_at->lt($this->updated_at))) {
            return null;
        }

        return json_decode($value, true) ?: null;
    }

    /**
     * Hands the queued commands to the agent: each one only once, also when two requests take
     * them at the same time. Agents that do not sign (before 1.7.0) only get the agent update,
     * agents before 1.8.0 no single updates (they would install all of them).
     *
     * @return Collection<int, DeviceCommand>
     */
    public static function takeQueuedCommands(int $id): Collection
    {
        $device = static::query()->find($id);
        if ($device === null) {
            return collect();
        }
        DeviceCommand::expireStale($id);

        $taken = collect();
        foreach ($device->commands()->where('status', 'queued')->orderBy('id')->get() as $command) {
            $refused = match (true) {
                ! $device->signsRequests && ! in_array($command->command, self::LEGACY_COMMANDS, true) => __('The agent does not sign its communication'),
                $command->params && ! $device->commandTracking => __('The agent is too old for this command'),
                default => null,
            };
            // Tracked commands wait for the agent's result, the others are done with the delivery.
            $status = $refused ? 'failed' : ($device->commandTracking && ! in_array($command->command, DeviceCommand::UNTRACKED, true) ? 'sent' : 'delivered');
            $values = ['status' => $status, 'sent_at' => now(), 'updated_at' => now()];
            if ($status !== 'sent') {
                $values += ['finished_at' => now(), 'message' => $refused];
            }
            // Only the request that changes it from queued hands it over.
            if (DeviceCommand::query()->whereKey($command->id)->where('status', 'queued')->toBase()->update($values) === 1 && ! $refused) {
                $taken->push($command->fill($values));
            }
        }
        if ($taken->isNotEmpty()) {
            // A wake taken by the relay shows on the device it wakes too.
            DeviceCommand::announce($id, ...$taken->pluck('target')->all());
        }

        return $taken;
    }

    /** Names of the commands handed to the agent now (used by tests and older callers). */
    public static function takeCommands(int $id): array
    {
        return self::takeQueuedCommands($id)->pluck('command')->all();
    }

    /**
     * The commands in an agent response: "commands" (names, agents before 1.8.0 run these; commands
     * with parameters are left out) and "tasks" with the id each result is reported with.
     */
    public static function commandResponse(int $id): array
    {
        $taken = self::takeQueuedCommands($id);

        return [
            'commands' => $taken->filter(fn (DeviceCommand $command) => ! $command->params)->pluck('command')->values()->all(),
            'tasks' => $taken->map->toTask()->values()->all(),
        ];
    }

    public function commands(): HasMany
    {
        return $this->hasMany(DeviceCommand::class);
    }

    /** Names of the commands waiting for the agent. */
    public function getQueuedCommandsAttribute(): array
    {
        return $this->commands()->where('status', 'queued')->orderBy('id')->pluck('command')->all();
    }

    /** Commands not finished yet, oldest first. */
    public function activeCommands(): Collection
    {
        DeviceCommand::expireStale($this->id);

        return $this->commands()->active()->orderBy('id')->get();
    }

    /** The active command for the command name (and target), if any. */
    public static function findActive(Collection $commands, string $command, ?array $params = null): ?DeviceCommand
    {
        $target = $params ? DeviceCommand::targetOf($command, $params) : null;

        return $commands->first(fn (DeviceCommand $active) => $active->command === $command && ($target === null || $active->target === $target));
    }

    /**
     * Queues a command for the agent and pushes it over the WebSocket; returns false when it is not
     * accepted (unknown, the device is offline, or the same command is already on its way).
     */
    public function queueCommand(string $command, array $params = [], ?User $user = null): bool
    {
        return $this->issueCommand($command, $params, $user) !== null;
    }

    /**
     * Like queueCommand, returns the new command. A command that is already active (queued, taken
     * or running) is not queued again: clicking twice, two users or a bulk action on many devices
     * never runs it twice.
     */
    public function issueCommand(string $command, array $params = [], ?User $user = null): ?DeviceCommand
    {
        if ($this->commandRefusal($command, $params) !== null) {
            return null;
        }
        $params = DeviceCommand::sanitizeParams($command, $params);
        if ($command === 'signConfig') {
            $params = $this->approveConfig($params);
        }
        $target = DeviceCommand::targetOf($command, $params);
        DeviceCommand::expireStale($this->id);

        // The device row is locked, so two requests cannot both find no active command.
        $issued = DB::transaction(function () use ($command, $params, $target, $user) {
            static::query()->whereKey($this->id)->lockForUpdate()->value('id');
            $active = $this->commands()->active()->get();
            if ($this->conflictsWith($active, $command, $target)) {
                return null;
            }

            return $this->commands()->create([
                'command' => $command,
                'status' => 'queued',
                'params' => $params ?: null,
                'target' => $target,
                'issued_by' => $user?->id ?? (auth()->user() instanceof User ? auth()->user()->id : null),
            ]);
        });
        if ($issued === null) {
            return null;
        }
        // Every command is in the audit log, the History tab of the device is read from it.
        Audit::command($issued, user: $user);

        // Instant delivery over WebSocket; the command stays queued for the HTTP report as a fallback.
        rescue(fn () => DeviceCommandIssued::dispatch($this, $command));
        DeviceCommand::announce($this->id, $target);

        return $issued;
    }

    /** Why the command cannot be sent to this device, or null when it can (duplicates aside). */
    public function commandRefusal(string $command, array $params = []): ?string
    {
        return match (true) {
            ! in_array($command, self::COMMANDS, true) => __('Unknown command'),
            $this->offline => __('The device is offline'),
            ! $this->signsRequests && ! in_array($command, self::LEGACY_COMMANDS, true) => __('The agent does not sign its communication'),
            DeviceCommand::sanitizeParams($command, $params) === null => __('Invalid parameters'),
            $command === 'installUpdate' && ! $this->commandTracking => __('The agent is too old for this command'),
            $command === 'wake' && version_compare((string) $this->agent_version, self::WAKE_VERSION, '<') => __('The agent is too old for this command'),
            $command === 'pingNow' && version_compare((string) $this->agent_version, self::PING_NOW_VERSION, '<') => __('Needs agent :version or newer', ['version' => self::PING_NOW_VERSION]),
            $command === 'scanNetwork' && version_compare((string) $this->agent_version, self::NETWORK_DISCOVERY_VERSION, '<') => __('Needs agent :version or newer', ['version' => self::NETWORK_DISCOVERY_VERSION]),
            // As of its last report: a change in config.json shows with the next one.
            $command === 'scanNetwork' && $this->networkDiscovery !== 'scan' => __('network_discovery is ":level" in its config.json (as of its last report :time), scans need "scan"', [
                'level' => $this->networkDiscovery ?? 'neighbours', 'time' => $this->updated_at?->diffForHumans() ?? '-',
            ]),
            $command === 'scanNetwork' && ! NetworkNeighbour::enabled() => __('Network discovery is turned off in the portal'),
            $command === 'scanPorts' && version_compare((string) $this->agent_version, self::PORT_SCAN_VERSION, '<') => __('Needs agent :version or newer', ['version' => self::PORT_SCAN_VERSION]),
            $command === 'signConfig' && version_compare((string) $this->agent_version, self::CONFIG_APPROVAL_VERSION, '<') => __('Needs agent :version or newer', ['version' => self::CONFIG_APPROVAL_VERSION]),
            // The hash the agent reported: the approval is for the settings the portal showed, not for ones changed since.
            $command === 'signConfig' && $this->configHash === null => __('The agent has not reported its settings yet'),
            $command === 'signConfig' && $this->configHash !== ($params['hash'] ?? null) => __('The settings changed since they were reported, approve the current ones'),
            $command === 'pullContainerImage' && version_compare((string) $this->agent_version, self::DOCKER_ACTIONS_VERSION, '<') => __('Needs agent :version or newer', ['version' => self::DOCKER_ACTIONS_VERSION]),
            // As of its last report: a change in config.json needs the approval first.
            $command === 'pullContainerImage' && ! $this->dockerActionsOn => __('Docker actions are off on this device (docker_actions in its approved config, as of its last report :time)', [
                'time' => $this->updated_at?->diffForHumans() ?? '-',
            ]),
            $command === 'pullContainerImage' && ! collect($this->containerUpdates())->contains('Image', $params['image'] ?? null) => __('No newer image is reported for this container'),
            $command === 'pullContainerImage' && collect($this->containerUpdates())->where('Image', $params['image'] ?? null)->every(fn ($container) => $this->isContainerSensitive((string) (((array) $container)['Name'] ?? ''))) => __('The container is marked as sensitive, it is not updated'),
            $command === 'recreateContainer' && $this->isContainerSensitive((string) ($params['container'] ?? '')) => __('The container is marked as sensitive, it is not updated'),
            $command === 'recreateContainer' && version_compare((string) $this->agent_version, self::RECREATE_VERSION, '<') => __('Needs agent :version or newer', ['version' => self::RECREATE_VERSION]),
            $command === 'recreateContainer' && ! $this->dockerActionsOn => __('Docker actions are off on this device (docker_actions in its approved config, as of its last report :time)', [
                'time' => $this->updated_at?->diffForHumans() ?? '-',
            ]),
            $command === 'recreateContainer' && $this->pullCommandOf((string) ($params['image'] ?? ''), (string) ($params['container'] ?? ''))?->status !== 'succeeded' => __('Pull the newer image first'),
            $command === 'recreateContainer' && ! collect($this->docker['containers'] ?? [])->contains(fn ($container) => ($container['Name'] ?? null) === ($params['container'] ?? null) && ($container['Image'] ?? null) === ($params['image'] ?? null)) => __('No such container runs this image on the device'),
            // As of its last report: a change in config.json shows with the next one.
            $command === 'scanPorts' && $this->portScan !== 'on' => __('port_scan is ":level" in its config.json (as of its last report :time), port scans need "on"', [
                'level' => $this->portScan ?? 'off', 'time' => $this->updated_at?->diffForHumans() ?? '-',
            ]),
            $command === 'scanPorts' && ! PortScanResult::enabled() => __('Port scanning is turned off in the portal'),
            $command === 'checkUpdates' && version_compare((string) $this->agent_version, self::CHECK_UPDATES_VERSION, '<') => __('Needs agent :version or newer', ['version' => self::CHECK_UPDATES_VERSION]),
            $command === 'sync' && version_compare((string) $this->agent_version, self::SYNC_VERSION, '<') => __('Needs agent :version or newer', ['version' => self::SYNC_VERSION]),
            $command === 'installUpdate' && ($params['kind'] ?? null) === 'pwsh' && version_compare((string) $this->agent_version, self::PWSH_UPDATE_VERSION, '<') => __('The agent is too old for this command'),
            $command === 'installUpdate' && ($params['kind'] ?? null) === 'chrome' && version_compare((string) $this->agent_version, self::CHROME_UPDATE_VERSION, '<') => __('Needs agent :version or newer', ['version' => self::CHROME_UPDATE_VERSION]),
            $command === 'installUpdate' && in_array($params['kind'] ?? null, ['npm', 'pipglobal', 'node', 'python'], true) && version_compare((string) $this->agent_version, self::RUNTIME_UPDATE_VERSION, '<') => __('Needs agent :version or newer', ['version' => self::RUNTIME_UPDATE_VERSION]),
            $command === 'installUpdate' && in_array($params['kind'] ?? null, ['pip', 'pipx'], true) && version_compare((string) $this->agent_version, self::PYTHON_UPDATE_VERSION, '<') => __('Needs agent :version or newer', ['version' => self::PYTHON_UPDATE_VERSION]),
            default => null,
        };
    }

    /** Whether an active command makes the new one a duplicate. */
    private function conflictsWith(Collection $active, string $command, ?string $target): bool
    {
        foreach ($active as $other) {
            if ($other->command === $command && $other->target === $target) {
                return true;
            }
            // All updates are being installed already, including this one.
            if ($command === 'installUpdate' && $other->command === 'doUpdates') {
                return true;
            }
            foreach (DeviceCommand::EXCLUSIVE as $group) {
                if (in_array($command, $group, true) && in_array($other->command, $group, true)) {
                    return true;
                }
            }
        }

        return false;
    }

    /** Agents 1.8.0+ report progress and results; older ones only take their commands. */
    public function getCommandTrackingAttribute(): bool
    {
        return $this->agent_version !== null && version_compare($this->agent_version, self::TRACKING_VERSION, '>=');
    }

    /** server, laptop or desktop, as detected by the agent. */
    public function getTypeAttribute(): string
    {
        if ($this->isPingOnly) {
            return 'ping';
        }
        $type = $this->data->machine->Type ?? null;

        return is_string($type) && array_key_exists($type, self::TYPE_ICONS) ? $type : 'desktop';
    }

    /** windows or linux; older agents do not report it, guess from the OS name. */
    public function getPlatformAttribute(): string
    {
        $platform = $this->data->machine->Platform ?? null;
        if (in_array($platform, ['windows', 'linux'], true)) {
            return $platform;
        }

        return preg_match('/linux|ubuntu|debian/i', (string) $this->os) ? 'linux' : 'windows';
    }

    /**
     * Brand icon of the operating system for the device page (Windows, macOS, a Linux distribution, Linux),
     * guessed from the OS name; null for a device that only answers ping (no OS to show).
     */
    public function getPlatformIconAttribute(): ?string
    {
        if ($this->type === 'ping') {
            return null;
        }

        $os = (string) $this->os;

        return match (true) {
            (bool) preg_match('/mac\s?os|darwin|os\s?x/i', $os) => 'fab fa-apple',
            (bool) preg_match('/ubuntu/i', $os) => 'fab fa-ubuntu',
            (bool) preg_match('/debian|raspbian|raspberry/i', $os) => 'fab fa-debian',
            (bool) preg_match('/fedora/i', $os) => 'fab fa-fedora',
            (bool) preg_match('/red\s?hat|rhel|centos|rocky|alma/i', $os) => 'fab fa-redhat',
            (bool) preg_match('/suse/i', $os) => 'fab fa-suse',
            $this->platform === 'linux' => 'fab fa-linux',
            default => 'fab fa-windows',
        };
    }

    public function getTypeIconAttribute(): string
    {
        return self::TYPE_ICONS[$this->type];
    }

    /** Version reported by the agent; null for agents older than version reporting. */
    public function getAgentVersionAttribute(): ?string
    {
        return $this->data->machine->AgentVersion ?? null;
    }

    /** The agent takes the same script run again as its next attempt (agents 1.44.0+); older ones get a new run. */
    public function getRerunsScriptRunsAttribute(): bool
    {
        return $this->agent_version !== null && version_compare($this->agent_version, self::SCRIPT_ATTEMPT_VERSION, '>=');
    }

    public function getAgentOutdatedAttribute(): bool
    {
        $latest = AgentScript::version();

        return $latest !== null && ($this->agent_version === null || version_compare($this->agent_version, $latest, '<'));
    }

    /** Old agents cannot update themselves, they have to be reinstalled. */
    public function getAgentUpdatableAttribute(): bool
    {
        return $this->agent_version !== null;
    }

    /** Whether the agent allows remediation scripts (config.json on the device, agents 1.7.0+). */
    public function getScriptsEnabledAttribute(): bool
    {
        return ($this->data->machine->ScriptsEnabled ?? false) === true;
    }

    /**
     * What the agent may do to find devices in its networks (config.json on the device, agents
     * 1.16.0+): off, neighbours (reports its ARP table) or scan (also scans on request); null for
     * older agents.
     */
    public function getNetworkDiscoveryAttribute(): ?string
    {
        $level = $this->isPingOnly ? null : ($this->data->machine->NetworkDiscovery ?? null);

        return in_array($level, NetworkNeighbour::LEVELS, true) ? $level : null;
    }

    /**
     * Whether the agent sends the records of its security logs (security_logs in its config.json,
     * agents 1.17.0+); false for older agents.
     */
    public function getSecurityLogsAttribute(): bool
    {
        return ($this->data->machine->Features->security_logs ?? null) === 'on';
    }

    /**
     * Whether the agent looks for portable programs (file_scan in its config.json, agents 1.34.0+, Windows only).
     */
    public function getFileScanAttribute(): bool
    {
        return ($this->data->machine->Features->file_scan ?? null) === 'on';
    }

    /**
     * Whether the agent scans the open ports of an address in its network on request (port_scan in
     * its config.json, agents 1.18.0+): off (default) or on; null for older agents and ping-only devices.
     */
    public function getPortScanAttribute(): ?string
    {
        $level = $this->isPingOnly ? null : ($this->data->machine->PortScan ?? null);

        return in_array($level, ['off', 'on'], true) ? $level : null;
    }

    /**
     * What the agent is set to do, for the Agent tab (read only: the settings are changed on the
     * device). Each: key, label, description, setting (the config.json key, or null), on, detail
     * (what the state means, or why it is off) and needs (the agent version that adds it, when
     * this agent is older).
     *
     * @return list<array{key: string, label: string, description: string, setting: ?string, on: bool, detail: ?string, needs: ?string}>
     */
    public function getFeaturesAttribute(): array
    {
        $version = $this->agent_version ?? '0';
        $has = fn (string $needed) => version_compare($version, $needed, '>=');
        $feature = fn (string $key, string $label, string $description, ?string $setting, bool $on, ?string $detail = null, ?string $needs = null) => [
            'key' => $key, 'label' => $label, 'description' => $description, 'setting' => $setting, 'on' => $on && $needs === null, 'detail' => $needs !== null ? __('needs agent :version', ['version' => $needs]) : $detail, 'needs' => $needs,
        ];
        $discovery = $this->networkDiscovery;
        $disk = $this->diskHealth;
        $targets = $this->isPingOnly || ! $has(self::PING_VERSION) ? 0 : count(self::pingTargetsFor($this));

        return [
            $feature('scripts', __('Remediation scripts'), __('Runs the scripts of the Scripts page as root.'), 'scripts_enabled', $this->scriptsEnabled),
            $feature('network_discovery', __('Network discovery'), __('Reports devices it sees in its networks and scans them on request.'), 'network_discovery', $discovery !== null && $discovery !== 'off',
                $discovery === 'scan' ? __('ARP table and scans') : ($discovery === 'neighbours' ? __('ARP table') : null), $has(self::NETWORK_DISCOVERY_VERSION) ? null : self::NETWORK_DISCOVERY_VERSION),
            $feature('port_scan', __('Port scanning'), __('Scans the open ports of an address in its network on request and reports what answers.'), 'port_scan', $this->portScan === 'on',
                $this->portScan === 'on' ? __('on request') : ($has(self::PORT_SCAN_VERSION) ? __('off') : null), $has(self::PORT_SCAN_VERSION) ? null : self::PORT_SCAN_VERSION),
            $feature('security_inventory', __('Security inventory'), __('Software, programs, open ports and settings for the security checks, every hour.'), null, $this->securityInventory()->exists(),
                ($collected = $this->securityInventory()->value('collected_at')) ? __('last :time', ['time' => Carbon::parse($collected)->diffForHumans()]) : null, $has(self::SECURITY_VERSION) ? null : self::SECURITY_VERSION),
            $feature('security_logs', __('Security logs'), __('Sends sign-in and system log records, so the sign-in checks (password guessing, new administrators) work.'), 'security_logs', $this->securityLogs, null, $has(self::SECURITY_VERSION) ? null : self::SECURITY_VERSION),
            $feature('file_scan', __('File scan'), __('Looks for programs that are not installed (portable ones) on the drives and reports them with their versions in the software.'), 'file_scan', $this->fileScan,
                $this->fileScan ? null : __('off'), $has($this->platform === 'linux' ? self::FILE_SCAN_LINUX_VERSION : self::FILE_SCAN_VERSION) ? null : ($this->platform === 'linux' ? self::FILE_SCAN_LINUX_VERSION : self::FILE_SCAN_VERSION)),
            $feature('docker_actions', __('Docker actions'), __('Pulls a newer image of a container when the portal asks; the owner then recreates the container.'), 'docker_actions', $this->dockerActionsOn,
                $this->dockerActionsOn ? __('pull on request') : __('off'), $has(self::DOCKER_ACTIONS_VERSION) ? null : self::DOCKER_ACTIONS_VERSION),
            $feature('disk_health', __('Disk health'), __('S.M.A.R.T. values of the disks, every hour.'), null, $disk !== null && $this->virtualization === null,
                match (true) {
                    $this->virtualization !== null => __('not on virtual machines'),
                    $disk === null && $this->platform === 'linux' => __('needs smartmontools'),
                    default => null,
                }),
            $feature('wake', __('Wake-on-LAN relay'), __('Wakes other devices of its network (lan, wifi).'), null, $has(self::WAKE_VERSION), null, $has(self::WAKE_VERSION) ? null : self::WAKE_VERSION),
            $feature('ping', __('Pings ping-only devices'), __('Checks devices without the agent in its network every 30 s.'), null, $has(self::PING_VERSION),
                $has(self::PING_VERSION) ? trans_choice(':count device assigned|:count devices assigned', $targets) : null, $has(self::PING_VERSION) ? null : self::PING_VERSION),
        ];
    }

    /**
     * The networks the agent can scan (Scan in its menu): the IPv4 subnets of its connected wired,
     * Wi-Fi and bridge interfaces, /22 and smaller.
     *
     * @return list<string>
     */
    public function getScannableNetworksAttribute(): array
    {
        if ($this->isPingOnly) {
            return [];
        }
        $networks = [];
        foreach ($this->networks as $interface) {
            if (! $interface['Connected'] || ! in_array($interface['Type'], self::RELAY_INTERFACE_TYPES, true)) {
                continue;
            }
            foreach ($interface['Addresses'] as $address) {
                $cidr = NetworkMap::cidr($address['Address'], $address['PrefixLength']);
                if ($cidr !== null && $address['PrefixLength'] >= DeviceCommand::MIN_SCAN_PREFIX && $address['PrefixLength'] <= 30) {
                    $networks[] = $cidr;
                }
            }
        }

        return array_values(array_unique($networks));
    }

    /**
     * The MAC a neighbour currently has at an address (the most recently seen), with its vendor, so
     * a ping-only device added or edited by its IP can adopt the MAC that network discovery found
     * there. Null when no agent sees that address. @return array{mac: string, vendor: ?string}|null
     */
    public static function discoveredMacFor(?string $address): ?array
    {
        if (! $address || ! filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            return null;
        }
        $neighbour = NetworkNeighbour::query()->where('ip', $address)
            ->where('last_seen_at', '>=', now()->subHours(NetworkNeighbour::SHOWN_HOURS))
            ->orderByDesc('last_seen_at')->first();

        return $neighbour === null ? null : ['mac' => $neighbour->mac, 'vendor' => MacVendor::lookup($neighbour->mac)];
    }

    /**
     * Where network discovery sees the MAC of this ping-only device now, when that is another
     * address of its network (seen in the last day): ['ip', 'seen' => Carbon]. The portal does not
     * move the device by itself, a smart alert asks first (a stale ARP entry, a swap of addresses).
     */
    public function movedAddress(): ?array
    {
        if (! $this->isPingOnly || ! $this->ping_mac || ! $this->ping_address) {
            return null;
        }
        $neighbour = NetworkNeighbour::query()->where('mac', NetworkNeighbour::normalizeMac($this->ping_mac))->where('ip', '!=', $this->ping_address)
            ->where('last_seen_at', '>=', now()->subHours(NetworkNeighbour::SHOWN_HOURS))->orderByDesc('last_seen_at')->get()
            ->first(fn (NetworkNeighbour $neighbour) => NetworkMap::contains($neighbour->network, $this->ping_address));

        return $neighbour === null ? null : ['ip' => $neighbour->ip, 'seen' => $neighbour->last_seen_at];
    }

    /** The IPv4 address whose ports are scanned: a ping-only device's address, or its first LAN IPv4. */
    public function portScanAddress(): ?string
    {
        if ($this->isPingOnly) {
            return $this->ping_address ?: null;
        }
        foreach ($this->networks as $interface) {
            if (! $interface['Connected'] || ! in_array($interface['Type'], self::RELAY_INTERFACE_TYPES, true)) {
                continue;
            }
            foreach ($interface['Addresses'] as $address) {
                if (filter_var($address['Address'] ?? '', FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                    return $address['Address'];
                }
            }
        }

        return null;
    }

    /**
     * The port scan of this host: its address, the agent that can scan it (null: nothing can), a scan
     * running for the address and the last result. Null without an address. The scan runs on the
     * agent, not on this device.
     */
    public function portScanState(): ?array
    {
        $address = $this->portScanAddress();

        return $address === null ? null : [
            'address' => $address,
            'scanner' => $this->portScanner(),
            'command' => DeviceCommand::query()->where('command', 'scanPorts')->active()->where('target', 'ports:'.$address)->first(),
            'result' => PortScanResult::query()->where('ip', $address)->latest('scanned_at')->first(),
        ];
    }

    /**
     * An online agent that can scan this host's ports on request. Null when nothing can scan it
     * (the menu hides the action then).
     */
    public function portScanner(): ?Device
    {
        $address = $this->portScanAddress();

        return $address === null ? null : self::portScannerFor($address, $this->id);
    }

    /**
     * Any online agent that can scan the ports of an address: an agent (not ping-only) whose
     * network contains it, with port_scan on and the portal switch enabled, and not the host
     * itself (an agent cannot scan its own address). Null when nothing can scan it. $agents lets a
     * caller that checks many addresses (the Networks page) pass the candidates once.
     */
    public static function portScannerFor(string $address, ?int $excludeId = null, ?Collection $agents = null): ?Device
    {
        if (! PortScanResult::enabled() || ! filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            return null;
        }
        $agents ??= static::all()->reject(fn (Device $device) => $device->isPingOnly);
        foreach ($agents as $agent) {
            if ($agent->id !== $excludeId
                && $agent->commandRefusal('scanPorts', ['ip' => $address]) === null
                && collect($agent->scannableNetworks)->contains(fn ($cidr) => NetworkMap::contains($cidr, $address))) {
                return $agent;
            }
        }

        return null;
    }

    public function scriptRuns(): HasMany
    {
        return $this->hasMany(ScriptRun::class);
    }

    public function securityInventory(): HasOne
    {
        return $this->hasOne(SecurityInventory::class);
    }

    public function securityFindings(): HasMany
    {
        return $this->hasMany(SecurityFinding::class);
    }

    /**
     * The CVEs an update of a row would fix: the open findings of this device whose status is "update available", by the
     * name of the package they are of (the binary packages of the finding, lower case). Empty when no finding says so.
     *
     * @param  string  $name  the package of the row: the first word of an apt title, the Id of an application
     */
    public function cvesFixedByUpdate(string $name): ?string
    {
        $name = strtolower(trim($name));
        if ($name === '') {
            return null;
        }
        // A finding says "update available" when an offered update fixes some of it; the CVEs an update
        // fixes are in UpdateCves, of the packages in UpdatePackages (details of the scanner of the server 1.43+, older findings: the status).
        $this->fixableFindings ??= $this->securityFindings()->open()->get()
            ->filter(fn (SecurityFinding $finding) => ($finding->details['Status'] ?? null) === SecurityCves::STATUSES['update_available'] || filled($finding->details['UpdateCves'] ?? null))
            ->flatMap(fn (SecurityFinding $finding) => collect(explode(',', (string) (filled($finding->details['UpdateCves'] ?? null) ? ($finding->details['UpdatePackages'] ?? '') : ($finding->details['PackageNames'] ?? $finding->details['Name'] ?? ''))))
                ->map(fn ($package) => [strtolower(trim($package)), (string) ($finding->details['UpdateCves'] ?? $finding->details['Cves'] ?? '')]))
            ->filter(fn ($pair) => $pair[0] !== '')
            ->groupBy(0)
            ->map(fn ($pairs) => $pairs->pluck(1)->filter()->unique()->implode(', '));

        if ($this->fixableFindings->has($name)) {
            return $this->fixableFindings[$name] ?: '';
        }
        // A new kernel is a package of another name: the row of the meta package (linux-generic) fixes what the finding of
        // linux-modules-6.8.0-155-generic says.
        $offered = $this->platform === 'windows' ? null : (SecurityRules::offeredVersions($this->updates)[$name] ?? null);
        $kernel = $offered === null ? collect() : $this->fixableFindings->filter(fn ($cves, $package) => SecurityCves::kernelUpdatedBy((string) $package, $name, $offered));

        return $kernel->isNotEmpty() ? $kernel->filter()->unique()->implode(', ') : null;
    }

    /** CVEs associated by Windows Update with this specific update revision. */
    public function cvesFixedByWindowsUpdate(array $update): ?string
    {
        if ($this->platform !== 'windows' || empty($update['Id']) || ! is_array($update['CveIds'] ?? null)) {
            return null;
        }
        $ids = array_unique(array_filter($update['CveIds'], static fn ($id) => is_string($id) && preg_match('/^CVE-[0-9]{4}-[0-9]{4,}$/D', $id)));

        return $ids ? implode(', ', $ids) : null;
    }

    /** @var Collection<string, string>|null cvesFixedByUpdate(): the CVEs by package name, read once */
    private ?Collection $fixableFindings = null;

    /** Agents 1.7.0+ register a key and sign every request; older ones only get the agent update. */
    /** The agent re-reads the software of the open findings with its reports (agents 1.49.0+). */
    public function getWatchesSoftwareAttribute(): bool
    {
        return $this->agent_version !== null && version_compare($this->agent_version, self::WATCH_VERSION, '>=');
    }

    public function getSignsRequestsAttribute(): bool
    {
        return $this->public_key !== null;
    }

    public function getConnectedViaWebsocketAttribute(): bool
    {
        return $this->last_ws_at !== null && $this->last_ws_at->diffInSeconds() <= self::HEARTBEAT_TIMEOUT;
    }

    public function getConnectedViaApiAttribute(): bool
    {
        $last = $this->last_http_at ?? $this->updated_at;

        return $last !== null && $last->diffInSeconds() <= self::REPORT_TIMEOUT;
    }

    /** @var array<string, mixed>|null the lists of a report that was set and is not stored yet (null: nothing waits) */
    private ?array $pendingSections = null;

    /** @var array<string, mixed> the sections this instance has read (decoded; null: the device has none) */
    private array $sectionCache = [];

    /** The decoded report (data) of this instance: the accessors read it many times, it is decoded once per value. */
    private ?array $decodedData = null;

    /**
     * The report as a JSON string (or an array): devices.data keeps what is not a list, the lists of it (services, containers,
     * updates, disk health) are the inventory of the device and are stored with it (ReportInventoryService).
     */
    public function setDataAttribute($value): void
    {
        $report = is_string($value) ? json_decode($value, true) : (is_array($value) ? $value : null);
        if (! is_array($report)) {
            $this->attributes['data'] = null;
            $this->pendingSections = [];

            return;
        }
        [$core, $sections] = ReportInventoryService::split($report);
        $this->attributes['data'] = json_encode($core);
        $this->pendingSections = $sections;
    }

    public function getDataAttribute($value)
    {
        if ($this->decodedData === null || $this->decodedData[0] !== $value) {
            $core = json_decode((string) $value);
            $this->decodedData = [$value, is_object($core) ? new ReportData($core, $this) : []];
        }

        return $this->decodedData[1];
    }

    /** One list of the report (see ReportInventoryService::SECTIONS), decoded like json_decode; null when the device has none. */
    public function reportSection(string $name): mixed
    {
        if ($this->pendingSections !== null) {
            return isset($this->pendingSections[$name]) ? json_decode(json_encode($this->pendingSections[$name])) : null;
        }
        if (! array_key_exists($name, $this->sectionCache)) {
            $this->sectionCache[$name] = $this->exists ? ReportInventoryService::read($this, $name) : null;
        }

        return $this->sectionCache[$name];
    }

    /** The lists of the reports of many devices in one query (a list that needs them for each device would ask once per device). */
    public static function loadSections(iterable $devices, array $sections = ReportInventoryService::SECTIONS): void
    {
        $byId = [];
        foreach ($devices as $device) {
            if ($device->exists && $device->pendingSections === null) {
                $byId[$device->id] = $device;
            }
        }
        foreach (ReportInventoryService::readMany($byId, $sections) as $id => $values) {
            foreach ($values as $section => $value) {
                $byId[$id]->sectionCache[$section] = $value;
            }
        }
    }

    /** The lists that came with the report are stored once the device is (also for a save without events). */
    protected function finishSave(array $options)
    {
        parent::finishSave($options);
        if ($this->pendingSections !== null) {
            $pending = $this->pendingSections;
            $this->pendingSections = null;
            $this->sectionCache = [];
            ReportInventoryService::store($this, $pending);
        }
    }

    public function refresh()
    {
        $this->sectionCache = [];
        $this->decodedData = null;

        return parent::refresh();
    }

    public function getDrivesAttribute($value)
    {
        // A Proxmox host read over its API: the root file system and the storages of its node.
        if ($this->isPingOnly && \App\Services\ProxmoxService::enabled($this)) {
            return \App\Services\ProxmoxService::drives($this);
        }

        if ($this->data === []) {
            return [];
        }

        $drives = self::listOf(json_decode(json_encode($this->data->machine ?? []), true)['Drives'] ?? []);
        foreach ($drives as $key => $drive) {
            $drive = (array) $drive;
            if (($drive['Size'] ?? 0) <= 0) {
                continue;
            }

            $usedSpace = (int) $drive['Size'] - (int) ($drive['SizeRemaining'] ?? 0);
            $drives[$key]['PercentUsed'] = round($usedSpace / ((int) $drive['Size'] / 100));
        }

        return $drives;
    }

    public function setDrivesAttribute($value)
    {
        $this->attributes['drives'] = json_encode($value);
    }

    public function getDisplayNameAttribute()
    {
        $name = $this->friendly_name;
        if (empty($name)) {
            $name = $this->name;
        }

        // Enrolled devices have no name until their first report.
        return $name ?: __('Device #:id', ['id' => $this->id]);
    }

    /**
     * A ping-only device that also has the CPU and memory of a host from an integration (Proxmox): its page is laid out like the one of a host with an agent
     * (the charts of CPU and memory above the rest, no chart of the ping).
     */
    public function getHasHostMetricsAttribute(): bool
    {
        return $this->isPingOnly && (\App\Services\ProxmoxService::enabled($this) || $this->latestValue('cpu') !== null || $this->latestValue('memory.total') !== null);
    }

    /** Seconds since the boot: reported by the agent, or read from the API of a Proxmox node. Null when unknown. */
    public function getUptimeSecondsAttribute(): ?int
    {
        if (isset($this->data->machine->uptime) && is_numeric($this->data->machine->uptime)) {
            return (int) $this->data->machine->uptime;
        }

        return $this->isPingOnly && \App\Services\ProxmoxService::enabled($this) ? \App\Services\ProxmoxService::uptime($this) : null;
    }

    public function getNiceUptimeAttribute()
    {
        if (($seconds = $this->uptimeSeconds) !== null) {
            // The two largest units ("1 day 16 hours", "5 minutes 3 seconds"), the full one is the title.
            return CarbonInterval::seconds($seconds)->cascade()->forHumans(['parts' => 2]);
        }

        return false;
    }

    public function getOfflineAttribute()
    {
        if ($this->isPingOnly) {
            return $this->last_seen_at === null || $this->last_seen_at->diffInSeconds() > self::HEARTBEAT_TIMEOUT;
        }
        if ($this->last_seen_at !== null) {
            return $this->last_seen_at->diffInSeconds() > self::HEARTBEAT_TIMEOUT;
        }

        // Agents without heartbeat support only send the periodic report.
        return $this->updated_at->diffInSeconds() > 900;
    }

    public function getRestartPendingAttribute()
    {
        if (isset($this->liveState['restart_required'])) {
            return $this->liveState['restart_required'];
        }

        if (null !== ($this->data->machine->RestartRequired ?? null)) {
            if (filter_var($this->data->machine->RestartRequired, FILTER_VALIDATE_BOOLEAN) === true) {
                return true;
            }
        }

        return false;
    }

    public function getLastLogonUserAttribute()
    {
        if (isset($this->data->machine->last_logon_user)) {
            return $this->data->machine->last_logon_user;
        }

        return false;
    }

    public function getAppsPackagesUpdatesAttribute()
    {
        if (isset($this->data->packages_updates)) {
            return (array) self::stdToArray($this->data->packages_updates);
        }

        return [];
    }

    /**
     * Virtual machine or container the device runs in, null on physical hardware (or agents
     * before 1.5.0): ['type' => 'vm'|'container', 'name' => 'kvm', 'label' => 'KVM'].
     */
    public function getVirtualizationAttribute(): ?array
    {
        $virtualization = $this->data->machine->Virtualization ?? null;
        $type = $virtualization->Type ?? null;
        $name = (string) ($virtualization->Name ?? '');
        if (! in_array($type, ['vm', 'container'], true)) {
            return null;
        }

        return ['type' => $type, 'name' => $name, 'label' => self::VIRTUALIZATION_NAMES[$name] ?? ($name !== '' ? $name : __('unknown'))];
    }

    /** Disk health is not shown for virtual machines and containers (virtual disks have no S.M.A.R.T.). */
    public function getShowDiskHealthAttribute(): bool
    {
        return $this->diskHealth !== null && $this->virtualization === null;
    }

    /** Battery level in percent, null without a battery (live state first, then the report). */
    public function getBatteryLevelAttribute(): ?int
    {
        $battery = $this->liveState['power']['battery'] ?? ($this->data->machine->Battery ?? null);

        return is_numeric($battery) ? (int) $battery : null;
    }

    /** Whether the device runs on mains power (charging or full); null when unknown (older agents). */
    public function getPluggedInAttribute(): ?bool
    {
        if (isset($this->liveState['power'])) {
            return $this->liveState['power']['plugged'];
        }
        $plugged = $this->data->machine->PluggedIn ?? null;

        return $plugged === null ? null : filter_var($plugged, FILTER_VALIDATE_BOOLEAN);
    }

    /** Outdated PowerShell Gallery modules per edition (Windows PowerShell, PowerShell 7). */
    public function getModuleUpdatesAttribute(): array
    {
        $modules = [];
        foreach (self::listOf(json_decode(json_encode($this->data->module_updates ?? []), true)) as $row) {
            // Agents up to 1.7.2 on Windows PowerShell 5.1 sent all modules of an edition as one row
            // with lists (Name: [..], Version: [..], ...): split it into one row per module.
            $count = is_array($row['Name'] ?? null) ? count($row['Name']) : 1;
            for ($i = 0; $i < $count; $i++) {
                $module = [];
                foreach (['Name', 'Version', 'Available', 'Edition', 'User', 'Error'] as $field) {
                    $value = $row[$field] ?? null;
                    if (is_array($value)) {
                        // User and Error skip null values in such a list, they only line up when complete.
                        $value = array_is_list($value) && count($value) === $count ? ($value[$i] ?? null) : null;
                    }
                    $module[$field] = is_scalar($value) ? (string) $value : null;
                }
                if (filled($module['Name'])) {
                    $modules[] = $module;
                }
            }
        }

        return $modules;
    }

    /**
     * OS updates, installable ones first. Status (Linux agents 1.6+): installable, phased (apt
     * defers it, rolled out gradually) or held (apt will not install it now); missing means installable.
     * restart: installed on Windows, the restart finishes it.
     */
    public function getUpdatesAttribute()
    {
        // A Proxmox host read over its API: the packages of its node, listed like the apt of a host with an agent (no button: there is no agent to run it).
        if ($this->isPingOnly && \App\Services\ProxmoxService::enabled($this)) {
            return \App\Services\ProxmoxService::updates($this);
        }

        if (! isset($this->data->os_updates)) {
            return [];
        }

        $order = ['installable' => 0, 'restart' => 1, 'phased' => 2, 'held' => 3];
        // Windows lists an installed update until the restart finishes it (RebootRequired).
        $restartPending = $this->platform === 'windows' && $this->restartPending;
        $updates = array_map(function ($update) use ($restartPending) {
            $update = (array) $update;
            $update['Status'] = match (true) {
                in_array($update['Status'] ?? null, ['phased', 'held'], true) => $update['Status'],
                $restartPending && filter_var($update['RebootRequired'] ?? false, FILTER_VALIDATE_BOOLEAN) => 'restart',
                default => 'installable',
            };

            return $update;
        }, (array) self::stdToArray($this->data->os_updates));
        usort($updates, fn ($a, $b) => $order[$a['Status']] <=> $order[$b['Status']]);

        return $updates;
    }

    /** OS updates Install updates can install now (without phased and held back ones). */
    public function getInstallableUpdatesAttribute(): array
    {
        return array_values(array_filter($this->updates, fn ($update) => $update['Status'] === 'installable'));
    }

    /**
     * The installUpdate parameters for one row of the update lists ('os', 'app' or 'module'), or
     * null when that update cannot be installed on its own (older agents, phased or held back
     * packages, modules in a Windows user profile).
     */
    public function updateTarget(string $section, array $row): ?array
    {
        if (! $this->commandTracking) {
            return null;
        }

        $params = match ($section) {
            'os' => $this->platform === 'linux'
                ? (($row['Status'] ?? 'installable') === 'installable' ? ['kind' => 'apt', 'id' => strtok((string) ($row['Title'] ?? ''), ' ') ?: '', 'title' => $row['Title'] ?? null] : null)
                : (! empty($row['Id']) ? ['kind' => 'windows', 'id' => (string) $row['Id'], 'title' => $row['Title'] ?? null] : null),
            'app' => match (true) {
                str_starts_with((string) ($row['Source'] ?? ''), 'flatpak') => ['kind' => 'flatpak', 'id' => (string) ($row['Id'] ?? ''), 'user' => preg_match('/^flatpak \((.+)\)$/', $row['Source'], $m) ? $m[1] : null],
                ($row['Source'] ?? null) === 'snap' => ['kind' => 'snap', 'id' => (string) ($row['Id'] ?? '')],
                // Installed from the GitHub release, the agent installs the newer one from there.
                ($row['Source'] ?? null) === 'github.com/PowerShell' => version_compare((string) $this->agent_version, self::PWSH_UPDATE_VERSION, '<') ? null : ['kind' => 'pwsh', 'id' => (string) ($row['Avaliable'] ?? ''), 'title' => 'PowerShell '.($row['Avaliable'] ?? '')],
                // Google Chrome of all users, the agent installs the newer one from Google's MSI (where winget does not).
                ($row['Source'] ?? null) === 'google.com/chrome' => version_compare((string) $this->agent_version, self::CHROME_UPDATE_VERSION, '<') ? null : ['kind' => 'chrome', 'id' => (string) ($row['Avaliable'] ?? ''), 'title' => 'Google Chrome '.($row['Avaliable'] ?? '')],
                // Agents 1.43.0+: a global npm module, a module of the Python of the machine, and a Node.js / Python installed directly: Windows
                // installs them from nodejs.org / python.org (all users), on Linux they are only reported (a tarball or a build is the owner's).
                ($row['Source'] ?? null) === 'npm' => version_compare((string) $this->agent_version, self::RUNTIME_UPDATE_VERSION, '<') ? null : ['kind' => 'npm', 'id' => (string) ($row['Id'] ?? '')],
                ($row['Source'] ?? null) === 'pip-global' => version_compare((string) $this->agent_version, self::RUNTIME_UPDATE_VERSION, '<') ? null : ['kind' => 'pipglobal', 'id' => (string) ($row['Id'] ?? '')],
                ($row['Source'] ?? null) === 'nodejs.org' => $this->platform === 'windows' && version_compare((string) $this->agent_version, self::RUNTIME_UPDATE_VERSION, '>=') ? ['kind' => 'node', 'id' => (string) ($row['Avaliable'] ?? ''), 'title' => 'Node.js '.($row['Avaliable'] ?? '')] : null,
                ($row['Source'] ?? null) === 'python.org' => $this->platform === 'windows' && version_compare((string) $this->agent_version, self::RUNTIME_UPDATE_VERSION, '>=') ? ['kind' => 'python', 'id' => (string) ($row['Avaliable'] ?? ''), 'title' => 'Python '.($row['Avaliable'] ?? '')] : null,
                // Python: a pipx app or a user's pip --user package ("pipx"/"pip", with " (user)").
                str_starts_with((string) ($row['Source'] ?? ''), 'pipx') => version_compare((string) $this->agent_version, self::PYTHON_UPDATE_VERSION, '<') ? null : ['kind' => 'pipx', 'id' => (string) ($row['Id'] ?? ''), 'user' => preg_match('/\((.+)\)$/', (string) $row['Source'], $m) ? $m[1] : null],
                str_starts_with((string) ($row['Source'] ?? ''), 'pip') => version_compare((string) $this->agent_version, self::PYTHON_UPDATE_VERSION, '<') ? null : ['kind' => 'pip', 'id' => (string) ($row['Id'] ?? ''), 'user' => preg_match('/\((.+)\)$/', (string) $row['Source'], $m) ? $m[1] : null],
                // Scope user: installed only for the logged-on user (agents 1.14.0+ update it in their session).
                $this->platform === 'windows' => ['kind' => 'winget', 'id' => (string) ($row['Id'] ?? ''), 'source' => in_array($row['Source'] ?? null, ['winget', 'msstore'], true) ? $row['Source'] : null, 'scope' => ($row['Scope'] ?? null) === 'user' ? 'user' : null],
                default => null,
            },
            'module' => $this->platform === 'windows' && ! empty($row['User'])
                ? null
                : ['kind' => 'module', 'id' => (string) ($row['Name'] ?? ''), 'edition' => $row['Edition'] ?? null, 'version' => $row['Available'] ?? null, 'user' => $row['User'] ?: null],
            default => null,
        };
        if ($params === null) {
            return null;
        }
        $params = array_filter($params, fn ($value) => $value !== null);
        $params['title'] ??= $params['id'];

        return DeviceCommand::sanitizeParams('installUpdate', $params);
    }

    /** Sections of the application updates (the provider that updates them), in the order they are shown. */
    public const UPDATE_SECTIONS = ['python' => 'Python', 'node' => 'Node.js', 'powershell' => 'PowerShell', 'chrome' => 'Google Chrome', 'flatpak' => 'Flatpak', 'snap' => 'Snap', 'winget' => 'Winget', 'other' => 'Other'];

    /**
     * What updates a row of the update lists ('os', 'app' or 'module'): apt, windows, pip, pipx,
     * powershell, chrome, flatpak, snap, winget, npm, nodert (Node.js itself), pipglobal, pythonrt (Python itself) or other. The agent names these in "group:<key>" while it
     * installs a whole group at once (doUpdates).
     */
    public function updateGroupKey(string $section, array $row): string
    {
        if ($section === 'os') {
            return $this->platform === 'linux' ? 'apt' : 'windows';
        }
        if ($section === 'module') {
            return 'powershell';
        }
        $source = (string) ($row['Source'] ?? '');

        return match (true) {
            str_starts_with($source, 'flatpak') => 'flatpak',
            $source === 'snap' => 'snap',
            $source === 'npm' => 'npm',
            $source === 'nodejs.org' => 'nodert',
            $source === 'pip-global' => 'pipglobal',
            $source === 'python.org' => 'pythonrt',
            str_starts_with($source, 'pipx') => 'pipx',
            str_starts_with($source, 'pip') => 'pip',
            $source === 'github.com/PowerShell' => 'powershell',
            $source === 'google.com/chrome' => 'chrome',
            $this->platform === 'windows' => 'winget',
            default => 'other',
        };
    }

    /**
     * The containers whose image has a newer build in the registry (agents 1.46.0+, the ImageUpdate of the Docker inventory). They are listed as
     * the section Docker of the updates; they are not installed from here: the owner pulls the image and recreates the container.
     *
     * @return array<int, array>
     */
    public function containerUpdates(): array
    {
        return collect($this->docker['containers'] ?? [])->where('ImageUpdate', true)->values()->all();
    }

    /**
     * The containers whose newer image the portal can pull now: docker_actions on (see containerUpdates). They are updates like
     * the others. A sensitive container is not among them.
     */
    public function pullableContainerUpdates(): array
    {
        if (! $this->dockerActionsOn) {
            return [];
        }

        return array_values(array_filter($this->containerUpdates(), fn ($container) => ! $this->isContainerSensitive((string) (((array) $container)['Name'] ?? ''))));
    }

    /** Marked sensitive by a user: the portal never updates it (a setting docker.sensitive.<name>, it stays over a recreation). */
    public function isContainerSensitive(string $container): bool
    {
        return $this->settings->contains('index', self::SENSITIVE_CONTAINER.$container);
    }

    public function setContainerSensitive(string $container, bool $sensitive): void
    {
        if ($sensitive) {
            $this->settings()->updateOrCreate(['index' => self::SENSITIVE_CONTAINER.$container], ['value' => '1', 'type' => SettingDataType::STRING]);
        } else {
            $this->settings()->where('index', self::SENSITIVE_CONTAINER.$container)->delete();
        }
        $this->unsetRelation('settings');
    }

    /** The last recreateContainer of a container of this device (its status in the Docker list), or null. */
    public function recreateCommandOf(string $container): ?DeviceCommand
    {
        return $this->commands()->where('command', 'recreateContainer')->where('params->container', $container)->latest('id')->first();
    }

    /**
     * The last pullContainerImage of an image of this device (its status in the Docker list), or null. With the container: a pull that
     * the container was recreated on afterwards (a recreation that succeeded) is used up, so it is not there: a newer image of the same
     * tag needs a new pull, the old one must not make Install recreate the container on the image it runs already.
     */
    public function pullCommandOf(string $image, ?string $container = null): ?DeviceCommand
    {
        $pull = $this->commands()->where('command', 'pullContainerImage')->where('params->image', $image)->latest('id')->first();
        if ($pull && $container !== null && $pull->status === 'succeeded'
            && $this->commands()->where('command', 'recreateContainer')->where('status', 'succeeded')->where('params->container', $container)->where('params->image', $image)->where('id', '>', $pull->id)->exists()) {
            return null;
        }

        return $pull;
    }

    /**
     * Installs the updates of one section of the Updates tab, one installUpdate (or pull) each: 'os' (the OS
     * rows), 'docker' (the pullable images), or an application group of appUpdateGroups() (its PowerShell modules
     * with 'powershell'). Queued like the rows themselves. Returns the reason nothing started, or null.
     */
    public function installSection(string $section, ?string $group = null, ?User $user = null): ?string
    {
        $calls = match (true) {
            $section === 'os' => collect($this->updates)->map(fn ($row) => ['installUpdate', $this->updateTarget('os', (array) $row)]),
            $section === 'docker' => collect($this->pullableContainerUpdates())->map(fn ($row) => $this->containerInstallCall((array) $row)),
            default => collect($this->appUpdateGroups()[$group] ?? [])->map(fn ($row) => ['installUpdate', $this->updateTarget('app', (array) $row)])
                ->when($group === 'powershell', fn ($calls) => $calls->merge(collect($this->moduleUpdates)->map(fn ($row) => ['installUpdate', $this->updateTarget('module', (array) $row)]))),
        };

        $sent = 0;
        $refusal = null;
        foreach ($calls->filter(fn ($call) => $call[1] !== null && $call[1] !== ['image' => ''])->values() as [$command, $params]) {
            if ($this->issueCommand($command, $params, $user)) {
                $sent++;
            } else {
                $refusal ??= $this->commandRefusal($command, $params) ?? __('Already on its way.');
            }
        }

        return $sent === 0 ? $refusal : null;
    }

    /**
     * "Install all": the agent's updates (doUpdates, when there are any) and one pull per pullable container image.
     * Returns the reason it did not start, or null.
     */
    public function installAll(?User $user = null): ?string
    {
        $refusal = null;
        if (count($this->installableUpdates) + count($this->apps_packages_updates) + count($this->moduleUpdates) > 0
            && ! $this->issueCommand('doUpdates', [], $user)) {
            $refusal = $this->commandRefusal('doUpdates') ?? __('Already on its way.');
        }
        foreach ($this->pullableContainerUpdates() as $container) {
            [$command, $params] = $this->containerInstallCall((array) $container);
            if ($params !== ['image' => ''] && ! $this->issueCommand($command, $params, $user)) {
                $refusal ??= $this->commandRefusal($command, $params) ?? __('Already on its way.');
            }
        }

        return $refusal;
    }

    /**
     * What installing the update of a container is, in two steps: the pull (pullContainerImage) and the recreation (recreateContainer).
     * The image of the last pull is on the device already (pulled, recreation pending or failed): only the recreation is left.
     *
     * @return array{0: string, 1: array<string, string>}
     */
    public function containerInstallCall(array $container): array
    {
        $image = (string) ($container['Image'] ?? '');
        if ($image !== '' && $this->pullCommandOf($image, (string) ($container['Name'] ?? ''))?->status === 'succeeded') {
            return ['recreateContainer', ['container' => (string) ($container['Name'] ?? ''), 'image' => $image]];
        }

        return ['pullContainerImage', ['image' => $image]];
    }

    /** Installs the update of one container: the pull, or only the recreation when the image is pulled already. Returns the reason it did not start, or null. */
    public function installContainer(string $container, string $image, ?User $user = null): ?string
    {
        [$command, $params] = $this->containerInstallCall(['Name' => $container, 'Image' => $image]);

        return $this->issueCommand($command, $params, $user) ? null : ($this->commandRefusal($command, $params) ?? __('Already on its way.'));
    }

    /**
     * Recreations that are due: a container whose image is pulled (the pull succeeded, the container was not recreated on it) and
     * which has no recreation on its way or failed since the pull. The chain after the pull (recreateAfterPull) can miss one (the
     * command was refused while another of the container was active, the server was restarted between the two); the next report of the
     * device sends it, so "Pulled, recreate pending" does not stay. A failed recreation is not repeated: its reason is shown, Install tries again.
     */
    public function recreatePending(?User $user = null): void
    {
        if (! $this->dockerActionsOn) {
            return;
        }
        foreach ($this->containerUpdates() as $container) {
            $name = (string) ($container['Name'] ?? '');
            $image = (string) ($container['Image'] ?? '');
            $pull = $name !== '' && $image !== '' ? $this->pullCommandOf($image, $name) : null;
            if ($pull?->status !== 'succeeded' || $this->isContainerSensitive($name)) {
                continue;
            }
            $last = $this->recreateCommandOf($name);
            if ($last === null || $last->id < $pull->id) {
                $this->issueCommand('recreateContainer', ['container' => $name, 'image' => $image], $user);
            }
        }
    }

    /**
     * The second step after a pull that succeeded: every container of the device that runs the pulled image is recreated on it
     * (one recreateContainer each, the agent runs them one at a time). Called when the agent reports the pull.
     */
    public function recreateAfterPull(string $image): void
    {
        foreach (collect($this->docker['containers'] ?? [])->where('Image', $image) as $container) {
            $name = (string) ($container['Name'] ?? '');
            if ($name !== '' && ! $this->isContainerSensitive($name)) {
                $this->issueCommand('recreateContainer', ['container' => $name, 'image' => $image]);
            }
        }
    }

    /**
     * The state of config.json as the agent reported it (agents 1.47.0+): legacy (never approved), signed (approved, unchanged)
     * or unsigned (changed since its approval). Null for agents that do not report it.
     */
    public function getConfigStateAttribute(): ?string
    {
        $state = $this->data->machine->Features->config_state ?? null;

        return in_array($state, ['legacy', 'signed', 'unsigned'], true) ? $state : null;
    }

    /** The SHA-256 of the settings the agent reported: the approval (signConfig) names it. */
    public function getConfigHashAttribute(): ?string
    {
        $hash = $this->data->machine->Features->config_hash ?? null;

        return is_string($hash) && preg_match('/^[0-9a-f]{64}$/', $hash) ? $hash : null;
    }

    /**
     * Whether the portal may pull the images of this device: docker_actions "on" in a config that is trusted (legacy or signed).
     * Off as of the last report otherwise.
     */
    public function getDockerActionsOnAttribute(): bool
    {
        return ($this->data->machine->Features->docker_actions ?? null) === 'on' && in_array($this->configState, ['legacy', 'signed'], true);
    }

    /**
     * The server's approval of the settings the agent reported (signConfig): the device, the hash, the time and a nonce, signed with
     * the server key the agent pins. The agent refuses it when the settings changed since the hash, or when it is older than a day.
     *
     * @param  array{hash: string}  $params
     * @return array<string, mixed>
     */
    private function approveConfig(array $params): array
    {
        $issued = now()->timestamp;
        $nonce = bin2hex(random_bytes(8));
        $message = $this->id."\n".$params['hash']."\n".$issued."\n".$nonce;

        return $params + ['issued_at' => $issued, 'nonce' => $nonce, 'signature' => \App\Support\Signing::sign('MDM1-CONFIG', $message)];
    }

    /**
     * The application updates split into sections by provider (UPDATE_SECTIONS), each with its rows
     * under their index in apps_packages_updates (installUpdate finds the row by it). PowerShell
     * is there for the modules too, with no rows of its own when only modules are outdated.
     *
     * @return array<string, array<int, array>>
     */
    public function appUpdateGroups(): array
    {
        $groups = array_fill_keys(array_keys(self::UPDATE_SECTIONS), []);
        foreach ($this->apps_packages_updates as $index => $row) {
            $row = (array) $row;
            $key = $this->updateGroupKey('app', $row);
            $section = match (true) {
                in_array($key, ['pip', 'pipx', 'pipglobal', 'pythonrt'], true) => 'python',
                in_array($key, ['npm', 'nodert'], true) => 'node',
                isset(self::UPDATE_SECTIONS[$key]) => $key,
                default => 'other',
            };
            $groups[$section][$index] = $row;
        }
        $keepPowerShell = $this->module_updates !== [];

        return array_filter($groups, fn (array $rows, string $section) => $rows !== [] || ($section === 'powershell' && $keepPowerShell), ARRAY_FILTER_USE_BOTH);
    }

    /**
     * Where a row stands while "Install all" (doUpdates) runs: running (the agent installs it now),
     * done or queued. Old agents do not report the rows: everything stays queued.
     */
    public static function updateRowState(DeviceCommand $bulk, string $groupKey, ?array $target): string
    {
        $own = $target ? DeviceCommand::targetOf('installUpdate', $target) : null;
        $group = 'group:'.$groupKey;
        if ($bulk->current !== null && ($bulk->current === $own || $bulk->current === $group)) {
            return 'running';
        }
        $done = (array) $bulk->done;

        return ($own !== null && in_array($own, $done, true)) || in_array($group, $done, true) ? 'done' : 'queued';
    }

    /** Interface types with their icon and label (the agent reports Type from 1.8.0 on). */
    public const NETWORK_TYPES = [
        'lan' => ['icon' => 'fas fa-ethernet', 'label' => 'LAN'],
        'wifi' => ['icon' => 'fas fa-wifi', 'label' => 'Wi-Fi'],
        'vpn' => ['icon' => 'fas fa-shield-alt', 'label' => 'VPN'],
        'docker' => ['icon' => 'fab fa-docker', 'label' => 'Docker'],
        'bridge' => ['icon' => 'fas fa-project-diagram', 'label' => 'Bridge'],
        'virtual' => ['icon' => 'fas fa-clone', 'label' => 'Virtual'],
        'cellular' => ['icon' => 'fas fa-signal', 'label' => 'Mobile'],
        'bluetooth' => ['icon' => 'fab fa-bluetooth-b', 'label' => 'Bluetooth'],
    ];

    /** Whether the address is reachable from the internet (not private, loopback, link-local …). */
    public static function isPublicIp(?string $address): bool
    {
        $address = $address === null ? '' : explode('%', $address)[0];

        if (filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
            return false;
        }
        // The shared address space of carrier-grade NAT (100.64.0.0/10) is not reachable either.
        $ipv4 = filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) ? ip2long($address) : false;

        return $ipv4 === false || ($ipv4 & 0xFFC00000) !== (ip2long('100.64.0.0') & 0xFFC00000);
    }

    /**
     * The public addresses of the device: the one it reaches the server from (behind NAT the
     * address of its router; none when the server is in the same network) first, then the public
     * ones of its connected interfaces (IPv6 mostly).
     *
     * @return list<string>
     */
    public function getPublicAddressesAttribute(): array
    {
        if ($this->isPingOnly) {
            return [];
        }
        $interfaces = collect($this->networks)->where('Connected', true)->pluck('IPAddresses')->flatten()
            ->map(fn ($address) => explode('%', (string) $address)[0]);

        return collect([$this->public_ip])->merge($interfaces)
            ->filter(fn ($address) => self::isPublicIp($address))->unique()->values()->all();
    }

    /**
     * Whether the device reaches the server over a VPN of its own: from a private address that is
     * none of its other interfaces' while a VPN is connected (the server in the home network, the
     * internet not through the tunnel). Its networks are not the server's then.
     */
    public function getReachesOverVpnAttribute(): bool
    {
        if ($this->isPingOnly || $this->public_ip === null || self::isPublicIp($this->public_ip)) {
            return false;
        }
        $connected = collect($this->networks)->where('Connected', true);

        return $connected->where('Type', 'vpn')->isNotEmpty()
            && ! $connected->where('Type', '!=', 'vpn')->pluck('IPAddresses')->flatten()->map(fn ($ip) => explode('%', (string) $ip)[0])->contains($this->public_ip);
    }

    /** Syslog older than this does not count as "sends syslog". */
    public const SYSLOG_SHOWN_HOURS = 24;

    /** The device sends syslog to the portal (Syslog), shown as an icon next to it. */
    public function getSendsSyslogAttribute(): bool
    {
        return $this->syslog_at !== null && $this->syslog_at->gte(now()->subHours(self::SYSLOG_SHOWN_HOURS));
    }

    /**
     * Network interfaces, connected first: Name, Description, Type (see NETWORK_TYPES, guessed
     * from the name for older agents), Connected, Status, Mac, IPAddresses, Addresses, Gateway, GatewayMac, PublicAddress.
     */
    public function getNetworksAttribute(): array
    {
        // A ping-only device has the one interface it was added with.
        if ($this->isPingOnly) {
            return [[
                'Name' => 'ping', 'Description' => '', 'Type' => 'lan', 'Connected' => ! $this->offline, 'Status' => '',
                'Mac' => $this->ping_mac, 'IPAddresses' => array_filter([$this->ping_address]),
                'Addresses' => $this->ping_address ? [['Address' => $this->ping_address, 'PrefixLength' => (int) ($this->ping_prefix ?? 24)]] : [],
            ]];
        }
        $networks = [];
        foreach (self::listOf(json_decode(json_encode($this->data->machine->Networks ?? []), true)) as $network) {
            $name = (string) ($network['Name'] ?? '');
            $description = (string) ($network['InterfaceDescription'] ?? '');
            $status = (string) ($network['Status'] ?? '');
            $addresses = array_values(array_filter((array) ($network['IPAddresses'] ?? []), 'is_string'));
            $type = $network['Type'] ?? null;
            // Agents before 1.12.1 on Windows took "Realtek" for LTE (a mobile network).
            if ($type === 'cellular' && ! preg_match('/^(wwan|ww)|mobile broadband|cellular|\blte\b/i', $name.' '.$description)) {
                $type = null;
            }
            $networks[] = [
                'Name' => $name,
                'Description' => $description,
                'Type' => isset(self::NETWORK_TYPES[$type]) ? $type : self::guessNetworkType($name, $description),
                'Connected' => isset($network['Connected']) ? (bool) $network['Connected'] : in_array(strtolower($status), ['up', 'connected'], true),
                'Status' => $status,
                'Mac' => $network['Mac'] ?? null,
                'IPAddresses' => $addresses,
                // Agents 1.9.0+ send the prefix length of each address (Wake-on-LAN relays).
                'Addresses' => array_values(array_filter(array_map(
                    fn ($address) => is_array($address) && is_string($address['Address'] ?? null) && is_numeric($address['PrefixLength'] ?? null)
                        ? ['Address' => $address['Address'], 'PrefixLength' => (int) $address['PrefixLength']] : null,
                    self::listOf($network['Addresses'] ?? []),
                ))),
                // Agents 1.15.0+: the default gateway of the interface and its MAC (network map).
                'Gateway' => filter_var($network['Gateway'] ?? null, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) ?: null,
                'GatewayMac' => is_string($network['GatewayMac'] ?? null) && preg_match(DeviceCommand::MAC_PATTERN, $network['GatewayMac'])
                    ? strtoupper(str_replace('-', ':', $network['GatewayMac'])) : null,
                // Agents 1.21.0+: the public address the internet sees from this interface (each
                // can have its own: a second card, a mobile network, a VPN to the server only).
                'PublicAddress' => is_string($network['PublicAddress'] ?? null) && self::isPublicIp($network['PublicAddress']) ? $network['PublicAddress'] : null,
            ];
        }
        usort($networks, fn ($a, $b) => [! $a['Connected'], strtolower($a['Name'])] <=> [! $b['Connected'], strtolower($b['Name'])]);

        return $networks;
    }

    /**
     * The IPv4 networks of the device's interfaces of these types: [network => [prefix, broadcast]],
     * e.g. ['192.168.1.0/24' => ['broadcast' => '192.168.1.255']]. Loopback and link-local are left out.
     *
     * @param  array<int, string>  $types
     * @return array<string, array{broadcast: string}>
     */
    public function ipv4Networks(array $types, bool $connectedOnly = false): array
    {
        $networks = [];
        foreach ($this->networks as $network) {
            if ($connectedOnly && ! $network['Connected']) {
                continue;
            }
            if (! in_array($network['Type'], $types, true)) {
                continue;
            }
            foreach ($network['Addresses'] as $address) {
                $ip = ip2long($address['Address']);
                $prefix = $address['PrefixLength'];
                if ($ip === false || $prefix < 8 || $prefix > 30 || str_starts_with($address['Address'], '127.') || str_starts_with($address['Address'], '169.254.')) {
                    continue;
                }
                $mask = (-1 << (32 - $prefix)) & 0xFFFFFFFF;
                $base = $ip & $mask;
                $networks[long2ip($base).'/'.$prefix] = ['broadcast' => long2ip($base | (~$mask & 0xFFFFFFFF))];
            }
        }

        return $networks;
    }

    /**
     * The IPv4 networks of the cards a magic packet can wake (network => [broadcast]): the address
     * set by hand (Wake-on-LAN settings) or the ones the agent reports.
     */
    public function wakeNetworks(): array
    {
        if (! $this->isPingOnly && $this->wake_address && ($ip = ip2long($this->wake_address)) !== false) {
            $prefix = (int) ($this->wake_prefix ?? 24);
            $mask = (-1 << (32 - $prefix)) & 0xFFFFFFFF;

            return [long2ip($ip & $mask).'/'.$prefix => ['broadcast' => long2ip(($ip & $mask) | (~$mask & 0xFFFFFFFF))]];
        }

        return $this->ipv4Networks(self::WAKE_INTERFACE_TYPES);
    }

    /**
     * Checks the Wake-on-LAN settings of a device with the agent; empty fields mean "as the agent
     * reports". Null when they are not valid.
     */
    public static function sanitizeWakeSettings(?string $mac, ?string $address, int|string|null $prefix): ?array
    {
        $mac = $mac === null || trim($mac) === '' ? null : strtoupper(str_replace('-', ':', trim($mac)));
        $address = $address === null || trim($address) === '' ? null : trim($address);
        $prefix = $address === null ? null : ($prefix === null || $prefix === '' ? 24 : (int) $prefix);
        if (($mac !== null && (! preg_match(DeviceCommand::MAC_PATTERN, $mac) || $mac === '00:00:00:00:00:00'))
            || ($address !== null && (! filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) || $prefix < 8 || $prefix > 30))) {
            return null;
        }

        return ['wake_mac' => $mac, 'wake_address' => $address, 'wake_prefix' => $prefix];
    }

    /**
     * MAC addresses a magic packet can wake: wired interfaces first, then Wi-Fi.
     *
     * @return array<int, string>
     */
    public function getWakeMacsAttribute(): array
    {
        // Set by hand (Wake-on-LAN settings): only that card.
        if (! $this->isPingOnly && $this->wake_mac) {
            return [$this->wake_mac];
        }
        $macs = [];
        foreach (['lan', 'wifi'] as $type) {
            foreach ($this->networks as $network) {
                $mac = strtoupper(str_replace('-', ':', (string) $network['Mac']));
                if ($network['Type'] === $type && preg_match(DeviceCommand::MAC_PATTERN, $mac) && $mac !== '00:00:00:00:00:00' && ! in_array($mac, $macs, true)) {
                    $macs[] = $mac;
                }
            }
        }

        return array_slice($macs, 0, 8);
    }

    /**
     * An online agent in the same network that can send the magic packet: it shares an IPv4
     * network with a wake interface of this device and (when both are known) the public address.
     * Returns [relay, broadcasts] or null.
     *
     * @return array{0: Device, 1: array<int, string>}|null
     */
    public function wakeRelay(): ?array
    {
        if ($this->wakeMacs === []) {
            return null;
        }
        $best = $this->bestRelay(self::WAKE_INTERFACE_TYPES, fn (Device $relay) => $relay->commandRefusal('wake', ['macs' => ['00:00:00:00:00:01'], 'broadcasts' => ['255.255.255.255'], 'device' => $this->id]) === null, true, $this->wakeNetworks());
        if ($best === null) {
            return null;
        }
        $broadcasts = array_values(array_unique(array_merge(array_column($best[1], 'broadcast'), ['255.255.255.255'])));

        return [$best[0], array_slice($broadcasts, 0, 4)];
    }

    /**
     * The best online, signing agent sharing an IPv4 network with this device's interfaces of the
     * types (and, when both are known, the public address): [relay, shared networks] or null.
     *
     * Devices on a battery move between networks: their last report may show a network they have
     * left, and the same private address can be another machine elsewhere. They are only taken
     * when $allowMobile, nothing stationary qualifies and they reported the same public address as
     * this device. Every relay needs a recent report, so its networks are current.
     */
    private function bestRelay(array $types, callable $qualifies, bool $allowMobile = false, ?array $networks = null): ?array
    {
        $best = $this->relayCandidates($types, $qualifies, $allowMobile, $networks)[0] ?? null;

        return $best === null ? null : [$best[0], $best[1]];
    }

    /**
     * The agents that can act for this device in its network ([relay, shared networks, score]),
     * best first: online, signing, reachable over the API, behind the same public address when
     * both are known; a mobile one only with $allowMobile and the same public address.
     *
     * @param  Collection<int, Device>|null  $agents  the agents to choose from (loaded once by callers that ask for many devices)
     */
    private function relayCandidates(array $types, callable $qualifies, bool $allowMobile = false, ?array $networks = null, ?Collection $agents = null): array
    {
        $networks ??= $this->ipv4Networks($types);
        if ($networks === []) {
            return [];
        }

        $candidates = [];
        foreach ($agents ?? static::query()->where('kind', 'agent')->orderBy('id')->get() as $relay) {
            if ($relay->id === $this->id || $relay->offline || ! $relay->signsRequests || ! $relay->connectedViaApi || ! $qualifies($relay)) {
                continue;
            }
            if ($relay->isMobile && (! $allowMobile || $this->public_ip === null || $relay->public_ip !== $this->public_ip)) {
                continue;
            }
            // Only addresses of the same family tell: the same network can reach the server over
            // IPv6 from one device and over IPv4 from another.
            if ($this->behindOtherAddress($relay)) {
                continue;
            }
            $shared = array_intersect_key($networks, $relay->ipv4Networks(self::RELAY_INTERFACE_TYPES, true));
            if ($shared === []) {
                continue;
            }
            // A relay behind the same public address is the safer match, then wired ones.
            $score = ($relay->isMobile ? 0 : 4)
                + ($this->public_ip !== null && $relay->public_ip === $this->public_ip ? 2 : 0)
                + ($relay->ipv4Networks(['lan'], true) !== [] ? 1 : 0);
            $candidates[] = [$relay, $shared, $score];
        }
        usort($candidates, fn ($a, $b) => [$b[2], $a[0]->id] <=> [$a[2], $b[0]->id]);

        return $candidates;
    }

    /**
     * Both reach the server from different public addresses (another site). An address that is not
     * public (an agent in the server's own network reaches it over a private one) tells nothing,
     * nor does one of another family (IPv6 from one device, IPv4 from another).
     */
    private function behindOtherAddress(Device $relay): bool
    {
        return self::isPublicIp($this->public_ip) && self::isPublicIp($relay->public_ip) && $this->public_ip !== $relay->public_ip
            && str_contains($this->public_ip, ':') === str_contains($relay->public_ip, ':');
    }

    /** Runs on a battery (laptops, tablets): it may be in another network than last time. */
    public function getIsMobileAttribute(): bool
    {
        return ! $this->isPingOnly && ($this->type === 'laptop' || $this->batteryLevel !== null);
    }

    /** The values of the last ping (the relation is read with the device): ping.up, ping.rtt and ping.relay_id. */
    public function pingValues(): MorphMany
    {
        return $this->valueDefinitions()->whereIn('key', PingUsage::KEYS);
    }

    private function pingValue(string $key): ?ValueDefinition
    {
        return $this->exists ? $this->pingValues->firstWhere('key', $key) : null;
    }

    /** The response time of the last ping in ms; null when it was not answered (or there was none). */
    public function getPingRttAttribute(): ?float
    {
        $up = $this->pingValue('ping.up');
        $rtt = $this->pingValue('ping.rtt');
        if ($up?->last_at === null || (float) $up->last_value < 0.5 || $rtt?->last_at === null || $rtt->last_at->lt($up->last_at)) {
            return null;
        }

        return $rtt->last_value;
    }

    /** The agent that pinged it last. */
    public function getPingRelayIdAttribute(): ?int
    {
        $relay = $this->pingValue('ping.relay_id')?->last_value;

        return $relay === null ? null : (int) $relay;
    }

    public function getIsPingOnlyAttribute(): bool
    {
        return ($this->attributes['kind'] ?? 'agent') === 'ping';
    }

    /**
     * The sources the device is connected through, one icon each next to its Online badge: the agent, the ping, and the integrations the server
     * reads (TP-Link, SNMP, Proxmox). Each is [key, icon, title].
     *
     * @return list<array{0: string, 1: string, 2: string}>
     */
    public function getConnectedIntegrationsAttribute(): array
    {
        if (! $this->isPingOnly) {
            return [['agent', 'fas fa-robot', __('Agent')]];
        }

        $sources = [['ping', 'fas fa-satellite-dish', __('Ping')]];
        if (\App\Services\SwitchService::reads($this)) {
            $sources[] = $this->switch_type === \App\Services\SwitchService::SNMP
                ? ['snmp', 'fas fa-network-wired', 'SNMP']
                : ['tplink', 'fas fa-ethernet', 'TP-Link'];
        }
        if (\App\Services\ProxmoxService::enabled($this)) {
            $sources[] = ['proxmox', 'fas fa-server', 'Proxmox'];
        }

        return $sources;
    }

    /** The agent that pings this ping-only device now (online, 1.10.0+, in its network). */
    public function pingRelay(): ?Device
    {
        if (! $this->isPingOnly) {
            return null;
        }

        $relayId = self::pingAssignments()[$this->id] ?? null;

        return $relayId === null ? null : static::query()->find($relayId);
    }

    /**
     * Which agent pings which ping-only device (device id => agent id), spread over all agents
     * that can ping it: each device goes to the one of its candidates (online, 1.10.0+, in its
     * network, not on a battery) with the fewest devices so far, staying with its current agent
     * on a tie so the work does not move around; at most MAX_PING_TARGETS per agent.
     *
     * @return array<int, int>
     */
    public static function pingAssignments(): array
    {
        $agents = static::query()->where('kind', 'agent')->orderBy('id')->get()
            ->filter(fn (Device $agent) => version_compare((string) $agent->agent_version, self::PING_VERSION, '>='))->values();
        if ($agents->isEmpty()) {
            return [];
        }
        $load = [];
        $assignments = [];
        $routed = self::routedPingAgents($agents);
        foreach (static::query()->where('kind', 'ping')->whereHasSetting('lan.address')->orderBy('id')->get() as $device) {
            $best = null;
            $candidates = $device->pingCandidates($agents, $routed);
            // An agent that could not read the integration of the device (SNMP, TP-Link, Proxmox) lately is passed over while another one can try it;
            // the agent that read it last stays its reader (one reader at a time).
            $usable = array_values(array_filter($candidates, fn (Device $agent) => ! \Illuminate\Support\Facades\Cache::has('read-skip.'.$device->id.'.'.$agent->id)));
            $reader = \Illuminate\Support\Facades\Cache::get('read-relay.'.$device->id);
            foreach ($usable !== [] ? $usable : $candidates as $relay) {
                $count = $load[$relay->id] ?? 0;
                if ($count >= self::MAX_PING_TARGETS) {
                    continue;
                }
                $rank = [$relay->id === $reader ? 0 : 1, $count, $relay->id === $device->ping_relay_id ? 0 : 1];
                if ($best === null || $rank < $best[1]) {
                    $best = [$relay->id, $rank];
                }
            }
            if ($best !== null) {
                $assignments[$device->id] = $best[0];
                $load[$best[0]] = ($load[$best[0]] ?? 0) + 1;
            }
        }

        return $assignments;
    }

    /**
     * The agents that may ping this ping-only device: the one chosen for it (ping_via_id), else
     * the ones in its network, else (another subnet: ICMP goes over the router) the stationary
     * agents of one site ($routed, by site): the site of the agent it answered last (an hour),
     * else each site in turn for ROUTED_PING_SECONDS, this server's first, until one gets an
     * answer: the same private address can be a device at another site too.
     *
     * @param  Collection<int, Device>  $agents
     * @param  Collection<string, Collection<int, Device>>  $routed
     * @return list<Device>
     */
    private function pingCandidates(Collection $agents, Collection $routed): array
    {
        if ($this->ping_via_id) {
            $via = $agents->firstWhere('id', $this->ping_via_id);

            return $via !== null && ! $via->offline && $via->signsRequests && $via->connectedViaApi ? [$via] : [];
        }
        $inNetwork = array_column($this->relayCandidates(['lan'], fn () => true, false, null, $agents), 0);
        if ($inNetwork !== [] || $routed->isEmpty()) {
            return $inNetwork;
        }
        $answered = $this->ping_relay_id && $this->last_seen_at?->gt(now()->subHour())
            ? $routed->search(fn (Collection $site) => $site->contains('id', $this->ping_relay_id)) : false;
        $site = $answered !== false ? $answered : $routed->keys()[intdiv(now()->getTimestamp(), self::ROUTED_PING_SECONDS) % $routed->count()];

        return $routed[$site]->all();
    }

    /**
     * Agents that can ping over the router, by site (their public address; the ones reaching the
     * server over private addresses are this server's, first): online, signing, reporting, not on
     * a battery.
     *
     * @param  Collection<int, Device>  $agents
     * @return Collection<string, Collection<int, Device>>
     */
    private static function routedPingAgents(Collection $agents): Collection
    {
        return $agents->filter(fn (Device $agent) => ! $agent->offline && $agent->signsRequests && $agent->connectedViaApi && ! $agent->isMobile && ! $agent->reachesOverVpn)
            ->groupBy(fn (Device $agent) => self::isPublicIp($agent->public_ip) ? $agent->public_ip : '')
            ->sortKeys()->map->values();
    }

    /**
     * What the agent pings: the ping-only devices it is the relay of, [{id, address}].
     *
     * @return array<int, array{id: int, address: string}>
     */
    public static function pingTargetsFor(Device $relay): array
    {
        if ($relay->isPingOnly || version_compare((string) $relay->agent_version, self::PING_VERSION, '<')) {
            return [];
        }

        $mine = array_keys(array_filter(self::pingAssignments(), fn ($relayId) => $relayId === $relay->id));

        return static::query()->whereKey($mine)->orderBy('id')->get()
            ->take(self::MAX_PING_TARGETS)
            ->map(fn (Device $device) => array_filter(
                // probe: what the agent requests from a switch (agents 1.37.0+), see SwitchService.
                ['id' => $device->id, 'address' => $device->ping_address, 'probe' => \App\Services\SwitchService::probe($device, $relay) ?? \App\Services\ProxmoxService::probe($device, $relay)],
                fn ($value) => $value !== null,
            ))
            ->values()->all();
    }

    /**
     * Results of the agent's pings ([{id, up, rtt}]): only for the ping-only devices it may ping
     * (it shares their network). An answer is the device's heartbeat. Returns how many were taken.
     */
    public static function recordPings(Device $relay, mixed $results): int
    {
        if (! is_array($results)) {
            return 0;
        }
        $allowed = collect(self::pingTargetsFor($relay))->pluck('id')->all();
        $taken = 0;
        foreach (array_slice($results, 0, self::MAX_PING_TARGETS) as $result) {
            $id = is_array($result) && is_int($result['id'] ?? null) ? $result['id'] : null;
            if ($id === null || ! in_array($id, $allowed, true)) {
                continue;
            }
            $up = filter_var($result['up'] ?? false, FILTER_VALIDATE_BOOLEAN);
            $rtt = is_numeric($result['rtt'] ?? null) ? max(0, min(60000, round((float) $result['rtt'], 1))) : null;
            if ($up) {
                static::query()->whereKey($id)->toBase()->update(['last_seen_at' => now()]);
                DeviceCommand::completeWakes($id);
            }
            // Answered or not, the response time and the agent that pinged are measured values of the device.
            PingUsage::record($id, $up, $rtt, null, $relay->id);
            LiveUpdates::device($id, 'ping');
            $taken++;
        }

        return $taken;
    }

    /** Ping results one backfill request may carry. */
    public const PING_BACKFILL_MAX = 2000;

    /**
     * Pings a relay made while it could not reach the server (agents 1.11.0+), each with the time
     * it was made: [{id, up, rtt, at}]. Only for its current targets, from the last 30 days; a
     * result next to one already stored for that device (a batch sent again) is skipped. They fill
     * the history only, the current state comes from the live pings.
     */
    public static function backfillPings(Device $relay, mixed $results): int
    {
        if (! is_array($results)) {
            return 0;
        }
        $allowed = collect(self::pingTargetsFor($relay))->pluck('id')->all();
        $oldest = now()->subDays(DeviceUsage::retentionDays())->getTimestamp();
        $newest = now()->addMinute()->getTimestamp();
        // What can be taken, per device and time (a ping next to one already stored is skipped below).
        $accepted = [];
        foreach (array_slice($results, 0, self::PING_BACKFILL_MAX) as $result) {
            $id = is_array($result) && is_int($result['id'] ?? null) ? $result['id'] : null;
            $at = is_array($result) && is_numeric($result['at'] ?? null) ? (int) $result['at'] : null;
            if ($id === null || $at === null || ! in_array($id, $allowed, true) || $at < $oldest || $at > $newest) {
                continue;
            }
            $up = filter_var($result['up'] ?? false, FILTER_VALIDATE_BOOLEAN);
            $rtt = is_numeric($result['rtt'] ?? null) ? max(0, min(60000, round((float) $result['rtt'], 1))) : null;
            $accepted[$id][$at] = [$up, $rtt];
        }
        $taken = 0;
        $touched = [];
        foreach ($accepted as $id => $byTime) {
            ksort($byTime);
            $stored = DeviceUsage::storedAt($id, 'ping.up', array_key_first($byTime) - 10, array_key_last($byTime) + 10);
            $moments = [];
            foreach ($byTime as $at => [$up, $rtt]) {
                if (! DeviceUsage::near($stored, $at)) {
                    $moments[] = [Carbon::createFromTimestamp($at, config('app.timezone')), PingUsage::values($up, $rtt, $relay->id)];
                    $stored[] = $at;
                    $taken++;
                }
            }
            if ($moments !== []) {
                ValueRecorder::recordMany((new static)->getMorphClass(), $id, $moments);
                $touched[$id] = true;
            }
        }
        foreach (array_keys($touched) as $id) {
            LiveUpdates::device($id, 'ping');
        }

        return $taken;
    }

    /** Distinct agent errors kept per device, and for how long. */
    public const MAX_AGENT_ERRORS = 20;

    public const AGENT_ERRORS_DAYS = 7;

    /**
     * Errors from the agent's log ([{message, count, first, last}], unix times): merged with the
     * ones it sent before by message, the newest MAX_AGENT_ERRORS of the last days. Returns how
     * many were taken.
     */
    public function recordAgentErrors(mixed $errors): int
    {
        if (! is_array($errors)) {
            return 0;
        }
        $oldest = now()->subDays(self::AGENT_ERRORS_DAYS)->getTimestamp();
        $newest = now()->addMinutes(5)->getTimestamp();
        $kept = collect($this->agent_errors ?? [])->keyBy('message');
        $taken = 0;
        foreach (array_slice($errors, 0, 50) as $error) {
            $message = is_array($error) && is_string($error['message'] ?? null) ? trim(mb_strcut($error['message'], 0, 500)) : '';
            $last = is_array($error) && is_numeric($error['last'] ?? null) ? (int) $error['last'] : null;
            if ($message === '' || $last === null || $last < $oldest || $last > $newest) {
                continue;
            }
            $first = is_numeric($error['first'] ?? null) ? min((int) $error['first'], $last) : $last;
            $count = is_numeric($error['count'] ?? null) ? max(1, min(100000, (int) $error['count'])) : 1;
            $before = $kept->get($message);
            $kept->put($message, [
                'message' => $message,
                'count' => ($before['count'] ?? 0) + $count,
                'first' => min($before['first'] ?? $first, $first),
                'last' => max($before['last'] ?? $last, $last),
            ]);
            // Also in the server log: what the agent logged as an error, to read (and send for analysis) in one place.
            Log::warning("Agent error on device {$this->id} ({$this->displayName}, agent {$this->agent_version}): {$message}".($count > 1 ? " (x{$count})" : ''));
            $taken++;
        }
        $this->agent_errors = $kept->filter(fn ($error) => $error['last'] >= $oldest)
            ->sortByDesc('last')->take(self::MAX_AGENT_ERRORS)->values()->all() ?: null;
        static::query()->whereKey($this->id)->toBase()->update(['agent_errors' => $this->agent_errors === null ? null : json_encode($this->agent_errors)]);

        return $taken;
    }

    /** The agent's errors of the last days, newest first. */
    public function getRecentAgentErrorsAttribute(): array
    {
        $oldest = now()->subDays(self::AGENT_ERRORS_DAYS)->getTimestamp();

        return array_values(array_filter($this->agent_errors ?? [], fn ($error) => ($error['last'] ?? 0) >= $oldest));
    }

    /** Forgets the agent's errors (the alert's Clear). */
    public function clearAgentErrors(): void
    {
        $this->agent_errors = null;
        static::query()->whereKey($this->id)->toBase()->update(['agent_errors' => null]);
    }

    /** Checks and cleans the settings of a ping-only device; null when they are not valid. */
    public static function sanitizePingSettings(string $address, int|string|null $prefix, ?string $mac): ?array
    {
        $address = trim($address);
        $prefix = $prefix === null || $prefix === '' ? 24 : (int) $prefix;
        $mac = $mac === null || trim($mac) === '' ? null : strtoupper(str_replace('-', ':', trim($mac)));
        if (! filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) || $prefix < 8 || $prefix > 30 || ($mac !== null && ! preg_match(DeviceCommand::MAC_PATTERN, $mac))) {
            return null;
        }

        return ['ping_address' => $address, 'ping_prefix' => $prefix, 'ping_mac' => $mac];
    }

    /** Why the device cannot be woken now, or null when a relay can do it. */
    public function wakeRefusal(): ?string
    {
        return match (true) {
            ! $this->offline => __('The device is online'),
            $this->wakeMacs === [] => $this->isPingOnly ? __('Add its MAC address to wake it') : __('No wired or Wi-Fi network card is known'),
            $this->wakeNetworks() === [] => __('Its network is not known yet (agent 1.9.0+ reports it, or set it in the Wake-on-LAN settings)'),
            $this->wakeRelay() === null => $this->wakeRelayRefusal(),
            default => null,
        };
    }

    /**
     * "No online agent …" with what keeps each agent that has an interface in the network from
     * relaying (offline, too old, no signing, no recent report, another public address, on a battery).
     */
    private function wakeRelayRefusal(): string
    {
        $message = __('No online agent 1.9.0+ in the same network');
        $networks = $this->wakeNetworks();
        $reasons = [];
        foreach (static::query()->where('kind', 'agent')->orderBy('id')->get() as $relay) {
            if ($relay->id === $this->id || array_intersect_key($networks, $relay->ipv4Networks(self::RELAY_INTERFACE_TYPES, true)) === []) {
                continue;
            }
            $reason = match (true) {
                $relay->offline => __('offline'),
                ! $relay->signsRequests => __('does not sign its communication'),
                ! $relay->connectedViaApi => __('no report over the API in the last :seconds s', ['seconds' => self::REPORT_TIMEOUT]),
                ($wake = $relay->commandRefusal('wake', ['macs' => ['00:00:00:00:00:01'], 'broadcasts' => ['255.255.255.255'], 'device' => $this->id])) !== null => $wake,
                $relay->isMobile && ($this->public_ip === null || $relay->public_ip !== $this->public_ip) => __('on a battery, not behind the public address of this device'),
                $this->behindOtherAddress($relay) => __('behind another public address (:relay, this device :device)', ['relay' => $relay->public_ip, 'device' => $this->public_ip]),
                default => null,
            };
            if ($reason !== null) {
                $reasons[] = $relay->displayName.': '.$reason;
            }
        }

        return $reasons === [] ? $message : $message.' ('.implode('; ', $reasons).')';
    }

    /** Asks a relay in the same network to send the magic packet; the command is the relay's. */
    public function wake(?User $user = null): ?DeviceCommand
    {
        if (! $this->offline || ($relay = $this->wakeRelay()) === null) {
            return null;
        }
        [$device, $broadcasts] = $relay;

        return $device->issueCommand('wake', [
            'macs' => $this->wakeMacs,
            'broadcasts' => $broadcasts,
            'device' => $this->id,
            'title' => $this->displayName,
        ], $user);
    }

    /** The ping-only device has an integration the server reads (Proxmox, TP-Link, SNMP): Sync always reads it. */
    public function hasIntegrations(): bool
    {
        return $this->isPingOnly && (\App\Services\ProxmoxService::enabled($this) || \App\Services\SwitchService::reads($this));
    }

    /**
     * Sync of a ping-only device forces the read of every integration it has (Proxmox, TP-Link, SNMP), at once: what an agent reads for it is asked of
     * that agent (the pingNow command carries the probes), what no agent can read (none there, or too old) the server reads now. Returns whether the server read something.
     */
    public function syncIntegrations(): bool
    {
        if (! $this->hasIntegrations()) {
            return false;
        }
        $relay = $this->pingRelay();
        $read = false;
        if (\App\Services\ProxmoxService::enabled($this)) {
            \App\Services\ProxmoxService::readAll($this);
            if ($relay === null || \App\Services\ProxmoxService::relay($this)?->id !== $relay->id) {
                \App\Services\ProxmoxService::poll($this);
                $read = true;
            }
        }
        if (\App\Services\SwitchService::reads($this) && ($relay === null || \App\Services\SwitchService::probe($this, $relay) === null)) {
            \App\Services\SwitchService::readDirect($this);
            $read = true;
        }
        LiveUpdates::device($this->id, 'switch');

        return $read;
    }

    /** Why a ping-only device cannot be pinged now (Sync), or null when its agent can do it (or the server reads its integrations). */
    public function pingNowRefusal(): ?string
    {
        if (! $this->isPingOnly) {
            return __('Unknown command');
        }
        $relay = $this->pingRelay();
        if ($relay === null) {
            return $this->hasIntegrations() ? null : __('No agents available to send ping');
        }
        $refusal = $relay->commandRefusal('pingNow', ['device' => $this->id]);

        return $refusal === null ? null : $relay->displayName.': '.$refusal;
    }

    /** Sync of a ping-only device: the agent that pings it pings it now; the command is the agent's. */
    public function pingNow(?User $user = null): ?DeviceCommand
    {
        if ($this->pingNowRefusal() !== null) {
            return null;
        }

        return $this->pingRelay()->issueCommand('pingNow', ['device' => $this->id, 'title' => $this->displayName], $user);
    }

    /** The latest Sync (ping now) of this ping-only device in the last 10 minutes. */
    public function recentPingNow(): ?DeviceCommand
    {
        return DeviceCommand::query()->with('device')->where('command', 'pingNow')->where('target', 'ping:'.$this->id)
            ->where('created_at', '>=', now()->subMinutes(10))->latest('id')->first();
    }

    /**
     * The latest wake of this device of the last 10 minutes, or one still on its way (sent through
     * another agent; a wake runs until the device reports, up to its timeout after it was taken).
     */
    public function recentWake(): ?DeviceCommand
    {
        return DeviceCommand::query()->with('device')->where('command', 'wake')->where('target', 'device:'.$this->id)
            ->where(fn ($query) => $query->where('created_at', '>=', now()->subMinutes(10))->orWhereIn('status', DeviceCommand::ACTIVE))
            ->latest('id')->first();
    }

    /** Interface types of the hardware; the others (Docker, VPN, bridges, virtual) are virtual. */
    public const PHYSICAL_NETWORK_TYPES = ['lan', 'wifi', 'cellular', 'bluetooth'];

    /**
     * The interfaces as the Networks tab lists them: the ones with a public address, then the
     * physical connected ones, virtual connected, physical disconnected, virtual disconnected; in
     * the reported order within each.
     */
    public static function sortNetworks(array $networks): array
    {
        $rank = fn (array $network) => match (true) {
            collect($network['IPAddresses'] ?? [])->contains(fn ($address) => self::isPublicIp($address)) => 0,
            default => 1 + ($network['Connected'] ? 0 : 2) + (in_array($network['Type'] ?? null, self::PHYSICAL_NETWORK_TYPES, true) ? 0 : 1),
        };
        $ranked = array_map(fn ($network, $index) => [$rank($network), $index, $network], $networks, array_keys($networks));
        usort($ranked, fn ($a, $b) => [$a[0], $a[1]] <=> [$b[0], $b[1]]);

        return array_column($ranked, 2);
    }

    /** The interface type from its name and description (agents before 1.8.0 do not report it). */
    public static function guessNetworkType(string $name, string $description = ''): string
    {
        $text = $name.' '.$description;

        return match (true) {
            (bool) preg_match('/^wl|wi-?fi|wireless|wlan|802\.11/i', $text) => 'wifi',
            (bool) preg_match('/^(docker|br-)/i', $name) => 'docker',
            (bool) preg_match('/^(tun|tap|wg|tailscale|zt|ppp|vpn|ipsec|nordlynx)|vpn|wireguard|tap-|openvpn|tailscale|zerotier|fortinet|anyconnect|globalprotect|wan miniport/i', $text) => 'vpn',
            (bool) preg_match('/bluetooth/i', $text) => 'bluetooth',
            // \blte\b: "Realtek" contains "lte".
            (bool) preg_match('/^(wwan|ww)|mobile broadband|cellular|\blte\b/i', $text) => 'cellular',
            (bool) preg_match('/^(virbr|vnet|lxc|lxd|incus|cni|flannel|cali|podman)|hyper-v|vethernet|virtualbox|vmware/i', $text) => 'virtual',
            (bool) preg_match('/^(br|bond)/i', $name) => 'bridge',
            default => 'lan',
        };
    }

    /** Running services and the ones that failed or should run but do not, failed first. */
    public function getServicesAttribute(): array
    {
        // The inventory has the states of the last report and of the heartbeats since.
        $services = self::listOf(json_decode(json_encode($this->data->services ?? []), true));
        $order = ['failed' => 0, 'stopped' => 1, 'running' => 2];
        usort($services, fn ($a, $b) => [$order[$a['State'] ?? ''] ?? 1, strtolower($a['Name'] ?? '')] <=> [$order[$b['State'] ?? ''] ?? 1, strtolower($b['Name'] ?? '')]);

        return $services;
    }

    /**
     * The failed ones of services, by name: what the alerts need, without copying and sorting the whole list of every device.
     *
     * @return array<int, array<string, mixed>>
     */
    public function getFailedServicesAttribute(): array
    {
        $services = $this->data->services ?? [];
        $failed = array_filter(is_array($services) ? $services : [$services], fn ($service) => is_object($service) && ($service->State ?? null) === 'failed');
        $failed = self::listOf(json_decode(json_encode(array_values($failed)), true));
        usort($failed, fn ($a, $b) => strtolower($a['Name'] ?? '') <=> strtolower($b['Name'] ?? ''));

        return $failed;
    }

    /** Null when Docker is not installed on the device. */
    public function getDockerAttribute(): ?array
    {
        if (! isset($this->data->docker)) {
            return null;
        }

        $docker = json_decode(json_encode($this->data->docker), true);

        // Agents before 1.5.0 report Docker as soon as the CLI exists, even without an engine: an
        // error with no containers means Docker is not installed there. Newer agents only report
        // a reachable engine, so their errors are shown.
        if (! empty($docker['error']) && empty($docker['containers']) && version_compare($this->agentVersion ?? '0', '1.5.0', '<')) {
            return null;
        }

        $containers = array_map(function (array $container) {
            // The same naming as the states of the heartbeat: a running container whose health check fails is "unhealthy" there.
            if (($container['State'] ?? null) === 'running' && str_contains($container['Status'] ?? '', '(unhealthy)')) {
                $container['State'] = 'unhealthy';
            }
            // "unhealthy" is a running container whose health check fails.
            if (($container['State'] ?? null) === 'unhealthy') {
                $container['State'] = 'running';
                $container['Health'] = 'unhealthy';
            }

            return $container;
        }, self::listOf($docker['containers'] ?? []));

        return [
            // The heartbeats with the states of the containers clear the error of the report (ReportInventoryService::applyLiveStates).
            'error' => $docker['error'] ?? null,
            'containers' => $containers,
        ];
    }

    /** Null until the agent reported disk health (agents before 1.2.0). */
    public function getDiskHealthAttribute(): ?array
    {
        // A Proxmox host read over its API: the physical disks of its node (SMART health of the API).
        if ($this->isPingOnly && \App\Services\ProxmoxService::enabled($this)) {
            return \App\Services\ProxmoxService::diskHealth($this);
        }

        if (! isset($this->data->disk_health)) {
            return null;
        }

        $health = json_decode(json_encode($this->data->disk_health), true);

        return [
            'error' => $health['error'] ?? null,
            'disks' => self::listOf($health['disks'] ?? []),
        ];
    }

    /** Any disk reporting a failed or warning SMART status. */
    public function getDiskHealthProblemAttribute(): bool
    {
        foreach ($this->diskHealth['disks'] ?? [] as $disk) {
            if (in_array($disk['Health'] ?? null, ['failed', 'warning'], true)) {
                return true;
            }
        }

        return false;
    }

    /** A single item serialized by PowerShell as an object instead of a list. */
    private static function listOf(mixed $value): array
    {
        if (! is_array($value)) {
            return [];
        }

        return array_is_list($value) ? array_values(array_filter($value, 'is_array')) : [$value];
    }

    private static function stdToArray($stdObject)
    {
        if (is_object($stdObject)) {
            return [json_decode(json_encode($stdObject), true)];
        }

        return json_decode(json_encode($stdObject), true);
    }
}
