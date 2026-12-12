<?php

namespace App\Services;

use App\Models\Device;
use App\Models\SecurityEvent;
use App\Support\LiveUpdates;
use App\Support\ValueRecorder;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\Http;
use RuntimeException;
use Throwable;

/**
 * Proxmox VE read over its REST API (port 8006) for a ping-only device: the user gives an API token (`user@realm!name` and its secret),
 * the server asks the API every minute (App\Jobs\PollProxmox) and stores what it gets the way the rest of the portal does:
 *
 *  - measured values (HasValue): proxmox.node.cpu (%), proxmox.node.mem.used / .total, proxmox.node.disk.used_pct, proxmox.storage.used_pct,
 *    proxmox.guest.cpu (%), proxmox.guest.mem.used, proxmox.updates (count); the name is the node, the storage (`node/name`) or the guest id;
 *  - inventory (HasInventory), kept as changes only: proxmox_node, proxmox_guest (VMs and containers), proxmox_disk (physical disks with
 *    their SMART health), proxmox_update (the packages the node can upgrade);
 *  - events (the system tasks of the nodes: backups, upgrades, starts and stops, failed ones as `proxmox_task_failed`), source_type `proxmox`.
 *
 * Read only: the token needs a role with Sys.Audit, VM.Audit, Datastore.Audit, Pool.Audit and Sys.Modify (the package list is readable only with it). The only write is "Refresh the package list"
 * (`POST /nodes/{node}/apt/update`, the role needs Sys.Modify). The API has no call that upgrades packages (the Proxmox web interface opens
 * a shell for it), so the upgrade itself is done by the MDM agent on the node (the Updates tab of that device), see docs/proxmox.md.
 */
class ProxmoxService
{
    public const DEFAULT_PORT = 8006;

    /** The most of each kind that is stored from one poll (a cluster has few nodes, a node may have hundreds of guests). */
    private const MAX_NODES = 32;

    private const MAX_GUESTS = 300;

    private const MAX_STORAGES = 100;

    private const MAX_UPDATES = 500;

    /** The packages and the disks change slowly: they are read at most this often (seconds). */
    private const SLOW_SECONDS = 600;

    /** The system tasks are read for this long back at first, and at most this many for a node. */
    private const TASK_DAYS = 1;

    private const TASK_LIMIT = 50;

    private const TIMEOUT = 10;

    /** Agents from this version read the API for the server (the token is sealed to them, see tunnel.md for the way without it). */
    public const AGENT_VERSION = '1.50.0';

    /** What the agent brought for the poll that runs now: path (without the query) => [status, body]; null when the server reads. */
    private static ?array $feed = null;

    /** The credentials being checked (check()): id, secret, port, verify. */
    private static ?array $override = null;

    /** Things the user has to know about this read (a missing permission), collected while it is stored. */
    private static array $readNotes = [];

    /** The agent has to bring something at least this often, else the server reads the API itself. */
    private const AGENT_FRESH_SECONDS = 180;

    public static function enabled(Device $device): bool
    {
        return $device->isPingOnly && (string) $device->proxmox_token_id !== '' && (string) $device->proxmox_secret !== '';
    }

    public static function storeSecret(string $secret): string
    {
        return Crypt::encryptString($secret);
    }

    public static function secret(Device $device): ?string
    {
        try {
            return Crypt::decryptString((string) $device->proxmox_secret);
        } catch (Throwable) {
            return null;
        }
    }

    /** A token id as Proxmox writes it: user@realm!name (the user name may contain an @ itself: mdm@pve@pam!monitor). */
    public static function validTokenId(string $id): bool
    {
        return preg_match('/^[A-Za-z0-9._@-]{1,96}@[A-Za-z0-9._-]{1,32}![A-Za-z0-9._-]{1,64}$/D', $id) === 1;
    }

    /** A secret as Proxmox makes it (a UUID); anything of printable ASCII without `=` and `,` is taken. */
    public static function validSecret(string $secret): bool
    {
        return preg_match('/^[\x21-\x2b\x2d-\x3c\x3e-\x7e]{8,100}$/', $secret) === 1;
    }

    /** Turns reading on (the secret is kept when null) or off (no token id). */
    public static function set(Device $device, ?string $tokenId, ?string $secret, int $port = self::DEFAULT_PORT, bool $verify = false, ?string $node = null): void
    {
        if ($tokenId === null) {
            $device->forceFill(['proxmox_token_id' => null, 'proxmox_secret' => null, 'proxmox_port' => null, 'proxmox_verify' => null, 'proxmox_node' => null])->save();
            self::forget($device);

            return;
        }
        $device->forceFill([
            'proxmox_token_id' => $tokenId,
            'proxmox_secret' => $secret === null ? $device->proxmox_secret : self::storeSecret($secret),
            'proxmox_port' => $port === self::DEFAULT_PORT ? null : $port,
            'proxmox_verify' => $verify ? '1' : null,
            'proxmox_node' => $node !== null && self::name($node) !== null ? $node : null,
        ])->save();
        Cache::forget(self::slowKey($device));
    }

    /** What was read of the device is not shown any more (the history of the values stays until the retention takes it). */
    public static function forget(Device $device): void
    {
        foreach (['proxmox_node', 'proxmox_guest', 'proxmox_disk', 'proxmox_update'] as $key) {
            InventoryService::apply($device->getMorphClass(), $device->id, $key, [], [], true);
        }
        Cache::forget(self::slowKey($device));
        Cache::forget(self::stateKey($device));
        LiveUpdates::device($device->id, 'proxmox');
    }

    /** The ping-only devices that are read. */
    public static function devices()
    {
        return Device::query()->where('kind', 'ping')->whereHasSetting('proxmox.secret')->whereHasSetting('proxmox.token_id')->get();
    }

    /** How the last poll went: ['at' => ISO time, 'ok' => bool, 'error' => ?string], null before the first one. */
    public static function state(Device $device): ?array
    {
        return Cache::get(self::stateKey($device));
    }

    /**
     * One call of the API; the `data` of the answer.
     *
     * @throws RuntimeException with a message for the user (no answer, the token is refused, the role lacks a permission)
     */
    public static function request(Device $device, string $method, string $path, array $query = []): mixed
    {
        // Read by the agent (agents 1.50.0+): what it brought is the answer, the server makes no call.
        if (self::$feed !== null && strtoupper($method) === 'GET') {
            $fed = self::$feed[$path] ?? null;
            if ($fed === null) {
                throw new RuntimeException(__('The agent did not read :path.', ['path' => $path]));
            }

            return self::answer($fed['status'], $fed['body'], $path);
        }
        // check(): the credentials of the window, not saved yet.
        $secret = self::$override['secret'] ?? self::secret($device);
        $tokenId = (string) (self::$override['id'] ?? $device->proxmox_token_id);
        $address = (string) $device->ping_address;
        if ($secret === null || $address === '' || filter_var($address, FILTER_VALIDATE_IP) === false) {
            throw new RuntimeException(__('The address or the token of the device is not set.'));
        }
        $host = str_contains($address, ':') ? '['.$address.']' : $address;
        $port = (int) (self::$override['port'] ?? $device->proxmox_port) ?: self::DEFAULT_PORT;
        $verify = self::$override['verify'] ?? (string) $device->proxmox_verify === '1';
        try {
            $response = Http::withHeaders(['Authorization' => 'PVEAPIToken='.$tokenId.'='.$secret])
                ->withOptions(['verify' => $verify, 'allow_redirects' => false])
                ->timeout(self::TIMEOUT)->connectTimeout(5)->acceptJson()
                ->send(strtoupper($method), 'https://'.$host.':'.$port.'/api2/json'.$path, $method === 'GET' ? ['query' => $query] : ['form_params' => $query]);
        } catch (Throwable $e) {
            throw new RuntimeException(__('No answer from Proxmox: :error', ['error' => mb_substr($e->getMessage(), 0, 160)]));
        }
        return self::answer($response->status(), $response->body(), $path);
    }

    /**
     * The `data` of an answer of the API, or the error for the user.
     *
     * @throws RuntimeException
     */
    private static function answer(int $status, string $body, string $path): mixed
    {
        if ($status === 401) {
            throw new RuntimeException(__('Proxmox refused the API token.'));
        }
        if ($status === 403) {
            throw new RuntimeException(__('The API token has no permission for :path.', ['path' => $path]));
        }
        if ($status < 200 || $status >= 300) {
            throw new RuntimeException(__('Proxmox answered :status.', ['status' => $status]));
        }
        $json = json_decode($body, true);

        return is_array($json) ? ($json['data'] ?? null) : null;
    }

    /**
     * Reads the device and stores it. Failed reads of the details (disks, updates, tasks: another permission) do not stop the rest.
     *
     * @return bool whether the node list was read
     */
    public static function poll(Device $device, ?array $feed = null): bool
    {
        if (! self::enabled($device)) {
            return false;
        }
        self::$feed = $feed;
        try {
            return self::read($device);
        } finally {
            self::$feed = null;
        }
    }

    private static function read(Device $device): bool
    {
        try {
            $resources = self::request($device, 'GET', '/cluster/resources');
            if (! is_array($resources)) {
                throw new RuntimeException(__('Proxmox answered :status.', ['status' => 200]));
            }
        } catch (RuntimeException $e) {
            Cache::put(self::stateKey($device), ['at' => now()->toIso8601String(), 'ok' => false, 'error' => $e->getMessage()], 86400);
            self::reportErrors($device, [$e->getMessage()]);
            LiveUpdates::device($device->id, 'proxmox');

            return false;
        }
        self::$readNotes = [];
        $nodes = self::storeResources($device, $resources);
        $notes = self::$readNotes;
        // The slow reads are due every SLOW_SECONDS; an agent brings them when the server planned them (plan()).
        $slow = self::$feed === null
            ? Cache::add(self::slowKey($device), true, self::SLOW_SECONDS)
            : (array_filter(array_keys(self::$feed), fn ($path) => str_ends_with((string) $path, '/disks/list')) !== [] && Cache::put(self::slowKey($device), true, self::SLOW_SECONDS));
        if ($slow) {
            $notes = array_merge($notes, self::pollSlow($device, $nodes));
        }
        $notes = array_merge($notes, self::pollTasks($device, $nodes));
        self::reportErrors($device, $notes);
        Cache::put(self::stateKey($device), ['at' => now()->toIso8601String(), 'ok' => true, 'error' => null, 'notes' => array_values(array_unique($notes))], 86400);
        LiveUpdates::device($device->id, 'proxmox');

        return true;
    }

    /**
     * The node this device is: the one set in its window, else the only one, else the first by name. Its CPU, memory and disks are stored
     * as the values of any host (cpu, memory.used, memory.total, disk.*), so the charts of the overview and the Drives tab work as for a host with an agent.
     *
     * @param  array<int, string>  $nodes
     */
    public static function hostNode(Device $device, array $nodes): ?string
    {
        sort($nodes);
        $set = (string) $device->proxmox_node;

        return in_array($set, $nodes, true) ? $set : ($nodes[0] ?? null);
    }

    /**
     * The nodes, the guests and the storages of /cluster/resources: values and inventory.
     *
     * @return array<int, string> the names of the nodes that are online
     */
    public static function storeResources(Device $device, array $rows): array
    {
        $values = [];
        $online = [];
        $nodes = [];
        $guests = [];
        $storages = 0;
        $hostNode = self::hostNode($device, array_values(array_filter(array_map(fn ($row) => is_array($row) && ($row['type'] ?? '') === 'node' ? self::name($row['node'] ?? null) : null, $rows))));
        // The device is this node: its numbers are the ones of a host (see hostNode).
        $host = [];
        foreach ($rows as $row) {
            if (! is_array($row)) {
                continue;
            }
            $type = (string) ($row['type'] ?? '');
            if ($type === 'node' && count($nodes) < self::MAX_NODES) {
                $name = self::name($row['node'] ?? null);
                if ($name === null) {
                    continue;
                }
                $up = ($row['status'] ?? '') === 'online';
                $nodes[] = [$name, ['status' => $up ? 'online' : 'offline', 'cpus' => (int) ($row['maxcpu'] ?? 0), 'memory' => (int) ($row['maxmem'] ?? 0), 'disk' => (int) ($row['maxdisk'] ?? 0)]];
                if ($up) {
                    $online[] = $name;
                    // A token without Sys.Audit on the node gets the row without the load: nothing is stored (not zeros), and the user is told.
                    $load = isset($row['cpu'], $row['mem'], $row['maxmem']) && is_numeric($row['cpu']) && is_numeric($row['mem']) && is_numeric($row['maxmem']);
                    if (! $load) {
                        self::$readNotes[] = __('The API token cannot read the load of the node :node (the role needs Sys.Audit on /nodes/:node).', ['node' => $name]);
                    }
                    if ($load && $name === $hostNode) {
                        $host[] = ['key' => 'cpu', 'value' => round(((float) $row['cpu']) * 100, 2), 'unit' => '%'];
                        $host[] = ['key' => 'memory.used', 'value' => (float) $row['mem'], 'unit' => 'bytes'];
                        $host[] = ['key' => 'memory.total', 'value' => (float) $row['maxmem'], 'unit' => 'bytes'];
                    }
                    if ((float) ($row['maxdisk'] ?? 0) > 0 && $name === $hostNode) {
                        array_push($host, ...self::diskValues('/', (float) ($row['disk'] ?? 0), (float) $row['maxdisk']));
                    }
                    if ($load) {
                        $values[] = ['key' => 'proxmox.node.cpu', 'name' => $name, 'value' => round(((float) $row['cpu']) * 100, 1), 'unit' => '%'];
                        $values[] = ['key' => 'proxmox.node.mem.used', 'name' => $name, 'value' => (float) $row['mem'], 'unit' => 'B'];
                        $values[] = ['key' => 'proxmox.node.mem.total', 'name' => $name, 'value' => (float) $row['maxmem'], 'unit' => 'B'];
                    }
                    // The uptime as the time of the boot (a value that changes only with a reboot, not every minute): written when it is new or moved by more than 2 minutes.
                    if (isset($row['uptime']) && is_numeric($row['uptime']) && $row['uptime'] >= 0) {
                        $boot = now()->getTimestamp() - (int) $row['uptime'];
                        $last = $device->latestValue('proxmox.node.boot', $name);
                        if ($last === null || abs($last - $boot) > 120) {
                            $values[] = ['key' => 'proxmox.node.boot', 'name' => $name, 'value' => $boot, 'unit' => 's'];
                        }
                    }
                    if ((float) ($row['maxdisk'] ?? 0) > 0) {
                        $values[] = ['key' => 'proxmox.node.disk.used_pct', 'name' => $name, 'value' => round(((float) ($row['disk'] ?? 0)) / (float) $row['maxdisk'] * 100, 1), 'unit' => '%'];
                    }
                }
            } elseif (in_array($type, ['qemu', 'lxc'], true) && count($guests) < self::MAX_GUESTS) {
                $id = (int) ($row['vmid'] ?? 0);
                if ($id < 1) {
                    continue;
                }
                $running = ($row['status'] ?? '') === 'running';
                $guests[] = [(string) $id, ['name' => mb_substr((string) ($row['name'] ?? ''), 0, 100), 'type' => $type, 'node' => self::name($row['node'] ?? null), 'status' => mb_substr((string) ($row['status'] ?? ''), 0, 20),
                    'template' => ((int) ($row['template'] ?? 0)) === 1, 'cpus' => (int) ($row['maxcpu'] ?? 0), 'memory' => (int) ($row['maxmem'] ?? 0)]];
                if ($running) {
                    $values[] = ['key' => 'proxmox.guest.cpu', 'name' => (string) $id, 'value' => round(((float) ($row['cpu'] ?? 0)) * 100, 1), 'unit' => '%'];
                    $values[] = ['key' => 'proxmox.guest.mem.used', 'name' => (string) $id, 'value' => (float) ($row['mem'] ?? 0), 'unit' => 'B'];
                }
            } elseif ($type === 'storage' && (float) ($row['maxdisk'] ?? 0) > 0 && $storages < self::MAX_STORAGES) {
                $storage = self::name($row['storage'] ?? null);
                $node = self::name($row['node'] ?? null);
                if ($storage !== null && $node !== null && ($row['status'] ?? 'available') === 'available') {
                    $storages++;
                    if ($node === $hostNode) {
                        array_push($host, ...self::diskValues($storage, (float) ($row['disk'] ?? 0), (float) $row['maxdisk']));
                    }
                    $values[] = ['key' => 'proxmox.storage.used_pct', 'name' => $node.'/'.$storage, 'value' => round(((float) ($row['disk'] ?? 0)) / (float) $row['maxdisk'] * 100, 1), 'unit' => '%'];
                }
            }
        }
        $type = $device->getMorphClass();
        // A full list of each kind: what the API does not list any more is gone (a deleted guest).
        foreach ([['proxmox_node', $nodes], ['proxmox_guest', $guests]] as [$key, $things]) {
            $upsert = [];
            foreach ($things as $position => [$name, $data]) {
                $upsert[] = [$name, InventoryService::hash($data), $data, $position];
            }
            InventoryService::apply($type, $device->id, $key, $upsert, [], true);
        }
        ValueRecorder::record($type, $device->id, array_merge($values, $host));

        return $online;
    }

    /** Disks (with SMART health) and the packages of the nodes that are online: slow to change. @return array<int, string> notes for the user */
    private static function pollSlow(Device $device, array $nodes): array
    {
        $notes = [];
        $disks = [];
        $updates = [];
        $values = [];
        $disksRead = true;
        $updatesRead = true;
        foreach ($nodes as $node) {
            try {
                foreach ((array) self::request($device, 'GET', '/nodes/'.rawurlencode($node).'/disks/list') as $disk) {
                    $path = (string) ($disk['devpath'] ?? '');
                    if ($path !== '' && count($disks) < 200) {
                        $data = ['node' => $node, 'path' => $path, 'model' => mb_substr((string) ($disk['model'] ?? ''), 0, 100), 'serial' => mb_substr((string) ($disk['serial'] ?? ''), 0, 60),
                            'type' => (string) ($disk['type'] ?? ''), 'size' => (int) ($disk['size'] ?? 0), 'health' => mb_substr((string) ($disk['health'] ?? ''), 0, 40),
                            'wearout' => isset($disk['wearout']) && is_numeric($disk['wearout']) ? (int) $disk['wearout'] : null, 'used' => mb_substr((string) ($disk['used'] ?? ''), 0, 40)];
                        $disks[$node.':'.$path] = $data;
                    }
                }
            } catch (RuntimeException $e) {
                $disksRead = false;
                $notes[] = $e->getMessage();
            }
            try {
                $list = (array) self::request($device, 'GET', '/nodes/'.rawurlencode($node).'/apt/update');
                $values[] = ['key' => 'proxmox.updates', 'name' => $node, 'value' => count($list)];
                foreach ($list as $package) {
                    $name = (string) ($package['Package'] ?? '');
                    if ($name !== '' && count($updates) < self::MAX_UPDATES) {
                        $updates[$node.':'.$name] = ['node' => $node, 'package' => $name, 'title' => mb_substr((string) ($package['Title'] ?? ''), 0, 200),
                            'from' => (string) ($package['OldVersion'] ?? ''), 'to' => (string) ($package['Version'] ?? ''), 'priority' => (string) ($package['Priority'] ?? ''), 'origin' => (string) ($package['Origin'] ?? '')];
                    }
                }
            } catch (RuntimeException $e) {
                $updatesRead = false;
                $notes[] = $e->getMessage();
            }
        }
        $type = $device->getMorphClass();
        // A list that could not be read for one node is left as it was (not emptied).
        foreach ([['proxmox_disk', $disks, $disksRead], ['proxmox_update', $updates, $updatesRead]] as [$key, $things, $read]) {
            if ($read && $nodes !== []) {
                $upsert = [];
                foreach ($things as $name => $data) {
                    $upsert[] = [(string) $name, InventoryService::hash($data), $data];
                }
                InventoryService::apply($type, $device->id, $key, $upsert, [], true);
            }
        }
        ValueRecorder::record($type, $device->id, $values);

        return $notes;
    }

    /**
     * The finished system tasks of the nodes as events (the upid is the identity: a task is stored once).
     *
     * @return array<int, string> notes for the user
     */
    private static function pollTasks(Device $device, array $nodes): array
    {
        $since = now()->subDays(self::TASK_DAYS);
        $known = SecurityEvent::query()->forDevice($device->id)->where('source_type', 'proxmox')->where('occurred_at', '>=', $since->copy()->subHour())->get()
            ->map(fn (SecurityEvent $event) => (string) (($event->data ?? [])['upid'] ?? ''))->filter()->flip()->all();
        $notes = [];
        foreach ($nodes as $node) {
            try {
                $tasks = (array) self::request($device, 'GET', '/nodes/'.rawurlencode($node).'/tasks', ['limit' => self::TASK_LIMIT, 'since' => $since->timestamp]);
            } catch (RuntimeException $e) {
                $notes[] = $e->getMessage();

                continue;
            }
            foreach ($tasks as $task) {
                $upid = (string) ($task['upid'] ?? '');
                // A task that still runs has no end: it is stored when it is over.
                if ($upid === '' || isset($known[$upid]) || ! isset($task['endtime']) || ! is_numeric($task['endtime'])) {
                    continue;
                }
                $status = (string) ($task['status'] ?? '');
                $ok = $status === 'OK' || str_starts_with($status, 'WARNINGS');
                $kind = mb_substr((string) ($task['type'] ?? 'task'), 0, 40);
                $id = mb_substr((string) ($task['id'] ?? ''), 0, 40);
                SecurityEvent::query()->create([
                    'device_id' => $device->id,
                    'type' => $ok ? 'proxmox_task' : 'proxmox_task_failed',
                    'source_type' => 'proxmox',
                    'count' => 1,
                    'message' => mb_substr($node.': '.$kind.($id !== '' ? ' '.$id : '').' - '.($status === '' ? '?' : $status), 0, 255),
                    'occurred_at' => \Illuminate\Support\Carbon::createFromTimestamp((int) $task['endtime']),
                    'data' => ['upid' => mb_substr($upid, 0, 200), 'node' => $node, 'task' => $kind, 'id' => $id, 'status' => mb_substr($status, 0, 200), 'user' => mb_substr((string) ($task['user'] ?? ''), 0, 100)],
                ]);
                $known[$upid] = true;
            }
        }

        return $notes;
    }

    /** The node of the device refreshes its package list (the button of the Updates tab). */
    public static function refreshHostUpdates(Device $device): void
    {
        $node = self::hostNode($device, array_keys(InventoryService::snapshot($device->getMorphClass(), $device->id, 'proxmox_node')));
        if ($node === null) {
            throw new RuntimeException(__('Nothing was read from this host yet.'));
        }
        self::refreshUpdates($device, $node);
    }

    /**
     * Asks a node to refresh its package list (`apt update`; the role needs Sys.Modify). The new list is read at the next poll.
     *
     * @throws RuntimeException
     */
    public static function refreshUpdates(Device $device, string $node): string
    {
        if (! self::enabled($device) || self::name($node) === null) {
            throw new RuntimeException(__('The address or the token of the device is not set.'));
        }
        $upid = self::request($device, 'POST', '/nodes/'.rawurlencode($node).'/apt/update');
        Cache::forget(self::slowKey($device));

        return is_string($upid) ? $upid : '';
    }

    /** A name of a node or a storage as Proxmox allows it (letters, digits, dots, dashes, underscores), else null. */
    private static function name(mixed $value): ?string
    {
        return is_string($value) && preg_match('/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/', $value) === 1 ? $value : null;
    }

    private static function slowKey(Device $device): string
    {
        return 'proxmox-slow.'.$device->id;
    }

    /**
     * Calls the API with the credentials of the window (nothing is saved) and finds out what the token cannot read: the nodes, their load, the disks, the packages, the tasks.
     *
     * @return array{fatal: ?string, missing: array<int, string>} fatal: no answer or the token is refused (nothing can be read); missing: what it cannot read (messages for the user)
     */
    public static function check(Device $device, string $tokenId, string $secret, int $port, bool $verify): array
    {
        self::$override = ['id' => $tokenId, 'secret' => $secret, 'port' => $port, 'verify' => $verify];
        self::$feed = null;
        try {
            try {
                $resources = self::request($device, 'GET', '/cluster/resources');
            } catch (RuntimeException $e) {
                return ['fatal' => $e->getMessage(), 'missing' => []];
            }
            $missing = [];
            $node = null;
            foreach ((array) $resources as $row) {
                if (is_array($row) && ($row['type'] ?? '') === 'node' && ($row['status'] ?? '') === 'online' && self::name($row['node'] ?? null) !== null) {
                    $node ??= $row['node'];
                    if (! isset($row['cpu'], $row['mem'], $row['maxmem'])) {
                        $missing[] = __('The API token cannot read the load of the node :node (the role needs Sys.Audit on /nodes/:node).', ['node' => $row['node']]);
                    }
                }
            }
            if ($node === null) {
                return ['fatal' => __('The token sees no node that is online.'), 'missing' => $missing];
            }
            foreach (['/disks/list', '/apt/update', '/tasks'] as $path) {
                try {
                    self::request($device, 'GET', '/nodes/'.rawurlencode((string) $node).$path, $path === '/tasks' ? ['limit' => 1] : []);
                } catch (RuntimeException $e) {
                    $missing[] = $e->getMessage();
                }
            }

            return ['fatal' => null, 'missing' => array_values(array_unique($missing))];
        } finally {
            self::$override = null;
        }
    }

    /** The next read also does the slow ones (disks, packages): Sync of the device. */
    public static function readAll(Device $device): void
    {
        Cache::forget(self::slowKey($device));
    }

    /** The agent that reads this device for the server, null when none can (no agent, an old one, no key, or SNMP uses the probe). */
    public static function relay(Device $device): ?Device
    {
        if (! self::enabled($device) || \App\Services\SwitchService::reads($device)) {
            return null;
        }
        $relay = $device->pingRelay();

        return $relay !== null && $relay->public_key && version_compare((string) $relay->agent_version, self::AGENT_VERSION, '>=') ? $relay : null;
    }

    /** An agent brought the reading lately: the server does not read it too. */
    public static function agentReads(Device $device): bool
    {
        $at = Cache::get(self::agentKey($device));

        return $at !== null && now()->getTimestamp() - (int) $at <= self::AGENT_FRESH_SECONDS && self::relay($device) !== null;
    }

    /**
     * The probe an agent makes (its steps are GETs over HTTPS, the token sealed to that agent): the resources, and of each node the tasks and, when the slow reads
     * are due, the disks and the packages. Null when this device is not read by an agent.
     *
     * @return array{port: int, tls: bool, verify: bool, headers: string, steps: array<int, array<string, string>>}|null
     */
    public static function probe(Device $device, Device $relay): ?array
    {
        $secret = self::secret($device);
        if (self::relay($device)?->id !== $relay->id || $secret === null) {
            return null;
        }
        $headers = \App\Services\SwitchService::sealFor($relay, ['authorization' => 'PVEAPIToken='.$device->proxmox_token_id.'='.$secret]);
        if ($headers === null) {
            return null;
        }
        $steps = [['method' => 'GET', 'path' => '/api2/json/cluster/resources']];
        $slow = ! Cache::has(self::slowKey($device));
        $since = now()->subDays(self::TASK_DAYS)->timestamp;
        foreach (array_slice(array_keys(InventoryService::snapshot($device->getMorphClass(), $device->id, 'proxmox_node')), 0, 5) as $node) {
            $base = '/api2/json/nodes/'.rawurlencode((string) $node);
            $steps[] = ['method' => 'GET', 'path' => $base.'/tasks?limit='.self::TASK_LIMIT.'&since='.$since];
            if ($slow) {
                $steps[] = ['method' => 'GET', 'path' => $base.'/disks/list'];
                $steps[] = ['method' => 'GET', 'path' => $base.'/apt/update'];
            }
        }

        return ['port' => (int) $device->proxmox_port ?: self::DEFAULT_PORT, 'tls' => true, 'verify' => (string) $device->proxmox_verify === '1', 'headers' => $headers, 'steps' => $steps];
    }

    /**
     * What an agent brought for the probe ({id, status, body, error, bodies: [{path, status, body}]}): read as if the server had asked. A path it was not asked
     * for is dropped.
     */
    public static function ingest(Device $device, array $probe): bool
    {
        if (self::relay($device) === null) {
            return false;
        }
        $feed = [];
        foreach (array_slice((array) ($probe['bodies'] ?? []), 0, 16) as $answer) {
            $path = is_array($answer) && is_string($answer['path'] ?? null) ? $answer['path'] : '';
            if (preg_match('#^/api2/json(/cluster/resources|/nodes/[A-Za-z0-9-]{1,64}/(?:tasks|disks/list|apt/update))(?:\?[A-Za-z0-9=&]*)?$#', $path, $m) !== 1 || ! is_numeric($answer['status'] ?? null) || ! is_string($answer['body'] ?? null)) {
                continue;
            }
            $feed[$m[1]] = ['status' => (int) $answer['status'], 'body' => $answer['body']];
        }
        Cache::put(self::agentKey($device), now()->getTimestamp(), 86400);
        if (! isset($feed['/cluster/resources'])) {
            // The agent could not reach the host: the same error as a failed call of the server.
            $message = __('No answer from Proxmox: :error', ['error' => mb_substr((string) ($probe['error'] ?? __('the agent read nothing')), 0, 160)]);
            Cache::put(self::stateKey($device), ['at' => now()->toIso8601String(), 'ok' => false, 'error' => $message], 86400);
            self::reportErrors($device, [$message]);
            LiveUpdates::device($device->id, 'proxmox');

            return false;
        }

        return self::poll($device, $feed);
    }

    private static function agentKey(Device $device): string
    {
        return 'proxmox-agent.'.$device->id;
    }

    /** A failed read is an error of the device like one the agent logs: the same alert, with Clear. */
    private static function reportErrors(Device $device, array $messages): void
    {
        $now = now()->getTimestamp();
        $device->recordAgentErrors(array_map(fn ($message) => ['message' => 'Proxmox: '.$message, 'count' => 1, 'first' => $now, 'last' => $now], array_values(array_unique($messages))));
    }

    private static function stateKey(Device $device): string
    {
        return 'proxmox-state.'.$device->id;
    }

    /** The uptime in seconds of the node of this device (from its boot time), null before it was read. */
    public static function uptime(Device $device): ?int
    {
        $host = self::hostNode($device, array_keys(InventoryService::snapshot($device->getMorphClass(), $device->id, 'proxmox_node')));
        $boot = $host === null ? null : $device->latestValue('proxmox.node.boot', $host);

        return $boot === null ? null : max(0, now()->getTimestamp() - (int) $boot);
    }

    /** The usage of one disk as the values of a host (DiskUsage): used %, free bytes and the size, named by the disk. */
    private static function diskValues(string $name, float $used, float $total): array
    {
        $used = max(0, min($total, $used));

        return [
            ['key' => 'disk.used_pct', 'name' => mb_substr($name, 0, 128), 'value' => round($used / $total * 100, 1), 'unit' => '%'],
            ['key' => 'disk.free_bytes', 'name' => mb_substr($name, 0, 128), 'value' => (int) ($total - $used), 'unit' => 'bytes'],
            ['key' => 'disk.total_bytes', 'name' => mb_substr($name, 0, 128), 'value' => (int) $total, 'unit' => 'bytes'],
        ];
    }

    /**
     * The volumes of the node of this device as the drives of a host report them (the Drives tab): the root file system and the storages.
     *
     * @return array<int, array{FriendlyName: string, DriveLetter: string, DriveType: int, Size: int, SizeRemaining: int, PercentUsed: float}>
     */
    public static function drives(Device $device): array
    {
        $definitions = $device->valueDefinitions()->whereIn('key', ['disk.used_pct', 'disk.total_bytes'])->where('name', '!=', '')->orderBy('name')->get()->groupBy('name');
        $drives = [];
        foreach ($definitions as $name => $pair) {
            $pct = $pair->firstWhere('key', 'disk.used_pct')?->last_value;
            $total = $pair->firstWhere('key', 'disk.total_bytes')?->last_value;
            if ($pct === null || $total === null || $total <= 0) {
                continue;
            }
            $drives[] = ['FriendlyName' => $name === '/' ? 'Root filesystem' : 'Storage', 'DriveLetter' => (string) $name, 'DriveType' => 3, 'Size' => (int) $total,
                'SizeRemaining' => (int) round($total * (1 - $pct / 100)), 'PercentUsed' => (float) round($pct)];
        }

        return $drives;
    }

    /**
     * The physical disks of the node of this device as the agent reports the health of its disks (the Disk health of the Drives tab, the S.M.A.R.T. alert).
     *
     * @return array{error: ?string, disks: array<int, array>}|null null until the disks were read
     */
    public static function diskHealth(Device $device): ?array
    {
        $disks = InventoryService::snapshot($device->getMorphClass(), $device->id, 'proxmox_disk');
        if ($disks === []) {
            return null;
        }
        $host = self::hostNode($device, array_keys(InventoryService::snapshot($device->getMorphClass(), $device->id, 'proxmox_node')));
        $list = [];
        foreach ($disks as $row) {
            $disk = $row['data'];
            if ($host !== null && ($disk['node'] ?? $host) !== $host) {
                continue;
            }
            $health = strtoupper((string) ($disk['health'] ?? ''));
            $type = strtolower((string) ($disk['type'] ?? ''));
            $list[] = [
                'Device' => (string) ($disk['path'] ?? ''), 'Model' => (string) ($disk['model'] ?? ''), 'Serial' => (string) ($disk['serial'] ?? ''),
                'Protocol' => $type === 'nvme' ? 'NVMe' : '', 'MediaType' => $type === 'hdd' ? 'HDD' : ($type === '' ? '' : 'SSD'), 'Size' => (int) ($disk['size'] ?? 0),
                'Health' => in_array($health, ['PASSED', 'OK'], true) ? 'passed' : ($health === 'FAILED' ? 'failed' : 'unknown'),
                'Temperature' => null, 'PowerOnHours' => null,
                // Proxmox says how much life is left (100 = new).
                'WearPercent' => isset($disk['wearout']) ? max(0, min(100, 100 - (int) $disk['wearout'])) : null,
                'Reallocated' => null, 'Pending' => null, 'MediaErrors' => null, 'Standby' => false,
            ];
        }

        return ['error' => null, 'disks' => $list];
    }

    /**
     * The packages the node of this device can upgrade as the list of the Updates tab of a Linux host (the rows of the apt of an agent: Title is "name version").
     *
     * @return array<int, array{Title: string, Status: string}>
     */
    public static function updates(Device $device): array
    {
        $host = self::hostNode($device, array_keys(InventoryService::snapshot($device->getMorphClass(), $device->id, 'proxmox_node')));
        $rows = [];
        foreach (InventoryService::snapshot($device->getMorphClass(), $device->id, 'proxmox_update') as $row) {
            $update = $row['data'];
            if ($host !== null && ($update['node'] ?? $host) !== $host) {
                continue;
            }
            $rows[] = ['Title' => trim((string) ($update['package'] ?? '').' '.(string) ($update['to'] ?? '')), 'Status' => 'installable'];
        }
        usort($rows, fn (array $a, array $b) => strcmp($a['Title'], $b['Title']));

        return $rows;
    }
}
