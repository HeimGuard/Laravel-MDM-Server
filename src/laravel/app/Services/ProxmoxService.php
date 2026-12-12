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
 * Read only: the token needs the role PVEAuditor (Sys.Audit, VM.Audit, Datastore.Audit). The only write is "Refresh the package list"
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

    /** A token id as Proxmox writes it: user@realm!name. */
    public static function validTokenId(string $id): bool
    {
        return preg_match('/^[A-Za-z0-9._-]{1,64}@[A-Za-z0-9._-]{1,32}![A-Za-z0-9._-]{1,64}$/', $id) === 1;
    }

    /** A secret as Proxmox makes it (a UUID); anything of printable ASCII without `=` and `,` is taken. */
    public static function validSecret(string $secret): bool
    {
        return preg_match('/^[\x21-\x2b\x2d-\x3c\x3e-\x7e]{8,100}$/', $secret) === 1;
    }

    /** Turns reading on (the secret is kept when null) or off (no token id). */
    public static function set(Device $device, ?string $tokenId, ?string $secret, int $port = self::DEFAULT_PORT, bool $verify = false): void
    {
        if ($tokenId === null) {
            $device->forceFill(['proxmox_token_id' => null, 'proxmox_secret' => null, 'proxmox_port' => null, 'proxmox_verify' => null,
                'proxmox_ssh_user' => null, 'proxmox_ssh_port' => null, 'proxmox_ssh_key' => null, 'proxmox_ssh_public' => null, 'proxmox_ssh_hosts' => null])->save();
            self::forget($device);

            return;
        }
        $device->forceFill([
            'proxmox_token_id' => $tokenId,
            'proxmox_secret' => $secret === null ? $device->proxmox_secret : self::storeSecret($secret),
            'proxmox_port' => $port === self::DEFAULT_PORT ? null : $port,
            'proxmox_verify' => $verify ? '1' : null,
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
        $secret = self::secret($device);
        $address = (string) $device->ping_address;
        if ($secret === null || $address === '' || filter_var($address, FILTER_VALIDATE_IP) === false) {
            throw new RuntimeException(__('The address or the token of the device is not set.'));
        }
        $host = str_contains($address, ':') ? '['.$address.']' : $address;
        $port = (int) $device->proxmox_port ?: self::DEFAULT_PORT;
        try {
            $response = Http::withHeaders(['Authorization' => 'PVEAPIToken='.$device->proxmox_token_id.'='.$secret])
                ->withOptions(['verify' => (string) $device->proxmox_verify === '1', 'allow_redirects' => false])
                ->timeout(self::TIMEOUT)->connectTimeout(5)->acceptJson()
                ->send(strtoupper($method), 'https://'.$host.':'.$port.'/api2/json'.$path, $method === 'GET' ? ['query' => $query] : ['form_params' => $query]);
        } catch (Throwable $e) {
            throw new RuntimeException(__('No answer from Proxmox: :error', ['error' => mb_substr($e->getMessage(), 0, 160)]));
        }
        if ($response->status() === 401) {
            throw new RuntimeException(__('Proxmox refused the API token.'));
        }
        if ($response->status() === 403) {
            throw new RuntimeException(__('The API token has no permission for :path.', ['path' => $path]));
        }
        if (! $response->successful()) {
            throw new RuntimeException(__('Proxmox answered :status.', ['status' => $response->status()]));
        }

        return $response->json('data');
    }

    /**
     * Reads the device and stores it. Failed reads of the details (disks, updates, tasks: another permission) do not stop the rest.
     *
     * @return bool whether the node list was read
     */
    public static function poll(Device $device): bool
    {
        if (! self::enabled($device)) {
            return false;
        }
        try {
            $resources = self::request($device, 'GET', '/cluster/resources');
            if (! is_array($resources)) {
                throw new RuntimeException(__('Proxmox answered :status.', ['status' => 200]));
            }
        } catch (RuntimeException $e) {
            Cache::put(self::stateKey($device), ['at' => now()->toIso8601String(), 'ok' => false, 'error' => $e->getMessage()], 86400);
            LiveUpdates::device($device->id, 'proxmox');

            return false;
        }
        $nodes = self::storeResources($device, $resources);
        $notes = [];
        if (Cache::add(self::slowKey($device), true, self::SLOW_SECONDS)) {
            $notes = self::pollSlow($device, $nodes);
        }
        $notes = array_merge($notes, self::pollTasks($device, $nodes));
        Cache::put(self::stateKey($device), ['at' => now()->toIso8601String(), 'ok' => true, 'error' => null, 'notes' => array_values(array_unique($notes))], 86400);
        LiveUpdates::device($device->id, 'proxmox');

        return true;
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
                    $values[] = ['key' => 'proxmox.node.cpu', 'name' => $name, 'value' => round(((float) ($row['cpu'] ?? 0)) * 100, 1), 'unit' => '%'];
                    $values[] = ['key' => 'proxmox.node.mem.used', 'name' => $name, 'value' => (float) ($row['mem'] ?? 0), 'unit' => 'B'];
                    $values[] = ['key' => 'proxmox.node.mem.total', 'name' => $name, 'value' => (float) ($row['maxmem'] ?? 0), 'unit' => 'B'];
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
        ValueRecorder::record($type, $device->id, $values);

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

    // ---- The upgrade of the packages over SSH: the API has no call for it (the web interface of Proxmox opens a shell), and a ping-only host has no agent. ----

    /** The most of the output of the upgrade that is kept (the end of it). */
    private const OUTPUT_TAIL = 4000;

    /** The upgrade can be started from here: a key was made (the user put its public half in authorized_keys of the host). */
    public static function sshEnabled(Device $device): bool
    {
        return $device->isPingOnly && (string) $device->proxmox_ssh_key !== '' && (string) $device->proxmox_ssh_public !== '';
    }

    /** Makes a new key pair for the host and stores it (the private half encrypted, never shown); returns the line for authorized_keys. */
    public static function generateSshKey(Device $device, string $user = 'root', int $port = 22): string
    {
        $pair = SshService::keyPair('heimguard-'.$device->id);
        $device->forceFill([
            'proxmox_ssh_user' => $user === 'root' ? null : $user,
            'proxmox_ssh_port' => $port === 22 ? null : $port,
            'proxmox_ssh_key' => Crypt::encryptString($pair['private']),
            'proxmox_ssh_public' => $pair['public'],
            // A new key is a new connection: the host key is trusted again at the first one.
            'proxmox_ssh_hosts' => null,
        ])->save();

        return $pair['public'];
    }

    public static function removeSshKey(Device $device): void
    {
        $device->forceFill(['proxmox_ssh_user' => null, 'proxmox_ssh_port' => null, 'proxmox_ssh_key' => null, 'proxmox_ssh_public' => null, 'proxmox_ssh_hosts' => null])->save();
    }

    /** The user and the port of the connection; the key is kept. */
    public static function setSsh(Device $device, string $user, int $port): void
    {
        $device->forceFill(['proxmox_ssh_user' => $user === 'root' ? null : $user, 'proxmox_ssh_port' => $port === 22 ? null : $port])->save();
    }

    public static function sshUser(Device $device): string
    {
        return (string) $device->proxmox_ssh_user !== '' ? (string) $device->proxmox_ssh_user : 'root';
    }

    public static function sshPort(Device $device): int
    {
        return (int) $device->proxmox_ssh_port ?: 22;
    }

    public static function validSshUser(string $user): bool
    {
        return preg_match('/^[a-z_][a-z0-9_-]{0,31}$/', $user) === 1;
    }

    /** The host key pinned at the first connection ("ip ssh-rsa SHA256:..."), null before it. */
    public static function hostKey(Device $device): ?string
    {
        return SshService::fingerprint((string) $device->proxmox_ssh_hosts);
    }

    public static function forgetHostKey(Device $device): void
    {
        $device->forceFill(['proxmox_ssh_hosts' => null])->save();
    }

    /** How the last upgrade went: ['node', 'status' => running|ok|failed, 'at', 'message'], null when none was started lately. */
    public static function upgradeState(Device $device): ?array
    {
        return Cache::get(self::upgradeKey($device));
    }

    /** Whether an upgrade of this host is running now. */
    public static function upgrading(Device $device): bool
    {
        return (self::upgradeState($device)['status'] ?? null) === 'running';
    }

    /**
     * Upgrades the packages of the host (`apt-get dist-upgrade`, the way the web interface of Proxmox does it) over SSH. Checks first that the
     * host at the address is the node that was asked for. The result is an event of the device (`proxmox_upgrade` / `proxmox_upgrade_failed`
     * with the end of the output) and the state of the card; the list of packages is read again.
     *
     * @throws RuntimeException when it cannot start (no key, another upgrade runs, not that node)
     */
    public static function upgrade(Device $device, string $node, ?int $userId = null): void
    {
        if (! self::sshEnabled($device) || self::name($node) === null) {
            throw new RuntimeException(__('Make an SSH key for this host first (Proxmox settings).'));
        }
        $lock = Cache::lock('proxmox-upgrade.'.$device->id, 7200);
        if (! $lock->get()) {
            throw new RuntimeException(__('An upgrade of this host is already running.'));
        }
        try {
            $set = fn (string $status, string $message) => Cache::put(self::upgradeKey($device), ['node' => $node, 'status' => $status, 'at' => now()->toIso8601String(), 'message' => $message], 86400);
            $set('running', '');
            LiveUpdates::device($device->id, 'proxmox');
            try {
                $target = self::sshTarget($device);
                $who = SshService::run($target, 'hostname -s', 30);
                self::keepHostKey($device, $who['known_hosts']);
                if ($who['exit'] !== 0) {
                    throw new RuntimeException(__('The SSH connection failed: :error', ['error' => self::tail($who['output'], 300)]));
                }
                if (strcasecmp(trim($who['output']), $node) !== 0) {
                    throw new RuntimeException(__('The host at this address is :host, not :node.', ['host' => mb_substr(trim($who['output']), 0, 64), 'node' => $node]));
                }
                $command = 'export DEBIAN_FRONTEND=noninteractive; apt-get update -qq && apt-get -y -o Dpkg::Options::=--force-confold -o Dpkg::Options::=--force-confdef dist-upgrade 2>&1';
                $run = SshService::run($target, self::sshUser($device) === 'root' ? $command : 'sudo -n sh -c '.escapeshellarg($command), 3600);
                $ok = $run['exit'] === 0;
                $tail = self::tail($run['output'], self::OUTPUT_TAIL);
            } catch (RuntimeException $e) {
                $ok = false;
                $tail = $e->getMessage();
            }
            SecurityEvent::query()->create([
                'device_id' => $device->id,
                'type' => $ok ? 'proxmox_upgrade' : 'proxmox_upgrade_failed',
                'source_type' => 'proxmox',
                'count' => 1,
                'message' => $node.': '.($ok ? __('packages upgraded') : __('the upgrade of the packages failed')),
                'occurred_at' => now(),
                'data' => ['node' => $node, 'task' => 'upgrade', 'status' => $ok ? 'OK' : 'failed', 'output' => $tail, 'user_id' => $userId],
            ]);
            $set($ok ? 'ok' : 'failed', $ok ? '' : self::tail($tail, 300));
            // What is left to upgrade is read again now.
            Cache::forget(self::slowKey($device));
            self::poll($device->fresh());
            LiveUpdates::device($device->id, 'proxmox');
        } finally {
            $lock->release();
        }
    }

    /** @return array{host: string, port: int, user: string, key: string, known_hosts: string} */
    private static function sshTarget(Device $device): array
    {
        try {
            $key = Crypt::decryptString((string) $device->proxmox_ssh_key);
        } catch (Throwable) {
            throw new RuntimeException(__('Make an SSH key for this host first (Proxmox settings).'));
        }

        return ['host' => (string) $device->ping_address, 'port' => self::sshPort($device), 'user' => self::sshUser($device), 'key' => $key, 'known_hosts' => (string) $device->proxmox_ssh_hosts];
    }

    /** The host key seen at the first connection is kept; a later one that differs makes ssh refuse (it is not replaced here). */
    private static function keepHostKey(Device $device, string $knownHosts): void
    {
        if ((string) $device->proxmox_ssh_hosts === '' && trim($knownHosts) !== '') {
            $device->forceFill(['proxmox_ssh_hosts' => $knownHosts])->save();
        }
    }

    private static function tail(string $text, int $length): string
    {
        $text = trim($text);

        return mb_strlen($text) > $length ? '…'.mb_substr($text, -$length) : $text;
    }

    private static function upgradeKey(Device $device): string
    {
        return 'proxmox-upgrade.'.$device->id;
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

    private static function stateKey(Device $device): string
    {
        return 'proxmox-state.'.$device->id;
    }

    /**
     * What the panel of the device shows, from what was stored: nodes with their latest values, guests, disks, updates, the latest events.
     *
     * @return array{nodes: array, guests: array, disks: array, updates: array, storages: array, events: \Illuminate\Support\Collection}
     */
    public static function overview(Device $device): array
    {
        $things = fn (string $key) => collect(InventoryService::snapshot($device->getMorphClass(), $device->id, $key))->map(fn (array $row, string $name) => ['name' => $name] + $row['data'])->values();
        $nodes = $things('proxmox_node')->map(function (array $node) use ($device) {
            $total = $device->latestValue('proxmox.node.mem.total', $node['name']);
            $used = $device->latestValue('proxmox.node.mem.used', $node['name']);

            return $node + [
                'cpu' => $device->latestValue('proxmox.node.cpu', $node['name']),
                'mem_pct' => $total ? round(($used ?? 0) / $total * 100, 1) : null,
                'disk_pct' => $device->latestValue('proxmox.node.disk.used_pct', $node['name']),
                'updates' => $device->latestValue('proxmox.updates', $node['name']),
            ];
        })->all();
        $storages = $device->valueDefinitions()->where('key', 'proxmox.storage.used_pct')->orderBy('name')->get()
            ->map(fn ($definition) => ['name' => $definition->name, 'used_pct' => $definition->last_value, 'at' => $definition->last_at])->all();

        return [
            'nodes' => $nodes,
            'guests' => $things('proxmox_guest')->all(),
            'disks' => $things('proxmox_disk')->all(),
            'updates' => $things('proxmox_update')->all(),
            'storages' => $storages,
            'events' => SecurityEvent::query()->forDevice($device->id)->where('source_type', 'proxmox')->orderByDesc('occurred_at')->limit(15)->get(),
        ];
    }

    /** The device with an MDM agent that is a node of this Proxmox (the same host name): the upgrade of its packages is done there. */
    public static function agentOf(string $node): ?Device
    {
        return Device::query()->where('kind', '!=', 'ping')->whereRaw('lower(name) = ?', [mb_strtolower($node)])->first();
    }
}
