<?php

namespace App\Http\Controllers\Api\V1;

use App\Http\Controllers\Controller;
use App\Models\AlertEvent;
use App\Models\Device;
use App\Models\DeviceCommand;
use App\Models\InventoryDefinition;
use App\Models\NetworkNeighbour;
use App\Models\NetworkSite;
use App\Models\ScriptRun;
use App\Models\SecurityEvent;
use App\Models\SecurityFinding;
use App\Models\ValueDefinition;
use App\Services\ApiRedactionService;
use Illuminate\Contracts\Pagination\LengthAwarePaginator;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Carbon;
use Throwable;

/**
 * The read-only API of the portal (`/api/v1`, GET only, a user token: Profile > API). Everything around the devices, nothing
 * that is a secret: no device token, key or certificate, no passwords or SNMP communities (settings of a switch, steps of a
 * probe), no command parameters, no script text or output. Every resource names the fields it returns; the free-form JSON
 * (the report, inventory, findings, events) also goes through ApiRedactionService. Contract: docs/api.md.
 */
class ReadController extends Controller
{
    private const MAX_PER_PAGE = 200;

    public function index(): JsonResponse
    {
        return response()->json(['version' => 1, 'read_only' => true, 'endpoints' => [
            'GET /api/v1/devices', 'GET /api/v1/devices/{id}', 'GET /api/v1/devices/{id}/values', 'GET /api/v1/devices/{id}/values/history',
            'GET /api/v1/devices/{id}/inventory', 'GET /api/v1/devices/{id}/events', 'GET /api/v1/devices/{id}/findings',
            'GET /api/v1/devices/{id}/alerts', 'GET /api/v1/devices/{id}/commands', 'GET /api/v1/devices/{id}/script-runs',
            'GET /api/v1/events', 'GET /api/v1/findings', 'GET /api/v1/alerts', 'GET /api/v1/sites', 'GET /api/v1/neighbours',
        ]]);
    }

    /** Devices; filters `kind` (agent, ping), `tag`, `search` (name, friendly name, OS), `online` (1 / 0). */
    public function devices(Request $request): JsonResponse
    {
        $query = Device::query()->orderBy('id');
        if ($request->filled('kind')) {
            $query->where('kind', (string) $request->query('kind'));
        }
        if ($request->filled('search')) {
            $term = '%'.$request->query('search').'%';
            $query->where(fn (Builder $q) => $q->whereLike('name', $term)->orWhereLike('friendly_name', $term)->orWhereLike('os', $term));
        }
        $devices = $query->get();
        if ($request->filled('tag')) {
            $devices = $devices->filter(fn (Device $device) => $device->hasTag((string) $request->query('tag')));
        }
        if ($request->filled('online')) {
            $online = filter_var($request->query('online'), FILTER_VALIDATE_BOOLEAN);
            $devices = $devices->filter(fn (Device $device) => ! $device->offline === $online);
        }
        $page = max(1, (int) $request->query('page', 1));
        $per = $this->perPage($request);
        $slice = $devices->values()->slice(($page - 1) * $per, $per);

        return response()->json([
            'data' => $slice->map(fn (Device $device) => $this->deviceRow($device, false))->values()->all(),
            'meta' => ['page' => $page, 'per_page' => $per, 'total' => $devices->count()],
        ]);
    }

    private function deviceRow(Device $device, bool $detail): array
    {
        $row = [
            'id' => $device->id,
            'kind' => $device->kind,
            'name' => $device->name,
            'friendly_name' => $device->friendly_name,
            'display_name' => $device->display_name,
            'os' => $device->os,
            // A ping-only device has no agent: no platform (the column has a default) and nothing to update.
            'platform' => $device->kind === 'ping' ? null : $device->platform,
            'type' => $device->type,
            'tags' => $device->tags ?? [],
            'agent_version' => $device->agent_version,
            'agent_outdated' => $device->kind !== 'ping' && $device->agent_outdated,
            'online' => ! $device->offline,
            'last_seen_at' => $device->last_seen_at?->toIso8601String(),
            'public_ip' => $device->public_ip,
            'signed' => $device->public_key !== null,
            'created_at' => $device->created_at?->toIso8601String(),
            'updated_at' => $device->updated_at?->toIso8601String(),
        ];
        if (! $detail) {
            return $row;
        }
        $row['lan'] = $device->kind === 'ping'
            ? ['address' => $device->ping_address, 'prefix' => $device->ping_prefix, 'mac' => $device->ping_mac, 'via_device_id' => $device->ping_via_id]
            : ['address' => $device->wake_address, 'prefix' => $device->wake_prefix, 'mac' => $device->wake_mac];
        $row['switch'] = ['device_id' => $device->switch_id, 'port' => $device->switch_port, 'remote_port' => $device->switch_remote_port];
        $row['live_state'] = ApiRedactionService::clean($device->live_state);
        $row['report'] = ApiRedactionService::clean(json_decode((string) $device->getRawOriginal('data'), true) ?: null);

        return $row;
    }

    /** One device with its report (`machine`: hardware, drives, networks), settings without passwords. */
    public function showDevice(Device $device): JsonResponse
    {
        return response()->json(['data' => $this->deviceRow($device, true)]);
    }

    /** The current measured values (cpu, memory, disks, ping ...). */
    public function values(Device $device): JsonResponse
    {
        return response()->json(['data' => $device->valueDefinitions()->orderBy('key')->orderBy('name')->get()->map(fn (ValueDefinition $value) => [
            'key' => $value->key, 'name' => $value->name, 'unit' => $value->unit, 'value' => $value->last_value, 'at' => $value->last_at?->toIso8601String(),
        ])->all()]);
    }

    /** The history of one value: `key` (required), `name`, `since` (a date), `limit` (1000 at most, the newest). */
    public function valueHistory(Request $request, Device $device): JsonResponse
    {
        $request->validate(['key' => 'required|string|max:100', 'name' => 'nullable|string|max:255', 'since' => 'nullable|date', 'limit' => 'nullable|integer|min:1|max:1000']);
        $since = $request->filled('since') ? Carbon::parse((string) $request->query('since')) : null;
        $samples = $device->valueHistory((string) $request->query('key'), (string) $request->query('name', ''), $since)
            ->reorder('recorded_at', 'desc')->limit((int) $request->query('limit', 1000))->get()->reverse()->values();

        return response()->json(['data' => $samples->map(fn ($sample) => ['at' => $sample->recorded_at->toIso8601String(), 'value' => $sample->value])->all()]);
    }

    /** What the device has: services, containers, software, users, ports, updates ... `kind` filters by the kind. */
    public function inventory(Request $request, Device $device): JsonResponse
    {
        $query = $device->inventoryDefinitions()->whereNotNull('last_data')->orderBy('key')->orderBy('position')->orderBy('name');
        if ($request->filled('kind')) {
            $query->where('key', (string) $request->query('kind'));
        }

        return response()->json(['data' => $query->get()->map(fn (InventoryDefinition $item) => [
            'kind' => $item->key, 'name' => $item->name, 'data' => ApiRedactionService::clean($item->last_data), 'at' => $item->last_at?->toIso8601String(),
        ])->all()]);
    }

    /** Events (sign-ins, offline ...); filters `type`, `since`. */
    public function deviceEvents(Request $request, Device $device): JsonResponse
    {
        return $this->events($request, $device);
    }

    public function events(Request $request, ?Device $device = null): JsonResponse
    {
        $query = SecurityEvent::query()->when($device, fn (Builder $q) => $q->forDevice($device->id))->orderByDesc('occurred_at')->orderByDesc('id');
        if ($request->filled('type')) {
            $query->where('type', (string) $request->query('type'));
        }
        $this->since($request, $query, 'occurred_at');

        return $this->page($request, $query, fn (SecurityEvent $event) => [
            'id' => $event->id, 'device_id' => $event->eventable_type === (new Device)->getMorphClass() ? $event->eventable_id : null,
            'type' => $event->type, 'source_type' => $event->source_type, 'message' => $event->message, 'count' => $event->count,
            'occurred_at' => $event->occurred_at?->toIso8601String(), 'data' => ApiRedactionService::clean($event->data),
        ]);
    }

    /** Security findings; filters `status` (open: needs attention, like the Security page; stale: the device has not reported; resolved), `severity`. */
    public function deviceFindings(Request $request, Device $device): JsonResponse
    {
        return $this->findings($request, $device);
    }

    public function findings(Request $request, ?Device $device = null): JsonResponse
    {
        $query = SecurityFinding::query()->when($device, fn (Builder $q) => $q->where('device_id', $device->id))->orderByDesc('last_seen_at')->orderByDesc('id');
        // Open is what needs attention, as on the Security page: not resolved, not acknowledged and not stale (a device that has not
        // reported for security_stale_days keeps its findings, they are asked with status=stale).
        if ($request->query('status') === 'open') {
            $query->active();
        } elseif ($request->query('status') === 'stale') {
            $query->whereNull('resolved_at')->whereNotNull('stale_at');
        } elseif ($request->query('status') === 'resolved') {
            $query->whereNotNull('resolved_at');
        }
        if ($request->filled('severity')) {
            $query->where('severity', (string) $request->query('severity'));
        }

        return $this->page($request, $query, fn (SecurityFinding $finding) => [
            'id' => $finding->id, 'device_id' => $finding->device_id, 'target_ip' => $finding->target_ip, 'target_mac' => $finding->target_mac,
            'network' => $finding->network, 'site' => $finding->site, 'rule_id' => $finding->security_rule_id, 'severity' => $finding->severity,
            'message' => $finding->message, 'details' => ApiRedactionService::clean($finding->details), 'occurrences' => $finding->occurrences,
            'first_seen_at' => $finding->first_seen_at?->toIso8601String(), 'last_seen_at' => $finding->last_seen_at?->toIso8601String(),
            'resolved_at' => $finding->resolved_at?->toIso8601String(), 'acknowledged_at' => $finding->acknowledged_at?->toIso8601String(),
            'stale_at' => $finding->stale_at?->toIso8601String(),
        ]);
    }

    /** Alerts; filter `status` (open, resolved). */
    public function deviceAlerts(Request $request, Device $device): JsonResponse
    {
        return $this->alerts($request, $device);
    }

    public function alerts(Request $request, ?Device $device = null): JsonResponse
    {
        $query = AlertEvent::query()->when($device, fn (Builder $q) => $q->where('device_id', $device->id))->orderByDesc('triggered_at')->orderByDesc('id');
        if ($request->query('status') === 'open') {
            $query->whereNull('resolved_at');
        } elseif ($request->query('status') === 'resolved') {
            $query->whereNotNull('resolved_at');
        }

        return $this->page($request, $query, fn (AlertEvent $alert) => [
            'id' => $alert->id, 'device_id' => $alert->device_id, 'rule_id' => $alert->alert_rule_id, 'message' => $alert->message, 'value' => $alert->value,
            'triggered_at' => $alert->triggered_at?->toIso8601String(), 'resolved_at' => $alert->resolved_at?->toIso8601String(),
        ]);
    }

    /** The commands sent to the device: what, how it went. Not their parameters. Filter `status`. */
    public function commands(Request $request, Device $device): JsonResponse
    {
        $query = $device->commands()->orderByDesc('id');
        if ($request->filled('status')) {
            $query->where('status', (string) $request->query('status'));
        }

        return $this->page($request, $query, fn (DeviceCommand $command) => [
            'id' => $command->id, 'command' => $command->command, 'target' => $command->target, 'status' => $command->status, 'progress' => $command->progress,
            'message' => $command->message, 'created_at' => $command->created_at?->toIso8601String(), 'sent_at' => $command->sent_at?->toIso8601String(),
            'started_at' => $command->started_at?->toIso8601String(), 'finished_at' => $command->finished_at?->toIso8601String(),
        ]);
    }

    /** The runs of the scripts on the device: status and times, never the script or its output. */
    public function scriptRuns(Request $request, Device $device): JsonResponse
    {
        return $this->page($request, $device->scriptRuns()->orderByDesc('id'), fn (ScriptRun $run) => [
            'id' => $run->id, 'script_id' => $run->script_id, 'version' => $run->version, 'mode' => $run->mode, 'status' => $run->status,
            'issued_at' => $run->issued_at?->toIso8601String(), 'sent_at' => $run->sent_at?->toIso8601String(), 'finished_at' => $run->finished_at?->toIso8601String(),
        ]);
    }

    /** The public addresses (sites) the devices are seen behind. */
    public function sites(Request $request): JsonResponse
    {
        return $this->page($request, NetworkSite::query()->orderBy('id'), fn (NetworkSite $site) => [
            'id' => $site->id, 'address' => $site->address, 'last_seen_at' => $site->last_seen_at?->toIso8601String(),
        ]);
    }

    /** The hosts seen in the networks (the ARP tables of the agents); filters `site`, `network`. */
    public function neighbours(Request $request): JsonResponse
    {
        $query = NetworkNeighbour::query()->orderBy('id');
        foreach (['site', 'network'] as $filter) {
            if ($request->filled($filter)) {
                $query->where($filter, (string) $request->query($filter));
            }
        }

        return $this->page($request, $query, fn (NetworkNeighbour $host) => [
            'id' => $host->id, 'site' => $host->site, 'network' => $host->network, 'mac' => $host->mac, 'ip' => $host->ip, 'hostname' => $host->hostname,
            'seen_by' => $host->seen_by, 'first_seen_at' => $host->first_seen_at?->toIso8601String(), 'last_seen_at' => $host->last_seen_at?->toIso8601String(),
            'ignored' => $host->ignored_at !== null,
        ]);
    }

    private function perPage(Request $request): int
    {
        return max(1, min(self::MAX_PER_PAGE, (int) $request->query('per_page', 50)));
    }

    private function since(Request $request, Builder $query, string $column): void
    {
        if (! $request->filled('since')) {
            return;
        }
        try {
            $query->where($column, '>=', Carbon::parse((string) $request->query('since')));
        } catch (Throwable) {
            abort(422, 'since must be a date');
        }
    }

    /** A page of a query as {data, meta}; `page`, `per_page` (200 at most). */
    private function page(Request $request, $query, callable $row): JsonResponse
    {
        /** @var LengthAwarePaginator $paginator */
        $paginator = $query->paginate($this->perPage($request));

        return response()->json([
            'data' => collect($paginator->items())->map($row)->values()->all(),
            'meta' => ['page' => $paginator->currentPage(), 'per_page' => $paginator->perPage(), 'total' => $paginator->total()],
        ]);
    }
}
