<?php

namespace App\Services;

use App\Models\Device;
use App\Models\InventoryDefinition;
use Illuminate\Support\Collection;

/**
 * The lists of the report of an agent (services, containers, updates, disk health) are the inventory of the device, not part of
 * devices.data: stored when the report is, read in the shape they were sent (Device::data->services, ...), so
 * everything that reads them stays as it was. A list is a kind of inventory (one definition per row, in the order of the
 * report), docker and disk_health also have a definition of their own for what is not a row (the error, the disks).
 */
class ReportInventoryService
{
    /** Sections of the report that are the inventory, and ARP of the agent that is not kept (the network pages have a table of it). */
    public const SECTIONS = ['services', 'docker', 'os_updates', 'packages_updates', 'module_updates', 'disk_health'];

    public const DROPPED = ['neighbours'];

    /** section => the kind of its rows */
    private const ROWS = ['services' => 'service', 'os_updates' => 'os_update', 'packages_updates' => 'package_update', 'module_updates' => 'module_update'];

    /**
     * The report split: [what stays in devices.data, the sections that are the inventory].
     *
     * @return array{0: array, 1: array<string, mixed>}
     */
    public static function split(array $report): array
    {
        $sections = [];
        foreach (self::SECTIONS as $section) {
            if (array_key_exists($section, $report) && $report[$section] !== null) {
                $sections[$section] = $report[$section];
            }
        }

        return [array_diff_key($report, array_flip([...self::SECTIONS, ...self::DROPPED])), $sections];
    }

    /**
     * Stores the sections of a report: a list that is not there is gone, a row that is not in it is gone.
     *
     * @param  array<string, mixed>  $sections  from split(); a section that is missing is gone
     */
    public static function store(Device $device, array $sections): void
    {
        $type = $device->getMorphClass();
        foreach (self::SECTIONS as $section) {
            $value = $sections[$section] ?? null;
            if (isset(self::ROWS[$section])) {
                InventoryService::apply($type, $device->id, self::ROWS[$section], self::rows($section, $value), [], true);

                continue;
            }
            // docker: the error (if any) and the containers; disk_health: the one record with the disks.
            if ($section === 'docker') {
                $marker = is_array($value) ? array_diff_key($value, ['containers' => 1]) : null;
                InventoryService::apply($type, $device->id, 'docker', $marker === null ? [] : [['', InventoryService::hash($marker), $marker]], [], true);
                InventoryService::apply($type, $device->id, 'container', self::rows('docker', is_array($value) ? ($value['containers'] ?? []) : null), [], true);
            } else {
                InventoryService::apply($type, $device->id, 'disk_health', is_array($value) ? [['', InventoryService::hash($value), $value]] : [], [], true);
            }
        }
    }

    /**
     * The states of services and containers an agent sends with its heartbeat (name => running / stopped / failed, ...): what changed
     * is a change of the thing (a sample of its history). The state lists every thing, so one that is not in it is gone, one that is
     * not known yet is added with its name only, and a changed one loses the status text of the report. A state of containers
     * means the agent reads them again: the error of the report is cleared.
     *
     * @param  array{services?: array<string, string>, containers?: array<string, string>}  $state
     */
    public static function applyLiveStates(int $deviceId, array $state): void
    {
        $type = (new Device)->getMorphClass();
        foreach (['services' => 'service', 'containers' => 'container'] as $list => $kind) {
            if (! isset($state[$list]) || ! is_array($state[$list])) {
                continue;
            }
            $current = InventoryService::snapshot($type, $deviceId, $kind);
            $upsert = [];
            foreach ($state[$list] as $name => $newState) {
                $name = (string) $name;
                $stored = $current[$name]['data'] ?? null;
                // The report says "running" with a status text for a container whose health check fails; the heartbeats call it "unhealthy".
                $storedState = $stored === null ? null : (($stored['State'] ?? null) === 'running' && str_contains((string) ($stored['Status'] ?? ''), '(unhealthy)') ? 'unhealthy' : ($stored['State'] ?? null));
                if ($stored !== null && $storedState === $newState) {
                    continue;
                }
                $data = ($current[$name]['data'] ?? ['Name' => $name]);
                $data['State'] = $newState;
                unset($data['Status'], $data['Health']);
                $upsert[] = [$name, InventoryService::hash($data), $data];
            }
            InventoryService::apply($type, $deviceId, $kind, $upsert, array_values(array_diff(array_keys($current), array_map('strval', array_keys($state[$list])))), false);
        }
        if (isset($state['containers']) && is_array($state['containers'])) {
            $marker = InventoryService::snapshot($type, $deviceId, 'docker')['']['data'] ?? [];
            unset($marker['error']);
            InventoryService::record($type, $deviceId, 'docker', '', $marker);
        }
    }

    /** @return array<int, array{0: string, 1: string, 2: array, 3: int}> [name, hash, row, position] */
    private static function rows(string $section, mixed $list): array
    {
        $items = [];
        $names = [];
        foreach (self::asList($list) as $position => $row) {
            $row = is_array($row) ? $row : ['Value' => $row];
            $hash = InventoryService::hash($row);
            // A service or a container is named by its Name; an update by what it is (a row twice is one).
            $name = in_array($section, ['services', 'docker'], true) && is_string($row['Name'] ?? null) && $row['Name'] !== '' ? mb_substr($row['Name'], 0, 128) : $hash;
            if (isset($names[$name])) {
                $name = $hash.'-'.$position;
            }
            $names[$name] = true;
            $items[] = [$name, $hash, $row, $position];
        }

        return $items;
    }

    /** The rows of a section as the agents send them: a list, or (PowerShell turns a list of one into the row itself) one row. */
    private static function asList(mixed $list): array
    {
        if (! is_array($list)) {
            return [];
        }

        return array_is_list($list) ? $list : [$list];
    }

    /**
     * One section of a device as it was reported (decoded like json_decode: objects), null when the device has none.
     */
    public static function read(Device $device, string $section): mixed
    {
        return self::compose($section, self::definitions([$device->id], $section)[$device->id] ?? []);
    }

    /**
     * The sections of many devices in one query: [device id => [section => value]].
     *
     * @param  Collection<int, Device>  $devices
     * @param  array<int, string>  $sections
     * @return array<int, array<string, mixed>>
     */
    public static function readMany(iterable $devices, array $sections = self::SECTIONS): array
    {
        $ids = collect($devices)->pluck('id')->all();
        $definitions = self::definitions($ids, ...$sections);
        $all = [];
        foreach ($ids as $id) {
            foreach ($sections as $section) {
                $all[$id][$section] = self::compose($section, $definitions[$id] ?? []);
            }
        }

        return $all;
    }

    /**
     * The current rows of the sections, by device and kind. Plain rows, not models: a list of many devices reads tens of
     * thousands of them, and hydrating each one (and filtering them once per section) cost more than the query.
     *
     * @return array<int, array<string, array<int, string>>> [device id => [kind => [JSON of a row, ...]]] in the order of the report
     */
    private static function definitions(array $ids, string ...$sections): array
    {
        $kinds = [];
        foreach ($sections as $section) {
            array_push($kinds, ...(isset(self::ROWS[$section]) ? [self::ROWS[$section]] : ($section === 'docker' ? ['docker', 'container'] : ['disk_health'])));
        }
        if ($ids === [] || $kinds === []) {
            return [];
        }
        $found = [];
        foreach (array_chunk($ids, 500) as $chunk) {
            $rows = InventoryDefinition::query()->where('inventorable_type', (new Device)->getMorphClass())->whereIn('inventorable_id', $chunk)
                ->whereIn('key', array_unique($kinds))->whereNotNull('last_data')->orderByRaw('case when position is null then 1 else 0 end')->orderBy('position')->orderBy('id')
                ->toBase()->get(['inventorable_id', 'key', 'last_data']);
            foreach ($rows as $row) {
                $found[$row->inventorable_id][$row->key][] = (string) $row->last_data;
            }
        }

        return $found;
    }

    /** @param  array<string, array<int, string>>  $kinds  the JSON of the rows of one device by kind */
    private static function compose(string $section, array $kinds): mixed
    {
        // Decoded as objects once, not into arrays and through JSON again: a list of many devices has thousands of rows.
        $decode = fn (array $rows) => array_map(fn (string $row) => json_decode($row), $rows);

        return match ($section) {
            'docker' => isset($kinds['docker']) ? (object) ((array) json_decode($kinds['docker'][0]) + ['containers' => $decode($kinds['container'] ?? [])]) : null,
            'disk_health' => isset($kinds['disk_health']) ? json_decode($kinds['disk_health'][0]) : null,
            default => isset($kinds[self::ROWS[$section]]) ? $decode($kinds[self::ROWS[$section]]) : null,
        };
    }
}
