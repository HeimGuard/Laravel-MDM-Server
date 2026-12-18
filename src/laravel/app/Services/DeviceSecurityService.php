<?php

namespace App\Services;

use App\Models\PortScanResult;
use App\Models\SecurityInventory;

/** What the security tab of a device lists from its inventory and from the last port scan of another host. */
class DeviceSecurityService
{
    /** @return array<string, mixed> the variables of livewire.device-security */
    public static function view(?SecurityInventory $inventory, ?PortScanResult $scan): array
    {
        $data = $inventory?->data ?? [];
        $posture = array_filter($data['posture'] ?? [], fn ($value) => $value !== null);

        // Ports a scan from another host reached (the Open ports card of the overview): those the agent lists get a mark,
        // those it does not list are added (a host without an agent has only these).
        $outside = collect($scan?->ports ?? [])->keyBy(fn ($port) => (int) $port['port']);
        $listening = $data['listening'] ?? [];
        $known = collect($listening)->map(fn ($item) => (int) ($item['Port'] ?? 0))->all();
        $onlyOutside = $outside->reject(fn ($port, $number) => in_array($number, $known, true))
            ->map(fn ($port) => ['Protocol' => 'tcp', 'Address' => '', 'Port' => $port['port'], 'Process' => $port['service'] ?? '', 'outsideOnly' => true])->values()->all();
        $listening = array_merge($listening, $onlyOutside);

        return [
            'posture' => $posture,
            'lists' => [
                'posture' => [__('Settings'), count($posture)],
                'listening' => [__('Open ports'), count($listening)],
                'os' => [__('Operating system'), count($data['os'] ?? [])],
                'admins' => [__('Administrators'), count($data['admins'] ?? [])],
                'startup' => [__('Startup'), count($data['startup'] ?? [])],
                'software' => [__('Software'), count($data['software'] ?? [])],
                'processes' => [__('Processes'), count($data['processes'] ?? [])],
            ],
            'columns' => [
                'listening' => ['Protocol', 'Address', 'Port', 'Process'],
                'os' => ['Name', 'Version', 'Kernel'],
                'admins' => ['Name', 'Source', 'Enabled'],
                'startup' => ['Name', 'Location', 'Command'],
                'software' => ['Name', 'Version', 'Publisher', 'Source'],
                'processes' => ['Name', 'User', 'Path', 'CommandLine'],
            ],
            'outside' => $outside,
            'listening' => $listening,
        ];
    }
}
