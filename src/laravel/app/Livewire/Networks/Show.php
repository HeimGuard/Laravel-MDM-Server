<?php

namespace App\Livewire\Networks;

use App\Models\NetworkNeighbour;
use App\Models\DeviceCommand;
use App\Models\PortScanResult;
use App\Support\NetworkMap;

/**
 * One network of the map (/networks/{anchor}, NetworkMap::cardUrl): its devices with their addresses
 * and MAC addresses, and the unknown devices its agents see. The actions are those of the networks page.
 */
class Show extends Page
{
    /** NetworkMap::anchor() of the network. */
    public string $network;

    public function mount(string $network): void
    {
        $this->network = $network;
        abort_if($this->found() === null, 404);
    }

    /** Not shown as unknown anymore: every unknown device of the network (Mark as known…). */
    public function ignoreAll(): void
    {
        $ids = collect($this->found()['unknown'] ?? [])->pluck('id')->all();
        NetworkNeighbour::query()->whereKey($ids)->update(['ignored_at' => now()]);
        $this->devicesChanged();
    }

    private function found(): ?array
    {
        return collect(NetworkMap::build()['networks'])->firstWhere('anchor', $this->network);
    }

    public function render()
    {
        $network = $this->found();

        $scan = $network['scan'] ?? null;

        return view('livewire.networks.show', [
            'kinds' => ['lan' => __('LAN'), 'mixed' => __('LAN + Wi-Fi'), 'wifi' => __('Wi-Fi'), 'cellular' => __('Mobile'), 'vpn' => __('VPN')],
            'states' => [
                'up' => ['label' => __('Online'), 'color' => 'success', 'icon' => 'far fa-check-circle'],
                'offline' => ['label' => __('Unreachable'), 'color' => 'secondary', 'icon' => 'fas fa-minus-circle'],
                'warning' => ['label' => __('Warning'), 'color' => 'warning', 'icon' => 'fas fa-exclamation-triangle', 'title' => __('no answer')],
            ],
            'scan' => $scan,
            'command' => $scan && $scan['command'] ? DeviceCommand::find($scan['command']['id']) : null,
            'net' => $network,
            'portScanEnabled' => PortScanResult::enabled(),
            'portScans' => $this->portScans(),
        ])->title($network['cidr'] ?? __('Networks'));
    }
}
