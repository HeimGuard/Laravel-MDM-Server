<?php

namespace App\Livewire;

use App\Models\Device;
use App\Services\ProxmoxService;
use App\Support\Audit;
use Livewire\Attributes\On;
use Livewire\Component;
use RuntimeException;

/** What the server reads from the Proxmox API of a ping-only device (ProxmoxService): the card on the page of the device. */
class ProxmoxPanel extends Component
{
    public int $deviceId;

    public ?string $message = null;

    public bool $failed = false;

    #[On('ping-settings-saved')]
    public function refresh(): void {}

    /** Live update (resources/js/live.js): this device changed. */
    #[On('device-changed.{deviceId}')]
    public function deviceChanged(): void {}

    /** Reads the API now, without waiting for the minute. */
    public function readNow(): void
    {
        $device = Device::query()->where('kind', 'ping')->findOrFail($this->deviceId);
        $this->failed = ! ProxmoxService::poll($device);
        $this->message = $this->failed ? (ProxmoxService::state($device)['error'] ?? null) : __('Read.');
    }

    /** Asks a node for a new list of packages (apt update). */
    public function refreshUpdates(string $node): void
    {
        $device = Device::query()->where('kind', 'ping')->findOrFail($this->deviceId);
        try {
            ProxmoxService::refreshUpdates($device, $node);
            Audit::device($device, 'settings', __('The package list of :node is refreshed', ['node' => $node]));
            $this->failed = false;
            $this->message = __('The node refreshes its package list; the new one is read within ten minutes.');
        } catch (RuntimeException $e) {
            $this->failed = true;
            $this->message = $e->getMessage();
        }
    }

    public function render()
    {
        $device = Device::query()->where('kind', 'ping')->findOrFail($this->deviceId);

        return view('livewire.proxmox-panel', [
            'device' => $device,
            'enabled' => ProxmoxService::enabled($device),
            'state' => ProxmoxService::state($device),
            'overview' => ProxmoxService::enabled($device) ? ProxmoxService::overview($device) : null,
        ]);
    }
}
