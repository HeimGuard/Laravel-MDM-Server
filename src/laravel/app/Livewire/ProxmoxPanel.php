<?php

namespace App\Livewire;

use App\Jobs\UpgradeProxmox;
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

    /** Upgrades the packages of the host over SSH (a job: it takes minutes). */
    public function upgrade(string $node): void
    {
        $device = Device::query()->where('kind', 'ping')->findOrFail($this->deviceId);
        $known = array_column(ProxmoxService::overview($device)['nodes'], 'name');
        if (! ProxmoxService::sshEnabled($device) || ! in_array($node, $known, true)) {
            $this->failed = true;
            $this->message = __('Make an SSH key for this host first (Proxmox settings).');
        } elseif (ProxmoxService::upgrading($device)) {
            $this->failed = true;
            $this->message = __('An upgrade of this host is already running.');
        } else {
            Audit::device($device, 'settings', __('Upgrade of the packages of :node started', ['node' => $node]));
            UpgradeProxmox::dispatch($device->id, $node, auth()->id());
            $this->failed = false;
            $this->message = __('The upgrade runs on the host; the result is shown here and in the events.');
        }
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
            'upgrade' => ProxmoxService::upgradeState($device),
            'sshEnabled' => ProxmoxService::sshEnabled($device),
            'overview' => ProxmoxService::enabled($device) ? ProxmoxService::overview($device) : null,
        ]);
    }
}
