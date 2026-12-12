<?php

namespace App\Livewire;

use App\Models\Device;
use App\Services\ProxmoxService;
use App\Support\Audit;
use App\Support\LiveUpdates;
use Livewire\Component;
use SteelAnts\LaravelBoilerplate\Attributes\AllowInModal;

/**
 * The Proxmox VE API token of a ping-only device (from the device menu, next to SNMP): the server reads CPU, memory, disks, updates and the
 * system tasks of the host with it (ProxmoxService). An empty token id turns reading off (the device stays).
 */
#[AllowInModal]
class ProxmoxSettings extends Component
{
    public int $deviceId;

    public string $tokenId = '';

    public string $secret = '';

    public bool $hasSecret = false;

    public int $port = ProxmoxService::DEFAULT_PORT;

    public bool $verify = false;

    /** Which node of the cluster this device is (empty: the only node, else the first). */
    public string $node = '';

    /** The token was checked and cannot read everything: the next Save keeps it anyway. */
    public bool $weak = false;

    public function mount(int $deviceId): void
    {
        $device = Device::query()->where('kind', 'ping')->findOrFail($deviceId);
        // A device that is read as a TP-Link switch is not a Proxmox host (the item is not in its menu).
        abort_if((string) $device->switch_type === \App\Services\SwitchService::TPLINK, 404);
        $this->deviceId = $device->id;
        $reading = ProxmoxService::enabled($device);
        $this->tokenId = $reading ? (string) $device->proxmox_token_id : '';
        $this->hasSecret = $reading;
        $this->port = $reading ? ((int) $device->proxmox_port ?: ProxmoxService::DEFAULT_PORT) : ProxmoxService::DEFAULT_PORT;
        $this->verify = $reading && (string) $device->proxmox_verify === '1';
        $this->node = $reading ? (string) $device->proxmox_node : '';
    }

    public function save(): void
    {
        $this->resetErrorBag();
        $device = Device::query()->where('kind', 'ping')->findOrFail($this->deviceId);
        $reading = ProxmoxService::enabled($device);
        $tokenId = trim($this->tokenId);
        if ($tokenId === '') {
            if ($reading || (string) $device->proxmox_token_id !== '') {
                ProxmoxService::set($device, null, null);
                $this->changed($device);
            }
            $this->dispatch('closeModal');

            return;
        }
        $secret = trim($this->secret) !== '' ? trim($this->secret) : null;
        if (! ProxmoxService::validTokenId($tokenId)) {
            $this->addError('tokenId', __('Enter the API token id as Proxmox shows it: user@realm!name.'));

            return;
        }
        if (($secret === null && ! $reading) || ($secret !== null && ! ProxmoxService::validSecret($secret))) {
            $this->addError('secret', __('Enter the secret of the API token.'));

            return;
        }
        if ($this->port < 1 || $this->port > 65535) {
            $this->addError('port', __('Enter a port from 1 to 65535.'));

            return;
        }
        // The token is tried before it is kept: what it cannot read is said now, not days later in an alert.
        $check = ProxmoxService::check($device, $tokenId, $secret ?? (string) ProxmoxService::secret($device), $this->port, $this->verify);
        if ($check['fatal'] !== null) {
            $this->weak = false;
            $this->addError('secret', $check['fatal']);

            return;
        }
        if ($check['missing'] !== [] && ! $this->weak) {
            $this->weak = true;
            $this->addError('tokenId', __('The API token cannot read everything: :list Press Save again to keep it anyway.', ['list' => implode(' ', $check['missing'])]));

            return;
        }
        ProxmoxService::set($device, $tokenId, $secret, $this->port, $this->verify, $this->node !== '' ? $this->node : null);
        $this->changed($device);
        $this->dispatch('closeModal');
    }

    /** Another token or address is another check. */
    public function updated(string $name): void
    {
        $this->weak = false;
    }

    private function changed(Device $device): void
    {
        // The secret is never in the audit.
        Audit::device($device, 'settings', __('Proxmox settings changed'));
        LiveUpdates::device($device->id, 'settings');
        $this->dispatch('ping-settings-saved');
    }

    public function render()
    {
        $device = Device::query()->where('kind', 'ping')->findOrFail($this->deviceId);

        return view('livewire.proxmox-settings', [
            // The nodes it has read: with more than one the device says which one it is.
            // The web interface of the host, for the steps of the token.
            'uiUrl' => filter_var((string) $device->ping_address, FILTER_VALIDATE_IP) !== false
                ? 'https://'.(str_contains((string) $device->ping_address, ':') ? '['.$device->ping_address.']' : $device->ping_address).':'.($this->port >= 1 && $this->port <= 65535 ? $this->port : ProxmoxService::DEFAULT_PORT).'/'
                : null,
            'nodes' => array_keys(\App\Services\InventoryService::snapshot($device->getMorphClass(), $device->id, 'proxmox_node')),
        ]);
    }
}
