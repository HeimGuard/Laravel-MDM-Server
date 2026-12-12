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

    /** The upgrade over SSH: the user and port of the connection, the public half of the key the server made (for authorized_keys of the host), the host key pinned. */
    public string $sshUser = 'root';

    public int $sshPort = 22;

    public string $publicKey = '';

    public string $hostKey = '';

    public function mount(int $deviceId): void
    {
        $device = Device::query()->where('kind', 'ping')->findOrFail($deviceId);
        $this->deviceId = $device->id;
        $reading = ProxmoxService::enabled($device);
        $this->tokenId = $reading ? (string) $device->proxmox_token_id : '';
        $this->hasSecret = $reading;
        $this->port = $reading ? ((int) $device->proxmox_port ?: ProxmoxService::DEFAULT_PORT) : ProxmoxService::DEFAULT_PORT;
        $this->verify = $reading && (string) $device->proxmox_verify === '1';
        $this->loadSsh($device);
    }

    private function loadSsh(Device $device): void
    {
        $this->sshUser = ProxmoxService::sshUser($device);
        $this->sshPort = ProxmoxService::sshPort($device);
        $this->publicKey = (string) $device->proxmox_ssh_public;
        $this->hostKey = (string) ProxmoxService::hostKey($device);
    }

    /** Makes the key pair for the upgrade: the private half stays encrypted on the server, the public one is shown to put into authorized_keys of the host. */
    public function generateKey(): void
    {
        $this->resetErrorBag();
        if (! $this->validSsh()) {
            return;
        }
        $device = Device::query()->where('kind', 'ping')->findOrFail($this->deviceId);
        ProxmoxService::generateSshKey($device, trim($this->sshUser), $this->sshPort);
        Audit::device($device, 'settings', __('SSH key of the Proxmox upgrade made'));
        $this->loadSsh($device->fresh());
    }

    public function removeKey(): void
    {
        $device = Device::query()->where('kind', 'ping')->findOrFail($this->deviceId);
        ProxmoxService::removeSshKey($device);
        Audit::device($device, 'settings', __('SSH key of the Proxmox upgrade removed'));
        $this->loadSsh($device->fresh());
    }

    /** The next connection trusts the host key again (the host was reinstalled). */
    public function forgetHostKey(): void
    {
        $device = Device::query()->where('kind', 'ping')->findOrFail($this->deviceId);
        ProxmoxService::forgetHostKey($device);
        Audit::device($device, 'settings', __('SSH host key of the Proxmox host forgotten'));
        $this->loadSsh($device->fresh());
    }

    private function validSsh(): bool
    {
        if (! ProxmoxService::validSshUser(trim($this->sshUser))) {
            $this->addError('sshUser', __('Enter the user name for SSH.'));

            return false;
        }
        if ($this->sshPort < 1 || $this->sshPort > 65535) {
            $this->addError('sshPort', __('Enter a port from 1 to 65535.'));

            return false;
        }

        return true;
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
        if ($this->publicKey !== '' && ! $this->validSsh()) {
            return;
        }
        ProxmoxService::set($device, $tokenId, $secret, $this->port, $this->verify);
        if ($this->publicKey !== '') {
            ProxmoxService::setSsh($device->fresh(), trim($this->sshUser), $this->sshPort);
        }
        $this->changed($device);
        $this->dispatch('closeModal');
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
        return view('livewire.proxmox-settings');
    }
}
