<?php

namespace App\Livewire;

use App\Models\Device;
use App\Models\DeviceCommand;
use App\Support\Audit;
use App\Support\LiveUpdates;
use Livewire\Attributes\On;
use Livewire\Component;

/** The device's actions (restart, turn off, install updates ...) and the commands on their way. */
class DeviceCommands extends Component
{
    public $selectedDeviceId;

    /** Commands the toolbar offers; the others come from the alerts and the update list. */
    public const TOOLBAR = ['restart', 'turnOff', 'doUpdates', 'sync'];

    public function sendCommandToDevice($command)
    {
        $command = (string) $command;
        $device = Device::find($this->selectedDeviceId);
        if ($device === null || ! in_array($command, self::TOOLBAR, true)) {
            return;
        }
        if (! $device->issueCommand($command, [], auth()->user())) {
            $this->addError('command', $device->commandRefusal($command) ?? __('Already on its way.'));
        }
    }

    /** Sync of a ping-only device: the agent that pings it pings it now, and every integration it has (Proxmox, TP-Link, SNMP) is read at once. */
    public function pingNow()
    {
        $device = Device::find($this->selectedDeviceId);
        if ($device === null) {
            return;
        }
        // Every integration of the device is read now: by the server where no agent can, by the agent with the ping.
        $read = $device->syncIntegrations();
        $sent = $device->pingRelay() !== null && $device->pingNow(auth()->user()) !== null;
        if (! $read && ! $sent) {
            $this->addError('command', $device->pingNowRefusal() ?? __('Already on its way.'));
        }
    }

    /** Scans one of the device's own networks (network_discovery "scan" on the device). */
    public function scan(string $network)
    {
        $device = Device::find($this->selectedDeviceId);
        if ($device === null || ! in_array($network, $device->scannableNetworks, true)) {
            return;
        }
        if (! $device->issueCommand('scanNetwork', ['cidr' => $network], auth()->user())) {
            $this->addError('command', $device->commandRefusal('scanNetwork', ['cidr' => $network]) ?? __('Already on its way.'));
        }
    }

    /**
     * Scans this host's own ports from an agent that can reach it (the agent that pings it, or one in
     * its network). Also from the Open ports card of a ping-only device (PingMonitor).
     */
    #[On('scan-ports')]
    public function scanPorts(bool $all = false)
    {
        $device = Device::find($this->selectedDeviceId);
        $address = $device?->portScanAddress();
        $scanner = $device?->portScanner();
        if ($device === null || $address === null || $scanner === null) {
            return;
        }
        $params = ['ip' => $address] + ($all ? ['all' => true] : []);
        if ($scanner->issueCommand('scanPorts', $params, auth()->user()) === null) {
            $this->addError('command', $scanner->commandRefusal('scanPorts', $params) ?? __('Already on its way.'));
        }
    }

    /** Wake-on-LAN: another agent in the same network sends the magic packet. */
    public function wake()
    {
        $device = Device::find($this->selectedDeviceId);
        if ($device && ! $device->wake(auth()->user())) {
            $this->addError('command', $device->wakeRefusal() ?? __('Already on its way.'));
        }
    }

    /**
     * Cancels a command not taken yet, or gives up one the device took (a hanging update): it no
     * longer blocks a new one (Restart, Install updates again). The device may still be working
     * on it; what it reports later is ignored.
     */
    public function cancel(int $commandId)
    {
        // Its own commands, the wakes / pings another agent does for it, and a port scan an agent
        // runs for this host's address.
        $device = Device::find($this->selectedDeviceId);
        $targets = ['device:'.$this->selectedDeviceId, 'ping:'.$this->selectedDeviceId];
        if ($device !== null && ($address = $device->portScanAddress()) !== null) {
            $targets[] = 'ports:'.$address;
        }
        $command = DeviceCommand::query()->whereKey($commandId)->active()
            ->where(fn ($query) => $query->where('device_id', $this->selectedDeviceId)->orWhereIn('target', $targets))
            ->first();
        if ($command === null) {
            return;
        }
        $user = auth()->user()?->name ?? '?';
        DeviceCommand::query()->whereKey($command->id)->active()->update([
            'status' => 'cancelled',
            'finished_at' => now(),
            'message' => $command->status === 'queued' ? __('Cancelled by :user', ['user' => $user]) : __('Given up by :user', ['user' => $user]),
        ]);
        Audit::command($command, 'cancel', auth()->user());
        DeviceCommand::announce($command->device_id, $command->target);
    }

    public function deleteDevice()
    {
        if ($device = Device::find($this->selectedDeviceId)) {
            Audit::device($device, 'delete', __('Deleted device :device', ['device' => $device->displayName]));
            $device->delete();
        }
        LiveUpdates::device((int) $this->selectedDeviceId, 'deleted');

        $this->dispatch('device-deleted');
    }

    /** Live update (resources/js/live.js): this device changed. */
    #[On('device-changed.{selectedDeviceId}')]
    public function deviceChanged(): void {}

    public function render()
    {
        $device = Device::find($this->selectedDeviceId);
        if ($device === null) {
            // Deleted meanwhile, the page selects another device.
            return '<div></div>';
        }
        $active = $device->activeCommands();
        $recentWake = $device->offline ? $device->recentWake() : null;
        $recentPing = $device->isPingOnly ? $device->recentPingNow() : null;

        // Port scan of this host (a scanner of null hides the menu action).
        $portScan = $device->portScanState();

        // With the device's own commands: a wake or ping another agent does for it, a wake an agent
        // before 1.13.2 finished on its side while the device is still waited for, and a port scan
        // another agent is running for this host's address (shown as a task with a progress bar).
        $onItsWay = $active->concat(array_filter([
            $recentWake && ($recentWake->active || $recentWake->status === 'succeeded') ? $recentWake : null,
            $recentPing?->active ? $recentPing : null,
            $portScan['command'] ?? null,
        ]));

        $hasData = ! empty($device->data);
        $pendingUpdates = count($device->installableUpdates) + count($device->apps_packages_updates) + count($device->moduleUpdates);
        // Wake beside the menu of every device a magic packet can wake (not virtual machines), disabled
        // with the reason while it cannot (online, no relay in its network, …).
        $canWake = $device->isPingOnly || ($hasData && $device->virtualization === null);
        // Sync collects updates, packages and disk health again now instead of on the next schedule.
        $syncable = $hasData && ! $device->offline && ! $device->isPingOnly;
        $syncRunning = $syncable ? Device::findActive($active, 'sync') : null;

        return view('livewire.device-commands', [
            'hasData' => $hasData,
            // All commands are in the menu (the alerts above offer Install all and Restart when needed).
            'menuCommands' => [
                'doUpdates' => ['icon' => 'fas fa-sync', 'label' => $pendingUpdates > 0 ? trans_choice('Install :count update|Install :count updates', $pendingUpdates, ['count' => $pendingUpdates]) : __('Install updates'), 'confirm' => null],
                'restart' => ['icon' => 'fas fa-redo', 'label' => __('Restart'), 'confirm' => __('Restart :device now? Unsaved work of its users is lost.', ['device' => $device->displayName])],
                'turnOff' => ['icon' => 'fas fa-power-off', 'label' => __('Turn off'), 'confirm' => __('Turn off :device? It can only be started again on site (or with Wake-on-LAN).', ['device' => $device->displayName])],
            ],
            'canWake' => $canWake,
            'syncRunning' => $syncRunning,
            'syncRefusal' => $syncable && ! $syncRunning ? $device->commandRefusal('sync') : null,
            'relayNotes' => $onItsWay->mapWithKeys(fn ($command) => [$command->id => self::relayNote($command, $device)])->all(),
            'selectedDevice' => $device,
            'active' => $active,
            'onItsWay' => $onItsWay,
            'portScan' => $portScan,
            'wakeRefusal' => $device->wakeRefusal(),
            'wakeRelay' => $device->offline ? $device->wakeRelay()[0] ?? null : null,
            'recentWake' => $recentWake,
            'pingNowRefusal' => $device->isPingOnly ? $device->pingNowRefusal() : null,
            'recentPing' => $recentPing,
            'pendingUpdates' => $pendingUpdates,
        ]);
    }

    /** What the progress line of a command of another device says: the agent that relays it (a wake, a ping), or null for the device's own. */
    private static function relayNote(DeviceCommand $command, Device $device): ?string
    {
        $relay = $command->device_id !== $device->id ? $command->device?->displayName : null;

        return match (true) {
            $relay === null => null,
            in_array($command->status, ['queued', 'sent'], true) => $command->command === 'wake'
                ? __('waiting for :relay to send the magic packet', ['relay' => $relay])
                : __('waiting for :relay', ['relay' => $relay]),
            // Sent (agents before 1.13.2 are done then): the device is waited for; the
            // interface and addresses are in the history.
            $command->command === 'wake' => __('Magic packet sent by :relay, waiting for the device to come online', ['relay' => $relay]),
            default => __('through :relay', ['relay' => $relay]),
        };
    }
}
