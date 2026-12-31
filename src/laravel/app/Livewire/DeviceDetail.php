<?php

namespace App\Livewire;

use App\Models\Device;
use App\Services\DeviceDetailService;
use App\Services\InventoryTimelineService;
use App\Support\Audit;
use App\Support\LiveUpdates;
use Illuminate\Support\Facades\Gate;
use Livewire\Attributes\On;
use Livewire\Attributes\Url;
use Livewire\Component;

class DeviceDetail extends Component
{
    public $selectedDeviceId;

    /** Selected tab, kept in the URL; the view falls back to the first tab the device has. */
    #[Url(except: 'overview')]
    public string $tab = 'overview';

    /* Edit Mode */
    public $editMode = false;

    public $friendlyName = '';

    public bool $editTags = false;

    public string $tagsText = '';

    public function saveFriendlyName()
    {
        $device = Device::find($this->selectedDeviceId);
        $before = $device->displayName;
        $device->friendly_name = $this->friendlyName;
        $device->save();
        if ($device->displayName !== $before) {
            Audit::device($device, 'rename', __('Renamed :from to :to', ['from' => $before, 'to' => $device->displayName]), ['from' => $before, 'to' => $device->displayName]);
        }
        $this->editMode = false;
        LiveUpdates::device($device->id, 'settings');
    }

    public function mount()
    {
        $this->friendlyName = Device::find($this->selectedDeviceId)->DisplayName;
    }

    /** Rename from the device menu. */
    #[On('rename-device')]
    public function rename(): void
    {
        $this->editMode = true;
    }

    /** Tags from the device menu or the tag row. */
    #[On('edit-device-tags')]
    public function startEditTags(): void
    {
        $this->tagsText = implode(', ', Device::find($this->selectedDeviceId)?->tagList ?? []);
        $this->editTags = true;
    }

    public function saveTags(): void
    {
        $device = Device::find($this->selectedDeviceId);
        if ($device === null) {
            return;
        }
        $tags = Device::normalizeTags($this->tagsText);
        $before = $device->tagList;
        $device->tags = $tags === [] ? null : $tags;
        $device->save();
        if ($device->tagList !== $before) {
            Audit::device($device, 'tags', __('Tags: :tags', ['tags' => implode(', ', $device->tagList) ?: '—']), ['from' => $before, 'to' => $device->tagList]);
        }
        $this->editTags = false;
        LiveUpdates::device($device->id, 'settings');
        // The device list shows the tags and filters by them.
        $this->dispatch('device-tags-changed');
    }

    /**
     * Installs one update of the list ('os', 'app' or 'module'). The row is looked up again on the
     * server by its index and checked against the id the page showed, so a list that changed
     * meanwhile does not install something else.
     */
    public function installUpdate(string $section, int $index, string $id): void
    {
        $device = Device::find($this->selectedDeviceId);
        $rows = match ($section) {
            'os' => $device?->updates,
            'app' => $device?->apps_packages_updates,
            'module' => $device?->moduleUpdates,
            default => null,
        } ?? [];
        $target = isset($rows[$index]) ? $device->updateTarget($section, $rows[$index]) : null;
        if ($target === null || $target['id'] !== $id) {
            $this->addError('update', __('The list of updates changed, try again.'));

            return;
        }
        if (! $device->issueCommand('installUpdate', $target, auth()->user())) {
            $this->addError('update', $device->commandRefusal('installUpdate', $target) ?? __('Already on its way.'));
        }
    }

    /** Installs the updates of one source of the Updates tab (its own header button). */
    public function installSection(string $section, ?string $group = null): void
    {
        $device = Device::find($this->selectedDeviceId);
        if ($device && ($reason = $device->installSection($section, $group, auth()->user()))) {
            $this->addError('update', $reason);
        }
    }

    /** Installs the update of a container: pulls the newer image, then recreates the container on it (only the recreation when the image is pulled already). */
    public function installContainer(string $container, string $image): void
    {
        $device = Device::find($this->selectedDeviceId);
        if ($device && ($reason = $device->installContainer($container, $image, auth()->user()))) {
            $this->addError('update', $reason);
        }
    }

    /** Marks a container as sensitive (the portal does not update it) or takes the mark off. */
    public function toggleContainerSensitive(string $container): void
    {
        $device = Device::find($this->selectedDeviceId);
        if ($device === null || $container === '') {
            return;
        }
        $sensitive = ! $device->isContainerSensitive($container);
        $device->setContainerSensitive($container, $sensitive);
        Audit::device($device, 'settings', $sensitive ? __('Container :container marked as sensitive', ['container' => $container]) : __('Container :container is not sensitive any more', ['container' => $container]), ['container' => $container], auth()->user());
    }

    public function installAll(): void
    {
        $device = Device::find($this->selectedDeviceId);
        if ($device && ($reason = $device->installAll(auth()->user()))) {
            $this->addError('update', $reason);
        }
    }

    /** An agent reads its updates again (the same as Refresh of a Proxmox host; installs nothing): checkUpdates (agents 1.51.0+: only the update lists, `apt update` included), a sync for older agents. */
    public function refreshAgentUpdates(): void
    {
        $device = Device::find($this->selectedDeviceId);
        if ($device === null || $device->isPingOnly) {
            return;
        }
        // Agents 1.51.0+ read only the updates, older ones do a whole sync (which reads them too).
        $command = version_compare((string) $device->agent_version, Device::CHECK_UPDATES_VERSION, '<') ? 'sync' : 'checkUpdates';
        if (! $device->issueCommand($command, [], auth()->user())) {
            $this->addError('update', $device->commandRefusal($command) ?? __('Already on its way.'));
        }
    }

    /** A Proxmox host (read over its API): the node runs `apt update`, the new list of packages is read within ten minutes. */
    public function refreshProxmoxPackages(): void
    {
        $device = Device::query()->where('kind', 'ping')->find($this->selectedDeviceId);
        if ($device === null || ! \App\Services\ProxmoxService::enabled($device)) {
            return;
        }
        try {
            \App\Services\ProxmoxService::refreshHostUpdates($device);
            Audit::device($device, 'settings', __('The package list of the Proxmox host is refreshed'));
        } catch (\RuntimeException $e) {
            $this->addError('update', $e->getMessage());
        }
    }

    /** The agent registers a key again with its next request (trust on first use). */
    public function resetDeviceKey()
    {
        Gate::authorize('is-system-admin');

        Device::query()->whereKey($this->selectedDeviceId)->update(['public_key' => null, 'key_registered_at' => null]);
        if ($device = Device::find($this->selectedDeviceId)) {
            Audit::device($device, 'reset-key', __('Device key reset'));
        }
    }

    /** Live update (resources/js/live.js): this device changed. */
    #[On('device-changed.{selectedDeviceId}')]
    public function deviceChanged(): void {}

    public function render()
    {
        $device = Device::find($this->selectedDeviceId);

        $activeCommands = $device->activeCommands();
        // The state of each container hour by hour for the last 12 hours (the bar in the table of the containers).
        $containerBeats = $device->docker !== null ? InventoryTimelineService::beats($device, 'container') : [];
        // The audit log of the device: its commands (and the wakes / pings other agents did for
        // it), the scans of its ports by another agent, and what was changed on it.
        $history = Audit::history($device, array_filter([($address = $device->portScanAddress()) ? 'ports:'.$address : null]));

        return view('livewire.device-detail', DeviceDetailService::view($device, $activeCommands, $this->tab, $containerBeats, $history) + [
            'selectedDevice' => $device,
            'activeCommands' => $activeCommands,
            'containerBeats' => $containerBeats,
            'history' => $history,
        ]);
    }
}
