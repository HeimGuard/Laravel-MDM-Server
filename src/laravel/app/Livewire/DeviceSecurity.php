<?php

namespace App\Livewire;

use App\Livewire\Concerns\RemediatesFindings;
use App\Models\Device;
use App\Models\PortScanResult;
use App\Models\SecurityEvent;
use App\Models\SecurityFinding;
use App\Models\SecurityInventory;
use App\Services\DeviceSecurityService;
use App\Services\FindingUpdateService;
use App\Services\SyslogUnparsedService;
use App\Support\SecurityExport;
use Livewire\Attributes\On;
use Livewire\Component;

/** The Security tab of a device: the scanner's findings and the security inventory they come from. */
class DeviceSecurity extends Component
{
    use RemediatesFindings;

    public int $deviceId;

    public function acknowledge(int $id): void
    {
        $this->finding($id)?->acknowledge(auth()->user());
    }

    public function reopen(int $id): void
    {
        $this->finding($id)?->reopen();
    }

    /** The security inventory of the device (software, ports, settings, ...) and its findings as JSON for an AI to analyse. */
    public function exportInventory()
    {
        $device = Device::findOrFail($this->deviceId);
        $data = SecurityExport::inventory($device, SecurityInventory::query()->where('device_id', $device->id)->first());

        return response()->streamDownload(
            fn () => print json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE),
            'security-inventory-'.str($device->displayName)->slug().'-'.now()->format('Y-m-d').'.json',
            ['Content-Type' => 'application/json; charset=UTF-8'],
        );
    }

    protected function findingForRemediation(int $id): SecurityFinding
    {
        return SecurityFinding::query()->with(['rule', 'device'])->where('device_id', $this->deviceId)->findOrFail($id);
    }

    private function finding(int $id): ?SecurityFinding
    {
        return SecurityFinding::query()->with('rule')->where('device_id', $this->deviceId)->find($id);
    }

    /** Live update (resources/js/live.js): this device changed. */
    #[On('device-changed.{deviceId}')]
    public function deviceChanged(): void {}

    public function render()
    {
        $device = Device::findOrFail($this->deviceId);
        $inventory = SecurityInventory::query()->where('device_id', $device->id)->first();
        // A stale finding (the device has not reported for security_stale_days) is not shown here either: it leaves the list of what needs attention.
        $open = $device->securityFindings()->with(['rule', 'acknowledger'])->open()->whereNull('stale_at')->bySeverity()->get();
        // One device for all of them (the Update button of a finding reads its updates).
        $open->each->setRelation('device', $device);

        // What the last port scan from another host saw on this device's address (the overview card shows the same).
        $address = $device->portScanAddress();
        $scan = $address === null ? null : PortScanResult::query()->where('ip', $address)->latest('scanned_at')->first();

        return view('livewire.device-security', DeviceSecurityService::view($inventory, $scan) + [
            'device' => $device,
            'scan' => $scan,
            'inventory' => $inventory,
            'updateData' => FindingUpdateService::preload($open),
            'findings' => $open->whereNull('acknowledged_at')->values(),
            'acknowledged' => $open->whereNotNull('acknowledged_at')->values(),
            // The events and the syslog messages no parser reads (kept in the cache for a day), newest first.
            'events' => SecurityEvent::query()->forDevice($device->id)->latest('occurred_at')->limit(20)->get()
                ->concat(SyslogUnparsedService::events($device->id))->sortByDesc(fn (SecurityEvent $event) => $event->occurred_at)->take(20)->values(),
        ]);
    }
}
