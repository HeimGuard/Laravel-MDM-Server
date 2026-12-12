<?php

namespace App\Jobs;

use App\Models\Device;
use App\Services\ProxmoxService;
use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Bus\Dispatchable;
use Illuminate\Queue\InteractsWithQueue;
use RuntimeException;

/** Upgrades the packages of a Proxmox host over SSH (ProxmoxService::upgrade): an hour at most, never repeated by the queue. */
class UpgradeProxmox implements ShouldQueue
{
    use Dispatchable, InteractsWithQueue, Queueable;

    public int $tries = 1;

    public int $timeout = 4000;

    public function __construct(public int $deviceId, public string $node, public ?int $userId = null) {}

    public function handle(): void
    {
        $device = Device::query()->where('kind', 'ping')->find($this->deviceId);
        if ($device === null) {
            return;
        }
        try {
            ProxmoxService::upgrade($device, $this->node, $this->userId);
        } catch (RuntimeException) {
            // It could not start (no key, another upgrade runs): there is nothing to report to a queue.
        }
    }
}
