<?php

namespace App\Jobs;

use App\Models\Device;
use App\Services\ProxmoxService;
use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Bus\Dispatchable;
use Illuminate\Queue\InteractsWithQueue;

/** Reads the Proxmox API of one ping-only device (every minute, ProxmoxService::poll). */
class PollProxmox implements ShouldQueue
{
    use Dispatchable, InteractsWithQueue, Queueable;

    public int $tries = 1;

    public int $timeout = 120;

    public function __construct(public int $deviceId) {}

    public function handle(): void
    {
        $device = Device::query()->where('kind', 'ping')->find($this->deviceId);
        // An agent that can read it does (it asks, the server does not): the server reads only a device no agent can (none in its network, or one that is too old).
        if ($device !== null && ! ProxmoxService::agentReads($device)) {
            ProxmoxService::poll($device);
        }
    }
}
