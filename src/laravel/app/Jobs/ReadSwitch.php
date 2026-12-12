<?php

namespace App\Jobs;

use App\Models\Device;
use App\Services\SwitchService;
use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Bus\Dispatchable;
use Illuminate\Queue\InteractsWithQueue;

/** The server reads the ports of one ping-only device itself (TP-Link page or SNMP) when no agent brings them, see SwitchService::readDirect. */
class ReadSwitch implements ShouldQueue
{
    use Dispatchable, InteractsWithQueue, Queueable;

    public int $tries = 1;

    public int $timeout = 60;

    public function __construct(public int $deviceId) {}

    public function handle(): void
    {
        $device = Device::query()->where('kind', 'ping')->find($this->deviceId);
        if ($device !== null && ! SwitchService::agentReads($device)) {
            SwitchService::readDirect($device);
        }
    }
}
