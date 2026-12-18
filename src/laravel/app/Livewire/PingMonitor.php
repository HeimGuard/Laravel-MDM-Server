<?php

namespace App\Livewire;

use App\Models\Device;
use App\Support\PingUsage;
use Carbon\CarbonInterface;
use Livewire\Attributes\On;
use Livewire\Attributes\Url;
use App\Support\MacVendor;
use Livewire\Component;

/**
 * The ping of a ping-only device on its detail: the response time and the uptime over the chosen
 * range (the bar of the last checks is <x-ping-status>).
 */
class PingMonitor extends Component
{
    public int $deviceId;

    /** Chart range, kept in the URL (?range=30d) as for the devices with the agent (DeviceMetrics). */
    #[Url(except: '1h')]
    public string $range = '1h';

    public const RANGES = ['1h' => 1, '24h' => 24, '7d' => 168, '30d' => 720];

    public function mount(): void
    {
        // A value from the URL that is not a known range.
        if (! isset(self::RANGES[$this->range])) {
            $this->range = '1h';
        }
    }

    /** Checks in the bar of <x-ping-status> (every 30 s: the last 25 minutes). */
    public const BEATS = 50;

    /** Points of the response time chart. */
    private const BUCKETS = 48;

    public function setRange(string $range): void
    {
        if (isset(self::RANGES[$range])) {
            $this->range = $range;
        }
    }

    #[On('ping-settings-saved')]
    public function refresh(): void {}

    /** Live update (resources/js/live.js): this device changed. */
    #[On('device-changed.{deviceId}')]
    public function deviceChanged(): void {}

    public function render()
    {
        $device = Device::findOrFail($this->deviceId);
        $hours = self::RANGES[$this->range];
        $since = now()->subHours($hours);

        // Response time: the average of each bucket, and whether a ping went unanswered in it.
        $bucketSeconds = $hours * 3600 / self::BUCKETS;
        $buckets = array_fill(0, self::BUCKETS, ['sum' => 0.0, 'count' => 0, 'down' => false]);
        $index = fn (CarbonInterface $at) => min(self::BUCKETS - 1, (int) floor(($at->getTimestamp() - $since->getTimestamp()) / $bucketSeconds));
        foreach (PingUsage::checks($device->id, $since) as $check) {
            if (! $check->up && ($i = $index($check->created_at)) >= 0) {
                $buckets[$i]['down'] = true;
            }
        }
        foreach (PingUsage::responses($device->id, $since) as $response) {
            if (($i = $index($response->at)) >= 0) {
                $buckets[$i]['sum'] += $response->rtt;
                $buckets[$i]['count']++;
            }
        }
        $points = array_map(fn ($bucket) => $bucket['count'] > 0 ? round($bucket['sum'] / $bucket['count'], 1) : null, $buckets);

        $format = $hours <= 24 ? 'H:i' : 'j. n. H:i';
        $labels = array_map(fn ($i) => $since->copy()->addSeconds((int) (($i + 1) * $bucketSeconds))->format($format), range(0, self::BUCKETS - 1));

        $max = max(1, (float) max(array_filter($points, fn ($point) => $point !== null) ?: [1]));
        // The top of the response time chart: a round value above the highest point.
        $peak = max(1, $max * 1.15);
        $step = 10 ** floor(log10($peak));
        $relay = $device->pingRelay();
        $noRelay = '<span title="'.e(__('It needs an online agent 1.10.0+ in its network that does not run on a battery, or one chosen in its ping settings (another subnet).')).'">'.e(__('No agents available to send ping')).'</span>';

        return view('livewire.ping-monitor', [
            'top' => collect([1, 2, 5, 10])->map(fn ($m) => $m * $step)->first(fn ($v) => $v >= $peak),
            'checkedBy' => $relay ? e(__('Every 30 s by :relay', ['relay' => $relay->displayName])) : $noRelay,
            // The MAC and its vendor are in the Ping card below.
            'vendor' => $device->ping_mac ? MacVendor::lookup($device->ping_mac) : null,
            'labels' => $labels,
            'device' => $device,
            'hostMetrics' => $device->hasHostMetrics,
            'relay' => $relay,
            'portScan' => $device->portScanState(),
            'points' => $points,
            'downs' => array_map(fn ($bucket) => $bucket['down'], $buckets),
            'max' => $max,
            'from' => $since,
            'stats' => [
                'current' => $device->offline ? null : $device->ping_rtt,
                'average' => PingUsage::average($device->id, $since),
                'uptime' => PingUsage::uptime($device->id, $since),
            ],
        ]);
    }
}
