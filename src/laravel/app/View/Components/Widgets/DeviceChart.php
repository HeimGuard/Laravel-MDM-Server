<?php

namespace App\View\Components\Widgets;

use App\Models\Device;
use App\Support\SmartAlerts;
use Illuminate\Support\Collection;
use Illuminate\View\Component;

/**
 * Dashboard widget: a pie chart of the devices, either OK against not OK (`mode` = status: online and no smart alert
 * of severity warning or worse) or the share of the operating systems (`mode` = os).
 */
class DeviceChart extends Component
{
    public $help = 'Pie chart of the devices. Mode: status (OK against not OK: offline or with an alert of severity warning or worse) or os (share of the operating systems).';

    /** Colours of the slices (Bootstrap variables, so the dark theme follows). */
    public const COLORS = ['var(--bs-primary)', 'var(--bs-info)', 'var(--bs-warning)', 'var(--bs-purple, #6f42c1)', 'var(--bs-teal, #20c997)', 'var(--bs-orange, #fd7e14)', 'var(--bs-secondary)'];

    public function __construct(
        public array $config = [],
        public $widgetId = null,
    ) {
        $this->config = array_merge($this->default(), array_intersect_key($config, $this->default()));
    }

    public function default(): array
    {
        return [
            'name' => __('Devices chart'),
            'description' => __('OK against not OK devices, or the operating systems'),
            // status or os.
            'mode' => 'status',
        ];
    }

    public function render()
    {
        $devices = Device::all();
        $os = $this->config['mode'] === 'os';

        return view('components.widgets.device-chart', [
            'total' => $devices->count(),
            'slices' => $os ? $this->operatingSystems($devices) : $this->status($devices),
            'os' => $os,
        ]);
    }

    /** @return Collection<int, array{label: string, count: int, color: string}> */
    private function status(Collection $devices): Collection
    {
        $preloaded = SmartAlerts::preload();
        $notOk = $devices->filter(fn (Device $device) => $device->offline
            || collect(SmartAlerts::for($device, null, $preloaded))->contains(fn ($alert) => SmartAlerts::SEVERITIES[$alert['severity']] <= SmartAlerts::SEVERITIES['warning']))->count();

        return collect([
            ['label' => __('OK'), 'count' => $devices->count() - $notOk, 'color' => 'var(--bs-success)'],
            ['label' => __('Not OK'), 'count' => $notOk, 'color' => 'var(--bs-danger)'],
        ])->filter(fn ($slice) => $slice['count'] > 0)->values();
    }

    /** @return Collection<int, array{label: string, count: int, color: string}> */
    private function operatingSystems(Collection $devices): Collection
    {
        $groups = $devices->countBy(fn (Device $device) => $device->isPingOnly ? __('Ping only') : self::family((string) $device->os))
            ->sortDesc();

        return $groups->map(fn ($count, $label) => ['label' => (string) $label, 'count' => $count])
            ->values()
            ->map(fn ($slice, $i) => $slice + ['color' => self::COLORS[$i % count(self::COLORS)]]);
    }

    /** The family of an OS name: "Microsoft Windows 11 Pro" -> "Windows 11", "Ubuntu 24.04 LTS" -> "Ubuntu". */
    public static function family(string $os): string
    {
        return match (true) {
            (bool) preg_match('/windows server/i', $os) => 'Windows Server',
            (bool) preg_match('/windows\s*(11|10|8|7)/i', $os, $m) => 'Windows '.$m[1],
            (bool) preg_match('/windows/i', $os) => 'Windows',
            (bool) preg_match('/mac\s?os|darwin|os\s?x/i', $os) => 'macOS',
            (bool) preg_match('/ubuntu/i', $os) => 'Ubuntu',
            (bool) preg_match('/debian|raspbian|raspberry/i', $os) => 'Debian',
            (bool) preg_match('/fedora/i', $os) => 'Fedora',
            (bool) preg_match('/red\s?hat|rhel|centos|rocky|alma/i', $os) => 'Red Hat',
            (bool) preg_match('/suse/i', $os) => 'SUSE',
            (bool) preg_match('/linux/i', $os) => 'Linux',
            default => __('Unknown'),
        };
    }
}
