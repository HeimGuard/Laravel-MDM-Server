<?php

namespace App\Services;

use App\Models\Device;
use App\Models\ScriptRun;
use App\Models\SecurityEvent;
use App\Support\SecurityScanner;
use Illuminate\Support\Collection;

/**
 * What the device page (livewire.device-detail) shows from one device: the counts of its tabs, the tab that is open and the
 * lists the tabs read. The template only prints it, nothing is computed there.
 */
class DeviceDetailService
{
    /**
     * @param  Collection  $activeCommands  the active commands of the device (Device::activeCommands())
     * @param  string  $tab  the tab asked for (?tab=)
     * @param  array  $containerBeats  the state of each container hour by hour (InventoryTimelineService::beats)
     * @param  Collection|null  $history  the audit log of the device (Audit::history)
     * @return array<string, mixed> the variables of the template
     */
    public static function view(Device $device, Collection $activeCommands, string $tab, array $containerBeats = [], ?Collection $history = null): array
    {
        $moduleUpdates = $device->moduleUpdates;
        $containerUpdates = $device->containerUpdates();
        $services = $device->services;
        $docker = $device->docker;
        $diskHealth = $device->showDiskHealth ? $device->diskHealth : null;
        // Latest run of each script on this device.
        $scriptRuns = $device->scriptRuns()->with('script')
            ->whereIn('id', ScriptRun::query()->selectRaw('max(id)')->where('device_id', $device->id)->groupBy('script_id'))
            ->latest('id')->get();
        // Security inventory (agents 1.17.0+) and the scanner's findings that need attention.
        // Any device: with an inventory, events (logs of the agent, syslog) or findings (a ping-only device has no inventory).
        $hasSecurity = $device->securityInventory()->exists()
            || $device->sendsSyslog
            || SecurityEvent::query()->forDevice($device->id)->exists();
        $securityFindings = $device->securityFindings()->active()->get();
        $hasUpdates = count($device->updates) > 0 || count($device->apps_packages_updates) > 0 || count($moduleUpdates) > 0 || count($containerUpdates) > 0;

        $tabs = array_keys(array_filter([
            // Alerts, the ping monitor and the metrics of every device.
            'overview' => true,
            // Volumes and the health of the disks under them.
            'drives' => ! empty($device->drives) || $diskHealth !== null,
            'updates' => $hasUpdates,
            'networks' => count($device->networks) > 0,
            'services' => count($services) > 0,
            'docker' => $docker !== null,
            'scripts' => $scriptRuns->isNotEmpty(),
            'security' => $hasSecurity || $securityFindings->isNotEmpty(),
            // Always, also of a ping-only device: its pings, wakes and port scans (empty until the first).
            'history' => true,
            'agent' => ! $device->isPingOnly,
        ]));
        // Disk health was a tab of its own (old links: ?tab=health).
        $wanted = $tab === 'health' ? 'drives' : $tab;

        return [
            'moduleUpdates' => $moduleUpdates,
            'containerUpdates' => $containerUpdates,
            'hasUpdates' => $hasUpdates,
            // Phased and held back updates cannot be installed now, they do not raise a warning.
            'pendingUpdates' => count($device->installableUpdates) + count($device->apps_packages_updates) + count($moduleUpdates) + count($device->pullableContainerUpdates()),
            'power' => $device->batteryLevel,
            'pluggedIn' => $device->pluggedIn,
            'services' => $services,
            'failedServices' => collect($services)->where('State', '!=', 'running')->count(),
            'docker' => $docker,
            'stoppedContainers' => collect($docker['containers'] ?? [])->where('State', '!=', 'running')->count(),
            'diskHealth' => $diskHealth,
            'scriptRuns' => $scriptRuns,
            'failedScripts' => $scriptRuns->whereIn('status', ['failed', 'error', 'rejected'])->count(),
            'hasSecurity' => $hasSecurity,
            'securityFindings' => $securityFindings,
            'securitySevere' => $securityFindings->whereIn('severity', ['critical', 'high'])->count(),
            'tabs' => $tabs,
            'updatesRunning' => Device::findActive($activeCommands, 'doUpdates'),
            // The tab from the URL (?tab=), or the first one this device has.
            'activeTab' => in_array($wanted, $tabs, true) ? $wanted : ($tabs[0] ?? null),
            'diskCards' => collect($diskHealth['disks'] ?? [])->map(fn ($disk) => ['disk' => $disk, 'health' => $disk['Health'] ?? 'unknown', 'values' => self::diskValues($disk)])->all(),
            // Lowercase search text per row, for the client-side filter.
            'osSearch' => array_map(fn ($update) => strtolower(implode(' ', [
                $update['Title'] ?? '',
                implode(' ', array_filter((array) ($update['KBs'] ?? []), 'is_string')),
                $device->cvesFixedByWindowsUpdate($update) ?? '',
            ])), $device->updates),
            'appSearch' => array_map(fn ($update) => strtolower(($update['Id'] ?? '').' '.($update['Source'] ?? '')), $device->apps_packages_updates),
            'moduleSearch' => array_map(fn ($module) => strtolower(($module['Name'] ?? '').' '.($module['Edition'] ?? '').' '.($module['User'] ?? '')), $moduleUpdates),
            'containerSearch' => array_map(fn ($container) => strtolower(($container['Name'] ?? '').' '.($container['Image'] ?? '')), $containerUpdates),
            'containerRows' => array_map(fn ($container) => self::containerUpdateRow($device, (array) $container), $containerUpdates),
            'logImages' => SecurityScanner::policy()['sources']['docker.logs'] ?? [],
            'dockerRows' => self::dockerRows($docker, $containerBeats),
            'historyRows' => ($history ?? collect())->map(fn ($row) => $row + self::historyRow($row['activity'], $row['command'], $device))->all(),
            'lastReport' => $device->last_http_at ?? $device->updated_at,
        ];
    }

    /** The mark of an update apt does not install now (phased, installed and waiting for a restart, held back): icon, label and title. */
    public static function deferredUpdate(?string $status): ?array
    {
        return match ($status) {
            'phased' => ['icon' => 'fas fa-hourglass-half', 'label' => __('Phased'), 'title' => __('Rolled out gradually by the distribution, apt installs it later on its own.')],
            'restart' => ['icon' => 'fas fa-redo', 'label' => __('Waiting for a restart'), 'title' => __('Installed, the restart of the device finishes it.')],
            'held' => ['icon' => 'fas fa-pause-circle', 'label' => __('Held back'), 'title' => __('apt does not install it now (held, pinned, or it needs other packages to change).')],
            default => null,
        };
    }

    /** The values of one disk the health card lists (the ones the agent did not report are left out). */
    public static function diskValues(array $disk): array
    {
        return array_filter([
            __('Temperature') => isset($disk['Temperature']) ? $disk['Temperature'].' °C' : null,
            __('Power on') => isset($disk['PowerOnHours']) ? __(':hours h (:days days)', ['hours' => number_format($disk['PowerOnHours'], 0, ',', ' '), 'days' => intdiv((int) $disk['PowerOnHours'], 24)]) : null,
            __('Wear') => isset($disk['WearPercent']) ? $disk['WearPercent'].' %' : null,
            __('Reallocated sectors') => $disk['Reallocated'] ?? null,
            __('Pending sectors') => $disk['Pending'] ?? null,
            __('Media errors') => $disk['MediaErrors'] ?? null,
        ], fn ($value) => $value !== null);
    }

    /**
     * One container of the Docker section of the updates with the state of its two steps: the last pull, the last recreation (only
     * after a pull that succeeded), whether one of them runs, and whether it only waits for the ones before it in the queue of the agent.
     */
    public static function containerUpdateRow(Device $device, array $container): array
    {
        $pull = $device->dockerActionsOn ? $device->pullCommandOf($container['Image'] ?? '', $container['Name'] ?? '') : null;
        $recreate = $pull && ! $pull->active && $pull->status === 'succeeded' ? $device->recreateCommandOf($container['Name'] ?? '') : null;
        $busy = ($pull && $pull->active) || ($recreate && $recreate->active);
        $waits = fn ($command) => $command && $command->active && ($command->status !== 'running' || str_starts_with((string) $command->displayMessage, 'Waiting'));

        return [
            'container' => $container,
            'sensitive' => $device->isContainerSensitive($container['Name'] ?? ''),
            'pull' => $pull,
            'recreate' => $recreate,
            'busy' => $busy,
            // The blue text only where no button is shown: the button says the same.
            'actionButton' => $device->dockerActionsOn && ! $busy && ! $device->isContainerSensitive($container['Name'] ?? ''),
            'pullWaits' => $waits($pull),
            'recreateWaits' => $waits($recreate),
        ];
    }

    /** The containers of the Docker tab, by name, with what the row shows of each. */
    public static function dockerRows(?array $docker, array $containerBeats): array
    {
        return collect($docker['containers'] ?? [])->sortBy(fn ($container) => mb_strtolower($container['Name'] ?? ''))->map(function ($container) use ($containerBeats) {
            $state = $container['State'] ?? 'unknown';

            return [
                'container' => $container,
                'state' => $state,
                'color' => match (true) {
                    $state === 'running' && ($container['Health'] ?? null) === 'unhealthy' => 'danger',
                    $state === 'running' => 'success',
                    in_array($state, ['restarting', 'paused'], true) => 'warning',
                    $state === 'dead' => 'danger',
                    default => 'secondary',
                },
                'published' => DockerPortsService::published($container['Ports'] ?? ''),
                'beats' => $containerBeats[$container['Name'] ?? ''] ?? [],
                'icons' => DockerIconService::urls((string) ($container['Image'] ?? '')),
            ];
        })->values()->all();
    }

    /** The icon of a row of the history and the device that did it for this one (an agent that relayed a wake or a ping). */
    public static function historyRow($activity, $command, Device $device): array
    {
        $icon = $command?->icon ?? match ($activity->data['action'] ?? null) {
            'cancel' => 'fas fa-ban',
            'rename' => 'fas fa-pen',
            'tags' => 'fas fa-tags',
            'delete' => 'fas fa-trash',
            'create' => 'fas fa-plus',
            'reset-key' => 'fas fa-key',
            'settings' => 'fas fa-sliders-h',
            'alerts' => 'far fa-bell',
            'dismiss' => 'fas fa-eye-slash',
            'acknowledge', 'reopen' => 'fas fa-shield-alt',
            'command' => 'fas fa-terminal',
            default => 'fas fa-history',
        };

        return [
            'icon' => $icon,
            'relayId' => $activity->data['relay'] ?? ($command && $command->device_id !== $device->id ? $command->device_id : null),
        ];
    }
}
