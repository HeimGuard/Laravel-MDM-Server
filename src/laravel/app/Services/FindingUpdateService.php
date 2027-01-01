<?php

namespace App\Services;

use App\Models\Device;
use App\Models\DeviceCommand;
use App\Models\SecurityFinding;
use App\Models\User;
use App\Support\SecurityCves;
use App\Support\SecurityRules;
use Illuminate\Support\Collection;

/**
 * The updates the device offers that fix a finding: what the Update button of a finding installs, the same
 * installUpdate commands as the rows of the Updates tab (one queue, one after the other).
 */
class FindingUpdateService
{
    private const OUTDATED_REMOTE_ACCESS = 'software.remote-access-running-outdated';

    /** Whether the status of the finding is "update available": updating is what to do now, no script is needed. */
    public static function statusIsUpdate(SecurityFinding $finding): bool
    {
        return ($finding->details['Status'] ?? null) === SecurityCves::STATUSES['update_available'];
    }

    /**
     * The installUpdate parameters of the rows of the update lists that are of the packages an update fixes: the packages of
     * UpdatePackages, else of a finding "update available" its packages. Empty when the
     * finding says no such thing, or the device offers no row for them. A new kernel is a package of another name: its row is
     * the one of the meta package (linux-generic).
     *
     * @param  array<int, Collection>  $rowsByDevice  the rows of the update lists read before, by device (for many findings at once)
     * @return array<int, array<string, mixed>>
     */
    public static function targets(SecurityFinding $finding, array &$rowsByDevice = []): array
    {
        $names = self::packageNames($finding);
        // Looked up only for a finding an update fixes: a list of hundreds of findings reads no device for the others.
        $device = $names->isEmpty() ? null : $finding->device;
        if ($device === null) {
            return [];
        }

        $rows = $rowsByDevice[$device->id] ??= self::rows($device);

        return $rows
            ->filter(fn (array $row) => collect($row[0])->contains(fn ($name) => $names->has($name)))
            ->concat($names->keys()->flatMap(fn (string $name) => self::kernelRows($rows, $name)))
            ->map(fn (array $row) => $device->updateTarget($row[1], $row[2]))
            ->filter()
            ->unique(fn (array $target) => DeviceCommand::targetOf('installUpdate', $target))
            ->values()
            ->all();
    }

    /**
     * What the Update buttons of a list of findings need, read for all of them at once: the targets of each finding and
     * the commands on their way of the devices that have any. One finding at a time costs queries per device.
     *
     * @param  Collection<int, SecurityFinding>  $findings  with device and rule loaded
     * @return array{targets: array<int, array<int, array<string, mixed>>>, commands: Collection<int, Collection<int, DeviceCommand>>}
     */
    public static function preload(Collection $findings): array
    {
        $updatable = $findings->filter(fn (SecurityFinding $finding) => ! $finding->rule?->isEvent && self::packageNames($finding)->isNotEmpty() && $finding->device !== null);
        Device::loadSections($updatable->map->device->unique('id'), ['os_updates', 'packages_updates']);

        $targets = $rows = $devices = [];
        foreach ($updatable as $finding) {
            $targets[$finding->id] = self::targets($finding, $rows);
            if ($targets[$finding->id] !== []) {
                $devices[$finding->device_id] = true;
            }
        }
        if ($devices === []) {
            return ['targets' => $targets, 'commands' => collect()];
        }
        DeviceCommand::expireStale();

        return [
            'targets' => $targets,
            'commands' => DeviceCommand::query()->active()->whereIn('device_id', array_keys($devices))->orderBy('id')->get()->groupBy('device_id'),
        ];
    }

    /** The lower-cased names of the packages an update fixes (as keys); empty when no update fixes the finding. */
    private static function packageNames(SecurityFinding $finding): Collection
    {
        $details = (array) $finding->details;
        if ($finding->resolved_at !== null || $finding->device_id === null) {
            return collect();
        }
        $names = match (true) {
            filled($details['UpdateCves'] ?? null) => (string) ($details['UpdatePackages'] ?? ''),
            self::statusIsUpdate($finding) => (string) ($details['PackageNames'] ?? $details['Name'] ?? ''),
            // A rule without CVEs whose finding is the missing update itself: the program is the one of the finding.
            ($details['UpdateAvailable'] ?? null) === true && $finding->rule?->key === self::OUTDATED_REMOTE_ACCESS => (string) ($details['Name'] ?? ''),
            default => '',
        };

        return collect(explode(',', $names))->map(fn ($name) => strtolower(trim($name)))->filter()->flip();
    }

    /**
     * Queues the updates of a finding. Null when at least one is on its way, otherwise why none could be queued.
     */
    public static function install(SecurityFinding $finding, ?User $user): ?string
    {
        $device = $finding->device;
        $targets = self::targets($finding);
        if ($device === null || $targets === []) {
            return __('The list of updates changed, try again.');
        }
        $refusal = null;
        $queued = false;
        foreach ($targets as $target) {
            if ($device->issueCommand('installUpdate', $target, $user)) {
                $queued = true;
            } else {
                $refusal ??= $device->commandRefusal('installUpdate', $target) ?? __('Already on its way.');
            }
        }

        return $queued ? null : $refusal;
    }

    /**
     * The rows of the meta packages that bring a newer kernel for a kernel package: linux-generic (image and headers) when it
     * is offered, else linux-image-generic.
     *
     * @param  Collection<int, array{0: array<int, string>, 1: string, 2: array}>  $rows
     * @return Collection<int, array{0: array<int, string>, 1: string, 2: array}>
     */
    private static function kernelRows(Collection $rows, string $package): Collection
    {
        $meta = $rows->filter(fn (array $row) => $row[1] === 'os'
            && SecurityCves::kernelUpdatedBy($package, $row[0][0], explode(' ', (string) ($row[2]['Title'] ?? ''))[1] ?? ''));
        $whole = $meta->reject(fn (array $row) => str_starts_with($row[0][0], 'linux-image-'));

        return $whole->isNotEmpty() ? $whole : $meta;
    }

    /** @return Collection<int, array{0: array<int, string>, 1: string, 2: array}> the names a row is known by, its section and the row */
    private static function rows(Device $device): Collection
    {
        $rows = collect();
        foreach ((array) $device->updates as $row) {
            $row = (array) $row;
            $name = $device->platform === 'windows' ? '' : strtolower((string) strtok((string) ($row['Title'] ?? ''), ' '));
            if ($name !== '') {
                $rows->push([[$name], 'os', $row]);
            }
        }
        foreach ((array) $device->apps_packages_updates as $row) {
            $row = (array) $row;
            // A program of Windows is listed by its name, winget by an id ("Rem0o.FanControl"): the same names the scanner pairs them by.
            $names = array_keys(SecurityRules::offeredPackages([$row]));
            $rows->push([$names ?: [strtolower((string) ($row['Id'] ?? ''))], 'app', $row]);
        }

        return $rows;
    }
}
