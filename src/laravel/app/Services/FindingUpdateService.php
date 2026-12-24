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

    /** Whether every CVE of the finding waits for an update (nothing more urgent): updating is the remediation. */
    public static function fixedByUpdateOnly(SecurityFinding $finding): bool
    {
        return ($finding->details['Status'] ?? null) === SecurityCves::STATUSES['update_available'];
    }

    /**
     * The installUpdate parameters of the rows of the update lists that are of the packages an update fixes: of a finding
     * "update available" its packages, of one with a more urgent status the packages of UpdatePackages. Empty when the
     * finding says no such thing, or the device offers no row for them (a new kernel is a package of another name).
     *
     * @return array<int, array<string, mixed>>
     */
    public static function targets(SecurityFinding $finding): array
    {
        $details = (array) $finding->details;
        if ($finding->resolved_at !== null || $finding->device_id === null) {
            return [];
        }
        $names = match (true) {
            filled($details['UpdateCves'] ?? null) => (string) ($details['UpdatePackages'] ?? ''),
            self::fixedByUpdateOnly($finding) => (string) ($details['PackageNames'] ?? $details['Name'] ?? ''),
            // A rule without CVEs whose finding is the missing update itself: the program is the one of the finding.
            ($details['UpdateAvailable'] ?? null) === true && $finding->rule?->key === self::OUTDATED_REMOTE_ACCESS => (string) ($details['Name'] ?? ''),
            default => '',
        };
        $names = collect(explode(',', $names))->map(fn ($name) => strtolower(trim($name)))->filter()->flip();
        // Looked up only for a finding an update fixes: a list of hundreds of findings reads no device for the others.
        $device = $names->isEmpty() ? null : $finding->device;
        if ($device === null) {
            return [];
        }

        return self::rows($device)
            ->filter(fn (array $row) => collect($row[0])->contains(fn ($name) => $names->has($name)))
            ->map(fn (array $row) => $device->updateTarget($row[1], $row[2]))
            ->filter()
            ->unique(fn (array $target) => DeviceCommand::targetOf('installUpdate', $target))
            ->values()
            ->all();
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
