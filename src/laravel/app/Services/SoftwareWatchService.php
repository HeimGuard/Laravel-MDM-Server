<?php

namespace App\Services;

use App\Models\Device;
use App\Models\SecurityFinding;
use App\Models\SecurityRule;
use App\Support\SecurityRules;
use Illuminate\Support\Facades\Cache;

/**
 * The software the agent re-reads between its hourly security collections (agents 1.49.0+): the packages and programs that
 * have an open finding. A fix (the package updated, removed, a restart) closes the finding minutes after it, not at the next
 * collection. The agent asks for the list with the security policy, reads those items alone (one cheap read per source, see
 * `docs/agent-api.md`) and sends what differs as a partial delta of `software` (and of `os`, the running kernel).
 * Everything else, and the whole list, is still the hourly collection.
 */
class SoftwareWatchService
{
    /**
     * The `Source` values of the software that an agent can re-read cheaply, by name. The others (the Store apps, the programs of the
     * profiles of users who are not signed in) wait for the hourly collection.
     */
    public const SOURCES = ['dpkg', 'rpm', 'snap', 'flatpak', 'docker', 'registry', 'registry (user)', 'portable'];

    /** At most this many items go to an agent (the most severe first). */
    public const MAX_ITEMS = 50;

    /** Seconds the list of a device is kept (a changed finding forgets it earlier). */
    private const TTL = 600;

    private static function key(int $deviceId): string
    {
        return "mdm.security_watch.{$deviceId}";
    }

    /**
     * The items of the open findings of a device: [source, name] pairs, [source, name, path] for a program found by the file scan
     * (its file is what is looked at), and ['os', 'os'] (the running kernel) as long as there is any.
     *
     * @return array<int, array<int, string>>
     */
    public static function forDevice(Device $device): array
    {
        return Cache::remember(self::key($device->id), self::TTL, fn () => self::build($device));
    }

    public static function forget(int $deviceId): void
    {
        Cache::forget(self::key($deviceId));
    }

    /** A short mark of a list: what the agent compares to know whether it changed. */
    public static function version(array $watch): string
    {
        return substr(sha1((string) json_encode($watch)), 0, 12);
    }

    /** @return array<int, array<int, string>> */
    private static function build(Device $device): array
    {
        $findings = SecurityFinding::query()->open()->whereNull('stale_at')->where('device_id', $device->id)
            ->whereIn('security_rule_id', SecurityRule::query()->where('source', 'software')->select('id'))
            ->get(['id', 'severity', 'details']);
        $items = [];
        foreach ($findings as $finding) {
            $details = is_array($finding->details) ? $finding->details : [];
            $source = (string) ($details['Source'] ?? '');
            if (! in_array($source, self::SOURCES, true)) {
                continue;
            }
            $names = array_filter(array_map('trim', explode(',', (string) ($details['PackageNames'] ?? $details['Name'] ?? ''))), fn ($name) => $name !== '');
            foreach ($names as $name) {
                $pair = $source === 'portable' && ($details['Path'] ?? '') !== '' ? [$source, $name, (string) $details['Path']] : [$source, $name];
                $key = implode("\x1f", $pair);
                $rank = SecurityRules::SEVERITIES[$finding->severity] ?? 9;
                if (! isset($items[$key]) || $rank < $items[$key][0]) {
                    $items[$key] = [$rank, $pair];
                }
            }
        }
        // The most severe first, then by name: the same open findings are the same list.
        uasort($items, fn ($a, $b) => [$a[0], $a[1]] <=> [$b[0], $b[1]]);
        $watch = array_slice(array_map(fn ($item) => $item[1], array_values($items)), 0, self::MAX_ITEMS);

        return $watch === [] ? [] : [...$watch, ['os', 'os']];
    }
}
