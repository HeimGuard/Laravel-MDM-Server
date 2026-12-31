<?php

namespace App\Support;

use App\Models\Device;
use App\Models\NetworkNeighbour;
use App\Models\PortScanResult;
use App\Models\SecurityEvent;
use App\Models\SecurityFinding;
use App\Models\SecurityInventory;
use App\Models\SecurityRule;
use App\Services\InventoryService;
use App\Services\SoftwareWatchService;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use SteelAnts\LaravelBoilerplate\Models\Setting;
use SteelAnts\LaravelBoilerplate\Types\SettingDataType;
use Throwable;

/**
 * Runs the rules (App\Support\SecurityRules) on a device's security inventory: a finding opens
 * for each item a rule matches and is resolved when the next inventory does not have it
 * anymore. Events are matched once, when they come in.
 */
class SecurityScanner
{
    /** At most this many findings per rule and device (a rule that matches everything). */
    public const MAX_FINDINGS_PER_RULE = 50;

    /** The sources a partial delta may carry (the software of the light check, and the operating system: its kernel judges the kernel packages) and its size. */
    public const PARTIAL_SOURCES = ['software', 'os'];

    public const PARTIAL_LIMIT = 50;

    /**
     * The collection policy for the agents: what to send of the logs. Nothing when the portal takes no logs.
     *
     * @return array{version: string, sources: array<string, array<int, string|int>|null>, watch?: array<int, array<int, string>>, watch_version?: string}
     */
    public static function policy(?Device $device = null): array
    {
        SecurityRule::syncBuiltIn();
        $parsers = self::logsAllowed() ? SecurityRule::query()->enabled()->parsers()->get()->pluck('definition') : collect();
        $policy = SecurityParsers::policy($parsers);

        // The software of the open findings, for the light re-check of the agent (agents 1.49.0+, see SoftwareWatchService).
        if ($device !== null && $device->watchesSoftware && ($watch = SoftwareWatchService::forDevice($device)) !== []) {
            $policy['watch'] = $watch;
            $policy['watch_version'] = SoftwareWatchService::version($watch);
        }

        return $policy;
    }

    /** Settings (days; 0 is off): an acknowledged finding is open again after this long, a device that has not reported for this long has stale findings. */
    public const ACK_DAYS_SETTING = 'main.general.security_ack_days';

    public const STALE_DAYS_SETTING = 'main.general.security_stale_days';

    public const DEFAULT_STALE_DAYS = 14;

    /** The days of the settings of the portal (System > Settings): acknowledgements do not expire unless set. */
    public static function ackDays(): int
    {
        $value = Setting::query()->whereNull('settable_id')->where('index', self::ACK_DAYS_SETTING)->value('value');

        return max(0, (int) $value);
    }

    public static function staleDays(): int
    {
        $value = Setting::query()->whereNull('settable_id')->where('index', self::STALE_DAYS_SETTING)->value('value');

        return $value === null || $value === '' ? self::DEFAULT_STALE_DAYS : max(0, (int) $value);
    }

    /**
     * Housekeeping of the findings of the inventories (daily): acknowledged ones that are older than the expiry open again,
     * the findings of a rule that is off (or not for the platform of the device) are resolved, and the findings of a device
     * that has not reported for the stale days are marked stale (a report that finds them again makes them current). A finding
     * of a port scan is about what another host saw from the network, so it is stale by the age of that scan, not by the reports
     * of the device it is linked to (a ping-only one sends none).
     *
     * @return array{reopened: int, resolved: int, stale: int}
     */
    public static function sweep(): array
    {
        $result = ['reopened' => 0, 'resolved' => 0, 'stale' => 0];
        $inventory = SecurityFinding::query()->open()->whereNotNull('device_id');
        if (($days = self::ackDays()) > 0) {
            $result['reopened'] = (clone $inventory)->whereNotNull('acknowledged_at')->where('acknowledged_at', '<', now()->subDays($days))
                ->whereHas('rule', fn ($rule) => $rule->where('source', '!=', 'events'))
                ->update(['acknowledged_at' => null, 'acknowledged_by' => null]);
        }
        // What no scan will look at again: the rule is off, or is not for the platform of the device.
        (clone $inventory)->with(['rule', 'device'])->chunkById(500, function ($findings) use (&$result) {
            $result['resolved'] += self::resolve($findings->filter(fn (SecurityFinding $finding) => $finding->rule !== null && $finding->device !== null && $finding->rule->source !== 'events'
                && (! $finding->rule->enabled || ! $finding->rule->appliesTo($finding->device))));
        });
        if (($days = self::staleDays()) > 0) {
            $silent = SecurityInventory::query()->where('collected_at', '<', now()->subDays($days))->pluck('device_id');
            $portScan = fn ($rule) => $rule->where('source', 'portscan');
            $result['stale'] = (clone $inventory)->whereDoesntHave('rule', $portScan)->whereIn('device_id', $silent)->whereNull('stale_at')->update(['stale_at' => now()])
                + (clone $inventory)->whereHas('rule', $portScan)->where('last_seen_at', '<', now()->subDays($days))->whereNull('stale_at')->update(['stale_at' => now()]);
        }

        return $result;
    }

    /** The portal setting that turns the logs of all agents off (system admins, Security page). */
    public const LOGS_SETTING = 'mdm.security_logs';

    /** Whether the portal takes the logs the agents send (on unless a system admin turned it off). */
    public static function logsAllowed(): bool
    {
        return (string) Setting::query()->whereNull('settable_id')->where('index', self::LOGS_SETTING)->value('value') !== '0';
    }

    public static function setLogsAllowed(bool $allowed): void
    {
        Setting::query()->whereNull('settable_id')->updateOrCreate(['index' => self::LOGS_SETTING], ['value' => $allowed ? '1' : '0', 'type' => SettingDataType::BOOL]);
    }

    /**
     * The sources of a collection as an agent sends them, cleaned: each {source, state} (unchanged),
     * {source, base, state, upsert: [[key, hash, item], ...], remove: [key, ...]} (a delta) or
     * {source, full: true, state, upsert: [...]} (everything). Null when something is not right.
     *
     * @return array<int, array>|null
     */
    public static function normalizeSources(mixed $sources, ?string &$problem = null): ?array
    {
        $problem = null;
        if (! is_array($sources) || ! array_is_list($sources) || count($sources) > count(SecurityInventory::SOURCES)) {
            $problem = 'sources: not a list of at most '.count(SecurityInventory::SOURCES);

            return null;
        }
        $clean = [];
        $isKey = fn ($key) => is_string($key) && (preg_match('/^[0-9a-f]{16}$/', $key) || $key === SecurityInventory::POSTURE_KEY);
        foreach ($sources as $delta) {
            $source = is_array($delta) ? ($delta['source'] ?? null) : null;
            // A partial delta (agents 1.49.0+): some items of the source re-read by the light check. It has no state or base:
            // it does not move the state the next full delta is checked against.
            $partial = is_array($delta) && ($delta['partial'] ?? false) === true;
            if (! in_array($source, SecurityInventory::SOURCES, true) || isset($clean[$source])
                || ($partial && ! in_array($source, self::PARTIAL_SOURCES, true))
                || (! $partial && (! is_string($delta['state'] ?? null) || ! preg_match('/^[0-9a-f]{64}$/', $delta['state'])
                    || (isset($delta['base']) && (! is_string($delta['base']) || ! preg_match('/^[0-9a-f]{64}$/', $delta['base'])))))) {
                $problem = (is_string($source) ? mb_substr($source, 0, 20) : 'a source').': unknown, twice, or without a valid state / base';

                return null;
            }
            $upsert = [];
            foreach ($delta['upsert'] ?? [] as $row) {
                // Windows PowerShell 5.1 writes an array that went through the pipeline as an
                // object (agents before 1.21.1): {"value": [key, hash, fields], "Count": 3}.
                if (is_array($row) && ! array_is_list($row) && is_array($row['value'] ?? null) && array_is_list($row['value'])) {
                    $row = $row['value'];
                }
                if (! is_array($row) || count($row) !== 3 || ! $isKey($row[0]) || ! is_string($row[1]) || ! preg_match('/^[0-9a-f]{16}$/', $row[1]) || ! is_array($row[2])) {
                    $problem = "{$source}: an item is not [key, hash, fields]";

                    return null;
                }
                $upsert[] = [$row[0], $row[1], SecurityInventory::sanitizeItem($source, $row[2])];
            }
            $remove = array_values(array_filter($delta['remove'] ?? [], $isKey));
            $limit = $partial ? self::PARTIAL_LIMIT : SecurityInventory::LIMITS[$source];
            if (count($upsert) > $limit || count($remove) > $limit * ($partial ? 1 : 2)) {
                $problem = "{$source}: ".count($upsert).' items, at most '.$limit;

                return null;
            }
            $clean[$source] = [
                'source' => $source,
                'state' => $partial ? null : $delta['state'],
                'base' => $partial ? null : ($delta['base'] ?? null),
                'full' => ! $partial && (bool) ($delta['full'] ?? false),
                'partial' => $partial,
                'upsert' => $upsert,
                'remove' => $remove,
            ];
        }

        return array_values($clean);
    }

    /**
     * The sources whose delta does not follow what the server has stored (the agent sends them
     * whole next): checked when a collection comes in, before anything is stored.
     *
     * @param  array<int, array>  $sources  from normalizeSources
     * @return array<int, string>
     */
    public static function mismatches(Device $device, array $sources): array
    {
        $states = SecurityInventory::query()->where('device_id', $device->id)->value('states');
        $states = is_array($states) ? $states : (is_string($states) ? (json_decode($states, true) ?: []) : []);
        $wrong = [];
        foreach ($sources as $delta) {
            if (empty($delta['partial']) && ! self::follows($states[$delta['source']] ?? null, $delta)) {
                $wrong[] = $delta['source'];
            }
        }

        return $wrong;
    }

    /** Whether a delta applies to a stored state (everything does; an unchanged source needs the same state). */
    private static function follows(?string $stored, array $delta): bool
    {
        if ($delta['full']) {
            return true;
        }

        return self::unchanged($delta) ? $stored === $delta['state'] : $stored === $delta['base'];
    }

    /** A source the agent reports only by its state: nothing changed since the state the server has. */
    private static function unchanged(array $delta): bool
    {
        return ! $delta['full'] && $delta['base'] === null && $delta['upsert'] === [] && $delta['remove'] === [];
    }

    /**
     * Applies the deltas of a collection in one transaction: a source is only changed when its
     * stored state is the one the delta follows, and the result must have the state the agent
     * computed (otherwise nothing of the collection is stored).
     *
     * @param  array<int, array>  $sources  from normalizeSources
     * @return array<string, array{full: bool, base: ?string, state: string, old: array<int, array>, new: array<int, array>}>
     *                                                                                                                        what changed per source (the items before and after), for the incremental scan
     *
     * @throws SecurityStateMismatch
     */
    public static function applyDeltas(Device $device, array $sources): array
    {
        $changes = [];
        DB::transaction(function () use ($device, $sources, &$changes) {
            $inventory = SecurityInventory::query()->where('device_id', $device->id)->lockForUpdate()->first()
                ?? new SecurityInventory(['device_id' => $device->id, 'states' => []]);
            $states = $inventory->states ?? [];

            foreach ($sources as $delta) {
                $source = $delta['source'];
                if (! empty($delta['partial'])) {
                    continue;
                }
                if (! self::follows($states[$source] ?? null, $delta)) {
                    throw new SecurityStateMismatch($source);
                }
                if (self::unchanged($delta)) {
                    // Unchanged: the stored state is the agent's state (checked above).
                    continue;
                }
                // The things of the source are the inventory of the device (a sample only where one changed).
                $stored = InventoryService::apply($device->getMorphClass(), $device->id, $source, $delta['upsert'], $delta['remove'], $delta['full']);
                $changes[$source] = ['full' => $delta['full'], 'base' => $delta['base'], 'state' => $delta['state'], 'old' => $stored['old'], 'new' => array_column($delta['upsert'], 2)];
                // What is stored must add up to the state the agent has.
                $hashes = InventoryService::current($device->getMorphClass(), $device->id, $source);
                if (count($hashes) > SecurityInventory::LIMITS[$source] || SecurityInventory::stateOf($hashes) !== $delta['state']) {
                    throw new SecurityStateMismatch($source, 'does not add up to the state of the agent');
                }
                $states[$source] = $delta['state'];
            }

            $inventory->states = $states;
            $inventory->collected_at = now();
            $inventory->save();
        });

        return $changes;
    }

    /**
     * A collection (SecurityInbox: the inventory deltas, the logs already parsed into events):
     * applied, the events recorded, then scanned.
     *
     * @param  array<int, array>  $sources  from normalizeSources
     * @param  array<int, array>  $events  from SecurityInventory::sanitizeEvents
     * @return array{opened: int, resolved: int}
     *
     * @throws SecurityStateMismatch
     */
    public static function ingest(Device $device, array $sources, array $events = []): array
    {
        $partials = array_values(array_filter($sources, fn (array $delta) => ! empty($delta['partial'])));
        $sources = array_values(array_filter($sources, fn (array $delta) => empty($delta['partial'])));
        if ($partials !== [] && $sources === [] && $events === []) {
            // Only the light re-check of the agent: nothing but the items it names is looked at.
            return self::scanItems($device, self::applyPartial($device, $partials));
        }
        $changes = self::applyDeltas($device, $sources);
        $touched = self::applyPartial($device, $partials);
        // The events stored before these: what "not seen in N days" (unseen_days) compares with.
        $before = (int) SecurityEvent::query()->max('id');
        SecurityEvent::record($device, $events);
        $counts = self::scan($device, $events, $changes, $before);
        if ($touched !== []) {
            $more = self::scanItems($device, $touched);
            $counts = ['opened' => $counts['opened'] + $more['opened'], 'resolved' => $counts['resolved'] + $more['resolved']];
        }

        return $counts;
    }

    /**
     * The partial deltas of a collection: the named items are stored (nothing else of the source changes, and the state the
     * next full delta follows stays what it was: a full delta that does not add up to the stored items is refused as a
     * mismatch and the source is sent whole, see forgetState). Not stored for a device that sent no inventory yet.
     *
     * @param  array<int, array>  $partials  from normalizeSources
     * @return array<string, array{old: array<int, array>, new: array<int, array>}> the items before and after, by source
     */
    public static function applyPartial(Device $device, array $partials): array
    {
        $changes = [];
        if ($partials === [] || ! SecurityInventory::query()->where('device_id', $device->id)->exists()) {
            return $changes;
        }
        DB::transaction(function () use ($device, $partials, &$changes) {
            SecurityInventory::query()->where('device_id', $device->id)->lockForUpdate()->first();
            foreach ($partials as $delta) {
                $stored = InventoryService::apply($device->getMorphClass(), $device->id, $delta['source'], $delta['upsert'], $delta['remove'], false);
                $changes[$delta['source']] = ['old' => $stored['old'], 'new' => array_column($delta['upsert'], 2)];
            }
        });

        return $changes;
    }

    /**
     * What a source is stored as is not what the agent has (a partial delta stored something its next full one does not add up
     * to): the stored state is dropped, so the next collection is refused with this source to be sent whole.
     */
    public static function forgetState(Device $device, string $source): void
    {
        DB::transaction(function () use ($device, $source) {
            $inventory = SecurityInventory::query()->where('device_id', $device->id)->lockForUpdate()->first();
            if ($inventory !== null) {
                $states = $inventory->states ?? [];
                unset($states[$source]);
                $inventory->states = $states;
                $inventory->save();
            }
        });
    }

    /**
     * The software rules on the items a partial delta changed. A rule that judges groups of packages (CVEs, groups of a tool) is
     * given the other items of their groups too (the CVEs of a package are judged with its siblings of one source package). A
     * finding is resolved when the package is gone or fixed, and opened or updated when a vulnerable version came. Only the
     * thresholds are left to the next full collection.
     *
     * @param  array<string, array{old: array<int, array>, new: array<int, array>}>  $changes  from applyPartial
     * @return array{opened: int, resolved: int}
     */
    public static function scanItems(Device $device, array $changes): array
    {
        $counts = ['opened' => 0, 'resolved' => 0];
        $inventory = SecurityInventory::query()->where('device_id', $device->id)->first();
        if ($changes === [] || $inventory === null) {
            return $counts;
        }
        $all = $inventory->items('software');
        $touchedItems = [...($changes['software']['old'] ?? []), ...($changes['software']['new'] ?? [])];
        // The running kernel changed (a restart): the kernel packages are judged again (an old kernel is no hole once it does not run).
        if (isset($changes['os']) && ($changes['os']['old'][0]['Kernel'] ?? null) !== ($changes['os']['new'][0]['Kernel'] ?? null)) {
            $touchedItems = [...$touchedItems, ...array_filter($all, fn ($item) => str_starts_with(strtolower((string) ($item['Name'] ?? '')), 'linux-'))];
        }
        // The device reports: what was stale is current.
        SecurityFinding::query()->where('device_id', $device->id)->whereNotNull('stale_at')->update(['stale_at' => null]);
        if ($touchedItems === []) {
            return $counts;
        }
        SecurityRule::syncBuiltIn();
        $context = self::context($device);
        $open = null;
        foreach (SecurityRule::scanPlan() as $plan) {
            $rule = $plan['rule'];
            $definition = $rule->definition;
            if ($plan['event'] || $plan['source'] !== 'software' || ! $plan['enabled'] || ! ($plan['platform'] === 'any' || $plan['platform'] === $device->platform)
                || self::allowed($rule, $device) || isset($definition['threshold'])) {
                continue;
            }
            // Which finding an item belongs to: the group of a CVE or grouping rule, else the item itself. A rule of the second
            // kind was left to the next full collection, so its finding stayed open up to a day after the program was removed.
            $finding = isset($definition['cves']) || isset($definition['group'])
                ? fn (array $item) => self::groupOf($definition, $item)[0]
                : fn (array $item) => SecurityRules::fingerprint($definition, $item);
            $touched = [];
            foreach ($touchedItems as $item) {
                $touched[$finding($item)] = true;
            }
            $subset = array_values(array_filter($all, fn ($item) => isset($touched[$finding($item)])));
            $open ??= self::openFindings($device);
            $findings = $open->get($rule->id, collect());
            // A rule of single items that finds nothing and has nothing open has nothing to write (most of the thousands of rules).
            if ($findings->isEmpty() && $subset === []) {
                continue;
            }
            $result = self::guard($rule, $device, function () use ($device, $rule, $definition, $subset, $touched, $findings, $context) {
                $found = self::matches($definition, $subset, $context);
                $byFingerprint = $findings->keyBy('fingerprint');
                $room = max(0, self::MAX_FINDINGS_PER_RULE - $byFingerprint->count());
                $opened = self::write($device, $rule, $found, $byFingerprint, $room);

                return ['opened' => $opened, 'resolved' => self::resolve($findings->filter(fn ($finding) => isset($touched[$finding->fingerprint]) && ! isset($found[$finding->fingerprint])))];
            });
            self::add($counts, $result);
        }
        if ($counts['opened'] + $counts['resolved'] > 0) {
            SoftwareWatchService::forget($device->id);
            LiveUpdates::device($device->id, 'security');
        }

        return $counts;
    }

    /** A rule is checked in full again at least this often (a safety net for the incremental scan). */
    private const FULL_SCAN_AFTER = 86400;

    /**
     * The rules on the device's last inventory (and on the events that just came in). Work that
     * would find the same as last time is not done: a rule whose definition and source have not
     * changed since it ran is skipped, and when only some items changed (the deltas of a
     * collection) a rule looks at those items alone.
     *
     * @param  array<int, array>  $events
     * @param  array<string, array>|null  $changes  from applyDeltas, null: look at everything
     * @return array{opened: int, resolved: int}
     */
    public static function scan(Device $device, array $events = [], ?array $changes = null, ?int $eventsBefore = null): array
    {
        SecurityRule::syncBuiltIn();
        $inventory = SecurityInventory::query()->where('device_id', $device->id)->first();
        $counts = ['opened' => 0, 'resolved' => 0];
        if ($inventory === null) {
            return $counts;
        }

        // The device reports again: what was stale is current (or resolved below).
        SecurityFinding::query()->where('device_id', $device->id)->whereNotNull('stale_at')->update(['stale_at' => null]);
        $states = $inventory->states ?? [];
        $scanned = $inventory->scanned ?? [];
        $previous = ($scanned['full_at'] ?? 0) > time() - self::FULL_SCAN_AFTER ? ($scanned['rules'] ?? []) : [];
        $next = [];
        $open = null;
        // Read once per scan and only when a rule needs it: context() loads the whole inventory of the device. Read by every rule
        // of a full scan (thousands of rules of the feed) it made the job outlast its timeout on a device with much software.
        $context = null;
        $contextState = null;
        $platform = $device->platform;
        foreach (SecurityRule::scanPlan() as $plan) {
            $active = $plan['enabled'] && ($plan['platform'] === 'any' || $plan['platform'] === $platform) && ! self::allowed($plan['rule'], $device);
            if ($plan['event']) {
                if ($active && $events !== []) {
                    $rule = $plan['rule'];
                    $open ??= self::openFindings($device);
                    self::add($counts, self::guard($rule, $device, fn () => self::scanEvents($device, $rule, $open->get($rule->id, collect()), $events, $eventsBefore)));
                }

                continue;
            }
            $mark = [$plan['token'].($active ? '' : '!'), $states[$plan['source']] ?? ''];
            // The CVEs of a package are judged with the updates the device offers and with its system (release, running kernel): a new
            // list of updates or a restart into another kernel is a new state for these rules, although the software did not change.
            if (isset($plan['rule']->definition['cves'])) {
                $contextState ??= md5(json_encode($context ??= self::context($device)));
                $mark[1] .= '+'.$contextState;
            }
            $before = $previous[$plan['id']] ?? null;
            if ($before !== null && $before[0] === $mark[0] && ($before[1] === $mark[1] || ! $active)) {
                $next[$plan['id']] = $mark;

                continue;
            }
            $rule = $plan['rule'];
            $open ??= self::openFindings($device);
            $findings = $open->get($rule->id, collect());
            $result = self::guard($rule, $device, function () use ($device, $rule, $active, $findings, $inventory, $before, $mark, $changes, &$context) {
                if (! $active) {
                    // Switched off: what it found is gone with it.
                    return ['opened' => 0, 'resolved' => self::resolve($findings)];
                }
                $change = $changes[$rule->source] ?? null;
                $incremental = $before !== null && $before[0] === $mark[0] && $change !== null && ! $change['full']
                    && $change['base'] === $before[1] && $change['state'] === $mark[1]
                    && ! isset($rule->definition['threshold']) && ! isset($rule->definition['cves']) && ! isset($rule->definition['group']) && $rule->source !== 'posture';

                $context ??= self::context($device);

                return $incremental
                    ? self::scanChanged($device, $rule, $findings, $change, $context)
                    : self::scanInventory($device, $rule, $findings, $inventory->items($rule->source), $context);
            });
            if ($result !== null) {
                $next[$rule->id] = $mark;
                self::add($counts, $result);
            }
        }

        $full = $scanned['full_at'] ?? 0;
        $fresh = ['rules' => $next, 'full_at' => $previous === [] ? time() : $full];
        if ($fresh !== $scanned) {
            $inventory->forceFill(['scanned' => $fresh])->saveQuietly();
        }
        if ($counts['opened'] + $counts['resolved'] > 0) {
            LiveUpdates::device($device->id, 'security');
        }

        return $counts;
    }

    /** Whether the device is allowed to have what the rule looks for (its role: a tag of "allow_tags", e.g. developer). */
    private static function allowed(SecurityRule $rule, Device $device): bool
    {
        foreach ($rule->definition['allow_tags'] ?? [] as $tag) {
            if ($device->hasTag((string) $tag)) {
                return true;
            }
        }

        return false;
    }

    /** @return Collection<int, Collection<int, SecurityFinding>> the open findings of a device by rule */
    private static function openFindings(Device $device): Collection
    {
        return SecurityFinding::query()->open()->where('device_id', $device->id)->get()->groupBy('security_rule_id');
    }

    /** What a rule does, null when it fails (the others go on, it is tried again next time). */
    private static function guard(SecurityRule $rule, Device $device, callable $work): ?array
    {
        try {
            return $work();
        } catch (Throwable $e) {
            Log::warning("Security rule {$rule->key} failed on device {$device->id}: {$e->getMessage()}");

            return null;
        }
    }

    private static function add(array &$counts, ?array $result): void
    {
        $counts['opened'] += $result['opened'] ?? 0;
        $counts['resolved'] += $result['resolved'] ?? 0;
    }

    /**
     * The rules on every device with an inventory, after rules changed.
     *
     * @return array{opened: int, resolved: int}
     */
    public static function scanAll(): array
    {
        $counts = ['opened' => 0, 'resolved' => 0];
        // A device that has not reported for the stale days is left alone: its findings are stale (sweep) and a scan would make them current
        // again (scan() clears stale_at) on data that is weeks old. It is scanned with the new rules by its first report after it wakes up,
        // because the scan of a report compares the rules of the feed with what the last scan of the device used.
        $days = self::staleDays();
        $ids = SecurityInventory::query()
            ->when($days > 0, fn ($query) => $query->where('collected_at', '>=', now()->subDays($days)))
            ->pluck('device_id');
        foreach (Device::query()->whereIn('id', $ids)->get() as $device) {
            $result = self::scan($device);
            $counts['opened'] += $result['opened'];
            $counts['resolved'] += $result['resolved'];
        }
        // Port-scan findings re-evaluate too, so a changed/added portscan rule takes effect.
        $ports = self::scanAllPorts();
        $counts['opened'] += $ports['opened'];
        $counts['resolved'] += $ports['resolved'];

        return $counts;
    }

    /** Re-runs the portscan rules over every stored port scan (after rules change). */
    public static function scanAllPorts(): array
    {
        $counts = ['opened' => 0, 'resolved' => 0];
        foreach (PortScanResult::query()->cursor() as $result) {
            $one = rescue(fn () => self::scanPorts($result), ['opened' => 0, 'resolved' => 0]);
            $counts['opened'] += $one['opened'];
            $counts['resolved'] += $one['resolved'];
        }

        return $counts;
    }

    /**
     * Runs the `portscan` detection rules over one scanned host's open ports: opens a finding per
     * matching port and resolves this host's findings whose port/condition is gone. The finding is
     * linked to a managed device when the address is one, otherwise it keeps the network target
     * (target_ip/mac) and no device — so unknown neighbours get findings too.
     */
    public static function scanPorts(PortScanResult $result): array
    {
        SecurityRule::syncBuiltIn();
        $rules = SecurityRule::query()->where('source', 'portscan')->where('enabled', true)->get();
        if ($rules->isEmpty()) {
            return ['opened' => 0, 'resolved' => 0];
        }

        $items = $result->toSecurityItems();
        $device = self::deviceForAddress($result->ip);
        $target = [
            'device_id' => $device?->id,
            'target_ip' => $result->ip,
            'target_mac' => NetworkNeighbour::query()->where('ip', $result->ip)->orderByDesc('last_seen_at')->value('mac'),
            'network' => $result->network,
            'site' => $result->site,
        ];

        $open = SecurityFinding::query()->open()->whereIn('security_rule_id', $rules->modelKeys())
            ->where('site', $result->site)->where('target_ip', $result->ip)->get()
            ->groupBy('security_rule_id');

        // Seen when the port was scanned, not when the rules run: a new feed re-runs them over stored scans (scanAllPorts).
        $seen = $result->scanned_at ?? now();
        $days = self::staleDays();
        $current = $days === 0 || $seen->gte(now()->subDays($days));

        $opened = 0;
        $resolvedIds = [];
        DB::transaction(function () use ($rules, $items, $target, $open, $seen, $current, &$opened, &$resolvedIds) {
            foreach ($rules as $rule) {
                $found = self::matches($rule->definition, $items);
                $ruleOpen = ($open->get($rule->id) ?? collect())->keyBy('fingerprint');
                $rows = [];
                foreach ($found as $fingerprint => $match) {
                    $finding = $ruleOpen->get($fingerprint);
                    if ($finding === null) {
                        $rows[] = $target + [
                            'security_rule_id' => $rule->id,
                            'fingerprint' => $fingerprint,
                            'severity' => $rule->severity,
                            'message' => self::message($match),
                            'details' => json_encode($match['item'], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES),
                            'first_seen_at' => $seen,
                            'last_seen_at' => $seen,
                            'created_at' => now(),
                            'updated_at' => now(),
                        ];

                        continue;
                    }
                    $fresh = ['message' => self::message($match), 'details' => $match['item'], 'severity' => $rule->severity, 'device_id' => $target['device_id'], 'target_mac' => $target['target_mac']];
                    if ($finding->message !== $fresh['message'] || $finding->details !== $fresh['details'] || $finding->severity !== $fresh['severity'] || $finding->device_id !== $fresh['device_id'] || $finding->last_seen_at->lt($seen->copy()->subHour()) || ($current && $finding->stale_at !== null)) {
                        $finding->update($fresh + ['last_seen_at' => $seen] + ($current ? ['stale_at' => null] : []));
                    }
                }
                foreach (array_chunk($rows, 100) as $chunk) {
                    SecurityFinding::query()->insert($chunk);
                }
                $opened += count($rows);
                foreach ($ruleOpen as $fingerprint => $finding) {
                    if (! isset($found[$fingerprint])) {
                        $resolvedIds[] = $finding->id;
                    }
                }
            }
            if ($resolvedIds !== []) {
                SecurityFinding::query()->whereKey($resolvedIds)->update(['resolved_at' => now()]);
            }
        });

        return ['opened' => $opened, 'resolved' => count($resolvedIds)];
    }

    /** The managed device at an address (a ping-only device, or an agent whose own IP it is), or null. */
    private static function deviceForAddress(string $ip): ?Device
    {
        $ping = Device::query()->where('kind', 'ping')->whereSettingIn('lan.address', [$ip])->first();
        if ($ping !== null) {
            return $ping;
        }
        foreach (Device::all()->reject(fn (Device $device) => $device->isPingOnly) as $agent) {
            foreach ($agent->networks as $interface) {
                foreach ($interface['Addresses'] ?? [] as $address) {
                    if (($address['Address'] ?? null) === $ip) {
                        return $agent;
                    }
                }
            }
        }

        return null;
    }

    /**
     * What a rule (a definition, not saved yet) finds on a device's last inventory, for the editor.
     *
     * @return array<int, array{message: string, item: array}>|null null without an inventory
     */
    public static function preview(array $definition, Device $device): ?array
    {
        $inventory = SecurityInventory::query()->where('device_id', $device->id)->first();
        if ($inventory === null) {
            return null;
        }
        $items = $definition['source'] === 'events'
            ? SecurityEvent::query()->forDevice($device->id)->where('occurred_at', '>=', now()->subDay())->get()
                ->map(fn (SecurityEvent $event) => ['Type' => $event->type, 'Count' => $event->count, 'User' => $event->user, 'Source' => $event->source, 'Message' => $event->message, 'Last' => (string) $event->occurred_at])->all()
            : $inventory->items($definition['source']);

        return array_map(fn ($match) => ['message' => $match['message'], 'item' => $match['item']], self::matches($definition, $items, self::context($device)));
    }

    /** What a rule needs to know of the device besides the list it looks at: the release of its distribution. */
    private static function context(Device $device): array
    {
        $os = SecurityInventory::query()->where('device_id', $device->id)->first()?->items('os')[0] ?? SecurityCves::osOfName($device->os);

        return ['release' => SecurityCves::release($os), 'os' => $os['Id'] ?? null, 'kernel' => $os['Kernel'] ?? null, 'arch' => $os['Arch'] ?? null,
            // An apt update of a package wins over a release of the same name.
            'updates' => SecurityRules::offeredVersions(self::offeredUpdates($device))
                + ($device->platform === 'windows' ? [] : SecurityRules::offeredReleases($device->apps_packages_updates)),
            'source_packages' => $device->agent_version !== null && version_compare($device->agent_version, Device::SOURCE_PACKAGE_VERSION, '>='),
            'packages' => $device->platform === 'windows' ? SecurityRules::offeredPackages($device->apps_packages_updates) : []];
    }

    /** @return array<int, array> the apt updates the device offers (the `os_update` rows of the report; none for a device that is not on dpkg) */
    private static function offeredUpdates(Device $device): array
    {
        return $device->platform === 'windows' ? [] : array_values(array_filter($device->updates, 'is_array'));
    }

    /** Names of a finding of a threshold in its message; the details have them all. */
    private const MESSAGE_ITEMS = 30;

    /**
     * The findings of a rule in a list: one per matching item, or one for the whole list with
     * "threshold", or one per group of items ("group", and the packages of one source package
     * with "cves"). Each: fingerprint, message, item (the details), and for a rule with "cves" the
     * severity of its CVEs and "legacy", the fingerprints the packages of the group had when each was a finding.
     *
     * @param  array{release?: ?string, os?: ?string, kernel?: ?string, arch?: ?string, updates?: array<string, string>, source_packages?: bool}  $context
     * @return array<string, array{fingerprint: string, message: string, item: array, severity?: string, legacy?: array<int, string>}>
     */
    public static function matches(array $definition, array $items, array $context = []): array
    {
        if (($definition['source'] ?? null) === 'posture') {
            // A failed apt-get update: the repositories that are the problem and what to do about them (AptUpdate).
            $items = array_map(fn ($item) => is_array($item) && ($item['AptUpdateOk'] ?? null) === false ? $item + AptUpdate::fields($item['AptUpdateErrors'] ?? null) : $item, $items);
        }
        // What the device offers (the list of updates) is the candidate of a package whose agent sent none.
        if (($definition['source'] ?? null) === 'software' && ! empty($context['updates'])) {
            $items = SecurityRules::withOffered($items, $context['updates']);
        }
        if (($definition['source'] ?? null) === 'software') {
            $items = SecurityRules::withProjectVersion($items);
        }
        // What winget offers is the candidate of a program of Windows: without it a CVE is not "update available".
        if (($definition['source'] ?? null) === 'software' && ! empty($context['packages'])) {
            $items = SecurityRules::withOfferedPackages($items, $context['packages']);
        }
        $matching = SecurityRules::matching($definition, $items);
        // A rule with "cves" says what it found by itself (the "message" of the feed counts the CVEs for servers that do not judge them one by one).
        $template = isset($definition['cves']) ? '{Packages}: {CveCount} CVEs ({Status}): {Cves}' : ($definition['message'] ?? $definition['name']);
        $found = [];

        if (isset($definition['threshold'])) {
            if (count($matching) < $definition['threshold']) {
                return [];
            }
            $names = array_map(fn ($item) => self::itemName($definition['source'], $item), array_slice($matching, 0, self::MESSAGE_ITEMS));
            $summary = ['count' => count($matching), 'items' => implode(', ', array_filter($names)).(count($matching) > self::MESSAGE_ITEMS ? ', …' : '')];
            // The message shows some of them; the finding keeps all, so nothing is lost behind the dots.
            $summary['all'] = array_slice(array_values(array_filter(array_map(fn ($item) => self::itemName($definition['source'], $item), $matching))), 0, 500);
            $fingerprint = SecurityRules::fingerprint($definition, null);

            return [$fingerprint => [
                'fingerprint' => $fingerprint,
                'message' => SecurityRules::render($template, $summary + ($matching[0] ?? [])),
                'item' => $summary,
            ]];
        }

        if (isset($definition['cves']) || isset($definition['group'])) {
            return self::matchGroups($definition, $matching, $template, $context);
        }

        foreach ($matching as $item) {
            $fingerprint = SecurityRules::fingerprint($definition, $item);
            if (isset($found[$fingerprint])) {
                continue;
            }
            $found[$fingerprint] = ['fingerprint' => $fingerprint, 'message' => SecurityRules::render($template, $item), 'item' => $item];
            if (count($found) >= self::MAX_FINDINGS_PER_RULE) {
                break;
            }
        }

        return $found;
    }

    /**
     * Findings of groups of packages: the binary packages of one source package (libsoup-3.0-0 and libsoup-3.0-common
     * are libsoup3) with the CVEs that affect them (a rule with "cves": none left, no finding), or the packages of one
     * tool (nmap, nmap-common, zenmap) by the first group of the pattern of "group". The fingerprint of a group of one
     * package is the one it always had, so what was acknowledged stays acknowledged.
     *
     * @param  array<int, array>  $matching
     * @return array<string, array>
     */
    private static function matchGroups(array $definition, array $matching, string $template, array $context): array
    {
        $groups = [];
        $index = isset($definition['cves']) ? SecurityCves::index($definition['cves']) : null;
        $affects = fn (array $item) => SecurityCves::affecting($definition['cves'], $item, $context['release'] ?? null, $context['os'] ?? null, $index, $context['arch'] ?? null, ! empty($context['source_packages']));
        // What a newer kernel that is installed but not running yet still has: the rest of the CVEs of the running one a restart fixes.
        $newer = [];
        foreach (isset($definition['cves']) ? SecurityCves::newerKernels($matching, $context['kernel'] ?? null) : [] as $flavour => $kernel) {
            $newer[$flavour] = ['cves' => [], 'build' => $kernel['build']];
            foreach ($kernel['items'] as $one) {
                $newer[$flavour]['cves'] += $affects($one);
            }
        }
        foreach ($matching as $item) {
            $affecting = [];
            if (isset($definition['cves'])) {
                // An old kernel that is installed but not running (and its headers and tools) is not a hole: it is a package to remove.
                if (SecurityCves::isOtherKernel($item, $context['kernel'] ?? null)) {
                    continue;
                }
                // Headers, tools, perf and libc headers of the kernel source are not loaded: a kernel CVE is not a hole of them.
                if (SecurityCves::isKernelDevelopment($item)) {
                    continue;
                }
                $affecting = $affects($item);
                if ($affecting === []) {
                    continue;
                }
            }
            [$fingerprint, $group] = self::groupOf($definition, $item);
            $built = $newer === [] ? null : SecurityCves::kernelBuild($item);
            if ($built !== null && isset($newer[$built[0]])) {
                foreach (array_keys(array_diff_key($affecting, $newer[$built[0]]['cves'])) as $id) {
                    $affecting[$id]['status'] = 'restart_required';
                    $groups[$fingerprint]['restart'][$id] = true;
                    $groups[$fingerprint]['restartKernel'] = $newer[$built[0]]['build'].'-'.$built[0];
                }
            }
            $groups[$fingerprint]['items'][] = $item;
            $groups[$fingerprint]['legacy'][] = SecurityRules::fingerprint($definition, $item);
            $groups[$fingerprint]['group'] = $group;
            foreach ($affecting as $id => $cve) {
                // The status of a CVE is its most urgent one over the packages of the group, which hides that an update fixes it for one of them:
                // that is kept apart (the finding says "no fix", the row of the update still has to say what it fixes).
                if ($cve['status'] === 'update_available') {
                    $groups[$fingerprint]['updatable'][$id] = $cve;
                    $groups[$fingerprint]['updatePackages'][(string) ($item['Name'] ?? '')] = true;
                    if ($cve['offered'] ?? false) {
                        $groups[$fingerprint]['offered'] = true;
                    }
                }
                $known = $groups[$fingerprint]['cves'][$id] ?? null;
                if ($known === null || array_search($cve['status'], array_keys(SecurityCves::STATUSES)) < array_search($known['status'], array_keys(SecurityCves::STATUSES))) {
                    $groups[$fingerprint]['cves'][$id] = $cve;
                }
            }
        }

        $found = [];
        foreach ($groups as $fingerprint => $group) {
            $items = $group['items'];
            $item = $items[0];
            $item['Packages'] = implode(', ', array_unique(array_map(fn ($one) => trim(($one['Name'] ?? '').' '.($one['Version'] ?? '')), $items)));
            $item['PackageNames'] = implode(', ', array_unique(array_map(fn ($one) => (string) ($one['Name'] ?? ''), $items)));
            if ($group['group'] !== null) {
                $item['Group'] = $group['group'];
            }
            $match = ['fingerprint' => $fingerprint, 'legacy' => array_values(array_diff(array_unique($group['legacy']), [$fingerprint]))];
            if (isset($group['cves'])) {
                $cves = $group['cves'];
                ksort($cves);
                $item['CveCount'] = count($cves);
                $item['Cves'] = self::fit(array_keys($cves), 600);
                $item['Status'] = SecurityCves::statusLabel(SecurityCves::findingStatus($cves, isset($group['offered'])), $context['os'] ?? null, $context['release'] ?? null);
                $item['Remediation'] = SecurityCves::remediation($items, $cves, isset($group['updatable']), $context['os'] ?? null, $context['release'] ?? null);
                if (isset($group['updatable'])) {
                    $updatable = $group['updatable'];
                    ksort($updatable);
                    $item['UpdateCves'] = self::fit(array_keys($updatable), 600);
                    $item['UpdatePackages'] = implode(', ', array_keys($group['updatePackages']));
                }
                if (isset($group['restart'])) {
                    $restart = $group['restart'];
                    ksort($restart);
                    $item['RestartCves'] = self::fit(array_keys($restart), 600);
                    $item['RestartKernel'] = $group['restartKernel'];
                }
                $item['Severity'] = $match['severity'] = SecurityCves::severity($cves, $definition['severity'] ?? 'medium');
                // What a vulnerability scanner shows beside the severity: the highest CVSS score and the CVEs exploited in the wild (CISA KEV).
                if (($score = SecurityCves::maxCvss($cves)) !== null) {
                    $item['MaxCvss'] = $score;
                }
                if (($exploited = SecurityCves::exploited($cves)) !== []) {
                    $item['Exploited'] = self::fit($exploited, 300);
                }
            }
            $found[$fingerprint] = $match + ['message' => SecurityRules::render($template, $item), 'item' => $item];
            if (count($found) >= self::MAX_FINDINGS_PER_RULE) {
                break;
            }
        }

        return $found;
    }

    /**
     * The fingerprint of the finding an item belongs to (the packages of one source package, or of one tool) and its group, if the rule has groups.
     *
     * @return array{0: string, 1: ?string}
     */
    private static function groupOf(array $definition, array $item): array
    {
        $group = isset($definition['group']) ? self::groupName($definition['group'], $item) : null;
        // The signed kernel is built from the unsigned one: linux-image-* (linux-signed) and linux-headers-* (linux) are one finding.
        $name = $group ?? (strtolower((string) ($item['Source'] ?? '')) === 'dpkg' && ($item['SourcePackage'] ?? '') !== '' ? SecurityCves::trackerSource($item['SourcePackage']) : ($item['Name'] ?? ''));

        return [hash('sha256', implode("\x1f", [$definition['key'], mb_strtolower((string) $name), mb_strtolower((string) ($group !== null ? '' : ($item['Source'] ?? '')))])), $group];
    }

    /** The group of an item by the first group of the pattern on its field (lower case), null when it does not match. */
    private static function groupName(array $group, array $item): ?string
    {
        $regex = SecurityRules::regex($group['pattern']);
        if ($regex !== null && preg_match($regex, (string) SecurityRules::field($item, $group['field']), $m)) {
            $name = mb_strtolower($m[1] ?? $m[0]);

            // "names" puts tools of one family together (zenmap and ncat are nmap).
            return $group['names'][$name] ?? $name;
        }

        return mb_strtolower((string) ($item['Name'] ?? ''));
    }

    /** @param  array<int, string>  $ids  as many ids as fit in $limit characters, then "and n more" */
    private static function fit(array $ids, int $limit): string
    {
        $shown = [];
        $length = 0;
        foreach ($ids as $id) {
            if ($length + strlen($id) + 2 > $limit) {
                break;
            }
            $shown[] = $id;
            $length += strlen($id) + 2;
        }

        return implode(', ', $shown).(count($shown) < count($ids) ? ' and '.(count($ids) - count($shown)).' more' : '');
    }

    /**
     * @param  Collection<int, SecurityFinding>  $open
     * @param  array<string, mixed>  $context  of the device (self::context), read once for all rules of a scan
     */
    private static function scanInventory(Device $device, SecurityRule $rule, Collection $open, array $items, array $context): array
    {
        $found = self::matches($rule->definition, $items, $context);
        $byFingerprint = $open->keyBy('fingerprint');

        $opened = self::write($device, $rule, $found, $byFingerprint);

        return ['opened' => $opened, 'resolved' => self::resolve($open->reject(fn ($finding) => isset($found[$finding->fingerprint])))];
    }

    /**
     * A rule on the items that changed (not on the whole list): what the items that went away or
     * changed had found is resolved unless they still match, the new ones are matched.
     *
     * @param  Collection<int, SecurityFinding>  $open
     * @param  array{old: array<int, array>, new: array<int, array>}  $change
     * @param  array<string, mixed>  $context  of the device, as the full scan has it (self::context)
     */
    private static function scanChanged(Device $device, SecurityRule $rule, Collection $open, array $change, array $context): array
    {
        $definition = $rule->definition;
        // Judged with what the device offers, as the full scan does: else a change of one item took its update back.
        $found = self::matches($definition, $change['new'], $context);
        if ($found === [] && $open->isEmpty()) {
            return ['opened' => 0, 'resolved' => 0];
        }
        $touched = [];
        foreach ([...$change['old'], ...$change['new']] as $item) {
            $touched[SecurityRules::fingerprint($definition, $item)] = true;
        }
        $byFingerprint = $open->keyBy('fingerprint');
        $room = max(0, self::MAX_FINDINGS_PER_RULE - $byFingerprint->count());
        $opened = self::write($device, $rule, $found, $byFingerprint, $room);

        return ['opened' => $opened, 'resolved' => self::resolve($open->filter(fn ($finding) => isset($touched[$finding->fingerprint]) && ! isset($found[$finding->fingerprint])))];
    }

    /**
     * Updates the open findings that a rule found again (only when something about them changed,
     * their last_seen_at at most hourly) and opens the new ones in one insert.
     *
     * @param  array<string, array>  $found
     * @param  Collection<string, SecurityFinding>  $byFingerprint
     * @return int how many were opened
     */
    private static function write(Device $device, SecurityRule $rule, array $found, Collection $byFingerprint, ?int $room = null): int
    {
        $rows = [];
        DB::transaction(function () use ($device, $rule, $found, $byFingerprint, $room, &$rows) {
            foreach ($found as $fingerprint => $match) {
                $finding = $byFingerprint->get($fingerprint) ?? self::adopt($byFingerprint, $fingerprint, $match['legacy'] ?? []);
                $severity = $match['severity'] ?? $rule->severity;
                if ($finding === null) {
                    if ($room === null || count($rows) < $room) {
                        $rows[] = [
                            'device_id' => $device->id,
                            'security_rule_id' => $rule->id,
                            'fingerprint' => $fingerprint,
                            'severity' => $severity,
                            'message' => self::message($match),
                            'details' => json_encode($match['item'], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES),
                            'first_seen_at' => now(),
                            'last_seen_at' => now(),
                            'created_at' => now(),
                            'updated_at' => now(),
                        ];
                    }

                    continue;
                }
                $fresh = ['message' => self::message($match), 'details' => $match['item'], 'severity' => $severity];
                // Acknowledged, and now worse (a more severe CVE, the program runs as a service): it needs attention again.
                if ($finding->acknowledged_at !== null && (SecurityRules::SEVERITIES[$severity] ?? 9) < (SecurityRules::SEVERITIES[$finding->severity] ?? 9)) {
                    $fresh += ['acknowledged_at' => null, 'acknowledged_by' => null];
                }
                if ($finding->message !== $fresh['message'] || $finding->details !== $fresh['details'] || $finding->severity !== $fresh['severity'] || $finding->last_seen_at->lt(now()->subHour())) {
                    $finding->update($fresh + ['last_seen_at' => now()]);
                }
            }
            foreach (array_chunk($rows, 100) as $chunk) {
                SecurityFinding::query()->insert($chunk);
            }
        });

        return count($rows);
    }

    /**
     * A group of packages that were findings one by one (before the findings were grouped by source package) takes over
     * the one of them that was acknowledged (else the oldest), so acknowledging and the history stay; the others are
     * not in the new list of findings and are resolved with the rest of what the rule no longer finds.
     *
     * @param  Collection<string, SecurityFinding>  $byFingerprint
     * @param  array<int, string>  $legacy
     */
    private static function adopt(Collection $byFingerprint, string $fingerprint, array $legacy): ?SecurityFinding
    {
        $old = collect($legacy)->map(fn ($fp) => $byFingerprint->get($fp))->filter()
            ->sortBy([fn ($a, $b) => ($b->acknowledged_at !== null) <=> ($a->acknowledged_at !== null), fn ($a, $b) => $a->id <=> $b->id])->first();
        if ($old === null) {
            return null;
        }
        $old->update(['fingerprint' => $fingerprint]);
        $byFingerprint->forget($legacy);
        $byFingerprint->put($fingerprint, $old);

        return $old;
    }

    /**
     * Events add to an open finding of the same kind (user, source) or open a new one; nothing
     * resolves them but acknowledging.
     *
     * @param  Collection<int, SecurityFinding>  $open
     */
    private static function scanEvents(Device $device, SecurityRule $rule, Collection $open, array $events, ?int $eventsBefore = null): array
    {
        if (isset($rule->definition['unseen_days'])) {
            $events = self::unseen($rule->definition, $events, $eventsBefore);
        }
        if ($events === []) {
            return ['opened' => 0, 'resolved' => 0];
        }
        $byFingerprint = $open->whereNull('acknowledged_at')->keyBy('fingerprint');
        $opened = 0;
        foreach (self::matches($rule->definition, $events) as $fingerprint => $match) {
            $finding = $byFingerprint->get($fingerprint);
            if ($finding !== null) {
                $finding->update([
                    'message' => self::message($match),
                    'details' => $match['item'],
                    'severity' => $rule->severity,
                    'occurrences' => $finding->occurrences + 1,
                    'last_seen_at' => now(),
                ]);

                continue;
            }
            self::open($device, $rule, $match);
            $opened++;
        }

        return ['opened' => $opened, 'resolved' => 0];
    }

    /**
     * The events whose type with the same unseen_by fields (User and Source by default: who from
     * where) no device had in the unseen_days before this collection ($before: the last event
     * stored before it), e.g. a sign-in of a user from an address not seen for 10 days.
     */
    private static function unseen(array $definition, array $events, ?int $before): array
    {
        // The user and the address the event came from are in data.
        $columns = ['User' => 'data->user', 'Source' => 'data->source_origin'];
        $fields = $definition['unseen_by'] ?? array_keys($columns);

        return array_values(array_filter($events, function (array $event) use ($definition, $fields, $columns, $before) {
            $query = SecurityEvent::query()->where('type', (string) ($event['Type'] ?? ''))
                ->where('occurred_at', '>=', now()->subDays($definition['unseen_days']))
                ->when($before !== null, fn ($query) => $query->where('id', '<=', $before));
            foreach ($fields as $field) {
                $value = $event[$field] ?? null;
                $value === null ? $query->whereNull($columns[$field]) : $query->where($columns[$field], $value);
            }

            return ! $query->exists();
        }));
    }

    private static function open(Device $device, SecurityRule $rule, array $match): SecurityFinding
    {
        return SecurityFinding::query()->create([
            'device_id' => $device->id,
            'security_rule_id' => $rule->id,
            'fingerprint' => $match['fingerprint'],
            'severity' => $rule->severity,
            'message' => self::message($match),
            'details' => $match['item'],
            'first_seen_at' => now(),
            'last_seen_at' => now(),
        ]);
    }

    /** @param Collection<int, SecurityFinding> $findings */
    private static function resolve(Collection $findings): int
    {
        if ($findings->isEmpty()) {
            return 0;
        }
        SecurityFinding::query()->whereKey($findings->modelKeys())->update(['resolved_at' => now()]);

        return $findings->count();
    }

    private static function message(array $match): string
    {
        return mb_strimwidth($match['message'], 0, 1000, '…');
    }

    /** How an item of a list is named in a summary ("Administrator", "AnyDesk", "tcp 0.0.0.0:23"). */
    private static function itemName(string $source, array $item): string
    {
        return match ($source) {
            'listening' => trim(($item['Protocol'] ?? '').' '.($item['Address'] ?? '').':'.($item['Port'] ?? '')),
            'events' => (string) ($item['Type'] ?? ''),
            default => (string) ($item['Name'] ?? ''),
        };
    }
}
