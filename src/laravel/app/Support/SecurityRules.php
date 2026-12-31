<?php

namespace App\Support;

use App\Models\SecurityEvent;
use App\Services\VersionService;

/**
 * The rule language of the security scanner: a rule (JSON) says which list of the device's
 * security inventory it looks at (source), when an item of it is a finding (when: conditions,
 * nested with all / any / not) and how the finding reads (message with {Field} placeholders).
 *
 *   {
 *     "key": "remote-access-anydesk",
 *     "name": "AnyDesk is installed",
 *     "severity": "medium",
 *     "platform": "windows",
 *     "source": "software",
 *     "when": {"any": [{"field": "Name", "op": "contains", "value": "anydesk"}]},
 *     "message": "{Name} {Version} is installed",
 *     "remediation": "Uninstall it unless it is used on purpose.",
 *     "urls": ["https://example.com/remote-access-policy"],
 *     "attack": ["T1219"]
 *   }
 *
 * Every matching item is its own finding (identified by the key fields of its source), unless
 * "threshold": N makes one finding of the device when at least N items match. On events,
 * "unseen_days": N takes only the ones whose type with the same User and Source ("unseen_by")
 * no device had in the last N days (a sign-in from somewhere new). Comparisons of
 * text ignore case; "matches" is a regular expression (without delimiters, case-insensitive).
 */
class SecurityRules
{
    public const SEVERITIES = ['critical' => 0, 'high' => 1, 'medium' => 2, 'low' => 3, 'info' => 4];

    /** Bootstrap colors of the severities. */
    public const SEVERITY_COLORS = ['critical' => 'danger', 'high' => 'danger', 'medium' => 'warning', 'low' => 'info', 'info' => 'secondary'];

    public const PLATFORMS = ['any', 'windows', 'linux'];

    /**
     * Fields that older agents do not send: they count in the hash of an item only when they are set, so the hashes of
     * the items without them stay the ones those agents compute (Get-SecurityItemHash in app.ps1 does the same).
     */
    public const OPTIONAL_FIELDS = [
        // Path counts only for the software (see SecurityInventory::itemHash): processes and ports always have one.
        'FixedCves', 'SourcePackage', 'Candidate', 'Origin', 'Channel', 'UpdateAvailable', 'NoUpdateSource', 'Running', 'RunUser', 'Listening', 'Modified',
        'Codename', 'Arch', 'FirewallDetail', 'UnencryptedMounts', 'AptUpdateOk', 'AptUpdateErrors',
    ];

    /**
     * What the agent reports (agents 1.17.0+), with the fields of an item and the ones that tell
     * two items apart (one finding each). Posture is one item: settings of the device.
     * Events are what happened since the previous collection (a SIEM in small): their findings
     * stay open until someone acknowledges them, they are not resolved by the next report.
     */
    public const SOURCES = [
        'software' => [
            'label' => 'Installed software',
            // FixedCves (agents 1.23.0+, dpkg): ",CVE-2026-1,CVE-2026-2," the changelog of the package names, see itemHash.
            // SourcePackage (agents 1.24.0+, dpkg): the source package when it is not the package itself (libssl3t64: openssl).
            // Candidate (the version apt would install), Origin (the repository: Ubuntu, Debian, ... or dpkg/status for none), Channel (snap),
            // UpdateAvailable / NoUpdateSource (what these say), Running / RunUser / Listening (the program is a running process, its
            // user, it listens on the network; agents 1.29.0+, remote access tools and packages without a source only).
            // Modified (agents 1.36.0+, dpkg): a running package without a source of updates whose files differ from the package
            // (dpkg --verify): its recorded version may be out of date, so the CVE findings of it are "modified", not judged.
            // Path (agents 1.34.0+, Windows, file_scan on): the file of a portable program (Source "portable": found, not installed).
            'fields' => ['Name', 'Version', 'Publisher', 'Source', 'FixedCves', 'SourcePackage', 'Candidate', 'Origin', 'Channel', 'UpdateAvailable', 'NoUpdateSource', 'Running', 'RunUser', 'Listening', 'Path', 'Modified'],
            'key' => ['Name', 'Source'],
        ],
        'processes' => [
            'label' => 'Running processes',
            'fields' => ['Name', 'Path', 'CommandLine', 'User', 'Count'],
            'key' => ['Name', 'Path', 'CommandLine'],
        ],
        'listening' => [
            'label' => 'Listening ports',
            'fields' => ['Protocol', 'Address', 'Port', 'Process', 'Path'],
            'key' => ['Protocol', 'Address', 'Port'],
        ],
        'startup' => [
            'label' => 'Startup items',
            'fields' => ['Name', 'Command', 'Location', 'User'],
            'key' => ['Name', 'Location'],
        ],
        'admins' => [
            'label' => 'Administrators',
            'fields' => ['Name', 'Source', 'Enabled'],
            'key' => ['Name'],
        ],
        'os' => [
            'label' => 'Operating system',
            // Agents 1.27.0+: Id windows or the ID of /etc/os-release (ubuntu), Name the caption (PRETTY_NAME), Version the build of
            // Windows with its revision (10.0.19045.5555) or VERSION_ID (26.04), Kernel on Linux, Arch (agents 1.30.0+). One item.
            'fields' => ['Name', 'Version', 'Id', 'Kernel', 'Codename', 'Arch'],
            'key' => ['Id'],
        ],
        'posture' => [
            'label' => 'Security settings',
            'fields' => [
                'FirewallEnabled', 'AntivirusName', 'AntivirusEnabled', 'AntivirusUpToDate', 'RealTimeProtection',
                'DiskEncrypted', 'SecureBoot', 'RdpEnabled', 'RdpNla', 'Smb1Enabled', 'UacEnabled', 'GuestEnabled',
                'AutoLogon', 'SshRootLogin', 'SshPasswordAuthentication', 'AutomaticUpdates', 'DaysSinceUpdate',
                // Agents 1.28.0+: the firewall that is on (or the ones installed and off), the mount points that are not encrypted, the result of apt-get update.
                'FirewallDetail', 'UnencryptedMounts', 'AptUpdateOk', 'AptUpdateErrors',
            ],
            'key' => [],
        ],
        'events' => [
            'label' => 'Security events',
            'fields' => ['Type', 'Count', 'User', 'Source', 'Message', 'Last'],
            'key' => ['Type', 'User', 'Source'],
            'event' => true,
        ],
        // The open ports an agent found on an address in its network (App\Models\PortScanResult):
        // one item per open port with the passive HTTP/TLS facts. Not from the device inventory —
        // evaluated per scanned host (which may be an unknown neighbour, not a managed device).
        'portscan' => [
            'label' => 'Open ports',
            'fields' => [
                'Ip', 'Network', 'Port', 'Service', 'Banner', 'Server', 'Title',
                'Tls', 'Http', 'Hsts', 'Csp', 'XFrameOptions', 'CertSelfSigned', 'CertExpired', 'TlsFailed',
            ],
            'key' => ['Ip', 'Port'],
        ],
    ];

    /** Labels of the event types the built-in parsers make (parsers may add their own). */
    public const EVENT_TYPES = [
        'failed_logon' => 'Failed sign-ins',
        'account_created' => 'Account created',
        'account_locked' => 'Account locked out',
        'admin_added' => 'Added to administrators',
        'log_cleared' => 'Audit log cleared',
        'service_installed' => 'Service installed',
        'task_created' => 'Scheduled task created',
        'malware_detected' => 'Malware detected',
        'protection_disabled' => 'Protection turned off',
        'sudo_failed' => 'Failed sudo',
        'logon' => 'Sign-in',
        'account_deleted' => 'Account deleted',
        'account_disabled' => 'Account disabled',
        'password_reset' => 'Password reset by someone else',
        'password_changed' => 'Password changed',
        'admin_removed' => 'Removed from administrators',
        'su_failed' => 'Failed su',
        'sudo_auth_failure' => 'Failed sudo',
        'system_start' => 'System started',
        'unexpected_shutdown' => 'Unexpected shutdown',
    ];

    public const OPERATORS = [
        'eq', 'ne', 'contains', 'not_contains', 'starts_with', 'ends_with', 'matches', 'not_matches',
        'in', 'not_in', 'gt', 'gte', 'lt', 'lte', 'version_lt', 'version_lte', 'version_gt', 'version_gte',
        'dpkg_lt', 'dpkg_lte', 'dpkg_gt', 'dpkg_gte', 'exists', 'empty', 'true', 'false',
    ];

    /** @var array<string, ?string> the delimited form of every pattern seen, null for one that does not compile */
    private static array $regexes = [];

    /** Operators without a value. */
    private const UNARY = ['exists', 'empty', 'true', 'false'];

    /** At most this many links (urls) of a rule: documentation, ATT&CK, CVE. */
    public const MAX_URLS = 10;

    /** The urls of a rule when they are a list of http(s) addresses (shown as links), else null. */
    public static function urlList(mixed $urls): ?array
    {
        if (! is_array($urls) || ! array_is_list($urls) || count($urls) > self::MAX_URLS) {
            return null;
        }
        foreach ($urls as $url) {
            if (! is_string($url) || strlen($url) > 500 || ! filter_var($url, FILTER_VALIDATE_URL) || ! preg_match('#^https?://[^/\s]+#i', $url)) {
                return null;
            }
        }

        return $urls;
    }

    /** At most this many ATT&CK techniques in a rule. */
    public const MAX_ATTACK = 10;

    /** The ATT&CK techniques of a rule when they are a list of technique ids (T1110, T1110.003), else null. */
    public static function attackList(mixed $attack): ?array
    {
        if (! is_array($attack) || ! array_is_list($attack) || count($attack) > self::MAX_ATTACK) {
            return null;
        }
        foreach ($attack as $id) {
            if (! is_string($id) || ! preg_match('/^T\d{4}(\.\d{3})?$/', $id)) {
                return null;
            }
        }

        return array_values(array_unique($attack));
    }

    /** At most this many CVEs in a rule. */
    public const MAX_CVES = 3000;

    /** @param  mixed  $cves  [{id, severity, cvss (0-10, optional), kev (exploited in the wild, optional), ranges: [[start, end_excl, end_incl]], ubuntu: {source: {release: [status, fixed version]}}}] */
    private static function cvesValid(mixed $cves): bool
    {
        if (! is_array($cves) || ! array_is_list($cves) || $cves === [] || count($cves) > self::MAX_CVES) {
            return false;
        }
        foreach ($cves as $cve) {
            if (! is_array($cve) || ! is_string($cve['id'] ?? null) || ! preg_match('/^CVE-\d{4}-\d+$/', $cve['id'])
                || (isset($cve['severity']) && ! isset(self::SEVERITIES[$cve['severity']]))
                || (isset($cve['cvss']) && (! is_numeric($cve['cvss']) || $cve['cvss'] < 0 || $cve['cvss'] > 10))
                || (isset($cve['kev']) && ! is_bool($cve['kev']))
                || (isset($cve['ranges']) && (! is_array($cve['ranges']) || ! array_is_list($cve['ranges'])))
                || (isset($cve['ubuntu']) && ! is_array($cve['ubuntu'])) || (isset($cve['debian']) && ! is_array($cve['debian']))) {
                return false;
            }
        }

        return true;
    }

    /** Nesting deeper than this is refused (a rule is read on every report). */
    private const MAX_DEPTH = 6;

    private const MAX_CONDITIONS = 64;

    /**
     * What is wrong with a rule, empty when it can be used.
     *
     * @return array<int, string>
     */
    public static function errors(mixed $rule): array
    {
        if (! is_array($rule) || array_is_list($rule)) {
            return [__('A rule is a JSON object.')];
        }
        $errors = [];
        if (! is_string($rule['key'] ?? null) || ! preg_match('/^[a-z0-9][a-z0-9._-]{1,63}$/', $rule['key'])) {
            $errors[] = __('key: 2 to 64 lower-case letters, digits, dots, dashes or underscores.');
        }
        if (! is_string($rule['name'] ?? null) || trim($rule['name']) === '' || mb_strlen($rule['name']) > 120) {
            $errors[] = __('name: up to 120 characters.');
        }
        if (! isset(self::SEVERITIES[$rule['severity'] ?? null])) {
            $errors[] = __('severity: one of :values.', ['values' => implode(', ', array_keys(self::SEVERITIES))]);
        }
        if (isset($rule['platform']) && ! in_array($rule['platform'], self::PLATFORMS, true)) {
            $errors[] = __('platform: one of :values.', ['values' => implode(', ', self::PLATFORMS)]);
        }
        if (! isset(self::SOURCES[$rule['source'] ?? null])) {
            $errors[] = __('source: one of :values.', ['values' => implode(', ', array_keys(self::SOURCES))]);
        }
        foreach (['description', 'message', 'remediation'] as $field) {
            if (isset($rule[$field]) && (! is_string($rule[$field]) || mb_strlen($rule[$field]) > 1000)) {
                $errors[] = __(':field: text of up to 1000 characters.', ['field' => $field]);
            }
        }
        if (isset($rule['enabled']) && ! is_bool($rule['enabled'])) {
            $errors[] = __('enabled: true or false.');
        }
        if (isset($rule['threshold']) && (! is_int($rule['threshold']) || $rule['threshold'] < 1 || $rule['threshold'] > 10000)) {
            $errors[] = __('threshold: a whole number from 1 to 10000.');
        }
        if (isset($rule['urls']) && self::urlList($rule['urls']) === null) {
            $errors[] = __('urls: a list of up to :count http(s) addresses.', ['count' => self::MAX_URLS]);
        }
        if (isset($rule['attack']) && self::attackList($rule['attack']) === null) {
            $errors[] = __('attack: a list of up to :count ATT&CK technique ids (T1110, T1110.003).', ['count' => self::MAX_ATTACK]);
        }
        if (isset($rule['unseen_days']) && (($rule['source'] ?? null) !== 'events' || ! is_int($rule['unseen_days']) || $rule['unseen_days'] < 1 || $rule['unseen_days'] > SecurityEvent::RETENTION_DAYS)) {
            $errors[] = __('unseen_days: on rules of the events source, a whole number from 1 to :max.', ['max' => SecurityEvent::RETENTION_DAYS]);
        }
        if (isset($rule['unseen_by']) && (! isset($rule['unseen_days']) || ! is_array($rule['unseen_by']) || ! array_is_list($rule['unseen_by']) || $rule['unseen_by'] === []
            || array_diff($rule['unseen_by'], ['User', 'Source']) !== [] || count(array_unique($rule['unseen_by'])) !== count($rule['unseen_by']))) {
            $errors[] = __('unseen_by: a list of User and / or Source, with unseen_days.');
        }
        // A rule that names its packages in "select" and its CVEs in "cves" has no "when": only servers that know them read it.
        if (! array_key_exists('when', $rule) && ! (isset($rule['select'], $rule['cves']) && is_array($rule['cves']))) {
            $errors[] = __('when: the conditions are missing.');
        } elseif (array_key_exists('when', $rule)) {
            $count = 0;
            self::conditionErrors($rule['when'], 'when', 1, $count, $errors);
        }
        if (isset($rule['select'])) {
            $count = 0;
            self::conditionErrors($rule['select'], 'select', 1, $count, $errors);
        }
        if (isset($rule['cves']) && ! self::cvesValid($rule['cves'])) {
            $errors[] = __('cves: a list of up to :count CVEs (id, severity, ranges, ubuntu).', ['count' => self::MAX_CVES]);
        }
        if (isset($rule['group']) && (($rule['source'] ?? null) !== 'software' || ! is_array($rule['group']) || ! is_string($rule['group']['field'] ?? null)
            || ! is_string($rule['group']['pattern'] ?? null) || self::regex($rule['group']['pattern']) === null
            || (isset($rule['group']['names']) && (! is_array($rule['group']['names']) || count(array_filter($rule['group']['names'], fn ($name) => ! is_string($name))) > 0)))) {
            $errors[] = __('group: on rules of the software source, an object with a field and a pattern (its first group names the group).');
        }
        if (isset($rule['allow_tags']) && (! is_array($rule['allow_tags']) || ! array_is_list($rule['allow_tags']) || count(array_filter($rule['allow_tags'], fn ($tag) => ! is_string($tag))) > 0 || count($rule['allow_tags']) > 20)) {
            $errors[] = __('allow_tags: a list of up to 20 device tags that are allowed to have it.');
        }

        return $errors;
    }

    private static function conditionErrors(mixed $condition, string $path, int $depth, int &$count, array &$errors): void
    {
        if (++$count > self::MAX_CONDITIONS) {
            if ($count === self::MAX_CONDITIONS + 1) {
                $errors[] = __('At most :count conditions in a rule.', ['count' => self::MAX_CONDITIONS]);
            }

            return;
        }
        if ($depth > self::MAX_DEPTH) {
            $errors[] = __(':path: nested too deep.', ['path' => $path]);

            return;
        }
        if (! is_array($condition) || array_is_list($condition)) {
            $errors[] = __(':path: a condition is an object.', ['path' => $path]);

            return;
        }
        foreach (['all', 'any'] as $group) {
            if (array_key_exists($group, $condition)) {
                if (count($condition) !== 1 || ! is_array($condition[$group]) || ! array_is_list($condition[$group]) || $condition[$group] === []) {
                    $errors[] = __(':path: ":group" is a list of conditions and nothing else.', ['path' => $path, 'group' => $group]);

                    return;
                }
                foreach ($condition[$group] as $index => $child) {
                    self::conditionErrors($child, "$path.$group.$index", $depth + 1, $count, $errors);
                }

                return;
            }
        }
        if (array_key_exists('not', $condition)) {
            if (count($condition) !== 1) {
                $errors[] = __(':path: "not" is one condition and nothing else.', ['path' => $path]);

                return;
            }
            self::conditionErrors($condition['not'], "$path.not", $depth + 1, $count, $errors);

            return;
        }

        $field = $condition['field'] ?? null;
        $op = $condition['op'] ?? null;
        if (! is_string($field) || ! preg_match('/^[A-Za-z0-9_]+(\.[A-Za-z0-9_]+)*$/', $field)) {
            $errors[] = __(':path: "field" is the name of a field.', ['path' => $path]);
        }
        if (! in_array($op, self::OPERATORS, true)) {
            $errors[] = __(':path: "op" is one of :values.', ['path' => $path, 'values' => implode(', ', self::OPERATORS)]);

            return;
        }
        $unknown = array_diff(array_keys($condition), ['field', 'op', 'value']);
        if ($unknown !== []) {
            $errors[] = __(':path: unknown keys :keys.', ['path' => $path, 'keys' => implode(', ', $unknown)]);
        }
        if (in_array($op, self::UNARY, true)) {
            return;
        }
        if (! array_key_exists('value', $condition)) {
            $errors[] = __(':path: "value" is missing.', ['path' => $path]);

            return;
        }
        $value = $condition['value'];
        $ok = match ($op) {
            'in', 'not_in' => is_array($value) && array_is_list($value) && $value !== [] && count(array_filter($value, fn ($item) => ! is_scalar($item))) === 0,
            'gt', 'gte', 'lt', 'lte' => is_int($value) || is_float($value),
            default => is_string($value) || is_int($value) || is_float($value) || is_bool($value),
        };
        if (! $ok) {
            $errors[] = __(':path: unsuitable value for ":op".', ['path' => $path, 'op' => $op]);

            return;
        }
        if (in_array($op, ['matches', 'not_matches'], true) && self::regex((string) $value) === null) {
            $errors[] = __(':path: not a valid regular expression.', ['path' => $path]);
        }
    }

    /** Whether an item fulfils a condition (a valid one, see errors). */
    public static function test(array $condition, array $item): bool
    {
        if (isset($condition['all'])) {
            foreach ($condition['all'] as $child) {
                if (! self::test($child, $item)) {
                    return false;
                }
            }

            return true;
        }
        if (isset($condition['any'])) {
            foreach ($condition['any'] as $child) {
                if (self::test($child, $item)) {
                    return true;
                }
            }

            return false;
        }
        if (array_key_exists('not', $condition)) {
            return ! self::test($condition['not'], $item);
        }

        $actual = self::field($item, $condition['field']);
        $expected = $condition['value'] ?? null;

        return match ($condition['op']) {
            'exists' => $actual !== null && $actual !== '',
            'empty' => $actual === null || $actual === '' || $actual === [],
            'true' => self::bool($actual) === true,
            'false' => self::bool($actual) === false,
            'eq' => self::equals($actual, $expected),
            'ne' => ! self::equals($actual, $expected),
            'in' => self::anyEquals($actual, $expected),
            'not_in' => ! self::anyEquals($actual, $expected),
            'contains' => self::text($actual) !== null && str_contains(self::text($actual), self::lower($expected)),
            'not_contains' => self::text($actual) === null || ! str_contains(self::text($actual), self::lower($expected)),
            'starts_with' => self::text($actual) !== null && str_starts_with(self::text($actual), self::lower($expected)),
            'ends_with' => self::text($actual) !== null && str_ends_with(self::text($actual), self::lower($expected)),
            'matches' => self::text($actual) !== null && (bool) @preg_match(self::regex((string) $expected) ?? '/(?!)/', (string) self::scalar($actual)),
            'not_matches' => self::text($actual) === null || ! @preg_match(self::regex((string) $expected) ?? '/(?!)/', (string) self::scalar($actual)),
            'gt' => is_numeric($actual) && (float) $actual > (float) $expected,
            'gte' => is_numeric($actual) && (float) $actual >= (float) $expected,
            'lt' => is_numeric($actual) && (float) $actual < (float) $expected,
            'lte' => is_numeric($actual) && (float) $actual <= (float) $expected,
            default => self::compareOrdered($condition['op'], $actual, $expected),
        };
    }

    /**
     * The items of the list that are findings of the rule.
     *
     * @param  array<int, array>  $items
     * @return array<int, array>
     */
    public static function matching(array $rule, array $items): array
    {
        $items = ($rule['source'] ?? null) === 'software' ? array_map(fn ($item) => is_array($item) ? self::withOffer($item) : $item, $items) : $items;
        // A rule with "cves" says which packages it is about in "select" (the "when" next to it is for servers that do
        // not know "cves": it is the same with the versions, and the CVEs are evaluated one by one, see SecurityCves).
        $when = isset($rule['cves'], $rule['select']) ? $rule['select'] : $rule['when'];

        return array_values(array_filter($items, fn ($item) => is_array($item) && self::test($when, $item)));
    }

    /**
     * A dpkg package whose repository offers a newer build (Candidate) has an update source and an update available, whatever the
     * agent derived from the origin: apt reports `dpkg/status` for the installed build once it is gone from the index of the
     * repository, and the agent set NoUpdateSource although it also sent the candidate (qemu-system-data 3.3 with 3.4 offered was
     * "Packages without a source of updates").
     *
     * @param  array<string, mixed>  $item
     * @return array<string, mixed>
     */
    public static function withOffer(array $item): array
    {
        $candidate = trim((string) ($item['Candidate'] ?? ''));
        $version = trim((string) ($item['Version'] ?? ''));
        if (strtolower((string) ($item['Source'] ?? '')) !== 'dpkg' || $candidate === '' || $version === '' || DpkgVersion::compare($candidate, $version) <= 0) {
            return $item;
        }

        return array_merge($item, ['UpdateAvailable' => true, 'NoUpdateSource' => false]);
    }

    /**
     * The versions the device offers as updates by package name (lower case): the apt updates of the report ("libdrm2 2.4.134-3~ubuntu0.26.04.1").
     * Agents before 1.2x do not send the Candidate of a package, the list of updates is the only word of what the device is offered.
     *
     * @param  iterable<array<string, mixed>>  $updates  the `os_update` rows (Title)
     * @return array<string, string>
     */
    public static function offeredVersions(iterable $updates): array
    {
        $offered = [];
        foreach ($updates as $update) {
            if (preg_match('/^([a-z0-9][a-z0-9+.\-]*(?::[a-z0-9]+)?) (\S*\d\S*)$/i', trim((string) ($update['Title'] ?? '')), $m)) {
                $offered[strtolower($m[1])] = $m[2];
            }
        }

        return $offered;
    }

    /**
     * The releases the agent offers on Linux for a program installed from a downloaded .deb, by package name (lower case): PowerShell
     * from its GitHub releases (a `package_update` row, not an apt update), so apt has no candidate for it.
     *
     * @param  iterable<array<string, mixed>>  $rows  the `package_update` rows
     * @return array<string, string>
     */
    public static function offeredReleases(iterable $rows): array
    {
        $offered = [];
        foreach ($rows as $row) {
            $row = (array) $row;
            $available = trim((string) ($row['Avaliable'] ?? $row['Available'] ?? ''));
            if (($row['Source'] ?? null) === 'github.com/PowerShell' && $available !== '') {
                $offered['powershell'] = $available;
            }
        }

        return $offered;
    }

    /**
     * The software items with the candidate that the list of updates names for packages the agent did not send one for.
     *
     * @param  array<int, array>  $items
     * @param  array<string, string>  $offered  from offeredVersions
     * @return array<int, array>
     */
    public static function withOffered(array $items, array $offered): array
    {
        if ($offered === []) {
            return $items;
        }

        return array_map(function ($item) use ($offered) {
            if (! is_array($item) || strtolower((string) ($item['Source'] ?? '')) !== 'dpkg' || trim((string) ($item['Candidate'] ?? '')) !== '') {
                return $item;
            }
            $version = $offered[strtolower((string) ($item['Name'] ?? ''))] ?? null;

            return $version !== null && DpkgVersion::compare($version, (string) ($item['Version'] ?? '')) > 0 ? array_merge($item, ['Candidate' => $version]) : $item;
        }, $items);
    }

    /**
     * The versions winget offers (the `package_update` rows: Id "Rem0o.FanControl", Avaliable "289") by lower case name: the Id and its
     * last part (the registry lists the program as "FanControl").
     *
     * @param  iterable<array<string, mixed>>  $rows
     * @return array<string, string>
     */
    public static function offeredPackages(iterable $rows): array
    {
        $offered = [];
        foreach ($rows as $row) {
            $row = (array) $row;
            $id = strtolower(trim((string) ($row['Id'] ?? '')));
            $available = trim((string) ($row['Avaliable'] ?? $row['Available'] ?? ''));
            if ($id === '' || $available === '') {
                continue;
            }
            $offered[$id] = $available;
            $last = str_contains($id, '.') ? substr($id, strrpos($id, '.') + 1) : $id;
            if ($last !== '' && ! isset($offered[$last])) {
                $offered[$last] = $available;
            }
        }

        return $offered;
    }

    /**
     * The software of Windows with the version winget offers as its candidate (what makes a finding "update available").
     *
     * @param  array<int, array>  $items
     * @param  array<string, string>  $offered  from offeredPackages
     * @return array<int, array>
     */
    public static function withOfferedPackages(array $items, array $offered): array
    {
        if ($offered === []) {
            return $items;
        }

        return array_map(function ($item) use ($offered) {
            if (! is_array($item) || ! SecurityCves::isWindowsSoftware($item) || trim((string) ($item['Candidate'] ?? '')) !== '') {
                return $item;
            }
            $candidate = $offered[strtolower(trim((string) ($item['Name'] ?? '')))] ?? null;
            if ($candidate === null) {
                return $item;
            }
            $item = array_merge($item, ['Candidate' => $candidate]);
            // A newer build winget offers is an update of the program, as a newer candidate of apt is (withOffer): without this a rule over
            // "UpdateAvailable" (a remote access tool that is out of date) took every program of Windows for up to date.
            if ((VersionService::compare($candidate, $item['Version'] ?? null) ?? 0) <= 0) {
                return $item;
            }

            return array_merge($item, ['UpdateAvailable' => true, 'Origin' => ($item['Origin'] ?? null) ?: 'winget']);
        }, $items);
    }

    /**
     * The version of Python as the project writes it. The installer of Python for Windows writes "3.11.9150.0" into the registry for 3.11.9
     * (the third part is the patch level * 1000 + 150 for a final release): compared as 3.11.9150 it is above every fix of the 3.11 line
     * (3.11.10 ...), so no CVE of Python 3.11 was ever found on a Windows PC.
     *
     * The package of the Microsoft Store writes "3.12.2800.0" for 3.12.10: the third part is patch * 256 + 240 (a final
     * release). Compared as 3.12.2800 it is above every fix of the 3.12 line, so those CVEs were never found.
     *
     * @param  array<int, array>  $items
     * @return array<int, array>
     */
    public static function withProjectVersion(array $items): array
    {
        return array_map(function ($item) {
            if (is_array($item) && strtolower((string) ($item['Source'] ?? '')) === 'appx'
                && preg_match('/^PythonSoftwareFoundation\.Python\.\d/i', trim((string) ($item['Name'] ?? '')))
                && preg_match('/^(\d+\.\d+)\.(\d{3,5})\.\d+$/', trim((string) ($item['Version'] ?? '')), $m)
                && ((int) $m[2] & 0xF0) === 0xF0) {
                return array_merge($item, ['Version' => $m[1].'.'.((int) $m[2] >> 8)]);
            }
            if (! is_array($item) || ! str_starts_with(strtolower((string) ($item['Source'] ?? '')), 'registry')
                || ! preg_match('/^python \d+\.\d+(?!\d)/i', trim((string) ($item['Name'] ?? '')))
                || ! preg_match('/^(\d+\.\d+)\.(\d{4,5})\.\d+$/', trim((string) ($item['Version'] ?? '')), $m)) {
                return $item;
            }

            return array_merge($item, ['Version' => $m[1].'.'.intdiv((int) $m[2], 1000)]);
        }, $items);
    }

    /** What tells the item apart from the other items of its source (one finding per item). */
    public static function fingerprint(array $rule, ?array $item): string
    {
        $parts = [$rule['key']];
        foreach ($item === null ? [] : (self::SOURCES[$rule['source']]['key'] ?? []) as $field) {
            $parts[] = mb_strtolower((string) self::scalar(self::field($item, $field)));
        }

        return hash('sha256', implode("\x1f", $parts));
    }

    /** The message with {Field} placeholders filled from the item ("" for missing fields). */
    public static function render(string $template, array $item): string
    {
        $text = preg_replace_callback('/\{([A-Za-z0-9_.]+)\}/', fn ($m) => (string) self::scalar(self::field($item, $m[1])), $template);

        return trim(preg_replace('/[ \t]{2,}/', ' ', $text));
    }

    /** A field of an item, dots go deeper ("Signature.Status"). */
    public static function field(array $item, string $path): mixed
    {
        $value = $item;
        foreach (explode('.', $path) as $part) {
            if (! is_array($value) || ! array_key_exists($part, $value)) {
                return null;
            }
            $value = $value[$part];
        }

        return $value;
    }

    /** "anydesk|teamviewer" as a case-insensitive pattern, null when it does not compile. */
    public static function regex(string $pattern): ?string
    {
        // A scan tests every item against every rule, so a pattern is compiled and checked once.
        if (! array_key_exists($pattern, self::$regexes)) {
            if (count(self::$regexes) >= 4096) {
                self::$regexes = [];
            }
            $regex = '~'.str_replace('~', '\~', $pattern).'~iu';
            self::$regexes[$pattern] = @preg_match($regex, '') === false ? null : $regex;
        }

        return self::$regexes[$pattern];
    }

    private static function scalar(mixed $value): mixed
    {
        if (is_bool($value)) {
            return $value ? 'true' : 'false';
        }
        if (is_array($value)) {
            return implode(', ', array_map(fn ($item) => is_scalar($item) ? (string) $item : json_encode($item), $value));
        }

        return $value;
    }

    private static function text(mixed $value): ?string
    {
        return $value === null ? null : self::lower(self::scalar($value));
    }

    private static function lower(mixed $value): string
    {
        return mb_strtolower((string) self::scalar($value));
    }

    private static function bool(mixed $value): ?bool
    {
        if (is_bool($value)) {
            return $value;
        }
        if ($value === null || $value === '') {
            return null;
        }

        return filter_var($value, FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE);
    }

    private static function equals(mixed $actual, mixed $expected): bool
    {
        if (is_bool($expected)) {
            return self::bool($actual) === $expected;
        }
        if (is_numeric($actual) && is_numeric($expected)) {
            return (float) $actual === (float) $expected;
        }

        return $actual !== null && self::lower($actual) === self::lower($expected);
    }

    private static function anyEquals(mixed $actual, array $expected): bool
    {
        foreach ($expected as $value) {
            if (self::equals($actual, $value)) {
                return true;
            }
        }

        return false;
    }

    /** version_lt .. version_gte and dpkg_lt .. dpkg_gte: the order of the two versions, read the way the prefix says. */
    private static function compareOrdered(string $op, mixed $actual, mixed $expected): bool
    {
        if (! preg_match('/^(version|dpkg)_(lt|lte|gt|gte)$/', $op, $m)) {
            return false;
        }
        $order = $m[1] === 'version' ? self::versionOrder($actual, $expected) : self::dpkgOrder($actual, $expected);

        return $order !== null && match ($m[2]) {
            'lt' => $order < 0,
            'lte' => $order <= 0,
            'gt' => $order > 0,
            'gte' => $order >= 0,
        };
    }

    /**
     * Versions as programs write them ("1.2.3", "2:1.2-3ubuntu1", "v10.0.19045", "1.1.1w", "2.0-rc1"), see VersionService: a missing
     * part is 0 ("8.5" is "8.5.0"), a distribution's revision is not part of it ("7.1.2-31" is "7.1.2": write such a bound as "7.1.2.31").
     */
    public static function versionOrder(mixed $actual, mixed $expected): ?int
    {
        return VersionService::compare($actual, $expected);
    }

    /** Debian package versions in the order of dpkg (see DpkgVersion), null when one of them is empty. */
    private static function dpkgOrder(mixed $actual, mixed $expected): ?int
    {
        if (! is_scalar($actual) || ! is_scalar($expected) || trim((string) $actual) === '' || trim((string) $expected) === '') {
            return null;
        }

        return DpkgVersion::compare((string) $actual, (string) $expected);
    }
}
