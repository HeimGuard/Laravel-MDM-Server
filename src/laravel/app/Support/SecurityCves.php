<?php

namespace App\Support;

use App\Services\VersionService;

/**
 * The vulnerabilities of a package, one CVE at a time. A CVE rule of the feed lists its CVEs
 * ("cves": [{id, severity, ranges, ubuntu}]) and a package is affected only by the CVEs it is below the fix of
 * (installed < fixed, never equal), so a finding names exactly those:
 *
 *  - "ranges": [[start, end_excl, end_incl]] the versions of the project the NVD says are vulnerable;
 *  - "ubuntu" / "debian": {source package: {release: [status, fixed version]}} what the security tracker of the
 *    distribution says (Ubuntu CVE tracker, Debian Security Tracker), which is what counts for a package of that
 *    distribution (it fixes with a backport and does not change the upstream version); the tracker of the OS of the device
 *    is used, another distribution (Mint, ...) is judged by the NVD ranges. Without a word of the tracker for the package
 *    the ranges decide on the upstream version (epoch and Debian revision taken off).
 *
 * A CVE the changelog of the package names (the agent's FixedCves) is fixed whatever the versions say.
 */
class SecurityCves
{
    /** What can be done about a CVE, the more urgent first (the status of a finding is its most urgent one, see findingStatus). */
    public const STATUSES = [
        'no_fix' => 'no fix available yet',
        'no_source' => 'no update source',
        'fix_via_pro' => 'fix available via Ubuntu Pro / ESM',
        'update_available' => 'update available',
        // A kernel whose fix is installed already: a newer kernel is on the disk, the device still runs the old one.
        'restart_required' => 'restart required',
        'not_triaged' => 'not yet assessed by Ubuntu',
        'modified' => 'files changed outside the package manager, version not verified',
    ];

    /** The codename of an Ubuntu release by its VERSION_ID, for agents that do not send the codename. */
    private const UBUNTU_RELEASES = [
        '20.04' => 'focal', '22.04' => 'jammy', '24.04' => 'noble', '24.10' => 'oracular',
        '25.04' => 'plucky', '25.10' => 'questing', '26.04' => 'resolute',
    ];

    /** The codename of a Debian release by its VERSION_ID. */
    private const DEBIAN_RELEASES = ['10' => 'buster', '11' => 'bullseye', '12' => 'bookworm', '13' => 'trixie', '14' => 'forky'];

    /** Releases whose LTS has ended: the Debian tracker has no line of them any more, which is not "the release does not have the package". */
    private const DEBIAN_ENDED = ['buster', 'bullseye'];

    /** The release of a device, from its os item (the codename, or the version of Ubuntu / Debian). */
    public static function release(?array $os): ?string
    {
        if ($os === null) {
            return null;
        }
        $codename = strtolower(trim((string) ($os['Codename'] ?? '')));
        $version = trim((string) ($os['Version'] ?? ''));

        return $codename !== '' ? $codename : (in_array(strtolower((string) ($os['Id'] ?? '')), ['debian', 'osmc', 'raspbian'], true) ? (self::DEBIAN_RELEASES[$version] ?? null) : (self::UBUNTU_RELEASES[$version] ?? null));
    }

    /**
     * The os item of a device whose agent sends none (agents before 1.27.0), from the name of its system ("Ubuntu 25.10",
     * "Debian GNU/Linux 12 (bookworm)"), null for any other. Without it the release is not known and every package of the
     * distribution is judged by the versions of the project: each backported fix is "no fix available".
     *
     * @return array{Id: string, Version: string}|null
     */
    public static function osOfName(?string $name): ?array
    {
        if (! preg_match('/^(?:(ubuntu)\s+(\d+\.\d+)|(debian)\D+?(\d+))/i', trim((string) $name), $m)) {
            return null;
        }

        return $m[1] !== '' ? ['Id' => 'ubuntu', 'Version' => $m[2]] : ['Id' => 'debian', 'Version' => $m[4]];
    }

    /** amd64 for x86_64, arm64 for aarch64: the names of dpkg, whatever `uname -m` says. */
    public static function normalArch(?string $arch): string
    {
        $arch = strtolower(trim((string) $arch));

        return ['x86_64' => 'amd64', 'x64' => 'amd64', 'aarch64' => 'arm64', 'armv8l' => 'arm64'][$arch] ?? $arch;
    }

    /** False for a CVE of the cores of one CPU family ("arch": ["arm64"]) on a device of another; true when either is not known. */
    public static function runsOn(array $cve, ?string $arch): bool
    {
        if (trim((string) $arch) === '' || ! is_array($cve['arch'] ?? null) || $cve['arch'] === []) {
            return true;
        }

        return in_array(self::normalArch($arch), array_map(fn ($a) => self::normalArch((string) $a), $cve['arch']), true);
    }

    /**
     * False for a CVE of one system only ("os": ["windows"], e.g. "On Windows, PHP does not reject reserved device names") on a package of
     * another: the versions of the project are the same on every system, so the ranges alone report a Linux package for it. True when the
     * system of the package is not known. A container image is Linux whatever the host is.
     */
    public static function runsOnOs(array $cve, array $item, ?string $osId): bool
    {
        if (! is_array($cve['os'] ?? null) || $cve['os'] === []) {
            return true;
        }
        $source = strtolower(trim((string) ($item['Source'] ?? '')));
        $platform = match (true) {
            in_array($source, ['dpkg', 'snap', 'flatpak', 'docker'], true) => 'linux',
            self::isWindowsSoftware($item) || strtolower((string) $osId) === 'windows' => 'windows',
            trim((string) $osId) !== '' => 'linux',
            default => null,
        };

        return $platform === null || in_array($platform, $cve['os'], true);
    }

    /** The kernel packages that are loaded (what a kernel CVE is a hole of) and the ones built from its source that are not. */
    private const KERNEL_LOADED = 'image|image-unsigned|modules|modules-extra';

    private const KERNEL_UNLOADED = 'headers|tools|cloud-tools|buildinfo|source|libc-dev|perf';

    /** A flavour of the kernel in the name: linux-aws-headers-5.15.0-1052, linux-hwe-6.8-tools-6.8.0-45. */
    private const KERNEL_FLAVOUR = '(?:[a-z0-9.]+-)*';

    /**
     * A package of a kernel build (linux-image-7.0.0-22-generic, linux-headers-7.0.0-22, linux-tools-7.0.0-22) other than the one
     * the device runs (`uname -r`, 7.0.0-38-generic): it is not loaded, so the CVEs of the kernel do not make it a finding.
     */
    public static function isOtherKernel(array $item, ?string $running): bool
    {
        if ($running === null || ! preg_match('/^(\d+\.\d+\.\d+-\d+)/', trim($running), $now)) {
            return false;
        }
        if (strtolower((string) ($item['Source'] ?? '')) !== 'dpkg'
            || ! preg_match('/^linux-'.self::KERNEL_FLAVOUR.'(?:'.self::KERNEL_LOADED.'|headers|tools|cloud-tools|buildinfo)-(\d+\.\d+\.\d+-\d+)(?:-.+)?$/', (string) ($item['Name'] ?? ''), $built)) {
            return false;
        }

        return $built[1] !== $now[1];
    }

    /**
     * The flavour and the build of a kernel image or its modules (linux-image-5.15.0-100-generic: ['generic', '5.15.0.100']),
     * null for any other package.
     *
     * @return array{0: string, 1: string}|null
     */
    public static function kernelBuild(array $item): ?array
    {
        if (strtolower((string) ($item['Source'] ?? '')) !== 'dpkg'
            || ! preg_match('/^linux-'.self::KERNEL_FLAVOUR.'(?:'.self::KERNEL_LOADED.')-(\d+\.\d+\.\d+)-(\d+)-([a-z0-9-]+)$/', (string) ($item['Name'] ?? ''), $m)) {
            return null;
        }

        return [$m[3], $m[1].'.'.$m[2]];
    }

    /**
     * For each flavour of kernel where an image newer than the running one is installed: that newest build and its packages.
     * A device that has one runs it after a restart, so what it fixes needs no update.
     *
     * @param  array<int, array>  $items
     * @param  string|null  $running  `uname -r`, 5.15.0-100-generic
     * @return array<string, array{build: string, items: array<int, array>}> by flavour
     */
    public static function newerKernels(array $items, ?string $running): array
    {
        if ($running === null || ! preg_match('/^(\d+\.\d+\.\d+)-(\d+)-([a-z0-9-]+)$/', trim($running), $now)) {
            return [];
        }
        $newer = [];
        foreach ($items as $item) {
            $built = self::kernelBuild($item);
            // Only an image boots: modules left beside a removed image are not a kernel the device can start.
            if ($built === null || $built[0] !== $now[3] || ! str_starts_with((string) $item['Name'], 'linux-image-')
                || version_compare($built[1], $now[1].'.'.$now[2], '<=')) {
                continue;
            }
            if (! isset($newer[$built[0]]) || version_compare($built[1], $newer[$built[0]]['build'], '>')) {
                $newer[$built[0]] = ['build' => $built[1], 'items' => []];
            }
        }
        foreach ($items as $item) {
            $built = self::kernelBuild($item);
            if ($built !== null && isset($newer[$built[0]]) && $newer[$built[0]]['build'] === $built[1]) {
                $newer[$built[0]]['items'][] = $item;
            }
        }

        return $newer;
    }

    /**
     * A package built from the kernel source that is not the kernel: headers, tools, libc headers, perf, bpftool. The CVEs of the
     * kernel are bugs of the running image and its modules, nothing of these is loaded, so they are not a finding of their own.
     */
    public static function isKernelDevelopment(array $item): bool
    {
        if (strtolower((string) ($item['Source'] ?? '')) !== 'dpkg') {
            return false;
        }
        $name = (string) ($item['Name'] ?? '');
        $source = self::trackerSource((string) (($item['SourcePackage'] ?? '') !== '' ? $item['SourcePackage'] : $name));

        return str_starts_with($source, 'linux')
            && (bool) preg_match('/^(?:linux-'.self::KERNEL_FLAVOUR.'(?:'.self::KERNEL_UNLOADED.')\b.*|bpftool)$/', $name);
    }

    /** Whether the package is the kernel itself (image, modules): what a kernel CVE is a hole of. */
    public static function isKernelImage(array $item): bool
    {
        return strtolower((string) ($item['Source'] ?? '')) === 'dpkg'
            && (bool) preg_match('/^linux-'.self::KERNEL_FLAVOUR.'(?:'.self::KERNEL_LOADED.')\b/', (string) ($item['Name'] ?? ''));
    }

    /**
     * Whether an offered update brings a newer kernel for a kernel package of a finding. A new kernel is a package of another
     * name: linux-modules-6.8.0-155-generic is updated by the meta package of its flavour (linux-generic, linux-image-generic,
     * also their -hwe-24.04 forms; linux-image-amd64 of Debian), which must offer a newer kernel than the package's - the meta
     * package of an older series (the GA kernel beside the running HWE one) is no update of it.
     *
     * @param  string  $package  the name of the installed package
     * @param  string  $row  the name of the offered package
     * @param  string  $offered  its version ("6.8.0-163.163", "5.15.0.217.182")
     */
    public static function kernelUpdatedBy(string $package, string $row, string $offered): bool
    {
        if (! preg_match('/^linux-'.self::KERNEL_FLAVOUR.'(?:'.self::KERNEL_LOADED.')-(\d+\.\d+\.\d+)-(\d+)-([a-z0-9-]+)$/', strtolower($package), $built)
            || ! preg_match('/^(?:\d+:)?(\d+\.\d+\.\d+)[.-](\d+)/', trim($offered), $new)) {
            return false;
        }

        return preg_match('/^linux-(?:image-)?'.preg_quote($built[3], '/').'(?:-hwe-\d+\.\d+)?$/', strtolower($row)) === 1
            && version_compare($new[1].'.'.$new[2], $built[1].'.'.$built[2], '>');
    }

    /** Which tracker of the CVEs speaks for the distribution of the device: debian, ubuntu (also when it is not known), null for another one. */
    private static function trackerOf(?string $osId): ?string
    {
        $osId = strtolower(trim((string) $osId));

        return match (true) {
            // OSMC and Raspberry Pi OS are Debian with a few packages of their own (the codename is the Debian one: bullseye).
            in_array($osId, ['debian', 'osmc', 'raspbian'], true) => 'debian',
            $osId === '' || $osId === 'ubuntu' => 'ubuntu',
            default => null,
        };
    }

    /** Whether the tracker of the distribution has stopped speaking about the release. */
    private static function isEnded(?string $tracker, ?string $release): bool
    {
        return $tracker === 'debian' && in_array($release, self::DEBIAN_ENDED, true);
    }

    /** The label of a status on a device of a system: "not yet assessed" says by whom, and that nobody will for an ended release. */
    public static function statusLabel(?string $status, ?string $osId = null, ?string $release = null): string
    {
        $tracker = self::trackerOf($osId);
        if ($status === 'not_triaged' && $tracker === 'debian') {
            return self::isEnded($tracker, $release) ? 'not assessed: the Debian release is no longer supported' : 'not yet assessed by Debian';
        }

        return self::STATUSES[$status] ?? '';
    }

    /** The name a tracker knows a source package by: the signed kernel packages are built from the unsigned one (linux-signed-aws is linux-aws). */
    public static function trackerSource(string $source): string
    {
        return preg_replace('/^linux-signed(?:-(?:amd64|arm64|i386))?/', 'linux', strtolower(trim($source))) ?? $source;
    }

    /**
     * The CVEs of a rule by what they are about, so that a rule of thousands of CVEs of a tracker (each about a few source
     * packages, no ranges) is not evaluated for every package: the ones with ranges are for every package, the others for the
     * source packages named in their tracker data.
     *
     * @param  array<int, array>  $cves
     * @return array{generic: array<int, array>, by: array<string, array<int, array>>}
     */
    public static function index(array $cves): array
    {
        $index = ['generic' => [], 'by' => []];
        foreach ($cves as $cve) {
            if (! empty($cve['ranges'])) {
                $index['generic'][] = $cve;

                continue;
            }
            foreach (['ubuntu', 'debian'] as $tracker) {
                foreach (array_keys($cve[$tracker] ?? []) as $names) {
                    foreach (explode(',', (string) $names) as $source) {
                        // By id: a CVE that both trackers name the source of is one entry.
                        $index['by'][self::trackerSource($source)][$cve['id'] ?? count($index['by'])] = $cve;
                    }
                }
            }
        }

        return $index;
    }

    /**
     * The CVEs of a rule that affect an item.
     *
     * @param  array<int, array>  $cves
     * @param  bool  $sourcesKnown  the agent sends SourcePackage (agents 1.24.0+): a dpkg package without it is its own source
     * @return array<string, array{id: string, severity: string, cvss: ?float, kev: bool, status: string, fixed: ?string, offered?: bool}> by CVE id
     *                                                                                                                             ("offered": the update the device offers brings the fix)
     */
    public static function affecting(array $cves, array $item, ?string $release, ?string $osId = null, ?array $index = null, ?string $arch = null, bool $sourcesKnown = false): array
    {
        if ($index !== null) {
            $source = self::trackerSource((string) (($item['SourcePackage'] ?? '') !== '' ? $item['SourcePackage'] : ($item['Name'] ?? '')));
            $cves = [...$index['generic'], ...array_values($index['by'][$source] ?? [])];
        }
        $found = [];
        $dpkg = strtolower((string) ($item['Source'] ?? '')) === 'dpkg';
        if ($dpkg && self::isSnapTransitional($item)) {
            return [];
        }
        $changelog = strtolower((string) ($item['FixedCves'] ?? ''));
        foreach ($cves as $cve) {
            if (! isset($cve['id'])) {
                continue;
            }
            if ($dpkg && $changelog !== '' && str_contains($changelog, ','.strtolower($cve['id']).',')) {
                continue;
            }
            if (! self::runsOn($cve, $arch) || ! self::runsOnOs($cve, $item, $osId)) {
                continue;
            }
            $result = $dpkg ? self::dpkg($cve, $item, $release, $osId, $sourcesKnown) : self::upstream($cve, $item);
            // The files of the package were replaced after it was installed (agents 1.36.0+): the version dpkg recorded is not the
            // one that runs, so the CVE is not judged by it - it is listed to be checked, at the lowest urgency.
            if ($result !== null && $dpkg && ! empty($item['Modified'])) {
                $result = ['status' => 'modified', 'fixed' => $result['fixed']];
            }
            if ($result !== null) {
                $found[$cve['id']] = ['id' => $cve['id'], 'severity' => self::effectiveSeverity($cve), 'cvss' => self::cvss($cve), 'kev' => ! empty($cve['kev'])] + $result;
            }
        }

        return $found;
    }

    /**
     * A package of Ubuntu that only installs the snap of the same name (firefox 1:1snap1-0ubuntu7, chromium-browser
     * 2:1snap1-0ubuntu4): it holds no program, and its version "1snap1" is below every fix the project ever made
     * (thousands of CVEs of Firefox). The program is the snap, an item of its own.
     */
    private static function isSnapTransitional(array $item): bool
    {
        return (bool) preg_match('/^(?:\d+:)?1snap\d+-/', trim((string) ($item['Version'] ?? '')));
    }

    /** A package of the archive of Ubuntu (its maintainer and revision) whose build is in no repository any more (dpkg/status). */
    private static function isLeftOverOfUbuntu(array $item): bool
    {
        return strtolower((string) ($item['Source'] ?? '')) === 'dpkg'
            && strtolower((string) ($item['Origin'] ?? '')) === 'dpkg/status'
            && str_contains(strtolower((string) ($item['Publisher'] ?? '')), '@lists.ubuntu.com')
            && str_contains(strtolower((string) ($item['Version'] ?? '')), 'ubuntu');
    }

    /**
     * Whether a version starts with a number (after "v", "n", "version-", "release-"): a snap may call its content
     * anything (chromium-ffmpeg "Oct02-Aug25-127365-May18-etc"), and such a text is not below or above any fix.
     */
    private static function isNumbered(string $version): bool
    {
        return (bool) preg_match('/^(?:(?:v|n|ver\.?|version|release)[ _-]?)?\d/i', $version);
    }

    /** @return array{status: string, fixed: ?string}|null null when the package is not affected */
    private static function dpkg(array $cve, array $item, ?string $release, ?string $osId, bool $sourcesKnown = false): ?array
    {
        $version = trim((string) ($item['Version'] ?? ''));
        $candidate = trim((string) ($item['Candidate'] ?? ''));
        $origin = strtolower(trim((string) ($item['Origin'] ?? '')));
        $source = self::trackerSource((string) (($item['SourcePackage'] ?? '') !== '' ? $item['SourcePackage'] : ($item['Name'] ?? '')));
        // The installed build is no longer in any repository index once a newer one is offered (apt then reports "dpkg/status" as its origin,
        // for 1:9.16.50-1~deb11u5 beside the candidate ...u6): a candidate newer than the installed version proves a repository, so such a
        // package is not "from no repository" and the tracker of its distribution speaks for it (a vendor .deb has no candidate).
        $offered = $candidate !== '' && $version !== '' && DpkgVersion::compare($candidate, $version) > 0;
        $distribution = in_array($origin, ['', 'ubuntu', 'debian'], true) || ($origin === 'dpkg/status' && $offered && self::hasSecurityRevision($version));

        // A package of the distribution that is its own source and only carries the name of another one (xdg-desktop-portal-gtk is
        // not built from xdg-desktop-portal) is not judged by the versions of that other program.
        if ($distribution && $sourcesKnown && trim((string) ($item['SourcePackage'] ?? '')) === '' && self::isNamedAfterAnotherSource($cve, $source)) {
            return null;
        }

        $trackerKey = self::trackerOf($osId);
        if ($distribution && $release !== null && $trackerKey !== null) {
            $known = self::tracker($cve[$trackerKey] ?? [], $source);
            $line = $known[$release] ?? null;
            // A release the tracker dropped has no line although it has the package: the versions of the project decide below.
            if ($known !== null && ($line !== null || ! self::isEnded($trackerKey, $release))) {
                // The tracker knows the package: it decides (a release it has no line for does not have the package).
                if ($line === null) {
                    return null;
                }
                [$status, $fixed] = [strtolower((string) ($line[0] ?? '')), trim((string) ($line[1] ?? ''))];
                if ($status === 'not-affected') {
                    return null;
                }
                if ($status === 'released' && $fixed !== '') {
                    // The tracker fixes the version of the source package; a library the source bundles has a version of its own
                    // (libtalloc2 2:2.6.0+samba4.23.6+dfsg-1ubuntu2.8 is samba 2:4.23.6+dfsg-1ubuntu2.8).
                    $built = self::sourceVersion($version, $source);
                    if ($built !== '' && DpkgVersion::compare($built, $fixed) >= 0) {
                        return null;
                    }
                    if ($candidate !== '' && DpkgVersion::compare(self::sourceVersion($candidate, $source), $fixed) >= 0) {
                        return ['status' => 'update_available', 'fixed' => $fixed, 'offered' => true];
                    }

                    return ['status' => stripos($fixed, 'esm') !== false ? 'fix_via_pro' : 'update_available', 'fixed' => $fixed];
                }

                // Ubuntu has not looked at it yet: no fix, but no word that the package is affected either.
                return ['status' => $status === 'needs-triage' ? 'not_triaged' : 'no_fix', 'fixed' => null];
            }
        }

        // No word of the distribution: the project's own versions (NVD), without the epoch and Debian revision.
        $upstream = DpkgVersion::upstream($version);
        // The ranges are versions of the project (the NVD), so the upstream part is compared as a project version (1.1.1w, 2.0~rc1), not as a package.
        $project = fn ($a, $b) => VersionService::compare($a, $b) ?? 0;
        if ($upstream === '' || ! self::inRanges($cve['ranges'] ?? [], $upstream, $project)) {
            return null;
        }
        $fixed = self::fixedIn($cve['ranges'] ?? [], $upstream, $project);
        if ($candidate !== '' && DpkgVersion::compare($candidate, $version) > 0
            && ! self::inRanges($cve['ranges'] ?? [], DpkgVersion::upstream($candidate), $project)) {
            return ['status' => 'update_available', 'fixed' => $fixed, 'offered' => true];
        }

        // The package is a build of the distribution that has had security updates (2:8.2.3995-1ubuntu2.36, 1:9.16.50-1~deb11u5), and the
        // tracker of the distribution says nothing about this CVE (the feed asks the Ubuntu tracker only for the critical and high CVEs that
        // are not fixed): the distribution backports fixes without changing the upstream version, so "below the NVD fix" does not mean
        // "not fixed" and must not be shown as "no fix available" (with an advice to uninstall). It is listed as not assessed, the least urgent.
        if ($distribution && $release !== null && $trackerKey !== null && ($origin !== 'dpkg/status' || $offered) && self::hasSecurityRevision($version)) {
            // The device offers a newer build of the package (2:8.2.3995-1ubuntu2.37 for ...2.36) with the same upstream version: that is where the
            // distribution puts its backports, so the update is what to do, not "nothing to do until Ubuntu assesses it".
            if ($candidate !== '' && DpkgVersion::compare($candidate, $version) > 0) {
                return ['status' => 'update_available', 'fixed' => $fixed, 'offered' => true];
            }

            return ['status' => 'not_triaged', 'fixed' => $fixed];
        }

        return ['status' => $origin === 'dpkg/status' && ! $offered ? 'no_source' : 'no_fix', 'fixed' => $fixed];
    }

    /**
     * Whether the trackers name the source packages the CVE is about, the package is none of them, and its name is one of
     * theirs with something after it ("xdg-desktop-portal-gtk" beside "xdg-desktop-portal").
     */
    private static function isNamedAfterAnotherSource(array $cve, string $source): bool
    {
        $named = [];
        foreach (['ubuntu', 'debian'] as $tracker) {
            foreach (array_keys($cve[$tracker] ?? []) as $names) {
                foreach (explode(',', (string) $names) as $name) {
                    $named[] = self::trackerSource($name);
                }
            }
        }

        return ! in_array($source, $named, true)
            && array_filter($named, fn (string $name) => $name !== '' && str_starts_with($source, $name.'-')) !== [];
    }

    /**
     * The version of the source package a binary was built from, when the binary has one of its own: samba builds libtalloc2, libtevent,
     * libldb and libtdb as "2:2.6.0+samba4.23.6+dfsg-1ubuntu2.8", the source is "2:4.23.6+dfsg-1ubuntu2.8" (the project version follows
     * the name of the source after a plus). Any other version is the version of the source.
     */
    public static function sourceVersion(string $version, string $source): string
    {
        if ($source !== '' && preg_match('/^(\d+:)?[^+]+\+'.preg_quote($source, '/').'(\d[^+\-]*)(.*)$/i', trim($version), $m)) {
            return $m[1].$m[2].$m[3];
        }

        return trim($version);
    }

    /** Whether a dpkg version carries a security revision of the distribution (-1ubuntu2.36, -0ubuntu0.22.04.1, ~deb11u5, +deb12u3). */
    private static function hasSecurityRevision(string $version): bool
    {
        return (bool) preg_match('/(?:ubuntu\d+\.\d|deb\d+u\d)/i', $version);
    }

    /** @return array{status: string, fixed: ?string}|null */
    private static function upstream(array $cve, array $item): ?array
    {
        $version = trim((string) ($item['Version'] ?? ''));
        // A program of Windows has no revision of a distribution: "7.0.7-50095" is 7.0.7.50095, which is how the ranges of the
        // feed write it (cve2feed norm_bound). Read as 7.0.7 it was below the fix 7.0.7.50095 that it is.
        if (self::isWindowsSoftware($item)) {
            $version = preg_replace('/(?<=\d)-(?=\d)/', '.', $version) ?? $version;
        }
        $version = self::seriesNewest($version, $item);
        $order = fn ($a, $b) => SecurityRules::versionOrder($a, $b) ?? 0;
        if (! self::isNumbered($version) || SecurityRules::versionOrder($version, '0') === null || ! self::inRanges($cve['ranges'] ?? [], $version, $order)) {
            return null;
        }

        $fixed = self::fixedIn($cve['ranges'] ?? [], $version, $order);
        // A snap follows a channel (5.0/stable): the agent says which version a refresh brings (Candidate). One that is not
        // fixed, or none, means the channel has no fix - a newer track has (agents 1.28.0+ send the channel).
        if (strtolower((string) ($item['Source'] ?? '')) === 'snap' && trim((string) ($item['Channel'] ?? '')) !== '') {
            $candidate = trim((string) ($item['Candidate'] ?? ''));
            if ($candidate !== '' && ! self::inRanges($cve['ranges'] ?? [], $candidate, $order)) {
                return ['status' => 'update_available', 'fixed' => $fixed, 'offered' => true];
            }

            return ['status' => 'no_fix', 'fixed' => $fixed];
        }

        // Software of Windows (registry, appx, winget) has an update only when the device says so (a winget row: Candidate). The version the NVD
        // fixes it in is not an update the device can install: without an offer the vendor's fixed build is to be installed by hand ("no update
        // source"), and with no fixed version known there is no fix at all - never "update available" for an update nobody offers.
        if (self::isWindowsSoftware($item)) {
            $candidate = trim((string) ($item['Candidate'] ?? ''));
            if ($candidate !== '' && SecurityRules::versionOrder($candidate, $version) > 0 && ! self::inRanges($cve['ranges'] ?? [], $candidate, $order)) {
                return ['status' => 'update_available', 'fixed' => $fixed, 'offered' => true];
            }

            return ['status' => $fixed !== null ? 'no_source' : 'no_fix', 'fixed' => $fixed];
        }

        // An image is not updated in place: its tag has no release with the fix (seriesNewest), and nothing offers one. Neither has a
        // Node.js installed directly on Linux (agents 1.55.0+): the portal only reports its release, no package manager updates it.
        if (in_array(strtolower((string) ($item['Source'] ?? '')), ['docker', 'nodejs.org'], true)) {
            return ['status' => $fixed !== null ? 'no_source' : 'no_fix', 'fixed' => $fixed];
        }

        return ['status' => 'update_available', 'fixed' => $fixed];
    }

    /** Software the inventory of Windows lists: the registry (also of a user), an appx package, a winget package. */
    public static function isWindowsSoftware(array $item): bool
    {
        $source = strtolower(trim((string) ($item['Source'] ?? '')));

        return str_starts_with($source, 'registry') || in_array($source, ['appx', 'winget', 'msi'], true);
    }

    /**
     * The version of a container image is its tag, and a tag of one or two numbers (mysql:8.0, redis:7-alpine, mariadb:11.1) is a series the
     * registry moves to its newest patch release, not a build: "8.0" is not "8.0.0" (which every CVE fixed in 8.0.1 ... 8.0.45 would make
     * a critical finding of an image that may be at 8.0.45). The series is judged as its newest patch, so a CVE counts only when no release
     * of the series fixes it (the fix is in another series); what the image really runs is not known (agents send the tag only).
     */
    private static function seriesNewest(string $version, array $item): string
    {
        if (strtolower((string) ($item['Source'] ?? '')) !== 'docker' || ! preg_match('/^v?(\d+(?:\.\d+)?)(?![\d.])/', $version, $m)) {
            return $version;
        }

        return $m[1].'.999999';
    }

    /**
     * The lines of the tracker for a source package (by name, without case), null when it says nothing of it. A key may name several
     * source packages with commas ("linux,linux-aws,linux-gcp": the same lines for each, as a kernel CVE has them).
     */
    private static function tracker(array $sources, string $source): ?array
    {
        foreach ($sources as $names => $releases) {
            if (! is_array($releases) || $releases === []) {
                continue;
            }
            foreach (explode(',', (string) $names) as $name) {
                if (self::trackerSource($name) === $source) {
                    return array_change_key_case($releases);
                }
            }
        }

        return null;
    }

    /** Whether the version is inside one of the ranges: from start (including) to end_excl (excluding) or end_incl. */
    private static function inRanges(array $ranges, string $version, callable $compare): bool
    {
        foreach ($ranges as $range) {
            [$start, $excluding, $including] = [$range[0] ?? null, $range[1] ?? null, $range[2] ?? null];
            if ($start && $compare($version, (string) $start) < 0) {
                continue;
            }
            if ($excluding ? $compare($version, (string) $excluding) < 0 : ($including && $compare($version, (string) $including) <= 0)) {
                return true;
            }
        }

        return false;
    }

    /** The version that fixes the CVE for this version: the end of the range it is in (null when only an including end is known). */
    private static function fixedIn(array $ranges, string $version, callable $compare): ?string
    {
        foreach ($ranges as $range) {
            $excluding = $range[1] ?? null;
            if ($excluding && ($range[0] ?? null ? $compare($version, (string) $range[0]) >= 0 : true) && $compare($version, (string) $excluding) < 0) {
                return (string) $excluding;
            }
        }

        return null;
    }

    /**
     * The status of a finding: "update available" when an update the device offers fixes any of its CVEs, whatever the rest
     * of them wait for (that update is what to do now, the advice says which CVEs stay); else "restart required" when a restart
     * into an installed kernel fixes any of them, for the same reason (the running kernel also has CVEs nobody has fixed yet,
     * and "no fix available yet" hid that most of them are one restart away); else their most urgent status.
     */
    public static function findingStatus(array $affecting, bool $offered): ?string
    {
        if ($offered) {
            return 'update_available';
        }

        return in_array('restart_required', array_column($affecting, 'status'), true) ? 'restart_required' : self::status($affecting);
    }

    /** The most urgent status of the CVEs (null for none). */
    public static function status(array $affecting): ?string
    {
        foreach (array_keys(self::STATUSES) as $status) {
            foreach ($affecting as $cve) {
                if ($cve['status'] === $status) {
                    return $status;
                }
            }
        }

        return null;
    }

    /** The CVSS base score of a CVE of a rule (the feed, agents do not matter), null when it says none. */
    public static function cvss(array $cve): ?float
    {
        $score = $cve['cvss'] ?? null;

        return is_numeric($score) && $score >= 0 && $score <= 10 ? round((float) $score, 1) : null;
    }

    /** The severity band of a CVSS score (the bands of the CVSS specification: 9.0 critical, 7.0 high, 4.0 medium, below low). */
    public static function band(float $score): string
    {
        return match (true) {
            $score >= 9.0 => 'critical',
            $score >= 7.0 => 'high',
            $score >= 4.0 => 'medium',
            $score > 0 => 'low',
            default => 'info',
        };
    }

    /**
     * The severity of one CVE, as a scanner that goes by the CVE and not by what the distribution thinks of it (Nessus, OpenVAS):
     * the more severe of what the feed says and the band of its CVSS score (a distribution's priority is its own opinion: Debian
     * says "medium" to a CVE the NVD scores 9.8), and at least high for a CVE on the CISA list of the ones exploited in the wild.
     */
    public static function effectiveSeverity(array $cve): string
    {
        $levels = [isset(SecurityRules::SEVERITIES[$cve['severity'] ?? null]) ? $cve['severity'] : 'medium'];
        if (($score = self::cvss($cve)) !== null && $score > 0) {
            $levels[] = self::band($score);
        }
        if (! empty($cve['kev'])) {
            $levels[] = 'high';
        }
        usort($levels, fn ($a, $b) => SecurityRules::SEVERITIES[$a] <=> SecurityRules::SEVERITIES[$b]);

        return $levels[0];
    }

    /**
     * The severity of a finding: the most severe of its CVEs, whatever can be done about them. How urgent the action is is said by the
     * status (no fix yet, update available, ...), not by lowering the severity: a 9.8 nobody has fixed is still a 9.8 (it was shown as
     * medium or low before, which hid it).
     */
    public static function severity(array $affecting, string $default = 'medium'): string
    {
        return self::worst($affecting) ?? $default;
    }

    /** The most severe severity the CVEs have. */
    public static function worst(array $affecting): ?string
    {
        $best = null;
        foreach ($affecting as $cve) {
            $level = $cve['severity'] ?? null;
            if (isset(SecurityRules::SEVERITIES[$level]) && ($best === null || SecurityRules::SEVERITIES[$level] < SecurityRules::SEVERITIES[$best])) {
                $best = $level;
            }
        }

        return $best;
    }

    /** The highest CVSS score of the CVEs, null when none has one. */
    public static function maxCvss(array $affecting): ?float
    {
        $scores = array_filter(array_map(fn ($cve) => $cve['cvss'] ?? null, $affecting), fn ($score) => $score !== null);

        return $scores === [] ? null : max($scores);
    }

    /** The ids of the CVEs on the CISA list of the exploited ones, sorted. */
    public static function exploited(array $affecting): array
    {
        $ids = array_keys(array_filter($affecting, fn ($cve) => ! empty($cve['kev'])));
        sort($ids);

        return $ids;
    }

    /**
     * What to do about it, by where the package comes from: one line per kind of action that is needed.
     *
     * @param  array<int, array>  $items  the binary packages of the finding
     * @param  bool  $updatable  an update fixes some of the CVEs, whatever the status of the finding is
     */
    public static function remediation(array $items, array $affecting, bool $updatable = false, ?string $osId = null, ?string $release = null): string
    {
        $statuses = array_unique(array_column($affecting, 'status'));
        // Some CVEs are fixed by an update the device offers although the most urgent status of the others is "no fix": the update is still advice.
        if ($updatable) {
            $statuses[] = 'update_available';
            $statuses = array_unique($statuses);
        }
        $names = implode(' ', array_unique(array_filter(array_map(fn ($item) => (string) ($item['Name'] ?? ''), $items))));
        $first = $items[0] ?? [];
        $source = strtolower((string) ($first['Source'] ?? ''));
        // Ubuntu Pro / ESM covers only packages of Ubuntu: not a program of Windows, a snap, a portable program or a package of Debian or of a vendor.
        $origin = strtolower((string) ($first['Origin'] ?? ''));
        $pro = $source === 'dpkg' && ($origin === '' || str_starts_with($origin, 'ubuntu'));
        $lines = [];
        if (in_array('update_available', $statuses, true)) {
            $lines[] = match ($source) {
                'dpkg' => 'Update: sudo apt update && sudo apt upgrade (sudo apt full-upgrade only if apt keeps the package back: it is in apt list --upgradable, but apt upgrade does not install it)',
                'snap' => 'Update: sudo snap refresh '.($first['Name'] ?? ''),
                'flatpak' => 'Update: flatpak update',
                // Found by the file scan (agents 1.34.0+): nothing installed it and nothing updates it.
                'portable' => 'Portable program (not installed, no package manager updates it): replace it with a fixed version from the vendor'
                    .(($first['Path'] ?? '') !== '' ? ' (found at '.$first['Path'].')' : '').', or delete it if it is not needed.',
                'cargo' => 'Update: cargo install --locked --force '.($first['Name'] ?? ''),
                default => 'Update the software to a fixed version, see the vendor advisory.',
            };
            if (array_filter($items, fn ($item) => self::isKernelImage($item))) {
                $lines[] = 'A new kernel runs only after a restart: reboot after the update.';
            }
        }
        if (in_array('restart_required', $statuses, true)) {
            $restart = count(array_filter($affecting, fn ($cve) => ($cve['status'] ?? '') === 'restart_required'));
            $lines[] = 'A newer kernel that fixes '.($restart === 1 ? '1 of these CVEs' : $restart.' of these CVEs').' is already installed: restart the device to run it.';
        }
        if (in_array('fix_via_pro', $statuses, true)) {
            $lines[] = 'The fix is only in Ubuntu Pro (ESM): attach the machine (sudo pro attach) and run sudo apt update && sudo apt upgrade.';
        }
        if (in_array('modified', $statuses, true)) {
            $lines[] = 'The files of the package were replaced after it was installed (dpkg --verify), so the version dpkg recorded ('
                .(($first['Version'] ?? '') !== '' ? $first['Version'] : '?').') may not be the one that runs: check the real version of the program (e.g. its --version). '
                .'If it is a fixed one, acknowledge this finding; to make it go away for good install the program as a package of its vendor, so that dpkg records its version.';
        }
        if (in_array('no_source', $statuses, true) && ! in_array('modified', $statuses, true)) {
            $fixed = array_values(array_unique(array_filter(array_column(array_filter($affecting, fn ($cve) => ($cve['status'] ?? '') === 'no_source'), 'fixed'))));
            if ($source === 'docker') {
                $lines[] = 'No release of the image tag '.($first['Name'] ?? '').':'.($first['Version'] ?? '').' has the fix'
                    .($fixed !== [] ? ' (fixed in '.implode(', ', $fixed).')' : '').': '
                    .'run the container from a newer tag of the image (change the tag in the compose file or the run command; pulling the same tag does not help).';
            } elseif ($source === 'nodejs.org') {
                $lines[] = 'This Node.js was installed directly (not by a package manager), so nothing updates it'
                    .($fixed !== [] ? ' (fixed in '.implode(', ', $fixed).')' : '').': '
                    .'install a current release from nodejs.org over it, or remove it ('.($first['Path'] ?? 'node').') if it is not needed.';
            } elseif (self::isWindowsSoftware($first)) {
                $lines[] = 'No update of this software is offered on the device (winget, Windows Update)'
                    .($fixed !== [] ? ' (fixed in '.implode(', ', $fixed).')' : '').': '
                    .'install a current version from the vendor, or uninstall it if it is not needed.';
            } elseif (array_filter($items, fn ($item) => ! self::isLeftOverOfUbuntu($item)) === []) {
                // Built by Ubuntu and in no repository of the release: what an upgrade of the distribution leaves behind (python3.12
                // of 24.10 on 26.04). No vendor repository is missing and apt has nothing newer: it is removed.
                $lines[] = 'The package was built by Ubuntu but is in no repository of this system'
                    .($fixed !== [] ? ' (fixed in '.implode(', ', $fixed).')' : '').', usually left over from an upgrade of the release or from a removed PPA: '
                    .'if nothing needs it (a virtual environment or a program built against it), remove it with sudo apt autoremove, or sudo apt remove '
                    .($names !== '' ? $names : '<package>').' (check the list of what apt would remove first).';
            } else {
                $lines[] = 'The package is not from any repository, so apt never updates it'
                    .($fixed !== [] ? ' (fixed in '.implode(', ', $fixed).')' : '').': '
                    .'check whether the repository of the vendor is missing - a vendor repository (Docker, Microsoft, Zabbix) is often lost in an upgrade to a new release of the distribution '
                    .'(look in /etc/apt/sources.list.d for *.distUpgrade / *.save, or add it again with the codename of the current release), then sudo apt update && sudo apt install --only-upgrade '
                    .($names !== '' ? $names : '<package>').'. '
                    .'Without a repository install a current version by hand from the vendor, or uninstall the package if it is not needed.';
            }
        }
        // Some CVEs have an action above and others none: what follows is about the others only, else the advice says both
        // "update" and "there is no fix" of the same kernel or image.
        $actions = count($lines);
        if (in_array('no_fix', $statuses, true) && $source === 'snap' && str_starts_with((string) ($first['Channel'] ?? ''), 'latest/')) {
            // "latest" is the newest track of a snap: there is no other one to switch to.
            $lines[] = 'The channel of the snap ('.$first['Channel'].') has no fixed version yet, and there is no newer track than latest: keep the snap refreshed (sudo snap refresh '.($first['Name'] ?? '').'), or remove it if it is not needed.';
        } elseif (in_array('no_fix', $statuses, true) && $source === 'snap') {
            $name = (string) ($first['Name'] ?? '');
            $lines[] = 'The channel of the snap ('.($first['Channel'] ?? '').') has no fixed version: switch to a newer track that has it (snap info '.$name.' lists them; sudo snap refresh '.$name.' --channel=<track>/stable), or remove the snap if it is not needed.';
        } elseif (in_array('no_fix', $statuses, true) && array_filter($items, fn ($item) => self::isKernelImage($item))) {
            $lines[] = 'The distribution has not released a fixed kernel yet: nothing to remove (this is the running kernel). Install it when it comes (sudo apt update && sudo apt upgrade, then reboot), '.($pro ? 'use Livepatch / Ubuntu Pro if it covers the kernel, and ' : '').'keep untrusted users and workloads off the machine meanwhile.';
        } elseif (in_array('no_fix', $statuses, true) && $source === 'docker') {
            $lines[] = 'No release of the image tag '.($first['Name'] ?? '').':'.($first['Version'] ?? '').' is known to have the fix: look for a newer tag of the image '
                .'(change the tag in the compose file or the run command; pulling the same tag does not help), or restrict the use of the container.';
        } elseif (in_array('no_fix', $statuses, true)) {
            $line = 'The distribution or vendor has not released a fix yet: uninstall '.($names !== '' ? $names : 'it').' if it is not needed, '
                .($pro ? 'use Ubuntu Pro if it covers the package, ' : '').'or restrict its use';
            $line .= preg_match('/magick/i', (string) ($first['SourcePackage'] ?? $first['Name'] ?? '')) ? ' (policy.xml of ImageMagick).' : '.';
            $lines[] = $line;
        }

        if ($actions > 0 && count($lines) > $actions) {
            $lines[$actions] = 'For the CVEs without a fix: '.lcfirst($lines[$actions]);
        }

        if ($statuses === ['not_triaged']) {
            $tracker = self::trackerOf($osId);
            $lines[] = match (true) {
                self::isEnded($tracker, $release) => 'The Debian security team no longer supports this release and does not say whether it is affected: upgrade the system to a supported release.',
                $tracker === 'debian' => 'Debian has not assessed whether this affects the package yet: nothing to do until it does, keep the system updated.',
                default => 'Ubuntu has not assessed whether this affects the package yet: nothing to do until it does, keep the system updated.',
            };
        }

        return implode("\n", $lines);
    }
}
