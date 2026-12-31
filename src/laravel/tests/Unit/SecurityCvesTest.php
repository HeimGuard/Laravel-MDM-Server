<?php

namespace Tests\Unit;

use App\Support\DpkgVersion;
use App\Support\SecurityCves;
use App\Support\SecurityRules;
use PHPUnit\Framework\TestCase;

/** A1, A2, A4: the CVEs of a package one at a time, from the distribution's word before the project's. */
class SecurityCvesTest extends TestCase
{
    private function cve(string $id, array $ranges = [], array $ubuntu = [], string $severity = 'high'): array
    {
        return ['id' => $id, 'severity' => $severity, 'ranges' => $ranges, 'ubuntu' => $ubuntu];
    }

    private function ids(array $affecting): array
    {
        return array_keys($affecting);
    }

    public function test_dpkg_order_is_the_one_of_dpkg(): void
    {
        $this->assertLessThan(0, DpkgVersion::compare('1.0~rc1-1', '1.0-1'));
        $this->assertGreaterThan(0, DpkgVersion::compare('1:0.9-1', '2.0-1'));
        $this->assertSame(0, DpkgVersion::compare('8:7.1.2.3+dfsg1-1ubuntu0.1', '8:7.1.2.3+dfsg1-1ubuntu0.1'));
        $this->assertLessThan(0, DpkgVersion::compare('2.7.4-1ubuntu0.2', '2.7.4-1ubuntu0.10'));
        $this->assertGreaterThan(0, DpkgVersion::compare('1.0-1', '1.0'));
    }

    public function test_upstream_has_no_epoch_revision_or_repackaging(): void
    {
        $this->assertSame('156.0.8078.47', DpkgVersion::upstream('156.0.8078.47-1'));
        $this->assertSame('7.1.2.3', DpkgVersion::upstream('8:7.1.2.3+dfsg1-1ubuntu0.1'));
        $this->assertSame('3.5.5', DpkgVersion::upstream('3.5.5-1ubuntu3.7'));
        $this->assertSame('2.80.0', DpkgVersion::upstream('2:2.80.0-6ubuntu3.9'));
        $this->assertSame('1.2.3', DpkgVersion::upstream('1.2.3'));
    }

    public function test_a_package_at_the_fixed_version_is_not_vulnerable_only_a_lower_one_is(): void
    {
        $cves = [
            $this->cve('CVE-2026-1', [[null, '156.0.8078.47', null]]),
            $this->cve('CVE-2026-2', [[null, '156.0.8087.47', null]]),
        ];
        $chrome = ['Name' => 'google-chrome-stable', 'Version' => '156.0.8078.47-1', 'Source' => 'dpkg', 'Origin' => 'Google LLC'];

        $this->assertSame(['CVE-2026-2'], $this->ids(SecurityCves::affecting($cves, $chrome, 'noble')), 'equal to the fix: not vulnerable');
        $this->assertSame(['CVE-2026-1', 'CVE-2026-2'], $this->ids(SecurityCves::affecting($cves, ['Version' => '156.0.8078.46-1'] + $chrome, 'noble')));
        $this->assertSame([], $this->ids(SecurityCves::affecting($cves, ['Version' => '156.0.8087.47-1'] + $chrome, 'noble')));
    }

    public function test_every_cve_is_evaluated_with_its_own_range_including_windows_programs(): void
    {
        $cves = [$this->cve('CVE-1', [['1.0', '2.0', null]]), $this->cve('CVE-2', [[null, null, '3.0']])];
        $this->assertSame(['CVE-1', 'CVE-2'], $this->ids(SecurityCves::affecting($cves, ['Name' => 'x', 'Version' => '1.5', 'Source' => 'registry'], null)));
        $this->assertSame(['CVE-2'], $this->ids(SecurityCves::affecting($cves, ['Name' => 'x', 'Version' => '2.0', 'Source' => 'registry'], null)));
        $this->assertSame([], $this->ids(SecurityCves::affecting($cves, ['Name' => 'x', 'Version' => '3.0.1', 'Source' => 'registry'], null)));
    }

    public function test_a_cve_the_changelog_names_is_fixed(): void
    {
        $cves = [$this->cve('CVE-2026-1', [[null, '9.0', null]]), $this->cve('CVE-2026-2', [[null, '9.0', null]])];
        $item = ['Name' => 'libfoo', 'Version' => '1.0-1ubuntu0.1', 'Source' => 'dpkg', 'FixedCves' => ',CVE-2026-1,'];

        $this->assertSame(['CVE-2026-2'], $this->ids(SecurityCves::affecting($cves, $item, null)));
        $this->assertSame([], $this->ids(SecurityCves::affecting($cves, ['FixedCves' => ',CVE-2026-1,CVE-2026-2,'] + $item, null)));
    }

    public function test_imagemagick_with_backports_has_no_finding_for_the_fixed_cves(): void
    {
        // G6 (Ubuntu): the changelog names the CVEs, the version 8:7.1.2.3+dfsg1-1ubuntu0.1 is below the upstream fix.
        $ranges = [[null, '7.1.2.10', null]];
        $cves = [$this->cve('CVE-2026-100', $ranges), $this->cve('CVE-2026-101', $ranges)];
        $item = ['Name' => 'imagemagick', 'Version' => '8:7.1.2.3+dfsg1-1ubuntu0.1', 'Source' => 'dpkg', 'Origin' => 'Ubuntu', 'FixedCves' => ',CVE-2026-100,CVE-2026-101,'];

        $this->assertSame([], $this->ids(SecurityCves::affecting($cves, $item, 'resolute')));
    }

    public function test_the_ubuntu_tracker_decides_for_a_package_of_ubuntu(): void
    {
        $tracker = fn (array $lines) => ['imagemagick' => $lines];
        $item = ['Name' => 'imagemagick', 'Version' => '8:7.1.2.3+dfsg1-1ubuntu0.1', 'Source' => 'dpkg', 'Origin' => 'Ubuntu', 'Candidate' => '8:7.1.2.3+dfsg1-1ubuntu0.1'];
        $cve = fn (array $lines) => $this->cve('CVE-1', [[null, '99.0', null]], $tracker($lines));

        $this->assertSame([], SecurityCves::affecting([$cve(['resolute' => ['released', '8:7.1.2.3+dfsg1-1ubuntu0.1']])], $item, 'resolute'), 'fixed in the distribution');
        $this->assertSame([], SecurityCves::affecting([$cve(['resolute' => ['not-affected', '']])], $item, 'resolute'));
        $this->assertSame([], SecurityCves::affecting([$cve(['noble' => ['needed', '']])], $item, 'resolute'), 'no line for the release');

        $newer = SecurityCves::affecting([$cve(['resolute' => ['released', '8:7.1.2.3+dfsg1-1ubuntu0.2']])], ['Candidate' => '8:7.1.2.3+dfsg1-1ubuntu0.2'] + $item, 'resolute');
        $this->assertSame('update_available', $newer['CVE-1']['status']);

        $pro = SecurityCves::affecting([$cve(['resolute' => ['released', '8:7.1.2.3+dfsg1-1ubuntu0.2~esm1']])], $item, 'resolute');
        $this->assertSame('fix_via_pro', $pro['CVE-1']['status']);

        $none = SecurityCves::affecting([$cve(['resolute' => ['needed', '']])], $item, 'resolute');
        $this->assertSame('no_fix', $none['CVE-1']['status']);
    }

    public function test_a_library_of_a_source_has_its_own_version_but_the_tracker_fixes_the_one_of_the_source(): void
    {
        // libtalloc2 is built from samba: 2:2.6.0+samba4.23.6+dfsg-1ubuntu2.8 is samba 2:4.23.6+dfsg-1ubuntu2.8. Compared as it is, it is below
        // every fix of samba since 2016, and the finding said "update available" (and offered Update) for a device that is offered nothing.
        $this->assertSame('2:4.23.6+dfsg-1ubuntu2.8', SecurityCves::sourceVersion('2:2.6.0+samba4.23.6+dfsg-1ubuntu2.8', 'samba'));
        $this->assertSame('2:4.23.6+dfsg-1ubuntu2.8', SecurityCves::sourceVersion('2:4.23.6+dfsg-1ubuntu2.8', 'samba'), 'a version of the source itself');
        $this->assertSame('1.2.11.dfsg-2ubuntu9.2', SecurityCves::sourceVersion('1.2.11.dfsg-2ubuntu9.2', 'zlib'));
        $this->assertSame('2:0.17.1-1', SecurityCves::sourceVersion('2:0.17.1-1', ''));

        $item = ['Name' => 'libtalloc2', 'Version' => '2:2.6.0+samba4.23.6+dfsg-1ubuntu2.8', 'Source' => 'dpkg', 'Origin' => 'Ubuntu', 'SourcePackage' => 'samba'];
        $cve = fn (string $id, string $fixed) => $this->cve($id, [], ['samba' => ['resolute' => ['released', $fixed]]]);

        $this->assertSame([], SecurityCves::affecting([$cve('CVE-2016-2124', '2:4.5.4+dfsg-1ubuntu1'), $cve('CVE-2022-45141', '2:4.15.13+dfsg-0ubuntu1')], $item, 'resolute'), 'fixed years ago');
        $this->assertSame([], SecurityCves::affecting([$cve('CVE-1', '2:4.23.6+dfsg-1ubuntu2.8')], $item, 'resolute'), 'fixed in this very build');

        // A real fix the device is not on yet, and a candidate that has it: the update is what to do.
        $open = SecurityCves::affecting([$cve('CVE-2', '2:4.23.7+dfsg-1ubuntu2.1')], $item, 'resolute');
        $this->assertSame('update_available', $open['CVE-2']['status']);
        $offered = SecurityCves::affecting([$cve('CVE-2', '2:4.23.7+dfsg-1ubuntu2.1')], ['Candidate' => '2:2.6.0+samba4.23.7+dfsg-1ubuntu2.1'] + $item, 'resolute');
        $this->assertSame('update_available', $offered['CVE-2']['status']);
    }

    public function test_g8_imagemagick_with_13_cves_not_in_the_changelog_is_no_fix_available_yet(): void
    {
        $cves = [];
        for ($i = 1; $i <= 13; $i++) {
            $cves[] = $this->cve("CVE-2026-2{$i}", [[null, '7.1.2.30', null]], ['imagemagick' => ['resolute' => ['needed', '']]], 'medium');
        }
        $item = ['Name' => 'imagemagick', 'Version' => '8:7.1.2.18+dfsg1-1', 'Source' => 'dpkg', 'Origin' => 'Ubuntu', 'Candidate' => '8:7.1.2.18+dfsg1-1'];
        $affecting = SecurityCves::affecting($cves, $item, 'resolute');

        $this->assertCount(13, $affecting);
        $this->assertSame('no_fix', SecurityCves::status($affecting));
        $text = SecurityCves::remediation([$item], $affecting);
        $this->assertStringContainsString('uninstall imagemagick', $text);
        $this->assertStringContainsString('Ubuntu Pro', $text);
        $this->assertStringContainsString('policy.xml', $text);
    }

    public function test_ubuntu_pro_is_advised_only_for_a_package_of_ubuntu(): void
    {
        $affecting = [['id' => 'CVE-1', 'status' => 'no_fix']];
        $items = [
            ['Name' => 'FFmpeg', 'Version' => '9.0.2', 'Source' => 'registry (user)'],
            ['Name' => 'ffmpeg', 'Version' => '7:7.1.1-1', 'Source' => 'dpkg', 'Origin' => 'Debian'],
            ['Name' => 'linux-image-6.12.0-9-amd64', 'Version' => '6.12.0-9', 'Source' => 'dpkg', 'Origin' => 'Debian', 'SourcePackage' => 'linux'],
        ];

        foreach ($items as $item) {
            $text = SecurityCves::remediation([$item], $affecting);
            $this->assertStringContainsString('released a fix', $text);
            $this->assertStringNotContainsString('Ubuntu Pro', $text, $item['Name']);
        }
    }

    public function test_a_package_that_comes_from_no_repository_has_no_update_source(): void
    {
        $cves = [$this->cve('CVE-1', [[null, '15.60.0', null]])];
        $item = ['Name' => 'teamviewer', 'Version' => '15.59.3', 'Source' => 'dpkg', 'Origin' => 'dpkg/status'];
        $affecting = SecurityCves::affecting($cves, $item, 'resolute');

        $this->assertSame('no_source', $affecting['CVE-1']['status']);
        $this->assertStringContainsString('vendor', SecurityCves::remediation([$item], $affecting));
    }

    public function test_a_package_left_over_from_an_earlier_ubuntu_release_is_to_be_removed_not_given_a_repository(): void
    {
        // python3.12 of Ubuntu 24.10 on a laptop upgraded to 26.04: in no repository, built by Ubuntu.
        $item = ['Name' => 'libpython3.12-minimal', 'Version' => '3.12.7-1ubuntu2.2', 'Source' => 'dpkg', 'SourcePackage' => 'python3.12',
            'Origin' => 'dpkg/status', 'Publisher' => 'Ubuntu Core Developers <ubuntu-devel-discuss@lists.ubuntu.com>'];
        $affecting = ['CVE-2025-13836' => ['id' => 'CVE-2025-13836', 'status' => 'no_source', 'fixed' => null]];

        $text = SecurityCves::remediation([$item], $affecting);
        $this->assertStringContainsString('sudo apt remove libpython3.12-minimal', $text);
        $this->assertStringNotContainsString('vendor repository', $text);

        // A .deb of a vendor with its own maintainer is still told about its repository.
        $vendor = ['Name' => 'zabbix-agent2', 'Version' => '1:7.2-1+ubuntu22.04', 'Source' => 'dpkg', 'Origin' => 'dpkg/status', 'Publisher' => 'Zabbix SIA <packager@zabbix.com>'];
        $this->assertStringContainsString('vendor repository', SecurityCves::remediation([$vendor], $affecting));
    }

    public function test_remediation_by_source(): void
    {
        // A4: PowerShell 7.6.6 from snap, CVE-2026-96251 and CVE-2026-96303 fixed in 7.6.7.
        $cves = [$this->cve('CVE-2026-96251', [[null, '7.6.7', null]]), $this->cve('CVE-2026-96303', [[null, '7.6.7', null]])];
        $snap = ['Name' => 'powershell', 'Version' => '7.6.6', 'Source' => 'snap', 'Channel' => 'latest/stable', 'Candidate' => '7.6.7'];
        $affecting = SecurityCves::affecting($cves, $snap, 'resolute');

        $this->assertCount(2, $affecting);
        $this->assertSame('Update: sudo snap refresh powershell', SecurityCves::remediation([$snap], $affecting));
        $this->assertSame([], SecurityCves::affecting($cves, ['Version' => '7.6.7'] + $snap, 'resolute'));

        $deb = ['Name' => 'foo', 'Version' => '1.0-1', 'Source' => 'dpkg', 'Origin' => 'Ubuntu', 'Candidate' => '1.2-1'];
        $update = SecurityCves::affecting([$this->cve('CVE-9', [[null, '1.1', null]])], $deb, 'noble');
        $this->assertSame('Update: sudo apt update && sudo apt upgrade (sudo apt full-upgrade only if apt keeps the package back: it is in apt list --upgradable, but apt upgrade does not install it)', SecurityCves::remediation([$deb], $update));
    }

    public function test_a_package_whose_files_were_replaced_is_not_judged_by_its_recorded_version(): void
    {
        // rclone 1.69.1 of a vendor .deb (no repository), its binary updated in place to 1.76.0: dpkg still says 1.69.1.
        $cves = [$this->cve('CVE-2026-41179', [[null, '1.73.5', null]], [], 'critical')];
        $item = ['Name' => 'rclone', 'Version' => '1.69.1', 'Source' => 'dpkg', 'Origin' => 'dpkg/status', 'NoUpdateSource' => true, 'Running' => true];

        $this->assertSame('no_source', SecurityCves::affecting($cves, $item, 'resolute')['CVE-2026-41179']['status']);

        $affecting = SecurityCves::affecting($cves, $item + ['Modified' => true], 'resolute');
        $this->assertSame('modified', $affecting['CVE-2026-41179']['status']);
        $this->assertSame('modified', SecurityCves::status($affecting));
        $this->assertSame('critical', SecurityCves::severity($affecting), 'the status says what to do, the severity is the one of the CVE');
        $text = SecurityCves::remediation([$item + ['Modified' => true]], $affecting);
        $this->assertStringContainsString('dpkg --verify', $text);
        $this->assertStringNotContainsString('apt never updates', $text);
        // Not affected at the recorded version: still nothing.
        $this->assertSame([], SecurityCves::affecting($cves, ['Version' => '1.76.0', 'Modified' => true] + $item, 'resolute'));
    }

    public function test_a_portable_program_of_the_file_scan_is_judged_by_its_version(): void
    {
        $cves = [$this->cve('CVE-2026-1', [[null, '23.01', null]])];
        $portable = ['Name' => '7-Zip', 'Version' => '22.1.0.0', 'Source' => 'portable', 'Path' => 'D:\\Tools\\7z\\7z.exe'];
        $affecting = SecurityCves::affecting($cves, $portable, null);

        $this->assertSame('update_available', $affecting['CVE-2026-1']['status']);
        $text = SecurityCves::remediation([$portable], $affecting);
        $this->assertStringContainsString('Portable program', $text);
        $this->assertStringContainsString('D:\\Tools\\7z\\7z.exe', $text);
        $this->assertStringNotContainsString('apt', $text);
        $this->assertSame([], SecurityCves::affecting($cves, ['Version' => '23.01.0.0'] + $portable, null));
        // No version (an AppImage without one in its name): nothing to compare, no finding.
        $this->assertSame([], SecurityCves::affecting($cves, ['Version' => null] + $portable, null));

        $crate = ['Name' => 'ripgrep', 'Version' => '13.0.0', 'Source' => 'cargo'];
        $this->assertSame('Update: cargo install --locked --force ripgrep', SecurityCves::remediation([$crate], SecurityCves::affecting([$this->cve('CVE-2026-2', [[null, '14.0.0', null]])], $crate, null)));
    }

    public function test_a_snap_whose_channel_has_no_fix_is_told_to_change_the_track(): void
    {
        // LXD 5.0.10 from 5.0/stable: the advisory fixes 5.21.4 and 6.5, the 5.0 track is not patched, so a refresh brings nothing.
        $cves = [$this->cve('CVE-2025-54289', [['4.0.0', '5.21.4', null], ['6.1', '6.5', null]])];
        $lxd = ['Name' => 'lxd', 'Version' => '5.0.10-24fe763', 'Source' => 'snap', 'Channel' => '5.0/stable/…'];

        $affecting = SecurityCves::affecting($cves, $lxd, 'jammy');
        $this->assertSame('no_fix', $affecting['CVE-2025-54289']['status']);
        $text = SecurityCves::remediation([$lxd], $affecting);
        $this->assertStringContainsString('--channel=', $text);
        $this->assertStringNotContainsString('Update: sudo snap refresh', $text);

        // The same snap with a refresh that brings a fixed version, and one that brings another vulnerable one.
        $this->assertSame('update_available', SecurityCves::affecting($cves, ['Candidate' => '5.21.4'] + $lxd, 'jammy')['CVE-2025-54289']['status']);
        $this->assertSame('no_fix', SecurityCves::affecting($cves, ['Candidate' => '5.21.2'] + $lxd, 'jammy')['CVE-2025-54289']['status']);
        // An agent that does not send the channel cannot tell: an update is assumed.
        $this->assertSame('update_available', SecurityCves::affecting($cves, ['Channel' => null] + $lxd, 'jammy')['CVE-2025-54289']['status']);
    }

    public function test_an_image_with_cves_fixed_in_a_newer_tag_and_others_without_a_fix_says_which_is_which(): void
    {
        // mariadb:10.6.4: some CVEs are fixed in 10.6.28, some nowhere. It was "No release of the image tag has the fix (fixed in
        // 10.6.28)" and in the next line "No release of the image tag is known to have the fix".
        $image = ['Name' => 'mariadb', 'Version' => '10.6.4', 'Source' => 'docker'];
        $affecting = SecurityCves::affecting([$this->cve('CVE-2026-1', [[null, '10.6.28', null]]), $this->cve('CVE-2026-2', [['10.6.0', null, '10.6.99']])], $image, null);

        $lines = explode("\n", SecurityCves::remediation([$image], $affecting));
        $this->assertCount(2, $lines);
        $this->assertStringContainsString('(fixed in 10.6.28)', $lines[0]);
        $this->assertStringStartsWith('For the CVEs without a fix: no release of the image tag mariadb:10.6.4', $lines[1]);
    }

    public function test_the_latest_track_of_a_snap_has_no_newer_one_to_switch_to(): void
    {
        $mesa = ['Name' => 'mesa-2404', 'Version' => '25.2.8-snap288', 'Source' => 'snap', 'Channel' => 'latest/stable'];
        $affecting = SecurityCves::affecting([$this->cve('CVE-2026-40393', [[null, '25.3.6', null]])], $mesa, 'resolute');

        $this->assertSame('no_fix', $affecting['CVE-2026-40393']['status']);
        $text = SecurityCves::remediation([$mesa], $affecting);
        $this->assertStringContainsString('sudo snap refresh mesa-2404', $text);
        $this->assertStringNotContainsString('--channel=', $text);
    }

    public function test_the_os_of_a_device_that_sends_none_is_read_from_its_name(): void
    {
        $this->assertSame('questing', SecurityCves::release(SecurityCves::osOfName('Ubuntu 25.10')));
        $this->assertSame('noble', SecurityCves::release(SecurityCves::osOfName('Ubuntu 24.04.5 LTS')));
        $this->assertSame('bookworm', SecurityCves::release(SecurityCves::osOfName('Debian GNU/Linux 12 (bookworm)')));
        $this->assertNull(SecurityCves::osOfName('Open Source Media Center'));
        $this->assertNull(SecurityCves::osOfName('Microsoft Windows 11 Enterprise (10.0.26300)'));
        $this->assertNull(SecurityCves::osOfName(null));
    }

    public function test_a_cve_ubuntu_has_not_triaged_is_the_least_urgent(): void
    {
        $cve = $this->cve('CVE-2026-0864', [[null, '3.10.21', null]], ['python3.10' => ['jammy' => ['needs-triage', '']]]);
        $item = ['Name' => 'python3.10', 'Version' => '3.10.12-1~22.04.18', 'Source' => 'dpkg', 'Origin' => 'Ubuntu'];

        $affecting = SecurityCves::affecting([$cve], $item, 'jammy');
        $this->assertSame('not_triaged', $affecting['CVE-2026-0864']['status']);
        $this->assertSame('not_triaged', SecurityCves::status($affecting));
        $this->assertStringContainsString('has not assessed', SecurityCves::remediation([$item], $affecting));
        // A CVE with a fix to install is more urgent than one not triaged.
        $mixed = $affecting + ['B' => ['id' => 'B', 'severity' => 'low', 'status' => 'update_available', 'fixed' => null]];
        $this->assertSame('update_available', SecurityCves::status($mixed));
    }

    public function test_a_debian_host_is_judged_by_the_debian_tracker_not_the_ubuntu_one(): void
    {
        $cve = ['id' => 'CVE-1', 'severity' => 'high', 'ranges' => [[null, '9.0', null]],
            'ubuntu' => ['foo' => ['noble' => ['needed', '']]],
            'debian' => ['foo' => ['bookworm' => ['released', '1.0-2+deb12u1'], 'trixie' => ['needed', '']]]];
        $debian = ['Name' => 'foo', 'Version' => '1.0-1+deb12u1', 'Source' => 'dpkg', 'Origin' => 'Debian'];

        // bookworm has the fix in a later revision: update available (before: the Ubuntu data had no line for bookworm and the CVE was lost).
        $this->assertSame('update_available', SecurityCves::affecting([$cve], ['Candidate' => '1.0-2+deb12u1'] + $debian, 'bookworm', 'debian')['CVE-1']['status']);
        $this->assertSame([], SecurityCves::affecting([$cve], ['Version' => '1.0-2+deb12u1'] + $debian, 'bookworm', 'debian'));
        $this->assertSame('no_fix', SecurityCves::affecting([$cve], $debian, 'trixie', 'debian')['CVE-1']['status']);
        // The same package on Ubuntu noble is judged by the Ubuntu data.
        $this->assertSame('no_fix', SecurityCves::affecting([$cve], ['Origin' => 'Ubuntu'] + $debian, 'noble', 'ubuntu')['CVE-1']['status']);
    }

    public function test_a_derivative_or_a_debian_without_tracker_data_is_judged_by_the_nvd_ranges(): void
    {
        $cve = ['id' => 'CVE-1', 'severity' => 'high', 'ranges' => [[null, '9.0', null]], 'ubuntu' => ['foo' => ['noble' => ['needed', '']]]];
        $item = ['Name' => 'foo', 'Version' => '1.0-1', 'Source' => 'dpkg', 'Origin' => 'Ubuntu'];

        $this->assertCount(1, SecurityCves::affecting([$cve], $item, 'wilma', 'linuxmint'), 'Mint: the Ubuntu data is not its');
        $this->assertCount(1, SecurityCves::affecting([$cve], ['Origin' => 'Debian'] + $item, 'bookworm', 'debian'), 'no Debian data: the NVD decides');
        $this->assertSame([], SecurityCves::affecting([$cve], ['Version' => '9.1-1'] + $item, 'wilma', 'linuxmint'));
        $this->assertSame('bookworm', SecurityCves::release(['Id' => 'debian', 'Version' => '12']));
        $this->assertSame('trixie', SecurityCves::release(['Id' => 'debian', 'Version' => '13', 'Codename' => null]));
    }

    public function test_an_outdated_package_with_a_candidate_has_an_update_source_even_when_apt_reports_dpkg_status(): void
    {
        // OSMC (Debian 11): bind9-libs ...u5 is no longer in any index (Origin dpkg/status), the repository offers ...u6.
        $cve = ['id' => 'CVE-1', 'severity' => 'high', 'ranges' => [[null, '9.99', null]], 'debian' => ['bind9' => ['bullseye' => ['released', '1:9.16.50-1~deb11u6']]]];
        $item = ['Name' => 'bind9-libs', 'Version' => '1:9.16.50-1~deb11u5', 'SourcePackage' => 'bind9', 'Source' => 'dpkg', 'Origin' => 'dpkg/status', 'Candidate' => '1:9.16.50-1~deb11u6'];

        $affecting = SecurityCves::affecting([$cve], $item, 'bullseye', 'osmc');
        $this->assertSame('update_available', $affecting['CVE-1']['status']);
        // The candidate is the fix: with the installed one fixed the CVE is gone.
        $this->assertSame([], SecurityCves::affecting([$cve], ['Version' => '1:9.16.50-1~deb11u6', 'Origin' => 'Debian', 'Candidate' => null] + $item, 'bullseye', 'osmc'));
        $this->assertSame('bullseye', SecurityCves::release(['Id' => 'osmc', 'Version' => '2026.05-1', 'Codename' => 'bullseye']));
    }

    public function test_a_cve_of_arm_cores_is_found_only_on_an_arm_device(): void
    {
        $cve = ['id' => 'CVE-2025-10263', 'severity' => 'high', 'ranges' => [], 'arch' => ['arm64'], 'ubuntu' => ['linux' => ['resolute' => ['released', '7.0.0-31.31']]]];
        $kernel = ['Name' => 'linux-image-7.0.0-22-generic', 'Version' => '7.0.0-22.22', 'SourcePackage' => 'linux-signed', 'Source' => 'dpkg', 'Origin' => 'Ubuntu'];
        $this->assertCount(1, SecurityCves::affecting([$cve], $kernel, 'resolute', 'ubuntu'), 'no architecture known: as before');
        $this->assertCount(1, SecurityCves::affecting([$cve], $kernel, 'resolute', 'ubuntu', null, 'aarch64'));
        $this->assertCount(1, SecurityCves::affecting([$cve], $kernel, 'resolute', 'ubuntu', null, 'arm64'));
        $this->assertSame([], SecurityCves::affecting([$cve], $kernel, 'resolute', 'ubuntu', null, 'x86_64'));
        $this->assertSame([], SecurityCves::affecting([$cve], $kernel, 'resolute', 'ubuntu', SecurityCves::index([$cve]), 'amd64'), 'by the index too');
        $this->assertCount(1, SecurityCves::affecting([['arch' => []] + $cve], $kernel, 'resolute', 'ubuntu', null, 'x86_64'), 'an empty list says nothing');
        $this->assertCount(1, SecurityCves::affecting([array_diff_key($cve, ['arch' => 1])], $kernel, 'resolute', 'ubuntu', null, 'x86_64'), 'a CVE of every architecture');
    }

    public function test_a_kernel_that_is_installed_but_not_running_is_not_judged(): void
    {
        $item = fn (string $name) => ['Name' => $name, 'Version' => '7.0.0-22.22', 'Source' => 'dpkg'];
        $running = '7.0.0-38-generic';
        foreach (['linux-image-7.0.0-22-generic', 'linux-headers-7.0.0-22', 'linux-tools-7.0.0-22-generic', 'linux-modules-7.0.0-22-generic'] as $name) {
            $this->assertTrue(SecurityCves::isOtherKernel($item($name), $running), $name);
        }
        foreach (['linux-image-7.0.0-38-generic', 'linux-headers-7.0.0-38', 'linux-libc-dev', 'linux-tools-common', 'bpftool', 'openssl'] as $name) {
            $this->assertFalse(SecurityCves::isOtherKernel($item($name), $running), $name);
        }
        $this->assertFalse(SecurityCves::isOtherKernel($item('linux-image-7.0.0-22-generic'), null), 'the running kernel is not known');
    }

    public function test_the_signed_kernel_is_judged_by_the_tracker_of_the_unsigned_one(): void
    {
        $this->assertSame('linux', SecurityCves::trackerSource('linux-signed'));
        $this->assertSame('linux', SecurityCves::trackerSource('linux-signed-amd64'));
        $this->assertSame('linux-aws', SecurityCves::trackerSource('linux-signed-aws'));
        $this->assertSame('linux-aws', SecurityCves::trackerSource('Linux-AWS'));
        $this->assertSame('openssl', SecurityCves::trackerSource('openssl'));

        $cve = ['id' => 'CVE-1', 'severity' => 'high', 'ranges' => [], 'ubuntu' => ['linux' => ['jammy' => ['released', '5.15.0-130.140']]]];
        $kernel = ['Name' => 'linux-image-5.15.0-120-generic', 'Version' => '5.15.0-120.130', 'SourcePackage' => 'linux-signed', 'Source' => 'dpkg', 'Origin' => 'Ubuntu'];
        $this->assertCount(1, SecurityCves::affecting([$cve], $kernel, 'jammy', 'ubuntu'));
        $this->assertSame([], SecurityCves::affecting([$cve], ['Version' => '5.15.0-130.140'] + $kernel, 'jammy', 'ubuntu'));
    }

    public function test_a_package_that_is_its_own_source_is_not_judged_as_the_program_it_is_named_after(): void
    {
        $cves = [$this->cve('CVE-2026-40354', [[null, '1.20.4', null]], ['xdg-desktop-portal' => ['noble' => ['released', '1.18.4-1ubuntu2.24.04.2']]], 'low')];
        $gtk = ['Name' => 'xdg-desktop-portal-gtk', 'Version' => '1.15.3-2ubuntu1', 'Source' => 'dpkg', 'Origin' => 'Ubuntu'];

        $this->assertSame([], SecurityCves::affecting($cves, $gtk, 'noble', 'ubuntu', sourcesKnown: true));
        // An agent before 1.24.0 never sends SourcePackage, so the name is all there is.
        $this->assertSame(['CVE-2026-40354'], $this->ids(SecurityCves::affecting($cves, $gtk, 'noble', 'ubuntu')));
        // A binary package of the source says so and is judged by it.
        $binary = ['Name' => 'xdg-desktop-portal-dev', 'SourcePackage' => 'xdg-desktop-portal'] + $gtk;
        $this->assertSame(['CVE-2026-40354'], $this->ids(SecurityCves::affecting($cves, $binary, 'noble', 'ubuntu', sourcesKnown: true)));
    }

    public function test_a_key_may_name_several_source_packages(): void
    {
        $cve = ['id' => 'CVE-1', 'severity' => 'high', 'ranges' => [], 'ubuntu' => ['linux,linux-aws,linux-azure' => ['jammy' => ['needed', '']]]];
        $kernel = fn (string $source) => ['Name' => 'linux-image-x', 'Version' => '5.15.0-1.1', 'SourcePackage' => $source, 'Source' => 'dpkg', 'Origin' => 'Ubuntu'];

        foreach (['linux', 'linux-aws', 'linux-signed-azure'] as $source) {
            $this->assertCount(1, SecurityCves::affecting([$cve], $kernel($source), 'jammy', 'ubuntu'), $source);
            $this->assertCount(1, SecurityCves::affecting([$cve], $kernel($source), 'jammy', 'ubuntu', SecurityCves::index([$cve])), $source.' by the index');
        }
        $this->assertSame([], SecurityCves::affecting([$cve], $kernel('linux-gcp'), 'jammy', 'ubuntu'));
    }

    public function test_the_index_gives_a_package_only_the_cves_of_its_source_and_the_ones_with_ranges(): void
    {
        $cves = [
            ['id' => 'CVE-A', 'severity' => 'high', 'ranges' => [], 'ubuntu' => ['foo' => ['noble' => ['needed', '']]]],
            ['id' => 'CVE-B', 'severity' => 'high', 'ranges' => [], 'ubuntu' => ['bar' => ['noble' => ['needed', '']]], 'debian' => ['foo' => ['bookworm' => ['needed', '']]]],
            ['id' => 'CVE-C', 'severity' => 'low', 'ranges' => [[null, '9.0', null]]],
        ];
        $index = SecurityCves::index($cves);
        $foo = ['Name' => 'libfoo1', 'SourcePackage' => 'foo', 'Version' => '1.0-1', 'Source' => 'dpkg', 'Origin' => 'Ubuntu'];

        $ids = function (array $found) {
            $keys = array_keys($found);
            sort($keys);

            return $keys;
        };
        $this->assertSame(['CVE-A', 'CVE-C'], $ids(SecurityCves::affecting($cves, $foo, 'noble', 'ubuntu', $index)), 'CVE-B is about bar on Ubuntu');
        $this->assertSame($ids(SecurityCves::affecting($cves, $foo, 'noble', 'ubuntu')), $ids(SecurityCves::affecting($cves, $foo, 'noble', 'ubuntu', $index)), 'the index changes nothing but the cost');
        $this->assertSame(['CVE-B', 'CVE-C'], $ids(SecurityCves::affecting($cves, ['Origin' => 'Debian'] + $foo, 'bookworm', 'debian', $index)));
    }

    public function test_status_and_severity_of_a_finding_are_the_most_urgent_of_its_cves(): void
    {
        $affecting = [
            'A' => ['id' => 'A', 'severity' => 'low', 'status' => 'update_available', 'fixed' => null],
            'B' => ['id' => 'B', 'severity' => 'critical', 'status' => 'no_fix', 'fixed' => null],
        ];
        $this->assertSame('no_fix', SecurityCves::status($affecting));
        $this->assertSame('critical', SecurityCves::severity($affecting), 'a critical CVE nobody can fix yet is still critical');
        $affecting['C'] = ['id' => 'C', 'severity' => 'high', 'status' => 'update_available', 'fixed' => '2'];
        $this->assertSame('critical', SecurityCves::severity($affecting), 'the most severe CVE counts, fixable or not');
        unset($affecting['B']);
        $this->assertSame('high', SecurityCves::severity($affecting), 'the most severe of the rest');
        $this->assertNull(SecurityCves::status([]));
    }

    public function test_the_severity_of_a_cve_is_its_cvss_band_or_what_the_feed_says_whichever_is_worse(): void
    {
        // Debian says medium to what the NVD scores 9.8.
        $this->assertSame('critical', SecurityCves::effectiveSeverity(['id' => 'A', 'severity' => 'medium', 'cvss' => 9.8]));
        $this->assertSame('high', SecurityCves::effectiveSeverity(['id' => 'A', 'severity' => 'high', 'cvss' => 5.0]), 'a score never lowers the severity');
        $this->assertSame('high', SecurityCves::effectiveSeverity(['id' => 'A', 'severity' => 'medium', 'cvss' => 7.0]));
        $this->assertSame('medium', SecurityCves::effectiveSeverity(['id' => 'A', 'severity' => 'low', 'cvss' => 4.0]));
        $this->assertSame('medium', SecurityCves::effectiveSeverity(['id' => 'A']), 'no word: medium');
        $this->assertSame('medium', SecurityCves::effectiveSeverity(['id' => 'A', 'severity' => 'nonsense', 'cvss' => 'x']));
        $this->assertSame('medium', SecurityCves::effectiveSeverity(['id' => 'A', 'severity' => 'medium', 'cvss' => 42]), 'a score out of 0..10 is ignored');
        // Exploited in the wild: at least high, whatever the score.
        $this->assertSame('high', SecurityCves::effectiveSeverity(['id' => 'A', 'severity' => 'low', 'cvss' => 3.1, 'kev' => true]));
        $this->assertSame('critical', SecurityCves::effectiveSeverity(['id' => 'A', 'severity' => 'critical', 'kev' => true]));
    }

    public function test_affecting_carries_the_score_and_the_exploited_flag(): void
    {
        $cves = [
            $this->cve('CVE-2026-1', [[null, '2.0', null]], [], 'medium') + ['cvss' => 9.1, 'kev' => true],
            $this->cve('CVE-2026-2', [[null, '2.0', null]], [], 'low'),
        ];
        $affecting = SecurityCves::affecting($cves, ['Name' => 'nginx', 'Version' => '1.25.3', 'Source' => 'docker'], null);

        $this->assertSame(['critical', 9.1, true], [$affecting['CVE-2026-1']['severity'], $affecting['CVE-2026-1']['cvss'], $affecting['CVE-2026-1']['kev']]);
        $this->assertSame(['low', null, false], [$affecting['CVE-2026-2']['severity'], $affecting['CVE-2026-2']['cvss'], $affecting['CVE-2026-2']['kev']]);
        $this->assertSame(9.1, SecurityCves::maxCvss($affecting));
        $this->assertSame(['CVE-2026-1'], SecurityCves::exploited($affecting));
        $this->assertNull(SecurityCves::maxCvss([]));
    }

    public function test_the_tag_of_an_image_that_names_a_series_is_not_its_first_release(): void
    {
        $cves = [
            // Fixed by a patch release of the 8.0 series: mysql:8.0 is moved to it by the registry.
            $this->cve('CVE-2026-1', [['8.0.0', '8.0.40', null]]),
            // Not fixed in 8.0 at all: the next series has the fix.
            $this->cve('CVE-2026-2', [['8.0.0', '8.1', null]]),
            // The whole of 8.4 is affected up to 8.4.2: a tag of 8.4 is its newest patch, which is past it.
            $this->cve('CVE-2026-3', [['8.4.0', '8.4.3', null]]),
        ];
        $image = fn (string $version) => ['Name' => 'mysql', 'Version' => $version, 'Source' => 'docker'];

        $this->assertSame(['CVE-2026-2'], $this->ids(SecurityCves::affecting($cves, $image('8.0'), null)), 'mysql:8.0 is not 8.0.0');
        $this->assertSame([], $this->ids(SecurityCves::affecting($cves, $image('8.4'), null)));
        $this->assertSame([], $this->ids(SecurityCves::affecting($cves, $image('8'), null)), 'a tag of the major version only: the newest 8.x fixes all of them');
        $this->assertSame(['CVE-2026-1', 'CVE-2026-2'], $this->ids(SecurityCves::affecting($cves, $image('8.0.5'), null)), 'a pinned tag is the version');
        // Software that is not an image: 8.0 is 8.0.0 (the order of VersionService).
        $this->assertSame(['CVE-2026-1', 'CVE-2026-2'], $this->ids(SecurityCves::affecting($cves, ['Source' => 'registry'] + $image('8.0'), null)));
    }

    public function test_the_kernel_without_a_fix_is_not_advised_to_be_uninstalled(): void
    {
        $image = ['Name' => 'linux-image-7.0.0-38-generic', 'Version' => '7.0.0-38.38', 'Source' => 'dpkg', 'SourcePackage' => 'linux-signed'];
        $affecting = ['CVE-1' => ['id' => 'CVE-1', 'severity' => 'critical', 'status' => 'no_fix', 'fixed' => null]];
        $text = SecurityCves::remediation([$image], $affecting);

        $this->assertStringNotContainsString('uninstall', $text);
        $this->assertStringContainsString('running kernel', $text);
        $this->assertStringContainsString('reboot', $text);
    }

    public function test_the_headers_and_tools_of_the_kernel_are_not_the_kernel(): void
    {
        $item = fn (string $name, string $source = 'linux') => ['Name' => $name, 'Version' => '7.0.0-38.38', 'Source' => 'dpkg', 'SourcePackage' => $source];
        foreach (['linux-headers-7.0.0-38-generic', 'linux-headers-7.0.0-38', 'linux-tools-7.0.0-38', 'linux-tools-common', 'linux-libc-dev', 'bpftool', 'linux-perf'] as $name) {
            $this->assertTrue(SecurityCves::isKernelDevelopment($item($name)), $name);
            $this->assertFalse(SecurityCves::isKernelImage($item($name)), $name);
        }
        foreach (['linux-image-7.0.0-38-generic', 'linux-modules-7.0.0-38-generic', 'linux-modules-extra-5.15.0-198-generic'] as $name) {
            $this->assertTrue(SecurityCves::isKernelImage($item($name, 'linux-signed')), $name);
            $this->assertFalse(SecurityCves::isKernelDevelopment($item($name, 'linux-signed')), $name);
        }
        foreach (['linux-aws-headers-5.15.0-1052', 'linux-azure-tools-6.5.0-1018', 'linux-hwe-6.8-headers-6.8.0-45', 'linux-gcp-cloud-tools-6.5.0-1020'] as $name) {
            $this->assertTrue(SecurityCves::isKernelDevelopment($item($name)), $name);
        }
        $this->assertTrue(SecurityCves::isOtherKernel($item('linux-aws-headers-5.15.0-1040'), '5.15.0-1052-aws'));
        $this->assertFalse(SecurityCves::isOtherKernel($item('linux-aws-headers-5.15.0-1052'), '5.15.0-1052-aws'));
        $this->assertFalse(SecurityCves::isKernelDevelopment($item('bpftool', 'something-else')), 'by the source package it is built from');
        $this->assertFalse(SecurityCves::isKernelDevelopment($item('openssl', 'openssl')));
    }

    public function test_release_of_a_device(): void
    {
        $this->assertSame('resolute', SecurityCves::release(['Id' => 'ubuntu', 'Version' => '26.04']));
        $this->assertSame('noble', SecurityCves::release(['Codename' => 'Noble', 'Version' => '99']));
        $this->assertNull(SecurityCves::release(null));
    }

    public function test_a_security_build_of_ubuntu_without_a_word_of_the_tracker_is_not_shown_as_no_fix(): void
    {
        // vim 2:8.2.3995-1ubuntu2.36 on jammy: the NVD says "fixed in 8.2.4009", but Ubuntu backports and the feed has no Ubuntu line for this CVE.
        $cve = ['id' => 'CVE-2022-0128', 'severity' => 'high', 'ranges' => [[null, '8.2.4009', null]], 'debian' => ['vim' => ['bookworm' => ['released', '2:8.2.4659-1']]]];
        $vim = ['Name' => 'vim', 'Version' => '2:8.2.3995-1ubuntu2.36', 'Source' => 'dpkg', 'Origin' => 'Ubuntu', 'SourcePackage' => 'vim'];

        $this->assertSame('not_triaged', SecurityCves::affecting([$cve], $vim, 'jammy', 'ubuntu')['CVE-2022-0128']['status']);
        // An update the device offers is still "update available".
        $this->assertSame('update_available', SecurityCves::affecting([$cve], ['Candidate' => '2:9.1.0016-1ubuntu7.1'] + $vim, 'jammy', 'ubuntu')['CVE-2022-0128']['status']);
        // A newer build of the same upstream version is where the distribution puts a backport: the update is the advice, not "nothing to do".
        $this->assertSame('update_available', SecurityCves::affecting([$cve], ['Candidate' => '2:8.2.3995-1ubuntu2.37'] + $vim, 'jammy', 'ubuntu')['CVE-2022-0128']['status']);
        $this->assertSame('not_triaged', SecurityCves::affecting([$cve], ['Candidate' => '2:8.2.3995-1ubuntu2.36'] + $vim, 'jammy', 'ubuntu')['CVE-2022-0128']['status'], 'the same build is no update');
        // A build without a security revision stays judged by the ranges.
        $this->assertSame('no_fix', SecurityCves::affecting([$cve], ['Version' => '2:8.2.3995-1'] + $vim, 'jammy', 'ubuntu')['CVE-2022-0128']['status']);
    }

    public function test_windows_software_is_update_available_only_when_the_device_offers_the_update(): void
    {
        // Docker Desktop 4.102.0 (registry): the NVD fixes it in 4.103.0, but winget lists no update for it - it was "update available" with no update to install.
        $cve = $this->cve('CVE-2026-9', [[null, '4.103.0', null]]);
        $docker = ['Name' => 'Docker Desktop', 'Version' => '4.102.0', 'Source' => 'registry'];

        $none = SecurityCves::affecting([$cve], $docker, null);
        $this->assertSame('no_source', $none['CVE-2026-9']['status']);
        $this->assertSame('4.103.0', $none['CVE-2026-9']['fixed']);
        $this->assertStringContainsString('No update of this software is offered', SecurityCves::remediation([$docker], $none));
        $this->assertSame('update_available', SecurityCves::affecting([$cve], ['Candidate' => '4.104.0'] + $docker, null)['CVE-2026-9']['status']);
        $this->assertSame('no_source', SecurityCves::affecting([$cve], ['Candidate' => '4.102.5'] + $docker, null)['CVE-2026-9']['status'], 'an offer that is still vulnerable fixes nothing');
        $this->assertSame('no_source', SecurityCves::affecting([$cve], ['Source' => 'registry (user)', 'Candidate' => '4.102.0'] + $docker, null)['CVE-2026-9']['status'], 'the same version is no update');
        // Only the end that is included is known: there is no fixed version at all.
        $this->assertSame('no_fix', SecurityCves::affecting([$this->cve('CVE-2026-8', [[null, null, '4.102.0']])], $docker, null)['CVE-2026-8']['status']);
        // The other sources keep their meaning (a portable program is replaced by a fixed one).
        $this->assertSame('update_available', SecurityCves::affecting([$cve], ['Source' => 'portable'] + $docker, null)['CVE-2026-9']['status']);
    }

    public function test_winget_offers_are_the_candidates_of_the_programs_of_windows(): void
    {
        $offered = SecurityRules::offeredPackages([
            ['Id' => 'Rem0o.FanControl', 'Version' => '288', 'Avaliable' => '289', 'Source' => 'winget'],
            ['Id' => 'Docker.DockerDesktop', 'Version' => '4.102.0', 'Avaliable' => '4.103.0', 'Source' => 'winget'],
            ['Id' => 'Broken', 'Version' => '1'],
        ]);
        $this->assertSame(['rem0o.fancontrol' => '289', 'fancontrol' => '289', 'docker.dockerdesktop' => '4.103.0', 'dockerdesktop' => '4.103.0'], $offered);

        $items = SecurityRules::withOfferedPackages([
            ['Name' => 'FanControl', 'Version' => '288', 'Source' => 'registry'],
            ['Name' => 'Docker Desktop', 'Version' => '4.102.0', 'Source' => 'registry'],
            ['Name' => 'fancontrol', 'Version' => '288', 'Source' => 'dpkg'],
        ], $offered);
        $this->assertSame('289', $items[0]['Candidate']);
        $this->assertArrayNotHasKey('Candidate', $items[1], 'no row of winget for it');
        $this->assertArrayNotHasKey('Candidate', $items[2], 'a package of dpkg is judged by apt');
    }

    public function test_python_of_windows_is_judged_by_the_version_of_the_project(): void
    {
        $items = SecurityRules::withProjectVersion([
            ['Name' => 'Python 3.11.9 (64-bit)', 'Version' => '3.11.9150.0', 'Source' => 'registry (user)'],
            ['Name' => 'Python 3.12.10 (64-bit)', 'Version' => '3.12.10150.0', 'Source' => 'registry'],
            ['Name' => 'Python Launcher', 'Version' => '3.15.3150.0', 'Source' => 'registry'],
            ['Name' => 'python3.12', 'Version' => '3.12.3-1ubuntu0.18', 'Source' => 'dpkg'],
        ]);
        $this->assertSame(['3.11.9', '3.12.10', '3.15.3150.0', '3.12.3-1ubuntu0.18'], array_column($items, 'Version'));
        // 3.11.9 is below the fix in 3.11.10 (as 3.11.9150 was not).
        $cve = $this->cve('CVE-2026-7', [[null, '3.11.10', null]]);
        $this->assertSame(['CVE-2026-7'], $this->ids(SecurityCves::affecting([$cve], $items[0], null)));
        $this->assertSame([], $this->ids(SecurityCves::affecting([$cve], ['Version' => '3.11.9150.0'] + $items[0], null)), 'the raw version hid the CVE');
    }

    public function test_the_package_that_only_installs_a_snap_has_no_cves(): void
    {
        $cve = $this->cve('CVE-2026-20', [[null, '150.0', null]]);
        $firefox = ['Name' => 'firefox', 'Version' => '1:1snap1-0ubuntu7', 'Source' => 'dpkg', 'Origin' => 'Ubuntu'];

        $this->assertSame([], SecurityCves::affecting([$cve], $firefox, 'resolute', 'ubuntu'));
        // A real package of the same name is judged as before.
        $this->assertSame(['CVE-2026-20'], $this->ids(SecurityCves::affecting([$cve], ['Version' => '140.0+build1-0ubuntu1'] + $firefox, 'resolute', 'ubuntu')));
    }

    public function test_a_version_that_is_not_a_number_is_not_below_a_fix(): void
    {
        $cve = $this->cve('CVE-2026-21', [[null, '8.0', null]]);
        $snap = ['Name' => 'chromium-ffmpeg', 'Version' => 'Oct02-Aug25-127365-May18-etc', 'Source' => 'snap'];

        $this->assertSame([], SecurityCves::affecting([$cve], $snap, null));
        $this->assertSame(['CVE-2026-21'], $this->ids(SecurityCves::affecting([$cve], ['Version' => 'v7.1'] + $snap, null)));
        $this->assertSame(['CVE-2026-21'], $this->ids(SecurityCves::affecting([$cve], ['Version' => 'n7.1'] + $snap, null)));
    }

    public function test_an_image_whose_tag_has_no_fix_is_not_update_available(): void
    {
        $image = ['Name' => 'mariadb', 'Version' => '11.1', 'Source' => 'docker'];
        // The fixed version is known (end excluding), or only the last vulnerable one (end including).
        foreach ([['11.0.0', '11.4.10', null], ['11.0.0', null, '11.4.9']] as $i => $range) {
            $affecting = SecurityCves::affecting([$this->cve('CVE-2026-22', [$range])], $image, null);

            $this->assertSame(['no_source', 'no_fix'][$i], $affecting['CVE-2026-22']['status']);
            $text = SecurityCves::remediation([$image], $affecting);
            $this->assertStringContainsString('newer tag', $text);
            $this->assertStringContainsString('mariadb:11.1', $text);
            $this->assertStringNotContainsString('uninstall', $text);
        }
    }

    public function test_python_of_the_microsoft_store_is_judged_by_the_version_of_the_project(): void
    {
        $items = SecurityRules::withProjectVersion([
            ['Name' => 'PythonSoftwareFoundation.Python.3.12', 'Version' => '3.12.2800.0', 'Source' => 'appx'],
            ['Name' => 'PythonSoftwareFoundation.Python.3.11', 'Version' => '3.11.2544.0', 'Source' => 'appx'],
        ]);

        $this->assertSame(['3.12.10', '3.11.9'], array_column($items, 'Version'));
        $cve = $this->cve('CVE-2026-23', [[null, '3.12.11', null]]);
        $this->assertSame(['CVE-2026-23'], $this->ids(SecurityCves::affecting([$cve], $items[0], null)));
    }

    public function test_a_debian_release_the_tracker_dropped_is_judged_by_the_versions_of_the_project(): void
    {
        // bullseye has had no line in the Debian tracker since its LTS ended: that is not "bullseye does not have the package".
        $cve = $this->cve('CVE-2025-9230', [['1.1.1', '3.5.4', null]]) + ['debian' => ['openssl' => ['bookworm' => ['released', '3.0.17-1~deb12u3']]]];
        $openssl = ['Name' => 'openssl', 'Version' => '1.1.1w-0+deb11u8', 'Source' => 'dpkg', 'SourcePackage' => '', 'Origin' => 'Debian'];

        $affecting = SecurityCves::affecting([$cve], $openssl, 'bullseye', 'osmc');
        $this->assertSame('not_triaged', $affecting['CVE-2025-9230']['status']);
        $this->assertSame('not assessed: the Debian release is no longer supported', SecurityCves::statusLabel('not_triaged', 'osmc', 'bullseye'));
        $this->assertStringContainsString('upgrade the system', SecurityCves::remediation([$openssl], $affecting, false, 'osmc', 'bullseye'));

        $offered = ['Candidate' => '1.1.1w-0+deb11u9'] + $openssl;
        $this->assertSame('update_available', SecurityCves::affecting([$cve], $offered, 'bullseye', 'debian')['CVE-2025-9230']['status']);
        // A release the tracker still follows: no line means the release does not have the package.
        $this->assertSame([], SecurityCves::affecting([$cve], $openssl, 'trixie', 'debian'));
    }

    public function test_a_debian_device_is_not_told_what_ubuntu_has_assessed(): void
    {
        $this->assertSame('not yet assessed by Debian', SecurityCves::statusLabel('not_triaged', 'debian', 'bookworm'));
        $this->assertSame('not yet assessed by Ubuntu', SecurityCves::statusLabel('not_triaged', 'ubuntu', 'noble'));
        $this->assertSame('no fix available yet', SecurityCves::statusLabel('no_fix', 'debian', 'bullseye'));
        $text = SecurityCves::remediation([['Name' => 'bash', 'Source' => 'dpkg', 'Origin' => 'Debian']], ['CVE-2026-1' => ['status' => 'not_triaged', 'fixed' => null]], false, 'debian', 'bookworm');
        $this->assertStringStartsWith('Debian has not assessed', $text);
    }

    public function test_a_cve_of_the_windows_build_is_no_hole_of_a_linux_package(): void
    {
        // CVE-2026-17545: "On Windows, PHP ... do not reject reserved device names"; php8.5-* of Ubuntu was a high finding.
        $cve = $this->cve('CVE-2026-17545', [['8.5.0', '8.5.11', null]], ['php8.5' => ['resolute' => ['ignored', '']]]) + ['os' => ['windows']];
        $ubuntu = ['Name' => 'php8.5-curl', 'Version' => '8.5.4-0ubuntu1.9', 'Source' => 'dpkg', 'Origin' => 'Ubuntu', 'SourcePackage' => 'php8.5'];
        $vendor = ['Origin' => 'dpkg/status'] + $ubuntu;
        $image = ['Name' => 'php', 'Version' => '8.5.4', 'Source' => 'docker'];
        $windows = ['Name' => 'PHP', 'Version' => '8.5.4', 'Source' => 'registry'];

        $this->assertSame([], SecurityCves::affecting([$cve], $ubuntu, 'resolute', 'ubuntu'));
        $this->assertSame([], SecurityCves::affecting([$cve], $vendor, 'resolute', 'ubuntu'));
        $this->assertSame([], SecurityCves::affecting([$cve], $image, null, 'ubuntu'));
        $this->assertSame(['CVE-2026-17545'], $this->ids(SecurityCves::affecting([$cve], $windows, null, 'windows')));
        // Without the mark the CVE is judged as before.
        unset($cve['os']);
        $this->assertSame(['CVE-2026-17545'], $this->ids(SecurityCves::affecting([$cve], $ubuntu, 'resolute', 'ubuntu')));
    }
}
