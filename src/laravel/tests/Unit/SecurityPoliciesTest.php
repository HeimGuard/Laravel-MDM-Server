<?php

namespace Tests\Unit;

use App\Support\SecurityRules;
use App\Support\SecurityScanner;
use PHPUnit\Framework\TestCase;

/** A3 (grouping), B1, B2, C1 - C4: the bundled policies and the grouping of findings, on items as agents send them. */
class SecurityPoliciesTest extends TestCase
{
    private function rule(string $key): array
    {
        foreach (json_decode(file_get_contents(__DIR__.'/../../resources/security/rules.json'), true) as $rule) {
            if ($rule['key'] === $key) {
                return $rule;
            }
        }
        $this->fail("no rule $key");
    }

    private function cveRule(array $cves, string $pattern): array
    {
        $select = ['field' => 'Name', 'op' => 'matches', 'value' => $pattern];

        return [
            'key' => 'org.cve-test', 'name' => 'test', 'severity' => 'medium', 'platform' => 'any', 'source' => 'software',
            'when' => $select, 'select' => $select, 'cves' => $cves,
            'message' => '{Packages}: {CveCount} CVEs ({Status}): {Cves}', 'remediation' => 'Update.',
        ];
    }

    private function cves(int $count, array $ubuntu, array $ranges = [[null, '99.0', null]]): array
    {
        return array_map(fn ($i) => ['id' => 'CVE-2026-'.(1000 + $i), 'severity' => 'medium', 'ranges' => $ranges, 'ubuntu' => $ubuntu], range(1, $count));
    }

    private function deb(string $name, string $version, ?string $source = null, array $more = []): array
    {
        return ['Name' => $name, 'Version' => $version, 'Source' => 'dpkg', 'Origin' => 'Ubuntu', 'SourcePackage' => $source] + $more;
    }

    public function test_the_seven_imagemagick_packages_are_one_finding_with_no_fix_available_yet(): void
    {
        $rule = $this->cveRule($this->cves(13, ['imagemagick' => ['resolute' => ['needed', '']]]), '^(lib)?(imagemagick|magick)');
        $names = ['imagemagick', 'imagemagick-7-common', 'imagemagick-7.q16', 'libmagickcore-7.q16-10', 'libmagickwand-7.q16-10', 'libmagick++-7.q16-5', 'imagemagick-7.q16hdri'];
        $items = array_map(fn ($name) => $this->deb($name, '8:7.1.2.18+dfsg1-1', $name === 'imagemagick' ? null : 'imagemagick'), $names);

        $found = SecurityScanner::matches($rule, $items, ['release' => 'resolute']);

        $this->assertCount(1, $found);
        $finding = array_values($found)[0];
        $this->assertSame(13, $finding['item']['CveCount']);
        $this->assertSame('no fix available yet', $finding['item']['Status']);
        $this->assertStringContainsString('imagemagick-7-common', $finding['item']['Packages']);
        $this->assertStringContainsString('no fix available yet', $finding['message']);
        $this->assertCount(6, $finding['legacy'], 'the per-package findings it replaces (all but the one with the same fingerprint)');
    }

    public function test_libsoup_glib_and_expat_are_one_finding_each(): void
    {
        $cases = [
            'libsoup3' => ['^libsoup', ['libsoup-3.0-0', 'libsoup-3.0-common']],
            'glib2.0' => ['glib', ['libglib2.0-bin', 'libglib2.0-0t64', 'libglib2.0-data']],
            'expat' => ['expat', ['libexpat1', 'libexpat1-dev']],
        ];
        foreach ($cases as $source => [$pattern, $names]) {
            $rule = $this->cveRule($this->cves(2, [$source => ['resolute' => ['needed', '']]]), $pattern);
            $items = array_map(fn ($name) => $this->deb($name, '2.0-1', $source), $names);

            $this->assertCount(1, SecurityScanner::matches($rule, $items, ['release' => 'resolute']), $source);
        }
    }

    public function test_a_group_without_a_cve_left_is_no_finding(): void
    {
        $rule = $this->cveRule($this->cves(2, ['foo' => ['resolute' => ['released', '1.0-2']]]), '^foo');
        $items = [$this->deb('foo', '1.0-2', null), $this->deb('foo-data', '1.0-3', 'foo')];

        $this->assertSame([], SecurityScanner::matches($rule, $items, ['release' => 'resolute']));
    }

    public function test_the_signed_kernel_image_and_its_modules_are_one_finding(): void
    {
        $cve = ['id' => 'CVE-2026-1', 'severity' => 'critical', 'ranges' => [], 'ubuntu' => ['linux' => ['jammy' => ['needed', '']]]];
        $rule = $this->cveRule([$cve], '^linux-');
        $rule['cves'] = [$cve];
        $items = [
            $this->deb('linux-image-5.15.0-198-generic', '5.15.0-198.208', 'linux-signed'),
            $this->deb('linux-headers-5.15.0-198', '5.15.0-198.208', 'linux'),
            $this->deb('linux-modules-5.15.0-198-generic', '5.15.0-198.208', 'linux'),
        ];

        $found = SecurityScanner::matches($rule, $items, ['release' => 'jammy', 'os' => 'ubuntu']);

        $this->assertCount(1, $found);
        $this->assertStringContainsString('linux-image-5.15.0-198-generic', array_values($found)[0]['item']['Packages']);
        $this->assertStringContainsString('linux-modules-5.15.0-198-generic', array_values($found)[0]['item']['Packages']);
        $this->assertStringNotContainsString('linux-headers', array_values($found)[0]['item']['Packages'], 'headers are not loaded');
    }

    public function test_an_update_that_fixes_some_cves_is_advice_even_when_others_have_no_fix_yet(): void
    {
        // vim: one CVE is released in 2:9.1.0016-1ubuntu7.21 (the device offers it), the other is still needed. The finding is "update
        // available" (it said "no fix available yet" and offered a script of the AI beside the Update button); UpdateCves / UpdatePackages
        // say what the update fixes and the advice still names the CVEs without a fix.
        $cves = [
            ['id' => 'CVE-2026-1', 'severity' => 'high', 'ranges' => [], 'ubuntu' => ['vim' => ['noble' => ['released', '2:9.1.0016-1ubuntu7.21']]]],
            ['id' => 'CVE-2026-2', 'severity' => 'high', 'ranges' => [], 'ubuntu' => ['vim' => ['noble' => ['needed', '']]]],
        ];
        $items = [
            $this->deb('vim', '2:9.1.0016-1ubuntu7.20', null, ['Candidate' => '2:9.1.0016-1ubuntu7.21']),
            $this->deb('vim-common', '2:9.1.0016-1ubuntu7.20', 'vim', ['Candidate' => '2:9.1.0016-1ubuntu7.21']),
            $this->deb('xxd', '2:9.1.0016-1ubuntu7.20', 'vim'),
        ];

        $found = array_values(SecurityScanner::matches($this->cveRule($cves, '^(vim|xxd)'), $items, ['release' => 'noble', 'os' => 'ubuntu']));

        $this->assertCount(1, $found);
        $item = $found[0]['item'];
        $this->assertSame('update available', $item['Status']);
        $this->assertSame('CVE-2026-1', $item['UpdateCves']);
        $this->assertSame('vim, vim-common, xxd', $item['UpdatePackages'], 'the tracker has the fix for every binary package of vim');
        $this->assertStringContainsString('sudo apt update', $item['Remediation']);
        // The rest of the advice is about the other CVEs, not about all of them.
        $this->assertStringContainsString('For the CVEs without a fix: the distribution or vendor has not released a fix yet', $item['Remediation']);
    }

    public function test_a_fix_the_device_is_not_offered_does_not_hide_the_cves_without_a_fix(): void
    {
        // Released by Ubuntu, but the device offers no such version (the package lists are old, the package is held).
        $cves = [
            ['id' => 'CVE-2026-1', 'severity' => 'high', 'ranges' => [], 'ubuntu' => ['vim' => ['noble' => ['released', '2:9.1.0016-1ubuntu7.21']]]],
            ['id' => 'CVE-2026-2', 'severity' => 'high', 'ranges' => [], 'ubuntu' => ['vim' => ['noble' => ['needed', '']]]],
        ];
        $found = array_values(SecurityScanner::matches($this->cveRule($cves, '^vim'), [$this->deb('vim', '2:9.1.0016-1ubuntu7.20')], ['release' => 'noble', 'os' => 'ubuntu']));

        $this->assertSame('no fix available yet', $found[0]['item']['Status']);
    }

    public function test_an_update_listed_by_the_device_makes_the_finding_update_available(): void
    {
        // The inventory has no candidate, the list of updates of the device (os_update / package_update) has the newer build.
        $cves = [
            ['id' => 'CVE-2026-1', 'severity' => 'high', 'ranges' => [], 'ubuntu' => ['vim' => ['jammy' => ['released', '2:8.2.3995-1ubuntu2.38']]]],
            ['id' => 'CVE-2026-2', 'severity' => 'high', 'ranges' => [], 'ubuntu' => ['vim' => ['jammy' => ['needed', '']]]],
        ];
        $items = [$this->deb('vim-common', '2:8.2.3995-1ubuntu2.36', 'vim')];
        $context = ['release' => 'jammy', 'os' => 'ubuntu', 'updates' => ['vim-common' => '2:8.2.3995-1ubuntu2.38']];

        $found = array_values(SecurityScanner::matches($this->cveRule($cves, '^vim'), $items, $context));

        $this->assertSame('update available', $found[0]['item']['Status']);
    }

    public function test_a_finding_without_an_update_has_no_update_fields(): void
    {
        $cves = $this->cves(1, ['vim' => ['noble' => ['needed', '']]]);
        $found = array_values(SecurityScanner::matches($this->cveRule($cves, '^vim'), [$this->deb('vim', '2:9.1.0016-1ubuntu7.20')], ['release' => 'noble', 'os' => 'ubuntu']));

        $this->assertArrayNotHasKey('UpdateCves', $found[0]['item']);
        $this->assertStringNotContainsString('sudo apt update', $found[0]['item']['Remediation']);
    }

    public function test_the_fingerprint_of_one_package_is_the_one_it_always_had(): void
    {
        $rule = $this->cveRule($this->cves(1, ['foo' => ['resolute' => ['needed', '']]]), '^foo');
        $item = $this->deb('foo', '1.0-1');

        $found = SecurityScanner::matches($rule, [$item], ['release' => 'resolute']);

        $this->assertSame(SecurityRules::fingerprint($rule, $item), array_key_first($found));
        $this->assertSame([], array_values($found)[0]['legacy']);
    }

    public function test_cves_ubuntu_has_not_assessed_keep_their_severity(): void
    {
        $cves = $this->cves(2, ['python3.10' => ['jammy' => ['needs-triage', '']]]);
        $cves[0]['severity'] = 'high';
        $rule = $this->cveRule($cves, '^python3');
        $found = SecurityScanner::matches($rule, [$this->deb('python3.10', '3.10.12-1', null)], ['release' => 'jammy']);

        $this->assertSame('high', array_values($found)[0]['severity'], 'a high CVE is not hidden as low');
        $this->assertSame('not yet assessed by Ubuntu', array_values($found)[0]['item']['Status']);

        $cves[1]['ubuntu'] = ['python3.10' => ['jammy' => ['needed', '']]];
        $this->assertSame('high', array_values(SecurityScanner::matches($this->cveRule($cves, '^python3'), [$this->deb('python3.10', '3.10.12-1', null)], ['release' => 'jammy']))[0]['severity'], 'no fix yet: the severity of the CVE');
        $cves[1]['ubuntu'] = ['python3.10' => ['jammy' => ['released', '3.10.12-2']]];
        $this->assertSame('high', array_values(SecurityScanner::matches($this->cveRule($cves, '^python3'), [$this->deb('python3.10', '3.10.12-1', null)], ['release' => 'jammy']))[0]['severity']);
    }

    public function test_the_severity_of_a_cve_finding_is_the_one_of_its_worst_cve(): void
    {
        $cves = $this->cves(2, ['foo' => ['resolute' => ['released', '1.0-2']]]);
        $cves[1]['severity'] = 'critical';
        $found = SecurityScanner::matches($this->cveRule($cves, '^foo'), [$this->deb('foo', '1.0-1')], ['release' => 'resolute']);

        $this->assertSame('critical', array_values($found)[0]['severity']);

        $cves = $this->cves(2, ['foo' => ['resolute' => ['needed', '']]]);
        $cves[1]['severity'] = 'critical';
        $found = SecurityScanner::matches($this->cveRule($cves, '^foo'), [$this->deb('foo', '1.0-1')], ['release' => 'resolute']);

        $this->assertSame('critical', array_values($found)[0]['severity'], 'a CVE without a fix is as severe as it is: the status says there is nothing to do yet');
    }

    public function test_nmap_nmap_common_and_zenmap_are_one_finding_and_netcat_openbsd_none(): void
    {
        $rule = $this->rule('software.hacking-tools');
        $this->assertSame('info', $rule['severity']);
        $dpkg = fn ($name) => ['Name' => $name, 'Version' => '7.98', 'Source' => 'dpkg'];

        $found = SecurityScanner::matches($rule, [$dpkg('nmap'), $dpkg('nmap-common'), $dpkg('zenmap'), $dpkg('netcat-openbsd'), $dpkg('wireshark'), $dpkg('wireshark-common')]);

        $this->assertCount(2, $found);
        $groups = array_map(fn ($finding) => $finding['item']['Group'], array_values($found));
        sort($groups);
        $this->assertSame(['nmap', 'wireshark'], $groups);
        $this->assertSame([], SecurityScanner::matches($rule, [$dpkg('netcat-openbsd')]));
        $this->assertNotEmpty(SecurityScanner::matches($rule, [$dpkg('netcat-traditional')]));
        $this->assertContains('developer', $rule['allow_tags']);
    }

    public function test_a_remote_access_tool_winget_has_a_newer_build_of_is_out_of_date(): void
    {
        // TeamViewer 15.85.3 on a PC, winget offers 15.85.6: it was "running" (medium), as if it were up to date.
        $tool = ['Name' => 'TeamViewer', 'Version' => '15.85.3', 'Source' => 'registry', 'Running' => true, 'RunUser' => 'NT AUTHORITY\\SYSTEM', 'Listening' => true];
        $context = ['packages' => SecurityRules::offeredPackages([['Id' => 'TeamViewer.TeamViewer', 'Version' => '15.85.3', 'Avaliable' => '15.85.6', 'Source' => 'winget']])];

        $this->assertSame([], SecurityScanner::matches($this->rule('software.remote-access-running'), [$tool], $context));
        $found = array_values(SecurityScanner::matches($this->rule('software.remote-access-running-outdated'), [$tool], $context));
        $this->assertCount(1, $found);
        $this->assertStringContainsString('update source: winget', $found[0]['message']);

        // The installed build is the offered one (or newer): nothing to update.
        $current = ['Version' => '15.85.6'] + $tool;
        $this->assertSame([], SecurityScanner::matches($this->rule('software.remote-access-running-outdated'), [$current], $context));
        $this->assertCount(1, SecurityScanner::matches($this->rule('software.remote-access-running'), [$current], $context));
    }

    public function test_remote_access_severity_follows_what_it_does(): void
    {
        $tool = ['Name' => 'teamviewer', 'Version' => '15.59.3', 'Source' => 'dpkg'];
        $keys = fn (array $item) => array_values(array_filter(
            ['software.remote-access', 'software.remote-access-running', 'software.remote-access-running-outdated'],
            fn ($key) => SecurityScanner::matches($this->rule($key), [$item]) !== [],
        ));

        $this->assertSame(['software.remote-access'], $keys($tool), 'installed, not running: low');
        $this->assertSame(['software.remote-access'], $keys($tool + ['Running' => false]));
        $this->assertSame(['software.remote-access-running'], $keys($tool + ['Running' => true, 'RunUser' => 'root', 'Listening' => true, 'UpdateAvailable' => false, 'NoUpdateSource' => false]), 'a service: medium');
        $this->assertSame(['software.remote-access-running-outdated'], $keys($tool + ['Running' => true, 'RunUser' => 'root', 'NoUpdateSource' => true]), 'no source of updates: high');
        $this->assertSame(['software.remote-access-running-outdated'], $keys($tool + ['Running' => true, 'UpdateAvailable' => true]));
        $this->assertSame('low', $this->rule('software.remote-access')['severity']);
        $this->assertSame('medium', $this->rule('software.remote-access-running')['severity']);
        $this->assertSame('high', $this->rule('software.remote-access-running-outdated')['severity']);

        $found = array_values(SecurityScanner::matches($this->rule('software.remote-access-running-outdated'), [$tool + ['Running' => true, 'RunUser' => 'root', 'Listening' => true, 'NoUpdateSource' => true, 'Origin' => 'dpkg/status']]));
        $this->assertStringContainsString('user root', $found[0]['message']);
        $this->assertStringContainsString('15.59.3', $found[0]['message']);
    }

    public function test_a_package_without_a_source_of_updates(): void
    {
        $quiet = ['Name' => 'somevendor-tool', 'Version' => '1.0', 'Source' => 'dpkg', 'NoUpdateSource' => true];
        $service = $quiet + ['Running' => true, 'Listening' => true, 'RunUser' => 'root'];

        $this->assertNotEmpty(SecurityScanner::matches($this->rule('software.no-update-source'), [$quiet]));
        $this->assertSame([], SecurityScanner::matches($this->rule('software.no-update-source'), [$service]));
        $this->assertNotEmpty(SecurityScanner::matches($this->rule('software.no-update-source-service'), [$service]));
        $this->assertSame([], SecurityScanner::matches($this->rule('software.no-update-source-service'), [$quiet]));
        $this->assertSame([], SecurityScanner::matches($this->rule('software.no-update-source'), [['Name' => 'teamviewer'] + $quiet]), 'remote access tools have their own rules');
        // Its installed build left the index because apt offers a newer one (qemu-guest-agent 3.3 -> 3.4, apt reports dpkg/status): there is a repository.
        $offered = ['Origin' => 'dpkg/status', 'Candidate' => '1.1', 'UpdateAvailable' => true];
        $this->assertSame([], SecurityScanner::matches($this->rule('software.no-update-source'), [$quiet + $offered]));
        $this->assertSame([], SecurityScanner::matches($this->rule('software.no-update-source-service'), [$service + $offered]));
        $this->assertNotEmpty(SecurityScanner::matches($this->rule('software.no-update-source'), [$quiet + ['UpdateAvailable' => false]]));
        $this->assertNotEmpty(SecurityScanner::matches($this->rule('software.no-update-source'), [$quiet + ['UpdateAvailable' => null]]), 'an agent that does not send UpdateAvailable');
        $this->assertSame('low', $this->rule('software.no-update-source')['severity']);

        // One finding for all of them: a Docker repository that an upgrade switched off leaves a dozen packages at once.
        $many = array_map(fn ($name) => ['Name' => $name] + $quiet, ['docker-ce', 'docker-ce-cli', 'containerd.io']);
        $found = array_values(SecurityScanner::matches($this->rule('software.no-update-source'), $many));
        $this->assertCount(1, $found);
        $this->assertSame('Packages without a source of updates (3): docker-ce, docker-ce-cli, containerd.io', $found[0]['message']);
        $this->assertSame([], SecurityScanner::matches($this->rule('software.no-update-source'), []));

        // The message shows the first ones, the finding keeps all of them.
        $lots = array_map(fn ($i) => ['Name' => "vendor-pkg-$i"] + $quiet, range(1, 45));
        $found = array_values(SecurityScanner::matches($this->rule('software.no-update-source'), $lots))[0];
        $this->assertStringContainsString('(45)', $found['message']);
        $this->assertStringContainsString('vendor-pkg-30, …', $found['item']['items']);
        $this->assertCount(45, $found['item']['all']);
        $this->assertSame('medium', $this->rule('software.no-update-source-service')['severity']);
    }

    public function test_root_is_not_one_of_the_local_administrators(): void
    {
        $rule = $this->rule('admins.many');
        $admin = fn (string $name) => ['Name' => $name, 'Source' => 'group sudo', 'Enabled' => true];
        $root = ['Name' => 'root', 'Source' => 'uid 0', 'Enabled' => true];

        $this->assertSame([], SecurityScanner::matches($rule, [$root, $admin('jakub'), $admin('vasek')]), 'two people and root are fine');
        $found = array_values(SecurityScanner::matches($rule, [$root, $admin('jakub'), $admin('vasek'), $admin('karel')]));
        $this->assertCount(1, $found);
        $this->assertSame('3 enabled administrators: jakub, vasek, karel', $found[0]['message']);
        $this->assertSame('medium', $rule['severity']);
    }

    public function test_the_headers_and_tools_of_the_kernel_are_not_a_finding_of_the_kernel_cves(): void
    {
        $ubuntu = ['linux' => ['resolute' => ['needed', '']]];
        $rule = $this->cveRule($this->cves(2, $ubuntu), '^(linux|bpftool)');
        $kernel = fn (string $name, string $source) => $this->deb($name, '7.0.0-38.38', $source);
        $items = [
            $kernel('linux-image-7.0.0-38-generic', 'linux-signed'), $kernel('linux-modules-7.0.0-38-generic', 'linux'),
            $kernel('linux-headers-7.0.0-38-generic', 'linux'), $kernel('linux-tools-common', 'linux'), $kernel('bpftool', 'linux'), $kernel('linux-libc-dev', 'linux'),
        ];
        $found = array_values(SecurityScanner::matches($rule, $items, ['release' => 'resolute', 'os' => 'ubuntu', 'kernel' => '7.0.0-38-generic']));

        $this->assertCount(1, $found);
        $this->assertSame('linux-image-7.0.0-38-generic 7.0.0-38.38, linux-modules-7.0.0-38-generic 7.0.0-38.38', $found[0]['item']['Packages']);
    }

    public function test_a_failed_apt_update_is_a_high_finding_naming_the_repositories(): void
    {
        $rule = $this->rule('posture.apt-update-failed');
        $posture = ['AptUpdateOk' => false, 'AptUpdateErrors' => "E: The repository 'http://deb.anydesk.com all InRelease' is not signed.\nE: The repository 'https://ppa.launchpadcontent.net/ondrej/php/ubuntu resolute Release' does not have a Release file."];

        $found = array_values(SecurityScanner::matches($rule, [$posture]));

        $this->assertSame('high', $rule['severity']);
        $this->assertCount(1, $found);
        $this->assertStringContainsString('deb.anydesk.com (not signed', $found[0]['message']);
        $this->assertStringContainsString('ondrej/php', $found[0]['message']);
        $this->assertStringContainsString('Signed-By', $found[0]['item']['Remediation']);
        $this->assertSame([], SecurityScanner::matches($rule, [['AptUpdateOk' => true]]));
        $this->assertSame([], SecurityScanner::matches($rule, [[]]), 'an agent that does not report it');
    }

    public function test_firewall_and_encryption_findings_say_what_is_missing(): void
    {
        $firewall = array_values(SecurityScanner::matches($this->rule('posture.firewall-linux'), [['FirewallEnabled' => false, 'FirewallDetail' => 'ufw is installed but inactive: sudo ufw enable']]));
        $this->assertStringContainsString('sudo ufw enable', $firewall[0]['message']);

        $disk = array_values(SecurityScanner::matches($this->rule('posture.disk-encryption'), [['DiskEncrypted' => false, 'UnencryptedMounts' => '/, /home']]));
        $this->assertStringContainsString('/, /home', $disk[0]['message']);
        $this->assertSame([], SecurityScanner::matches($this->rule('posture.disk-encryption'), [['DiskEncrypted' => true]]));
    }

    public function test_attack_techniques_are_a_short_list_of_ids(): void
    {
        $this->assertSame(['T1110', 'T1110.003'], SecurityRules::attackList(['T1110', 'T1110.003']));
        foreach ([['t1110'], ['T111'], ['T1110.3'], ['https://attack.mitre.org/techniques/T1110/'], 'T1110', [1110], array_map(fn ($i) => 'T'.(1000 + $i), range(1, SecurityRules::MAX_ATTACK + 1))] as $bad) {
            $this->assertNull(SecurityRules::attackList($bad), json_encode($bad));
        }
        $rule = ['key' => 'org.x', 'name' => 'x', 'severity' => 'high', 'platform' => 'any', 'source' => 'software', 'when' => ['field' => 'Name', 'op' => 'eq', 'value' => 'x'], 'message' => 'x', 'attack' => ['T1219']];
        $this->assertSame([], SecurityRules::errors($rule));
    }

    public function test_a_rule_of_a_tracker_needs_no_when(): void
    {
        $select = ['field' => 'SourcePackage', 'op' => 'in', 'value' => ['foo']];
        $rule = ['key' => 'org.distro-ubuntu-01', 'name' => 'Ubuntu: known vulnerabilities', 'severity' => 'high', 'platform' => 'linux', 'source' => 'software',
            'select' => $select, 'cves' => [['id' => 'CVE-2026-1', 'severity' => 'high', 'ranges' => [], 'ubuntu' => ['foo' => ['noble' => ['released', '1.0-2']]]]]];

        $this->assertSame([], SecurityRules::errors($rule));
        $found = SecurityScanner::matches($rule, [$this->deb('libfoo1', '1.0-1', 'foo'), $this->deb('bar', '1.0-1')], ['release' => 'noble', 'os' => 'ubuntu']);
        $this->assertCount(1, $found);
        $this->assertSame('high', array_values($found)[0]['severity']);
    }

    public function test_an_update_the_device_reports_is_the_candidate_of_a_package_the_agent_sent_none_for(): void
    {
        // google-chrome-stable of a vendor repository on an agent that sends no Candidate: the device itself lists 158 as an update
        // (os_update "google-chrome-stable 158..."), so the finding is "update available", not "no fix available yet".
        $rule = $this->cveRule([['id' => 'CVE-2026-1', 'severity' => 'high', 'ranges' => [[null, '158.0.8127.0', null]]]], '^google-chrome-stable$');
        $chrome = ['Name' => 'google-chrome-stable', 'Version' => '155.0.8059.39-1', 'Source' => 'dpkg'];
        $context = ['release' => 'questing', 'os' => 'ubuntu'];

        $without = array_values(SecurityScanner::matches($rule, [$chrome], $context))[0];
        $this->assertSame('no fix available yet', $without['item']['Status']);

        $with = array_values(SecurityScanner::matches($rule, [$chrome], $context + ['updates' => ['google-chrome-stable' => '158.0.8127.107-1']]))[0];
        $this->assertSame('update available', $with['item']['Status']);
        $this->assertSame('google-chrome-stable', $with['item']['UpdatePackages']);

        // A Candidate the agent sent is not replaced, and an update of another package does not matter.
        $sent = array_values(SecurityScanner::matches($rule, [$chrome + ['Candidate' => '155.0.8059.39-1']], $context + ['updates' => ['google-chrome-stable' => '158.0.8127.107-1']]))[0];
        $this->assertSame('no fix available yet', $sent['item']['Status']);
        $other = array_values(SecurityScanner::matches($rule, [$chrome], $context + ['updates' => ['code' => '1.149.0']]))[0];
        $this->assertSame('no fix available yet', $other['item']['Status']);
    }

    public function test_a_package_that_is_no_longer_installed_has_no_finding(): void
    {
        // vim on server-git: the rule still names it, the inventory does not list it any more, so the scan finds nothing and the
        // finding it opened before is resolved (scanInventory resolves every open finding that is not found again).
        $rule = $this->cveRule($this->cves(2, ['vim' => ['jammy' => ['released', '2:8.2.3995-1ubuntu2.37']]], []), '^(vim|xxd)');
        $installed = [$this->deb('vim-common', '2:8.2.3995-1ubuntu2.36', 'vim')];
        $this->assertCount(1, SecurityScanner::matches($rule, $installed, ['release' => 'jammy', 'os' => 'ubuntu']));
        $this->assertSame([], SecurityScanner::matches($rule, [$this->deb('git', '1:2.34.1-1ubuntu1.20', 'git')], ['release' => 'jammy', 'os' => 'ubuntu']));
        $this->assertSame([], SecurityScanner::matches($rule, [], ['release' => 'jammy', 'os' => 'ubuntu']));
    }

    public function test_every_bundled_rule_is_valid(): void
    {
        foreach (json_decode(file_get_contents(__DIR__.'/../../resources/security/rules.json'), true) as $rule) {
            $this->assertSame([], SecurityRules::errors($rule), $rule['key']);
        }
    }

    public function test_an_update_in_the_list_of_updates_is_the_candidate_of_a_package_the_agent_sent_none_for(): void
    {
        // Chrome of an old agent: no Candidate in the software, but the report lists "google-chrome-stable 158..." as an apt update.
        $cves = [['id' => 'CVE-2026-1', 'severity' => 'critical', 'ranges' => [[null, '157.0.0', null]]]];
        $chrome = ['Name' => 'google-chrome-stable', 'Version' => '155.0.8059.39-1', 'Source' => 'dpkg'];
        $offered = SecurityRules::offeredVersions([['Title' => 'google-chrome-stable 158.0.8127.107-1', 'Status' => 'installable'], ['Title' => 'KB5000001 Security Update']]);
        $this->assertSame(['google-chrome-stable' => '158.0.8127.107-1'], $offered, 'a title that is not "package version" is no package');

        $without = array_values(SecurityScanner::matches($this->cveRule($cves, '^google-chrome'), [$chrome], ['release' => 'noble', 'os' => 'ubuntu']));
        $this->assertSame('no fix available yet', $without[0]['item']['Status']);

        $with = array_values(SecurityScanner::matches($this->cveRule($cves, '^google-chrome'), [$chrome], ['release' => 'noble', 'os' => 'ubuntu', 'updates' => $offered]));
        $this->assertSame('update available', $with[0]['item']['Status']);
        $this->assertSame('google-chrome-stable', $with[0]['item']['UpdatePackages']);
        $this->assertStringContainsString('sudo apt update', $with[0]['item']['Remediation']);

        // The same version offered as the installed one is no update, and the agent's own Candidate is not replaced.
        $this->assertSame([], array_filter(SecurityRules::withOffered([$chrome], ['google-chrome-stable' => '155.0.8059.39-1']), fn ($item) => isset($item['Candidate'])));
        $own = ['Candidate' => '156.0-1'] + $chrome;
        $this->assertSame('156.0-1', SecurityRules::withOffered([$own], $offered)[0]['Candidate']);
    }

    public function test_a_package_with_a_candidate_is_not_without_a_source_of_updates(): void
    {
        // qemu-system-data 1:10.2.1+ds-1ubuntu3.3: apt says dpkg/status (the build left the index), 3.4 is offered.
        $item = ['Name' => 'qemu-system-data', 'Version' => '1:10.2.1+ds-1ubuntu3.3', 'Source' => 'dpkg', 'Origin' => 'dpkg/status', 'Candidate' => '1:10.2.1+ds-1ubuntu3.4', 'UpdateAvailable' => true, 'NoUpdateSource' => true];
        $rule = ['key' => 'x', 'source' => 'software', 'when' => ['all' => [['field' => 'NoUpdateSource', 'op' => 'true']]]];

        $this->assertSame([], SecurityRules::matching($rule, [$item]));
        $this->assertCount(1, SecurityRules::matching($rule, [['Candidate' => null, 'UpdateAvailable' => false] + $item]), 'a vendor .deb without a candidate still has none');
    }

    public function test_a_package_missing_from_the_inventory_has_no_finding_when_the_rule_needs_an_update(): void
    {
        // vim of server-git: the finding was open although the inventory has no vim; a scan of an inventory without it finds nothing (and resolves it).
        $rule = $this->cveRule($this->cves(3, ['vim' => ['jammy' => ['needed', '']]]), '^(vim|xxd)');
        $with = [$this->deb('vim-common', '2:8.2.3995-1ubuntu2.36', 'vim'), $this->deb('libc6', '2.35-0ubuntu3.13', 'glibc')];
        $this->assertCount(1, SecurityScanner::matches($rule, $with, ['release' => 'jammy', 'os' => 'ubuntu']));
        $this->assertSame([], SecurityScanner::matches($rule, [$with[1]], ['release' => 'jammy', 'os' => 'ubuntu']));
    }
}
