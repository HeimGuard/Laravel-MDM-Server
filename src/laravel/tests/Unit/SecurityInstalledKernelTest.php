<?php

namespace Tests\Unit;

use App\Support\SecurityCves;
use App\Support\SecurityScanner;
use Tests\TestCase;

/** The fix is in a kernel that is installed, the device still runs the old one: a restart is what to do, not an update. */
class SecurityInstalledKernelTest extends TestCase
{
    public function test_a_cve_the_installed_newer_kernel_has_not_needs_a_restart(): void
    {
        $item = $this->finding('5.15.0-100-generic', [$this->image('5.15.0-100', '5.15.0-100.110'), $this->image('5.15.0-120', '5.15.0-120.130')]);

        $this->assertSame('CVE-2026-1', $item['RestartCves']);
        $this->assertSame('5.15.0.120-generic', $item['RestartKernel']);
        // The restart is what to do now, although CVE-2026-2 has no fix anywhere.
        $this->assertSame(SecurityCves::STATUSES['restart_required'], $item['Status']);
        $this->assertArrayNotHasKey('UpdateCves', $item);
        $this->assertStringContainsString('restart the device', $item['Remediation']);
        $this->assertStringNotContainsString('apt upgrade (sudo apt full-upgrade', $item['Remediation']);
    }

    public function test_a_finding_that_only_needs_a_restart_says_so(): void
    {
        $item = $this->finding('5.15.0-100-generic', [$this->image('5.15.0-100', '5.15.0-100.110'), $this->image('5.15.0-120', '5.15.0-120.130')], fixedOnly: true);

        $this->assertSame(SecurityCves::STATUSES['restart_required'], $item['Status']);
    }

    public function test_without_a_newer_installed_kernel_the_update_is_still_the_advice(): void
    {
        // The older kernel on the disk and one of another flavour are no restart away.
        $item = $this->finding('5.15.0-100-generic', [$this->image('5.15.0-90', '5.15.0-90.99'), $this->image('5.15.0-100', '5.15.0-100.110'),
            $this->image('5.15.0-120', '5.15.0-120.130', 'aws')], fixedOnly: true);

        $this->assertSame(SecurityCves::STATUSES['update_available'], $item['Status']);
        $this->assertArrayNotHasKey('RestartCves', $item);
    }

    /** @return array<string, mixed> the details of the only finding */
    private function finding(string $running, array $items, bool $fixedOnly = false): array
    {
        $cves = [['id' => 'CVE-2026-1', 'severity' => 'high', 'ranges' => [], 'ubuntu' => ['linux' => ['jammy' => ['released', '5.15.0-120.130']]]]];
        if (! $fixedOnly) {
            $cves[] = ['id' => 'CVE-2026-2', 'severity' => 'high', 'ranges' => [], 'ubuntu' => ['linux' => ['jammy' => ['needed', '']]]];
        }
        $select = ['field' => 'SourcePackage', 'op' => 'in', 'value' => ['linux', 'linux-signed']];
        $definition = ['key' => 'org.distro-ubuntu-kernel-jammy', 'name' => 'Ubuntu kernel', 'source' => 'software', 'severity' => 'high', 'when' => $select, 'select' => $select, 'cves' => $cves];
        $found = array_values(SecurityScanner::matches($definition, $items, ['release' => 'jammy', 'os' => 'ubuntu', 'kernel' => $running, 'source_packages' => true]));
        $this->assertCount(1, $found);

        return $found[0]['item'];
    }

    /** @return array<string, mixed> */
    private function image(string $abi, string $version, string $flavour = 'generic'): array
    {
        return ['Name' => "linux-image-$abi-$flavour", 'Version' => $version, 'Source' => 'dpkg', 'SourcePackage' => 'linux-signed', 'Origin' => 'Ubuntu'];
    }
}
