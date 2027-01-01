<?php

namespace Tests\Unit;

use App\Support\SecurityCves;
use PHPUnit\Framework\TestCase;

/** A Node.js installed directly on Linux (agents 1.55.0+) is judged by the ranges of the project; nothing updates it. */
class DirectNodeCveTest extends TestCase
{
    public function test_a_directly_installed_node_has_its_cves_and_no_update_button(): void
    {
        $cves = [['id' => 'CVE-2026-1', 'severity' => 'high', 'ranges' => [['20.0.0', '20.19.0', null]]]];
        $node = ['Name' => 'Node.js', 'Version' => '20.1.0', 'Source' => 'nodejs.org', 'Path' => '/usr/local/bin/node'];

        $found = SecurityCves::affecting($cves, $node, 'jammy', 'ubuntu');

        $this->assertSame('no_source', $found['CVE-2026-1']['status']);
        $this->assertStringContainsString('nodejs.org', SecurityCves::remediation([$node], $found));
        $this->assertSame([], SecurityCves::affecting($cves, ['Version' => '20.20.2'] + $node, 'jammy', 'ubuntu'));
    }

    public function test_the_agent_reports_it_as_software(): void
    {
        $agent = (string) file_get_contents(__DIR__.'/../../../powershell/app.ps1');

        $this->assertStringContainsString("Source = 'nodejs.org'; Path", $agent);
        $this->assertMatchesRegularExpression("/-Name 'security' -Functions [^\\n]*'Get-NodeInstall', 'Test-PackageOwned'/", $agent);
    }
}
