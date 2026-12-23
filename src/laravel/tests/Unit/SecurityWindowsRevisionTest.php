<?php

namespace Tests\Unit;

use App\Support\SecurityCves;
use PHPUnit\Framework\TestCase;

/** "7.0.7-50095" of a Windows program is 7.0.7.50095: a program at the fix was reported as vulnerable (Synology Assistant). */
class SecurityWindowsRevisionTest extends TestCase
{
    public function test_a_dash_revision_of_a_windows_program_is_part_of_its_version(): void
    {
        $cves = [['id' => 'CVE-2026-4793', 'severity' => 'high', 'ranges' => [[null, '7.0.7.50095', null]]]];
        $item = ['Name' => 'Synology Assistant (remove only)', 'Source' => 'registry'];

        $this->assertSame([], SecurityCves::affecting($cves, $item + ['Version' => '7.0.7-50095'], null));
        $this->assertSame(['CVE-2026-4793'], array_keys(SecurityCves::affecting($cves, $item + ['Version' => '7.0.6-50085'], null)));
    }
}
