<?php

namespace Tests\Unit;

use PHPUnit\Framework\TestCase;

/**
 * Which lines of `dpkg-query -W -f '${db:Status-Abbrev}...'` the agent takes as installed software. The first letter of the status is
 * what is wanted (install, hold, remove, purge), the second one what is there: a package on hold ("hi ") is installed and must be in
 * the inventory, a removed one with its configuration left ("rc ") must not.
 */
class AgentDpkgStatusTest extends TestCase
{
    public function test_installed_is_decided_by_the_current_state_not_by_the_wanted_one(): void
    {
        $agent = (string) file_get_contents(dirname(__DIR__, 3).'/powershell/app.ps1');
        preg_match_all("/\\.Count -ge \\d -and \\\$(?:p|parts)\\[0\\] -match '([^']+)'/", $agent, $filters);

        // The list of the packages and the list asked of apt-cache policy.
        $this->assertCount(2, $filters[1]);
        foreach ($filters[1] as $filter) {
            foreach (['ii ', 'hi ', 'ri ', 'pi ', 'iU ', 'iF ', 'iH ', 'iW ', 'it ', 'hiR'] as $status) {
                $this->assertSame(1, preg_match('/'.$filter.'/i', $status), "$status is installed");
            }
            foreach (['rc ', 'un ', 'pn ', 'in ', 'ic ', 'hc '] as $status) {
                $this->assertSame(0, preg_match('/'.$filter.'/i', $status), "$status is not installed");
            }
        }
    }
}
