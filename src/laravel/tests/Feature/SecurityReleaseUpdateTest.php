<?php

namespace Tests\Feature;

use App\Models\Device;
use App\Models\SecurityFinding;
use App\Models\SecurityRule;
use App\Services\FindingUpdateService;
use App\Support\SecurityCves;
use App\Support\SecurityScanner;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Tests\Concerns\SimulatesSecurityAgent;
use Tests\TestCase;

/** PowerShell from a downloaded .deb: apt has no newer one, the agent offers the release of GitHub. */
class SecurityReleaseUpdateTest extends TestCase
{
    use RefreshDatabase, SimulatesSecurityAgent;

    public function test_a_release_the_agent_offers_makes_the_finding_update_available(): void
    {
        $finding = $this->scan([['Id' => 'PowerShell', 'Version' => '7.7.0', 'Avaliable' => '7.7.1', 'Source' => 'github.com/PowerShell']]);

        $this->assertSame(SecurityCves::STATUSES['update_available'], $finding->details['Status']);
        $this->assertNotEmpty(FindingUpdateService::targets($finding));
    }

    public function test_without_an_offered_release_there_is_no_update_source(): void
    {
        $finding = $this->scan([]);

        $this->assertSame(SecurityCves::STATUSES['no_source'], $finding->details['Status']);
        $this->assertSame([], FindingUpdateService::targets($finding));
    }

    private function scan(array $releases): SecurityFinding
    {
        $device = new Device;
        $device->token = hash('sha256', 'linux');
        $device->name = 'pi-hole';
        $device->data = json_encode(['machine' => ['Hostname' => 'pi-hole', 'AgentVersion' => '1.54.2', 'Platform' => 'linux', 'Drives' => []], 'packages_updates' => $releases]);
        $device->save();
        $when = ['field' => 'Name', 'op' => 'eq', 'value' => 'powershell'];
        SecurityRule::query()->create(SecurityRule::attributesFor([
            'key' => 'org.cve-powershell-test', 'name' => 'powershell', 'severity' => 'high', 'platform' => 'linux', 'source' => 'software',
            'when' => $when, 'select' => $when, 'message' => 'x',
            'cves' => [['id' => 'CVE-2026-6001', 'severity' => 'high', 'ranges' => [['7.7', '7.7.1', null]]]],
        ]) + ['origin' => SecurityRule::CUSTOM]);
        SecurityScanner::ingest($device, SecurityScanner::normalizeSources($this->agentSources('linux', [
            'software' => [['Name' => 'powershell', 'Version' => '7.7.0-1.deb', 'Source' => 'dpkg', 'Origin' => 'dpkg/status']],
            'os' => [['Id' => 'ubuntu', 'Name' => 'Ubuntu', 'Version' => '26.04', 'Codename' => 'resolute']],
        ])['sources']));

        return SecurityFinding::query()->open()->whereHas('rule', fn ($rule) => $rule->where('key', 'org.cve-powershell-test'))->firstOrFail();
    }
}
