<?php

use App\Models\Script;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;

return new class extends Migration
{
    private const NAME = 'Allow Docker actions';

    /** docker_actions "on" in the agent's config.json (MDM_AGENT_DIR, agents 1.47.0+). */
    private const DETECTION = <<<'PS'
# Docker actions: the portal may pull a newer image of a container of a device when docker_actions is "on"
# in the agent's config.json (agents 1.47.0+). Exit 0 = on, exit 1 = not yet.
$dir = if ($env:MDM_AGENT_DIR) { $env:MDM_AGENT_DIR } elseif ($IsLinux) { '/opt/heimguard' } else { Join-Path $env:ProgramData 'HeimGuard' }
$path = Join-Path $dir 'config.json'
if (-not (Test-Path -Path $path)) {
    Write-Output "No agent configuration at $path"
    exit 1
}
$level = (Get-Content -Path $path -Raw -Encoding UTF8 | ConvertFrom-Json).docker_actions
if ($level -eq 'on') {
    Write-Output 'Docker actions are on'
    exit 0
}
Write-Output "docker_actions is '$(if ($level) { $level } else { 'off (default)' })'"
exit 1
PS;

    /** Sets docker_actions to "on" (a backup next to it); the portal takes it after the config is approved again. */
    private const REMEDIATION = <<<'PS'
# Turns the Docker actions on: docker_actions "on" in the agent's config.json. The previous file is
# kept as config.json.bak. The portal honours it only once the changed config is approved there.
$dir = if ($env:MDM_AGENT_DIR) { $env:MDM_AGENT_DIR } elseif ($IsLinux) { '/opt/heimguard' } else { Join-Path $env:ProgramData 'HeimGuard' }
$path = Join-Path $dir 'config.json'
if (-not (Test-Path -Path $path)) {
    Write-Output "No agent configuration at $path"
    exit 1
}
$raw = Get-Content -Path $path -Raw -Encoding UTF8
$config = $raw | ConvertFrom-Json
$config | Add-Member -NotePropertyName docker_actions -NotePropertyValue 'on' -Force
$json = $config | ConvertTo-Json -Depth 10
# Written only when it reads back as the same settings with the Docker actions on.
if (($json | ConvertFrom-Json).docker_actions -ne 'on') {
    Write-Output 'The new configuration did not read back, nothing changed'
    exit 1
}
Set-Content -Path "$path.bak" -Value $raw -Encoding UTF8
Set-Content -Path $path -Value $json -Encoding UTF8
Write-Output "docker_actions set to 'on' in $path"
exit 0
PS;

    /**
     * A remediation script every installation starts with, like Allow file scan: it turns the Docker
     * actions on for the devices it runs on. Manual remediation: a run only detects; the remediation
     * runs when an admin starts it (Remediate) on a device.
     */
    public function up(): void
    {
        if (DB::table('scripts')->where('name', self::NAME)->exists()) {
            return;
        }
        $now = now();
        DB::table('scripts')->insert([
            'name' => self::NAME,
            'description' => 'Sets docker_actions to "on" in the agent\'s config.json, so the portal may pull a newer image of a container of the device when asked (agents 1.47.0+). Run it on the devices that should do it; it only detects, Remediate turns the Docker actions on. The owner approves the changed config in the portal afterwards.',
            'platform' => 'all',
            'detection' => self::DETECTION,
            'remediation' => self::REMEDIATION,
            'timeout' => 60,
            'version' => 1,
            'fingerprint' => Script::fingerprintOf('all', 60, self::DETECTION, self::REMEDIATION),
            'manual_remediation' => true,
            'created_at' => $now,
            'updated_at' => $now,
        ]);
    }

    public function down(): void
    {
        DB::table('scripts')->where('name', self::NAME)->where('version', 1)->delete();
    }
};
