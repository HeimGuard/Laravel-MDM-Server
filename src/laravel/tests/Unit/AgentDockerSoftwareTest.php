<?php

namespace Tests\Unit;

use PHPUnit\Framework\TestCase;
use Symfony\Component\Process\ExecutableFinder;
use Symfony\Component\Process\Process;

/**
 * The software the agent reads from the running containers and what the light check sends of it. Run by pwsh with a "docker" that
 * only lists images; nothing is sent. Skipped without pwsh or on Windows (the fake docker is a shell script).
 */
class AgentDockerSoftwareTest extends TestCase
{
    private const FUNCTIONS = ['ConvertTo-SecurityText', 'ConvertTo-SecurityCanon', 'Get-SecurityShortHash', 'Get-Sha256Hex', 'Get-SecurityItemKey',
        'Get-SecurityItemHash', 'Get-SecurityStateHash', 'Get-SecurityDeltas', 'Get-DockerSoftware', 'Send-WatchDelta'];

    /** @param array<int, string> $images what "docker ps" lists */
    private function pwsh(array $images, string $driver): array
    {
        $pwsh = getenv('MDM_PWSH') ?: (new ExecutableFinder)->find('pwsh');
        if (! $pwsh || PHP_OS_FAMILY === 'Windows') {
            $this->markTestSkipped('pwsh is not installed.');
        }
        $dir = sys_get_temp_dir().'/docker-software-'.bin2hex(random_bytes(6));
        mkdir($dir);
        file_put_contents("$dir/docker", "#!/bin/sh\n[ \"\$1\" = ps ] && printf '%s\\n' ".implode(' ', array_map('escapeshellarg', $images))."\nexit 0\n");
        chmod("$dir/docker", 0755);
        $agent = dirname(__DIR__, 3).'/powershell/app.ps1';
        $names = "'".implode("','", self::FUNCTIONS)."'";
        // The functions and the two field lists as the agent has them.
        file_put_contents("$dir/test.ps1", <<<PS
            \$ErrorActionPreference = 'Stop'
            \$ast = [System.Management.Automation.Language.Parser]::ParseFile('$agent', [ref]\$null, [ref]\$null)
            foreach (\$node in \$ast.FindAll({ param(\$n) \$n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, \$true)) {
                if (@($names) -contains \$node.Name) { . ([scriptblock]::Create(\$node.Extent.Text)) }
            }
            foreach (\$node in \$ast.FindAll({ param(\$n) \$n -is [System.Management.Automation.Language.AssignmentStatementAst] }, \$true)) {
                if (@('\$SecurityFields', '\$SecurityKeyFields') -contains \$node.Left.Extent.Text) { . ([scriptblock]::Create(\$node.Extent.Text)) }
            }
            \$env:PATH = '$dir' + [IO.Path]::PathSeparator + \$env:PATH
            $driver
            PS);
        try {
            $process = new Process([$pwsh, '-NoLogo', '-NoProfile', '-NonInteractive', '-File', "$dir/test.ps1"]);
            $process->setTimeout(60)->run();
        } finally {
            @unlink("$dir/docker");
            @unlink("$dir/test.ps1");
            @rmdir($dir);
        }
        $this->assertTrue($process->isSuccessful(), "pwsh failed:\n".$process->getErrorOutput().$process->getOutput());

        return json_decode($process->getOutput(), true, 512, JSON_THROW_ON_ERROR);
    }

    public function test_two_versions_of_one_image_are_two_items_of_the_inventory(): void
    {
        $out = $this->pwsh(['mariadb:10.6', 'mariadb:10.6.4-focal', 'registry.example.com/mariadb:10.6.4', 'nginx:1.27.1'], <<<'PS'
            $software = @(Get-DockerSoftware)
            $deltas = Get-SecurityDeltas -Inventory @{ software = $software } -Acknowledged @{}
            [ordered]@{ versions = @($software | ForEach-Object { "$($_.Name) $($_.Version)" }); keys = @($deltas.Sources[0].upsert | ForEach-Object { $_[0] }); single = (Get-SecurityItemKey 'software' ([PSCustomObject]@{ Name = 'nginx'; Source = 'docker' })) } | ConvertTo-Json -Depth 5 -Compress
            PS);

        $this->assertSame(['mariadb 10.6', 'mariadb 10.6.4', 'nginx 1.27.1'], $out['versions']);
        $this->assertCount(3, array_unique($out['keys']));
        // A product with one version keeps the key of name and source, the one the server has from older agents.
        $this->assertContains($out['single'], $out['keys']);
    }

    public function test_the_light_check_does_not_replace_the_item_the_collection_sent_with_another_of_the_same_key(): void
    {
        // Two items of one key (two installations of a program): the collection keeps the last one, so does the light check.
        $out = $this->pwsh([], <<<'PS'
            $items = @([PSCustomObject]@{ Name = 'Tool'; Version = '1.0'; Source = 'registry' }, [PSCustomObject]@{ Name = 'Tool'; Version = '2.0'; Source = 'registry' })
            $deltas = Get-SecurityDeltas -Inventory @{ software = $items } -Acknowledged @{}
            $script:state = @{ software = $deltas.Pending['software'] }
            $script:sent = 0
            function Get-SecurityStateFile { return $script:state }
            function Invoke-MdmApi { $script:sent++ }
            $done = Send-WatchDelta -Result ([PSCustomObject]@{ items = $items; asked = @(); missing_files = @(); os = $null }) -Token 'x'
            [ordered]@{ done = $done; sent = $script:sent } | ConvertTo-Json -Compress
            PS);

        $this->assertSame(['done' => true, 'sent' => 0], $out);
    }
}
