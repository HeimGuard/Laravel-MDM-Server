<?php

namespace Tests\Unit;

use PHPUnit\Framework\TestCase;
use Symfony\Component\Process\ExecutableFinder;
use Symfony\Component\Process\Process;

/**
 * The per-container recreation of the agent (Watchtower's way: the settings of docker inspect become the arguments of docker create,
 * a container that uses what is not carried over is refused). Run by pwsh on a docker inspect of a sample container; the docker
 * commands themselves (stop, rename, create, start) are not run here. Skipped without pwsh.
 */
class AgentDockerRecreateTest extends TestCase
{
    /** A container of a stack: a user network, a second network, a port, a bind mount, a healthcheck, a restart policy and a command. */
    private const INSPECT = <<<'JSON'
[{"Id":"4f2a9c1e7b3d5a6f8e0c1b2d3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a","Name":"/web",
  "Config":{"Hostname":"web","Env":["MODE=prod"],"Labels":{"com.docker.compose.project":"shop"},
    "Cmd":["nginx","-g","daemon off;"],"Entrypoint":null,"User":"101","WorkingDir":"/srv",
    "Healthcheck":{"Test":["CMD-SHELL","curl -f http://localhost"],"Interval":30000000000,"Retries":3}},
  "HostConfig":{"NetworkMode":"mynet","RestartPolicy":{"Name":"unless-stopped","MaximumRetryCount":0},
    "PortBindings":{"80/tcp":[{"HostIp":"","HostPort":"8080"}]},"Binds":["/data:/var/lib/data:ro"],"Memory":268435456},
  "NetworkSettings":{"Networks":{"mynet":{},"second":{}}},"State":{"Running":true}}]
JSON;

    private function pwsh(string $driver, string $inspect): array
    {
        $pwsh = getenv('MDM_PWSH') ?: (new ExecutableFinder)->find('pwsh');
        if (! $pwsh) {
            $this->markTestSkipped('pwsh is not installed.');
        }
        $agent = (string) file_get_contents(dirname(__DIR__, 3).'/powershell/app.ps1');
        $start = strpos($agent, 'function Get-DockerList');
        $end = strpos($agent, 'function Invoke-DockerRecreate');
        $this->assertNotFalse($start);
        $this->assertGreaterThan($start, $end);

        $script = tempnam(sys_get_temp_dir(), 'recreate').'.ps1';
        $json = $script.'.json';
        file_put_contents($json, $inspect);
        file_put_contents($script, "\$ErrorActionPreference = 'Stop'\n".substr($agent, $start, $end - $start)."\n\$inspect = (Get-Content -Raw '$json' | ConvertFrom-Json)[0]\n".$driver);
        try {
            $process = new Process([$pwsh, '-NoLogo', '-NoProfile', '-NonInteractive', '-File', $script]);
            $process->setTimeout(60)->run();
        } finally {
            @unlink($script);
            @unlink($json);
        }
        $this->assertTrue($process->isSuccessful(), "pwsh failed:\n".$process->getErrorOutput().$process->getOutput());

        return json_decode($process->getOutput(), true, 512, JSON_THROW_ON_ERROR);
    }

    public function test_the_create_arguments_carry_the_settings_of_the_container_on_the_new_image(): void
    {
        $out = $this->pwsh('[ordered]@{ args = @(Get-DockerCreateArgs -Inspect $inspect -Name "web" -Image "nginx:1.27") } | ConvertTo-Json -Depth 5 -Compress', self::INSPECT);
        $args = $out['args'];

        $this->assertSame(['--name', 'web'], array_slice($args, 0, 2));
        foreach ([['--env', 'MODE=prod'], ['--label', 'com.docker.compose.project=shop'], ['--restart', 'unless-stopped'], ['--network', 'mynet'],
            ['-p', '8080:80/tcp'], ['--volume', '/data:/var/lib/data:ro'], ['--user', '101'], ['--workdir', '/srv'], ['--memory', '268435456b'],
            ['--health-cmd', 'curl -f http://localhost'], ['--health-interval', '30s'], ['--health-retries', '3']] as [$flag, $value]) {
            $this->assertContains($value, $args, "missing $flag $value");
            $this->assertSame($flag, $args[array_search($value, $args) - 1], "$value is not after $flag");
        }
        // The image comes after the options, the command after the image.
        $image = array_search('nginx:1.27', $args, true);
        $this->assertNotFalse($image);
        $this->assertSame(['nginx', '-g', 'daemon off;'], array_slice($args, $image + 1));
    }

    public function test_the_network_aliases_of_a_compose_service_are_kept(): void
    {
        $inspect = json_decode(self::INSPECT, true);
        $inspect[0]['NetworkSettings']['Networks']['mynet']['Aliases'] = ['web', 'shop-web', substr($inspect[0]['Id'], 0, 12)];
        $out = $this->pwsh('[ordered]@{ args = @(Get-DockerCreateArgs -Inspect $inspect -Name "web" -Image "nginx:1.27") } | ConvertTo-Json -Depth 5 -Compress', json_encode($inspect));
        $args = $out['args'];

        $this->assertSame('web', $args[array_search('--network-alias', $args) + 1]);
        $this->assertContains('shop-web', $args);
        // The short ID is docker's own alias.
        $this->assertNotContains(substr($inspect[0]['Id'], 0, 12), $args);
    }

    public function test_an_entrypoint_is_the_program_and_the_rest_comes_first_in_the_command(): void
    {
        $inspect = json_decode(self::INSPECT, true);
        $inspect[0]['Config']['Entrypoint'] = ['/docker-entrypoint.sh', 'nginx'];
        $inspect[0]['Config']['Cmd'] = ['-g', 'daemon off;'];
        $out = $this->pwsh('[ordered]@{ args = @(Get-DockerCreateArgs -Inspect $inspect -Name "web" -Image "nginx:1.27") } | ConvertTo-Json -Depth 5 -Compress', json_encode($inspect));
        $args = $out['args'];

        $this->assertSame('/docker-entrypoint.sh', $args[array_search('--entrypoint', $args) + 1]);
        $image = array_search('nginx:1.27', $args, true);
        $this->assertSame(['nginx', '-g', 'daemon off;'], array_slice($args, $image + 1));
    }

    public function test_a_container_with_what_is_not_carried_over_is_refused(): void
    {
        $cases = [
            'network' => ['HostConfig' => ['NetworkMode' => 'host']],
            'pid' => ['HostConfig' => ['NetworkMode' => 'mynet', 'PidMode' => 'host']],
            'gpu' => ['HostConfig' => ['NetworkMode' => 'mynet', 'DeviceRequests' => [['Driver' => 'nvidia']]]],
        ];
        foreach ($cases as $name => $override) {
            $inspect = json_decode(self::INSPECT, true);
            $inspect[0]['HostConfig'] = array_merge($inspect[0]['HostConfig'], $override['HostConfig']);
            $out = $this->pwsh('[ordered]@{ refusal = Get-DockerRecreateRefusal -Inspect $inspect } | ConvertTo-Json -Compress', json_encode($inspect));
            $this->assertNotNull($out['refusal'], $name);
        }

        $out = $this->pwsh('[ordered]@{ refusal = Get-DockerRecreateRefusal -Inspect $inspect } | ConvertTo-Json -Compress', self::INSPECT);
        $this->assertNull($out['refusal']);
    }

    /** Watchtower's way: the defaults of the image the container ran are not copied; only what docker run changed is passed. */
    public function test_the_defaults_of_the_old_image_are_not_passed_so_the_new_image_brings_its_own(): void
    {
        $inspect = json_decode(self::INSPECT, true);
        $inspect[0]['Config']['Env'] = ['PATH=/usr/bin', 'MODE=prod'];
        $inspect[0]['Config']['Entrypoint'] = ['/docker-entrypoint.sh'];
        $inspect[0]['Config']['Cmd'] = ['nginx', '-g', 'daemon off;'];
        $driver = '$image = [pscustomobject]@{ Entrypoint = @("/docker-entrypoint.sh"); Cmd = @("nginx", "-g", "daemon off;"); Env = @("PATH=/usr/bin"); WorkingDir = ""; User = "101" }'
            .'; [ordered]@{ args = @(Get-DockerCreateArgs -Inspect $inspect -Name "web" -Image "nginx:1.28" -ImageConfig $image) } | ConvertTo-Json -Depth 5 -Compress';
        $args = $this->pwsh($driver, json_encode($inspect))['args'];

        // Only the env the container added, and no entrypoint or command: the image's own apply.
        $this->assertContains('MODE=prod', $args);
        $this->assertNotContains('PATH=/usr/bin', $args);
        $this->assertNotContains('--entrypoint', $args);
        $this->assertNotContains('--user', $args);
        $image = array_search('nginx:1.28', $args, true);
        $this->assertNotFalse($image);
        $this->assertSame([], array_slice($args, $image + 1));
    }

    /** A command the container changed (not the image's) is passed, with the entrypoint it was given at docker run. */
    public function test_a_changed_command_is_passed_and_an_entrypoint_changed_takes_the_whole_command(): void
    {
        $inspect = json_decode(self::INSPECT, true);
        $inspect[0]['Config']['Entrypoint'] = ['/docker-entrypoint.sh', 'nginx'];
        $inspect[0]['Config']['Cmd'] = ['-g', 'daemon off;'];
        $driver = '$image = [pscustomobject]@{ Entrypoint = @("/docker-entrypoint.sh"); Cmd = @("nginx", "-g", "daemon off;"); Env = @(); WorkingDir = ""; User = "101" }'
            .'; [ordered]@{ args = @(Get-DockerCreateArgs -Inspect $inspect -Name "web" -Image "nginx:1.28" -ImageConfig $image) } | ConvertTo-Json -Depth 5 -Compress';
        $args = $this->pwsh($driver, json_encode($inspect))['args'];

        // The entrypoint is one flag; the rest of its list comes first in the command, then the container's Cmd.
        $this->assertSame('/docker-entrypoint.sh', $args[array_search('--entrypoint', $args) + 1]);
        $image = array_search('nginx:1.28', $args, true);
        $this->assertSame(['nginx', '-g', 'daemon off;'], array_slice($args, $image + 1));
    }

    /** dockhand on the host: the entrypoint is one program, so PowerShell's one-item list must stay a list (it became "/" before 1.53.3). */
    public function test_a_one_item_entrypoint_stays_the_whole_program(): void
    {
        $inspect = json_decode(self::INSPECT, true);
        $inspect[0]['Config']['Entrypoint'] = ['/sbin/tini'];
        $inspect[0]['Config']['Cmd'] = ['--', '/usr/local/bin/docker-entrypoint.sh'];
        $driver = '$image = [pscustomobject]@{ Entrypoint = @("/sbin/tini", "--", "/usr/local/bin/docker-entrypoint.sh"); Cmd = $null; Env = @(); WorkingDir = ""; User = "" }'
            .'; [ordered]@{ args = @(Get-DockerCreateArgs -Inspect $inspect -Name "web" -Image "fnsys/dockhand:latest" -ImageConfig $image) } | ConvertTo-Json -Depth 5 -Compress';
        $args = $this->pwsh($driver, json_encode($inspect))['args'];

        $this->assertSame('/sbin/tini', $args[array_search('--entrypoint', $args) + 1]);
        $image = array_search('fnsys/dockhand:latest', $args, true);
        $this->assertSame(['--', '/usr/local/bin/docker-entrypoint.sh'], array_slice($args, $image + 1));
    }
}
