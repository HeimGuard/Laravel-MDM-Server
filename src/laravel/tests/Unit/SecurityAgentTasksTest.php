<?php

namespace Tests\Unit;

use App\Support\SecurityRules;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

/**
 * The agent starts itself with a hidden PowerShell and runs winget as the logged-on user through a one-off task
 * that logs into Windows\Temp: the rule of suspicious startup items reported both as findings of every Windows device.
 */
class SecurityAgentTasksTest extends TestCase
{
    private const LOG = '"C:\WINDOWS\Temp\mdm-winget-0123456789abcdef0123456789abcdef.log"';

    private static function winget(string $brand, string $title, string $arguments): string
    {
        return 'C:\WINDOWS\System32\conhost.exe --headless "C:\WINDOWS\System32\cmd.exe" /v:on /c "title '.$brand.' - '.$title
            .' & echo '.$brand.': '.$title.'. This window closes by itself. & winget '.$arguments.' > '.self::LOG
            .' 2>&1 & >>'.self::LOG.' echo MDMEXIT=!errorlevel!"';
    }

    private static function agent(string $directory): string
    {
        return 'PowerShell.exe -WindowStyle Hidden -ExecutionPolicy Bypass -NoLogo -File "C:\ProgramData\\'.$directory.'\app.ps1" -ServerUrl "https://mdm.example.com"';
    }

    public static function items(): array
    {
        $update = 'upgrade --id "Citrix.Workspace" --exact --silent --accept-source-agreements --accept-package-agreements --disable-interactivity --source winget';

        return [
            'boot task' => ['HeimGuard-Agent', 'SYSTEM', self::agent('HeimGuard'), false],
            'boot task of an old installation' => ['Laravel-MDM-Agent', 'SYSTEM', self::agent('Laravel-MDM'), false],
            'winget check' => ['HeimGuard-Winget-0123456789ab', 'alice', self::winget('HeimGuard', 'checking for updates', 'upgrade --accept-source-agreements --disable-interactivity'), false],
            'winget update' => ['HeimGuard-Winget-0123456789ab', 'alice', self::winget('HeimGuard', 'updating Citrix.Workspace', $update), false],
            'winget of an old agent' => ['Laravel-MDM-Winget-0123456789ab', 'alice', self::winget('Laravel MDM', 'checking for updates', 'upgrade --disable-interactivity'), false],
            // The name of the agent alone hides nothing.
            'another script' => ['HeimGuard-Agent', 'SYSTEM', 'PowerShell.exe -WindowStyle Hidden -File "C:\Users\bob\AppData\Roaming\x\app.ps1"', true],
            'another user' => ['HeimGuard-Agent', 'bob', self::agent('HeimGuard'), true],
            'command added to the winget task' => ['HeimGuard-Winget-0123456789ab', 'alice', self::winget('HeimGuard', 'checking for updates', 'list & C:\Users\Public\x.exe'), true],
            'another task with the winget command' => ['Updater', 'alice', self::winget('HeimGuard', 'checking for updates', 'upgrade'), true],
        ];
    }

    #[DataProvider('items')]
    public function test_the_tasks_of_the_agent_are_not_suspicious(string $name, string $user, string $command, bool $reported): void
    {
        $rules = json_decode(file_get_contents(resource_path('security/rules.json')), true);
        $rule = collect($rules['rules'] ?? $rules)->firstWhere('key', 'startup.suspicious-windows');

        $item = ['Name' => $name, 'User' => $user, 'Command' => $command, 'Location' => 'Task Scheduler \\'];

        $this->assertSame([], SecurityRules::errors($rule));
        $this->assertSame($reported, SecurityRules::test($rule['when'], $item));
    }
}
