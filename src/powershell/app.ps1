<#
.SYNOPSIS
    HeimGuard agent for Windows and Linux (Debian / Ubuntu with PowerShell 7).

.DESCRIPTION
    Runs continuously: keeps a WebSocket connection to the server (Laravel Reverb, Pusher protocol)
    to receive commands instantly and periodically sends a device report over HTTP. When the
    WebSocket is unavailable, commands are still delivered in the response to the HTTP report.

.PARAMETER ServerUrl
    The address of the portal (as in Add device). Stored by -Install in the scheduled task / service.

.PARAMETER EnrolmentCode
    With -Install on a new device: the code shown in Add device.

.PARAMETER Install
    Copies the agent to its install directory, enrols the device and registers it as a scheduled
    task running as SYSTEM (Windows) or a systemd service (Linux). On an installed device it only
    updates the agent and keeps the device.

.PARAMETER InstallPath
    Where -Install copies the agent to, default %ProgramData%\HeimGuard or /opt/heimguard.

.PARAMETER ServerKeyFingerprint
    With -Install: the fingerprint of the server key (shown in Add device). The agent pins the key
    only when it matches.

.PARAMETER ResetServerKey
    With -Install: forget the pinned server key and pin the current one (after the server key was
    replaced on purpose).

.PARAMETER DisableScripts
    With -Install: never run remediation scripts on this device (stored in config.json, the server
    cannot change it). -EnableScripts allows them again.

.PARAMETER NetworkDiscovery
    With -Install: what the agent does to find devices in its networks (stored in config.json as
    network_discovery, the server cannot change it): off; neighbours (default) reports its ARP
    table; scan also pings every address of a network of its interfaces when asked in the portal.

.PARAMETER SecurityLogs
    With -Install: whether the agent sends the records of its security logs (sign-ins, accounts,
    sudo, Defender, ...) to the portal for the security checks (stored in config.json as
    security_logs, the server cannot change it): off (default) or on. The security inventory
    (software, ports, settings) is sent either way.

.PARAMETER DockerActions
    With -Install: whether the portal may pull a newer image of a container of this device (stored in config.json as
    docker_actions, the server cannot change it): off (default) or on. Only an approved config counts (see Get-AgentConfig).

.PARAMETER FileScan
    With -Install: whether the agent looks for programs that are not installed (portable ones: an
    executable in a folder with no entry in Programs and Features) and reports them with their
    versions in the software of the security inventory (stored in config.json as file_scan, the
    server cannot change it): off (default) or on. It never runs a file it finds: versions come from the
    resources, names and text files of the files. Windows: walks the fixed drives at low priority (the
    folders of installed programs, Windows and the caches are skipped) and reads the version of an
    executable again only when the file changed. Linux (1.35.0+): AppImages, /opt, the bin directories
    and the crates of cargo that no package owns.

.PARAMETER PortScan
    With -Install: whether the agent scans the open ports of an address in its network when asked
    in the portal (stored in config.json as port_scan, the server cannot change it): off (default)
    or on. A scan only connects to the ports of one host of an interface of this device and reads
    what each service returns on its own (a banner, the HTTP Server header and title, the TLS
    certificate); it sends no payloads to the services.

.EXAMPLE
    # Enrol the device and register the agent as a scheduled task running as SYSTEM
    .\app.ps1 -ServerUrl https://mdm.example.com -EnrolmentCode 1234 -Install

.EXAMPLE
    # Linux: enrol and register the agent as a systemd service
    sudo pwsh ./app.ps1 -ServerUrl https://mdm.example.com -EnrolmentCode 1234 -Install

.NOTES
    Everything else is in config.json next to the agent (the server cannot change it), read on
    every start: report_interval (300 s), heartbeat_interval (30 s), inventory_interval (21600 s),
    health_interval (3600 s) and realtime (true; false = HTTP only, no WebSocket). The WebSocket
    is always /app at the address of -ServerUrl (nginx proxies it to Reverb).
#>
param (
    [string]
    $ServerUrl,
    [string]
    $EnrolmentCode,
    [switch]
    $Install,
    [string]
    $InstallPath,
    [string]
    $ServerKeyFingerprint,
    [switch]
    $ResetServerKey,
    [switch]
    $DisableScripts,
    [switch]
    $EnableScripts,
    [ValidateSet('off', 'neighbours', 'scan')]
    [string]
    $NetworkDiscovery,
    [ValidateSet('off', 'on')]
    [string]
    $SecurityLogs,
    [ValidateSet('off', 'on')]
    [string]
    $PortScan,
    [ValidateSet('off', 'on')]
    [string]
    $DockerActions,
    [ValidateSet('off', 'on')]
    [string]
    $FileScan
)

$ErrorActionPreference = 'Stop'

# Options that are not parameters (not in the help): -Once (one report and exit, for testing) and
# the options of agents before 1.16.0 still on the command line of their task / service
# (-ReportInterval 300 -ReverbHost ... -NoRealtime). They arrive in $args; -Install moves them to
# config.json, where everything else is (the -Reverb* ones are dropped: the WebSocket is /app at
# the address of -ServerUrl).
$LegacyOptions = @{}
for ($i = 0; $i -lt $args.Count; $i++) {
    if ("$($args[$i])" -notmatch '^-(\w+):?$') { continue }
    $name = $Matches[1]
    if (@('Once', 'NoRealtime') -contains $name) {
        $LegacyOptions[$name] = $true
    } elseif ($i + 1 -lt $args.Count) {
        $LegacyOptions[$name] = $args[$i + 1]
        $i++
    }
}
$Once = [bool]$LegacyOptions['Once']
$NoRealtime = [bool]$LegacyOptions['NoRealtime']
$ReportInterval = 300
$HeartbeatInterval = 30
$InventoryInterval = 21600
$HealthInterval = 3600
$SecurityInterval = 3600
# The watch probe (agents 1.49.0+): the software of the open findings is read again this often (seconds).
$WatchInterval = 300
foreach ($name in 'ReportInterval', 'HeartbeatInterval', 'InventoryInterval', 'HealthInterval', 'SecurityInterval') {
    $value = 0
    if ($LegacyOptions.ContainsKey($name) -and [int]::TryParse("$($LegacyOptions[$name])", [ref]$value) -and $value -gt 0) {
        Set-Variable -Name $name -Value $value
    } else {
        $LegacyOptions.Remove($name)
    }
}
$ReverbHost = "$($LegacyOptions['ReverbHost'])"
$ReverbPort = 0
[void][int]::TryParse("$($LegacyOptions['ReverbPort'])", [ref]$ReverbPort)
$ReverbScheme = if (@('http', 'https') -contains "$($LegacyOptions['ReverbScheme'])") { "$($LegacyOptions['ReverbScheme'])".ToLowerInvariant() } else { '' }
$ReverbKey = "$($LegacyOptions['ReverbKey'])"
# Not left for the functions (they would see them through dynamic scoping).
Remove-Variable -Name i, name, value -ErrorAction SilentlyContinue
# Reported to the server, which offers an update when it serves a newer agent.
$AgentVersion = '1.55.0'
$AllowedCommands = @('turnOff', 'restart', 'doUpdates', 'installUpdate', 'updateAgent', 'runScripts', 'sync', 'checkUpdates', 'wake', 'pingNow', 'scanNetwork', 'scanPorts', 'signConfig', 'pullContainerImage', 'recreateContainer')
# What installUpdate may install on its own, with the pattern its id must match (as on the server).
$UpdateKinds = @{
    windows = '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
    apt     = '^[a-z0-9][a-z0-9+.\-]*(:[a-z0-9]+)?$'
    winget  = '^[A-Za-z0-9][A-Za-z0-9._+\-]*$'
    flatpak = '^[A-Za-z0-9_\-]+(\.[A-Za-z0-9_\-]+)+$'
    snap    = '^[a-z0-9][a-z0-9\-]*$'
    module  = '^[A-Za-z0-9][A-Za-z0-9._\-]*$'
    # A PowerShell 7 release from GitHub, by its version.
    pwsh    = '^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,4}$'
    # Google Chrome (all users, Windows) from Google's enterprise MSI, by the version it is updated to.
    chrome  = '^[0-9]{1,4}(\.[0-9]{1,5}){3}$'
    # A Python package (pip --user) or pipx app, by its name.
    pip     = '^[A-Za-z0-9][A-Za-z0-9._\-]*$'
    pipx    = '^[A-Za-z0-9][A-Za-z0-9._\-]*$'
    # Agents 1.43.0+: a global module of the Node.js of the machine (npm install --global, @scope/name too), a module of the Python of
    # the machine (pip without --user), and a Node.js / Python installed directly (Windows, all users), by the release it is updated to.
    npm       = '^(@[A-Za-z0-9][A-Za-z0-9._\-]*/)?[A-Za-z0-9][A-Za-z0-9._\-]*$'
    pipglobal = '^[A-Za-z0-9][A-Za-z0-9._\-]*$'
    node      = '^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,4}$'
    python    = '^3\.[0-9]{1,2}\.[0-9]{1,3}$'
}
# The server's public key ("n:e", base64), filled in by the server when it serves this script.
# The agent pins it on the first start and then trusts only what is signed with it.
$EmbeddedServerKey = ''
# $IsLinux only exists in PowerShell 6+, Windows PowerShell 5.1 is always Windows.
$OnLinux = [bool](Get-Variable -Name IsLinux -ValueOnly -ErrorAction SilentlyContinue)
# Token, logs and cache live next to the script; -Install moves the agent to its install directory first.
$AgentDir = $PSScriptRoot
# The names of the installation. Agents before 1.32.0 were installed as Laravel-MDM: they move to these names
# by themselves (Start-AgentMigration), the installer moves an old installation it finds.
$AgentName = 'HeimGuard-Agent'
$AgentService = 'heimguard-agent'
$DefaultAgentDir = if ($OnLinux) { '/opt/heimguard' } else { Join-Path "$env:ProgramData" 'HeimGuard' }
$LegacyAgentName = 'Laravel-MDM-Agent'
$LegacyAgentService = 'laravel-mdm-agent'
$LegacyAgentDir = if ($OnLinux) { '/opt/laravel-mdm' } else { Join-Path "$env:ProgramData" 'Laravel-MDM' }

function Get-MachineInfo {
    $DnsInfo = [System.Net.Dns]::GetHostByName($env:computerName)
    $OperatingSystem = Get-CimInstance -ClassName Win32_OperatingSystem -Property Caption, Version, LastBootUpTime, ProductType
    $ComputerSystem = Get-CimInstance -ClassName Win32_ComputerSystem -Property UserName, PCSystemType, Manufacturer, Model
    $Battery = (Get-CimInstance -ClassName Win32_Battery -Property EstimatedChargeRemaining).EstimatedChargeRemaining
    # ProductType 1 = workstation (2, 3 = server editions), PCSystemType 2 = mobile.
    $Type = if ($OperatingSystem.ProductType -ne 1) { 'server' } elseif ($ComputerSystem.PCSystemType -eq 2 -or $null -ne $Battery) { 'laptop' } else { 'desktop' }
    [PSCustomObject] @{
        AgentVersion    = $AgentVersion
        Platform        = 'windows'
        Type            = $Type
        Virtualization  = Get-Virtualization -Vendor $ComputerSystem.Manufacturer -Product $ComputerSystem.Model
        Hostname        = $DnsInfo.HostName
        User            = $env:USERNAME
        os              = "$($OperatingSystem.Caption) ($($OperatingSystem.Version))"
        uptime          = [int]((Get-Date) - $OperatingSystem.LastBootUpTime).TotalSeconds
        last_logon_user = $ComputerSystem.UserName
        Processor       = (Get-ItemProperty -Path 'HKLM:\HARDWARE\DESCRIPTION\System\CentralProcessor\0' -Name ProcessorNameString -ErrorAction SilentlyContinue).ProcessorNameString
        Cores           = [Environment]::ProcessorCount
        Battery         = $Battery
        PluggedIn       = (Get-PowerStatus).plugged
        RestartRequired = Test-PendingReboot
        Drives          = Get-Volume | Where-Object -Property DriveLetter -Value '' -NotLike | ForEach-Object {
            [PSCustomObject]@{
                "DriveLetter"   = $_.DriveLetter
                "FriendlyName"  = $_.FileSystemLabel
                "SizeRemaining" = $_.SizeRemaining
                "Size"          = $_.Size
                "DriveType"     = $_.DriveType
            }
        }
        # Every adapter that is not disabled, also disconnected ones (shown as such in the portal).
        Networks        = @(Get-NetAdapter | Where-Object { $_.Status -ne 'Disabled' -and -not $_.Hidden } | ForEach-Object {
                $address = @(Get-NetIPAddress -InterfaceIndex $_.InterfaceIndex -ErrorAction SilentlyContinue)
                # The default gateway of the interface and its MAC (the network map draws it once).
                $gateway = Get-NetRoute -InterfaceIndex $_.InterfaceIndex -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
                    Where-Object { $_.NextHop -and $_.NextHop -ne '0.0.0.0' } | Sort-Object -Property RouteMetric | Select-Object -First 1 -ExpandProperty NextHop
                $gatewayMac = if ($gateway) { Get-NetNeighbor -InterfaceIndex $_.InterfaceIndex -IPAddress $gateway -ErrorAction SilentlyContinue | Where-Object { $_.LinkLayerAddress -and $_.LinkLayerAddress -notmatch '^(00-){5}00$' } | Select-Object -First 1 -ExpandProperty LinkLayerAddress }
                $text = "$($_.Name) $($_.InterfaceDescription)"
                [PSCustomObject]@{
                    "Name"                 = $_.Name
                    "InterfaceDescription" = $_.InterfaceDescription
                    "Status"               = "$($_.Status)"
                    "Connected"            = "$($_.Status)" -eq 'Up'
                    "Type"                 = if ($_.PhysicalMediaType -match '802\.11|Wireless' -or $text -match 'Wi-?Fi|Wireless|WLAN') { 'wifi' }
                                             elseif ($text -match 'VPN|WireGuard|TAP-|OpenVPN|Tailscale|ZeroTier|Fortinet|AnyConnect|GlobalProtect|WAN Miniport') { 'vpn' }
                                             elseif ($text -match 'Bluetooth') { 'bluetooth' }
                                             elseif ($text -match 'Mobile Broadband|Cellular|WWAN|\bLTE\b') { 'cellular' }
                                             elseif ($text -match 'Hyper-V|vEthernet|VirtualBox|VMware|Loopback') { 'virtual' }
                                             else { 'lan' }
                    "Mac"                  = $_.MacAddress
                    "IPAddresses"          = @($address.IPAddress)
                    # With the prefix length, so the server knows which devices share a network (Wake-on-LAN).
                    "Addresses"            = @($address | ForEach-Object { @{ Address = "$($_.IPAddress)"; PrefixLength = [int]$_.PrefixLength } })
                    "Gateway"              = if ($gateway) { "$gateway" } else { $null }
                    "GatewayMac"           = if ($gatewayMac) { "$gatewayMac" } else { $null }
                }
            })
    }
}

function Get-WingetPath {
    # SYSTEM (the agent's account) has no App Installer alias on the PATH: use the newest installed package.
    $command = Get-Command -Name winget.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($command) {
        return $command.Source
    }

    $candidates = Get-ChildItem -Path "$env:ProgramFiles\WindowsApps\Microsoft.DesktopAppInstaller_*__8wekyb3d8bbwe\winget.exe" -ErrorAction SilentlyContinue
    $newest = $candidates | Sort-Object -Property { try { [version](($_.Directory.Name -split '_')[1]) } catch { [version]'0.0' } } -Descending | Select-Object -First 1
    if ($newest) {
        return $newest.FullName
    }

    return $null
}

function ConvertFrom-WingetTable {
    param (
        [string[]]
        $Lines
    )

    # Locale independent (winget prints "Name" / "Nazev" ... in the system language, SYSTEM included):
    # a table is the header above a line of dashes. Columns start where a header word starts and
    # no row has text running across that position (so "K dispozici" stays one column).
    $Lines = @($Lines | ForEach-Object { ("$_" -split "`r")[-1].TrimEnd() })
    for ($i = 1; $i -lt $Lines.Count; $i++) {
        if ($Lines[$i] -notmatch '^-{10,}$') {
            continue
        }
        $header = $Lines[$i - 1]
        $rows = @()
        for ($j = $i + 1; $j -lt $Lines.Count -and $Lines[$j].Trim(); $j++) { $rows += $Lines[$j] }

        $starts = @(0)
        foreach ($match in [regex]::Matches($header, '(?<=\s)\S')) {
            $position = $match.Index
            $crossed = @($rows | Where-Object { $_.Length -gt $position -and $_[$position - 1] -ne ' ' -and $_[$position] -ne ' ' })
            # Rows shorter than the header (a footer like "3 upgrades available.") do not count.
            $crossed = @($crossed | Where-Object { $_.Length -ge $header.Length - 10 })
            if (-not $crossed) { $starts += $position }
        }
        if ($starts.Count -lt 4) {
            continue
        }

        foreach ($row in $rows) {
            $values = for ($c = 0; $c -lt $starts.Count; $c++) {
                $from = $starts[$c]
                $to = if ($c + 1 -lt $starts.Count) { $starts[$c + 1] } else { [int]::MaxValue }
                if ($row.Length -le $from) { '' } else { $row.Substring($from, [math]::Min($to, $row.Length) - $from).Trim() }
            }
            # Name, Id, Version, [Available,] Source; footers and notes have no id and version.
            if ($values.Count -ge 4 -and $values[1] -and $values[2] -and $values[1] -notmatch '\s') {
                ,$values
            }
        }
        $i = $j
    }
}

function Get-WingetSoftware {
    param (
        [switch]
        $Updatable
    )

    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
    $winget = Get-WingetPath
    if (-not $winget) {
        throw 'winget not found'
    }
    # Never prompt (the agent runs without a user): accept the source agreements up front.
    $command = if ($Updatable) { 'upgrade' } else { 'list' }
    $output = @(& $winget $command --accept-source-agreements --disable-interactivity 2>$null)

    foreach ($values in @(ConvertFrom-WingetTable -Lines $output)) {
        $hasAvailable = $values.Count -ge 5
        $item = [PSCustomObject]@{
            Name    = $values[0]
            Id      = $values[1]
            Version = $values[2]
            Source  = $values[$values.Count - 1]
        }
        if ($Updatable) {
            $item | Add-Member -Name 'Avaliable' -Value $(if ($hasAvailable) { $values[3] } else { '' }) -MemberType NoteProperty
        }
        $item
    }
}


function Invoke-WingetInUserSession {
    # Runs "winget <Arguments>" as the logged-on user (a one-off task: interactive, highest
    # privileges, no password needed; conhost --headless keeps it without a window on Windows 10
    # 1809+). Returns @{ User; Code; Lines }, $null when nobody is logged on. -OnWait gets the
    # lines so far every 2 s. The arguments must be of a checked form (ids, fixed options).
    param (
        [Parameter(Mandatory = $true)]
        [string]
        $Arguments,
        [string]
        $Title = 'winget',
        [int]
        $TimeoutSeconds = 900,
        [scriptblock]
        $OnWait
    )

    $user = try { (Get-CimInstance -ClassName Win32_ComputerSystem -Property UserName).UserName } catch { $null }
    if (-not $user) { return $null }
    $tag = [guid]::NewGuid().ToString('N')
    $name = "HeimGuard-Winget-$($tag.Substring(0, 12))"
    # Windows\Temp: the user can create the file, SYSTEM reads it.
    $log = Join-Path $env:SystemRoot "Temp\mdm-winget-$tag.log"
    # cmd writes winget's exit code into the log itself (MDMEXIT=; the redirection goes first,
    # "=0>>" would redirect handle 0), so the result does not depend on when Task Scheduler
    # updates LastTaskResult (267009 = still running).
    $command = "title HeimGuard - $Title & echo HeimGuard: $Title. This window closes by itself. & winget $Arguments > `"$log`" 2>&1 & >>`"$log`" echo MDMEXIT=!errorlevel!"
    if ([Environment]::OSVersion.Version.Build -ge 17763 -and (Test-Path "$env:SystemRoot\System32\conhost.exe")) {
        $execute = "$env:SystemRoot\System32\conhost.exe"
        $taskArguments = "--headless `"$env:SystemRoot\System32\cmd.exe`" /v:on /c `"$command`""
    } else {
        $execute = "$env:SystemRoot\System32\cmd.exe"
        $taskArguments = "/v:on /c `"$command`""
    }
    # No $state here: -OnWait runs in this scope and reads the update job's $state.
    $code = -1
    $lines = @()
    try {
        $action = New-ScheduledTaskAction -Execute $execute -Argument $taskArguments
        $principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Highest
        $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Seconds $TimeoutSeconds) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
        Register-ScheduledTask -TaskName $name -Action $action -Principal $principal -Settings $settings -Force -ErrorAction Stop | Out-Null
        Start-ScheduledTask -TaskName $name -ErrorAction Stop
        $deadline = (Get-Date).AddSeconds($TimeoutSeconds + 60)
        $exit = $null
        do {
            Start-Sleep -Seconds 2
            $lines = @(Get-Content -Path $log -Encoding UTF8 -ErrorAction SilentlyContinue)
            $exit = $lines | Where-Object { $_ -match '^MDMEXIT=(-?\d+)' } | Select-Object -Last 1
            $info = Get-ScheduledTaskInfo -TaskName $name -ErrorAction Stop
            $taskState = (Get-ScheduledTask -TaskName $name -ErrorAction Stop).State
            # 267009 = still running, 267011 = not started yet.
            $busy = "$taskState" -eq 'Running' -or $info.LastTaskResult -in 267009, 267011
            if ($OnWait -and -not $exit) { try { & $OnWait $lines } catch { } }
        } while (-not $exit -and $busy -and (Get-Date) -lt $deadline)
        $lines = @(Get-Content -Path $log -Encoding UTF8 -ErrorAction SilentlyContinue)
        # cmd may have written MDMEXIT= between the last read and the task state check.
        if (-not $exit) { $exit = $lines | Where-Object { $_ -match '^MDMEXIT=(-?\d+)' } | Select-Object -Last 1 }
        if ($exit -match '^MDMEXIT=(-?\d+)') {
            $code = [int]$Matches[1]
        } elseif ($busy) {
            Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
            $code = -1
        } else {
            $code = [BitConverter]::ToInt32([BitConverter]::GetBytes([uint32]$info.LastTaskResult), 0)
        }
    }
    finally {
        Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction SilentlyContinue
        Remove-Item -Path $log -Force -ErrorAction SilentlyContinue
    }
    return @{ User = $user; Code = $code; Lines = @($lines | Where-Object { $_ -notmatch '^MDMEXIT=' }) }
}

function Get-WingetUpdates {
    # The updates winget offers, as SYSTEM (machine-wide installs) and in the session of the
    # logged-on user (installs only for them, which SYSTEM does not see; the user's own
    # "winget upgrade" shows both). Scope: machine, or user for the ones only the user sees.
    $system = @(Get-WingetSoftware -Updatable)
    $known = @{}
    foreach ($item in $system) {
        $item | Add-Member -Name 'Scope' -Value 'machine' -MemberType NoteProperty -Force
        $known[$item.Id] = $true
        $item
    }
    # Without conhost --headless (before Windows 10 1809) the check would open a window on the
    # user's desktop at every inventory: only an update the user asked for does that.
    if ($env:OS -ne 'Windows_NT' -or [Environment]::OSVersion.Version.Build -lt 17763 -or -not (Test-Path "$env:SystemRoot\System32\conhost.exe")) { return }
    try {
        $session = Invoke-WingetInUserSession -Arguments 'upgrade --accept-source-agreements --disable-interactivity' -Title 'checking for updates' -TimeoutSeconds 180
    }
    catch {
        return
    }
    if (-not $session -or $session.Code -notin 0, -1978335189) { return }
    foreach ($values in @(ConvertFrom-WingetTable -Lines $session.Lines)) {
        $id = $values[1]
        if ($known.ContainsKey($id) -or $values.Count -lt 5 -or $id -notmatch '^[A-Za-z0-9][A-Za-z0-9._+\-]*$') { continue }
        $known[$id] = $true
        [PSCustomObject]@{
            Name      = $values[0]
            Id        = $id
            Version   = $values[2]
            Avaliable = $values[3]
            Source    = $values[$values.Count - 1]
            Scope     = 'user'
        }
    }
}

function Get-WingetStatus {
    # What a running winget is doing, from its output so far (any language): the download in
    # MB / percent, else that the installer runs. Lines are split at the carriage returns of its
    # progress bar.
    param ([string[]]$Lines)

    $segments = @($Lines | ForEach-Object { "$_" -split "`r" } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    for ($i = $segments.Count - 1; $i -ge 0; $i--) {
        $text = $segments[$i]
        if ($text -match '([0-9]+(?:[.,][0-9]+)?)\s*(KB|MB|GB)\s*/\s*([0-9]+(?:[.,][0-9]+)?)\s*(KB|MB|GB)') {
            # A text line after the bar: the download is done, the next step runs.
            if ($i -lt $segments.Count - 1) { return 'running the installer' }
            return "downloading $($Matches[1]) $($Matches[2]) / $($Matches[3]) $($Matches[4])"
        }
        if ($text -match '^[^0-9]*?([0-9]{1,3})\s*%$') {
            if ($i -lt $segments.Count - 1) { return 'running the installer' }
            return "downloading $($Matches[1]) %"
        }
    }
    if ($segments.Count -gt 0) { return 'preparing' }
    return 'starting'
}

function Get-WindowsUpdate {
    $UpdateSession = New-Object -ComObject Microsoft.Update.Session
    $UpdateSearcher = $UpdateSession.CreateUpdateSearcher()
    # The same updates Install-WindowsUpdate installs: software and drivers, not hidden.
    $searchResult = $UpdateSearcher.Search('IsInstalled=0 and IsHidden=0')
    if ($searchResult.ResultCode -ne 2) { throw 'Incomplete Windows Update search' }
    $Updates = $searchResult.Updates

    return $Updates | ForEach-Object {
        [string[]]$updateCves = @()
        try { $updateCves = @($_.CveIDs | Where-Object { $_ -match '^CVE-[0-9]{4}-[0-9]{4,}$' } | Sort-Object -Unique) } catch { }
        [PSCustomObject]@{
            Revision       = $_.Identity.RevisionNumber
            KBs            = @($_.KBArticleIDs | ForEach-Object { "KB$_" })
            CveIds         = $updateCves
            # installUpdate installs a single update by this id.
            Id             = $_.Identity.UpdateID
            Title          = $_.Title
            IsDownloaded   = $_.IsDownloaded
            RebootRequired = $_.RebootRequired
        }
    }
}

function Install-WindowsUpdate {
    # Returns log lines. ResultCode: 2 succeeded, 3 succeeded with errors, 4 failed, 5 aborted.
    # -UpdateId installs only that update; -OnProgress gets the percent (0-100) and a message;
    # $State.Failures collects what failed, $State.Restart is set when a restart is needed.
    param (
        [string]
        $UpdateId,
        [scriptblock]
        $OnProgress = {},
        [hashtable]
        $State = @{ Failures = [System.Collections.ArrayList]@() }
    )

    $results = @{ 0 = 'not started'; 1 = 'in progress'; 2 = 'succeeded'; 3 = 'succeeded with errors'; 4 = 'failed'; 5 = 'aborted' }
    # The code is what to search for; the common ones are named.
    $describe = {
        param ([int]$HResult)
        if (-not $HResult) { return '' }
        $code = '0x{0:X8}' -f $HResult
        $known = @{
            '0x80240016' = 'another installation is running'; '0x80240017' = 'not applicable to this device'
            '0x8024001E' = 'Windows Update is shutting down'; '0x80240022' = 'all updates failed'
            '0x8024200B' = 'the installer of the update failed'; '0x80070005' = 'access denied'
            '0x80070643' = 'the installer failed (MSI)'; '0x800F0922' = 'not enough space in the system reserved partition, or the network failed'
            '0x80070070' = 'not enough disk space'; '0x8024402C' = 'the update server is not reachable'
            '0x80072EFD' = 'the update server is not reachable'; '0x80072EE2' = 'the connection to the update server timed out'
            '0x80240FFF' = 'unexpected Windows Update error'; '0x8024A105' = 'Windows Update needs a restart first'
        }
        if ($known[$code]) { " ($code, $($known[$code]))" } else { " ($code)" }
    }
    $Session = New-Object -ComObject Microsoft.Update.Session
    try { $Session.ClientApplicationID = 'HeimGuard agent' } catch { }
    # Software and drivers (the list shows both: "Intel net Driver Update", "NVIDIA Display Driver
    # Update"), without the hidden ones.
    $found = $Session.CreateUpdateSearcher().Search('IsInstalled=0 and IsHidden=0').Updates
    $Updates = New-Object -ComObject Microsoft.Update.UpdateColl
    $waiting = @()
    foreach ($update in $found) {
        if ($UpdateId -and $update.Identity.UpdateID -ne $UpdateId) { continue }
        if ($update.RebootRequired) {
            # Installed already, Windows lists it until the restart finishes it.
            $waiting += $update.Title
            continue
        }
        # CanRequestUserInput is set for many drivers and vendor packages (NVIDIA, Intel, firmware):
        # with ForceQuiet they install without a window, as Windows Update itself installs them as
        # SYSTEM. One that really needs a person fails and says so in its result.
        if (-not $update.EulaAccepted) { $update.AcceptEula() }
        $Updates.Add($update) | Out-Null
    }
    if ($waiting) {
        "Windows Update: installed, waiting for a restart: $($waiting -join '; ')"
        $State.Restart = $true
    }
    if ($Updates.Count -eq 0) {
        if ($UpdateId -and -not $waiting -and $State.Failures.Count -eq 0) {
            'Windows Update: the update is not offered anymore (installed or replaced)'
            [void]$State.Failures.Add('The update is not offered by Windows Update anymore (installed or replaced), the list is collected again')
        } elseif (-not $waiting) {
            'Windows Update: nothing to install'
        }
        return
    }
    "Windows Update: $($Updates.Count) update(s): $(@($Updates | ForEach-Object { $_.Title }) -join '; ')"

    # Windows installs on its own too: one installation at a time, wait for it (30 min at most).
    $Installer = $Session.CreateUpdateInstaller()
    $deadline = (Get-Date).AddMinutes(30)
    if ($Installer.IsBusy) {
        'Windows Update: another installation is running, waiting for it'
        & $OnProgress 0 'Windows Update: waiting for another installation'
        while ($Installer.IsBusy -and (Get-Date) -lt $deadline) { Start-Sleep -Seconds 10 }
    }

    & $OnProgress 0 'Windows Update: downloading'
    $Downloader = $Session.CreateUpdateDownloader()
    $Downloader.Updates = $Updates
    # In the foreground: the default background download is throttled and can take hours.
    try { $Downloader.Priority = 3 } catch { }
    try {
        $download = $Downloader.Download()
        "Windows Update: download $($results[[int]$download.ResultCode])"
    }
    catch {
        "Windows Update: download failed: $($_.Exception.Message)"
        [void]$State.Failures.Add("Windows Update: download failed$(& $describe $_.Exception.HResult)")
        return
    }

    # One by one, so the progress moves with each installed update.
    $reboot = $false
    for ($i = 0; $i -lt $Updates.Count; $i++) {
        $update = $Updates.Item($i)
        if (-not $update.IsDownloaded) {
            $hresult = try { $download.GetUpdateResult($i).HResult } catch { 0 }
            "Windows Update: $($update.Title): not downloaded$(& $describe $hresult)"
            [void]$State.Failures.Add("$($update.Title): download failed$(& $describe $hresult)")
            continue
        }
        & $OnProgress (30 + [int](70 * $i / $Updates.Count)) "Windows Update: installing $($update.Title)"
        $single = New-Object -ComObject Microsoft.Update.UpdateColl
        $single.Add($update) | Out-Null
        $Installer = $Session.CreateUpdateInstaller()
        # Never wait for a prompt or a source medium.
        try { $Installer.ForceQuiet = $true } catch { }
        try { $Installer.AllowSourcePrompts = $false } catch { }
        $Installer.Updates = $single
        $hresult = 0
        try {
            $install = $Installer.Install()
            $code = [int]$install.ResultCode
            $hresult = try { $install.GetUpdateResult(0).HResult } catch { 0 }
            if ($install.RebootRequired) { $reboot = $true }
        }
        catch {
            $code = 4
            $hresult = $_.Exception.HResult
            "Windows Update: $($update.Title): $($_.Exception.Message)"
        }
        if ($code -ne 2) {
            "Windows Update: $($update.Title): $($results[$code])$(& $describe $hresult)"
            if ($code -ne 3) { [void]$State.Failures.Add("$($update.Title): $($results[$code])$(& $describe $hresult)") }
        }
    }
    if ($reboot) { $State.Restart = $true }
    & $OnProgress 100 'Windows Update: done'
    "Windows Update: install finished$(if ($reboot) { ', restart required' })"
}

function Test-PowerShellRuns {
    # Whether this pwsh starts the way the agent starts it (-NoLogo -NoProfile -NonInteractive with a
    # script file, and -EncodedCommand as its jobs do) and has what the agent needs (WebSocket, HTTP,
    # JSON, SHA-256). A broken release (7.7.0 aborts with a core dump on some systems) must not replace
    # the one that works. Returns $null when it works, else what went wrong.
    param (
        [Parameter(Mandatory = $true)]
        [string]
        $Path
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return "$Path does not exist" }
    $code = @'
$ErrorActionPreference = 'Stop'
$null = [System.Net.WebSockets.ClientWebSocket]::new()
$null = [System.Net.Http.HttpClient]::new()
$null = [System.Security.Cryptography.SHA256]::Create()
$null = ConvertFrom-Json (ConvertTo-Json @{ a = 1 } -Compress)
"MDM-OK $($PSVersionTable.PSVersion)"
'@
    $file = Join-Path ([System.IO.Path]::GetTempPath()) "mdm-pwsh-test-$([guid]::NewGuid().ToString('N')).ps1"
    Set-Content -Path $file -Value $code -Encoding UTF8
    try {
        $encoded = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($code))
        foreach ($arguments in @(@('-NoLogo', '-NoProfile', '-NonInteractive', '-File', $file), @('-NoProfile', '-NonInteractive', '-EncodedCommand', $encoded))) {
            $out = [System.IO.Path]::GetTempFileName()
            $err = [System.IO.Path]::GetTempFileName()
            try {
                $process = Start-Process -FilePath $Path -ArgumentList $arguments -RedirectStandardOutput $out -RedirectStandardError $err -NoNewWindow -PassThru
                if (-not $process.WaitForExit(90000)) {
                    try { $process.Kill() } catch { }
                    return 'it did not finish in 90 seconds'
                }
                $text = "$(Get-Content -Path $out -Raw -ErrorAction SilentlyContinue)"
                if ($process.ExitCode -ne 0 -or $text -notmatch 'MDM-OK ') {
                    $tail = (@(Get-Content -Path $err, $out -ErrorAction SilentlyContinue | Where-Object { $_ -match '\S' } | Select-Object -Last 2) -join ' | ')
                    return "exit code $($process.ExitCode) with $($arguments[2..3] -join ' ')$(if ($tail) { ": $tail" })"
                }
            }
            finally { Remove-Item -Path $out, $err -Force -ErrorAction SilentlyContinue }
        }
        return $null
    }
    finally { Remove-Item -Path $file -Force -ErrorAction SilentlyContinue }
}

function Get-BadPowerShellVersions {
    # The releases an earlier update refused (they did not start here): not tried again every hour.
    param ([string]$Path)

    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return @() }
    try { return @(Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json | ForEach-Object { "$_" }) } catch { return @() }
}

function Add-BadPowerShellVersion {
    param ([string]$Path, [string]$Version)

    if (-not $Path) { return }
    try { @(@(Get-BadPowerShellVersions -Path $Path) + $Version | Select-Object -Unique -Last 20) | ConvertTo-Json -Compress | Set-Content -LiteralPath $Path -Encoding UTF8 } catch { }
}

function Test-PendingFileRename {
    # Whether Windows replaces files under the directory only at the next start (PendingFileRenameOperations):
    # an installer could not replace them because they were in use.
    param ([string]$Path)

    if (-not $Path) { return $false }
    try {
        $pending = @((Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction Stop).PendingFileRenameOperations)
    }
    catch { return $false }
    $prefix = '\??\' + $Path.TrimEnd('\') + '\'
    return [bool](@($pending | Where-Object { "$_".StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase) }).Count)
}

function Install-PowerShellRelease {
    # Installs a PowerShell 7 release from GitHub (installations no package manager knows about).
    # The download is checked against the release's hashes.sha256. Linux: the .deb when the
    # powershell package is installed (amd64), otherwise the tar.gz replaces the directory of
    # the installed pwsh. Windows: the MSI. Returns log lines; failures go to $State.Failures.
    param (
        [Parameter(Mandatory = $true)]
        [string]
        $Version,
        [bool]
        $OnLinux,
        [hashtable]
        $State = @{ Failures = [System.Collections.ArrayList]@() },
        # The releases that did not start here (Get-BadPowerShellVersions): this one is added to them when it does not.
        [string]
        $BadVersionsPath = ''
    )

    if ($Version -notmatch '^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,4}$') {
        [void]$State.Failures.Add("PowerShell: invalid version '$Version'")
        return
    }
    $pwsh = @(Get-PowerShellHosts -OnLinux $OnLinux | Where-Object { $_.Edition -eq 'PowerShell 7' }) | Select-Object -First 1
    if (-not $pwsh) {
        [void]$State.Failures.Add('PowerShell 7 is not installed')
        return
    }
    switch (Get-PowerShellManager -Path $pwsh.Path -OnLinux $OnLinux) {
        'snap' {
            # Read-only: the snap is refreshed instead (it may not have this version yet).
            $output = @(snap refresh powershell 2>&1 | ForEach-Object { "$_" })
            if ($LASTEXITCODE) { [void]$State.Failures.Add("PowerShell: snap refresh powershell exit $LASTEXITCODE, $((@($output) | Select-Object -Last 2) -join ' | ')"); return }
            $installed = "$(& $pwsh.Path -NoProfile -NonInteractive -Command '$PSVersionTable.PSVersion.ToString()' 2>$null)".Trim()
            "PowerShell: installed from snap, snap refresh: $((@($output) | Select-Object -Last 1)) (version $installed)"
            if ($installed -ne $Version) {
                [void]$State.Failures.Add("PowerShell is installed from snap, which has $installed, not $Version yet: snap updates it once the release is there")
            }
            return
        }
        'store' {
            [void]$State.Failures.Add('PowerShell is installed from the Microsoft Store, which updates it')
            return
        }
    }
    $base = "https://github.com/PowerShell/PowerShell/releases/download/v$Version"
    $machine = if ($OnLinux) { "$(uname -m)" } else { "$env:PROCESSOR_ARCHITECTURE" }
    $arch = switch -Regex ($machine) { '^(x86_64|AMD64)$' { 'x64' } '^(aarch64|arm64|ARM64)$' { 'arm64' } default { $null } }
    if (-not $arch) {
        [void]$State.Failures.Add("PowerShell: architecture '$machine' is not supported")
        return
    }
    $realPath = if ($OnLinux) { "$(readlink -f $pwsh.Path)" } else { $pwsh.Path }
    $dir = Split-Path -Path $realPath -Parent
    $asset = if ($OnLinux) {
        $deb = if ($arch -eq 'x64' -and (Get-Command -Name dpkg-query -ErrorAction SilentlyContinue)) { "$(dpkg-query -W -f='${Status}' powershell 2>$null)" -match 'install ok installed' }
        if ($deb) { "powershell_$Version-1.deb_amd64.deb" } else { "powershell-$Version-linux-$arch.tar.gz" }
    } else {
        "PowerShell-$Version-win-$arch.msi"
    }

    $temp = Join-Path ([System.IO.Path]::GetTempPath()) "mdm-pwsh-$([guid]::NewGuid().ToString('N'))"
    New-Item -ItemType Directory -Path $temp -Force | Out-Null
    try {
        $file = Join-Path $temp $asset
        $ProgressPreference = 'SilentlyContinue'
        Invoke-WebRequest -Uri "$base/$asset" -OutFile $file -UseBasicParsing -TimeoutSec 600
        # The list is UTF-16 in some releases (7.6), ASCII in others: read it by its byte order mark.
        $hashFile = Join-Path $temp 'hashes.sha256'
        Invoke-WebRequest -Uri "$base/hashes.sha256" -OutFile $hashFile -UseBasicParsing -TimeoutSec 60
        $reader = New-Object System.IO.StreamReader($hashFile, [System.Text.Encoding]::UTF8, $true)
        try { $hashes = $reader.ReadToEnd() } finally { $reader.Dispose() }
        $expected = foreach ($line in ($hashes -split "`r?`n")) { if ($line.Trim() -match "^([0-9a-fA-F]{64})\s+\*?$([regex]::Escape($asset))$") { $Matches[1] } }
        if (-not $expected) {
            [void]$State.Failures.Add("PowerShell ${Version}: $asset is not listed in the release hashes")
            return
        }
        $actual = (Get-FileHash -Path $file -Algorithm SHA256).Hash
        if ($actual -ne "$(@($expected)[0])".ToUpperInvariant()) {
            [void]$State.Failures.Add("PowerShell ${Version}: $asset does not match the release hashes (SHA-256 $actual)")
            return
        }
        "PowerShell ${Version}: $asset downloaded, SHA-256 verified"

        if ($asset -like '*.deb') {
            # Unpacked beside it first and tried: a release that does not start never replaces the one that does.
            $stage = Join-Path $temp 'deb'
            New-Item -ItemType Directory -Path $stage -Force | Out-Null
            $unpack = @(dpkg-deb -x $file $stage 2>&1 | ForEach-Object { "$_" })
            if ($LASTEXITCODE) { [void]$State.Failures.Add("PowerShell ${Version}: dpkg-deb -x exit $LASTEXITCODE, $((@($unpack) | Select-Object -Last 2) -join ' | ')"); return }
            $trial = Get-ChildItem -Path $stage -Filter pwsh -File -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
            $problem = if ($trial) { Test-PowerShellRuns -Path $trial.FullName } else { 'no pwsh in the package' }
            if ($problem) {
                Add-BadPowerShellVersion -Path $BadVersionsPath -Version $Version
                [void]$State.Failures.Add("PowerShell ${Version} was not installed, it does not start here ($problem); the installed one stays")
                return
            }
            # The installed one is kept, in case the installed release fails (a copy: dpkg owns the files).
            $backup = "$dir.mdm-old"
            Remove-Item -Path $backup -Recurse -Force -ErrorAction SilentlyContinue
            $neededMb = [int][Math]::Ceiling((@(Get-ChildItem -Path $dir -Recurse -File -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum)[0].Sum) * 1.2 / 1MB)
            $freeKb = "$(df -Pk (Split-Path -Path $dir -Parent) 2>$null | Select-Object -Last 1)" -split '\s+' | Select-Object -Index 3
            $kept = $false
            if ($freeKb -match '^\d+$' -and [long]$freeKb / 1024 -gt $neededMb) {
                cp -a $dir $backup 2>$null
                $kept = $LASTEXITCODE -eq 0
            }
            $env:DEBIAN_FRONTEND = 'noninteractive'
            $output = @(apt-get -o DPkg::Lock::Timeout=600 -y -q install $file 2>&1 | ForEach-Object { "$_" })
            if ($LASTEXITCODE) {
                Remove-Item -Path $backup -Recurse -Force -ErrorAction SilentlyContinue
                [void]$State.Failures.Add("PowerShell ${Version}: apt-get install exit $LASTEXITCODE, $((@($output) | Select-Object -Last 2) -join ' | ')")
                return
            }
            $problem = Test-PowerShellRuns -Path $pwsh.Path
            if ($problem) {
                Add-BadPowerShellVersion -Path $BadVersionsPath -Version $Version
                if ($kept) {
                    # The files of the previous release back (the package list of dpkg still names the new one).
                    Remove-Item -Path $dir -Recurse -Force -ErrorAction SilentlyContinue
                    Move-Item -Path $backup -Destination $dir
                    [void]$State.Failures.Add("PowerShell ${Version} does not start here ($problem): the previous release was put back. dpkg still lists the new one: sudo apt-get install --reinstall powershell=<previous> or wait for a fixed release")
                } else {
                    [void]$State.Failures.Add("PowerShell ${Version} does not start here ($problem) and there was no room to keep the previous release: reinstall it by hand")
                }
                return
            }
            Remove-Item -Path $backup -Recurse -Force -ErrorAction SilentlyContinue
        } elseif ($asset -like '*.tar.gz') {
            # Unpacked next to the installation, then swapped in: running pwsh processes keep
            # their open files.
            $new = "$dir.mdm-new"
            Remove-Item -Path $new, "$dir.mdm-old" -Recurse -Force -ErrorAction SilentlyContinue
            # Unpacked it is about three times the archive (7.6: 75 MB -> 200 MB), next to the
            # installed one until the swap.
            $parent = Split-Path -Path $dir -Parent
            $neededMb = [int][Math]::Ceiling((Get-Item -Path $file).Length * 3.5 / 1MB)
            $freeKb = "$(df -Pk $parent 2>$null | Select-Object -Last 1)" -split '\s+' | Select-Object -Index 3
            if ($freeKb -match '^\d+$' -and [long]$freeKb / 1024 -lt $neededMb) {
                [void]$State.Failures.Add("PowerShell ${Version}: not enough disk space in ${parent}: $([int]([long]$freeKb / 1024)) MB free, about $neededMb MB needed")
                return
            }
            New-Item -ItemType Directory -Path $new -Force | Out-Null
            $output = @(tar -xzf $file -C $new 2>&1 | ForEach-Object { "$_" })
            $code = $LASTEXITCODE
            if ($code -or -not (Test-Path -Path "$new/pwsh")) {
                $reason = if ($code) { "tar exit $code" } else { 'no pwsh in the archive' }
                $tail = (@($output | Where-Object { $_.Trim() }) | Select-Object -Last 2) -join ' | '
                [void]$State.Failures.Add("PowerShell ${Version}: unpacking into $new failed ($reason)$(if ($tail) { ": $tail" })")
                Remove-Item -Path $new -Recurse -Force -ErrorAction SilentlyContinue
                return
            }
            chmod +x "$new/pwsh"
            $problem = Test-PowerShellRuns -Path "$new/pwsh"
            if ($problem) {
                Remove-Item -Path $new -Recurse -Force -ErrorAction SilentlyContinue
                Add-BadPowerShellVersion -Path $BadVersionsPath -Version $Version
                [void]$State.Failures.Add("PowerShell ${Version} was not installed, it does not start here ($problem); the installed one stays")
                return
            }
            Move-Item -Path $dir -Destination "$dir.mdm-old"
            Move-Item -Path $new -Destination $dir
            $problem = Test-PowerShellRuns -Path $pwsh.Path
            if ($problem) {
                Remove-Item -Path $dir -Recurse -Force -ErrorAction SilentlyContinue
                Move-Item -Path "$dir.mdm-old" -Destination $dir
                Add-BadPowerShellVersion -Path $BadVersionsPath -Version $Version
                [void]$State.Failures.Add("PowerShell ${Version} does not start here ($problem): the previous release was put back")
                return
            }
            Remove-Item -Path "$dir.mdm-old" -Recurse -Force -ErrorAction SilentlyContinue
        } else {
            $msiCode = Invoke-Msiexec -File $file -Display '/quiet'
            # 3010: installed, a restart completes it.
            if ($msiCode -notin 0, 3010) { [void]$State.Failures.Add("PowerShell ${Version}: msiexec $(if ($msiCode -eq -1) { 'did not finish within 30 minutes and was ended' } else { "exit $msiCode" })"); return }
            # Files in use (the agent runs from this installation) are replaced only by the restart: until then the
            # directory mixes both releases and pwsh can crash (ParseCommandLine). It is not started before the restart.
            $pending = $msiCode -eq 3010 -or (Test-PendingFileRename -Path $dir)
            if ($pending) {
                "PowerShell ${Version}: installed, the restart of the device finishes it"
                $State.Restart = $true
                $State.PowerShellPending = $true
                return
            }
        }

        if (-not $OnLinux) {
            # Windows has no copy of the previous release to put back: it is told at least.
            $problem = Test-PowerShellRuns -Path $pwsh.Path
            if ($problem) {
                Add-BadPowerShellVersion -Path $BadVersionsPath -Version $Version
                [void]$State.Failures.Add("PowerShell ${Version} was installed but does not start here ($problem): install the previous release")
                return
            }
        }
        $installed = "$(& $pwsh.Path -NoProfile -NonInteractive -Command '$PSVersionTable.PSVersion.ToString()' 2>$null)".Trim()
        if ($installed -ne $Version) {
            [void]$State.Failures.Add("PowerShell: version $installed after installing $Version")
            return
        }
        "PowerShell: updated to $Version"
        $State.RestartAgent = $PSVersionTable.PSEdition -eq 'Core'
    }
    catch {
        [void]$State.Failures.Add("PowerShell ${Version}: $($_.Exception.Message)")
    }
    finally {
        Remove-Item -Path $temp -Recurse -Force -ErrorAction SilentlyContinue
    }
}

function Get-ChromeInstall {
    # The Google Chrome installed for all users on this device: its version (the one Google Update
    # keeps), its program and its architecture ('x64', 'x86', 'arm64'); $null when there is none. A
    # Chrome installed for one user only is not seen here (the agent runs as SYSTEM).
    $guid = '{8A69D345-D564-463c-AFF1-A69D9E530F96}'
    $path = "$((Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\chrome.exe' -ErrorAction SilentlyContinue).'(default)')".Trim('"')
    if (-not $path -or -not (Test-Path -LiteralPath $path -PathType Leaf)) { return $null }
    $version = $null
    foreach ($root in 'HKLM:\SOFTWARE\Google\Update\Clients', 'HKLM:\SOFTWARE\WOW6432Node\Google\Update\Clients') {
        $value = (Get-ItemProperty -Path "$root\$guid" -Name pv -ErrorAction SilentlyContinue).pv
        if ($value) { $version = "$value"; break }
    }
    if (-not $version) { $version = "$((Get-Item -LiteralPath $path).VersionInfo.ProductVersion)" }
    if ($version -notmatch '^[0-9]+(\.[0-9]+){3}$') { return $null }
    $arch = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'arm64' } elseif ($path -like '*Program Files (x86)*') { 'x86' } else { 'x64' }
    return @{ Version = $version; Path = $path; Arch = $arch }
}

function Get-ChromeUpdate {
    # The update of the Google Chrome of all users: it is outdated when Google's version history has
    # a newer stable release. winget offers it where there is winget (and the Chrome manifest is
    # current); servers have none, and the version of winget lags behind: Chrome is not listed twice.
    param ($Known)

    $chrome = Get-ChromeInstall
    if (-not $chrome -or @($Known | Where-Object { "$($_.Id)" -eq 'Google.Chrome' })) {
        return
    }
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $platform = switch ($chrome.Arch) { 'x86' { 'win' } 'arm64' { 'win_arm64' } default { 'win64' } }
    $page = Invoke-RestMethod -Uri "https://versionhistory.googleapis.com/v1/chrome/platforms/$platform/channels/stable/versions?orderBy=version%20desc&pageSize=1" -TimeoutSec 30
    $latest = "$(@($page.versions)[0].version)"
    if ($latest -notmatch '^[0-9]+(\.[0-9]+){3}$') { return }
    if ([version]$latest -gt [version]$chrome.Version) {
        [PSCustomObject]@{ Id = 'Google.Chrome'; Version = $chrome.Version; Avaliable = $latest; Source = 'google.com/chrome' }
    }
}

function Install-ChromeRelease {
    # Installs the current stable Google Chrome for all users from Google's enterprise MSI: where winget
    # is not there (servers) or does not have the release yet. The MSI is checked for the signature of
    # Google before it runs. Google serves the release it rolls out now, which may be one behind the newest
    # (a staged rollout): it is enough that Chrome is newer than it was. Returns log lines; failures go to
    # $State.Failures.
    param (
        [Parameter(Mandatory = $true)]
        [string]
        $Version,
        [hashtable]
        $State = @{ Failures = [System.Collections.ArrayList]@() }
    )

    if ($Version -notmatch '^[0-9]{1,4}(\.[0-9]{1,5}){3}$') {
        [void]$State.Failures.Add("Google Chrome: invalid version '$Version'")
        return
    }
    $chrome = Get-ChromeInstall
    if (-not $chrome) {
        [void]$State.Failures.Add('Google Chrome is not installed for all users')
        return
    }
    $asset = switch ($chrome.Arch) { 'x86' { 'googlechromestandaloneenterprise.msi' } 'arm64' { 'googlechromestandaloneenterprise_arm64.msi' } default { 'googlechromestandaloneenterprise64.msi' } }
    $temp = Join-Path ([System.IO.Path]::GetTempPath()) "mdm-chrome-$([guid]::NewGuid().ToString('N'))"
    New-Item -ItemType Directory -Path $temp -Force | Out-Null
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        $file = Join-Path $temp $asset
        $ProgressPreference = 'SilentlyContinue'
        Invoke-WebRequest -Uri "https://dl.google.com/dl/chrome/install/$asset" -OutFile $file -UseBasicParsing -TimeoutSec 900
        $signature = Get-AuthenticodeSignature -FilePath $file
        if ($signature.Status -ne 'Valid' -or "$($signature.SignerCertificate.Subject)" -notmatch '(^|, )O=Google LLC(,|$)') {
            [void]$State.Failures.Add("Google Chrome ${Version}: $asset is not signed by Google LLC (signature: $($signature.Status), $($signature.SignerCertificate.Subject))")
            return
        }
        "Google Chrome: $asset downloaded, signed by Google LLC"

        $msiCode = Invoke-Msiexec -File $file -Display '/qn'
        # 3010: installed, a restart completes it.
        if ($msiCode -notin 0, 3010) {
            [void]$State.Failures.Add("Google Chrome ${Version}: msiexec $(if ($msiCode -eq -1) { 'did not finish within 30 minutes and was ended' } else { "exit $msiCode" })")
            return
        }
        $after = Get-ChromeInstall
        if (-not $after -or [version]$after.Version -le [version]$chrome.Version) {
            [void]$State.Failures.Add("Google Chrome: version $(if ($after) { $after.Version } else { 'unknown' }) after installing the MSI, it was $($chrome.Version)")
            return
        }
        $note = if ([version]$after.Version -lt [version]$Version) { " (the newest stable is $Version, Google serves this one while it rolls it out)" } else { '' }
        "Google Chrome: updated $($chrome.Version) -> $($after.Version)$note"
        if (Get-Process -Name chrome -ErrorAction SilentlyContinue) {
            'Google Chrome: windows that are open keep running the old version until they are restarted'
        }
    }
    catch {
        [void]$State.Failures.Add("Google Chrome ${Version}: $($_.Exception.Message)")
    }
    finally {
        Remove-Item -Path $temp -Recurse -Force -ErrorAction SilentlyContinue
    }
}

function Invoke-Msiexec {
    # msiexec /i with a time limit: an installer that waits for a window or a locked file never ends by
    # itself and would keep the update job, and every update after it, waiting for good. Returns the exit
    # code, -1 when it was ended after the limit.
    param (
        [Parameter(Mandatory = $true)]
        [string]
        $File,
        [string]
        $Display = '/qn',
        [int]
        $TimeoutMinutes = 30
    )

    $process = Start-Process -FilePath msiexec.exe -ArgumentList @('/i', "`"$File`"", $Display, '/norestart') -PassThru
    # Without the handle ExitCode stays empty in Windows PowerShell.
    $null = $process.Handle
    if (-not $process.WaitForExit($TimeoutMinutes * 60000)) {
        & taskkill.exe /PID $process.Id /T /F 2>&1 | Out-Null
        return -1
    }
    return $process.ExitCode
}

function Test-PendingReboot {
    if (Get-ChildItem "HKLM:\Software\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending" -EA Ignore) {
        return $true
    }
    if (Get-Item "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired" -EA Ignore) {
        return $true
    }
    if (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager" -Name PendingFileRenameOperations -EA Ignore) {
        return $true
    }
    try {
        $util = [wmiclass]"\\.\root\ccm\clientsdk:CCM_ClientUtilities"
        $status = $util.DetermineIfRebootPending()
        if (( $null -ne $status) -and $status.RebootPending) {
            return $true
        }
    }
    catch {
    }

    return $false
}

function Get-AgentServices {
    # Running services and the ones that should run but do not (automatic but stopped, failed).
    if ($OnLinux) {
        # unit load active sub description
        systemctl list-units --type=service --all --plain --no-legend --no-pager 2>$null | ForEach-Object {
            $parts = $_.Trim() -split '\s+', 5
            if ($parts.Count -ge 4 -and $parts[1] -eq 'loaded' -and ($parts[3] -eq 'running' -or $parts[2] -eq 'failed')) {
                [PSCustomObject]@{
                    Name        = $parts[0] -replace '\.service$', ''
                    DisplayName = if ($parts.Count -eq 5) { $parts[4] } else { '' }
                    State       = if ($parts[2] -eq 'failed') { 'failed' } else { 'running' }
                    StartType   = $null
                }
            }
        }
        return
    }

    Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Running' -or ($_.StartType -eq 'Automatic' -and $_.Status -eq 'Stopped') } | ForEach-Object {
        [PSCustomObject]@{
            Name        = $_.Name
            DisplayName = $_.DisplayName
            State       = if ($_.Status -eq 'Running') { 'running' } else { 'stopped' }
            StartType   = "$($_.StartType)".ToLowerInvariant()
        }
    }
}

function Test-DockerInstalled {
    # The CLI alone (docker-ce-cli, a Docker Desktop that is not running, a leftover) is not Docker:
    # the engine must be reachable at its default endpoint or one set in DOCKER_HOST.
    if (-not (Get-Command -Name docker -CommandType Application -ErrorAction SilentlyContinue)) {
        return $false
    }
    if ($env:DOCKER_HOST) {
        return $true
    }
    if ($OnLinux) {
        return (Test-Path -Path /var/run/docker.sock) -or (Test-Path -Path /run/docker.sock)
    }

    return Test-Path -Path '\\.\pipe\docker_engine'
}

function Get-DockerContainerRefs {
    # The image a container was created from, as written when it was created ("gitea/gitea:latest"), and the ID of the image it runs:
    # name -> @{ Image; ImageId }. `docker ps` shows the ID instead of the name once the tag points at another image (after a pull), so
    # the name is read from `docker inspect` (agents 1.52.1+). One call for all containers.
    [hashtable]$refs = @{}
    [string[]]$ids = @(docker ps --all --quiet --no-trunc 2>$null | Where-Object { $_ -is [string] -and $_.Trim() } | ForEach-Object { $_.Trim() })
    if ($LASTEXITCODE -ne 0 -or $ids.Count -eq 0) { return $refs }
    foreach ($line in @(docker inspect --format '{{.Name}}|{{.Config.Image}}|{{.Image}}' @ids 2>$null)) {
        [string[]]$parts = "$line".Trim() -split '\|', 3
        if ($parts.Count -eq 3 -and $parts[1]) { $refs[$parts[0].TrimStart('/')] = @{ Image = $parts[1]; ImageId = $parts[2] } }
    }

    return $refs
}

function Get-DockerContainers {
    # Only when Docker is installed; one call to the local daemon, no per-container requests.
    if (-not (Test-DockerInstalled)) {
        return $null
    }

    $output = @(docker ps --all --no-trunc --format '{{json .}}' 2>&1)
    if ($LASTEXITCODE -ne 0) {
        return @{ error = (($output | Select-Object -First 1) -as [string]).Trim() }
    }

    [hashtable]$refs = Get-DockerContainerRefs
    return @{
        containers = @($output | Where-Object { $_ -is [string] -and $_.StartsWith('{') } | ForEach-Object {
                $container = $_ | ConvertFrom-Json
                [string]$image = "$($container.Image)"
                [bool]$outdated = $false
                if ($refs.ContainsKey("$($container.Names)")) {
                    $ref = $refs["$($container.Names)"]
                    $image = $ref.Image
                    # The tag was pulled again (or by another container): the image the container runs is not the one of its tag anymore.
                    [string]$current = "$(@(docker image inspect --format '{{.Id}}' $image 2>$null)[0])"
                    $outdated = $LASTEXITCODE -eq 0 -and $current -ne '' -and $current -ne $ref.ImageId
                }
                $item = [PSCustomObject]@{
                    Name    = $container.Names
                    Image   = $image
                    State   = $container.State
                    Status  = $container.Status
                    Ports   = $container.Ports
                    Created = $container.CreatedAt
                }
                # ImageUpdate true: a pulled image waits for the recreation (agents 1.52.1+); the registry check never turns it off.
                if ($outdated) { $item | Add-Member -NotePropertyName ImageUpdate -NotePropertyValue $true }
                $item
            })
    }
}

function ConvertFrom-DockerReference {
    # "nginx", "user/app:1.2", "ghcr.io/acme/app:latest", "localhost:5000/app" -> the registry API host, the repository and the tag.
    param (
        [Parameter(Mandatory = $true)]
        [string]$Reference
    )

    [string]$name = $Reference
    [string]$tag = 'latest'
    if ($Reference -match '^(?<name>.+?):(?<tag>[^:/]+)$') { $name = $Matches['name']; $tag = $Matches['tag'] }
    [string[]]$parts = $name -split '/'
    [string]$registry = 'registry-1.docker.io'
    [string]$repository = $name
    if ($parts.Count -gt 1 -and ($parts[0] -match '[.:]' -or $parts[0] -eq 'localhost')) {
        $registry = $parts[0]
        $repository = $parts[1..($parts.Count - 1)] -join '/'
        if ($registry -in 'docker.io', 'index.docker.io') { $registry = 'registry-1.docker.io' }
    }
    if ($registry -eq 'registry-1.docker.io' -and -not $repository.Contains('/')) { $repository = "library/$repository" }

    return @{ Registry = $registry; Repository = $repository; Tag = $tag }
}

function Get-DockerRegistryDigest {
    # The digest the registry serves for a tag (agents 1.46.0+): one HEAD request of the manifest (nothing is pulled), with the anonymous
    # token the registry asks for. $null when it cannot be told: a private image, no network, a registry that wants a login.
    param (
        [Parameter(Mandatory = $true)]
        [string]$Registry,
        [Parameter(Mandatory = $true)]
        [string]$Repository,
        [Parameter(Mandatory = $true)]
        [string]$Tag
    )

    [string]$uri = "https://$Registry/v2/$Repository/manifests/$Tag"
    [hashtable]$headers = @{ Accept = 'application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json' }
    for ([int]$attempt = 0; $attempt -lt 2; $attempt++) {
        $response = Invoke-WebRequest -Uri $uri -Method Head -Headers $headers -SkipHttpErrorCheck -TimeoutSec 15 -ErrorAction Stop
        if ([int]$response.StatusCode -eq 200) {
            [string]$served = "$(@($response.Headers['Docker-Content-Digest'])[0])"
            if ($served -match '^sha256:[0-9a-f]{64}$') { return $served }
            return $null
        }
        if ([int]$response.StatusCode -ne 401 -or $attempt -gt 0) { return $null }

        [string]$challenge = "$(@($response.Headers['WWW-Authenticate'])[0])"
        if ($challenge -notmatch '^Bearer\s' -or $challenge -notmatch 'realm="(?<realm>https://[^"]+)"') { return $null }
        [string]$realm = $Matches['realm']
        [string[]]$query = @()
        if ($challenge -match 'service="(?<service>[^"]+)"') { $query += 'service=' + [uri]::EscapeDataString($Matches['service']) }
        [string]$scope = "repository:${Repository}:pull"
        if ($challenge -match 'scope="(?<scope>[^"]+)"') { $scope = $Matches['scope'] }
        $query += 'scope=' + [uri]::EscapeDataString($scope)
        $answer = Invoke-RestMethod -Uri ($realm + '?' + ($query -join '&')) -TimeoutSec 15 -ErrorAction Stop
        [string]$bearer = if ($answer.token) { "$($answer.token)" } else { "$($answer.access_token)" }
        if (-not $bearer) { return $null }
        $headers['Authorization'] = "Bearer $bearer"
    }

    return $null
}

function Test-DockerImageHasDigest {
    # True when this host has the image of the tag in the version the registry served at the collection (`Remote` of Get-DockerImageUpdates):
    # it was pulled since (by the portal, by hand, by another tool), so the update of the inventory (collected every 6 hours) is done.
    param (
        [Parameter(Mandatory = $true)]
        [string]$Reference,
        [Parameter(Mandatory = $true)]
        [string]$Digest
    )

    [string]$local = (@(docker image inspect --format '{{json .RepoDigests}}' $Reference 2>$null) -join '')
    return $LASTEXITCODE -eq 0 -and $local.Contains($Digest)
}

function Get-DockerImageUpdates {
    # Is a newer image published for the tag a container runs (agents 1.46.0+)? The digest of the tag in the registry is compared with the
    # digests this host has for the image (`RepoDigests`). One item per image: Update true / false; an image that cannot be told (built
    # locally, pinned by digest, private, registry unreachable) has no item. Nothing is pulled and nothing is run in a container.
    if (-not (Get-Command -Name docker -CommandType Application -ErrorAction SilentlyContinue)) { return }

    [string[]]$images = @((Get-DockerContainerRefs).Values | ForEach-Object { $_.Image } | Sort-Object -Unique | Select-Object -First 50)
    if ($LASTEXITCODE -ne 0) { return }
    foreach ($reference in $images) {
        if ($reference -match '^sha256:' -or $reference -match '@sha256:') { continue }
        try {
            [string]$local = (@(docker image inspect --format '{{json .RepoDigests}}' $reference 2>$null) -join '')
            if ($LASTEXITCODE -ne 0) { continue }
            [string[]]$localDigests = @([regex]::Matches($local, '@(sha256:[0-9a-f]{64})') | ForEach-Object { $_.Groups[1].Value })
            if ($localDigests.Count -eq 0) { continue }
            [hashtable]$parsed = ConvertFrom-DockerReference -Reference $reference
            [string]$remote = "$(Get-DockerRegistryDigest -Registry $parsed.Registry -Repository $parsed.Repository -Tag $parsed.Tag)"
            if (-not $remote) { continue }
            [PSCustomObject]@{ Image = $reference; Update = ($localDigests -notcontains $remote); Remote = $remote }
        }
        catch {
            # This image cannot be told now; the next collection tries again.
        }
    }
}

function Get-DiskHealth {
    param (
        # The previous result, reused for disks that are asleep now.
        $Previous
    )

    if ($OnLinux) {
        return Get-LinuxDiskHealth -Previous $Previous
    }

    $disks = @(Get-PhysicalDisk -ErrorAction Stop | ForEach-Object {
            $counter = $_ | Get-StorageReliabilityCounter -ErrorAction SilentlyContinue
            $errors = [long]$counter.ReadErrorsUncorrected + [long]$counter.WriteErrorsUncorrected
            [PSCustomObject]@{
                Device       = "PhysicalDisk$($_.DeviceId)"
                Model        = $_.FriendlyName
                Serial       = "$($_.SerialNumber)".Trim()
                Protocol     = "$($_.BusType)"
                MediaType    = "$($_.MediaType)"
                Size         = [long]$_.Size
                Health       = switch ("$($_.HealthStatus)") { 'Healthy' { 'passed' } 'Unhealthy' { 'failed' } 'Warning' { 'warning' } default { 'unknown' } }
                Temperature  = if ($counter.Temperature) { [int]$counter.Temperature } else { $null }
                PowerOnHours = if ($null -ne $counter.PowerOnHours) { [long]$counter.PowerOnHours } else { $null }
                WearPercent  = if ($null -ne $counter.Wear) { [int]$counter.Wear } else { $null }
                Reallocated  = $null
                Pending      = $null
                MediaErrors  = if ($counter) { $errors } else { $null }
                Standby      = $false
            }
        })

    return @{ disks = $disks }
}

function Get-LinuxDiskHealth {
    param (
        $Previous
    )

    if (-not (Get-Command -Name smartctl -CommandType Application -ErrorAction SilentlyContinue)) {
        return @{ error = 'smartctl not found, install smartmontools (apt install smartmontools).' }
    }

    $scan = (smartctl --scan -j 2>$null | Out-String | ConvertFrom-Json).devices
    $disks = foreach ($device in @($scan)) {
        if (-not $device.name) {
            continue
        }

        # -n standby: do not spin up a sleeping disk just to read its values.
        $result = smartctl -j -n standby -H -A -i -d $device.type $device.name 2>$null | Out-String | ConvertFrom-Json -ErrorAction SilentlyContinue
        if (-not $result) {
            continue
        }

        if ([bool](@($result.smartctl.messages.string) -match 'STANDBY|SLEEP')) {
            $last = @($Previous.disks) | Where-Object { $_.Device -eq $device.name } | Select-Object -First 1
            if ($last) {
                $last.Standby = $true
                $last
            } else {
                [PSCustomObject]@{ Device = $device.name; Model = $null; Serial = $null; Protocol = $device.protocol; MediaType = $null; Size = $null; Health = 'unknown'; Temperature = $null; PowerOnHours = $null; WearPercent = $null; Reallocated = $null; Pending = $null; MediaErrors = $null; Standby = $true }
            }
            continue
        }

        if (-not $result.model_name -and -not $result.serial_number) {
            # No SMART on this device (virtual disks, some USB bridges).
            continue
        }

        $attributes = @{}
        foreach ($attribute in @($result.ata_smart_attributes.table)) {
            if ($attribute) { $attributes[[int]$attribute.id] = $attribute }
        }
        $nvme = $result.nvme_smart_health_information_log
        # SSD wear on ATA: normalized "life left" attributes (Samsung 177, Intel 233, others 231, 202).
        $wear = $null
        foreach ($id in 177, 231, 233, 202) {
            if ($attributes.ContainsKey($id)) { $wear = 100 - [int]$attributes[$id].value; break }
        }
        if ($nvme) { $wear = $nvme.percentage_used }

        [PSCustomObject]@{
            Device       = $device.name
            Model        = $result.model_name
            Serial       = $result.serial_number
            Protocol     = $result.device.protocol
            MediaType    = if ($nvme -or $result.rotation_rate -eq 0) { 'SSD' } elseif ($result.rotation_rate) { 'HDD' } else { $null }
            Size         = $result.user_capacity.bytes
            Health       = if ($null -eq $result.smart_status.passed) { 'unknown' } elseif ($result.smart_status.passed) { 'passed' } else { 'failed' }
            Temperature  = $result.temperature.current
            PowerOnHours = $result.power_on_time.hours
            WearPercent  = $wear
            Reallocated  = if ($attributes.ContainsKey(5)) { [long]$attributes[5].raw.value } else { $null }
            Pending      = if ($attributes.ContainsKey(197)) { [long]$attributes[197].raw.value } else { $null }
            MediaErrors  = if ($nvme) { [long]$nvme.media_errors } elseif ($attributes.ContainsKey(198)) { [long]$attributes[198].raw.value } else { $null }
            Standby      = $false
        }
    }

    return @{ disks = @($disks) }
}

#region Security inventory

# What the security scanner of the portal looks at (agents 1.17.0+, hourly, in a job at idle
# priority): installed software, processes, listening ports, startup items, administrators,
# security settings and the security events since the previous collection. The rules run on the
# server (Security page), the agent only collects; logs go as raw records, parsed by the parser
# rules of the server. Every part is optional: one that fails is left out.

function ConvertTo-SecurityText ($Value, [int]$Max = 1000) {
    $text = "$Value".Trim()
    if ($text.Length -gt $Max) { $text = $text.Substring(0, $Max) }
    if ($text) { $text } else { $null }
}

function Get-DpkgFixedCves {
    # The CVE ids a Debian / Ubuntu package names in its changelog (the entries of the installed version
    # and the ones before it): ",CVE-2026-1,CVE-2026-2," (sorted, with the commas around, so a rule can
    # look for ",CVE-x," and not match a longer id), or $null when there are none or no changelog.
    # Distributions backport a fix without changing the upstream version, so the version alone says
    # nothing; only the head of the changelog (the recent entries) is read.
    param ([string]$Package)

    if ($Package -notmatch '^[a-z0-9][a-z0-9+.\-]*$') { return $null }
    foreach ($name in 'changelog.Debian.gz', 'changelog.gz', 'changelog.Debian', 'changelog') {
        $path = "/usr/share/doc/$Package/$name"
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { continue }
        try {
            $file = [System.IO.File]::OpenRead($path)
            try {
                $source = if ($name -like '*.gz') { New-Object System.IO.Compression.GZipStream($file, [System.IO.Compression.CompressionMode]::Decompress) } else { $file }
                # One buffer for every package: a new 256 KB array per call (a large-object-heap allocation) was most of the
                # garbage of the software scan, and the heap kept its size.
                if (-not $script:CveBuffer) { $script:CveBuffer = New-Object byte[] 262144 }
                [byte[]]$buffer = $script:CveBuffer
                $read = 0
                while ($read -lt $buffer.Length) {
                    $count = $source.Read($buffer, $read, $buffer.Length - $read)
                    if ($count -le 0) { break }
                    $read += $count
                }
            }
            finally { $file.Dispose() }
            $text = [System.Text.Encoding]::UTF8.GetString($buffer, 0, $read)
            $ids = [string[]]@([regex]::Matches($text, 'CVE-\d{4}-\d{4,}', 'IgnoreCase') | ForEach-Object { $_.Value.ToUpperInvariant() } | Select-Object -Unique)
            if ($ids.Count -eq 0) { return $null }
            [Array]::Sort($ids, [System.StringComparer]::Ordinal)
            # At most 4000 characters (the server keeps that much of a field), cut at an id.
            $result = ','
            foreach ($id in $ids) {
                if ($result.Length + $id.Length + 1 -gt 4000) { break }
                $result += "$id,"
            }
            return $result
        }
        catch { }
    }
    return $null
}

function Get-AptPolicy {
    # What `apt-cache policy <packages>` says of the packages (without names it lists only the repositories, not the packages):
    # the Candidate (the version apt would install) and the Origin of the
    # installed version ('Ubuntu', 'Debian', the host of another repository, or 'dpkg/status' when no active repository
    # has it: it was installed from a file, or its repository is gone). {name = @{ Candidate; Origin }}.
    param ([string[]]$Names)

    $env:LC_ALL = 'C'
    # What the repositories call themselves (o= of their release line: Ubuntu, Debian, Docker, Google LLC): "Package files:" of
    # `apt-cache policy` without names, by the line of the repository ("http://x/ubuntu jammy/main amd64 Packages").
    $labels = @{}
    $files = $null
    foreach ($line in @(apt-cache policy 2>$null)) {
        if ($line -match '^\s+-?\d+\s+(\S.*?)\s*$') { $files = $Matches[1] }
        elseif ($files -and $line -match '^\s+release\s+.*\bo=([^,]+)') { $labels[$files] = $Matches[1].Trim(); $files = $null }
    }
    $map = @{}
    $name = $null
    $installed = $null
    $current = $null
    $origin = $null
    $flush = {
        if ($name -and $installed -and $installed -ne '(none)') {
            $map[$name] = @{ Candidate = $candidate; Origin = if ($origin) { $origin } else { 'dpkg/status' } }
        }
    }
    $candidate = $null
    $lines = @()
    # In chunks: the command line of a thousand packages would be long.
    for ($i = 0; $i -lt @($Names).Count; $i += 200) {
        $lines += @(apt-cache policy @(@($Names)[$i..([Math]::Min($i + 199, @($Names).Count - 1))]) 2>$null)
    }
    foreach ($line in $lines) {
        if ($line -match '^(\S.*):\s*$') {
            & $flush
            $name = $Matches[1]; $installed = $null; $candidate = $null; $current = $null; $origin = $null
        } elseif ($line -match '^\s+Installed:\s*(\S+)') { $installed = $Matches[1]
        } elseif ($line -match '^\s+Candidate:\s*(\S+)') { $candidate = if ($Matches[1] -eq '(none)') { $null } else { $Matches[1] }
        } elseif ($line -match '^\s+(\*\*\*\s+)?(\S+)\s+\d+\s*$') { $current = if ($Matches[1]) { $Matches[2] } else { $null }
        } elseif ($current -and -not $origin -and $line -match '^\s+\d+\s+((?:https?|file|cdrom):\S.*?)\s*$') {
            $rest = $Matches[1]
            $url = ($rest -split '\s+')[0].ToLowerInvariant()
            # The name the repository gives itself, else the address tells (a mirror of Ubuntu has "ubuntu" in it).
            $origin = if ($labels[$rest]) { $labels[$rest] } elseif ($url -match 'ubuntu') { 'Ubuntu' } elseif ($url -match 'debian') { 'Debian' } elseif ($url -match '^https?://([^/:]+)') { $Matches[1] } else { 'local' }
        }
    }
    & $flush
    return $map
}

function Get-LinuxFirewall {
    # Whether a firewall is active and what is installed, from every tool: ufw, firewalld, nftables and iptables. Active means
    # ufw / firewalld running, or a chain on the input hook with a drop / reject policy or rules (the chains and rules of Docker,
    # DOCKER* and FORWARD, do not count). Returns @{ Enabled = $true | $false | $null; Detail = text with how to turn it on }.
    $active = @()
    $installed = @()
    if (Get-Command -Name ufw -CommandType Application -ErrorAction SilentlyContinue) {
        if ("$(ufw status 2>$null)" -match 'Status: active') { $active += 'ufw' } else { $installed += 'ufw is installed but inactive: sudo ufw enable' }
    }
    if (Get-Command -Name firewall-cmd -CommandType Application -ErrorAction SilentlyContinue) {
        if ("$(firewall-cmd --state 2>$null)".Trim() -eq 'running') { $active += 'firewalld' } else { $installed += 'firewalld is installed but not running: sudo systemctl enable --now firewalld' }
    }
    $checked = $false
    if (Get-Command -Name nft -CommandType Application -ErrorAction SilentlyContinue) {
        $ruleset = "$(nft list ruleset 2>$null)"
        if ($LASTEXITCODE -eq 0) {
            $checked = $true
            foreach ($chain in [regex]::Matches($ruleset, '(?s)chain\s+(\S+)\s*\{([^{}]*)\}')) {
                if ($chain.Groups[1].Value -match '^(DOCKER|docker)') { continue }
                $body = $chain.Groups[2].Value
                if ($body -match 'hook\s+input' -and $body -match 'policy\s+(drop|reject)|\s(drop|reject)\b') { $active += 'nftables'; break }
            }
            if ($active -notcontains 'nftables') { $installed += 'nftables is installed without a drop policy or rules on the input hook: write them in /etc/nftables.conf and sudo systemctl enable --now nftables' }
        }
    }
    if ($active -notcontains 'nftables' -and (Get-Command -Name iptables -CommandType Application -ErrorAction SilentlyContinue)) {
        # Only the INPUT chain: Docker's own chains and FORWARD are not a firewall of the device.
        $rules = @(iptables -S INPUT 2>$null)
        if ($LASTEXITCODE -eq 0) {
            $checked = $true
            if ($rules -match '^-P INPUT (DROP|REJECT)|^-A INPUT .*-j (DROP|REJECT)') { $active += 'iptables' } else { $installed += 'iptables has no drop / reject policy or rule on INPUT' }
        }
    }
    if ($active.Count -gt 0) { return @{ Enabled = $true; Detail = "active: $($active -join ', ')" } }
    if ($installed.Count -eq 0 -and -not $checked) { return @{ Enabled = $null; Detail = $null } }
    $detail = if ($installed.Count -gt 0) { $installed -join '; ' } else { 'no ufw, firewalld, nftables or iptables is installed: sudo apt install ufw && sudo ufw enable' }
    return @{ Enabled = $false; Detail = $detail }
}

function Test-LinuxDeviceEncrypted {
    # Whether dm-crypt / LUKS is somewhere under the device (a partition of a LUKS device, LVM on LUKS, LUKS on LVM):
    # lsblk -s walks from the device down to its parents; without lsblk the same is read from sysfs.
    param ([string]$Device)

    if (Get-Command -Name lsblk -CommandType Application -ErrorAction SilentlyContinue) {
        $types = @(lsblk -s -n -o TYPE $Device 2>$null)
        if ($LASTEXITCODE -eq 0 -and $types.Count -gt 0) { return [bool]($types -match 'crypt') }
    }
    $walk = $null
    $walk = {
        param ([string]$Name, [int]$Depth)
        if ($Depth -gt 8 -or -not $Name) { return $false }
        $uuid = "$(Get-Content -Path "/sys/class/block/$Name/dm/uuid" -ErrorAction SilentlyContinue)"
        if ($uuid -like 'CRYPT-*') { return $true }
        foreach ($slave in @(Get-ChildItem -Path "/sys/class/block/$Name/slaves" -ErrorAction SilentlyContinue)) {
            if (& $walk $slave.Name ($Depth + 1)) { return $true }
        }
        # A partition: its disk is the parent directory in sysfs.
        $real = "$(readlink -f "/sys/class/block/$Name" 2>$null)"
        if ($real -match '/block/[^/]+/[^/]+$') { return [bool](& $walk (Split-Path -Leaf (Split-Path -Parent $real)) ($Depth + 1)) }
        return $false
    }
    $resolved = "$(readlink -f $Device 2>$null)"
    if (-not $resolved) { return $null }
    return [bool](& $walk (Split-Path -Leaf $resolved) 0)
}

function Get-LinuxUnencryptedMounts {
    # The mounts of the disks of the device (/, /home, /var, /srv, /data, ... on a block device, each device once) that are not on
    # an encrypted device; $null when it cannot be told. Boot and EFI partitions, snaps, containers, removable media and what is not
    # a disk (tmpfs, network shares) are not looked at.
    $unencrypted = @()
    $known = 0
    $seen = @{}
    $mounts = @(findmnt -rn -o TARGET,SOURCE,FSTYPE 2>$null | ForEach-Object {
            $p = $_ -split '\s+'
            if ($p.Count -ge 3) { [PSCustomObject]@{ Target = $p[0] -replace '\\x20', ' '; Source = $p[1] -replace '\[.*\]$', ''; Type = $p[2] } }
        } | Sort-Object -Property { $_.Target.Length })
    foreach ($mount in $mounts) {
        if ($mount.Type -notin 'ext2', 'ext3', 'ext4', 'xfs', 'btrfs', 'f2fs', 'jfs', 'reiserfs') { continue }
        if (-not $mount.Source.StartsWith('/dev/')) { continue }
        if ($mount.Target -match '^/(boot|snap|media|run|var/lib/(docker|containers|snapd|kubelet|lxd))(/|$)') { continue }
        if ($seen[$mount.Source]) { continue }
        $seen[$mount.Source] = $true
        $encrypted = Test-LinuxDeviceEncrypted -Device $mount.Source
        if ($null -eq $encrypted) { continue }
        $known++
        if (-not $encrypted) { $unencrypted += $mount.Target }
    }
    if ($known -eq 0) { return $null }
    return , $unencrypted
}

function Get-AptUpdateState {
    # What the last apt-get update of the agent said (written by Get-AptUpdates): @{ Ok; Errors }, $null when it did not run yet.
    param ([string]$Path)

    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return $null }
    try {
        $state = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($null -eq $state.ok) { return $null }
        return @{ Ok = [bool]$state.ok; Errors = "$($state.errors)" }
    }
    catch { return $null }
}

function Add-SecuritySoftwareContext {
    # Whether a remote access tool or a package without a source of updates is running, as whom and whether it listens on the
    # network: the processes and listening ports it matches by the first word of its name. Only these items get the fields (Running,
    # RunUser, Listening), so the other items, and their hashes, do not change.
    param ($Software, $Processes, $Listening)

    $remote = '\b(anydesk|teamviewer|rustdesk|ultraviewer|supremo|splashtop|ammyy|radmin|dwservice|dwagent|screenconnect|connectwise control|logmein|remotepc|aeroadmin|getscreen|zoho assist|atera)\b'
    foreach ($item in @($Software)) {
        if (-not ($item.Name -match $remote -or $item.NoUpdateSource)) { continue }
        $token = if ("$($item.Name)".ToLowerInvariant() -match '^[a-z0-9]+') { $Matches[0] } else { '' }
        if ($token.Length -lt 4) { continue }
        $running = @(@($Processes) | Where-Object { "$($_.Name)$($_.Path)".ToLowerInvariant().Contains($token) })
        $ports = @(@($Listening) | Where-Object { "$($_.Process)$($_.Path)".ToLowerInvariant().Contains($token) -and "$($_.Address)" -notmatch '^(127\.|::1$|localhost)' })
        $users = @($running | ForEach-Object { "$($_.User)" } | Where-Object { $_ } | Select-Object -Unique | Select-Object -First 3)
        $item | Add-Member -NotePropertyName Running -NotePropertyValue ($running.Count -gt 0) -Force
        $item | Add-Member -NotePropertyName RunUser -NotePropertyValue $(if ($users) { $users -join ', ' } else { $null }) -Force
        $item | Add-Member -NotePropertyName Listening -NotePropertyValue ($ports.Count -gt 0) -Force
    }
}

function Get-RegistrySoftware {
    # Programs and Features of Windows as security items (Source registry and registry (user)); the watch probe (agents 1.49.0+)
    # reads them with this function too, so an item is the same as in the hourly collection.
    # Machine-wide (64 and 32 bit) and per user (the loaded profiles, then the profiles of users who are
    # not signed in: their programs - VS Code, Teams, Slack, a per-user Chrome - are installed for them only), and the Store apps.
    $paths = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')
    $paths += @(Get-ChildItem -Path Registry::HKEY_USERS -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' } |
            ForEach-Object { "Registry::HKEY_USERS\$($_.PSChildName)\Software\Microsoft\Windows\CurrentVersion\Uninstall\*" })
    @(Get-ItemProperty -Path $paths -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName -and $_.SystemComponent -ne 1 -and -not $_.ParentKeyName } |
        ForEach-Object {
            [PSCustomObject]@{
                Name      = ConvertTo-SecurityText $_.DisplayName 300
                Version   = ConvertTo-SecurityText $_.DisplayVersion 100
                Publisher = ConvertTo-SecurityText $_.Publisher 200
                Source    = if ($_.PSPath -match 'HKEY_USERS') { 'registry (user)' } else { 'registry' }
            }
        })
}

function Get-DpkgSoftware {
    # The installed dpkg packages as security items, all of them or the ones of Names (agents 1.49.0+: the watch probe reads
    # only the packages of the open findings, with this very function, so an item is the same as in the hourly collection).
    param (
        [string[]]$Names = @(),
        # A file that remembers the CVEs of the changelog of a package version.
        [string]$CachePath = ''
    )

    if (-not (Get-Command -Name dpkg-query -CommandType Application -ErrorAction SilentlyContinue)) { return }
    $cves = @{}
    if ($CachePath) {
        try { foreach ($property in (Get-Content -Path $CachePath -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json).PSObject.Properties) { $cves[$property.Name] = "$($property.Value)" } } catch { }
    }
    $used = @{}
    $policy = @{}
    # Names: only these packages (the watch probe, agents 1.49.0+); the same items as the whole list, so the server sees no change.
    [string[]]$only = @($Names | Where-Object { $_ -match '^[A-Za-z0-9][A-Za-z0-9+.:_-]*$' })
    # Installed is what the second letter of the status says ("ii", "hi" of a package on hold, "ri"), not the first one (what is wanted):
    # not installed (n) and only the configuration left (c, "rc") are not software.
    try { $policy = Get-AptPolicy -Names @(dpkg-query -W -f '${db:Status-Abbrev}\t${Package}\n' @($only | ForEach-Object { $_ }) 2>$null | ForEach-Object { $p = $_ -split "`t"; if ($p.Count -ge 2 -and $p[0] -match '^.[iUFHWt]') { $p[1] } }) } catch { }
    $dpkg = @(dpkg-query -W -f '${db:Status-Abbrev}\t${Package}\t${Version}\t${Maintainer}\t${source:Package}\n' @($only | ForEach-Object { $_ }) 2>$null | ForEach-Object {
        $parts = $_ -split "`t"
        if ($parts.Count -ge 4 -and $parts[0] -match '^.[iUFHWt]') {
            $key = "$($parts[1])|$($parts[2])"
            if (-not $cves.ContainsKey($key)) { $cves[$key] = "$(Get-DpkgFixedCves $parts[1])" }
            $used[$key] = $cves[$key]
            # The source package of a binary one (libssl3t64 is openssl, libglib2.0-0t64 is glib2.0): what a
            # distribution's security tracker is about. Only when it is not the package's own name.
            $sourcePackage = if ($parts.Count -ge 5 -and $parts[4] -and $parts[4] -ne $parts[1]) { ConvertTo-SecurityText $parts[4] 200 } else { $null }
            # The candidate (only when it is another version than the installed one) and where the package comes from (apt-cache policy).
            $entry = $policy[$parts[1]]
            $candidate = if ($entry -and $entry.Candidate -and $entry.Candidate -ne $parts[2]) { $entry.Candidate } else { $null }
            $newer = $false
            if ($candidate) { dpkg --compare-versions $candidate gt $parts[2] 2>$null; $newer = $LASTEXITCODE -eq 0 }
            [PSCustomObject]@{
                Name = $parts[1]; Version = $parts[2]; Publisher = ConvertTo-SecurityText $parts[3] 200; Source = 'dpkg'
                FixedCves = if ($used[$key]) { $used[$key] } else { $null }; SourcePackage = $sourcePackage
                Candidate = if ($newer) { $candidate } else { $null }
                Origin = if ($entry) { $entry.Origin } else { $null }
                UpdateAvailable = if ($entry) { $newer } else { $null }
                NoUpdateSource = if ($entry) { $entry.Origin -eq 'dpkg/status' } else { $null }
                Running = $null; RunUser = $null; Listening = $null
            }
        }
    })
    # Only the installed versions stay in the cache.
    if ($CachePath -and $only.Count -eq 0 -and $dpkg.Count -gt 0) { try { $used | ConvertTo-Json -Compress | Set-Content -Path $CachePath -Encoding UTF8 } catch { } }
    $dpkg
}

function Get-SecuritySoftware {
    param (
        [bool]$OnLinux,
        # A file that remembers the CVEs of the changelog of a package version, so only new and updated packages are read.
        [string]$CachePath = '',
        # Portable programs too (file_scan in config.json).
        [bool]$FileScan = $false
    )

    if ($OnLinux) {
        if (Get-Command -Name dpkg-query -CommandType Application -ErrorAction SilentlyContinue) {
            Get-DpkgSoftware -CachePath $CachePath
        } elseif (Get-Command -Name rpm -CommandType Application -ErrorAction SilentlyContinue) {
            rpm -qa --queryformat '%{NAME}\t%{VERSION}-%{RELEASE}\t%{VENDOR}\n' 2>$null | ForEach-Object {
                $parts = $_ -split "`t"
                if ($parts.Count -ge 3) { [PSCustomObject]@{ Name = $parts[0]; Version = $parts[1]; Publisher = ConvertTo-SecurityText $parts[2] 200; Source = 'rpm' } }
            }
        }
        if (Get-Command -Name snap -CommandType Application -ErrorAction SilentlyContinue) {
            # The version a refresh would bring, in the channel the snap tracks (snap refresh --list: Name Version Rev Size Publisher Notes).
            $refresh = @{}
            foreach ($line in @(snap refresh --list 2>$null | Select-Object -Skip 1)) {
                $parts = $line.Trim() -split '\s+'
                if ($parts.Count -ge 2) { $refresh[$parts[0]] = $parts[1] }
            }
            snap list 2>$null | Select-Object -Skip 1 | ForEach-Object {
                $parts = $_.Trim() -split '\s+'
                if ($parts.Count -ge 2) {
                    $candidate = $refresh[$parts[0]]
                    [PSCustomObject]@{
                        Name = $parts[0]; Version = $parts[1]; Publisher = if ($parts.Count -ge 5) { $parts[4] } else { $null }; Source = 'snap'
                        Channel = if ($parts.Count -ge 4) { $parts[3] } else { $null }
                        Candidate = if ($candidate) { $candidate } else { $null }
                        UpdateAvailable = [bool]$candidate
                    }
                }
            }
        }
        if (Get-Command -Name flatpak -CommandType Application -ErrorAction SilentlyContinue) {
            flatpak list --app --system --columns=application,version,origin 2>$null | ForEach-Object {
                $parts = $_ -split "`t"
                if ($parts[0]) { [PSCustomObject]@{ Name = $parts[0]; Version = if ($parts.Count -ge 2) { $parts[1] } else { $null }; Publisher = $null; Source = 'flatpak' } }
            }
            # What the users installed for themselves (flatpak --user is theirs: asked as each of them).
            foreach ($userDir in @(Get-ChildItem -Path /home -Directory -ErrorAction SilentlyContinue)) {
                if (-not (Test-Path -LiteralPath "$($userDir.FullName)/.local/share/flatpak/app")) { continue }
                runuser -u $userDir.Name -- flatpak list --app --user --columns=application,version,origin 2>$null | ForEach-Object {
                    $parts = $_ -split "`t"
                    if ($parts[0]) { [PSCustomObject]@{ Name = $parts[0]; Version = if ($parts.Count -ge 2) { $parts[1] } else { $null }; Publisher = $null; Source = 'flatpak' } }
                }
            }
        }
        # A Node.js installed directly (a tarball or a build in /usr/local) is in no package list, so its CVEs were never looked
        # at although its update was offered (agents 1.55.0+). On Windows its installer lists it in the registry.
        try {
            $node = Get-NodeInstall
            if ($node -and -not $node.Managed) {
                [PSCustomObject]@{ Name = 'Node.js'; Version = $node.Version; Publisher = 'nodejs.org'; Source = 'nodejs.org'; Path = ConvertTo-SecurityText $node.Path 500 }
            }
        }
        catch { }
        if ($FileScan) { try { Get-PortableSoftwareLinux } catch { } }
        return
    }

    [object[]]$software = @(Get-RegistrySoftware)
    try { $software += @(Get-OfflineUserSoftware) } catch { }
    try { $software += @(Get-AppxSoftware) } catch { }
    if ($FileScan) {
        try {
            $cache = if ($CachePath) { Join-Path (Split-Path -Parent $CachePath) 'portable-software.json' } else { '' }
            # What is installed already (by name) is not portable.
            $names = @($software | ForEach-Object { "$($_.Name)".ToLowerInvariant() })
            foreach ($item in @(Get-PortableSoftware -CachePath $cache)) {
                $product = "$($item.Name)".ToLowerInvariant() -replace '\s*\[.*\]$', ''
                if ($product.Length -ge 4 -and @($names | Where-Object { $_.Contains($product) }).Count -gt 0) { continue }
                $software += $item
            }
        } catch { }
    }
    $software | Sort-Object -Property Name, Version, Source -Unique
}

function Get-PortableUnique {
    # One detection of one file: the same path reported twice (a cargo crate is also a binary of ~/.cargo/bin) is one item, the
    # one that says more (a version, a source other than "portable"). Nothing else is merged: several copies and several
    # versions of a program on one device are real, also with the same version in other folders, and each is an item.
    param ($Items)

    $byPath = @{}
    foreach ($item in @($Items)) {
        $key = "$($item.Path)".ToLowerInvariant()
        $known = $byPath[$key]
        if (-not $known -or (-not $known.Version -and $item.Version) -or ($known.Source -eq 'portable' -and $item.Source -ne 'portable' -and $item.Version)) { $byPath[$key] = $item }
    }
    return @($byPath.Values)
}

function Get-PortableSoftware {
    # Programs that run without being installed (agents 1.34.0+, file_scan "on" in config.json, Windows): executables of the
    # fixed drives in a folder that no entry of Programs and Features owns (its InstallLocation, or the folder of its
    # DisplayIcon / UninstallString). The version comes from the file itself (name, version, company of its resources).
    # The walk is limited (depth, time, Windows and the caches are skipped) and the version of a file is read again only when
    # its size or time changed (CachePath). An item is one product in one folder, Source "portable", Path the first file.
    param (
        [string]$CachePath = '',
        [int]$MaxDepth = 8,
        [int]$MaxMinutes = 20,
        [int]$MaxItems = 500
    )

    $deadline = (Get-Date).AddMinutes($MaxMinutes)

    # The folders of the installed programs: not portable, not walked.
    $paths = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')
    $paths += @(Get-ChildItem -Path Registry::HKEY_USERS -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' } |
            ForEach-Object { "Registry::HKEY_USERS\$($_.PSChildName)\Software\Microsoft\Windows\CurrentVersion\Uninstall\*" })
    $known = [System.Collections.Generic.HashSet[string]]::new()
    foreach ($entry in @(Get-ItemProperty -Path $paths -ErrorAction SilentlyContinue)) {
        $dirs = @("$($entry.InstallLocation)".Trim('"', ' '))
        foreach ($field in 'DisplayIcon', 'UninstallString') {
            if ("$($entry.$field)" -match '^\s*"?([A-Za-z]:\\[^"]*?)\\[^\\"]+\.(?:exe|ico|dll)') { $dirs += $Matches[1] }
        }
        foreach ($dir in $dirs) {
            # Two levels at least (C:\Program Files\Name): a drive or a shared folder owns nothing.
            if ($dir -match '^[A-Za-z]:\\[^\\]+\\[^\\]+') { [void]$known.Add($dir.TrimEnd('\').ToLowerInvariant() + '\') }
        }
    }

    $skipNames = @('$recycle.bin', 'system volume information', 'windowsapps', 'winsxs', 'windows.old', 'node_modules', '.git', 'temp', 'tmp', 'cache', 'caches')
    $skipPrefixes = @("$($env:SystemRoot)\".ToLowerInvariant(), "$($env:ProgramData)\Microsoft\".ToLowerInvariant(), "$($env:ProgramData)\Package Cache\".ToLowerInvariant())

    $cache = @{}
    if ($CachePath) {
        try { foreach ($property in (Get-Content -Path $CachePath -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json).PSObject.Properties) { $cache[$property.Name] = $property.Value } } catch { }
    }
    $seen = @{}
    $found = @{}

    $stack = [System.Collections.Generic.Stack[object]]::new()
    foreach ($drive in @([System.IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -eq 'Fixed' -and $_.IsReady })) {
        $stack.Push([Tuple[string, int]]::new($drive.RootDirectory.FullName, 0))
    }
    while ($stack.Count -gt 0 -and $found.Count -lt $MaxItems) {
        if ((Get-Date) -gt $deadline) { break }
        $current = $stack.Pop()
        $dir = $current.Item1
        $probe = $dir.TrimEnd('\').ToLowerInvariant() + '\'
        if ($known.Contains($probe)) { continue }
        $skip = $false
        foreach ($prefix in $skipPrefixes) { if ($probe.StartsWith($prefix)) { $skip = $true; break } }
        if ($skip -or $probe -match '\\appdata\\local\\(microsoft|packages|temp)\\$') { continue }

        try {
            foreach ($file in [System.IO.Directory]::EnumerateFiles($dir, '*.exe')) {
                $info = [System.IO.FileInfo]::new($file)
                $stamp = "$($info.Length)|$($info.LastWriteTimeUtc.Ticks)"
                $entry = $cache[$file]
                if (-not $entry -or $entry.k -ne $stamp) {
                    $version = $null
                    try { $version = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($file) } catch { }
                    $name = if ($version) { if ($version.ProductName) { $version.ProductName } else { $version.FileDescription } } else { $null }
                    $number = if ($version) { if ($version.ProductVersion) { $version.ProductVersion } else { $version.FileVersion } } else { $null }
                    # Old resources write "1, 2, 3, 4": the scanner compares dotted numbers.
                    if ($number -match '^\s*(\d+)\s*,\s*(\d+)(?:\s*,\s*(\d+))?(?:\s*,\s*(\d+))?\s*$') { $number = (@($Matches[1], $Matches[2], $Matches[3], $Matches[4]) | Where-Object { $_ -ne $null -and $_ -ne '' }) -join '.' }
                    $entry = [PSCustomObject]@{ k = $stamp; n = "$name".Trim(); v = "$number".Trim(); c = if ($version) { "$($version.CompanyName)".Trim() } else { '' } }
                }
                $seen[$file] = $entry
                # A file without a name and a version tells nothing.
                if (-not $entry.n -and -not $entry.v) { continue }
                $name = if ($entry.n) { $entry.n } else { $info.BaseName }
                $id = "$dir|$name|$($entry.v)".ToLowerInvariant()
                if (-not $found.ContainsKey($id)) {
                    $found[$id] = [PSCustomObject]@{
                        Name      = ConvertTo-SecurityText $name 300
                        Version   = ConvertTo-SecurityText $entry.v 100
                        Publisher = ConvertTo-SecurityText $entry.c 200
                        Source    = 'portable'
                        Path      = ConvertTo-SecurityText $file 500
                    }
                }
            }
        }
        catch { }

        if ($current.Item2 -ge $MaxDepth) { continue }
        try {
            foreach ($sub in [System.IO.Directory]::EnumerateDirectories($dir)) {
                $leaf = [System.IO.Path]::GetFileName($sub).ToLowerInvariant()
                if ($skipNames -contains $leaf) { continue }
                # Junctions and links are not followed (a loop, or another drive's folder).
                if ([System.IO.File]::GetAttributes($sub) -band [System.IO.FileAttributes]::ReparsePoint) { continue }
                $stack.Push([Tuple[string, int]]::new($sub, $current.Item2 + 1))
            }
        }
        catch { }
    }

    # Only the files seen this time stay in the cache; a walk cut short by the time limit keeps the old entries.
    if ($CachePath -and $stack.Count -eq 0) { try { $seen | ConvertTo-Json -Compress -Depth 3 | Set-Content -Path $CachePath -Encoding UTF8 } catch { } }

    # The same product twice (two copies in two folders) are two items: the key of an item is its name and source.
    # The same file twice is one detection; two copies, or two versions, are two items.
    $items = @(Get-PortableUnique -Items @($found.Values))
    $twice = @($items | Group-Object -Property Name | Where-Object { $_.Count -gt 1 } | ForEach-Object { $_.Name })
    foreach ($item in $items) {
        if ($twice -contains $item.Name) { $item.Name = ConvertTo-SecurityText "$($item.Name) [$(Split-Path -Parent $item.Path)]" 300 }
    }
    $items | Sort-Object -Property Name, Path
}

function Get-PortableSoftwareLinux {
    # Programs that are not installed by a package manager (agents 1.35.0+, file_scan "on" in config.json, Linux): AppImages,
    # directories of /opt, executables of /usr/local/bin and of the users' bin directories, and the crates of cargo.
    # HARD RULE: nothing found is ever run (no --version, no AppImage --appimage-*, no ldd): a file may be malicious, and
    # this is what the scan looks for. A name and a version come from the file name, from text files next to it (VERSION,
    # package.json) and from the registry of cargo; the first bytes of a file are read to tell an ELF from other files.
    # Whatever a package owns (dpkg file lists, rpm -qf, which only asks the database) is not portable.
    param (
        [int]$MaxItems = 500,
        [int]$MaxMinutes = 10
    )

    $deadline = (Get-Date).AddMinutes($MaxMinutes)
    $items = [System.Collections.Generic.List[object]]::new()
    $add = {
        param ($Name, $Version, $Path, $Source)
        $items.Add([PSCustomObject]@{
                Name      = ConvertTo-SecurityText $Name 300
                Version   = ConvertTo-SecurityText $Version 100
                Publisher = $null
                Source    = $Source
                Path      = ConvertTo-SecurityText $Path 500
            })
    }

    # What dpkg owns: every file path, and the first two parts of what is in /opt.
    $owned = [System.Collections.Generic.HashSet[string]]::new()
    $ownedOpt = [System.Collections.Generic.HashSet[string]]::new()
    $hasDpkg = Test-Path -LiteralPath /var/lib/dpkg/info
    if ($hasDpkg) {
        foreach ($list in @(Get-ChildItem -LiteralPath /var/lib/dpkg/info -Filter '*.list' -ErrorAction SilentlyContinue)) {
            try {
                foreach ($line in [System.IO.File]::ReadLines($list.FullName)) {
                    if ($line.StartsWith('/usr/local/') -or $line.StartsWith('/opt/')) {
                        [void]$owned.Add($line)
                        if ($line.StartsWith('/opt/')) { [void]$ownedOpt.Add(($line -split '/', 4)[0..2] -join '/') }
                    }
                }
            }
            catch { }
        }
    }
    $hasRpm = -not $hasDpkg -and [bool](Get-Command -Name rpm -CommandType Application -ErrorAction SilentlyContinue)
    $isOwned = {
        param ($Path)
        if ($owned.Contains($Path)) { return $true }
        if ($hasRpm) {
            & rpm -qf -- $Path *> $null
            return $LASTEXITCODE -eq 0
        }
        return $false
    }

    $homes = @(Get-ChildItem -Path /home -Directory -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
    if (Test-Path -LiteralPath /root) { $homes += '/root' }

    # AppImages (a file name is all that is read) and the executables of the bin directories.
    $bins = @('/usr/local/bin', '/usr/local/sbin') + @($homes | ForEach-Object { "$_/.local/bin"; "$_/bin"; "$_/.cargo/bin"; "$_/go/bin" })
    $roots = @('/opt', '/usr/local', '/srv') + $homes
    $skipNames = @('node_modules', '.git', '.cache', 'snap', '.var', '.npm', '.rustup', 'proc', 'sys')
    $stack = [System.Collections.Generic.Stack[object]]::new()
    foreach ($root in $roots) { if (Test-Path -LiteralPath $root) { $stack.Push([Tuple[string, int]]::new($root, 0)) } }
    while ($stack.Count -gt 0 -and $items.Count -lt $MaxItems) {
        if ((Get-Date) -gt $deadline) { break }
        $current = $stack.Pop()
        $dir = $current.Item1
        $isBin = $bins -contains $dir
        try {
            foreach ($file in [System.IO.Directory]::EnumerateFiles($dir)) {
                $leaf = [System.IO.Path]::GetFileName($file)
                if ($leaf -like '*.AppImage' -or $leaf -like '*.appimage') {
                    $base = $leaf -replace '(?i)\.appimage$', ''
                    if ($base -match '^(.+?)[-_ ]v?(\d+(?:\.\d+)+)') { & $add $Matches[1] $Matches[2] $file 'portable' } else { & $add $base $null $file 'portable' }
                } elseif ($isBin) {
                    $info = [System.IO.FileInfo]::new($file)
                    # A link points somewhere that is judged on its own (a package, /opt).
                    if ($info.LinkTarget -or $info.Length -lt 1024) { continue }
                    $head = [byte[]]::new(4)
                    $stream = [System.IO.File]::OpenRead($file)
                    try { [void]$stream.Read($head, 0, 4) } finally { $stream.Dispose() }
                    if ($head[0] -ne 0x7F -or $head[1] -ne 0x45 -or $head[2] -ne 0x4C -or $head[3] -ne 0x46) { continue }
                    if (& $isOwned $file) { continue }
                    & $add $leaf $null $file 'portable'
                }
            }
        }
        catch { }
        if ($current.Item2 -ge 4) { continue }
        try {
            foreach ($sub in [System.IO.Directory]::EnumerateDirectories($dir)) {
                $leaf = [System.IO.Path]::GetFileName($sub)
                if ($skipNames -contains $leaf -or ($leaf.StartsWith('.') -and $leaf -ne '.local' -and $leaf -ne '.cargo')) { continue }
                if ([System.IO.File]::GetAttributes($sub) -band [System.IO.FileAttributes]::ReparsePoint) { continue }
                $stack.Push([Tuple[string, int]]::new($sub, $current.Item2 + 1))
            }
        }
        catch { }
    }

    # The crates cargo installed (its registry is a JSON file).
    foreach ($userHome in $homes) {
        $registry = "$userHome/.cargo/.crates2.json"
        if (-not (Test-Path -LiteralPath $registry -PathType Leaf) -or (Get-Item -LiteralPath $registry).Length -gt 5MB) { continue }
        try {
            foreach ($property in (Get-Content -LiteralPath $registry -Raw | ConvertFrom-Json).installs.PSObject.Properties) {
                if ($property.Name -match '^(\S+) (\S+) ') { & $add $Matches[1] $Matches[2] "$userHome/.cargo/bin/$($Matches[1])" 'cargo' }
            }
        }
        catch { }
    }

    # Directories of /opt that no package owns: the version from VERSION or package.json. A directory that holds an AppImage, a
    # binary or a crate already found is not reported again (the same program twice in the same path).
    foreach ($dir in @(Get-ChildItem -LiteralPath /opt -Directory -ErrorAction SilentlyContinue)) {
        if ($items.Count -ge $MaxItems) { break }
        if ($ownedOpt.Contains($dir.FullName) -or $dir.LinkTarget) { continue }
        $prefix = $dir.FullName.TrimEnd('/') + '/'
        if (@($items | Where-Object { "$($_.Path)".StartsWith($prefix) }).Count -gt 0) { continue }
        if ($hasRpm -and (& $isOwned $dir.FullName)) { continue }
        $version = $null
        $name = $dir.Name
        foreach ($candidate in 'VERSION', 'version', '.version', 'resources/app/package.json', 'package.json') {
            $file = Join-Path $dir.FullName $candidate
            if (-not (Test-Path -LiteralPath $file -PathType Leaf) -or (Get-Item -LiteralPath $file).Length -gt 1MB) { continue }
            try {
                $text = [System.IO.File]::ReadAllText($file)
                if ($candidate -like '*.json') {
                    $json = $text | ConvertFrom-Json
                    if ($json.version) { $version = "$($json.version)" }
                    if ($json.productName) { $name = "$($json.productName)" }
                } elseif ($text.Trim() -match '^v?(\d+(?:\.\d+)+\S*)') { $version = $Matches[1] }
            }
            catch { }
            if ($version) { break }
        }
        & $add $name $version $dir.FullName 'portable'
    }

    Get-PortableUnique -Items @($items | Sort-Object -Property Path -Unique | Sort-Object -Property Name, Path)
}

function Get-OfflineUserSoftware {
    # The programs of the users who are not signed in: the hive of their profile (NTUSER.DAT) is loaded for a moment, read and
    # unloaded again (the agent runs as SYSTEM). A profile whose hive is in use is left out.
    $loaded = @(Get-ChildItem -Path Registry::HKEY_USERS -ErrorAction SilentlyContinue | ForEach-Object { $_.PSChildName })
    $profiles = @(Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\*' -ErrorAction SilentlyContinue |
            Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' -and $_.ProfileImagePath })
    foreach ($profile in $profiles) {
        if ($loaded -contains $profile.PSChildName) { continue }
        $file = Join-Path ([Environment]::ExpandEnvironmentVariables($profile.ProfileImagePath)) 'NTUSER.DAT'
        if (-not (Test-Path -LiteralPath $file)) { continue }
        $hive = "MDM_$($profile.PSChildName)"
        & reg.exe load "HKU\$hive" $file *> $null
        if ($LASTEXITCODE -ne 0) { continue }
        try {
            # Plain objects before the hive is unloaded: nothing may keep a handle on it.
            @(Get-ItemProperty -Path "Registry::HKEY_USERS\$hive\Software\Microsoft\Windows\CurrentVersion\Uninstall\*" -ErrorAction SilentlyContinue |
                Where-Object { $_.DisplayName -and $_.SystemComponent -ne 1 -and -not $_.ParentKeyName } |
                ForEach-Object {
                    [PSCustomObject]@{
                        Name      = ConvertTo-SecurityText $_.DisplayName 300
                        Version   = ConvertTo-SecurityText $_.DisplayVersion 100
                        Publisher = ConvertTo-SecurityText $_.Publisher 200
                        Source    = 'registry (user)'
                    }
                })
        }
        finally {
            [GC]::Collect()
            [GC]::WaitForPendingFinalizers()
            & reg.exe unload "HKU\$hive" *> $null
        }
    }
}

function Get-AppxSoftware {
    # The Store apps of every user (not the frameworks and not what belongs to Windows itself).
    Get-AppxPackage -AllUsers -ErrorAction Stop | Where-Object { -not $_.IsFramework -and "$($_.SignatureKind)" -ne 'System' -and $_.Name -and $_.Version } | ForEach-Object {
        [PSCustomObject]@{
            Name      = ConvertTo-SecurityText $_.Name 300
            Version   = ConvertTo-SecurityText "$($_.Version)" 100
            Publisher = ConvertTo-SecurityText ($(if ($_.PublisherId) { $_.PublisherId } else { $_.Publisher }) -replace '^CN=([^,]+).*$', '$1') 200
            Source    = 'appx'
        }
    } | Sort-Object -Property Name, Version -Unique
}

function Add-SecurityModifiedPackages {
    # A running package without a source of updates whose files were replaced after it was installed (agents 1.36.0+): a vendor
    # .deb whose binary was updated in place (rclone selfupdate, a copied binary) still says the version dpkg recorded. dpkg
    # --verify only compares the files with the checksums of the package (nothing of it is run); the item gets Modified, so the
    # server does not judge its recorded version. Only where it matters: dpkg packages with no update source that are running.
    param ($Software)

    foreach ($item in @($Software)) {
        if ("$($item.Source)" -ne 'dpkg' -or -not $item.NoUpdateSource -or -not $item.Running) { continue }
        $changed = $false
        foreach ($line in @(& dpkg --verify -- $item.Name 2>$null)) {
            # "??5??????  /usr/bin/rclone": the checksum differs; a "c" before the path is a configuration file (changed on purpose).
            if ("$line" -match '^\S{2}5\S{6}\s+(?<kind>c\s+)?(?<path>/\S.*)$' -and -not $Matches['kind'] -and $Matches['path'] -match '^/(usr/(s?bin|lib|libexec|local)|s?bin|lib|opt)/') { $changed = $true; break }
        }
        if ($changed) { $item | Add-Member -NotePropertyName Modified -NotePropertyValue $true -Force }
    }
}

function Get-DockerSoftware {
    # The software inside the running containers (agents 1.42.0+): what the package manager of the host does not list. One item per
    # image with a version, Source 'docker', Name the short name of the image ("nginx" for "ghcr.io/acme/nginx:1.27.1-alpine"), Version
    # from the tag, or, for a tag like "latest", the NAME_VERSION variable the image sets (NGINX_VERSION of the official nginx).
    # Nothing is run in a container: only `docker ps` and `docker image inspect` of the local daemon.
    if (-not (Get-Command -Name docker -CommandType Application -ErrorAction SilentlyContinue)) { return }

    [string[]]$images = @(docker ps --format '{{.Image}}' 2>$null | Where-Object { $_ -is [string] -and $_.Trim() } | ForEach-Object { $_.Trim() } | Sort-Object -Unique)
    if ($LASTEXITCODE -ne 0) { return }
    # One item per product and version: two images with the same version (another registry, "10.6.4-focal" beside "10.6.4") are
    # one item, the first one.
    [System.Collections.Specialized.OrderedDictionary]$found = [ordered]@{}
    foreach ($reference in $images) {
        if ($reference -match '^sha256:' -or $reference -match '@sha256:') { continue }
        # registry:5000/team/nginx:1.27.1-alpine -> repository, tag ("latest" when there is none)
        [string]$repository = $reference
        [string]$tag = 'latest'
        if ($reference -match '^(?<repo>.+?):(?<tag>[^:/]+)$') { $repository = $Matches['repo']; $tag = $Matches['tag'] }
        [string]$product = ($repository -split '/')[-1]
        [string]$imageVersion = ''
        if ($tag -match '^v?(?<number>\d+(?:\.\d+){1,3})(?:$|[-_+])') {
            $imageVersion = $Matches['number']
        } else {
            [string]$variable = ($product.ToUpperInvariant() -replace '[^A-Z0-9]', '_') + '_VERSION'
            foreach ($line in @(docker image inspect --format '{{range .Config.Env}}{{println .}}{{end}}' $reference 2>$null)) {
                if ("$line" -match "^$variable=v?(?<number>\d+(?:\.\d+){1,3})") { $imageVersion = $Matches['number']; break }
            }
        }
        if (-not $imageVersion) { continue }
        [string]$identity = "$($product.ToLowerInvariant()) $imageVersion"
        if (-not $found.Contains($identity)) {
            $found[$identity] = [PSCustomObject]@{ Name = ConvertTo-SecurityText $product 300; Version = $imageVersion; Publisher = ConvertTo-SecurityText $repository 200; Source = 'docker' }
        }
    }
    # Containers of two versions of one product ("mariadb:10.6" and "mariadb:10.6.4-focal") are two items (agents 1.54.1+): with the key
    # of name and source alone one of them overwrote the other and its CVEs were not found, see Get-SecurityItemKey.
    [hashtable]$versions = @{}
    foreach ($item in $found.Values) { $versions[$item.Name] = 1 + [int]$versions[$item.Name] }
    foreach ($item in $found.Values) {
        if ($versions[$item.Name] -gt 1) { $item | Add-Member -NotePropertyName ByVersion -NotePropertyValue $true }
        $item
    }
}

function Get-SecurityProcesses {
    param (
        [bool]$OnLinux,
        # The agent: it and what it starts (jobs, winget, ...) are left out.
        [int]$AgentPid
    )

    $processes = @()
    if ($OnLinux) {
        $users = @{}
        foreach ($line in @(Get-Content -Path /etc/passwd -ErrorAction SilentlyContinue)) {
            $entry = $line -split ':'
            if ($entry.Count -ge 3) { $users[$entry[2]] = $entry[0] }
        }
        foreach ($dir in @(Get-ChildItem -Path /proc -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^\d+$' })) {
            try {
                $commandLine = ([System.IO.File]::ReadAllText("$($dir.FullName)/cmdline") -replace "`0", ' ').Trim()
                # Kernel threads have no command line.
                if (-not $commandLine) { continue }
                $status = [System.IO.File]::ReadAllText("$($dir.FullName)/status")
                $parent = if ($status -match '(?m)^PPid:\s*(\d+)') { [int]$Matches[1] } else { 0 }
                $uid = if ($status -match '(?m)^Uid:\s*(\d+)') { $Matches[1] } else { $null }
                $exe = Get-Item -Path "$($dir.FullName)/exe" -Force -ErrorAction SilentlyContinue
                $path = if ($exe) { if ($exe.PSObject.Properties['LinkTarget'] -and $exe.LinkTarget) { $exe.LinkTarget } else { "$($exe.Target)" } } else { $null }
                $processes += [PSCustomObject]@{
                    Id          = [int]$dir.Name
                    Parent      = $parent
                    Name        = ([System.IO.File]::ReadAllText("$($dir.FullName)/comm")).Trim()
                    Path        = $path
                    CommandLine = $commandLine
                    User        = if ($users.ContainsKey($uid)) { $users[$uid] } else { $uid }
                }
            }
            catch {
                # Ended meanwhile.
            }
        }
    } else {
        $owners = @{}
        try { foreach ($process in @(Get-Process -IncludeUserName -ErrorAction SilentlyContinue)) { $owners[$process.Id] = $process.UserName } } catch { }
        $processes = @(Get-CimInstance -ClassName Win32_Process -Property ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine -ErrorAction SilentlyContinue | ForEach-Object {
                [PSCustomObject]@{
                    Id          = [int]$_.ProcessId
                    Parent      = [int]$_.ParentProcessId
                    Name        = $_.Name
                    Path        = $_.ExecutablePath
                    CommandLine = $_.CommandLine
                    User        = $owners[[int]$_.ProcessId]
                }
            })
    }

    # The agent's own process tree; on Windows also the System Idle Process and System.
    $system = if ($OnLinux) { 0 } else { 4 }
    $excluded = @{}
    $queue = New-Object System.Collections.Queue
    $queue.Enqueue($AgentPid)
    while ($queue.Count -gt 0) {
        $id = $queue.Dequeue()
        if ($excluded.ContainsKey($id)) { continue }
        $excluded[$id] = $true
        foreach ($process in $processes) {
            if ($process.Parent -eq $id -and $process.Id -ne $id -and $process.Id -gt $system) { $queue.Enqueue($process.Id) }
        }
    }

    # One item per program and command line (browsers run dozens of the same).
    $processes | Where-Object { -not $excluded.ContainsKey($_.Id) -and $_.Id -gt $system } |
        Group-Object -Property Name, Path, CommandLine | Select-Object -First 1000 | ForEach-Object {
            $first = $_.Group[0]
            [PSCustomObject]@{
                Name        = ConvertTo-SecurityText $first.Name 260
                Path        = ConvertTo-SecurityText $first.Path 500
                CommandLine = ConvertTo-SecurityText $first.CommandLine 1000
                User        = ConvertTo-SecurityText (@($_.Group | Where-Object { $_.User } | Select-Object -ExpandProperty User -Unique) -join ', ') 200
                Count       = $_.Count
            }
        }
}

function Get-SecurityListening {
    param ([bool]$OnLinux)

    if ($OnLinux) {
        if (-not (Get-Command -Name ss -CommandType Application -ErrorAction SilentlyContinue)) { return }
        # tcp LISTEN 0 4096 127.0.0.53%lo:53 0.0.0.0:* users:(("systemd-resolve",pid=600,fd=14))
        ss -H -tulpn 2>$null | ForEach-Object {
            $parts = $_.Trim() -split '\s+', 7
            if ($parts.Count -lt 5 -or $parts[4] -notmatch '^(.*):(\d+|\*)$') { return }
            $address = $Matches[1] -replace '%.*$', '' -replace '^\[|\]$', ''
            $port = $Matches[2]
            if ($port -eq '*') { return }
            [PSCustomObject]@{
                Protocol = $parts[0]
                Address  = $address
                Port     = [int]$port
                Process  = if ($parts.Count -ge 7 -and $parts[6] -match 'users:\(\("([^"]+)"') { $Matches[1] } else { $null }
                Path     = $null
            }
        } | Sort-Object -Property Protocol, Address, Port -Unique
        return
    }

    $names = @{}
    $paths = @{}
    foreach ($process in @(Get-Process -ErrorAction SilentlyContinue)) {
        $names[$process.Id] = $process.ProcessName
        try { $paths[$process.Id] = $process.Path } catch { }
    }
    $rows = @()
    $rows += @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | ForEach-Object {
            [PSCustomObject]@{ Protocol = 'tcp'; Address = "$($_.LocalAddress)"; Port = [int]$_.LocalPort; Process = $names[[int]$_.OwningProcess]; Path = $paths[[int]$_.OwningProcess] }
        })
    # UDP without the ephemeral ports of clients (DNS lookups and the like).
    $rows += @(Get-NetUDPEndpoint -ErrorAction SilentlyContinue | Where-Object { $_.LocalPort -lt 49152 } | ForEach-Object {
            [PSCustomObject]@{ Protocol = 'udp'; Address = "$($_.LocalAddress)"; Port = [int]$_.LocalPort; Process = $names[[int]$_.OwningProcess]; Path = $paths[[int]$_.OwningProcess] }
        })
    $rows | Sort-Object -Property Protocol, Address, Port -Unique
}

function Get-SecurityStartup {
    param ([bool]$OnLinux)

    if ($OnLinux) {
        # Cron jobs (system and users), custom systemd units, rc.local, desktop autostart.
        $files = @('/etc/crontab', '/etc/rc.local') + @(Get-ChildItem -Path /etc/cron.d, /var/spool/cron/crontabs, /var/spool/cron -File -ErrorAction SilentlyContinue | Select-Object -ExpandProperty FullName)
        foreach ($file in ($files | Select-Object -Unique)) {
            if (-not (Test-Path -Path $file -PathType Leaf)) { continue }
            $number = 0
            foreach ($line in @(Get-Content -Path $file -ErrorAction SilentlyContinue)) {
                $number++
                $text = $line.Trim()
                if (-not $text -or $text.StartsWith('#') -or $text -match '^[A-Za-z_][A-Za-z0-9_]*\s*=') { continue }
                if ($file -eq '/etc/rc.local' -and $text -match '^(exit 0|#!)') { continue }
                [PSCustomObject]@{
                    Name     = Split-Path -Leaf $file
                    Command  = ConvertTo-SecurityText $text
                    Location = "${file}:$number"
                    User     = if ($file -like '/var/spool/cron/*') { Split-Path -Leaf $file } else { $null }
                }
            }
        }
        foreach ($unit in @(Get-ChildItem -Path /etc/systemd/system -Filter '*.service' -File -ErrorAction SilentlyContinue)) {
            $exec = @(Select-String -Path $unit.FullName -Pattern '^\s*ExecStart\s*=\s*(.+)$' -ErrorAction SilentlyContinue | ForEach-Object { $_.Matches[0].Groups[1].Value.Trim() })
            $user = Select-String -Path $unit.FullName -Pattern '^\s*User\s*=\s*(.+)$' -ErrorAction SilentlyContinue | Select-Object -First 1
            foreach ($command in $exec) {
                [PSCustomObject]@{ Name = $unit.BaseName; Command = ConvertTo-SecurityText $command; Location = $unit.FullName; User = if ($user) { $user.Matches[0].Groups[1].Value.Trim() } else { 'root' } }
            }
        }
        foreach ($entry in @(Get-ChildItem -Path /etc/xdg/autostart/*.desktop, /home/*/.config/autostart/*.desktop -File -ErrorAction SilentlyContinue)) {
            $exec = Select-String -Path $entry.FullName -Pattern '^Exec\s*=\s*(.+)$' -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($exec) {
                [PSCustomObject]@{ Name = $entry.BaseName; Command = ConvertTo-SecurityText $exec.Matches[0].Groups[1].Value; Location = $entry.FullName; User = if ($entry.FullName -match '^/home/([^/]+)/') { $Matches[1] } else { $null } }
            }
        }
        return
    }

    # Run keys of the machine and the loaded user profiles, the Startup folders and the scheduled
    # tasks that are not Windows' own.
    $keys = @(
        @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; User = $null },
        @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'; User = $null },
        @{ Path = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'; User = $null }
    )
    foreach ($hive in @(Get-ChildItem -Path Registry::HKEY_USERS -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' })) {
        $user = try { (New-Object System.Security.Principal.SecurityIdentifier($hive.PSChildName)).Translate([System.Security.Principal.NTAccount]).Value } catch { $hive.PSChildName }
        $keys += @{ Path = "Registry::HKEY_USERS\$($hive.PSChildName)\Software\Microsoft\Windows\CurrentVersion\Run"; User = $user }
        $keys += @{ Path = "Registry::HKEY_USERS\$($hive.PSChildName)\Software\Microsoft\Windows\CurrentVersion\RunOnce"; User = $user }
    }
    foreach ($key in $keys) {
        $item = Get-ItemProperty -Path $key.Path -ErrorAction SilentlyContinue
        if (-not $item) { continue }
        foreach ($property in $item.PSObject.Properties) {
            if ($property.Name -like 'PS*') { continue }
            [PSCustomObject]@{ Name = $property.Name; Command = ConvertTo-SecurityText $property.Value; Location = ($key.Path -replace '^Registry::', '' -replace '^HKEY_USERS\\S-1-5-21-[\d-]+', 'HKCU'); User = $key.User }
        }
    }
    $folders = @("$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp") + @(Get-ChildItem -Path "$env:SystemDrive\Users\*\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup" -Directory -ErrorAction SilentlyContinue | Select-Object -ExpandProperty FullName)
    foreach ($file in @(Get-ChildItem -Path $folders -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'desktop.ini' })) {
        $target = $null
        if ($file.Extension -eq '.lnk') {
            try { $target = (New-Object -ComObject WScript.Shell).CreateShortcut($file.FullName); $target = "$($target.TargetPath) $($target.Arguments)" } catch { $target = $null }
        }
        [PSCustomObject]@{ Name = $file.Name; Command = ConvertTo-SecurityText $(if ($target) { $target } else { $file.FullName }); Location = $file.DirectoryName; User = if ($file.FullName -match '\\Users\\([^\\]+)\\') { $Matches[1] } else { $null } }
    }
    foreach ($task in @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskPath -notlike '\Microsoft\*' -and $_.State -ne 'Disabled' })) {
        foreach ($action in @($task.Actions | Where-Object { $_.Execute })) {
            [PSCustomObject]@{ Name = $task.TaskName; Command = ConvertTo-SecurityText "$($action.Execute) $($action.Arguments)"; Location = "Task Scheduler $($task.TaskPath)"; User = $task.Principal.UserId }
        }
    }
}

function Get-SecurityOs {
    # The operating system: its Id ('windows', or the ID of /etc/os-release: ubuntu, debian, ...), its Name (the caption,
    # PRETTY_NAME), its Version (Windows: the build with the revision, 10.0.19045.5555, which is what the cumulative
    # updates of Microsoft change and the rules of their security updates compare; Linux: VERSION_ID, 26.04) and on Linux
    # its Kernel. One item, none when the system does not tell what it is.
    param ([bool]$OnLinux)

    if ($OnLinux) {
        $osRelease = @{}
        foreach ($line in @(Get-Content -Path /etc/os-release -ErrorAction SilentlyContinue)) {
            if ($line -match '^(\w+)=(.*)$') { $osRelease[$Matches[1]] = $Matches[2].Trim('"') }
        }
        if (-not $osRelease['ID']) { return }
        [PSCustomObject]@{
            Id      = ConvertTo-SecurityText $osRelease['ID'] 100
            Name    = ConvertTo-SecurityText $osRelease['PRETTY_NAME'] 300
            Version = ConvertTo-SecurityText $osRelease['VERSION_ID'] 100
            Kernel  = ConvertTo-SecurityText "$(uname -r 2>$null)" 100
            # The release (noble, resolute): what the security tracker of the distribution is organised by.
            Codename = ConvertTo-SecurityText $osRelease['VERSION_CODENAME'] 50
            # The CPU architecture (x86_64, aarch64): a CVE of Arm cores does not concern an x86 device.
            Arch = ConvertTo-SecurityText "$(uname -m 2>$null)" 50
        }
        return
    }
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -Property Caption, Version -ErrorAction Stop
    $revision = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name UBR -ErrorAction Stop).UBR
    # The revision is missing on very old systems: the build alone would say less than it seems to.
    if ("$($os.Version)" -match '^\d+\.\d+\.\d+$' -and "$revision" -match '^\d+$') {
        [PSCustomObject]@{ Id = 'windows'; Name = ConvertTo-SecurityText $os.Caption 300; Version = "$($os.Version).$revision"; Kernel = $null; Codename = $null; Arch = ConvertTo-SecurityText "$env:PROCESSOR_ARCHITECTURE" 50 }
    }
}

function Get-SecurityAdmins {
    param ([bool]$OnLinux)

    if ($OnLinux) {
        # uid 0 and the members of the groups that may use sudo.
        $shells = @{}
        foreach ($line in @(Get-Content -Path /etc/passwd -ErrorAction SilentlyContinue)) {
            $entry = $line -split ':'
            if ($entry.Count -lt 7) { continue }
            $shells[$entry[0]] = $entry[6]
            if ($entry[2] -eq '0') { [PSCustomObject]@{ Name = $entry[0]; Source = 'uid 0'; Enabled = $entry[6] -notmatch '(nologin|false)$' } }
        }
        foreach ($group in 'sudo', 'wheel', 'admin') {
            $entry = "$(getent group $group 2>$null)" -split ':'
            if ($entry.Count -lt 4 -or -not $entry[3]) { continue }
            foreach ($name in ($entry[3] -split ',' | Where-Object { $_ })) {
                [PSCustomObject]@{ Name = $name; Source = "group $group"; Enabled = -not ("$($shells[$name])" -match '(nologin|false)$') }
            }
        }
        return
    }

    $sid = 'S-1-5-32-544'
    $members = @()
    try {
        $members = @(Get-LocalGroupMember -SID $sid -ErrorAction Stop | ForEach-Object { @{ Name = "$($_.Name)"; Source = "$($_.PrincipalSource)"; Sid = "$($_.SID)" } })
    }
    catch {
        # Get-LocalGroupMember fails on members it cannot resolve (removed domain or Entra ID accounts).
        try {
            $group = (New-Object System.Security.Principal.SecurityIdentifier($sid)).Translate([System.Security.Principal.NTAccount]).Value.Split('\')[-1]
            $members = @(([ADSI]"WinNT://./$group,group").psbase.Invoke('Members') | ForEach-Object {
                    $path = $_.GetType().InvokeMember('ADsPath', 'GetProperty', $null, $_, $null)
                    @{ Name = ($path -replace '^WinNT://', '' -replace '/', '\'); Source = if ($path -match "^WinNT://$([regex]::Escape($env:COMPUTERNAME))/") { 'Local' } else { 'Domain' }; Sid = $null }
                })
        }
        catch { }
    }
    $local = @{}
    try { foreach ($user in @(Get-LocalUser -ErrorAction Stop)) { $local["$($user.SID)"] = $user.Enabled } } catch { }
    foreach ($member in $members) {
        [PSCustomObject]@{ Name = $member.Name; Source = $member.Source; Enabled = if ($member.Sid -and $local.ContainsKey($member.Sid)) { [bool]$local[$member.Sid] } else { $null } }
    }
}

function Get-SecurityPosture {
    param (
        [bool]$OnLinux,
        [bool]$InContainer,
        # What the last apt-get update of the agent said (Get-AptUpdates writes it).
        [string]$AptStatePath = ''
    )

    $posture = @{}
    if ($OnLinux) {
        if (-not $InContainer) {
            $firewall = Get-LinuxFirewall
            $posture.FirewallEnabled = $firewall.Enabled
            $posture.FirewallDetail = $firewall.Detail
            if (Get-Command -Name findmnt -CommandType Application -ErrorAction SilentlyContinue) {
                $unencrypted = Get-LinuxUnencryptedMounts
                if ($null -ne $unencrypted) {
                    $posture.DiskEncrypted = @($unencrypted).Count -eq 0
                    if (@($unencrypted).Count -gt 0) { $posture.UnencryptedMounts = @($unencrypted) -join ', ' }
                }
            }
        }
        $apt = Get-AptUpdateState -Path $AptStatePath
        if ($apt) {
            $posture.AptUpdateOk = $apt.Ok
            if (-not $apt.Ok) { $posture.AptUpdateErrors = $apt.Errors }
        }
        $efi = @(Get-ChildItem -Path '/sys/firmware/efi/efivars/SecureBoot-*' -ErrorAction SilentlyContinue | Select-Object -First 1)
        if ($efi) {
            try { $bytes = [System.IO.File]::ReadAllBytes($efi[0].FullName); $posture.SecureBoot = $bytes[-1] -eq 1 } catch { }
        }
        $sshd = Get-Command -Name sshd -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($sshd -and (Test-Path -Path /etc/ssh/sshd_config)) {
            $config = @(& $sshd.Source -T 2>$null)
            if ($LASTEXITCODE -eq 0) {
                foreach ($line in $config) {
                    if ($line -match '^permitrootlogin\s+(\S+)') { $posture.SshRootLogin = $Matches[1] -replace '^without-password$', 'prohibit-password' }
                    if ($line -match '^passwordauthentication\s+(\S+)') { $posture.SshPasswordAuthentication = $Matches[1] -eq 'yes' }
                }
            }
        }
        if (Test-Path -Path /etc/apt/apt.conf.d) {
            $periodic = (Get-Content -Path /etc/apt/apt.conf.d/* -Raw -ErrorAction SilentlyContinue) -join "`n"
            $posture.AutomaticUpdates = $periodic -match 'APT::Periodic::Unattended-Upgrade\s+"(1|true)"'
            # The last upgrade apt recorded (its history is rotated monthly, the older ones are gzipped).
            foreach ($log in @(Get-ChildItem -Path /var/log/apt/history.log* -File -ErrorAction SilentlyContinue | Sort-Object -Property LastWriteTime -Descending)) {
                try {
                    $text = if ($log.Extension -eq '.gz') {
                        $stream = New-Object System.IO.Compression.GZipStream([System.IO.File]::OpenRead($log.FullName), [System.IO.Compression.CompressionMode]::Decompress)
                        try { (New-Object System.IO.StreamReader($stream)).ReadToEnd() } finally { $stream.Dispose() }
                    } else { [System.IO.File]::ReadAllText($log.FullName) }
                }
                catch { continue }
                $last = $null
                foreach ($block in ($text -split '(?m)^\s*$')) {
                    if ($block -match '(?m)^Upgrade:' -and $block -match '(?m)^Start-Date:\s*(\d{4}-\d{2}-\d{2})') { $last = [datetime]$Matches[1] }
                }
                if ($last) { $posture.DaysSinceUpdate = [int]((Get-Date) - $last).TotalDays; break }
            }
        }
        return $posture
    }

    try {
        $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)
        $posture.FirewallEnabled = $profiles.Count -gt 0 -and -not (@($profiles | ForEach-Object { "$($_.Enabled)" }) -contains 'False')
    }
    catch { }

    # The antivirus Windows Security Center knows (workstations), Microsoft Defender's own status.
    $defender = try { Get-MpComputerStatus -ErrorAction Stop } catch { $null }
    $products = @(try { Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntivirusProduct -ErrorAction Stop } catch { })
    $active = $null
    foreach ($product in $products) {
        $state = '{0:X6}' -f [int]$product.productState
        $item = @{ Name = "$($product.displayName)"; Enabled = @('10', '11') -contains $state.Substring(2, 2); UpToDate = $state.Substring(4, 2) -eq '00' }
        if (-not $active -or ($item.Enabled -and -not $active.Enabled) -or ($item.Enabled -and $active.Name -match 'Defender')) { $active = $item }
    }
    if ($active -and -not ($active.Name -match 'Defender' -and $defender)) {
        $posture.AntivirusName = $active.Name
        $posture.AntivirusEnabled = $active.Enabled
        $posture.AntivirusUpToDate = $active.UpToDate
    } elseif ($defender) {
        $posture.AntivirusName = 'Microsoft Defender Antivirus'
        # Passive (another antivirus protects the device) or not running: not known to be off.
        if (-not "$($defender.AMRunningMode)" -or "$($defender.AMRunningMode)" -eq 'Normal') {
            $posture.AntivirusEnabled = [bool]$defender.AntivirusEnabled
            $posture.RealTimeProtection = [bool]$defender.RealTimeProtectionEnabled
            $posture.AntivirusUpToDate = $defender.AntivirusSignatureAge -le 7
        }
    } elseif ($products.Count -eq 0 -and (Get-CimInstance -ClassName Win32_OperatingSystem -Property ProductType).ProductType -eq 1) {
        # A workstation that knows no antivirus at all.
        $posture.AntivirusEnabled = $false
    }

    try {
        $volume = Get-CimInstance -Namespace root/cimv2/Security/MicrosoftVolumeEncryption -ClassName Win32_EncryptableVolume -Filter "DriveLetter = '$env:SystemDrive'" -ErrorAction Stop
        if ($volume) {
            $posture.DiskEncrypted = [int]$volume.ProtectionStatus -eq 1
            if (-not $posture.DiskEncrypted) { $posture.UnencryptedMounts = "$env:SystemDrive" }
        }
    }
    catch { }
    try { $posture.SecureBoot = [bool](Confirm-SecureBootUEFI -ErrorAction Stop) } catch { }

    $terminal = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -ErrorAction SilentlyContinue
    if ($terminal) { $posture.RdpEnabled = [int]$terminal.fDenyTSConnections -eq 0 }
    $rdp = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -ErrorAction SilentlyContinue
    if ($rdp -and $null -ne $rdp.UserAuthentication) { $posture.RdpNla = [int]$rdp.UserAuthentication -eq 1 }
    try { $posture.Smb1Enabled = [bool](Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol } catch { }
    $system = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction SilentlyContinue
    if ($system) { $posture.UacEnabled = $null -eq $system.EnableLUA -or [int]$system.EnableLUA -ne 0 }
    try {
        $guest = Get-LocalUser -ErrorAction Stop | Where-Object { "$($_.SID)" -like '*-501' } | Select-Object -First 1
        if ($guest) { $posture.GuestEnabled = [bool]$guest.Enabled }
    }
    catch { }
    $winlogon = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction SilentlyContinue
    if ($winlogon) { $posture.AutoLogon = "$($winlogon.AutoAdminLogon)" -eq '1' -and $null -ne $winlogon.PSObject.Properties['DefaultPassword'] }
    $au = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -ErrorAction SilentlyContinue
    $posture.AutomaticUpdates = -not ($au -and [int]$au.NoAutoUpdate -eq 1)
    $installed = @(Get-HotFix -ErrorAction SilentlyContinue | Where-Object { $_.InstalledOn } | Sort-Object -Property InstalledOn -Descending | Select-Object -First 1)
    if ($installed) { $posture.DaysSinceUpdate = [int]((Get-Date) - $installed[0].InstalledOn).TotalDays }

    return $posture
}

function Get-SecurityWebLogs {
    # The new lines of the logs of the web servers and proxies of the host (web.log): every *.log in
    # /var/log/nginx, apache2, httpd, lighttpd, caddy and traefik, the error logs (a name with "error")
    # only when the policy names them (the file names its parsers ask for, null for all), each from
    # the byte its previous read stopped at. The position is "hash of the path:offset:mark of the head" per
    # file, joined by ";" (the server takes 512 characters: the 12 files written last).
    param (
        $Want,
        [datetime]$Since,
        $Cursor,
        [int]$MaxRecords = 20000,
        # About this many bytes of messages per collection (the server takes 16 MB unpacked per request).
        [int]$LogBytes = 3MB,
        [string[]]$Directories = @('/var/log/nginx', '/var/log/apache2', '/var/log/httpd', '/var/log/lighttpd', '/var/log/caddy', '/var/log/traefik')
    )

    $none = @{ logs = @(); cursors = @{} }
    if (-not $Want -or (-not $Want.All -and $Want.Ids.Count -eq 0)) { return $none }
    $directories = @($Directories | Where-Object { Test-Path -Path $_ -PathType Container })
    if ($directories.Count -eq 0) { return $none }

    $positions = @{}
    foreach ($item in ("$Cursor" -split ';')) {
        if ($item -match '^(\w{8}):(\d+):(\w+)$') { $positions[$Matches[1]] = @{ Offset = [int64]$Matches[2]; Mark = $Matches[3] } }
    }
    $files = @(Get-ChildItem -Path $directories -Filter '*.log' -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 12)
    $rows = New-Object System.Collections.Generic.List[object]
    $moved = New-Object System.Collections.Generic.List[string]
    [int64]$bytes = 0
    $cut = $false
    foreach ($file in $files) {
        if ($Want.All) { if ($file.Name -match 'error') { continue } }
        elseif (@($Want.Ids) -notcontains $file.Name) { continue }
        $key = Get-SecurityShortHash $file.FullName
        $key = $key.PadRight(8, '0').Substring(0, 8)
        try { $stream = [System.IO.File]::Open($file.FullName, 'Open', 'Read', 'ReadWrite') } catch { continue }
        try {
            $head = New-Object byte[] ([Math]::Min(128, $stream.Length))
            [void]$stream.Read($head, 0, $head.Length)
            $mark = Get-SecurityShortHash ([System.Convert]::ToBase64String($head))
            $offset = [int64]0
            $known = $positions[$key]
            if ($known -and $known.Mark -eq $mark -and $known.Offset -le $stream.Length) { $offset = $known.Offset }
            elseif (-not $known) { $offset = [Math]::Max(0, $stream.Length - 4MB) }
            if ($cut) { if ($known) { $moved.Add("${key}:$($known.Offset):$($known.Mark)") }; continue }
            [void]$stream.Seek($offset, 'Begin')
            $buffer = New-Object byte[] ([int][Math]::Min(4MB, $stream.Length - $offset))
            $read = $stream.Read($buffer, 0, $buffer.Length)
            # Only whole lines: the rest is read next time.
            $end = [Array]::LastIndexOf($buffer, [byte]10, [Math]::Max(0, $read - 1))
            $consumed = if ($end -ge 0 -and $read -gt 0) { $end + 1 } else { 0 }
            # The position is the byte where the next collection starts: the lines the budget did not reach are read then.
            $lines = ([System.Text.Encoding]::UTF8.GetString($buffer, 0, $consumed)) -split "`n"
            [int64]$position = $offset
            for ($index = 0; $index -lt $lines.Count - 1; $index++) {
                $line = $lines[$index]
                if ($bytes -ge $LogBytes -or $rows.Count -ge $MaxRecords) { $cut = $true; break }
                $position += [System.Text.Encoding]::UTF8.GetByteCount($line) + 1
                if (-not $line.Trim()) { continue }
                # The access log has its time in "[04/Nov/2026:10:23:40 +0000]", the error log in "2026/11/04 10:23:40".
                $time = $null
                $parsed = [DateTimeOffset]::MinValue
                if ($line -match '\[(\d{2}/\w{3}/\d{4}:\d{2}:\d{2}:\d{2}) ([+-]\d{2})(\d{2})\]') {
                    if ([DateTimeOffset]::TryParseExact("$($Matches[1]) $($Matches[2]):$($Matches[3])", 'dd/MMM/yyyy:HH:mm:ss zzz', [System.Globalization.CultureInfo]::InvariantCulture, 'None', [ref]$parsed)) { $time = $parsed.UtcDateTime }
                }
                elseif ($line -match '^(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}) ') {
                    $local = [datetime]::MinValue
                    if ([datetime]::TryParseExact($Matches[1], 'yyyy/MM/dd HH:mm:ss', [System.Globalization.CultureInfo]::InvariantCulture, 'None', [ref]$local)) { $time = $local.ToUniversalTime() }
                }
                if (-not $time) { $time = [datetime]::UtcNow }
                if ($time -lt $Since.ToUniversalTime()) { continue }
                $text = ConvertTo-SecurityText $line.TrimEnd("`r") 2000
                $rows.Add([object[]]@($time.ToString('o'), $file.Name, $text))
                $bytes += 100 + $text.Length
            }
            $moved.Add("${key}:${position}:$mark")
        }
        finally { $stream.Dispose() }
    }

    $logs = @()
    if ($rows.Count -gt 0) { $logs = @(@{ source = 'web.log'; fields = @('Time', 'File', 'Message'); rows = $rows.ToArray() }) }
    $cursors = @{}
    if ($moved.Count -gt 0) { $cursors['web.log'] = ($moved -join ';') }
    return @{ logs = $logs; cursors = $cursors }
}

function Get-SecurityDockerLogs {
    # The lines the containers wrote to their log since the previous collection (docker.logs), only
    # of the images the collection policy asks for (the short name of an image: no registry, no tag,
    # "nginx" for "ghcr.io/acme/nginx:1.27"). The position is the end of the previous window (unix
    # seconds): a window is [position, now), so no line is read twice or missed. Nothing without
    # docker or without access to its socket.
    param (
        # What the policy asks for: the image names, null for every container.
        $Want,
        [datetime]$Since,
        $Cursor,
        [int]$MaxRecords = 20000,
        # About this many bytes of messages per collection (the server takes 16 MB unpacked per request).
        [int]$LogBytes = 3MB
    )

    $none = @{ logs = @(); cursors = @{} }
    if (-not $Want -or (-not $Want.All -and $Want.Ids.Count -eq 0)) { return $none }
    if (-not (Get-Command -Name docker -CommandType Application -ErrorAction SilentlyContinue)) { return $none }

    $until = [int64]([DateTimeOffset]::UtcNow).ToUnixTimeSeconds()
    $from = if ("$Cursor" -match '^\d+$' -and [int64]$Cursor -le $until) { [int64]$Cursor } else { [int64]([DateTimeOffset]$Since).ToUnixTimeSeconds() }
    # A day back at most, whatever the position says (a device that was off for a long time).
    $from = [Math]::Max($from, $until - 86400)

    $containers = @(docker ps --no-trunc --format '{{.ID}}|{{.Names}}|{{.Image}}' 2>$null)
    if ($LASTEXITCODE -ne 0) { return $none }

    $rows = New-Object System.Collections.Generic.List[object]
    [int64]$bytes = 0
    $cut = $false
    foreach ($line in $containers) {
        if ($cut) { break }
        $parts = "$line" -split '\|', 3
        if ($parts.Count -ne 3) { continue }
        $id = $parts[0]
        $name = $parts[1]
        # "registry:5000/acme/nginx:1.27@sha256:..." -> "nginx"
        $image = ($parts[2] -replace '@.*$', '' -split '/')[-1] -replace ':[^:]*$', ''
        if (-not $Want.All -and @($Want.Ids | ForEach-Object { "$_".ToLowerInvariant() }) -notcontains $image.ToLowerInvariant()) { continue }
        # One second of margin on both sides, the exact window is cut below.
        $output = @(docker logs --timestamps --since ($from - 1) --until ($until + 1) $id 2>&1)
        foreach ($entry in $output) {
            if ($bytes -ge $LogBytes -or $rows.Count -ge $MaxRecords) { $cut = $true; break }
            # "2026-11-04T10:23:40.123456789Z the line" (the stderr of the container comes as an error record).
            if ("$entry" -notmatch '^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(\.\d+)?Z (.*)$') { continue }
            $fraction = if ($Matches[2]) { $Matches[2].PadRight(8, '0').Substring(0, 8) } else { '' }
            $time = [DateTimeOffset]::MinValue
            if (-not [DateTimeOffset]::TryParse("$($Matches[1])${fraction}Z", [System.Globalization.CultureInfo]::InvariantCulture, 'AssumeUniversal', [ref]$time)) { continue }
            $seconds = $time.ToUnixTimeSeconds()
            if ($seconds -lt $from -or $seconds -ge $until) { continue }
            $message = ConvertTo-SecurityText $Matches[3] 2000
            if (-not $message) { continue }
            $rows.Add([object[]]@($time.UtcDateTime.ToString('o'), $name, $image, $message))
            $bytes += 100 + $message.Length
        }
    }

    $logs = @()
    if ($rows.Count -gt 0) { $logs = @(@{ source = 'docker.logs'; fields = @('Time', 'Container', 'Image', 'Message'); rows = $rows.ToArray() }) }
    # A window cut by the limit goes on from where its last line was, not from the end of it.
    $position = $until
    if ($cut) { $position = [Math]::Max($from, [int64]([DateTimeOffset]::Parse($rows[$rows.Count - 1][0]).ToUnixTimeSeconds())) }
    return @{ logs = $logs; cursors = @{ 'docker.logs' = "$position" } }
}

function Get-SecurityLogs {
    # The raw records of the logs the parsers of the server read, from the position the server
    # acknowledged last, only the ones the collection policy asks for (the identifiers / event ids
    # of the enabled parsers: filtered here, so a busy log is not sent whole). The agent does not
    # interpret them. Returns the logs as columns (field names once) and the new positions.
    param (
        [bool]$OnLinux,
        # Where to start without a position: this far back.
        [datetime]$Since,
        # Position per log from the previous collection the server took.
        $Cursors = @{},
        # What to send: the values of the identifier / event id per log, null for all, none for none.
        $Policy,
        [int]$MaxRecords = 20000,
        # About this many bytes of one Windows log per collection.
        [int]$LogBytes = 3MB
    )

    $logs = New-Object System.Collections.Generic.List[object]
    $moved = @{}
    # What the policy asks for of a log: All, or the Ids (none when the log is not listed).
    $wanted = {
        param ($Source)
        $property = if ($Policy -and $Policy.sources) { $Policy.sources.PSObject.Properties[$Source] } else { $null }
        if ($property -and $null -eq $property.Value) { return [pscustomobject]@{ All = $true; Ids = @() } }
        return [pscustomobject]@{ All = $false; Ids = @(if ($property) { $property.Value }) }
    }

    if ($OnLinux) {
        $docker = Get-SecurityDockerLogs -Want (& $wanted 'docker.logs') -Since $Since -Cursor $Cursors['docker.logs'] -MaxRecords $MaxRecords -LogBytes $LogBytes
        $web = Get-SecurityWebLogs -Want (& $wanted 'web.log') -Since $Since -Cursor $Cursors['web.log'] -MaxRecords $MaxRecords -LogBytes $LogBytes
        $extra = @{ logs = @(@($docker.logs) + @($web.logs)); cursors = @{} + $docker.cursors + $web.cursors }
        $want = & $wanted 'linux.auth'
        if (-not $want.All -and $want.Ids.Count -eq 0) { return $extra }
        $ids = if ($want.All) { $null } else { $want.Ids }
        $rows = New-Object System.Collections.Generic.List[object]
        $cursor = $Cursors['linux.auth']
        if (Get-Command -Name journalctl -CommandType Application -ErrorAction SilentlyContinue) {
            # auth and authpriv: sshd, sudo, su, useradd, usermod, gpasswd, PAM.
            $arguments = @('-q', '--no-pager', '-o', 'json', '--output-fields=MESSAGE,SYSLOG_IDENTIFIER,_PID')
            $arguments += $(if ($cursor) { "--after-cursor=$cursor" } else { "--since=@$([int64]([DateTimeOffset]$Since).ToUnixTimeSeconds())" })
            $arguments += @('SYSLOG_FACILITY=4', 'SYSLOG_FACILITY=10')
            if ($ids) { $arguments += @($ids | ForEach-Object { "SYSLOG_IDENTIFIER=$_" }) }
            $last = $null
            # Streamed, and at most about LogBytes of messages per collection (the budget of the Windows logs: the server
            # takes 16 MB unpacked). journalctl is stopped there; the rest is read from the cursor next time, so nothing is lost.
            [int64]$bytes = 0
            $info = [System.Diagnostics.ProcessStartInfo]::new('journalctl')
            foreach ($argument in $arguments) { $info.ArgumentList.Add([string]$argument) }
            $info.RedirectStandardOutput = $true
            $info.RedirectStandardError = $true
            $info.UseShellExecute = $false
            $journal = [System.Diagnostics.Process]::Start($info)
            $journalErrors = $journal.StandardError.ReadToEndAsync()
            try {
                while ($null -ne ($line = $journal.StandardOutput.ReadLine())) {
                    if ($rows.Count -ge $MaxRecords -or $bytes -ge $LogBytes) { break }
                    try { $entry = $line | ConvertFrom-Json } catch { continue }
                    $last = $entry.__CURSOR
                    # A message that is not valid UTF-8 comes as a list of bytes.
                    $message = if ($entry.MESSAGE -is [string]) { $entry.MESSAGE } else { try { [System.Text.Encoding]::UTF8.GetString([byte[]]@($entry.MESSAGE)) } catch { $null } }
                    if (-not $message) { continue }
                    $text = ConvertTo-SecurityText $message 2000
                    $bytes += 100 + $text.Length
                    $rows.Add([object[]]@([DateTimeOffset]::FromUnixTimeMilliseconds([int64]([int64]$entry.__REALTIME_TIMESTAMP / 1000)).UtcDateTime.ToString('o'), $entry.SYSLOG_IDENTIFIER, $(if ($entry._PID) { [int]$entry._PID } else { $null }), $text))
                }
            }
            finally {
                if (-not $journal.HasExited) { $journal.Kill() }
                $journal.Dispose()
            }
            if ($last) { $moved['linux.auth'] = $last }
        }
        else {
            # Without a journal: auth.log / secure, read from the byte the previous collection stopped at
            # (a new file, after a rotation, is read from its start). The position is "offset:start of the file".
            $path = @('/var/log/auth.log', '/var/log/secure') | Where-Object { Test-Path -Path $_ } | Select-Object -First 1
            if ($path) {
                $stream = [System.IO.File]::Open($path, 'Open', 'Read', 'ReadWrite')
                try {
                    $head = New-Object byte[] ([Math]::Min(128, $stream.Length))
                    [void]$stream.Read($head, 0, $head.Length)
                    $mark = Get-SecurityShortHash ([System.Convert]::ToBase64String($head))
                    $offset = [int64]0
                    if ($cursor -match '^(\d+):(\w+)$' -and $Matches[2] -eq $mark -and [int64]$Matches[1] -le $stream.Length) { $offset = [int64]$Matches[1] }
                    elseif (-not $cursor) { $offset = [Math]::Max(0, $stream.Length - 8MB) }
                    [void]$stream.Seek($offset, 'Begin')
                    $buffer = New-Object byte[] ([int][Math]::Min(8MB, $stream.Length - $offset))
                    $read = $stream.Read($buffer, 0, $buffer.Length)
                    # Only whole lines: the rest is read next time.
                    $end = [Array]::LastIndexOf($buffer, [byte]10, [Math]::Max(0, $read - 1))
                    $consumed = if ($end -ge 0 -and $read -gt 0) { $end + 1 } else { 0 }
                    $text = [System.Text.Encoding]::UTF8.GetString($buffer, 0, $consumed)
                    foreach ($line in ($text -split "`n")) {
                        $time = $null
                        $rest = $null
                        # "2026-10-05T10:00:01.123+02:00 host sshd[123]: ..." or "Oct  5 10:00:01 host sshd[123]: ..."
                        if ($line -match '^(\d{4}-\d{2}-\d{2}T[\d:.]+([+-]\d{2}:?\d{2}|Z)?)\s+\S+\s+(.*)$') {
                            $parsed = [DateTimeOffset]::MinValue
                            if ([DateTimeOffset]::TryParse($Matches[1], [ref]$parsed)) { $time = $parsed.LocalDateTime }
                            $rest = $Matches[3]
                        } elseif ($line -match '^([A-Z][a-z]{2})\s+(\d{1,2}) (\d{2}:\d{2}:\d{2})\s+\S+\s+(.*)$') {
                            $rest = $Matches[4]
                            $parsed = [datetime]::MinValue
                            if ([datetime]::TryParseExact("$($Matches[1]) $($Matches[2]) $((Get-Date).Year) $($Matches[3])", 'MMM d yyyy HH:mm:ss', [System.Globalization.CultureInfo]::InvariantCulture, 'AllowWhiteSpaces', [ref]$parsed)) {
                                $time = if ($parsed -gt (Get-Date).AddDays(1)) { $parsed.AddYears(-1) } else { $parsed }
                            }
                        }
                        if (-not $time -or $time -lt $Since -or $rest -notmatch '^([^\s\[:]+)(\[(\d+)\])?:\s?(.*)$') { continue }
                        if ($ids -and @($ids) -notcontains $Matches[1]) { continue }
                        if ($rows.Count -ge $MaxRecords) { break }
                        $rows.Add([object[]]@($time.ToUniversalTime().ToString('o'), $Matches[1], $(if ($Matches[3]) { [int]$Matches[3] } else { $null }), (ConvertTo-SecurityText $Matches[4] 2000)))
                    }
                    $moved['linux.auth'] = "$($offset + $consumed):$mark"
                }
                finally { $stream.Dispose() }
            }
        }
        if ($rows.Count -gt 0) { $logs.Add(@{ source = 'linux.auth'; fields = @('Time', 'Identifier', 'Pid', 'Message'); rows = $rows.ToArray() }) }
        foreach ($log in @($extra.logs)) { $logs.Add($log) }
        foreach ($key in @($extra.cursors.Keys)) { $moved[$key] = $extra.cursors[$key] }
        return @{ logs = $logs.ToArray(); cursors = $moved }
    }

    # Windows: the events the parsers read, each with its EventData (or UserData) as Data, from the
    # EventRecordID the previous collection stopped at (a day back at the first one); field names
    # without spaces ("Threat Name" is ThreatName).
    $channels = @(
        @{ Source = 'windows.security'; Log = 'Security' },
        @{ Source = 'windows.system'; Log = 'System' },
        @{ Source = 'windows.defender'; Log = 'Microsoft-Windows-Windows Defender/Operational' }
    )
    foreach ($channel in $channels) {
        $want = & $wanted $channel.Source
        if (-not $want.All -and $want.Ids.Count -eq 0) { continue }
        $ids = if ($want.All) { $null } else { $want.Ids }
        $conditions = @()
        if ($ids) { $conditions += '(' + ((@($ids) | ForEach-Object { "EventID=$([int]$_)" }) -join ' or ') + ')' }
        $position = $Cursors[$channel.Source]
        $conditions += $(if ($position) { "EventRecordID>$([int64]$position)" } else { 'TimeCreated[timeDiff(@SystemTime) <= 86400000]' })
        $events = @(try { Get-WinEvent -LogName $channel.Log -FilterXPath "*[System[$($conditions -join ' and ')]]" -MaxEvents $MaxRecords -Oldest -ErrorAction Stop } catch { })
        if ($events.Count -eq 0) { continue }
        $rows = New-Object System.Collections.Generic.List[object]
        # At most about LogBytes of a log per collection (the server takes 16 MB unpacked): the
        # position moves to the last record sent, the rest comes with the next collection.
        $size = 0
        $last = $null
        foreach ($record in $events) {
            if ($size -ge $LogBytes) { break }
            $data = @{}
            try {
                $xml = [xml]$record.ToXml()
                $items = if ($xml.Event.EventData) { @($xml.Event.EventData.Data) } else { @() }
                foreach ($item in $items) {
                    if ($item -is [System.Xml.XmlElement] -and $item.GetAttribute('Name')) { $data[($item.GetAttribute('Name') -replace '\s', '')] = ConvertTo-SecurityText $item.InnerText 1000 }
                }
                if ($xml.Event.UserData) {
                    foreach ($node in @($xml.Event.UserData.ChildNodes)) {
                        foreach ($child in @($node.ChildNodes)) { if ($child -is [System.Xml.XmlElement]) { $data[$child.LocalName] = ConvertTo-SecurityText $child.InnerText 1000 } }
                    }
                }
            }
            catch { }
            $rows.Add([object[]]@($record.TimeCreated.ToUniversalTime().ToString('o'), [int]$record.Id, $record.ProviderName, [int]$record.Level, $data))
            $size += 100 + "$($record.ProviderName)".Length
            foreach ($entry in $data.GetEnumerator()) { $size += 6 + $entry.Key.Length + "$($entry.Value)".Length }
            $last = $record.RecordId
        }
        $moved[$channel.Source] = [int64]$last
        $logs.Add(@{ source = $channel.Source; fields = @('Time', 'Id', 'Provider', 'Level', 'Data'); rows = $rows.ToArray() })
    }

    return @{ logs = $logs.ToArray(); cursors = $moved }
}

function Get-SecurityInventory {
    param (
        [bool]$OnLinux,
        [string]$CachePath = '',
        [datetime]$Since,
        [int]$AgentPid,
        [bool]$InContainer,
        # security_logs is on in config.json: without it the logs are not even read.
        [bool]$SendLogs = $false,
        # The collection policy of the server and the positions of the logs (JSON), see Get-SecurityLogs.
        [string]$PolicyJson = '',
        [string]$CursorsJson = '',
        [string]$AptStatePath = '',
        # file_scan is on in config.json: portable programs are added to the software (Windows).
        [bool]$FileScan = $false
    )

    $inventory = @{}
    # The software of the running containers (agents 1.42.0+) and of the host together are at most what the server takes (5000): the containers
    # (a few) are read first, so the limit cuts the host's own packages, never the containers.
    [object[]]$containerSoftware = @()
    try { $containerSoftware = @(Get-DockerSoftware | Select-Object -First 200) } catch { }
    try { $inventory['software'] = @(Get-SecuritySoftware -OnLinux $OnLinux -CachePath $CachePath -FileScan $FileScan | Select-Object -First (5000 - $containerSoftware.Count)) } catch { }
    if ($containerSoftware.Count -gt 0) { $inventory['software'] = @(@($inventory['software'] | Where-Object { $_ }) + $containerSoftware) }
    # As many as the server takes of each list (more and it refuses the whole collection).
    try { $inventory['processes'] = @(Get-SecurityProcesses -OnLinux $OnLinux -AgentPid $AgentPid | Select-Object -First 1000) } catch { }
    try { $inventory['listening'] = @(Get-SecurityListening -OnLinux $OnLinux | Select-Object -First 1000) } catch { }
    try { $inventory['startup'] = @(Get-SecurityStartup -OnLinux $OnLinux | Select-Object -First 500) } catch { }
    try { $inventory['admins'] = @(Get-SecurityAdmins -OnLinux $OnLinux | Select-Object -First 200) } catch { }
    try { $inventory['os'] = @(Get-SecurityOs -OnLinux $OnLinux | Select-Object -First 1) } catch { }
    try { $inventory['posture'] = Get-SecurityPosture -OnLinux $OnLinux -InContainer $InContainer -AptStatePath $AptStatePath } catch { }
    try { Add-SecuritySoftwareContext -Software $inventory['software'] -Processes $inventory['processes'] -Listening $inventory['listening'] } catch { }
    if ($OnLinux) { try { Add-SecurityModifiedPackages -Software $inventory['software'] } catch { } }
    $records = @()
    $moved = @{}
    if ($SendLogs -and $PolicyJson) {
        try {
            $cursors = @{}
            if ($CursorsJson) { foreach ($property in ($CursorsJson | ConvertFrom-Json).PSObject.Properties) { $cursors[$property.Name] = $property.Value } }
            $result = Get-SecurityLogs -OnLinux $OnLinux -Since $Since -Cursors $cursors -Policy ($PolicyJson | ConvertFrom-Json)
            $records = @($result.logs)
            $moved = $result.cursors
        }
        catch { }
    }

    return @{ inventory = $inventory; logs = $records; cursors = $moved }
}

#endregion

function Get-PowerShellHosts {
    param (
        [bool]
        $OnLinux
    )

    # Windows PowerShell and PowerShell 7 keep their modules apart, both are checked.
    $hosts = @()
    if (-not $OnLinux) {
        $hosts += @{ Edition = 'Windows PowerShell'; Path = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" }
    }
    $pwsh = Get-Command -Name pwsh -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    $pwshPath = if ($pwsh) { $pwsh.Source } elseif (-not $OnLinux) { "$env:ProgramFiles\PowerShell\7\pwsh.exe" }
    if ($pwshPath) {
        $hosts += @{ Edition = 'PowerShell 7'; Path = $pwshPath }
    }

    return @($hosts | Where-Object { Test-Path -Path $_.Path })
}

function Invoke-PowerShellModules {
    param (
        [bool]
        $OnLinux,
        # Install the newer versions instead of only listing them.
        [switch]
        $Update,
        # Only these modules of this edition and owner (installUpdate), '' for the system-wide ones.
        [string[]]
        $Names,
        [string]
        $Edition,
        [string]
        $User,
        # With -Names: the version to install (known from the inventory), so the gallery is not
        # searched again for every installed module.
        [string]
        $Version,
        # Gets the percent (0-100) and a message while modules are updated.
        [scriptblock]
        $OnProgress
    )

    # Runs in each PowerShell edition. Only modules installed from the PowerShell Gallery with
    # Install-Module are considered; nothing ever prompts (-NonInteractive, no NuGet bootstrap).
    $moduleScript = @'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
function ConvertTo-ModuleVersion ($Value) {
    $base = ("$Value" -split '-')[0]
    if ($base -notmatch '\.') { $base += '.0' }
    try { [version]$base } catch { [version]'0.0' }
}
function Write-MdmProgress ([int]$Percent, [string]$Message) {
    # Read by the agent while the process runs (the output is only read at the end).
    if ($ProgressPath) { try { Set-Content -Path $ProgressPath -Value "$Percent|$Message" -Encoding UTF8 } catch { } }
}
$outdated = @()
$canCheck = (Get-Command -Name Get-InstalledModule -ErrorAction SilentlyContinue) -and (Get-Command -Name Find-Module -ErrorAction SilentlyContinue)
# PowerShellGet 1 (Windows PowerShell) would ask to install the NuGet provider first.
if ($canCheck -and $PSVersionTable.PSEdition -ne 'Core' -and -not (Get-PackageProvider -ListAvailable -Name NuGet -ErrorAction SilentlyContinue)) { $canCheck = $false }
if ($canCheck) {
    Write-MdmProgress 5 'Reading the installed modules'
    # Only the modules asked for (installUpdate): listing all of them (Microsoft.Graph alone has
    # dozens) and searching the gallery for each would take minutes.
    $found = if ($Names) { Get-InstalledModule -Name $Names -ErrorAction SilentlyContinue } else { Get-InstalledModule -ErrorAction SilentlyContinue }
    $installed = @($found | Where-Object { $_.Repository -eq 'PSGallery' } |
        ForEach-Object { [pscustomobject]@{ Name = $_.Name; Version = "$($_.Version)"; User = $null } })
    # Modules users installed for themselves (Install-Module -Scope CurrentUser) are not visible to
    # SYSTEM / root: read their PowerShellGet metadata. They are listed, not updated (only the
    # user can update their own profile).
    $userModules = if ($IsLinux) {
        @(Get-ChildItem -Path '/home/*/.local/share/powershell/Modules/*/*/PSGetModuleInfo.xml' -ErrorAction SilentlyContinue)
    } else {
        $folder = if ($PSVersionTable.PSEdition -eq 'Core') { 'PowerShell' } else { 'WindowsPowerShell' }
        @(Get-ChildItem -Path "$env:SystemDrive\Users\*\Documents\$folder\Modules\*\*\PSGetModuleInfo.xml", "$env:SystemDrive\Users\*\OneDrive*\Documents\$folder\Modules\*\*\PSGetModuleInfo.xml" -ErrorAction SilentlyContinue)
    }
    if ($Names) { $userModules = @($userModules | Where-Object { $Names -contains $_.Directory.Parent.Name }) }
    foreach ($file in $userModules) {
        try {
            $info = Import-Clixml -Path $file.FullName
            $user = ($file.FullName -replace '\\', '/' -split '/')[2]
            if ($info.Repository -eq 'PSGallery') { $installed += [pscustomobject]@{ Name = $info.Name; Version = "$($info.Version)"; User = $user } }
        }
        catch { }
    }
    # The newest version per module and owner (side-by-side versions).
    $installed = @($installed | Group-Object -Property Name, User | ForEach-Object { $_.Group | Sort-Object -Property { ConvertTo-ModuleVersion $_.Version } -Descending | Select-Object -First 1 })
    if ($installed) {
        $latest = @{}
        if ($Names -and $TargetVersion) {
            # The version the portal offered, found by the last inventory.
            foreach ($name in $Names) { $latest[$name] = $TargetVersion }
        } else {
            Write-MdmProgress 10 'Searching the PowerShell Gallery'
            foreach ($module in @(Find-Module -Name @($installed.Name | Select-Object -Unique) -Repository PSGallery -ErrorAction SilentlyContinue)) { $latest[$module.Name] = "$($module.Version)" }
        }
        foreach ($module in $installed) {
            $available = $latest[$module.Name]
            if ($available -and (ConvertTo-ModuleVersion $available) -gt (ConvertTo-ModuleVersion $module.Version)) {
                $outdated += [pscustomobject]@{ Name = $module.Name; Version = $module.Version; Available = $available; User = $module.User }
            }
        }
    }
}
if ($Names) {
    $outdated = @($outdated | Where-Object { $Names -contains $_.Name -and "$($_.User)" -eq "$OnlyUser" })
}
if ($Update) {
    # Installed next to the current version, like Update-Module always does; failed ones stay listed
    # with the reason. Users' own modules are left to the caller (updated as that user).
    $remaining = @()
    $done = 0
    $count = @($outdated | Where-Object { -not $_.User }).Count
    foreach ($module in $outdated) {
        if ($module.User) { $remaining += $module; continue }
        Write-MdmProgress (15 + [int](80 * $done / [Math]::Max(1, $count))) "Update-Module $($module.Name) $($module.Version) -> $($module.Available)"
        $done++
        # Install-Module next to the current version is what Update-Module does, without its
        # problems: it reads the dates of the installation, which modules not installed with
        # Install-Module lack (Microsoft.WinGet.Client: "Cannot convert null to type
        # System.DateTime"), and it cannot skip the publisher check (a module signed with a new
        # certificate). Update-Module is the fallback.
        $errors = @()
        try {
            $install = @{ Name = $module.Name; RequiredVersion = $module.Available; Repository = 'PSGallery'; Scope = 'AllUsers'; Force = $true; Confirm = $false; ErrorAction = 'Stop'; WarningAction = 'SilentlyContinue' }
            $parameters = (Get-Command -Name Install-Module).Parameters
            foreach ($switch in 'AllowClobber', 'SkipPublisherCheck', 'AcceptLicense') { if ($parameters.ContainsKey($switch)) { $install[$switch] = $true } }
            Install-Module @install
        }
        catch {
            $errors += "Install-Module: $($_.Exception.Message)"
            try { Update-Module -Name $module.Name -RequiredVersion $module.Available -Force -Confirm:$false -ErrorAction Stop -WarningAction SilentlyContinue }
            catch { $errors += "Update-Module: $($_.Exception.Message)" }
        }
        # Only what is installed afterwards counts.
        if (-not (Get-InstalledModule -Name $module.Name -RequiredVersion $module.Available -ErrorAction SilentlyContinue)) {
            if (-not $errors) { $errors += "version $($module.Available) is not installed afterwards" }
            $module | Add-Member -NotePropertyName Error -NotePropertyValue ($errors -join '; ') -Force
            $remaining += $module
        }
    }
    $outdated = $remaining
}
# Into a file: Windows PowerShell writes warnings to the standard output when it is redirected,
# which would break the JSON.
Set-Content -Path $ResultPath -Value (ConvertTo-Json -InputObject @($outdated) -Compress) -Encoding UTF8
'@

    # Runs a script in a separate process (inherits the idle priority, stopped when the gallery
    # hangs) and returns the objects of its JSON output.
    $invoke = {
        param ([string]$FilePath, [string[]]$Prefix, [string]$Script, [int]$TimeoutMinutes = 15)
        $output = [System.IO.Path]::GetTempFileName()
        $errorOutput = [System.IO.Path]::GetTempFileName()
        $progress = [System.IO.Path]::GetTempFileName()
        $resultFile = [System.IO.Path]::GetTempFileName()
        Remove-Item -Path $resultFile -Force -ErrorAction SilentlyContinue
        $Script = "`$ProgressPath = '$($progress -replace "'", "''")'`n`$ResultPath = '$($resultFile -replace "'", "''")'`n$Script"
        $encoded = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($Script))
        try {
            $process = Start-Process -FilePath $FilePath -ArgumentList (@($Prefix) + @('-NoProfile', '-NonInteractive', '-EncodedCommand', $encoded)) -RedirectStandardOutput $output -RedirectStandardError $errorOutput -NoNewWindow -PassThru
            $deadline = (Get-Date).AddMinutes($TimeoutMinutes)
            $last = $null
            while (-not $process.WaitForExit(2000)) {
                if ((Get-Date) -gt $deadline) {
                    try { & taskkill.exe /PID $process.Id /T /F 2>&1 | Out-Null } catch { }
                    try { $process.Kill() } catch { }
                    # Not an empty result: the caller must not take it for "nothing to update".
                    return [pscustomobject]@{ TimedOut = $true; Minutes = $TimeoutMinutes }
                }
                $mark = (Get-Content -Path $progress -Raw -ErrorAction SilentlyContinue) -as [string]
                if ($OnProgress -and $mark -and $mark -ne $last -and $mark -match '^(\d+)\|(.*)$') {
                    $last = $mark
                    & $OnProgress ([int]$Matches[1]) $Matches[2].Trim()
                }
            }
            $json = (Get-Content -Path $resultFile -Raw -Encoding UTF8 -ErrorAction SilentlyContinue) -as [string]
            if (-not $json) {
                # Ended without a result: what it wrote tells why.
                $tail = @(Get-Content -Path $output, $errorOutput -ErrorAction SilentlyContinue | Where-Object { $_ -match '\S' } | Select-Object -Last 3) -join ' | '
                return [pscustomobject]@{ Failed = "$(Split-Path -Leaf $FilePath) ended without a result$(if ($tail) { ": $tail" })" }
            }
            # Windows PowerShell 5.1 outputs a JSON array as one object: enumerate it explicitly.
            foreach ($item in @($json.Trim() | ConvertFrom-Json | ForEach-Object { $_ })) { if ($item) { $item } }
        }
        catch {
            [pscustomobject]@{ Failed = "$(Split-Path -Leaf $FilePath): $($_.Exception.Message)" }
        }
        finally {
            Remove-Item -Path $output, $errorOutput, $progress, $resultFile -Force -ErrorAction SilentlyContinue
        }
    }

    $result = @()
    $quote = { param ($Value) "'" + ("$Value" -replace "'", "''") + "'" }
    foreach ($powershell in @(Get-PowerShellHosts -OnLinux $OnLinux | Where-Object { -not $Edition -or $_.Edition -eq $Edition })) {
        $prefix = if ($Update) { '$Update = $true' } else { '$Update = $false' }
        $prefix += "`n`$Names = @($(@($Names | ForEach-Object { & $quote $_ }) -join ', '))`n`$OnlyUser = $(& $quote $User)`n`$TargetVersion = $(& $quote $Version)"
        # Updates of big modules (Microsoft.Graph, Az) take long, listing does not.
        foreach ($module in @(& $invoke $powershell.Path @() "$prefix`n$moduleScript" $(if ($Update) { 45 } else { 15 }))) {
            if ($module.PSObject.Properties['TimedOut'] -or $module.PSObject.Properties['Failed']) {
                $reason = if ($module.PSObject.Properties['TimedOut']) { "Timed out after $($module.Minutes) minutes" } else { $module.Failed }
                if (-not $Update) { continue }
                $result += [PSCustomObject]@{ Name = $(if ($Names) { $Names -join ', ' } else { 'PowerShell modules' }); Version = $null; Available = $null; Edition = $powershell.Edition; User = $null; Error = $reason }
                continue
            }
            $result += [PSCustomObject]@{ Name = $module.Name; Version = $module.Version; Available = $module.Available; Edition = $powershell.Edition; User = $module.User; Error = $module.Error }
        }
    }

    if ($Update -and $OnLinux) {
        # Users' own modules (Install-Module defaults to CurrentUser in PowerShell 7) are updated as
        # that user, so they stay in the user's profile and owned by the user. Not possible on
        # Windows: SYSTEM cannot run as a user without the password, they stay listed.
        foreach ($group in @($result | Where-Object { $_.User -and (-not $User -or $_.User -eq $User) } | Group-Object -Property User, Edition)) {
            $first = $group.Group[0]
            $powershell = @(Get-PowerShellHosts -OnLinux $true | Where-Object { $_.Edition -eq $first.Edition }) | Select-Object -First 1
            if (-not $powershell -or $first.User -notmatch '^[a-z_][a-z0-9_.-]*$') { continue }
            $modules = ConvertTo-Json -InputObject @($group.Group | Select-Object -Property Name, Available) -Compress
            $userScript = @"
`$ProgressPreference = 'SilentlyContinue'
`$failed = @()
foreach (`$module in @(ConvertFrom-Json '$($modules -replace "'", "''")')) {
    try { Update-Module -Name `$module.Name -RequiredVersion `$module.Available -Force -Confirm:`$false -ErrorAction Stop }
    catch { `$failed += [pscustomobject]@{ Name = `$module.Name; Error = `$_.Exception.Message } }
}
Set-Content -Path `$ResultPath -Value (ConvertTo-Json -InputObject @(`$failed) -Compress) -Encoding UTF8
"@
            $asUser = Get-UserCommand -User $first.User
            if (-not $asUser) { continue }
            $failed = @{}
            foreach ($item in @(& $invoke $asUser[0] (@($asUser[1..($asUser.Count - 1)]) + $powershell.Path) $userScript 45)) {
                if ($item.PSObject.Properties['TimedOut']) { foreach ($module in $group.Group) { $failed[$module.Name] = "Timed out after $($item.Minutes) minutes" } }
                elseif ($item.PSObject.Properties['Failed']) { foreach ($module in $group.Group) { $failed[$module.Name] = $item.Failed } }
                else { $failed[$item.Name] = $item.Error }
            }
            foreach ($module in $group.Group) {
                if ($failed.ContainsKey($module.Name)) { $module.Error = $failed[$module.Name] } else { $result = @($result | Where-Object { $_ -ne $module }) }
            }
        }
    }

    return $result
}

function Get-Virtualization {
    param (
        # System manufacturer and model (SMBIOS), e.g. "QEMU" / "Standard PC (Q35 + ICH9, 2009)".
        [string]
        $Vendor,
        [string]
        $Product
    )

    # Names follow systemd-detect-virt. HypervisorPresent is not used: it is also set on physical
    # machines running Hyper-V or virtualization-based security.
    $identity = "$Vendor $Product"
    $name = switch -Regex ($identity) {
        'VMware' { 'vmware'; break }
        'VirtualBox|innotek' { 'oracle'; break }
        'Parallels' { 'parallels'; break }
        'Xen|HVM domU' { 'xen'; break }
        'QEMU|KVM|Standard PC \(|Proxmox' { 'kvm'; break }
        'Amazon EC2' { 'amazon'; break }
        'Google Compute Engine' { 'google'; break }
        'bhyve' { 'bhyve'; break }
        '^Microsoft Corporation Virtual Machine' { 'microsoft'; break }
    }
    if ($name) {
        return @{ Type = 'vm'; Name = $name }
    }

    return $null
}

#region Linux

function Get-LinuxVirtualization {
    # systemd-detect-virt knows most hypervisors and containers; a VM wins over a container in it.
    if (Get-Command -Name systemd-detect-virt -CommandType Application -ErrorAction SilentlyContinue) {
        foreach ($kind in @('vm', 'container')) {
            $name = "$(systemd-detect-virt --$kind 2>$null)".Trim()
            if ($LASTEXITCODE -eq 0 -and $name -and $name -ne 'none') {
                return @{ Type = $kind; Name = $name }
            }
        }
        return $null
    }

    $vendor = Get-Content -Path /sys/class/dmi/id/sys_vendor -ErrorAction SilentlyContinue
    $product = Get-Content -Path /sys/class/dmi/id/product_name -ErrorAction SilentlyContinue
    $vm = Get-Virtualization -Vendor $vendor -Product $product
    if ($vm) {
        return $vm
    }
    if ((Test-Path -Path /.dockerenv) -or (Test-Path -Path /run/.containerenv)) {
        return @{ Type = 'container'; Name = if (Test-Path -Path /run/.containerenv) { 'podman' } else { 'docker' } }
    }

    return $null
}

function Get-LinuxMachineInfo {
    $osRelease = @{}
    Get-Content -Path /etc/os-release | ForEach-Object {
        if ($_ -match '^(\w+)=(.*)$') { $osRelease[$Matches[1]] = $Matches[2].Trim('"') }
    }
    $cpu = Select-String -Path /proc/cpuinfo -Pattern '^model name\s*:\s*(.+)$' | Select-Object -First 1
    $battery = Get-ChildItem -Path /sys/class/power_supply -Filter 'BAT*' -ErrorAction SilentlyContinue | Select-Object -First 1
    $loggedOn = @(who 2>$null) | Select-Object -First 1

    [PSCustomObject]@{
        AgentVersion    = $AgentVersion
        Platform        = 'linux'
        Type            = Get-LinuxDeviceType -HasBattery ([bool]$battery)
        Virtualization  = Get-LinuxVirtualization
        Hostname        = [System.Net.Dns]::GetHostName()
        User            = [Environment]::UserName
        os              = $osRelease['PRETTY_NAME']
        uptime          = [int][double]((Get-Content -Path /proc/uptime -Raw).Split(' ')[0])
        last_logon_user = if ($loggedOn) { ($loggedOn -split '\s+')[0] } else { $null }
        Processor       = if ($cpu) { $cpu.Matches[0].Groups[1].Value.Trim() } else { $null }
        Cores           = [Environment]::ProcessorCount
        Battery         = if ($battery) { [int](Get-Content -Path "$($battery.FullName)/capacity") } else { $null }
        PluggedIn       = (Get-PowerStatus).plugged
        RestartRequired = Test-Path -Path /var/run/reboot-required
        Drives          = @(Get-LinuxDrives)
        Networks        = @(Get-LinuxNetworks)
    }
}

function Get-LinuxDeviceType {
    param (
        [bool]
        $HasBattery
    )

    # SMBIOS chassis types: 8-10, 14, 30-32 portable; 17, 23, 28, 29 server / rack / blade.
    $chassis = [int](Get-Content -Path /sys/class/dmi/id/chassis_type -ErrorAction SilentlyContinue)
    if ($HasBattery -or $chassis -in 8, 9, 10, 14, 30, 31, 32) {
        return 'laptop'
    }
    if ($chassis -in 17, 23, 28, 29) {
        return 'server'
    }

    # No desktop environment installed: a server (also covers VMs, which report "Other").
    $sessions = @('/usr/share/xsessions', '/usr/share/wayland-sessions') | Where-Object { (Get-ChildItem -Path $_ -ErrorAction SilentlyContinue | Measure-Object).Count -gt 0 }
    if (-not $sessions) {
        return 'server'
    }

    return 'desktop'
}

function Get-LinuxDrives {
    # Real block devices only (no tmpfs, overlays, snaps ...).
    df -B1 --output=source,size,avail,target -x tmpfs -x devtmpfs -x squashfs -x overlay -x efivarfs 2>$null | Select-Object -Skip 1 | ForEach-Object {
        $parts = $_.Trim() -split '\s+', 4
        if ($parts.Count -eq 4 -and $parts[0].StartsWith('/dev/')) {
            [PSCustomObject]@{
                DriveLetter   = $parts[3]
                FriendlyName  = $parts[0].Substring(5)
                Size          = [long]$parts[1]
                SizeRemaining = [long]$parts[2]
                DriveType     = 3
            }
        }
    }
}

function Get-LinuxInterfaceType {
    # The kind of a Linux interface (an entry of `ip -j addr show`). A tunnel has no link layer: no
    # MAC (link/none), link_type "none" or a point-to-point link; WireGuard, tun and ppp are typed
    # by this, not only by name, because a WireGuard interface can be named anything (e.g. "PC").
    param ($Interface, [bool]$Wireless)

    $name = "$($Interface.ifname)"
    $tunnel = [string]::IsNullOrEmpty("$($Interface.address)") -or "$($Interface.link_type)" -eq 'none' -or @($Interface.flags) -contains 'POINTOPOINT'
    if ($Wireless -or $name -match '^wl') { return 'wifi' }
    if ($name -match '^(docker|br-)') { return 'docker' }
    if ($name -match '^(tun|tap|wg|tailscale|zt|ppp|vpn|ipsec|nordlynx)') { return 'vpn' }
    if ($name -match '^(wwan|ww)') { return 'cellular' }
    if ($name -match '^(virbr|vnet|lxc|lxd|incus|cni|flannel|cali|podman)') { return 'virtual' }
    if ($name -match '^(br|bond)') { return 'bridge' }
    if ($tunnel) { return 'vpn' }
    return 'lan'
}

function Get-LinuxNetworks {
    # Every interface except loopback and container ends (veth), also the ones that are down.
    $interfaces = ip -j addr show 2>$null | ConvertFrom-Json
    # Default gateways by interface, and the MACs of the neighbours (the gateway's).
    $routes = @(try { ip -j -4 route show default 2>$null | ConvertFrom-Json } catch { })
    $neighbours = @(try { ip -j -4 neigh show 2>$null | ConvertFrom-Json } catch { })
    foreach ($interface in $interfaces) {
        $name = "$($interface.ifname)"
        if ($name -eq 'lo' -or $name -like 'veth*') {
            continue
        }
        $addresses = @($interface.addr_info | ForEach-Object { $_.local })
        $prefixed = @($interface.addr_info | Where-Object { $_.local } | ForEach-Object { @{ Address = "$($_.local)"; PrefixLength = [int]$_.prefixlen } })
        $type = Get-LinuxInterfaceType -Interface $interface -Wireless (Test-Path -Path "/sys/class/net/$name/wireless")
        $gateway = $routes | Where-Object { "$($_.dev)" -eq $name -and $_.gateway } | Select-Object -First 1 -ExpandProperty gateway
        $gatewayMac = if ($gateway) { $neighbours | Where-Object { "$($_.dst)" -eq "$gateway" -and "$($_.dev)" -eq $name -and $_.lladdr } | Select-Object -First 1 -ExpandProperty lladdr }
        [PSCustomObject]@{
            Name        = $name
            Gateway     = if ($gateway) { "$gateway" } else { $null }
            GatewayMac  = if ($gatewayMac) { "$gatewayMac" } else { $null }
            Status      = if ($interface.operstate -eq 'UP') { 'Up' } else { "$($interface.operstate)" }
            # Tunnels (WireGuard, tun) report UNKNOWN: connected when they have an address.
            Connected   = $interface.operstate -eq 'UP' -or ($interface.operstate -eq 'UNKNOWN' -and $addresses.Count -gt 0)
            Type        = $type
            Mac         = $interface.address
            IPAddresses = $addresses
            Addresses   = $prefixed
        }
    }
}

function Get-UserCommand {
    param (
        [string]
        $User
    )

    # runuser keeps root's environment (HOME=/root, PSModulePath ...): tools would work on root's
    # profile. The command runs with the user's own minimal environment instead.
    $entry = "$(getent passwd $User 2>$null)" -split ':'
    if ($entry.Count -lt 6 -or -not $entry[5]) {
        return $null
    }

    return @('runuser', '-u', $User, '--', 'env', '-i', "HOME=$($entry[5])", "USER=$User", "LOGNAME=$User", 'PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin', 'LANG=C.UTF-8')
}

function Get-FlatpakUpdates {
    # System installation plus every user's own (~/.local/share/flatpak), checked as that user.
    if (-not (Get-Command -Name flatpak -CommandType Application -ErrorAction SilentlyContinue)) {
        return
    }

    $installations = @(@{ User = $null; Arguments = @('--system') })
    foreach ($userHome in @(Get-ChildItem -Path /home -Directory -ErrorAction SilentlyContinue)) {
        if (Test-Path -Path "$($userHome.FullName)/.local/share/flatpak") {
            $installations += @{ User = $userHome.Name; Arguments = @('--user') }
        }
    }

    foreach ($installation in $installations) {
        $asUser = if ($installation.User) { Get-UserCommand -User $installation.User }
        if ($installation.User -and -not $asUser) { continue }
        $run = {
            param ([string[]]$FlatpakArguments)
            if ($asUser) { & $asUser[0] @($asUser[1..($asUser.Count - 1)]) flatpak @FlatpakArguments 2>$null } else { flatpak @FlatpakArguments 2>$null }
        }
        $installed = @{}
        foreach ($line in @(& $run (@('list', '--app') + $installation.Arguments + '--columns=application,version'))) {
            $parts = "$line" -split "`t"
            if ($parts[0]) { $installed[$parts[0]] = $parts[1] }
        }
        foreach ($line in @(& $run (@('remote-ls', '--updates', '--app') + $installation.Arguments + '--columns=application,version'))) {
            $parts = "$line" -split "`t"
            if (-not $parts[0] -or $parts[0] -eq 'Application ID') { continue }
            [PSCustomObject]@{
                Id        = $parts[0]
                Version   = $installed[$parts[0]]
                Avaliable = $parts[1]
                Source    = if ($installation.User) { "flatpak ($($installation.User))" } else { 'flatpak' }
            }
        }
    }
}

function Get-SnapUpdates {
    if (-not (Get-Command -Name snap -CommandType Application -ErrorAction SilentlyContinue)) {
        return
    }

    $installed = @{}
    foreach ($line in @(snap list 2>$null | Select-Object -Skip 1)) {
        $parts = "$line".Trim() -split '\s+'
        if ($parts.Count -ge 2) { $installed[$parts[0]] = $parts[1] }
    }
    # Name  Version  Rev  Size  Publisher  Notes
    foreach ($line in @(snap refresh --list 2>$null | Select-Object -Skip 1)) {
        $parts = "$line".Trim() -split '\s+'
        if ($parts.Count -ge 2) {
            [PSCustomObject]@{ Id = $parts[0]; Version = $installed[$parts[0]]; Avaliable = $parts[1]; Source = 'snap' }
        }
    }
}

function Test-PythonExternallyManaged {
    # PEP 668: the distribution marks its Python as managed by the OS package manager
    # (EXTERNALLY-MANAGED next to the standard library), pip refuses to install into it.
    param ([string]$Python)

    $stdlib = "$(& $Python -c 'import sysconfig;print(sysconfig.get_path(''stdlib''))' 2>$null)".Trim()
    return [bool]$stdlib -and (Test-Path -Path (Join-Path $stdlib 'EXTERNALLY-MANAGED'))
}

function Get-PythonAptPackage {
    # The Debian package of a Python package (python3-name) when it is installed from apt, else $null.
    param ([string]$Name)

    if (-not (Get-Command -Name dpkg-query -CommandType Application -ErrorAction SilentlyContinue)) { return $null }
    $package = 'python3-' + $Name.ToLowerInvariant().Replace('_', '-')
    $status = "$(dpkg-query -W -f='${Status}' $package 2>$null)"
    return $(if ($status -eq 'install ok installed') { $package } else { $null })
}

function Get-PythonUpdates {
    # Outdated Python packages installed per user: pip --user packages and pipx apps, for the current
    # context and (on Linux) each /home user's own site and pipx. Only user installs are touched; the
    # system Python is left to the OS package manager (often externally managed). The latest versions
    # come from pip's own outdated check (it queries the package index). Rows:
    # @{ Id; Version; Avaliable; Source; Provider } with Source 'pip'/'pipx' plus " (user)" for a
    # user's, Provider 'python'.
    $hasPipx = [bool](Get-Command -Name pipx -CommandType Application -ErrorAction SilentlyContinue)
    $python = @('python3', 'python') | Where-Object { Get-Command -Name $_ -CommandType Application -ErrorAction SilentlyContinue } | Select-Object -First 1
    if (-not $hasPipx -and -not $python) { return }

    # Who to check: the current context, and on Linux each user with a home directory.
    $targets = @(@{ User = $null; Prefix = @() })
    if ($OnLinux) {
        foreach ($userHome in @(Get-ChildItem -Path /home -Directory -ErrorAction SilentlyContinue)) {
            $prefix = Get-UserCommand -User $userHome.Name
            if ($prefix) { $targets += @{ User = $userHome.Name; Prefix = @($prefix) } }
        }
    }

    foreach ($target in $targets) {
        $prefix = @($target.Prefix)
        $label = if ($target.User) { " ($($target.User))" } else { '' }
        $invoke = {
            param ([string[]]$CommandLine)
            $full = @($prefix + $CommandLine)
            try { & $full[0] @($full[1..($full.Count - 1)]) 2>$null } catch { }
        }

        # pip --user outdated: [{name, version, latest_version}].
        if ($python) {
            $raw = "$(& $invoke @($python, '-m', 'pip', 'list', '--user', '--outdated', '--format=json'))".Trim()
            if ($raw.StartsWith('[')) {
                foreach ($pkg in @(try { $raw | ConvertFrom-Json } catch { @() })) {
                    if ($pkg.name -and $pkg.latest_version) {
                        [PSCustomObject]@{ Id = "$($pkg.name)"; Version = "$($pkg.version)"; Avaliable = "$($pkg.latest_version)"; Source = "pip$label"; Provider = 'python' }
                    }
                }
            }
        }

        # pipx apps: list the venvs, then ask each app's own venv what is outdated.
        if ($hasPipx) {
            $listRaw = "$(& $invoke @('pipx', 'list', '--json'))".Trim()
            $list = if ($listRaw.StartsWith('{')) { try { $listRaw | ConvertFrom-Json } catch { $null } } else { $null }
            foreach ($prop in @($list.venvs.PSObject.Properties)) {
                $app = $prop.Name
                $main = $prop.Value.metadata.main_package
                if (-not $main.package) { continue }
                $pkg = "$($main.package)".Replace('_', '-').ToLowerInvariant()
                $outRaw = "$(& $invoke @('pipx', 'runpip', $app, 'list', '--outdated', '--format=json'))".Trim()
                if (-not $outRaw.StartsWith('[')) { continue }
                foreach ($o in @(try { $outRaw | ConvertFrom-Json } catch { @() })) {
                    if ("$($o.name)".Replace('_', '-').ToLowerInvariant() -eq $pkg -and $o.latest_version) {
                        [PSCustomObject]@{ Id = "$app"; Version = "$($main.package_version)"; Avaliable = "$($o.latest_version)"; Source = "pipx$label"; Provider = 'python' }
                    }
                }
            }
        }
    }
}

function Test-PackageOwned {
    # Whether a package manager owns a program (dpkg, rpm, snap; the Store on Windows). What it owns it updates itself; a copy
    # that nobody owns was installed directly (an installer, a tarball, a build in /usr/local) and is the agent's to look at.
    param ([string]$Path)

    if (-not $Path) { return $false }
    if (-not $OnLinux) { return [bool]($Path -like '*\WindowsApps\*') }
    [string]$real = "$(readlink -f $Path 2>$null)"
    if (-not $real) { $real = $Path }
    # The directories of the system are the packages' (a usr-merged /bin is not told apart by dpkg -S).
    if ($real -like '/snap/*' -or $real -like '/usr/bin/*' -or $real -like '/bin/*' -or $real -like '/usr/sbin/*' -or $real -like '/sbin/*') { return $true }
    if (Get-Command -Name dpkg -CommandType Application -ErrorAction SilentlyContinue) {
        dpkg -S $real 2>$null | Out-Null
        if ($LASTEXITCODE -eq 0) { return $true }
    }
    if (Get-Command -Name rpm -CommandType Application -ErrorAction SilentlyContinue) {
        rpm -qf $real 2>$null | Out-Null
        if ($LASTEXITCODE -eq 0) { return $true }
    }
    return $false
}

function ConvertTo-ComparableVersion {
    # The numbers at the start of a version as [version] ('v20.11.0' -> 20.11.0, '3.12' -> 3.12), $null when there are none.
    param ([string]$Text)

    if ("$Text" -notmatch '^[vV]?(\d+(?:\.\d+){0,3})') { return $null }
    [string]$numbers = $Matches[1]
    if ($numbers -notmatch '\.') { $numbers += '.0' }
    [version]$parsed = $null
    if ([version]::TryParse($numbers, [ref]$parsed)) { return $parsed }
    return $null
}

function Test-VersionNewer {
    # Whether Candidate is a newer version than Current; when one of them has no numbers, whether they differ.
    param ([string]$Candidate, [string]$Current)

    $left = ConvertTo-ComparableVersion -Text $Candidate
    $right = ConvertTo-ComparableVersion -Text $Current
    if ($null -eq $left -or $null -eq $right) { return $Candidate -ne $Current }
    return $left -gt $right
}

function Get-PythonCommand {
    # The python of the PATH that is an interpreter (not the alias of the Microsoft Store, which opens the Store), $null when there is none.
    foreach ($candidate in @('python3', 'python')) {
        $command = Get-Command -Name $candidate -CommandType Application -ErrorAction SilentlyContinue | Where-Object { $_.Source -notlike '*\WindowsApps\*' } | Select-Object -First 1
        if ($command) { return "$($command.Source)" }
    }
    return $null
}

function Get-NodeInstall {
    # The node of the PATH of the machine: @{ Path; Version; Managed } (Managed: a package manager owns it), $null when there is none.
    $command = Get-Command -Name node -CommandType Application -ErrorAction SilentlyContinue | Where-Object { $_.Source -notlike '*\WindowsApps\*' } | Select-Object -First 1
    if (-not $command) { return $null }
    [string]$path = "$($command.Source)"
    [string]$text = "$(& $path --version 2>$null)".Trim()
    if ($text -notmatch '^v(\d+\.\d+\.\d+)$') { return $null }
    [string]$found = $Matches[1]
    return @{ Path = $path; Version = $found; Managed = (Test-PackageOwned -Path $path) }
}

function Get-NodeUpdate {
    # The update of a Node.js that was installed directly (the installer of nodejs.org, a tarball in /usr/local), within its major version:
    # 20.x is offered 20.y, a new major version is the owner's decision. A Node.js of apt, snap or the Store is updated by them, and winget
    # lists it where it manages it ($Known), so it is not reported twice. Agents 1.43.0+.
    param ($Known)

    $node = Get-NodeInstall
    if (-not $node -or $node.Managed -or @($Known | Where-Object { "$($_.Id)" -like 'OpenJS.NodeJS*' })) { return }
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    [string]$major = ($node.Version -split '\.')[0]
    $index = Invoke-RestMethod -Uri 'https://nodejs.org/dist/index.json' -TimeoutSec 60
    $releases = @($index | ForEach-Object { "$($_.version)".TrimStart('v') } | Where-Object { $_ -match "^$major\.\d+\.\d+$" })
    if (-not $releases) { return }
    [string]$latest = "$(@($releases | Sort-Object -Property { [version]$_ } -Descending | Select-Object -First 1))"
    if (Test-VersionNewer -Candidate $latest -Current $node.Version) {
        [PSCustomObject]@{ Id = 'Node.js'; Version = $node.Version; Avaliable = $latest; Source = 'nodejs.org'; Provider = 'node' }
    }
}

function Get-NpmUpdates {
    # The outdated global modules of the Node.js of the machine (npm install --global): the rows of Source 'npm', by the name of the
    # package (@scope/name too). npm and corepack come with Node.js and are updated with it. A module that is a user's own
    # (a prefix in a home directory) is not seen from here. Agents 1.43.0+.
    $npm = Get-Command -Name npm -CommandType Application -ErrorAction SilentlyContinue | Where-Object { $_.Source -notlike '*\WindowsApps\*' } | Select-Object -First 1
    if (-not $npm) { return }
    $env:npm_config_update_notifier = 'false'
    $env:npm_config_fund = 'false'
    $env:npm_config_audit = 'false'
    # Exit code 1 means "something is outdated": the answer is the JSON on stdout.
    [string]$raw = "$(& $npm.Source outdated --global --json 2>$null)".Trim()
    if (-not $raw.StartsWith('{')) { return }
    $outdated = try { $raw | ConvertFrom-Json } catch { $null }
    foreach ($property in @($outdated.PSObject.Properties)) {
        [string]$moduleName = "$($property.Name)"
        [string]$installed = "$($property.Value.current)"
        [string]$latest = "$($property.Value.latest)"
        if (($moduleName -in 'npm', 'corepack') -or $installed -notmatch '^\d' -or $latest -notmatch '^\d' -or -not (Test-VersionNewer -Candidate $latest -Current $installed)) { continue }
        [PSCustomObject]@{ Id = $moduleName; Version = $installed; Avaliable = $latest; Source = 'npm'; Provider = 'node' }
    }
}

function Get-PythonInstall {
    # The Pythons that were installed directly: @{ Path; Version; Arch } of the all-users installer of python.org on Windows (the registry; one
    # in a user's profile is theirs), the builds in /usr/local/bin on Linux. The Python of apt, snap or the Store is theirs to update.
    $found = [System.Collections.Generic.List[hashtable]]::new()
    if ($OnLinux) {
        foreach ($file in @(Get-ChildItem -Path /usr/local/bin -Filter 'python3.*' -ErrorAction SilentlyContinue)) {
            [string]$path = "$($file.FullName)"
            if ($file.Name -notmatch '^python3\.\d+$' -or (Test-PackageOwned -Path $path)) { continue }
            [string]$text = "$(& $path --version 2>$null)".Trim()
            if ($text -match '^Python (\d+\.\d+\.\d+)$') { $found.Add(@{ Path = $path; Version = $Matches[1]; Arch = '' }) }
        }
        return @($found)
    }
    foreach ($key in @(Get-ChildItem -Path 'HKLM:\SOFTWARE\Python\PythonCore', 'HKLM:\SOFTWARE\WOW6432Node\Python\PythonCore' -ErrorAction SilentlyContinue)) {
        $registered = Get-ItemProperty -Path "$($key.PSPath)\InstallPath" -ErrorAction SilentlyContinue
        [string]$path = "$($registered.ExecutablePath)"
        [bool]$allUsers = $path -like "$env:ProgramFiles\*" -or $path -like "${env:ProgramFiles(x86)}\*"
        if (-not $path -or -not $allUsers -or -not (Test-Path -Path $path) -or @($found | Where-Object { $_.Path -eq $path })) { continue }
        [string]$text = "$(& $path --version 2>$null)".Trim()
        if ($text -notmatch '^Python (\d+\.\d+\.\d+)$') { continue }
        [string]$foundVersion = $Matches[1]
        [string]$arch = if ("$($key.PSChildName)" -match '-arm64$') { 'arm64' } elseif ("$($key.PSChildName)" -match '-32$' -or "$($key.PSPath)" -match 'WOW6432Node') { 'x86' } else { 'x64' }
        $found.Add(@{ Path = $path; Version = $foundVersion; Arch = $arch })
    }
    return @($found)
}

function Get-PythonRuntimeUpdate {
    # The update of a Python that was installed directly, within its series (3.12.1 is offered 3.12.x; 3.13 is the owner's decision). On
    # Windows only a release that python.org has an installer for (the last releases of a series are source only), on Linux a build
    # is reported and not installed. winget lists the Python it manages ($Known). Agents 1.43.0+.
    param ($Known)

    $installs = @(Get-PythonInstall)
    if (-not $installs -or @($Known | Where-Object { "$($_.Id)" -like 'Python.Python.*' })) { return }
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $page = Invoke-WebRequest -Uri 'https://www.python.org/ftp/python/' -UseBasicParsing -TimeoutSec 60
    $releases = @([regex]::Matches("$($page.Content)", 'href="(3\.\d+\.\d+)/"') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Property { [version]$_ } -Descending -Unique)
    foreach ($install in $installs) {
        [hashtable]$python = $install
        [string]$series = ($python.Version -split '\.')[0..1] -join '.'
        $candidates = @($releases | Where-Object { $_ -like "$series.*" } | Select-Object -First 30)
        [string]$latest = ''
        foreach ($release in $candidates) {
            [string]$candidate = "$release"
            if (-not (Test-VersionNewer -Candidate $candidate -Current $python.Version)) { break }
            if ($OnLinux) { $latest = $candidate; break }
            $asset = switch ($python.Arch) { 'x86' { "python-$candidate.exe" } 'arm64' { "python-$candidate-arm64.exe" } default { "python-$candidate-amd64.exe" } }
            try {
                $head = Invoke-WebRequest -Uri "https://www.python.org/ftp/python/$candidate/$asset" -Method Head -UseBasicParsing -TimeoutSec 30
                if ($head.StatusCode -eq 200) { $latest = $candidate; break }
            } catch { }
        }
        if ($latest) {
            [PSCustomObject]@{ Id = "Python $series"; Version = $python.Version; Avaliable = $latest; Source = 'python.org'; Provider = 'python' }
        }
    }
}

function Get-PythonGlobalUpdates {
    # The outdated modules of the Python of the PATH that are installed for the whole machine (pip install without --user): the rows of
    # Source 'pip-global'. Not when the distribution manages that Python (PEP 668: apt updates its modules), and not the user's own
    # packages of the account the agent runs as (Get-PythonUpdates has them). Agents 1.43.0+.
    $python = Get-PythonCommand
    if (-not $python -or ($OnLinux -and (Test-PythonExternallyManaged $python))) { return }
    $env:PIP_DISABLE_PIP_VERSION_CHECK = '1'
    $ownPackages = @{}
    [string]$ownRaw = "$(& $python -m pip list --user --format=json 2>$null)".Trim()
    if ($ownRaw.StartsWith('[')) {
        foreach ($package in @(try { $ownRaw | ConvertFrom-Json } catch { @() })) { $ownPackages["$($package.name)".ToLowerInvariant()] = $true }
    }
    [string]$raw = "$(& $python -m pip list --outdated --format=json 2>$null)".Trim()
    if (-not $raw.StartsWith('[')) { return }
    foreach ($package in @(try { $raw | ConvertFrom-Json } catch { @() })) {
        [string]$moduleName = "$($package.name)"
        if (-not $moduleName -or -not $package.latest_version -or $ownPackages.ContainsKey($moduleName.ToLowerInvariant())) { continue }
        [PSCustomObject]@{ Id = $moduleName; Version = "$($package.version)"; Avaliable = "$($package.latest_version)"; Source = 'pip-global'; Provider = 'python' }
    }
}

function Install-NodeRelease {
    # Installs a release of Node.js over the one that was installed directly (Windows, all users: the MSI of nodejs.org), within its
    # major version. The MSI is checked against the SHA-256 of SHASUMS256.txt of the same release and for the signature of
    # the OpenJS Foundation before it runs. Returns log lines; failures go to $State.Failures. Agents 1.43.0+.
    param (
        [Parameter(Mandatory = $true)]
        [string]
        $Version,
        [hashtable]
        $State = @{ Failures = [System.Collections.ArrayList]@() }
    )

    if ($Version -notmatch '^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,4}$') {
        [void]$State.Failures.Add("Node.js: invalid version '$Version'")
        return
    }
    $node = Get-NodeInstall
    if (-not $node -or $node.Managed -or $OnLinux -or "$($node.Path)" -notlike "*\Program Files*\nodejs\*") {
        [void]$State.Failures.Add('Node.js is not installed for all users by its installer (nodejs.org MSI)')
        return
    }
    if (($Version -split '\.')[0] -ne ($node.Version -split '\.')[0]) {
        [void]$State.Failures.Add("Node.js ${Version}: another major version than the installed $($node.Version), it is not installed by an update")
        return
    }
    [string]$arch = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'arm64' } elseif ("$($node.Path)" -like '*Program Files (x86)*') { 'x86' } else { 'x64' }
    [string]$asset = "node-v$Version-$arch.msi"
    $temp = Join-Path ([System.IO.Path]::GetTempPath()) "mdm-node-$([guid]::NewGuid().ToString('N'))"
    New-Item -ItemType Directory -Path $temp -Force | Out-Null
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        $ProgressPreference = 'SilentlyContinue'
        $file = Join-Path $temp $asset
        Invoke-WebRequest -Uri "https://nodejs.org/dist/v$Version/$asset" -OutFile $file -UseBasicParsing -TimeoutSec 900
        [string]$expected = ''
        $sums = "$((Invoke-WebRequest -Uri "https://nodejs.org/dist/v$Version/SHASUMS256.txt" -UseBasicParsing -TimeoutSec 60).Content)"
        foreach ($line in ($sums -split "`n")) {
            if ("$line".Trim() -match "^([0-9a-fA-F]{64})\s+$([regex]::Escape($asset))$") { $expected = $Matches[1].ToLowerInvariant() }
        }
        [string]$actual = (Get-FileHash -Path $file -Algorithm SHA256).Hash.ToLowerInvariant()
        if (-not $expected -or $actual -ne $expected) {
            [void]$State.Failures.Add("Node.js ${Version}: $asset does not match the SHA-256 of nodejs.org$(if (-not $expected) { ' (it is not in SHASUMS256.txt)' })")
            return
        }
        $signature = Get-AuthenticodeSignature -FilePath $file
        if ($signature.Status -ne 'Valid' -or "$($signature.SignerCertificate.Subject)" -notmatch '(^|, )O=OpenJS Foundation(,|$)') {
            [void]$State.Failures.Add("Node.js ${Version}: $asset is not signed by the OpenJS Foundation (signature: $($signature.Status), $($signature.SignerCertificate.Subject))")
            return
        }
        "Node.js: $asset downloaded, SHA-256 checked, signed by the OpenJS Foundation"

        $msiCode = Invoke-Msiexec -File $file -Display '/qn'
        if ($msiCode -notin 0, 3010) {
            [void]$State.Failures.Add("Node.js ${Version}: msiexec $(if ($msiCode -eq -1) { 'did not finish within 30 minutes and was ended' } else { "exit $msiCode" })")
            return
        }
        $after = Get-NodeInstall
        if (-not $after -or -not (Test-VersionNewer -Candidate $after.Version -Current $node.Version)) {
            [void]$State.Failures.Add("Node.js: version $(if ($after) { $after.Version } else { 'unknown' }) after installing the MSI, it was $($node.Version)")
            return
        }
        "Node.js: updated $($node.Version) -> $($after.Version)$(if ($msiCode -eq 3010) { ' (a restart completes it)' })"
    }
    catch {
        [void]$State.Failures.Add("Node.js ${Version}: $($_.Exception.Message)")
    }
    finally {
        Remove-Item -Path $temp -Recurse -Force -ErrorAction SilentlyContinue
    }
}

function Install-PythonRelease {
    # Installs a release of Python over the one that was installed directly (Windows, all users: the installer of python.org), within its
    # series. The installer is checked for the signature of the Python Software Foundation before it runs. Returns log lines; failures go
    # to $State.Failures. Agents 1.43.0+.
    param (
        [Parameter(Mandatory = $true)]
        [string]
        $Version,
        [hashtable]
        $State = @{ Failures = [System.Collections.ArrayList]@() }
    )

    if ($Version -notmatch '^3\.[0-9]{1,2}\.[0-9]{1,3}$') {
        [void]$State.Failures.Add("Python: invalid version '$Version'")
        return
    }
    [string]$series = ($Version -split '\.')[0..1] -join '.'
    $python = @(Get-PythonInstall | Where-Object { "$($_.Version)" -like "$series.*" }) | Select-Object -First 1
    if ($OnLinux -or -not $python) {
        [void]$State.Failures.Add("Python $series is not installed for all users by its installer (python.org)")
        return
    }
    [string]$asset = switch ($python.Arch) { 'x86' { "python-$Version.exe" } 'arm64' { "python-$Version-arm64.exe" } default { "python-$Version-amd64.exe" } }
    $temp = Join-Path ([System.IO.Path]::GetTempPath()) "mdm-python-$([guid]::NewGuid().ToString('N'))"
    New-Item -ItemType Directory -Path $temp -Force | Out-Null
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        $ProgressPreference = 'SilentlyContinue'
        $file = Join-Path $temp $asset
        Invoke-WebRequest -Uri "https://www.python.org/ftp/python/$Version/$asset" -OutFile $file -UseBasicParsing -TimeoutSec 900
        $signature = Get-AuthenticodeSignature -FilePath $file
        if ($signature.Status -ne 'Valid' -or "$($signature.SignerCertificate.Subject)" -notmatch '(^|, )O=Python Software Foundation(,|$)') {
            [void]$State.Failures.Add("Python ${Version}: $asset is not signed by the Python Software Foundation (signature: $($signature.Status), $($signature.SignerCertificate.Subject))")
            return
        }
        "Python: $asset downloaded, signed by the Python Software Foundation"

        # The installer over an installation of the same series upgrades it in place; InstallAllUsers must be the way it was installed.
        $process = Start-Process -FilePath $file -ArgumentList @('/quiet', 'InstallAllUsers=1') -PassThru
        $null = $process.Handle
        if (-not $process.WaitForExit(30 * 60000)) {
            & taskkill.exe /PID $process.Id /T /F 2>&1 | Out-Null
            [void]$State.Failures.Add("Python ${Version}: the installer did not finish within 30 minutes and was ended")
            return
        }
        if ($process.ExitCode -notin 0, 3010) {
            [void]$State.Failures.Add("Python ${Version}: the installer ended with exit $($process.ExitCode)")
            return
        }
        $after = @(Get-PythonInstall | Where-Object { "$($_.Version)" -like "$series.*" }) | Select-Object -First 1
        if (-not $after -or -not (Test-VersionNewer -Candidate $after.Version -Current $python.Version)) {
            [void]$State.Failures.Add("Python: version $(if ($after) { $after.Version } else { 'unknown' }) after the installer, it was $($python.Version)")
            return
        }
        "Python: updated $($python.Version) -> $($after.Version)$(if ($process.ExitCode -eq 3010) { ' (a restart completes it)' })"
    }
    catch {
        [void]$State.Failures.Add("Python ${Version}: $($_.Exception.Message)")
    }
    finally {
        Remove-Item -Path $temp -Recurse -Force -ErrorAction SilentlyContinue
    }
}

function Get-PowerShellManager {
    # Who updates this PowerShell 7 instead of a release from GitHub: 'snap' (read-only, snap
    # refreshes it) or 'store' (Microsoft Store); $null when it is a plain installation.
    param ([string]$Path, [bool]$OnLinux)

    if ($OnLinux) {
        $real = "$(readlink -f $Path 2>$null)"
        if ($Path -like '/snap/*' -or $real -like '/snap/*' -or $real -eq '/usr/bin/snap') { return 'snap' }
    } elseif ($Path -like '*\WindowsApps\*') {
        return 'store'
    }
    return $null
}

function Get-PowerShellReleaseUpdate {
    param (
        [bool]
        $OnLinux,
        # Updates already listed by a package manager, PowerShell is not reported twice.
        $Known,
        # Releases an earlier update refused because they did not start (Get-BadPowerShellVersions).
        [string]
        $BadVersionsPath = ''
    )

    $pwsh = @(Get-PowerShellHosts -OnLinux $OnLinux | Where-Object { $_.Edition -eq 'PowerShell 7' }) | Select-Object -First 1
    if (-not $pwsh -or @($Known | Where-Object { "$($_.Id) $($_.Title)" -match '(^|\s)(powershell|Microsoft\.PowerShell)(\s|$)' })) {
        return
    }
    # snap and the Store update it themselves (snap refresh --list shows a waiting snap update).
    if (Get-PowerShellManager -Path $pwsh.Path -OnLinux $OnLinux) {
        return
    }

    # The release pwsh itself checks for its update notification.
    $installed = (& $pwsh.Path -NoProfile -NonInteractive -Command '$PSVersionTable.PSVersion.ToString()' 2>$null | Select-Object -First 1)
    $latest = (Invoke-RestMethod -Uri 'https://aka.ms/pwsh-buildinfo-stable' -TimeoutSec 30).ReleaseTag -replace '^v', ''
    try {
        if ($installed -and $latest -and [version]($latest -split '-')[0] -gt [version](("$installed" -split '-')[0]) -and @(Get-BadPowerShellVersions -Path $BadVersionsPath) -notcontains $latest) {
            [PSCustomObject]@{ Id = 'PowerShell'; Version = "$installed"; Avaliable = $latest; Source = 'github.com/PowerShell' }
        }
    }
    catch { }
}

function Save-AptUpdateState {
    # The result of apt-get update for the security inventory (a failed update makes its CVE findings uncertain): the error lines
    # only; notices (a repository without an architecture such as i386) are no errors.
    param ([string]$Path, [int]$ExitCode, $Output)

    if (-not $Path) { return }
    $errors = @(@($Output) | Where-Object { "$_" -match '^(E:|W:|Err:)' -and "$_" -notmatch "doesn't support architecture" })
    $text = ($errors -join "`n")
    if ($text.Length -gt 1800) { $text = $text.Substring(0, 1800) }
    try { @{ at = (Get-Date).ToString('o'); ok = ($ExitCode -eq 0); errors = $text } | ConvertTo-Json -Compress | Set-Content -Path $Path -Encoding UTF8 } catch { }
}

function Get-AptUpdates {
    param ([string]$StatePath = '')
    # The apt cache is refreshed first (apt-get update), a stale cache is the reason updates were
    # missed. When the refresh fails this throws, so the caller never reports "0 updates" from an old
    # cache. "apt list --upgradable" also lists packages apt will not install now, so a simulated
    # upgrade (as Install updates runs it) tells which ones are installable, deferred by phasing
    # or held back.
    $env:DEBIAN_FRONTEND = 'noninteractive'
    $refresh = @(apt-get -o DPkg::Lock::Timeout=600 -q update 2>&1 | ForEach-Object { "$_" })
    Save-AptUpdateState -Path $StatePath -ExitCode $LASTEXITCODE -Output $refresh
    if ($LASTEXITCODE) { throw "apt-get update failed (exit $LASTEXITCODE): $((@($refresh) | Select-Object -Last 2) -join ' | ')" }
    $simulation = @(apt-get -s -q -o Debug::NoLocking=1 --with-new-pkgs upgrade 2>$null)
    if ($LASTEXITCODE) { throw "apt-get -s upgrade failed (exit $LASTEXITCODE)" }
    $installable = @{}
    $phased = @{}
    $section = $null
    foreach ($line in $simulation) {
        if ($line -match '^Inst (\S+)') {
            $installable[$Matches[1]] = $true
        } elseif ($line -match '^\S.*:\s*$') {
            # A list header, e.g. "The following upgrades have been deferred due to phasing:" (apt 2)
            # or "Not upgrading yet due to phasing:" (apt 3).
            $section = if ($line -match 'phasing') { 'phased' } else { 'other' }
        } elseif ($section -eq 'phased' -and $line -match '^\s+\S') {
            foreach ($name in ($line.Trim() -split '\s+')) { $phased[$name] = $true }
        } elseif ($line -notmatch '^\s') {
            $section = $null
        }
    }

    apt list --upgradable 2>$null | Where-Object { $_ -match '^(\S+?)/\S+\s+(\S+)' } | ForEach-Object {
        $name = $Matches[1]
        [PSCustomObject]@{
            Title          = "$name $($Matches[2])"
            Status         = if ($installable[$name]) { 'installable' } elseif ($phased[$name]) { 'phased' } else { 'held' }
            IsDownloaded   = $false
            RebootRequired = $false
        }
    }
}

#endregion

#region Security

# Everything the server sends is signed with its RSA key, which the agent pins on the first start
# (from $EmbeddedServerKey, filled in when the server serves this script). Everything the agent
# sends is signed with the device key, generated on the device and never sent anywhere. Each
# signature covers a context prefix (MDM1-REQ, MDM1-RESP, ...), so it is valid for one purpose only.
$script:ClockOffset = 0
$script:ServerKey = $null
$script:ServerRsa = $null
$script:DeviceKey = $null
$script:DeviceId = $null
$script:HttpClient = $null

function Get-UnixTime {
    # Server time: the offset comes from the timestamps of verified server responses.
    return [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() + $script:ClockOffset
}

function New-Nonce {
    $bytes = New-Object byte[] 16
    $random = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $random.GetBytes($bytes) } finally { $random.Dispose() }
    return -join ($bytes | ForEach-Object { $_.ToString('x2') })
}

function Get-Sha256Hex {
    param (
        [byte[]]
        $Bytes
    )

    if ($null -eq $Bytes) { $Bytes = [byte[]]@() }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        return -join ($sha.ComputeHash($Bytes) | ForEach-Object { $_.ToString('x2') })
    }
    finally {
        $sha.Dispose()
    }
}

function Get-KeyFingerprint {
    param (
        [Parameter(Mandatory = $true)]
        $Key
    )

    return Get-Sha256Hex -Bytes ([System.Text.Encoding]::UTF8.GetBytes("rsa:$($Key.n):$($Key.e)"))
}

function Protect-AgentPath {
    # Only SYSTEM / root and administrators may read or change the agent's files.
    param (
        [Parameter(Mandatory = $true)]
        [string]
        $Path,
        [switch]
        $Directory
    )

    if ($OnLinux) {
        chmod $(if ($Directory) { '700' } else { '600' }) $Path
        return
    }

    # SIDs instead of names: independent of the system language.
    $grant = if ($Directory) { '(OI)(CI)F' } else { 'F' }
    icacls $Path /inheritance:r /grant:r "*S-1-5-18:$grant" "*S-1-5-32-544:$grant" | Out-Null
}

function Write-AgentFile {
    # Writes a file of the agent as a whole or not at all: the text goes to a temporary file beside it, which
    # then replaces it, so a crash, a power loss or a full disk never leaves half a file (a half config.json
    # stops the agent from starting, a half agent.ps1 is never repaired). -Protect restricts the temporary file
    # to SYSTEM / root and administrators before the content is written (keys, tokens), not after.
    # Not for the jobs (it is not in their -Functions lists).
    param (
        [Parameter(Mandatory = $true)]
        [string]
        $Path,
        [AllowEmptyString()]
        [string]
        $Text,
        [switch]
        $Protect,
        [switch]
        $NoNewline
    )

    $temp = "$Path.tmp"
    try {
        if ($Protect) {
            New-Item -ItemType File -Path $temp -Force | Out-Null
            Protect-AgentPath -Path $temp
        }
        Set-Content -LiteralPath $temp -Value $Text -Encoding UTF8 -NoNewline:$NoNewline
        Move-Item -LiteralPath $temp -Destination $Path -Force
    }
    catch {
        Remove-Item -LiteralPath $temp -Force -ErrorAction SilentlyContinue
        throw
    }
}

function ConvertTo-Hashtable {
    # ConvertFrom-Json -AsHashtable does not exist in Windows PowerShell 5.1.
    param (
        $Object
    )

    if ($Object -is [System.Management.Automation.PSCustomObject]) {
        $table = @{}
        foreach ($property in $Object.PSObject.Properties) {
            $table[$property.Name] = ConvertTo-Hashtable -Object $property.Value
        }
        return $table
    }
    return $Object
}

# The settings of config.json that the server cannot change and that only an approved config may set. Without an
# approval (state unsigned) they fall back to their defaults.
$script:ConfigToggleKeys = @('scripts_enabled', 'network_discovery', 'security_logs', 'file_scan', 'port_scan', 'wake_relay', 'ping_only', 'docker_actions')
$script:ConfigState = 'legacy'
$script:ConfigHash = ''

function ConvertTo-CanonicalJson {
    # The JSON of a value with its keys sorted at every level: the same settings always give the same text, which is
    # what the hash and the signature cover (ConvertTo-Json keeps no key order).
    param ($Value)

    if ($Value -is [System.Collections.IDictionary]) {
        $pairs = @(foreach ($key in @($Value.Keys | Sort-Object)) {
                (ConvertTo-Json -InputObject "$key" -Compress) + ':' + (ConvertTo-CanonicalJson -Value $Value[$key])
            })
        return '{' + ($pairs -join ',') + '}'
    }
    if ($Value -is [System.Collections.IEnumerable] -and $Value -isnot [string]) {
        $items = @(foreach ($item in @($Value)) { ConvertTo-CanonicalJson -Value $item })
        return '[' + ($items -join ',') + ']'
    }
    return (ConvertTo-Json -InputObject $Value -Compress)
}

function Get-ConfigText {
    # The canonical text of a config without its signature: what the hash and the signature are made of.
    param (
        [Parameter(Mandatory = $true)]
        [hashtable]
        $Config
    )

    $unsigned = @{}
    foreach ($key in $Config.Keys) {
        if ($key -ne 'signature') { $unsigned[$key] = $Config[$key] }
    }
    return ConvertTo-CanonicalJson -Value $unsigned
}

function Get-ConfigHash {
    # SHA-256 (hex) of the config without its signature. The portal shows it and the approval (signConfig) names it.
    param (
        [Parameter(Mandatory = $true)]
        [hashtable]
        $Config
    )

    $hasher = [System.Security.Cryptography.SHA256]::Create()
    try {
        return ([System.BitConverter]::ToString($hasher.ComputeHash([System.Text.Encoding]::UTF8.GetBytes((Get-ConfigText -Config $Config))))).Replace('-', '').ToLowerInvariant()
    }
    finally {
        $hasher.Dispose()
    }
}

function Get-ConfigSignature {
    # Base64 HMAC-SHA256 of the config text with the config.key.
    param (
        [Parameter(Mandatory = $true)]
        [hashtable]
        $Config,
        [Parameter(Mandatory = $true)]
        [byte[]]
        $Key
    )

    $hmac = [System.Security.Cryptography.HMACSHA256]::new($Key)
    try {
        return [Convert]::ToBase64String($hmac.ComputeHash([System.Text.Encoding]::UTF8.GetBytes((Get-ConfigText -Config $Config))))
    }
    finally {
        $hmac.Dispose()
    }
}

function Get-ConfigKey {
    # The key that signs config.json (config.key): 32 random bytes, protected like the other secrets of the agent. Null
    # until the first approval or enrolment creates it.
    $path = Join-Path $AgentDir 'config.key'
    if (-not (Test-Path -LiteralPath $path)) {
        return $null
    }
    return [Convert]::FromBase64String((Get-Content -LiteralPath $path -Raw).Trim())
}

function Read-AgentConfigFile {
    # config.json as it is in the file (with its signature, without any default): what an approval signs.
    $path = Join-Path $AgentDir 'config.json'
    if (-not (Test-Path -Path $path)) {
        return @{}
    }
    return ConvertTo-Hashtable -Object (Get-Content -Path $path -Raw -Encoding UTF8 | ConvertFrom-Json)
}

function Get-AgentConfig {
    # Local settings the server cannot change: the pinned server key, the device id and the toggles of config.json.
    # The state of the file (script:ConfigState) decides which values count:
    #   legacy   no config.key and no signature (an agent before 1.47.0, or a device not enrolled yet): the values are used;
    #   signed   config.key signs the file: the values are used;
    #   unsigned the file changed since its last approval (or its signature is wrong): the toggles are the defaults and the
    #            pinned server key is not trusted (Initialize-ServerKey pins it again).
    $config = Read-AgentConfigFile
    $key = Get-ConfigKey
    $signature = "$($config['signature'])"
    $script:ConfigHash = Get-ConfigHash -Config $config
    if (-not $key -and -not $signature) {
        $script:ConfigState = 'legacy'
    }
    elseif ($key -and $signature -and $signature -ceq (Get-ConfigSignature -Config $config -Key $key)) {
        $script:ConfigState = 'signed'
    }
    else {
        $script:ConfigState = 'unsigned'
        foreach ($toggle in $script:ConfigToggleKeys) { $config.Remove($toggle) }
    }
    $config.Remove('signature')
    if ($null -eq $config['scripts_enabled']) {
        $config['scripts_enabled'] = $true
    }
    return $config
}

function Save-AgentConfig {
    # Writes config.json WITHOUT a signature: a change waits for the approval in the portal (signConfig), except the
    # enrolment of a new device, which Sign-AgentConfig signs right away.
    param (
        [Parameter(Mandatory = $true)]
        [hashtable]
        $Config
    )

    $path = Join-Path $AgentDir 'config.json'
    $unsigned = @{}
    foreach ($key in $Config.Keys) {
        if ($key -ne 'signature') { $unsigned[$key] = $Config[$key] }
    }
    Write-AgentFile -Path $path -Text ($unsigned | ConvertTo-Json -Depth 4) -Protect
}

function Sign-AgentConfig {
    # Signs the config of the file with config.key (created on the first signing). Only for the enrolment of a new device
    # and for a signConfig the server approved: the values are then the ones the portal showed.
    param (
        [Parameter(Mandatory = $true)]
        [hashtable]
        $Config
    )

    $key = Get-ConfigKey
    if (-not $key) {
        $key = New-Object byte[] 32
        [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($key)
        Write-AgentFile -Path (Join-Path $AgentDir 'config.key') -Text ([Convert]::ToBase64String($key)) -Protect -NoNewline
    }
    $signed = @{}
    foreach ($entry in $Config.Keys) {
        if ($entry -ne 'signature') { $signed[$entry] = $Config[$entry] }
    }
    $signed['signature'] = Get-ConfigSignature -Config $signed -Key $key
    Write-AgentFile -Path (Join-Path $AgentDir 'config.json') -Text ($signed | ConvertTo-Json -Depth 4) -Protect
    $script:ConfigState = 'signed'
}

function Set-ServerKey {
    param (
        [Parameter(Mandatory = $true)]
        $Key
    )

    $parameters = New-Object System.Security.Cryptography.RSAParameters
    $parameters.Modulus = [Convert]::FromBase64String($Key.n)
    $parameters.Exponent = [Convert]::FromBase64String($Key.e)
    $rsa = [System.Security.Cryptography.RSA]::Create()
    $rsa.ImportParameters($parameters)
    $script:ServerKey = $Key
    $script:ServerRsa = $rsa
}

function Initialize-ServerKey {
    # Pins the server key once: the one filled into this script, otherwise the one the server
    # announces (trust on first use). -ServerKeyFingerprint must match when it is given.
    $config = Get-AgentConfig
    $embedded = $null
    if ($EmbeddedServerKey -match '^([A-Za-z0-9+/=]+):([A-Za-z0-9+/=]+)$') {
        $embedded = @{ n = $Matches[1]; e = $Matches[2] }
    }

    if ($ResetServerKey -and $config['server_key']) {
        Write-AgentLog "Pinned server key $($config['server_key'].fingerprint) removed (-ResetServerKey)"
        $config.Remove('server_key')
    }

    # An unapproved config (state unsigned) is not trusted to pin the key: the embedded or announced one is pinned again.
    $key = if ($script:ConfigState -ne 'unsigned') { $config['server_key'] } else { $null }
    if (-not $key) {
        $key = $embedded
        if (-not $key) {
            $response = Invoke-WebRequest -UseBasicParsing -TimeoutSec 30 -Uri "$($ServerUrl.TrimEnd('/'))/agent/signing-key"
            $announced = $response.Content | ConvertFrom-Json
            $key = @{ n = $announced.n; e = $announced.e }
        }
        $key['fingerprint'] = Get-KeyFingerprint -Key $key
        if ($ServerKeyFingerprint -and $key.fingerprint -ne $ServerKeyFingerprint.ToLowerInvariant()) {
            throw "The server key $($key.fingerprint) does not match -ServerKeyFingerprint $ServerKeyFingerprint, it is not trusted."
        }
        $config['server_key'] = $key
        Save-AgentConfig -Config $config
        Write-AgentLog "Pinned the server key $($key.fingerprint)"
    } elseif ($ServerKeyFingerprint -and $key.fingerprint -ne $ServerKeyFingerprint.ToLowerInvariant()) {
        throw "The pinned server key $($key.fingerprint) does not match -ServerKeyFingerprint $ServerKeyFingerprint. Reinstall with -ResetServerKey if the server key was replaced on purpose."
    } elseif ($embedded -and (Get-KeyFingerprint -Key $embedded) -ne $key.fingerprint) {
        Write-AgentLog "Warning: this agent carries server key $(Get-KeyFingerprint -Key $embedded), the pinned key $($key.fingerprint) stays trusted" -IsError
    }

    Set-ServerKey -Key $key
    $script:DeviceId = $config['device_id']
    return $config
}

function Test-ServerSignature {
    param (
        [Parameter(Mandatory = $true)]
        [string]
        $Context,
        [AllowEmptyString()]
        [string]
        $Message,
        [string]
        $Signature
    )

    if (-not $script:ServerRsa -or -not $Signature) {
        return $false
    }
    try {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes("$Context`n$Message")
        return $script:ServerRsa.VerifyData($bytes, [Convert]::FromBase64String($Signature), [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
    }
    catch {
        return $false
    }
}

function Get-DeviceKey {
    # The device's own RSA key. Windows: a non-exportable CNG machine key (not even SYSTEM can read
    # the private key out), or a DPAPI-protected file where CNG is not available. Linux: a root-only file.
    if ($script:DeviceKey) {
        return $script:DeviceKey
    }

    if ($OnLinux) {
        $path = Join-Path $AgentDir 'device.key'
        $rsa = [System.Security.Cryptography.RSA]::Create()
        if (Test-Path -Path $path) {
            $read = 0
            $rsa.ImportRSAPrivateKey([Convert]::FromBase64String((Get-Content -Path $path -Raw).Trim()), [ref]$read)
        } else {
            $rsa.KeySize = 3072
            Write-AgentFile -Path $path -Text ([Convert]::ToBase64String($rsa.ExportRSAPrivateKey())) -Protect -NoNewline
            Write-AgentLog 'Device key created'
        }
        return $script:DeviceKey = $rsa
    }

    try {
        $provider = [System.Security.Cryptography.CngProvider]::MicrosoftSoftwareKeyStorageProvider
        $machine = [System.Security.Cryptography.CngKeyOpenOptions]::MachineKey
        # The key the server knows the device by: one created by an agent before 1.32.0 keeps its name
        # (Laravel-MDM-Agent), a CNG key cannot be renamed and a new one would need the device key reset.
        $name = if (-not [System.Security.Cryptography.CngKey]::Exists($AgentName, $provider, $machine) -and [System.Security.Cryptography.CngKey]::Exists($LegacyAgentName, $provider, $machine)) { $LegacyAgentName } else { $AgentName }
        if ([System.Security.Cryptography.CngKey]::Exists($name, $provider, $machine)) {
            $cng = [System.Security.Cryptography.CngKey]::Open($name, $provider, $machine)
        } else {
            $parameters = New-Object System.Security.Cryptography.CngKeyCreationParameters
            $parameters.Provider = $provider
            $parameters.KeyCreationOptions = [System.Security.Cryptography.CngKeyCreationOptions]::MachineKey
            $parameters.ExportPolicy = [System.Security.Cryptography.CngExportPolicies]::None
            $parameters.Parameters.Add((New-Object System.Security.Cryptography.CngProperty('Length', [BitConverter]::GetBytes(3072), [System.Security.Cryptography.CngPropertyOptions]::None)))
            $cng = [System.Security.Cryptography.CngKey]::Create([System.Security.Cryptography.CngAlgorithm]::Rsa, $name, $parameters)
            Write-AgentLog 'Device key created (CNG machine key, not exportable)'
        }
        return $script:DeviceKey = New-Object System.Security.Cryptography.RSACng($cng)
    }
    catch {
        Write-AgentLog "CNG key storage failed ($($_.Exception.Message)), using a DPAPI-protected key file"
    }

    $path = Join-Path $AgentDir 'DeviceKey.xml'
    $rsa = New-Object System.Security.Cryptography.RSACryptoServiceProvider(3072)
    if (Test-Path -Path $path) {
        $secure = (Import-Clixml -Path $path).key
        $rsa.FromXmlString([System.Runtime.InteropServices.Marshal]::PtrToStringAuto([System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)))
    } else {
        @{ key = ($rsa.ToXmlString($true) | ConvertTo-SecureString -AsPlainText -Force) } | Export-Clixml -Path $path
        Protect-AgentPath -Path $path
        Write-AgentLog 'Device key created (DPAPI-protected file)'
    }
    return $script:DeviceKey = $rsa
}

function Get-DevicePublicKey {
    $parameters = (Get-DeviceKey).ExportParameters($false)
    return @{ n = [Convert]::ToBase64String($parameters.Modulus); e = [Convert]::ToBase64String($parameters.Exponent) }
}

function New-DeviceSignature {
    param (
        [Parameter(Mandatory = $true)]
        [string]
        $Context,
        [AllowEmptyString()]
        [string]
        $Message
    )

    $bytes = [System.Text.Encoding]::UTF8.GetBytes("$Context`n$Message")
    return [Convert]::ToBase64String((Get-DeviceKey).SignData($bytes, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1))
}

function Get-HttpClient {
    if (-not $script:HttpClient) {
        if (-not ('System.Net.Http.HttpClient' -as [type])) {
            Add-Type -AssemblyName System.Net.Http
        }
        $script:HttpClient = New-Object System.Net.Http.HttpClient
        $script:HttpClient.Timeout = [TimeSpan]::FromSeconds(100)
    }
    return $script:HttpClient
}

function Get-ResponseHeader {
    param (
        [Parameter(Mandatory = $true)]
        $Response,
        [Parameter(Mandatory = $true)]
        [string]
        $Name
    )

    $values = $null
    if ($Response.Headers.TryGetValues($Name, [ref]$values)) {
        return @($values)[0]
    }
    return $null
}

#endregion

#region Remediation scripts

# Runs are verified against the pinned server key (manifest signature, device, expiry, one-time
# run id, platform, hashes of the script bytes), kept in memory only and run one at a time in a
# separate low-priority process without network access, the code passed on stdin. Nothing of the
# script is written to disk and it never appears on a command line.
$script:ScriptQueue = New-Object System.Collections.Queue
$script:CurrentScript = $null
$script:ScriptsRequested = $false
$script:ExecutedRuns = $null

# Constant bootstrap of the script process: reads the script (base64) from stdin, checks its hash
# again and runs it. Exit 97 = hash mismatch, 98 = the script threw.
$ScriptBootstrap = @'
$ErrorActionPreference = 'Stop'
# Windows PowerShell writes progress ("Preparing modules for first use.") to a redirected stderr as CLIXML.
$ProgressPreference = 'SilentlyContinue'
$bytes = [Convert]::FromBase64String([Console]::In.ReadToEnd().Trim())
$sha = [Security.Cryptography.SHA256]::Create()
$hash = -join ($sha.ComputeHash($bytes) | ForEach-Object { $_.ToString('x2') })
if ($hash -ne $env:MDM_SCRIPT_SHA256) { [Console]::Error.WriteLine('The script does not match its signed hash.'); exit 97 }
$code = [Text.Encoding]::UTF8.GetString($bytes)
Remove-Variable bytes, sha, hash
$global:LASTEXITCODE = 0
try { & ([scriptblock]::Create($code)); exit $LASTEXITCODE }
catch { [Console]::Error.WriteLine($_.ToString()); exit 98 }
'@

function Get-ExecutedRuns {
    if ($null -eq $script:ExecutedRuns) {
        $script:ExecutedRuns = New-Object System.Collections.Generic.List[long]
        $path = Join-Path $AgentDir 'state.json'
        if (Test-Path -Path $path) {
            try { foreach ($id in @((Get-Content -Path $path -Raw | ConvertFrom-Json).executed_runs)) { $script:ExecutedRuns.Add([long]$id) } } catch { }
        }
    }
    # The comma keeps an empty list from being unrolled to $null.
    return , $script:ExecutedRuns
}

function Get-ExecutedRunKey {
    # What is remembered of a run: its id, and for the later attempts of the same run (Remediate after a
    # detection, the manifest has `attempt`) the attempt in the digits above the id. Attempt 0 is the id itself.
    param (
        [long]
        $RunId,

        [long]
        $Attempt = 0
    )

    return [long]($Attempt * 1000000000000 + $RunId)
}

function Add-ExecutedRun {
    param (
        [long]
        $RunId,

        [long]
        $Attempt = 0
    )

    $runs = Get-ExecutedRuns
    $runs.Add((Get-ExecutedRunKey -RunId $RunId -Attempt $Attempt))
    while ($runs.Count -gt 500) { $runs.RemoveAt(0) }
    $path = Join-Path $AgentDir 'state.json'
    Write-AgentFile -Path $path -Text (@{ executed_runs = @($runs) } | ConvertTo-Json -Compress) -Protect
}

function Get-ScriptFingerprint {
    # The same as the server: SHA-256 of {detection_sha256, platform, remediation_sha256, timeout}.
    param (
        $Manifest
    )

    $remediation = if ($Manifest.remediation_sha256) { '"' + $Manifest.remediation_sha256 + '"' } else { 'null' }
    $json = '{"detection_sha256":"' + $Manifest.detection_sha256 + '","platform":"' + $Manifest.platform + '","remediation_sha256":' + $remediation + ',"timeout":' + [int]$Manifest.timeout + '}'
    return Get-Sha256Hex -Bytes ([System.Text.Encoding]::UTF8.GetBytes($json))
}

function Test-ScriptRun {
    # Returns the verified run, or throws why it is rejected.
    param (
        [Parameter(Mandatory = $true)]
        $Payload
    )

    if (-not (Test-ServerSignature -Context 'MDM1-SCRIPT' -Message "$($Payload.manifest)" -Signature "$($Payload.signature)")) {
        throw 'the manifest is not signed with the pinned server key'
    }
    $manifest = $Payload.manifest | ConvertFrom-Json
    $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() + $script:ClockOffset
    if ("$($manifest.device_id)" -ne "$($script:DeviceId)") { throw "the run is for device $($manifest.device_id)" }
    if ($now -gt [long]$manifest.expires_at) { throw 'the run has expired' }
    if ($now -lt [long]$manifest.issued_at - 300) { throw 'the run is issued in the future' }
    if ((Get-ExecutedRuns).Contains((Get-ExecutedRunKey -RunId ([long]$manifest.run_id) -Attempt ([long]$manifest.attempt)))) { throw 'the run was already executed' }
    $platform = if ($OnLinux) { 'linux' } else { 'windows' }
    if ($manifest.platform -ne 'all' -and $manifest.platform -ne $platform) { throw "the script is for $($manifest.platform)" }
    if ([int]$manifest.timeout -lt 1 -or [int]$manifest.timeout -gt 3600) { throw 'invalid timeout' }

    $detection = [Convert]::FromBase64String("$($Payload.detection)")
    if ((Get-Sha256Hex -Bytes $detection) -ne $manifest.detection_sha256) { throw 'the detection script does not match its signed hash' }
    $remediation = $null
    if ($manifest.remediation_sha256) {
        $remediation = [Convert]::FromBase64String("$($Payload.remediation)")
        if ((Get-Sha256Hex -Bytes $remediation) -ne $manifest.remediation_sha256) { throw 'the remediation script does not match its signed hash' }
    } elseif ($Payload.remediation) {
        throw 'the remediation script is not in the signed manifest'
    }
    if ((Get-ScriptFingerprint -Manifest $manifest) -ne $manifest.fingerprint) { throw 'the fingerprint does not match the scripts' }

    return @{ Manifest = $manifest; Detection = $detection; Remediation = $remediation }
}

function Initialize-ScriptSandbox {
    # Windows: a copy of powershell.exe that the firewall blocks completely; the agent itself keeps
    # its network. Returns the path, or throws why scripts cannot run isolated.
    $source = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $dir = Join-Path $AgentDir 'sandbox'
    $target = Join-Path $dir 'powershell.exe'
    if (-not (Test-Path -Path $dir)) { New-Item -ItemType Directory -Path $dir | Out-Null }
    # Copied again after a Windows update changed the original.
    if (-not (Test-Path -Path $target) -or (Get-FileHash -Path $target).Hash -ne (Get-FileHash -Path $source).Hash) {
        Copy-Item -Path $source -Destination $target -Force
    }

    foreach ($direction in 'Outbound', 'Inbound') {
        $name = "HeimGuard-Scripts-$direction"
        # The rule of agents before 1.32.0 (LaravelMDM-Scripts-*) blocked the copy in the old directory.
        Remove-NetFirewallRule -Name "LaravelMDM-Scripts-$direction" -ErrorAction SilentlyContinue
        $rule = Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue
        if (-not $rule) {
            New-NetFirewallRule -Name $name -DisplayName "HeimGuard remediation scripts ($direction, no network)" -Direction $direction -Action Block -Program $target -Profile Any -Enabled True | Out-Null
            $rule = Get-NetFirewallRule -Name $name
        }
        $program = ($rule | Get-NetFirewallApplicationFilter).Program
        if ("$($rule.Enabled)" -ne 'True' -or "$($rule.Action)" -ne 'Block' -or $program -ne $target) {
            throw "the firewall rule $name is changed or disabled"
        }
    }
    $disabled = @(Get-NetFirewallProfile | Where-Object { "$($_.Enabled)" -ne 'True' })
    if ($disabled) {
        throw "Windows Firewall is off for the $(($disabled.Name) -join ', ') profile, scripts cannot run without network access"
    }
    return $target
}

function Start-ScriptProcess {
    param (
        [Parameter(Mandatory = $true)]
        [byte[]]
        $Code
    )

    $encoded = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($ScriptBootstrap))
    $info = New-Object System.Diagnostics.ProcessStartInfo
    if ($OnLinux) {
        # An empty network namespace: no interfaces, no DNS, also for every child process.
        foreach ($tool in 'unshare', 'nice', 'ionice') {
            if (-not (Get-Command -Name $tool -CommandType Application -ErrorAction SilentlyContinue)) {
                throw "network isolation unavailable ($tool not found)"
            }
        }
        $info.FileName = (Get-Command -Name unshare -CommandType Application | Select-Object -First 1).Source
        $info.Arguments = "--net -- nice -n 10 ionice -c 3 `"$((Get-Process -Id $PID).Path)`" -NoLogo -NoProfile -NonInteractive -EncodedCommand $encoded"
    } else {
        $info.FileName = Initialize-ScriptSandbox
        $info.Arguments = "-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand $encoded"
    }
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardInput = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.WorkingDirectory = [System.IO.Path]::GetTempPath()
    $info.EnvironmentVariables['MDM_SCRIPT_SHA256'] = Get-Sha256Hex -Bytes $Code
    # Where the agent keeps config.json (scripts that change its settings, any -InstallPath).
    $info.EnvironmentVariables['MDM_AGENT_DIR'] = $AgentDir

    $process = [System.Diagnostics.Process]::Start($info)
    if (-not $OnLinux) {
        try { $process.PriorityClass = [System.Diagnostics.ProcessPriorityClass]::BelowNormal } catch { }
    }
    $stdout = $process.StandardOutput.ReadToEndAsync()
    $stderr = $process.StandardError.ReadToEndAsync()
    $process.StandardInput.Write([Convert]::ToBase64String($Code))
    $process.StandardInput.Close()

    return @{ Process = $process; Stdout = $stdout; Stderr = $stderr; Started = Get-Date }
}

function ConvertFrom-CliXmlStream {
    # Windows PowerShell serializes errors, warnings and progress to a redirected stderr as
    # "#< CLIXML" followed by <Objs>. Keeps the text of errors, warnings, verbose and debug records
    # and drops progress; anything that is not CLIXML stays as it is.
    param (
        [AllowEmptyString()]
        [string]
        $Text
    )

    $marker = '#< CLIXML'
    $start = $Text.IndexOf($marker)
    if ($start -lt 0) {
        return $Text
    }

    $before = $Text.Substring(0, $start)
    $lines = New-Object System.Collections.Generic.List[string]
    try {
        $xml = New-Object System.Xml.XmlDocument
        $xml.XmlResolver = $null
        # Every write starts a new "#< CLIXML" block.
        foreach ($block in ($Text.Substring($start) -split [regex]::Escape($marker))) {
            if (-not $block.Trim()) { continue }
            $xml.LoadXml($block.Trim())
            foreach ($node in $xml.DocumentElement.ChildNodes) {
                if ($node.LocalName -ne 'S') { continue }
                $prefix = switch ($node.GetAttribute('S')) { 'warning' { 'WARNING: ' } 'verbose' { 'VERBOSE: ' } 'debug' { 'DEBUG: ' } default { '' } }
                $lines.Add($prefix + [System.Xml.XmlConvert]::DecodeName($node.InnerText).TrimEnd("`r", "`n"))
            }
        }
    }
    catch {
        return $Text
    }

    return ($before + ($lines -join [Environment]::NewLine)).TrimEnd()
}

function Stop-ScriptProcess {
    param (
        $Process
    )

    try {
        if ($OnLinux) { $Process.Kill($true) } else { taskkill /PID $Process.Id /T /F 2>&1 | Out-Null }
    }
    catch { }
}

function Request-ScriptRuns {
    param (
        [Parameter(Mandatory = $true)]
        [string]
        $Token
    )

    $script:ScriptsRequested = $false
    if (-not (Get-AgentConfig)['scripts_enabled']) {
        Write-AgentLog 'Remediation scripts are disabled in config.json, not taking any'
        return
    }

    $response = Invoke-MdmApi -Path 'device/scripts' -Token $Token
    foreach ($payload in @($response.runs)) {
        if (-not $payload) { continue }
        $runId = $null
        [int]$attempt = 0
        try {
            $runId = ($payload.manifest | ConvertFrom-Json).run_id
            $attempt = [int](($payload.manifest | ConvertFrom-Json).attempt)
            $run = Test-ScriptRun -Payload $payload
            $script:ScriptQueue.Enqueue($run)
        }
        catch {
            Write-AgentLog "Script run $runId rejected: $($_.Exception.Message)" -ErrorRecord $_
            if ($runId) {
                try { Invoke-MdmApi -Method Post -Path "device/scripts/runs/$runId" -Token $Token -Body @{ status = 'rejected'; attempt = $attempt; error = $_.Exception.Message } | Out-Null } catch { }
            }
        }
    }
}

function Update-ScriptRun {
    # Advances the current run (detection, remediation, detection again) without blocking the loop.
    param (
        [Parameter(Mandatory = $true)]
        [string]
        $Token
    )

    $current = $script:CurrentScript
    if (-not $current) {
        if ($script:ScriptQueue.Count -eq 0) { return }
        $run = $script:ScriptQueue.Dequeue()
        Add-ExecutedRun -RunId $run.Manifest.run_id -Attempt ([long]$run.Manifest.attempt)
        $current = $script:CurrentScript = @{ Run = $run; Step = 'detection'; Output = New-Object System.Text.StringBuilder; Exit = @{}; Error = $null; Proc = $null }
        Write-AgentLog "Script '$($run.Manifest.name)' v$($run.Manifest.version) ($($run.Manifest.fingerprint)) started"
    }

    try {
        if (-not $current.Proc) {
            $code = if ($current.Step -eq 'remediation') { $current.Run.Remediation } else { $current.Run.Detection }
            $current.Proc = Start-ScriptProcess -Code $code
            return
        }

        $proc = $current.Proc
        if (-not $proc.Process.HasExited) {
            if (((Get-Date) - $proc.Started).TotalSeconds -lt [int]$current.Run.Manifest.timeout) { return }
            Stop-ScriptProcess -Process $proc.Process
            $proc.Process.WaitForExit(5000) | Out-Null
            $current.Error = "$($current.Step) timed out after $($current.Run.Manifest.timeout) s"
        }

        $exit = if ($current.Error) { $null } else { $proc.Process.ExitCode }
        [void]$current.Output.AppendLine("== $($current.Step) ($(if ($current.Error) { 'timed out' } else { "exit $exit" })) ==")
        foreach ($stream in $proc.Stdout, $proc.Stderr) {
            if ($stream.Wait(5000) -and $stream.Result) {
                $text = ConvertFrom-CliXmlStream -Text $stream.Result
                if ($text.Trim()) { [void]$current.Output.AppendLine($text.TrimEnd()) }
            }
        }
        $proc.Process.Dispose()
        $current.Proc = $null
        $current.Exit[$current.Step] = $exit

        $status = $null
        if ($current.Error) {
            $status = 'error'
        } elseif ($current.Step -eq 'detection') {
            if ($exit -eq 0) { $status = 'compliant' }
            elseif ($exit -eq 1 -and $current.Run.Remediation) { $current.Step = 'remediation'; return }
            elseif ($exit -eq 1) { $status = 'failed' }
            else { $status = 'error'; $current.Error = "detection exited with $exit" }
        } elseif ($current.Step -eq 'remediation') {
            $current.Step = 'post'
            return
        } else {
            $status = if ($exit -eq 0) { 'remediated' } elseif ($exit -eq 1) { 'failed' } else { 'error' }
            if ($status -eq 'error') { $current.Error = "detection after the remediation exited with $exit" }
        }
    }
    catch {
        $status = 'error'
        $current.Error = $_.Exception.Message
        if ($current.Proc) { Stop-ScriptProcess -Process $current.Proc.Process }
    }

    $script:CurrentScript = $null
    $manifest = $current.Run.Manifest
    $output = $current.Output.ToString()
    if ($output.Length -gt 16000) { $output = $output.Substring(0, 16000) }
    # A run that only detects (manual remediation): exit 1 is "needs remediation", started from the
    # portal; reported as failed (nothing ran), the server tells it apart.
    $logged = if ($manifest.detect_only -and $status -eq 'failed' -and $current.Exit['detection'] -eq 1) { 'needs remediation (started from the portal)' } else { $status }
    Write-AgentLog "Script '$($manifest.name)' ($($manifest.fingerprint)): $logged$(if ($current.Error) { ", $($current.Error)" })"
    try {
        Invoke-MdmApi -Method Post -Path "device/scripts/runs/$($manifest.run_id)" -Token $Token -Body @{
        status              = $status
        attempt             = [int]$manifest.attempt
        fingerprint         = $manifest.fingerprint
        detection_exit      = $current.Exit['detection']
        remediation_exit    = $current.Exit['remediation']
        post_detection_exit = $current.Exit['post']
        output              = $output
        error               = $current.Error
        } | Out-Null
    }
    catch {
        Write-AgentLog "Script result not sent: $($_.Exception.Message)" -ErrorRecord $_
    }
    # A remediation may have changed what the report carries (e.g. network_discovery in
    # config.json): the portal sees it right away, not with the next report in up to 5 minutes.
    if ($null -ne $current.Exit['remediation']) {
        $script:ReportSoon = $true
    }
}

#endregion

#region Agent

function Write-AgentLog {
    # -IsError, or -ErrorRecord of an error that is not just the network: the line also goes to the
    # server, as an alert of the device (Send-AgentErrors).
    param (
        [Parameter(Mandatory = $true)]
        [string]
        $Message,
        [switch]
        $IsError,
        $ErrorRecord
    )

    $LogPath = "$AgentDir/agent.log"
    try {
        if ((Test-Path -Path $LogPath) -and (Get-Item -Path $LogPath).Length -gt 1MB) {
            Move-Item -Path $LogPath -Destination "$LogPath.1" -Force
        }
        "{0:yyyy-MM-dd HH:mm:ss} {1}" -f (Get-Date), $Message | Add-Content -Path $LogPath -Encoding UTF8
    }
    catch {
        # A full disk or a file another process holds: the message is still counted for the server below.
    }
    if ($IsError -or ($ErrorRecord -and -not (Test-NetworkError -ErrorRecord $ErrorRecord))) {
        Add-AgentError -Message $Message
    }
}

function Test-NetworkError {
    # The server or the network could not be reached (nothing the server can show while it is so);
    # an answer of the server with an error is not one.
    param ($ErrorRecord)

    $exception = if ($ErrorRecord -is [System.Management.Automation.ErrorRecord]) { $ErrorRecord.Exception } else { $ErrorRecord }
    if ($exception -and $exception.Data['MdmGateway']) { return $true }
    if ($exception -and $null -ne $exception.Data['MdmStatus']) { return $false }
    # By name: Windows PowerShell has no System.Net.Http before the first request loads it (a type
    # literal would throw). An IOException only under one of them (a broken connection), not a
    # file the agent could not write.
    $network = @('System.Net.Http.HttpRequestException', 'System.Net.Sockets.SocketException', 'System.Net.WebSockets.WebSocketException',
        'System.Net.WebException', 'System.TimeoutException', 'System.Threading.Tasks.TaskCanceledException') |
        ForEach-Object { $_ -as [type] } | Where-Object { $_ }
    $inner = $false
    while ($exception) {
        if (@($network | Where-Object { $_.IsInstanceOfType($exception) }).Count -gt 0 -or ($inner -and $exception -is [System.IO.IOException])) {
            return $true
        }
        $exception = $exception.InnerException
        $inner = $true
    }
    return $false
}

function Add-AgentError {
    # Kept (also over a restart) until the server took it, the same message counted once.
    param ([string]$Message)

    # Only the agent itself, not its jobs (they have their own variables).
    if ($null -eq $script:AgentErrors) { return }
    try {
        $now = Get-UnixTime
        $text = if ($Message.Length -gt 500) { $Message.Substring(0, 500) } else { $Message }
        $known = $script:AgentErrors | Where-Object { $_['message'] -eq $text } | Select-Object -First 1
        if ($known) {
            # Index syntax: .count of a dictionary is its number of entries.
            $known['count'] = [int]$known['count'] + 1
            $known['last'] = $now
        } else {
            if ($script:AgentErrors.Count -ge 30) { $script:AgentErrors.RemoveAt(0) }
            [void]$script:AgentErrors.Add([ordered]@{ message = $text; count = 1; first = $now; last = $now })
        }
        Write-AgentFile -Path "$AgentDir/pending-errors.json" -Text (ConvertTo-Json -InputObject @($script:AgentErrors) -Depth 3 -Compress)
    }
    catch {
        # Never break the log line itself.
    }
}

function Initialize-AgentErrors {
    $script:AgentErrors = New-Object System.Collections.ArrayList
    try {
        if (Test-Path -Path "$AgentDir/pending-errors.json") {
            # ForEach-Object: Windows PowerShell's ConvertFrom-Json passes the array on as one object.
            foreach ($item in @(Get-Content -Path "$AgentDir/pending-errors.json" -Raw -Encoding UTF8 | ConvertFrom-Json | ForEach-Object { $_ })) {
                if ($item.message) {
                    [void]$script:AgentErrors.Add([ordered]@{ message = "$($item.message)"; count = [int]$item.count; first = [long]$item.first; last = [long]$item.last })
                }
            }
        }
    }
    catch {
        $script:AgentErrors.Clear()
    }
}

function Send-AgentErrors {
    # The errors of the log to the server (an alert of the device); kept when it cannot take them.
    param ([Parameter(Mandatory = $true)][string]$Token)

    if (-not $script:AgentErrors -or $script:AgentErrors.Count -eq 0) { return }
    $batch = @($script:AgentErrors.ToArray())
    try {
        Invoke-MdmApi -Method Post -Path 'device/errors' -Token $Token -Body @{ errors = $batch } | Out-Null
        $sent = $true
    }
    catch {
        # A server without it (or an agent that does not sign): nothing to wait for.
        $sent = $_.Exception.Data['MdmStatus'] -in 403, 404
        if (-not $sent) { return }
    }
    foreach ($item in $batch) { $script:AgentErrors.Remove($item) }
    if ($script:AgentErrors.Count -eq 0) {
        Remove-Item -Path "$AgentDir/pending-errors.json" -Force -ErrorAction SilentlyContinue
    } else {
        Write-AgentFile -Path "$AgentDir/pending-errors.json" -Text (ConvertTo-Json -InputObject @($script:AgentErrors) -Depth 3 -Compress)
    }
}

function Protect-RequestBytes {
    # The body of a request, sealed for the server (agents 1.53.0+): a random AES-256-GCM key encrypts it (nonce 12 B | cipher | tag 16 B), and
    # the key is encrypted with the pinned server key (RSA-OAEP, SHA-1) and goes in the X-MDM-Key header. The signature covers the sealed
    # bytes. Nothing between the agent and the server (a proxy, a web application firewall) reads the body, the server key opens it.
    # Without AES-GCM in this PowerShell the body stays as it is (TLS only). Returns @{ Bytes; Key } (Key is empty when not sealed).
    param (
        [byte[]]$Bytes
    )

    [hashtable]$sealed = @{ Bytes = $Bytes; Key = '' }
    if ($null -eq $script:ServerRsa -or $Bytes.Length -eq 0 -or -not ('System.Security.Cryptography.AesGcm' -as [type])) {
        return $sealed
    }
    try {
        [byte[]]$aesKey = New-Object byte[] 32
        [byte[]]$nonce = New-Object byte[] 12
        $random = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        try { $random.GetBytes($aesKey); $random.GetBytes($nonce) } finally { $random.Dispose() }
        [byte[]]$cipher = New-Object byte[] $Bytes.Length
        [byte[]]$tag = New-Object byte[] 16
        $aes = [System.Security.Cryptography.AesGcm]::new($aesKey)
        try { $aes.Encrypt($nonce, $Bytes, $cipher, $tag) } finally { $aes.Dispose() }
        [byte[]]$out = New-Object byte[] (12 + $cipher.Length + 16)
        [Array]::Copy($nonce, 0, $out, 0, 12)
        [Array]::Copy($cipher, 0, $out, 12, $cipher.Length)
        [Array]::Copy($tag, 0, $out, 12 + $cipher.Length, 16)
        $sealed.Key = [Convert]::ToBase64String($script:ServerRsa.Encrypt($aesKey, [System.Security.Cryptography.RSAEncryptionPadding]::OaepSHA1))
        $sealed.Bytes = $out
    }
    catch {
        # Sent as it is rather than not at all.
        $sealed = @{ Bytes = $Bytes; Key = '' }
    }
    return $sealed
}

function Invoke-MdmApi {
    # Signed request with the device key; the response must be signed with the pinned server key
    # for this very request (its nonce), otherwise it is rejected before anything reads it.
    param (
        [Parameter(Mandatory = $true)]
        [string]
        $Path,
        [string]
        $Method = 'Get',
        $Body,
        [string]
        $Token,
        # Compress a body over 1 KB (X-MDM-Encoding: gzip). The signature covers the compressed
        # bytes, the server checks it before it inflates anything.
        [switch]
        $Gzip,
        # A body made already (the JSON bytes, gzipped with -RawBodyGzipped): sent as it is, instead of $Body.
        [byte[]]
        $RawBody,
        [switch]
        $RawBodyGzipped
    )

    $client = Get-HttpClient
    $method = $Method.ToUpperInvariant()
    [byte[]]$bytes = @()
    [bool]$gzipped = $false
    if ($null -ne $RawBody) {
        $bytes = $RawBody
        $gzipped = [bool]$RawBodyGzipped
    }
    else {
        $bytes = if ($null -ne $Body) { [System.Text.Encoding]::UTF8.GetBytes(($Body | ConvertTo-Json -Depth 10 -Compress)) } else { [byte[]]@() }
        if ($Gzip -and $bytes.Length -gt 1024) {
            $memory = New-Object System.IO.MemoryStream
            $zip = New-Object System.IO.Compression.GZipStream($memory, [System.IO.Compression.CompressionMode]::Compress, $true)
            try { $zip.Write($bytes, 0, $bytes.Length) } finally { $zip.Dispose() }
            $bytes = $memory.ToArray()
            $memory.Dispose()
            $gzipped = $true
        }
    }
    [string]$sealedKey = ''
    $sealed = Protect-RequestBytes -Bytes $bytes
    $bytes = $sealed.Bytes
    $sealedKey = "$($sealed.Key)"
    $bodyHash = Get-Sha256Hex -Bytes $bytes

    for ($attempt = 1; ; $attempt++) {
        $nonce = New-Nonce
        $timestamp = Get-UnixTime
        $request = New-Object System.Net.Http.HttpRequestMessage((New-Object System.Net.Http.HttpMethod($method)), "$($ServerUrl.TrimEnd('/'))/api/$Path")
        $request.Headers.Add('Accept', 'application/json')
        if ($Token) { $request.Headers.Add('Authorization', "Bearer $Token") }
        $request.Headers.Add('X-MDM-Timestamp', "$timestamp")
        $request.Headers.Add('X-MDM-Nonce', $nonce)
        $request.Headers.Add('X-MDM-Signature', (New-DeviceSignature -Context 'MDM1-REQ' -Message "$method`n/api/$Path`n$timestamp`n$nonce`n$bodyHash"))
        if ($bytes.Length -gt 0) {
            $request.Content = New-Object System.Net.Http.ByteArrayContent(, $bytes)
            if ($sealedKey -ne '') { $request.Headers.Add('X-MDM-Key', $sealedKey) }
            # Sealed or gzipped bytes are not JSON: labelled so, a WAF does not try to parse them (CRS 200002 REQBODY_ERROR).
            if ($sealedKey -ne '' -or $gzipped) {
                $request.Content.Headers.ContentType = [System.Net.Http.Headers.MediaTypeHeaderValue]::Parse('application/octet-stream')
            }
            else {
                $request.Content.Headers.ContentType = [System.Net.Http.Headers.MediaTypeHeaderValue]::Parse('application/json; charset=utf-8')
            }
            # Not Content-Encoding: a WAF in front of the server may restrict that header (CRS rule 920450), and nothing in between
            # inflates the body anyway. The server reads either header (agents before 1.53.0 send Content-Encoding).
            if ($gzipped) { $request.Headers.Add('X-MDM-Encoding', 'gzip') }
        }

        try {
            $response = $client.SendAsync($request).GetAwaiter().GetResult()
            $content = $response.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult()
        }
        finally {
            $request.Dispose()
        }

        $device = Get-ResponseHeader -Response $response -Name 'X-MDM-Device'
        $serverTime = Get-ResponseHeader -Response $response -Name 'X-MDM-Timestamp'
        $signed = Test-ServerSignature -Context 'MDM1-RESP' -Message "$device`n$nonce`n$serverTime`n$(Get-Sha256Hex -Bytes $content)" -Signature (Get-ResponseHeader -Response $response -Name 'X-MDM-Signature')
        if (-not $signed) {
            $unsigned = New-Object System.Exception("The response of $Path (HTTP $([int]$response.StatusCode)) is not signed with the pinned server key, it is ignored")
            # A gateway in front of the server that has nothing to forward to (the server restarts: a new version is
            # deployed and the agents update right after it) answers 502 / 503 / 504 without the signature. That is
            # the server not being reached, like a refused connection, not an alert of the device.
            if ([int]$response.StatusCode -in 502, 503, 504) { $unsigned.Data['MdmGateway'] = $true }
            throw $unsigned
        }
        if ($script:DeviceId -and "$device" -ne "$($script:DeviceId)" -and $response.IsSuccessStatusCode) {
            throw "The response of $Path is signed for device $device, not for this device ($($script:DeviceId))"
        }
        $script:ClockOffset = [long]$serverTime - [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()

        $text = [System.Text.Encoding]::UTF8.GetString($content)
        $data = if ($text.Trim()) { $text | ConvertFrom-Json } else { $null }
        if ($response.IsSuccessStatusCode) {
            return $data
        }

        $code = if ($data -and $data.error) { "$($data.error)" } elseif ($data -and $data.message) { "$($data.message)" } else { "$($response.ReasonPhrase)" }
        # The clock of the device is off: the signed server time corrected it, try once more.
        if ($code -eq 'clock_skew' -and $attempt -eq 1) {
            Write-AgentLog ('Clock differs from the server by {0} s, using the server time' -f $script:ClockOffset)
            continue
        }
        if ($code -eq 'key_not_registered') {
            $script:KeyRegistered = $false
        }
        $exception = New-Object System.Exception("$Path failed: HTTP $([int]$response.StatusCode) $code")
        $exception.Data['MdmError'] = $code
        $exception.Data['MdmStatus'] = [int]$response.StatusCode
        $exception.Data['MdmBody'] = $data
        throw $exception
    }
}

function Register-MDMDevice {
    param (
        [Parameter(Mandatory = $true)]
        [string]
        $EnrolmentCode
    )

    # The public key goes with the enrolment, the request is signed with it.
    $response = Invoke-MdmApi -Method Post -Path 'device/register' -Body @{ 'enrolment_code' = $EnrolmentCode; 'public_key' = Get-DevicePublicKey }
    if (-not $response.token) {
        throw "Enrolment failed: $response"
    }

    $config = Get-AgentConfig
    $config['device_id'] = [int]$response.device_id
    $config['key_registered'] = $true
    Save-AgentConfig -Config $config
    # The enrolment is the admin's approval of the first configuration (the enrolment code proves the admin is there).
    Sign-AgentConfig -Config (Read-AgentConfigFile)
    $script:DeviceId = $config['device_id']
    $script:KeyRegistered = $true

    return $response.token
}

function Register-DeviceKey {
    # Agents enrolled before 1.7.0 register their key once with the device token; afterwards the
    # server accepts only requests signed with it.
    param (
        [Parameter(Mandatory = $true)]
        [string]
        $Token
    )

    $config = Get-AgentConfig
    try {
        $response = Invoke-MdmApi -Method Post -Path 'device/key' -Token $Token -Body @{ public_key = Get-DevicePublicKey }
        $config['device_id'] = [int]$response.device_id
        Write-AgentLog "Device key registered (device $($response.device_id))"
    }
    catch {
        if ($_.Exception.Data['MdmError'] -ne 'key_already_registered') {
            throw
        }
        # Registered before (the configuration was lost). If it is another key, requests fail
        # with invalid_signature until an admin resets the device key in the portal.
        Write-AgentLog 'The server already has a key for this device'
    }
    $config['key_registered'] = $true
    Save-AgentConfig -Config $config
    $script:DeviceId = $config['device_id']
    $script:KeyRegistered = $true
}

function Protect-MachineSecret {
    # DPAPI bound to this computer (not to a user): for handing the token from the installing
    # administrator to the SYSTEM task. The file is readable by SYSTEM and administrators only.
    param (
        [Parameter(Mandatory = $true)]
        [string]
        $Text
    )

    try { Add-Type -AssemblyName System.Security -ErrorAction Stop } catch { }
    $bytes = [System.Security.Cryptography.ProtectedData]::Protect([System.Text.Encoding]::UTF8.GetBytes($Text), $null, [System.Security.Cryptography.DataProtectionScope]::LocalMachine)
    return [Convert]::ToBase64String($bytes)
}

function Unprotect-MachineSecret {
    param (
        [Parameter(Mandatory = $true)]
        [string]
        $Protected
    )

    try { Add-Type -AssemblyName System.Security -ErrorAction Stop } catch { }
    $bytes = [System.Security.Cryptography.ProtectedData]::Unprotect([Convert]::FromBase64String($Protected.Trim()), $null, [System.Security.Cryptography.DataProtectionScope]::LocalMachine)
    return [System.Text.Encoding]::UTF8.GetString($bytes)
}

function Read-UserToken {
    # Token.xml: a SecureString (DPAPI) readable only by the account that wrote it.
    param (
        [Parameter(Mandatory = $true)]
        [string]
        $Path
    )

    $auth = Import-Clixml -Path $Path
    return [System.Runtime.InteropServices.Marshal]::PtrToStringAuto([System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($auth.token))
}

function Save-UserToken {
    param (
        [Parameter(Mandatory = $true)]
        [string]
        $Path,
        [Parameter(Mandatory = $true)]
        [string]
        $Token
    )

    @{ token = ($Token | ConvertTo-SecureString -AsPlainText -Force) } | Export-Clixml -Path $Path
    Protect-AgentPath -Path $Path
}

function Get-EnrolmentCode {
    # From -EnrolmentCode, or saved by -Install for the SYSTEM task (Windows); asked for only when
    # someone runs the agent interactively.
    $code = $EnrolmentCode
    if (-not $code) { $code = (Get-AgentConfig)['enrolment_code'] }
    if (-not $code -and [Environment]::UserInteractive -and $Host.Name -eq 'ConsoleHost') {
        $code = Read-Host -Prompt 'Enrolment code'
    }
    if (-not $code) {
        throw 'The device is not enrolled: run the install command from Add device again (with a new enrolment code).'
    }
    return "$code"
}

function Get-AgentToken {
    if ($OnLinux) {
        # SecureString export is Windows only (DPAPI); keep the token in a root-only file.
        $tokenPath = "$AgentDir/token"
        if (-not (Test-Path -Path $tokenPath)) {
            Write-AgentFile -Path $tokenPath -Text (Register-MDMDevice -EnrolmentCode (Get-EnrolmentCode)) -Protect -NoNewline
        }
        return (Get-Content -Path $tokenPath -Raw).Trim()
    }

    # Windows: the token is enrolled and kept by the account the agent runs as (SYSTEM), in
    # Token.xml encrypted for that account.
    $userPath = Join-Path $AgentDir 'Token.xml'
    $machinePath = Join-Path $AgentDir 'token.dat'
    if (Test-Path -Path $userPath) {
        try {
            return Read-UserToken -Path $userPath
        }
        catch {
            throw "Token.xml cannot be decrypted by $([System.Security.Principal.WindowsIdentity]::GetCurrent().Name): it belongs to another account (agents before 1.7.0 enrolled as the installing administrator). Run the install command again as Administrator, it hands the token over."
        }
    }

    if (Test-Path -Path $machinePath) {
        # Handed over by -Install: from now on only this account can read it.
        $token = Unprotect-MachineSecret -Protected (Get-Content -Path $machinePath -Raw)
        Save-UserToken -Path $userPath -Token $token
        Remove-Item -Path $machinePath -Force
        Write-AgentLog 'Device token taken over from the installation'
        return $token
    }

    $token = Register-MDMDevice -EnrolmentCode (Get-EnrolmentCode)
    Save-UserToken -Path $userPath -Token $token
    $config = Get-AgentConfig
    if ($config.ContainsKey('enrolment_code')) {
        $config.Remove('enrolment_code')
        Save-AgentConfig -Config $config
        # Removing the code keeps the signature of the enrolment (signed by Register-MDMDevice); an unsigned config stays so.
        if ($script:ConfigState -eq 'signed') { Sign-AgentConfig -Config (Read-AgentConfigFile) }
    }
    Write-AgentLog "Device enrolled (device $($script:DeviceId))"
    return $token
}

# The options in config.json: key => @{ Variable; Default; Min } (seconds).
$AgentIntervals = [ordered]@{
    report_interval    = @{ Variable = 'ReportInterval'; Default = 300; Min = 60 }
    heartbeat_interval = @{ Variable = 'HeartbeatInterval'; Default = 30; Min = 10 }
    inventory_interval = @{ Variable = 'InventoryInterval'; Default = 21600; Min = 600 }
    health_interval    = @{ Variable = 'HealthInterval'; Default = 3600; Min = 300 }
}

function Initialize-AgentSettings {
    # The options from config.json, unless given on the command line (older installations):
    # intervals (at least their minimum) and realtime.
    $config = Get-AgentConfig
    foreach ($key in $AgentIntervals.Keys) {
        $option = $AgentIntervals[$key]
        if ($LegacyOptions.ContainsKey($option.Variable) -or $null -eq $config[$key]) { continue }
        $value = 0
        if ([int]::TryParse("$($config[$key])", [ref]$value) -and $value -ge $option.Min) {
            Set-Variable -Scope Script -Name $option.Variable -Value $value
        } else {
            Write-AgentLog "$key '$($config[$key])' in config.json is not a number of seconds from $($option.Min), using $($option.Default)" -IsError
        }
    }
    if (-not $NoRealtime -and $config['realtime'] -eq $false) {
        $script:NoRealtime = $true
    }
}

function Save-AgentSettings {
    # -Install: the options given on the command line (of agents before 1.16.0 too) go to
    # config.json, the task / service only gets -ServerUrl.
    param ([Parameter(Mandatory = $true)] [hashtable] $Config)

    $changed = $false
    foreach ($key in $AgentIntervals.Keys) {
        $option = $AgentIntervals[$key]
        if ($LegacyOptions.ContainsKey($option.Variable)) {
            $value = (Get-Variable -Name $option.Variable -ValueOnly)
            if ($value -eq $option.Default) { $Config.Remove($key) } else { $Config[$key] = [Math]::Max($option.Min, $value) }
            $changed = $true
        }
    }
    if ($NoRealtime) {
        $Config['realtime'] = $false
        $changed = $true
    }
    if ($ReverbHost -or $ReverbPort -or $ReverbScheme -or $ReverbKey) {
        Write-Host 'The -Reverb* options are not used anymore: the WebSocket is /app at the address of -ServerUrl.' -ForegroundColor Yellow
    }
    if ($changed) {
        Save-AgentConfig -Config $Config
    }
}

function Get-AgentArguments {
    # The command line of the task / service: only the portal, the options are in config.json.
    return '-ServerUrl "{0}"' -f $ServerUrl
}

function Remove-TemporaryInstaller {
    # The install command downloads the agent to the temp directory; the installed copy lives elsewhere.
    if ($PSCommandPath.StartsWith([System.IO.Path]::GetTempPath())) {
        Remove-Item -Path $PSCommandPath -Force -ErrorAction SilentlyContinue
    }
}

function Test-AgentAdmin {
    if ($OnLinux) {
        return (id -u) -eq '0'
    }

    $principal = New-Object System.Security.Principal.WindowsPrincipal([System.Security.Principal.WindowsIdentity]::GetCurrent())
    return $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-AgentPwshPath {
    # pwsh of a snap runs from /snap/<name>/<revision>/, which a refresh of the snap removes:
    # the service starts it through /snap/<name>/current/ instead.
    return (Get-Process -Id $PID).Path -replace '^(/snap/[^/]+)/x?\d+/', '$1/current/'
}

function Get-AgentTaskName {
    # The scheduled task the agent runs as: HeimGuard-Agent, or Laravel-MDM-Agent of an installation not moved yet.
    if (-not (Get-ScheduledTask -TaskName $AgentName -ErrorAction SilentlyContinue) -and (Get-ScheduledTask -TaskName $LegacyAgentName -ErrorAction SilentlyContinue)) {
        return $LegacyAgentName
    }
    return $AgentName
}

function Get-AgentServiceName {
    # The systemd service of the agent: heimguard-agent, or laravel-mdm-agent of an installation not moved yet.
    if (-not (Test-Path -Path "/etc/systemd/system/$AgentService.service") -and (Test-Path -Path "/etc/systemd/system/$LegacyAgentService.service")) {
        return $LegacyAgentService
    }
    return $AgentService
}

function Repair-AgentService {
    # Units written by agents before 1.30.1 start pwsh of one snap revision and fail (203/EXEC) after its refresh. Units before 1.41.1 had no HOME:
    # a system service of root has none from systemd, and the snap pwsh 7.7.0 aborted (SIGABRT) at its start without it.
    [string]$unit = "/etc/systemd/system/$(Get-AgentServiceName).service"
    if (-not (Test-Path -Path $unit)) { return }
    [string]$content = Get-Content -Path $unit -Raw
    [string]$repaired = $content -replace '(?m)^(ExecStart=/snap/[^/]+)/x?\d+/', '$1/current/'
    if ($repaired -notmatch '(?m)^Environment=HOME=') {
        $repaired = $repaired -replace '(?m)^(WorkingDirectory=.*)$', "`$1`nEnvironment=HOME=/root"
    }
    if ($repaired -eq $content) { return }
    Set-Content -Path $unit -Value $repaired -NoNewline
    systemctl daemon-reload
    Write-AgentLog 'The service unit was repaired (pwsh of the snap through /current/, HOME=/root); it takes effect at the next start of the service'
}

function Register-AgentService {
    # Linux: systemd service running as root, restarted when it exits, low CPU and I/O priority.
    $pwsh = Get-AgentPwshPath
    [string]$unit = @"
[Unit]
Description=HeimGuard agent
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=$pwsh -NoLogo -NoProfile -NonInteractive -File "$AgentDir/app.ps1" $(Get-AgentArguments)
WorkingDirectory=$AgentDir
Environment=HOME=/root
Restart=always
RestartSec=10
TimeoutStopSec=15
Nice=10
IOSchedulingClass=idle

[Install]
WantedBy=multi-user.target
"@
    # A running agent (update of the installation) keeps the old version until it is restarted; one that is not
    # running is only started: `enable --now` does it, and a restart of it would wait for the agent it has just
    # started to stop (up to TimeoutStopSec, 90 s by default) before it starts it again.
    # The service of agents before 1.32.0 is replaced by the new one (the installer moved its directory before).
    $legacy = "/etc/systemd/system/$LegacyAgentService.service"
    if (Test-Path -Path $legacy) {
        systemctl disable --now "$LegacyAgentService.service" 2>&1 | Out-Null
        Remove-Item -Path $legacy -Force
    }
    $running = (systemctl is-active "$AgentService.service" 2>$null) -eq 'active'
    Set-Content -Path "/etc/systemd/system/$AgentService.service" -Value $unit
    systemctl daemon-reload
    Write-Host "Starting the service $AgentService..." -ForegroundColor Yellow
    systemctl enable "$AgentService.service"
    if ($running) { systemctl restart "$AgentService.service" } else { systemctl start "$AgentService.service" }
    if ($LASTEXITCODE -ne 0) {
        Write-Host "The service did not start: systemctl status $AgentService, journalctl -u $AgentService" -ForegroundColor Red
    }
}

function Register-AgentTask {
    # Starts the agent at boot; the repetition acts as a watchdog, a running instance is not started twice.
    $Trigger1 = New-ScheduledTaskTrigger -AtStartup
    $Trigger2 = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 15)
    $Settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1)
    $arguments = '-WindowStyle Hidden -ExecutionPolicy Bypass -NoLogo -File "{0}\app.ps1" {1}' -f $AgentDir, (Get-AgentArguments)
    $Action = New-ScheduledTaskAction -Execute "PowerShell.exe" -Argument $arguments -WorkingDirectory $AgentDir

    # A running agent (update) would keep the old version; the task never starts a second instance.
    Stop-ScheduledTask -TaskName $AgentName -ErrorAction SilentlyContinue
    # The task of agents before 1.32.0 is replaced by the new one (the installer moved its directory before).
    if (Get-ScheduledTask -TaskName $LegacyAgentName -ErrorAction SilentlyContinue) {
        Stop-ScheduledTask -TaskName $LegacyAgentName -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $LegacyAgentName -Confirm:$false -ErrorAction SilentlyContinue
    }
    Register-ScheduledTask -TaskName $AgentName -Trigger @($Trigger1, $Trigger2) -Settings $Settings -User "NT AUTHORITY\SYSTEM" -Action $Action -RunLevel Highest -Force | Out-Null
    Start-ScheduledTask -TaskName $AgentName
}

function Restart-AgentTask {
    # Starts the agent again once this instance has exited (the caller exits right after). With
    # -Watch (agent update) it also rolls the update back: when the new agent has not reported to
    # the server within 5 minutes (agent-update.json is still there), app.ps1.previous is restored.
    # On Windows the task ignores a start while it runs and a process started from it counts as part
    # of it, so a separate one-off task does this; otherwise only the 15 minute watchdog would start
    # the new agent. On Linux systemd restarts the agent, the watcher runs in its own unit.
    param ([switch]$Watch)

    $dir = $AgentDir.Replace("'", "''")
    $task = if ($OnLinux) { '' } else { Get-AgentTaskName }
    $service = if ($OnLinux) { Get-AgentServiceName } else { '' }
    $script = @"
`$ErrorActionPreference = 'SilentlyContinue'
`$dir = '$dir'
`$onLinux = `$$([bool]$OnLinux)
function Write-Log(`$message) { '{0:yyyy-MM-dd HH:mm:ss} {1}' -f (Get-Date), `$message | Add-Content -Path "`$dir/agent.log" -Encoding UTF8 }
function Start-AgentNow {
    if (`$onLinux) { systemctl start '$service.service'; return }
    for (`$i = 0; `$i -lt 60; `$i++) {
        if ((Get-ScheduledTask -TaskName '$task').State -eq 'Running') { return }
        Start-ScheduledTask -TaskName '$task'
        Start-Sleep -Seconds 2
    }
    Write-Log 'Restart: the agent task did not start'
}
Wait-Process -Id $PID -Timeout 120
Start-AgentNow
if (`$$([bool]$Watch) -and (Test-Path -Path "`$dir/app.ps1.previous")) {
    `$deadline = (Get-Date).AddMinutes(5)
    while ((Get-Date) -lt `$deadline -and (Test-Path -Path "`$dir/agent-update.json")) { Start-Sleep -Seconds 5 }
    if (Test-Path -Path "`$dir/agent-update.json") {
        Write-Log 'Agent update: the new version did not report to the server within 5 minutes, rolling back'
        if (`$onLinux) { systemctl stop '$service.service' } else { Stop-ScheduledTask -TaskName '$task'; Start-Sleep -Seconds 3 }
        Copy-Item -Path "`$dir/app.ps1.previous" -Destination "`$dir/app.ps1" -Force
        `$pending = Get-Content -Path "`$dir/pending-command.json" -Raw -Encoding UTF8 | ConvertFrom-Json
        if (`$pending) {
            `$pending | Add-Member -NotePropertyName rolled_back -NotePropertyValue (Get-Content -Path "`$dir/agent-update.json" -Raw -Encoding UTF8 | ConvertFrom-Json).to -Force
            `$pending | ConvertTo-Json -Compress | Set-Content -Path "`$dir/pending-command.json" -Encoding UTF8
        }
        Remove-Item -Path "`$dir/agent-update.json" -Force
        Start-AgentNow
    }
}
if (-not `$onLinux) { Unregister-ScheduledTask -TaskName '$AgentName-Restart' -Confirm:`$false }
"@
    $encoded = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($script))
    if ($OnLinux) {
        if (-not $Watch) { return }
        $pwsh = (Get-Process -Id $PID).Path
        # Not in the agent's cgroup: systemd would stop it together with the agent.
        systemd-run --unit="$AgentService-restart-$PID" --collect --quiet $pwsh -NoProfile -NonInteractive -EncodedCommand $encoded 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) { Write-AgentLog 'Agent update: systemd-run failed, no rollback watcher' -IsError }
        return
    }
    try {
        $action = New-ScheduledTaskAction -Execute 'PowerShell.exe' -Argument "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -EncodedCommand $encoded"
        $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 15) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
        Register-ScheduledTask -TaskName "$AgentName-Restart" -Action $action -Settings $settings -User 'NT AUTHORITY\SYSTEM' -RunLevel Highest -Force -ErrorAction Stop | Out-Null
        Start-ScheduledTask -TaskName "$AgentName-Restart" -ErrorAction Stop
    }
    catch {
        Write-AgentLog "Restart task not available ($($_.Exception.Message)), restarting directly"
        Start-Process -FilePath powershell.exe -WindowStyle Hidden -ArgumentList "-NoProfile -ExecutionPolicy Bypass -EncodedCommand $encoded"
    }
}

function Start-AgentMigration {
    # Agents before 1.32.0 were installed as Laravel-MDM (task Laravel-MDM-Agent / service laravel-mdm-agent,
    # %ProgramData%\Laravel-MDM / /opt/laravel-mdm): an updated agent moves to the HeimGuard names once it has
    # reached the server. A separate process (one-off task / transient unit) waits for this agent to end, copies
    # the directory (only the default one moves), registers the new task / service from the old one and starts
    # it. When the new agent does not start within 3 minutes, everything is put back and the old one runs again
    # (tried again a day later). The old task / service and directory are removed by the new agent
    # (Complete-AgentMigration). Returns $true when the move started: the caller ends this agent.
    $legacyRegistered = if ($OnLinux) { Test-Path -Path "/etc/systemd/system/$LegacyAgentService.service" } else { [bool](Get-ScheduledTask -TaskName $LegacyAgentName -ErrorAction SilentlyContinue) }
    $newRegistered = if ($OnLinux) { Test-Path -Path "/etc/systemd/system/$AgentService.service" } else { [bool](Get-ScheduledTask -TaskName $AgentName -ErrorAction SilentlyContinue) }
    if (-not $legacyRegistered -or $newRegistered) { return $false }
    # Not while an agent update can still be rolled back, or a command runs.
    if ((Test-Path -Path "$AgentDir/agent-update.json") -or (Test-Path -Path "$AgentDir/pending-command.json") -or $script:UpdateJob) { return $false }
    $failed = Join-Path $AgentDir 'migration-failed.txt'
    if ((Test-Path -Path $failed) -and (Get-Item -Path $failed).LastWriteTime -gt (Get-Date).AddDays(-1)) { return $false }

    $old = $AgentDir.TrimEnd('/', '\')
    $new = if ($old -eq $LegacyAgentDir.TrimEnd('/', '\')) { $DefaultAgentDir } else { $old }
    if ($new -ne $old -and (Test-Path -Path $new) -and @(Get-ChildItem -Path $new -Force -ErrorAction SilentlyContinue).Count) {
        Write-AgentLog "Moving to the HeimGuard names skipped: $new is not empty" -IsError
        Set-Content -Path $failed -Value "$new is not empty"
        return $false
    }
    $q = { param ($Value) "'" + ("$Value" -replace "'", "''") + "'" }
    $since = '{0:yyyy-MM-dd HH:mm:ss}' -f (Get-Date)
    $common = @"
`$ErrorActionPreference = 'Stop'
`$old = $(& $q $old)
`$new = $(& $q $new)
`$since = $(& $q $since)
`$copied = `$false
function Write-Log(`$message) { foreach (`$dir in @(`$old, `$new) | Select-Object -Unique) { if (Test-Path -Path `$dir) { '{0:yyyy-MM-dd HH:mm:ss} {1}' -f (Get-Date), `$message | Add-Content -Path (Join-Path `$dir 'agent.log') -Encoding UTF8 -ErrorAction SilentlyContinue } } }
function Wait-Started {
    `$deadline = (Get-Date).AddMinutes(3)
    while ((Get-Date) -lt `$deadline) {
        Start-Sleep -Seconds 5
        `$log = Join-Path `$new 'agent.log'
        if ((Test-Path -Path `$log) -and @(Get-Content -Path `$log -Tail 200 | Where-Object { `$_.Length -ge 19 -and `$_.Substring(0, 19) -ge `$since -and `$_ -match 'Agent \S+ started' }).Count) { return }
    }
    throw "the agent did not start from `$new within 3 minutes"
}
"@
    if ($OnLinux) {
        $script = $common + @"
`$oldUnit = '/etc/systemd/system/$LegacyAgentService.service'
`$newUnit = '/etc/systemd/system/$AgentService.service'
try {
    systemctl disable --now '$LegacyAgentService.service' 2>&1 | Out-Null
    if (`$new -ne `$old) {
        New-Item -ItemType Directory -Path `$new -Force | Out-Null
        `$copied = `$true
        cp -a "`$old/." "`$new/"
        if (`$LASTEXITCODE) { throw "cp -a `$old `$new exit `$LASTEXITCODE" }
        chmod 700 `$new
    }
    `$unit = (Get-Content -Path `$oldUnit -Raw).Replace("`$old/", "`$new/").Replace("WorkingDirectory=`$old", "WorkingDirectory=`$new") -replace '(?m)^Description=.*`$', 'Description=HeimGuard agent'
    Set-Content -Path `$newUnit -Value `$unit
    systemctl daemon-reload
    systemctl enable --now '$AgentService.service' 2>&1 | Out-Null
    Wait-Started
    Write-Log 'Moved to the HeimGuard names: service $AgentService, directory $new'
}
catch {
    Write-Log "Moving to the HeimGuard names failed, the agent runs as before: `$(`$_.Exception.Message)"
    systemctl disable --now '$AgentService.service' 2>&1 | Out-Null
    Remove-Item -Path `$newUnit -Force -ErrorAction SilentlyContinue
    systemctl daemon-reload
    if (`$copied) { Remove-Item -Path `$new -Recurse -Force -ErrorAction SilentlyContinue }
    Set-Content -Path (Join-Path `$old 'migration-failed.txt') -Value `$_.Exception.Message
    systemctl enable --now '$LegacyAgentService.service' 2>&1 | Out-Null
}
"@
        $encoded = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($script))
        # Not in the agent's cgroup: stopping the old service must not stop this.
        systemd-run --unit="$AgentService-migrate" --collect --quiet (Get-Process -Id $PID).Path -NoProfile -NonInteractive -EncodedCommand $encoded 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) {
            Write-AgentLog 'Moving to the HeimGuard names: systemd-run failed' -IsError
            Set-Content -Path $failed -Value 'systemd-run failed'
            return $false
        }
        Write-AgentLog "Moving to the HeimGuard names (service $AgentService, directory $new)"
        return $true
    }

    $script = $common + @"
try {
    Disable-ScheduledTask -TaskName '$LegacyAgentName' | Out-Null
    Wait-Process -Id $PID -Timeout 120 -ErrorAction SilentlyContinue
    Stop-ScheduledTask -TaskName '$LegacyAgentName' -ErrorAction SilentlyContinue
    if (`$new -ne `$old) {
        New-Item -ItemType Directory -Path `$new -Force | Out-Null
        `$copied = `$true
        & icacls `$new /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
        Copy-Item -Path (Join-Path `$old '*') -Destination `$new -Recurse -Force
    }
    `$task = Get-ScheduledTask -TaskName '$LegacyAgentName'
    `$action = `$task.Actions[0]
    `$arguments = "`$(`$action.Arguments)".Replace("`$old\", "`$new\")
    `$newAction = New-ScheduledTaskAction -Execute `$action.Execute -Argument `$arguments -WorkingDirectory `$new
    Register-ScheduledTask -TaskName '$AgentName' -Action `$newAction -Trigger `$task.Triggers -Settings `$task.Settings -Principal `$task.Principal -Force | Out-Null
    Start-ScheduledTask -TaskName '$AgentName'
    Wait-Started
    Write-Log 'Moved to the HeimGuard names: task $AgentName, directory $new'
}
catch {
    Write-Log "Moving to the HeimGuard names failed, the agent runs as before: `$(`$_.Exception.Message)"
    Stop-ScheduledTask -TaskName '$AgentName' -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName '$AgentName' -Confirm:`$false -ErrorAction SilentlyContinue
    if (`$copied) { Start-Sleep -Seconds 3; Remove-Item -Path `$new -Recurse -Force -ErrorAction SilentlyContinue }
    Set-Content -Path (Join-Path `$old 'migration-failed.txt') -Value `$_.Exception.Message
    Enable-ScheduledTask -TaskName '$LegacyAgentName' -ErrorAction SilentlyContinue | Out-Null
    Start-ScheduledTask -TaskName '$LegacyAgentName' -ErrorAction SilentlyContinue
}
Unregister-ScheduledTask -TaskName '$AgentName-Migrate' -Confirm:`$false -ErrorAction SilentlyContinue
"@
    $encoded = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($script))
    try {
        $action = New-ScheduledTaskAction -Execute 'PowerShell.exe' -Argument "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -EncodedCommand $encoded"
        $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 15) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
        Register-ScheduledTask -TaskName "$AgentName-Migrate" -Action $action -Settings $settings -User 'NT AUTHORITY\SYSTEM' -RunLevel Highest -Force -ErrorAction Stop | Out-Null
        Start-ScheduledTask -TaskName "$AgentName-Migrate" -ErrorAction Stop
    }
    catch {
        Write-AgentLog "Moving to the HeimGuard names: the task could not be started ($($_.Exception.Message))" -IsError
        Set-Content -Path $failed -Value $_.Exception.Message
        return $false
    }
    Write-AgentLog "Moving to the HeimGuard names (task $AgentName, directory $new)"
    return $true
}

function Complete-AgentMigration {
    # After Start-AgentMigration: the new agent removes the old task / service and, when the directory moved, the
    # old one, once the move has ended (its task / unit is gone) and this agent has reached the server. Returns
    # $true when nothing is left to do (also for an installation that never had the old names), $false to ask again.
    if ($OnLinux) {
        $legacy = "/etc/systemd/system/$LegacyAgentService.service"
        if (-not (Test-Path -Path $legacy) -or -not (Test-Path -Path "/etc/systemd/system/$AgentService.service")) { return $true }
        if ((systemctl is-enabled "$LegacyAgentService.service" 2>$null) -eq 'enabled') { return $true }
        if ((systemctl is-active "$AgentService-migrate.service" 2>$null) -eq 'active') { return $false }
        Remove-Item -Path $legacy -Force
        systemctl daemon-reload
    } else {
        $legacy = Get-ScheduledTask -TaskName $LegacyAgentName -ErrorAction SilentlyContinue
        if (-not $legacy -or -not (Get-ScheduledTask -TaskName $AgentName -ErrorAction SilentlyContinue)) { return $true }
        if ("$($legacy.State)" -ne 'Disabled') { return $true }
        if (Get-ScheduledTask -TaskName "$AgentName-Migrate" -ErrorAction SilentlyContinue) { return $false }
        Unregister-ScheduledTask -TaskName $LegacyAgentName -Confirm:$false
    }
    if ($AgentDir.TrimEnd('/', '\') -ne $LegacyAgentDir.TrimEnd('/', '\') -and (Test-Path -Path (Join-Path $LegacyAgentDir 'app.ps1'))) {
        Remove-Item -Path $LegacyAgentDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    Write-AgentLog "Moved to the HeimGuard names, the old $(if ($OnLinux) { 'service' } else { 'task' }) and directory are removed"
    return $true
}

function Start-AgentJob {
    # Start-Job with the given agent functions defined in the job. Windows PowerShell passes an
    # -InitializationScript on the command line of the job process (32767 characters at most), so
    # the definitions go with the arguments instead, through the pipe to the job.
    param (
        [Parameter(Mandatory = $true)]
        [string]
        $Name,
        [Parameter(Mandatory = $true)]
        [string[]]
        $Functions,
        [Parameter(Mandatory = $true)]
        [scriptblock]
        $ScriptBlock,
        [object[]]
        $ArgumentList = @()
    )

    $definitions = ($Functions | ForEach-Object { "function $_ {$((Get-Item -Path "function:$_").ScriptBlock)}" }) -join "`n"
    return Start-Job -Name $Name -ArgumentList (@($definitions, "$ScriptBlock") + $ArgumentList) -ScriptBlock {
        param ($Definitions, $Body)
        . ([scriptblock]::Create($Definitions))
        & ([scriptblock]::Create($Body)) @args
    }
}

function Test-JobOverdue {
    # A background collection that runs much longer than it should is hung (a tool that waits for ever, a
    # COM call that does not return): until it ends nothing new is collected. Reported once per job as an
    # error of the agent (an alert of the device); a restart of the agent ends the job.
    param (
        $Job,
        [Parameter(Mandatory = $true)]
        [string]
        $Label,
        [Parameter(Mandatory = $true)]
        [int]
        $Minutes
    )

    if (-not $Job -or $Job.State -ne 'Running' -or $Job.PSBeginTime -isnot [datetime]) { return }
    if (((Get-Date) - $Job.PSBeginTime).TotalMinutes -lt $Minutes) { return }
    if (-not $script:OverdueJobs) { $script:OverdueJobs = @{} }
    if ($script:OverdueJobs.ContainsKey($Job.Id)) { return }
    $script:OverdueJobs[$Job.Id] = $true
    Write-AgentLog "$Label has been running for more than $Minutes minutes, it may be stuck (restarting the agent ends it)" -IsError
}

function Start-InventoryCollection {
    # Windows Update search and winget are expensive, run them rarely in a separate idle-priority process.
    return Start-AgentJob -Name 'inventory' -Functions 'Get-ChromeInstall', 'Get-ChromeUpdate', 'Get-WingetSoftware', 'Get-WingetUpdates', 'Invoke-WingetInUserSession', 'Get-WindowsUpdate', 'Save-AptUpdateState', 'Get-AptUpdates', 'Get-UserCommand', 'Get-FlatpakUpdates', 'Get-SnapUpdates', 'Get-PythonUpdates', 'Test-PackageOwned', 'ConvertTo-ComparableVersion', 'Test-VersionNewer', 'Get-PythonCommand', 'Get-NodeInstall', 'Get-NodeUpdate', 'Get-NpmUpdates', 'Get-PythonInstall', 'Get-PythonRuntimeUpdate', 'Get-PythonGlobalUpdates', 'Test-PythonExternallyManaged', 'Get-PowerShellReleaseUpdate', 'Get-BadPowerShellVersions', 'Get-PowerShellManager', 'ConvertFrom-WingetTable', 'Get-WingetPath', 'Get-PowerShellHosts', 'Invoke-PowerShellModules', 'Get-DockerImageUpdates', 'Get-DockerContainerRefs', 'Get-DockerRegistryDigest', 'ConvertFrom-DockerReference' -ArgumentList $OnLinux, "$AgentDir/apt-update.json" -ScriptBlock {
        param ($OnLinux, $AptStatePath)
        try { [System.Diagnostics.Process]::GetCurrentProcess().PriorityClass = [System.Diagnostics.ProcessPriorityClass]::Idle } catch { }
        $data = @{}
        try { $data['module_updates'] = @(Invoke-PowerShellModules -OnLinux $OnLinux | Where-Object { $_.Version }) } catch { }
        $packages = @()
        if ($OnLinux) {
            try { $data['os_updates'] = @(Get-AptUpdates -StatePath $AptStatePath) } catch { $data['os_updates_error'] = $_.Exception.Message }
            try { $packages += @(Get-FlatpakUpdates) } catch { }
            try { $packages += @(Get-SnapUpdates) } catch { }
        } else {
            try { $data['os_updates'] = @(Get-WindowsUpdate) } catch { $data['os_updates_error'] = $_.Exception.Message }
            try { $packages += @(Get-WingetUpdates | Select-Object -Property Id, Version, Avaliable, Source, Scope) } catch { }
            try { $packages += @(Get-ChromeUpdate -Known $packages) } catch { }
        }
        try { $packages += @(Get-PythonUpdates) } catch { }
        # Node.js and Python installed directly, and the global modules of both (agents 1.43.0+).
        try { $packages += @(Get-NodeUpdate -Known $packages) } catch { }
        try { $packages += @(Get-NpmUpdates) } catch { }
        try { $packages += @(Get-PythonRuntimeUpdate -Known $packages) } catch { }
        try { $packages += @(Get-PythonGlobalUpdates) } catch { }
        try { $packages += @(Get-PowerShellReleaseUpdate -OnLinux $OnLinux -Known (@($data['os_updates']) + $packages) -BadVersionsPath (Join-Path (Split-Path -Parent $AptStatePath) 'powershell-bad.json')) } catch { }
        $data['packages_updates'] = $packages
        # Newer images of the containers (agents 1.46.0+), merged into the containers of the report.
        try { $data['docker_images'] = @(Get-DockerImageUpdates) } catch { }
        return $data
    }
}

function Start-HealthCollection {
    param (
        $Previous
    )

    # smartctl / storage reliability counters talk to every disk, run them rarely and at idle priority.
    return Start-AgentJob -Name 'health' -Functions 'Get-DiskHealth', 'Get-LinuxDiskHealth' -ArgumentList $OnLinux, $Previous -ScriptBlock {
        param ($OnLinux, $Previous)
        try { [System.Diagnostics.Process]::GetCurrentProcess().PriorityClass = [System.Diagnostics.ProcessPriorityClass]::Idle } catch { }
        try {
            return Get-DiskHealth -Previous $Previous
        }
        catch {
            return @{ error = $_.Exception.Message }
        }
    }
}

function Get-SoftwareItems {
    # The items of one source of the software (dpkg, rpm, flatpak, registry, registry (user), appx, docker), all of them or the ones
    # of Names (agents 1.49.0+). The source is a parameter: the watch probe asks for the packages of the open findings, with the
    # readers of the hourly collection, so an item is the same as there and the server sees no change.
    param (
        [Parameter(Mandatory = $true)]
        [string]$Source,
        [string[]]$Names = @(),
        [string]$CachePath = ''
    )

    [string[]]$wanted = @($Names | Where-Object { $_ })
    switch ($Source) {
        'dpkg' { Get-DpkgSoftware -Names $wanted -CachePath $CachePath }
        'rpm' {
            if (-not (Get-Command -Name rpm -CommandType Application -ErrorAction SilentlyContinue)) { return }
            [string[]]$safe = @($wanted | Where-Object { $_ -match '^[A-Za-z0-9][A-Za-z0-9+._-]*$' })
            if ($safe.Count -eq 0) { return }
            rpm -q --queryformat '%{NAME}\t%{VERSION}-%{RELEASE}\t%{VENDOR}\n' @($safe | ForEach-Object { $_ }) 2>$null | ForEach-Object {
                $parts = $_ -split "`t"
                if ($parts.Count -ge 3) { [PSCustomObject]@{ Name = $parts[0]; Version = $parts[1]; Publisher = ConvertTo-SecurityText $parts[2] 200; Source = 'rpm' } }
            }
        }
        'flatpak' {
            if (-not (Get-Command -Name flatpak -CommandType Application -ErrorAction SilentlyContinue)) { return }
            flatpak list --app --system --columns=application,version,origin 2>$null | ForEach-Object {
                $parts = $_ -split "`t"
                if ($parts[0] -and $wanted -contains $parts[0]) { [PSCustomObject]@{ Name = $parts[0]; Version = if ($parts.Count -ge 2) { $parts[1] } else { $null }; Publisher = $null; Source = 'flatpak' } }
            }
        }
        { $_ -in 'registry', 'registry (user)' } {
            $found = @(Get-RegistrySoftware)
            try { $found += @(Get-OfflineUserSoftware) } catch { }
            $found | Where-Object { $_.Source -eq $Source -and $wanted -contains $_.Name }
        }
        'appx' { Get-AppxSoftware | Where-Object { $wanted -contains $_.Name } }
        'docker' { Get-DockerSoftware | Where-Object { $wanted -contains $_.Name } }
    }
}

function Get-WatchProbe {
    # The light re-check (agents 1.49.0+, in a background job): the software the server named in the policy (`watch`), read again
    # by the readers of the hourly collection, and the system. Nothing is compared or sent here (the agent does that): the job
    # returns what is there now and what was asked, so what is missing is a package that is gone.
    param (
        [bool]$OnLinux,
        # The `watch` of the policy as JSON: [source, name] (portable: [source, name, path]) and ["os", "os"].
        [string]$WatchJson,
        [string]$CachePath = '',
        [int]$AgentPid = 0
    )

    $watch = @($WatchJson | ConvertFrom-Json)
    $items = New-Object System.Collections.Generic.List[object]
    $asked = New-Object System.Collections.Generic.List[object]
    $missingFiles = New-Object System.Collections.Generic.List[object]
    $os = $null
    $bySource = @{}
    foreach ($pair in $watch) {
        $entry = @($pair)
        if ($entry.Count -lt 2) { continue }
        $kind = "$($entry[0])"
        if ($kind -eq 'os') { try { $os = Get-SecurityOs -OnLinux $OnLinux | Select-Object -First 1 } catch { }; continue }
        if ($kind -eq 'portable') {
            # Only a file that is gone is known without reading it again (a version needs the scan of the hourly collection).
            if ($entry.Count -ge 3 -and "$($entry[2])" -and -not (Test-Path -LiteralPath "$($entry[2])")) { $missingFiles.Add(@{ Source = 'portable'; Name = "$($entry[1])" }) }
            continue
        }
        if (-not $bySource.ContainsKey($kind)) { $bySource[$kind] = New-Object System.Collections.Generic.List[string] }
        $bySource[$kind].Add("$($entry[1])")
    }
    foreach ($kind in @($bySource.Keys)) {
        # Snap asks the store (snap refresh --list): not a cheap check, left to the hourly collection.
        if ($kind -eq 'snap') { continue }
        $readOk = $true
        $found = @()
        try { $found = @(Get-SoftwareItems -Source $kind -Names $bySource[$kind].ToArray() -CachePath $CachePath) } catch { $readOk = $false }
        # A source that could not be read says nothing: its packages are not reported as gone.
        if (-not $readOk) { continue }
        foreach ($item in $found) { if ($item) { $items.Add($item) } }
        foreach ($name in $bySource[$kind]) { $asked.Add(@{ Source = $kind; Name = $name }) }
    }
    # What the hourly collection adds to a package (a remote tool that runs, a package with no source of updates): the same, or the hash differs.
    try {
        $remoteTool = '\b(anydesk|teamviewer|rustdesk|ultraviewer|supremo|splashtop|ammyy|radmin|dwservice|dwagent|screenconnect|connectwise control|logmein|remotepc|aeroadmin|getscreen|zoho assist|atera)\b'
        if (@($items | Where-Object { $_.Name -match $remoteTool -or $_.NoUpdateSource }).Count -gt 0) {
            $processes = @(Get-SecurityProcesses -OnLinux $OnLinux -AgentPid $AgentPid | Select-Object -First 1000)
            $listening = @(Get-SecurityListening -OnLinux $OnLinux | Select-Object -First 1000)
            Add-SecuritySoftwareContext -Software $items -Processes $processes -Listening $listening
            if ($OnLinux) { Add-SecurityModifiedPackages -Software $items }
        }
    } catch { }

    return @{ items = $items.ToArray(); asked = $asked.ToArray(); missing_files = $missingFiles.ToArray(); os = $os }
}

function Start-WatchProbe {
    # The watch probe in a background job of idle priority (agents 1.49.0+), see Get-WatchProbe.
    param (
        [Parameter(Mandatory = $true)]
        [string]$WatchJson,
        [bool]$InLinux = $OnLinux
    )

    return Start-AgentJob -Name 'watch' -Functions 'ConvertTo-SecurityText', 'Get-DpkgFixedCves', 'Get-AptPolicy', 'Get-DpkgSoftware', 'Get-RegistrySoftware', 'Get-OfflineUserSoftware', 'Get-AppxSoftware', 'Get-DockerSoftware', 'Get-SoftwareItems', 'Get-SecurityOs', 'Get-SecurityProcesses', 'Get-SecurityListening', 'Add-SecuritySoftwareContext', 'Add-SecurityModifiedPackages', 'Get-WatchProbe' -ArgumentList $InLinux, $WatchJson, "$AgentDir/security-cves.json", $PID -ScriptBlock {
        param ($OnLinux, $WatchJson, $CachePath, $AgentPid)
        try { [System.Diagnostics.Process]::GetCurrentProcess().PriorityClass = [System.Diagnostics.ProcessPriorityClass]::Idle } catch { }
        return Get-WatchProbe -OnLinux $OnLinux -WatchJson $WatchJson -CachePath $CachePath -AgentPid $AgentPid
    }
}

function Send-WatchDelta {
    # The result of the watch probe to the server as a partial delta (agents 1.49.0+): only what differs from what the server has
    # (the state of the last hourly collection, then what the probes sent), software and the system apart. A partial delta moves no
    # state, so the hourly collection stays the truth; the server judges the findings of these packages again within seconds.
    param (
        [Parameter(Mandatory = $true)]
        $Result,
        [Parameter(Mandatory = $true)]
        [string]$Token
    )

    if (-not $script:WatchHashes) { $script:WatchHashes = @{} }
    $acknowledged = Get-SecurityStateFile
    # What the server has of an item: the hash a probe sent, else the one of the last hourly collection, '' when it has none.
    $known = {
        param ([string]$Source, [string]$Key)
        if ($script:WatchHashes.ContainsKey("${Source}:$Key")) { return "$($script:WatchHashes["${Source}:$Key"])" }
        $stored = $acknowledged[$Source]
        if ($stored -and $stored.items.ContainsKey($Key)) { return "$($stored.items[$Key])" }
        return ''
    }
    $sources = New-Object System.Collections.Generic.List[object]
    $applied = @{}

    # software
    $upsert = New-Object System.Collections.Generic.List[object]
    $remove = New-Object System.Collections.Generic.List[string]
    # One item per key, the last one, as Get-SecurityDeltas of the hourly collection takes it: two items of one key sent as they came
    # (the first one differs from what the server has, the last one does not) replaced the item of the collection with the other one.
    [System.Collections.Specialized.OrderedDictionary]$present = [ordered]@{}
    foreach ($item in @($Result.items)) {
        if ($null -eq $item) { continue }
        $present[[string](Get-SecurityItemKey 'software' $item)] = $item
    }
    foreach ($key in @($present.Keys)) {
        $item = $present[[string]$key]
        $hash = Get-SecurityItemHash 'software' $item
        if ((& $known 'software' $key) -ne $hash) {
            $upsert.Add(@($key, $hash, $item))
            $applied["software:$key"] = $hash
        }
    }
    foreach ($entry in @(@($Result.asked) + @($Result.missing_files))) {
        if ($null -eq $entry) { continue }
        $key = Get-SecurityItemKey 'software' ([PSCustomObject]@{ Name = "$($entry.Name)"; Source = "$($entry.Source)" })
        if ($present.Contains($key)) { continue }
        if ((& $known 'software' $key) -ne '') {
            $remove.Add($key)
            $applied["software:$key"] = ''
        }
    }
    # The server takes at most 50 items of a partial delta: the rest comes with the hourly collection.
    if ($upsert.Count + $remove.Count -gt 50) { return $false }
    if ($upsert.Count -gt 0 -or $remove.Count -gt 0) {
        $sources.Add([ordered]@{ source = 'software'; partial = $true; upsert = $upsert.ToArray(); remove = $remove.ToArray() })
    }

    # os (one item: the kernel or the build changed)
    if ($Result.os) {
        $key = Get-SecurityItemKey 'os' $Result.os
        $hash = Get-SecurityItemHash 'os' $Result.os
        if ((& $known 'os' $key) -ne $hash) {
            $sources.Add([ordered]@{ source = 'os'; partial = $true; upsert = @(, @($key, $hash, $Result.os)); remove = [string[]]@() })
            $applied["os:$key"] = $hash
        }
    }
    if ($sources.Count -eq 0) { return $true }

    try {
        [void](Invoke-MdmApi -Method Post -Path 'device/security' -Token $Token -Body @{ collection_id = [guid]::NewGuid().ToString(); sources = $sources.ToArray(); logs = @() } -Gzip)
    }
    catch {
        $status = $_.Exception.Data['MdmStatus']
        # A server without the probe (403, 404, 422), one that is asked too often (429): the next probe, or the hourly collection, does it.
        if ($status -in 403, 404, 422, 429) { return $false }
        throw
    }
    foreach ($entry in $applied.GetEnumerator()) { $script:WatchHashes[$entry.Key] = $entry.Value }
    Write-AgentLog ('Watch probe sent: {0} changed item(s)' -f $applied.Count)
    return $true
}

function Start-SecurityCollection {
    param (
        # Events from this time on (the start of the previous collection that was sent).
        [datetime]
        $Since,
        [bool]
        $InContainer,
        # Whether the records of the security logs are read and sent (security_logs in config.json),
        # what the server asks for of them and where the previous collection stopped (JSON).
        [bool]
        $SendLogs = $false,
        [string]
        $PolicyJson = '',
        [string]
        $CursorsJson = '',
        # file_scan is on in config.json: the portable programs of the fixed drives are looked for.
        [bool]
        $FileScan = $false
    )

    return Start-AgentJob -Name 'security' -Functions 'ConvertTo-SecurityText', 'Get-NodeInstall', 'Test-PackageOwned', 'Get-DpkgFixedCves', 'Get-AptPolicy', 'Get-OfflineUserSoftware', 'Get-AppxSoftware', 'Get-RegistrySoftware', 'Get-DpkgSoftware', 'Get-PortableSoftware', 'Get-PortableSoftwareLinux', 'Get-PortableUnique', 'Get-LinuxFirewall', 'Test-LinuxDeviceEncrypted', 'Get-LinuxUnencryptedMounts', 'Get-AptUpdateState', 'Add-SecuritySoftwareContext', 'Add-SecurityModifiedPackages', 'Get-SecurityOs', 'Get-SecuritySoftware', 'Get-DockerSoftware', 'Get-SecurityProcesses', 'Get-SecurityListening', 'Get-SecurityStartup', 'Get-SecurityAdmins', 'Get-SecurityPosture', 'Get-SecurityShortHash', 'Get-Sha256Hex', 'Get-SecurityDockerLogs', 'Get-SecurityWebLogs', 'Get-SecurityLogs', 'Get-SecurityInventory' -ArgumentList $OnLinux, $Since, $PID, $InContainer, $SendLogs, $PolicyJson, $CursorsJson, "$AgentDir/security-cves.json", "$AgentDir/apt-update.json", $FileScan, "$AgentDir/security-logs.json" -ScriptBlock {
        param ($OnLinux, $Since, $AgentPid, $InContainer, $SendLogs, $PolicyJson, $CursorsJson, $CachePath, $AptStatePath, $FileScan, $LogsPath)
        try { [System.Diagnostics.Process]::GetCurrentProcess().PriorityClass = [System.Diagnostics.ProcessPriorityClass]::Idle } catch { }
        $data = Get-SecurityInventory -OnLinux $OnLinux -CachePath $CachePath -Since $Since -AgentPid $AgentPid -InContainer $InContainer -SendLogs $SendLogs -PolicyJson $PolicyJson -CursorsJson $CursorsJson -AptStatePath $AptStatePath -FileScan $FileScan
        # The logs are written to their file one by one: the agent receives this job's output as objects, so the logs
        # are not returned through it (a busy server is tens of MB of them).
        $records = 0
        $writer = [System.IO.StreamWriter]::new($LogsPath, $false, [System.Text.UTF8Encoding]::new($false))
        try {
            $writer.Write('[')
            $first = $true
            foreach ($log in @($data.logs)) {
                if (-not $first) { $writer.Write(',') }
                $first = $false
                $writer.Write((ConvertTo-Json -InputObject $log -Depth 10 -Compress))
                $records += @($log.rows).Count
            }
            $writer.Write(']')
        }
        finally { $writer.Dispose() }
        return @{ inventory = $data.inventory; cursors = $data.cursors; logs_path = $LogsPath; records = $records }
    }
}

function Get-SecurityPolicy {
    # What the server wants of the logs (the identifiers / event ids its parsers read), kept in
    # security-policy.json: the cached one when the server cannot be asked, none before it was.
    param (
        [Parameter(Mandatory = $true)]
        [string]
        $Token
    )

    $path = "$AgentDir/security-policy.json"
    try {
        $policy = Invoke-MdmApi -Method Get -Path 'device/security/policy' -Token $Token
        if ($policy -and $policy.sources) {
            Write-AgentFile -Path $path -Text ($policy | ConvertTo-Json -Depth 6 -Compress)
            return $policy
        }
    }
    catch {
        Write-AgentLog "Security policy not taken: $($_.Exception.Message)"
    }
    try { return (Get-Content -Path $path -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json) } catch { return $null }
}

function Get-SecurityCursors {
    # Where each log was left off, as far as the server acknowledged (security-cursors.json).
    $cursors = @{}
    try {
        foreach ($property in (Get-Content -Path "$AgentDir/security-cursors.json" -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json).PSObject.Properties) { $cursors[$property.Name] = $property.Value }
    }
    catch { }
    return $cursors
}

function Get-SecurityState {
    # When the last collection that reached the server started: the next one reads the events from then.
    try {
        $state = Get-Content -Path "$AgentDir/security.json" -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json
        return @{ Since = [datetime]$state.since; SentAt = [datetime]$state.sent_at }
    }
    catch {
        return $null
    }
}

# The fields of every source of the security inventory and the ones that tell its items apart
# (App\Support\SecurityRules::SOURCES on the server): an item's key and hash come from them.
$SecurityFields = @{
    software  = @('Name', 'Version', 'Publisher', 'Source', 'FixedCves', 'SourcePackage', 'Candidate', 'Origin', 'Channel', 'UpdateAvailable', 'NoUpdateSource', 'Running', 'RunUser', 'Listening', 'Path', 'Modified')
    processes = @('Name', 'Path', 'CommandLine', 'User', 'Count')
    listening = @('Protocol', 'Address', 'Port', 'Process', 'Path')
    startup   = @('Name', 'Command', 'Location', 'User')
    admins    = @('Name', 'Source', 'Enabled')
    os        = @('Name', 'Version', 'Id', 'Kernel', 'Codename', 'Arch')
    posture   = @('FirewallEnabled', 'AntivirusName', 'AntivirusEnabled', 'AntivirusUpToDate', 'RealTimeProtection', 'DiskEncrypted', 'SecureBoot', 'RdpEnabled', 'RdpNla', 'Smb1Enabled', 'UacEnabled', 'GuestEnabled', 'AutoLogon', 'SshRootLogin', 'SshPasswordAuthentication', 'AutomaticUpdates', 'DaysSinceUpdate', 'FirewallDetail', 'UnencryptedMounts', 'AptUpdateOk', 'AptUpdateErrors')
}
$SecurityKeyFields = @{
    software  = @('Name', 'Source')
    processes = @('Name', 'Path', 'CommandLine')
    listening = @('Protocol', 'Address', 'Port')
    startup   = @('Name', 'Location')
    admins    = @('Name')
    os        = @('Id')
}

function ConvertTo-SecurityCanon ($Value) {
    # A value as text for hashing, the same as the server: "" for none, true / false, numbers as they are.
    if ($null -eq $Value) { return '' }
    if ($Value -is [bool]) { return $(if ($Value) { 'true' } else { 'false' }) }
    return [string]::Format([System.Globalization.CultureInfo]::InvariantCulture, '{0}', $Value)
}

function Get-SecurityShortHash ([string]$Text) {
    return (Get-Sha256Hex -Bytes ([System.Text.Encoding]::UTF8.GetBytes($Text))).Substring(0, 16)
}

function Get-SecurityItemKey ([string]$Source, $Item) {
    # Tells an item apart from the others of its source (posture is one item).
    if ($Source -eq 'posture') { return 'posture' }
    [string[]]$parts = @(foreach ($field in $SecurityKeyFields[$Source]) { (ConvertTo-SecurityCanon $Item.$field).ToLowerInvariant() })
    # Software that is there in more than one version at once (agents 1.54.1+, containers): the version tells the items apart. The server
    # keeps the key the agent sends.
    if ($Item.ByVersion) { $parts += (ConvertTo-SecurityCanon $Item.Version).ToLowerInvariant() }
    return Get-SecurityShortHash ($parts -join [string][char]0x1f)
}

function Get-SecurityItemHash ([string]$Source, $Item) {
    # The content of an item: all its fields in the order of its source.
    # The fields older agents did not send (SecurityRules::OPTIONAL_FIELDS on the server) count only when they are set, so the
    # hashes of the items without them stay what they were.
    $optional = 'FixedCves', 'SourcePackage', 'Candidate', 'Origin', 'Channel', 'UpdateAvailable', 'NoUpdateSource', 'Running', 'RunUser', 'Listening', 'Modified', 'Codename', 'Arch', 'FirewallDetail', 'UnencryptedMounts', 'AptUpdateOk', 'AptUpdateErrors'
    $parts = foreach ($field in $SecurityFields[$Source]) {
        $value = ConvertTo-SecurityCanon $Item.$field
        # Path is optional for the software only (a portable program's file); processes and ports always have it.
        if (($field -in $optional -or ($Source -eq 'software' -and $field -eq 'Path')) -and $value -eq '') { continue }
        $value
    }
    return Get-SecurityShortHash ($parts -join [string][char]0x1f)
}

function Get-SecurityStateHash ($Map) {
    # The state of a source: a hash of its sorted "key:hash" lines (the server computes the same).
    $keys = [string[]]@($Map.Keys)
    [Array]::Sort($keys, [System.StringComparer]::Ordinal)
    $lines = foreach ($key in $keys) { "${key}:$($Map[$key])" }
    return Get-Sha256Hex -Bytes ([System.Text.Encoding]::UTF8.GetBytes(($lines -join "`n")))
}

function Get-SecurityStateFile {
    # What the server acknowledged for each source: its state and the hash of each item (security-state.json).
    try {
        $raw = Get-Content -Path "$AgentDir/security-state.json" -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json
    }
    catch {
        return @{}
    }
    $state = @{}
    foreach ($property in $raw.PSObject.Properties) {
        $items = @{}
        foreach ($item in $property.Value.items.PSObject.Properties) { $items[$item.Name] = "$($item.Value)" }
        $state[$property.Name] = @{ state = "$($property.Value.state)"; items = $items }
    }
    return $state
}

function Get-SecurityDeltas {
    # The sources of a collection: only what changed against the state the server acknowledged
    # ({source, state} when nothing did, {source, base, state, upsert, remove} otherwise, the whole
    # source with full: true when there is no state or the server asked for it).
    param (
        [Parameter(Mandatory = $true)]
        $Inventory,
        [Parameter(Mandatory = $true)]
        $Acknowledged,
        [string[]]
        $Whole = @()
    )

    $sources = New-Object System.Collections.Generic.List[object]
    $pending = @{}
    foreach ($source in 'software', 'processes', 'listening', 'startup', 'admins', 'os', 'posture') {
        if (-not $Inventory.ContainsKey($source)) { continue }
        $items = if ($source -eq 'posture') { @($Inventory[$source]) } else { @($Inventory[$source]) }
        $rows = @{}
        $map = @{}
        foreach ($item in $items) {
            if ($null -eq $item) { continue }
            $key = Get-SecurityItemKey $source $item
            $hash = Get-SecurityItemHash $source $item
            $rows[$key] = @($key, $hash, $item)
            $map[$key] = $hash
        }
        $state = Get-SecurityStateHash $map
        $previous = $Acknowledged[$source]
        $delta = [ordered]@{ source = $source; state = $state }
        # The rows go into a list, not through the pipeline: Windows PowerShell 5.1 would write an
        # array that went through it as {"value": [...], "Count": 3} in JSON.
        $upsert = New-Object System.Collections.Generic.List[object]
        if (-not $previous -or $Whole -contains $source) {
            $delta['full'] = $true
            foreach ($row in $rows.Values) { $upsert.Add($row) }
            $delta['upsert'] = $upsert.ToArray()
        }
        elseif ($previous.state -ne $state) {
            $delta['base'] = $previous.state
            foreach ($key in $map.Keys) { if ($previous.items[$key] -ne $map[$key]) { $upsert.Add($rows[$key]) } }
            $delta['upsert'] = $upsert.ToArray()
            $delta['remove'] = [string[]]@($previous.items.Keys | Where-Object { -not $map.ContainsKey($_) })
        }
        $sources.Add($delta)
        $pending[$source] = @{ state = $state; items = $map }
    }

    return @{ Sources = $sources.ToArray(); Pending = $pending }
}

function New-SecurityRequestBody {
    # The body of device/security as gzipped bytes, the same JSON as the hashtable it replaces. The logs are copied
    # from the file the collection job wrote, so they are never held here as objects or as one string.
    param (
        [Parameter(Mandatory = $true)]
        [string]
        $CollectionId,
        $Sources,
        $Cursors,
        [Parameter(Mandatory = $true)]
        [string]
        $LogsPath
    )

    $encoding = [System.Text.UTF8Encoding]::new($false)
    $memory = New-Object System.IO.MemoryStream
    try {
        $zip = New-Object System.IO.Compression.GZipStream($memory, [System.IO.Compression.CompressionMode]::Compress, $true)
        try {
            $head = $encoding.GetBytes('{"collection_id":' + (ConvertTo-Json -InputObject $CollectionId -Compress) +
                ',"sources":' + (ConvertTo-Json -InputObject @($Sources) -Depth 10 -Compress) +
                ',"cursors":' + (ConvertTo-Json -InputObject $Cursors -Depth 10 -Compress) + ',"logs":')
            $zip.Write($head, 0, $head.Length)
            $file = [System.IO.File]::OpenRead($LogsPath)
            try { $file.CopyTo($zip) } finally { $file.Dispose() }
            $tail = $encoding.GetBytes('}')
            $zip.Write($tail, 0, $tail.Length)
        }
        finally { $zip.Dispose() }
        return , $memory.ToArray()
    }
    finally { $memory.Dispose() }
}

function Send-SecurityInventory {
    # The security collection to the server (its scanner runs the rules): the inventory as deltas
    # against what the server acknowledged, the raw log records. A delta the server does not follow
    # (409) is sent again with those sources whole. The state is kept only once it is acknowledged.
    # Returns whether it was taken.
    param (
        [Parameter(Mandatory = $true)]
        $Data,
        [Parameter(Mandatory = $true)]
        [datetime]
        $StartedAt,
        [Parameter(Mandatory = $true)]
        [string]
        $Token
    )

    $acknowledged = Get-SecurityStateFile
    $whole = @()
    $sentBytes = 0
    for ($attempt = 1; $attempt -le 2; $attempt++) {
        $deltas = Get-SecurityDeltas -Inventory $Data.inventory -Acknowledged $acknowledged -Whole $whole
        $body = New-SecurityRequestBody -CollectionId ([guid]::NewGuid().ToString()) -Sources $deltas.Sources -Cursors $Data.cursors -LogsPath $Data.logs_path
        try {
            $response = Invoke-MdmApi -Method Post -Path 'device/security' -Token $Token -RawBody $body -RawBodyGzipped
            break
        }
        catch {
            $status = $_.Exception.Data['MdmStatus']
            # A server without the scanner: nothing to resend.
            if ($status -in 403, 404) { return $true }
            if ($status -eq 409 -and $attempt -eq 1) {
                $whole = @($_.Exception.Data['MdmBody'].resync)
                Write-AgentLog "Security inventory: the server asked for $($whole -join ', ') whole"
                continue
            }
            throw
        }
    }

    # Acknowledged: this is what the server has now.
    $kept = @{}
    foreach ($property in $response.ack.PSObject.Properties) {
        if ($deltas.Pending.ContainsKey($property.Name) -and $deltas.Pending[$property.Name].state -eq $property.Value) { $kept[$property.Name] = $deltas.Pending[$property.Name] }
    }
    foreach ($source in $acknowledged.Keys) { if (-not $kept.ContainsKey($source)) { $kept[$source] = $acknowledged[$source] } }
    Write-AgentFile -Path "$AgentDir/security-state.json" -Text ($kept | ConvertTo-Json -Depth 4 -Compress)
    # What the probes sent is in the state now (the hourly collection is the truth).
    $script:WatchHashes = @{}
    # The logs are read on from where the server took them.
    if ($response.cursors) {
        $cursors = Get-SecurityCursors
        foreach ($property in $response.cursors.PSObject.Properties) { $cursors[$property.Name] = $property.Value }
        Write-AgentFile -Path "$AgentDir/security-cursors.json" -Text ($cursors | ConvertTo-Json -Compress)
    }
    Write-AgentFile -Path "$AgentDir/security.json" -Text (@{ since = $StartedAt.ToString('o'); sent_at = (Get-Date).ToString('o') } | ConvertTo-Json -Compress)

    # Acknowledged: the logs file is not needed again (a failed send keeps it for the next attempt).
    Remove-Item -Path $Data.logs_path -Force -ErrorAction SilentlyContinue

    $changed = 0
    foreach ($delta in $deltas.Sources) { $changed += @($delta.upsert).Count + @($delta.remove).Count }
    $records = [int]$Data.records
    Write-AgentLog ('Security collection sent: {0} changed item(s) of {1} source(s), {2} log record(s)' -f $changed, @($deltas.Sources).Count, $records)

    return $true
}

function Get-CachedInventory {
    param (
        [string]
        $Name = 'inventory'
    )

    $path = "$AgentDir/$Name.json"
    if (-not (Test-Path -Path $path)) {
        return $null
    }

    try {
        $cache = Get-Content -Path $path -Raw -Encoding UTF8 | ConvertFrom-Json
        # Collected by another agent version (update): still reported until the new one is ready (the
        # portal would lose its update list meanwhile), but collected again right away.
        return @{ CollectedAt = [DateTime]$cache.collected_at; Data = $cache.data; Stale = $cache.agent_version -ne $AgentVersion }
    }
    catch {
        return $null
    }
}

function Save-CachedInventory {
    param (
        [Parameter(Mandatory = $true)]
        $Data,
        [string]
        $Name = 'inventory',
        # Kept when the cache is only corrected (Clear-DockerImageUpdate), so the next collection is not postponed.
        [datetime]
        $CollectedAt = (Get-Date)
    )

    Write-AgentFile -Path "$AgentDir/$Name.json" -Text (@{ collected_at = $CollectedAt.ToString('o'); agent_version = $AgentVersion; data = $Data } | ConvertTo-Json -Depth 6 -Compress)
}

function Get-Report {
    param (
        $Inventory,
        $Health
    )

    $data = @{ machine = if ($OnLinux) { Get-LinuxMachineInfo } else { Get-MachineInfo } }
    $config = Get-AgentConfig
    $data.machine | Add-Member -NotePropertyName ScriptsEnabled -NotePropertyValue ([bool]$config['scripts_enabled']) -Force
    $data.machine | Add-Member -NotePropertyName ServerKeyFingerprint -NotePropertyValue $config['server_key'].fingerprint -Force
    $discovery = Get-NetworkDiscovery -Config $config
    $portScan = Get-PortScan -Config $config
    $data.machine | Add-Member -NotePropertyName NetworkDiscovery -NotePropertyValue $discovery -Force
    $data.machine | Add-Member -NotePropertyName PortScan -NotePropertyValue $portScan -Force
    # What this agent is set to do (the portal shows it on the Agent tab, read only).
    $data.machine | Add-Member -NotePropertyName Features -NotePropertyValue ([ordered]@{
            scripts           = [bool]$config['scripts_enabled']
            network_discovery = $discovery
            port_scan         = $portScan
            security_logs     = (Get-SecurityLogsLevel -Config $config)
            file_scan         = (Get-FileScanLevel -Config $config)
            docker_actions    = (Get-DockerActionsLevel -Config $config)
            # The approval of config.json (agents 1.47.0+): legacy, signed or unsigned, and the hash the portal approves.
            config_state      = $script:ConfigState
            config_hash       = (Get-ConfigHash -Config (Read-AgentConfigFile))
        }) -Force
    try { Add-PublicAddresses -Networks $data.machine.Networks } catch { Write-AgentLog "Public addresses failed: $($_.Exception.Message)" }
    if ($discovery -ne 'off') {
        try { $data['neighbours'] = @(Get-Neighbours) } catch { Write-AgentLog "Neighbours failed: $($_.Exception.Message)" -ErrorRecord $_ }
    }
    if ($Inventory) {
        # Not sent when the check failed: a failed check is not "0 updates".
        if ($null -ne $Inventory.os_updates) { $data['os_updates'] = $Inventory.os_updates }
        if ($Inventory.os_updates_error) { $data['os_updates_error'] = $Inventory.os_updates_error }
        $data['packages_updates'] = $Inventory.packages_updates
        $data['module_updates'] = $Inventory.module_updates
    }
    if ($Health) {
        $data['disk_health'] = $Health
    }
    try { $data['services'] = @(Get-AgentServices) } catch { Write-AgentLog "Services failed: $($_.Exception.Message)" -ErrorRecord $_ }
    try {
        $docker = Get-DockerContainers
        if ($docker -and $Inventory -and $Inventory.docker_images -and $docker.containers) {
            # ImageUpdate: true when a newer image is published for the tag of the container; no field when it is not known (agents 1.46.0+).
            [hashtable]$imageUpdates = @{}
            foreach ($item in @($Inventory.docker_images)) {
                [bool]$update = [bool]$item.Update
                # Pulled since the collection: no update anymore (a container that still runs the old image is flagged by Get-DockerContainers).
                if ($update -and $item.Remote -and (Test-DockerImageHasDigest -Reference "$($item.Image)" -Digest "$($item.Remote)")) { $update = $false }
                $imageUpdates["$($item.Image)"] = $update
            }
            foreach ($container in @($docker.containers)) {
                if ($imageUpdates.ContainsKey("$($container.Image)") -and $container.ImageUpdate -ne $true) { $container | Add-Member -NotePropertyName ImageUpdate -NotePropertyValue $imageUpdates["$($container.Image)"] -Force }
            }
        }
        if ($docker) { $data['docker'] = $docker }
    }
    catch {
        Write-AgentLog "Docker failed: $($_.Exception.Message)" -ErrorRecord $_
    }

    return $data
}

function Send-Report {
    param (
        [Parameter(Mandatory = $true)]
        $Data,
        [Parameter(Mandatory = $true)]
        [string]
        $Token
    )

    $response = Invoke-MdmApi -Method Post -Path 'device' -Body $Data -Token $Token
    # Commands returned here were not delivered over the WebSocket (the server hands them over once).
    if ($response) { Invoke-DeviceCommands -Response $response }
    if ($response.scripts_pending) {
        $script:ScriptsRequested = $true
    }
    if ($response.PSObject.Properties['ping_targets']) {
        Set-PingTargets -Targets $response.ping_targets
    }
    if ($response.PSObject.Properties['public_address_url']) {
        $script:PublicAddressUrl = "$($response.public_address_url)"
    }
}

function Add-PublicAddresses {
    # The public address the internet sees from each connected interface with a gateway (each can
    # have its own: a second card, a mobile network, a VPN to the server only), as PublicAddress of
    # the interface, for the network map. Asked of the address the server names (ifconfig.me), at
    # most once an hour per interface; nothing when it names none (MDM_DETECT_PUBLIC_ADDRESS=false).
    param ($Networks)

    $url = "$script:PublicAddressUrl"
    if ($url -notmatch '^https?://') { return }
    if ($script:PublicAddressFrom -ne $url) {
        $script:PublicAddressFrom = $url
        $script:PublicAddresses = @{}
    }
    foreach ($network in @($Networks)) {
        if (-not $network.Connected -or -not $network.Gateway -or $network.Type -in @('vpn', 'virtual', 'docker', 'bluetooth')) { continue }
        $address = $null
        $ipv4 = @($network.IPAddresses) | Where-Object { [System.Net.IPAddress]::TryParse("$_", [ref]$address) -and $address.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork -and "$_" -notlike '169.254.*' } | Select-Object -First 1
        if (-not $ipv4) { continue }
        $key = "$($network.Name)|$ipv4"
        $known = $script:PublicAddresses[$key]
        if (-not $known -or ((Get-Date) - $known.At).TotalMinutes -ge 60) {
            $known = @{ At = Get-Date; Address = (Get-PublicAddressVia -Url $url -Interface "$($network.Name)" -Address ([System.Net.IPAddress]::Parse($ipv4))) }
            $script:PublicAddresses[$key] = $known
        }
        if ($known.Address) {
            $network | Add-Member -NotePropertyName PublicAddress -NotePropertyValue $known.Address -Force
        }
    }
}

function Get-PublicAddressVia {
    # The address an HTTP(S) GET of the URL answers, sent from one interface: a socket bound to its
    # address (Windows sends from the interface that has it), on Linux also to the interface itself
    # (SO_BINDTODEVICE, as root), whatever the default route says. $null when it does not answer.
    param ([string]$Url, [string]$Interface, [System.Net.IPAddress]$Address)

    $uri = [Uri]$Url
    $socket = [System.Net.Sockets.Socket]::new([System.Net.Sockets.AddressFamily]::InterNetwork, [System.Net.Sockets.SocketType]::Stream, [System.Net.Sockets.ProtocolType]::Tcp)
    try {
        $socket.ReceiveTimeout = 5000
        $socket.SendTimeout = 5000
        if ($OnLinux) {
            # SOL_SOCKET (1), SO_BINDTODEVICE (25): the name of the interface, ended by a zero byte.
            $socket.SetRawSocketOption(1, 25, [System.Text.Encoding]::ASCII.GetBytes("$Interface`0"))
        }
        $socket.Bind([System.Net.IPEndPoint]::new($Address, 0))
        $target = [System.Net.Dns]::GetHostAddresses($uri.DnsSafeHost) | Where-Object { $_.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork } | Select-Object -First 1
        if (-not $target -or -not $socket.ConnectAsync($target, $uri.Port).Wait(5000)) { return $null }
        $stream = [System.Net.Sockets.NetworkStream]::new($socket, $false)
        if ($uri.Scheme -eq 'https') {
            $tls = [System.Net.Security.SslStream]::new($stream, $false)
            $tls.AuthenticateAsClient($uri.DnsSafeHost)
            $stream = $tls
        }
        $request = [System.Text.Encoding]::ASCII.GetBytes("GET $($uri.PathAndQuery) HTTP/1.0`r`nHost: $($uri.Authority)`r`nUser-Agent: curl/8.0`r`nAccept: text/plain`r`nConnection: close`r`n`r`n")
        $stream.Write($request, 0, $request.Length)
        $response = [System.IO.StreamReader]::new($stream).ReadToEnd()
        $parts = $response -split "`r?`n`r?`n", 2
        $parsed = $null
        if ($parts.Count -eq 2 -and $parts[0] -match '^HTTP/1\.[01] 200' -and [System.Net.IPAddress]::TryParse($parts[1].Trim(), [ref]$parsed)) {
            return $parsed.ToString()
        }
        return $null
    }
    catch {
        return $null
    }
    finally {
        $socket.Dispose()
    }
}

function Set-PingTargets {
    # Ping-only devices of this network the server asks this agent to ping: an id and an IPv4
    # address each, checked again here (at most 32).
    param ($Targets)

    if ((Get-PingOnlyLevel) -eq 'off') {
        $script:PingTargets = @()
        return
    }
    $script:PingTargets = @(@($Targets) | Where-Object { $_ } | ForEach-Object {
            $address = $null
            if ("$($_.id)" -match '^[0-9]{1,10}$' -and [System.Net.IPAddress]::TryParse("$($_.address)", [ref]$address) -and $address.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
                # probe (agents 1.37.0+): HTTP requests the server wants made to this device (Invoke-LanProbe).
                @{ Id = [long]$_.id; Address = $address; Probe = $(if ($_.PSObject.Properties['probe']) { $_.probe } else { $null }) }
            }
        } | Select-Object -First 32)
}

function ConvertFrom-ServerSecret {
    # A secret the server encrypted with the public key of this device (RSA-OAEP, SHA-1): a JSON object of strings, the
    # password of a device in the network. Only this agent can read it, it is never stored.
    param ([string]$Secret)

    $bytes = (Get-DeviceKey).Decrypt([Convert]::FromBase64String($Secret), [System.Security.Cryptography.RSAEncryptionPadding]::OaepSHA1)
    return [System.Text.Encoding]::UTF8.GetString($bytes) | ConvertFrom-Json
}

function ConvertTo-BerLength {
    # BER length of a content (SNMP): short form below 128, otherwise 1 or 2 bytes of length.
    param ([int]$Length)

    if ($Length -lt 128) { return , [byte[]]@([byte]$Length) }
    if ($Length -lt 256) { return , [byte[]]@(0x81, [byte]$Length) }
    return , [byte[]]@(0x82, [byte](($Length -shr 8) -band 255), [byte]($Length -band 255))
}

function New-BerValue {
    # One BER element: the tag, the length and the content (the byte arrays of Parts one after another).
    param ([int]$Tag, [object[]]$Parts)

    [System.Collections.Generic.List[byte]]$content = New-Object 'System.Collections.Generic.List[byte]'
    foreach ($part in $Parts) { $content.AddRange([byte[]]$part) }
    [System.Collections.Generic.List[byte]]$all = New-Object 'System.Collections.Generic.List[byte]'
    $all.Add([byte]$Tag)
    $all.AddRange([byte[]](ConvertTo-BerLength -Length $content.Count))
    $all.AddRange($content)
    return , $all.ToArray()
}

function ConvertTo-BerInteger {
    # A non-negative INTEGER (request id, version, repetitions), the shortest form that keeps the sign bit clear.
    param ([int]$Value)

    [byte[]]$bytes = @([byte](($Value -shr 24) -band 255), [byte](($Value -shr 16) -band 255), [byte](($Value -shr 8) -band 255), [byte]($Value -band 255))
    [int]$first = 0
    while ($first -lt 3 -and $bytes[$first] -eq 0 -and ($bytes[$first + 1] -band 0x80) -eq 0) { $first++ }
    return , (New-BerValue -Tag 0x02 -Parts @(, [byte[]]$bytes[$first..3]))
}

function ConvertTo-BerOid {
    # An OBJECT IDENTIFIER from its dotted form (checked by the caller: digits and dots, at least 2 arcs).
    param ([string]$Oid)

    [long[]]$arcs = @($Oid.Split('.') | ForEach-Object { [long]$_ })
    [System.Collections.Generic.List[byte]]$out = New-Object 'System.Collections.Generic.List[byte]'
    $out.Add([byte](40 * $arcs[0] + $arcs[1]))
    foreach ($arcItem in @($arcs | Select-Object -Skip 2)) {
        [long]$arc = $arcItem
        [System.Collections.Generic.List[byte]]$stack = New-Object 'System.Collections.Generic.List[byte]'
        $stack.Add([byte]($arc -band 0x7F))
        $arc = $arc -shr 7
        while ($arc -gt 0) {
            $stack.Add([byte](($arc -band 0x7F) -bor 0x80))
            $arc = $arc -shr 7
        }
        $stack.Reverse()
        $out.AddRange($stack)
    }
    return , (New-BerValue -Tag 0x06 -Parts @(, $out.ToArray()))
}

function Read-BerElement {
    # The element at Offset: its tag and where its content starts and ends.
    param ([byte[]]$Bytes, [int]$Offset)

    if ($Offset + 2 -gt $Bytes.Length) { throw 'Short SNMP answer' }
    [int]$tag = $Bytes[$Offset]
    [int]$length = $Bytes[$Offset + 1]
    [int]$start = $Offset + 2
    if ($length -ge 128) {
        [int]$count = $length -band 0x7F
        if ($count -lt 1 -or $count -gt 3 -or $start + $count -gt $Bytes.Length) { throw 'Bad SNMP length' }
        $length = 0
        for ($i = 0; $i -lt $count; $i++) { $length = ($length -shl 8) -bor [int]$Bytes[$start + $i] }
        $start += $count
    }
    if ($start + $length -gt $Bytes.Length) { throw 'Short SNMP answer' }
    return @{ Tag = $tag; Start = $start; End = $start + $length }
}

function ConvertFrom-BerNumber {
    param ([byte[]]$Bytes, [int]$Start, [int]$End, [bool]$Signed)

    [decimal]$number = 0
    for ($i = $Start; $i -lt $End; $i++) { $number = $number * 256 + [int]$Bytes[$i] }
    if ($Signed -and $End -gt $Start -and ($Bytes[$Start] -band 0x80) -ne 0) { $number -= [decimal][Math]::Pow(256, $End - $Start) }
    return $number
}

function ConvertFrom-BerOid {
    param ([byte[]]$Bytes, [int]$Start, [int]$End)

    if ($End -le $Start) { return '' }
    [System.Collections.Generic.List[string]]$parts = New-Object 'System.Collections.Generic.List[string]'
    $parts.Add("$([int][Math]::Floor([int]$Bytes[$Start] / 40))")
    $parts.Add("$([int]$Bytes[$Start] % 40)")
    [long]$value = 0
    for ($i = $Start + 1; $i -lt $End; $i++) {
        $value = ($value -shl 7) -bor ([int]$Bytes[$i] -band 0x7F)
        if (([int]$Bytes[$i] -band 0x80) -eq 0) {
            $parts.Add("$value")
            $value = [long]0
        }
    }
    return $parts -join '.'
}

function New-SnmpRequest {
    # An SNMP request for the OID after Oid: version 1 (v2c) a GetBulkRequest of Repetitions values, version 0 (v1, which has no
    # GetBulk) a GetNextRequest of one.
    param ([int]$Version, [string]$Community, [int]$RequestId, [string]$Oid, [int]$Repetitions)

    [byte[]]$pair = New-BerValue -Tag 0x30 -Parts @((ConvertTo-BerOid -Oid $Oid), [byte[]](5, 0))
    [byte[]]$list = New-BerValue -Tag 0x30 -Parts @(, $pair)
    [int]$tag = if ($Version -eq 1) { 0xA5 } else { 0xA1 }
    [int]$third = if ($Version -eq 1) { $Repetitions } else { 0 }
    [byte[]]$pdu = New-BerValue -Tag $tag -Parts @((ConvertTo-BerInteger -Value $RequestId), (ConvertTo-BerInteger -Value 0), (ConvertTo-BerInteger -Value $third), $list)
    [byte[]]$name = New-BerValue -Tag 0x04 -Parts @(, [System.Text.Encoding]::UTF8.GetBytes($Community))
    return , (New-BerValue -Tag 0x30 -Parts @((ConvertTo-BerInteger -Value $Version), $name, $pdu))
}

function ConvertFrom-SnmpResponse {
    # The answer to a request: its id and the variable bindings as @{ Oid; Value; End } (End: no such object, end of the MIB).
    # A number is its decimal text, a string "x:" and its bytes in hex (255 at most), anything else is empty. SNMPv1 ends a walk
    # with the error noSuchName (2): no bindings.
    param ([byte[]]$Bytes, [int]$Version = 1)

    [hashtable]$message = Read-BerElement -Bytes $Bytes -Offset 0
    if ($message.Tag -ne 0x30) { throw 'Not an SNMP answer' }
    # Not $version: a variable is the same whatever its case, and $Version is the typed [int] parameter.
    [hashtable]$versionElement = Read-BerElement -Bytes $Bytes -Offset $message.Start
    [hashtable]$community = Read-BerElement -Bytes $Bytes -Offset $versionElement.End
    [hashtable]$pdu = Read-BerElement -Bytes $Bytes -Offset $community.End
    if ($pdu.Tag -ne 0xA2) { throw 'Not an SNMP response' }
    [hashtable]$id = Read-BerElement -Bytes $Bytes -Offset $pdu.Start
    [hashtable]$status = Read-BerElement -Bytes $Bytes -Offset $id.End
    [hashtable]$index = Read-BerElement -Bytes $Bytes -Offset $status.End
    [hashtable]$list = Read-BerElement -Bytes $Bytes -Offset $index.End
    [int]$errorStatus = (ConvertFrom-BerNumber -Bytes $Bytes -Start $status.Start -End $status.End -Signed $false)
    if ($errorStatus -eq 2 -and $Version -eq 0) { return @{ Id = [int](ConvertFrom-BerNumber -Bytes $Bytes -Start $id.Start -End $id.End -Signed $false); Items = @() } }
    if ($errorStatus -ne 0) { throw "SNMP error $errorStatus" }
    [System.Collections.Generic.List[object]]$items = New-Object 'System.Collections.Generic.List[object]'
    [int]$offset = $list.Start
    while ($offset -lt $list.End) {
        [hashtable]$pair = Read-BerElement -Bytes $Bytes -Offset $offset
        $offset = $pair.End
        [hashtable]$oid = Read-BerElement -Bytes $Bytes -Offset $pair.Start
        [hashtable]$value = Read-BerElement -Bytes $Bytes -Offset $oid.End
        [string]$text = ''
        [bool]$end = $false
        if ($value.Tag -in 0x80, 0x81, 0x82) { $end = $true }
        elseif ($value.Tag -eq 0x02) { $text = "$(ConvertFrom-BerNumber -Bytes $Bytes -Start $value.Start -End $value.End -Signed $true)" }
        elseif ($value.Tag -in 0x41, 0x42, 0x43, 0x46) { $text = "$(ConvertFrom-BerNumber -Bytes $Bytes -Start $value.Start -End $value.End -Signed $false)" }
        elseif ($value.Tag -eq 0x04) { $text = 'x:' + $(if ($value.End -gt $value.Start) { [System.BitConverter]::ToString($Bytes, $value.Start, [Math]::Min(255, $value.End - $value.Start)).Replace('-', '').ToLowerInvariant() } else { '' }) }
        $items.Add(@{ Oid = (ConvertFrom-BerOid -Bytes $Bytes -Start $oid.Start -End $oid.End); Value = $text; End = $end })
    }
    return @{ Id = [int](ConvertFrom-BerNumber -Bytes $Bytes -Start $id.Start -End $id.End -Signed $false); Items = $items }
}

function Invoke-SnmpWalk {
    # SNMP v2c (Version 1: GetBulk, 20 values per request) or v1 (Version 0: GetNext): walks each column (an OID the server named)
    # of a device and returns the numbers and strings as lines "oid value" or "oid x:hex" (the server reads them). Read only, no
    # SET, at most 24 columns (16 before 1.41.0: the server sends the older agents 16), 2000 lines, the Deadline for all of it. It throws when the device does not answer.
    param ([System.Net.IPAddress]$Address, [int]$Port, [string]$Community, $Columns, [datetime]$Deadline, [int]$Version = 1)

    [System.Collections.Generic.List[string]]$lines = New-Object 'System.Collections.Generic.List[string]'
    [System.Net.Sockets.UdpClient]$client = New-Object System.Net.Sockets.UdpClient
    try {
        $client.Client.ReceiveTimeout = 2000
        $client.Connect($Address, $Port)
        [int]$requestId = Get-Random -Minimum 1000 -Maximum 2000000000
        foreach ($column in @(@($Columns) | Select-Object -First 24)) {
            if ("$column" -notmatch '^1(\.[0-9]{1,10}){3,20}$') { throw 'An OID the agent does not read' }
            [string]$current = "$column"
            [bool]$finished = $false
            for ($round = 0; $round -lt $(if ($Version -eq 1) { 40 } else { 800 }) -and -not $finished; $round++) {
                if ((Get-Date) -gt $Deadline) { throw 'The SNMP walk took too long' }
                $requestId++
                [byte[]]$packet = New-SnmpRequest -Version $Version -Community $Community -RequestId $requestId -Oid $current -Repetitions 20
                # A slow device (a router on an ARM CPU) drops a request now and then: it is sent once more before the device counts as silent.
                [byte[]]$reply = $null
                for ($attempt = 0; $attempt -lt 2 -and $null -eq $reply; $attempt++) {
                    [void]$client.Send($packet, $packet.Length)
                    [System.Net.IPEndPoint]$remote = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
                    try { $reply = $client.Receive([ref]$remote) }
                    catch [System.Net.Sockets.SocketException] { $reply = $null }
                }
                if ($null -eq $reply) { throw 'no answer from the device (the community, the version, or SNMP is not allowed from this agent)' }
                [hashtable]$answer = ConvertFrom-SnmpResponse -Bytes $reply -Version $Version
                if ($answer.Id -ne $requestId) { continue }
                if ($answer.Items.Count -eq 0) { break }
                foreach ($entry in $answer.Items) {
                    [hashtable]$item = $entry
                    if ($item.End -or -not $item.Oid.StartsWith("$column.")) { $finished = $true; break }
                    if ($item.Value -ne '') { $lines.Add("$($item.Oid) $($item.Value)") }
                    $current = $item.Oid
                }
                if ($lines.Count -ge 2000) { break }
            }
        }
    }
    finally {
        $client.Dispose()
    }
    return $lines -join "`n"
}

function Invoke-LanProbe {
    # The agent as an ingress proxy of the server into its network (agents 1.37.0+): the HTTP requests (steps) the server
    # gave for a ping-only device, made to that device only (its address, from the target list), one after another with
    # the same cookies; the answer of the last one goes back, the server reads it (a page of a switch). Not a general
    # proxy: GET and POST over HTTP (port 1-65535, 80 default), a path without "..", no redirects, 4 steps, 5 s each,
    # 256 KB of the answer. A POST carries a form: a secret (ConvertFrom-ServerSecret) is the fields of it.
    # A probe with snmp (agents 1.39.0+) is not HTTP: the columns to walk over SNMP v2c or v1 (Invoke-SnmpWalk, port 161, the
    # version is tried: the one the server names first), the community in its secret; the answer is the lines "oid value" and
    # the version that answered (0 = v1, 1 = v2c).
    # A probe with tls (agents 1.50.0+) is an API over HTTPS (Proxmox): GET steps under /api2/json, up to 16, the Authorization header in the secret
    # headers, every answer goes back in bodies (path, status, body).
    param ($Target)

    $probe = $Target.Probe
    $result = @{ id = $Target.Id; status = 0; body = $null; error = $null; version = $null }
    $client = $null
    try {
        if ($probe.PSObject.Properties['snmp'] -and $probe.snmp) {
            [int]$snmpPort = 161
            if ($probe.PSObject.Properties['port'] -and "$($probe.port)" -match '^[0-9]{1,5}$' -and [int]$probe.port -ge 1 -and [int]$probe.port -le 65535) { $snmpPort = [int]$probe.port }
            $secret = ConvertFrom-ServerSecret -Secret "$($probe.snmp.secret)"
            # The version is found out: the one that worked last (the server says) first, then the other; the answer says which one.
            [int[]]$versions = if ($probe.snmp.PSObject.Properties['version'] -and "$($probe.snmp.version)" -eq '0') { @(0, 1) } else { @(1, 0) }
            [datetime]$deadline = (Get-Date).AddSeconds(12)
            foreach ($tryVersion in $versions) {
                [int]$version = $tryVersion
                try {
                    $result.body = Invoke-SnmpWalk -Address $Target.Address -Port $snmpPort -Community "$($secret.community)" -Columns $probe.snmp.columns -Deadline $deadline -Version $version
                    $result.status = 200
                    $result.version = $version
                    $result.error = $null
                    break
                }
                catch {
                    $result.error = "$($_.Exception.Message)".Substring(0, [Math]::Min(200, "$($_.Exception.Message)".Length))
                }
            }
            return $result
        }
        Add-Type -AssemblyName System.Net.Http -ErrorAction SilentlyContinue
        # An API over HTTPS (agents 1.50.0+, Proxmox): GET only, the path under /api2/json, 16 steps, 15 s each, every answer goes back (bodies);
        # the Authorization header is in the secret of the server. "verify" false accepts the certificate of the host (self-signed).
        [bool]$tls = $probe.PSObject.Properties['tls'] -and $probe.tls -eq $true
        $handler = New-Object System.Net.Http.HttpClientHandler
        $handler.AllowAutoRedirect = $false
        $handler.CookieContainer = New-Object System.Net.CookieContainer
        if ($tls -and -not ($probe.PSObject.Properties['verify'] -and $probe.verify -eq $true)) {
            try { $handler.ServerCertificateCustomValidationCallback = [System.Net.Http.HttpClientHandler]::DangerousAcceptAnyServerCertificateValidator }
            catch { throw 'The certificate check cannot be turned off in this PowerShell' }
        }
        $client = New-Object System.Net.Http.HttpClient($handler)
        $client.Timeout = [TimeSpan]::FromSeconds($(if ($tls) { 15 } else { 5 }))
        $port = 80
        if ($probe.PSObject.Properties['port'] -and "$($probe.port)" -match '^[0-9]{1,5}$' -and [int]$probe.port -ge 1 -and [int]$probe.port -le 65535) { $port = [int]$probe.port }
        [string]$scheme = if ($tls) { 'https' } else { 'http' }
        [string]$authorization = ''
        if ($tls -and $probe.PSObject.Properties['headers'] -and $probe.headers) { $authorization = "$((ConvertFrom-ServerSecret -Secret "$($probe.headers)").authorization)" }
        [System.Collections.Generic.List[object]]$bodies = New-Object 'System.Collections.Generic.List[object]'
        [int]$bodiesSize = 0
        foreach ($step in @(@($probe.steps) | Select-Object -First $(if ($tls) { 16 } else { 4 }))) {
            $method = "$($step.method)".ToUpperInvariant()
            $path = "$($step.path)"
            if ($method -notin 'GET', 'POST' -or $path -notmatch '^/[A-Za-z0-9._~/%-]*(\?[A-Za-z0-9._~%=&-]*)?$' -or $path.Contains('..') -or ($tls -and ($method -ne 'GET' -or -not $path.StartsWith('/api2/json/')))) {
                throw 'A step the agent does not make'
            }
            $request = New-Object System.Net.Http.HttpRequestMessage([System.Net.Http.HttpMethod]::new($method), "${scheme}://$($Target.Address):$port$path")
            if ($authorization -ne '') { [void]$request.Headers.TryAddWithoutValidation('Authorization', $authorization) }
            if ($method -eq 'POST') {
                $fields = New-Object 'System.Collections.Generic.Dictionary[string,string]'
                if ($step.PSObject.Properties['form']) { foreach ($field in $step.form.PSObject.Properties) { $fields[$field.Name] = "$($field.Value)" } }
                if ($step.PSObject.Properties['secret'] -and $step.secret) { foreach ($field in (ConvertFrom-ServerSecret -Secret "$($step.secret)").PSObject.Properties) { $fields[$field.Name] = "$($field.Value)" } }
                $request.Content = New-Object System.Net.Http.FormUrlEncodedContent($fields)
            }
            $response = $client.SendAsync($request).GetAwaiter().GetResult()
            $bytes = $response.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult()
            $result.status = [int]$response.StatusCode
            $result.body = [System.Text.Encoding]::UTF8.GetString($bytes, 0, [Math]::Min($bytes.Length, 262144))
            if ($tls -and $bodiesSize + $result.body.Length -le 1048576) {
                $bodiesSize += $result.body.Length
                $bodies.Add(@{ path = $path; status = $result.status; body = $result.body })
            }
            $response.Dispose()
        }
        if ($tls) { $result['bodies'] = $bodies.ToArray() }
    }
    catch {
        $result.error = "$($_.Exception.Message)".Substring(0, [Math]::Min(200, "$($_.Exception.Message)".Length))
    }
    finally {
        if ($client) { $client.Dispose() }
    }
    return $result
}

function Invoke-Pings {
    # Pings the targets (@{ Id; Address }) at once and returns id => @{ Up; Rtt; Via }. A target in
    # the network of a local interface is pinged from that interface (the system ping: -I on Linux,
    # -S with its address on Windows), not over whatever the default route picks (Docker, VPN, a
    # second card); the others, or without a ping command, with .NET Ping.
    param ($Targets, [int]$TimeoutMs = 1000)

    if ($null -eq $script:PingCommand) {
        $script:PingCommand = if ($OnLinux) { (Get-Command -Name ping -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1).Source } else { "$env:SystemRoot\System32\ping.exe" }
        if (-not $script:PingCommand -or -not (Test-Path -Path $script:PingCommand)) { $script:PingCommand = '' }
        # BusyBox ping (Alpine) knows no -n (it does not resolve names anyway).
        $script:PingNumeric = $OnLinux -and $script:PingCommand -and "$((Get-Item -Path $script:PingCommand -ErrorAction SilentlyContinue).ResolvedTarget)" -notmatch 'busybox'
    }
    $networks = if ($script:PingCommand) { @(Get-LocalNetworks) } else { @() }
    $seconds = [Math]::Max(1, [int][Math]::Ceiling($TimeoutMs / 1000))
    $runs = @(foreach ($target in $Targets) {
            $network = if ($networks.Count -gt 0) { Find-LocalNetwork -Networks $networks -Address $target.Address } else { $null }
            if ($network) {
                $info = New-Object System.Diagnostics.ProcessStartInfo
                $info.FileName = $script:PingCommand
                # The address comes from Set-PingTargets (a parsed IPv4 address), the name from the system.
                $info.Arguments = if ($OnLinux) { "$(if ($script:PingNumeric) { '-n ' })-c 1 -W $seconds -I `"$($network.Name)`" $($target.Address)" } else { "-n 1 -w $TimeoutMs -S $($network.Address) $($target.Address)" }
                $info.UseShellExecute = $false
                $info.RedirectStandardOutput = $true
                $info.RedirectStandardError = $true
                $info.CreateNoWindow = $true
                $process = try { [System.Diagnostics.Process]::Start($info) } catch { $null }
                if ($process) {
                    @{ Id = $target.Id; Process = $process; Output = $process.StandardOutput.ReadToEndAsync(); Via = $network.Name }
                    continue
                }
            }
            $ping = New-Object System.Net.NetworkInformation.Ping
            @{ Id = $target.Id; Ping = $ping; Task = $ping.SendPingAsync($target.Address, $TimeoutMs); Via = $null }
        })
    $deadline = (Get-Date).AddMilliseconds($TimeoutMs + 2000)
    $results = @{}
    foreach ($run in $runs) {
        $left = [Math]::Max(0, [int]($deadline - (Get-Date)).TotalMilliseconds)
        $up = $false
        $rtt = $null
        if ($run.Process) {
            if ($run.Process.WaitForExit($left)) {
                $text = try { $run.Output.Result } catch { '' }
                # Windows answers 0 also for "destination unreachable": only a reply carries TTL=.
                $up = $run.Process.ExitCode -eq 0 -and ($OnLinux -or $text -match 'TTL=')
                if ($up -and $text -match '[=<]\s*([0-9]+(?:[.,][0-9]+)?)\s*ms') { $rtt = [double]($Matches[1].Replace(',', '.')) }
            } else {
                try { $run.Process.Kill() } catch { }
            }
            $run.Process.Dispose()
        } else {
            try { [void]$run.Task.Wait($left) } catch { }
            $reply = if ($run.Task.Status -eq 'RanToCompletion') { $run.Task.Result } else { $null }
            $up = $reply -and $reply.Status -eq [System.Net.NetworkInformation.IPStatus]::Success
            if ($up) { $rtt = [double]$reply.RoundtripTime }
            $run.Ping.Dispose()
        }
        $results[$run.Id] = @{ Up = [bool]$up; Rtt = $rtt; Via = $run.Via }
    }
    return $results
}

function Send-PingResults {
    # Pings the ping-only devices (all at once, 1 s timeout) and reports which answered: the
    # answer is their online status in the portal.
    param (
        [Parameter(Mandatory = $true)]
        [string]
        $Token
    )

    if (-not $script:PingTargets -or $script:PingTargets.Count -eq 0) {
        return
    }
    $pings = Invoke-Pings -Targets $script:PingTargets -TimeoutMs 1000
    $at = Get-UnixTime
    $results = @($script:PingTargets | ForEach-Object {
            $reply = $pings[$_.Id]
            @{ id = $_.Id; up = [bool]$reply.Up; rtt = $(if ($reply.Up) { $reply.Rtt } else { $null }); at = $at }
        })
    # The requests the server wants made to the devices that answered (agents 1.37.0+, SNMP 1.39.0+, at most every minute, 4 devices).
    if ($null -eq $script:ProbeAt) { $script:ProbeAt = @{} }
    $probes = @($script:PingTargets | Where-Object { $_.Probe -and $pings[$_.Id].Up -and ((Get-UnixTime) - [long]$script:ProbeAt["$($_.Id)"]) -ge 60 } | Select-Object -First 4 | ForEach-Object {
            $script:ProbeAt["$($_.Id)"] = Get-UnixTime
            Invoke-LanProbe -Target $_
        })
    $body = @{ results = $results }
    if ($probes.Count -gt 0) { $body['probes'] = $probes }
    try {
        $response = Invoke-MdmApi -Method Post -Path 'device/pings' -Token $Token -Body $body
        if ($response.PSObject.Properties['ping_targets']) {
            Set-PingTargets -Targets $response.ping_targets
        }
    }
    catch {
        Write-AgentLog "Ping results not sent: $($_.Exception.Message)" -ErrorRecord $_
        # Not reached: the pings go into the history later (see Send-Backlog).
        if ($null -eq $_.Exception.Data['MdmStatus']) { Add-Backlog -Kind 'pings' -Items $results -Max 10000 }
    }
}

function Update-Agent {
    # Replace the installed script with the version the server serves, then restart.
    # The command carries no data: the source is always the -ServerUrl set at install time.
    param (
        $CommandId
    )

    $server = [Uri]$ServerUrl
    if ($server.Scheme -ne 'https' -and -not $server.IsLoopback) {
        Write-AgentLog 'Agent update refused: the server is not reached over HTTPS'
        [void](Send-CommandStatus -Id $CommandId -Status failed -Message 'Refused: the server is not reached over HTTPS')
        return
    }
    [void](Send-CommandStatus -Id $CommandId -Status running -Progress 10 -Message 'Downloading the agent')

    # Downloaded into memory and checked there: the bytes that are verified are the ones written.
    try {
        $client = Get-HttpClient
        $base = "$($ServerUrl.TrimEnd('/'))/agent/app.ps1"
        $bytes = $client.GetByteArrayAsync($base).GetAwaiter().GetResult()
        $signature = $client.GetStringAsync("$base.sig").GetAwaiter().GetResult().Trim()
        if (-not (Test-ServerSignature -Context 'MDM1-AGENT' -Message (Get-Sha256Hex -Bytes $bytes) -Signature $signature)) {
            throw 'the downloaded agent is not signed with the pinned server key'
        }

        $text = [System.Text.Encoding]::UTF8.GetString($bytes)
        $errors = $null
        [System.Management.Automation.Language.Parser]::ParseInput($text, [ref]$null, [ref]$errors) | Out-Null
        if ($errors -or $text -notmatch '(?m)^function Start-Agent') {
            throw 'the downloaded agent is not valid'
        }
        # Windows PowerShell reads a script without a byte order mark in the ANSI code page, not as
        # UTF-8: checked the way it will run (a character outside ASCII broke the whole file once).
        if ($PSVersionTable.PSEdition -ne 'Core') {
            $ansiErrors = $null
            [System.Management.Automation.Language.Parser]::ParseInput([System.Text.Encoding]::Default.GetString($bytes), [ref]$null, [ref]$ansiErrors) | Out-Null
            if ($ansiErrors) {
                throw "the downloaded agent does not parse in Windows PowerShell ($(@($ansiErrors)[0].Message))"
            }
        }

        # Only move forward, an older agent is never installed this way.
        $version = if ($text -match "(?m)^\`$AgentVersion = '([^']+)'") { $Matches[1] } else { $null }
        if (-not $version -or [version]$version -le [version]$AgentVersion) {
            throw "the server offers version '$version', not newer than $AgentVersion"
        }

        # Kept for the rollback (see Restart-AgentTask), confirmed by the new agent once it reached the server.
        Copy-Item -Path (Join-Path $AgentDir 'app.ps1') -Destination (Join-Path $AgentDir 'app.ps1.previous') -Force
        Write-AgentFile -Path "$AgentDir/agent-update.json" -Text (@{ from = $AgentVersion; to = $version; at = (Get-Date).ToString('o') } | ConvertTo-Json -Compress)
        # Beside it and then moved over it: a power loss in the middle of the write must not leave a half
        # script, which no rollback sees (the one that watches is started only after this).
        $new = Join-Path $AgentDir 'app.ps1.new'
        [System.IO.File]::WriteAllBytes($new, $bytes)
        Move-Item -LiteralPath $new -Destination (Join-Path $AgentDir 'app.ps1') -Force
    }
    catch {
        Write-AgentLog "Agent update failed: $($_.Exception.Message)" -ErrorRecord $_
        [void](Send-CommandStatus -Id $CommandId -Status failed -Message $_.Exception.Message)
        return
    }

    Write-AgentLog 'Agent updated, restarting'
    # The new agent reports the result when it runs (see Complete-PendingCommand).
    Save-PendingCommand -Id $CommandId -Command 'updateAgent'
    [void](Send-CommandStatus -Id $CommandId -Status running -Progress 80 -Message 'Restarting the agent')
    # systemd (Restart=always) starts the new version on Linux, the task is started again on Windows.
    Restart-AgentTask -Watch
    exit 0
}

function Send-CommandStatus {
    # Reports what a command does (agents 1.8.0+): running with an optional progress, then
    # succeeded / failed. Problems are only logged, the command itself goes on. Returns $false
    # when the server could not be reached (a finished or unknown command counts as reported).
    param (
        [Parameter(Mandatory = $true)]
        $Id,
        [Parameter(Mandatory = $true)]
        [ValidateSet('running', 'succeeded', 'failed')]
        [string]
        $Status,
        $Progress,
        [string]
        $Message,
        # An update of many packages (agents 1.22.0+): the one being installed and the finished ones.
        [string]
        $Current,
        [string[]]
        $Done
    )

    if (-not $Id -or -not $script:AgentToken) {
        return $true
    }
    $body = @{ status = $Status }
    if ($null -ne $Progress) { $body['progress'] = [int]$Progress }
    if ($Current) { $body['current'] = $Current.Substring(0, [Math]::Min(300, $Current.Length)) }
    if ($PSBoundParameters.ContainsKey('Done')) { $body['done'] = @($Done | Select-Object -Last 300) }
    if ($Message) { $body['message'] = $Message.Substring(0, [Math]::Min(1000, $Message.Length)) }
    try {
        Invoke-MdmApi -Method Post -Path "device/commands/$Id" -Token $script:AgentToken -Body $body | Out-Null
        return $true
    }
    catch {
        # The server gave the command up meanwhile (not_running) or does not know it: expected
        # (cancelled, given up, a wake finished by the woken device), not an error of the agent.
        $gone = $_.Exception.Data['MdmError'] -in 'not_running', 'Not Found'
        if ($gone) {
            Write-AgentLog "Command ${Id}: status '$Status' not reported: $($_.Exception.Message)"
        } else {
            Write-AgentLog "Command ${Id}: status '$Status' not reported: $($_.Exception.Message)" -ErrorRecord $_
        }
        return $gone
    }
}

function Save-PendingCommand {
    # A command that finishes after the agent restarts (restart, agent update): reported by the
    # agent that starts next (see Complete-PendingCommand).
    param ($Id, [string]$Command)

    Write-AgentFile -Path "$AgentDir/pending-command.json" -Text (@{ id = $Id; command = $Command; agent_version = $AgentVersion; at = (Get-Date).ToString('o') } | ConvertTo-Json -Compress)
}

function Complete-PendingCommand {
    # Returns $true when there is nothing (left) to report.
    $path = "$AgentDir/pending-command.json"
    if (-not (Test-Path -Path $path)) {
        return $true
    }
    try {
        $pending = Get-Content -Path $path -Raw -Encoding UTF8 | ConvertFrom-Json
        $reported = switch ($pending.command) {
            'restart' { Send-CommandStatus -Id $pending.id -Status succeeded -Message 'Restarted' }
            'updateAgent' {
                if ([version]$AgentVersion -gt [version]$pending.agent_version) {
                    $sent = Send-CommandStatus -Id $pending.id -Status succeeded -Message "Updated to $AgentVersion"
                    # The server is reached: no rollback (see Restart-AgentTask).
                    if ($sent) { Remove-Item -Path "$AgentDir/agent-update.json" -Force -ErrorAction SilentlyContinue }
                    $sent
                } elseif ($pending.rolled_back) {
                    Send-CommandStatus -Id $pending.id -Status failed -Message "Rolled back to ${AgentVersion}: version $($pending.rolled_back) did not report to the server within 5 minutes"
                } else {
                    Send-CommandStatus -Id $pending.id -Status failed -Message "Still version $AgentVersion after the update"
                }
            }
            default { $true }
        }
        # Right after a restart the network may not be up yet: tried again later.
        if ($reported -ne $false) {
            Remove-Item -Path $path -Force
            return $true
        }
    }
    catch {
        Write-AgentLog "Pending command: $($_.Exception.Message)" -ErrorRecord $_
        Remove-Item -Path $path -Force -ErrorAction SilentlyContinue
        return $true
    }

    return $false
}

function Test-UpdateParams {
    # installUpdate parameters, checked again on the device: only known kinds, ids of the
    # expected form (they are passed as arguments, never as code).
    param ($Params)

    foreach ($name in 'kind', 'id', 'user', 'edition', 'version', 'source', 'scope') {
        if ("$($Params.$name)" -match '[\x00-\x1f\x7f]') { throw "invalid $name" }
    }
    $kind = "$($Params.kind)"
    if (-not $UpdateKinds.ContainsKey($kind) -or "$($Params.id)" -notmatch $UpdateKinds[$kind] -or "$($Params.id)".Length -gt 200) {
        throw "invalid update '$kind' '$($Params.id)'"
    }
    if ($Params.user -and ($kind -notin 'flatpak', 'module', 'pip', 'pipx' -or "$($Params.user)" -notmatch '^[a-z_][a-z0-9_.\-]{0,31}$')) {
        throw "invalid user '$($Params.user)'"
    }
    if ($kind -eq 'module' -and ("$($Params.edition)" -notin 'Windows PowerShell', 'PowerShell 7' -or "$($Params.version)" -notmatch '^[0-9][0-9A-Za-z.\-]{0,49}$')) {
        throw "invalid module edition or version"
    }
    if ((($kind -in 'windows', 'winget', 'chrome', 'node', 'python') -and $OnLinux) -or (($kind -in 'apt', 'flatpak', 'snap') -and -not $OnLinux)) {
        throw "'$kind' updates are not available on this platform"
    }

    # winget: the source of the package in the inventory (servers before 1.12.3 do not send it), and
    # whether it is installed only for the logged-on user (SYSTEM does not see it).
    $source = if ($kind -eq 'winget' -and "$($Params.source)" -in 'winget', 'msstore') { "$($Params.source)" } else { '' }
    $scope = if ($kind -eq 'winget' -and "$($Params.scope)" -eq 'user') { 'user' } else { '' }

    return @{ kind = $kind; id = "$($Params.id)"; user = "$($Params.user)"; edition = "$($Params.edition)"; version = "$($Params.version)"; source = $source; scope = $scope }
}

function Test-WakeParams {
    # wake parameters, checked again on the device: MAC addresses and IPv4 broadcast addresses only.
    param ($Params)

    $macs = @($Params.macs | ForEach-Object { "$_" } | Where-Object { $_ -match '^[0-9A-Fa-f]{2}([:-][0-9A-Fa-f]{2}){5}\z' })
    $broadcasts = @($Params.broadcasts | ForEach-Object {
            $address = $null
            if ([System.Net.IPAddress]::TryParse("$_", [ref]$address) -and $address.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) { $address }
        })
    if ($macs.Count -eq 0 -or $macs.Count -gt 8 -or $broadcasts.Count -eq 0 -or $broadcasts.Count -gt 4) {
        throw 'invalid MAC or broadcast addresses'
    }

    return @{ Macs = $macs; Broadcasts = $broadcasts }
}

function Get-LocalNetworks {
    # The IPv4 addresses of the interfaces that are up, with their network: name, address, mask and
    # broadcast (bytes), so a packet can leave on the interface of its network.
    $networks = @()
    try {
        foreach ($interface in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
            if ($interface.OperationalStatus -ne 'Up') { continue }
            foreach ($unicast in $interface.GetIPProperties().UnicastAddresses) {
                $address = $unicast.Address
                # A mask of 0.0.0.0 would be a network of every address.
                if ($address.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork -or -not $unicast.IPv4Mask -or "$($unicast.IPv4Mask)" -eq '0.0.0.0' -or [System.Net.IPAddress]::IsLoopback($address)) { continue }
                $ip = $address.GetAddressBytes()
                $mask = $unicast.IPv4Mask.GetAddressBytes()
                $networks += @{
                    Name      = $interface.Name
                    Address   = $address
                    Mask      = $mask
                    Network   = [byte[]](0..3 | ForEach-Object { $ip[$_] -band $mask[$_] })
                    Broadcast = [System.Net.IPAddress]::new([byte[]](0..3 | ForEach-Object { ($ip[$_] -band $mask[$_]) -bor (255 -bxor $mask[$_]) }))
                }
            }
        }
    }
    catch {
        Write-AgentLog "Network interfaces not read ($($_.Exception.Message)), using the default route"
    }
    return $networks
}

function Find-LocalNetwork {
    # The local interface whose network contains the address (the longest prefix), or $null.
    param ($Networks, [System.Net.IPAddress]$Address)

    $bytes = $Address.GetAddressBytes()
    $best = $null
    $bestBits = -1
    foreach ($network in $Networks) {
        $inside = $true
        foreach ($i in 0..3) {
            if (($bytes[$i] -band $network.Mask[$i]) -ne $network.Network[$i]) { $inside = $false; break }
        }
        if (-not $inside) { continue }
        $bits = 0
        foreach ($b in $network.Mask) { $bits += [Convert]::ToString($b, 2).Replace('0', '').Length }
        if ($bits -gt $bestBits) { $best = $network; $bestBits = $bits }
    }
    return $best
}

function Get-NetworkDiscovery {
    # network_discovery in config.json: off, neighbours (the default: the ARP table goes with the
    # report) or scan (also scans on request). "none" and false mean off, as does anything else.
    param ($Config = (Get-AgentConfig))

    $level = $Config['network_discovery']
    if ($null -eq $level) { return 'neighbours' }
    if (@('off', 'none', 'false') -contains "$level") { return 'off' }
    if (@('neighbours', 'scan') -contains "$level") { return "$level".ToLowerInvariant() }
    return 'off'
}

function Get-SecurityLogsLevel {
    # security_logs in config.json: on sends the records of the security logs, anything else is off.
    # Only changed on the device (-SecurityLogs with -Install, or editing config.json).
    param ($Config = (Get-AgentConfig))

    return $(if ("$($Config['security_logs'])" -eq 'on') { 'on' } else { 'off' })
}

function Get-FileScanLevel {
    # file_scan in config.json: on looks for portable programs (executables outside the installed ones) on the fixed
    # drives of a Windows device, anything else (the default) is off. Only changed on the device (-FileScan with
    # -Install, or editing config.json).
    param ($Config = (Get-AgentConfig))

    return $(if ("$($Config['file_scan'])" -eq 'on') { 'on' } else { 'off' })
}

function Get-PortScan {
    # port_scan in config.json: on scans the ports of an address of the device's networks on request,
    # anything else (the default) is off. Only changed on the device (-PortScan, or editing config.json).
    param ($Config = (Get-AgentConfig))

    return $(if ("$($Config['port_scan'])" -eq 'on') { 'on' } else { 'off' })
}

function Get-WakeRelayLevel {
    # wake_relay in config.json: off stops the Wake-on-LAN relay (the portal's wake command is refused),
    # anything else (the default) is on. Only changed on the device (editing config.json).
    param ($Config = (Get-AgentConfig))

    return $(if ("$($Config['wake_relay'])" -eq 'off') { 'off' } else { 'on' })
}

function Get-PingOnlyLevel {
    # ping_only in config.json: off stops the pings of the ping-only devices (the targets the server gives
    # are dropped), anything else (the default) is on. Only changed on the device (editing config.json).
    param ($Config = (Get-AgentConfig))

    return $(if ("$($Config['ping_only'])" -eq 'off') { 'off' } else { 'on' })
}

function Get-DockerActionsLevel {
    # docker_actions in config.json: on lets the portal pull a newer image of a container of this device
    # (pullContainerImage). Off (the default) refuses it. Only a config the portal approved (or a legacy one) counts.
    param ($Config = (Get-AgentConfig))

    if (@('legacy', 'signed') -notcontains $script:ConfigState) { return 'off' }
    return $(if ("$($Config['docker_actions'])" -eq 'on') { 'on' } else { 'off' })
}

function Test-DockerImageOnHost {
    # True when the image is the one of a container of this device (docker ps, any state). The reference is checked
    # again here, the portal sends only what it reads from the containers.
    param (
        [Parameter(Mandatory = $true)]
        [string]
        $Image
    )

    # The same pattern as DeviceCommand::IMAGE_PATTERN (no digests).
    if ($Image -notmatch '^[a-z0-9][a-z0-9._/:-]{0,254}$') { return $false }
    if (-not (Get-Command -Name docker -CommandType Application -ErrorAction SilentlyContinue)) { return $false }
    return @((Get-DockerContainerRefs).Values | ForEach-Object { $_.Image }) -contains $Image
}

function Invoke-DockerPull {
    # Runs in a job (Start-DockerPull): docker pull of one image. Throws with docker's last line when it fails.
    param (
        [Parameter(Mandatory = $true)]
        [string]
        $Image
    )

    $output = @(docker pull $Image 2>&1)
    if ($LASTEXITCODE -ne 0) {
        throw "docker pull $Image failed: $(($output | Select-Object -Last 1))"
    }
    return ($output | Select-Object -Last 1)
}

function Start-DockerPull {
    # One pull at a time; the result is sent by Sync-DockerPull when the job is done.
    param (
        [Parameter(Mandatory = $true)]
        $CommandId,
        [Parameter(Mandatory = $true)]
        [string]
        $Image
    )

    $script:DockerPull = @{ Id = $CommandId; Image = $Image }
    $script:DockerPullJob = Start-AgentJob -Name 'docker' -Functions 'Invoke-DockerPull' -ArgumentList $Image -ScriptBlock {
        param ($Image)
        Invoke-DockerPull -Image $Image
    }
}

function Sync-DockerPull {
    # Reports the end of the pull (succeeded or failed) to the command; a new report then shows the new image state.
    if (-not $script:DockerPullJob -or $script:DockerPullJob.State -eq 'Running') { return }

    $pull = $script:DockerPull
    $state = $script:DockerPullJob.State
    $reason = $script:DockerPullJob.ChildJobs[0].JobStateInfo.Reason
    Receive-Job -Job $script:DockerPullJob -ErrorAction SilentlyContinue | Out-Null
    Remove-Job -Job $script:DockerPullJob -Force
    $script:DockerPullJob = $null
    $script:DockerPull = $null
    if ($state -eq 'Completed') {
        Write-AgentLog "Pulled $($pull.Image)"
        [void](Send-CommandStatus -Id $pull.Id -Status succeeded -Message "Pulled $($pull.Image), recreate the container to run it")
    }
    else {
        Write-AgentLog "Pull of $($pull.Image) failed: $reason"
        [void](Send-CommandStatus -Id $pull.Id -Status failed -Message "Pull failed: $reason")
    }
}

function Test-UpdateBusy {
    # True while any update source works: the update job (OS, apps, modules), a docker pull or a docker recreation. All of them
    # share ONE queue ($script:UpdateQueue): what comes while one runs, or while others wait, waits behind it.
    return [bool]($script:UpdateJob -or $script:DockerPullJob -or $script:DockerRecreateJob)
}

function Add-DockerQueue {
    # A docker task (pull, recreate) goes into the queue of all updates and runs when the ones before it are done. Returns true
    # when the task has to wait (something runs or is queued before it), false when it started at once.
    param (
        [Parameter(Mandatory = $true)]
        [string]
        $Kind,
        [Parameter(Mandatory = $true)]
        $CommandId,
        [Parameter(Mandatory = $true)]
        [string]
        $Image,
        [string]
        $Container = ''
    )

    [bool]$busy = (Test-UpdateBusy) -or $script:UpdateQueue.Count -gt 0
    $script:UpdateQueue.Enqueue(@{ Id = $CommandId; Params = $null; Kind = $Kind; Image = $Image; Container = $Container })
    Save-CommandState
    Start-NextUpdate
    return $busy
}

function Clear-DockerImageUpdate {
    # A container runs the pulled image now: the cached inventory says Update false for its image (no registry request), the report
    # is sent soon. The next collection reads it again. Returns true when the cache changed.
    param (
        [Parameter(Mandatory = $true)]
        $Inventory,
        [Parameter(Mandatory = $true)]
        [string[]]
        $Images
    )

    [bool]$changed = $false
    foreach ($item in @($Inventory.Data.docker_images)) {
        if ($Images -contains "$($item.Image)" -and $item.Update) {
            $item.Update = $false
            $changed = $true
        }
    }
    if ($changed) { Save-CachedInventory -Data $Inventory.Data -CollectedAt $Inventory.CollectedAt }
    return $changed
}

function Start-DockerTask {
    # Starts a docker task taken from the queue (Start-NextUpdate).
    param (
        [Parameter(Mandatory = $true)]
        [hashtable]
        $Task
    )

    if ($Task.Kind -eq 'pull') {
        Start-DockerPull -CommandId $Task.Id -Image $Task.Image
        [void](Send-CommandStatus -Id $Task.Id -Status running -Message "Pulling $($Task.Image)")
    }
    else {
        Start-DockerRecreate -CommandId $Task.Id -Container $Task.Container -Image $Task.Image
        [void](Send-CommandStatus -Id $Task.Id -Status running -Message "Recreating $($Task.Container)")
    }
}

function Test-DockerContainerOnHost {
    # True when a container of this device is named $Container and runs $Image (docker ps, any state). Checked again here.
    param (
        [Parameter(Mandatory = $true)]
        [string]
        $Container,
        [Parameter(Mandatory = $true)]
        [string]
        $Image
    )

    if ($Container -notmatch '^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,254}$') { return $false }
    if (-not (Get-Command -Name docker -CommandType Application -ErrorAction SilentlyContinue)) { return $false }
    [hashtable]$refs = Get-DockerContainerRefs
    return $refs.ContainsKey($Container) -and $refs[$Container].Image -eq $Image
}

function Get-DockerList {
    # The items of a field of docker inspect: none when the field is null (@($null) would be one empty item).
    # The comma keeps the array when it has one item: a plain return would unroll it, and the caller's [0] would take the first
    # character of the string ("/sbin/tini" became "/", the entrypoint of the recreated container; agents 1.48.0 to 1.53.2).
    param ($Value)

    return ,@($Value | Where-Object { $null -ne $_ })
}

function Test-DockerSameList {
    # Whether two lists of docker inspect (Entrypoint, Cmd, Env) have the same items in the same order; two empty lists are the same.
    param ($Left, $Right)

    [string[]]$a = @(Get-DockerList $Left | ForEach-Object { [string]$_ })
    [string[]]$b = @(Get-DockerList $Right | ForEach-Object { [string]$_ })
    return ($a.Count -eq $b.Count) -and (($a -join [char]0) -ceq ($b -join [char]0))
}

function Get-DockerRecreateRefusal {
    # Why a container is not recreated here (null when it can be). What the create below does not carry over is refused,
    # not recreated with a different setting: the container stays as it is.
    param ($Inspect)

    $hostConfig = $Inspect.HostConfig
    $network = "$($hostConfig.NetworkMode)"
    if ($network -eq 'host' -or $network -eq 'none' -or $network -like 'container:*') { return "network mode '$network' is not recreated" }
    foreach ($mode in @($hostConfig.PidMode, $hostConfig.IpcMode, $hostConfig.UTSMode, $hostConfig.UsernsMode)) {
        if ("$mode" -eq 'host') { return 'a host namespace is not recreated' }
    }
    if ((Get-DockerList $hostConfig.DeviceRequests).Count -gt 0) { return 'device requests (GPUs) are not recreated' }
    if ((Get-DockerList $hostConfig.VolumesFrom).Count -gt 0) { return 'volumes from another container are not recreated' }
    if ((Get-DockerList $hostConfig.Links).Count -gt 0) { return 'links are not recreated' }
    return $null
}

function Get-DockerCreateArgs {
    # The arguments of docker create that give the same container on another image (the settings of docker inspect).
    # Networks other than the first one are connected afterwards by Invoke-DockerRecreate.
    # Like Watchtower (GetCreateConfig): only what the container changed at docker run is passed. The defaults of the image it
    # runs (ImageConfig: docker image inspect of that image, $null when none is known) are not copied as settings, so the new image
    # brings its own entrypoint, command, environment, user and working directory.
    param (
        $Inspect,
        [Parameter(Mandatory = $true)]
        [string]
        $Name,
        [Parameter(Mandatory = $true)]
        [string]
        $Image,
        $ImageConfig
    )

    $config = $Inspect.Config
    $hostConfig = $Inspect.HostConfig
    $defaults = if ($null -ne $ImageConfig) { $ImageConfig } else { [pscustomobject]@{ Entrypoint = $null; Cmd = $null; Env = $null; WorkingDir = ''; User = '' } }
    [string[]]$imageEnv = @(Get-DockerList $defaults.Env | ForEach-Object { [string]$_ })
    $flags = [System.Collections.Generic.List[string]]::new()
    $flags.AddRange([string[]]@('--name', $Name))
    if ($config.Hostname -and -not ([string]$Inspect.Id).StartsWith([string]$config.Hostname)) { $flags.AddRange([string[]]@('--hostname', [string]$config.Hostname)) }
    foreach ($item in (Get-DockerList $config.Env)) { if ([string]$item -notin $imageEnv) { $flags.AddRange([string[]]@('--env', [string]$item)) } }
    foreach ($property in (Get-DockerList $config.Labels.PSObject.Properties)) { $flags.AddRange([string[]]@('--label', "$($property.Name)=$($property.Value)")) }

    $policy = $hostConfig.RestartPolicy
    if ($policy -and $policy.Name -and $policy.Name -ne 'no') {
        $flags.AddRange([string[]]@('--restart', $(if ($policy.MaximumRetryCount -gt 0) { "$($policy.Name):$($policy.MaximumRetryCount)" } else { [string]$policy.Name })))
    }

    $networks = (Get-DockerList $Inspect.NetworkSettings.Networks.PSObject.Properties.Name)
    $first = if ($networks.Count -gt 0) { $networks[0] } elseif ($hostConfig.NetworkMode) { [string]$hostConfig.NetworkMode } else { 'default' }
    if ($first -ne 'default') { $flags.AddRange([string[]]@('--network', $first)) }
    # The aliases of the network (the name of a compose service): other containers reach this one by them. The short ID is added by docker itself.
    if ($networks.Count -gt 0) {
        foreach ($alias in (Get-DockerList $Inspect.NetworkSettings.Networks.$first.Aliases)) {
            if ("$alias" -and -not ([string]$Inspect.Id).StartsWith("$alias")) { $flags.AddRange([string[]]@('--network-alias', [string]$alias)) }
        }
    }

    foreach ($property in (Get-DockerList $hostConfig.PortBindings.PSObject.Properties)) {
        $containerPort = $property.Name
        foreach ($binding in (Get-DockerList $property.Value)) {
            $ip = [string]$binding.HostIp
            $prefix = if ($ip -and $ip -ne '0.0.0.0' -and $ip -ne '::') { "${ip}:" } else { '' }
            $flags.AddRange([string[]]@('-p', "$prefix$($binding.HostPort):$containerPort"))
        }
    }
    foreach ($bind in (Get-DockerList $hostConfig.Binds)) { $flags.AddRange([string[]]@('--volume', [string]$bind)) }
    foreach ($property in (Get-DockerList $hostConfig.Tmpfs.PSObject.Properties)) { $flags.AddRange([string[]]@('--tmpfs', "$($property.Name):$($property.Value)")) }
    foreach ($device in (Get-DockerList $hostConfig.Devices)) {
        $flags.AddRange([string[]]@('--device', "$($device.PathOnHost):$($device.PathInContainer):$($device.CgroupPermissions)"))
    }
    foreach ($dns in (Get-DockerList $hostConfig.Dns)) { $flags.AddRange([string[]]@('--dns', [string]$dns)) }
    foreach ($entry in (Get-DockerList $hostConfig.ExtraHosts)) { $flags.AddRange([string[]]@('--add-host', [string]$entry)) }
    foreach ($cap in (Get-DockerList $hostConfig.CapAdd)) { $flags.AddRange([string[]]@('--cap-add', [string]$cap)) }
    foreach ($cap in (Get-DockerList $hostConfig.CapDrop)) { $flags.AddRange([string[]]@('--cap-drop', [string]$cap)) }
    foreach ($option in (Get-DockerList $hostConfig.SecurityOpt)) { $flags.AddRange([string[]]@('--security-opt', [string]$option)) }
    if ($hostConfig.Privileged) { $flags.Add('--privileged') }
    if ($hostConfig.ReadonlyRootfs) { $flags.Add('--read-only') }
    if ($hostConfig.Memory -gt 0) { $flags.AddRange([string[]]@('--memory', "$($hostConfig.Memory)b")) }
    if ($hostConfig.NanoCpus -gt 0) { $flags.AddRange([string[]]@('--cpus', ([double]$hostConfig.NanoCpus / 1e9).ToString([System.Globalization.CultureInfo]::InvariantCulture))) }
    $logType = "$($hostConfig.LogConfig.Type)"
    if ($logType) { $flags.AddRange([string[]]@('--log-driver', $logType)) }
    foreach ($property in (Get-DockerList $hostConfig.LogConfig.Config.PSObject.Properties)) { $flags.AddRange([string[]]@('--log-opt', "$($property.Name)=$($property.Value)")) }

    if ($config.User -and [string]$config.User -ne [string]$defaults.User) { $flags.AddRange([string[]]@('--user', [string]$config.User)) }
    if ($config.WorkingDir -and [string]$config.WorkingDir -ne [string]$defaults.WorkingDir) { $flags.AddRange([string[]]@('--workdir', [string]$config.WorkingDir)) }
    if ($config.Tty) { $flags.Add('--tty') }
    if ($config.OpenStdin) { $flags.Add('--interactive') }
    if ($config.StopSignal) { $flags.AddRange([string[]]@('--stop-signal', [string]$config.StopSignal)) }

    $health = $config.Healthcheck
    if ($health -and $health.Test) {
        $test = (Get-DockerList $health.Test)
        if ($test[0] -eq 'NONE') { $flags.AddRange([string[]]@('--no-healthcheck')) }
        else {
            $command = if ($test[0] -eq 'CMD-SHELL') { $test[1] } else { ($test | Select-Object -Skip 1) -join ' ' }
            $flags.AddRange([string[]]@('--health-cmd', [string]$command))
            foreach ($pair in @(@('--health-interval', $health.Interval), @('--health-timeout', $health.Timeout), @('--health-start-period', $health.StartPeriod))) {
                if ($pair[1] -gt 0) { $flags.AddRange([string[]]@($pair[0], "$([math]::Round($pair[1] / 1e9, 3))s")) }
            }
            if ($health.Retries -gt 0) { $flags.AddRange([string[]]@('--health-retries', [string]$health.Retries)) }
        }
    }

    # Entrypoint and command, only when they differ from the image (Watchtower: a changed entrypoint takes the whole command with it).
    # The entrypoint is one program for docker's flag; the rest of its list is the first of the command.
    $entrypoint = (Get-DockerList $config.Entrypoint)
    $command = (Get-DockerList $config.Cmd)
    $entrypointChanged = -not (Test-DockerSameList $entrypoint $defaults.Entrypoint)
    $commandChanged = $entrypointChanged -or -not (Test-DockerSameList $command $defaults.Cmd)
    [System.Collections.Generic.List[string]]$words = @()
    if ($entrypointChanged) {
        # An empty entrypoint is set as an empty flag value: the image has one and the container must not.
        if ($entrypoint.Count -gt 0) {
            $flags.AddRange([string[]]@('--entrypoint', [string]$entrypoint[0]))
            $words.AddRange([string[]]@($entrypoint | Select-Object -Skip 1 | ForEach-Object { [string]$_ }))
        } else {
            $flags.AddRange([string[]]@('--entrypoint', ''))
        }
    }
    if ($commandChanged) { $words.AddRange([string[]]@($command | ForEach-Object { [string]$_ })) }
    $flags.Add($Image)
    $flags.AddRange([string[]]$words.ToArray())

    return [string[]]$flags.ToArray()
}

function Get-DockerOutputText {
    # What docker said, as one line for the message of a command: every non-empty line (the reason is usually not the last one:
    # "Error response from daemon: ..." comes before "Error: failed to start containers"), at most 600 characters.
    param ($Output)

    [string]$text = (@($Output | ForEach-Object { "$_".Trim() } | Where-Object { $_ }) -join ' | ')
    if ($text.Length -gt 600) { return $text.Substring(0, 600) + '...' }
    return $text
}

function Restore-DockerContainer {
    # Puts the old container back under its name (after a failed recreation), started again when it was running.
    param (
        [Parameter(Mandatory = $true)]
        [string]
        $Name,
        [Parameter(Mandatory = $true)]
        [string]
        $Backup,
        [bool]
        $WasRunning
    )

    docker rm --force $Name 2>&1 | Out-Null
    docker rename $Backup $Name 2>&1 | Out-Null
    if ($WasRunning) { docker start $Name 2>&1 | Out-Null }
}

function Invoke-DockerRecreate {
    # Runs in a job (Start-DockerRecreate): recreates ONE container on the image it was pulled to, the way Watchtower does:
    # stop it, rename it to a backup, create the new one with the same settings, start it, and check that it runs the new
    # image. When anything fails the backup is put back under the name and the update failed. The backup is removed only
    # after the new container runs. A container of a stack is recreated alone (no compose command: the other containers of
    # the stack stay as they are).
    param (
        [Parameter(Mandatory = $true)]
        [string]
        $Container,
        [Parameter(Mandatory = $true)]
        [string]
        $Image
    )

    $found = @(docker inspect $Container 2>$null)
    if ($LASTEXITCODE -ne 0 -or $found.Count -eq 0) { throw "No container $Container on this device" }
    # The pulled image can be gone (pruned, or pulled on another host of a shared daemon): pull it again before the container is touched.
    $local = @(docker image inspect --format '{{.Id}}' $Image 2>$null)
    if ($LASTEXITCODE -ne 0 -or $local.Count -eq 0) {
        $fetched = @(docker pull $Image 2>&1)
        if ($LASTEXITCODE -ne 0) { throw "the image $Image is not on this device and docker pull failed: $(($fetched | Select-Object -Last 1))" }
    }
    $inspect = ($found -join "`n" | ConvertFrom-Json)[0]
    $refusal = Get-DockerRecreateRefusal -Inspect $inspect
    if ($refusal) { throw "$Container is not recreated by the agent: $refusal" }
    # The defaults of the image the container runs now (Watchtower reads both images): checked before the container is touched.
    $ranImage = @(docker image inspect $inspect.Image 2>$null)
    if ($LASTEXITCODE -ne 0 -or $ranImage.Count -eq 0) { throw "the image $($inspect.Image) that $Container runs is not on this device, its defaults cannot be compared" }
    $imageConfig = ($ranImage -join "`n" | ConvertFrom-Json)[0].Config

    $name = ([string]$inspect.Name).TrimStart('/')
    $wasRunning = [bool]$inspect.State.Running
    $backup = "$name.mdm-old"
    $createArgs = Get-DockerCreateArgs -Inspect $inspect -Name $name -Image $Image -ImageConfig $imageConfig
    $extraNetworks = @($inspect.NetworkSettings.Networks.PSObject.Properties.Name | Select-Object -Skip 1)

    if ($wasRunning) { docker stop $name 2>&1 | Out-Null }
    $renamed = docker rename $name $backup 2>&1
    if ($LASTEXITCODE -ne 0) {
        if ($wasRunning) { docker start $name 2>&1 | Out-Null }
        throw "could not set $name aside: $(Get-DockerOutputText $renamed)"
    }

    $created = @(docker create @createArgs 2>&1)
    if ($LASTEXITCODE -ne 0) {
        Restore-DockerContainer -Name $name -Backup $backup -WasRunning $wasRunning
        throw "docker create failed: $(Get-DockerOutputText $created)"
    }
    foreach ($network in $extraNetworks) {
        [System.Collections.Generic.List[string]]$connectArgs = @('network', 'connect')
        foreach ($alias in (Get-DockerList $inspect.NetworkSettings.Networks.$network.Aliases)) {
            if ("$alias" -and -not ([string]$inspect.Id).StartsWith("$alias")) { $connectArgs.AddRange([string[]]@('--alias', [string]$alias)) }
        }
        $connectArgs.AddRange([string[]]@($network, $name))
        $connected = @(docker @connectArgs 2>&1)
        if ($LASTEXITCODE -ne 0) {
            Restore-DockerContainer -Name $name -Backup $backup -WasRunning $wasRunning
            throw "could not connect $name to the network ${network}: $(Get-DockerOutputText $connected)"
        }
    }
    if ($wasRunning) {
        $started = @(docker start $name 2>&1)
        if ($LASTEXITCODE -ne 0) {
            # The end of its log (an entrypoint that stops at once says why there), taken before the container is removed.
            [string]$logText = Get-DockerOutputText @(docker logs --tail 5 $name 2>&1)
            [string]$why = Get-DockerOutputText $started
            Restore-DockerContainer -Name $name -Backup $backup -WasRunning $wasRunning
            throw "the new container did not start: $why$(if ($logText) { " (its log: $logText)" })"
        }
    }

    $state = @(docker inspect --format '{{.Image}} {{.State.Running}}' $name 2>$null)
    $wanted = @(docker image inspect --format '{{.Id}}' $Image 2>$null)
    $parts = "$($state[0])" -split ' '
    $runsNew = $wanted.Count -gt 0 -and $parts.Count -ge 2 -and $parts[0] -eq $wanted[0] -and ($parts[1] -eq 'true' -or -not $wasRunning)
    if (-not $runsNew) {
        docker rm --force $name 2>&1 | Out-Null
        Restore-DockerContainer -Name $name -Backup $backup -WasRunning $wasRunning
        throw "$name does not run $Image after the recreation, the old container is back"
    }

    docker rm $backup 2>&1 | Out-Null
    return "$name runs $Image"
}

function Start-DockerRecreate {
    # One recreation at a time; the result is sent by Sync-DockerRecreate when the job is done.
    param (
        [Parameter(Mandatory = $true)]
        $CommandId,
        [Parameter(Mandatory = $true)]
        [string]
        $Container,
        [Parameter(Mandatory = $true)]
        [string]
        $Image
    )

    $script:DockerRecreate = @{ Id = $CommandId; Container = $Container; Image = $Image }
    $script:DockerRecreateJob = Start-AgentJob -Name 'docker' -Functions 'Invoke-DockerRecreate', 'Get-DockerRecreateRefusal', 'Get-DockerCreateArgs', 'Get-DockerList', 'Test-DockerSameList', 'Get-DockerOutputText', 'Restore-DockerContainer' -ArgumentList $Container, $Image -ScriptBlock {
        param ($Container, $Image)
        Invoke-DockerRecreate -Container $Container -Image $Image
    }
}

function Sync-DockerRecreate {
    # Reports the end of the recreation (succeeded when the container runs the image, else failed) to the command.
    if (-not $script:DockerRecreateJob -or $script:DockerRecreateJob.State -eq 'Running') { return }

    $job = $script:DockerRecreate
    $state = $script:DockerRecreateJob.State
    $reason = $script:DockerRecreateJob.ChildJobs[0].JobStateInfo.Reason
    Receive-Job -Job $script:DockerRecreateJob -ErrorAction SilentlyContinue | Out-Null
    Remove-Job -Job $script:DockerRecreateJob -Force
    $script:DockerRecreateJob = $null
    $script:DockerRecreate = $null
    if ($state -eq 'Completed') {
        Write-AgentLog "Recreated $($job.Container) on $($job.Image)"
        # The image update of the list is read from the inventory (collected every 6 hours): it would show the update until then.
        if ($null -eq $script:DockerRecreatedImages) { $script:DockerRecreatedImages = [System.Collections.Generic.List[string]]::new() }
        $script:DockerRecreatedImages.Add([string]$job.Image)
        [void](Send-CommandStatus -Id $job.Id -Status succeeded -Message "Recreated $($job.Container), running $($job.Image)")
    }
    else {
        Write-AgentLog "Recreation of $($job.Container) failed: $reason"
        [void](Send-CommandStatus -Id $job.Id -Status failed -Message "Recreation failed: $reason")
    }
}

function Test-UnicastMac {
    param ([string]$Mac)

    if ($Mac -notmatch '^[0-9A-Fa-f]{2}([:-][0-9A-Fa-f]{2}){5}$' -or $Mac -match '^(00[:-]){5}00$') { return $false }
    # The lowest bit of the first byte marks broadcast and multicast addresses.
    return ([Convert]::ToInt32($Mac.Substring(0, 2), 16) -band 1) -eq 0
}

function Get-Neighbours {
    # The IPv4 neighbours of the interfaces (the ARP table): @{ Ip; Mac; State; Hostname }, the names
    # from the last scan (reverse DNS). Entries that did not answer (failed, incomplete) are left
    # out; State is fresh (confirmed lately) or stale (kept from before: after a change of address
    # the old one can stay for hours, the server does not move a device back to it).
    $entries = @()
    if ($OnLinux) {
        $raw = try { (& ip -j -4 neigh show 2>$null) -join "`n" } catch { '' }
        if ($raw.Trim()) {
            foreach ($entry in @($raw | ConvertFrom-Json | ForEach-Object { $_ })) {
                $state = @($entry.state)
                if (-not $entry.lladdr -or $state -contains 'FAILED' -or $state -contains 'INCOMPLETE') { continue }
                $entries += @{ Ip = "$($entry.dst)"; Mac = "$($entry.lladdr)"; State = if ($state -contains 'STALE' -or $state -contains 'NOARP') { 'stale' } else { 'fresh' } }
            }
        } elseif (Test-Path -Path /proc/net/arp) {
            # Without iproute2's JSON (BusyBox): IP, type, flags (0x2 complete), MAC, mask, device.
            foreach ($line in @(Get-Content -Path /proc/net/arp | Select-Object -Skip 1)) {
                $fields = @($line -split '\s+')
                if ($fields.Count -ge 4 -and $fields[2] -eq '0x2') { $entries += @{ Ip = $fields[0]; Mac = $fields[3] } }
            }
        }
    } else {
        foreach ($entry in @(Get-NetNeighbor -AddressFamily IPv4 -ErrorAction SilentlyContinue)) {
            if ($entry.LinkLayerAddress -and @('Reachable', 'Stale', 'Delay', 'Probe') -contains "$($entry.State)") {
                $entries += @{ Ip = "$($entry.IPAddress)"; Mac = "$($entry.LinkLayerAddress)"; State = if ("$($entry.State)" -eq 'Stale') { 'stale' } else { 'fresh' } }
            }
        }
    }
    $names = Get-ScanNames
    $seen = @{}
    $neighbours = @()
    foreach ($entry in $entries) {
        if ($seen.ContainsKey($entry.Ip) -or -not (Test-UnicastMac -Mac $entry.Mac)) { continue }
        $seen[$entry.Ip] = $true
        $entry['Hostname'] = $names[$entry.Ip]
        $neighbours += $entry
        if ($neighbours.Count -ge 512) { break }
    }
    return $neighbours
}

function Get-ScanNames {
    # ip => name of the devices the last scans found (reverse DNS), kept for a week.
    $names = @{}
    $path = Join-Path $AgentDir 'scan-names.json'
    if (-not (Test-Path -Path $path)) { return $names }
    try {
        $saved = Get-Content -Path $path -Raw -Encoding UTF8 | ConvertFrom-Json
        foreach ($property in $saved.PSObject.Properties) {
            if ([DateTime]::Parse($property.Value.at) -gt (Get-Date).AddDays(-7)) { $names[$property.Name] = "$($property.Value.name)" }
        }
    }
    catch {
        Write-AgentLog "Scan names not read: $($_.Exception.Message)"
    }
    return $names
}

function Save-ScanNames {
    param ([hashtable]$Names)

    $path = Join-Path $AgentDir 'scan-names.json'
    $all = @{}
    foreach ($entry in (Get-ScanNames).GetEnumerator()) { $all[$entry.Key] = @{ name = $entry.Value; at = (Get-Date).ToString('o') } }
    foreach ($entry in $Names.GetEnumerator()) { $all[$entry.Key] = @{ name = "$($entry.Value)"; at = (Get-Date).ToString('o') } }
    Write-AgentFile -Path $path -Text ($all | ConvertTo-Json -Depth 3 -Compress)
}

function Test-ScanParams {
    # scanNetwork: the network (a.b.c.d/prefix, /22 to /30) must be the network of one of the
    # interfaces that are up. Returns @{ Cidr; Interface; Hosts }.
    param ($Params)

    $cidr = "$($Params.cidr)"
    if ($cidr -notmatch '^(\d{1,3}(\.\d{1,3}){3})/(\d{1,2})$') { throw "not a network: '$cidr'" }
    $prefix = [int]$Matches[3]
    if ($prefix -lt 22 -or $prefix -gt 30) { throw "only networks from /22 to /30 are scanned, not /$prefix" }
    foreach ($network in Get-LocalNetworks) {
        $bits = 0
        foreach ($b in $network.Mask) { $bits += [Convert]::ToString($b, 2).Replace('0', '').Length }
        if ("$([System.Net.IPAddress]::new([byte[]]$network.Network))/$bits" -eq $cidr) {
            return @{ Cidr = $cidr; Interface = $network.Name; Hosts = [Math]::Pow(2, 32 - $prefix) - 2 }
        }
    }
    throw "$cidr is not a network of this device's interfaces"
}

function Test-InNetwork {
    param ([string]$Cidr, [string]$Address)

    $parts = $Cidr -split '/'
    $ip = [System.Net.IPAddress]::None
    if (-not [System.Net.IPAddress]::TryParse($Address, [ref]$ip) -or $ip.AddressFamily -ne 'InterNetwork') { return $false }
    $bytes = $ip.GetAddressBytes()
    $network = [System.Net.IPAddress]::Parse($parts[0]).GetAddressBytes()
    $bits = [int]$parts[1]
    foreach ($i in 0..3) {
        $take = [Math]::Max(0, [Math]::Min(8, $bits - 8 * $i))
        $mask = (0xFF -shl (8 - $take)) -band 0xFF
        if (($bytes[$i] -band $mask) -ne ($network[$i] -band $mask)) { return $false }
    }
    return $true
}

function Invoke-NetworkSweep {
    # In the scan job: pings every address of the network (128 at once, 700 ms each), which also
    # fills the ARP table with every device that answers ARP (firewalls drop the ping, not ARP).
    # Writes @{ Progress; Found } after each batch, then @{ Done; Up; Names } (reverse DNS, 3 s).
    param ([string]$Cidr, [int]$TimeoutMs = 700, [int]$Batch = 128)

    $parts = $Cidr -split '/'
    $base = [System.Net.IPAddress]::Parse($parts[0]).GetAddressBytes()
    [Array]::Reverse($base)
    $start = [BitConverter]::ToUInt32($base, 0)
    $count = [int][Math]::Pow(2, 32 - [int]$parts[1])
    $hosts = @(for ($i = 1; $i -lt $count - 1; $i++) {
            $bytes = [BitConverter]::GetBytes([uint32]($start + $i))
            [Array]::Reverse($bytes)
            [System.Net.IPAddress]::new($bytes)
        })
    $up = New-Object System.Collections.ArrayList
    for ($offset = 0; $offset -lt $hosts.Count; $offset += $Batch) {
        $runs = @($hosts[$offset..([Math]::Min($hosts.Count, $offset + $Batch) - 1)] | ForEach-Object {
                $ping = New-Object System.Net.NetworkInformation.Ping
                @{ Ip = "$_"; Ping = $ping; Task = $ping.SendPingAsync($_, $TimeoutMs) }
            })
        foreach ($run in $runs) {
            try { [void]$run.Task.Wait($TimeoutMs + 1000) } catch { }
            if ($run.Task.Status -eq 'RanToCompletion' -and "$($run.Task.Result.Status)" -eq 'Success') { [void]$up.Add($run.Ip) }
            $run.Ping.Dispose()
        }
        [PSCustomObject]@{ Progress = [int](($offset + $runs.Count) * 90 / $hosts.Count); Found = $up.Count }
    }
    $lookups = @($up | ForEach-Object { @{ Ip = $_; Task = [System.Net.Dns]::GetHostEntryAsync($_) } })
    $deadline = (Get-Date).AddSeconds(3)
    $names = @{}
    foreach ($lookup in $lookups) {
        $left = [Math]::Max(0, [int]($deadline - (Get-Date)).TotalMilliseconds)
        try {
            if ($lookup.Task.Wait($left) -and $lookup.Task.Result.HostName -and $lookup.Task.Result.HostName -ne $lookup.Ip) { $names[$lookup.Ip] = $lookup.Task.Result.HostName }
        }
        catch { }
    }
    [PSCustomObject]@{ Done = $true; Up = @($up); Names = $names }
}

function Start-NetworkScan {
    param ($CommandId, $Scan)

    $script:ScanJob = Start-AgentJob -Name 'scan' -Functions 'Invoke-NetworkSweep' -ArgumentList $Scan.Cidr -ScriptBlock {
        param ($Cidr)
        Invoke-NetworkSweep -Cidr $Cidr
    }
    $script:ScanCommand = @{ Id = $CommandId; Cidr = $Scan.Cidr; Interface = $Scan.Interface; Hosts = $Scan.Hosts; Result = $null; ProgressSent = Get-Date }
}

function Sync-NetworkScan {
    # The scan job's progress goes to the server; when it is done the names are kept and the
    # result waits for the next report (sent right away), which carries the ARP table. Returns
    # $true when the report should go now.
    if (-not $script:ScanJob) { return $false }
    $scan = $script:ScanCommand
    foreach ($item in @(Receive-Job -Job $script:ScanJob -ErrorAction SilentlyContinue)) {
        if ($item.Done) { $scan.Result = $item } elseif ($null -ne $item.Progress) { $scan.Last = $item }
    }
    if ($scan.Last -and ((Get-Date) - $scan.ProgressSent).TotalSeconds -ge 3) {
        $scan.ProgressSent = Get-Date
        [void](Send-CommandStatus -Id $scan.Id -Status running -Progress $scan.Last.Progress -Message "Pinging the $($scan.Hosts) addresses of $($scan.Cidr) from $($scan.Interface): $($scan.Last.Found) answered")
    }
    if ($script:ScanJob.State -eq 'Running') { return $false }

    $reason = $script:ScanJob.ChildJobs[0].JobStateInfo.Reason
    Remove-Job -Job $script:ScanJob -Force
    $script:ScanJob = $null
    if (-not $scan.Result) {
        Write-AgentLog "Network scan of $($scan.Cidr) failed: $reason" -IsError
        [void](Send-CommandStatus -Id $scan.Id -Status failed -Message "Scan failed: $reason")
        $script:ScanCommand = $null
        return $false
    }
    $names = @{}
    if ($scan.Result.Names) { foreach ($entry in $scan.Result.Names.GetEnumerator()) { $names["$($entry.Key)"] = "$($entry.Value)" } }
    Save-ScanNames -Names $names
    $inTable = @(Get-Neighbours | Where-Object { Test-InNetwork -Cidr $scan.Cidr -Address $_.Ip }).Count
    $answered = @($scan.Result.Up).Count
    Write-AgentLog "Network scan of $($scan.Cidr): $answered answered the ping, $inTable in the ARP table"
    $scan.Message = "$answered answered the ping, $inTable in the ARP table ($($scan.Hosts) addresses from $($scan.Interface))"
    [void](Send-CommandStatus -Id $scan.Id -Status running -Progress 95 -Message 'Sending what was found')
    return $true
}

function Complete-NetworkScan {
    # After the report with the ARP table: the scan is done (or failed with the report).
    param ([string]$Failure)

    $scan = $script:ScanCommand
    if (-not $scan -or -not $scan.Message) { return }
    if ($Failure) {
        [void](Send-CommandStatus -Id $scan.Id -Status failed -Message "Scanned, but the report failed: $Failure")
    } else {
        [void](Send-CommandStatus -Id $scan.Id -Status succeeded -Message $scan.Message)
    }
    $script:ScanCommand = $null
}

# The common TCP ports scanned when a scanPorts command carries no port list.
$script:DefaultScanPorts = @(
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 161, 389, 443, 445, 465, 587, 631, 636,
    993, 995, 1433, 1521, 1723, 1883, 2049, 2375, 2376, 3000, 3306, 3389, 5000, 5060, 5432,
    5601, 5900, 5985, 5986, 6379, 7070, 8000, 8008, 8080, 8086, 8096, 8123, 8443, 8883, 9000,
    9090, 9100, 9200, 11211, 27017
)

function Test-PortScanParams {
    # scanPorts: the address must be a host of a network of one of the interfaces that are up (not
    # the device's own address, nor the network or broadcast address). "all" scans every port
    # (1-65535), a list scans those ports, otherwise the default common ports. Returns
    # @{ Ip; Ports; Interface; Full }.
    param ($Params)

    $ip = "$($Params.ip)"
    $parsed = [System.Net.IPAddress]::None
    if (-not [System.Net.IPAddress]::TryParse($ip, [ref]$parsed) -or $parsed.AddressFamily -ne 'InterNetwork') { throw "not an IPv4 address: '$ip'" }
    $networks = Get-LocalNetworks
    $network = Find-LocalNetwork -Networks $networks -Address $parsed
    if (-not $network) { throw "$ip is not in a network of this device's interfaces" }
    if ($parsed.Equals($network.Address)) { throw "$ip is this device's own address" }
    $networkAddress = [System.Net.IPAddress]::new([byte[]]$network.Network)
    if ($parsed.Equals($networkAddress) -or $parsed.Equals($network.Broadcast)) { throw "$ip is the network or broadcast address" }
    $full = "$($Params.all)" -in 'true', '1', 'all'
    $ports = if ($full) {
        1..65535
    } elseif ($Params.ports) {
        @($Params.ports | ForEach-Object { try { [int]$_ } catch { $null } } | Where-Object { $_ -ge 1 -and $_ -le 65535 } | Select-Object -Unique)
    } else {
        $script:DefaultScanPorts
    }
    if ($ports.Count -eq 0) { throw 'no ports to scan' }
    if ($ports.Count -gt 65535) { throw "too many ports ($($ports.Count)), at most 65535" }
    return @{ Ip = $ip; Ports = @($ports); Interface = $network.Name; Full = $full }
}

function Read-StreamText {
    # Reads up to $Max bytes the service offers, within a short deadline, as printable text (control
    # characters dropped). Used only to look at what a port returns; nothing is interpreted or run.
    param ($Stream, [int]$Max = 4096, [int]$TimeoutMs = 1000)

    try { $Stream.ReadTimeout = $TimeoutMs } catch { }
    $buffer = New-Object byte[] 4096
    $out = New-Object System.IO.MemoryStream
    $deadline = (Get-Date).AddMilliseconds($TimeoutMs * 2 + 500)
    try {
        while ($out.Length -lt $Max -and (Get-Date) -lt $deadline) {
            $read = $Stream.Read($buffer, 0, [Math]::Min($buffer.Length, $Max - $out.Length))
            if ($read -le 0) { break }
            $out.Write($buffer, 0, $read)
        }
    }
    catch { }
    if ($out.Length -eq 0) { return $null }
    $text = [System.Text.Encoding]::ASCII.GetString($out.ToArray())
    return ($text -replace '[^\x09\x0A\x0D\x20-\x7E]', '').Trim()
}

function Get-HttpSummary {
    # The Server header, the page <title> (or the status) and passive observations from an HTTP
    # response. Only reads the response; it never reflects anything back into a request.
    param ([string]$Response, [switch]$Tls)

    $headerBlock = ($Response -split "`r?`n`r?`n", 2)[0]
    $lines = @($headerBlock -split "`r?`n")
    $server = $null
    foreach ($line in $lines) {
        if ($line -match '^(?i)server:\s*(.+)$') { $server = $Matches[1].Trim(); break }
    }
    $status = ($lines[0] -replace '^HTTP/\d(\.\d)?\s*', '').Trim()
    $title = if ($Response -match '(?is)<title[^>]*>(.*?)</title>') { ($Matches[1] -replace '\s+', ' ').Trim() } else { $null }
    $parts = @()
    if ($server) { $parts += "Server: $server" }
    if ($title) { $parts += "title: $title" } elseif ($status) { $parts += "HTTP $status" }
    $findings = @()
    $lower = $headerBlock.ToLowerInvariant()
    # Structured flags for the server-side rules: whether each security header is present. HSTS is
    # only meaningful over TLS, so on plain HTTP it is reported present (not missing).
    $hsts = (-not $Tls) -or ($lower -match '(?m)^strict-transport-security:')
    $csp = [bool]($lower -match '(?m)^content-security-policy:')
    $xframe = [bool]($lower -match '(?m)^x-frame-options:')
    if ($Tls -and $lower -notmatch '(?m)^strict-transport-security:') { $findings += 'no HSTS header' }
    if (-not $csp) { $findings += 'no Content-Security-Policy header' }
    if (-not $xframe) { $findings += 'no X-Frame-Options header' }
    if (-not $Tls) { $findings += 'serves HTTP without TLS' }
    return @{ Banner = ($parts -join '; '); Findings = $findings; Server = $server; Title = $title; Hsts = [bool]$hsts; Csp = $csp; XFrameOptions = $xframe }
}

function Invoke-PortSweep {
    # In the scan job: which of the ports accept a TCP connection, and for each open one what the
    # service returns on its own (a banner, the HTTP Server header and title, the TLS certificate,
    # or the common service name of the port). Sends only a single standard HTTP GET where it helps
    # identify a web server; no payloads go to the services. A large sweep (a full 1-65535 scan)
    # connects in bigger batches with a shorter timeout. Writes @{ Progress; Found } per batch, then
    # @{ Done; Open; Findings }.
    param ([string]$Ip, [int[]]$Ports, [int]$ConnectTimeoutMs, [int]$ReadTimeoutMs = 1500, [int]$Batch)

    $httpPorts = @(80, 81, 591, 3000, 5000, 5601, 7070, 8000, 8008, 8080, 8086, 8096, 8123, 9090)
    $tlsPorts = @(443, 465, 636, 989, 990, 993, 995, 5986, 8443, 9443)
    # Common TCP services, to name a port that answers but offers no banner.
    $wellKnown = @{
        21 = 'ftp'; 22 = 'ssh'; 23 = 'telnet'; 25 = 'smtp'; 53 = 'dns'; 110 = 'pop3'; 111 = 'rpcbind';
        135 = 'msrpc'; 139 = 'netbios'; 143 = 'imap'; 161 = 'snmp'; 389 = 'ldap'; 445 = 'smb';
        465 = 'smtps'; 514 = 'syslog'; 515 = 'printer'; 587 = 'submission'; 631 = 'ipp'; 636 = 'ldaps';
        993 = 'imaps'; 995 = 'pop3s'; 1433 = 'mssql'; 1521 = 'oracle'; 1723 = 'pptp'; 1883 = 'mqtt';
        2049 = 'nfs'; 2375 = 'docker'; 2376 = 'docker-tls'; 3306 = 'mysql'; 3389 = 'rdp'; 5060 = 'sip';
        5432 = 'postgresql'; 5900 = 'vnc'; 5985 = 'winrm'; 5986 = 'winrm-tls'; 6379 = 'redis';
        8883 = 'mqtt-tls'; 9100 = 'jetdirect'; 9200 = 'elasticsearch'; 11211 = 'memcached'; 27017 = 'mongodb'
    }
    # A full scan (many ports) connects wider and faster; a short list stays gentle.
    if (-not $Batch) { $Batch = if ($Ports.Count -gt 1024) { 256 } else { 64 } }
    if (-not $ConnectTimeoutMs) { $ConnectTimeoutMs = if ($Ports.Count -gt 1024) { 500 } else { 1000 } }

    $open = New-Object System.Collections.ArrayList
    for ($offset = 0; $offset -lt $Ports.Count; $offset += $Batch) {
        $slice = @($Ports[$offset..([Math]::Min($Ports.Count, $offset + $Batch) - 1)])
        $runs = @($slice | ForEach-Object {
                $client = New-Object System.Net.Sockets.TcpClient
                @{ Port = $_; Client = $client; Task = $client.ConnectAsync($Ip, $_) }
            })
        # Wait for the whole batch at once (bounded by the timeout), not each port in turn: a
        # filtered host drops SYNs, so a per-port wait would take timeout x batch size.
        try { [void][System.Threading.Tasks.Task]::WaitAll(@($runs.Task), $ConnectTimeoutMs) } catch { }
        foreach ($run in $runs) {
            if ($run.Task.Status -eq 'RanToCompletion' -and $run.Client.Connected) { [void]$open.Add($run.Port) }
            try { $run.Client.Close() } catch { }
        }
        [PSCustomObject]@{ Progress = [int](($offset + $slice.Count) * 80 / $Ports.Count); Found = $open.Count }
    }

    $results = @()
    $findings = New-Object System.Collections.ArrayList
    foreach ($port in @($open | Sort-Object)) {
        $service = $null
        $banner = $null
        $isTls = $tlsPorts -contains $port
        # Structured per-port facts for the server-side detection rules (booleans default to the
        # "nothing wrong" value, so a port with no web/TLS layer does not look like a finding).
        $tls = $false; $http = $false; $tlsFailed = $false; $certSelfSigned = $false; $certExpired = $false
        $server = $null; $title = $null; $hsts = $true; $csp = $true; $xframe = $true
        $client = New-Object System.Net.Sockets.TcpClient
        try {
            $connect = $client.ConnectAsync($Ip, $port)
            if (-not $connect.Wait($ConnectTimeoutMs) -or -not $client.Connected) { throw 'not reachable the second time' }
            $client.ReceiveTimeout = $ReadTimeoutMs
            $stream = $client.GetStream()
            if ($isTls) {
                try {
                    $ssl = New-Object System.Net.Security.SslStream($stream, $false, ([System.Net.Security.RemoteCertificateValidationCallback] { param($sndr, $crt, $chn, $err) $true }))
                    $ssl.AuthenticateAsClient($Ip)
                    $stream = $ssl
                    $service = 'https'
                    $tls = $true
                    if ($ssl.RemoteCertificate) {
                        $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($ssl.RemoteCertificate)
                        $subject = $cert.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
                        if ($subject) { $banner = "TLS: $subject" }
                        if ($cert.NotAfter -lt (Get-Date)) { $certExpired = $true; [void]$findings.Add("Port ${port}: TLS certificate expired $($cert.NotAfter.ToString('yyyy-MM-dd'))") }
                        if ($cert.Subject -eq $cert.Issuer) { $certSelfSigned = $true; [void]$findings.Add("Port ${port}: self-signed TLS certificate") }
                    }
                }
                catch {
                    $service = 'tls?'
                    $tlsFailed = $true
                    [void]$findings.Add("Port ${port}: TLS handshake failed")
                }
            }
            # Services that greet on connect (SSH, FTP, SMTP, IMAP, POP3): read their banner (its
            # first line). A server that speaks HTTP unasked on an off-list port is summarized too.
            if (-not $isTls -and $httpPorts -notcontains $port) {
                $peek = Read-StreamText -Stream $stream -Max 2048 -TimeoutMs 700
                if ($peek -match '^HTTP/') {
                    $service = 'http'
                    $http = $true
                    $httpSum = Get-HttpSummary -Response $peek
                    $banner = $httpSum.Banner
                    $server = $httpSum.Server; $title = $httpSum.Title; $hsts = $httpSum.Hsts; $csp = $httpSum.Csp; $xframe = $httpSum.XFrameOptions
                    foreach ($f in $httpSum.Findings) { [void]$findings.Add("Port ${port}: $f") }
                }
                elseif ($peek) {
                    $banner = @($peek -split "`r?`n" | Where-Object { $_.Trim() })[0]
                    $service = switch -Regex ($peek) {
                        '^SSH-' { 'ssh'; break }
                        '(?i)^220.*ftp' { 'ftp'; break }
                        '(?i)^220.*smtp|^220 ' { 'smtp'; break }
                        '(?i)^\*\s*OK.*imap' { 'imap'; break }
                        '^\+OK' { 'pop3'; break }
                        default { $null }
                    }
                }
            }
            # No banner yet and a web port: a single standard GET, then read the headers and title.
            if ((-not $banner -or $isTls) -and (($httpPorts -contains $port) -or $isTls)) {
                try {
                    $request = "GET / HTTP/1.0`r`nHost: $Ip`r`nUser-Agent: HeimGuard-Agent`r`nAccept: */*`r`nConnection: close`r`n`r`n"
                    $bytes = [System.Text.Encoding]::ASCII.GetBytes($request)
                    $stream.Write($bytes, 0, $bytes.Length)
                    $stream.Flush()
                    $response = Read-StreamText -Stream $stream -Max 8192 -TimeoutMs $ReadTimeoutMs
                    if ($response -and $response -match '^HTTP/') {
                        if (-not $service) { $service = if ($isTls) { 'https' } else { 'http' } }
                        $http = $true
                        $httpSum = Get-HttpSummary -Response $response -Tls:$isTls
                        if ($httpSum.Banner) { $banner = if ($banner) { "$banner; $($httpSum.Banner)" } else { $httpSum.Banner } }
                        $server = $httpSum.Server; $title = $httpSum.Title; $hsts = $httpSum.Hsts; $csp = $httpSum.Csp; $xframe = $httpSum.XFrameOptions
                        foreach ($f in $httpSum.Findings) { [void]$findings.Add("Port ${port}: $f") }
                    }
                }
                catch { }
            }
            # No banner and not a web/TLS port: name it by its well-known port, else just "open".
            if (-not $service) { $service = if ($wellKnown.ContainsKey([int]$port)) { $wellKnown[[int]$port] } else { 'open' } }
            if ($port -eq 23) { [void]$findings.Add("Port ${port}: Telnet is unencrypted") }
            if ($port -eq 21) { [void]$findings.Add("Port ${port}: FTP is unencrypted") }
        }
        catch { }
        finally { try { $client.Close() } catch { } }
        $results += @{
            port = $port; service = $service; banner = $banner
            tls = $tls; http = $http; server = $server; title = $title
            hsts = $hsts; csp = $csp; xframe = $xframe
            certSelfSigned = $certSelfSigned; certExpired = $certExpired; tlsFailed = $tlsFailed
        }
    }
    [PSCustomObject]@{ Done = $true; Open = @($results); Findings = @($findings) }
}

function Start-PortScan {
    param ($CommandId, $Scan)

    $script:PortScanJob = Start-AgentJob -Name 'portscan' -Functions 'Invoke-PortSweep', 'Read-StreamText', 'Get-HttpSummary' -ArgumentList $Scan.Ip, $Scan.Ports -ScriptBlock {
        param ($Ip, $Ports)
        Invoke-PortSweep -Ip $Ip -Ports $Ports
    }
    $script:PortScanCommand = @{ Id = $CommandId; Ip = $Scan.Ip; Interface = $Scan.Interface; Count = @($Scan.Ports).Count; ProgressSent = Get-Date }
}

function Sync-PortScan {
    # The port scan job's progress goes to the server; when it is done the open ports go to the
    # dedicated endpoint and the command is finished. Nothing in the regular report depends on it.
    if (-not $script:PortScanJob) { return }
    $scan = $script:PortScanCommand
    foreach ($item in @(Receive-Job -Job $script:PortScanJob -ErrorAction SilentlyContinue)) {
        if ($item.Done) { $scan.Result = $item } elseif ($null -ne $item.Progress) { $scan.Last = $item }
    }
    if ($scan.Last -and ((Get-Date) - $scan.ProgressSent).TotalSeconds -ge 3) {
        $scan.ProgressSent = Get-Date
        [void](Send-CommandStatus -Id $scan.Id -Status running -Progress $scan.Last.Progress -Message "Scanning $($scan.Count) ports of $($scan.Ip) from $($scan.Interface): $($scan.Last.Found) open")
    }
    if ($script:PortScanJob.State -eq 'Running') { return }

    $reason = $script:PortScanJob.ChildJobs[0].JobStateInfo.Reason
    Remove-Job -Job $script:PortScanJob -Force
    $script:PortScanJob = $null
    if (-not $scan.Result) {
        Write-AgentLog "Port scan of $($scan.Ip) failed: $reason" -IsError
        [void](Send-CommandStatus -Id $scan.Id -Status failed -Message "Port scan failed: $reason")
        $script:PortScanCommand = $null
        return
    }
    $open = @($scan.Result.Open)
    $findings = @($scan.Result.Findings)
    try {
        Invoke-MdmApi -Method Post -Path 'device/port-scan' -Token $script:AgentToken -Body @{ ip = $scan.Ip; ports = $open; findings = $findings } | Out-Null
        Write-AgentLog "Port scan of $($scan.Ip): $($open.Count) open, $($findings.Count) notes"
        $note = if ($findings.Count) { ", $($findings.Count) note(s)" } else { '' }
        [void](Send-CommandStatus -Id $scan.Id -Status succeeded -Message "$($open.Count) open $(if ($open.Count -eq 1) { 'port' } else { 'ports' }) on $($scan.Ip)$note")
    }
    catch {
        Write-AgentLog "Port scan result not sent: $($_.Exception.Message)" -ErrorRecord $_
        [void](Send-CommandStatus -Id $scan.Id -Status failed -Message "Scanned, but sending the result failed: $($_.Exception.Message)")
    }
    $script:PortScanCommand = $null
}

function Get-WakeInterfaces {
    # The local interfaces in the networks of the broadcast addresses (network broadcast => list of
    # name and address), so each packet leaves on the interfaces of its network, not the default
    # route's. All of them, not the first: a Docker host or a bridge has more interfaces with an
    # address in the same network, and the first one is not always the cable the PC is on.
    param ([System.Net.IPAddress[]]$Broadcasts)

    $found = @{}
    foreach ($network in Get-LocalNetworks) {
        if ($Broadcasts -contains $network.Broadcast) {
            $key = "$($network.Broadcast)"
            if (-not $found.ContainsKey($key)) { $found[$key] = @() }
            $found[$key] += @{ Name = $network.Name; Address = $network.Address }
        }
    }
    return $found
}

function Send-MagicPacket {
    # Wake-on-LAN for a device in this network: 6 x 0xFF and 16 x its MAC, as UDP broadcast to
    # ports 9 and 7. The packets leave on every interface with an address in the network (bound to
    # that address, on Linux also to the interface), together with 255.255.255.255, and once more
    # through the default route (a bound send that the system drops must not be the only one; the
    # network card ignores a repeated packet). Returns the interfaces used (agents 1.49.1+).
    param (
        [string[]]
        $Macs,
        [System.Net.IPAddress[]]
        $Broadcasts
    )

    # @(): one MAC must stay a list of one packet, not become the bytes of it.
    $packets = @(foreach ($mac in $Macs) {
            $bytes = [byte[]]($mac -split '[:-]' | ForEach-Object { [Convert]::ToByte($_, 16) })
            , [byte[]](@(0xFF) * 6 + ($bytes * 16))
        })
    $limited = [System.Net.IPAddress]::Broadcast
    $interfaces = Get-WakeInterfaces -Broadcasts $Broadcasts
    $routes = @()
    foreach ($broadcast in $Broadcasts | Where-Object { -not $_.Equals($limited) }) {
        foreach ($interface in @($interfaces["$broadcast"])) {
            if ($interface) { $routes += @{ Interface = $interface; Targets = @($broadcast, $limited) } }
        }
    }
    # The default route always, with every broadcast address.
    $routes += @{ Interface = $null; Targets = @($Broadcasts) }

    $used = @()
    foreach ($route in $routes) {
        try {
            $client = if ($route.Interface) {
                New-Object System.Net.Sockets.UdpClient (New-Object System.Net.IPEndPoint($route.Interface.Address, 0))
            } else {
                New-Object System.Net.Sockets.UdpClient
            }
            try {
                $client.EnableBroadcast = $true
                if ($route.Interface -and $OnLinux) {
                    # SO_BINDTODEVICE (the agent runs as root): 255.255.255.255 too leaves on it.
                    try { $client.Client.SetRawSocketOption(1, 25, [System.Text.Encoding]::ASCII.GetBytes("$($route.Interface.Name)`0")) } catch { }
                }
                foreach ($packet in $packets) {
                    foreach ($target in $route.Targets) {
                        foreach ($port in 9, 7) {
                            [void]$client.Send($packet, $packet.Length, (New-Object System.Net.IPEndPoint($target, $port)))
                        }
                    }
                }
            }
            finally {
                $client.Close()
            }
            $used += if ($route.Interface) { "$($route.Interface.Name) ($($route.Interface.Address))" } else { "the default route ($($route.Targets -join ', '))" }
        }
        catch {
            # One interface that cannot send (down, no route) must not stop the others.
            Write-AgentLog "Magic packet not sent via $(if ($route.Interface) { $route.Interface.Name } else { 'the default route' }): $($_.Exception.Message)"
        }
    }
    if ($used.Count -eq 0) { throw 'The magic packet could not be sent on any interface' }
    return $used
}

function Save-CommandState {
    # The update being installed, the ones waiting and a waiting agent update, so they go on
    # after the agent restarts (it restarts itself when an update replaced its PowerShell).
    $state = @{
        running = if ($script:UpdateJob) { @{ id = $script:UpdateCommandId } } else { $null }
        queue = @($script:UpdateQueue.ToArray() | ForEach-Object { @{ id = $_.Id; params = $_.Params; kind = $_.Kind; image = $_.Image; container = $_.Container } })
        deferred_agent_update = $script:DeferredAgentUpdate
    }
    try {
        Write-AgentFile -Path "$AgentDir/commands-state.json" -Text ($state | ConvertTo-Json -Depth 5 -Compress)
    }
    catch {
        Write-AgentLog "Command state not saved: $($_.Exception.Message)" -ErrorRecord $_
    }
}

function Restore-CommandState {
    # After a restart: the result of the update that was running (written by its job) or that it
    # was interrupted, then the waiting ones are started again.
    $path = "$AgentDir/commands-state.json"
    if (-not (Test-Path -Path $path)) {
        return
    }
    try {
        $state = Get-Content -Path $path -Raw -Encoding UTF8 | ConvertFrom-Json
    }
    catch {
        Remove-Item -Path $path -Force -ErrorAction SilentlyContinue
        return
    }
    $resultPath = "$AgentDir/update-result.json"
    if ($state.running -and $state.running.id) {
        $result = try { Get-Content -Path $resultPath -Raw -Encoding UTF8 | ConvertFrom-Json } catch { $null }
        if ($result -and "$($result.CommandId)" -eq "$($state.running.id)") {
            Send-UpdateResult -Id $state.running.id -Result $result
        } else {
            [void](Send-CommandStatus -Id $state.running.id -Status failed -Message 'Interrupted: the agent restarted before the update finished')
        }
    }
    Remove-Item -Path $resultPath -Force -ErrorAction SilentlyContinue
    foreach ($item in @($state.queue)) {
        if (-not $item) { continue }
        if ($item.kind -eq 'pull' -or $item.kind -eq 'recreate') {
            # A docker task: checked again as when it came (the device may have changed since).
            [string]$dockerImage = "$($item.image)"
            [string]$dockerContainer = "$($item.container)"
            [bool]$valid = (Get-DockerActionsLevel) -eq 'on' -and $(if ($item.kind -eq 'pull') { Test-DockerImageOnHost -Image $dockerImage } else { Test-DockerContainerOnHost -Container $dockerContainer -Image $dockerImage })
            if (-not $valid) { [void](Send-CommandStatus -Id $item.id -Status failed -Message 'Not run: the agent restarted and the container or its image is not on this device anymore'); continue }
            $script:UpdateQueue.Enqueue(@{ Id = $item.id; Params = $null; Kind = "$($item.kind)"; Image = $dockerImage; Container = $dockerContainer })
            continue
        }
        $params = $null
        if ($item.params) {
            try { $params = Test-UpdateParams -Params $item.params } catch { [void](Send-CommandStatus -Id $item.id -Status failed -Message "Refused by the agent: $($_.Exception.Message)"); continue }
        }
        $script:UpdateQueue.Enqueue(@{ Id = $item.id; Params = $params })
    }
    if ($state.deferred_agent_update) {
        $script:DeferredAgentUpdate = $state.deferred_agent_update
    }
    Remove-Item -Path $path -Force -ErrorAction SilentlyContinue
    if ($script:UpdateQueue.Count -gt 0 -or $script:DeferredAgentUpdate) {
        Write-AgentLog "Resuming $($script:UpdateQueue.Count) waiting update(s)$(if ($script:DeferredAgentUpdate) { ' and the agent update' })"
        Start-NextUpdate
    }
}

function Send-UpdateResult {
    param ($Id, $Result)

    $restart = if ($Result.Restart) { ', restart required' } else { '' }
    if (@($Result.Failures).Count -gt 0) {
        [void](Send-CommandStatus -Id $Id -Status failed -Message ((@($Result.Failures) -join '; ') + $restart))
    } else {
        [void](Send-CommandStatus -Id $Id -Status succeeded -Progress 100 -Message "Done$restart")
    }
}

function Start-UpdateJob {
    # Installs OS, package and module updates in the background, or a single one (-Params of
    # installUpdate). Every step is logged to agent.log when the job ends (see Complete-UpdateJob),
    # the full tool output to updates.log; the progress goes to update-progress.json.
    param (
        $CommandId,
        [hashtable]
        $Params
    )

    $script:UpdateJobStarted = Get-Date
    $script:UpdateCommandId = $CommandId
    $script:UpdateProgress = $null
    $progressFile = "$AgentDir/update-progress.json"
    Remove-Item -Path $progressFile -Force -ErrorAction SilentlyContinue
    [void](Send-CommandStatus -Id $CommandId -Status running -Progress 0 -Message 'Starting')
    $script:UpdateJob = Start-AgentJob -Name 'updates' -Functions 'Install-ChromeRelease', 'Invoke-Msiexec', 'Get-ChromeInstall', 'Get-ChromeUpdate', 'Install-WindowsUpdate', 'Invoke-WingetInUserSession', 'Get-WingetUpdates', 'Get-WingetStatus', 'Install-PowerShellRelease', 'Test-PendingFileRename', 'Test-PendingReboot', 'Test-PowerShellRuns', 'Get-BadPowerShellVersions', 'Add-BadPowerShellVersion', 'Get-PowerShellReleaseUpdate', 'Get-PowerShellManager', 'Get-WingetPath', 'Get-WingetSoftware', 'ConvertFrom-WingetTable', 'Get-PowerShellHosts', 'Invoke-PowerShellModules', 'Get-UserCommand', 'Test-PythonExternallyManaged', 'Get-PythonAptPackage', 'Get-PythonUpdates', 'Test-PackageOwned', 'ConvertTo-ComparableVersion', 'Test-VersionNewer', 'Get-PythonCommand', 'Get-NodeInstall', 'Get-NodeUpdate', 'Get-NpmUpdates', 'Get-PythonInstall', 'Get-PythonRuntimeUpdate', 'Get-PythonGlobalUpdates', 'Install-NodeRelease', 'Install-PythonRelease' -ArgumentList $OnLinux, "$AgentDir/updates.log", $progressFile, $Params, $CommandId, "$AgentDir/update-result.json" -ScriptBlock {
        param ($OnLinux, $OutputLog, $ProgressFile, $Params, $CommandId, $ResultFile)

        # When an update replaces the PowerShell the agent runs in (apt, a GitHub release, snap,
        # winget), the agent has to start again in the new one: compared at the end.
        $runtime = @('pwsh.dll', 'System.Management.Automation.dll') | ForEach-Object { Join-Path $PSHOME $_ } | Where-Object { Test-Path -Path $_ } | Select-Object -First 1
        $runtimeBefore = if ($runtime) { $item = Get-Item -Path $runtime; "$($item.Length)|$($item.LastWriteTimeUtc.Ticks)" }

        if ((Test-Path -Path $OutputLog) -and (Get-Item -Path $OutputLog).Length -gt 2MB) {
            Move-Item -Path $OutputLog -Destination "$OutputLog.1" -Force
        }
        # The PowerShell releases that did not start here are not installed again (Install-PowerShellRelease).
        $badVersions = Join-Path (Split-Path -Parent $OutputLog) 'powershell-bad.json'
        $state = @{ Failures = [System.Collections.ArrayList]@(); Current = $null; Done = [System.Collections.ArrayList]@(); Base = 0; Span = 100; Last = $null; WingetPercent = 0; WingetLabel = 'winget upgrade' }
        function Set-Progress ([int]$Percent, [string]$Message) {
            # Percent within the current step (Base .. Base + Span), written for the agent loop.
            $total = [Math]::Min(100, [Math]::Max(0, $state.Base + [int]($state.Span * $Percent / 100)))
            $key = "$total|$Message|$($state.Current)|$($state.Done.Count)"
            if ($key -eq $state.Last) { return }
            $state.Last = $key
            $temp = "$ProgressFile.tmp"
            # current: what is being installed now, done: what is finished (targets "kind:edition:id:user"
            # of the portal's update rows, or "group:<provider>" for a step that updates a whole group).
            @{ progress = $total; message = $Message; current = $state.Current; done = @($state.Done | Select-Object -Last 300) } | ConvertTo-Json -Compress | Set-Content -Path $temp -Encoding UTF8
            Move-Item -Path $temp -Destination $ProgressFile -Force
        }
        function Set-Current ([string]$Target) {
            # The row (or group) the following progress belongs to; the previous one is finished.
            Complete-Current
            $state.Current = $Target
        }
        function Complete-Current {
            if ($state.Current) { [void]$state.Done.Add($state.Current) }
            $state.Current = $null
        }
        function Enter-Step ([int]$From, [int]$To, [string]$Message) {
            $state.Base = $From
            $state.Span = $To - $From
            Set-Progress 0 $Message
        }
        function Invoke-Logged ([string]$Title, [scriptblock]$Command, [scriptblock]$OnLine) {
            # Runs a native command, keeps its whole output in updates.log and returns it.
            # -OnLine sees each line as it comes (progress); it returns $true for lines to drop.
            "===== {0:yyyy-MM-dd HH:mm:ss} $Title" -f (Get-Date) | Add-Content -Path $OutputLog -Encoding UTF8
            $output = @(& $Command 2>&1 | ForEach-Object {
                $line = "$_"
                if (-not ($OnLine -and (& $OnLine $line))) { $line }
            })
            $output | Add-Content -Path $OutputLog -Encoding UTF8
            "exit code $LASTEXITCODE" | Add-Content -Path $OutputLog -Encoding UTF8
            return , $output
        }
        function Get-Tail ($Lines) { (@($Lines | Where-Object { $_.Trim() }) | Select-Object -Last 3) -join ' | ' }
        function Add-Result ([string]$Name, [int]$Code, $Output, [int[]]$Ok = @(0)) {
            if ($Ok -notcontains $Code) {
                [void]$state.Failures.Add("${Name}: exit $Code$(if ($Output) { ', ' + (Get-Tail $Output) })")
            }
        }
        function Invoke-PipUpgrade ([string]$Id, [string]$User, [bool]$RefreshApt = $false) {
            # A pip package of a user. When the distribution manages its Python (PEP 668) pip refuses,
            # so the package is updated by apt (python3-name) if it came from there, else pip is told
            # to go on anyway (--break-system-packages). Failures go to the result like any other step.
            $python = @('python3', 'python') | Where-Object { Get-Command -Name $_ -CommandType Application -ErrorAction SilentlyContinue } | Select-Object -First 1
            if (-not $python) { [void]$state.Failures.Add('python not found'); return }
            $managed = $OnLinux -and (Test-PythonExternallyManaged $python)
            $aptPackage = if ($managed) { Get-PythonAptPackage $Id }
            if ($aptPackage) {
                if ($RefreshApt) { $null = Invoke-Logged 'apt-get update' { apt-get @lock -q update } }
                $output = Invoke-Logged "apt-get install --only-upgrade $aptPackage" { apt-get @lock @aptOptions install --only-upgrade $aptPackage }
                "apt-get install --only-upgrade ${aptPackage} (python $Id): exit $LASTEXITCODE"
                Add-Result "apt-get install $aptPackage" $LASTEXITCODE $output
                return
            }
            $asUser = if ($User) { Get-UserCommand -User $User }
            if ($User -and -not $asUser) { [void]$state.Failures.Add("user $User not found"); return }
            $extra = @(if ($managed) { '--break-system-packages' })
            $title = "pip install --upgrade $Id$(if ($User) { " ($User)" })"
            $run = {
                param ([string[]]$PipArguments)
                if ($asUser) { & $asUser[0] @($asUser[1..($asUser.Count - 1)]) $python -m pip install --user --upgrade @PipArguments $Id }
                else { & $python -m pip install --user --upgrade @PipArguments $Id }
            }
            $output = Invoke-Logged $title { & $run $extra }
            $code = $LASTEXITCODE
            if ($code -ne 0 -and -not $managed -and ($output -join "`n") -match 'externally-managed-environment') {
                # The marker was not found by the check, but pip refused: go on the same way.
                $output = Invoke-Logged "$title --break-system-packages" { & $run @('--break-system-packages') }
                $code = $LASTEXITCODE
            }
            "$title$(if ($extra) { ' --break-system-packages' }): exit $code"
            Add-Result "pip install --upgrade $Id" $code $output
        }
        function Invoke-NpmUpgrade ([string]$Id) {
            # A global module of the Node.js of the machine (agents 1.43.0+): the newest release of the module.
            $npm = Get-Command -Name npm -CommandType Application -ErrorAction SilentlyContinue | Where-Object { $_.Source -notlike '*\WindowsApps\*' } | Select-Object -First 1
            if (-not $npm) { [void]$state.Failures.Add('npm not found'); return }
            $env:npm_config_update_notifier = 'false'
            $title = "npm install --global $Id@latest"
            $output = Invoke-Logged $title { & $npm.Source install --global "$Id@latest" --no-fund --no-audit }
            "${title}: exit $LASTEXITCODE"
            Add-Result $title $LASTEXITCODE $output
        }
        function Invoke-PipGlobalUpgrade ([string]$Id) {
            # A module of the Python of the machine (agents 1.43.0+). Not where the distribution manages that Python (PEP 668): its
            # modules are apt's, and pip would break what the package manager installed.
            $python = Get-PythonCommand
            if (-not $python) { [void]$state.Failures.Add('python not found'); return }
            if ($OnLinux -and (Test-PythonExternallyManaged $python)) { [void]$state.Failures.Add("pip ${Id}: this Python is managed by the distribution (apt updates its modules)"); return }
            $env:PIP_DISABLE_PIP_VERSION_CHECK = '1'
            $title = "pip install --upgrade $Id (all users)"
            $output = Invoke-Logged $title { & $python -m pip install --upgrade $Id }
            "${title}: exit $LASTEXITCODE"
            Add-Result "pip install --upgrade $Id" $LASTEXITCODE $output
        }
        # apt progress (APT::Status-Fd=1): "dlstatus:..:percent:text" while downloading (first
        # third of the step), "pmstatus:..:percent:text" while installing.
        $aptProgress = {
            param ($Line)
            if ($Line -match '^(dlstatus|pmstatus):[^:]*:([\d.]+):(.*)$') {
                $percent = [double]$Matches[2]
                $overall = if ($Matches[1] -eq 'dlstatus') { $percent / 3 } else { 33 + $percent * 2 / 3 }
                Set-Progress ([int]$overall) $Matches[3]
                return $true
            }
            return $false
        }
        $wingetOk = @(0, -1978335189) # APPINSTALLER_CLI_ERROR_UPDATE_NOT_APPLICABLE: nothing to update
        function Test-WingetStillOffered ([string]$Winget, [string]$Id, [string]$Scope) {
            # Whether winget still offers an update of the package after it was run (agents 1.36.1+): $true it does, $false it is
            # gone, $null not known. An exit code of 0 (or "nothing to update") proves nothing: an installer that did not
            # replace the program (it was running, a per-user install) leaves the row in the list, and that is an error.
            try {
                $lines = if ($Scope -eq 'user') {
                    $session = Invoke-WingetInUserSession -Arguments "list --upgrade-available --id `"$Id`" --exact --accept-source-agreements --disable-interactivity" -Title "checking $Id" -TimeoutSeconds 120
                    if ($null -eq $session) { return $null }
                    @($session.Lines)
                } else {
                    @(& $Winget list --upgrade-available --id $Id --exact --accept-source-agreements --disable-interactivity 2>$null)
                }
                return [bool](@($lines | Where-Object { $_ -match ('(^|\s)' + [regex]::Escape($Id) + '(\s|$)') }).Count)
            }
            catch { return $null }
        }
        # One package, killed with its installer after the timeout: an installer that waits for a
        # window nobody sees (SYSTEM has no desktop) or for an application to close would
        # otherwise hang the whole update forever. Returns the output; $LASTEXITCODE is set.
        $wingetTimeout = 900
        function Invoke-WingetUpgrade ([string]$Winget, [string]$Id, [string]$Source) {
            # The Microsoft Store first; only when it fails (not there, its REST API down:
            # 0x8A15003B) the winget repository, whatever source the inventory listed.
            $output = Invoke-WingetUpgradeOnce -Winget $Winget -Id $Id -Source 'msstore'
            $code = $LASTEXITCODE
            if ($wingetOk -notcontains $code) {
                "winget upgrade ${Id}: msstore failed (exit $code), trying the winget source" | Add-Content -Path $OutputLog -Encoding UTF8
                $fallback = Invoke-WingetUpgradeOnce -Winget $Winget -Id $Id -Source 'winget'
                $code = $LASTEXITCODE
                $output = @($output) + @($fallback)
            }
            if ($code -eq -1978335090) {
                # 0x8A15008E: the new version uses another install technology: the old one is
                # uninstalled first (as winget does on its own for packages that ask for it).
                "winget upgrade ${Id}: another install technology, uninstalling the previous version first" | Add-Content -Path $OutputLog -Encoding UTF8
                $again = Invoke-WingetUpgradeOnce -Winget $Winget -Id $Id -Source 'winget' -Extra @('--uninstall-previous')
                $code = $LASTEXITCODE
                $output = @($output) + @($again)
            }
            if ($code -in -1978335226, -1978334964) {
                # 0x8A150006 / 0x8A15010C: the installer does not run (or gives up) as SYSTEM, which
                # has no desktop: tried again in the session of the user who is logged on.
                $asUser = Invoke-WingetUpgradeAsUser -Id $Id
                if ($null -ne $asUser) {
                    $code = $LASTEXITCODE
                    $output = @($output) + @($asUser)
                }
            }
            $global:LASTEXITCODE = $code
            return , $output
        }
        function Invoke-WingetUpgradeAsUser ([string]$Id, [string]$Source = 'winget') {
            # In the session of the logged-on user, the way they would run it; $null when nobody
            # is logged on. The id is of the checked form (Test-UpdateParams); the source is the
            # one the inventory listed (Store apps are installed per user: msstore).
            $Source = if ($Source -eq 'msstore') { 'msstore' } else { 'winget' }
            "===== {0:yyyy-MM-dd HH:mm:ss} winget upgrade $Id ($Source, in the session of the logged-on user)" -f (Get-Date) | Add-Content -Path $OutputLog -Encoding UTF8
            $started = Get-Date
            try {
                $session = Invoke-WingetInUserSession -Arguments "upgrade --id `"$Id`" --exact --silent --accept-source-agreements --accept-package-agreements --disable-interactivity --source $Source" `
                    -Title "updating $Id" -TimeoutSeconds $wingetTimeout -OnWait { param ($lines) Set-WingetProgress -Status "$(Get-WingetStatus -Lines $lines), in the session of the user" -Started $started }
            }
            catch {
                $output = @("Not run in the session of the logged-on user: $($_.Exception.Message)")
                $output | Add-Content -Path $OutputLog -Encoding UTF8
                $global:LASTEXITCODE = -1
                return , $output
            }
            if ($null -eq $session) {
                "winget upgrade ${Id}: nobody is logged on, not tried in a user session" | Add-Content -Path $OutputLog -Encoding UTF8
                return $null
            }
            $output = @($session.Lines | Where-Object { $_ -match '\S' -and $_ -notmatch '^[\s\-\\|/\u2588\u2592]*$' })
            @("(in the session of $($session.User))") + $output | Add-Content -Path $OutputLog -Encoding UTF8
            "exit code $($session.Code)" | Add-Content -Path $OutputLog -Encoding UTF8
            $global:LASTEXITCODE = $session.Code
            return , $output
        }
        function Set-WingetProgress ([string]$Status, [datetime]$Started) {
            # The step's message ("winget upgrade X (2/5)") with what winget does and for how long.
            $elapsed = (Get-Date) - $Started
            Set-Progress $state.WingetPercent ("{0}: {1} ({2}:{3:00})" -f $state.WingetLabel, $Status, [int][Math]::Floor($elapsed.TotalMinutes), $elapsed.Seconds)
        }
        function Invoke-WingetUpgradeOnce ([string]$Winget, [string]$Id, [string]$Source, [string[]]$Extra = @()) {
            "===== {0:yyyy-MM-dd HH:mm:ss} winget upgrade $Id ($Source $($Extra -join ' '))" -f (Get-Date) | Add-Content -Path $OutputLog -Encoding UTF8
            $out = [System.IO.Path]::GetTempFileName()
            $err = [System.IO.Path]::GetTempFileName()
            $arguments = @('upgrade', '--id', $Id, '--exact', '--silent', '--accept-source-agreements', '--accept-package-agreements', '--disable-interactivity') + @($Extra)
            if ($Source -in 'winget', 'msstore') { $arguments += @('--source', $Source) }
            try {
                $process = Start-Process -FilePath $Winget -ArgumentList $arguments -NoNewWindow -PassThru -RedirectStandardOutput $out -RedirectStandardError $err
                $null = $process.Handle # without it ExitCode stays empty in Windows PowerShell
                # What winget does (download, installer) every 2 s in the progress.
                $started = Get-Date
                $deadline = $started.AddSeconds($wingetTimeout)
                while (-not $process.WaitForExit(2000) -and (Get-Date) -lt $deadline) {
                    $text = try {
                        $stream = [System.IO.File]::Open($out, 'Open', 'Read', 'ReadWrite')
                        try { if ($stream.Length -gt 8192) { [void]$stream.Seek(-8192, 'End') }; (New-Object System.IO.StreamReader($stream)).ReadToEnd() } finally { $stream.Dispose() }
                    } catch { '' }
                    Set-WingetProgress -Status "$(Get-WingetStatus -Lines @($text -split "`n"))$(if ($Source) { ", $Source" })" -Started $started
                }
                if ($process.HasExited) {
                    $code = $process.ExitCode
                } else {
                    # The installer is a child of winget: end the whole tree.
                    & taskkill.exe /PID $process.Id /T /F 2>&1 | Out-Null
                    $code = -1
                }
                $output = @(Get-Content -Path $out, $err -Encoding UTF8 -ErrorAction SilentlyContinue | Where-Object { $_ -match '\S' -and $_ -notmatch '^[\s\-\\|/\u2588\u2592]*$' })
                if ($code -eq -1) { $output += "Timed out after $([int]($wingetTimeout / 60)) min, the installer was ended" }
            }
            finally {
                Remove-Item -Path $out, $err -Force -ErrorAction SilentlyContinue
            }
            $output | Add-Content -Path $OutputLog -Encoding UTF8
            "exit code $code" | Add-Content -Path $OutputLog -Encoding UTF8
            $global:LASTEXITCODE = $code
            return , $output
        }
        $env:DEBIAN_FRONTEND = 'noninteractive'
        # Wait for a running apt / unattended-upgrades instead of failing on its lock.
        $lock = '-o', 'DPkg::Lock::Timeout=600'
        $aptOptions = @('-y', '-q', '-o', 'APT::Status-Fd=1', '-o', 'Dpkg::Options::=--force-confdef', '-o', 'Dpkg::Options::=--force-confold')

        if ($Params) {
            # One update (installUpdate); the parameters were checked by Test-UpdateParams.
            $id = $Params.id
            switch ($Params.kind) {
                'windows' {
                    try { Install-WindowsUpdate -UpdateId $id -OnProgress { param ($p, $m) Set-Progress $p $m } -State $state } catch { [void]$state.Failures.Add("Windows Update: $($_.Exception.Message)") }
                }
                'winget' {
                    $winget = Get-WingetPath
                    if (-not $winget) { [void]$state.Failures.Add('winget not found'); break }
                    Set-Progress 10 "winget upgrade $id"
                    $state.WingetPercent = 10
                    $state.WingetLabel = "winget upgrade $id"
                    if ($Params.scope -eq 'user') {
                        # Installed only for the user: SYSTEM does not see it.
                        $output = Invoke-WingetUpgradeAsUser -Id $id -Source $Params.source
                        if ($null -eq $output) { $output = @('Installed only for a user, who is not logged on now: it is updated when they are'); $global:LASTEXITCODE = -1 }
                    } else {
                        $output = Invoke-WingetUpgrade -Winget $winget -Id $id -Source $Params.source
                    }
                    "winget upgrade ${id}: exit $LASTEXITCODE"
                    $wingetCode = $LASTEXITCODE
                    Add-Result "winget upgrade $id" $wingetCode $output $wingetOk
                    if ($wingetOk -contains $wingetCode -and (Test-WingetStillOffered -Winget $winget -Id $id -Scope $Params.scope)) {
                        if ($state.Restart -or (Test-PendingReboot)) {
                            # Files in use are replaced at the next start: not an error, the portal shows "restart required".
                            $state.Restart = $true
                            "winget upgrade ${id}: still offered, a restart is pending: it is applied after the restart"
                        } else {
                            [void]$state.Failures.Add("winget upgrade ${id}: still offered after the update (exit $wingetCode)$(if ($output) { ', ' + (Get-Tail $output) })")
                        }
                    }
                }
                'apt' {
                    Enter-Step 0 10 'apt-get update'
                    $output = Invoke-Logged 'apt-get update' { apt-get @lock -q update }
                    "apt-get update: exit $LASTEXITCODE"
                    Enter-Step 10 100 "apt-get install $id"
                    $output = Invoke-Logged "apt-get install --only-upgrade $id" { apt-get @lock @aptOptions install --only-upgrade $id } $aptProgress
                    "apt-get install --only-upgrade ${id}: exit $LASTEXITCODE"
                    Add-Result "apt-get install $id" $LASTEXITCODE $output
                }
                'flatpak' {
                    Set-Progress 10 "flatpak update $id"
                    if ($Params.user) {
                        $asUser = Get-UserCommand -User $Params.user
                        if (-not $asUser) { [void]$state.Failures.Add("user $($Params.user) not found"); break }
                        $output = Invoke-Logged "flatpak update $id ($($Params.user))" { & $asUser[0] @($asUser[1..($asUser.Count - 1)]) flatpak update --user -y --noninteractive $id }
                    } else {
                        $output = Invoke-Logged "flatpak update $id" { flatpak update --system -y --noninteractive $id }
                    }
                    "flatpak update ${id}: exit $LASTEXITCODE"
                    Add-Result "flatpak update $id" $LASTEXITCODE $output
                }
                'snap' {
                    Set-Progress 10 "snap refresh $id"
                    $output = Invoke-Logged "snap refresh $id" { snap refresh $id }
                    "snap refresh ${id}: exit $LASTEXITCODE"
                    Add-Result "snap refresh $id" $LASTEXITCODE $output
                }
                'pip' {
                    # A user's --user package (never the system Python); apt or pip, see Invoke-PipUpgrade.
                    Set-Progress 10 "pip install --upgrade $id"
                    Invoke-PipUpgrade -Id $id -User $Params.user -RefreshApt $true
                }
                'pipx' {
                    Set-Progress 10 "pipx upgrade $id"
                    if ($Params.user) {
                        $asUser = Get-UserCommand -User $Params.user
                        if (-not $asUser) { [void]$state.Failures.Add("user $($Params.user) not found"); break }
                        $output = Invoke-Logged "pipx upgrade $id ($($Params.user))" { & $asUser[0] @($asUser[1..($asUser.Count - 1)]) pipx upgrade $id }
                    } else {
                        if (-not (Get-Command -Name pipx -CommandType Application -ErrorAction SilentlyContinue)) { [void]$state.Failures.Add('pipx not found'); break }
                        $output = Invoke-Logged "pipx upgrade $id" { pipx upgrade $id }
                    }
                    "pipx upgrade ${id}: exit $LASTEXITCODE"
                    Add-Result "pipx upgrade $id" $LASTEXITCODE $output
                }
                'npm' {
                    Set-Progress 10 "npm install --global $id"
                    Invoke-NpmUpgrade -Id $id
                }
                'pipglobal' {
                    Set-Progress 10 "pip install --upgrade $id"
                    Invoke-PipGlobalUpgrade -Id $id
                }
                'node' {
                    Set-Progress 10 "Node.js $id"
                    Install-NodeRelease -Version $id -State $state
                }
                'python' {
                    Set-Progress 10 "Python $id"
                    Install-PythonRelease -Version $id -State $state
                }
                'pwsh' {
                    Set-Progress 10 "PowerShell $id"
                    Install-PowerShellRelease -Version $id -OnLinux $OnLinux -State $state -BadVersionsPath $badVersions
                }
                'chrome' {
                    Set-Progress 10 "Google Chrome $id"
                    Install-ChromeRelease -Version $id -State $state
                }
                'module' {
                    Set-Progress 10 "Update-Module $id"
                    if (-not @(Get-PowerShellHosts -OnLinux $OnLinux | Where-Object { $_.Edition -eq $Params.edition })) { [void]$state.Failures.Add("$($Params.edition) is not installed"); break }
                    try {
                        $failed = @(Invoke-PowerShellModules -OnLinux $OnLinux -Update -Names @($id) -Edition $Params.edition -User $Params.user -Version $Params.version -OnProgress { param ($p, $m) Set-Progress $p $m })
                        foreach ($module in $failed) {
                            $reason = if ($module.Error) { $module.Error } else { 'not updated' }
                            [void]$state.Failures.Add("PowerShell module $($module.Name): $reason")
                        }
                        if (-not $failed) { "PowerShell module ${id}: updated" }
                    }
                    catch {
                        [void]$state.Failures.Add("PowerShell module ${id}: $($_.Exception.Message)")
                    }
                }
            }
        } elseif ($OnLinux) {
            Enter-Step 0 5 'apt-get update'
            $output = Invoke-Logged 'apt-get update' { apt-get @lock -q update }
            "apt-get update: exit $LASTEXITCODE$(if ($LASTEXITCODE) { ': ' + (Get-Tail $output) })"

            # --with-new-pkgs installs new dependencies (plain upgrade keeps such packages back),
            # nothing is removed; existing configuration files are kept.
            Set-Current 'group:apt'
            Enter-Step 5 70 'apt-get upgrade'
            $output = Invoke-Logged 'apt-get upgrade' { apt-get @lock @aptOptions --with-new-pkgs upgrade } $aptProgress
            $code = $LASTEXITCODE
            $summary = $output | Where-Object { $_ -match '\d+ upgraded, \d+ newly installed' } | Select-Object -Last 1
            "apt-get upgrade: exit $code$(if ($summary) { ', ' + $summary.Trim() })$(if ($code) { ': ' + (Get-Tail $output) })"
            Add-Result 'apt-get upgrade' $code $output
            $keptBack = $false
            $held = foreach ($line in $output) {
                # apt 2: "... kept back:" / "... deferred due to phasing:", apt 3: "Not upgrading ...:"
                if ($line -match '(kept back|phasing|Not upgrading).*:\s*$') { $keptBack = $true; continue }
                if ($keptBack -and $line -match '^\s+\S') { $line.Trim() } elseif ($keptBack) { $keptBack = $false }
            }
            if ($held) { "apt-get upgrade: kept back (phased or held): $($held -join ' ')" }
            Set-Current 'group:flatpak'
            Enter-Step 70 80 'flatpak update'
            if (Get-Command -Name flatpak -CommandType Application -ErrorAction SilentlyContinue) {
                $output = Invoke-Logged 'flatpak update' { flatpak update --system -y --noninteractive }
                "flatpak update (system): exit $LASTEXITCODE$(if ($LASTEXITCODE) { ': ' + (Get-Tail $output) })"
                Add-Result 'flatpak update' $LASTEXITCODE $output
                foreach ($userHome in @(Get-ChildItem -Path /home -Directory -ErrorAction SilentlyContinue | Where-Object { Test-Path -Path "$($_.FullName)/.local/share/flatpak" })) {
                    $user = $userHome.Name
                    $asUser = Get-UserCommand -User $user
                    if (-not $asUser) { continue }
                    $output = Invoke-Logged "flatpak update ($user)" { & $asUser[0] @($asUser[1..($asUser.Count - 1)]) flatpak update --user -y --noninteractive }
                    "flatpak update ($user): exit $LASTEXITCODE$(if ($LASTEXITCODE) { ': ' + (Get-Tail $output) })"
                    Add-Result "flatpak update ($user)" $LASTEXITCODE $output
                }
            }
            Set-Current 'group:snap'
            Enter-Step 80 90 'snap refresh'
            if (Get-Command -Name snap -CommandType Application -ErrorAction SilentlyContinue) {
                $output = Invoke-Logged 'snap refresh' { snap refresh }
                "snap refresh: exit $LASTEXITCODE$(if ($LASTEXITCODE) { ': ' + (Get-Tail $output) })"
                Add-Result 'snap refresh' $LASTEXITCODE $output
            }
            Enter-Step 90 93 'pip install --upgrade'
            # Each user's pip --user packages, one at a time (apt for the ones it manages, see Invoke-PipUpgrade).
            $pipPackages = @(try { Get-PythonUpdates | Where-Object { "$($_.Source)" -match '^pip( \(|$)' } } catch { })
            $pipDone = 0
            foreach ($pip in $pipPackages) {
                $pipUser = if ("$($pip.Source)" -match '\((.+)\)$') { $Matches[1] } else { '' }
                Set-Current "pip::$($pip.Id):$pipUser"
                Set-Progress ([int](100 * $pipDone / [Math]::Max(1, $pipPackages.Count))) "pip install --upgrade $($pip.Id) ($($pipDone + 1)/$($pipPackages.Count))"
                Invoke-PipUpgrade -Id $pip.Id -User $pipUser
                $pipDone++
            }
            Set-Current 'group:pipx'
            Enter-Step 93 95 'pipx upgrade-all'
            # Each user's pipx apps (pipx is per user).
            foreach ($userHome in @(Get-ChildItem -Path /home -Directory -ErrorAction SilentlyContinue)) {
                $asUser = Get-UserCommand -User $userHome.Name
                if (-not $asUser) { continue }
                if (& $asUser[0] @($asUser[1..($asUser.Count - 1)]) sh -c 'command -v pipx' 2>$null) {
                    $output = Invoke-Logged "pipx upgrade-all ($($userHome.Name))" { & $asUser[0] @($asUser[1..($asUser.Count - 1)]) pipx upgrade-all }
                    "pipx upgrade-all ($($userHome.Name)): exit $LASTEXITCODE$(if ($LASTEXITCODE) { ': ' + (Get-Tail $output) })"
                    Add-Result "pipx upgrade-all ($($userHome.Name))" $LASTEXITCODE $output
                }
            }
            if (Get-Command -Name pipx -CommandType Application -ErrorAction SilentlyContinue) {
                $output = Invoke-Logged 'pipx upgrade-all' { pipx upgrade-all }
                "pipx upgrade-all: exit $LASTEXITCODE$(if ($LASTEXITCODE) { ': ' + (Get-Tail $output) })"
                Add-Result 'pipx upgrade-all' $LASTEXITCODE $output
            }
        } else {
            Enter-Step 0 40 'winget'
            $winget = Get-WingetPath
            if ($winget) {
                # One package at a time instead of "upgrade --all": each has a timeout, one that
                # hangs or fails does not stop the others. winget also updates PowerShell 7
                # (Microsoft.PowerShell). App Installer is winget itself: replacing it ends winget.
                $listed = try { @(Get-WingetUpdates) } catch { [void]$state.Failures.Add("winget: $($_.Exception.Message)"); @() }
                # Frameworks of Store apps (VCLibs, UI.Xaml, Windows App Runtime) are updated by the Store,
                # winget fails on them as SYSTEM (0x8A15005C).
                $packages = @($listed | Where-Object { $_.Id -and $_.Id -notmatch '^Microsoft\.(AppInstaller|VCLibs|UI\.Xaml|WindowsAppRuntime)' -and "$($_.Avaliable)" -ne '' })
                $done = 0
                foreach ($package in $packages) {
                    $state.WingetPercent = [int](40 * $done / [Math]::Max(1, $packages.Count))
                    $state.WingetLabel = "winget upgrade $($package.Id) ($($done + 1)/$($packages.Count))"
                    Set-Current "winget::$($package.Id):"
                    Set-Progress $state.WingetPercent $state.WingetLabel
                    $output = if ($package.Scope -eq 'user') { Invoke-WingetUpgradeAsUser -Id $package.Id -Source $package.Source } else { Invoke-WingetUpgrade -Winget $winget -Id $package.Id -Source $package.Source }
                    if ($null -eq $output) { $output = @('Installed only for a user, who is not logged on now'); $global:LASTEXITCODE = -1 }
                    "winget upgrade $($package.Id): exit $LASTEXITCODE$(if ($LASTEXITCODE) { ': ' + (Get-Tail $output) })"
                    $wingetCode = $LASTEXITCODE
                    Add-Result "winget upgrade $($package.Id)" $wingetCode $output $wingetOk
                    if ($wingetOk -contains $wingetCode -and (Test-WingetStillOffered -Winget $winget -Id $package.Id -Scope $package.Scope)) {
                        if ($state.Restart -or (Test-PendingReboot)) {
                            $state.Restart = $true
                            "winget upgrade $($package.Id): still offered, a restart is pending: it is applied after the restart"
                        } else {
                            [void]$state.Failures.Add("winget upgrade $($package.Id): still offered after the update (exit $wingetCode)$(if ($output) { ', ' + (Get-Tail $output) })")
                        }
                    }
                    $done++
                }
                if ($packages.Count -eq 0) { 'winget: nothing to update' }
            } else {
                'winget: not found, application updates skipped'
            }
            # Google Chrome of all users when winget did not update it (no winget on servers, or its manifest lags behind).
            Set-Current 'group:chrome'
            Enter-Step 38 40 'Google Chrome'
            try {
                $update = Get-ChromeUpdate -Known @()
                if ($update) { Install-ChromeRelease -Version $update.Avaliable -State $state }
            }
            catch {
                "Google Chrome: $($_.Exception.Message)"
            }
            Set-Current 'group:windows'
            Enter-Step 40 90 'Windows Update'
            try { Install-WindowsUpdate -OnProgress { param ($p, $m) Set-Progress $p $m } -State $state } catch { "Windows Update failed: $($_.Exception.Message)"; [void]$state.Failures.Add("Windows Update: $($_.Exception.Message)") }
        }

        if (-not $Params) {
            # Node.js and Python that were installed directly (Windows: the installers of nodejs.org and python.org; on Linux they are reported,
            # not installed) and the global modules of both, after the package managers (agents 1.43.0+).
            Set-Current 'group:nodert'
            Enter-Step 84 85 'Node.js'
            if (-not $OnLinux) {
                try {
                    $nodeUpdate = Get-NodeUpdate -Known @()
                    if ($nodeUpdate) { Set-Current "node::$($nodeUpdate.Avaliable):"; Install-NodeRelease -Version $nodeUpdate.Avaliable -State $state }
                } catch { "Node.js: $($_.Exception.Message)" }
            }
            Set-Current 'group:npm'
            Enter-Step 85 86 'npm install --global'
            foreach ($npmRow in @(try { Get-NpmUpdates } catch { })) {
                [string]$npmId = "$($npmRow.Id)"
                Set-Current "npm::${npmId}:"
                Invoke-NpmUpgrade -Id $npmId
            }
            Set-Current 'group:pythonrt'
            Enter-Step 86 87 'Python'
            if (-not $OnLinux) {
                try {
                    foreach ($pythonRow in @(Get-PythonRuntimeUpdate -Known @())) {
                        [string]$pythonTarget = "$($pythonRow.Avaliable)"
                        Set-Current "python::${pythonTarget}:"
                        Install-PythonRelease -Version $pythonTarget -State $state
                    }
                } catch { "Python: $($_.Exception.Message)" }
            }
            Set-Current 'group:pipglobal'
            Enter-Step 87 88 'pip install --upgrade'
            foreach ($pipRow in @(try { Get-PythonGlobalUpdates } catch { })) {
                [string]$pipId = "$($pipRow.Id)"
                Set-Current "pipglobal::${pipId}:"
                Invoke-PipGlobalUpgrade -Id $pipId
            }
            # A PowerShell 7 release no package manager updated (winget / apt do it themselves).
            Set-Current 'group:powershell'
            Enter-Step 88 90 'PowerShell 7'
            try {
                $release = Get-PowerShellReleaseUpdate -OnLinux $OnLinux -Known @() -BadVersionsPath $badVersions
                # Package managers ran first: still outdated means none of them manages PowerShell.
                if ($release) {
                    Install-PowerShellRelease -Version $release.Avaliable -OnLinux $OnLinux -State $state -BadVersionsPath $badVersions
                }
            }
            catch {
                "PowerShell 7: $($_.Exception.Message)"
            }
            Enter-Step 90 100 'PowerShell modules'
            try {
                # Not in the PowerShell that was just replaced (or that the restart finishes): the next run does it.
                if ($state.RestartAgent -or $state.PowerShellPending) {
                    "PowerShell modules: skipped, PowerShell was just updated$(if ($state.PowerShellPending) { ' and the restart finishes it' })"
                    $failed = @()
                } else {
                    $failed = @(Invoke-PowerShellModules -OnLinux $OnLinux -Update -OnProgress { param ($p, $m) Set-Progress $p $m })
                }
                if (-not $failed -and -not $state.RestartAgent -and -not $state.PowerShellPending) { 'PowerShell modules: up to date' }
                foreach ($module in $failed) {
                    $owner = if ($module.User) { ", user $($module.User)" } else { '' }
                    $reason = if ($module.Error) { $module.Error } elseif ($module.User) { 'in the user profile, only the user can update it' } else { 'not updated' }
                    "PowerShell module $($module.Name) $($module.Version) -> $($module.Available) ($($module.Edition)$owner): $reason"
                    # Modules only their user can update are no failure of this run.
                    if ($module.Error) { [void]$state.Failures.Add("PowerShell module $($module.Name): $($module.Error)") }
                }
            }
            catch {
                "PowerShell modules failed: $($_.Exception.Message)"
            }
        }
        Complete-Current
        $restart = if ($OnLinux) { Test-Path -Path /var/run/reboot-required } else { [bool]$state.Restart }
        if ($restart) { 'Restart required' }

        $runtimeAfter = if ($runtime -and (Test-Path -Path $runtime)) { $item = Get-Item -Path $runtime; "$($item.Length)|$($item.LastWriteTimeUtc.Ticks)" }
        if ($runtime -and $runtimeAfter -ne $runtimeBefore) {
            'PowerShell of the agent was updated, the agent restarts'
            $state.RestartAgent = $true
        }

        # The result for the portal, after the log lines; also in a file, in case the agent is
        # gone (restarted) before it reads the job.
        $result = [pscustomobject]@{ UpdateResult = $true; CommandId = $CommandId; Failures = @($state.Failures); Restart = $restart; RestartAgent = [bool]$state.RestartAgent }
        try { $result | ConvertTo-Json -Depth 4 -Compress | Set-Content -Path $ResultFile -Encoding UTF8 } catch { }
        $result
    }
    Save-CommandState
    Write-AgentLog "Installing updates started$(if ($Params) { " ($($Params.kind) $($Params.id))" }) (details in updates.log)"
}

function Sync-UpdateProgress {
    # Sends the progress the update job wrote, at most every 3 seconds.
    $job = $script:UpdateJob
    if (-not $job -or -not $script:UpdateCommandId -or ((Get-Date) - $script:UpdateProgressSent).TotalSeconds -lt 3) {
        return
    }
    $path = "$AgentDir/update-progress.json"
    try {
        $text = if (Test-Path -Path $path) { Get-Content -Path $path -Raw -Encoding UTF8 } else { $null }
    }
    catch {
        return
    }
    if (-not $text -or $text -eq $script:UpdateProgress) {
        return
    }
    $script:UpdateProgress = $text
    $script:UpdateProgressSent = Get-Date
    $progress = $text | ConvertFrom-Json
    [void](Send-CommandStatus -Id $script:UpdateCommandId -Status running -Progress $progress.progress -Message $progress.message -Current "$($progress.current)" -Done @($progress.done | ForEach-Object { "$_" }))
}

function Complete-UpdateJob {
    # Logs the finished update job and reports its result; returns $true when it finished, so
    # the inventory is refreshed. Starts the next queued update then.
    $job = $script:UpdateJob
    if (-not $job -or $job.State -eq 'Running') {
        return $false
    }

    $result = $null
    foreach ($line in @(Receive-Job -Job $job -ErrorAction SilentlyContinue 2>&1)) {
        if ($line.PSObject.Properties['UpdateResult']) { $result = $line; continue }
        Write-AgentLog "Updates: $line"
    }
    if ($job.State -ne 'Completed') {
        Write-AgentLog "Updates: job $($job.State): $($job.ChildJobs[0].JobStateInfo.Reason)"
    }
    Write-AgentLog ('Installing updates finished after {0:n0} min' -f ((Get-Date) - $script:UpdateJobStarted).TotalMinutes)
    Remove-Job -Job $job -Force
    Remove-Item -Path "$AgentDir/update-progress.json" -Force -ErrorAction SilentlyContinue
    $script:UpdateJob = $null

    $resultPath = "$AgentDir/update-result.json"
    if (-not $result -and (Test-Path -Path $resultPath)) {
        $saved = try { Get-Content -Path $resultPath -Raw -Encoding UTF8 | ConvertFrom-Json } catch { $null }
        if ($saved -and "$($saved.CommandId)" -eq "$($script:UpdateCommandId)") { $result = $saved }
    }
    Remove-Item -Path $resultPath -Force -ErrorAction SilentlyContinue
    if (-not $result) {
        [void](Send-CommandStatus -Id $script:UpdateCommandId -Status failed -Message "The update job ended unexpectedly ($($job.State))")
    } else {
        Send-UpdateResult -Id $script:UpdateCommandId -Result $result
    }
    $script:UpdateCommandId = $null
    Save-CommandState
    if ($result -and $result.RestartAgent) {
        # The agent runs in the PowerShell that was just replaced: start it again in the new one,
        # the waiting updates go on after the restart (commands-state.json).
        Write-AgentLog 'PowerShell updated, restarting the agent'
        if (-not $OnLinux) {
            Restart-AgentTask
        }
        exit 0
    }
    Start-NextUpdate

    return $true
}

function Start-NextUpdate {
    # Every update source (OS, apps, modules, docker) shares this queue and runs one after another: the next queued one, then
    # a waiting agent update.
    if (Test-UpdateBusy) {
        return
    }
    if ($script:UpdateQueue.Count -gt 0) {
        $next = $script:UpdateQueue.Dequeue()
        if ($next.Kind -eq 'pull' -or $next.Kind -eq 'recreate') {
            Start-DockerTask -Task $next
        }
        else {
            Start-UpdateJob -CommandId $next.Id -Params $next.Params
        }
        return
    }
    if ($script:DeferredAgentUpdate) {
        $id = $script:DeferredAgentUpdate
        $script:DeferredAgentUpdate = $null
        Save-CommandState
        Update-Agent -CommandId $id
    }
}

function Invoke-PowerAction {
    # Restarts or turns off the device, also while updates are being installed (their job and
    # installers are ended). Returns the reason when it did not work, $null when it is on its way.
    param ([switch]$Restart)

    if ($script:UpdateJob) {
        Write-AgentLog "$(if ($Restart) { 'Restart' } else { 'Turn off' }) while updates are being installed: they are interrupted"
        Save-CommandState
    }
    try {
        if ($OnLinux) {
            $output = if ($Restart) { systemctl reboot 2>&1 } else { systemctl poweroff 2>&1 }
            if ($LASTEXITCODE -ne 0) { throw "systemctl: exit $LASTEXITCODE $output" }
        } elseif ($Restart) {
            Restart-Computer -Force -ErrorAction Stop
        } else {
            # As the Start menu turns off: /hybrid keeps Fast Startup (a full shutdown, which Stop-Computer
            # does, leaves many network cards unable to wake the PC; without Fast Startup it is a normal one).
            $output = & shutdown.exe /s /hybrid /f /t 0 /d p:4:1 2>&1
            if ($LASTEXITCODE -ne 0) { throw "shutdown /hybrid: exit $LASTEXITCODE $output" }
        }
        return $null
    }
    catch {
        $first = $_.Exception.Message
    }
    # Second try, forced: the cmdlets refuse while an installation holds the shutdown (Windows) or
    # a unit blocks it (Linux).
    if ($OnLinux) {
        $output = if ($Restart) { systemctl reboot --force 2>&1 } else { systemctl poweroff --force 2>&1 }
    } else {
        $output = & shutdown.exe $(if ($Restart) { '/r' } else { '/s' }) /f /t 0 /d p:4:1 2>&1
    }
    if ($LASTEXITCODE -eq 0) {
        return $null
    }

    return "$first; forced: exit $LASTEXITCODE $output".Trim()
}

function Invoke-DeviceCommand {
    param (
        [Parameter(Mandatory = $true)]
        [string]
        $Command,
        # Given by servers that track commands: the id the progress and the result are reported with.
        $Id,
        $Params
    )

    if ($AllowedCommands -notcontains $Command) {
        Write-AgentLog "Ignoring unknown command '$Command'"
        [void](Send-CommandStatus -Id $Id -Status failed -Message "Unknown command '$Command'")
        return
    }

    Write-AgentLog "Executing command '$Command'$(if ($Id) { " ($Id)" })"
    switch ($Command) {
        'updateAgent' {
            # Replacing the agent ends the update job: the agent update waits for it.
            if (Test-UpdateBusy) {
                $script:DeferredAgentUpdate = $Id
                Save-CommandState
                [void](Send-CommandStatus -Id $Id -Status running -Message 'Waiting for the updates to finish')
                return
            }
            Update-Agent -CommandId $Id
        }
        'runScripts' {
            # Only a trigger: the runs are taken, verified and run by the main loop.
            $script:ScriptsRequested = $true
        }
        'sync' {
            # Everything collected again now (inventory, disk health) and reported right away; the
            # main loop does it (it owns the collection jobs) and reports the result.
            $script:SyncRequest = @{ Id = $Id; Phase = 'requested' }
            [void](Send-CommandStatus -Id $Id -Status running -Progress 5 -Message 'Collecting the inventory')
        }
        'checkUpdates' {
            # Only the update lists again (the inventory job: apt update / Windows Update / winget / modules ...), no disk health and no
            # security collection; reported right away. The main loop does it, like a sync (agents 1.51.0+).
            $script:SyncRequest = @{ Id = $Id; Phase = 'requested'; UpdatesOnly = $true }
            [void](Send-CommandStatus -Id $Id -Status running -Progress 5 -Message 'Checking for updates')
        }
        { $_ -in 'doUpdates', 'installUpdate' } {
            $updateParams = $null
            if ($Command -eq 'installUpdate') {
                try {
                    $updateParams = Test-UpdateParams -Params $Params
                }
                catch {
                    Write-AgentLog "Update refused: $($_.Exception.Message)" -ErrorRecord $_
                    [void](Send-CommandStatus -Id $Id -Status failed -Message "Refused by the agent: $($_.Exception.Message)")
                    return
                }
            }
            if ((Test-UpdateBusy) -or $script:UpdateQueue.Count -gt 0) {
                if (-not $Id -and -not $updateParams) {
                    Write-AgentLog 'Updates are already being installed, command ignored'
                    return
                }
                $script:UpdateQueue.Enqueue(@{ Id = $Id; Params = $updateParams })
                Save-CommandState
                [void](Send-CommandStatus -Id $Id -Status running -Message 'Waiting for the updates that are being installed')
                return
            }
            Start-UpdateJob -CommandId $Id -Params $updateParams
        }
        'wake' {
            if ((Get-WakeRelayLevel) -eq 'off') {
                [void](Send-CommandStatus -Id $Id -Status failed -Message 'The Wake-on-LAN relay is off on this device (wake_relay in config.json)')
                return
            }
            try {
                $wake = Test-WakeParams -Params $Params
                $via = @(Send-MagicPacket -Macs $wake.Macs -Broadcasts $wake.Broadcasts) -join ', '
                Write-AgentLog "Magic packet sent to $($wake.Macs -join ', ') via $via"
                # Running until the woken device reports (the server finishes it, or it times out).
                [void](Send-CommandStatus -Id $Id -Status running -Progress 50 -Message "Magic packet sent to $($wake.Macs -join ', ') via $via, waiting for the device to come online")
            }
            catch {
                Write-AgentLog "Wake-on-LAN failed: $($_.Exception.Message)" -ErrorRecord $_
                [void](Send-CommandStatus -Id $Id -Status failed -Message "Wake-on-LAN failed: $($_.Exception.Message)")
            }
        }
        'signConfig' {
            # The portal's approval of the config as it is in the file: the server signs the device, the hash the device
            # reported, the time and a nonce. Valid for a day; a change since the hash was reported does not match.
            $approved = $false
            try {
                $issued = [int64]$Params.issued_at
                $age = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - $issued
                $message = "$script:DeviceId`n$($Params.hash)`n$issued`n$($Params.nonce)"
                $approved = (Get-ConfigHash -Config (Read-AgentConfigFile)) -ceq "$($Params.hash)" -and $age -ge -300 -and $age -le 86400 -and
                    (Test-ServerSignature -Context 'MDM1-CONFIG' -Message $message -Signature "$($Params.signature)")
            }
            catch {
                Write-AgentLog "Approval refused: $($_.Exception.Message)" -ErrorRecord $_
            }
            if (-not $approved) {
                [void](Send-CommandStatus -Id $Id -Status failed -Message 'The approval does not match the configuration of this device')
                return
            }
            Sign-AgentConfig -Config (Read-AgentConfigFile)
            Write-AgentLog 'Configuration approved in the portal and signed'
            $script:ReportSoon = $true
            [void](Send-CommandStatus -Id $Id -Status succeeded -Message 'Configuration signed')
        }
        'pullContainerImage' {
            # Only when the approved config allows it (docker_actions on), one pull at a time, only the image of a container
            # of this device. The owner recreates the container afterwards.
            if ((Get-DockerActionsLevel) -ne 'on') {
                [void](Send-CommandStatus -Id $Id -Status failed -Message 'Docker actions are off on this device (docker_actions in the approved config)')
                return
            }
            $image = "$($Params.image)"
            if (-not (Test-DockerImageOnHost -Image $image)) {
                [void](Send-CommandStatus -Id $Id -Status failed -Message "Refused by the agent: $image is not the image of a container on this device")
                return
            }
            # Docker work is done one at a time (Install all sends a pull per image): the next ones wait in the queue.
            [bool]$waits = Add-DockerQueue -Kind 'pull' -CommandId $Id -Image $image
            # A waiting task has no progress (the portal shows it as waiting, not as a bar at 0 %).
            if ($waits) { [void](Send-CommandStatus -Id $Id -Status running -Message "Waiting for the Docker task before: pull $image") }
            else { [void](Send-CommandStatus -Id $Id -Status running -Message "Pulling $image") }
        }
        'recreateContainer' {
            # The second step of a container update: the container runs the image it was pulled to. Only with docker_actions on,
            # one at a time, only a container of this device that runs this image (the portal checks the same).
            if ((Get-DockerActionsLevel) -ne 'on') {
                [void](Send-CommandStatus -Id $Id -Status failed -Message 'Docker actions are off on this device (docker_actions in the approved config)')
                return
            }
            $container = "$($Params.container)"
            $image = "$($Params.image)"
            if (-not (Test-DockerContainerOnHost -Container $container -Image $image)) {
                [void](Send-CommandStatus -Id $Id -Status failed -Message "Refused by the agent: $container does not run $image on this device")
                return
            }
            [bool]$waits = Add-DockerQueue -Kind 'recreate' -CommandId $Id -Image $image -Container $container
            if ($waits) { [void](Send-CommandStatus -Id $Id -Status running -Message "Waiting for the Docker task before: recreate $container") }
            else { [void](Send-CommandStatus -Id $Id -Status running -Message "Recreating $container") }
        }
        'pingNow' {
            # Sync of a ping-only device: pinged now. Only an address the server gave this agent
            # for it (Set-PingTargets), the parameters carry just its id.
            $target = @($script:PingTargets | Where-Object { "$($_.Id)" -eq "$($Params.device)" }) | Select-Object -First 1
            if (-not $target) {
                [void](Send-CommandStatus -Id $Id -Status failed -Message 'It is not one of the devices this agent pings')
                return
            }
            $reply = (Invoke-Pings -Targets @($target) -TimeoutMs 2000)[$target.Id]
            $up = [bool]$reply.Up
            $via = if ($reply.Via) { " via $($reply.Via)" } else { '' }
            $result = @{ id = $target.Id; up = $up; rtt = $(if ($up) { $reply.Rtt } else { $null }); at = Get-UnixTime }
            [hashtable]$body = @{ results = @($result) }
            # What the server wants read from it (SNMP, the web page of a switch; agents 1.40.0+) is read now, without waiting for
            # the minute between two readings; what came of it goes to the message.
            [string]$note = ''
            [bool]$readFailed = $false
            if ($up -and $target.Probe) {
                if ($null -eq $script:ProbeAt) { $script:ProbeAt = @{} }
                $script:ProbeAt["$($target.Id)"] = Get-UnixTime
                [hashtable]$read = Invoke-LanProbe -Target $target
                $body['probes'] = @($read)
                if ($read.error -or $null -eq $read.body) {
                    $readFailed = $true
                    $note = "reading it failed: $(if ($read.error) { $read.error } else { 'no answer' })"
                }
                elseif ($target.Probe.PSObject.Properties['tls'] -and $target.Probe.tls) {
                    $note = "its API answered (HTTP $($read.status))"
                }
                elseif ($target.Probe.PSObject.Properties['snmp'] -and $target.Probe.snmp) {
                    $note = "SNMP $(if ($read.version -eq 0) { 'v1' } else { 'v2c' }) answered"
                }
                else {
                    $note = "its web page answered (HTTP $($read.status))"
                }
            }
            try { Invoke-MdmApi -Method Post -Path 'device/pings' -Token $script:AgentToken -Body $body | Out-Null } catch { Write-AgentLog "Ping result not sent: $($_.Exception.Message)" -ErrorRecord $_ }
            if ($up -and $readFailed) {
                [void](Send-CommandStatus -Id $Id -Status failed -Message "$($target.Address) answered in $($reply.Rtt) ms$via, but $note")
            } elseif ($up) {
                [void](Send-CommandStatus -Id $Id -Status succeeded -Message "$($target.Address) answered in $($reply.Rtt) ms$via$(if ($note) { "; $note" })")
            } else {
                [void](Send-CommandStatus -Id $Id -Status failed -Message "$($target.Address) did not answer within 2 s$via")
            }
        }
        'scanNetwork' {
            # Only when config.json allows it (network_discovery "scan"), one at a time, only a
            # network of an interface of this device.
            $level = Get-NetworkDiscovery
            if ($level -ne 'scan') {
                [void](Send-CommandStatus -Id $Id -Status failed -Message "Scans are not allowed on this device (network_discovery is '$level' in config.json)")
                return
            }
            if ($script:ScanCommand) {
                [void](Send-CommandStatus -Id $Id -Status failed -Message "Already scanning $($script:ScanCommand.Cidr)")
                return
            }
            try {
                $scan = Test-ScanParams -Params $Params
            }
            catch {
                [void](Send-CommandStatus -Id $Id -Status failed -Message "Refused by the agent: $($_.Exception.Message)")
                return
            }
            Start-NetworkScan -CommandId $Id -Scan $scan
            [void](Send-CommandStatus -Id $Id -Status running -Progress 0 -Message "Pinging the $($scan.Hosts) addresses of $($scan.Cidr) from $($scan.Interface)")
        }
        'scanPorts' {
            # Only when config.json allows it (port_scan "on"), one at a time, only an address of a
            # network of an interface of this device.
            $level = Get-PortScan
            if ($level -ne 'on') {
                [void](Send-CommandStatus -Id $Id -Status failed -Message "Port scans are not allowed on this device (port_scan is '$level' in config.json)")
                return
            }
            if ($script:PortScanCommand) {
                [void](Send-CommandStatus -Id $Id -Status failed -Message "Already scanning the ports of $($script:PortScanCommand.Ip)")
                return
            }
            try {
                $scan = Test-PortScanParams -Params $Params
            }
            catch {
                [void](Send-CommandStatus -Id $Id -Status failed -Message "Refused by the agent: $($_.Exception.Message)")
                return
            }
            Start-PortScan -CommandId $Id -Scan $scan
            [void](Send-CommandStatus -Id $Id -Status running -Progress 0 -Message "Scanning $(@($scan.Ports).Count) ports of $($scan.Ip)")
        }
        'turnOff' {
            [void](Send-CommandStatus -Id $Id -Status running -Message 'Shutting down')
            $failure = Invoke-PowerAction -Restart:$false
            if ($failure) {
                Write-AgentLog "Turn off failed: $failure" -IsError
                [void](Send-CommandStatus -Id $Id -Status failed -Message "Turn off failed: $failure")
            } else {
                [void](Send-CommandStatus -Id $Id -Status succeeded -Message 'Shutting down')
            }
        }
        'restart' {
            # Done when the agent is back after the restart.
            Save-PendingCommand -Id $Id -Command 'restart'
            [void](Send-CommandStatus -Id $Id -Status running -Message 'Restarting')
            $failure = Invoke-PowerAction -Restart
            if ($failure) {
                # Not restarting after all: report it now, so it can be tried again.
                Remove-Item -Path "$AgentDir/pending-command.json" -Force -ErrorAction SilentlyContinue
                Write-AgentLog "Restart failed: $failure" -IsError
                [void](Send-CommandStatus -Id $Id -Status failed -Message "Restart failed: $failure")
            }
        }
    }
}

function Invoke-DeviceCommands {
    # The commands of a server response: "tasks" (with ids, servers that track commands) or the
    # names in "commands" (older servers).
    param (
        [Parameter(Mandatory = $true)]
        $Response
    )

    if ($Response.PSObject.Properties['tasks']) {
        foreach ($task in @($Response.tasks)) {
            if ($task -and $task.command) {
                Invoke-DeviceCommandSafely -Command $task.command -Id $task.id -Params $task.params
            }
        }
        return
    }
    foreach ($command in @($Response.commands)) {
        if ($command) {
            Invoke-DeviceCommandSafely -Command $command
        }
    }
}

function Invoke-DeviceCommandSafely {
    # An error of one command is logged and reported as its result: the commands after it in the same
    # response were taken from the server too (they would wait for their timeout), and the connection
    # is not reset for it.
    param (
        [Parameter(Mandatory = $true)]
        [string]
        $Command,
        $Id,
        $Params
    )

    try {
        Invoke-DeviceCommand -Command $Command -Id $Id -Params $Params
    }
    catch {
        Write-AgentLog "Command '$Command'$(if ($Id) { " ($Id)" }) failed: $($_.Exception.Message)" -ErrorRecord $_
        if ($Id) { [void](Send-CommandStatus -Id $Id -Status failed -Message "Failed: $($_.Exception.Message)") }
    }
}

function Send-WsMessage {
    param (
        [Parameter(Mandatory = $true)]
        [System.Net.WebSockets.ClientWebSocket]
        $Socket,
        [Parameter(Mandatory = $true)]
        [hashtable]
        $Message
    )

    $bytes = [System.Text.Encoding]::UTF8.GetBytes(($Message | ConvertTo-Json -Depth 5 -Compress))
    $segment = New-Object 'System.ArraySegment[byte]' -ArgumentList (, $bytes)
    $Socket.SendAsync($segment, [System.Net.WebSockets.WebSocketMessageType]::Text, $true, [System.Threading.CancellationToken]::None).GetAwaiter().GetResult() | Out-Null
}

function Start-Realtime {
    param (
        [Parameter(Mandatory = $true)]
        [string]
        $Token
    )

    if ($NoRealtime) {
        return $null
    }

    $config = Invoke-MdmApi -Path 'device/realtime' -Token $Token
    if (-not $config.enabled) {
        return $null
    }

    # The WebSocket is /app at the address of the portal (nginx proxies it to Reverb), whatever
    # address the server has for Reverb itself; the server only gives the key and the channel.
    # Agents installed before 1.16.0 may still have -ReverbHost / -ReverbPort / -ReverbScheme on the
    # command line of their task / service: they are used until -Install runs again.
    $server = [Uri]$ServerUrl
    $https = if ($ReverbScheme) { $ReverbScheme -eq 'https' } else { $server.Scheme -eq 'https' }
    $wsHost = if ($ReverbHost) { $ReverbHost } else { $server.Host }
    $port = if ($ReverbPort) { $ReverbPort } elseif (-not $ReverbScheme -and -not $server.IsDefaultPort) { $server.Port } elseif ($https) { 443 } else { 80 }
    $key = if ($ReverbKey) { $ReverbKey } else { $config.key }
    $uri = "{0}://{1}:{2}/app/{3}?protocol=7&client=heimguard-agent&version=1.0&flash=false" -f $(if ($https) { 'wss' } else { 'ws' }), $wsHost, $port, $key

    $socket = New-Object System.Net.WebSockets.ClientWebSocket
    $socket.Options.KeepAliveInterval = [TimeSpan]::FromSeconds(30)
    # A server (or a proxy) that accepts the connection and never answers the handshake would hold the
    # whole agent, the heartbeat included: the attempt ends after 30 s.
    $limit = New-Object System.Threading.CancellationTokenSource
    try {
        $limit.CancelAfter(30000)
        $socket.ConnectAsync([Uri]$uri, $limit.Token).GetAwaiter().GetResult() | Out-Null
    }
    catch {
        $socket.Dispose()
        throw
    }
    finally {
        $limit.Dispose()
    }
    Write-AgentLog "WebSocket connected to $uri"

    return @{ Socket = $socket; Config = $config; Subscribed = $false }
}

function Receive-WsMessage {
    # Waits up to $TimeoutMs for a complete text message; returns $null on timeout.
    param (
        [Parameter(Mandatory = $true)]
        [hashtable]
        $Realtime,
        [int]
        $TimeoutMs = 1000
    )

    if (-not $Realtime.Pending) {
        $Realtime.Buffer = New-Object byte[] 8192
        $Realtime.Pending = $Realtime.Socket.ReceiveAsync((New-Object 'System.ArraySegment[byte]' -ArgumentList (, $Realtime.Buffer)), [System.Threading.CancellationToken]::None)
    }

    if (-not $Realtime.Pending.Wait($TimeoutMs)) {
        return $null
    }

    $result = $Realtime.Pending.Result
    $Realtime.Pending = $null

    if ($result.MessageType -eq [System.Net.WebSockets.WebSocketMessageType]::Close) {
        # A WebSocketException: the connection is set up again, it is not an error of the agent.
        throw (New-Object System.Net.WebSockets.WebSocketException "WebSocket closed by server: $($result.CloseStatusDescription)")
    }

    if (-not $Realtime.Message) {
        $Realtime.Message = New-Object System.IO.MemoryStream
    }
    $Realtime.Message.Write($Realtime.Buffer, 0, $result.Count)
    # Messages of the server are a few kB: one that never ends is a broken or hostile connection.
    if ($Realtime.Message.Length -gt 1MB) {
        $Realtime.Message = $null
        throw (New-Object System.Net.WebSockets.WebSocketException 'WebSocket message is larger than 1 MB')
    }

    if (-not $result.EndOfMessage) {
        return $null
    }

    $text = [System.Text.Encoding]::UTF8.GetString($Realtime.Message.ToArray())
    $Realtime.Message = $null

    return $text | ConvertFrom-Json
}

function Invoke-RealtimeMessage {
    param (
        [Parameter(Mandatory = $true)]
        [hashtable]
        $Realtime,
        [Parameter(Mandatory = $true)]
        $Message,
        [Parameter(Mandatory = $true)]
        [string]
        $Token
    )

    $data = $null
    if ($Message.data -is [string] -and $Message.data.Length -gt 0) {
        $data = $Message.data | ConvertFrom-Json
    }

    switch ($Message.event) {
        'pusher:connection_established' {
            $auth = Invoke-MdmApi -Method Post -Path 'broadcasting/auth' -Token $Token -Body @{
                socket_id    = $data.socket_id
                channel_name = $Realtime.Config.channel
            }
            Send-WsMessage -Socket $Realtime.Socket -Message @{
                event = 'pusher:subscribe'
                data  = @{ auth = $auth.auth; channel = $Realtime.Config.channel }
            }
        }
        'pusher_internal:subscription_succeeded' {
            $Realtime.Subscribed = $true
            Write-AgentLog "Subscribed to $($Message.channel)"
        }
        'pusher:ping' {
            Send-WsMessage -Socket $Realtime.Socket -Message @{ event = 'pusher:pong'; data = @{} }
        }
        'pusher:error' {
            throw (New-Object System.Net.WebSockets.WebSocketException "WebSocket error: $($Message.data)")
        }
        'command' {
            if ($Message.channel -ne $Realtime.Config.channel) {
                return
            }
            # Only a trigger signed by the server for this device and not older than 5 minutes;
            # the commands themselves come from the signed API, so nothing can be injected or replayed.
            $payload = if ($data.p -is [string]) { $data.p | ConvertFrom-Json } else { $null }
            if (-not (Test-ServerSignature -Context 'MDM1-WS' -Message "$($data.p)" -Signature "$($data.sig)") -or "$($payload.device_id)" -ne "$($script:DeviceId)" -or [Math]::Abs((Get-UnixTime) - [long]$payload.ts) -gt 300) {
                Write-AgentLog 'Ignoring a command event that is not signed by the server for this device' -IsError
                return
            }
            $response = Invoke-MdmApi -Method Post -Path 'device/commands/take' -Token $Token -Body @{}
            if ($response) { Invoke-DeviceCommands -Response $response }
        }
    }
}

function Initialize-SystemMetrics {
    # Plain Win32 calls: negligible cost and independent of the system language (unlike performance counters).
    if (-not ('MdmAgent.SystemMetrics' -as [type])) {
        Add-Type -Namespace MdmAgent -Name SystemMetrics -MemberDefinition @'
[DllImport("kernel32.dll", SetLastError = true)]
public static extern bool GetSystemTimes(out long idleTime, out long kernelTime, out long userTime);

[StructLayout(LayoutKind.Sequential)]
public struct SystemPowerStatus {
    public byte ACLineStatus;
    public byte BatteryFlag;
    public byte BatteryLifePercent;
    public byte SystemStatusFlag;
    public int BatteryLifeTime;
    public int BatteryFullLifeTime;
}

[DllImport("kernel32.dll")]
public static extern bool GetSystemPowerStatus(out SystemPowerStatus status);

[StructLayout(LayoutKind.Sequential)]
public class MemoryStatusEx {
    public uint dwLength = (uint)Marshal.SizeOf(typeof(MemoryStatusEx));
    public uint dwMemoryLoad;
    public ulong ullTotalPhys;
    public ulong ullAvailPhys;
    public ulong ullTotalPageFile;
    public ulong ullAvailPageFile;
    public ulong ullTotalVirtual;
    public ulong ullAvailVirtual;
    public ulong ullAvailExtendedVirtual;
}

[DllImport("kernel32.dll", SetLastError = true)]
public static extern bool GlobalMemoryStatusEx([In, Out] MemoryStatusEx buffer);
'@
    }
}

function Get-CpuMemoryCounters {
    # Cumulative CPU times and current memory, read with negligible cost.
    if ($OnLinux) {
        # Direct file reads, a pipeline would cost ~10x more.
        $fields = [System.IO.File]::ReadLines('/proc/stat') | Select-Object -First 1
        $cpu = [long[]]($fields.Split(' ', [System.StringSplitOptions]::RemoveEmptyEntries)[1..8])
        $memory = @{}
        foreach ($line in [System.IO.File]::ReadAllLines('/proc/meminfo')[0..4]) {
            $parts = $line.Split(' ', [System.StringSplitOptions]::RemoveEmptyEntries)
            $memory[$parts[0].TrimEnd(':')] = [long]$parts[1] * 1024
        }
        # user nice system idle iowait irq softirq steal
        return @{
            Idle        = $cpu[3] + $cpu[4]
            Total       = $cpu[0] + $cpu[1] + $cpu[2] + $cpu[3] + $cpu[4] + $cpu[5] + $cpu[6] + $cpu[7]
            MemoryUsed  = $memory['MemTotal'] - $memory['MemAvailable']
            MemoryTotal = $memory['MemTotal']
        }
    }

    Initialize-SystemMetrics
    $idle = $kernel = $user = [long]0
    [MdmAgent.SystemMetrics]::GetSystemTimes([ref]$idle, [ref]$kernel, [ref]$user) | Out-Null
    $memory = New-Object MdmAgent.SystemMetrics+MemoryStatusEx
    [MdmAgent.SystemMetrics]::GlobalMemoryStatusEx($memory) | Out-Null

    # Kernel time includes idle time.
    return @{
        Idle        = $idle
        Total       = $kernel + $user
        MemoryUsed  = $memory.ullTotalPhys - $memory.ullAvailPhys
        MemoryTotal = $memory.ullTotalPhys
    }
}

function Get-SystemMetrics {
    # CPU usage is the average since the previous call (i.e. over the whole heartbeat interval), so nothing is sampled in between.
    try {
        $counters = Get-CpuMemoryCounters

        $previous = $script:CpuTimes
        $script:CpuTimes = @{ Idle = $counters.Idle; Total = $counters.Total }
        if (-not $previous) {
            return $null
        }

        $total = $counters.Total - $previous.Total
        $cpu = if ($total -gt 0) { [math]::Round((1 - ($counters.Idle - $previous.Idle) / $total) * 100, 1) } else { 0 }

        return @{
            cpu          = [math]::Max(0, $cpu)
            memory_used  = $counters.MemoryUsed
            memory_total = $counters.MemoryTotal
        }
    }
    catch {
        return $null
    }
}

function Get-PowerStatus {
    param (
        [string]
        $PowerSupplyPath = '/sys/class/power_supply'
    )

    # Battery level and whether the device runs on mains power; null without a battery.
    if ($OnLinux) {
        $battery = Get-ChildItem -Path $PowerSupplyPath -Filter 'BAT*' -ErrorAction SilentlyContinue | Select-Object -First 1
        if (-not $battery) {
            return $null
        }
        $mains = @(Get-ChildItem -Path $PowerSupplyPath -ErrorAction SilentlyContinue | Where-Object {
                (Get-Content -Path "$($_.FullName)/type" -ErrorAction SilentlyContinue) -eq 'Mains'
            })
        $plugged = if ($mains) {
            [bool]($mains | Where-Object { (Get-Content -Path "$($_.FullName)/online" -ErrorAction SilentlyContinue) -eq '1' })
        } else {
            (Get-Content -Path "$($battery.FullName)/status" -ErrorAction SilentlyContinue) -ne 'Discharging'
        }
        $capacity = Get-Content -Path "$($battery.FullName)/capacity" -ErrorAction SilentlyContinue
        return [ordered]@{ battery = if ($capacity -match '^\d+$') { [int]$capacity } else { $null }; plugged = $plugged }
    }

    Initialize-SystemMetrics
    $status = New-Object MdmAgent.SystemMetrics+SystemPowerStatus
    # BatteryFlag 128 = no system battery, 255 = unknown.
    if (-not [MdmAgent.SystemMetrics]::GetSystemPowerStatus([ref]$status) -or $status.BatteryFlag -eq 128 -or $status.BatteryFlag -eq 255) {
        return $null
    }

    return [ordered]@{
        battery = if ($status.BatteryLifePercent -le 100) { [int]$status.BatteryLifePercent } else { $null }
        plugged = $status.ACLineStatus -eq 1
    }
}

function Get-LiveState {
    # Small, fast-changing state sent with the heartbeat (the full details go with the report):
    # restart pending, service and container states. Kept cheap, it runs every heartbeat.
    $services = [ordered]@{}
    if ($OnLinux) {
        foreach ($service in @(Get-AgentServices | Sort-Object -Property Name)) { $services[$service.Name] = $service.State }
    } else {
        Add-Type -AssemblyName System.ServiceProcess -ErrorAction SilentlyContinue
        # Start types (one service manager query each) change rarely: cached, only needed for stopped services.
        if (-not $script:StartTypes -or $script:StartTypesAt -lt (Get-Date).AddHours(-1)) {
            $script:StartTypes = @{}
            $script:StartTypesAt = Get-Date
        }
        foreach ($service in @([System.ServiceProcess.ServiceController]::GetServices() | Sort-Object -Property ServiceName)) {
            if ($service.Status -eq 'Running') {
                $services[$service.ServiceName] = 'running'
            } else {
                if (-not $script:StartTypes.ContainsKey($service.ServiceName)) {
                    $script:StartTypes[$service.ServiceName] = "$($service.StartType)"
                }
                if ($script:StartTypes[$service.ServiceName] -eq 'Automatic') { $services[$service.ServiceName] = 'stopped' }
            }
            $service.Dispose()
        }
    }

    $state = [ordered]@{
        restart_required = if ($OnLinux) { Test-Path -Path /var/run/reboot-required } else { [bool](Test-PendingReboot) }
        services         = $services
    }
    $power = Get-PowerStatus
    if ($power) {
        $state['power'] = $power
    }

    if (Test-DockerInstalled) {
        $lines = @(docker ps --all --no-trunc --format '{{.Names}}|{{.State}}|{{.Status}}' 2>$null)
        if ($LASTEXITCODE -eq 0) {
            $containers = [ordered]@{}
            foreach ($line in ($lines | Sort-Object)) {
                $name, $containerState, $status = "$line" -split '\|', 3
                if (-not $name) { continue }
                $containers[$name] = if ($containerState -eq 'running' -and $status -like '*(unhealthy)*') { 'unhealthy' } else { $containerState }
            }
            $state['containers'] = $containers
        }
    }

    return $state
}

function Get-Backlog {
    # Data collected while the server could not be reached (agents 1.11.0+): 'metrics' (CPU and
    # memory samples) and 'pings' (results of the ping-only devices), each with the time it was
    # taken. Kept until the server has it, also over a restart, in backlog-<kind>.jsonl: one JSON
    # object per line, so a new sample is appended (a few bytes written), not the whole list again.
    # backlog-<kind>.json (the list of agents before 1.46.1) is read once and moved into the
    # journal at the next save.
    param ([string]$Kind)

    if (-not $script:Backlog) { $script:Backlog = @{} }
    if (-not $script:BacklogLines) { $script:BacklogLines = @{} }
    if (-not $script:Backlog.ContainsKey($Kind)) {
        $list = New-Object System.Collections.ArrayList
        $base = "$AgentDir/backlog-$Kind"
        try {
            if (Test-Path -Path "$base.json") {
                foreach ($item in @(Get-Content -Path "$base.json" -Raw -Encoding UTF8 | ConvertFrom-Json | ForEach-Object { $_ })) { if ($item) { [void]$list.Add($item) } }
            }
        }
        catch { Write-AgentLog "Backlog ${Kind}: $($_.Exception.Message)" -ErrorRecord $_ }
        [int]$lines = 0
        try {
            if (Test-Path -Path "$base.jsonl") {
                foreach ($line in [System.IO.File]::ReadAllLines("$base.jsonl", [System.Text.Encoding]::UTF8)) {
                    if (-not $line.Trim()) { continue }
                    $lines++
                    # A line cut short (power lost while it was appended) is skipped; the others are kept.
                    try { [void]$list.Add(($line | ConvertFrom-Json)) } catch { }
                }
            }
        }
        catch { Write-AgentLog "Backlog ${Kind}: $($_.Exception.Message)" -ErrorRecord $_ }
        $script:Backlog[$Kind] = $list
        $script:BacklogLines[$Kind] = $lines
    }
    return , $script:Backlog[$Kind]
}

function Save-Backlog {
    # Rewrites the whole journal as one replacement (a file of the agent is written whole or not at all):
    # after a batch is sent, and when the journal has grown to twice its limit (see Add-Backlog).
    param ([string]$Kind)

    $list = Get-Backlog -Kind $Kind
    $base = "$AgentDir/backlog-$Kind"
    try {
        if ($list.Count -eq 0) {
            Remove-Item -Path "$base.jsonl", "$base.json" -Force -ErrorAction SilentlyContinue
            $script:BacklogLines[$Kind] = 0
            return
        }
        $text = (@($list | ForEach-Object { ConvertTo-Json -InputObject $_ -Depth 4 -Compress }) -join "`n") + "`n"
        Write-AgentFile -Path "$base.jsonl" -Text $text
        Remove-Item -Path "$base.json" -Force -ErrorAction SilentlyContinue
        $script:BacklogLines[$Kind] = $list.Count
    }
    catch { Write-AgentLog "Backlog ${Kind} not saved: $($_.Exception.Message)" -ErrorRecord $_ }
}

function Add-Backlog {
    # Keeps the newest $Max items (a day of samples every 30 s). The new items are appended to the journal;
    # the journal is rewritten whole only when it would hold twice $Max lines (then the dropped ones go).
    param ([string]$Kind, $Items, [int]$Max)

    $list = Get-Backlog -Kind $Kind
    if ($list.Count -eq 0) { Write-AgentLog "Server not reachable: keeping the $Kind until it is" }
    $new = @($Items | Where-Object { $_ })
    foreach ($item in $new) { [void]$list.Add($item) }
    if ($list.Count -gt $Max) { $list.RemoveRange(0, $list.Count - $Max) }
    if ($new.Count -eq 0) { return }
    [int]$lines = $script:BacklogLines[$Kind] + $new.Count
    if ($lines -gt 2 * $Max) { Save-Backlog -Kind $Kind; return }
    try {
        $text = (@($new | ForEach-Object { ConvertTo-Json -InputObject $_ -Depth 4 -Compress }) -join "`n") + "`n"
        [System.IO.File]::AppendAllText("$AgentDir/backlog-$Kind.jsonl", $text, [System.Text.UTF8Encoding]::new($false))
        $script:BacklogLines[$Kind] = $lines
    }
    catch { Write-AgentLog "Backlog ${Kind} not saved: $($_.Exception.Message)" -ErrorRecord $_ }
}

function Send-Backlog {
    # Sends what was collected while the server could not be reached, in batches, once the server
    # answers again (at most every 20 s, oldest first).
    param ([Parameter(Mandatory = $true)][string]$Token)

    if ($script:BacklogSent -and ((Get-Date) - $script:BacklogSent).TotalSeconds -lt 20) { return }
    $script:BacklogSent = Get-Date
    Send-AgentErrors -Token $Token
    foreach ($kind in 'metrics', 'pings') {
        $list = Get-Backlog -Kind $kind
        if ($list.Count -eq 0) { continue }
        $batch = @($list | Select-Object -First $(if ($kind -eq 'metrics') { 600 } else { 2000 }))
        try {
            $response = if ($kind -eq 'metrics') {
                Invoke-MdmApi -Method Post -Path 'device/metrics/backfill' -Token $Token -Body @{ samples = $batch }
            } else {
                Invoke-MdmApi -Method Post -Path 'device/pings' -Token $Token -Body @{ results = @(); backlog = $batch }
            }
            $list.RemoveRange(0, $batch.Count)
            Save-Backlog -Kind $kind
            $stored = if ($kind -eq 'metrics') { $response.taken } else { $response.backfilled }
            Write-AgentLog "Sent $($batch.Count) $kind collected while the server was not reachable ($stored stored), $($list.Count) left"
        }
        catch {
            if ($_.Exception.Data['MdmStatus'] -in 403, 404) {
                # A server without backfill (or an agent that does not sign): nothing to wait for.
                $list.Clear()
                Save-Backlog -Kind $kind
            }
            Write-AgentLog "Backlog ($kind) not sent: $($_.Exception.Message)" -ErrorRecord $_
        }
    }
}

function Send-Heartbeat {
    param (
        $Realtime,
        [Parameter(Mandatory = $true)]
        [string]
        $Token
    )

    $metrics = Get-SystemMetrics

    # The live state is sent only when it changed; the server keeps the last one.
    $state = $null
    try {
        $current = Get-LiveState
        $stateJson = $current | ConvertTo-Json -Depth 4 -Compress
        if ($stateJson -ne $script:LastStateJson) { $state = $current }
    }
    catch {
        Write-AgentLog "Live state failed: $($_.Exception.Message)" -ErrorRecord $_
    }
    # Reverb limits messages to 10 kB (with the signature): a large state (many services) goes over HTTPS instead.
    $stateOverWs = $state -and $stateJson.Length -le 7000

    # Kept for later when the server cannot be reached now (see Send-Backlog).
    $sample = if ($metrics) { [ordered]@{ at = Get-UnixTime; cpu = $metrics.cpu; memory_used = $metrics.memory_used; memory_total = $metrics.memory_total } } else { $null }

    if ($Realtime -and $Realtime.Subscribed) {
        # Signed with the device key, for this device, once (nonce).
        $payload = [ordered]@{ device_id = $script:DeviceId; ts = Get-UnixTime; nonce = New-Nonce; metrics = $metrics; state = $(if ($stateOverWs) { $state } else { $null }) } | ConvertTo-Json -Depth 6 -Compress
        $data = @{ p = $payload; sig = New-DeviceSignature -Context 'MDM1-HB' -Message $payload }
        # A failed send throws: the connection is reset and the state is sent again later.
        try {
            Send-WsMessage -Socket $Realtime.Socket -Message @{ event = 'client-heartbeat'; channel = $Realtime.Config.channel; data = $data }
        }
        catch {
            if ($sample) { Add-Backlog -Kind 'metrics' -Items $sample -Max 2880 }
            throw
        }
        Send-Backlog -Token $Token
        if ($stateOverWs) {
            $script:LastStateJson = $stateJson
            return
        }
        $metrics = $null
        $sample = $null
    }
    if (-not $state -and $Realtime -and $Realtime.Subscribed) {
        return
    }

    try {
        Invoke-MdmApi -Method Post -Path 'device/heartbeat' -Token $Token -Body @{ metrics = $metrics; state = $state } | Out-Null
        if ($state) { $script:LastStateJson = $stateJson }
        Send-Backlog -Token $Token
    }
    catch {
        Write-AgentLog "Heartbeat failed: $($_.Exception.Message)" -ErrorRecord $_
        if ($sample -and $null -eq $_.Exception.Data['MdmStatus']) {
            # Not reached at all (an answer with an error would not change by waiting).
            Add-Backlog -Kind 'metrics' -Items $sample -Max 2880
        }
    }
}

function Start-Agent {
    Initialize-AgentErrors
    Initialize-AgentSettings
    # Keep the agent in the background, user applications take precedence.
    try { [System.Diagnostics.Process]::GetCurrentProcess().PriorityClass = [System.Diagnostics.ProcessPriorityClass]::BelowNormal } catch { }

    $config = Initialize-ServerKey
    Protect-AgentPath -Path $AgentDir -Directory
    $Token = Get-AgentToken
    $script:AgentToken = $Token
    $script:UpdateQueue = New-Object System.Collections.Queue
    $script:UpdateProgressSent = [DateTime]::MinValue
    $pendingChecked = $false
    $nextPendingCheck = Get-Date
    $migrationDone = $false
    $nextMigrationCheck = Get-Date
    # Read again: an enrolment just now registered the key.
    $script:KeyRegistered = [bool](Get-AgentConfig)['key_registered']
    Write-AgentLog ('Agent {0} started (PowerShell {1}, {2}, server {3})' -f $AgentVersion, $PSVersionTable.PSVersion, $(if ($OnLinux) { 'Linux' } else { 'Windows' }), $ServerUrl)
    if ($OnLinux) {
        try { Repair-AgentService } catch { Write-AgentLog "The service unit was not repaired: $($_.Exception.Message)" -IsError }
    }
    $inventory = Get-CachedInventory
    # First inventory a few minutes after start, so it does not add to the load during boot.
    $nextInventory = if ($inventory -and -not $inventory.Stale) { $inventory.CollectedAt.AddSeconds($InventoryInterval) } elseif ($inventory) { (Get-Date).AddMinutes(1) } else { (Get-Date).AddMinutes(5) }
    $inventoryJob = $null
    # Virtual disks have no S.M.A.R.T. values: no disk health on VMs and containers.
    $virtualization = try { if ($OnLinux) { Get-LinuxVirtualization } else { $system = Get-CimInstance -ClassName Win32_ComputerSystem -Property Manufacturer, Model; Get-Virtualization -Vendor $system.Manufacturer -Product $system.Model } } catch { $null }
    $health = if ($virtualization) { $null } else { Get-CachedInventory -Name 'health' }
    $nextHealth = if ($virtualization) { [DateTime]::MaxValue } elseif ($health -and -not $health.Stale) { $health.CollectedAt.AddSeconds($HealthInterval) } else { (Get-Date).AddMinutes(2) }
    if ($virtualization) {
        Write-AgentLog "Running in a $($virtualization.Type) ($($virtualization.Name)), disk health is not collected"
    }
    $healthJob = $null
    # Security inventory (hourly): the first one a few minutes after start, so it does not add to the load during boot.
    $securityState = Get-SecurityState
    $nextSecurity = if ($securityState -and $securityState.SentAt -le (Get-Date)) { $securityState.SentAt.AddSeconds($SecurityInterval) } else { (Get-Date).AddMinutes(3) }
    $securityJob = $null
    $securityStarted = $null
    # The watch probe (agents 1.49.0+): the software of the open findings read again between two hourly collections.
    $watchJob = $null
    $watchStarted = Get-Date
    $nextWatch = (Get-Date).AddMinutes(2)
    $lastReport = [DateTime]::MinValue
    $realtime = $null
    $nextConnect = Get-Date
    $lastActivity = Get-Date
    $lastHeartbeat = [DateTime]::MinValue
    $lastPackageCheck = [DateTime]::MinValue

    while ($true) {
        try {
            if (-not $script:KeyRegistered) {
                # Updated from an agent that did not sign, or the key was reset in the portal.
                Register-DeviceKey -Token $Token
            }
            if (-not $pendingChecked -and (Get-Date) -ge $nextPendingCheck) {
                # A restart or agent update of the last run is done now.
                $pendingChecked = Complete-PendingCommand
                if ($pendingChecked) {
                    # Installations of agents before 1.32.0 move to the HeimGuard names (the server is reached).
                    $moving = try { Start-AgentMigration } catch { Write-AgentLog "Moving to the HeimGuard names failed: $($_.Exception.Message)" -IsError; $false }
                    if ($moving) {
                        # Linux: the move stops this service; Windows: it waits for this process to end.
                        if ($OnLinux) { Start-Sleep -Seconds 60 }
                        exit 0
                    }
                    Restore-CommandState
                }
                $nextPendingCheck = (Get-Date).AddSeconds(30)
            }

            # The old installation is removed once the move to the HeimGuard names has ended.
            if ($pendingChecked -and -not $migrationDone -and (Get-Date) -ge $nextMigrationCheck) {
                $nextMigrationCheck = (Get-Date).AddMinutes(5)
                $migrationDone = try { Complete-AgentMigration } catch { Write-AgentLog "Removing the old installation failed: $($_.Exception.Message)" -IsError; $false }
            }

            if (-not $Once -and ((Get-Date) - $lastHeartbeat).TotalSeconds -ge $HeartbeatInterval) {
                $lastHeartbeat = Get-Date
                Send-Heartbeat -Realtime $realtime -Token $Token
                Send-PingResults -Token $Token
                $lastActivity = Get-Date
            }

            if ($inventoryJob -and $inventoryJob.State -ne 'Running') {
                if ($inventoryJob.State -eq 'Completed') {
                    $data = Receive-Job -Job $inventoryJob
                    if ($data.os_updates_error) { Write-AgentLog "OS update check failed: $($data.os_updates_error)" }
                    Write-AgentLog ('Inventory collected: {0} OS, {1} application, {2} module update(s)' -f @($data.os_updates).Count, @($data.packages_updates).Count, @($data.module_updates).Count)
                    Save-CachedInventory -Data $data
                    $inventory = @{ CollectedAt = Get-Date; Data = $data }
                    $lastReport = [DateTime]::MinValue
                    if ($script:SyncRequest -and $script:SyncRequest.Phase -eq 'collecting') {
                        $script:SyncRequest.InventoryDone = $true
                        [void](Send-CommandStatus -Id $script:SyncRequest.Id -Status running -Progress 60 -Message 'Inventory collected')
                    }
                } else {
                    Write-AgentLog "Inventory collection failed: $($inventoryJob.ChildJobs[0].JobStateInfo.Reason)" -IsError
                    if ($script:SyncRequest -and $script:SyncRequest.Phase -eq 'collecting') {
                        [void](Send-CommandStatus -Id $script:SyncRequest.Id -Status failed -Message "Inventory collection failed: $($inventoryJob.ChildJobs[0].JobStateInfo.Reason)")
                        $script:SyncRequest = $null
                    }
                }
                Remove-Job -Job $inventoryJob -Force
                $inventoryJob = $null
            }
            if ((Sync-NetworkScan) -or $script:ReportSoon) {
                $script:ReportSoon = $false
                $lastReport = [DateTime]::MinValue
            }
            Sync-PortScan
            Sync-DockerPull
            Sync-DockerRecreate
            Start-NextUpdate
            if ($script:DockerRecreatedImages -and $script:DockerRecreatedImages.Count -gt 0 -and $inventory -and -not $inventoryJob) {
                [string[]]$recreatedImages = @($script:DockerRecreatedImages)
                $script:DockerRecreatedImages.Clear()
                try { if (Clear-DockerImageUpdate -Inventory $inventory -Images $recreatedImages) { $script:ReportSoon = $true } }
                catch { Write-AgentLog "Docker image update not cleared: $($_.Exception.Message)" -ErrorRecord $_ }
            }
            Sync-UpdateProgress
            if (Complete-UpdateJob) {
                # Show what is left right away instead of the pre-update list for 6 hours.
                $nextInventory = Get-Date
            }
            try {
                if ($script:ScriptsRequested -and -not $script:CurrentScript -and $script:ScriptQueue.Count -eq 0) {
                    Request-ScriptRuns -Token $Token
                }
                Update-ScriptRun -Token $Token
            }
            catch {
                # Script problems must not tear down the WebSocket connection.
                Write-AgentLog "Scripts: $($_.Exception.Message)" -ErrorRecord $_
            }
            if ($OnLinux -and $inventory -and -not $inventoryJob -and ((Get-Date) - $lastPackageCheck).TotalSeconds -ge 60) {
                # Packages installed outside the agent (apt, unattended-upgrades): collect again once
                # dpkg has been quiet for 2 minutes, so the portal does not list installed updates.
                $lastPackageCheck = Get-Date
                $dpkgChanged = (Get-Item -Path /var/lib/dpkg/status -ErrorAction SilentlyContinue).LastWriteTime
                if ($dpkgChanged -gt $inventory.CollectedAt -and $dpkgChanged -lt (Get-Date).AddMinutes(-2) -and $nextInventory -gt (Get-Date)) {
                    Write-AgentLog 'Packages changed, collecting the inventory again'
                    $nextInventory = Get-Date
                }
            }
            if ($script:SyncRequest -and $script:SyncRequest.Phase -eq 'requested') {
                # Sync: collect everything now. A collection already running is waited for.
                Write-AgentLog 'Sync requested: collecting the inventory and disk health now'
                $script:SyncRequest.Phase = 'collecting'
                $script:SyncRequest.InventoryDone = $false
                if (-not $inventoryJob) { $nextInventory = Get-Date }
                if (-not $script:SyncRequest.UpdatesOnly) {
                    if (-not $virtualization -and -not $healthJob) { $nextHealth = Get-Date }
                    if (-not $securityJob) { $nextSecurity = Get-Date }
                }
            }
            if (-not $inventoryJob -and (Get-Date) -ge $nextInventory) {
                Write-AgentLog 'Inventory collection started'
                $nextInventory = (Get-Date).AddSeconds($InventoryInterval)
                $inventoryJob = Start-InventoryCollection
            }

            Test-JobOverdue -Job $inventoryJob -Label 'The inventory collection' -Minutes 180
            Test-JobOverdue -Job $healthJob -Label 'The disk health collection' -Minutes 60
            Test-JobOverdue -Job $securityJob -Label 'The security collection' -Minutes 120

            if ($healthJob -and $healthJob.State -ne 'Running') {
                if ($healthJob.State -eq 'Completed') {
                    $data = Receive-Job -Job $healthJob | Select-Object -Last 1
                    Save-CachedInventory -Data $data -Name 'health'
                    $health = @{ CollectedAt = Get-Date; Data = $data }
                    $lastReport = [DateTime]::MinValue
                } else {
                    Write-AgentLog "Disk health collection failed: $($healthJob.ChildJobs[0].JobStateInfo.Reason)" -IsError
                }
                Remove-Job -Job $healthJob -Force
                $healthJob = $null
            }
            if (-not $healthJob -and (Get-Date) -ge $nextHealth) {
                $nextHealth = (Get-Date).AddSeconds($HealthInterval)
                $healthJob = Start-HealthCollection -Previous $health.Data
            }

            if ($securityJob -and $securityJob.State -ne 'Running') {
                try {
                    if ($securityJob.State -eq 'Completed') {
                        $data = Receive-Job -Job $securityJob | Select-Object -Last 1
                        [void](Send-SecurityInventory -Data $data -StartedAt $securityStarted -Token $Token)
                    } else {
                        Write-AgentLog "Security inventory failed: $($securityJob.ChildJobs[0].JobStateInfo.Reason)" -IsError
                    }
                }
                catch {
                    # Sent again with the next collection (the events since the last one that was taken).
                    Write-AgentLog "Security inventory not sent: $($_.Exception.Message)" -ErrorRecord $_
                    $nextSecurity = (Get-Date).AddMinutes(10)
                }
                Remove-Job -Job $securityJob -Force
                $securityJob = $null
            }
            if (-not $securityJob -and (Get-Date) -ge $nextSecurity) {
                # Events since the last collection the server took, at most a day back.
                $state = Get-SecurityState
                $since = if ($state -and $state.Since -gt (Get-Date).AddDays(-1)) { $state.Since } else { (Get-Date).AddDays(-1) }
                $securityStarted = Get-Date
                $nextSecurity = (Get-Date).AddSeconds($SecurityInterval)
                $sendLogs = (Get-SecurityLogsLevel) -eq 'on'
                $policy = if ($sendLogs) { Get-SecurityPolicy -Token $Token } else { $null }
                $securityJob = Start-SecurityCollection -Since $since -InContainer ($virtualization -and $virtualization.Type -eq 'container') -FileScan ((Get-FileScanLevel) -eq 'on') -SendLogs ($sendLogs -and $null -ne $policy) -PolicyJson $(if ($policy) { $policy | ConvertTo-Json -Depth 6 -Compress } else { '' }) -CursorsJson ((Get-SecurityCursors) | ConvertTo-Json -Compress)
            }

            # The watch probe: what the policy lists (the software of the open findings) is read again and a difference is sent at once,
            # so a finding does not wait for the next hourly collection. Not while the hourly collection runs.
            if ($watchJob -and $watchJob.State -ne 'Running') {
                try {
                    if ($watchJob.State -eq 'Completed') {
                        $result = Receive-Job -Job $watchJob | Select-Object -Last 1
                        if ($result) { [void](Send-WatchDelta -Result $result -Token $Token) }
                    } else {
                        Write-AgentLog "Watch probe failed: $($watchJob.ChildJobs[0].JobStateInfo.Reason)"
                    }
                }
                catch { Write-AgentLog "Watch probe not sent: $($_.Exception.Message)" }
                Remove-Job -Job $watchJob -Force
                $watchJob = $null
            }
            elseif ($watchJob -and ((Get-Date) - $watchStarted).TotalMinutes -ge 5) {
                Write-AgentLog 'Watch probe ended: it ran for more than 5 minutes'
                Stop-Job -Job $watchJob -ErrorAction SilentlyContinue
                Remove-Job -Job $watchJob -Force
                $watchJob = $null
            }
            if (-not $watchJob -and -not $securityJob -and (Get-Date) -ge $nextWatch) {
                $nextWatch = (Get-Date).AddSeconds($WatchInterval)
                try {
                    $policyNow = Invoke-MdmApi -Method Get -Path 'device/security/policy' -Token $Token
                    if ($policyNow -and $policyNow.watch -and @($policyNow.watch).Count -gt 0) {
                        $watchStarted = Get-Date
                        $watchJob = Start-WatchProbe -WatchJson (ConvertTo-Json -InputObject @($policyNow.watch) -Compress -Depth 4)
                    }
                }
                catch { Write-AgentLog "Watch probe not started: $($_.Exception.Message)" }
            }

            if ($script:SyncRequest -and $script:SyncRequest.Phase -eq 'collecting' -and $script:SyncRequest.InventoryDone -and ($script:SyncRequest.UpdatesOnly -or -not $healthJob)) {
                # Collected: the full report goes now.
                $script:SyncRequest.Phase = 'report'
                [void](Send-CommandStatus -Id $script:SyncRequest.Id -Status running -Progress 90 -Message 'Sending the report')
                $lastReport = [DateTime]::MinValue
            }

            if (((Get-Date) - $lastReport).TotalSeconds -ge $ReportInterval) {
                $lastReport = Get-Date
                try {
                    Send-Report -Data (Get-Report -Inventory $inventory.Data -Health $health.Data) -Token $Token
                    Complete-NetworkScan
                    if ($script:SyncRequest -and $script:SyncRequest.Phase -eq 'report') {
                        [void](Send-CommandStatus -Id $script:SyncRequest.Id -Status succeeded -Progress 100 -Message $(if ($script:SyncRequest.UpdatesOnly) { 'Updates checked' } else { 'Synced' }))
                        $script:SyncRequest = $null
                    }
                }
                catch {
                    # HTTP problems must not tear down the WebSocket connection.
                    Write-AgentLog "Report failed: $($_.Exception.Message)" -ErrorRecord $_
                    Complete-NetworkScan -Failure $_.Exception.Message
                    if ($script:SyncRequest -and $script:SyncRequest.Phase -eq 'report') {
                        [void](Send-CommandStatus -Id $script:SyncRequest.Id -Status failed -Message "Report failed: $($_.Exception.Message)")
                        $script:SyncRequest = $null
                    }
                }
                if ($Once) {
                    return
                }
            }

            if (-not $realtime -and (Get-Date) -ge $nextConnect) {
                $realtime = Start-Realtime -Token $Token
                $lastActivity = Get-Date
                if (-not $realtime) {
                    # WebSocket not enabled on the server, rely on HTTP reports only.
                    $nextConnect = (Get-Date).AddMinutes(15)
                }
            }

            if ($realtime) {
                $message = Receive-WsMessage -Realtime $realtime
                if ($message) {
                    $lastActivity = Get-Date
                    Invoke-RealtimeMessage -Realtime $realtime -Message $message -Token $Token
                } elseif (((Get-Date) - $lastActivity).TotalSeconds -ge 60) {
                    Send-WsMessage -Socket $realtime.Socket -Message @{ event = 'pusher:ping'; data = @{} }
                    $lastActivity = Get-Date
                }
            } else {
                Start-Sleep -Seconds 1
            }
        }
        catch {
            Write-AgentLog "Error: $($_.Exception.Message)" -ErrorRecord $_
            if ($realtime) {
                $realtime.Socket.Dispose()
                $realtime = $null
            }
            # Back off before reconnecting.
            $nextConnect = (Get-Date).AddSeconds(15)
            Start-Sleep -Seconds 5
        }
    }
}

#endregion

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

if ($env:MDM_AGENT_NO_START) {
    return
}

if (-not $ServerUrl) {
    Write-Host 'The address of the portal is needed: -ServerUrl https://mdm.example.com (see Add device in the portal).' -ForegroundColor Red
    exit 1
}

if ($Install) {
    # Check privileges before anything else, so a failed install does not use up the enrolment code.
    if (-not (Test-AgentAdmin)) {
        $hint = if ($OnLinux) { 'run it with sudo (sudo pwsh ...)' } else { 'run PowerShell as Administrator' }
        Write-Host "The agent installs a system service and needs administrator rights: $hint." -ForegroundColor Red
        Remove-TemporaryInstaller
        exit 1
    }

    # The installer may run from a temporary download, install the agent to a permanent location.
    $movedFrom = $null
    if (-not $InstallPath) {
        $InstallPath = $DefaultAgentDir
        # An installation of an agent before 1.32.0 in the old directory moves to the new one: its agent is stopped
        # (Register-AgentTask / -Service replace its task or service), its files are copied, the old directory
        # is removed once the agent runs from the new one.
        $hasToken = { param ($dir) @('token', 'Token.xml', 'token.dat' | Where-Object { Test-Path -Path (Join-Path $dir $_) }).Count -gt 0 }
        if ((Test-Path -Path $LegacyAgentDir) -and (& $hasToken $LegacyAgentDir) -and -not ((Test-Path -Path $InstallPath) -and (& $hasToken $InstallPath))) {
            Write-Host "Moving the installation from $LegacyAgentDir to $InstallPath." -ForegroundColor Yellow
            if ($OnLinux) {
                systemctl stop "$LegacyAgentService.service" 2>&1 | Out-Null
            } else {
                Stop-ScheduledTask -TaskName $LegacyAgentName -ErrorAction SilentlyContinue
                Get-CimInstance -ClassName Win32_Process -Filter "Name = 'powershell.exe' OR Name = 'pwsh.exe'" -ErrorAction SilentlyContinue |
                    Where-Object { $_.CommandLine -like "*$LegacyAgentDir\app.ps1*" -and $_.ProcessId -ne $PID } |
                    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
            }
            New-Item -ItemType Directory -Force -Path $InstallPath | Out-Null
            Protect-AgentPath -Path $InstallPath -Directory
            if ($OnLinux) { cp -a "$LegacyAgentDir/." "$InstallPath/" } else { Copy-Item -Path (Join-Path $LegacyAgentDir '*') -Destination $InstallPath -Recurse -Force }
            $movedFrom = $LegacyAgentDir
        }
    }
    New-Item -ItemType Directory -Force -Path $InstallPath | Out-Null
    $AgentDir = (Resolve-Path -Path $InstallPath).Path

    # An existing installation keeps its token: the run only updates the agent and the service,
    # the device is not enrolled again (an enrolment code is not needed and not used up).
    $existing = @($(if ($OnLinux) { 'token' } else { 'Token.xml', 'token.dat' }) | Where-Object { Test-Path -Path (Join-Path $AgentDir $_) }).Count -gt 0
    if ($existing) {
        Write-Host "Existing installation found in $AgentDir, updating the agent to $AgentVersion." -ForegroundColor Yellow
    }

    $target = Join-Path $AgentDir 'app.ps1'
    if ($PSCommandPath -ne $target) {
        Copy-Item -Path $PSCommandPath -Destination $target -Force
    }

    Protect-AgentPath -Path $AgentDir -Directory
    $config = Initialize-ServerKey
    if ($DisableScripts -or $EnableScripts) {
        $config['scripts_enabled'] = [bool]$EnableScripts
        Save-AgentConfig -Config $config
    }
    if ($NetworkDiscovery) {
        $config['network_discovery'] = $NetworkDiscovery
        Save-AgentConfig -Config $config
    }
    if ($SecurityLogs) {
        $config['security_logs'] = $SecurityLogs
        Save-AgentConfig -Config $config
    }
    if ($FileScan) {
        $config['file_scan'] = $FileScan
        Save-AgentConfig -Config $config
    }
    if ($PortScan) {
        $config['port_scan'] = $PortScan
        Save-AgentConfig -Config $config
    }
    if ($DockerActions) {
        $config['docker_actions'] = $DockerActions
        Save-AgentConfig -Config $config
    }
    Save-AgentSettings -Config $config
    Write-Host "Server key: $($config['server_key'].fingerprint)" -ForegroundColor Yellow
    Write-Host "Remediation scripts: $(if ($config['scripts_enabled']) { 'enabled' } else { 'disabled' }) (config.json)" -ForegroundColor Yellow
    Write-Host "Network discovery: $(Get-NetworkDiscovery -Config $config) (config.json)" -ForegroundColor Yellow
    Write-Host "Port scanning: $(Get-PortScan -Config $config) (config.json)" -ForegroundColor Yellow
    Write-Host "Security logs: $(Get-SecurityLogsLevel -Config $config) (config.json)" -ForegroundColor Yellow
    Write-Host "File scan: $(Get-FileScanLevel -Config $config) (config.json)" -ForegroundColor Yellow
    Write-Host "Docker actions: $(Get-DockerActionsLevel -Config $config) (config.json; a later change waits for the approval in the portal)" -ForegroundColor Yellow

    if ($OnLinux) {
        # The service runs as root like this installer: enrol right away.
        Get-AgentToken | Out-Null
        Register-AgentService
    } else {
        # The task runs as SYSTEM, which cannot read what this administrator encrypts: the agent
        # enrols (token, device key) itself on its first start, this only hands over the code or
        # the token of an older installation.
        $userPath = Join-Path $AgentDir 'Token.xml'
        if (Test-Path -Path $userPath) {
            try {
                Set-Content -Path (Join-Path $AgentDir 'token.dat') -Value (Protect-MachineSecret -Text (Read-UserToken -Path $userPath)) -NoNewline
                Protect-AgentPath -Path (Join-Path $AgentDir 'token.dat')
                Remove-Item -Path $userPath -Force
                Write-Host 'The device token of the older installation is handed over to the SYSTEM task.' -ForegroundColor Yellow
            }
            catch {
                # Already written by the SYSTEM task, nothing to hand over.
            }
        } elseif (-not $existing) {
            if (-not $EnrolmentCode) {
                Write-Host 'An enrolment code is needed (-EnrolmentCode, see Add device in the portal).' -ForegroundColor Red
                exit 1
            }
            $config['enrolment_code'] = "$EnrolmentCode"
            Save-AgentConfig -Config $config
        }

        $since = '{0:yyyy-MM-dd HH:mm:ss}' -f (Get-Date)
        Register-AgentTask

        # Wait for the first start of the task to report how it went (log lines of this run only).
        $log = Join-Path $AgentDir 'agent.log'
        $deadline = (Get-Date).AddSeconds(90)
        $started = $false
        while ((Get-Date) -lt $deadline) {
            Start-Sleep -Seconds 2
            $lines = @(if (Test-Path -Path $log) { Get-Content -Path $log -Tail 50 | Where-Object { $_.Length -ge 19 -and $_.Substring(0, 19) -ge $since } })
            if ($lines -match 'Agent stopped: ') {
                Write-Host "The agent failed to start: $(($lines -match 'Agent stopped: ') | Select-Object -Last 1)" -ForegroundColor Red
                Remove-TemporaryInstaller
                exit 1
            }
            if ($lines -match "Agent $([regex]::Escape($AgentVersion)) started") {
                $started = $true
                break
            }
        }
        if (-not $started) {
            Write-Host "The agent did not report its start within 90 s, see $log and the task $AgentName in Task Scheduler." -ForegroundColor Yellow
        }
    }

    if ($movedFrom -and $movedFrom -ne $AgentDir) {
        Remove-Item -Path $movedFrom -Recurse -Force -ErrorAction SilentlyContinue
        Write-Host "The old directory $movedFrom was removed." -ForegroundColor Yellow
    }
    Remove-TemporaryInstaller

    $action = if ($existing) { 'updated' } else { 'installed' }
    Write-Host "HeimGuard agent $AgentVersion $action in $AgentDir and started." -ForegroundColor Green
    return
}

try {
    Start-Agent
}
catch {
    # Errors before the loop (token, keys, configuration) would end the task without a trace.
    try { Write-AgentLog "Agent stopped: $($_.Exception.Message)" -ErrorRecord $_ } catch { }
    exit 1
}
