# Remediation scripts

## Remediation scripts

**Scripts** in the main menu (system admins only) lists the scripts in a data table (search, sorting, **Add** in a modal). Each script has a detail page with its code, fingerprint and all runs. The scripts are PowerShell, in the style of Intune remediations:

- **Detection script** (required): exit 0 means compliant, exit 1 means the remediation should run.
- **Remediation script** (optional): runs after a detection that exited with 1, then the detection
  runs again. Without a remediation, exit 1 means failed.
- Each script targets **All**, **Windows** or **Linux** and has a timeout (up to 1 hour).
- **Remediate manually** (a switch in the script): runs and schedules only detect. The device gets
  the run without the remediation script (its manifest and fingerprint leave it out, so no agent
  can remediate with it). Exit 1 is **Needs remediation**: the device shows an alert with
  **Remediate**, and its latest run has a **Remediate** button in the runs table (output column).
  Remediate continues the same run on that device as its next attempt (detection, remediation, detection again; the row shows pending, sent and the result, agents 1.44.0+; the manifest has `attempt`, the agent runs each attempt once). Agents before 1.44.0 get a new run. The script
  page counts the devices that need it.

Before saving, both scripts are checked: up to 200 kB each, valid PowerShell (with the PowerShell
parser when `pwsh` is on the server, `MDM_PWSH` or `PATH`; otherwise unterminated strings,
here-strings and comments and unbalanced brackets are found), and the detection has an `exit 0` and
an `exit 1` outside comments and strings.

**AI** in the form replaces the fields with one text: describe the remediation you need (or, with code
in the form, what to change) and **Generate** writes the name, description, platform, timeout, both
scripts and Remediate manually into the form, to be checked and saved as usual. Only the text and the
script in the form are sent, nothing about the devices. Without the AI set up the button is off:

| Variable | |
| --- | --- |
| `MDM_AI_PROVIDER` | `anthropic` (Claude) or `openai`; without it the key tells: `sk-ant-…` is Anthropic, another `sk-…` key (or `MDM_AI_URL`) OpenAI |
| `MDM_AI_API_KEY` | the API key of the provider |
| `MDM_AI_MODEL` | default `claude-opus-5-5` / `gpt-5` |
| `MDM_AI_URL` | another endpoint; with `openai` any server with the Chat Completions API and structured outputs (Ollama, LM Studio, vLLM, OpenRouter), e.g. `http://ollama:11434/v1/chat/completions`, where the key is optional |

**Explain with AI** on a finding of the security scanner (Security tab of a device, Security page) shows
under it what the finding means, how urgent it is and what to do, in the language of the user (plain
text, not stored; clicking again hides it). The same description of the finding as for **Remediate
with AI** is sent: the rule, the message, the CVEs, the hint, the references, the platform and the
operating system, and the facts of the device that tell whether the finding concerns it at all: the
system from the security inventory (version, kernel, CPU architecture, agents 1.30.0+), a virtual
machine or a container, the kind of device, the security settings and the affected item. The AI says
when it does not apply (a CVE of Arm on an x86_64 device, of Windows on Linux, a feature that does not
run). Nothing that names a person, an address or a secret is sent: no host name, IP or MAC address,
user, path, command line, and not the errors of `apt-get update` (a repository address can carry a
password).

The code is entered as text and stored byte for byte. Its **fingerprint** (SHA-256 over the
platform, the timeout and the hashes of both scripts) changes with every code change, and a new
version is created. **Run** opens a list of the devices with checkboxes. Devices on another
platform, agents that do not sign and devices with scripts disabled cannot be selected. Opened
again, the list has the devices of the last run selected. Offline devices run the script when they
come back within 24 hours. The results are shown under the script and in the **Scripts** tab of
the device: status, exit codes and up to 16 kB of output.

**Schedule** on the script page runs it again and again, like an Intune remediation: a cron expression
(`minute hour day month weekday`, e.g. `0 3 * * *` every day at 3:00, presets in the picker, the next
runs are shown) in the time zone of the server (`APP_TIMEZONE`, UTC by default), and the devices:
all of them (also the ones enrolled later), the ones with any of the chosen [tags](devices.md#tags), and picked
ones. Tags are resolved at every run. The scheduler (`schedule:run`, in the Docker image
`schedule:work`) starts each due minute once; a waiting run of the same script on an offline
device is replaced by the new one. Changing the schedule is not a new version of the script.

Security:

- **Only a trigger:** `runScripts` carries no data. The agent takes its runs over the signed API.
- **Signed manifest per run:** every run has a manifest signed with the server key, for this
  device and this run, valid for 24 hours. The agent checks the signature, the device, the expiry,
  that the run id was not executed before, the platform and the SHA-256 of both scripts, and only
  then runs anything. A rejected run is reported back with the reason.
- **Memory only:** the code is never written to disk and never on a command line. A separate
  low-priority process reads it from stdin and checks its hash again. Scripts run one at a time,
  are killed at the timeout, and run as `SYSTEM` / root.
- **No network access:**
  - On Linux the script runs in an empty network namespace (`unshare --net`, also for every
    process it starts). Without `unshare` it does not run.
  - On Windows it runs from a copy of `powershell.exe` (`%ProgramData%\HeimGuard\sandbox`)
    that Windows Firewall rules block in both directions. It does not run when the rules are
    missing or changed, or the firewall is off for a profile.
  - This is defense in depth, not a hard boundary: a script running as `SYSTEM` / root that sets
    out to reach the network can get around it. For example, on Linux it can enter the network
    namespace of PID 1; on Windows it can start another program from System32. DNS lookups on
    Windows go through the DNS Client service. The signature is what keeps foreign code out.
    The isolation keeps scripts from downloading or sending anything.
- **Local switch:** `-DisableScripts` (`-EnableScripts` to allow them again, or `scripts_enabled`
  in `config.json`) turns scripts off on the device. The server cannot change it. Likewise
  `-NetworkDiscovery off|neighbours|scan` ([Network discovery](networks.md#network-discovery)).
- **Audit:** creating, changing, removing and running a script (with its fingerprint and devices)
  is written to the audit log.

### Example: remove a package that metapackages depend on (Vim on Ubuntu)

A remediation that removes a package with `apt-get` has to expect that apt removes more than was asked for.
On Ubuntu the metapackages `ubuntu-minimal` and `ubuntu-server` depend on `vim-tiny`, so
`apt-get remove vim vim-common vim-runtime vim-tiny` also removes both of them. A script that stops on
"would also remove" (a good guard) then never gets further, the detection keeps reporting the same
packages and the finding of the [security scanner](security-scanner.md) stays open.

What works (Linux only; the script reads `/var/lib/dpkg/status`, no PATH needed):

- **Simulate first** (`apt-get -s purge ...`, the lines `Remv` / `Purg`) and stop when something other
  than the targets would go. A metapackage (`ubuntu-minimal`, `ubuntu-server`, ...) owns no files,
  so it is the one allowed extra; its name is listed in the script, not matched by a wildcard.
- **`purge`, not `remove`.** `remove` leaves `vim-tiny` in the state `rc` (config files stay); the
  detection ignores `rc`, but the host is not clean. The targets include packages in the state
  `config-files`.
- **No `apt-get autoremove`.** Without the metapackages apt would treat everything they pulled in
  as unused and remove far more than Vim.
- **Print the apt output** (the simulation and the real run): the result of a run shows only the
  output of the script, so a failure is visible only when the script writes why.
- **The detection is "not installed", not "not vulnerable".** It reports every `vim*` package and
  every `/usr/bin/vim*` or `/usr/local/bin/vim*` file whatever its version, so it also reports a
  Vim that was updated to a fixed version, and a Vim copied by hand into `/usr/local/bin`, which apt
  never removes. The finding of the scanner closes with the next security inventory (hourly or
  **Sync** of the device), not when the script finishes.

Detection (exit 0 = compliant, 1 = found, 2 = cannot tell):

```powershell
$ErrorActionPreference = 'Stop'

[string]$statusFile = '/var/lib/dpkg/status'
if (-not (Test-Path -LiteralPath $statusFile)) { Write-Output "ERROR: $statusFile not found, cannot tell"; exit 2 }
[string]$text = [System.IO.File]::ReadAllText($statusFile)
[int]$total = 0
$found = New-Object System.Collections.Generic.List[string]
foreach ($block in ($text -split "\r?\n\r?\n")) {
    if ($block -notmatch '(?m)^Package: (\S+)') { continue }
    [string]$pkg = $Matches[1]
    $total++
    if ($pkg -match '^vim(-.+)?$' -and $block -match '(?m)^Status: \S+ \S+ (installed|half-installed|unpacked|half-configured)\s*$') { $found.Add($pkg) }
}
Write-Output "dpkg packages read: $total"
if ($total -lt 50) { Write-Output 'ERROR: dpkg database looks empty, cannot tell'; exit 2 }

# Leftover binaries (vim.basic, vim.tiny, ...) even when dpkg says nothing
$bins = @(Get-ChildItem -Path '/usr/bin', '/usr/local/bin' -Filter 'vim*' -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer })

foreach ($p in $found) { Write-Output "FOUND package: $p" }
foreach ($b in $bins) { Write-Output "FOUND binary: $($b.FullName)" }
if ($found.Count -gt 0 -or $bins.Count -gt 0) { exit 1 }
Write-Output 'OK: no vim package or binary'
exit 0
```

Remediation:

```powershell
$ErrorActionPreference = 'Stop'

$env:DEBIAN_FRONTEND = 'noninteractive'
[string]$text = [System.IO.File]::ReadAllText('/var/lib/dpkg/status')
$targets = New-Object System.Collections.Generic.List[string]
foreach ($block in ($text -split "\r?\n\r?\n")) {
    if ($block -notmatch '(?m)^Package: (\S+)') { continue }
    [string]$pkg = $Matches[1]
    if ($pkg -match '^vim(-.+)?$' -and $block -match '(?m)^Status: \S+ \S+ (installed|half-installed|unpacked|half-configured|config-files)\s*$') { $targets.Add($pkg) }
}
if ($targets.Count -eq 0) { Write-Output 'No vim package to remove'; exit 0 }
Write-Output "Purging: $($targets -join ' ')"

[string]$metaPattern = '^ubuntu-(minimal|standard|server|server-minimal|desktop(-minimal)?|cloud-minimal)$'

[string[]]$sim = @(& apt-get -s purge @targets 2>&1)
Write-Output ($sim -join "`n")
[string[]]$planned = @($sim | Where-Object { $_ -match '^(Remv|Purg) ' } | ForEach-Object { ($_ -split '\s+')[1] })
[string[]]$extra = @($planned | Where-Object { $targets -notcontains $_ })
[string[]]$blocking = @($extra | Where-Object { $_ -notmatch $metaPattern })
if ($blocking.Count -gt 0) { Write-Output "ABORT: would also remove: $($blocking -join ' ')"; exit 1 }

& apt-get purge -y @targets @extra 2>&1 | Write-Output
if ($LASTEXITCODE -ne 0) { Write-Output "apt-get purge failed ($LASTEXITCODE)"; exit 1 }
exit 0
```

(No `pwsh` in the cloud session: these scripts were written from a run on a real host, not executed here.)
