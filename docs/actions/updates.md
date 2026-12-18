# Updates: one queue, the same behaviour for every source

**All updates of a device share ONE queue on the agent, whatever the source** (operating system, Windows Update, Winget,
Snap, Flatpak, Python, Node.js, PowerShell and its modules, Google Chrome, Docker, the agent itself). A new source is not
allowed to run beside the others or to have a queue of its own.

## Rules

1. **One at a time.** Only one update task runs on a device: the update job (`Start-UpdateJob`), a Docker pull or a Docker
   recreation. Everything that comes meanwhile, from a row, *Install all*, a section's own *Install all* or the alert, is queued
   in the order it came (`$script:UpdateQueue`, `Start-NextUpdate`) and starts when the one before it is done.
2. **Same states on the web.** A task that waits shows **Queued** (the agent says "Waiting for ..." with the status `running`
   or the command is still `queued`), the one that runs shows **Installing**, then **Done** or the error. A Docker row shows
   the same labels as an APT row; Docker adds only *Pulled, recreate pending* (the image is on the device, the container is
   not recreated yet).
3. **Same buttons.** A row has *Install* (Docker: pull, then the recreation follows it; only the recreation when the image is
   on the device already), a section has *Install all*. No source has a different button for the same thing.
4. **The agent update waits too.** `updateAgent` waits until the queue is empty and nothing runs (`DeferredAgentUpdate`).
5. **The queue survives a restart of the agent** (`commands-state.json`, `Save-CommandState` / `Restore-CommandState`): every
   kind of task is saved with what it needs (`kind`, `image`, `container` for Docker) and checked again when it is restored.
6. **The server does not run anything in parallel either:** it sends the commands, the order and the waiting are the agent's.
   The server marks a row *Queued* from the command, not from a guess.

## Where it is

| What | Where |
| --- | --- |
| The queue, the gate "is something running" | `Test-UpdateBusy`, `Start-NextUpdate`, `$script:UpdateQueue` in `src/powershell/app.ps1` |
| Entry of OS / app / module updates | `Invoke-DeviceCommand`, `doUpdates` / `installUpdate` |
| Entry of Docker tasks | `Add-DockerQueue` (queues), `Start-DockerTask` (starts), [../docker-updates.md](../docker-updates.md) |
| Rows of the Updates tab | `Device::updateRowState()`, the Docker section of `resources/views/livewire/device-detail.blade.php` |

## Implemented sources

Every source below is listed on the Updates tab in its own section, installed with the row's *Install* / *Update*, the section's
*Install all* and the *Install all* of the tab and the alert (`doUpdates`), and goes through the one queue above. The section of a row
is `Device::updateGroupKey()` (`UPDATE_SECTIONS` names the sections of the applications).

| Section | Source (`Source` of the row) | System | Command | Vulnerability mark |
| --- | --- | --- | --- | --- |
| Operating system (APT) | `apt list --upgradable` (phased and held back rows are marked and not installed) | Linux, agent | `installUpdate` os / `doUpdates` | yes, by the package |
| Operating system (Windows Update) | Windows Update | Windows, agent | the same | yes, for the cumulative and security updates |
| Operating system (Proxmox node) | `GET /nodes/{node}/apt/update` (`proxmox_update`) | Proxmox, agent or server | none yet: the upgrade is made in the Proxmox web interface ([proxmox.md](../proxmox.md)) | no |
| Python | `pip`, `pipx`, `pip-global`, the runtime `python.org` | agent | `installUpdate` app | yes, by the package `Id` |
| Node.js | `npm`, the runtime `nodejs.org` | agent | the same | yes, by the package `Id` |
| PowerShell | the release (`github.com/PowerShell`) and the Gallery modules (own `module` rows) | agent | `installUpdate` app / module | release: yes, by the `Id`; modules: no |
| Google Chrome | `google.com/chrome` (Google's enterprise MSI) | Windows, agent | `installUpdate` app | yes, by the package `Id` |
| Flatpak | `flatpak` (system and users) | Linux, agent | `installUpdate` app | yes, by the package `Id` |
| Snap | `snap` | Linux, agent | `installUpdate` app | yes, by the package `Id` |
| Winget | `winget` | Windows, agent | `installUpdate` app | yes, by the package `Id` |
| Other | what none of the above names | agent | `installUpdate` app | yes, by the package `Id` |
| Docker | a newer image in the registry for the tag of a container (`ImageUpdate`) | agent, `docker_actions` on | `pullContainerImage`, then `recreateContainer` ([docker-updates.md](../docker-updates.md)) | no |
| The agent | `AgentScript::version()` newer than the agent | agent | `updateAgent`; it is an alert, not a row | no |

## How vulnerabilities show on an update

The scanner of the server (rules and CVEs of the `detection-policy` feed, [security-scanner.md](../security-scanner.md)) judges the
installed software; the Updates tab only **marks the rows whose update fixes an open finding**. The mark is a red shield
(`fa-shield-alt`) after the name of the row; its title says **"This update fixes known vulnerabilities: CVE-..."** or, when the finding does
not list them, **"Fixes a vulnerability"**. There is no count of vulnerabilities in the summary of the tab and the alert (`updates`)
does not change its severity because of them: the severity is `warning` with operating system updates, else `info`.

- **Linux and applications** (`Device::cvesFixedByUpdate($name)`): the name is the first word of an APT title, or the `Id` of an
  application row. A row is marked when an **open** finding (not acknowledged away, not stale) of this device says the update is the
  fix: its most urgent status is *update available* (`SecurityCves::STATUSES['update_available']`), or it lists `UpdateCves` and
  `UpdatePackages` (server 1.43+; the finding whose most urgent status is *no fix available yet* still names the CVEs that this update
  does fix). The CVEs of the title are `UpdateCves`, else `Cves`. *Fix via Ubuntu Pro / ESM* and *no fix available yet* are not
  an update of the list: no mark.
- **Windows Update** (`Device::cvesFixedByWindowsUpdate($title)`): only a *cumulative* or *security update* of the operating system, never a
  preview, .NET, Defender / intelligence updates, Edge or Flash. It fixes the open finding "the update 10.0.x.y is missing (n CVEs)" of the
  MSRC rules (`org.msrc-windows-*`), because the KB of the row is not in the feed. The title shows the count ("954 CVEs"), or the
  plain text when the finding does not say.
- **Not marked yet** (a gap, the rule above says every source behaves the same): the PowerShell modules, the Docker rows and the Proxmox
  packages. For Docker the scanner judges the tag of an image (a series is the newest patch of it), the packages inside an image are
  not read; the row says only *Image update available*.
- The mark is also the way to the cause: the **Security** tab lists the same findings with their status (*update available*, ...) and the
  CVEs; a pull of the update there is the row on the Updates tab.

Agents before 1.52.2 ran Docker tasks beside the update job (a pull while APT was installing).
