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

Agents before 1.52.2 ran Docker tasks beside the update job (a pull while APT was installing).
