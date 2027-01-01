# Changelog

All notable changes of HeimGuard. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
The version is the version of the agent (`$AgentVersion` in `app.ps1`), and the Docker image of the same number
carries the server of that state: updating the image and the agents to the same version keeps them in step.
Every user-visible change adds a line under **Unreleased**; how a release is made is in `docs/releasing.md`.

## [Unreleased]

- Agent 1.55.0 and server: a Node.js installed directly on Linux (nodejs.org, a tarball in /usr/local) is in the software inventory, so its vulnerabilities are findings. Only its newer release was offered in the Updates tab. Not run: `pwsh` is not available where this was written.
- Devices: on wide screens the list of devices and the detail of a device scroll independently. The list stays in view with its search and *Add device*, and a clicked device opens at its top.
- Security: a finding about a container image has the Docker icon beside its title (also on the header of a group by finding and in the dashboard widget).
- Security: a finding of a running kernel where a restart into an installed newer kernel fixes some of the CVEs is *restart required* (no *Remediate with AI*), even when other CVEs have no fix yet. It said *no fix available yet*; the advice still says which part has no fix.
- Security: PowerShell installed from a downloaded .deb with a newer release offered in the Updates tab is *update available* (with the **Update** button). It said *no update source*.
- Performance: tabs of a device switch at once. A tab seen before keeps its content while it is read again, a new one shows a spinner instead of an empty page. A clicked device is highlighted at once and the old detail is dimmed until the new one is there.
- Performance: the list of devices is much faster with many devices (the lists of the reports are read without a model per row, commands that timed out are looked up with one query instead of 15, with new indexes on `device_commands`), so clicks no longer wait behind the live refresh.
- Security: a full scan of a device read its whole inventory again for every rule. On a device with much software the collection ran past its time limit and was dropped with *ProcessSecurityCollection has been attempted too many times*; the inventory is now read once per scan.
- Security: the findings can be grouped by finding (the same problem on many hosts) or by device, with *Update all* and *Acknowledge* for a whole group.
- Docker: a container can be marked as sensitive (the lock in the Docker tab). The portal does not update it: not by *Install all*, the update alert or by itself.
- Security: a finding where an update the device offers fixes some of the CVEs is *update available* (the **Update** button, no *Remediate with AI*), even when other CVEs of the package have no fix yet. It said *no fix available yet*; the advice still says which part has no fix.
- Security: a collection of a device whose processing was interrupted twice (a restart of the server, a job that ran too long) is tried again instead of failing with *has been attempted too many times* and being dropped.
- Security: a package of Ubuntu that is in no repository any more (left over from an upgrade of the release, e.g. `python3.12` of 24.10 on 26.04) is advised to be removed. It was told that the repository of a vendor is missing.
- Security: a kernel finding whose fix is in a kernel that is installed but not running (the device was not restarted) says to restart the device. It told to run `apt upgrade`, which had nothing left to install, or that there is no fix. Such a finding is *restart required* when the restart is all there is to do.
- Agent 1.54.2: a package on hold (`apt-mark hold`) is in the inventory again. It was left out as if it were not installed, so it had no CVE findings and an existing one was closed although the old version stayed on the device.
- Security: the advice of a finding where some CVEs have an action (an update, a newer image tag) and others no fix said both at once (*No release of the image tag has the fix (fixed in 10.6.28)* and *... is known to have the fix*). The second line now says it is about the CVEs without a fix.
- Security: the tasks of the agent itself (its boot task and the one-off winget task in the session of the user, whose log is in `Windows\Temp`) are no longer findings of *Suspicious startup item*.
- Security: a finding of a port scan (SMB exposed, HTTP without TLS) linked to a device with an old inventory was marked **stale** and stayed so although every scan saw it again, so it was missing from the open findings. It is now stale only when its address has not been scanned for the stale days, and a scan that sees it makes it current.
- Security: a snap on the `latest` track with no fixed version is no longer told to switch to a newer track (there is none).
- Security: a device whose agent sends no operating system (before 1.27.0) has its Ubuntu / Debian release read from its system name, so packages of the distribution are no longer judged only by the versions of the project (*no fix available* for backported fixes).
- Security: the server looks for new rules every three hours instead of once a day at 03:17 UTC. The feed is published later in the night, so new CVEs and fixed versions arrived about a day late.
- Security: a program of Windows that winget has a newer build of counts as out of date: a running remote access tool (TeamViewer, AnyDesk ...) is *high*, not *medium*, and has an **Update** button.
- Security: a device with Debian 11 or older (also OSMC, Raspberry Pi OS) was reported no CVEs for the packages the Debian tracker knows (openssl, openssh, curl ...): the tracker has no lines of a release whose support ended, and that was read as *not affected*. The versions of the project decide now; what nothing fixes reads *not assessed: the Debian release is no longer supported*. A Debian device is no longer told that *Ubuntu* has not assessed a CVE.
- API: `SshPasswordAuthentication` (yes / no) of the posture is no longer removed as a secret, so the finding *sshd: PasswordAuthentication yes* can be checked against the inventory.
- Security: a CVE of the Windows build of a program only (e.g. PHP's reserved device names, CVE-2026-17545) is no longer a finding of the same program on Linux. The feed marks such CVEs (`"os": ["windows"]`).
- Security: a package is no longer reported with the CVEs of another program it is only named after (`xdg-desktop-portal-gtk` is not `xdg-desktop-portal`; agents 1.24.0+, which say what a package is built from).
- Security: the advice of a finding without a fix names Ubuntu Pro only for a package of Ubuntu (it was also written for programs of Windows such as FFmpeg, and for packages of Debian).
- Security: a finding of a rule without CVEs (e.g. a remote access tool) is resolved as soon as the agent reports the program removed (agents 1.49.0+), not only with the next full scan up to a day later.
- Agent 1.54.1: containers of two versions of one program (`mariadb:10.6` beside `mariadb:10.6.4`) are both in the inventory. One overwrote the other, so the findings of the older one closed a few minutes after they opened although its containers kept running. The light check no longer replaces what the hourly collection sent with another item of the same key.
- Security: after a restart into another kernel the kernel findings are judged again with the next report. Until now they named the old kernel, which no longer runs, for up to a day, because the list of software had not changed.
- Security: the rules feed is loaded again. It had outgrown the limits of the server (2048 files, 16 MiB) and listed compliance policies the server does not read, so every run was refused and rules corrected since mid-December never arrived (false findings such as `file` CVEs on `libfile-*-perl`, git CVEs on git-butler, or CVEs Ubuntu says it is not affected by). The feed is now applied a chunk at a time and the devices are rescanned in a job of their own.
- Security: a finding whose fix the device offers has an **Update** button (and no "Remediate with AI" when the update is all there is to do).
- Security: a version of a Windows program such as `7.0.7-50095` is compared as `7.0.7.50095`, so it is no longer reported below the fix it has.
- `php artisan mdm:user` also takes `--email=` and asks for the e-mail when it is left out (both ended in a console exception).
- Security: a finding of the running kernel whose fix is a newer kernel has an **Update** button too: it installs the offered `linux-generic` / `linux-image-generic` of the flavour (a restart is still needed), and that row of the Updates tab shows the CVEs it fixes.
- Read API: `SshPasswordAuthentication` of the posture (and other true / false settings with such a name) is returned again; it was dropped as if it were a password.

- Agent 1.54.0 reports Windows Update CVE IDs and KBs. The update shield uses those IDs across display languages.

### Changed
- Docker updates have one *Install* button (the separate *Recreate* button is gone). It pulls the newer image and, when the pull is done, recreates the container on it; when the image is on the device already (pulled before, recreation failed), it only recreates. *Install all* does the same for every container.
- The list of containers in the Docker tab is sorted by name (stopped containers are no longer first).

### Fixed
- A long job (security feed, rescan) of an installation with the redis queue was handed to a second worker after 90 s and failed with *has been attempted too many times*; the image now sets `REDIS_QUEUE_RETRY_AFTER` like it sets the one of the database queue.
- Security feed: the daily sync took the rules only when the `version` of `manifest.json` changed, and the feed regenerates its rules every night under the same version (`2026.12.2` for a week). A corrected rule never arrived: findings that the feed had stopped making (`libfile-*-perl` as `file`, `git-butler` as `git`, hundreds of rows of Security) stayed open. The sync now also compares the hashes of the files of the manifest; the first sync after the update takes the current feed.
- Security: a library built from a bigger source (`libtalloc2 2:2.6.0+samba4.23.6+dfsg-1ubuntu2.8` is samba `2:4.23.6+dfsg-1ubuntu2.8`) was compared with the fixes of the source by its own version, so every old CVE of samba was *update available* (critical, with an Update button for an update nobody offered). The version of the source is taken from the name of the build.
- Security feed 2026.12.3: `mysql-common` (a config package of `mysql-defaults` with the version 5.8) is no longer a MySQL server with three CVEs.
- Security: no CVEs for the Ubuntu packages that only install a snap (`firefox 1:1snap1-...`: thousands of false critical CVEs) and for a snap whose version is not a number (`chromium-ffmpeg`).
- Security: a container image whose tag has no release with the fix is no longer *update available* (nothing offers that update); the finding says to use a newer tag.
- Security: Python from the Microsoft Store is judged by its real version (`3.12.2800.0` is 3.12.10); the CVEs fixed in later 3.12 releases were not found.
- Agent 1.53.7: an image that was pulled (by the portal, by hand or by another tool) is no longer reported as having a newer version until the next inventory (up to 6 hours): every report checks the image of the host against the digest the registry served. A container that still runs the old image stays an update. Not run: `pwsh` is not available where this was written.
- Agent 1.53.6: the command that works now is listed first with a moving bar (a Docker pull or recreation has no percent, so no `0 %`); the commands waiting in the queue come after it.
- Agent 1.53.5: commands that wait in the queue of the agent behind the running one (updates, Docker pulls and recreations) are shown as waiting (grey bar, no `0 %`); only the running one has a moving bar. Not run: `pwsh` is not available where this was written.
- Agent 1.53.3: a Docker recreation of a container whose entrypoint is one program (`/sbin/tini`, the most common case) started it with the entrypoint `/`, and it failed with `exec: "/": is a directory`. PowerShell unrolled the one-item list, and the first item was its first character. Since 1.48.0. Not run: `pwsh` is not available where this was written.
- Agent 1.53.2: a Docker recreation no longer copies the defaults of the old image into the new container. Like Watchtower, the agent passes only what `docker run` changed (entrypoint, command, environment, user, working directory); the new image brings its own, so an image that changed its entrypoint no longer fails with `exec: "/": is a directory` or a wrong command. The agent reads the image the container runs before it touches the container. Not run: `pwsh` is not available where this was written.
- Agent 1.53.1: a failed Docker recreation says why. It shows everything docker printed (the reason comes before the last line "failed to start containers") and the end of the log of the new container, not only the last line. Not run: `pwsh` is not available where this was written.
- Agent 1.53.0 and server: what the agent sends is sealed, not only signed. The body of every request is encrypted with a random AES-256-GCM key, which is encrypted with the server key (RSA-OAEP) and sent in `X-MDM-Key`, so a web application firewall or proxy in front of the server no longer sees the HTML of router pages, hostnames or package ids (OWASP CRS false positives). The gzipped security report is marked `X-MDM-Encoding: gzip` instead of `Content-Encoding` (rule 920450). Agents without AES-GCM (older PowerShell) and agents before 1.53.0 send as before. Not run: `pwsh` is not available where this was written.
- Agent 1.52.3 and server: a Docker update no longer stays at *Pulled, recreate pending*. A pull is used up once the container was recreated on it (before, a newer image of the same tag made *Install* only recreate on the old one). A recreation the chain after the pull missed is sent by the next report. A failed recreation shows its reason on the row. The recreated container keeps its network aliases (the name of a compose service), so the other containers of the stack still reach it. Not run: `pwsh` is not available where this was written.
- Agent 1.52.2: Docker updates run in the same queue as all other updates. A pull or recreation no longer starts beside an APT / Winget installation (several updates at once); it waits and shows *Queued* like the other rows. Not run: `pwsh` is not available where this was written.
- Agent 1.52.1: *Recreate* of a container was refused ("does not run <image> on this device") right after the pull. `docker ps` shows the ID of the image instead of its name once the tag points to a newer image, so the agent no longer found the container. It now reads the image name from `docker inspect`, and a container that runs an older image than its tag keeps showing as an update (until it is recreated). Not run: `pwsh` is not available where this was written.

### Added
- Agent 1.52.0: Docker updates behave like the other updates. Pulls and recreations run one at a time in a queue (a second *Pull* from *Install all* was refused with "Already pulling ...", now it waits and shows its place), and *Recreate* pulls the image again when it is no longer on the device instead of failing. Not run: `pwsh` is not available where this was written.
- The Updates tab of a device has the same **Refresh** button for every source (it was *Refresh the package list*, only for Proxmox): an agent reads its updates again (`apt update` included), a Proxmox node runs `apt update`; nothing is installed.
- Agent 1.51.0: the `checkUpdates` command reads only the update lists again (no disk health or security collection) and reports at once; the Refresh button sends it (agents older than 1.51.0 get a `sync`). Not run: `pwsh` is not available where this was written.
- The Online badge of a device shows an icon for each source it is connected through: the agent, the ping, and the TP-Link, SNMP and Proxmox integrations.
- Agent 1.50.1: an SNMP request that gets no answer is sent once more before the device counts as silent (a slow router drops requests). A device is read by one agent at a time: the one that read it last; one that fails three reads in a row (an SNMP community or login not allowed from its address) is passed over for 15 minutes and the next agent of the network reads it.
- A TP-Link, SNMP or Proxmox device that an agent in its network can read is read only by that agent, also when the agent fails (the server reads only devices no agent can).
- Proxmox: the uptime of the node is read from the API and shown in the header of the device like the uptime of a host with an agent. A ping device with the CPU and memory of an integration is laid out like a host with an agent: their charts first, no chart of the ping.
- Proxmox: an API token id with an @ in the user name (`mdm@pve@pam!monitor`, as Proxmox writes it when the user was made in the realm `pam`) is accepted.
- Proxmox VE: a ping-only device (without the TP-Link integration) can be read over the Proxmox API (**Proxmox** in its menu, with the steps to create the API token): the host is shown like a host with an agent — charts of CPU and memory, the Drives tab with SMART health, the Updates tab with the packages that can be upgraded (and **Refresh**), the system tasks as events (failed ones as `proxmox_task_failed`); failed reads are errors of the device like those of an agent. The server reads it, or an agent 1.50.0+ in the network of the host for it (the token is sealed to that agent); TP-Link and SNMP switches are now also read by the server itself when no agent is near. Upgrading is not possible through the API (see `docs/proxmox.md`).
- Security rules can name the MITRE ATT&CK techniques they detect (`attack`: `["T1110"]`): shown as links with the rule and its findings, in the export and in the explanation of the AI. The bundled rules are mapped (brute force, remote access tools, credential dumping, firewall and antivirus off, ...); the ids were checked against the ATT&CK 20 list.
- API: `POST /api/v1/findings/acknowledge` acknowledges open findings like the button of the Security page, as the user of the token: `ids` and/or `device_id` (required, a rule alone is refused), `rule_id`, `severity`, `dry_run`; at most 500 per call. The rest of the API stays GET only.
- Agent 1.49.0: watch probe. Every 5 minutes the agent asks the policy for `watch` (the software of the open findings and the system) and, when there is any, reads just those packages again in an idle-priority job with the readers of the hourly collection (`Get-SoftwareItems -Source -Names`: dpkg, rpm, flatpak, registry, appx, docker; portable programs only when the file is gone; snap is left to the hourly collection). A difference goes to the server as a partial delta, so a finding closes or opens within minutes. The hourly collection is unchanged. Not run: `pwsh` is not available where this was written.

### Fixed
- Agent 1.53.4: a container that was recreated on the pulled image no longer stays in the list of updates until the next inventory (up to 6 hours): the agent clears its image update at once and reports. Not run: `pwsh` is not available where this was written.
- Security: Python of Windows (registry version `3.11.9150.0`) is judged as the Python it is (3.11.9): as 3.11.9150 it was above every fix of its line, so no CVE of it was found. The Docker rule of the feed is the engine only (`docker-ce`, `docker.io`, `moby-engine`): Docker Desktop 4.x was judged by the versions of the engine (8 CVEs of 2018-2021).
- Security: a CVE of a program of Windows (registry, appx, winget) was "update available" (button Update, advice "update the software") although the device was offered no update: it is "update available" only when winget lists a newer version of it that is not vulnerable, otherwise it is "no update source" (a fixed version is known: install it from the vendor) or "no fix available yet" (none is known).
- Docker image: a background job that ran longer than 90 s (a step of the rules feed, a security collection) was handed to a second worker by the database queue and failed with "has been attempted too many times", which aborted the feed sync: `DB_QUEUE_RETRY_AFTER` is 1860 s (longer than the longest job). System → Backup now has the `zip` command, fixing `Zipping of ... failed (exit code 127)`.
- Agent 1.49.1: Wake-on-LAN sent from a Linux relay (a Docker host) did not wake a Windows PC that a Windows laptop woke. The magic packet now leaves on every interface with an address in the network (it was the first one, often a bridge or the wrong card) and once more through the default route; an interface that cannot send no longer stops the others. Not run: `pwsh` is not available where this was written.

### Changed
- The advice of a finding for a package of the distribution is `sudo apt update && sudo apt upgrade`, as the updates of the agent and the usual way are (it was `full-upgrade`, which can also remove packages); `full-upgrade` is mentioned only for a package that apt keeps back.
- API: `GET /api/v1/findings` is `status=open` by default, as the Security page: what needs attention, without resolved, acknowledged and stale findings (the findings of a device that has not reported for `security_stale_days`). The other statuses of the page (`acknowledged`, `resolved`, `unresolved`, `stale`) and `all` are asked with `status`.
- The blue *Image update available* text in the Docker section of the updates is shown only where the *Pull the newer image* / *Recreate* button is not (the button says the same).
- The *Install all* button of a section of the updates is shown only when the section has something to install now: not for Docker without Docker actions, nor for operating system updates that are all phased, held back or waiting for a restart.
- The admin UI base is `steelants/laravel-boilerplate` 3.3 (was 2.6): the modal, the backups and the API page come from the package. Starting and restoring a backup run in a modal with its progress.
- Icons use Font Awesome 7 (`fa-solid`, `fa-regular`, `fa-brands`).

### Added
- Agent 1.48.0: *Recreate* of a container whose image was pulled (`recreateContainer`, `docker_actions` on): the agent recreates that one container on the new image the way Watchtower does (stop, rename the old one, create the new one with the same settings, start, check the image; any failure puts the old container back). Containers that use what is not carried over (host network, GPUs, host namespaces, links) are refused. See `docs/docker-updates.md`.
- A newer image of a container is an update like the others when Docker actions are on: the Updates tab counts it, *Install all* pulls it, the update alert lists it, and every source (APT, Winget, PowerShell, Docker …) has its own *Install all*. A pulled image shows *Pulled, recreate pending* until the container runs it.
- Dashboard widget **Devices chart**: a pie chart of the OK against not OK devices (offline, or with an alert of severity warning or worse) or of the share of the operating systems (setting `mode`: `status` or `os`).
- The API page exports the API routes as OpenAPI, Insomnia or Restfox.
- Users: *Reset MFA* in the menu of a user removes the registered authenticator; the user sets it up again at the next sign-in. The enforcement stays.
- The device list shows a spinner, next to the syslog and attention icons, while a task of the device runs (sent or running: updates, scripts, restarts); its title is the task. Offline devices and queued tasks show nothing.
- The remediation script *Allow Docker actions* sets `docker_actions` to "on" in the agent's config.json (agents 1.47.0+); the owner approves the changed config in the portal.

### Fixed
- System > Backup: the image carries `pg_dump` 18 (from the Alpine 3.23 repository), so the backup of a PostgreSQL 18 server no longer fails with "server version mismatch" (a newer client also dumps PostgreSQL 17). Not built: no Docker where this was written.
- *Enforce MFA* works: the two-factor routes and the check at every request were not switched on, so a user with it was never asked for a code.
- A container image whose tag is a series (`mysql:8.0`, `mariadb:11.1`, `redis:7-alpine`) was judged as the first release of the series (8.0.0), so every CVE fixed in a later patch release was a finding of it (70 critical CVEs of `mysql:8.0`). The tag is now judged as the newest patch of its series; a pinned tag (`8.0.45`) is judged as before.
- System > Backup with PostgreSQL failed in the Docker image with `pg_dump: not found`: the image has the PostgreSQL 17 client.
- Creating and editing a user in the admin answered 403 for a system admin (the check used a policy that did not exist): `UserPolicy` now allows it to system admins only. The form no longer shows the password fields twice.
- The Security tab of a device no longer lists the findings of a device that has not reported for `security_stale_days`: they are stale, not what needs attention.
- Downloading a backup with the name `..` answered 500 instead of 404.

## [1.46.3] - 2026-12-10

### Security
- Dependency updates closing 30 Dependabot alerts (#193): Laravel 13.46 (validation, Blade, JSON, signed URL and mass-assignment
  advisories), Symfony 8.2 (host/path routing bypass), Vite 6.4.6 and two transitive npm packages. `quill` has no fixed version yet.

### Added
- Agent 1.47.0: the settings of `config.json` are signed (`config.key`, HMAC-SHA256). A change of them (the install options, an edit of the file) waits for the approval in the portal: the portal shows an alert *Agent settings need approval* with the settings as they are now, and the approval (`signConfig`, signed by the server key the agent pins, valid for a day) signs them. Until then a changed file uses the defaults of its toggles, a file never approved keeps its values. A new device is signed at its enrolment. The portal sees the state with the Features of the Agent tab.
- Agent 1.47.0: *Docker actions* (`docker_actions` in `config.json`, off by default): with it on and an approved config, the Docker section of the updates has a *Pull the newer image* button (`pullContainerImage`, `docker pull` of an image of a container of the device, one at a time). The owner still recreates the container. The portal refuses the pull when the setting is off or the config is not approved.
- The containers with an *Image update available* are listed in the updates of a device as the section *Docker* and counted in the badge of the tab like the other sources; the *Docker* tab shows the mark as an arrow icon. The agent does not pull the images yet: the row has no *Update* button, the owner pulls the image and recreates the container.
- Agent 1.46.0: a newer Docker image is detected. With the slow inventory (every 6 hours) the agent asks the registry for the digest of the tag each container runs (one `HEAD` of the manifest, anonymous, nothing is pulled) and compares it with the digests of the local image; the *Docker* tab marks the containers that have an *Image update available*. Images built locally, pinned by digest or in a private registry are not checked.
- Agent 1.45.0: two switches in `config.json` for the features that had none: `wake_relay` off stops the Wake-on-LAN relay (the portal's wake command is refused on the device), `ping_only` off stops the pings of the ping-only devices (the targets the server gives are dropped). Both are on by default, as before; only changed on the device (editing `config.json`), the portal cannot change them.
- Read-only API `/api/v1` for everything around the devices (devices and their report, measured values and history, inventory, events, findings, alerts, commands, script runs, sites, neighbours): GET only, with the token of a user (Profile > API), never the tokens, keys, certificates, passwords or communities (`docs/api.md`).
- Docker image: the PHP extension `redis` (phpredis) is installed, so `CACHE_STORE`, `SESSION_DRIVER` and `QUEUE_CONNECTION` can be `redis` (`REDIS_HOST`, ...).
- Sentry: unhandled errors of the server are reported when `SENTRY_LARAVEL_DSN` is set (`sentry/sentry-laravel`); without a DSN nothing is sent, no personal data of the requests and no tracing (`docs/server.md`).
- A red shield in the list of updates of a device marks an update that fixes known vulnerabilities (a security finding with the status *update available* for that package); its tooltip lists the CVEs. On Windows the cumulative or security update of the operating system has it while the finding "the update 10.0.x.y is missing" (the MSRC rules of the feed) is open; the tooltip says how many CVEs it fixes.
- Agent 1.43.0: the updates of Node.js and Python installed directly (not by apt, snap, the Store or winget) and of their global modules: the outdated global npm modules (`npm install --global`) and the modules of the Python of the machine (`pip` without `--user`, not where the distribution manages that Python) are listed in the sections *Node.js* and *Python* and updated by *Update* and Install updates. A Node.js / Python installed for all users on Windows is updated within its major version / series from nodejs.org / python.org (the installer is checked against the published SHA-256 and the signature of its publisher); on Linux a Node.js or Python in `/usr/local` is only listed.

### Fixed
- Agent 1.46.3: the security collection no longer holds its logs in the agent's memory as objects: the collection job writes them to a file and the request is built from that file, with the same body (`device/security` is unchanged, the server needs no change). In a test with 60000 rows the agent's memory peak went from about 4 GB to about 0.36 GB. The Docker and web logs have the same 3 MB budget per run as the other logs, and a web log position no longer passes lines the budget did not take.
- Agent 1.46.2: the security collection of the Linux journal is at most about 3 MB per run (as the Windows logs; the rest comes next time, from the cursor): a busy server no longer sends up to 20000 long messages in one request, and the agent holds less memory during the collection.
- Agent 1.46.1: the backlog of metrics and pings collected while the server is not reachable is appended to a journal (`backlog-<kind>.jsonl`) instead of rewritten whole on every sample (about 1 GB of disk writes for a few hours without the server); the software scan reuses one buffer for the CVE changelogs instead of allocating one per package.
- Security: *Packages without a source of updates* and *Network service without a source of updates* no longer list a package for which apt offers a newer build (`UpdateAvailable`): its installed build only left the repository index (apt then reports `dpkg/status`), the package has a repository and the update is the advice (qemu-guest-agent, nftables, Mesa, Samba on the devices of the portal).
- System > Settings: saving an invalid value no longer ends with an error page (`Setting\Form::onError does not exist`); the validation message is shown.
- Security: a package that the device is offered an update for is no longer "no fix available yet" / "without a source of updates". The apt updates of the report (`os_update`, e.g. `google-chrome-stable 158.0.8127.107-1`) are the candidate of an installed package whose agent sent none (old agents), so the finding says *update available* with the Update action; a package with a newer `Candidate` is never `NoUpdateSource` (qemu-system-data, bind9-libs with `Origin dpkg/status`), so it is not listed under "Packages without a source of updates". A new list of updates rescans the CVE rules of the device.
- Security: a Debian package that is outdated (the installed build is gone from the repository, apt reports `dpkg/status`) but has a newer candidate is no longer "no update source" with the NVD ranges: the Debian tracker judges it and the finding says *update available*. OSMC and Raspberry Pi OS (Debian derivatives) use the Debian tracker.
- System > Jobs works with any queue driver: `database` and `redis` list the waiting, delayed and processing jobs of every queue, other drivers show the count; failed jobs are read through Laravel's failed job provider (`JobsService`).
- Security: a finding of a package with CVEs (vim) no longer hides the update the device offers. When some CVEs have no fix yet and an update fixes the others, the finding keeps its most urgent status, but its advice has the apt line and the row of the update has the red shield (`UpdateCves`, `UpdatePackages` in the details); a newer build of a security release of Ubuntu / Debian (2:8.2.3995-1ubuntu2.37 for 2.36) is "update available", not "not yet assessed".
- Security: *Scan again* (and a rule that is switched on or saved) scans the devices in a background job instead of the web request, which ran out of its 30 seconds with many devices (`Maximum execution time`).
- Remediate of a script run that only detected (manual remediation) goes on in the same run instead of adding a second one: the row shows pending, sent and then the result, with the output of the whole run (agents 1.44.0+; older agents get a new run as before). Agent 1.44.0: the manifest of a run has `attempt`, and the agent remembers and reports each attempt (`docs/agent-api.md`).
- Security: a rescan of all devices (new feed, changed rules) no longer makes the stale findings of a device that has been offline for weeks current again; it is scanned by its first report after it wakes up.
- Read-only API: a ping-only device no longer reports `platform: windows` (the column default) and `agent_outdated: true`; both are `null` / `false` for it.
- Security collections of a device that is busy are no longer failed with `MaxAttemptsExceededException`: waiting for the collection before it (`WithoutOverlapping`) counted as an attempt; now only real errors count (3), within an hour.
- A Reverb that is down (live updates of the portal) is logged as a warning and no longer reported as an error (Sentry / Bugsink) on every heartbeat.
- Smart alerts on the dashboard list every device with pending updates, with the *Install all* button for all of them: before, updates of applications or modules only (an *info* alert) were hidden by the severity filter of the widget.
- The security feed may be up to 16 MB (was 8 MB): with the history of the watched products the CVE rules of `detection-policy` are larger than the old limit, and a feed over the limit is refused as a whole.
- Security: the versions of software are compared as programs number them, not by their leading numbers only: `2.0-rc1` is older than `2.0`, `1.1.1k` older than `1.1.1w`, `9.8` older than `9.8p1` (`App\Services\VersionService`, shared test vectors with the feed). The CVE rules of the feed get the bounds that could not be written before (OpenSSL `1.1.1w`, ProFTPD `1.3.9b`, ...), so the CVEs of OpenSSL and the like are judged.
- The icon of the installed app (PWA) on Android: the manifest link of 1.42.1 had a version in its URL, and Chrome knows an installed app by the URL of its manifest, so it could not refresh the icon. The URL is the old one again; the version stays on the `apple-touch-icon` and on the icons inside `manifest.json`.

### Fixed
- Security: a package of Ubuntu or Debian with a security revision (`-1ubuntu2.36`, `~deb11u5`) that the distribution's tracker does not mention for a CVE is no longer reported as "no fix available yet" on the NVD version alone (backports); it is listed as "not yet assessed".

## [1.42.1] - 2026-11-26

### Added
- Agent 1.42.0: the software of the running Docker containers is part of the security inventory (`Source` docker): one item per image with a version, the name of the image (`nginx`) and the version from its tag, or from the `NAME_VERSION` variable the image sets (`NGINX_VERSION`), so the CVE rules judge it like any other software. Nothing is run inside a container.
- Security tab, **Open ports**: the ports a scan from another host reached are marked *Confirmed from outside* (ports only the scan saw are added as *Outside only*; a host without an agent shows them too). The observations under the Open ports card of the overview are gone, they are security findings.
- Agent 1.41.0: SNMP reads the default route and the ARP table of a router, so the map knows which device is in front of it (Turris behind the modem): the router hangs under that gateway and its card says the way out, no setting needed.
- Ports by hand: a ping-only device without SNMP and TP-Link (an unmanaged switch, a modem) gets its ports from the item **Ports** of the device menu (how many); they show on the network map without a link and the devices are plugged into them by hand.
- Network map: a router (gateway) of another network of the site can be plugged into a port (Turris port 9 → the modem), and its cable is drawn from the port to its card. A router plugged into a port of another router (the modem that is its WAN) hangs under it on the map, not under the public address.

### Fixed
- The icon of the installed app (PWA) did not change on the devices after it was replaced: the `apple-touch-icon` (iPhone, iPad) and the manifest link were printed by the `@pwa` directive without a version, so only the icons inside `manifest.json` had one. The pages link them with a hash of the file now (`partials/pwa.blade.php`); replacing the icon is enough. A device that already has the app on the home screen keeps the icon it took when it was added: remove it and add it again once.
- Agent 1.42.1: the software of the containers and of the host together are at most the 5000 items the server takes (more and it refuses the whole collection): the containers are read first, the limit cuts the host's own packages.
- Security: the severity of a CVE finding is the one of its worst CVE whatever can be done about it (a 9.8 nobody has fixed yet was shown as *Medium*, one Ubuntu had not assessed as *Low*); the status says what to do. The CVE is as severe as its CVSS band says if the feed's priority is lower (Debian said *medium* to CVEs the NVD scores 9.8), and at least *High* when it is on the CISA list of the exploited ones. The finding shows the highest CVSS score and the exploited CVEs.
- The dialog of a port: the optional port of a ticked device is chosen by clicking the ports it really has (the boxes of its card: WAN, 0, 1…; a second click takes it back), not by a number; a device without ports (an agent, a printer) has no such choice.
- Agent 1.41.1 (Linux): the systemd unit sets `HOME=/root` and a running agent adds it to an older unit: the snap `powershell` 7.7.0 aborted (SIGABRT) at its start in a service without `HOME`, the agent then restarted for ever (a rolled back update did not help). `docs/installation.md` has the check and the manual fix for an agent that cannot start.
- The dialog of a port (the devices plugged into it, and the optional port of theirs) opens from the table of the ports on the page of the device too: after the number of each port there is always a box, the device (a click goes to the device) or an empty one with a dashed border and a question mark (a click opens the dialog); the table refreshes when it is saved.
- Network map: a device plugged into a port its switch does not have any more (the numbers of the interfaces changed, a port that is switched off) has a button of its own on the card (dashed, the number of the port) that opens the dialog to take the device off it; the table of the ports lists it too.
- Network map: the cable from a port nothing reads (a modem without SNMP, ports by hand) to a router has the colour of the WAN port of the router, which is read.
- Ports are labelled as on the device: `lan0` is 0, the port a router leaves by (its default route) is WAN (Turris: WAN, 0 to 4, not 4 to 9 by the interface number); the name is shown beside it. The map, the table of the device and the choice of the port use the label.
- Network map: in the dialog of a port, a ticked device can say the port of its own the cable goes into (optional: the device is chosen first); it is the WAN port (or the uplink) on the cable and wins over the default route.
- Network map: a router plugged into a port of the gateway above it has the cable from that port, no second link beside it, and the cable ends on the WAN port of the router (the one its default route leaves by: a dot and `WAN` in the tooltip, agents 1.41.0+).
- Network map: a modem that is a plain device with ports (alone in a network of its own) and has a router plugged into it, or in front of it by the default route, is the gateway of that router: the router hangs under it instead of the cards overlapping the frame of the LAN.

### Changed
- SNMP: the WAN of a router that names its ports `lan0`, `lan1`… (the `eth2` of Turris and Omnia) is a port: an interface with an IPv4 address is not taken for the CPU any more, so Turris shows its 6 ports (5 LAN + WAN).
- Network map: a network of one device is not drawn (no frame, no node), only the device, with the name of its network after its address on its card.

### Changed
- Network map: a public address without devices that nobody has been behind for a week is not on the map any more (it stays stored and is shown again when a device is behind it).
- Network map: the links that come into the frame of a network (the bars of the network, the link of a device to its other network such as a VPN) bend 16 px above its top edge, the cables of the devices hung from a gateway 16 px under it.
- Network map: the colours of the ports match the legend: it has 10M (orange) too, and the ring for bad packets is red on every port (it was orange, like 10M) and in the legend, on a port of the colour of its speed.

### Fixed
- SNMP: a router read over SNMP (the Turris) showed 15 ports instead of its 6: every Ethernet interface counted, with the ports of its CPU, bridges, VLANs and Wi-Fi. The names of the interfaces are read
  now (shown after the number of the port), the virtual ones (bridges, VLANs, Wi-Fi, tunnels, containers) and the CPU (`eth0`… of a router that names its ports `lan0`…) are left out, and the SNMP window lists all
  the interfaces with a tick for the ports: any can be switched on or off.

### Fixed
- Network map: a gateway with several networks (a router with a guest network) no longer draws them over one another: the one with the devices hung under the gateway is under it, the others stand right of it, each in a frame,
  and the gateway reserves the room of all of them.

### Changed
- Network map: every open network (a VPN aside) looks the same: no node of its own, its devices are in a dashed frame with the name of the network and the number of its devices (and how many are offline) on the
  bottom edge, linked from what is above it (the gateway or the public address). A click on the name closes the network (it is the node again), a click on the node opens it. Before, only the network of a gateway
  with its ports read had the frame.

## [1.40.2] - 2026-11-24

### Changed
- Network map: the devices plugged into the ports of the gateway hang under its card in one row centred under it (a switch with its devices brings them under it) and are in the frame of the network,
  which has more room inside. They no longer have a long cable across the map.

### Added
- Network map: a button **Download** (the arrow under the zoom buttons) saves the map as a PNG picture of its real size (up to twice the pixels, 16000 px at most) with every network open, whatever the window shows.

### Changed
- Network map: a network with devices that are offline says how many (`15 devices · 3 offline`) and is orange: its node, and its frame and name when it is open.
- Network map: the pointer on a cable (not only on a port) opens the dropdown of its port and lights the cable and the devices it leads to.
- Network map: the pointer on a port of a switch (or of the gateway) lights its cable and the devices it leads to and dims the rest of the map.

### Fixed
- Network map: a router that is the gateway and whose ports are read (SNMP, TP-Link) has its ports on the gateway card, like a switch among the devices (they were only on the
  card of its page). A click on a port opens the devices of the network to plug into it, and the devices plugged into its ports are linked from the port. The network of such a gateway has
  no node of its own: the gateway stands for it and the devices hang from it, in a dashed frame with the name of the network and the number of its devices; a click on the name of the frame closes the network (it is the node of the network again, a
  click on it opens it). The ports of a switch card are in one row (up to 26). A device with a cable from a port has only the cable, not also a link of
  the network: it has a column of its own at the edge of the frame, in the top row, where the cable comes straight down into it. The card of a switch no longer leaves a gap under it where its links start (its ports wrapped one under another while it was measured).
- Agent 1.40.2: the update to 1.40.1 was refused ("the downloaded agent is not valid"): three `foreach` variables of the SNMP code were typed, which PowerShell does not parse.

## [1.40.1] - 2026-11-24

### Added
- **SNMP** (agents 1.39.0+): a new item in the menu of a ping-only device, next to Ping settings (the icon of syslog), where you enter only the **SNMP community** (v1 and v2c, the agent
  tries both); the portal finds out the rest: the version, what the device is (name and description in the window), its ports (link and speed, bad packets, packets sent and
  received, on the card, the network map and in the alerts) and, when it has the MAC table, **which device is plugged into which port** (automatically, by the MAC address: what is
  set by hand stays, a device taken off a port is not paired again, a trunk to another switch is skipped).
- **Sync** of a ping-only device (agents 1.40.0+) also reads its SNMP / TP-Link switch values at once, without waiting for the minute between two readings, and the message under the device card says how it went (`SNMP v2c answered`, or why the reading failed).
- **TP-Link** in the menu of the device too, next to Ping settings, only for a device with a TP-Link MAC address: the user name and the password of an Easy Smart switch are entered
  there, no more in the Ping settings.
- Remediation script **Enable Wake-on-LAN (Windows)** (every installation starts with it, manual remediation): detects wired network cards whose
  *Wake on Magic Packet* is off (a Windows or driver update often resets it, the magic packet is sent but the PC does not wake) and **Remediate**
  switches it on (card power management, the driver keyword, the card may wake the PC). Fast Startup and the BIOS are left alone.

### Added
- **Add parser** of a syslog message no parser reads asks the AI of the server (when it is set up): it writes the parser (the fixed text, the part that varies read with
  named groups, the event type, user and source) and the editor shows it with the result on the message. Only the text of the message, the program, the facility
  and the severity are sent, not the host name; **Write the parser with AI** asks again.

### Changed
- The card of the ports of a switch: after the number of a port the devices plugged into it are badges that link to them.
- Network map: a network that has a switch whose ports are read is open at first, and the links from the ports to the devices are animated by the
  speed of the link (the dashes run from the port to the device: 1000 Mb/s fast, 100 Mb/s slower, 10 Mb/s slowest; none without a link).

### Fixed
- SNMP (agents 1.40.1+): reading a device failed at once with `Cannot convert the "System.Collections.Hashtable" value ... to type "System.Int32"` (a variable of the answer
  had the name of the version parameter, and PowerShell does not tell the case).
- Network map: the dropdown of a port of a switch stays while the pointer moves onto it (it vanished at once), the devices in it are links and
  it has a button for the devices on the port.
- Network map: a router that is the gateway of a network and also a device of the portal (a ping-only router) is one node, the gateway, not
  also a card among the devices. Plugged into a port of a switch, it has the tag *port N* and the tooltip on the gateway.

### Added
- Network map: the card of a switch whose ports are read (TP-Link Easy Smart, Ping settings) shows its ports as buttons coloured by the speed
  of the link, with a ring for bad packets. A click on a port opens a multiselect of the devices of the network that have no port yet, to tick the
  ones plugged into it by a cable; their cards get a tag *port N*.
  A port shows a dropdown on hover (link, bad packets, packets sent and received, the devices plugged into it), and the ports are in the legend of the map.
  The devices plugged into a port hang under the card of the switch, each with a link from its port in the colour of the link.
- Smart alert *The port it is plugged into has no link* for a device plugged into a port of a switch: when it is offline (check the cable) and
  when it still answers pings (the cable is probably in another port, with the action *Remove the port*).

## [1.37.0] - 2026-11-23

### Added
- Switch without SNMP (TP-Link Easy Smart): in the Ping settings of a ping-only device choose the switch and enter its user name and
  password, and the device shows its ports (link and speed, bad packets, packets sent and received). The agent of its network is the
  ingress proxy of the server (agents 1.37.0+): it makes the HTTP requests the server gives it to that device only, the server reads
  the page. The password is stored encrypted and goes to the agent encrypted with its own key.

## [1.36.2] - 2026-11-23

### Added
- Security tab of a device and its Events box: shown for every device that has events or sends syslog (before only with an inventory or a
  ping-only device), with the latest events on top. A syslog message no parser reads has an "Add parser" button (system admins, here and in
  Security → Events) that opens the parser editor with a parser for that message.

### Changed
- Syslog: a message that no parser reads is kept in the cache for a day and shown in the table of the events as an event of the type "syslog"
  (Security → Events and the Security tab of the device), so you can see what a device sends and write a parser for it. It is not stored in the database.

### Fixed
- Syslog of a ping-only device (a host without the agent) was stored, but never shown: its Security tab now lists the events made of its
  syslog, although it has no inventory.
- A winget update that ended with exit code 0 (or "nothing to update") but left the update in the list (the program was running, a per-user
  installer did not replace it) looked like a success and kept showing with no error. Agents 1.36.1+ ask winget again after each package
  (`winget list --upgrade-available --id ...`, in the session of the user for a per-user package): a package that is still offered fails the
  update with "still offered after the update (exit N), <end of the winget output>", which is in the Updates history and in the server log. When a
  restart is pending (files in use are replaced at the next start) it is not an error: the update ends as "restart required" (agents 1.36.2+).
- A package whose files were replaced after it was installed (a vendor `.deb` without a repository whose binary was updated in place, e.g. rclone
  1.69.1 in dpkg, 1.76.0 running) was reported as vulnerable by the version dpkg recorded. Agents 1.36.0+ check running packages without a source of
  updates with `dpkg --verify`; their CVE findings are now "files changed outside the package manager, version not verified", at most low.
- Devices page: the device list had its own scrollbar next to the one of the page (sticky list with a maximum height); the page is the only
  thing that scrolls now.
- The old icon stayed in the installed app (PWA): the manifest icons have a version in the URL, and the login page on a
  phone shows the current icon instead of the old `storage/images/logo.png`.

### Added
- What fails on a device is also in the server log (`laravel.log`, the Logs page), to read and send for analysis in one place: every error the agent
  logs (`Agent error on device 12 (name, agent 1.36.0): message (x3)`) and every command that fails (`Command doUpdates (87) failed on device 12 ...: reason`,
  the command itself keeps the first 1000 bytes of the reason, the log up to 4000).
- **File scan** (agents 1.34.0+ on Windows, 1.35.0+ on Linux; off by default: `file_scan` is `on` in `config.json`, `-FileScan on` at
  install): the agent also looks for programs that are not installed (portable ones) and lists them in the software as
  `portable` (Linux crates: `cargo`) with their `Path`, so the vulnerability checks see them. **It never runs what it finds**: the
  version comes from the resources and the name of a file or from text files next to it. Windows: executables of the fixed drives
  in a folder that no entry of Programs and Features owns (the walk is limited and cached). Linux: AppImages, directories of
  `/opt`, executables of `/usr/local/bin` and the users' bin directories, and cargo crates that no package owns. Script
  **Allow file scan** (manual remediation) turns it on.
  The vulnerability scanner judges them by their version like any other software and tells to replace the files (no package manager updates them).
- Script **Docker apt repository** (Linux, manual remediation): adds the Docker apt source and signing key when Docker is installed
  and no source names the release (lost in a distribution upgrade), so that apt updates docker-ce / containerd.io again.

### Changed
- Scripts are listed newest first, and the search finds every word you type, in any order and without regard to case.
- Remediation scripts written by the AI no longer need a network: the prompt says that scripts have none (no `apt update`,
  no downloads, no installing packages; updates come from the Updates tab) and that PowerShell is not a POSIX shell.
- The remediation of a vulnerable package without a source of updates (e.g. containerd.io after the Docker repository
  was lost in a distribution upgrade) names the fixed version and the steps: restore the vendor repository, then
  `apt install --only-upgrade`.
- The open ports of a host are one card in the Overview of every device, with an agent or ping-only (table, notes of
  the scan, Scan ports), instead of a collapsed block in the device header.
- The device page shows the platform icon (Windows, macOS, Ubuntu, Debian, Linux ...) before the name of the OS.
- Documentation matches the code: what is kept how long and what is not cleaned up yet, how to back up and restore
  (the `storage` volume and the database), who may do what (no roles, no read-only role; system admins), the
  Exposed service alert, the commands the agent accepts, the `-PortScan` option.
- The three Docker Compose files use the same service and container name (`mdm`).

### Fixed
- The Changelog page (`/changelog`) shows this file; it was empty.

## [1.33.1] - 2026-11-13

### Security
- The agent protects keys and tokens before it writes them to disk, and refuses command parameters with control
  characters (#138).

### Fixed
- The agent writes its configuration, state files and its own update as a whole: a crash or power loss in the middle
  no longer leaves a half written file (#138).
- A malformed device report is answered with an error (422) instead of a server error or an empty answer (#138).

## [1.33.0] - 2026-11-13

### Added
- A collection of the agent that runs for hours (inventory, disk health, security) raises an alert of the device (#138).

### Changed
- Interface: the same buttons, cards, rows and notices on every page, readable grey text in both themes, one heading
  size, labelled icon buttons and state dots, better keyboard and screen reader support (#136, #137).

### Fixed
- The security collection of the agent failed because a function was missing in its background job (#138).
- A WebSocket connection that cannot be opened, or an installer of the PowerShell release or Chrome that hangs, ends
  after a time limit (30 s, 30 min) instead of blocking the heartbeat and the updates (#138).
- One failed command no longer drops the other commands taken from the server in the same answer (#138).

## [1.32.0] - 2026-11-12

### Changed
- The agent is installed as HeimGuard: task `HeimGuard-Agent`, service `heimguard-agent`, folder
  `%ProgramData%\HeimGuard` or `/opt/heimguard`. Older installations (Laravel-MDM) move to the new names by
  themselves when they update; if the new agent does not start within 3 minutes, the old one runs again. The device
  stays the same in the portal (#135).

## [1.31.2] - 2026-11-12

### Added
- **Explain with AI** on a security finding: what it means, how urgent it is, what to do. Only facts about the device
  and the finding are sent, nothing that names a person (#132).

### Changed
- A row of the update list shows Queued / Installing like **Install all** does, and its tooltip names the command (#133).
- An AI error names the provider and the host it came from (#133).
- On a phone the buttons of a finding and the exports stand side by side (#132).

### Fixed
- A PowerShell release that a restart finishes is not started before the restart, and the modules wait for the next
  run, so a mixed installation is not left half updated (#134).
- Without `MDM_AI_PROVIDER` the key decides the provider: an OpenAI key is no longer sent to Anthropic (#133).
- Explain with AI for a finding of another device answers "not found" instead of an AI error (#132).

## [1.31.1] - 2026-11-12

### Added
- **Syslog receiver:** the image receives syslog from other servers and devices on port 514 (UDP and TCP) and hands
  it to the log parsers; a device that sends syslog shows an icon (#116).
- **PostgreSQL:** the image supports it (`docker-compose.postgres.yml`). When `DB_CONNECTION` is changed from SQLite
  to `pgsql` the data is copied once on the next start and the SQLite file is kept as `*.bkp` (#115).
- **Icons of the containers** from dashboard-icons and selfh.st/icons in the container list; they are stored on the
  server, nothing is loaded from a CDN. `php artisan mdm:docker-icons` and `mdm:security-feed` refresh them by hand,
  also from the Jobs page (#126, #129, #130).
- The container table shows the published ports by host port and a bar of the last 12 hours (#123).
- One setting, `history_days` (System > Settings, 30 by default), for how long the history is kept (#117).

### Changed
- The history is kept as changes only, in new tables: measured values (CPU, memory, disks, battery, ping), the
  inventory (services, containers, updates, software, ...) and events. Existing data is copied by the migration
  (#117, #120, #121, #124).
- Switching between devices and opening a device is faster; only the selected tab is rendered (#117, #127).
- The Docker table shows the image under the name of the container, with an icon for the log (#114).

### Fixed
- PostgreSQL: the search of the security findings ignores case, and the checks tab counts correctly (#118, #119).
- A PowerShell release that does not start never replaces the one that does (agent 1.31.1, #131).

## [1.31.0] - 2026-11-05

### Added
- Agent 1.31.0 reads the logs of Docker containers (`docker.logs`) and of nginx, Apache, lighttpd, Caddy and Traefik
  (`web.log`) for the security checks, when the security logs are on; a container whose log is parsed has an
  indicator (#111, #112).
- The device page has an **Overview** tab and **Wake** and **Sync** buttons; every action is in the audit log (#109).
- The networks page has an overview and a detail of each network, with breadcrumbs and stat tiles (#110).

### Changed
- HeimGuard colours for the dark and the light theme (#110).
- The names PanoptiPulse and the old links are replaced by HeimGuard; the security feed comes from
  `HeimGuard/detection-policy` (#111).

## [1.30.1] - 2026-11-02

### Fixed
- On Linux the service starts the PowerShell of a snap through its `current` link, so it survives a snap update.

## Earlier versions

Agents up to 1.30.0: monitoring of CPU, memory, drives, networks,
battery, services, Docker containers and S.M.A.R.T.; updates of Windows Update, winget, apt, snap, flatpak, pip,
Google Chrome and PowerShell from the portal; commands over a WebSocket; Wake-on-LAN; ping-only devices; alerts and
notifications to e-mail, ntfy, Discord, Telegram and more; a network map with discovery of unknown devices;
remediation scripts; the security scanner with CVE matching, log parsers and a rules feed; dashboards; signed
communication between the server and the agents; six languages.
