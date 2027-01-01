# Security scanner

## Security scanner

**Security** in the main menu is a small vulnerability scanner and SIEM: agents 1.17.0+ collect a
security inventory and the raw records of their security logs every hour (and with **Sync**) in a
background job at idle priority. The agent does not interpret the logs: **parser rules** on the
server turn their records into events, **detection rules** look at the inventory and the events and
open a **finding** for every item they match.

**The logs are optional and off by default** (they contain user names, addresses and commands):
the agent sends them only when `security_logs` is `on` in its `config.json` (`-SecurityLogs on` at
install). The portal cannot switch it on; the **Allow security logs** script (like **Allow network
scans**: a run only detects, **Remediate** is yours to start on the devices you pick) does it for
you. System admins can turn the logs off for all agents. The **Agent** tab of a device lists the
features of its agent (remediation scripts, network discovery, security inventory and logs, disk
health, Wake-on-LAN, pings) as On / Off, read only. The inventory (software, ports, settings) is
sent either way.

The agent sends the inventory as **deltas**: for each source (software, processes, ports, startup,
administrators, settings) it keeps the state (a hash of the hashes of its items) the server last
acknowledged and sends only the items that changed, or just the state when nothing did (a
collection with one new package is under 1 KB instead of 20 KB or more). The server applies all
deltas of a collection in one transaction and checks that the result has the state the agent
computed; a delta that does not follow what the server has is refused (`409`, nothing stored) and
the agent sends that source whole. A collection sent twice (`collection_id`) is processed once.

Logs are not sent whole either. The agent keeps a **position per log** (the journal cursor, the
`EventRecordID` of a Windows log, the byte offset of `auth.log`) and reads on from where the
server last took them, so nothing is lost or sent twice. The server tells it **what to send**
(`GET /api/device/security/policy`): the identifiers (`sshd`, `sudo`, ...) and event ids (4625,
7045, ...) the enabled parsers read, so a busy log is filtered at the source and only the
records a parser can use leave the device (a parser without a `when` on them asks for the whole
log). Records go as columns (field names once), the body is gzipped (`Content-Encoding: gzip`,
signed over the compressed bytes, inflated by the server only after the signature checked out and
within a limit), and travels like the rest of the agent's communication: signed in both
directions over HTTPS.

Taking a collection is cheap: the server only puts it into its cache (compressed and encrypted
with the app key) and answers `202`. A job on the `security` queue parses, stores and scans it (the
queue worker of the Docker image; without a worker, `QUEUE_ENABLED=false`, it runs right after the
response), one collection of a device at a time, with retries.

What the agent collects (the *sources* of the rules):

| Source | Windows | Debian / Ubuntu |
|---|---|---|
| `software` | Programs and Features (machine, and the profiles of every user, agents 1.29.0+: the hive of one who is not signed in is loaded for a moment), Store apps (`appx`) | dpkg (or rpm), snap, flatpak (system and the users') |
| `processes` | `Win32_Process` with the user and command line (the agent's own processes left out) | `/proc` |
| `listening` | `Get-NetTCPConnection` / `Get-NetUDPEndpoint` with the process | `ss -tulpn` |
| `startup` | Run / RunOnce keys, Startup folders, scheduled tasks outside `\Microsoft\` | cron (system and users), units in `/etc/systemd/system`, `rc.local`, desktop autostart |
| `admins` | members of Administrators | uid 0, groups sudo / wheel / admin |
| `os` (agents 1.27.0+; `Codename` 1.28.0+; `Arch` 1.30.0+) | the operating system: `Id` `windows`, its caption and its build with the revision as the version (`10.0.19045.5555`, what the cumulative updates change) | `Id` from `/etc/os-release` (`ubuntu`), `PRETTY_NAME`, `VERSION_ID` the kernel (`uname -r`) and the architecture (`uname -m`; on Windows `PROCESSOR_ARCHITECTURE`) |
| `posture` | firewall, antivirus (Security Center / Defender), BitLocker, Secure Boot, RDP and NLA, SMBv1, UAC, Guest, auto logon, days since the last update | firewall (ufw, firewalld, iptables / nftables), LUKS, Secure Boot, `sshd -T` (root login, passwords), unattended-upgrades, days since the last apt upgrade |
| logs (raw, since the previous collection) | `windows.security` (1102, 4625, 4648, 4697, 4698, 4720, 4722, 4724, 4726, 4728, 4732, 4740, 4756), `windows.system` (104, 7045), `windows.defender` (1006, 1116, 1117, 5001, 5010, 5012): `Time`, `Id`, `Provider`, `Level`, `Data` (EventData / UserData, names without spaces) | `linux.auth`: the auth / authpriv journal (or `auth.log`, `secure`): `Time`, `Identifier`, `Pid`, `Message`; `docker.logs` (agents 1.31.0+): the log lines of running containers (needs `docker`): `Time`, `Container`, `Image`, `Message`; `web.log` (agents 1.31.0+): the new lines of the `*.log` files in `/var/log/nginx`, `apache2`, `httpd`, `lighttpd`, `caddy` and `traefik` (files with `error` in the name only when a parser names the file; the 12 written last): `Time`, `File`, `Message` |

**Backported fixes (agents 1.23.0+, Debian / Ubuntu).** Distributions fix a vulnerability without
changing the upstream version (`php 8.5.4-0ubuntu1.5` carries the fix of 8.5.12), so a CVE rule that
compares versions would report a patched package. For every dpkg package the agent therefore reads the
head (256 KB) of `/usr/share/doc/<package>/changelog.Debian.gz` (`changelog.gz`, `changelog.Debian` or
`changelog` when it is not there) and sends the CVE ids it names as the software field `FixedCves`:
`,CVE-2026-1,CVE-2026-2,` (sorted, with commas around, at most 4000 characters). The CVE rules of
detection-policy skip an item whose `FixedCves` contains `,CVE-x,`, a package that is below the fixed
version and does not name the CVE is still reported. The CVEs of a package version are remembered in
`security-cves.json` next to the agent, so only new and updated packages are read. A changelog that
names a CVE without fixing it (a note that it does not affect the package) hides it as well; rpm
packages are not read yet and stay out of the CVE rules.

**Source packages (agents 1.24.0+, Debian / Ubuntu).** A security tracker is about source packages, the inventory
lists binary ones (`libssl3t64` is `openssl`, `libglib2.0-0t64` and `gir1.2-glib-2.0` are `glib2.0`), and a name
cannot tell them apart reliably. For every dpkg package whose source package has another name the agent sends it
as the software field `SourcePackage` (`${source:Package}` of dpkg-query); a package that is its own source has none. From agents 1.24.0+ such a package is not judged by the CVEs of another source package whose name it only starts with (`xdg-desktop-portal-gtk` / `xdg-desktop-portal`).

**Where a package comes from (agents 1.29.0+, Debian / Ubuntu; 1.28.0 sent the fields but never filled them: `apt-cache policy` was asked without package names).** For every dpkg package the agent reads `apt-cache policy`
and sends the `Candidate` (the version apt would install, only when it is another one), the `Origin` of the installed version
(`Ubuntu`, `Debian`, the host of another repository, or `dpkg/status` when no active repository has it: it was installed from
a file or its repository is gone), and `UpdateAvailable` / `NoUpdateSource`. Snap packages have their `Channel` and, when a refresh would bring a version, their `Candidate` (`snap refresh --list`): a snap whose
channel has no fixed version (lxd on `5.0/stable`) is *no fix available yet* and the advice is to change the track. On the `latest` track there is no newer one, so the advice is to keep the snap refreshed or remove it. The `Origin` is what
the repository calls itself (`o=` of its release line: Ubuntu, Debian, Docker, Google LLC). The `os` item
has the `Codename` of the release (`resolute`). For an agent that sends no `os` item (before 1.27.0) the release is read from the name of the system of the device (`Ubuntu 25.10`, `Debian ... 12`). Remote access tools and packages without a source of updates also get
`Running`, `RunUser` and `Listening` (a process and a port on a non-loopback address that carry the first word of the name).

**File scan** (agents 1.34.0+ Windows, 1.35.0+ Linux, off by default: `file_scan` is `on` in `config.json`, `-FileScan on` at install, or the
**Allow file scan** script) adds the programs that are not installed: `Get-PortableSoftware` walks the fixed drives (depth 8, 20
minutes at most, at idle priority; Windows, the caches, `WindowsApps`, links and the folders of installed programs are skipped) and
reads the name, version and company of every `*.exe` that no entry of Programs and Features owns (`InstallLocation`, or the folder
of `DisplayIcon` / `UninstallString`; a product whose name is in an installed program's name is left out). They are software items
with `Source` `portable` and the `Path` of the file (the field is optional, so older hashes stay); two copies of a product get
their folder in the name. The versions are cached in `portable-software.json` by path, size and time. The registry is read as
before; `wmic` / `Win32_Product` is not used (WMIC is removed from Windows 11 24H2, and `Win32_Product` runs an MSI consistency
check of every package).

**Duplicates:** one file is one detection (the path is the identity: a cargo crate is also a file of `~/.cargo/bin`, an AppImage in a directory of `/opt` is
not reported again as the directory). Nothing else is merged: several copies and versions of a program on one device are real, also the same
version in two folders, and each is an item (a name that is there twice gets its folder in brackets).

**A package whose files were replaced** (agents 1.36.0+, Linux): a vendor `.deb` without a repository (`Origin` `dpkg/status`) whose binary was
updated in place (`rclone selfupdate`, a copied binary) still has the version dpkg recorded (rclone 1.69.1 while 1.76.0 runs). For a dpkg package that has no source of
updates and is running, the agent runs `dpkg --verify` (it compares the files with the checksums of the package, nothing of it is run) and sets `Modified` when a
file of a program directory (`/usr/bin`, `/usr/sbin`, `/usr/lib`, `/opt`, ...; not a configuration file) differs. The CVEs of such an item get the status `modified`
(files changed outside the package manager, version not verified): the finding is listed, at most low, and its remediation says to check the real version and to
acknowledge it, or to install the program as a package of its vendor. Without `Modified` nothing changes.

**Nothing found is ever run** (a hard rule: the file may be malicious): no `--version`, no `--appimage-*`, no `ldd`. Windows reads
the version resource (`FileVersionInfo`, which only reads the file). Linux (agents 1.35.0+, `Get-PortableSoftwareLinux`) reads names
and text: the name of an `*.AppImage` (`Name-1.2.3-x86_64.AppImage`), `VERSION` / `package.json` in a directory of `/opt` that no
package owns (dpkg file lists, `rpm -qf` asks the database only), the first four bytes of a file in `/usr/local/bin`, `~/.local/bin`,
`~/bin`, `~/.cargo/bin`, `~/go/bin` (an ELF it has no version for is listed without one) and `~/.cargo/.crates2.json`
(`Source` `cargo`). Links, `node_modules`, caches and hidden directories are skipped.

**A Node.js installed directly** (agents 1.55.0+, Linux: a tarball or a build no package manager owns) is software too, `Source` `nodejs.org` with its `Path`: its
release is reported in the Updates tab, and without the item its CVEs were never looked at. Nothing updates it, so its CVEs are *no update source* or *no fix available yet*.

**Containers** (agents 1.42.0+, `Get-DockerSoftware`): the running containers are software too, `Source` `docker`: one item per image with a version, `Name` the short
name of the image (`nginx` of `ghcr.io/acme/nginx:1.27.1-alpine`), `Version` from the tag (`1.27.1`), or, when the tag is no version (`latest`), from the
`NAME_VERSION` variable the image sets (`NGINX_VERSION` of the official nginx); `Publisher` is the repository. Images pinned by digest and images
without a version are skipped. Two images of the same product and version are one item. Two versions of one product are two items (agents 1.54.1+:
the key of such an item has the version besides the name and the source; before, one overwrote the other). When one of two versions goes, its item is
removed by the next hourly collection, not by the light check. A tag of one or two numbers (`mysql:8.0`, `redis:7-alpine`) is a series, not a build: it is judged as the newest patch of the series (a CVE counts only when no release of the series fixes it), a full version (`8.0.45`) as it is. A CVE of an image is never *update available* (pulling the same tag does not bring the fix): it is *no update source* (a fixed version is known) or *no fix available yet*, and the finding says to use a newer tag. Nothing is run inside a container (`docker ps`, `docker image inspect`). The packages inside an image (apt in the container) are not read.

The CVE rules see these items like any software (`Name`, `Version`): a version is compared with the ranges of the CVE (`SecurityCves::upstream`), a
item without a version (an AppImage whose name has none) cannot be judged and is only listed. The remediation of a `portable` finding says to replace
the files at its `Path`, that of a `cargo` one `cargo install --locked --force`. The agent writes an old `1, 2, 3, 4` resource version as `1.2.3.4` (1.35.1).

**CVE rules (feed rules with `cves`).** A rule of the feed lists its CVEs one by one (`"cves": [{id, severity, cvss?, kev?, ranges, ubuntu}]`)
and names the packages it is about in `select`; the `when` next to it is what a server that does not know `cves` evaluates.
For every package each CVE is judged on its own and the finding names only the CVEs that apply:

- a CVE the changelog of the package names (`FixedCves`) is fixed;
- for a package of Ubuntu / Debian the security tracker of the device's distribution decides (the `ubuntu` data for Ubuntu, the `debian`
  data of the Debian Security Tracker for Debian; another distribution such as Mint is judged by the NVD ranges), by the release of the device: *released* in a version
  at or below the installed one is fixed, *not-affected* is no finding, *released* in a newer version is **update available**
  (the candidate has it) or **fix available via Ubuntu Pro / ESM** (`~esm`), and *needed*, *deferred*, *pending* is
  **no fix available yet**. Without a word of the tracker the versions of the project (NVD) decide, with the epoch and the
  Debian revision taken off (`8:7.1.2.3+dfsg1-1ubuntu0.1` is `7.1.2.3`);
- installed must be **below** the fixed version, never equal; Debian versions are compared as `dpkg --compare-versions` does;
- a Debian release whose LTS has ended (`buster`, `bullseye`; `SecurityCves::DEBIAN_ENDED`) has no lines in the Debian tracker any more, so
  a missing line is no answer there: the versions of the project decide, and what has a security revision and no offered update is
  *not assessed: the Debian release is no longer supported* (a CVE with no ranges, of a rule of the trackers, cannot be judged);
- a package whose repository is none (`dpkg/status`) is **no update source**;
- no CVE left: no finding, and an open one is resolved.

A newer kernel that is **installed but not running** (the image of the same flavour is on the disk, `uname -r` is older) changes what the finding of
the running kernel says: the CVEs that the newer one no longer has are **restart required** (`RestartCves`, `RestartKernel`), neither an update nor
something without a fix. The advice says to restart the device; a finding where that is all there is to do has no "Remediate with AI".

When the device offers an update that fixes the finding (an apt row of the package, or winget / snap for a program), the finding has an
**Update** button, the same `installUpdate` command as the row in the Updates tab; "Remediate with AI" is left out when the update is all
there is to do (*update available*). A new kernel is a package of another name: the button of its finding installs the offered meta
package of the flavour (`linux-generic`, else `linux-image-generic`, also the `-hwe-` ones) when it is a newer kernel, and the
machine has to be restarted afterwards. Any other fix that comes as a package of another name has no such button.
For Windows, a program winget offers a newer build of has `UpdateAvailable` too; a running remote access tool is then
`software.remote-access-running-outdated` and has the **Update** button.

**Rules of the trackers.** Besides the rules that start from the NVD, the feed has rules that start from the Ubuntu and Debian trackers
(`org.distro-ubuntu-NN`, `org.distro-debian-NN`): for every source package the critical and high CVEs with their status per release, with
no ranges and no `when` (an older server skips them as invalid). They find what the NVD has no product for yet, and the kernel
(`linux-signed*` packages are judged by the tracker of `linux*`). A CVE is one entry for a package: what a rule of the NVD already judges
with the word of a tracker is not in these.

A CVE of the cores of one CPU family (the rules of the trackers mark the Arm ones with `"arch": ["arm64"]`) is judged only on a device of that architecture (`Arch` of the `os` item; `x86_64` is `amd64`, `aarch64` is `arm64`); a device that sends none (agents before 1.30.0) is judged as before.
A CVE of the Windows build of a program only (`"os": ["windows"]`, read by the feed from the words of the NVD: "On Windows, ...") is not judged on a Linux package or a container image.

**Severity of a CVE finding** goes by the CVE, as in Nessus or OpenVAS, not by what can be done about it. The severity of a CVE
(`SecurityCves::effectiveSeverity`) is the more severe of what the feed says and the band of its CVSS score (`cvss` of the CVE in the feed:
9.0 critical, 7.0 high, 4.0 medium), and at least *high* for a CVE on the CISA list of the exploited ones (`kev`). The finding has the
most severe of its CVEs; its status (*no fix available yet*, *not yet assessed*, *update available*, ...) says what to do and does not lower it
(it was capped at medium or low until this, which hid a 9.8 nobody had fixed yet). The finding shows the highest score (`MaxCvss`) and the exploited CVEs
(`Exploited`) under the message. A feed without `cvss` / `kev` (an older one) is judged by its `severity` alone. The feed takes the score from the
Ubuntu tracker (`cvss3`) and from the NVD data it already has for the CVE, so a CVE that Debian marks *medium* and the NVD scores 9.8 is critical.
The kernel is judged the same: its advice is to install the fix and reboot when it comes, never to remove the running kernel.
The headers, tools, perf, bpftool and libc headers built from the kernel source (`linux-headers-*`, `linux-tools-*`, `linux-libc-dev`,
`bpftool`) are not loaded, so the CVEs of the kernel are not a finding of them. The links of a finding of CVEs are the NVD pages of the CVEs it lists
(at most 10), not the links of the rule, which are the same for every device; a finding of a rule that covers many packages is titled by the source
package (`qemu: known vulnerabilities`).

A package of Ubuntu that only installs a snap (version `1snap1-...`: `firefox`, `chromium-browser`) holds no program and has no CVEs; the snap is judged. A version that does not start with a number (`chromium-ffmpeg` `Oct02-...`) is not compared with any fix. Python from the Microsoft Store (`3.12.2800.0`) is judged as the version of the project (3.12.10).

Kernel builds that are installed but **not running** (`linux-image-7.0.0-22-generic`, `linux-headers-7.0.0-22`, `linux-tools-7.0.0-22`: another build than `uname -r` of the `os` item) are not judged by the CVEs of the kernel; they are old packages to remove (`sudo apt autoremove --purge`), not a hole.

The binary packages of one source package (`imagemagick`, `libsoup-3.0-0` and `libsoup-3.0-common`) are **one finding** that lists
the packages and the CVEs. Findings that were one per package move to it on the next scan: the one that was acknowledged
(else the oldest) keeps its history and its acknowledgement. The remediation of a finding says what to do by where the package
comes from: `sudo apt update && sudo apt upgrade` (`full-upgrade` only for a package that apt keeps back; it is what the agent runs too, `apt-get upgrade`), `sudo snap refresh <name>`, a new version from the vendor for a package
without a repository, or (no fix yet) to uninstall it if it is not needed, use Ubuntu Pro (named only for a package of Ubuntu) or restrict its use.

**Failed `apt-get update` (agents 1.28.0+).** The agent keeps the result of its last `apt-get update`; when it fails the scanner
opens a **High** finding (*apt update fails*) naming the repositories that are the problem and the kind: not signed / key
missing or invalid, no Release file (the repository does not support this release), not reachable, with advice for each (renew
the key and name it with `Signed-By`, remove the PPA, ...). Notices such as a repository without the `i386` architecture are
not errors. Until it works the CVEs of the device are judged on package lists that may be out of date, which the finding says.

**Settings of the posture.** *Firewall* (Linux) is on when ufw is active, firewalld runs, or an nftables chain on the input hook
(or the iptables INPUT chain) has a drop / reject policy or rules; the chains of Docker (`DOCKER*`, `FORWARD`) do not count. The
finding says what is installed and how to turn it on (`sudo ufw enable`). *Disk encryption* (Linux) looks at every mount of a disk
(`/`, `/home`, `/var`, `/srv`, `/data`, ...; not boot, snaps, containers, removable media): a mount is encrypted when dm-crypt / LUKS is somewhere under it (`lsblk -s`, or sysfs; LVM on LUKS and
LUKS on LVM count), and the finding lists the mount points that are not.

**Remote access tools** are three rules: *installed* (low), *running* as a service or daemon (medium), and *running and out of
date or without a source of updates* (high); the finding says the version, whether it runs, as whom and whether it listens.
**Network and password cracking tools** are *info*, one finding per tool (nmap, nmap-common and zenmap are `nmap`;
wireshark and wireshark-common are `wireshark`), `netcat-openbsd` (part of a base Ubuntu installation) is not reported, and a
device that has one of the tags of the rule's `allow_tags` (`developer`, `admin`, `security`) is allowed to have them.
A package **without a source of updates** is low, medium for a network service that runs as root; the packages of a device are **one finding** (its message names the first 30, the details all of them; an upgrade of the distribution switches the repositories of vendors off, and a dozen packages lose their source at once). More than 2 enabled local administrators (without `root`) is medium.

**Life of a finding.** An acknowledged finding of the inventory is open again when it gets worse (a more severe CVE; a remote
access tool starts to run is another rule, so it is a new finding). With the setting *security_ack_days* of **System > Settings**
(0 or empty, off, by default) an acknowledgement expires after that many days. Findings that the last scan does not
see are resolved by that scan; once a day the findings of a rule that was switched off are resolved too, and the findings of a
device that has not reported for *security_stale_days* days of **System > Settings** (default 14, 0 is off) are marked **stale** (they leave the list of what needs
attention, and become current again when the device reports). A finding of a **port scan** goes by the scan instead: it is stale when its address has not
been scanned for that many days (whatever the linked device reports), and current again with the next scan that sees it.

The built-in parsers ([`resources/security/parsers.json`](../src/laravel/resources/security/parsers.json))
make the events `failed_logon` (sshd, 4625), `sudo_failed`, `account_created` (useradd, 4720),
`admin_added` (usermod / gpasswd to sudo, wheel or admin, 4732 to Administrators),
`account_locked` (4740), `task_created` (4698), `log_cleared` (1102, 104), `service_installed`
(7045), `malware_detected` (1006, 1116) and `protection_disabled` (5001, 5010, 5012). A parser of
your own (**Add parser** on the **Rules** tab, tried on a sample line before it is saved):

```json
{
    "kind": "parser",
    "key": "custom.su-failed",
    "name": "su: wrong password",
    "source": "linux.auth",
    "when": {"field": "Identifier", "op": "eq", "value": "su"},
    "pattern": "^FAILED SU \\(to (?<target>\\S+)\\) (?<user>\\S+) on",
    "event": {"type": "su_failed", "user": "{user}", "source": "{target}", "message": "{user} failed su to {target}"}
}
```

`when` takes the conditions of detection rules on the record, `pattern` a regular expression with
named groups (on `Message`, or on `field`); `event` fills `type`, `user`, `source`, `message` and
`count` with `{group}` or `{Field}` placeholders (`{Data.IpAddress|Data.WorkstationName}` takes the
first that is set, `-` counts as not set). The first parser that matches a record makes its event;
a detection rule with `"source": "events"` and `{"field": "Type", "op": "eq", "value": "su_failed"}`
then alerts on it.

Events are grouped by type, user and source (*25 failed sign-ins of administrator from
203.0.113.7*) and kept 30 days on the **Events** tab. Findings of the inventory are resolved when the
next inventory no longer matches; acknowledging one keeps it quiet (no alert) until it is gone (or gets worse, or expires, see *Life of a finding*).
Findings of events stay open until they are acknowledged. The device shows a **Security** tab with
its findings and inventory, and an alert from medium severity; the **Security findings** alert type
of [Notifications](alerts.md#notifications-and-alerts) sends high and critical ones.

About 40 built-in rules come from
[`resources/security/rules.json`](../src/laravel/resources/security/rules.json): remote access tools,
attack and cracking tools, miners, end-of-life software, WinRAR / 7-Zip / PuTTY with known
exploited vulnerabilities, encoded PowerShell, download cradles, reverse shells, credential dumping,
programs running from temporary folders, clear-text services and open databases, suspicious startup
items, firewall / antivirus / encryption / SMBv1 / UAC / RDP / SSH settings, brute force, cleared
logs and new administrators. They follow the file with every update of the server; system admins
switch them off on the **Rules** tab or copy one to change it. **Add rule** takes a rule in JSON,
checks it while you type and shows what it would find on a device before it is saved:

```json
{
    "key": "custom.chrome-outdated",
    "name": "Outdated Chrome",
    "severity": "medium",
    "platform": "windows",
    "source": "software",
    "when": {"all": [
        {"field": "Name", "op": "starts_with", "value": "google chrome"},
        {"field": "Version", "op": "version_lt", "value": "120"}
    ]},
    "message": "{Name} {Version} is outdated",
    "remediation": "Update Chrome.",
    "urls": ["https://chromereleases.googleblog.com/"]
}
```

**Rules from a git repository.** Besides the bundled rules, a job takes rules from a public git
repository every three hours (and with **Update now**): set `MDM_SECURITY_FEED_URL` (a GitHub address such
as `https://github.com/you/security-rules`, or the base address of the raw files of another host,
HTTPS only) and optionally `MDM_SECURITY_FEED_REF` (branch or tag, default `main`). The repository
has a `manifest.json` with a `version` and the SHA-256 of every file (`{"version": "2026.10.1",
"files": {"rules/apps/remote.json": "<sha256>", "parsers/linux/su.json": "<sha256>"}}`),
`rules/**/*.json` (detection rules) and `parsers/**/*.json` (parsers), each file one definition or a
list (up to 8192 files and 64 MiB; `policies/` of the repository is not read by the server and is skipped; the files are fetched in chunks of 100, each chunk in its own queue job, and the last job applies them). Everything is fetched and checked against the manifest first and applied in one go: an
unreachable repository, a file that does not match its hash or a manifest that is not one changes
nothing. Invalid definitions are skipped and listed; rules of the feed that disappeared from it are
removed. What you switched on or off stays, a rule you added yourself keeps its definition (custom
over feed over bundled), and a bundled rule the feed replaced comes back when it is dropped.

The scheduled sync fetches the feed when anything in the manifest changed: the version **or** the hash of any file (the state keeps a `digest` of the
files). A feed that regenerates its rules every night under the same `version` is therefore taken, and a rule that was corrected there closes its
findings on the next scan (before, the version alone decided, and a fix of a rule made under the old version never arrived).

- `severity`: `critical`, `high`, `medium`, `low` or `info`; `platform`: `any`, `windows` or `linux`.
- `when`: a condition `{"field", "op", "value"}`, or `{"all": [...]}`, `{"any": [...]}`,
  `{"not": {...}}` (up to 6 levels, 64 conditions). Operators: `eq`, `ne`, `contains`,
  `not_contains`, `starts_with`, `ends_with`, `matches`, `not_matches` (regular expression),
  `in`, `not_in` (a list), `gt`, `gte`, `lt`, `lte`, `version_lt`, `version_lte`, `version_gt`,
  `version_gte` (`1.2.3`, `2:1.2-3ubuntu1`), `dpkg_lt`, `dpkg_lte`, `dpkg_gt`, `dpkg_gte`, `exists`,
  `empty`, `true`, `false`. Texts are compared without case; an unknown value is neither `true` nor `false`.
- `version_*` compare the versions of a project the way programs write them (`App\Services\VersionService`): the first run of numbers is the
  release and a missing part is 0 (`8.5` is `8.5.0`); the epoch and what a distribution adds after a dash (`2:1.2-3ubuntu1` is `1.2`,
  `7.1.2-31` is `7.1.2`: write such a bound as `7.1.2.31`) or a build (`+build5`) are not read. `alpha`, `beta`, `pre`, `rc`, `dev`, `snapshot` and `~`
  make a version older than its release (`2.0-rc1` < `2.0`, `1.2.3~rc1` < `1.2.3`); letters right behind the numbers and `sp`, `patch`, `hotfix`,
  `post` with a number make it newer (`1.1.1k` < `1.1.1w`, `1.0.2z` < `1.0.2zk`, `9.8` < `9.8p1`, `2.0` < `2.0-sp1`). A text without a number
  is neither smaller nor greater. The cases are in `tests/fixtures/version-vectors.json`, the same file as in `detection-policy` (which builds the
  bounds of the CVE rules with the same algorithm: change both). Before this a bound such as `1.1.1w` or `2.0-rc1` was read as `1.1.1` / `2.0`, so
  OpenSSL 1.1.1a to 1.1.1w were the same version and the feed left such CVEs out (servers before this read the new bounds that way: a package is
  missed, not wrongly reported).
- `dpkg_*` compare Debian / Ubuntu package versions the way dpkg does (`epoch:upstream-revision`, `~` sorts
  first): `8.2512.0-1ubuntu4.2` is after `8.2512.0-1ubuntu4.1`. Use them with a version an Ubuntu or
  Debian security tracker names as the fix, e.g. to skip a package that is at or after it.
- `message`: the finding, with `{Field}` placeholders of the item.
- `urls`: up to 10 `http(s)` links (documentation, MITRE ATT&CK, CVE), shown with the rule on the
  **Rules** tab and with each of its findings.
- `attack`: up to 10 ids of the MITRE ATT&CK® techniques the rule detects (`T1110`, `T1110.003`), shown as links to attack.mitre.org
  with the rule and its findings, in the export and in the explanation of the AI. ATT&CK® is © The MITRE Corporation, reproduced
  with permission under its [terms of use](https://attack.mitre.org/resources/terms-of-use/); the bundled rules and the rules of the
  feed carry only the ids.
- `threshold`: one finding for the device when at least *n* items match (`{count}` and `{items}` in
  the message), e.g. more than 3 administrators.
- `unseen_days` (events only, 1 to 30): only the events whose type with the same user and source
  (`unseen_by`: `["User", "Source"]` by default, or one of them) no device had in the last *n* days,
  e.g. a sign-in of a user from an address not seen for 10 days. Compared with the events stored
  before the collection (kept 30 days).
- Each matching item is its own finding, told apart by the key fields of its source (software:
  name and source; processes: name, path and command line; ports: protocol, address and port; ...).

### Watch probe (agents 1.49.0+)

The hourly collection stays the truth. Between two of them the agent re-reads only the software the open findings are about,
so a finding closes (an update, a removal) or opens (a version downgraded) within minutes: the policy lists them in `watch`
(`SoftwareWatchService`, at most 50, most severe first, `['os','os']` for the kernel) and the agent sends them as a **partial
delta** (`partial: true`, source `software` or `os`). The server applies it to the stored inventory without moving the state
of the source (a partial delta is not acknowledged), and judges again only the findings of the touched packages and their siblings
of the same source package (`SecurityScanner::scanItems`). The probe reads the items by the same function as the full collection,
so both give the same item; when a full delta still does not add up, the state of the source is dropped and the agent sends the
source whole (the resync that exists already). A partial delta is limited to one per 15 s per device.

### Syslog from other servers and devices

Servers without an agent, routers, firewalls and NAS devices can send their syslog (RFC 3164 and 5424) to the server. `rsyslog`
in the Docker image receives it on port 5514 (UDP and TCP, published as 514 in the compose files) and hands every message to
`php artisan mdm:syslog-ingest`, which makes records of the log source `syslog` (`Time`, `Host`, `Facility`, `Severity`, `App`,
`Pid`, `Message`) and runs them through the same parsers and rules as the logs of the agents (parsers of the source `syslog`
in the `detection-policy` feed read `App`, e.g. `sshd`, `sudo`).
A message that no parser reads is not stored: it is kept in the **cache** for a day (`SyslogUnparsedService`; the program in User, the host name in
Source, the same message of the same program is one entry with a count, at most 500 messages per device, the day counts from the last time it arrived)
and shown in the same table as the events (Security → Events and the Security tab of the device) as an event of the type `syslog`, so the table shows
what arrives and a parser can be written for it. It is gone a day after it was seen last. It needs the portal to take logs (Security page). System
admins have an **Add parser** button on such an event: it opens the parser editor with a parser that matches that whole message
(`RuleForm::parserFor`), to be changed to read the part that varies. With the **AI of the server** set up (`MDM_AI_*`, see [Remediation scripts](remediation-scripts.md))
the editor asks it right after it is shown (`ParserGeneratorService`): it writes a parser that reads the part that varies with named groups and makes an event of
a known type (`logon`, `failed_logon`, ...) or `syslog_<program>`, and the editor shows it with the result on the message. Only the text of the message, the
program, the facility and the severity are sent, not the host name. The parser has to be valid and to read the message it was written for, otherwise the editor
keeps the parser of the whole message and says so; **Write the parser with AI** asks again.

The sender is found by its IP address: it has to be the address of a device (an interface an agent reports, the address of a
ping device, or the public address of exactly one device). An address that is no device's, or that two devices have (a Docker
bridge, a NAT address), is dropped, and the container log names those senders every five minutes. Behind a proxy or a Docker
setup that hides the source address (rootless Docker, `userland-proxy`), the address is the one of the proxy, so no device
matches: use the host network or a setup that keeps the address. The agents are never asked for `syslog`.

Point the sender at the server, e.g. in `/etc/rsyslog.d/mdm.conf` of a Linux server: `*.* @@mdm.example.com:514` (`@@` TCP,
`@` UDP). `SYSLOG_ENABLED=false` switches the receiver off (it is on by default). There is no TLS: keep port 514 inside your network.
