# Agent API: what the agent sends, what the server keeps, where the web shows it

The contract between `src/powershell/app.ps1` and `src/laravel/routes/agent.php` (the handlers are in `app/Http/Controllers/Api/`). Read this before changing a field on either
side; the rules for changes are in [`CLAUDE.md`](../CLAUDE.md), the storage in [data-model.md](data-model.md), the agent itself in
[agent.md](agent.md). Contract tests: `tests/Feature/AgentContractTest.php` (the shapes below), `DeviceCommandTest`,
`DeviceLiveStateTest`, `ReportInventoryTest`, `SecurityScannerTest`, `ScriptTest`, `PingValuesTest`.

## Rules of the wire

- **Signed:** every request is signed with the device key (`MDM1-REQ`), every response with the server key (`MDM1-RESP`,
  also the errors). Timestamps in signatures are unix seconds (server time, the agent corrects its clock from responses). Agents
  before 1.7.0 do not sign: the server accepts them unless `MDM_REQUIRE_SIGNED_AGENTS`.
- **Sealed (agents 1.53.0+):** the body of a request is encrypted, not only signed: AES-256-GCM (`nonce 12 B | cipher | tag 16 B`, `Content-Type:
  application/octet-stream`) under a random key that the agent encrypts with the pinned server key (RSA-OAEP, SHA-1) into the `X-MDM-Key` header. The
  signature covers the sealed bytes; `DeviceSignature` opens the body after the signature is checked (a key route first, its public key is in the body),
  so controllers and tests see the plain body (gzip of the security report inside, marked `X-MDM-Encoding: gzip`, not `Content-Encoding`). Why: a WAF
  (OWASP CRS) in front of the server took the HTML of router pages, hostnames and package ids for attacks. Without AES-GCM (Windows PowerShell 5.1) and
  before 1.53.0 the body is plain (TLS only); responses are signed, not sealed. Error `invalid_encryption` (401).
- **JSON from PowerShell:** a list of one item arrives as the item itself and an empty list as `null` unless the agent wraps it in
  `@()` (inside a hashtable or an object the array stays an array). The server therefore reads every list through
  `ReportInventoryService::asList` / `Device::listOf` (one object = one row, null = none). Never rely on `[]` vs `null`.
- **Units:** `cpu` percent 0-100 (one decimal), memory and drive sizes bytes, `uptime` seconds, `progress` percent 0-99 while running
  (100 only with `succeeded`), `rtt` milliseconds, `at` / `first` / `last` unix seconds. Timestamps inside the report are
  not used by the server (it stamps by arrival), except the backlogs (`at`).
- **Update rows of applications** (`packages_updates`: `Id Version Avaliable Source Provider`): `Source` says who updates a row (`flatpak`, `snap`,
  `winget` / `msstore`, `github.com/PowerShell`, `google.com/chrome`, `pip` / `pipx` with ` (user)`, agents 1.43.0+: `npm` a global module of Node.js,
  `pip-global` a module of the Python of the machine, `nodejs.org` and `python.org` a Node.js / Python installed directly); the server maps it to an
  `installUpdate` kind in `Device::updateTarget()`, to a section in `Device::updateGroupKey()` / `appUpdateGroups()`.
- **Spelling that must not be "fixed" on one side only:** the update rows of applications (`packages_updates`) use
  `Avaliable` (sic), module updates use `Available`; `os` is lower case, the rest of `machine` is PascalCase.
- **Errors the agent can see:** 401 (`clock_skew`, `invalid_signature`, `key_not_registered`, `replayed`, `signature_required`, `invalid_encryption`),
  403 (server without the feature or an unsigned agent), 404 (unknown command / run), 409 (`not_running`, `key_already_registered`,
  `resync` of the security delta), 413 / 422 (too large, malformed: the message is logged by the agent and shows as an alert of
  the device), 429 (only `/device/register`), 502-504 without a signature (the server is restarting: not an alert).

## Endpoints

| Agent (function) | Endpoint | Sends | Server validates / stores | Web shows |
|---|---|---|---|---|
| Report (`Send-Report`, `Get-Report`), every 5 min, also after a sync / scan | `POST /api/device` | `machine`: `AgentVersion Platform Type Virtualization{Type,Name} Hostname User os uptime last_logon_user Processor Cores Battery PluggedIn RestartRequired Drives[] Networks[] ScriptsEnabled ServerKeyFingerprint NetworkDiscovery PortScan Features{scripts,network_discovery,port_scan,security_logs,file_scan,docker_actions,config_state,config_hash} (the last three agents 1.47.0+: `config_state` legacy / signed / unsigned, `config_hash` the SHA-256 of the settings the approval names)`; Windows `os_updates` rows include `Id`, `Revision`, `KBs[]` and `CveIds[]` (last three on 1.54.0+). Empty CVE lists mean unknown coverage. Lists `os_updates packages_updates module_updates os_updates_error services docker{containers[{...,ImageUpdate?}],error} disk_health neighbours[]` | not an object with a `machine`: 422 `invalid_report`. `name`, `os`, `drives`, `public_ip`, `last_http_at` on the device; the rest is queued (`DeviceReportInbox` -> `ProcessDeviceReport`): `devices.data` = report without the lists, the lists are inventory (`ReportInventoryService`: `service`, `container`, `os_update`, `package_update`, `module_update`, `docker`, `disk_health`), neighbours -> `NetworkNeighbour`, disk usage -> values (`DiskUsage`), public addresses -> `NetworkSite`. Answer: `commands`, `tasks`, `scripts_pending`, `ping_targets`, `public_address_url` | Device list and detail (all tabs: info, drives, networks, updates, services, Docker, disk health, agent), network map, alerts (`SmartAlerts`, `AlertEvaluator`) |
| Heartbeat over WebSocket (`Send-Heartbeat`), every 30 s | Reverb event `client-heartbeat`, signed `MDM1-HB` | `device_id ts nonce metrics{cpu,memory_used,memory_total} state` | `DeviceUsage::sanitize` (cpu clamped 0-100, memory_used <= total) -> values `cpu`, `memory.used`, `memory.total`; `state` -> `Device::sanitizeLiveState` (`restart_required`, `power{battery,plugged}`, `services{name: state}`, `containers{name: state}`) -> live state + inventory samples | CPU / RAM charts and cards, online badge (`last_seen_at`), service / container state, battery, restart badge |
| Heartbeat over HTTPS (fallback or large state) | `POST /api/device/heartbeat` | `metrics`, `state` (only when changed) | same as above; also completes `wake` commands | same |
| Security inventory (`Send-SecurityInventory`), hourly | `POST /api/device/security` (gzip, header `X-MDM-Encoding: gzip` from agents 1.53.0+, `Content-Encoding: gzip` before) | `collection_id`, `sources[]` (deltas: source, state, upsert, remove, or whole), `logs[]` (columnar: source, fields, rows), `cursors{source: position}` | `SecurityInbox` (16 MB), 409 `{resync: [sources]}` when a delta does not follow; 202 `{ack{source: state}, cursors}`; processed by a job (`SecurityScanner`) | Security tab of the device, Security scan pages, findings, alerts |
| Security policy (`Get-SecurityPolicy`) | `GET /api/device/security/policy` | - | `SecurityScanner::policy()` (what the parsers read; agents 1.49.0+ also `watch`: the software of the open findings, `[source, name]` or `[source, name, path]` for `portable`, plus `['os','os']`, at most 50, most severe first, and `watch_version`) | - |
| Watch probe (`Start-WatchProbe`, agents 1.49.0+) | `POST /api/device/security` with one entry `{source: software\|os, partial: true, upsert, remove}` (at most 50 items, no `state`, no `base`) | the items of `watch` read again by the same reader as the hourly collection | applied to the inventory without touching the states, not acknowledged (no `ack` for it), the findings of the touched packages (and the siblings of their source package) are judged again; at most one per 15 s per device (429); if the next full delta does not add up the server drops the state and answers 409 `resync` | Findings close or open within minutes, not at the next hourly collection |
| Metrics backlog (`Send-Backlog`) | `POST /api/device/metrics/backfill` | `samples[]` of `{at, cpu, memory_used, memory_total}`, 600 at most | `DeviceUsage::backfill` (retention days, no future, no duplicates within 10 s) | CPU / RAM charts (no gap) |
| Pings of ping-only devices (`Send-PingResults`, `pingNow`) | `POST /api/device/pings` | `results[]` of `{id, up, rtt, at}`, `backlog[]` (2000 at most), `probes[]` of `{id, status, body, error, version?}` (agents 1.37.0+, the answers to the `probe` of a target) | only ids the server gave in `ping_targets` (a target may carry `probe`: `{port, steps[{method, path, form, secret}]}`, agents 1.37.0+, or `{port: 161, snmp: {secret, columns[], version?}}` whose answer is lines `oid value` / `oid x:hex` and `version` (0 = SNMP v1, 1 = v2c), agents 1.39.0+, or `{port, tls: true, verify, headers: secret, steps[{method: GET, path: /api2/json/...}]}` (a Proxmox API over HTTPS, agents 1.50.0+: at most 16 GET steps, 15 s each, the `Authorization` header is in the sealed `headers`, `verify` false accepts a self-signed certificate) whose answer has `bodies[]` of `{path, status, body}` (1 MB at most together) read by `ProxmoxService::ingest` as if the server had asked, see [Devices](devices.md#switch-without-snmp-ports-agents-1370)); `PingUsage` values, ports of a switch as values (`SwitchService`) | Ping-only device pages (the card of the ports of a switch) and the network map |
| Errors (`Send-AgentErrors`) | `POST /api/device/errors` | `errors[]` of `{message, count, first, last}` | `Device::recordAgentErrors` (50, 500 chars, a few days) | "Agent errors" alert / the Agent tab; each error also as a `Log::warning` line of the server log (`Agent error on device N (name, agent X): ...`), like a failed command (`Command C (id) failed on device N ...`) |
| Port scan result (`Sync-PortScan`) | `POST /api/device/port-scan` | `ip`, `ports[]` (`port service banner server title tls ...`), `findings[]` | only when the device and the portal allow it and the address is in its networks (`PortScanResult::record`) | Network map / host page, security findings |
| Scripts (`Request-ScriptRuns`, `Update-ScriptRun`) | `GET /api/device/scripts`, `POST /api/device/scripts/runs/{id}` | result: `status` (`compliant remediated failed error rejected`), `attempt` (agents 1.44.0+; of the manifest, 0 without), `fingerprint`, `detection_exit remediation_exit post_detection_exit`, `output` (16 kB), `error` | run must be `sent` and the attempt the run's (a result of an earlier attempt is 409); the fingerprint must be the run's; exit codes clamped | Scripts pages, device history |
| Key registration (`Register-MDMDevice`, `Register-DeviceKey`) | `POST /api/device/register`, `POST /api/device/key` | `enrolment_code`, `public_key{n,e}` | 10 per minute, key 2048-4096 bits, one key per device | Device "Signed" badge |
| Realtime config, trigger | `GET /api/device/realtime`, `POST /api/device/commands/take`, `POST /api/broadcasting/auth` | - | `commandResponse` hands queued commands over once | - |

## Commands and their results

`Send-CommandStatus` -> `POST /api/device/commands/{id}` with `status` (`running`, `succeeded`, `failed`), optional `progress`
(0-100, kept 0-99 while running), `message` (1000 chars), `current` (the row being installed, 300 chars, only with `running`) and `done`
(rows finished, 300 of 300 chars). The server only moves a command that is `sent` or `running` (otherwise 409 `not_running`, which
the agent treats as "given up, expected"). States of the web: `queued` (waiting for the device), `sent` (taken), `running`
(`progress` bar), `succeeded`, `failed` (the `message` is the reason), `expired` (no news within `DeviceCommand::TIMEOUTS`),
`cancelled`, `delivered` (agents before 1.7.0). Shown by `partials/device/command-progress.blade.php`, the command menu, the history
(audit log) and the update rows (`Device::updateRowState`).

| Command | Params (server checks, agent checks again) | Reported by the agent | Result in the web |
|---|---|---|---|
| `turnOff` | none | `running` "Shutting down", then `succeeded`, or `failed` with the reason | command bar, history |
| `restart` | none | `running`; the agent that starts next reports `succeeded` "Restarted" (`pending-command.json`) | command bar until the device is back |
| `doUpdates` | none | `running` with progress, `message`, `current` (`group:apt`, `winget::Id:` ...), `done`; `succeeded` "Done" or `failed` with the failures joined by `; ` (", restart required" appended) | progress and row states on the Updates tab; update list refreshed right after |
| `installUpdate` | `kind` (`windows apt winget flatpak snap module pwsh chrome pip pipx npm pipglobal node python`; the last four agents 1.43.0+, `node` / `python` Windows only) + `id` matching `DeviceCommand::UPDATE_KINDS`, optional `user`, `edition`, `version`, `source`, `scope` | as `doUpdates` for one row | the row's button and state |
| `updateAgent` | none (source is the install-time `-ServerUrl`) | `running` 10 / 80, the agent that starts next reports `succeeded` "Updated to X" or `failed` after a rollback | command bar, agent version badge |
| `runScripts` | none (untracked: only a trigger) | nothing; runs report through `/device/scripts/runs/{id}` | Scripts pages |
| `sync` | none | `running` 5 / 60 / 90, `succeeded` "Synced" | command bar, data refreshed |
| `checkUpdates` | none (agents 1.51.0+, `Device::CHECK_UPDATES_VERSION`; older agents get a `sync` from the Refresh button) | like `sync` but only the inventory job (the update lists) runs, no disk health or security collection; `running` 5 / 60 / 90, `succeeded` "Updates checked" | **Refresh** on the Updates tab, update list refreshed |
| `wake` | `macs` (8), `broadcasts` (4), `device`, `title` | `running` "Magic packet sent ... waiting"; the server completes it when the woken device reports | command bar |
| `pingNow` | `device` | `succeeded` / `failed` with the answer time; the ping result goes to `/device/pings`, with `probes[]` when the target has a `probe` (agents 1.40.0+: read at once, the message says how it went; `failed` when the reading failed) | ping-only device page |
| `scanNetwork` | `cidr` of an interface of the agent, /22 or smaller | `running` progress with "N answered", `running` 95, `succeeded` after the report with the ARP table | Network map |
| `scanPorts` | `ip` (+ `ports` or `all`) in a network of the agent | `running` progress with "N open", `succeeded` after `/device/port-scan` | Host ports on the network map, findings |
| `signConfig` | `hash` (64 hex, the `config_hash` the device reported), server-added `issued_at`, `nonce`, `signature` (RSA over `MDM1-CONFIG` and `device\nhash\nissued_at\nnonce`, signed with the server key the agent pins) | `running` no; `succeeded` "Configuration signed" or `failed` "does not match" (the agent checks the hash, the signature and that it is at most a day old), then the next report shows `config_state` signed | the *Agent settings need approval* alert (agents 1.47.0+) |
| `pullContainerImage` | `image` (`[a-z0-9][a-z0-9._/:-]{0,254}`, an image of a container of the device, with `ImageUpdate` true; server and agent check it) | `running` 0, `succeeded` "Pulled ..." or `failed` with docker's last line | the *Install* button of the Docker section (the pull, then the recreation follows it) (agents 1.47.0+, `docker_actions` on and the config approved) |
| `recreateContainer` | `container` (docker's name, `^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,254}$`, a container of the device running `image`), `image` (the image it was pulled to, as `pullContainerImage`) | `running` 0, `succeeded` "Recreated X, running Y" only when the new container runs the new image, else `failed` (the reason; the old container is back under its name) | sent by the server when the pull succeeded (the *Install* button; only this one when the image is pulled already) (agents 1.48.0+, `docker_actions` on). One container per command, as Watchtower does it: [docker-updates.md](docker-updates.md) |

## Known quirks (not defects, do not "fix" one side)

- `Avaliable` vs `Available` (above).
- Windows `Drives` is not wrapped in `@()` in the agent: one volume is an object, none is `null` (the server copes, `AgentContractTest`).
- The live state lists every service it knows: a heartbeat with `services: {}` removes all services (an agent without systemd sends none anyway).
- Job result files of the agent (`update-progress.json`, `update-result.json`) are written without the temporary-file step; the main loop
  reads them in a `try`.
