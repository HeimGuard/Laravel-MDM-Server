# Connectors (design, TODO)

**Status: design, not built.** Today TP-Link and SNMP live in `SwitchService` (read only through the agent of the network) and Proxmox in `ProxmoxService`
(read only by the server). Each was written from scratch. The rule from now on: **one contract, on the server and on the agent, and every
integration works from the server (`direct`) and through the agent of the network (`relay`)** (the mesh: the server often cannot reach the LAN).
First move TP-Link, SNMP and Proxmox into it, then add the next ones (a router, a UPS, a NAS, ...) as one class on each side.

## Requirements

1. **TP-Link, SNMP and Proxmox work both ways**: from the server and from an agent. Done in this MR (see "Parity today" below): the server reads all three itself, an agent relays all three.
2. **A connector is one class on the server and one function on the agent**, not a copy of the others. No new endpoint, no new command for a new connector.
3. **The agent is a relay, not a vault.** It must not be able to keep or steal the access of the devices it reads (see *Security*).
4. The result is stored only in the shapes of the [data model](data-model.md): values, inventory, events (a connector never adds a table or a column).
5. **Every integration is shown the same, whatever the source.** A host read by the agent, over SNMP, TP-Link or the Proxmox API has the same pages: the CPU and memory charts of the
   overview (values `cpu`, `memory.used`, `memory.total`), the **Drives** tab (volumes, and the disk health of the physical disks), the **Updates** tab (the available updates), the
   ports card, the alerts and the events. A connector does not get a card of its own for what a host already shows: it maps what it reads onto the standard values, inventory and accessors
   (`$device->drives`, `diskHealth`, `updates`), and only what has no standard place (VMs and containers of Proxmox, system tasks) has a section of its own. Where an action is not possible for a source (an update button of a
   device without an agent), the row is shown without the button, never hidden. A test per connector checks that the pages of a device read through it show what the agent shows.

## Server side

```php
interface Connector
{
    public static function key(): string;                    // 'proxmox', 'snmp', 'tplink'
    public static function appliesTo(Device $device): bool;  // offered in the menu (TP-Link: a TP-Link MAC address)
    public static function fields(): array;                  // the settings: name, type, secret?, rules (one generic settings modal)
    public function request(Device $device): ConnectorRequest;       // what to ask (a list of steps, see below)
    public function store(Device $device, ConnectorAnswer $answer): void;  // values / inventory / events only
    public function actions(): array;                        // 'refreshUpdates' => [label, permission, callable]
}
```

- **Registry** (`ConnectorRegistry`): one scheduler entry (`mdm:connectors`), one job per device, one panel (`Livewire\ConnectorPanel`) that renders the
  sections a connector returns, one settings modal (`ConnectorSettings`) built from `fields()`, one place for the state of the last read
  (`at`, `ok`, `error`, `notes`), one audit line, one menu item per connector that `appliesTo` the device.
- **Transport** is a setting of the device (`connector.transport` = `direct` | `relay`, default `direct` when the server reaches the host, else `relay`):
  - `direct`: `DirectTransport` runs the steps itself (`Http` for HTTP(S), a PHP SNMP client for SNMP: the `snmp` extension is not in the image, so a small
    BER codec like the agent's `Invoke-SnmpWalk`).
  - `relay`: `RelayTransport` puts the same steps in the `probe` of the ping target of the agent (`Device::pingTargetsFor`) and reads the answer from `/api/device/pings`
    (`probes[]`), as `SwitchService::record` does today.
  The connector does not know which one ran: it gets a `ConnectorAnswer` (`status`, `body` per step, `error`, `version`).
- **Steps** are data, not code, so both transports run them the same way: `{kind: 'http'|'snmp'|'tcp', ...}`; `http`: `method`, `path`, `form`, `headers`, `tls` (`verify` / `pin`), `secret`;
  `snmp`: `columns`, `version`, `secret`. A new kind of step is added on both sides together.
- The **tests** of a connector come from the contract: a test runs every registered connector against a fake transport (a canned answer per step), checks that nothing
  but values, inventory and events is written, that the secret is not in the audit, the log, the API or the target list, and that the same answer gives the same result for `direct` and `relay`.
- `ProxmoxService` already has this shape (`enabled`, `set`, `poll`, `overview`, `state`, `request`), so the move of it is mechanical; `SwitchService` is split into the `snmp` and `tplink`
  connectors and the part that is not a connector (ports, pairing by MAC: it stays a service the two use).

## Agent side

The agent today has `Invoke-LanProbe` (HTTP steps, and `snmp` by the shape of the probe). It becomes a **dispatcher over a registry of step handlers**:

```powershell
$script:ConnectorSteps = @{
    http = 'Invoke-HttpStep'    # GET / POST, plain or TLS, headers, 5 s, 256 KB
    snmp = 'Invoke-SnmpStep'    # the walk of Invoke-SnmpWalk
    tcp  = 'Invoke-TcpStep'     # the opaque relay of bytes (below)
}
function Invoke-LanProbe { param ($Target) ... }   # for each step: look up the kind, check its limits, call the handler, return @{ id; status; body; error; version }
```

- **A handler is one function** with the same signature (`-Address -Step -Deadline`) that returns `@{ status; body; error; version }`. It declares its own limits in one hashtable next to it
  (ports it may use, methods, size, time, number of steps), which the dispatcher enforces before it calls it. **A new connector on the agent = one handler + one line in the registry**
  (and, when the connector needs only HTTP or SNMP, nothing: it is a server class).
- The handler names go into `Start-AgentJob -Functions` (`AgentJobFunctionsTest` reads `app.ps1` and fails when one is missing); the answer format and the limits are in `agent-api.md`.
- An agent that does not know a `kind` answers `error: unknown step` (never guesses); the server offers a kind only to agents of the version that has it (`*_VERSION` constant per kind, as `SwitchService::SNMP_VERSION`).
- Strong types as everywhere in `app.ps1`; every change of it raises `$AgentVersion` (minor for a new kind of step).
- Old probes (`steps`, `snmp` without `kind`) keep working: the dispatcher reads them as `http` / `snmp` steps.

## Parity today: server and agent (implemented)

Every one of the three can be read **by the server itself** or **by an agent in the network of the device** (the agent is only the relay of requests the server planned):

| | From the server (`direct`) | By an agent (`relay`) | Who reads |
|---|---|---|---|
| **TP-Link** (web page) | `SwitchService::readDirect`: login and the page over HTTP (`Http`), job `ReadSwitch` every minute | probe `steps` (agents 1.37.0+) | the agent when one can (assigned, with the key and a new enough version), else the server |
| **SNMP** v1/v2c | `SnmpClient` (BER in PHP, GetBulk / GetNext, the same walk and answer as `Invoke-SnmpWalk`), job `ReadSwitch` | probe `snmp` (agents 1.39.0+) | the same rule |
| **Proxmox** (API over HTTPS) | `ProxmoxService::poll`, job `PollProxmox` every minute | probe `tls` + `steps` (agents 1.50.0+): `ProxmoxService::probe` / `ingest` | the same rule (`agentReads`) |

- The answer of both goes through the **same parsing and storing** (`SwitchService::apply`, `ProxmoxService::poll` with the agent's answers as `$feed`): the two sides cannot show different things.
- The choice: a device an agent can read (assigned to it, with its key and a version that makes the request) is read **only by that agent**, also when it fails (its error is the error of the device, the server does not read in its place); the server reads only a device no agent can (none in its network, or one that is too old). A device the server cannot reach and no agent is near is simply not read (Proxmox: an error of the device).
- Writes (Proxmox: *Refresh the package list*) are made by the server only for now.
- The agent gets the secret (sealed to it) in both cases: see the security audit below and [tunnel.md](tunnel.md), the design that takes it away for Proxmox.

## Security (audit before the first new connector)

The mesh agents run on machines the portal does not control. A relay needs the request, so by default it can read what it relays. What the audit has to settle:

1. **Inventory of the secrets** that reach an agent today: the TP-Link password and the SNMP community (sealed with the public key of that agent: the agent decrypts them to use them,
   so whoever owns the machine can read them). Where they are on the machine (memory, `config.json`, logs, the job files of `Start-AgentJob`, crash output).
2. **Proxmox over the agent without giving it the token: an opaque TCP relay (`tcp` step).** The server speaks TLS and HTTP itself; the agent only moves bytes to `address:8006` of the
   target it was given. The token never leaves the server and the agent sees only TLS records. This needs a **stream**, not the one-request-per-minute probe (a TLS handshake is several round trips):
   use the WebSocket the agent already has (Reverb, signed like the heartbeat) or a short long-poll session `POST /api/device/tunnel/{id}`; one tunnel per device and read, a few seconds, size and time limits.
   The certificate of the host is **pinned on the server** (trust on first use: shown and confirmed in the settings) instead of "do not check".
3. **What cannot be tunnelled** (TP-Link: HTTP without TLS; SNMP v1/v2c: the community is in every UDP packet): the relay sees the secret whatever we do. Then: a **read-only account made
   for the purpose** (the settings say so), a different secret per device, and the relay limited to the one target, port and request shapes it is given (as `Invoke-LanProbe` does now).
   SNMPv3 (authentication and encryption) removes it for SNMP; it is out of scope today (see `devices.md`).
4. **A sealed secret is bound to one probe** (device id, nonce, expiry), so an agent cannot keep it and reuse it later, and one agent cannot use what was sealed for another.
5. **A stolen agent key** must not ask for the probe of a device it does not relay (`pingTargetsFor` is the only source of targets), and a compromised agent must not make the server
   request another host: the targets (SSRF) are the addresses the user set, never taken from an answer, redirects are not followed.
6. **What comes back**: `probes[].body` is up to 256 KB of whatever the device said; the server parses it as data only (no HTML into pages), and a body is not logged.
7. Write the result down as a threat model in `docs/`, one test per limit, and fix what it finds **before** another connector is added.

## Order of work

1. Threat model and the audit (item 7 above), the contract and the test harness (fake transport) with **Proxmox** as the first connector (it exists, `direct`).
2. `relay` transport and the `Invoke-LanProbe` dispatcher with `http` and `snmp` handlers (the existing behaviour, same answers; agent minor version).
3. TP-Link and SNMP as connectors (the settings modals of `SnmpSettings` / `TplinkSettings` replaced by the generic one), their `direct` transport (HTTP: `Http`; SNMP: the PHP codec).
4. The `tcp` step and Proxmox through the agent without the token on it (needs the stream channel of item 2 of the audit).

## One reader, with failover

A device is read by exactly one agent at a time (`Device::pingAssignments`): the one that read it last (`read-relay.<id>`, set by `SwitchService::readResult`). An agent whose reads fail `READ_FAILURES` (3) times in a row is passed over for `READ_SKIP_SECONDS` (15 min) when another agent of the network can take over; the server reads it itself only when no agent can. Adding a device never moves a working reader.
