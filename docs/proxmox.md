# Proxmox VE

A ping-only device can be a **Proxmox VE** host: its menu has **Proxmox** (next to **SNMP**, `Livewire\ProxmoxSettings`). Enter the API token
(`user@realm!name` and its secret); the device page then has a card **Proxmox** (`Livewire\ProxmoxPanel`). Code: `App\Services\ProxmoxService`,
`App\Jobs\PollProxmox` (one job per device, every minute from the scheduler `mdm:proxmox`).

## What is read

The server asks the REST API (`https://address:8006/api2/json`, header `Authorization: PVEAPIToken=id=secret`, no redirects, 10 s) at the **ping
address** of the device. Read only; the token needs the role `PVEAuditor` (`Sys.Audit`, `VM.Audit`, `Datastore.Audit`).

| API call | Stored as |
|---|---|
| `GET /cluster/resources` (every minute; also works on one node) | values `proxmox.node.cpu` (%), `proxmox.node.mem.used` / `.total` (bytes), `proxmox.node.disk.used_pct` (name = the node), `proxmox.storage.used_pct` (name = `node/storage`), `proxmox.guest.cpu`, `proxmox.guest.mem.used` (name = the VM / CT id); inventory `proxmox_node`, `proxmox_guest` (name, type, node, status, CPUs, memory: changes only) |
| `GET /nodes/{node}/disks/list` (every 10 minutes) | inventory `proxmox_disk` (`node:/dev/sda`: model, size, type, SMART `health`, `wearout`) |
| `GET /nodes/{node}/apt/update` (every 10 minutes) | inventory `proxmox_update` (`node:package`: from, to, priority) and the value `proxmox.updates` (count, name = the node) |
| `GET /nodes/{node}/tasks?since=` (every minute; a day back at first) | events (`events`, `source_type` `proxmox`): `proxmox_task` and, when the status is not `OK`, `proxmox_task_failed`; one event per finished task (`data.upid` is its identity) |

A permission the token lacks is shown under the card (`403 for /nodes/pve/disks/list`), the rest is still read. Nodes with a name Proxmox does not allow
are ignored; at most 32 nodes, 300 guests, 100 storages, 500 packages.

## Updates

- **The list** of the packages a node can upgrade is read (above) and shown.
- **Refresh the package list** (`apt update`, `POST /nodes/{node}/apt/update`, the token needs `Sys.Modify`) is a button of the node.
- **Upgrading the packages is not in the Proxmox API** (its web interface opens a shell for it). The upgrade is done by the **MDM agent on the node**
  (Proxmox is Debian: `doUpdates` / `installUpdate` with apt, see [development.md](development.md#the-updates-of-a-device)): when a device of the portal has the name
  of the node, the card links to it (*Install updates (agent)*).

## Where the secret is

The token secret is stored encrypted (`APP_KEY`, setting `proxmox.secret`), never shown again, not in the audit and not in the read API. **The server calls
Proxmox itself: no agent ever gets it** (so the server has to reach the host: the same network, a VPN or a route).

## TODO

1. **A common architecture of the connectors** (TP-Link, SNMP and Proxmox are written one by one today: `SwitchService` has all of the first two). One contract
   so a new integration is a class and a settings form, not a copy of the others, and then **move TP-Link, SNMP and Proxmox into it**:
   - a connector declares its `key`, which devices it is offered for (`appliesTo(Device)`), the fields of its settings (type, secret or not, validation: one generic
     settings modal replaces `SnmpSettings`, `TplinkSettings`, `ProxmoxSettings`), where the secret is kept (`settings`, encrypted) and which transport it uses (`direct` from the
     server, or `relay` through the agent of the network, see 2.);
   - `poll(Device)` returns what it read in the three shapes of the data model only (values, inventory, events), so the pages and alerts do not know the connector; an
     `actions()` list (refresh package list, ...) with the result shown in the same card;
   - one registry, one scheduler entry, one panel (`Livewire\ConnectorPanel`) that renders the sections a connector returned, one place for the state of the last read and its errors;
   - the menu item, the translations, the audit line and the tests of a connector come from the contract (a test that runs every connector against a fake transport).
   `ProxmoxService` already has this shape (`enabled`, `set`, `poll`, `overview`, `state`, `request`) so the move is mechanical.
2. **Security audit of the mesh path (agents only relay, they must not be able to steal access).** In the mesh an agent of the network reads the devices the server cannot reach.
   Today that is `SwitchService::probe` (TP-Link, SNMP): the password / community goes to the agent encrypted with the key of that agent, so the agent **can read it** (it has to,
   it makes the request) and so can anyone who owns the machine. Audit and fix:
   - list every secret that reaches an agent (the TP-Link password, the SNMP community, anything a new connector adds) and who can read it on the machine (the account of the agent, `config.json`, the memory, the logs);
   - for Proxmox (HTTPS) make the agent a **TCP relay that cannot read**: the server does the TLS handshake and the API requests itself and the agent only pumps bytes to `address:8006` for
     the target it was given (an opaque tunnel over the signed channel), so the token never leaves the server; pin the certificate of the host on the server (trust on first use, shown and confirmed
     in the settings) instead of "do not check";
   - for what cannot be tunnelled (TP-Link: plain HTTP, SNMP community in UDP) the secret is still visible to the relay: use a **read-only account made for it**, a short-lived or per-agent
     credential where the device allows it, and say so in the settings; limit the relay to the one target, port and request shapes it is given (as `Invoke-LanProbe` does now), size and time limits, and no replay of an old probe;
   - check what the agent logs and reports back (the body of an answer may carry data; `probes[].body` of 256 KB), that a stolen agent key cannot ask the server for the probe of a device it does not relay
     (`pingTargetsFor`), that the sealed secret is bound to one probe (nonce, expiry) and cannot be reused, and that a compromised agent cannot make the server request another host (SSRF through the target list);
   - write the result down (a threat model in `docs/`, tests for each limit), and fix what it finds before another connector is added.
3. The same checks apply to the **server-side** polling: the target is the ping address of the device the user set, nothing is followed through redirects, and the secret is not logged.
