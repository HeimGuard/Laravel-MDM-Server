# Proxmox VE

A ping-only device can be a **Proxmox VE** host: its menu has **Proxmox** (next to **SNMP**, `Livewire\ProxmoxSettings`). Enter the API token
(`user@realm!name` and its secret; the token is tried when it is saved: a refused token is not kept, one that cannot read everything is listed and kept at the second Save; the window has the steps to create the token and the permissions it needs, with a link to the web interface of the host). There is **no card of its own**: the host is
shown like a host with an agent (the rule of [connectors.md](connectors.md)): the charts of CPU and memory in the overview, the Drives tab (the disks of the node, SMART health), the Updates tab (the packages, with **Refresh the package list**)
and the system tasks as events of the Security tab. Failed reads are errors of the device, the same alert as the errors an agent logs (`Proxmox: ...`, with Clear). Virtual machines and containers are stored (inventory `proxmox_guest`) but not shown yet. Code: `App\Services\ProxmoxService`,
`App\Jobs\PollProxmox` (one job per device, every minute from the scheduler `mdm:proxmox`).

## What is read

The server asks the REST API (`https://address:8006/api2/json`, header `Authorization: PVEAPIToken=id=secret`, no redirects, 10 s) at the **ping
address** of the device. Read only; the token needs a role with `Sys.Audit`, `VM.Audit`, `Datastore.Audit`, `Pool.Audit` **and `Sys.Modify`**: `GET /nodes/{node}/apt/update` (the packages to upgrade) is allowed only with `Sys.Modify`, so `PVEAuditor` alone gives `403` for it (make a role, e.g. `MDM`, with these privileges, given on `/` with Propagate).

| API call | Stored as |
|---|---|
| `GET /cluster/resources` (every minute; also works on one node) | values `proxmox.node.boot` (the boot time from the `uptime` of the node: written when it moves by more than 2 minutes, so a reboot only; the header of the device shows the uptime like a host with an agent), `proxmox.node.cpu` (%), `proxmox.node.mem.used` / `.total` (bytes), `proxmox.node.disk.used_pct` (name = the node), `proxmox.storage.used_pct` (name = `node/storage`), `proxmox.guest.cpu`, `proxmox.guest.mem.used` (name = the VM / CT id); inventory `proxmox_node`, `proxmox_guest` (name, type, node, status, CPUs, memory: changes only) |
| `GET /nodes/{node}/disks/list` (every 10 minutes) | inventory `proxmox_disk` (`node:/dev/sda`: model, size, type, SMART `health`, `wearout`) |
| `GET /nodes/{node}/apt/update` (every 10 minutes) | inventory `proxmox_update` (`node:package`: from, to, priority) and the value `proxmox.updates` (count, name = the node) |
| `GET /nodes/{node}/tasks?since=` (every minute; a day back at first) | events (`events`, `source_type` `proxmox`): `proxmox_task` and, when the status is not `OK`, `proxmox_task_failed`; one event per finished task (`data.upid` is its identity) |

A permission the token lacks is an error of the device (`Proxmox: The API token has no permission for /nodes/pve/disks/list.`), the rest is still read. Nodes with a name Proxmox does not allow
are ignored; at most 32 nodes, 300 guests, 100 storages, 500 packages.

## Updates

The integration is **the REST API only** (no SSH, no agent on the host).

- **The list** of the packages a node can upgrade is read (above) and shown.
- **Refresh the package list** (`apt update`, `POST /nodes/{node}/apt/update`, the token needs `Sys.Modify`) is a button of the node.
- **The upgrade itself is not a REST call.** The API has no endpoint that upgrades packages: the web interface of Proxmox does it in a console
  (`POST /nodes/{node}/termproxy` with `cmd=upgrade`, then a WebSocket to `vncwebsocket` that carries the terminal). Doing that from here needs a WebSocket client and the
  terminal protocol, which is not built and not checked against a real host yet (see the TODO). Until then the packages are upgraded in the Proxmox web interface, or by the MDM
  agent when the node has one.

## Server or agent

Like TP-Link and SNMP, the host is read **by the server or by an agent in its network** (the table in [connectors.md](connectors.md)): when an agent 1.50.0+ relays the device, the server gives it the
probe (GETs of `/api2/json/cluster/resources`, of each node `tasks` and every 10 minutes `disks/list` and `apt/update`; the token sealed to that agent) and reads what it brings with the same code as its own calls. The server reads
itself only when no such agent can (none in the network, or one older than 1.50.0); never in place of an agent that fails. The package refresh (`POST`) is made by the server.

## Where the secret is

The token secret is stored encrypted (`APP_KEY`, setting `proxmox.secret`), never shown again, not in the audit and not in the read API. When the server reads, no agent has it. **When an agent reads
(agents 1.50.0+), the token is sealed with the public key of that agent and the agent can read it** (as the TP-Link password and the SNMP community): use a token with the role above only (it is not an administrator). The way
where the agent only relays bytes and never sees the token is the tunnel of [tunnel.md](tunnel.md).

## TODO

0. **The upgrade through the API (`termproxy`).** Open the console the way the web interface does for *Upgrade* (`termproxy` with `cmd=upgrade`, the WebSocket of `vncwebsocket` with the ticket it returns), send nothing
   but the confirmation, read the output as the result. To settle first on a real host: whether an API token may open it (else the ticket of a user), the role it needs (`Sys.Console`), and the protocol of the terminal.

The tunnel that lets an agent relay Proxmox without seeing the token is designed in [tunnel.md](tunnel.md).

The common architecture of the connectors (server and agent side, `direct` and `relay` transport for TP-Link, SNMP and Proxmox) and the security audit of the
mesh relay (the agent must not be able to steal the access of the devices it reads) are designed in [connectors.md](connectors.md). Server and agent can both read all three (see the parity table there).

The server-side calls follow the same rules as the audit asks of the relay: the target is the ping address the user set, redirects are not followed, the secret is not logged.
