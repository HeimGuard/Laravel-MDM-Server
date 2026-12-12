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

The common architecture of the connectors (server and agent side, `direct` and `relay` transport for TP-Link, SNMP and Proxmox) and the security audit of the
mesh relay (the agent must not be able to steal the access of the devices it reads) are designed in [connectors.md](connectors.md). Today Proxmox is read **only
by the server** (it has to reach the host), and SNMP and TP-Link **only by the agent**.

The server-side calls follow the same rules as the audit asks of the relay: the target is the ping address the user set, redirects are not followed, the secret is not logged.
