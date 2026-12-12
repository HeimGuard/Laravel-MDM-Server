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
- **Upgrade** (the button of the node, asks first): the Proxmox API has no call that upgrades packages (its web interface opens a shell for it), and the host is a ping-only
  device without an agent, so **the server runs `apt-get update && apt-get dist-upgrade` over SSH** (`SshService`, the `ssh` of the image: `openssh-client-default`).
  - In the **Proxmox** window: *Make a key* makes an RSA key pair, keeps the private half **encrypted on the server** (setting `proxmox.ssh_key`, never shown, not in the audit) and shows the
    public line to put into `authorized_keys` of the host. The user (default `root`; another user runs the command with `sudo -n`) and the port are set there.
  - The **host key is trusted at the first connection and pinned** (`proxmox.ssh_hosts`, the fingerprint is shown; *Forget the host key* for a reinstalled host). A changed key is a refused connection.
  - Before it upgrades the server asks the host for `hostname -s` and refuses when it is not the node that was clicked (a cluster node has its own address).
  - It is a queue job (`UpgradeProxmox`, one at a time per host, an hour at most). The card shows *Upgrading ...* and the result; the end of the output is an event of the device
    (`proxmox_upgrade` / `proxmox_upgrade_failed`, `data.output`), the click is in the audit, and the list of packages is read again afterwards. A restart the upgrade needs is not done.
  - A device that has the MDM agent too can still be upgraded by it (the card links to a device with the name of the node when no SSH key is set).

## Where the secret is

The token secret and the private SSH key are stored encrypted (`APP_KEY`, settings `proxmox.secret`, `proxmox.ssh_key`), never shown again, not in the audit and not in the read API. **The server calls
Proxmox and the host itself: no agent ever gets them** (so the server has to reach the host: the same network, a VPN or a route; through an agent it needs the tunnel of [connectors.md](connectors.md), which also carries SSH).

## TODO

The common architecture of the connectors (server and agent side, `direct` and `relay` transport for TP-Link, SNMP and Proxmox) and the security audit of the
mesh relay (the agent must not be able to steal the access of the devices it reads) are designed in [connectors.md](connectors.md). Today Proxmox is read **only
by the server** (it has to reach the host), and SNMP and TP-Link **only by the agent**.

The server-side calls follow the same rules as the audit asks of the relay: the target is the ping address the user set, redirects are not followed, the secret is not logged.
