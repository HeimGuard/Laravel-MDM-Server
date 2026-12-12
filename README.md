<p align="center">
  <img src="src/laravel/public/favicon.svg" alt="HeimGuard" width="220">
</p>

<h1 align="center">HeimGuard</h1>

A simple, self-hosted portal for keeping an eye on your Windows and Linux (Debian / Ubuntu)
computers: free disk space, pending updates, services, Docker containers, disk health and more.
A lightweight PowerShell agent on each device reports to the portal and takes commands from it.

![Device detail](docs/screenshots/device.png)

## Quick start

```yaml
# docker-compose.yml
services:
  mdm:
    image: ghcr.io/heimguard/laravel-mdm-server:latest
    container_name: mdm
    ports:
      - "8000:8000"  # web and agent WebSocket (/app)
      - "514:5514/udp"  # syslog from other servers and devices (only from the IP addresses of devices)
      - "514:5514/tcp"
    volumes:
      - storage:/var/www/storage
    restart: unless-stopped

volumes:
  storage:
```

```bash
docker compose up -d
```

Open `http://<server>:8000`, create the first account (it becomes the system admin) and click
**Add device**. No `.env` and no database server are needed: SQLite, keys and logs live in the
`storage` volume. For access from outside your network, put it behind a TLS proxy
(see [Server](docs/server.md#docker)).

## Add a device

**Add device** in the portal shows a ready-made command for Windows PowerShell and for PowerShell 7
(Windows, Debian / Ubuntu). Run it as Administrator / root and the device appears in the portal.
Details: [Installing the agent](docs/installation.md).

## What it does

- **Monitoring:** CPU and RAM history, drives, networks, battery, services, Docker, S.M.A.R.T.
- **Updates:** Windows Update, winget, apt, flatpak, snap and PowerShell modules, installed from the portal.
- **Commands:** restart, turn off, Wake-on-LAN, delivered instantly over a WebSocket.
- **Alerts:** per device and rule, sent to ntfy, Discord, Telegram, e-mail and more.
- **Also:** ping-only devices, a network map, remediation scripts, a security scanner, dashboards.

## Documentation

| Topic | |
|---|---|
| [Server](docs/server.md) | Setup, Docker, MySQL / PostgreSQL, retention and backup, who may do what, real-time WebSocket, PWA |
| [Installing the agent](docs/installation.md) | Install, parameters, `config.json`, checking, uninstalling |
| [Agent](docs/agent.md) | How it works, feature matrix, signed communication |
| [Alerts and notifications](docs/alerts.md) | Smart alerts, agent errors, rules, notification channels |
| [Devices](docs/devices.md) | Tags, Wake-on-LAN, ping-only devices |
| [Networks](docs/networks.md) | Network map and discovery of unknown devices |
| [Proxmox](docs/proxmox.md) | Proxmox VE host read over its API: CPU, memory, disks, updates, tasks |
| [Tunnel](docs/tunnel.md) | Design: an agent that relays bytes and never sees a secret (Proxmox over a TCP tunnel), the limits |
| [Connectors](docs/connectors.md) | Design: one contract for TP-Link, SNMP, Proxmox ... on the server and the agent, direct and relay, security of the relay (TODO) |
| [Remediation scripts](docs/remediation-scripts.md) | Detection and remediation in PowerShell |
| [Security scanner](docs/security-scanner.md) | Inventory, logs, parsers and detection rules |
| [Dashboard](docs/dashboard.md) | Configurable dashboards and widgets |
| [Development](docs/development.md) | Map of the code, the update flow, tests and their pitfalls |
| [Releasing](docs/releasing.md) | Versions, tags, the Docker image, the changelog |
| [Changelog](src/laravel/CHANGELOG.md) | What changed in each version (also in the portal under `/changelog`) |

## Screenshots

Dark mode (the portal follows the theme of the browser). They are taken by the workflow *Screenshots* from the seeded demo data
(`php artisan db:seed`), see [`docs/screenshots/shoot.cjs`](docs/screenshots/shoot.cjs).

| Networks | Network table |
|---|---|
| ![Networks](docs/screenshots/networks.png) | ![Network table](docs/screenshots/network-discovery.png) |
| **A router with its ports (SNMP)** | **A ping-only device** |
| ![A router with its ports](docs/screenshots/device-ports.png) | ![A ping-only device](docs/screenshots/ping.png) |
| **Notifications** | **Dashboard** |
| ![Notifications](docs/screenshots/notifications.png) | ![Dashboard](docs/screenshots/dashboard.png) |
| **Adding a device** | **Drives of a device** |
| ![Adding a device](docs/screenshots/enrolment.png) | ![Drives of a device](docs/screenshots/device-drives.png) |
| **Login** | **On a phone** |
| ![Login](docs/screenshots/login.png) | <img alt="On a phone" src="docs/screenshots/mobile.png" width="240"> |

## Repository structure

| Path | Content |
|------|---------|
| `src/laravel` | Server application (Laravel) |
| `src/powershell` | Agent (Windows, Debian / Ubuntu) |
| `src/docker` | Container image and its configuration |
| `docker-compose.yml`, `docker-compose.mysql.yml`, `docker-compose.postgres.yml` | Running the image (SQLite, MySQL, PostgreSQL) |
