# API (`/api/v1`)

For people and tools that read what the portal knows (Home Assistant, scripts, an AI assistant). It is **GET only**, except one write (acknowledging findings, below), and has **no secrets**.
The signed endpoints of the agents (`/api/device/...`) are another thing, see [agent-api.md](agent-api.md).

- **Token:** a token of a user (*Profile > API*), sent as `Authorization: Bearer <token>`. The token of a device is refused. Without a valid token the
  answer is `401` JSON (also without an `Accept` header). 120 requests a minute.
- **Lists** answer `{"data": [...], "meta": {"page", "per_page", "total"}}`; `page`, `per_page` (50, 200 at most). One thing answers `{"data": {...}}`.
  Times are ISO 8601.
- **Never returned:** the token, public key and key fingerprints of a device, passwords and SNMP communities (settings of a switch, steps of a probe),
  the parameters of commands, the text and output of scripts, the enrolment codes, the users and their tokens. Every resource names the fields it
  returns; the free-form JSON (`report`, the data of inventory rows, events and findings) also loses every key that looks like a secret or a
  certificate (`App\Services\ApiRedactionService`), at any depth (a true / false such as `SshPasswordAuthentication` is a setting and stays).

| Endpoint | Returns | Filters |
|---|---|---|
| `GET /api/v1` | the list of endpoints | |
| `GET /api/v1/devices` | devices: name, OS, platform, tags, agent version, online, last seen, public IP | `kind` (`agent`, `ping`), `tag`, `search`, `online` (1/0) |
| `GET /api/v1/devices/{id}` | the same plus `lan` (address, prefix, MAC), `switch`, `live_state` and `report` (what the agent reports: hardware, drives, networks) | |
| `GET /api/v1/devices/{id}/values` | the current measured values (`cpu`, `memory.used`, `disk.used_pct`, `ping.rtt` ...) | |
| `GET /api/v1/devices/{id}/values/history` | samples of one value, oldest first | `key` (required), `name`, `since`, `limit` (1000) |
| `GET /api/v1/devices/{id}/inventory` | services, containers, software, users, ports, updates, posture ... | `kind` |
| `GET /api/v1/devices/{id}/events`, `GET /api/v1/events` | what happened (sign-ins, offline ...) | `type`, `since` |
| `GET /api/v1/devices/{id}/findings`, `GET /api/v1/findings` | security findings (`stale_at`: the device has not reported for `security_stale_days`) | `status`: `open` (the default, as on the Security page: not resolved, acknowledged or stale), `acknowledged`, `resolved`, `unresolved`, `stale`, `all`; `severity` |
| `GET /api/v1/devices/{id}/alerts`, `GET /api/v1/alerts` | alerts | `status` (`open`, `resolved`) |
| `GET /api/v1/devices/{id}/commands` | commands sent to the device and how they went (no parameters) | `status` |
| `GET /api/v1/devices/{id}/script-runs` | runs of scripts: status and times (no script, no output) | |
| `GET /api/v1/sites`, `GET /api/v1/neighbours` | the public addresses of the sites, the hosts seen in the networks | `site`, `network` (neighbours) |

**Acknowledging findings** (the only write, 30 requests a minute): `POST /api/v1/findings/acknowledge` does what the *Acknowledge* button of the Security
page does, as the user of the token (the same entry in the history of the device). The body is JSON: `ids` (concrete findings, up to 500) and/or
`device_id` (one host), narrowed by `rule_id` and `severity`; **one of `ids` and `device_id` is required**, a rule or a severity alone is refused
(422), as is a filter that matches more than 500 findings. Only open findings are touched (not resolved, acknowledged or stale). `dry_run: true`
only counts them. Answer: `{"data": {"acknowledged": 12, "dry_run": false}}`.

```bash
curl -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -d '{"device_id": 28, "rule_id": 37}' https://mdm.example.com/api/v1/findings/acknowledge
```

```bash
curl -H "Authorization: Bearer $TOKEN" https://mdm.example.com/api/v1/devices?online=0
```

Code: `routes/api.php` (`api.v1.*`), `app/Http/Controllers/Api/V1/ReadController.php`, `FindingController.php` (the acknowledge). A new field that may hold a secret is not added to a resource
without checking it; test: `tests/Feature/ReadApiTest.php`.
