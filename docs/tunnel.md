# Tunnel: the agent relays bytes, never a secret (design, not built)

**Why.** Today a secret the server wants to use inside a network (TP-Link password, SNMP community, and with the transport of this MR also the Proxmox API token)
is sealed with the public key of the agent that relays the request, so that agent can read it ([connectors.md](connectors.md), security audit). A tunnel removes that
for every protocol that has its own encryption: **the server speaks the protocol, the agent only moves bytes** to one address and port it was given.

## What goes through it

| Protocol | Through the tunnel | Secret visible to the agent |
|---|---|---|
| Proxmox API (HTTPS, 8006) | yes: the server does TLS and HTTP itself | **no** (it sees TLS records) |
| Other HTTPS APIs (future connectors) | yes | no |
| TP-Link Easy Smart (HTTP, no TLS) | the bytes pass, but they are readable | yes, whatever we do |
| SNMP v1/v2c (UDP, community in every packet) | UDP datagrams could pass | yes, whatever we do |
| SNMPv3 (authentication + encryption) | yes (out of scope today) | no |

For the last three the mitigation stays as in the audit: a read-only account made for the purpose, a different secret per device, and the relay limited to one target.

## The channel

One tunnel = one TCP connection from the **agent** to `address:port` of **one ping-only device it relays** (`Device::pingTargetsFor`), opened on the request of the server and
carried over a stream between the server and the agent. The stream must be started by the agent (the agent is behind NAT; the server never connects to it):

1. **Preferred: the WebSocket the agent already has** (Reverb, authorised like the heartbeat). The server publishes `tunnel.open {tunnel_id, device_id, port, nonce, expires_at}` on the private channel of
   the agent; the agent answers on the same channel with frames. Frames: `data {tunnel_id, seq, b64}` both ways, `close {tunnel_id, reason}`.
2. **Fallback without WebSocket: short long-poll** `POST /api/device/tunnel/{tunnel_id}` (agent -> server: the bytes it read, server -> agent in the answer: the bytes to write), one request at a
   time, every request at most 25 s, signed like the other agent calls.

Both ends are `Illuminate\Http\Client` (server side: a custom Guzzle handler / stream wrapper that reads and writes the tunnel) and a handler in the agent registry (`tcp` step, see
connectors.md, "Agent side"), so the connector code of the server stays the same: `Http::withOptions(['handler' => TunnelHandler::for($relay, $device)])`.

## Limits (enforced by the agent, and again by the server)

- Only the **address of the device the tunnel was opened for**, from the target list the server gave this agent; the port is the one in the probe/config of that device (`1-65535`, no ports of the agent's host,
  no loopback, no other address), no name resolution on the agent.
- One tunnel per device at a time, at most 2 per agent; a tunnel lives at most 30 s and carries at most 1 MB per direction; idle for 10 s it is closed by both sides.
- `tunnel_id` is random (128 bit), bound to the agent, the device, the nonce and the expiry; a frame for another tunnel or agent is dropped. The agent never writes anything of its own into the stream.
- Nothing of the stream is logged, on either side (the log line says device, port, bytes, result).
- **The certificate is pinned on the server** (trust on first use: the fingerprint is shown in the settings of the connector and has to be confirmed; a change is an alert) instead of "do not check".

## What the server has to be able to do

1. A tunnel transport for the connector contract (`transport: tunnel`, next to `direct` and `relay`), chosen when the device has a relay and the connector says its protocol is encrypted.
2. A queue-friendly wait: the poll job (`PollProxmox`) holds the connection while the agent connects; `timeout` in seconds, a failure is a normal read error of the device.
3. Tests with a fake agent that echoes a scripted TLS server (or a plain TCP server for the unit test of the framing), and one test per limit above.

## Order

1. Threat model and audit (connectors.md) written down; the limits above as tests of the fake agent.
2. The frames and the server end (`TunnelHandler`, the Reverb events, the long-poll route) with the fake agent.
3. The `tcp` handler in the agent (agent minor version, strong types, listed in `Start-AgentJob -Functions` when it runs in a job).
4. Proxmox over the tunnel; then the secrets of `relay` for Proxmox are no longer sent to agents.

Until then Proxmox read by an agent is sealed to that agent like TP-Link and SNMP (a known limit, documented in [proxmox.md](proxmox.md)).
