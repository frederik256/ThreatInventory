# Connect Mistral or Claude through NetBird Cloud Free

Use this only when a cloud connector is needed. Local Streamable HTTP needs
neither NetBird nor a public URL. The cloud option creates a **public HTTPS
endpoint at NetBird's edge**, not an Internet-facing port on Windows. NetBird
terminates TLS and can see the bearer and MCP traffic. The AI provider receives
actionable findings, not full inventory, filesystem paths or machine identity.
Anyone with the bearer can also request scans and snooze findings. Use a private
connector; do not publish it to an organization or connector directory.

NetBird documents [Reverse Proxy](https://docs.netbird.io/manage/reverse-proxy)
as beta and lists a [Cloud Free plan](https://netbird.io/pricing). Check that
Reverse Proxy and a built-in HTTPS domain are available at no cost in your
tenant before proceeding. This runbook has not been exercised on a live
NetBird Cloud Free tenant or either AI provider's web UI. Mistral Pro connector
entitlement and any data residency guarantees for the selected NetBird cluster
and AI workspace are unverified. Do not assume that outbound tunneling alone
provides EU-only handling.

## 1. Enroll an isolated Windows peer

1. Install and sign in using [NetBird's Windows instructions](https://docs.netbird.io/get-started/install/windows).
   Verify the peer is online in the dashboard. On the host, run `netbird status`
   and use `Get-NetIPAddress -AddressFamily IPv4` to confirm the assigned
   NetBird address and interface. It must be in `100.64.0.0/10`.
2. Put the Windows peer in a dedicated group (e.g. `ThreatInventory-MCP`).
   Review [NetBird access policies](https://docs.netbird.io/manage/access-control/manage-network-access).
   Remove this peer from any broad policy that would let other peers connect
   to it; in a dedicated account, disable the default All-to-All policy.
3. Allow only TCP 8765 to this peer from the Reverse Proxy's backend peer or
   proxy peer group. If NetBird configures access automatically for the Peer
   target, verify that the resulting access is limited to that mapping, not
   shared with ordinary peers. If a manual policy is needed, use the proxy-only
   group as source and `ThreatInventory-MCP` as destination; do not use `All`.
   If your tenant does not let you establish and verify this isolation, leave
   the public service disabled. NetBird's
   [backend configuration guide](https://docs.netbird.io/manage/reverse-proxy/service-configuration)
   explains why the socket source depends on the proxy topology.

Do not open the port on a public or LAN interface or set up router port
forwarding. If Windows Firewall blocks the overlay backend, only consider a
rule scoped to the NetBird interface, the exact local overlay IP, the worker
executable and TCP port, and the verified proxy overlay source address(es).
If your policy forbids even overlay-scoped inbound rules, stop instead of
widening access. The tunnel does not mean the Windows peer receives no
connections: it receives the proxy's connection over the overlay.

## 2. Configure the worker and the reverse proxy

First install the [Windows service](../README.md#install-as-a-windows-service).
In an elevated PowerShell session, configure the CLI and provision a unique
high-entropy bearer (for example, 32 random bytes encoded as 64 hex characters).
Generate and store it using a trusted password manager. Enter it at the hidden
prompt rather than passing it as an argument.

```powershell
$env:ThreatInventory__ServiceAccount = 'NT SERVICE\ThreatInventory'
$cli = Join-Path $env:ProgramFiles 'ThreatInventory\Cli\threatinv.exe'
& $cli secret set --mcp-bearer-token
```

Merge this fragment into `%ProgramFiles%\ThreatInventory\Worker\appsettings.json`.
Replace the example IP with the address assigned to the Windows peer. Do not
overwrite `DataDirectory`, `ServiceAccount` or the rest of the configuration.

```json
{
  "ThreatInventory": {
    "Mcp": {
      "EnableNetBirdOverlay": true,
      "ListenAddress": "100.64.10.20",
      "Port": 8765
    }
  }
}
```

Run `Restart-Service ThreatInventory` and `& $cli config`. The explicit overlay
mode replaces the loopback listener; the address must be assigned to a local
interface for MCP to start. Non-overlay socket peers are rejected even
if they supply forwarded IP headers. A CGNAT address is not proof of proxy
identity, which is why the NetBird policy and the bearer are both required.

In **Networking → Reverse Proxy → Services**, add an HTTP service on the
built-in HTTPS domain. Add a **Peer** target selecting the Windows peer
(its overlay address), upstream protocol **HTTP**, port **8765**, path
**`/mcp`**. Preserve the path at the backend; do not rewrite it to `/`.
Do not target `127.0.0.1` or add other backend routes.
Do not use NetBird-only/private access or an interactive NetBird login for
these web connectors; they need to reach the public edge and send the
worker's own bearer on every request. Verify the proxy passes the
`Authorization` header through without recording it and that any optional
edge restrictions still permit provider requests. Never put the token in
the URL, proxy logs or any application settings JSON.

## 3. Verify before connecting the AI provider

- On Windows, run `Get-NetTCPConnection -State Listen -LocalPort 8765` and
  confirm there is only the selected overlay address, no wildcard or LAN IP.
- From a non-proxy NetBird peer, verify a direct connection to the overlay
  address and port fails. From a public network, the host itself must not be
  reachable on that port. The NetBird HTTPS hostname should be reachable.
- Send an unauthenticated request to the HTTPS `/mcp` URL (for example
  `curl.exe -i https://<your-netbird-domain>/mcp`). Expect **401** and
  `WWW-Authenticate: Bearer`. A wrong token must also yield **401**.
- Using a trusted Streamable HTTP MCP client that stores the bearer separately,
  initialize, list tools, then call `list_updates`. Expect actionable updates
  only (an empty list is valid), no full inventory, paths, or machine identity.
  Do not enable request-header logging to debug authentication.

## 4. Add the web connector

- **Mistral Le Chat / Vibe Work Pro:** In **Connectors → Add Connector →
  Custom MCP Connector**, enter a name and the full `https://…/mcp` URL.
  Click **Connect**, then enter the bearer when prompted. Mistral's
  [MCP Connectors documentation](https://docs.mistral.ai/vibe/work/web/connectors/mcp-connectors)
  describes bearer authentication and per-function permissions. Set
  `trigger_scan` and `snooze_finding` to require approval, or disable them
  if not needed. If Pro does not offer the custom connector or bearer option,
  use Claude, a compatible local client, or keep MCP disabled.
- **Claude:** Follow [Add a connector that isn't in the directory](https://claude.com/docs/connectors/custom/add-unlisted).
  Use the full HTTPS `/mcp` URL. Select the static API key/bearer option with
  `Authorization` as the header; if entering a raw custom header, use
  `Authorization: Bearer <token>`. Ensure the final value has exactly one
  `Bearer ` prefix. Keep the connector private and require confirmation for
  scans and snoozes where the UI offers it.

Test discovery of the tools and ask the connector to list actionable updates.
Do not use a chat prompt to submit the bearer. If the UI cannot send the
header on every request, do not remove the worker's authentication.

## Rotation, rollback and troubleshooting

- **Rotate:** Generate a new bearer, run `& $cli secret set --mcp-bearer-token`,
  then `Restart-Service ThreatInventory`. Update each connector's private
  credential and verify that the old bearer returns 401 and the new one works.
  Rotation leaves the SMTP secret unchanged. If the token may have leaked,
  disable the proxy service before rotating it.
- **401:** Missing, stale, or stripped bearer. Check the worker restarted and
  that the connector and proxy preserve the header without logging it.
- **403:** Check that the proxy's actual socket source is in the overlay and
  the request has no browser `Origin` header. Do not relax these restrictions;
  use a server-side connector that meets them.
- **404/502:** Check the path, Peer target, service status, NetBird connection,
  overlay policy/firewall and listener address. A missing or invalid token
  disables the listener. If the overlay IP is not assigned at startup, the
  worker logs an error and continues monitoring without MCP. Connect NetBird
  and restart the worker. See
  [NetBird Reverse Proxy Troubleshooting](https://docs.netbird.io/manage/reverse-proxy/troubleshooting).
- **413/429:** Request body too large or rate limit reached. Reduce the payload
  or wait before retrying. Leave resource caps in place.
- **Return to local-only:** Disable/delete the public proxy service and remove
  its overlay access policy/rule. Set `EnableNetBirdOverlay` to `false` and
  `ListenAddress` to `127.0.0.1`, then restart and verify the loopback binding.
