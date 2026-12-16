# Licit: how it is built

Licit is a gateway you host yourself. Each agent connects once and gets only the commands it may run, with keys it never sees and a record of every command. This page describes the parts and the rules between them. For what v0 does and its limits, read [`V0.md`](V0.md). To run it, read [`QUICKSTART.md`](QUICKSTART.md).

## The three safety properties

1. **The front can't read a key.** Only broker-side code holds a `Safe`. The front process has no path to the safe's files or its key file.
2. **The broker accepts only front-signed requests and has no public route.** Every frame is signed with the front's Ed25519 key, lives 30 seconds, names its audience, binds its arguments by digest and is claimed once.
3. **A tool you aren't granted doesn't exist for you.** The front's gateway (`core.mcp.Gateway`, unchanged) answers an ungranted tool exactly as it answers a tool that doesn't exist.

## Parts

| File | Side | Job |
|---|---|---|
| `ports.py` | both | `Safe`, `SafeWriter`, `BrokerLink`, `Engine`, `CallerVerifier`, `AdmittedFrame`, `BrokerReply`, `Caller`, `Connection`. |
| `signing.py` | both | Ed25519 through the pinned `cryptography` package. The only third-party code Licit runs. |
| `wire.py` | both | The exact bytes that are signed and checked: frames (front to engine) and device requests (agent to front). |
| `glue.py` | front | `AdmissionRecorder`, `broker_callable`, `RoutingBrokerLink`: connects `core.mcp.Gateway` to a `BrokerLink`. |
| `link.py`, `engine_server.py`, `ledger.py` | front / engine | Signed HTTP link, the engine's HTTP server, the claim-once ledger and refusal receipts. |
| `safe_file.py`, `paste_page.py`, `connections.py`, `broker.py` | broker | The sealed-file safe, the one-time key page, the connection registry and the engine that runs reviewed connectors. |
| `store.py`, `devices.py`, `front.py`, `admin.py` | front | People, callers, grants and receipts in SQLite; device pairing; the HTTP front; the host admin command. |
| `door.py`, `cli.py`, `bridge.py`, `howto.py` | front / agent | The one `licit` MCP tool with its how-to, the `licit` command, and the stdio bridge for agent apps. |
| `relay/` | relay | Connects other MCP servers automatically. Its own process, safe and audience. |
| `checks.py`, `compose/` | host | Checks 1 to 3  and the Docker Compose recipe. |

## Processes and what each may hold

```
agent ──device-signed HTTP──▶ FRONT ──signed frame (aud=broker)──▶ BROKER ──▶ provider API
                               │  └──signed frame (aud=relay)───▶ RELAY ───▶ vendor MCP server
                               ▼
                         front.sqlite                      safe + key file     relay safe + key file
```

| Process | Holds | Never holds |
|---|---|---|
| Front | Its Ed25519 private key, `front.sqlite` (people, callers, grants, stops, receipts), device public keys | Any provider key, the safe, the safe's key file |
| Broker | The front's **public** key, its safe, its ledger | The front's private key, any person's device key |
| Relay | The front's public key, its own safe (vendor tokens and client registrations), its ledger | The broker's safe |

The front and the engines share no database. An engine learns about an admission only from a signed frame.

## Wire rules (normative; code in `wire.py`)

**Frame, front to engine.** `POST /frame`. The body is flat JSON with four strings: `kid`, `payload`, `sig` and `args`.
- `payload` is base64url of canonical JSON with `v`, `typ` (`op`, `describe` or `control`), `aud` (`broker` or `relay`), `kid`, `iat`, `exp`, `ref`. An `op` adds `principal`, `operation`, `grant`, `grant_version`, `args_sha256`. A `control` adds `action`, `person`, `args_sha256`.
- `sig` is Ed25519 over `b"licit-frame-v1\n" + payload bytes`. `args` is base64url of the canonical JSON of the arguments, and `args_sha256` is the SHA-256 of exactly those bytes.
- The engine checks in this order: size, the flat outer shape, the key named by `kid`, the signature, and only then the payload's fields, the clock and the arguments. Nothing nested is parsed from a sender who hasn't proved the signature.
- The engine refuses: no signature, unknown key, bad signature, wrong audience, `exp - iat` over 30 s, past `exp`, arguments that don't match `args_sha256`, and a `ref` it has already claimed.
- Every refusal answers `403 {"ok":false,"error":"denied"}` with no detail, and writes one masked receipt (reason from `wire.REFUSALS`, key id, time; never arguments). The front treats a 403 as a broken link, not as "no".
- A `describe` frame returns the engine's connections (`name`, `connector`, `owner`, slot set or empty, operation schemas) and its refusal counts. It never returns a key.
- A `control` frame carries one of `wire.CONTROL_ACTIONS` to the relay (`begin_connect`, `finish_connect`, `relist`, `approve_change`, `disconnect`, `client_metadata`). The relay has no public route, so this is the only way the front reaches the connect flow.

**Request, device to front.** Headers `licit-device`, `licit-timestamp`, `licit-nonce`, `licit-signature` over `b"licit-device-v1\n" + origin \n METHOD \n path \n timestamp \n nonce \n sha256hex(body)`. The origin is the front's own `scheme://host[:port]`, so a request made for one Licit can't be replayed to another. The front refuses an unknown or unapproved device, a timestamp more than 60 s off, a repeated header, and a nonce it has seen from that device. Nonces are kept durably until the request can no longer verify.

**Key ids** are the first 32 hex characters of SHA-256 of the public key.

## v0 additions

| File | Job |
|---|---|
| `serve.py`, `intake.py`, `serve_relay.py` | Start the front, the broker (with its key intake) and the relay as processes. |
| `connect_routes.py` | The front's side of connecting another MCP server. |
| `console/` | The dashboard: sign-in, team, invites, tools, agents, activity. |
| `aws/` | The CloudFormation template and the server's self-install. |
| `setup/` | A local setup page for people who prefer a terminal. |
| `dev.py` | Runs everything on one computer for trying Licit. |
