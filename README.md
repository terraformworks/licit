# Licit

One connection between your AI agents and all your tools. Your keys stay in your own vault. Each agent gets only what you allowed. You can see and stop everything.

You host Licit yourself. Nobody else can reach it.

**Status: v0.1, December 2026.** Read-only tools. No licence has been chosen yet.

## Try it on your own computer

```
uv run --no-project --with cryptography==51.0.1 python -m licit.dev up
```

It starts Licit and opens the dashboard with a one-time link to set your password. This mode runs everything as you, on one computer. It is for trying Licit. Keys here are not protected from other programs you run.

## Install it in your own AWS account

Open the setup page and press **Launch on AWS**: <https://terraformworks.github.io/licit/start/>

AWS opens its own "create stack" page in your account with everything filled in. You press Create. It makes one small server and a secure web address for it, about US$20 a month. Licit's website never sees your account. Details: `licit/aws/README.md`.

Prefer a terminal? `sh licit-install.sh` opens a local setup page that does the same with the AWS sign-in already on your computer.

## Connect an agent

On the dashboard, open **Agents** and follow the commands there. The agent's computer runs `licit login --url <your Licit address>`, you approve the code, and `licit tools` works.

## What is where

| Folder | What it is |
|---|---|
| `licit/` | Licit: the front, the broker, the relay, the dashboard (`console/`), the AWS install (`aws/`), the local setup page (`setup/`) |
| `docs/` | The public website and its setup page |
| `core/`, `connectors/`, `trial/` | The gateway core, the GitHub and Linear connectors, and the wire rules they share |
| `licit/V0.md` | What v0 is, how its parts talk, and its honest limits |
| `licit/QUICKSTART.md` | The longer walk-through |

## Tests

```
uv run --no-project --with cryptography==51.0.1 python -m unittest discover -s . -p "test_*.py" -t .
```

## Honest limits of v0

- Sign-in is email and password, not passkeys.
- Tools are read-only.
- A pasted key passes through the dashboard's memory on its way to the vault. It is never stored or logged outside the vault.
- One server, one region. On the server the dashboard and the front run as one system user; neither holds a tool key.
- Connected MCP servers are forgotten when the server restarts.
