# Licit v0 quick start

The contract is [`V0.md`](V0.md).

Licit sits between your AI agents and your tools. Agents never see your keys. You see what each agent did.

All commands run from the top folder of this repository. You need [uv](https://docs.astral.sh/uv/).

## 1. Try it on your own computer

```bash
uv run --no-project --with cryptography==51.0.1 python -m licit.dev up
```

- It starts four parts: front, broker, relay and console. Logs go to `~/.licit-dev/logs/`.
- It opens the console at `http://127.0.0.1:8080`. If 8080 is taken, it picks the next free port and says which.
- The first time, it prints a one-time owner link. Open it, set your password, and choose **Just me** or **A team**.
- Press Ctrl-C to stop everything.
- `python -m licit.dev status` shows which parts answer. `python -m licit.dev reset --yes` deletes `~/.licit-dev` (stop it first).

Dev mode runs everything as you, on this computer. It is for trying Licit. Keys here are not protected from other programs you run.

## 2. Install it on AWS

```bash
sh licit-install.sh
```

This opens a setup page in your browser. It shows your AWS profiles, what it will create and the monthly cost. Nothing is created until you press Create. It makes one small server, an HTTPS address and a bucket in your own account. When the server is ready, the page opens your console with a one-time owner link.

## 3. Connect an agent

On the computer where your agent works:

```bash
npm i -g github:terraformworks/licit
licit login --url <your Licit address>
claude mcp add licit -- licit mcp
```

- v0 needs a copy of the Licit code on that computer. `LICIT_SRC` points at it.
- `licit login` shows a code. Approve it on the console's **Agents** page.
- Then `licit tools` lists the tools you may use. Stop an agent from the Agents page at any time.
- Add tools on the **Tools** page: paste a GitHub or Linear key, or connect another MCP server.

## Honest limits of v0

- A pasted key goes browser → HTTPS → console → safe. It passes through the console's memory. It is never stored outside the safe, never logged, and never sent to the front.
- Sign-in is email and password, not passkeys.
- Read-only tools only. No writes.
- One server, one region. On AWS every part runs on the same server. The broker and the relay (which hold keys) run as their own OS users; the front and the console share one, so a break-in to either can act as the other (see `V0.md`).
- A new tool can take up to 15 seconds to show up for agents.
- Invites are emailed only when a Resend key is set. Otherwise the console shows the link to copy.
