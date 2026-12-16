# licit (Node command line)

The `licit` command for people and their AI agents. It signs every request with a key that stays on this computer and sends it to your Licit gateway. The gateway decides what this computer may do. It needs Node 20 or newer and nothing else.

## Install

```sh
npm i -g github:terraformworks/licit
```

Or run it once without installing:

```sh
npx github:terraformworks/licit login --url https://licit.example.com
```

## Sign this computer in

```sh
licit login --url https://licit.example.com   # or: licit login https://licit.example.com
```

It prints a pairing code. Approve that code in your Licit console. The command waits until you do. Plain `http://` works only for `localhost` and `127.0.0.1`.

## Commands

```sh
licit tools                                  # your providers
licit github                                 # one provider's commands
licit search issues                          # find a command
licit github repo read acme/site --help      # a command's inputs
licit github repo read acme/site --fields full_name,description --max-chars 2000
licit help errors                            # built-in guides
licit --pretty tools                         # indented JSON
```

Output is JSON on stdout. Errors are `{"error": ...}` on stderr. Exit codes: 0 ok, 2 invalid, 3 not signed in, 4 denied, 5 unavailable.

## Use it from Claude Code

```sh
claude mcp add licit -- licit mcp
```

`licit mcp` is a stdio MCP server that forwards each call to your gateway, signed the same way.

## Where the key lives

In `~/.config/licit/` (or the folder in `LICIT_HOME`):

- `device.key`: the private key, mode 0600. `licit` refuses to use it if other users can read it.
- `config.json`: the gateway address, device id and label.

These are the same files the Python client (`python -m licit.cli`) uses, so either client works on a paired computer.

## Sign out

```sh
licit logout
```

This deletes the key and config from this computer. Ask your Licit admin to remove the device too.

## Licence

Not chosen yet. The package says `UNLICENSED` until it is.
