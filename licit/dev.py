"""Run all of Licit v0 on one computer: `python -m licit.dev up|status|reset`.

Inferred · Licit dev runner builder (Claude Opus 5.5), 16 Dec 2026. Contract in `licit/V0.md`.

Dev mode runs everything as you, on this computer. It is for trying Licit. Keys here are
not protected from other programs you run.

- `up` writes `<home>/config.json` with `v0config.dev_config(...)`, runs
  `python -m licit.serve init`, then starts broker, relay, front and console as child
  processes (each logs to `<home>/logs/<name>.log`), waits for the console's `/healthz`,
  and stays in the foreground until Ctrl-C or SIGTERM.
- The owner token is made only when no config exists yet. Only its SHA-256 goes into the
  config. The token itself is printed once, inside the owner link, and never logged.
- `start()` and `DevRun.stop()` are what the end-to-end test uses.

Test hook (never on in a real run): `start(..., fake_providers=True)` starts the broker as
`python -m licit.dev _broker-fakes` with env `LICIT_DEV_FAKE_PROVIDERS=1`. That entry point
refuses unless the env var is set and the config is in dev mode on loopback. It swaps the
GitHub and Linear connectors for the in-process fakes in `connectors/fakes`, then runs the
normal `licit.serve` broker. `licit.serve` itself offers no transport hook (16 Dec 2026).
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import os
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
import webbrowser
from collections import deque
from pathlib import Path
from typing import Callable, TextIO

from . import v0config

GATEWAY_DIR = Path(__file__).resolve().parent.parent
DEFAULT_HOME = Path("~/.licit-dev").expanduser()
MARKER = ".licit-dev-home"
FAKE_ENV = "LICIT_DEV_FAKE_PROVIDERS"
HONEST = ("Dev mode runs everything as you, on this computer. It is for trying Licit. "
          "Keys here are not protected from other programs you run.")

# name -> module args. Order is start order; stop runs in reverse.
CHILDREN: list[tuple[str, list[str]]] = [
    ("broker", ["-m", "licit.serve", "broker"]),
    ("relay", ["-m", "licit.serve", "relay"]),
    ("front", ["-m", "licit.serve", "front"]),
    ("console", ["-m", "licit.console"]),
]
BACKEND_PORTS = ("front_port", "broker_port", "relay_port", "intake_port", "oauth_port")


class DevError(RuntimeError):
    """A plain-sentence reason `up` cannot go on."""


# --------------------------------------------------------------------- ports


def port_free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.bind(("127.0.0.1", port))
        except OSError:
            return False
    return True


def any_free_port(avoid: set[int]) -> int:
    for _ in range(50):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        if port not in avoid:
            return port
    raise DevError("Could not find a free port on 127.0.0.1.")


def next_free_port(start: int, avoid: set[int], tries: int = 50) -> int:
    for port in range(start, start + tries):
        if port not in avoid and port_free(port):
            return port
    raise DevError(f"No free port between {start} and {start + tries - 1}.")


def answers(port: int, timeout: float = 0.5) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout):
            return True
    except OSError:
        return False


# --------------------------------------------------------------------- config


def config_path(home: Path) -> Path:
    return home / "config.json"


def prepare(home: str | Path, *, console_port: int | None = None,
            any_ports: bool = False) -> tuple[Path, v0config.V0Config, str | None, str | None]:
    """Write `<home>/config.json`. Returns (path, cfg, owner_token or None, port note or None).

    A new owner token is made only when no config exists yet. `any_ports=True` picks random
    free ports for everything (tests); otherwise defaults are used when free.
    """
    home = Path(home).expanduser().resolve()
    home.mkdir(parents=True, exist_ok=True)
    os.chmod(home, 0o700)
    (home / MARKER).write_text("Licit dev home. `python -m licit.dev reset` deletes this folder.\n")
    path = config_path(home)
    token: str | None = None
    if path.exists():
        old = v0config.load(str(path))
        if old.mode != "dev":
            raise DevError(f"{path} is not a dev config; refusing to touch it.")
        token_hash = old.owner_token_sha256
    else:
        token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(token.encode("ascii")).hexdigest()

    used: set[int] = set()
    note = None
    if any_ports:
        cport = any_free_port(used)
    else:
        wanted = console_port or v0config.CONSOLE_PORT
        cport = next_free_port(wanted, used)
        if cport != wanted:
            note = f"Port {wanted} is taken; the console uses port {cport}."
    used.add(cport)
    cfg = v0config.dev_config(home, owner_token_sha256=token_hash, console_port=cport)
    ports: dict[str, int] = {}
    for name in BACKEND_PORTS:
        default = getattr(cfg, name)
        if not any_ports and default not in used and port_free(default):
            ports[name] = default
        else:
            ports[name] = any_free_port(used)
        used.add(ports[name])
    cfg = dataclasses.replace(cfg, **ports)

    tmp = path.with_name(f".config.{secrets.token_hex(4)}.json")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(cfg.to_json() + "\n")
    os.replace(tmp, path)
    return path, cfg, token, note


def owner_link(cfg: v0config.V0Config, token: str) -> str:
    return f"{cfg.public_origin}/#/claim?token={token}"


# --------------------------------------------------------------------- processes


def child_env(cfg_path: Path, extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k != FAKE_ENV}
    env["LICIT_CONFIG"] = str(cfg_path)
    env["PYTHONPATH"] = str(GATEWAY_DIR) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    env["PYTHONUNBUFFERED"] = "1"
    env.update(extra or {})
    return env


def tail(path: Path, n: int = 15) -> str:
    try:
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            return "".join(deque(fh, maxlen=n))
    except OSError:
        return "(no log)\n"


def http_json(url: str, timeout: float = 2.0) -> dict | None:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:  # noqa: S310 - loopback only
            return json.loads(resp.read().decode("utf-8"))
    except (OSError, ValueError, urllib.error.URLError):
        return None


class DevRun:
    """The running children of one dev home."""

    def __init__(self, home: Path, cfg_path: Path, cfg: v0config.V0Config) -> None:
        self.home = home
        self.cfg_path = cfg_path
        self.cfg = cfg
        self.procs: dict[str, subprocess.Popen] = {}
        self.notes: list[str] = []

    @property
    def console_url(self) -> str:
        return self.cfg.public_origin

    def log_path(self, name: str) -> Path:
        return self.home / "logs" / f"{name}.log"

    def dead(self) -> str | None:
        for name, proc in self.procs.items():
            if proc.poll() is not None:
                return name
        return None

    def stop(self, timeout: float = 6.0) -> None:
        for name in reversed(list(self.procs)):
            proc = self.procs[name]
            if proc.poll() is None:
                try:
                    proc.send_signal(signal.SIGTERM)
                except OSError:
                    pass
        deadline = time.monotonic() + timeout
        for proc in self.procs.values():
            left = max(0.1, deadline - time.monotonic())
            try:
                proc.wait(timeout=left)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3)

    def stop_one(self, name: str) -> None:
        proc = self.procs.get(name)
        if proc is not None and proc.poll() is None:
            proc.send_signal(signal.SIGTERM)
            try:
                proc.wait(timeout=6)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3)


def run_init(cfg_path: Path, home: Path) -> None:
    logs = home / "logs"
    logs.mkdir(mode=0o700, exist_ok=True)
    with (logs / "init.log").open("a", encoding="utf-8") as log:
        rc = subprocess.call([sys.executable, "-m", "licit.serve", "init"], cwd=GATEWAY_DIR,
                             env=child_env(cfg_path), stdout=log, stderr=subprocess.STDOUT)
    if rc != 0:
        raise DevError(f"`licit.serve init` failed (exit {rc}). Last lines of logs/init.log:\n"
                       + tail(logs / "init.log"))


def start(home: str | Path, *, cfg_path: Path | None = None, fake_providers: bool = False,
          health_timeout: float = 25.0, say: Callable[[str], None] = lambda m: None) -> DevRun:
    """Run init and start every child. Raises DevError (after stopping what started) on failure."""
    home = Path(home).expanduser().resolve()
    cfg_path = cfg_path or config_path(home)
    cfg = v0config.load(str(cfg_path))
    if cfg.mode != "dev":
        raise DevError("licit.dev only runs dev configs.")
    run_init(cfg_path, home)
    run = DevRun(home, cfg_path, cfg)
    try:
        for name, args in CHILDREN:
            if name == "relay" and not cfg.relay_enabled:
                continue
            extra: dict[str, str] = {}
            if name == "broker" and fake_providers:
                args = ["-m", "licit.dev", "_broker-fakes"]
                extra[FAKE_ENV] = "1"
            log = open(run.log_path(name), "a", encoding="utf-8")  # noqa: SIM115
            os.chmod(run.log_path(name), 0o600)
            run.procs[name] = subprocess.Popen(
                [sys.executable, *args], cwd=GATEWAY_DIR, env=child_env(cfg_path, extra),
                stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                start_new_session=True,
            )
            log.close()
            if name == "relay":
                time.sleep(0.8)
                if run.procs["relay"].poll() is not None:
                    run.procs.pop("relay")
                    run.notes.append("The relay did not start, so connecting MCP servers is off. "
                                     "See logs/relay.log.")
                    say(run.notes[-1])
        deadline = time.monotonic() + health_timeout
        while True:
            dead = run.dead()
            if dead:
                raise DevError(f"The {dead} process stopped while starting. Last lines of "
                               f"logs/{dead}.log:\n" + tail(run.log_path(dead)))
            health = http_json(f"http://127.0.0.1:{cfg.console_port}/healthz", timeout=1.0)
            if health and health.get("ok") is True and answers(cfg.front_port) and answers(cfg.broker_port):
                break
            if time.monotonic() > deadline:
                raise DevError("The console did not answer /healthz in time. See logs/console.log.")
            time.sleep(0.2)
    except BaseException:
        run.stop()
        raise
    return run


# --------------------------------------------------------------------- commands


def cmd_up(args: argparse.Namespace, out: TextIO = sys.stdout) -> int:
    home = Path(args.home).expanduser().resolve()
    try:
        cfg_path, cfg, token, note = prepare(home, console_port=args.port)
    except (DevError, ValueError, OSError) as exc:
        print(f"licit dev: {exc}", file=sys.stderr)
        return 2
    print(HONEST, file=out)
    print(f"Home: {home}", file=out)
    if note:
        print(note, file=out)
    print("Starting broker, relay, front and console...", file=out, flush=True)

    stopping = {"now": False}

    def _on_term(_s: int, _f: object) -> None:
        stopping["now"] = True

    signal.signal(signal.SIGTERM, _on_term)
    try:
        run = start(home, cfg_path=cfg_path, say=lambda m: print(m, file=out, flush=True))
    except DevError as exc:
        print(f"licit dev: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nStopped.", file=out)
        return 130

    print(f"\nLicit console: {run.console_url}", file=out)
    target = run.console_url
    if token:
        link = owner_link(cfg, token)
        print("Open this one-time owner link to set your password (shown only now):", file=out)
        print(f"  {link}", file=out)
        target = link
        del token
    print("Logs: " + str(home / "logs"), file=out)
    print("Press Ctrl-C to stop.", file=out, flush=True)
    if not args.no_open:
        try:
            webbrowser.open(target)
        except Exception:  # noqa: BLE001
            pass

    code = 0
    try:
        while not stopping["now"]:
            dead = run.dead()
            if dead:
                print(f"\nThe {dead} process stopped. Last lines of logs/{dead}.log:", file=sys.stderr)
                print(tail(run.log_path(dead)), file=sys.stderr, end="")
                print("Stopping the rest.", file=sys.stderr)
                code = 1
                break
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    run.stop()
    print("\nStopped everything.", file=out)
    return code


def _load_home_cfg(home: Path) -> v0config.V0Config | None:
    try:
        return v0config.load(str(config_path(home)))
    except (OSError, ValueError):
        return None


def cmd_status(args: argparse.Namespace, out: TextIO = sys.stdout) -> int:
    home = Path(args.home).expanduser().resolve()
    cfg = _load_home_cfg(home)
    if cfg is None:
        print(f"No Licit dev config in {home}. Run `python -m licit.dev up` first.", file=out)
        return 1
    health = http_json(f"http://127.0.0.1:{cfg.console_port}/healthz", timeout=1.0)
    rows = [
        ("console", cfg.console_port, bool(health and health.get("ok") is True)),
        ("front", cfg.front_port, answers(cfg.front_port)),
        ("broker", cfg.broker_port, answers(cfg.broker_port)),
        ("intake", cfg.intake_port, answers(cfg.intake_port)),
        ("relay", cfg.relay_port, answers(cfg.relay_port)),
    ]
    for name, port, ok in rows:
        print(f"{name:8} 127.0.0.1:{port:<6} {'answers' if ok else 'not answering'}", file=out)
    return 0 if all(ok for name, _, ok in rows if name != "relay") else 1


def cmd_reset(args: argparse.Namespace, out: TextIO = sys.stdout) -> int:
    home = Path(args.home).expanduser().resolve()
    if not args.yes:
        print("This deletes the dev home and every key in it. Add --yes to go ahead.", file=out)
        return 2
    if not home.exists():
        print(f"Nothing to delete: {home} does not exist.", file=out)
        return 0
    cfg = _load_home_cfg(home)
    if not (home / MARKER).exists() or cfg is None or cfg.mode != "dev":
        print(f"{home} does not look like a Licit dev home; not deleting it.", file=sys.stderr)
        return 2
    if answers(cfg.console_port) and http_json(f"http://127.0.0.1:{cfg.console_port}/healthz"):
        print("Licit dev still seems to be running here. Stop it first (Ctrl-C in its window).",
              file=sys.stderr)
        return 2
    shutil.rmtree(home)
    print(f"Deleted {home}.", file=out)
    return 0


# --------------------------------------------------------------------- test-only broker


class _CredentialFirstTransport:
    """Reads the key from the safe on every request (like the live transport), then calls the fake."""

    def __init__(self, inner, credential) -> None:
        self._inner = inner
        self._credential = credential

    def send(self, method, path, *, query=None, body=None, headers=None):
        from connectors.base import Unavailable

        value = self._credential()
        if not isinstance(value, str) or not value:
            raise Unavailable("Unavailable")
        return self._inner.send(method, path, query=query, body=body, headers=headers)


def _broker_with_fakes() -> int:
    """Run the normal broker with fake provider transports. Test use only."""
    if os.environ.get(FAKE_ENV) != "1":
        print("licit dev: _broker-fakes is for tests only and needs "
              f"{FAKE_ENV}=1.", file=sys.stderr)
        return 2
    cfg = v0config.load()
    if cfg.mode != "dev" or not cfg.public_origin.startswith("http://127.0.0.1"):
        print("licit dev: fake providers run only in dev mode on 127.0.0.1.", file=sys.stderr)
        return 2
    from connectors.base import FakeTransport
    from connectors.fakes.github_fake import GitHubFake
    from connectors.github import GitHubConnector

    from . import broker, serve

    gh_fake = GitHubFake()

    def fake_github(credential):
        return GitHubConnector(_CredentialFirstTransport(FakeTransport(gh_fake), credential))

    broker.DEFAULT_FACTORIES["github"] = fake_github
    try:
        from connectors.fakes.linear_fake import LinearFake  # type: ignore[attr-defined]
        from connectors.linear import LinearConnector

        lin_fake = LinearFake()
        broker.DEFAULT_FACTORIES["linear"] = lambda credential: LinearConnector(
            _CredentialFirstTransport(FakeTransport(lin_fake), credential))
    except Exception:  # noqa: BLE001 - linear fake is optional for the test
        broker.DEFAULT_FACTORIES.pop("linear", None)
    print("licit-broker: TEST MODE, fake provider transports (connectors/fakes)", file=sys.stderr, flush=True)
    try:
        return serve.run_broker(cfg)
    except serve.UnsafeSetting as exc:
        serve.log("broker", f"refusing to start: {exc}")
        return 3


# --------------------------------------------------------------------- main


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["_broker-fakes"]:
        return _broker_with_fakes()
    parser = argparse.ArgumentParser(prog="python -m licit.dev", description=HONEST)
    sub = parser.add_subparsers(dest="cmd", required=True)
    up = sub.add_parser("up", help="start Licit on this computer")
    up.add_argument("--home", default=str(DEFAULT_HOME))
    up.add_argument("--port", type=int, default=None, help="console port (default 8080)")
    up.add_argument("--no-open", action="store_true", help="do not open the browser")
    st = sub.add_parser("status", help="show which processes answer")
    st.add_argument("--home", default=str(DEFAULT_HOME))
    rs = sub.add_parser("reset", help="delete the dev home")
    rs.add_argument("--home", default=str(DEFAULT_HOME))
    rs.add_argument("--yes", action="store_true")
    args = parser.parse_args(argv)
    return {"up": cmd_up, "status": cmd_status, "reset": cmd_reset}[args.cmd](args)


if __name__ == "__main__":
    raise SystemExit(main())
