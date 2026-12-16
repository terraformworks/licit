"""Entry points for the Licit v0 processes: `python -m licit.serve init|broker|front|relay`.

Inferred · Licit serve builder (Claude Opus 5.5), 16 Dec 2026. Contract in `licit/V0.md`.
All settings come from `licit.v0config.load()` (file path in env `LICIT_CONFIG`).

Files made by `init` (paths from the config):
- `<broker_data>/safe/` (sealed slots, with the canary), `<broker_data>/connections.json`,
  `<broker_data>/ledger.sqlite`; key file `broker_key_file` (outside broker_data).
- `<relay_data>/safe/` with its canary; key file `relay_key_file` (outside relay_data).
- `<front_data>/front.sqlite`, `<front_data>/front.key` (0600), `<front_data>/front.pub` (0644).
- `intake_token_file` (broker and console), `console_token_file` (front and console).

When `init` runs as root and the users licit-front, licit-broker, licit-relay and
licit-console exist, each file goes to its user. A token file is owned by one of its two
users, with group = the console user's primary group, mode 0640, so exactly two read it.

Logs never carry a key, a token or a password; refusals name the setting, never a value.
"""

from __future__ import annotations

import argparse
import os
import pwd
import secrets
import signal
import stat
import sys
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

from . import signing, v0config
from .ports import CANARY_SLOT

FRONT_KEY_NAME = "front.key"
FRONT_PUB_NAME = "front.pub"
FRONT_DB_NAME = "front.sqlite"
REFRESH_INTERVAL_S = 15.0
USERS = ("licit-front", "licit-broker", "licit-relay", "licit-console")


class UnsafeSetting(RuntimeError):
    """A setting or file state that makes starting unsafe. The message names the setting."""


def log(proc: str, msg: str) -> None:
    print(f"licit-{proc}: {msg}", file=sys.stderr, flush=True)


# --------------------------------------------------------------------- paths


def safe_dir(data: str | Path) -> Path:
    return Path(data) / "safe"


def front_key_path(cfg: v0config.V0Config) -> Path:
    return Path(cfg.front_data) / FRONT_KEY_NAME


def front_pub_path(cfg: v0config.V0Config) -> Path:
    return Path(cfg.front_data) / FRONT_PUB_NAME


def _inside(path: str | Path, folder: str | Path) -> bool:
    p, f = Path(path).resolve(), Path(folder).resolve()
    return p == f or p.is_relative_to(f)


def check_layout(cfg: v0config.V0Config) -> None:
    """Refuse configs that put a key where a backup or another process would see it."""
    if _inside(cfg.broker_key_file, cfg.broker_data):
        raise UnsafeSetting("broker_key_file must be outside broker_data")
    if _inside(cfg.relay_key_file, cfg.relay_data):
        raise UnsafeSetting("relay_key_file must be outside relay_data")
    for name in ("broker_key_file", "relay_key_file", "broker_data", "relay_data"):
        if _inside(getattr(cfg, name), cfg.front_data):
            raise UnsafeSetting(f"{name} must not be inside front_data")
    ports = [cfg.front_port, cfg.broker_port, cfg.relay_port, cfg.intake_port, cfg.console_port, cfg.oauth_port]
    if len(set(ports)) != len(ports):
        raise UnsafeSetting("every *_port setting must be different")


# --------------------------------------------------------------------- init


def _owners() -> dict[str, tuple[int, int]] | None:
    """uid/gid for each Licit user when running as root and all users exist."""
    if os.geteuid() != 0:
        return None
    out: dict[str, tuple[int, int]] = {}
    for name in USERS:
        try:
            pw = pwd.getpwnam(name)
        except KeyError:
            return None
        out[name] = (pw.pw_uid, pw.pw_gid)
    return out


def _mkdir(path: Path, mode: int) -> None:
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, mode)


def _write_new(path: Path, data: bytes, mode: int) -> bool:
    """Create `path` with `data` if missing. True when created."""
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), mode)
    except FileExistsError:
        return False
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    return True


def _init_safe(data: Path, key_file: Path) -> None:
    from .safe_file import FileSafe, FileSafeWriter, init_key_file, plant_canary

    _mkdir(data, 0o700)
    _mkdir(safe_dir(data), 0o700)
    if not key_file.parent.exists():
        _mkdir(key_file.parent, 0o700)
    if not key_file.exists():
        init_key_file(key_file)
    os.chmod(key_file, 0o600)
    if not FileSafe(safe_dir(data), key_file).describe(CANARY_SLOT).is_set:
        plant_canary(FileSafeWriter(safe_dir(data), key_file))


def init(cfg: v0config.V0Config, *, out: Callable[[str], None] | None = None) -> None:
    """Create every folder, key file and token file. Safe to run twice."""
    say = out or (lambda m: log("init", m))
    check_layout(cfg)
    owners = _owners()

    _init_safe(Path(cfg.broker_data), Path(cfg.broker_key_file))
    _init_safe(Path(cfg.relay_data), Path(cfg.relay_key_file))

    # Front: 0711 so the engines can open front.pub by name but not list the folder.
    front = Path(cfg.front_data)
    _mkdir(front, 0o711)
    kpath = front_key_path(cfg)
    if not kpath.exists():
        signing.save_private_key(signing.PrivateKey.generate(), kpath)
    os.chmod(kpath, 0o600)
    key = signing.load_private_key(kpath)
    pub = key.public_bytes().hex().encode("ascii") + b"\n"
    ppath = front_pub_path(cfg)
    if not ppath.exists() or ppath.read_bytes() != pub:
        tmp = ppath.with_name(f".{FRONT_PUB_NAME}.{secrets.token_hex(4)}")
        _write_new(tmp, pub, 0o644)
        os.replace(tmp, ppath)
    os.chmod(ppath, 0o644)
    from .store import LicitStore

    LicitStore(front / FRONT_DB_NAME).close()

    _mkdir(Path(cfg.console_data), 0o700)

    for tfile in (cfg.intake_token_file, cfg.console_token_file):
        p = Path(tfile)
        if not p.parent.exists():
            _mkdir(p.parent, 0o700)
        _write_new(p, secrets.token_urlsafe(32).encode("ascii") + b"\n", 0o600)
        os.chmod(p, 0o600)

    if owners is not None:
        _give_files(cfg, owners)
        say("files given to the licit-* users")
    elif os.geteuid() == 0 and cfg.mode == "aws":
        say("running as root but the licit-* users are missing; files stay with root")
    say(f"ready (mode {cfg.mode})")


def _chown_tree(path: Path, uid: int, gid: int) -> None:
    os.chown(path, uid, gid, follow_symlinks=False)
    if path.is_dir() and not path.is_symlink():
        for child in path.rglob("*"):
            os.chown(child, uid, gid, follow_symlinks=False)


def _give_files(cfg: v0config.V0Config, owners: dict[str, tuple[int, int]]) -> None:
    front_u, broker_u, relay_u, console_u = (owners[n] for n in USERS)
    _chown_tree(Path(cfg.front_data), *front_u)
    _chown_tree(Path(cfg.broker_data), *broker_u)
    _chown_tree(Path(cfg.relay_data), *relay_u)
    _chown_tree(Path(cfg.console_data), *console_u)
    os.chown(cfg.broker_key_file, *broker_u)
    os.chown(cfg.relay_key_file, *relay_u)
    console_gid = console_u[1]
    os.chown(cfg.intake_token_file, broker_u[0], console_gid)
    os.chmod(cfg.intake_token_file, 0o640)
    os.chown(cfg.console_token_file, front_u[0], console_gid)
    os.chmod(cfg.console_token_file, 0o640)


# --------------------------------------------------------------------- shared helpers


def read_token(path: str, setting: str) -> str:
    try:
        st = os.stat(path)
    except OSError:
        raise UnsafeSetting(f"{setting} is missing; run `python -m licit.serve init`") from None
    if st.st_mode & 0o007:
        raise UnsafeSetting(f"{setting} must not be readable by others")
    try:
        token = Path(path).read_text(encoding="ascii").strip()
    except OSError:
        raise UnsafeSetting(f"{setting} cannot be read by this user") from None
    if len(token) < 16:
        raise UnsafeSetting(f"{setting} is empty or too short")
    return token


def read_front_pub(cfg: v0config.V0Config) -> dict[str, bytes]:
    p = front_pub_path(cfg)
    try:
        raw = p.read_text(encoding="ascii").strip()
        pub = bytes.fromhex(raw)
        kid = signing.key_id(pub)
    except (OSError, ValueError, UnicodeDecodeError):
        raise UnsafeSetting("front_data/front.pub is missing or bad; run init") from None
    return {kid: pub}


def wait_for_stop(proc: str) -> threading.Event:
    stop = threading.Event()

    def _handler(signum: int, _frame: Any) -> None:
        stop.set()

    signal.signal(signal.SIGTERM, _handler)
    signal.signal(signal.SIGINT, _handler)
    return stop


def _block(stop: threading.Event) -> None:
    while not stop.wait(0.5):
        pass


# --------------------------------------------------------------------- broker


def run_broker(cfg: v0config.V0Config, *, mail_transport: Any = None) -> int:
    from .broker import ConnectorEngine
    from .connections import ConnectionRegistry
    from .engine_server import EngineServer
    from .intake import Intake, IntakeServer
    from .ledger import Ledger
    from .safe_file import FileSafe, FileSafeWriter

    check_layout(cfg)
    data = Path(cfg.broker_data)
    if not data.is_dir():
        raise UnsafeSetting("broker_data is missing; run init")
    if stat.S_IMODE(data.stat().st_mode) & 0o077:
        raise UnsafeSetting("broker_data must be 0700")
    try:
        safe = FileSafe(safe_dir(data), cfg.broker_key_file)
        writer = FileSafeWriter(safe_dir(data), cfg.broker_key_file)
    except (OSError, ValueError, PermissionError):
        raise UnsafeSetting("broker_key_file is missing, unreadable or not 0600") from None
    trusted = read_front_pub(cfg)
    token = read_token(cfg.intake_token_file, "intake_token_file")
    registry = ConnectionRegistry(data / "connections.json")
    ledger = Ledger(data / "ledger.sqlite")
    engine = ConnectorEngine(registry, safe)
    server = EngineServer(
        engine, audience="broker", trusted_keys=trusted, ledger=ledger,
        describe=engine.describe, bind=("127.0.0.1", cfg.broker_port),
    )
    intake = IntakeServer(
        Intake(registry=registry, safe=safe, writer=writer, token=token, mail_transport=mail_transport),
        bind=("127.0.0.1", cfg.intake_port),
    )
    del token
    stop = wait_for_stop("broker")
    server.start()
    try:
        intake.start()
    except Exception:
        server.stop()
        raise
    log("broker", f"listening on 127.0.0.1:{cfg.broker_port}, intake on 127.0.0.1:{cfg.intake_port}")
    try:
        _block(stop)
    finally:
        intake.stop()
        server.stop()
        ledger.close()
        log("broker", "stopped")
    return 0


# --------------------------------------------------------------------- front


def front_isolation_check(cfg: v0config.V0Config) -> str | None:
    """Refuse a front that could see a key. Returns a one-line note for dev mode."""
    front = Path(cfg.front_data)
    for hit in front.rglob("*.sealed"):
        raise UnsafeSetting("front_data contains a sealed safe file; move it out")
    for name in ("broker_key_file", "relay_key_file"):
        if _inside(getattr(cfg, name), cfg.front_data):
            raise UnsafeSetting(f"{name} must not be inside front_data")
    if cfg.mode == "aws":
        for name in ("broker_key_file", "relay_key_file"):
            if os.access(getattr(cfg, name), os.R_OK):
                raise UnsafeSetting(f"the front can read {name}; run the front as licit-front")
        return None
    return "dev mode: one user, keys are not protected from local processes"


class EngineRefresher:
    """Asks each engine for its description and stores it; keeps the last good one."""

    def __init__(self, store: Any, links: dict[str, Any], *, interval_s: float = REFRESH_INTERVAL_S) -> None:
        self._store = store
        self._links = links
        self._interval = interval_s
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._down: set[str] = set()
        self._thread: threading.Thread | None = None

    def refresh(self, engine: str | None = None) -> None:
        names = [engine] if engine else list(self._links)
        with self._lock:
            for name in names:
                link = self._links.get(name)
                if link is None:
                    continue
                try:
                    desc = link.describe()
                    if name == "relay":
                        # The relay names tool schemas `inputSchema`; the store expects
                        # `input_schema`. The relay builder's helper renames that one field.
                        try:
                            from .connect_routes import relay_description_for_store

                            desc = relay_description_for_store(desc)
                        except ImportError:
                            pass
                    self._store.put_connections(name, desc)
                except Exception as exc:  # noqa: BLE001 - keep the last good description
                    if name not in self._down:
                        self._down.add(name)
                        log("front", f"{name} refresh failed ({type(exc).__name__}); keeping last good")
                else:
                    if name in self._down:
                        self._down.discard(name)
                        log("front", f"{name} refresh works again")

    def start(self) -> None:
        self.refresh()

        def loop() -> None:
            while not self._stop.wait(self._interval):
                self.refresh()

        self._thread = threading.Thread(target=loop, name="licit-refresh", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5.0)


def run_front(cfg: v0config.V0Config, *, refresh_s: float | None = None) -> int:
    from core.mcp import Gateway

    from .devices import DeviceVerifier
    from .door import LicitDoor
    from .front import FrontApp
    from .glue import AdmissionRecorder, RoutingBrokerLink, broker_callable
    from .link import SignedHttpLink
    from .store import LicitStore

    check_layout(cfg)
    note = front_isolation_check(cfg)
    try:
        key = signing.load_private_key(front_key_path(cfg))
    except (OSError, ValueError, PermissionError):
        raise UnsafeSetting("front_data/front.key is missing, unreadable or not 0600; run init") from None
    try:
        store = LicitStore(Path(cfg.front_data) / FRONT_DB_NAME)
    except PermissionError:
        raise UnsafeSetting("front_data/front.sqlite must be 0600") from None
    if note:
        log("front", note)

    links: dict[str, Any] = {
        "broker": SignedHttpLink(cfg.broker_url, key, audience="broker", allow_plain_http=True)
    }
    if cfg.relay_enabled:
        links["relay"] = SignedHttpLink(cfg.relay_url, key, audience="relay", allow_plain_http=True)

    def route(connection: str) -> Any:
        engine = store.engine_for_connection(connection)
        return links.get(engine) if engine else None

    refresher = EngineRefresher(store, links, interval_s=refresh_s or REFRESH_INTERVAL_S)
    recorder = AdmissionRecorder(store)
    gateway = Gateway(
        control=recorder, catalog=store.catalog(),
        broker=broker_callable(RoutingBrokerLink(route), recorder),
        unmapped_reason="unmapped_identity",
    )

    connect_handle = None
    if cfg.relay_enabled:
        try:
            from . import connect_routes  # type: ignore[attr-defined]

            connect_handle = connect_routes.start(
                cfg, store=store, relay_link=links["relay"],
                refresh_relay=lambda: refresher.refresh("relay"),
            )
        except ImportError:
            log("front", "connect routes not installed; running without connect")
        except Exception as exc:  # noqa: BLE001
            log("front", f"connect routes failed to start ({type(exc).__name__}); running without connect")
    door = LicitDoor(gateway, connect=getattr(connect_handle, "connect", None))
    verifier = DeviceVerifier(store, origins=[cfg.public_origin])
    app = FrontApp(store, door, verifier, bind=("127.0.0.1", cfg.front_port), origins=[cfg.public_origin])

    stop = wait_for_stop("front")
    app.start()
    refresher.start()
    log("front", f"listening on 127.0.0.1:{cfg.front_port}")
    try:
        _block(stop)
    finally:
        refresher.stop()
        if connect_handle is not None:
            try:
                connect_handle.stop()
            except Exception:  # noqa: BLE001
                pass
        app.stop()
        store.close()
        log("front", "stopped")
    return 0


# --------------------------------------------------------------------- relay


def run_relay(cfg: v0config.V0Config) -> int:
    try:
        from . import serve_relay  # type: ignore[attr-defined]
    except ImportError:
        log("relay", "licit.serve_relay is not installed; the relay cannot start")
        return 2
    return int(serve_relay.main(cfg) or 0)


# --------------------------------------------------------------------- main


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m licit.serve")
    parser.add_argument("process", choices=["init", "broker", "front", "relay"])
    args = parser.parse_args(argv)
    try:
        cfg = v0config.load()
    except (OSError, ValueError) as exc:
        log(args.process, f"cannot load config ({type(exc).__name__}); set LICIT_CONFIG")
        return 2
    try:
        if args.process == "init":
            init(cfg)
            return 0
        if args.process == "broker":
            return run_broker(cfg)
        if args.process == "front":
            return run_front(cfg)
        return run_relay(cfg)
    except UnsafeSetting as exc:
        log(args.process, f"refusing to start: {exc}")
        return 3
    except OSError as exc:
        log(args.process, f"cannot start: {type(exc).__name__} {exc.strerror or ''}".rstrip())
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
