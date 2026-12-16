"""Local setup server. Binds 127.0.0.1 only. One-time path token guards every request."""
from __future__ import annotations

import argparse
import hmac
import json
import secrets
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from shutil import which

STATIC = Path(__file__).parent / "static"
FILES = {
    "": ("index.html", "text/html; charset=utf-8"),
    "index.html": ("index.html", "text/html; charset=utf-8"),
    "setup.js": ("setup.js", "text/javascript; charset=utf-8"),
    "setup.css": ("setup.css", "text/css; charset=utf-8"),
}
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
       "img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
MAX_BODY = 16 * 1024


class Jobs:
    """One background job at a time. Events are kept in order."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.jobs: dict[str, dict] = {}
        self.running: str | None = None

    def start(self, fn) -> str | None:
        with self.lock:
            if self.running:
                return None
            jid = secrets.token_hex(8)
            job = {"events": [], "state": "running", "result": None, "error": None}
            self.jobs[jid] = job
            self.running = jid

        def on_event(ev):
            with self.lock:
                job["events"].append({"step": str(ev.get("step", "")),
                                      "detail": str(ev.get("detail", "")),
                                      "done": bool(ev.get("done", False))})

        def work():
            try:
                res = fn(on_event) or {}
                with self.lock:
                    job["result"] = {"console_url": res.get("console_url"),
                                     "owner_link": res.get("owner_link")}
                    job["state"] = "done"
            except Exception as e:  # shown in plain words, no traceback
                with self.lock:
                    job["error"] = str(e)[:500] or e.__class__.__name__
                    job["state"] = "failed"
            finally:
                with self.lock:
                    self.running = None

        threading.Thread(target=work, daemon=True).start()
        return jid

    def view(self, jid: str) -> dict | None:
        with self.lock:
            job = self.jobs.get(jid)
            if job is None:
                return None
            out = {"events": list(job["events"]), "state": job["state"],
                   "result": dict(job["result"]) if job["result"] else None,
                   "error": job["error"]}
        link = (out["result"] or {}).get("owner_link")
        if link:  # the owner link must only ever leave in result
            for ev in out["events"]:
                ev["detail"] = ev["detail"].replace(link, "[hidden]")
        return out


class SetupServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, port: int = 0, deploy_module=None, token: str | None = None):
        super().__init__(("127.0.0.1", port), Handler)
        self.token = token or secrets.token_urlsafe(24)
        self.deploy_module = deploy_module
        self.jobs = Jobs()

    @property
    def port(self) -> int:
        return self.server_address[1]

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/s/{self.token}/"

    def deploy(self):
        if self.deploy_module is not None:
            return self.deploy_module
        try:
            from licit.aws import deploy  # lazy: the page still starts without it
            return deploy
        except Exception:
            return None


class Handler(BaseHTTPRequestHandler):
    server_version = "LicitSetup"
    sys_version = ""

    def log_message(self, *a):  # never log paths or bodies
        pass

    # ---- plumbing
    def _send(self, code: int, body: bytes = b"", ctype: str = "application/json"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, code: int, obj):
        self._send(code, json.dumps(obj).encode())

    def _host_ok(self) -> bool:
        host = (self.headers.get("Host") or "").lower()
        p = self.server.port
        return host in (f"127.0.0.1:{p}", f"localhost:{p}")

    def _token_ok(self, given: str) -> bool:
        return hmac.compare_digest(given.encode(), self.server.token.encode())

    def _body(self) -> dict | None:
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return None
        if n < 0 or n > MAX_BODY:
            return None
        try:
            data = json.loads(self.rfile.read(n) or b"{}")
        except ValueError:
            return None
        return data if isinstance(data, dict) else None

    # ---- routing
    def do_GET(self):
        self._route()

    def do_POST(self):
        self._route()

    def do_HEAD(self):
        self._route()

    def _route(self):
        if not self._host_ok():
            return self._send(403, b"refused", "text/plain")
        path = self.path.split("?", 1)[0].split("#", 1)[0]
        prefix = "/s/"
        if path.startswith(prefix):
            tok, _, rest = path[len(prefix):].partition("/")
            if self.command in ("GET", "HEAD") and self._token_ok(tok) and rest in FILES:
                name, ctype = FILES[rest]
                return self._send(200, (STATIC / name).read_bytes(), ctype)
            return self._send(404, b"", "text/plain")
        if path.startswith("/api/") and self._token_ok(self.headers.get("x-licit-setup") or ""):
            return self._api(path[5:])
        return self._send(404, b"", "text/plain")

    def _api(self, name: str):
        get, post = self.command == "GET", self.command == "POST"
        if name == "profiles" and get:
            return self._profiles()
        if name.startswith("job/") and get:
            view = self.server.jobs.view(name[4:])
            return self._json(200, view) if view else self._json(404, {"error": "No such job."})
        if name in ("plan", "create", "destroy", "status") and post:
            body = self._body()
            if body is None:
                return self._json(400, {"error": "That request was not understood."})
            return getattr(self, "_" + name)(body)
        return self._send(404, b"", "text/plain")

    def _target(self, body):
        profile, region = body.get("profile"), body.get("region")
        if not (isinstance(profile, str) and isinstance(region, str) and profile and region
                and len(profile) < 128 and len(region) < 32):
            self._json(400, {"error": "Choose an AWS profile and a region."})
            return None
        return profile, region

    def _need_deploy(self):
        d = self.server.deploy()
        if d is None:
            self._json(503, {"error": "The AWS part of Licit is not installed in this checkout yet."})
        return d

    def _profiles(self):
        cli = which("aws") is not None
        d = self.server.deploy()
        profiles, note = [], None
        if d is None:
            note = "The AWS part of Licit is not installed in this checkout yet."
        else:
            try:
                profiles = list(d.list_profiles())
            except Exception as e:
                note = str(e)[:300]
        self._json(200, {"profiles": profiles, "aws_cli": cli, "aws_module": d is not None,
                         "note": note})

    def _plan(self, body):
        t, d = self._target(body), None
        if t and (d := self._need_deploy()):
            try:
                self._json(200, d.plan(*t))
            except Exception as e:
                self._json(502, {"error": str(e)[:500]})

    def _status(self, body):
        t, d = self._target(body), None
        if t and (d := self._need_deploy()):
            try:
                st = dict(d.status(*t))
                st.pop("owner_link", None)
                self._json(200, st)
            except Exception as e:
                self._json(502, {"error": str(e)[:500]})

    def _start(self, fn):
        jid = self.server.jobs.start(fn)
        if jid is None:
            return self._json(409, {"error": "Another job is already running."})
        self._json(200, {"job": jid})

    def _create(self, body):
        if body.get("confirm") is not True:
            return self._json(400, {"error": "Creating needs your confirmation."})
        t = self._target(body)
        d = t and self._need_deploy()
        if d:
            self._start(lambda ev: d.create(*t, on_event=ev))

    def _destroy(self, body):
        if body.get("confirm_name") != "licit":
            return self._json(400, {"error": "Type licit to confirm removing it."})
        t = self._target(body)
        d = t and self._need_deploy()
        if d:
            def run(ev):
                d.destroy(*t, on_event=ev)
                return {}
            self._start(run)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m licit.setup",
                                 description="Set up your own Licit in your own AWS account.")
    ap.add_argument("--port", type=int, default=0)
    ap.add_argument("--no-open", action="store_true")
    a = ap.parse_args(argv)
    srv = SetupServer(a.port)
    print(f"Licit setup is open at {srv.url}  (Ctrl-C to stop)", flush=True)
    if not a.no_open:
        threading.Timer(0.3, lambda: webbrowser.open(srv.url)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        srv.server_close()
    return 0
