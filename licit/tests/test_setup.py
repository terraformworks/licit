import json
import subprocess
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from licit.setup.server import SetupServer

GATEWAY = Path(__file__).resolve().parents[2]
LINK = "https://fake.example/owner/FAKE-TOKEN-1"


class FakeDeploy:
    def __init__(self):
        self.gate = threading.Event()
        self.gate.set()

    def list_profiles(self):
        return ["default", "work"]

    def plan(self, profile, region, runner=None):
        return {"stack_name": "licit", "region": region, "account_hint": "1234",
                "resources": [{"type": "EC2", "why": "runs Licit"}], "monthly_usd": 9.5,
                "already_exists": False}

    def status(self, profile, region, runner=None):
        return {"console_url": "https://fake.example", "owner_link": LINK}

    def create(self, profile, region, *, on_event, runner=None):
        on_event({"step": "stack", "detail": "creating", "done": False})
        self.gate.wait(5)
        on_event({"step": "stack", "detail": "made " + LINK, "done": True})
        return {"console_url": "https://fake.example", "owner_link": LINK, "stack_name": "licit"}

    def destroy(self, profile, region, *, on_event, runner=None):
        on_event({"step": "remove", "detail": "ok", "done": True})
        return {}


class SetupTest(unittest.TestCase):
    def setUp(self):
        self.fake = FakeDeploy()
        self.srv = SetupServer(0, deploy_module=self.fake)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.srv.port}"

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def call(self, method, path, body=None, token=True, host=None):
        h = {"content-type": "application/json"}
        if token is True:
            h["x-licit-setup"] = self.srv.token
        elif token:
            h["x-licit-setup"] = token
        if host:
            h["Host"] = host
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=h)
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, r.read(), r.headers
        except urllib.error.HTTPError as e:
            return e.code, e.read(), e.headers

    def js(self, *a, **k):
        code, body, _ = self.call(*a, **k)
        return code, json.loads(body or b"{}")

    def wait_job(self, jid):
        for _ in range(100):
            _, j = self.js("GET", "/api/job/" + jid)
            if j["state"] != "running":
                return j
            time.sleep(0.05)
        self.fail("job did not finish")

    def test_token(self):
        self.assertEqual(self.call("GET", "/api/profiles", token=False)[0], 404)
        self.assertEqual(self.call("GET", "/api/profiles", token="nope")[0], 404)
        self.assertEqual(self.call("GET", "/")[0], 404)
        self.assertEqual(self.call("GET", "/s/wrong/")[0], 404)

    def test_page_and_headers(self):
        code, body, h = self.call("GET", f"/s/{self.srv.token}/", token=False)
        self.assertEqual(code, 200)
        self.assertIn(b"setup.js", body)
        self.assertIn("default-src 'none'", h["Content-Security-Policy"])
        self.assertEqual(h["X-Content-Type-Options"], "nosniff")
        for f in ("setup.js", "setup.css"):
            self.assertEqual(self.call("GET", f"/s/{self.srv.token}/{f}", token=False)[0], 200)

    def test_bad_host(self):
        self.assertEqual(self.call("GET", "/api/profiles", host="evil.example")[0], 403)
        self.assertEqual(self.call("GET", f"/s/{self.srv.token}/", token=False, host="evil.example:80")[0], 403)
        self.assertEqual(self.call("GET", "/api/profiles", host=f"localhost:{self.srv.port}")[0], 200)

    def test_profiles_and_plan(self):
        code, j = self.js("GET", "/api/profiles")
        self.assertEqual(j["profiles"], ["default", "work"])
        self.assertIn("aws_cli", j)
        code, p = self.js("POST", "/api/plan", {"profile": "default", "region": "ap-south-1"})
        self.assertEqual((code, p["region"], p["account_hint"]), (200, "ap-south-1", "1234"))
        self.assertEqual(self.js("POST", "/api/plan", {"profile": "default"})[0], 400)

    def test_status_hides_owner_link(self):
        code, j = self.js("POST", "/api/status", {"profile": "default", "region": "x"})
        self.assertNotIn("owner_link", j)

    def test_create_needs_confirm(self):
        for body in ({"profile": "d", "region": "r"}, {"profile": "d", "region": "r", "confirm": "true"},
                     {"profile": "d", "region": "r", "confirm": 1}):
            self.assertEqual(self.js("POST", "/api/create", body)[0], 400)

    def test_full_create(self):
        code, j = self.js("POST", "/api/create", {"profile": "d", "region": "r", "confirm": True})
        self.assertEqual(code, 200)
        job = self.wait_job(j["job"])
        self.assertEqual(job["state"], "done")
        self.assertEqual([e["step"] for e in job["events"]], ["stack", "stack"])
        self.assertEqual([e["done"] for e in job["events"]], [False, True])
        self.assertEqual(job["result"]["owner_link"], LINK)
        self.assertNotIn(LINK, json.dumps(job["events"]))

    def test_owner_link_not_in_running_job(self):
        self.fake.gate.clear()
        _, j = self.js("POST", "/api/create", {"profile": "d", "region": "r", "confirm": True})
        time.sleep(0.2)
        _, v = self.js("GET", "/api/job/" + j["job"])
        self.assertEqual((v["state"], v["result"]), ("running", None))
        self.assertNotIn("FAKE-TOKEN", json.dumps(v))
        self.fake.gate.set()
        self.wait_job(j["job"])

    def test_second_job_refused(self):
        self.fake.gate.clear()
        body = {"profile": "d", "region": "r", "confirm": True}
        code, j = self.js("POST", "/api/create", body)
        self.assertEqual(code, 200)
        self.assertEqual(self.js("POST", "/api/create", body)[0], 409)
        self.assertEqual(self.js("POST", "/api/destroy", {"profile": "d", "region": "r", "confirm_name": "licit"})[0], 409)
        self.fake.gate.set()
        self.wait_job(j["job"])
        self.assertEqual(self.js("POST", "/api/create", body)[0], 200)

    def test_destroy_needs_name(self):
        self.assertEqual(self.js("POST", "/api/destroy", {"profile": "d", "region": "r"})[0], 400)
        code, j = self.js("POST", "/api/destroy", {"profile": "d", "region": "r", "confirm_name": "licit"})
        self.assertEqual(self.wait_job(j["job"])["state"], "done")

    def test_failed_job(self):
        self.fake.create = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom"))
        _, j = self.js("POST", "/api/create", {"profile": "d", "region": "r", "confirm": True})
        job = self.wait_job(j["job"])
        self.assertEqual((job["state"], job["error"], job["result"]), ("failed", "boom", None))

    def test_no_deploy_module_still_serves(self):
        self.srv.deploy_module = None
        self.srv.deploy = lambda: None
        code, j = self.js("GET", "/api/profiles")
        self.assertEqual(code, 200)
        self.assertFalse(j["aws_module"])

    def test_install_script_syntax(self):
        r = subprocess.run(["sh", "-n", str(GATEWAY / "licit-install.sh")], capture_output=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        r = subprocess.run(["sh", str(GATEWAY / "licit-install.sh"), "--help"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)


if __name__ == "__main__":
    unittest.main()
