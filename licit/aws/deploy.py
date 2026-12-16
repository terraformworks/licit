"""Install, inspect and remove Licit in the owner's own AWS account.

Inferred · Licit aws builder (Claude Opus 5.5), 16 Dec 2026. Contract in `licit/V0.md`
("AWS install functions"). Everything goes through the `aws` command-line tool via one
seam, `runner(args, *, input=None) -> (returncode, stdout, stderr)`, so tests never
touch AWS. `create` starts the published template (`PUBLISHED_TEMPLATE_URL`, made by
`release.py`) and passes only the owner token's hash; the server downloads the public
release and writes its own settings. No uploads, no bucket. The edge secret is made
inside the template from the stack's id and never passes through here. The owner token
appears only inside `owner_link`. Account ids are cut to their last four digits.
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import subprocess
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
TEMPLATE_PATH = HERE / "template.json"
STACK_NAME = "licit"
PUBLISHED_TEMPLATE_URL = "https://licit-install.s3.ap-southeast-2.amazonaws.com/licit-template.json"
MAX_TEMPLATE_BYTES = 51_200

POLL_S = 10.0
STACK_TIMEOUT_S = 30 * 60
HEALTH_TIMEOUT_S = 10 * 60

Runner = Callable[..., tuple[int, str, str]]
Fetch = Callable[[str, float], tuple[int, bytes]]
OnEvent = Callable[[dict], None]


class DeployError(Exception):
    """A plain-words failure the setup app can show as is."""


# ------------------------------------------------------------------ seams

def make_runner(profile: str | None, region: str | None) -> Runner:
    """The real runner: the `aws` tool with --profile, --region and --output json."""

    def run(args: list[str], *, input: bytes | None = None) -> tuple[int, str, str]:
        cmd = ["aws", *args]
        if profile:
            cmd += ["--profile", profile]
        if region:
            cmd += ["--region", region]
        cmd += ["--output", "json"]
        try:
            proc = subprocess.run(cmd, input=input, capture_output=True, timeout=300)
        except FileNotFoundError:
            return 127, "", "The aws command-line tool is not installed."
        except subprocess.TimeoutExpired:
            return 124, "", "The aws command took too long."
        return (proc.returncode, proc.stdout.decode("utf-8", "replace"),
                proc.stderr.decode("utf-8", "replace"))

    return run


def default_fetch(url: str, timeout: float) -> tuple[int, bytes]:
    req = urllib.request.Request(url, headers={"user-agent": "licit-setup"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (https only)
            return resp.status, resp.read(4096)
    except urllib.error.HTTPError as e:
        return e.code, b""
    except (urllib.error.URLError, OSError, ValueError):
        return 0, b""


# ---------------------------------------------------------------- helpers

_ACCOUNT_RE = re.compile(r"(?<!\d)\d{12}(?!\d)")


def mask_account(text: str) -> str:
    return _ACCOUNT_RE.sub(lambda m: "…" + m.group(0)[-4:], text)


def _scrub(text: str, *secret_values: str) -> str:
    out = mask_account(text or "")
    for s in secret_values:
        if s:
            out = out.replace(s, "[hidden]")
    return out.strip()


def _call(runner: Runner, args: list[str], *, input: bytes | None = None,
          what: str, hide: tuple[str, ...] = ()) -> str:
    rc, out, err = runner(args, input=input)
    if rc != 0:
        reason = _scrub(err, *hide).splitlines()
        raise DeployError(f"Could not {what}: {reason[-1] if reason else 'the aws tool failed.'}")
    return out


def _json(text: str) -> Any:
    try:
        return json.loads(text) if text.strip() else {}
    except json.JSONDecodeError:
        return {}


def _emit(on_event: OnEvent | None, step: str, detail: str, done: bool = False) -> None:
    if on_event:
        on_event({"step": step, "detail": detail, "done": done})


def _describe_stack(runner: Runner, name: str) -> dict | None:
    rc, out, err = runner(["cloudformation", "describe-stacks", "--stack-name", name])
    if rc != 0:
        if "does not exist" in err:
            return None
        raise DeployError("Could not read the stack: " + (_scrub(err).splitlines() or ["unknown error"])[-1])
    stacks = _json(out).get("Stacks") or []
    return stacks[0] if stacks else None


def _outputs(stack: dict) -> dict[str, str]:
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs") or []}


def template_body() -> str:
    body = TEMPLATE_PATH.read_text(encoding="utf-8")
    if len(body.encode("utf-8")) > MAX_TEMPLATE_BYTES:
        raise DeployError("The template is too large to send inline.")
    return body


# Plain words for each piece of the stack.
_PIECES = {
    "Network": "the private network",
    "InternetGateway": "the private network",
    "GatewayAttachment": "the private network",
    "RouteTable": "the private network",
    "InternetRoute": "the private network",
    "SubnetA": "the private network",
    "SubnetB": "the private network",
    "SubnetARoutes": "the private network",
    "SubnetBRoutes": "the private network",
    "ServerRole": "the server's permissions",
    "ServerProfile": "the server's permissions",
    "ServerSecurityGroup": "the firewall",
    "LinkSecurityGroup": "the firewall",
    "ServerIngressFromLink": "the firewall",
    "ServerLaunchTemplate": "the server settings",
    "Server": "the server",
    "Namespace": "the private link",
    "ConsoleService": "the private link",
    "ConsoleInstance": "the private link",
    "Link": "the private link",
    "Api": "the HTTPS address",
    "ConsoleIntegration": "the HTTPS address",
    "DefaultRoute": "the HTTPS address",
    "DefaultStage": "the HTTPS address",
}


def _event_words(ev: dict) -> str | None:
    logical = ev.get("LogicalResourceId", "")
    status = ev.get("ResourceStatus", "")
    if ev.get("ResourceType") == "AWS::CloudFormation::Stack":
        return {
            "CREATE_IN_PROGRESS": "Starting the install…",
            "CREATE_COMPLETE": "Everything in AWS is ready.",
            "ROLLBACK_IN_PROGRESS": "Something failed. Undoing the install…",
            "ROLLBACK_COMPLETE": "The install was undone.",
            "DELETE_IN_PROGRESS": "Removing Licit…",
            "DELETE_COMPLETE": "Licit is removed.",
        }.get(status)
    piece = _PIECES.get(logical, logical)
    if status == "CREATE_IN_PROGRESS":
        return f"Creating {piece}…"
    if status == "CREATE_COMPLETE":
        return f"Created {piece}."
    if status == "DELETE_IN_PROGRESS":
        return f"Removing {piece}…"
    if status == "DELETE_COMPLETE":
        return f"Removed {piece}."
    if status.endswith("_FAILED"):
        return f"Could not make {piece}."
    return None


def _new_events(runner: Runner, name: str, seen: set[str]) -> list[dict]:
    rc, out, _err = runner(["cloudformation", "describe-stack-events", "--stack-name", name])
    if rc != 0:
        return []
    events = _json(out).get("StackEvents") or []
    fresh = [e for e in events if e.get("EventId") not in seen]
    for e in fresh:
        seen.add(e.get("EventId"))
    fresh.reverse()  # AWS lists newest first
    return fresh


def _first_failure(events: list[dict]) -> str:
    for e in events:
        if e.get("ResourceStatus", "").endswith("_FAILED"):
            piece = _PIECES.get(e.get("LogicalResourceId", ""), e.get("LogicalResourceId", "a piece"))
            reason = e.get("ResourceStatusReason") or "no reason given"
            return f"AWS could not make {piece}: {reason}"
    return "AWS stopped the install without naming a reason."


def _wait_stack(runner: Runner, name: str, *, on_event: OnEvent | None, sleep, want: str,
                hide: tuple[str, ...] = ()) -> dict | None:
    seen: set[str] = set()
    history: list[dict] = []
    waited = 0.0
    while True:
        for ev in _new_events(runner, name, seen):
            history.append(ev)
            words = _event_words(ev)
            if words:
                _emit(on_event, "stack", _scrub(words, *hide))
        stack = _describe_stack(runner, name)
        status = stack.get("StackStatus", "") if stack else ("DELETE_COMPLETE" if want == "DELETE_COMPLETE" else "")
        if status == want:
            return stack
        if "ROLLBACK" in status or status.endswith("_FAILED"):
            # One last read so the failed event is in the history.
            history.extend(_new_events(runner, name, seen))
            raise DeployError(_scrub(_first_failure(history), *hide))
        if waited >= STACK_TIMEOUT_S:
            raise DeployError("AWS is taking longer than 30 minutes. Check the stack in the AWS console.")
        sleep(POLL_S)
        waited += POLL_S


# --------------------------------------------------------------- the five

def list_profiles(*, runner: Runner | None = None) -> list[str]:
    run = runner or make_runner(None, None)
    rc, out, _err = run(["configure", "list-profiles"])
    if rc != 0:
        return []
    return [line.strip() for line in out.splitlines() if line.strip()]


RESOURCES = [
    {"type": "One small server (EC2 t4g.small, arm64)",
     "why": "Runs Licit: the console, the front, the broker and the relay."},
    {"type": "A 20 GB encrypted disk", "why": "Holds the code, the safes and the activity log."},
    {"type": "Its own private network (VPC, two subnets, internet gateway)",
     "why": "Keeps Licit apart from anything else in your account. The server can reach out to download "
            "its code and updates, but nothing on the internet can connect in to it."},
    {"type": "An HTTPS address (API Gateway)", "why": "Gives the console a secure web address without a domain."},
    {"type": "A private link (API Gateway VPC link and Cloud Map)",
     "why": "Carries requests from the HTTPS address to the server inside your private network. "
            "That last hop is plain HTTP, but only inside your own network."},
    {"type": "The Licit code (public GitHub release)",
     "why": "The server downloads it and checks its fingerprint before installing. Nothing is uploaded from your computer."},
    {"type": "Firewall rules (security groups)",
     "why": "The server takes connections only from the private link, on the console's port. No port is open to the internet. No SSH."},
    {"type": "A server role (IAM)", "why": "Lets you reach the server through Systems Manager for repair. Nothing else."},
]
MONTHLY_USD = 20.0
COST_NOTE = ("About $20 a month, an estimate: server about $15.50, its public address (for downloads only) "
             "about $3.65, disk about $1.60, the private link about $0.10, the rest pennies.")


def plan(profile: str, region: str, *, runner: Runner | None = None,
         stack_name: str = STACK_NAME) -> dict:
    run = runner or make_runner(profile, region)
    ident = _json(_call(run, ["sts", "get-caller-identity"], what="read your AWS account"))
    account = str(ident.get("Account") or "")
    stack = _describe_stack(run, stack_name)
    return {
        "stack_name": stack_name,
        "region": region,
        "account_hint": account[-4:] if account else "",
        "resources": [dict(r) for r in RESOURCES],
        "monthly_usd": MONTHLY_USD,
        "cost_note": COST_NOTE,
        "already_exists": stack is not None,
    }


def _wait_healthy(console_url: str, *, fetch: Fetch, sleep, on_event: OnEvent | None) -> None:
    url = console_url + "/healthz"
    waited = 0.0
    while True:
        status, body = fetch(url, 10.0)
        if status == 200 and _json(body.decode("utf-8", "replace")).get("ok") is True:
            return
        if waited >= HEALTH_TIMEOUT_S:
            raise DeployError("The server did not come up within 10 minutes. "
                              "Its install logs are /var/log/licit-userdata.log and "
                              "/var/log/licit-bootstrap.log on the server.")
        sleep(POLL_S)
        waited += POLL_S
        if int(waited) % 60 == 0:
            _emit(on_event, "server", "Still installing on the server…")


def create(profile: str, region: str, *, on_event: OnEvent | None = None,
           runner: Runner | None = None, fetch: Fetch | None = None,
           sleep: Callable[[float], None] = time.sleep, stack_name: str = STACK_NAME,
           instance_type: str = "t4g.small", template_url: str = PUBLISHED_TEMPLATE_URL) -> dict:
    run = runner or make_runner(profile, region)
    get = fetch or default_fetch
    if not template_url.startswith("https://"):
        raise DeployError("The template address must start with https://.")

    _emit(on_event, "check", "Checking your AWS account…")
    if _describe_stack(run, stack_name) is not None:
        raise DeployError(f"A Licit install named {stack_name} already exists in {region}. "
                          "Remove it first or open its console.")

    owner_token = secrets.token_urlsafe(32)
    owner_hash = hashlib.sha256(owner_token.encode("utf-8")).hexdigest()
    hide = (owner_token,)

    _emit(on_event, "stack", "Asking AWS to build the server…")
    _call(run, [
        "cloudformation", "create-stack", "--stack-name", stack_name,
        "--template-url", template_url,
        "--capabilities", "CAPABILITY_IAM",
        "--parameters",
        f"ParameterKey=OwnerTokenHash,ParameterValue={owner_hash}",
        f"ParameterKey=InstanceType,ParameterValue={instance_type}",
        "--tags", "Key=Project,Value=licit",
    ], what="start the install", hide=hide)

    stack = _wait_stack(run, stack_name, on_event=on_event, sleep=sleep,
                        want="CREATE_COMPLETE", hide=hide)
    console_url = (_outputs(stack or {}).get("ConsoleUrl") or "").rstrip("/")
    if not console_url.startswith("https://"):
        raise DeployError("The install finished but AWS did not return the console address.")

    _emit(on_event, "server", "The server is downloading and installing Licit. This takes a few minutes…")
    _wait_healthy(console_url, fetch=get, sleep=sleep, on_event=on_event)
    _emit(on_event, "ready", "Licit is running. Opening your console…", done=True)
    return {
        "console_url": console_url,
        "owner_link": console_url + "/#/claim?token=" + owner_token,
        "stack_name": stack_name,
    }


def status(profile: str, region: str, *, runner: Runner | None = None,
           fetch: Fetch | None = None, stack_name: str = STACK_NAME) -> dict:
    run = runner or make_runner(profile, region)
    stack = _describe_stack(run, stack_name)
    if stack is None:
        return {"stack_name": stack_name, "region": region, "exists": False, "status": None,
                "console_url": None, "healthy": False}
    outs = _outputs(stack)
    console_url = (outs.get("ConsoleUrl") or "").rstrip("/") or None
    healthy = False
    if console_url and stack.get("StackStatus") == "CREATE_COMPLETE":
        code, body = (fetch or default_fetch)(console_url + "/healthz", 5.0)
        healthy = code == 200 and _json(body.decode("utf-8", "replace")).get("ok") is True
    return {
        "stack_name": stack_name, "region": region, "exists": True,
        "status": stack.get("StackStatus"), "console_url": console_url,
        "instance_id": outs.get("InstanceId"),
        "healthy": healthy,
    }


def destroy(profile: str, region: str, *, on_event: OnEvent | None = None,
            runner: Runner | None = None, sleep: Callable[[float], None] = time.sleep,
            stack_name: str = STACK_NAME) -> dict:
    run = runner or make_runner(profile, region)
    stack = _describe_stack(run, stack_name)
    if stack is None:
        _emit(on_event, "done", "There is no Licit install here.", done=True)
        return {"stack_name": stack_name, "removed": False}
    _emit(on_event, "stack", "Removing the server and everything with it…")
    _call(run, ["cloudformation", "delete-stack", "--stack-name", stack_name], what="remove the install")
    _wait_stack(run, stack_name, on_event=on_event, sleep=sleep, want="DELETE_COMPLETE")
    _emit(on_event, "done", "Licit is removed from your account.", done=True)
    return {"stack_name": stack_name, "removed": True}
