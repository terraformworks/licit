"""Build a Licit release: the code bundle and the template that installs it.

Inferred · Licit aws builder (Claude Opus 5.5), 16 Dec 2026.

    python -m licit.aws.release --version v0.1.0 --out DIR

writes `DIR/licit.tar.gz` (reproducible, see `package.py`) and `DIR/licit-template.json`,
a copy of `template.json` whose `ReleaseUrl` and `ReleaseSha256` default to this version's
download address and the bundle's SHA-256. It makes no network calls. Uploading the bundle
to the GitHub release and the template to the public install bucket is a separate step.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

from . import package

HERE = Path(__file__).resolve().parent
TEMPLATE_PATH = HERE / "template.json"
RELEASE_PREFIX = "https://github.com/terraformworks/licit/releases/download/"
BUNDLE_NAME = "licit.tar.gz"
TEMPLATE_NAME = "licit-template.json"
MAX_TEMPLATE_BYTES = 51_200
_VERSION_RE = re.compile(r"^v\d+\.\d+\.\d+([.-][0-9A-Za-z.-]+)?$")


def release_url(version: str) -> str:
    return f"{RELEASE_PREFIX}{version}/{BUNDLE_NAME}"


def stamped_template(version: str, digest: str, *, template_path: Path = TEMPLATE_PATH) -> str:
    """The template text with release defaults for this version. Raises ValueError if bad."""
    if not _VERSION_RE.match(version):
        raise ValueError("version must look like v0.1.0")
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ValueError("digest must be 64 lowercase hex characters")
    t = json.loads(template_path.read_text(encoding="utf-8"))
    params = t["Parameters"]
    url = release_url(version)
    if not re.fullmatch(params["ReleaseUrl"]["AllowedPattern"].strip("^$"), url):
        raise ValueError("the release address does not fit the template's own pattern")
    params["ReleaseUrl"]["Default"] = url
    params["ReleaseSha256"]["Default"] = digest
    text = json.dumps(t, indent=1, ensure_ascii=False) + "\n"
    if len(text.encode("utf-8")) > MAX_TEMPLATE_BYTES:
        raise ValueError("the template is larger than CloudFormation accepts inline")
    return text


def build(version: str, out_dir: str | Path) -> dict:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    bundle = package.build(out / BUNDLE_NAME)
    digest = package.sha256(bundle)
    template = out / TEMPLATE_NAME
    template.write_text(stamped_template(version, digest), encoding="utf-8")
    return {"bundle": str(bundle), "template": str(template), "sha256": digest,
            "release_url": release_url(version)}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m licit.aws.release", description=__doc__.splitlines()[0])
    ap.add_argument("--version", required=True, help="release tag, for example v0.1.0")
    ap.add_argument("--out", required=True, help="folder to write licit.tar.gz and licit-template.json")
    args = ap.parse_args(argv)
    try:
        r = build(args.version, args.out)
    except ValueError as e:
        print(f"release: {e}", file=sys.stderr)
        return 2
    print(f"bundle:   {r['bundle']}")
    print(f"template: {r['template']}")
    print(f"sha256:   {r['sha256']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
