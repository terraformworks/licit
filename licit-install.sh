#!/bin/sh
# Starts the Licit setup page on this computer. Run it from the gateway folder.
# It opens a page in your browser that installs Licit into your own AWS account.
# It never asks for a key. It uses the AWS sign-in already on this computer.
set -eu

case "${1:-}" in
  -h|--help)
    echo "licit-install.sh: starts the Licit setup page on this computer (127.0.0.1 only)."
    echo "It installs Licit into your own AWS account when you press Create. It never asks for a key."
    echo "Needs uv, or python3 3.11+ with cryptography. Extra options go to: python -m licit.setup"
    exit 0 ;;
esac

cd "$(dirname "$0")"

if command -v uv >/dev/null 2>&1; then
  exec uv run --no-project --with cryptography==51.0.1 python -m licit.setup "$@"
fi

if command -v python3 >/dev/null 2>&1 \
  && python3 -c 'import sys, cryptography; sys.exit(0 if sys.version_info >= (3, 11) else 1)' 2>/dev/null; then
  exec python3 -m licit.setup "$@"
fi

echo "Licit setup needs either uv (https://docs.astral.sh/uv/) or python3 3.11+ with cryptography." >&2
echo "Install uv, then run this again." >&2
exit 1
