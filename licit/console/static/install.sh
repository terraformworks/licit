#!/bin/sh
# Install the `licit` command on the computer where your agents work.
#
#   curl -fsSL <your Licit address>/install.sh | sh
#
# Licit v0 (16 Dec 2026). This script never asks for a key and never edits an
# agent's settings. It writes one small file: ~/.local/bin/licit.
#
# It keeps a copy of the Licit code in ~/.local/share/licit/src, fetched with git
# from https://github.com/terraformworks/licit. To use a copy you already have, set
# LICIT_SRC to its top folder.
#
# Optional: your Licit address, used in the next-steps text, either as the first
# argument (`curl -fsSL <address>/install.sh | sh -s -- <address>`) or in LICIT_ORIGIN.

set -eu

ORIGIN="${1:-${LICIT_ORIGIN:-<your Licit address>}}"
BIN_DIR="${HOME}/.local/bin"
TARGET="${BIN_DIR}/licit"

say() { printf '%s\n' "$*"; }

REPO_URL="https://github.com/terraformworks/licit"
SRC="${LICIT_SRC:-}"
if [ -z "$SRC" ]; then
  if [ -f "$PWD/licit/cli.py" ]; then
    SRC="$PWD"
  else
    SRC="${HOME}/.local/share/licit/src"
    if ! command -v git >/dev/null 2>&1; then
      say "Licit needs git to fetch its code, and git was not found. Nothing was installed."
      exit 1
    fi
    if [ -d "$SRC/.git" ]; then
      say "Updating the Licit code in $SRC"
      git -C "$SRC" pull --ff-only --quiet || say "Could not update; keeping the copy that is there."
    else
      say "Fetching the Licit code into $SRC"
      mkdir -p "$(dirname "$SRC")"
      git clone --depth 1 --quiet "$REPO_URL" "$SRC"
    fi
  fi
fi

if [ ! -f "$SRC/licit/cli.py" ]; then
  say "The folder $SRC does not hold the Licit code. Nothing was installed."
  exit 1
fi

SRC=$(cd "$SRC" && pwd)

RUNNER=""
if command -v uv >/dev/null 2>&1; then
  RUNNER="uv"
else
  for py in python3.13 python3.12 python3.11 python3; do
    if command -v "$py" >/dev/null 2>&1; then
      if "$py" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' 2>/dev/null; then
        if "$py" -c 'import cryptography' 2>/dev/null; then
          RUNNER=$(command -v "$py")
          break
        fi
      fi
    fi
  done
fi

if [ -z "$RUNNER" ]; then
  say "Licit needs either uv (https://docs.astral.sh/uv/) or Python 3.11 or newer"
  say "with the 'cryptography' package. Neither was found. Nothing was installed."
  exit 1
fi

mkdir -p "$BIN_DIR"
TMP="${TARGET}.tmp.$$"
{
  printf '#!/bin/sh\n'
  printf '# Written by the Licit installer. Runs the licit command from %s\n' "$SRC"
  printf 'LICIT_SRC=%s\n' "'$SRC'"
  printf '[ -f "$LICIT_SRC/licit/cli.py" ] || { echo "licit: code folder $LICIT_SRC is missing" >&2; exit 5; }\n'
  printf 'export PYTHONPATH="$LICIT_SRC${PYTHONPATH:+:$PYTHONPATH}"\n'
  if [ "$RUNNER" = "uv" ]; then
    printf 'exec uv run --quiet --no-project --with cryptography==51.0.1 python -m licit.cli "$@"\n'
  else
    printf 'exec %s -m licit.cli "$@"\n' "'$RUNNER'"
  fi
} > "$TMP"
chmod 755 "$TMP"
mv "$TMP" "$TARGET"

say "Installed: $TARGET"
case ":${PATH}:" in
  *":${BIN_DIR}:"*) ;;
  *)
    say ""
    say "~/.local/bin is not on your PATH. Add this line to your shell profile, then open a new terminal:"
    say "  export PATH=\"\$HOME/.local/bin:\$PATH\""
    ;;
esac
say ""
say "Next:"
say "  licit login --url ${ORIGIN}"
say "  claude mcp add licit -- licit mcp"
say ""
say "The first command shows a code. Approve it on the Agents page of your Licit console."
