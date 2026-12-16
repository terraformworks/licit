#!/bin/bash
# Licit server self-install. Runs as root on Amazon Linux 2023 (arm64).
# Inferred · Licit aws builder (Claude Opus 5.5), 16 Dec 2026. Contract in licit/V0.md.
# The user data in template.json downloads the public release, checks its SHA-256,
# unpacks it to /opt/licit/app.new and runs this file from there. It can also be re-run
# by hand from /opt/licit/app. Safe to run twice. It never prints the config's contents
# or the values in /etc/licit/bootstrap.env.
set -euo pipefail

LOG=/var/log/licit-bootstrap.log
exec >>"$LOG" 2>&1
umask 022
say() { echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) licit-bootstrap: $*"; }
trap 'say "failed at line $LINENO"' ERR

ENV_FILE=/etc/licit/bootstrap.env
[ -r "$ENV_FILE" ] || { say "missing $ENV_FILE"; exit 1; }
set -a
# shellcheck disable=SC1090
. "$ENV_FILE"
set +a
: "${LICIT_PUBLIC_ORIGIN:?missing in bootstrap.env}"
: "${LICIT_EDGE_SECRET:?missing in bootstrap.env}"
: "${LICIT_OWNER_TOKEN_SHA256:?missing in bootstrap.env}"

APP=/opt/licit/app
VENV=/opt/licit/venv
CONFIG=/etc/licit/config.json
GROUP=licit
USERS="licit-front licit-broker licit-relay licit-console"
# The release root is two folders above this file (<root>/licit/aws/bootstrap.sh).
SRC=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)

say "start (running from $SRC)"
rm -f /var/lib/licit/READY

say "installing Python"
PY=""
for attempt in 1 2 3; do
  for v in 3.13 3.12 3.11; do
    if dnf -y -q install "python$v" "python$v-pip" >/dev/null 2>&1; then PY="python$v"; break; fi
  done
  [ -n "$PY" ] && break
  say "dnf found no Python on try $attempt; trying again shortly"
  sleep 20
done
[ -n "$PY" ] || { say "no suitable Python (3.11 to 3.13) in dnf"; exit 1; }
say "using $PY"

say "making users"
getent group "$GROUP" >/dev/null || groupadd --system "$GROUP"
for u in $USERS; do
  if ! id -u "$u" >/dev/null 2>&1; then
    # Each user keeps its own primary group: serve init shares token files through
    # the console user's primary group, so it must not be the shared group.
    useradd --system --user-group --no-create-home --home-dir /nonexistent \
      --shell /sbin/nologin "$u"
  fi
  usermod -a -G "$GROUP" "$u"
done

say "putting the code in place"
mkdir -p /opt/licit
# The services run as other users and must be able to enter this folder. The first real
# install failed here: the folder was made 0700 and every service died at start.
chmod 0755 /opt /opt/licit
if [ "$SRC" = "$APP.new" ]; then
  chmod -R u=rwX,go=rX "$APP.new"
  rm -rf "$APP.old"
  if [ -d "$APP" ]; then mv "$APP" "$APP.old"; fi
  mv "$APP.new" "$APP"
  rm -rf "$APP.old"
elif [ "$SRC" = "$APP" ]; then
  say "re-run from $APP; leaving the code as it is"
else
  say "run this from $APP.new (fresh release) or $APP (re-run), not $SRC"
  exit 1
fi

say "making the Python environment"
if [ ! -x "$VENV/bin/python" ]; then
  "$PY" -m venv "$VENV"
fi
ok=0
for attempt in 1 2 3; do
  if "$VENV/bin/python" -m pip install --quiet --disable-pip-version-check "cryptography==51.0.1"; then ok=1; break; fi
  say "pip try $attempt failed"
  sleep 15
done
[ "$ok" = 1 ] || { say "could not install cryptography"; exit 1; }

say "writing the config"
mkdir -p /etc/licit
chmod 0755 /etc/licit
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
(umask 077 && cd "$APP" && "$VENV/bin/python" - "$WORK/config.json" <<'PY'
import json, os, sys
from licit import v0config
cfg = v0config.aws_config(
    public_origin=os.environ["LICIT_PUBLIC_ORIGIN"],
    edge_secret=os.environ["LICIT_EDGE_SECRET"],
    owner_token_sha256=os.environ["LICIT_OWNER_TOKEN_SHA256"],
)
text = cfg.to_json()
v0config.from_dict(json.loads(text))  # refuse a config the services would refuse
with open(sys.argv[1], "w", encoding="utf-8") as fh:
    fh.write(text)
PY
)
install -m 0640 -o root -g "$GROUP" "$WORK/config.json" "$CONFIG"
rm -f "$WORK/config.json"

say "running init"
mkdir -p /var/lib/licit
(cd "$APP" && LICIT_CONFIG="$CONFIG" "$VENV/bin/python" -m licit.serve init)

say "setting shared access"
# init keeps /etc/licit private to root; the services run as other users and must be
# able to enter it. Each file inside keeps its own tight owner and mode.
chmod 0755 /etc/licit /var/lib/licit
# v0 limit: the store refuses any database that a group can open, and the console (the
# admin side) must open the front's database. So in v0 the console runs as the front's
# OS user. Neither holds a provider key. The console alone gets the intake token, through
# the licit-console group given to its service only.
chown -R licit-front:licit-front /var/lib/licit/console

say "writing services"
unit() {
  # unit <name> <user> <module args> <read-write paths> <after>
  local name=$1 user=$2 args=$3 rw=$4 after=$5 extra_groups=${6:-}
  cat >"/etc/systemd/system/$name.service" <<EOF
[Unit]
Description=Licit $name
After=network-online.target $after
Wants=network-online.target $after

[Service]
Type=simple
User=$user
Group=$user
SupplementaryGroups=$GROUP $extra_groups
UMask=0077
WorkingDirectory=$APP
Environment=LICIT_CONFIG=$CONFIG
Environment=PYTHONUNBUFFERED=1
ExecStart=$VENV/bin/python $args
Restart=always
RestartSec=3
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=$rw

[Install]
WantedBy=multi-user.target
EOF
}
unit licit-broker  licit-broker  "-m licit.serve broker" "-/var/lib/licit/broker" ""
unit licit-relay   licit-relay   "-m licit.serve relay"  "-/var/lib/licit/relay" ""
unit licit-front   licit-front   "-m licit.serve front"  "-/var/lib/licit/front" "licit-broker.service"
unit licit-console licit-front   "-m licit.console"      "-/var/lib/licit/console -/var/lib/licit/front" "licit-broker.service" "licit-console"

systemctl daemon-reload
for s in licit-broker licit-relay licit-front licit-console; do
  systemctl enable "$s.service" >/dev/null 2>&1
  systemctl restart "$s.service"
done

say "checking the console answers"
ok=0
for try in $(seq 1 30); do
  if curl -fsS -m 3 -o /dev/null http://127.0.0.1:8080/healthz; then ok=1; break; fi
  sleep 2
done
if [ "$ok" != 1 ]; then
  say "the console did not answer on 127.0.0.1:8080; service states follow"
  systemctl --no-pager --lines=5 status licit-broker licit-relay licit-front licit-console || true
  exit 1
fi
date -u +%Y-%m-%dT%H:%M:%SZ >/var/lib/licit/READY
say "done"
