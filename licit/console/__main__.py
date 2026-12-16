"""Run the Licit console: `python -m licit.console` (config from env `LICIT_CONFIG`)."""

from __future__ import annotations

import signal
import sys
import threading

from .. import v0config
from .app import make_server


def main() -> int:
    cfg = v0config.load()
    server = make_server(cfg)

    def _stop(*_):
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    print(f"licit-console: listening on {cfg.console_bind}:{cfg.console_port} ({cfg.mode})",
          file=sys.stderr, flush=True)
    try:
        server.serve_forever()
    finally:
        server.server_close()
        server.console.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
