"""Single-command launcher for ChronoTrace."""

from __future__ import annotations

import os
import sys

from werkzeug.serving import run_simple

# Ensure project root is importable
ROOT = os.path.dirname(os.path.abspath(__file__))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from backend.server import create_app


def main() -> None:
    host = os.getenv("HOST", "127.0.0.1")
    port = int(os.getenv("PORT", "5055"))
    app = create_app()
    print("=" * 64)
    print("  CHRONOTRACE — AI Alibi & Timeline Contradiction Engine")
    print(f"  Dashboard: http://{host}:{port}")
    print(f"  API Docs : http://{host}:{port}/api/health")
    print("=" * 64)
    run_simple(host, port, app, use_debugger=False, use_reloader=False, threaded=True)


if __name__ == "__main__":
    main()
