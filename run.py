"""Entry point for SecureShip Pre-Deployment Security & Misconfiguration Scanner."""

from __future__ import annotations

import argparse
import os
import sys
import webbrowser

from backend.server import start_server


def main() -> None:
    env_port = os.environ.get("PORT")
    default_host = os.environ.get("HOST") or ("0.0.0.0" if env_port else "127.0.0.1")
    default_port = int(env_port) if env_port else 8000

    parser = argparse.ArgumentParser(description="Run SecureShip Pre-Deployment Security Scanner")
    parser.add_argument("--host", default=default_host, help="Bind host (default: 127.0.0.1 locally, 0.0.0.0 when PORT is set)")
    parser.add_argument("--port", type=int, default=default_port, help="Bind port (default: $PORT or 8000)")
    parser.add_argument("--open", action="store_true", help="Open the browser automatically")
    args = parser.parse_args()

    server = start_server(host=args.host, port=args.port)
    url = f"http://{args.host}:{args.port}"
    print(f"SecureShip Mission Control running at {url}")
    print("Press Ctrl+C to stop.")
    sys.stdout.flush()

    if args.open:
        webbrowser.open(url)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down SecureShip...")
        server.shutdown()


if __name__ == "__main__":
    main()
