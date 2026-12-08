#!/usr/bin/env python3
"""ssh-unique-key web UI entry point.

Runs on the system python3 (>= 3.10). Stdlib only — no venv, no pip,
no first-run setup (ARCHITECTURE.md §8).
"""
import argparse
import sys
import threading
import webbrowser

# ruff assumes 3.10; this guard is what tells someone on an older Python.
if sys.version_info < (3, 10):  # noqa: UP036
    sys.exit("ssh-ui requires Python 3.10 or newer")

from ssh_ui import HOST, auth, server


def main():
    parser = argparse.ArgumentParser(description="SSH UI server")
    parser.add_argument("--port", type=int, help="port to listen on (default: random)")
    parser.add_argument("--no-browser", action="store_true",
                        help="do not open a browser window")
    args = parser.parse_args()

    port = args.port or server.free_port()
    try:
        httpd = server.make_server(port)
    except OSError as e:
        sys.exit(f"Cannot bind {HOST}:{port}: {e}")

    url = f"http://{HOST}:{port}/?token={auth.AUTH_TOKEN}"
    print(f"Starting SSH UI on {HOST}:{port}")
    print("=" * 50)
    print(" SSH UI authenticated URL:")
    print(f" {url}")
    print("=" * 50)

    if not args.no_browser:
        threading.Timer(1.0, webbrowser.open, args=[url]).start()

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.")
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
