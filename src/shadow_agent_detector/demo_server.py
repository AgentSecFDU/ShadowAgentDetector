"""Local API receiver and live browser view for detector testing only."""
from __future__ import annotations

import argparse
import hmac
import json
import os
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


# 仅保留最近的事件，避免长时间联调时内存无限增长
MAX_EVENTS = 1000
EVENTS: deque[dict] = deque(maxlen=MAX_EVENTS)
# 可选的 Bearer Token；设置后 POST 需携带与检测器一致的 Authorization 头
TOKEN = os.getenv("SHADOW_AGENT_API_TOKEN", "")


PAGE = b"""<!doctype html><meta charset=utf-8><title>Shadow Agent Detector</title>
<style>body{font:14px system-ui;margin:2rem;max-width:1000px}pre{background:#111;color:#d6ffd6;padding:1rem;white-space:pre-wrap}small{color:#666}</style>
<h1>Shadow Agent Detector - local test receiver</h1><p id=status>Waiting for events...</p><pre id=events></pre>
<script>async function refresh(){let r=await fetch('/events');let e=await r.json();status.textContent=`${e.length} event(s)`;events.textContent=JSON.stringify(e,null,2)}refresh();setInterval(refresh,1000)</script>"""


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/events":
            body = json.dumps(list(EVENTS)).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
        elif self.path == "/":
            body = PAGE
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
        else:
            self.send_error(404)
            return
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if self.path != "/v1/agent-detections":
            self.send_error(404)
            return
        if TOKEN and not hmac.compare_digest(self.headers.get("Authorization", ""), f"Bearer {TOKEN}"):
            self.send_error(401, "invalid token")
            return
        try:
            event = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        except (ValueError, TypeError):
            self.send_error(400, "invalid JSON")
            return
        EVENTS.append(event)
        print(json.dumps(event), flush=True)
        self.send_response(204)
        self.end_headers()

    def log_message(self, *_):
        pass


def main() -> None:
    parser = argparse.ArgumentParser(description="Run a local Shadow Agent Detector test API and live web view.")
    parser.add_argument("--port", type=int, default=8787)
    args = parser.parse_args()
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"Open http://127.0.0.1:{args.port} to view events.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.server_close()


if __name__ == "__main__":
    main()
