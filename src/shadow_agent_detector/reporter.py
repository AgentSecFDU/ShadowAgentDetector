"""Reliable, dependency-free JSON event delivery."""
from __future__ import annotations

import json
import os
import socket
import urllib.error
import urllib.request
import uuid
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class Reporter:
    def __init__(self, url: str | None = None, token: str | None = None, state_dir: str | None = None,
                 *, background: bool = False):
        self.url = url or os.getenv("SHADOW_AGENT_API_URL", "")
        self.token = token or os.getenv("SHADOW_AGENT_API_TOKEN", "")
        root = Path(state_dir or os.getenv("SHADOW_AGENT_STATE_DIR", "~/.shadow-agent-detector")).expanduser()
        self.queue = root / "events.jsonl"
        self.background = background
        self._lock = threading.Lock()
        self._flush_lock = threading.Lock()
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._thread = None
        self.delivery_error: str | None = None
        if background and self.url:
            self._thread = threading.Thread(target=self._deliver, name="shadow-agent-delivery", daemon=True)
            self._thread.start()

    def event(self, event_type: str, agent: dict[str, Any]) -> dict[str, Any]:
        return {
            "event_id": str(uuid.uuid4()), "event_type": event_type,
            "observed_at": datetime.now(timezone.utc).isoformat(), "hostname": socket.gethostname(),
            "agent": {key: value for key, value in agent.items() if key != "score"},
        }

    def submit(self, event: dict[str, Any]) -> bool:
        if not self.url:
            return False
        body = json.dumps(event).encode()
        headers = {"Content-Type": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        try:
            with urllib.request.urlopen(urllib.request.Request(self.url, body, headers), timeout=10) as response:
                return 200 <= response.status < 300
        except (OSError, urllib.error.URLError, urllib.error.HTTPError):
            return False

    def publish(self, event: dict[str, Any]) -> None:
        if not self.url:
            return
        if self.background or not self.submit(event):
            with self._lock:
                self.queue.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
                descriptor = os.open(self.queue, os.O_APPEND | os.O_CREAT | os.O_WRONLY, 0o600)
                with os.fdopen(descriptor, "a", encoding="utf-8") as out:
                    out.write(json.dumps(event) + "\n")
            if self.background:
                self._wake.set()

    def inventory_event(self, event_type: str, payload: dict[str, Any]) -> dict[str, Any]:
        event = self.event(event_type, {})
        event.pop("agent")
        event.update({"schema_version": 2, **payload})
        return event

    def _deliver(self) -> None:
        while not self._stop.is_set():
            self._wake.wait(5)
            self._wake.clear()
            try:
                self._flush_sync()
                self.delivery_error = None
            except OSError as exc:
                self.delivery_error = type(exc).__name__

    def close(self, timeout: float = 1) -> None:
        self._stop.set()
        self._wake.set()
        if self._thread:
            self._thread.join(timeout)

    def flush(self) -> None:
        if self.background:
            self._wake.set()
        else:
            self._flush_sync()

    def _flush_sync(self) -> None:
        if not self.url or not self.queue.exists():
            return
        with self._flush_lock:
            with self._lock:
                with self.queue.open(encoding="utf-8") as stream:
                    batch = []
                    for _, line in zip(range(100), stream):
                        batch.append(line.rstrip("\n"))
            delivered = set()
            for line in batch:
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not self.submit(event):
                    break  # preserve order and avoid one timeout per queued event
                delivered.add(line)
            if not delivered:
                return
            with self._lock:
                temporary = self.queue.with_suffix(".tmp")
                descriptor = os.open(temporary, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
                with self.queue.open(encoding="utf-8") as source, os.fdopen(descriptor, "w", encoding="utf-8") as out:
                    for line in source:
                        if line.rstrip("\n") not in delivered:
                            out.write(line)
                temporary.replace(self.queue)
