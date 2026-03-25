#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import mimetypes
import os
import shlex
import subprocess
from collections import deque
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent
STATIC_DIR = ROOT / "static"
EVENT_LOG_PATH = ROOT / "nightwatch-events.jsonl"
SNAPSHOT_HISTORY: deque[dict[str, object]] = deque(maxlen=12)
MAX_EVENT_LINES = 200
WATCHED_PORTS = {
    "21": "FTP is rarely needed on a workstation.",
    "22": "SSH is active. Confirm that you intended to expose it.",
    "23": "Telnet should not be exposed.",
    "80": "HTTP service is listening locally.",
    "443": "HTTPS service is listening locally.",
    "445": "SMB deserves a second look.",
    "3306": "MySQL is listening.",
    "3389": "RDP is open.",
    "5432": "Postgres is listening.",
    "5900": "VNC is open.",
    "6379": "Redis is listening.",
    "8080": "Alternate web service is listening.",
}

COMMANDS = {
    "interfaces": ["ip", "-brief", "addr"],
    "neighbors": ["ip", "neigh"],
    "sockets": ["ss", "-tulpn"],
    "devices": ["nmcli", "-t", "-f", "DEVICE,TYPE,STATE,CONNECTION", "device", "status"],
    "routes": ["ip", "route"],
}


def run_command(command: list[str]) -> dict[str, object]:
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
    except FileNotFoundError:
        return {"ok": False, "error": f"Missing command: {command[0]}", "command": command}
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "Timed out", "command": command}

    stdout = completed.stdout.strip()
    stderr = completed.stderr.strip()
    ok = completed.returncode == 0
    return {
        "ok": ok,
        "command": command,
        "exit_code": completed.returncode,
        "stdout": stdout,
        "stderr": stderr,
    }


def parse_interfaces(raw: str) -> list[dict[str, object]]:
    interfaces = []
    for line in raw.splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        interfaces.append(
            {
                "name": parts[0],
                "state": parts[1],
                "addresses": parts[2:],
            }
        )
    return interfaces


def parse_neighbors(raw: str) -> list[dict[str, str]]:
    neighbors = []
    for line in raw.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        neighbor = {"target": parts[0], "device": "", "mac": "", "state": parts[-1]}
        if "dev" in parts:
            neighbor["device"] = parts[parts.index("dev") + 1]
        if "lladdr" in parts:
            neighbor["mac"] = parts[parts.index("lladdr") + 1]
        neighbors.append(neighbor)
    return neighbors


def parse_sockets(raw: str) -> list[dict[str, str]]:
    sockets = []
    lines = raw.splitlines()
    for line in lines[1:]:
        parts = line.split()
        if len(parts) < 6:
            continue
        process = " ".join(parts[6:]) if len(parts) > 6 else ""
        sockets.append(
            {
                "protocol": parts[0],
                "state": parts[1],
                "local": parts[4],
                "peer": parts[5],
                "process": process,
            }
        )
    return sockets


def parse_devices(raw: str) -> list[dict[str, str]]:
    devices = []
    for line in raw.splitlines():
        parts = line.split(":")
        while len(parts) < 4:
            parts.append("")
        devices.append(
            {
                "device": parts[0],
                "type": parts[1],
                "state": parts[2],
                "connection": parts[3],
            }
        )
    return devices


def parse_routes(raw: str) -> list[dict[str, str]]:
    routes = []
    for line in raw.splitlines():
        if not line:
            continue
        parts = line.split()
        route = {"destination": parts[0], "via": "", "dev": ""}
        if "via" in parts:
            route["via"] = parts[parts.index("via") + 1]
        if "dev" in parts:
            route["dev"] = parts[parts.index("dev") + 1]
        routes.append(route)
    return routes


def extract_port(local_address: str) -> str:
    if ":" not in local_address:
        return ""
    suffix = local_address.rsplit(":", 1)[-1]
    return suffix.rstrip("]")


def compute_insights(panels: dict[str, object]) -> dict[str, object]:
    routes_ok = bool(panels["routes"].get("ok", False))
    devices_ok = bool(panels["devices"].get("ok", False))
    sockets_ok = bool(panels["sockets"].get("ok", False))
    routes = list(panels["routes"]["summary"]) if routes_ok else []
    devices = list(panels["devices"]["summary"]) if devices_ok else []
    sockets = list(panels["sockets"]["summary"]) if sockets_ok else []
    watched = []
    notes = []
    failing_panels = [name for name, panel in panels.items() if not panel.get("ok", True)]

    for socket in sockets:
        port = extract_port(str(socket.get("local", "")))
        if port in WATCHED_PORTS:
            watched.append(
                {
                    "port": port,
                    "local": str(socket.get("local", "")),
                    "protocol": str(socket.get("protocol", "")),
                    "note": WATCHED_PORTS[port],
                }
            )

    default_route = next((route for route in routes if route.get("destination") == "default"), None)
    gateway = default_route.get("via", "none") if default_route else ("none" if routes_ok else "unknown")
    primary_device = default_route.get("dev", "unknown") if default_route else "unknown"
    managed_devices = [device for device in devices if "connected" in str(device.get("state", ""))]
    unmanaged_devices = [device for device in devices if "unmanaged" in str(device.get("state", ""))]

    score = 0
    if watched:
        score += min(60, len(watched) * 15)
        notes.append(f"{len(watched)} watched service ports are active.")
    if routes_ok and not default_route:
        score += 20
        notes.append("No default route detected.")
    if failing_panels:
        notes.append(f"{len(failing_panels)} data sources failed to collect.")
    if unmanaged_devices:
        notes.append(f"{len(unmanaged_devices)} device entries are unmanaged.")
    if not notes:
        notes.append("No immediate issues from the quick checks.")

    level = "low"
    if score >= 55:
        level = "high"
    elif score >= 25:
        level = "medium"

    return {
        "threat_score": min(score, 100),
        "threat_level": level,
        "gateway": gateway,
        "primary_device": primary_device,
        "service_count": len(sockets) if sockets_ok else None,
        "watched_ports": watched,
        "connected_devices": len(managed_devices) if devices_ok else None,
        "notes": notes[:4],
    }


def compute_collection(panels: dict[str, object]) -> dict[str, object]:
    failed = []
    for name, panel in panels.items():
        if panel.get("ok", True):
            continue
        failed.append(
            {
                "name": name,
                "error": str(panel.get("error") or panel.get("stderr") or "Unknown error"),
            }
        )

    return {
        "status": "partial" if failed else "healthy",
        "failed_count": len(failed),
        "failed_panels": failed,
    }


def make_keyed_set(items: list[dict[str, object]], keys: tuple[str, ...]) -> set[str]:
    values = set()
    for item in items:
        parts = [str(item.get(key, "")) for key in keys]
        values.add(" | ".join(parts))
    return values


def make_neighbor_index(items: list[dict[str, object]]) -> dict[str, dict[str, object]]:
    index = {}
    for item in items:
        key = " | ".join(
            [
                str(item.get("target", "")),
                str(item.get("device", "")),
                str(item.get("mac", "")),
            ]
        )
        index[key] = item
    return index


def is_meaningful_neighbor_state_change(previous_state: str, current_state: str) -> bool:
    noisy_states = {"STALE", "DELAY", "REACHABLE", "PROBE"}
    if previous_state == current_state:
        return False
    if previous_state in noisy_states and current_state in noisy_states:
        return False
    return True


def build_change_list(
    previous: list[dict[str, object]],
    current: list[dict[str, object]],
    keys: tuple[str, ...],
    label: str,
) -> list[str]:
    previous_set = make_keyed_set(previous, keys)
    current_set = make_keyed_set(current, keys)
    added = sorted(current_set - previous_set)
    removed = sorted(previous_set - current_set)
    changes = [f"+ {label}: {item}" for item in added]
    changes.extend(f"- {label}: {item}" for item in removed)
    return changes


def build_neighbor_change_list(
    previous: list[dict[str, object]],
    current: list[dict[str, object]],
) -> list[str]:
    previous_index = make_neighbor_index(previous)
    current_index = make_neighbor_index(current)
    changes: list[str] = []

    for key in sorted(current_index.keys() - previous_index.keys()):
        item = current_index[key]
        changes.append(
            f"+ neighbor: {item.get('target', '')} | {item.get('device', '')} | {item.get('mac', '')} | {item.get('state', '')}"
        )

    for key in sorted(previous_index.keys() - current_index.keys()):
        item = previous_index[key]
        changes.append(
            f"- neighbor: {item.get('target', '')} | {item.get('device', '')} | {item.get('mac', '')} | {item.get('state', '')}"
        )

    for key in sorted(previous_index.keys() & current_index.keys()):
        previous_item = previous_index[key]
        current_item = current_index[key]
        previous_state = str(previous_item.get("state", ""))
        current_state = str(current_item.get("state", ""))
        if is_meaningful_neighbor_state_change(previous_state, current_state):
            changes.append(
                f"~ neighbor: {current_item.get('target', '')} | {current_item.get('device', '')} | "
                f"{current_item.get('mac', '')} | {previous_state} -> {current_state}"
            )

    return changes


def summarize_changes(
    previous_panels: dict[str, object] | None,
    current_panels: dict[str, object],
) -> dict[str, object]:
    if previous_panels is None:
        return {
            "count": 1,
            "items": ["Initial snapshot captured."],
        }

    changes: list[str] = []
    changes.extend(
        build_change_list(
            list(previous_panels["interfaces"]["summary"]),
            list(current_panels["interfaces"]["summary"]),
            ("name", "state", "addresses"),
            "interface",
        )
    )
    changes.extend(
        build_neighbor_change_list(
            list(previous_panels["neighbors"]["summary"]),
            list(current_panels["neighbors"]["summary"]),
        )
    )
    changes.extend(
        build_change_list(
            list(previous_panels["routes"]["summary"]),
            list(current_panels["routes"]["summary"]),
            ("destination", "via", "dev"),
            "route",
        )
    )
    changes.extend(
        build_change_list(
            list(previous_panels["sockets"]["summary"]),
            list(current_panels["sockets"]["summary"]),
            ("protocol", "state", "local", "peer"),
            "socket",
        )
    )
    changes.extend(
        build_change_list(
            list(previous_panels["devices"]["summary"]),
            list(current_panels["devices"]["summary"]),
            ("device", "type", "state", "connection"),
            "device",
        )
    )

    return {
        "count": len(changes),
        "items": changes[:10] or ["No changes since last snapshot."],
    }


def read_recent_events(limit: int = 12) -> list[dict[str, str]]:
    if not EVENT_LOG_PATH.exists():
        return []

    try:
        lines = EVENT_LOG_PATH.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []

    events: list[dict[str, str]] = []
    for line in lines[-limit:]:
        if not line.strip():
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            continue
        events.append(
            {
                "captured_at": str(payload.get("captured_at", "")),
                "message": str(payload.get("message", "")),
                "level": str(payload.get("level", "info")),
            }
        )
    return list(reversed(events))


def append_events(captured_at: str, changes: dict[str, object]) -> None:
    items = [str(item) for item in changes.get("items", [])]
    if not items:
        return
    if items == ["No changes since last snapshot."]:
        return
    if items == ["Initial snapshot captured."] and EVENT_LOG_PATH.exists():
        try:
            existing_lines = EVENT_LOG_PATH.read_text(encoding="utf-8").splitlines()
        except OSError:
            existing_lines = []
        for line in reversed(existing_lines):
            if not line.strip():
                continue
            try:
                payload = json.loads(line)
            except json.JSONDecodeError:
                continue
            if payload.get("message") == "Initial snapshot captured.":
                return

    entries = []
    for message in items[:10]:
        level = "alert" if str(message).startswith("+") else "info"
        entries.append(
            json.dumps(
                {
                    "captured_at": captured_at,
                    "level": level,
                    "message": str(message),
                }
            )
        )

    existing: list[str] = []
    if EVENT_LOG_PATH.exists():
        try:
            existing = EVENT_LOG_PATH.read_text(encoding="utf-8").splitlines()
        except OSError:
            existing = []

    merged = [line for line in existing if line.strip()]
    if merged and entries:
        try:
            last_payload = json.loads(merged[-1])
        except json.JSONDecodeError:
            last_payload = {}
        if last_payload.get("message") == json.loads(entries[0]).get("message"):
            entries = entries[1:]
    merged.extend(entries)
    merged = merged[-MAX_EVENT_LINES:]

    EVENT_LOG_PATH.write_text("\n".join(merged) + "\n", encoding="utf-8")


def collect_snapshot() -> dict[str, object]:
    raw = {name: run_command(command) for name, command in COMMANDS.items()}
    panels = {
        "interfaces": {
            "summary": parse_interfaces(str(raw["interfaces"].get("stdout", ""))),
            **raw["interfaces"],
        },
        "neighbors": {
            "summary": parse_neighbors(str(raw["neighbors"].get("stdout", ""))),
            **raw["neighbors"],
        },
        "sockets": {
            "summary": parse_sockets(str(raw["sockets"].get("stdout", ""))),
            **raw["sockets"],
        },
        "devices": {
            "summary": parse_devices(str(raw["devices"].get("stdout", ""))),
            **raw["devices"],
        },
        "routes": {
            "summary": parse_routes(str(raw["routes"].get("stdout", ""))),
            **raw["routes"],
        },
    }
    previous_panels = SNAPSHOT_HISTORY[-1]["panels"] if SNAPSHOT_HISTORY else None
    snapshot = {
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "hostname": os.uname().nodename,
        "panels": panels,
        "collection": compute_collection(panels),
        "insights": compute_insights(panels),
        "changes": summarize_changes(previous_panels, panels),
        "history_size": len(SNAPSHOT_HISTORY) + 1,
        "recent_events": [],
    }
    append_events(str(snapshot["captured_at"]), snapshot["changes"])
    snapshot["recent_events"] = read_recent_events()
    SNAPSHOT_HISTORY.append(snapshot)
    return snapshot


class NightwatchHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.handle_request(send_body=True)

    def do_HEAD(self) -> None:
        self.handle_request(send_body=False)

    def handle_request(self, *, send_body: bool) -> None:
        if self.path in {"/", "/index.html"}:
            self.serve_file(STATIC_DIR / "index.html", send_body=send_body)
            return
        if self.path == "/text":
            self.serve_file(STATIC_DIR / "text.html", send_body=send_body)
            return
        if self.path == "/text.js":
            self.serve_file(STATIC_DIR / "text.js", send_body=send_body)
            return
        if self.path == "/text.css":
            self.serve_file(STATIC_DIR / "text.css", send_body=send_body)
            return
        if self.path == "/app.js":
            self.serve_file(STATIC_DIR / "app.js", send_body=send_body)
            return
        if self.path == "/styles.css":
            self.serve_file(STATIC_DIR / "styles.css", send_body=send_body)
            return
        if self.path == "/api/snapshot":
            self.serve_json(collect_snapshot(), send_body=send_body)
            return
        if self.path == "/api/snapshot.json":
            self.serve_json(
                collect_snapshot(),
                as_attachment=True,
                filename="nightwatch-snapshot.json",
                send_body=send_body,
            )
            return
        self.send_error(404, "Not found")

    def log_message(self, fmt: str, *args: object) -> None:
        return

    def serve_json(
        self,
        payload: dict[str, object],
        *,
        as_attachment: bool = False,
        filename: str = "snapshot.json",
        send_body: bool = True,
    ) -> None:
        data = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        if as_attachment:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if send_body:
            self.wfile.write(data)

    def serve_file(self, path: Path, *, send_body: bool = True) -> None:
        if not path.exists():
            self.send_error(404, "Missing file")
            return
        content = path.read_bytes()
        mime_type, _ = mimetypes.guess_type(str(path))
        self.send_response(200)
        self.send_header("Content-Type", mime_type or "application/octet-stream")
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        if send_body:
            self.wfile.write(content)


def main() -> None:
    parser = argparse.ArgumentParser(description="Local Kali Nightwatch dashboard")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8420)
    parser.add_argument("--dump-once", action="store_true")
    args = parser.parse_args()

    if args.dump_once:
        print(json.dumps(collect_snapshot(), indent=2))
        return

    server = ThreadingHTTPServer((args.host, args.port), NightwatchHandler)
    print(
        f"Nightwatch running on http://{args.host}:{args.port} "
        f"using {shlex.join(['python3', 'server.py'])}"
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
