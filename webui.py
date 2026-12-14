#!/usr/bin/env python3
"""Lightweight persistent Liquid Glass WebUI server for hfsync.

Zero external web-framework dependencies (stdlib ThreadingHTTPServer, ~15 MB RSS),
HMAC-signed HttpOnly session cookies, PBKDF2-SHA256 password hashing, full REST
API for HF / HTTP / BitComet BT / Multi-WebDAV management, and systemd service
installer for 24/7 VPS persistence.
"""

from __future__ import annotations

import atexit
import base64
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import threading
import time
import uuid
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, unquote, urlparse

import requests

APP_DIR = Path(__file__).resolve().parent
ASSETS_DIR = APP_DIR / "webui_assets"
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

import hfsync
from bitcomet_client import (
    BitCometClient,
    clear_runtime,
    find_free_port,
    read_active_runtime,
    write_runtime,
)
from bt_egress_guard import restore_bt_firewall
from trackers import fetch_trackers
from webdav_client import WebDAVClient

logger = logging.getLogger(__name__)

SESSION_COOKIE_NAME = "hfsync_session"
SESSION_TTL = 7 * 24 * 3600  # 7 days
MAX_BODY_BYTES = 16 * 1024 * 1024  # 16 MiB (allows .torrent upload)


# ---------------------------------------------------------------------------
# Password & Session Cookie Security
# ---------------------------------------------------------------------------

def hash_password(password: str, salt_hex: Optional[str] = None) -> str:
    salt = bytes.fromhex(salt_hex) if salt_hex else os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100_000)
    return f"pbkdf2_sha256${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        scheme, salt_hex, expected_hex = stored_hash.split("$", 2)
        if scheme != "pbkdf2_sha256":
            return False
        candidate = hash_password(password, salt_hex).split("$", 2)[2]
        return hmac.compare_digest(candidate, expected_hex)
    except Exception:
        return False


def ensure_web_auth(
    username: Optional[str] = None,
    password: Optional[str] = None,
    host: Optional[str] = None,
    port: Optional[int] = None,
) -> Tuple[Dict[str, Any], Optional[str]]:
    """Ensure web credentials & signing secret exist in config.json.

    Returns (web_config_dict, newly_generated_plaintext_password_or_None).
    """
    cfg = hfsync.load_config()
    web = cfg.setdefault("web", {})
    changed = False
    generated_pass: Optional[str] = None

    if not web.get("secret"):
        web["secret"] = secrets.token_hex(32)
        changed = True
    if host:
        web["host"] = host
        changed = True
    elif not web.get("host"):
        web["host"] = "0.0.0.0"
        changed = True
    if port:
        web["port"] = int(port)
        changed = True
    elif not web.get("port"):
        web["port"] = 8765
        changed = True

    if username:
        web["user"] = username
        changed = True
    elif not web.get("user"):
        web["user"] = "admin"
        changed = True

    if password:
        web["pass_hash"] = hash_password(password)
        changed = True
    elif not web.get("pass_hash"):
        generated_pass = secrets.token_urlsafe(12)
        web["pass_hash"] = hash_password(generated_pass)
        changed = True

    if changed:
        hfsync.save_config(cfg)
    return web, generated_pass


def _sign_session(username: str, secret: str, exp: int) -> str:
    payload = f"{username}:{exp}"
    sig = hmac.new(secret.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    raw = f"{payload}:{sig}".encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii")


def _verify_session(token: str, secret: str) -> Optional[str]:
    try:
        decoded = base64.urlsafe_b64decode(token.encode("ascii")).decode("utf-8")
        username, exp_str, sig = decoded.rsplit(":", 2)
        exp = int(exp_str)
        if exp < time.time():
            return None
        expected = hmac.new(
            secret.encode("utf-8"),
            f"{username}:{exp_str}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        if hmac.compare_digest(sig, expected):
            return username
    except Exception:
        pass
    return None


# ---------------------------------------------------------------------------
# System Telemetry Helpers
# ---------------------------------------------------------------------------

def _get_ram_info() -> Optional[Dict[str, int]]:
    meminfo = Path("/proc/meminfo")
    if not meminfo.exists():
        return None
    try:
        data: Dict[str, int] = {}
        for line in meminfo.read_text(encoding="utf-8").splitlines():
            parts = line.split()
            if len(parts) >= 2:
                key = parts[0].rstrip(":")
                if key in ("MemTotal", "MemAvailable"):
                    data[key] = int(parts[1]) // 1024
        if "MemTotal" in data:
            return {
                "total_mb": data["MemTotal"],
                "avail_mb": data.get("MemAvailable", 0),
            }
    except Exception:
        pass
    return None


def _get_network_interfaces() -> List[Dict[str, Any]]:
    if os.name == "nt":
        return []
    ifaces: Dict[str, Dict[str, Any]] = {}
    net_dir = Path("/sys/class/net")
    if net_dir.exists():
        try:
            for p in sorted(net_dir.iterdir()):
                if p.name == "lo":
                    continue
                ifaces[p.name] = {"name": p.name, "ipv4": [], "ipv6": []}
        except OSError:
            pass

    if shutil.which("ip"):
        for family, flag in (("ipv4", "-4"), ("ipv6", "-6")):
            try:
                out = subprocess.check_output(
                    ["ip", flag, "-o", "addr", "show", "scope", "global"],
                    stderr=subprocess.DEVNULL,
                    text=True,
                    timeout=3,
                )
                for line in out.splitlines():
                    parts = line.split()
                    if len(parts) >= 4:
                        dev = parts[1]
                        addr = parts[3].split("/")[0]
                        if dev == "lo":
                            continue
                        entry = ifaces.setdefault(
                            dev, {"name": dev, "ipv4": [], "ipv6": []}
                        )
                        if addr not in entry[family]:
                            entry[family].append(addr)
            except Exception:
                pass
    return list(ifaces.values())


def _build_overview() -> Dict[str, Any]:
    cfg = hfsync.load_config()
    temp_dir = cfg.get("temp_dir") or None
    check_path = temp_dir if (temp_dir and os.path.exists(temp_dir)) else "/tmp"
    if not os.path.exists(check_path):
        check_path = str(Path.home())

    usage = shutil.disk_usage(check_path)
    total_gb = usage.total / (1024**3)
    free_gb = usage.free / (1024**3)
    used_pct = ((usage.total - usage.free) / usage.total * 100.0) if usage.total else 0.0
    policy = hfsync.compute_auto_disk_policy(temp_dir)

    jobs = hfsync._list_jobs()
    running = sum(1 for j in jobs if hfsync._is_pid_running(int(j.get("pid", 0))))

    return {
        "disk": {
            "total_gb": round(total_gb, 2),
            "free_gb": round(free_gb, 2),
            "used_pct": round(used_pct, 1),
            "policy": policy,
        },
        "ram": _get_ram_info(),
        "jobs": {"total": len(jobs), "running": running},
        "engines": {
            "aria2c": bool(shutil.which("aria2c")),
            "bitcometd": bool(shutil.which("bitcometd") or shutil.which("BitComet")),
        },
        "bt_engine": (cfg.get("bt") or {}).get("engine", "bitcomet"),
        "interfaces": _get_network_interfaces(),
    }


def _list_jobs_enriched() -> List[Dict[str, Any]]:
    out = []
    for job in hfsync._list_jobs():
        pid = int(job.get("pid", 0))
        item = dict(job)
        item["running"] = hfsync._is_pid_running(pid)
        item["last_log"] = hfsync._last_log_line(job.get("log_file", ""))
        out.append(item)
    return out


# ---------------------------------------------------------------------------
# Temporary BitComet Reverse Proxy Manager
# ---------------------------------------------------------------------------

BITCOMET_API_PREFIXES = (
    "/api_v2/",
    "/api/webui/",
    "/api/device_token/",
    "/api/footer_status/",
    "/api/task/",
    "/api/config/",
    "/api/global_logs/",
    "/api/statistics_list/",
    "/api/flow_graph/",
    "/api/notifications/",
    "/api/cometid/",
)

_HOP_BY_HOP_HEADERS = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "content-encoding",
    "content-length",
}


def is_bitcomet_api_path(path: str) -> bool:
    return any(path.startswith(p) for p in BITCOMET_API_PREFIXES)


class BitCometProxyManager:
    """Manages an on-demand temporary BitComet WebUI reverse proxy session."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._active = False
        self._mode = "managed"  # managed | external
        self._target_url = ""
        self._username = "admin"
        self._password = ""
        self._app_version = ""
        self._synced_trackers = 0
        self._proc: Optional[subprocess.Popen] = None
        self._expires_at: float = 0.0  # 0 = manual stop only
        self._timer: Optional[threading.Timer] = None
        atexit.register(self.stop)

    def _cancel_timer_locked(self) -> None:
        if self._timer is not None:
            self._timer.cancel()
            self._timer = None

    def _schedule_expiry_locked(self, ttl_seconds: float) -> None:
        self._cancel_timer_locked()
        if ttl_seconds > 0:
            self._expires_at = time.time() + ttl_seconds
            t = threading.Timer(ttl_seconds, self.stop)
            t.daemon = True
            t.start()
            self._timer = t
        else:
            self._expires_at = 0.0

    def _check_alive_locked(self) -> None:
        if not self._active:
            return
        if self._expires_at and time.time() >= self._expires_at:
            self._stop_locked()
            return
        if self._mode == "managed" and self._proc is not None and self._proc.poll() is not None:
            self._stop_locked()

    def _stop_locked(self) -> None:
        self._cancel_timer_locked()
        self._active = False
        self._target_url = ""
        self._expires_at = 0.0
        self._app_version = ""
        self._synced_trackers = 0
        if self._proc is not None:
            proc = self._proc
            self._proc = None
            clear_runtime(expected_pid=proc.pid)
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()

    def status(self) -> Dict[str, Any]:
        cfg = hfsync.load_config()
        bt = cfg.get("bt") or {}
        ext_url = str(bt.get("bitcomet_url") or "").strip()
        with self._lock:
            self._check_alive_locked()
            if self._active:
                rem = max(0, int(self._expires_at - time.time())) if self._expires_at else 0
                return {
                    "active": True,
                    "mode": self._mode,
                    "target_url": self._target_url,
                    "username": self._username,
                    "password": self._password,
                    "app_version": self._app_version,
                    "synced_trackers": self._synced_trackers,
                    "pid": self._proc.pid if self._proc is not None else None,
                    "expires_at": self._expires_at,
                    "remaining_seconds": rem,
                    "external_configured": bool(ext_url),
                    "bitcometd_installed": bool(shutil.which("bitcometd") or shutil.which("BitComet")),
                }
            # Auto-attach to an already-running background BT job's bitcometd!
            rt = read_active_runtime()
            if rt and rt.get("url"):
                return {
                    "active": True,
                    "mode": "attached",
                    "target_url": str(rt["url"]),
                    "username": str(rt.get("username") or "admin"),
                    "password": str(rt.get("password") or ""),
                    "app_version": str(rt.get("app_version") or ""),
                    "synced_trackers": int(rt.get("synced_trackers") or 0),
                    "pid": rt.get("pid"),
                    "expires_at": 0,
                    "remaining_seconds": 0,
                    "external_configured": bool(ext_url),
                    "bitcometd_installed": True,
                }
            return {
                "active": False,
                "mode": self._mode,
                "target_url": "",
                "username": "",
                "password": "",
                "app_version": "",
                "synced_trackers": 0,
                "pid": None,
                "expires_at": 0,
                "remaining_seconds": 0,
                "external_configured": bool(ext_url),
                "bitcometd_installed": bool(shutil.which("bitcometd") or shutil.which("BitComet")),
            }

    def start(
        self,
        ttl_minutes: int = 30,
        mode: str = "managed",
        username: Optional[str] = None,
        password: Optional[str] = None,
    ) -> Dict[str, Any]:
        cfg = hfsync.load_config()
        bt = cfg.get("bt") or {}
        ext_url = str(bt.get("bitcomet_url") or "").strip().rstrip("/")

        with self._lock:
            self._check_alive_locked()
            if self._active:
                if ttl_minutes >= 0:
                    self._schedule_expiry_locked(ttl_minutes * 60)
                return self._status_snapshot_locked(bool(ext_url))

            # If a background BT task already spawned bitcometd, attach to it instead of duplicating!
            if mode != "external":
                rt = read_active_runtime()
                if rt and rt.get("url"):
                    return {
                        "active": True,
                        "mode": "attached",
                        "target_url": str(rt["url"]),
                        "username": str(rt.get("username") or "admin"),
                        "password": str(rt.get("password") or ""),
                        "app_version": str(rt.get("app_version") or ""),
                        "synced_trackers": int(rt.get("synced_trackers") or 0),
                        "pid": rt.get("pid"),
                        "expires_at": 0,
                        "remaining_seconds": 0,
                        "external_configured": bool(ext_url),
                    }

            if mode == "external" and ext_url:
                target_url = ext_url
                u = username or str(bt.get("bitcomet_user") or "admin")
                p = password if password is not None else str(bt.get("bitcomet_pass") or "")
                proc = None
            else:
                bc_bin = shutil.which("bitcometd") or shutil.which("BitComet")
                if not bc_bin:
                    raise RuntimeError(
                        "未检测到本地无头 bitcometd，请先安装 BitComet 或配置外部 bitcomet_url。"
                    )
                port = find_free_port()
                target_url = f"http://127.0.0.1:{port}"
                u = username or "admin"
                p = password or secrets.token_urlsafe(10)
                env = dict(os.environ)
                env["BITCOMET_WEBUI_PORT"] = str(port)
                env["WEBUI_PORT"] = str(port)
                env["BITCOMET_WEBUI_USERNAME"] = u
                env["WEBUI_USERNAME"] = u
                env["BITCOMET_WEBUI_PASSWORD"] = p
                env["WEBUI_PASSWORD"] = p
                cmd = [bc_bin, "--webui_port", str(port), "--non_singleton"]
                proc = subprocess.Popen(
                    cmd,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    env=env,
                )
                mode = "managed"

            try:
                client = BitCometClient(base_url=target_url, username=u, password=p, timeout=8)
                client.wait_ready(timeout=20.0)
                about = client.about()
                app_ver = str((about.get("about_info") or {}).get("app_version", ""))
            except Exception as exc:
                if proc is not None and proc.poll() is None:
                    proc.terminate()
                raise RuntimeError(f"启动或连接 BitComet WebUI 失败: {exc}") from exc

            # Automatically sync trackerslist.com into BitComet's native tracker config
            synced_count = 0
            preset = str(bt.get("tracker_preset") or "best")
            custom_tr_url = str(bt.get("tracker_url") or "")
            if preset != "none" or custom_tr_url:
                try:
                    tr_list = fetch_trackers(
                        preset=preset if preset != "none" else "best",
                        custom_url=custom_tr_url or None,
                        cache_dir=hfsync.CACHE_DIR,
                    )
                    sub_url = custom_tr_url or f"https://cf.trackerslist.com/{preset}.txt"
                    synced_count = client.sync_tracker_list(tr_list, update_url=sub_url)
                    logger.info(
                        "[bc-proxy] Auto-synced %d trackers into BitComet (%s).",
                        synced_count,
                        sub_url,
                    )
                except Exception as exc:
                    logger.warning("[bc-proxy] Auto-sync trackerslist warning: %s", exc)

            self._active = True
            self._mode = mode
            self._target_url = target_url
            self._username = u
            self._password = p
            self._app_version = app_ver
            self._synced_trackers = synced_count
            self._proc = proc
            self._schedule_expiry_locked(max(0, int(ttl_minutes)) * 60)
            if proc is not None:
                write_runtime(
                    {
                        "url": target_url,
                        "port": int(target_url.rsplit(":", 1)[-1]),
                        "username": u,
                        "password": p,
                        "pid": proc.pid,
                        "owner": "bc_proxy",
                        "app_version": app_ver,
                        "synced_trackers": synced_count,
                        "started_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                    }
                )
            logger.info(
                "[bc-proxy] Started temporary BitComet reverse proxy (%s -> %s, ttl=%sm)",
                mode,
                target_url,
                ttl_minutes,
            )
            return self._status_snapshot_locked(bool(ext_url))

    def _status_snapshot_locked(self, ext_configured: bool) -> Dict[str, Any]:
        rem = max(0, int(self._expires_at - time.time())) if (self._active and self._expires_at) else 0
        return {
            "active": self._active,
            "mode": self._mode,
            "target_url": self._target_url,
            "username": self._username,
            "password": self._password,
            "app_version": self._app_version,
            "synced_trackers": self._synced_trackers,
            "pid": self._proc.pid if self._proc is not None else None,
            "expires_at": self._expires_at,
            "remaining_seconds": rem,
            "external_configured": ext_configured,
        }

    def extend(self, minutes: int = 30) -> Dict[str, Any]:
        with self._lock:
            self._check_alive_locked()
            if not self._active:
                raise RuntimeError("当前没有运行中的临时 BitComet 反代")
            base = max(time.time(), self._expires_at) if self._expires_at else time.time()
            new_ttl = max(60.0, (base - time.time()) + minutes * 60)
            self._schedule_expiry_locked(new_ttl)
            return self._status_snapshot_locked(False)

    def stop(self) -> None:
        with self._lock:
            if self._active or self._proc is not None:
                logger.info("[bc-proxy] Stopping temporary BitComet reverse proxy.")
            self._stop_locked()

    def sync_trackers_now(self, trackers: List[str], update_url: str) -> int:
        with self._lock:
            self._check_alive_locked()
            if self._active:
                target_url, u, p = self._target_url, self._username, self._password
            else:
                rt = read_active_runtime()
                if not rt or not rt.get("url"):
                    return 0
                target_url = str(rt["url"])
                u = str(rt.get("username") or "admin")
                p = str(rt.get("password") or "")
        client = BitCometClient(base_url=target_url, username=u, password=p, timeout=10)
        count = client.sync_tracker_list(trackers, update_url=update_url)
        with self._lock:
            if self._active:
                self._synced_trackers = count
        return count

    def get_upstream(self) -> Optional[str]:
        with self._lock:
            self._check_alive_locked()
            if self._active:
                return self._target_url
            rt = read_active_runtime()
            if rt and rt.get("url"):
                return str(rt["url"])
            return None


_BC_PROXY = BitCometProxyManager()


# ---------------------------------------------------------------------------
# HTTP Request Handler
# ---------------------------------------------------------------------------

def make_handler(auth_disabled: bool = False):
    class WebUIHandler(BaseHTTPRequestHandler):
        server_version = "hfsync-webui/1.0"

        def log_message(self, format, *args):
            logger.debug("%s - %s", self.address_string(), format % args)

        def _send_json(
            self,
            obj: Any,
            status: int = 200,
            extra_headers: Optional[Dict[str, str]] = None,
        ) -> None:
            raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def _send_html(self, html_bytes: bytes) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html_bytes)))
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            self.wfile.write(html_bytes)

        def _read_json(self) -> Dict[str, Any]:
            cl = int(self.headers.get("Content-Length", "0"))
            if cl > MAX_BODY_BYTES:
                raise ValueError("Request body too large")
            if cl <= 0:
                return {}
            raw = self.rfile.read(cl)
            return json.loads(raw.decode("utf-8"))

        def _current_user(self) -> Optional[str]:
            if auth_disabled:
                return "admin"
            cookie_hdr = self.headers.get("Cookie", "")
            if not cookie_hdr:
                return None
            cookie = SimpleCookie()
            cookie.load(cookie_hdr)
            morsel = cookie.get(SESSION_COOKIE_NAME)
            if not morsel:
                return None
            web = hfsync.load_config().get("web") or {}
            secret = web.get("secret", "")
            if not secret:
                return None
            return _verify_session(morsel.value, secret)

        def _require_auth(self) -> Optional[str]:
            user = self._current_user()
            if not user:
                self._send_json({"error": "Unauthorized"}, status=401)
                return None
            return user

        def _proxy_to_bitcomet(self, method: str) -> None:
            upstream = _BC_PROXY.get_upstream()
            if not upstream:
                if self.path == "/webui" or self.path.startswith("/webui/"):
                    self.send_response(302)
                    self.send_header("Location", "/bitcomet")
                    self.end_headers()
                    return
                self._send_json({"error": "临时 BitComet 反代未启动，请前往 /bitcomet 开启"}, status=503)
                return

            target = f"{upstream.rstrip('/')}{self.path}"
            req_headers: Dict[str, str] = {}
            for k, v in self.headers.items():
                lk = k.lower()
                if lk in _HOP_BY_HOP_HEADERS or lk in ("host", "cookie", "origin", "referer"):
                    continue
                req_headers[k] = v

            body_bytes = None
            cl = int(self.headers.get("Content-Length", "0") or "0")
            if cl > 0:
                if cl > MAX_BODY_BYTES:
                    self._send_json({"error": "Request body too large"}, status=413)
                    return
                body_bytes = self.rfile.read(cl)

            try:
                resp = requests.request(
                    method=method,
                    url=target,
                    headers=req_headers,
                    data=body_bytes,
                    allow_redirects=False,
                    timeout=(10, 60),
                )
            except Exception as exc:
                self._send_json({"error": f"BitComet 上游连接失败: {exc}"}, status=502)
                return

            raw = resp.content
            self.send_response(resp.status_code)
            for k, v in resp.headers.items():
                if k.lower() in _HOP_BY_HOP_HEADERS:
                    continue
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            if method != "HEAD" and raw:
                self.wfile.write(raw)

        def do_OPTIONS(self) -> None:
            path = urlparse(self.path).path
            if path == "/webui" or path.startswith("/webui/") or is_bitcomet_api_path(path):
                if not self._require_auth():
                    return
                self._proxy_to_bitcomet("OPTIONS")
                return
            self.send_response(204)
            self.end_headers()

        def do_HEAD(self) -> None:
            path = urlparse(self.path).path
            if path == "/webui" or path.startswith("/webui/"):
                if not self._current_user():
                    self.send_response(302)
                    self.send_header("Location", "/bitcomet")
                    self.end_headers()
                    return
                self._proxy_to_bitcomet("HEAD")
                return
            self.send_response(404)
            self.end_headers()

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)

            if path in ("/", "/index.html"):
                index_file = ASSETS_DIR / "index.html"
                if not index_file.exists():
                    self._send_json({"error": "index.html missing"}, status=500)
                    return
                self._send_html(index_file.read_bytes())
                return

            if path in ("/bitcomet", "/bitcomet/"):
                bc_file = ASSETS_DIR / "bitcomet.html"
                if not bc_file.exists():
                    self._send_json({"error": "bitcomet.html missing"}, status=500)
                    return
                self._send_html(bc_file.read_bytes())
                return

            if path.startswith("/assets/"):
                fname = os.path.basename(path[len("/assets/") :])
                asset_path = ASSETS_DIR / fname
                if not fname or not asset_path.is_file():
                    self._send_json({"error": "Asset not found"}, status=404)
                    return
                ctype = (
                    "text/css; charset=utf-8"
                    if fname.endswith(".css")
                    else "application/javascript; charset=utf-8"
                    if fname.endswith(".js")
                    else "application/octet-stream"
                )
                raw = asset_path.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Cache-Control", "no-cache")
                self.end_headers()
                self.wfile.write(raw)
                return

            if path == "/webui" or path.startswith("/webui/"):
                if not self._current_user():
                    self.send_response(302)
                    self.send_header("Location", "/bitcomet")
                    self.end_headers()
                    return
                if path == "/webui":
                    self.send_response(302)
                    self.send_header("Location", "/webui/")
                    self.end_headers()
                    return
                self._proxy_to_bitcomet("GET")
                return

            if is_bitcomet_api_path(path):
                if not self._require_auth():
                    return
                self._proxy_to_bitcomet("GET")
                return

            if path == "/api/auth/me":
                user = self._require_auth()
                if user:
                    self._send_json({"username": user})
                return

            if not self._require_auth():
                return

            try:
                if path == "/api/bc-proxy/status":
                    self._send_json(_BC_PROXY.status())
                    return

                if path == "/api/overview":
                    self._send_json(_build_overview())
                    return

                if path == "/api/jobs":
                    self._send_json({"jobs": _list_jobs_enriched()})
                    return

                m_log = re.match(r"^/api/jobs/([^/]+)/logs$", path)
                if m_log:
                    job_name = hfsync._safe_job_name(unquote(m_log.group(1)))
                    lines_n = min(1000, max(10, int((qs.get("lines") or ["150"])[0])))
                    matched = [j for j in hfsync._list_jobs() if j.get("job_name") == job_name]
                    log_path = Path(matched[0]["log_file"]) if matched else hfsync._job_log_path(job_name)
                    if not log_path.exists():
                        self._send_json({"content": "", "log_file": str(log_path)})
                        return
                    lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
                    self._send_json(
                        {
                            "content": "\n".join(lines[-lines_n:]),
                            "log_file": str(log_path),
                        }
                    )
                    return

                if path == "/api/davs":
                    cfg = hfsync.load_config()
                    masked_davs = {}
                    for name, node in (cfg.get("webdavs") or {}).items():
                        copy_n = dict(node)
                        copy_n["pass"] = hfsync._mask_secret(copy_n.get("pass", ""))
                        masked_davs[name] = copy_n
                    self._send_json(
                        {
                            "webdavs": masked_davs,
                            "default_webdavs": cfg.get("default_webdavs") or [],
                        }
                    )
                    return

                if path == "/api/config":
                    cfg = hfsync.load_config()
                    safe = json.loads(json.dumps(cfg))
                    safe.pop("web", None)
                    if safe.get("hf_token"):
                        safe["hf_token"] = hfsync._mask_secret(safe["hf_token"], keep=4)
                    if isinstance(safe.get("bt"), dict):
                        if safe["bt"].get("bitcomet_pass"):
                            safe["bt"]["bitcomet_pass"] = hfsync._mask_secret(safe["bt"]["bitcomet_pass"])
                        if safe["bt"].get("bitcomet_token"):
                            safe["bt"]["bitcomet_token"] = hfsync._mask_secret(safe["bt"]["bitcomet_token"], keep=4)
                    for node in (safe.get("webdavs") or {}).values():
                        if node.get("pass"):
                            node["pass"] = hfsync._mask_secret(node["pass"])
                    self._send_json(safe)
                    return

                self._send_json({"error": "Not found"}, status=404)
            except Exception as exc:
                logger.exception("GET %s failed", path)
                self._send_json({"error": str(exc)}, status=500)

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path

            if is_bitcomet_api_path(path):
                if not self._require_auth():
                    return
                self._proxy_to_bitcomet("POST")
                return

            try:
                body = self._read_json()
            except Exception as exc:
                self._send_json({"error": f"Invalid JSON: {exc}"}, status=400)
                return

            if path == "/api/auth/login":
                web, _ = ensure_web_auth()
                u = str(body.get("username", "")).strip()
                p = str(body.get("password", ""))
                if u == web.get("user") and verify_password(p, web.get("pass_hash", "")):
                    exp = int(time.time()) + SESSION_TTL
                    tok = _sign_session(u, web["secret"], exp)
                    cookie_val = (
                        f"{SESSION_COOKIE_NAME}={tok}; Path=/; HttpOnly; "
                        f"SameSite=Lax; Max-Age={SESSION_TTL}"
                    )
                    self._send_json(
                        {"ok": True, "username": u},
                        extra_headers={"Set-Cookie": cookie_val},
                    )
                else:
                    self._send_json({"error": "用户名或密码错误"}, status=401)
                return

            if path == "/api/auth/logout":
                self._send_json(
                    {"ok": True},
                    extra_headers={
                        "Set-Cookie": f"{SESSION_COOKIE_NAME}=; Path=/; HttpOnly; Max-Age=0"
                    },
                )
                return

            if not self._require_auth():
                return

            try:
                # ---- Multi-WebDAV APIs ----
                if path == "/api/davs":
                    name = str(body.get("name", "")).strip()
                    url = str(body.get("url", "")).strip().rstrip("/")
                    if not name or name.lower() == "all" or not url:
                        self._send_json({"error": "节点别名与 URL 必填，且别名不能为 all"}, status=400)
                        return
                    cfg = hfsync.load_config()
                    webdavs = cfg.setdefault("webdavs", {})
                    existing = webdavs.get(name, {})
                    new_pass = body.get("pass")
                    webdavs[name] = {
                        "url": url,
                        "user": str(body.get("user", "")),
                        "pass": new_pass if (new_pass is not None and new_pass != "") else existing.get("pass", ""),
                        "remote_base": str(body.get("remote_base", "")),
                        "verify_ssl": bool(body.get("verify_ssl", True)),
                    }
                    defaults: List[str] = list(cfg.get("default_webdavs") or [])
                    if body.get("is_default"):
                        if name not in defaults:
                            defaults.append(name)
                    else:
                        defaults = [n for n in defaults if n != name]
                    if not defaults and webdavs:
                        defaults = [name]
                    cfg["default_webdavs"] = defaults
                    hfsync.save_config(cfg)
                    self._send_json({"ok": True, "name": name})
                    return

                if path == "/api/davs/default":
                    cfg = hfsync.load_config()
                    webdavs = cfg.get("webdavs") or {}
                    names = [n for n in (body.get("names") or []) if n in webdavs]
                    cfg["default_webdavs"] = names
                    hfsync.save_config(cfg)
                    self._send_json({"ok": True, "default_webdavs": names})
                    return

                if path == "/api/davs/test":
                    cfg = hfsync.load_config()
                    webdavs = cfg.get("webdavs") or {}
                    req_names = body.get("names") or list(webdavs.keys())
                    results = []
                    for name in req_names:
                        node = webdavs.get(name)
                        if not node:
                            results.append({"name": name, "ok": False, "error": "节点不存在"})
                            continue
                        client = WebDAVClient(
                            base_url=node["url"],
                            username=node.get("user") or None,
                            password=node.get("pass") or None,
                            verify_ssl=bool(node.get("verify_ssl", True)),
                            connect_timeout=12,
                            read_timeout=12,
                        )
                        try:
                            client.check_connection()
                            results.append({"name": name, "ok": True})
                        except Exception as exc:
                            results.append({"name": name, "ok": False, "error": str(exc)})
                    self._send_json({"results": results})
                    return

                # ---- Global Config Update ----
                if path == "/api/config":
                    cfg = hfsync.load_config()
                    if body.get("hf_endpoint"):
                        cfg["hf_endpoint"] = str(body["hf_endpoint"]).strip()
                    if body.get("hf_token"):
                        cfg["hf_token"] = str(body["hf_token"]).strip()
                    if body.get("aria2_connections"):
                        cfg["aria2_connections"] = int(body["aria2_connections"])
                    if body.get("aria2_splits"):
                        cfg["aria2_splits"] = int(body["aria2_splits"])
                    if isinstance(body.get("bt"), dict):
                        bt = cfg.setdefault("bt", dict(hfsync.DEFAULT_CONFIG["bt"]))
                        b_in = body["bt"]
                        for k in ("engine", "bitcomet_url", "bitcomet_user", "interface", "ip_mode", "proxy", "tracker_preset", "tracker_url"):
                            if k in b_in and b_in[k] is not None:
                                bt[k] = str(b_in[k])
                        if b_in.get("bitcomet_pass"):
                            bt["bitcomet_pass"] = str(b_in["bitcomet_pass"])
                        if b_in.get("bitcomet_token"):
                            bt["bitcomet_token"] = str(b_in["bitcomet_token"])
                        for bk in ("strict_ip", "require_egress", "require_crypto", "disable_dht"):
                            if bk in b_in:
                                bt[bk] = bool(b_in[bk])
                    hfsync.save_config(cfg)
                    self._send_json({"ok": True})
                    return

                # ---- Temporary BitComet Reverse Proxy Control ----
                if path == "/api/bc-proxy/start":
                    res = _BC_PROXY.start(
                        ttl_minutes=int(body.get("ttl_minutes", 30)),
                        mode=str(body.get("mode") or "managed"),
                        username=body.get("username") or None,
                        password=body.get("password") or None,
                    )
                    self._send_json(res)
                    return

                if path == "/api/bc-proxy/extend":
                    res = _BC_PROXY.extend(minutes=int(body.get("minutes", 30)))
                    self._send_json(res)
                    return

                if path == "/api/bc-proxy/stop":
                    st = _BC_PROXY.status()
                    if st.get("active") and st.get("mode") == "attached":
                        self._send_json(
                            {
                                "error": "当前 BitComet 实例正被后台 BT 下载任务使用中（共享同一实例）；如需停止，请前往「后台任务」停止对应 BT 任务。"
                            },
                            status=409,
                        )
                        return
                    _BC_PROXY.stop()
                    self._send_json({"ok": True, "active": False})
                    return

                # ---- BT Utilities ----
                if path == "/api/bt/trackers/refresh":
                    cfg = hfsync.load_config()
                    bt = cfg.get("bt") or {}
                    preset = body.get("preset") or bt.get("tracker_preset", "best")
                    custom_url = str(bt.get("tracker_url") or "")
                    if preset == "none":
                        preset = "best"
                    tr = fetch_trackers(
                        preset=preset,
                        custom_url=custom_url or None,
                        cache_dir=hfsync.CACHE_DIR,
                        force_refresh=True,
                    )
                    sub_url = custom_url or f"https://cf.trackerslist.com/{preset}.txt"
                    bc_synced = 0
                    try:
                        bc_synced = _BC_PROXY.sync_trackers_now(tr, sub_url)
                        if bc_synced == 0 and bt.get("bitcomet_url"):
                            ext_c = BitCometClient(
                                base_url=str(bt["bitcomet_url"]),
                                username=str(bt.get("bitcomet_user") or "admin"),
                                password=str(bt.get("bitcomet_pass") or ""),
                                device_token=bt.get("bitcomet_token") or None,
                                timeout=10,
                            )
                            bc_synced = ext_c.sync_tracker_list(tr, update_url=sub_url)
                    except Exception as exc:
                        logger.warning("Push refreshed trackers to BitComet warning: %s", exc)
                    self._send_json(
                        {
                            "ok": True,
                            "preset": preset,
                            "count": len(tr),
                            "bitcomet_synced": bc_synced,
                            "sample": tr[:10],
                        }
                    )
                    return

                if path == "/api/bt/restore":
                    cleaned = restore_bt_firewall()
                    msg = (
                        f"已清理残留防火墙规则: {', '.join(cleaned)}"
                        if cleaned
                        else "当前无残留 HFSYNC_BT_GUARD 规则，网络状态已正常。"
                    )
                    self._send_json({"ok": True, "cleaned": cleaned, "message": msg})
                    return

                # ---- Job Control ----
                m_stop = re.match(r"^/api/jobs/([^/]+)/stop$", path)
                if m_stop:
                    job_name = hfsync._safe_job_name(unquote(m_stop.group(1)))
                    matched = [j for j in hfsync._list_jobs() if j.get("job_name") == job_name]
                    if not matched:
                        self._send_json({"error": "任务不存在"}, status=404)
                        return
                    pid = int(matched[0].get("pid", 0))
                    if hfsync._is_pid_running(pid):
                        os.kill(pid, signal.SIGINT)
                    if matched[0].get("kind") == "bt":
                        restore_bt_firewall()
                    self._send_json({"ok": True, "job_name": job_name})
                    return

                # ---- Task Launchers (HF / HTTP / BT) ----
                if path == "/api/tasks/hf":
                    target = str(body.get("target", "")).strip()
                    if not target:
                        self._send_json({"error": "请填写 Hugging Face 仓库地址或 Repo ID"}, status=400)
                        return
                    repo_id, _, project_name = hfsync.parse_hf_target(target, body.get("repo_type"))
                    argv = ["pull", target]
                    davs = body.get("davs") or []
                    if davs:
                        argv.extend(["-d", ",".join(davs)])
                    if body.get("repo_type"):
                        argv.extend(["--repo-type", body["repo_type"]])
                    if body.get("revision"):
                        argv.extend(["--revision", body["revision"]])
                    if body.get("mode"):
                        argv.extend(["--mode", body["mode"]])
                    if body.get("remote_dir"):
                        argv.extend(["--remote-dir", body["remote_dir"]])
                    if body.get("overwrite"):
                        argv.append("--overwrite")
                    for pat in body.get("include") or []:
                        argv.extend(["--include", pat])
                    for pat in body.get("exclude") or []:
                        argv.extend(["--exclude", pat])
                    rc = hfsync.main(argv)
                    if rc != 0:
                        self._send_json({"error": f"启动任务失败 (exit {rc})，请确认已配置 WebDAV 节点"}, status=400)
                        return
                    self._send_json({"ok": True, "job_name": hfsync._safe_job_name(project_name), "repo_id": repo_id})
                    return

                if path == "/api/tasks/http":
                    urls = [u.strip() for u in (body.get("urls") or []) if u and u.strip()]
                    if not urls:
                        self._send_json({"error": "请至少填写一个 HTTP/HTTPS 链接"}, status=400)
                        return
                    argv = ["http"]
                    davs = body.get("davs") or []
                    if davs:
                        argv.extend(["-d", ",".join(davs)])
                    if body.get("name"):
                        argv.extend(["--name", body["name"]])
                    if body.get("filename"):
                        argv.extend(["--filename", body["filename"]])
                    if body.get("referer"):
                        argv.extend(["--referer", body["referer"]])
                    if body.get("max_speed"):
                        argv.extend(["--max-speed", body["max_speed"]])
                    if body.get("mode"):
                        argv.extend(["--mode", body["mode"]])
                    for h in body.get("headers") or []:
                        argv.extend(["-H", h])
                    argv.extend(urls)
                    job_label = hfsync._infer_http_job_name(urls, body.get("name"), body.get("filename"))
                    rc = hfsync.main(argv)
                    if rc != 0:
                        self._send_json({"error": f"启动 HTTP 任务失败 (exit {rc})"}, status=400)
                        return
                    self._send_json({"ok": True, "job_name": hfsync._safe_job_name(f"http_{job_label}")})
                    return

                if path == "/api/tasks/bt":
                    source = str(body.get("source", "")).strip()
                    torrent_b64 = body.get("torrent_b64")
                    explicit_name = body.get("name")
                    if torrent_b64:
                        uploads_dir = hfsync.CONFIG_DIR / "uploads"
                        uploads_dir.mkdir(parents=True, exist_ok=True)
                        orig = os.path.basename(str(body.get("torrent_name") or "upload.torrent"))
                        saved = uploads_dir / f"{uuid.uuid4().hex[:8]}_{orig}"
                        saved.write_bytes(base64.b64decode(torrent_b64))
                        source = str(saved)
                        if not explicit_name:
                            explicit_name = Path(orig).stem
                    if not source:
                        self._send_json({"error": "请填写磁力链接或上传 .torrent 文件"}, status=400)
                        return
                    proj = hfsync.infer_bt_project_name(source, explicit_name)
                    argv = ["bt", "pull", source]
                    davs = body.get("davs") or []
                    if davs:
                        argv.extend(["-d", ",".join(davs)])
                    if body.get("bt_engine"):
                        argv.extend(["--bt-engine", body["bt_engine"]])
                    if explicit_name:
                        argv.extend(["--name", explicit_name])
                    if body.get("bt_interface"):
                        argv.extend(["--bt-interface", body["bt_interface"]])
                    if body.get("ip_mode"):
                        argv.extend(["--ip-mode", body["ip_mode"]])
                    if body.get("tracker_preset"):
                        argv.extend(["--tracker-preset", body["tracker_preset"]])
                    for pat in body.get("include") or []:
                        argv.extend(["--include", pat])
                    rc = hfsync.main(argv)
                    if rc != 0:
                        self._send_json({"error": f"启动 BT 任务失败 (exit {rc})"}, status=400)
                        return
                    self._send_json({"ok": True, "job_name": hfsync._safe_job_name(f"bt_{proj}")})
                    return

                self._send_json({"error": "Not found"}, status=404)
            except Exception as exc:
                logger.exception("POST %s failed", path)
                self._send_json({"error": str(exc)}, status=500)

        def do_DELETE(self) -> None:
            if not self._require_auth():
                return
            path = urlparse(self.path).path
            try:
                m_dav = re.match(r"^/api/davs/([^/]+)$", path)
                if m_dav:
                    name = unquote(m_dav.group(1))
                    cfg = hfsync.load_config()
                    webdavs = cfg.get("webdavs") or {}
                    if name not in webdavs:
                        self._send_json({"error": "节点不存在"}, status=404)
                        return
                    del webdavs[name]
                    cfg["default_webdavs"] = [n for n in (cfg.get("default_webdavs") or []) if n != name]
                    hfsync.save_config(cfg)
                    self._send_json({"ok": True})
                    return

                m_job = re.match(r"^/api/jobs/([^/]+)$", path)
                if m_job:
                    job_name = hfsync._safe_job_name(unquote(m_job.group(1)))
                    meta_p = hfsync._job_meta_path(job_name)
                    if meta_p.exists():
                        meta = json.loads(meta_p.read_text(encoding="utf-8"))
                        if hfsync._is_pid_running(int(meta.get("pid", 0))):
                            self._send_json({"error": "任务仍在运行中，请先停止"}, status=400)
                            return
                        log_p = Path(meta.get("log_file", ""))
                        meta_p.unlink(missing_ok=True)
                        # Only delete log inside hfsync jobs dir
                        if log_p.exists() and log_p.parent == hfsync.JOBS_DIR:
                            log_p.unlink(missing_ok=True)
                    self._send_json({"ok": True})
                    return

                self._send_json({"error": "Not found"}, status=404)
            except Exception as exc:
                logger.exception("DELETE %s failed", path)
                self._send_json({"error": str(exc)}, status=500)

    return WebUIHandler


def serve_webui(
    host: Optional[str] = None,
    port: Optional[int] = None,
    username: Optional[str] = None,
    password: Optional[str] = None,
    auth_disabled: bool = False,
) -> int:
    web, gen_pass = ensure_web_auth(username=username, password=password, host=host, port=port)
    bind_host = host or web.get("host", "0.0.0.0")
    bind_port = int(port or web.get("port", 8765))

    server = ThreadingHTTPServer((bind_host, bind_port), make_handler(auth_disabled=auth_disabled))
    print("=" * 60)
    print(f"  hfsync Liquid Glass WebUI running on http://{bind_host}:{bind_port}")
    print(f"  用户名: {web['user']}")
    if gen_pass:
        print(f"  初始随机密码: {gen_pass}")
        print("  (请妥善保存，随时可用 `hfsync web password <新密码>` 修改)")
    print("=" * 60)
    sys.stdout.flush()

    def _on_sig(signum, _frame):
        threading.Thread(target=server.shutdown, daemon=True).start()

    import threading

    signal.signal(signal.SIGINT, _on_sig)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _on_sig)

    try:
        server.serve_forever()
    finally:
        _BC_PROXY.stop()
        server.server_close()
    return 0


def install_systemd_service(
    host: str = "0.0.0.0",
    port: int = 8765,
    username: Optional[str] = None,
    password: Optional[str] = None,
) -> int:
    """Install and enable `/etc/systemd/system/hfsync-web.service` for 24/7 WebUI."""
    if os.name == "nt" or not shutil.which("systemctl"):
        print("错误：systemd 服务安装仅支持带 systemd 的 Linux 系统。", file=sys.stderr)
        return 1

    web, gen_pass = ensure_web_auth(username=username, password=password, host=host, port=port)
    service_path = Path("/etc/systemd/system/hfsync-web.service")
    exec_cmd = f"{sys.executable} -u {APP_DIR / 'webui.py'} --host {host} --port {port}"
    unit = f"""[Unit]
Description=hfsync Liquid Glass WebUI
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory={APP_DIR}
Environment=PYTHONUNBUFFERED=1
ExecStart={exec_cmd}
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
"""
    service_path.write_text(unit, encoding="utf-8")
    subprocess.check_call(["systemctl", "daemon-reload"])
    subprocess.check_call(["systemctl", "enable", "--now", "hfsync-web.service"])

    print("=" * 60)
    print("  常驻服务 hfsync-web.service 已启动并设为开机自启！")
    print(f"  访问地址: http://<你的VPS_IP>:{port}")
    print(f"  登录用户: {web['user']}")
    if gen_pass:
        print(f"  初始密码: {gen_pass}")
    elif password:
        print("  密码: (已更新为你指定的密码)")
    print("  查看状态: systemctl status hfsync-web.service")
    print("=" * 60)
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(prog="hfsync-web", description="hfsync Liquid Glass WebUI")
    parser.add_argument("--host", default=None)
    parser.add_argument("--port", type=int, default=None)
    parser.add_argument("--user", default=None)
    parser.add_argument("--password", default=None)
    parser.add_argument("--no-auth", action="store_true", help="仅限本地调试：跳过登录认证")
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%H:%M:%S",
    )
    return serve_webui(
        host=args.host,
        port=args.port,
        username=args.user,
        password=args.password,
        auth_disabled=args.no_auth,
    )


if __name__ == "__main__":
    sys.exit(main())
