"""Headless BitComet (bitcometd) WebUI v2 API client & tracker injector.

Implements BitComet's WebUI v2 JSON protocol (v2.09+), including the RNCryptor v3
login authentication packet (AES-256-CBC + HMAC-SHA256 via `cryptography` with an
automatic `openssl` CLI fallback so zero extra C-extensions are strictly required).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import platform
import shutil
import socket
import subprocess
import time
import uuid
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import quote

import requests

logger = logging.getLogger(__name__)

PBKDF2_ITERATIONS = 10000
PBKDF2_KEY_LENGTH = 32
SALT_LEN = 8
IV_LEN = 16


class BitCometAPIError(RuntimeError):
    """Raised when BitComet WebUI API returns an error."""

    def __init__(
        self, message: str, error_code: str = "", payload: Optional[dict] = None
    ) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.payload = payload or {}


def _pkcs7_pad(data: bytes, block_size: int = 16) -> bytes:
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len] * pad_len)


def _aes_256_cbc_encrypt(plaintext: bytes, key: bytes, iv: bytes) -> bytes:
    """Encrypt with AES-256-CBC + PKCS#7 padding using cryptography or openssl."""
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

        cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
        enc = cipher.encryptor()
        return enc.update(_pkcs7_pad(plaintext)) + enc.finalize()
    except ImportError:
        pass

    openssl = shutil.which("openssl")
    if openssl:
        proc = subprocess.run(
            [
                openssl,
                "enc",
                "-aes-256-cbc",
                "-K",
                key.hex(),
                "-iv",
                iv.hex(),
            ],
            input=plaintext,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True,
        )
        return proc.stdout

    raise RuntimeError(
        "BitComet WebUI login requires either Python 'cryptography' "
        "(`pip install cryptography` / `apt install python3-cryptography`) "
        "or the 'openssl' CLI."
    )


def build_bitcomet_auth_packet(
    username: str, password: str, client_id: str
) -> str:
    """Build BitComet's RNCryptor v3 base64 authentication token."""
    plaintext = json.dumps(
        {"username": username, "password": password},
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    salt_enc = os.urandom(SALT_LEN)
    salt_hmac = os.urandom(SALT_LEN)
    iv = os.urandom(IV_LEN)

    secret = client_id.encode("utf-8")
    enc_key = hashlib.pbkdf2_hmac(
        "sha1", secret, salt_enc, PBKDF2_ITERATIONS, dklen=PBKDF2_KEY_LENGTH
    )
    hmac_key = hashlib.pbkdf2_hmac(
        "sha1", secret, salt_hmac, PBKDF2_ITERATIONS, dklen=PBKDF2_KEY_LENGTH
    )
    ciphertext = _aes_256_cbc_encrypt(plaintext, enc_key, iv)
    packet = b"\x03\x01" + salt_enc + salt_hmac + iv + ciphertext
    mac = hmac.new(hmac_key, packet, hashlib.sha256).digest()
    return base64.b64encode(packet + mac).decode("ascii")


def inject_trackers_into_magnet(magnet_uri: str, trackers: Iterable[str]) -> str:
    """Append tracker URLs as `&tr=...` parameters to a magnet URI (deduplicated)."""
    existing = magnet_uri
    out = magnet_uri
    for tr in trackers:
        tr = tr.strip()
        if not tr:
            continue
        encoded = quote(tr, safe="")
        if encoded in existing or tr in existing:
            continue
        sep = "&" if "?" in out else "?"
        out = f"{out}{sep}tr={encoded}"
    return out


def inject_trackers_into_torrent_bytes(
    raw_torrent: bytes, trackers: Iterable[str], bdecode_fn, bencode_fn
) -> bytes:
    """Inject tracker URLs into a .torrent file's `announce-list` bencode structure."""
    tr_list = [t.strip() for t in trackers if t and t.strip()]
    if not tr_list:
        return raw_torrent

    root = bdecode_fn(raw_torrent)
    if not isinstance(root, dict):
        return raw_torrent

    announce_list = root.get(b"announce-list")
    if not isinstance(announce_list, list):
        announce_list = []
        if isinstance(root.get(b"announce"), bytes):
            announce_list.append([root[b"announce"]])

    seen = set()
    for tier in announce_list:
        if isinstance(tier, list):
            for entry in tier:
                if isinstance(entry, bytes):
                    seen.add(entry.decode("utf-8", errors="ignore"))

    for tr in tr_list:
        if tr not in seen:
            seen.add(tr)
            announce_list.append([tr.encode("utf-8")])

    root[b"announce-list"] = announce_list
    if b"announce" not in root and announce_list:
        root[b"announce"] = announce_list[0][0]
    return bencode_fn(root)


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _runtime_file_path() -> Path:
    cfg_dir = Path(
        os.environ.get("HFSYNC_CONFIG_DIR", Path.home() / ".config" / "hfsync")
    )
    return cfg_dir / "bitcomet_runtime.json"


def _is_pid_alive(pid: int) -> bool:
    if not pid or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _is_tcp_open(host: str, port: int, timeout: float = 0.8) -> bool:
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def read_active_runtime() -> Optional[Dict[str, Any]]:
    """Return active shared bitcometd runtime info if its process & port are alive."""
    rf = _runtime_file_path()
    if not rf.exists():
        return None
    try:
        data = json.loads(rf.read_text(encoding="utf-8"))
        pid = int(data.get("pid") or 0)
        port = int(data.get("port") or 0)
        if pid and not _is_pid_alive(pid):
            rf.unlink(missing_ok=True)
            return None
        if port and not _is_tcp_open("127.0.0.1", port):
            return None
        return data
    except Exception:
        return None


def write_runtime(info: Dict[str, Any]) -> None:
    """Persist active shared bitcometd runtime descriptor (chmod 600)."""
    rf = _runtime_file_path()
    rf.parent.mkdir(parents=True, exist_ok=True)
    tmp = rf.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(info, indent=2, ensure_ascii=False), encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, rf)


def clear_runtime(expected_pid: Optional[int] = None) -> None:
    """Remove bitcomet_runtime.json if it matches expected_pid (or unconditionally)."""
    rf = _runtime_file_path()
    if not rf.exists():
        return
    try:
        if expected_pid is not None:
            data = json.loads(rf.read_text(encoding="utf-8"))
            if int(data.get("pid") or 0) != int(expected_pid):
                return
        rf.unlink(missing_ok=True)
    except OSError:
        pass


class BitCometClient:
    """Python client for headless BitComet (`bitcometd`) WebUI v2 JSON API."""

    def __init__(
        self,
        base_url: str,
        username: str = "",
        password: str = "",
        device_token: Optional[str] = None,
        client_id: Optional[str] = None,
        timeout: int = 15,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.username = username
        self.password = password
        self.client_id = client_id or str(uuid.uuid4())
        self.device_token = device_token or ""
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update(
            {
                "Client-Type": "BitComet WebUI",
                "Content-Type": "application/json",
            }
        )

    def _post(
        self, path: str, payload: Dict[str, Any], bearer: Optional[str] = None
    ) -> Dict[str, Any]:
        headers: Dict[str, str] = {}
        if bearer:
            headers["Authorization"] = f"Bearer {bearer}"
        resp = self.session.post(
            f"{self.base_url}{path}",
            data=json.dumps(payload, ensure_ascii=False, separators=(",", ":")),
            headers=headers,
            timeout=self.timeout,
        )
        resp.raise_for_status()
        return resp.json()

    @staticmethod
    def _ensure_ok(data: Dict[str, Any]) -> Dict[str, Any]:
        code = str(data.get("error_code", ""))
        if code and code.upper() != "OK":
            raise BitCometAPIError(
                data.get("error_message") or f"BitComet API error: {data}",
                error_code=code,
                payload=data,
            )
        return data

    def login(self) -> str:
        """Authenticate and obtain a bearer `device_token`."""
        if self.device_token:
            return self.device_token
        if not self.username and not self.password:
            return ""

        auth_b64 = build_bitcomet_auth_packet(
            self.username, self.password, self.client_id
        )
        login_resp = self._ensure_ok(
            self._post(
                "/api/webui/login",
                {"client_id": self.client_id, "authentication": auth_b64},
            )
        )
        invite_token = login_resp.get("invite_token", "")
        if not invite_token:
            raise BitCometAPIError(f"Missing invite_token in login response: {login_resp}")

        token_resp = self._ensure_ok(
            self._post(
                "/api/device_token/get",
                {
                    "invite_token": invite_token,
                    "device_id": self.client_id,
                    "device_name": f"hfsync@{platform.node() or 'vps'}",
                    "platform": "webui",
                },
                bearer=invite_token,
            )
        )
        self.device_token = token_resp.get("device_token", "")
        if not self.device_token:
            raise BitCometAPIError(
                f"Missing device_token in response: {token_resp}"
            )
        return self.device_token

    def api(self, path: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        token = self.login()
        try:
            data = self._post(path, payload, bearer=token or None)
        except requests.HTTPError as exc:
            if exc.response is not None and exc.response.status_code == 401 and self.username:
                # Re-login once if token expired
                self.device_token = ""
                token = self.login()
                data = self._post(path, payload, bearer=token or None)
            else:
                raise
        return self._ensure_ok(data)

    def about(self) -> Dict[str, Any]:
        return self.api("/api/config/about/get", {})

    def wait_ready(self, timeout: float = 20.0) -> None:
        deadline = time.time() + timeout
        last_err: Optional[Exception] = None
        while time.time() < deadline:
            try:
                self.about()
                return
            except Exception as exc:
                last_err = exc
                time.sleep(0.5)
        raise RuntimeError(
            f"BitComet WebUI at {self.base_url} did not become ready within {timeout}s: {last_err}"
        )

    def task_list(self, task_type: str = "BT") -> List[Dict[str, Any]]:
        data = self.api(
            "/api_v2/task_list/get",
            {
                "state_group": "ALL",
                "task_type": task_type,
                "tag_filter": "ALL",
                "sort_key": "",
                "sort_order": "unsorted",
            },
        )
        return list(data.get("tasks") or [])

    def add_bt_task(
        self,
        *,
        torrent_url: str = "",
        torrent_file_b64: str = "",
        save_folder: str = "",
        start_later: bool = False,
    ) -> Dict[str, Any]:
        if not torrent_url and not torrent_file_b64:
            raise ValueError("torrent_url or torrent_file_b64 is required")
        return self.api(
            "/api/task/bt/add",
            {
                "torrent_url": torrent_url,
                "torrent_file": torrent_file_b64,
                "save_folder": save_folder,
                "start_later": start_later,
            },
        )

    def task_summary(self, task_id: str | int) -> Dict[str, Any]:
        return self.api("/api/task/summary/get", {"task_id": str(task_id)})

    def task_files(self, task_id: str | int) -> List[Dict[str, Any]]:
        data = self.api("/api/task/files/get", {"task_id": str(task_id)})
        return list(data.get("files") or data.get("file_list") or [])

    def task_action(self, task_ids: Iterable[str | int], action: str) -> Dict[str, Any]:
        return self.api(
            "/api_v2/tasks/action",
            {"task_ids": [str(i) for i in task_ids], "action": action},
        )

    def task_delete(
        self, task_ids: Iterable[str | int], action: str = "delete_all"
    ) -> Dict[str, Any]:
        return self.api(
            "/api_v2/tasks/delete",
            {"task_ids": [str(i) for i in task_ids], "action": action},
        )

    def get_connection_config(self) -> Dict[str, Any]:
        return self.api("/api/config/connection/get", {})

    def set_connection_config(self, connection_config: Dict[str, Any]) -> Dict[str, Any]:
        return self.api(
            "/api/config/connection/set", {"connection_config": connection_config}
        )

    def get_directories_config(self) -> Dict[str, Any]:
        return self.api("/api/config/directories/get", {})

    def add_download_directory(self, dir_path: str) -> Dict[str, Any]:
        return self.api("/api/config/directories/add", {"dir_path": dir_path})

    def remove_download_directory(self, dir_path: str) -> Dict[str, Any]:
        return self.api("/api/config/directories/remove", {"dir_path": dir_path})

    def ensure_download_directory(self, dir_path: str) -> Tuple[str, bool]:
        """Register `dir_path` in BitComet's allowed download directory list.

        Returns (effective_save_folder, added_temporarily). Falls back to
        BitComet's configured `default_dir` if adding fails.
        """
        norm = os.path.abspath(dir_path)
        try:
            cfg = self.get_directories_config().get("directories_config") or {}
            existing = {
                os.path.abspath(str(d.get("path", "")))
                for d in (cfg.get("dir_list") or [])
                if d.get("path")
            }
            if norm in existing:
                return norm, False
            self.add_download_directory(norm)
            return norm, True
        except Exception as exc:
            logger.warning(
                "[bitcomet] Could not register directory '%s' (%s); falling back to BitComet default_dir.",
                norm,
                exc,
            )
            try:
                cfg = self.get_directories_config().get("directories_config") or {}
                default_dir = str(cfg.get("default_dir") or "").strip()
                if default_dir:
                    os.makedirs(default_dir, exist_ok=True)
                    return default_dir, False
            except Exception:
                pass
            return norm, False

    def get_bt_task_config(self) -> Dict[str, Any]:
        return self.api("/api/config/bt_task/get", {})

    def set_bt_task_config(self, bt_task_config: Dict[str, Any]) -> Dict[str, Any]:
        return self.api("/api/config/bt_task/set", {"bt_task_config": bt_task_config})

    def get_bt_tracker_config(self) -> Dict[str, Any]:
        return self.api("/api/config/bt_tracker/get", {})

    def set_bt_tracker_config(self, bt_tracker_config: Dict[str, Any]) -> Dict[str, Any]:
        return self.api(
            "/api/config/bt_tracker/set", {"bt_tracker_config": bt_tracker_config}
        )

    def update_bt_tracker_list(self) -> Dict[str, Any]:
        return self.api("/api/config/bt_tracker/update", {})

    def sync_tracker_list(
        self,
        trackers: Iterable[str],
        update_url: str = "",
        update_mode: str = "replace",
    ) -> int:
        """Enable BitComet's native auto-add tracker list and populate trackers."""
        cleaned = [t.strip() for t in trackers if t and t.strip()]
        if not cleaned and not update_url:
            return 0
        payload = {
            "enable_add_tracker_list": True,
            "enable_auto_update": bool(update_url),
            "update_url_list": update_url,
            "update_mode": update_mode,
            "manual_list": "\n".join(cleaned),
        }
        self.set_bt_tracker_config(payload)
        if update_url:
            try:
                self.update_bt_tracker_list()
            except Exception as exc:
                logger.debug("BitComet remote tracker update trigger warning: %s", exc)
        return len(cleaned)
