"""Low-disk BitTorrent/Magnet -> Multi-WebDAV sync engine with anti-abuse egress
binding and automatic trackerslist.com integration.
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import logging
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

try:
    from tqdm import tqdm
except ImportError:  # pragma: no cover
    tqdm = None  # type: ignore

from bitcomet_client import (
    BitCometClient,
    clear_runtime,
    find_free_port,
    inject_trackers_into_magnet,
    inject_trackers_into_torrent_bytes,
    read_active_runtime,
    write_runtime,
)
from bt_egress_guard import (
    BTEgressGuard,
    VALID_IP_MODES,
    filter_trackers_by_ip_mode,
    resolve_interface_ip,
    restore_bt_firewall,
)
from config import WebDAVTarget
from trackers import fetch_trackers, format_aria2_trackers
from transfer import TransferStats, format_bytes
from webdav_client import WebDAVClient

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Minimal pure-Python Bencode decoder (zero external dependencies)
# ---------------------------------------------------------------------------

def _bdecode_at(data: bytes, idx: int) -> Tuple[Any, int]:
    ch = data[idx : idx + 1]
    if ch == b"i":
        end = data.index(b"e", idx + 1)
        return int(data[idx + 1 : end]), end + 1
    if ch == b"l":
        idx += 1
        lst = []
        while data[idx : idx + 1] != b"e":
            val, idx = _bdecode_at(data, idx)
            lst.append(val)
        return lst, idx + 1
    if ch == b"d":
        idx += 1
        dct: Dict[bytes, Any] = {}
        while data[idx : idx + 1] != b"e":
            key, idx = _bdecode_at(data, idx)
            if not isinstance(key, bytes):
                raise ValueError("Bencode dict key must be bytes")
            val, idx = _bdecode_at(data, idx)
            dct[key] = val
        return dct, idx + 1
    if b"0" <= ch <= b"9":
        colon = data.index(b":", idx)
        length = int(data[idx:colon])
        start = colon + 1
        end = start + length
        return data[start:end], end
    raise ValueError(f"Invalid bencode token at offset {idx}: {ch!r}")


def bdecode(data: bytes) -> Any:
    val, _ = _bdecode_at(data, 0)
    return val


def _bencode(obj: Any) -> bytes:
    if isinstance(obj, int):
        return f"i{obj}e".encode("ascii")
    if isinstance(obj, bytes):
        return f"{len(obj)}:".encode("ascii") + obj
    if isinstance(obj, str):
        b = obj.encode("utf-8")
        return f"{len(b)}:".encode("ascii") + b
    if isinstance(obj, list):
        return b"l" + b"".join(_bencode(x) for x in obj) + b"e"
    if isinstance(obj, dict):
        items = sorted(
            ((k.encode("utf-8") if isinstance(k, str) else k, v) for k, v in obj.items()),
            key=lambda kv: kv[0],
        )
        return b"d" + b"".join(_bencode(k) + _bencode(v) for k, v in items) + b"e"
    raise TypeError(f"Cannot bencode type {type(obj)}")


@dataclass
class TorrentFile:
    index: int  # 1-based aria2 --select-file index
    rel_path: str  # Relative path inside torrent (POSIX style)
    size: int


@dataclass
class TorrentMeta:
    name: str
    info_hash: str
    files: List[TorrentFile]
    is_multi_file: bool


def parse_torrent_file(torrent_path: str) -> TorrentMeta:
    """Parse a .torrent file into TorrentMeta with 1-based aria2 file indices."""
    raw = Path(torrent_path).read_bytes()
    root = bdecode(raw)
    if not isinstance(root, dict) or b"info" not in root:
        raise ValueError(f"Invalid .torrent file (missing info dict): {torrent_path}")

    info = root[b"info"]
    info_hash = hashlib.sha1(_bencode(info)).hexdigest()

    raw_name = info.get(b"name.utf-8") or info.get(b"name") or b"torrent"
    name = raw_name.decode("utf-8", errors="replace")

    files: List[TorrentFile] = []
    if b"files" in info:
        is_multi = True
        for idx, entry in enumerate(info[b"files"], start=1):
            parts = entry.get(b"path.utf-8") or entry.get(b"path") or []
            decoded_parts = [p.decode("utf-8", errors="replace") for p in parts]
            rel_path = "/".join(decoded_parts)
            files.append(
                TorrentFile(index=idx, rel_path=rel_path, size=int(entry[b"length"]))
            )
    else:
        is_multi = False
        files.append(TorrentFile(index=1, rel_path=name, size=int(info[b"length"])))

    return TorrentMeta(
        name=name, info_hash=info_hash, files=files, is_multi_file=is_multi
    )


# ---------------------------------------------------------------------------
# BT Transfer Config & Engine
# ---------------------------------------------------------------------------

@dataclass
class BTTransferConfig:
    source: str  # magnet:?... or path to .torrent file
    webdav_targets: List[WebDAVTarget] = field(default_factory=list)
    project_name: Optional[str] = None  # Override remote subfolder name
    include_patterns: List[str] = field(default_factory=list)
    exclude_patterns: List[str] = field(default_factory=list)
    overwrite: bool = False

    # BT downloader engine: bitcomet (default headless bitcometd) | aria2
    bt_engine: str = "bitcomet"
    bitcomet_bin: str = "bitcometd"
    bitcomet_url: Optional[str] = None  # External bitcometd WebUI URL (optional)
    bitcomet_user: str = "admin"
    bitcomet_pass: str = ""
    bitcomet_token: Optional[str] = None
    bitcomet_poll_interval: float = 2.0

    # Disk protection
    temp_dir: Optional[str] = None
    max_disk_mb: Optional[int] = None
    safety_margin_mb: int = 1024

    # Anti-abuse egress settings
    bt_interface: Optional[str] = None  # e.g. wg0, warp, tun0, or egress IPv4/IPv6
    bt_proxy: Optional[str] = None  # e.g. http://127.0.0.1:7890 or socks5://...
    bt_ip_mode: str = "dual"  # dual | ipv4 (block IPv6) | ipv6 (block IPv4)
    bt_strict_ip: bool = True  # Use scoped iptables/ip6tables guard with auto-restore
    bt_disable_ipv6: bool = False  # Legacy alias for bt_ip_mode='ipv4'
    bt_require_crypto: bool = True  # Force BT protocol encryption
    bt_disable_dht: bool = False  # Optional strict anti-leak
    bt_require_egress: bool = False  # Hard guard: refuse BT if no egress configured

    # Trackerslist settings
    tracker_preset: str = "best"  # best | all | http | best_ip | all_ip | none
    tracker_url: Optional[str] = None
    extra_trackers: List[str] = field(default_factory=list)
    tracker_cache_dir: Optional[str] = None

    # aria2c & network settings
    aria2_bin: str = "aria2c"
    aria2_max_speed: Optional[str] = None
    bt_max_peers: int = 80
    chunk_size: int = 1024 * 1024
    connect_timeout: int = 30
    read_timeout: int = 300
    retries: int = 3
    retry_delay: float = 3.0
    dry_run: bool = False
    verbose: bool = False


def verify_egress_interface(iface: str) -> bool:
    """Verify that a Linux network interface exists and is UP (if not an IP literal)."""
    # If iface looks like an IP address, skip /sys/class/net check
    if "." in iface or ":" in iface:
        return True
    sys_path = Path(f"/sys/class/net/{iface}")
    if os.name != "nt" and Path("/sys/class/net").exists():
        if not sys_path.exists():
            return False
        operstate_file = sys_path / "operstate"
        if operstate_file.exists():
            state = operstate_file.read_text(encoding="utf-8").strip().lower()
            # WireGuard/TUN interfaces often report 'unknown' when UP
            return state in ("up", "unknown")
    return True


def build_batches(
    items: List[Tuple[TorrentFile, List[Tuple[str, str]]]],
    max_batch_bytes: int,
) -> Tuple[List[List[Tuple[TorrentFile, List[Tuple[str, str]]]]], List[TorrentFile]]:
    """Group torrent files into batches that each fit within `max_batch_bytes`.

    Returns (batches, oversized_files).
    """
    batches: List[List[Tuple[TorrentFile, List[Tuple[str, str]]]]] = []
    oversized: List[TorrentFile] = []
    current_batch: List[Tuple[TorrentFile, List[Tuple[str, str]]]] = []
    current_size = 0

    for tf, targets in items:
        if tf.size > max_batch_bytes:
            oversized.append(tf)
            continue
        if current_batch and (current_size + tf.size > max_batch_bytes):
            batches.append(current_batch)
            current_batch = []
            current_size = 0
        current_batch.append((tf, targets))
        current_size += tf.size

    if current_batch:
        batches.append(current_batch)
    return batches, oversized


class BTSyncEngine:
    """Low-disk BitTorrent downloader + multi-WebDAV uploader with egress protection."""

    def __init__(self, config: BTTransferConfig) -> None:
        self.config = config
        if not config.webdav_targets:
            raise ValueError("At least one WebDAV target must be configured.")

        self.targets = list(config.webdav_targets)
        self.webdav_clients: Dict[str, WebDAVClient] = {
            t.name: WebDAVClient(
                base_url=t.url,
                username=t.username,
                password=t.password,
                verify_ssl=t.verify_ssl,
                connect_timeout=config.connect_timeout,
                read_timeout=max(config.read_timeout, 300),
            )
            for t in self.targets
        }
        self.aria2_path = shutil.which(config.aria2_bin)
        self.bitcomet_path = (
            shutil.which(config.bitcomet_bin)
            or shutil.which("bitcometd")
            or shutil.which("BitComet")
        )
        self._stop_event = threading.Event()
        self._tracker_list: List[str] = []
        self._tracker_str: str = ""

    def request_stop(self) -> None:
        self._stop_event.set()

    def _effective_ip_mode(self) -> str:
        if self.config.bt_ip_mode in VALID_IP_MODES and self.config.bt_ip_mode != "dual":
            return self.config.bt_ip_mode
        if self.config.bt_disable_ipv6:
            return "ipv4"
        return "dual"

    def _validate_egress(self) -> None:
        ip_mode = self._effective_ip_mode()
        has_egress = bool(self.config.bt_interface or self.config.bt_proxy)
        if self.config.bt_require_egress and not has_egress:
            raise RuntimeError(
                "防 Abuse 保护已开启 (bt_require_egress=true)，但未配置任何 BT 出口！\n"
                "请使用 --bt-interface <wg0/warp/tun0> 或 --bt-proxy <url>，"
                "或通过 `hfsync bt config` 保存默认出口。"
            )
        if self.config.bt_interface:
            if not verify_egress_interface(self.config.bt_interface):
                raise RuntimeError(
                    f"指定的 BT 出口网卡 '{self.config.bt_interface}' 不存在或未启动！"
                    "为防止泄露真实 VPS IP 触发 Abuse，已中止下载。"
                )
            logger.info(
                "[anti-abuse] BT egress bound to interface/IP: %s (ip_mode=%s, strict_ip=%s)",
                self.config.bt_interface,
                ip_mode,
                self.config.bt_strict_ip,
            )
        if self.config.bt_proxy:
            logger.info("[anti-abuse] BT proxy configured: %s", self.config.bt_proxy)

    def _load_trackers(self) -> str:
        ip_mode = self._effective_ip_mode()
        if self.config.tracker_preset == "none" and not self.config.tracker_url:
            filtered = filter_trackers_by_ip_mode(self.config.extra_trackers, ip_mode)
            self._tracker_list = filtered
            return format_aria2_trackers(filtered)
        cache_dir = (
            Path(self.config.tracker_cache_dir)
            if self.config.tracker_cache_dir
            else None
        )
        trackers = fetch_trackers(
            preset=self.config.tracker_preset,
            custom_url=self.config.tracker_url,
            extra_trackers=self.config.extra_trackers,
            cache_dir=cache_dir,
            proxy=self.config.bt_proxy if (self.config.bt_proxy and self.config.bt_proxy.startswith("http")) else None,
        )
        trackers = filter_trackers_by_ip_mode(trackers, ip_mode)
        self._tracker_list = trackers
        logger.info(
            "[trackers] Loaded %d trackers (preset=%s, ip_mode=%s)",
            len(trackers),
            self.config.tracker_preset,
            ip_mode,
        )
        return format_aria2_trackers(trackers)

    def _build_aria2_cmd_prefix(self, work_dir: str) -> List[str]:
        if not self.aria2_path:
            raise RuntimeError(
                f"aria2c binary '{self.config.aria2_bin}' not found in PATH. "
                "Please install aria2 (`sudo apt install aria2`)."
            )

        prefix: List[str] = []
        proxy = self.config.bt_proxy
        if proxy and proxy.lower().startswith("socks"):
            pc = shutil.which("proxychains4") or shutil.which("proxychains")
            if not pc:
                raise RuntimeError(
                    "aria2c 原生不支持 SOCKS5 代理转发 BT 流量，且未检测到 proxychains4。\n"
                    "推荐方案：\n"
                    "  1. 使用 WireGuard / Cloudflare WARP 虚拟网卡并指定 --bt-interface warp (或 wg0) [最稳妥，全 TCP+UDP 防泄露]\n"
                    "  2. 或安装 proxychains4 并在 /etc/proxychains4.conf 配置 SOCKS5。"
                )
            prefix.extend([pc, "-q"])

        cmd = prefix + [
            self.aria2_path,
            "--dir",
            work_dir,
            "--seed-time=0",
            "--file-allocation=none",
            "--allow-overwrite=true",
            "--auto-file-renaming=false",
            "--bt-remove-unselected-file=true",
            "--bt-max-peers",
            str(self.config.bt_max_peers),
            "--console-log-level=warn",
            "--summary-interval=0",
        ]
        ip_mode = self._effective_ip_mode()
        if self.config.bt_interface:
            bind_val = self.config.bt_interface
            if ip_mode in ("ipv4", "ipv6"):
                resolved_ip = resolve_interface_ip(self.config.bt_interface, ip_mode)
                if resolved_ip:
                    bind_val = resolved_ip
            cmd.extend(["--interface", bind_val])
        if ip_mode == "ipv4":
            cmd.extend(["--disable-ipv6=true", "--enable-dht6=false"])
        elif ip_mode == "ipv6":
            cmd.extend(["--disable-ipv6=false", "--enable-dht6=true", "--enable-dht=false"])
        else:
            cmd.extend(["--disable-ipv6=false", "--enable-dht6=true"])
        if self.config.bt_require_crypto:
            cmd.extend(["--bt-require-crypto=true", "--bt-min-crypto-level=arc4"])
        if self.config.bt_disable_dht:
            cmd.append("--enable-dht=false")
        if proxy and proxy.lower().startswith("http"):
            cmd.extend(["--all-proxy", proxy])
        if self.config.aria2_max_speed:
            cmd.extend(["--max-overall-download-limit", self.config.aria2_max_speed])
        if self._tracker_str:
            cmd.extend(["--bt-tracker", self._tracker_str])
        return cmd

    def _run_aria2(self, cmd: List[str], label: str, work_dir: Optional[str] = None) -> None:
        ip_mode = self._effective_ip_mode()
        with BTEgressGuard(
            ip_mode=ip_mode,
            strict=self.config.bt_strict_ip,
            work_dir=work_dir,
        ) as guard:
            effective_cmd = guard.wrap_command(cmd)
            logger.debug("[%s] Running: %s", label, " ".join(effective_cmd[:12]) + " ...")
            proc = subprocess.Popen(
                effective_cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            try:
                output_lines: List[str] = []
                assert proc.stdout is not None
                for line in proc.stdout:
                    if self._stop_event.is_set():
                        proc.terminate()
                        raise KeyboardInterrupt("BT transfer interrupted by user")
                    stripped = line.strip()
                    if stripped:
                        output_lines.append(stripped)
                        if self.config.verbose:
                            logger.debug("[aria2c] %s", stripped)
                rc = proc.wait()
                if rc != 0:
                    tail = " | ".join(output_lines[-5:])
                    raise RuntimeError(f"aria2c failed (code {rc}) during {label}: {tail}")
            except BaseException:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                raise
            finally:
                if proc.stdout is not None:
                    proc.stdout.close()

    def _resolve_torrent_file(self, meta_dir: str) -> str:
        """Return a local .torrent file path (fetching metadata if source is magnet)."""
        src = self.config.source.strip()
        if os.path.isfile(src):
            return src
        if src.startswith("magnet:"):
            logger.info("[bt] Fetching torrent metadata from magnet link...")
            cmd = self._build_aria2_cmd_prefix(meta_dir) + [
                "--bt-metadata-only=true",
                "--bt-save-metadata=true",
                src,
            ]
            self._run_aria2(cmd, "magnet-metadata", work_dir=meta_dir)
            torrents = sorted(Path(meta_dir).glob("*.torrent"))
            if not torrents:
                raise RuntimeError(
                    "aria2c completed metadata fetch but no .torrent file was saved."
                )
            return str(torrents[0])
        raise FileNotFoundError(
            f"Unsupported BT source '{src}'. Provide a magnet:? link or local .torrent file."
        )

    def _compute_disk_budget_bytes(self, temp_dir: str) -> int:
        free_bytes = shutil.disk_usage(temp_dir).free
        safety_bytes = self.config.safety_margin_mb * 1024 * 1024
        usable = max(0, free_bytes - safety_bytes)
        if self.config.max_disk_mb is not None:
            usable = min(usable, max(0, self.config.max_disk_mb * 1024 * 1024))
        return usable

    def _matches_filters(self, path: str) -> bool:
        if self.config.include_patterns:
            if not any(fnmatch.fnmatch(path, p) for p in self.config.include_patterns):
                return False
        if self.config.exclude_patterns:
            if any(fnmatch.fnmatch(path, p) for p in self.config.exclude_patterns):
                return False
        return True

    def _remote_path_for(
        self, target: WebDAVTarget, project_name: str, tf: TorrentFile
    ) -> str:
        base = target.remote_dir.strip("/")
        if not base:
            base = project_name.strip("/")
        return f"{base}/{tf.rel_path.lstrip('/')}"

    def _upload_file_to_targets(
        self,
        local_path: str,
        tf: TorrentFile,
        target_paths: List[Tuple[str, str]],
    ) -> None:
        def _upload_one(tname: str, rpath: str) -> None:
            client = self.webdav_clients[tname]
            size = os.path.getsize(local_path)
            label = (
                f"Upload[{tname}] {os.path.basename(tf.rel_path)}"
                if len(self.targets) > 1
                else f"Upload {os.path.basename(tf.rel_path)}"
            )
            last_err: Optional[Exception] = None
            for attempt in range(1, max(1, self.config.retries) + 1):
                if self._stop_event.is_set():
                    raise KeyboardInterrupt("Interrupted")
                pbar = (
                    tqdm(
                        total=size,
                        unit="B",
                        unit_scale=True,
                        unit_divisor=1024,
                        desc=label,
                        leave=False,
                    )
                    if tqdm is not None
                    else None
                )
                try:
                    client.upload_file(
                        local_path=local_path,
                        remote_path=rpath,
                        chunk_size=self.config.chunk_size,
                        progress_cb=pbar.update if pbar else None,
                    )
                    return
                except Exception as exc:
                    last_err = exc
                    if attempt < self.config.retries:
                        time.sleep(self.config.retry_delay * attempt)
                finally:
                    if pbar is not None:
                        pbar.close()
            assert last_err is not None
            raise last_err

        if len(target_paths) == 1:
            _upload_one(*target_paths[0])
            return

        errors: List[str] = []
        with ThreadPoolExecutor(max_workers=len(target_paths)) as pool:
            futs = {
                pool.submit(_upload_one, tn, rp): tn for tn, rp in target_paths
            }
            for fut in as_completed(futs):
                tn = futs[fut]
                try:
                    fut.result()
                except Exception as exc:
                    errors.append(f"{tn}: {exc}")
        if errors:
            raise RuntimeError("; ".join(errors))

    def run(self) -> TransferStats:
        self._validate_egress()
        self._tracker_str = self._load_trackers()
        if self.config.bt_engine == "bitcomet":
            return self._run_bitcomet()
        return self._run_aria2_batches()

    # -----------------------------------------------------------------------
    # Headless BitComet (`bitcometd`) Engine
    # -----------------------------------------------------------------------

    def _run_bitcomet(self) -> TransferStats:
        """Download via headless BitComet (`bitcometd`) WebUI v2 API, upload
        each completed file immediately to all selected WebDAV targets, and
        delete the task + local files (`delete_all`) upon completion.
        """
        import base64
        import secrets

        src = self.config.source.strip()
        is_local_torrent = os.path.isfile(src)
        if not is_local_torrent and not src.startswith("magnet:"):
            raise FileNotFoundError(
                f"Unsupported BT source '{src}'. Provide a magnet:? link or local .torrent file."
            )

        meta: Optional[TorrentMeta] = None
        if is_local_torrent:
            meta = parse_torrent_file(src)

        if not self.config.dry_run:
            for t in self.targets:
                logger.info("Checking WebDAV [%s] at %s...", t.name, t.url)
                self.webdav_clients[t.name].check_connection()

        if self.config.dry_run and meta is not None:
            project_name = self.config.project_name or meta.name
            filtered = [f for f in meta.files if self._matches_filters(f.rel_path)]
            stats = TransferStats(
                total_files=len(filtered),
                total_bytes=sum(f.size for f in filtered),
            )
            for tf in filtered:
                dests = ", ".join(
                    f"{t.name}:{self._remote_path_for(t, project_name, tf)}"
                    for t in self.targets
                )
                logger.info("[dry-run][bitcomet] %s (%s) -> %s", tf.rel_path, format_bytes(tf.size), dests)
            return stats

        temp_dir_obj = None
        if self.config.temp_dir:
            os.makedirs(self.config.temp_dir, exist_ok=True)
            base_temp = self.config.temp_dir
        else:
            temp_dir_obj = tempfile.TemporaryDirectory(prefix="hfsync_bc_")
            base_temp = temp_dir_obj.name

        save_dir = os.path.join(base_temp, "downloads")
        os.makedirs(save_dir, exist_ok=True)

        managed_proc: Optional[subprocess.Popen] = None
        task_id: Optional[str] = None
        client: Optional[BitCometClient] = None
        registered_dir: Optional[str] = None
        ip_mode = self._effective_ip_mode()

        with BTEgressGuard(
            ip_mode=ip_mode,
            strict=self.config.bt_strict_ip,
            work_dir=save_dir,
        ) as guard:
            try:
                reused_runtime = None
                if self.config.bitcomet_url:
                    bc_url = self.config.bitcomet_url
                    bc_user = self.config.bitcomet_user
                    bc_pass = self.config.bitcomet_pass
                    bc_token = self.config.bitcomet_token
                    logger.info("[bitcomet] Connecting to external WebUI at %s", bc_url)
                else:
                    reused_runtime = read_active_runtime()
                    if reused_runtime and reused_runtime.get("url"):
                        bc_url = str(reused_runtime["url"])
                        bc_user = str(reused_runtime.get("username") or "admin")
                        bc_pass = str(reused_runtime.get("password") or "")
                        bc_token = None
                        logger.info(
                            "[bitcomet] Attaching to already-running shared bitcometd at %s (PID %s)",
                            bc_url,
                            reused_runtime.get("pid"),
                        )
                    else:
                        if not self.bitcomet_path:
                            raise RuntimeError(
                                "未检测到无头 BitComet (`bitcometd`)！\n"
                                "请安装 BitComet Linux 版（或运行 `sudo bash /opt/hfsync/deploy.sh`），\n"
                                "或使用 `--bitcomet-url http://127.0.0.1:10113` 连接已有 bitcometd，"
                                "或临时指定 `--bt-engine aria2`。"
                            )
                        webui_port = find_free_port()
                        bc_url = f"http://127.0.0.1:{webui_port}"
                        bc_user = self.config.bitcomet_user or "admin"
                        bc_pass = self.config.bitcomet_pass or secrets.token_urlsafe(10)
                        bc_token = None

                        bc_cmd = [self.bitcomet_path, "--webui_port", str(webui_port), "--non_singleton"]
                        bc_env = dict(os.environ)
                        bc_env["BITCOMET_WEBUI_PORT"] = str(webui_port)
                        bc_env["WEBUI_PORT"] = str(webui_port)
                        bc_env["BITCOMET_WEBUI_USERNAME"] = bc_user
                        bc_env["WEBUI_USERNAME"] = bc_user
                        bc_env["BITCOMET_WEBUI_PASSWORD"] = bc_pass
                        bc_env["WEBUI_PASSWORD"] = bc_pass

                        effective_cmd = guard.wrap_command(bc_cmd)
                        logger.info(
                            "[bitcomet] Starting managed headless bitcometd on %s (ip_mode=%s)",
                            bc_url,
                            ip_mode,
                        )
                        managed_proc = subprocess.Popen(
                            effective_cmd,
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                            env=bc_env,
                        )

                client = BitCometClient(
                    base_url=bc_url,
                    username=bc_user,
                    password=bc_pass,
                    device_token=bc_token,
                )
                client.wait_ready(timeout=25.0)
                about = client.about()
                app_ver = (about.get("about_info") or {}).get("app_version", "unknown")
                logger.info("[bitcomet] Connected to BitComet %s", app_ver)

                # Sync trackerslist.com directly into BitComet's native bt_tracker_config
                synced_trackers_count = 0
                if self._tracker_list or self.config.tracker_url:
                    sub_url = self.config.tracker_url or (
                        f"https://cf.trackerslist.com/{self.config.tracker_preset}.txt"
                        if self.config.tracker_preset != "none"
                        else ""
                    )
                    try:
                        synced_trackers_count = client.sync_tracker_list(
                            self._tracker_list, update_url=sub_url
                        )
                        logger.info(
                            "[bitcomet] Synced %d trackers into BitComet global auto-tracker config.",
                            synced_trackers_count,
                        )
                    except Exception as exc:
                        logger.warning("[bitcomet] Could not sync global bt_tracker_config: %s", exc)

                # Publish shared runtime so WebUI (/bitcomet & /webui/) attaches to THIS exact instance!
                if managed_proc is not None:
                    write_runtime(
                        {
                            "url": bc_url,
                            "port": int(bc_url.rsplit(":", 1)[-1]),
                            "username": bc_user,
                            "password": bc_pass,
                            "pid": managed_proc.pid,
                            "owner": "bt_transfer",
                            "app_version": app_ver,
                            "synced_trackers": synced_trackers_count,
                            "started_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                        }
                    )

                # Register save_dir in BitComet's allowed directories whitelist (prevents 'save_folder invalid')
                save_dir, added_dir = client.ensure_download_directory(save_dir)
                if added_dir:
                    registered_dir = save_dir
                logger.info("[bitcomet] Using save_folder: %s", save_dir)

                # Snapshot existing task IDs before adding
                before_ids = {str(t.get("task_id")) for t in client.task_list("BT")}

                # Inject trackerslist.com trackers into magnet or .torrent
                if is_local_torrent:
                    raw_bytes = Path(src).read_bytes()
                    patched = inject_trackers_into_torrent_bytes(
                        raw_bytes, self._tracker_list, bdecode, _bencode
                    )
                    add_resp = client.add_bt_task(
                        torrent_file_b64=base64.b64encode(patched).decode("ascii"),
                        save_folder=save_dir,
                    )
                else:
                    patched_magnet = inject_trackers_into_magnet(src, self._tracker_list)
                    add_resp = client.add_bt_task(
                        torrent_url=patched_magnet,
                        save_folder=save_dir,
                    )

                if add_resp.get("task_id") is not None:
                    task_id = str(add_resp["task_id"])
                else:
                    # Wait briefly for new task to appear in task_list
                    for _ in range(20):
                        tasks = client.task_list("BT")
                        new_tasks = [t for t in tasks if str(t.get("task_id")) not in before_ids]
                        if new_tasks:
                            task_id = str(new_tasks[-1]["task_id"])
                            break
                        time.sleep(0.5)

                if not task_id:
                    raise RuntimeError("BitComet accepted BT task but task_id could not be found.")

                logger.info(
                    "[bitcomet] Task created (task_id=%s, injected %d trackers). Downloading...",
                    task_id,
                    len(self._tracker_list),
                )

                stats = TransferStats()
                uploaded_rel_paths: set[str] = set()
                project_name = self.config.project_name or (meta.name if meta else "")
                last_log_ts = 0.0

                def _upload_ready_file(rel_path: str, local_path: str, expected_size: int) -> None:
                    if rel_path in uploaded_rel_paths:
                        return
                    if not self._matches_filters(rel_path):
                        uploaded_rel_paths.add(rel_path)
                        return
                    if not os.path.isfile(local_path):
                        return
                    # Skip BitComet incomplete temporary suffix
                    if local_path.endswith(".bc!"):
                        return
                    actual_size = os.path.getsize(local_path)
                    if expected_size > 0 and actual_size != expected_size:
                        return

                    eff_proj = project_name or "bt_download"
                    tf = TorrentFile(index=0, rel_path=rel_path, size=actual_size)
                    needed: List[Tuple[str, str]] = []
                    for t in self.targets:
                        rpath = self._remote_path_for(t, eff_proj, tf)
                        if not self.config.overwrite:
                            rsize = self.webdav_clients[t.name].get_remote_file_size(rpath)
                            if rsize is not None and rsize == actual_size:
                                continue
                        needed.append((t.name, rpath))

                    if not needed:
                        logger.info("[skip] Already on all targets: %s", rel_path)
                        stats.skipped_files += 1
                        stats.skipped_bytes += actual_size
                        uploaded_rel_paths.add(rel_path)
                        return

                    self._upload_file_to_targets(local_path, tf, needed)
                    stats.transferred_files += 1
                    stats.transferred_bytes += actual_size
                    uploaded_rel_paths.add(rel_path)
                    dests = ", ".join(f"{n}:{p}" for n, p in needed)
                    logger.info(
                        "[done][bitcomet] %s (%s) -> %s",
                        rel_path,
                        format_bytes(actual_size),
                        dests,
                    )

                # Poll BitComet until task finishes, uploading finished files along the way
                while not self._stop_event.is_set():
                    tasks = client.task_list("BT")
                    cur = next((t for t in tasks if str(t.get("task_id")) == task_id), None)
                    if cur is None:
                        raise RuntimeError(f"BitComet task {task_id} disappeared unexpectedly.")

                    if not project_name and cur.get("task_name"):
                        project_name = str(cur["task_name"])

                    permillage = int(cur.get("permillage", 0) or 0)
                    status_str = str(cur.get("status", "")).lower()
                    dl_rate = int(cur.get("download_rate", 0) or 0)

                    now = time.time()
                    if now - last_log_ts >= 10.0:
                        logger.info(
                            "[bitcomet] %s: %.1f%% (%s/s, status=%s)",
                            project_name or task_id,
                            permillage / 10.0,
                            format_bytes(dl_rate),
                            status_str,
                        )
                        last_log_ts = now

                    # Safety disk guard: abort cleanly if free space drops below safety margin
                    free_mb = shutil.disk_usage(save_dir).free // (1024 * 1024)
                    if self.config.safety_margin_mb > 0 and free_mb < self.config.safety_margin_mb:
                        client.task_action([task_id], "stop")
                        raise RuntimeError(
                            f"VPS 剩余磁盘 ({free_mb} MB) 低于安全阈值 ({self.config.safety_margin_mb} MB)，"
                            "已自动暂停并清理 BitComet 任务防止爆盘！超大种子请改用 `--bt-engine aria2` 分批切片模式。"
                        )

                    # Check individual completed files and upload immediately
                    try:
                        bc_files = client.task_files(task_id)
                        for f in bc_files:
                            f_size = int(f.get("size", f.get("file_size", 0)) or 0)
                            f_dl = int(f.get("downloaded", f.get("dl_size", 0)) or 0)
                            f_perm = int(f.get("permillage", 0) or 0)
                            is_done = (f_perm >= 1000) or (f_size > 0 and f_dl >= f_size)
                            if not is_done:
                                continue
                            raw_rel = str(f.get("path") or f.get("name") or f.get("file_name") or "").replace("\\", "/").lstrip("/")
                            if not raw_rel:
                                continue
                            candidates = [
                                os.path.join(save_dir, *raw_rel.split("/")),
                                os.path.join(save_dir, project_name, *raw_rel.split("/")) if project_name else "",
                            ]
                            for cand in candidates:
                                if cand and os.path.isfile(cand):
                                    _upload_ready_file(raw_rel, cand, f_size)
                                    break
                    except Exception as exc:
                        logger.debug("[bitcomet] task_files poll warning: %s", exc)

                    if permillage >= 1000 or status_str in ("seeding", "finished", "completed"):
                        logger.info("[bitcomet] Download complete (100%%). Stopping seeding...")
                        try:
                            client.task_action([task_id], "stop")
                        except Exception:
                            pass
                        break

                    if status_str in ("error", "failed"):
                        raise RuntimeError(f"BitComet task {task_id} entered error state: {cur}")

                    time.sleep(self.config.bitcomet_poll_interval)

                # Final sweep of save_dir for any remaining completed files
                if not self._stop_event.is_set():
                    for root_dir, _dirs, filenames in os.walk(save_dir):
                        for fn in filenames:
                            if fn.endswith(".bc!"):
                                continue
                            full_p = os.path.join(root_dir, fn)
                            rel = os.path.relpath(full_p, save_dir).replace("\\", "/")
                            # Strip leading project_name folder if BitComet created one
                            if project_name and rel.startswith(project_name + "/"):
                                rel = rel[len(project_name) + 1 :]
                            try:
                                _upload_ready_file(rel, full_p, os.path.getsize(full_p))
                            except Exception as exc:
                                logger.error("[failed] Upload %s: %s", rel, exc)
                                stats.failed_files.append(rel)

                stats.total_files = stats.transferred_files + stats.skipped_files + len(stats.failed_files)
                stats.total_bytes = stats.transferred_bytes + stats.skipped_bytes
                return stats
            finally:
                # Immediately delete task & local files from BitComet to free VPS disk
                if client is not None and task_id is not None:
                    try:
                        client.task_action([task_id], "stop")
                    except Exception:
                        pass
                    try:
                        client.task_delete([task_id], action="delete_all")
                        logger.info("[bitcomet] Cleaned up task %s and deleted local files.", task_id)
                    except Exception as exc:
                        logger.warning("[bitcomet] task_delete failed: %s", exc)
                if client is not None and registered_dir is not None:
                    try:
                        client.remove_download_directory(registered_dir)
                    except Exception:
                        pass
                if managed_proc is not None:
                    # Only stop bitcometd if no remaining active BT tasks exist on it
                    keep_alive = False
                    if client is not None:
                        try:
                            remaining = client.task_list("BT")
                            if any(
                                str(t.get("status", "")).lower() in ("running", "downloading", "checking")
                                for t in remaining
                            ):
                                keep_alive = True
                        except Exception:
                            pass
                    if not keep_alive:
                        clear_runtime(expected_pid=managed_proc.pid)
                        if managed_proc.poll() is None:
                            managed_proc.terminate()
                            try:
                                managed_proc.wait(timeout=5)
                            except subprocess.TimeoutExpired:
                                managed_proc.kill()
                shutil.rmtree(save_dir, ignore_errors=True)
                if temp_dir_obj is not None:
                    temp_dir_obj.cleanup()

    # -----------------------------------------------------------------------
    # Legacy aria2c Batch Engine (for ultra-low-disk --select-file slicing)
    # -----------------------------------------------------------------------

    def _run_aria2_batches(self) -> TransferStats:

        temp_dir_obj = None
        if self.config.temp_dir:
            os.makedirs(self.config.temp_dir, exist_ok=True)
            base_temp = self.config.temp_dir
        else:
            temp_dir_obj = tempfile.TemporaryDirectory(prefix="hfsync_bt_")
            base_temp = temp_dir_obj.name

        try:
            meta_dir = os.path.join(base_temp, "meta")
            os.makedirs(meta_dir, exist_ok=True)
            torrent_path = self._resolve_torrent_file(meta_dir)
            meta = parse_torrent_file(torrent_path)
            project_name = self.config.project_name or meta.name

            filtered = [f for f in meta.files if self._matches_filters(f.rel_path)]
            stats = TransferStats(
                total_files=len(filtered),
                total_bytes=sum(f.size for f in filtered),
            )
            logger.info(
                "[bt] Torrent '%s' (hash=%s): %d files, total %s. Targets: %s",
                meta.name,
                meta.info_hash[:12],
                stats.total_files,
                format_bytes(stats.total_bytes),
                ", ".join(t.name for t in self.targets),
            )
            if not filtered:
                return stats

            if not self.config.dry_run:
                for t in self.targets:
                    logger.info("Checking WebDAV [%s] at %s...", t.name, t.url)
                    self.webdav_clients[t.name].check_connection()

            pending: List[Tuple[TorrentFile, List[Tuple[str, str]]]] = []
            for tf in filtered:
                needed: List[Tuple[str, str]] = []
                for t in self.targets:
                    rpath = self._remote_path_for(t, project_name, tf)
                    if not self.config.overwrite and not self.config.dry_run:
                        rsize = self.webdav_clients[t.name].get_remote_file_size(rpath)
                        if rsize is not None and rsize == tf.size:
                            continue
                    needed.append((t.name, rpath))
                if not needed:
                    logger.info("[skip] Already on all targets: %s", tf.rel_path)
                    stats.skipped_files += 1
                    stats.skipped_bytes += tf.size
                else:
                    pending.append((tf, needed))

            if self.config.dry_run:
                for tf, needed in pending:
                    dests = ", ".join(f"{n}:{p}" for n, p in needed)
                    logger.info(
                        "[dry-run] #%d %s (%s) -> %s",
                        tf.index,
                        tf.rel_path,
                        format_bytes(tf.size),
                        dests,
                    )
                return stats

            if not pending:
                logger.info("All torrent files are already up-to-date on all targets!")
                return stats

            max_batch_bytes = self._compute_disk_budget_bytes(base_temp)
            batches, oversized = build_batches(pending, max_batch_bytes)
            for tf in oversized:
                logger.error(
                    "[oversized] File '%s' (%s) exceeds VPS disk budget (%s); "
                    "skipping to protect disk.",
                    tf.rel_path,
                    format_bytes(tf.size),
                    format_bytes(max_batch_bytes),
                )
                stats.failed_files.append(tf.rel_path)

            logger.info(
                "[bt] Planned %d low-disk batch(es) (budget=%s per batch).",
                len(batches),
                format_bytes(max_batch_bytes),
            )

            for b_idx, batch in enumerate(batches, start=1):
                if self._stop_event.is_set():
                    break
                indices = ",".join(str(tf.index) for tf, _ in batch)
                batch_bytes = sum(tf.size for tf, _ in batch)
                logger.info(
                    "[batch %d/%d] Downloading %d file(s) (%s) [--select-file=%s]",
                    b_idx,
                    len(batches),
                    len(batch),
                    format_bytes(batch_bytes),
                    indices,
                )
                batch_dir = os.path.join(base_temp, f"batch_{b_idx}")
                os.makedirs(batch_dir, exist_ok=True)
                try:
                    cmd = self._build_aria2_cmd_prefix(batch_dir) + [
                        f"--select-file={indices}",
                        torrent_path,
                    ]
                    self._run_aria2(cmd, f"bt-batch-{b_idx}", work_dir=batch_dir)

                    for tf, target_paths in batch:
                        if self._stop_event.is_set():
                            break
                        local_path = (
                            os.path.join(batch_dir, meta.name, *tf.rel_path.split("/"))
                            if meta.is_multi_file
                            else os.path.join(batch_dir, tf.rel_path)
                        )
                        if not os.path.exists(local_path):
                            logger.error(
                                "[failed] Expected downloaded file missing: %s",
                                local_path,
                            )
                            stats.failed_files.append(tf.rel_path)
                            continue
                        try:
                            self._upload_file_to_targets(local_path, tf, target_paths)
                            stats.transferred_files += 1
                            stats.transferred_bytes += tf.size
                            dests = ", ".join(f"{n}:{p}" for n, p in target_paths)
                            logger.info(
                                "[done] %s (%s) -> %s",
                                tf.rel_path,
                                format_bytes(tf.size),
                                dests,
                            )
                        except Exception as exc:
                            logger.error("[failed] Upload %s: %s", tf.rel_path, exc)
                            stats.failed_files.append(tf.rel_path)
                        finally:
                            try:
                                if os.path.exists(local_path):
                                    os.remove(local_path)
                            except OSError:
                                pass
                finally:
                    shutil.rmtree(batch_dir, ignore_errors=True)

            return stats
        finally:
            if temp_dir_obj is not None:
                temp_dir_obj.cleanup()


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="bt_transfer",
        description="低磁盘 BT/磁力 -> 多 WebDAV 自动上传引擎（支持出口绑定防 Abuse + 自动 TrackersList）",
    )
    parser.add_argument("source", help="磁力链接 (magnet:?...) 或本地 .torrent 文件路径")
    parser.add_argument("--project-name", default=None)
    parser.add_argument("--bt-engine", choices=["bitcomet", "aria2"], default="bitcomet")
    parser.add_argument("--bitcomet-bin", default="bitcometd")
    parser.add_argument("--bitcomet-url", default=None)
    parser.add_argument("--bitcomet-user", default="admin")
    parser.add_argument("--bitcomet-pass", default="")
    parser.add_argument("--bitcomet-token", default=None)
    parser.add_argument("--include", action="append", default=[])
    parser.add_argument("--exclude", action="append", default=[])
    parser.add_argument("--overwrite", action="store_true")
    parser.add_argument("--temp-dir", default=None)
    parser.add_argument("--max-disk-mb", type=int, default=None)
    parser.add_argument("--safety-margin-mb", type=int, default=1024)
    parser.add_argument("--bt-interface", default=None)
    parser.add_argument("--bt-proxy", default=None)
    parser.add_argument("--ip-mode", choices=list(VALID_IP_MODES), default="dual")
    parser.add_argument("--no-strict-ip", action="store_true")
    parser.add_argument("--disable-ipv6", action="store_true")
    parser.add_argument("--no-crypto", action="store_true")
    parser.add_argument("--disable-dht", action="store_true")
    parser.add_argument("--require-egress", action="store_true")
    parser.add_argument("--tracker-preset", default="best")
    parser.add_argument("--tracker-url", default=None)
    parser.add_argument("--tracker", action="append", default=[])
    parser.add_argument("--tracker-cache-dir", default=None)
    parser.add_argument("--aria2-bin", default="aria2c")
    parser.add_argument("--aria2-max-speed", default=None)
    parser.add_argument("--bt-max-peers", type=int, default=80)
    parser.add_argument("--retries", type=int, default=3)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%H:%M:%S",
    )

    targets_env = os.environ.get("HFSYNC_TARGETS_JSON")
    if not targets_env:
        logging.error("HFSYNC_TARGETS_JSON environment variable is required.")
        return 1
    targets = [
        WebDAVTarget(
            name=item["name"],
            url=item["url"],
            username=item.get("user") or item.get("username"),
            password=item.get("pass") or item.get("password"),
            remote_dir=item.get("remote_dir", ""),
            verify_ssl=bool(item.get("verify_ssl", True)),
        )
        for item in json.loads(targets_env)
    ]

    cfg = BTTransferConfig(
        source=args.source,
        webdav_targets=targets,
        project_name=args.project_name,
        bt_engine=args.bt_engine,
        bitcomet_bin=args.bitcomet_bin,
        bitcomet_url=args.bitcomet_url,
        bitcomet_user=args.bitcomet_user,
        bitcomet_pass=args.bitcomet_pass,
        bitcomet_token=args.bitcomet_token,
        include_patterns=args.include,
        exclude_patterns=args.exclude,
        overwrite=args.overwrite,
        temp_dir=args.temp_dir,
        max_disk_mb=args.max_disk_mb,
        safety_margin_mb=args.safety_margin_mb,
        bt_interface=args.bt_interface,
        bt_proxy=args.bt_proxy,
        bt_ip_mode=args.ip_mode,
        bt_strict_ip=not args.no_strict_ip,
        bt_disable_ipv6=args.disable_ipv6,
        bt_require_crypto=not args.no_crypto,
        bt_disable_dht=args.disable_dht,
        bt_require_egress=args.require_egress,
        tracker_preset=args.tracker_preset,
        tracker_url=args.tracker_url,
        extra_trackers=args.tracker,
        tracker_cache_dir=args.tracker_cache_dir,
        aria2_bin=args.aria2_bin,
        aria2_max_speed=args.aria2_max_speed,
        bt_max_peers=args.bt_max_peers,
        retries=args.retries,
        dry_run=args.dry_run,
        verbose=args.verbose,
    )

    engine = BTSyncEngine(cfg)

    def _on_sig(signum, _frame):
        logging.warning("Received signal %s, stopping BT sync and restoring firewall...", signum)
        engine.request_stop()
        restore_bt_firewall()

    signal.signal(signal.SIGINT, _on_sig)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _on_sig)

    try:
        stats = engine.run()
    except KeyboardInterrupt:
        return 130
    except Exception as exc:
        logging.error("Fatal error: %s", exc)
        return 1

    logging.info(
        "Summary: total=%d (%s), transferred=%d (%s), skipped=%d (%s), failed=%d",
        stats.total_files,
        format_bytes(stats.total_bytes),
        stats.transferred_files,
        format_bytes(stats.transferred_bytes),
        stats.skipped_files,
        format_bytes(stats.skipped_bytes),
        len(stats.failed_files),
    )
    return 2 if stats.failed_files else 0


if __name__ == "__main__":
    sys.exit(main())
