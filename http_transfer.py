"""Generic HTTP/HTTPS multi-threaded (aria2c) -> Multi-WebDAV sync engine
with automatic disk-budget protection and zero-disk streaming fallback.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import unquote, urlparse

import requests

try:
    from tqdm import tqdm
except ImportError:  # pragma: no cover
    tqdm = None  # type: ignore

from config import WebDAVTarget
from transfer import TransferStats, format_bytes
from webdav_client import WebDAVClient

logger = logging.getLogger(__name__)


@dataclass
class HTTPItem:
    url: str
    filename: str
    size: Optional[int] = None


@dataclass
class HTTPTransferConfig:
    urls: List[str] = field(default_factory=list)
    webdav_targets: List[WebDAVTarget] = field(default_factory=list)
    filename_override: Optional[str] = None  # Only used when len(urls) == 1
    headers: Dict[str, str] = field(default_factory=dict)
    referer: Optional[str] = None
    user_agent: str = "hfsync/1.0"
    proxy: Optional[str] = None
    interface: Optional[str] = None
    overwrite: bool = False

    # Transfer & disk budget settings
    mode: str = "auto"  # auto | aria2 | stream
    temp_dir: Optional[str] = None
    max_disk_mb: Optional[int] = None
    safety_margin_mb: int = 1024

    # aria2c settings
    aria2_bin: str = "aria2c"
    aria2_connections: int = 16
    aria2_splits: int = 16
    aria2_min_split_size: str = "4M"
    aria2_max_speed: Optional[str] = None

    # Network & retry
    chunk_size: int = 1024 * 1024
    connect_timeout: int = 30
    read_timeout: int = 300
    retries: int = 3
    retry_delay: float = 3.0
    dry_run: bool = False
    verbose: bool = False


def parse_content_disposition_filename(header_val: str) -> Optional[str]:
    """Extract filename from a Content-Disposition header (RFC 5987 & basic)."""
    if not header_val:
        return None
    # RFC 5987: filename*=UTF-8''example%20file.zip
    m = re.search(r"filename\*\s*=\s*(?:UTF-8''|utf-8'')([^;\r\n]+)", header_val)
    if m:
        name = unquote(m.group(1).strip().strip('"'))
        if name:
            return os.path.basename(name)
    m2 = re.search(r'filename\s*=\s*"([^"]+)"', header_val)
    if m2:
        name = unquote(m2.group(1).strip())
        if name:
            return os.path.basename(name)
    m3 = re.search(r"filename\s*=\s*([^;\r\n]+)", header_val)
    if m3:
        name = unquote(m3.group(1).strip().strip('"'))
        if name:
            return os.path.basename(name)
    return None


def infer_filename_from_url(url: str) -> str:
    path = unquote(urlparse(url).path)
    base = os.path.basename(path.rstrip("/"))
    return base if base else "download.bin"


class HTTPSyncEngine:
    """Downloads arbitrary HTTP/HTTPS URLs with aria2c (or zero-disk stream)
    and uploads them to one or more WebDAV nodes, immediately deleting temp files.
    """

    def __init__(self, config: HTTPTransferConfig) -> None:
        self.config = config
        if not config.webdav_targets:
            raise ValueError("At least one WebDAV target must be configured.")
        if not config.urls:
            raise ValueError("At least one HTTP/HTTPS URL must be provided.")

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
        self._stop_event = threading.Event()

    def request_stop(self) -> None:
        self._stop_event.set()

    def _request_headers(self) -> Dict[str, str]:
        hdrs = {"User-Agent": self.config.user_agent}
        if self.config.referer:
            hdrs["Referer"] = self.config.referer
        hdrs.update(self.config.headers)
        return hdrs

    def _proxies(self) -> Optional[Dict[str, str]]:
        if self.config.proxy:
            return {"http": self.config.proxy, "https": self.config.proxy}
        return None

    def probe_url(self, url: str, filename_override: Optional[str] = None) -> HTTPItem:
        """Probe URL via HEAD to determine final filename and Content-Length."""
        filename = filename_override
        size: Optional[int] = None
        try:
            resp = requests.head(
                url,
                headers=self._request_headers(),
                proxies=self._proxies(),
                allow_redirects=True,
                timeout=(self.config.connect_timeout, 30),
            )
            if resp.status_code < 400:
                cl = resp.headers.get("Content-Length")
                if cl and cl.isdigit():
                    size = int(cl)
                if not filename:
                    cd = resp.headers.get("Content-Disposition", "")
                    filename = parse_content_disposition_filename(cd)
                if not filename:
                    filename = infer_filename_from_url(resp.url)
        except Exception as exc:
            logger.debug("HEAD probe failed for %s: %s", url, exc)

        if not filename:
            filename = infer_filename_from_url(url)
        return HTTPItem(url=url, filename=filename, size=size)

    def _remote_path_for(self, target: WebDAVTarget, item: HTTPItem) -> str:
        base = target.remote_dir.strip("/")
        if base:
            return f"{base}/{item.filename.lstrip('/')}"
        return item.filename.lstrip("/")

    def _can_use_aria2(self, size: Optional[int], temp_dir: str) -> bool:
        if self.config.mode == "stream":
            return False
        if not self.aria2_path:
            if self.config.mode == "aria2":
                raise RuntimeError(
                    f"aria2c binary '{self.config.aria2_bin}' not found in PATH."
                )
            return False
        if self.config.mode == "aria2":
            return True
        if size is None:
            return True
        free_bytes = shutil.disk_usage(temp_dir).free
        safety_bytes = self.config.safety_margin_mb * 1024 * 1024
        usable = max(0, free_bytes - safety_bytes)
        if self.config.max_disk_mb is not None:
            usable = min(usable, max(0, self.config.max_disk_mb * 1024 * 1024))
        return size <= usable

    def _download_with_aria2(self, item: HTTPItem, temp_dir: str) -> str:
        assert self.aria2_path is not None
        temp_name = f"{uuid.uuid4().hex}_{item.filename}"
        local_path = os.path.join(temp_dir, temp_name)

        cmd = [
            self.aria2_path,
            "--max-connection-per-server",
            str(self.config.aria2_connections),
            "--split",
            str(self.config.aria2_splits),
            "--min-split-size",
            self.config.aria2_min_split_size,
            "--continue=true",
            "--allow-overwrite=true",
            "--auto-file-renaming=false",
            "--file-allocation=none",
            "--max-tries",
            str(max(1, self.config.retries)),
            "--retry-wait",
            str(int(max(1, self.config.retry_delay))),
            "--connect-timeout",
            str(self.config.connect_timeout),
            "--timeout",
            str(self.config.read_timeout),
            "--console-log-level=warn",
            "--summary-interval=0",
            "--dir",
            temp_dir,
            "--out",
            temp_name,
        ]
        if self.config.aria2_max_speed:
            cmd.extend(["--max-overall-download-limit", self.config.aria2_max_speed])
        if self.config.proxy:
            cmd.extend(["--all-proxy", self.config.proxy])
        if self.config.interface:
            cmd.extend(["--interface", self.config.interface])
        for k, v in self._request_headers().items():
            cmd.extend(["--header", f"{k}: {v}"])
        cmd.append(item.url)

        logger.info(
            "[aria2c] Downloading %s (%s) with -x %d -s %d",
            item.filename,
            format_bytes(item.size) if item.size is not None else "unknown size",
            self.config.aria2_connections,
            self.config.aria2_splits,
        )

        proc = subprocess.Popen(
            cmd,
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
                    raise KeyboardInterrupt("Interrupted by user")
                stripped = line.strip()
                if stripped:
                    output_lines.append(stripped)
                    if self.config.verbose:
                        logger.debug("[aria2c] %s", stripped)
            rc = proc.wait()
            if rc != 0:
                tail = " | ".join(output_lines[-5:])
                raise RuntimeError(
                    f"aria2c exited with code {rc} for {item.url}: {tail}"
                )
        except BaseException:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
            self._remove_temp(local_path)
            raise
        finally:
            if proc.stdout is not None:
                proc.stdout.close()

        if not os.path.exists(local_path):
            raise FileNotFoundError(f"aria2c output file missing: {local_path}")
        return local_path

    @staticmethod
    def _remove_temp(path: str) -> None:
        for candidate in (path, path + ".aria2"):
            try:
                if os.path.exists(candidate):
                    os.remove(candidate)
            except OSError:
                pass

    def _upload_local_to_targets(
        self,
        local_path: str,
        item: HTTPItem,
        target_paths: List[Tuple[str, str]],
    ) -> None:
        def _upload_one(tname: str, rpath: str) -> None:
            client = self.webdav_clients[tname]
            size = os.path.getsize(local_path)
            label = (
                f"Upload[{tname}] {item.filename}"
                if len(self.targets) > 1
                else f"Upload {item.filename}"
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
            futs = {pool.submit(_upload_one, tn, rp): tn for tn, rp in target_paths}
            for fut in as_completed(futs):
                tn = futs[fut]
                try:
                    fut.result()
                except Exception as exc:
                    errors.append(f"{tn}: {exc}")
        if errors:
            raise RuntimeError("; ".join(errors))

    def _stream_to_targets(
        self, item: HTTPItem, target_paths: List[Tuple[str, str]]
    ) -> None:
        errors: List[str] = []
        for tname, rpath in target_paths:
            logger.info(
                "[stream->%s] Zero-disk streaming %s -> %s",
                tname,
                item.filename,
                rpath,
            )
            try:
                resp = requests.get(
                    item.url,
                    headers=self._request_headers(),
                    proxies=self._proxies(),
                    stream=True,
                    timeout=(self.config.connect_timeout, self.config.read_timeout),
                )
                resp.raise_for_status()
                cl_hdr = resp.headers.get("Content-Length")
                content_len = (
                    int(cl_hdr) if (cl_hdr and cl_hdr.isdigit()) else item.size
                )
                label = (
                    f"Stream[{tname}] {item.filename}"
                    if len(self.targets) > 1
                    else f"Stream {item.filename}"
                )
                pbar = (
                    tqdm(
                        total=content_len if (content_len and content_len > 0) else None,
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
                    self.webdav_clients[tname].upload_stream(
                        chunks=resp.iter_content(chunk_size=self.config.chunk_size),
                        remote_path=rpath,
                        content_length=content_len,
                        progress_cb=pbar.update if pbar else None,
                    )
                finally:
                    resp.close()
                    if pbar is not None:
                        pbar.close()
            except Exception as exc:
                errors.append(f"{tname}: {exc}")
        if errors:
            raise RuntimeError("; ".join(errors))

    def run(self) -> TransferStats:
        items: List[HTTPItem] = []
        for idx, url in enumerate(self.config.urls):
            override = (
                self.config.filename_override
                if (len(self.config.urls) == 1 and idx == 0)
                else None
            )
            items.append(self.probe_url(url, override))

        stats = TransferStats(
            total_files=len(items),
            total_bytes=sum(i.size or 0 for i in items),
        )
        logger.info(
            "[http] Prepared %d URL(s) (known size %s). Targets: %s",
            stats.total_files,
            format_bytes(stats.total_bytes),
            ", ".join(t.name for t in self.targets),
        )

        if not self.config.dry_run:
            for t in self.targets:
                logger.info("Checking WebDAV [%s] at %s...", t.name, t.url)
                self.webdav_clients[t.name].check_connection()

        pending: List[Tuple[HTTPItem, List[Tuple[str, str]]]] = []
        for item in items:
            needed: List[Tuple[str, str]] = []
            for t in self.targets:
                rpath = self._remote_path_for(t, item)
                if not self.config.overwrite and not self.config.dry_run and item.size is not None:
                    rsize = self.webdav_clients[t.name].get_remote_file_size(rpath)
                    if rsize is not None and rsize == item.size:
                        continue
                needed.append((t.name, rpath))
            if not needed:
                logger.info("[skip] Already on all targets: %s", item.filename)
                stats.skipped_files += 1
                stats.skipped_bytes += item.size or 0
            else:
                pending.append((item, needed))

        if self.config.dry_run:
            for item, needed in pending:
                dests = ", ".join(f"{n}:{p}" for n, p in needed)
                size_desc = format_bytes(item.size) if item.size is not None else "unknown"
                logger.info("[dry-run] %s (%s) -> %s", item.filename, size_desc, dests)
            return stats

        if not pending:
            logger.info("All HTTP files are already up-to-date on all targets!")
            return stats

        temp_dir_obj = None
        if self.config.temp_dir:
            os.makedirs(self.config.temp_dir, exist_ok=True)
            temp_dir = self.config.temp_dir
        else:
            temp_dir_obj = tempfile.TemporaryDirectory(prefix="hfsync_http_")
            temp_dir = temp_dir_obj.name

        try:
            for idx, (item, target_paths) in enumerate(pending, start=1):
                if self._stop_event.is_set():
                    break
                logger.info("[%d/%d] Processing %s", idx, len(pending), item.filename)
                try:
                    if self._can_use_aria2(item.size, temp_dir):
                        local_path = self._download_with_aria2(item, temp_dir)
                        actual_size = os.path.getsize(local_path)
                        try:
                            self._upload_local_to_targets(local_path, item, target_paths)
                        finally:
                            self._remove_temp(local_path)
                        stats.transferred_bytes += actual_size
                    else:
                        self._stream_to_targets(item, target_paths)
                        stats.transferred_bytes += item.size or 0
                    stats.transferred_files += 1
                    dests = ", ".join(f"{n}:{p}" for n, p in target_paths)
                    logger.info("[done] %s -> %s", item.filename, dests)
                except KeyboardInterrupt:
                    self.request_stop()
                    raise
                except Exception as exc:
                    logger.error("[failed] %s: %s", item.filename, exc)
                    stats.failed_files.append(item.filename)
        finally:
            if temp_dir_obj is not None:
                temp_dir_obj.cleanup()

        return stats


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="http_transfer",
        description="通用 HTTP/HTTPS 多线程 (aria2c) -> 多 WebDAV 自动上传引擎",
    )
    parser.add_argument("urls", nargs="*", help="一个或多个 HTTP/HTTPS 下载链接")
    parser.add_argument("--url-file", default=None, help="包含多个 URL 的文本文件（每行一个）")
    parser.add_argument("--filename", default=None, help="单文件时覆盖保存的文件名")
    parser.add_argument("-H", "--header", action="append", default=[], help="自定义请求头，如 'Cookie: ...'")
    parser.add_argument("--referer", default=None)
    parser.add_argument("--user-agent", default="hfsync/1.0")
    parser.add_argument("--proxy", default=None)
    parser.add_argument("--interface", default=None)
    parser.add_argument("--overwrite", action="store_true")
    parser.add_argument("--mode", choices=["auto", "aria2", "stream"], default="auto")
    parser.add_argument("--temp-dir", default=None)
    parser.add_argument("--max-disk-mb", type=int, default=None)
    parser.add_argument("--safety-margin-mb", type=int, default=1024)
    parser.add_argument("--aria2-bin", default="aria2c")
    parser.add_argument("-x", "--aria2-connections", type=int, default=16)
    parser.add_argument("-s", "--aria2-splits", type=int, default=16)
    parser.add_argument("-k", "--aria2-min-split-size", default="4M")
    parser.add_argument("--aria2-max-speed", default=None)
    parser.add_argument("--retries", type=int, default=3)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%H:%M:%S",
    )

    urls = list(args.urls)
    if args.url_file:
        for line in Path(args.url_file).read_text(encoding="utf-8").splitlines():
            u = line.strip()
            if u and not u.startswith("#"):
                urls.append(u)
    if not urls:
        logging.error("No URLs provided.")
        return 1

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

    headers: Dict[str, str] = {}
    for h in args.header:
        if ":" in h:
            k, v = h.split(":", 1)
            headers[k.strip()] = v.strip()

    cfg = HTTPTransferConfig(
        urls=urls,
        webdav_targets=targets,
        filename_override=args.filename,
        headers=headers,
        referer=args.referer,
        user_agent=args.user_agent,
        proxy=args.proxy,
        interface=args.interface,
        overwrite=args.overwrite,
        mode=args.mode,
        temp_dir=args.temp_dir,
        max_disk_mb=args.max_disk_mb,
        safety_margin_mb=args.safety_margin_mb,
        aria2_bin=args.aria2_bin,
        aria2_connections=args.aria2_connections,
        aria2_splits=args.aria2_splits,
        aria2_min_split_size=args.aria2_min_split_size,
        aria2_max_speed=args.aria2_max_speed,
        retries=args.retries,
        dry_run=args.dry_run,
        verbose=args.verbose,
    )

    engine = HTTPSyncEngine(cfg)

    def _on_sig(signum, _frame):
        logging.warning("Received signal %s, stopping HTTP sync...", signum)
        engine.request_stop()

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
