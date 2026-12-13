"""Core transfer engine supporting aria2c multi-threaded download + multi-WebDAV sync
with automatic disk-budget protection and zero-disk streaming fallback.
"""

from __future__ import annotations

import logging
import os
import queue
import shutil
import subprocess
import tempfile
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

try:
    from tqdm import tqdm
except ImportError:  # pragma: no cover
    tqdm = None  # type: ignore

from config import TransferConfig, WebDAVTarget
from hf_client import HuggingFaceClient, RepoFile
from webdav_client import WebDAVClient

logger = logging.getLogger(__name__)


def format_bytes(num: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(num) < 1024.0:
            return f"{num:.2f} {unit}"
        num /= 1024.0
    return f"{num:.2f} PB"


@dataclass
class TransferStats:
    total_files: int = 0
    total_bytes: int = 0
    transferred_files: int = 0
    transferred_bytes: int = 0
    skipped_files: int = 0
    skipped_bytes: int = 0
    failed_files: List[str] = None  # type: ignore

    def __post_init__(self) -> None:
        if self.failed_files is None:
            self.failed_files = []


@dataclass
class _UploadJob:
    repo_file: RepoFile
    target_paths: List[Tuple[str, str]]  # [(target_name, remote_path), ...]
    local_path: Optional[str]  # None means direct zero-disk stream


class _StopSentinel:
    pass


_SENTINEL = _StopSentinel()


class SyncEngine:
    """Orchestrates downloading from Hugging Face and uploading to 1+ WebDAV nodes."""

    def __init__(self, config: TransferConfig) -> None:
        self.config = config
        self.hf = HuggingFaceClient(
            endpoint=config.hf_endpoint,
            token=config.hf_token,
            connect_timeout=config.connect_timeout,
            read_timeout=config.read_timeout,
        )
        targets = config.resolved_targets()
        if not targets:
            raise ValueError("At least one WebDAV target must be configured.")

        self.targets: List[WebDAVTarget] = targets
        self.webdav_clients: Dict[str, WebDAVClient] = {}
        for t in targets:
            self.webdav_clients[t.name] = WebDAVClient(
                base_url=t.url,
                username=t.username,
                password=t.password,
                verify_ssl=t.verify_ssl,
                connect_timeout=config.connect_timeout,
                read_timeout=max(config.read_timeout, 300),
            )
        # Backward-compatible attribute for single-target callers
        self.webdav = self.webdav_clients[targets[0].name]

        self.aria2_path = shutil.which(config.aria2_bin)
        self._stop_event = threading.Event()
        self._disk_cond = threading.Condition()
        self._active_temp_files: set[str] = set()
        self._active_temp_bytes: int = 0

    def request_stop(self) -> None:
        """Signal running threads/subprocesses to stop cleanly."""
        self._stop_event.set()
        with self._disk_cond:
            self._disk_cond.notify_all()

    def _remote_path_for(self, target: WebDAVTarget, repo_file: RepoFile) -> str:
        base = target.remote_dir.strip("/")
        if not base:
            base = self.config.repo_id.strip("/")
        return f"{base}/{repo_file.path.lstrip('/')}"

    def _available_disk_budget_bytes(self, temp_dir: str) -> int:
        """Calculate usable disk space in bytes for temporary downloads."""
        free_bytes = shutil.disk_usage(temp_dir).free
        safety_bytes = self.config.safety_margin_mb * 1024 * 1024
        usable_free = max(0, free_bytes - safety_bytes)

        if self.config.max_disk_mb is not None:
            cap_bytes = max(0, self.config.max_disk_mb * 1024 * 1024)
            remaining_cap = max(0, cap_bytes - self._active_temp_bytes)
            return min(usable_free, remaining_cap)
        return usable_free

    def _can_use_aria2_for(self, file_size: int, temp_dir: str) -> bool:
        if self.config.mode == "stream":
            return False
        if not self.aria2_path:
            if self.config.mode == "aria2":
                raise RuntimeError(
                    f"aria2c binary '{self.config.aria2_bin}' not found in PATH. "
                    "Install aria2 (e.g. `sudo apt install aria2`) or use --mode stream."
                )
            return False
        if self.config.mode == "aria2":
            return True
        free_plus_active = (
            shutil.disk_usage(temp_dir).free + self._active_temp_bytes
        )
        safety_bytes = self.config.safety_margin_mb * 1024 * 1024
        max_possible = max(0, free_plus_active - safety_bytes)
        if self.config.max_disk_mb is not None:
            max_possible = min(max_possible, self.config.max_disk_mb * 1024 * 1024)
        return file_size <= max_possible

    def _wait_for_disk_space(self, needed_bytes: int, temp_dir: str) -> bool:
        """Wait until enough disk budget is free for `needed_bytes`."""
        with self._disk_cond:
            while not self._stop_event.is_set():
                if self._available_disk_budget_bytes(temp_dir) >= needed_bytes:
                    return True
                if self._active_temp_bytes == 0:
                    return False
                logger.info(
                    "Disk budget tight (need %s, active temp %s); "
                    "waiting for current upload to finish and free space...",
                    format_bytes(needed_bytes),
                    format_bytes(self._active_temp_bytes),
                )
                self._disk_cond.wait(timeout=1.0)
        return False

    def _register_temp_file(self, path: str, expected_bytes: int) -> None:
        with self._disk_cond:
            self._active_temp_files.add(path)
            self._active_temp_bytes += expected_bytes

    def _cleanup_temp_file(self, path: Optional[str], expected_bytes: int = 0) -> None:
        if not path:
            return
        for candidate in (path, path + ".aria2"):
            try:
                if os.path.exists(candidate):
                    os.remove(candidate)
            except OSError as exc:
                logger.warning("Failed to remove temp file %s: %s", candidate, exc)
        with self._disk_cond:
            self._active_temp_files.discard(path)
            self._active_temp_bytes = max(0, self._active_temp_bytes - expected_bytes)
            self._disk_cond.notify_all()

    def _cleanup_all_temp_files(self) -> None:
        with self._disk_cond:
            paths = list(self._active_temp_files)
            self._active_temp_files.clear()
            self._active_temp_bytes = 0
        for p in paths:
            for candidate in (p, p + ".aria2"):
                try:
                    if os.path.exists(candidate):
                        os.remove(candidate)
                except OSError:
                    pass

    def _download_with_aria2(self, repo_file: RepoFile, temp_dir: str) -> str:
        """Download a single file using aria2c with multi-threaded connections."""
        assert self.aria2_path is not None
        final_url, safe_headers, _ = self.hf.resolve_download_target(
            self.config.repo_id,
            repo_file.path,
            self.config.repo_type,
            self.config.revision,
        )

        temp_name = f"{uuid.uuid4().hex}_{os.path.basename(repo_file.path)}"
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
        for k, v in safe_headers.items():
            cmd.extend(["--header", f"{k}: {v}"])
        cmd.append(final_url)

        logger.info(
            "[aria2c] Downloading %s (%s) with -x %d -s %d",
            repo_file.path,
            format_bytes(repo_file.size),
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
                    raise KeyboardInterrupt("Transfer interrupted by user")
                stripped = line.strip()
                if stripped:
                    output_lines.append(stripped)
                    if self.config.verbose:
                        logger.debug("[aria2c] %s", stripped)
            returncode = proc.wait()
            if returncode != 0:
                tail = " | ".join(output_lines[-5:])
                raise RuntimeError(
                    f"aria2c exited with code {returncode} for {repo_file.path}: {tail}"
                )
        except BaseException:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
            self._cleanup_temp_file(local_path, 0)
            raise
        finally:
            if proc.stdout is not None:
                proc.stdout.close()

        if not os.path.exists(local_path):
            raise FileNotFoundError(
                f"aria2c succeeded but output file not found: {local_path}"
            )
        return local_path

    def _upload_one_target_from_local(
        self,
        target_name: str,
        repo_file: RepoFile,
        local_path: str,
        remote_path: str,
    ) -> None:
        client = self.webdav_clients[target_name]
        file_size = os.path.getsize(local_path)
        label = (
            f"Upload[{target_name}] {os.path.basename(repo_file.path)}"
            if len(self.targets) > 1
            else f"Upload {os.path.basename(repo_file.path)}"
        )
        pbar = (
            tqdm(
                total=file_size,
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
                remote_path=remote_path,
                chunk_size=self.config.chunk_size,
                progress_cb=pbar.update if pbar else None,
            )
        finally:
            if pbar is not None:
                pbar.close()

    def _upload_from_local_multi(
        self,
        repo_file: RepoFile,
        local_path: str,
        target_paths: List[Tuple[str, str]],
    ) -> None:
        """Upload a local file to one or multiple WebDAV targets concurrently."""
        if len(target_paths) == 1:
            tname, rpath = target_paths[0]
            self._with_retries(
                f"Upload[{tname}] {repo_file.path}",
                lambda: self._upload_one_target_from_local(
                    tname, repo_file, local_path, rpath
                ),
            )
            return

        errors: List[str] = []
        with ThreadPoolExecutor(max_workers=len(target_paths)) as pool:
            futs = {
                pool.submit(
                    self._with_retries,
                    f"Upload[{tname}] {repo_file.path}",
                    lambda tn=tname, rp=rpath: self._upload_one_target_from_local(
                        tn, repo_file, local_path, rp
                    ),
                ): tname
                for tname, rpath in target_paths
            }
            for fut in as_completed(futs):
                tname = futs[fut]
                try:
                    fut.result()
                except Exception as exc:
                    errors.append(f"{tname}: {exc}")
        if errors:
            raise RuntimeError("; ".join(errors))

    def _stream_direct_one(
        self, target_name: str, repo_file: RepoFile, remote_path: str
    ) -> None:
        """Zero-disk transfer to a single WebDAV target."""
        logger.info(
            "[stream->%s] Zero-disk streaming %s (%s) -> %s",
            target_name,
            repo_file.path,
            format_bytes(repo_file.size),
            remote_path,
        )
        resp, content_length = self.hf.open_download_stream(
            self.config.repo_id,
            repo_file.path,
            self.config.repo_type,
            self.config.revision,
        )
        expected_len = content_length if content_length is not None else repo_file.size
        label = (
            f"Stream[{target_name}] {os.path.basename(repo_file.path)}"
            if len(self.targets) > 1
            else f"Stream {os.path.basename(repo_file.path)}"
        )
        pbar = (
            tqdm(
                total=expected_len if expected_len > 0 else None,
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
            chunks = resp.iter_content(chunk_size=self.config.chunk_size)
            self.webdav_clients[target_name].upload_stream(
                chunks=chunks,
                remote_path=remote_path,
                content_length=expected_len,
                progress_cb=pbar.update if pbar else None,
            )
        finally:
            resp.close()
            if pbar is not None:
                pbar.close()

    def _stream_direct_multi(
        self, repo_file: RepoFile, target_paths: List[Tuple[str, str]]
    ) -> None:
        errors: List[str] = []
        for tname, rpath in target_paths:
            try:
                self._with_retries(
                    f"Stream[{tname}] {repo_file.path}",
                    lambda tn=tname, rp=rpath: self._stream_direct_one(
                        tn, repo_file, rp
                    ),
                )
            except Exception as exc:
                errors.append(f"{tname}: {exc}")
        if errors:
            raise RuntimeError("; ".join(errors))

    def _with_retries(self, label: str, fn):
        last_exc: Optional[Exception] = None
        attempts = max(1, self.config.retries)
        for attempt in range(1, attempts + 1):
            if self._stop_event.is_set():
                raise KeyboardInterrupt("Transfer interrupted")
            try:
                return fn()
            except KeyboardInterrupt:
                raise
            except Exception as exc:
                last_exc = exc
                if attempt < attempts:
                    delay = self.config.retry_delay * attempt
                    logger.warning(
                        "%s failed (attempt %d/%d): %s. Retrying in %.1fs...",
                        label,
                        attempt,
                        attempts,
                        exc,
                        delay,
                    )
                    time.sleep(delay)
        assert last_exc is not None
        raise last_exc

    def run(self) -> TransferStats:
        """Execute the full repository sync from Hugging Face to WebDAV target(s)."""
        logger.info(
            "Listing files in Hugging Face %s '%s' (revision=%s)...",
            self.config.repo_type,
            self.config.repo_id,
            self.config.revision,
        )
        files = self.hf.list_files(
            repo_id=self.config.repo_id,
            repo_type=self.config.repo_type,
            revision=self.config.revision,
            include_patterns=self.config.include_patterns or None,
            exclude_patterns=self.config.exclude_patterns or None,
        )

        stats = TransferStats(
            total_files=len(files),
            total_bytes=sum(f.size for f in files),
        )
        logger.info(
            "Found %d files (total %s). Targets: %s",
            stats.total_files,
            format_bytes(stats.total_bytes),
            ", ".join(t.name for t in self.targets),
        )
        if not files:
            return stats

        if not self.config.dry_run:
            for t in self.targets:
                logger.info("Checking WebDAV connection [%s] at %s...", t.name, t.url)
                self.webdav_clients[t.name].check_connection()

        # Pre-check which targets still need each file
        pending_files: List[Tuple[RepoFile, List[Tuple[str, str]]]] = []
        for rf in files:
            needed: List[Tuple[str, str]] = []
            for t in self.targets:
                rpath = self._remote_path_for(t, rf)
                if not self.config.overwrite and not self.config.dry_run:
                    rsize = self.webdav_clients[t.name].get_remote_file_size(rpath)
                    if rsize is not None and rsize == rf.size:
                        continue
                needed.append((t.name, rpath))
            if not needed:
                logger.info(
                    "[skip] Already exists on all targets (%s): %s",
                    format_bytes(rf.size),
                    rf.path,
                )
                stats.skipped_files += 1
                stats.skipped_bytes += rf.size
            else:
                pending_files.append((rf, needed))

        if self.config.dry_run:
            for rf, needed in pending_files:
                dest_desc = ", ".join(f"{n}:{p}" for n, p in needed)
                logger.info(
                    "[dry-run] Would transfer %s (%s) -> %s",
                    rf.path,
                    format_bytes(rf.size),
                    dest_desc,
                )
            return stats

        if not pending_files:
            logger.info("All files are already up-to-date on all WebDAV targets!")
            return stats

        if self.config.mode == "auto" and not self.aria2_path:
            logger.warning(
                "aria2c not found in PATH; falling back to zero-disk HTTP streaming mode."
            )

        temp_dir_obj = None
        if self.config.temp_dir:
            os.makedirs(self.config.temp_dir, exist_ok=True)
            temp_dir = self.config.temp_dir
        else:
            temp_dir_obj = tempfile.TemporaryDirectory(prefix="hf_webdav_")
            temp_dir = temp_dir_obj.name

        try:
            if self.config.pipeline and len(pending_files) > 1:
                self._run_pipelined(pending_files, temp_dir, stats)
            else:
                self._run_sequential(pending_files, temp_dir, stats)
        finally:
            self._cleanup_all_temp_files()
            if temp_dir_obj is not None:
                temp_dir_obj.cleanup()

        return stats

    def _run_sequential(
        self,
        pending_files: List[Tuple[RepoFile, List[Tuple[str, str]]]],
        temp_dir: str,
        stats: TransferStats,
    ) -> None:
        for idx, (rf, target_paths) in enumerate(pending_files, start=1):
            if self._stop_event.is_set():
                break
            logger.info(
                "[%d/%d] Processing %s (%s)",
                idx,
                len(pending_files),
                rf.path,
                format_bytes(rf.size),
            )
            try:
                use_aria2 = self._can_use_aria2_for(rf.size, temp_dir)
                if use_aria2:
                    local_path = self._with_retries(
                        f"Download {rf.path}",
                        lambda: self._download_with_aria2(rf, temp_dir),
                    )
                    self._register_temp_file(local_path, rf.size)
                    try:
                        self._upload_from_local_multi(rf, local_path, target_paths)
                    finally:
                        self._cleanup_temp_file(local_path, rf.size)
                else:
                    self._stream_direct_multi(rf, target_paths)
                stats.transferred_files += 1
                stats.transferred_bytes += rf.size
                dest_desc = ", ".join(f"{n}:{p}" for n, p in target_paths)
                logger.info(
                    "[done] %s (%s) -> %s",
                    rf.path,
                    format_bytes(rf.size),
                    dest_desc,
                )
            except KeyboardInterrupt:
                self.request_stop()
                raise
            except Exception as exc:
                logger.error("[failed] %s: %s", rf.path, exc)
                stats.failed_files.append(rf.path)

    def _run_pipelined(
        self,
        pending_files: List[Tuple[RepoFile, List[Tuple[str, str]]]],
        temp_dir: str,
        stats: TransferStats,
    ) -> None:
        """Download next file with aria2c while uploading current file to WebDAV(s)."""
        job_queue: queue.Queue = queue.Queue(maxsize=1)
        stats_lock = threading.Lock()

        def _uploader_worker() -> None:
            while True:
                item = job_queue.get()
                try:
                    if item is _SENTINEL:
                        return
                    assert isinstance(item, _UploadJob)
                    rf = item.repo_file
                    if self._stop_event.is_set():
                        if item.local_path is not None:
                            self._cleanup_temp_file(item.local_path, rf.size)
                        continue
                    try:
                        if item.local_path is not None:
                            self._upload_from_local_multi(
                                rf, item.local_path, item.target_paths
                            )
                        else:
                            self._stream_direct_multi(rf, item.target_paths)
                        with stats_lock:
                            stats.transferred_files += 1
                            stats.transferred_bytes += rf.size
                        dest_desc = ", ".join(
                            f"{n}:{p}" for n, p in item.target_paths
                        )
                        logger.info(
                            "[done] %s (%s) -> %s",
                            rf.path,
                            format_bytes(rf.size),
                            dest_desc,
                        )
                    except KeyboardInterrupt:
                        self.request_stop()
                    except Exception as exc:
                        logger.error("[failed] Upload %s: %s", rf.path, exc)
                        with stats_lock:
                            stats.failed_files.append(rf.path)
                    finally:
                        if item.local_path is not None:
                            self._cleanup_temp_file(item.local_path, rf.size)
                finally:
                    job_queue.task_done()

        uploader = threading.Thread(
            target=_uploader_worker, name="webdav-uploader", daemon=True
        )
        uploader.start()

        try:
            for idx, (rf, target_paths) in enumerate(pending_files, start=1):
                if self._stop_event.is_set():
                    break
                logger.info(
                    "[%d/%d] Preparing %s (%s)",
                    idx,
                    len(pending_files),
                    rf.path,
                    format_bytes(rf.size),
                )
                try:
                    use_aria2 = self._can_use_aria2_for(rf.size, temp_dir)
                    if use_aria2 and self._wait_for_disk_space(rf.size, temp_dir):
                        local_path = self._with_retries(
                            f"Download {rf.path}",
                            lambda: self._download_with_aria2(rf, temp_dir),
                        )
                        self._register_temp_file(local_path, rf.size)
                        job_queue.put(_UploadJob(rf, target_paths, local_path))
                    else:
                        if use_aria2 and not self._stop_event.is_set():
                            logger.warning(
                                "File %s (%s) exceeds available disk budget; "
                                "switching to zero-disk streaming.",
                                rf.path,
                                format_bytes(rf.size),
                            )
                        if not self._stop_event.is_set():
                            job_queue.put(_UploadJob(rf, target_paths, None))
                except KeyboardInterrupt:
                    self.request_stop()
                    raise
                except Exception as exc:
                    logger.error("[failed] Download %s: %s", rf.path, exc)
                    with stats_lock:
                        stats.failed_files.append(rf.path)
        finally:
            job_queue.put(_SENTINEL)
            uploader.join()
