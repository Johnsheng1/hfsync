"""WebDAV client with recursive MKCOL, existence check, and streaming PUT."""

from __future__ import annotations

import logging
import os
import threading
import xml.etree.ElementTree as ET
from typing import Callable, Iterable, Optional, Set
from urllib.parse import quote

import requests
from requests.auth import HTTPBasicAuth

logger = logging.getLogger(__name__)

ProgressCallback = Callable[[int], None]


class _IterableUploadStream:
    """Wraps a chunk iterator with a known length for requests.put().

    Many WebDAV servers (Alist, Nextcloud, Nginx WebDAV, etc.) reject
    `Transfer-Encoding: chunked` on PUT requests and require `Content-Length`.
    Providing `__len__` causes `requests` to send `Content-Length` while still
    streaming chunks without buffering the whole file in memory.
    """

    def __init__(
        self,
        chunks: Iterable[bytes],
        total_size: int,
        progress_cb: Optional[ProgressCallback] = None,
    ) -> None:
        self._chunks = chunks
        self._total_size = total_size
        self._progress_cb = progress_cb

    def __len__(self) -> int:
        return self._total_size

    def __iter__(self):
        for chunk in self._chunks:
            if chunk:
                if self._progress_cb:
                    self._progress_cb(len(chunk))
                yield chunk


class WebDAVClient:
    """Thread-safe WebDAV client for streaming uploads and directory management."""

    def __init__(
        self,
        base_url: str,
        username: Optional[str] = None,
        password: Optional[str] = None,
        verify_ssl: bool = True,
        connect_timeout: int = 30,
        read_timeout: int = 300,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.verify_ssl = verify_ssl
        self.timeout = (connect_timeout, read_timeout)
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": "hf-webdav-sync/1.0"})
        if username is not None:
            self.session.auth = HTTPBasicAuth(username, password or "")
        self._created_dirs: Set[str] = set()
        self._dir_lock = threading.Lock()

    def build_url(self, remote_path: str) -> str:
        """Build properly percent-encoded WebDAV URL for a relative path."""
        clean = remote_path.strip("/")
        if not clean:
            return self.base_url + "/"
        encoded = "/".join(quote(part, safe="") for part in clean.split("/") if part)
        return f"{self.base_url}/{encoded}"

    def check_connection(self) -> None:
        """Verify WebDAV endpoint reachability and credentials."""
        url = self.base_url + "/"
        resp = self.session.request(
            "OPTIONS", url, verify=self.verify_ssl, timeout=self.timeout
        )
        if resp.status_code in (401, 403):
            raise PermissionError(
                f"WebDAV authentication failed ({resp.status_code}) at {url}"
            )
        if resp.status_code >= 400 and resp.status_code != 405:
            # Some servers don't allow OPTIONS; fallback to PROPFIND Depth: 0
            resp2 = self.session.request(
                "PROPFIND",
                url,
                headers={"Depth": "0"},
                verify=self.verify_ssl,
                timeout=self.timeout,
            )
            if resp2.status_code in (401, 403):
                raise PermissionError(
                    f"WebDAV authentication failed ({resp2.status_code}) at {url}"
                )
            if resp2.status_code >= 400:
                resp2.raise_for_status()

    def ensure_dir(self, remote_dir: str) -> None:
        """Recursively create remote directories via MKCOL (idempotent & cached)."""
        clean = remote_dir.strip("/")
        if not clean:
            return

        with self._dir_lock:
            parts = [p for p in clean.split("/") if p]
            accumulated = ""
            for part in parts:
                accumulated = f"{accumulated}/{part}" if accumulated else part
                if accumulated in self._created_dirs:
                    continue
                url = self.build_url(accumulated) + "/"
                resp = self.session.request(
                    "MKCOL", url, verify=self.verify_ssl, timeout=self.timeout
                )
                # 201 Created: newly created
                # 405 Method Not Allowed / 301 / 302 / 200: already exists
                if resp.status_code in (200, 201, 204, 301, 302, 405):
                    self._created_dirs.add(accumulated)
                else:
                    raise RuntimeError(
                        f"WebDAV MKCOL failed for '{accumulated}': "
                        f"HTTP {resp.status_code} {resp.text[:200]}"
                    )

    def get_remote_file_size(self, remote_path: str) -> Optional[int]:
        """Return remote file size in bytes if it exists, otherwise None."""
        url = self.build_url(remote_path)
        try:
            resp = self.session.head(
                url,
                verify=self.verify_ssl,
                timeout=self.timeout,
                allow_redirects=True,
            )
            if resp.status_code == 200:
                cl = resp.headers.get("Content-Length")
                if cl and cl.isdigit():
                    return int(cl)
                return self._propfind_size(url)
            if resp.status_code == 404:
                return None
            if resp.status_code in (405, 501):
                return self._propfind_size(url)
        except requests.RequestException as exc:
            logger.debug("HEAD check failed for %s: %s", remote_path, exc)
        return self._propfind_size(url)

    def _propfind_size(self, url: str) -> Optional[int]:
        """Fallback PROPFIND Depth: 0 to read getcontentlength."""
        try:
            resp = self.session.request(
                "PROPFIND",
                url,
                headers={"Depth": "0"},
                verify=self.verify_ssl,
                timeout=self.timeout,
            )
            if resp.status_code == 404:
                return None
            if resp.status_code not in (200, 207):
                return None
            root = ET.fromstring(resp.content)
            for elem in root.iter():
                if elem.tag.lower().endswith("getcontentlength") and elem.text:
                    text = elem.text.strip()
                    if text.isdigit():
                        return int(text)
        except Exception as exc:
            logger.debug("PROPFIND failed for %s: %s", url, exc)
        return None

    def upload_file(
        self,
        local_path: str,
        remote_path: str,
        chunk_size: int = 1024 * 1024,
        progress_cb: Optional[ProgressCallback] = None,
    ) -> None:
        """Stream a local file to WebDAV using PUT without loading it into RAM."""
        file_size = os.path.getsize(local_path)
        parent_dir = "/".join(remote_path.strip("/").split("/")[:-1])
        if parent_dir:
            self.ensure_dir(parent_dir)

        url = self.build_url(remote_path)
        if file_size == 0:
            resp = self.session.put(
                url,
                data=b"",
                headers={"Content-Length": "0"},
                verify=self.verify_ssl,
                timeout=self.timeout,
            )
            resp.raise_for_status()
            return

        def _file_chunks():
            with open(local_path, "rb") as f:
                while True:
                    data = f.read(chunk_size)
                    if not data:
                        break
                    yield data

        stream = _IterableUploadStream(_file_chunks(), file_size, progress_cb)
        resp = self.session.put(
            url,
            data=stream,
            headers={"Content-Length": str(file_size)},
            verify=self.verify_ssl,
            timeout=self.timeout,
        )
        resp.raise_for_status()

    def upload_stream(
        self,
        chunks: Iterable[bytes],
        remote_path: str,
        content_length: Optional[int] = None,
        progress_cb: Optional[ProgressCallback] = None,
    ) -> None:
        """Stream an arbitrary byte iterator directly to WebDAV PUT (zero disk)."""
        parent_dir = "/".join(remote_path.strip("/").split("/")[:-1])
        if parent_dir:
            self.ensure_dir(parent_dir)

        url = self.build_url(remote_path)
        if content_length == 0:
            resp = self.session.put(
                url,
                data=b"",
                headers={"Content-Length": "0"},
                verify=self.verify_ssl,
                timeout=self.timeout,
            )
            resp.raise_for_status()
            return

        headers = {}
        if content_length is not None and content_length > 0:
            data_payload = _IterableUploadStream(chunks, content_length, progress_cb)
            headers["Content-Length"] = str(content_length)
        else:
            def _tracked():
                for chunk in chunks:
                    if chunk:
                        if progress_cb:
                            progress_cb(len(chunk))
                        yield chunk

            data_payload = _tracked()

        resp = self.session.put(
            url,
            data=data_payload,
            headers=headers,
            verify=self.verify_ssl,
            timeout=self.timeout,
        )
        resp.raise_for_status()
