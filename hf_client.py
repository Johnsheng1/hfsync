"""Hugging Face Hub client for listing repo files and resolving download URLs."""

from __future__ import annotations

import fnmatch
import logging
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple
from urllib.parse import quote, urljoin, urlparse

import requests

logger = logging.getLogger(__name__)


@dataclass
class RepoFile:
    """Represents a single file inside a Hugging Face repository."""

    path: str
    size: int
    oid: Optional[str] = None
    is_lfs: bool = False


class HuggingFaceClient:
    """Lightweight Hugging Face Hub REST client (supports mirrors & private repos)."""

    REPO_TYPE_API_PREFIX = {
        "model": "models",
        "dataset": "datasets",
        "space": "spaces",
    }

    def __init__(
        self,
        endpoint: str = "https://huggingface.co",
        token: Optional[str] = None,
        connect_timeout: int = 30,
        read_timeout: int = 120,
    ) -> None:
        self.endpoint = endpoint.rstrip("/")
        self.token = token
        self.timeout = (connect_timeout, read_timeout)
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": "hf-webdav-sync/1.0"})
        if token:
            self.session.headers.update({"Authorization": f"Bearer {token}"})

    def list_files(
        self,
        repo_id: str,
        repo_type: str = "model",
        revision: str = "main",
        include_patterns: Optional[List[str]] = None,
        exclude_patterns: Optional[List[str]] = None,
    ) -> List[RepoFile]:
        """Recursively list all files in a Hugging Face repository."""
        if repo_type not in self.REPO_TYPE_API_PREFIX:
            raise ValueError(
                f"Unsupported repo_type '{repo_type}'. "
                f"Must be one of {list(self.REPO_TYPE_API_PREFIX)}"
            )

        api_prefix = self.REPO_TYPE_API_PREFIX[repo_type]
        quoted_rev = quote(revision, safe="")
        url: Optional[str] = (
            f"{self.endpoint}/api/{api_prefix}/{repo_id}/tree/{quoted_rev}"
            "?recursive=true"
        )

        files: List[RepoFile] = []
        while url:
            logger.debug("Fetching repo tree page: %s", url)
            resp = self.session.get(url, timeout=self.timeout)
            if resp.status_code == 401:
                raise PermissionError(
                    "Hugging Face returned 401 Unauthorized. "
                    "Please provide a valid --hf-token / HF_TOKEN."
                )
            if resp.status_code == 403:
                raise PermissionError(
                    "Hugging Face returned 403 Forbidden. "
                    "You may need to accept the gated repo terms or check your token."
                )
            if resp.status_code == 404:
                raise FileNotFoundError(
                    f"Repository '{repo_id}' (type={repo_type}, revision={revision}) "
                    f"not found at {self.endpoint}."
                )
            resp.raise_for_status()

            entries = resp.json()
            for entry in entries:
                if entry.get("type") != "file":
                    continue
                path = entry["path"]
                if not self._matches_filters(path, include_patterns, exclude_patterns):
                    continue
                lfs_info = entry.get("lfs")
                size = (
                    int(lfs_info["size"])
                    if isinstance(lfs_info, dict) and "size" in lfs_info
                    else int(entry.get("size", 0))
                )
                oid = (
                    lfs_info.get("oid")
                    if isinstance(lfs_info, dict)
                    else entry.get("oid")
                )
                files.append(
                    RepoFile(
                        path=path,
                        size=size,
                        oid=oid,
                        is_lfs=bool(lfs_info),
                    )
                )

            next_link = resp.links.get("next")
            url = next_link["url"] if next_link else None

        files.sort(key=lambda f: f.path)
        return files

    def build_resolve_url(
        self, repo_id: str, file_path: str, repo_type: str = "model", revision: str = "main"
    ) -> str:
        """Build the Hugging Face /resolve/ download URL for a file."""
        quoted_rev = quote(revision, safe="")
        quoted_path = quote(file_path, safe="/")
        if repo_type == "model":
            return f"{self.endpoint}/{repo_id}/resolve/{quoted_rev}/{quoted_path}"
        if repo_type == "dataset":
            return f"{self.endpoint}/datasets/{repo_id}/resolve/{quoted_rev}/{quoted_path}"
        if repo_type == "space":
            return f"{self.endpoint}/spaces/{repo_id}/resolve/{quoted_rev}/{quoted_path}"
        raise ValueError(f"Unsupported repo_type: {repo_type}")

    def resolve_download_target(
        self,
        repo_id: str,
        file_path: str,
        repo_type: str = "model",
        revision: str = "main",
    ) -> Tuple[str, Dict[str, str], Optional[int]]:
        """Resolve redirects to obtain the final download URL and safe headers.

        Important for aria2c: Hugging Face redirects LFS files to presigned CDN/S3
        URLs. Forwarding the `Authorization: Bearer ...` header to S3 causes HTTP 400.
        This method follows redirects while stripping `Authorization` on cross-host
        hops, returning (final_url, safe_headers, content_length).
        """
        current_url = self.build_resolve_url(repo_id, file_path, repo_type, revision)
        origin_host = urlparse(self.endpoint).netloc.lower()

        headers: Dict[str, str] = {"User-Agent": "hf-webdav-sync/1.0"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"

        max_redirects = 10
        for _ in range(max_redirects):
            current_host = urlparse(current_url).netloc.lower()
            req_headers = dict(headers)
            if current_host != origin_host:
                req_headers.pop("Authorization", None)

            resp = self.session.head(
                current_url,
                headers=req_headers,
                allow_redirects=False,
                timeout=self.timeout,
            )

            if resp.status_code in (301, 302, 303, 307, 308):
                location = resp.headers.get("Location")
                if not location:
                    break
                current_url = urljoin(current_url, location)
                continue

            if resp.status_code == 405:
                # Fallback if HEAD is not allowed on a mirror/CDN
                return current_url, req_headers, None

            resp.raise_for_status()
            content_length_hdr = resp.headers.get("Content-Length")
            content_length = (
                int(content_length_hdr)
                if content_length_hdr and content_length_hdr.isdigit()
                else None
            )
            return current_url, req_headers, content_length

        raise RuntimeError(f"Too many redirects resolving {file_path}")

    def open_download_stream(
        self,
        repo_id: str,
        file_path: str,
        repo_type: str = "model",
        revision: str = "main",
    ) -> Tuple[requests.Response, Optional[int]]:
        """Open a streaming GET response for a file (for zero-disk streaming)."""
        final_url, safe_headers, head_size = self.resolve_download_target(
            repo_id, file_path, repo_type, revision
        )
        # Use a clean request without session-level Authorization if cross-host
        resp = requests.get(
            final_url,
            headers=safe_headers,
            stream=True,
            timeout=self.timeout,
        )
        resp.raise_for_status()
        cl_hdr = resp.headers.get("Content-Length")
        size = int(cl_hdr) if cl_hdr and cl_hdr.isdigit() else head_size
        return resp, size

    @staticmethod
    def _matches_filters(
        path: str,
        include_patterns: Optional[List[str]],
        exclude_patterns: Optional[List[str]],
    ) -> bool:
        if include_patterns:
            if not any(fnmatch.fnmatch(path, pat) for pat in include_patterns):
                return False
        if exclude_patterns:
            if any(fnmatch.fnmatch(path, pat) for pat in exclude_patterns):
                return False
        return True
