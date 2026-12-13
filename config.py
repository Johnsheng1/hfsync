"""Configuration dataclasses and helpers for HF/BT-to-WebDAV transfer."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional


@dataclass
class WebDAVTarget:
    """Represents a single destination WebDAV node."""

    name: str
    url: str
    username: Optional[str] = None
    password: Optional[str] = None
    remote_dir: str = ""
    verify_ssl: bool = True


@dataclass
class TransferConfig:
    # Hugging Face settings
    repo_id: str
    repo_type: str = "model"  # model | dataset | space
    revision: str = "main"
    hf_token: Optional[str] = None
    hf_endpoint: str = "https://huggingface.co"
    include_patterns: List[str] = field(default_factory=list)
    exclude_patterns: List[str] = field(default_factory=list)

    # WebDAV settings (single legacy fields OR multi-target list)
    webdav_url: str = ""
    webdav_user: Optional[str] = None
    webdav_pass: Optional[str] = None
    remote_dir: str = ""
    verify_ssl: bool = True
    webdav_targets: List[WebDAVTarget] = field(default_factory=list)
    overwrite: bool = False

    # Transfer & disk budget settings
    mode: str = "auto"  # auto | aria2 | stream
    temp_dir: Optional[str] = None
    max_disk_mb: Optional[int] = None  # None = auto (free space - safety_margin_mb)
    safety_margin_mb: int = 512
    pipeline: bool = True  # Download next file while uploading current file

    # aria2 settings
    aria2_bin: str = "aria2c"
    aria2_connections: int = 16  # -x
    aria2_splits: int = 16  # -s
    aria2_min_split_size: str = "4M"  # -k
    aria2_max_speed: Optional[str] = None  # --max-overall-download-limit

    # Network & retry settings
    chunk_size: int = 1024 * 1024  # 1 MiB
    connect_timeout: int = 30
    read_timeout: int = 120
    retries: int = 3
    retry_delay: float = 3.0
    dry_run: bool = False
    verbose: bool = False

    def resolved_targets(self) -> List[WebDAVTarget]:
        """Return effective list of WebDAV targets (supports both single and multi)."""
        if self.webdav_targets:
            return list(self.webdav_targets)
        if self.webdav_url:
            return [
                WebDAVTarget(
                    name="default",
                    url=self.webdav_url,
                    username=self.webdav_user,
                    password=self.webdav_pass,
                    remote_dir=self.remote_dir,
                    verify_ssl=self.verify_ssl,
                )
            ]
        return []
