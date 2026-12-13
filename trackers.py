"""Automatic BitTorrent tracker list fetcher (https://trackerslist.com)."""

from __future__ import annotations

import logging
import os
import time
from pathlib import Path
from typing import Iterable, List, Optional

import requests

logger = logging.getLogger(__name__)

TRACKER_PRESETS = ("best", "all", "http", "best_ip", "all_ip")

MIRROR_TEMPLATES = [
    "https://cf.trackerslist.com/{preset}.txt",
    "https://raw.githubusercontent.com/XIU2/TrackersListCollection/master/{preset}.txt",
    "https://cdn.jsdelivr.net/gh/XIU2/TrackersListCollection@master/{preset}.txt",
]

DEFAULT_CACHE_TTL = 24 * 3600  # 24 hours


def normalize_trackers(raw_text: str) -> List[str]:
    """Parse newline- or comma-separated tracker URLs into a deduplicated list."""
    seen = set()
    result: List[str] = []
    for token in raw_text.replace(",", "\n").splitlines():
        url = token.strip()
        if not url or url.startswith("#"):
            continue
        if "://" not in url:
            continue
        if url not in seen:
            seen.add(url)
            result.append(url)
    return result


def fetch_trackers(
    preset: str = "best",
    custom_url: Optional[str] = None,
    extra_trackers: Optional[Iterable[str]] = None,
    cache_dir: Optional[Path] = None,
    cache_ttl: int = DEFAULT_CACHE_TTL,
    force_refresh: bool = False,
    timeout: int = 15,
    proxy: Optional[str] = None,
) -> List[str]:
    """Fetch tracker list from trackerslist.com (with mirror fallback & local cache)."""
    if not custom_url and preset not in TRACKER_PRESETS:
        raise ValueError(
            f"Unsupported tracker preset '{preset}'. Choose from {TRACKER_PRESETS}."
        )

    cache_file: Optional[Path] = None
    if cache_dir is not None:
        cache_dir.mkdir(parents=True, exist_ok=True)
        cache_name = f"trackers_{preset}.txt" if not custom_url else "trackers_custom.txt"
        cache_file = cache_dir / cache_name

    raw_text: Optional[str] = None
    if (
        not force_refresh
        and cache_file is not None
        and cache_file.exists()
        and (time.time() - cache_file.stat().st_mtime) < cache_ttl
    ):
        try:
            raw_text = cache_file.read_text(encoding="utf-8")
            logger.debug("Loaded tracker list from cache: %s", cache_file)
        except OSError:
            raw_text = None

    if raw_text is None:
        urls = (
            [custom_url]
            if custom_url
            else [tpl.format(preset=preset) for tpl in MIRROR_TEMPLATES]
        )
        proxies = {"http": proxy, "https": proxy} if proxy else None
        last_err: Optional[Exception] = None
        for url in urls:
            try:
                logger.info("Fetching tracker list from %s ...", url)
                resp = requests.get(
                    url,
                    timeout=timeout,
                    proxies=proxies,
                    headers={"User-Agent": "hfsync/1.0"},
                )
                resp.raise_for_status()
                raw_text = resp.text
                if cache_file is not None:
                    try:
                        cache_file.write_text(raw_text, encoding="utf-8")
                    except OSError:
                        pass
                break
            except Exception as exc:
                last_err = exc
                logger.warning("Failed to fetch trackers from %s: %s", url, exc)

        if raw_text is None:
            # Fallback to stale cache if available
            if cache_file is not None and cache_file.exists():
                logger.warning(
                    "Using stale cached tracker list (%s) due to fetch failure: %s",
                    cache_file,
                    last_err,
                )
                raw_text = cache_file.read_text(encoding="utf-8")
            else:
                logger.warning("Could not fetch tracker list: %s", last_err)
                raw_text = ""

    trackers = normalize_trackers(raw_text)
    if extra_trackers:
        seen = set(trackers)
        for item in extra_trackers:
            for t in normalize_trackers(item):
                if t not in seen:
                    seen.add(t)
                    trackers.append(t)
    return trackers


def format_aria2_trackers(trackers: Iterable[str]) -> str:
    """Join tracker URLs into the comma-separated format expected by aria2c --bt-tracker."""
    return ",".join(t.strip() for t in trackers if t and t.strip())
