#!/usr/bin/env python3
"""CLI entrypoint for syncing a Hugging Face repository directly to WebDAV."""

from __future__ import annotations

import argparse
import json
import logging
import os
import signal
import sys
from typing import List, Optional

from config import TransferConfig, WebDAVTarget
from transfer import SyncEngine, format_bytes


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="hf-webdav-sync",
        description=(
            "将 Hugging Face 仓库同步传输到 WebDAV 节点 "
            "(支持 aria2c 多线程边下边传即删 + 零磁盘直传回退)"
        ),
    )

    # Hugging Face options
    hf_group = parser.add_argument_group("Hugging Face 选项")
    hf_group.add_argument(
        "--repo-id",
        required=True,
        help="Hugging Face 仓库 ID，例如 meta-llama/Llama-3.1-8B 或 Qwen/Qwen2.5-7B-Instruct",
    )
    hf_group.add_argument(
        "--repo-type",
        choices=["model", "dataset", "space"],
        default="model",
        help="仓库类型 (默认: model)",
    )
    hf_group.add_argument(
        "--revision",
        default="main",
        help="分支、Tag 或 Commit SHA (默认: main)",
    )
    hf_group.add_argument(
        "--hf-token",
        default=os.environ.get("HF_TOKEN"),
        help="Hugging Face Access Token (私有/受限仓库必填，也可通过环境变量 HF_TOKEN 设置)",
    )
    hf_group.add_argument(
        "--hf-endpoint",
        default=os.environ.get("HF_ENDPOINT", "https://huggingface.co"),
        help="Hugging Face 端点 URL，支持镜像站如 https://hf-mirror.com (默认: https://huggingface.co)",
    )
    hf_group.add_argument(
        "--include",
        action="append",
        default=[],
        help="仅同步匹配的 glob 模式，可多次指定，例如 --include '*.safetensors' --include '*.json'",
    )
    hf_group.add_argument(
        "--exclude",
        action="append",
        default=[],
        help="排除匹配的 glob 模式，可多次指定，例如 --exclude '*.bin'",
    )

    # WebDAV options
    dav_group = parser.add_argument_group("WebDAV 选项")
    dav_group.add_argument(
        "--webdav-url",
        default=os.environ.get("WEBDAV_URL"),
        required=not (bool(os.environ.get("WEBDAV_URL")) or bool(os.environ.get("HFSYNC_TARGETS_JSON"))),
        help="WebDAV 服务根地址，例如 https://dav.example.com/dav (也可通过 WEBDAV_URL 或 HFSYNC_TARGETS_JSON 设置)",
    )
    dav_group.add_argument(
        "--webdav-user",
        default=os.environ.get("WEBDAV_USER"),
        help="WebDAV 用户名 (也可通过 WEBDAV_USER 设置)",
    )
    dav_group.add_argument(
        "--webdav-pass",
        default=os.environ.get("WEBDAV_PASS"),
        help="WebDAV 密码 (也可通过 WEBDAV_PASS 设置)",
    )
    dav_group.add_argument(
        "--remote-dir",
        default="",
        help="WebDAV 目标目录 (默认使用 repo-id，例如 /models/Qwen2.5)",
    )
    dav_group.add_argument(
        "--insecure",
        action="store_true",
        help="跳过 WebDAV HTTPS 证书校验 (自签证书时使用)",
    )
    dav_group.add_argument(
        "--overwrite",
        action="store_true",
        help="强制覆盖 WebDAV 上已存在的同名同大小文件 (默认自动跳过实现断点续传)",
    )

    # Transfer & disk budget options
    tx_group = parser.add_argument_group("传输模式与磁盘保护")
    tx_group.add_argument(
        "--mode",
        choices=["auto", "aria2", "stream"],
        default="auto",
        help=(
            "传输模式: auto (默认，优先 aria2c 多线程下载->上传->立即删除；"
            "若单文件超出可用磁盘或未安装 aria2c 则自动切换零磁盘直传), "
            "aria2 (强制 aria2c), stream (强制零磁盘 HTTP 流式直传)"
        ),
    )
    tx_group.add_argument(
        "--temp-dir",
        default=None,
        help="临时下载目录 (默认使用系统临时目录，每个文件上传完成后立即删除)",
    )
    tx_group.add_argument(
        "--max-disk-mb",
        type=int,
        default=None,
        help="限制临时文件最大磁盘占用 (MB)，不填则自动根据剩余磁盘空间动态控制",
    )
    tx_group.add_argument(
        "--safety-margin-mb",
        type=int,
        default=512,
        help="为系统保留的最小空闲磁盘空间 (MB，默认: 512)",
    )
    tx_group.add_argument(
        "--no-pipeline",
        action="store_true",
        help="禁用流水线并发 (严格顺序：下完1个 -> 传完1个 -> 删完1个 -> 下一个，进一步降低峰值磁盘占用)",
    )

    # aria2 options
    aria_group = parser.add_argument_group("aria2c 多线程参数")
    aria_group.add_argument(
        "--aria2-bin",
        default="aria2c",
        help="aria2c 可执行文件路径 (默认: aria2c)",
    )
    aria_group.add_argument(
        "-x",
        "--aria2-connections",
        type=int,
        default=16,
        help="aria2c 单服务器最大连接数 -x (默认: 16)",
    )
    aria_group.add_argument(
        "-s",
        "--aria2-splits",
        type=int,
        default=16,
        help="aria2c 单文件分片线程数 -s (默认: 16)",
    )
    aria_group.add_argument(
        "-k",
        "--aria2-min-split-size",
        default="4M",
        help="aria2c 最小分片大小 -k (默认: 4M)",
    )
    aria_group.add_argument(
        "--aria2-max-speed",
        default=None,
        help="aria2c 限速，例如 50M 或 100M (默认不限速)",
    )

    # Misc options
    misc_group = parser.add_argument_group("其他选项")
    misc_group.add_argument(
        "--retries",
        type=int,
        default=3,
        help="单文件下载/上传失败重试次数 (默认: 3)",
    )
    misc_group.add_argument(
        "--dry-run",
        action="store_true",
        help="仅列出将要同步的文件列表和总大小，不执行实际下载和上传",
    )
    misc_group.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="输出详细调试日志",
    )

    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%H:%M:%S",
    )

    targets: List[WebDAVTarget] = []
    targets_env = os.environ.get("HFSYNC_TARGETS_JSON")
    if targets_env:
        for item in json.loads(targets_env):
            targets.append(
                WebDAVTarget(
                    name=item["name"],
                    url=item["url"],
                    username=item.get("user") or item.get("username"),
                    password=item.get("pass") or item.get("password"),
                    remote_dir=item.get("remote_dir", ""),
                    verify_ssl=bool(item.get("verify_ssl", True)),
                )
            )

    config = TransferConfig(
        repo_id=args.repo_id,
        repo_type=args.repo_type,
        revision=args.revision,
        hf_token=args.hf_token,
        hf_endpoint=args.hf_endpoint,
        include_patterns=args.include,
        exclude_patterns=args.exclude,
        webdav_url=args.webdav_url or "",
        webdav_user=args.webdav_user,
        webdav_pass=args.webdav_pass,
        remote_dir=args.remote_dir,
        verify_ssl=not args.insecure,
        webdav_targets=targets,
        overwrite=args.overwrite,
        mode=args.mode,
        temp_dir=args.temp_dir,
        max_disk_mb=args.max_disk_mb,
        safety_margin_mb=args.safety_margin_mb,
        pipeline=not args.no_pipeline,
        aria2_bin=args.aria2_bin,
        aria2_connections=args.aria2_connections,
        aria2_splits=args.aria2_splits,
        aria2_min_split_size=args.aria2_min_split_size,
        aria2_max_speed=args.aria2_max_speed,
        retries=args.retries,
        dry_run=args.dry_run,
        verbose=args.verbose,
    )

    engine = SyncEngine(config)

    def _handle_signal(signum, _frame):
        logging.warning("Received signal %s, stopping and cleaning up temp files...", signum)
        engine.request_stop()

    signal.signal(signal.SIGINT, _handle_signal)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handle_signal)

    try:
        stats = engine.run()
    except KeyboardInterrupt:
        logging.warning("Interrupted by user. Temporary files have been cleaned up.")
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
    if stats.failed_files:
        logging.error("Failed files: %s", ", ".join(stats.failed_files))
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
