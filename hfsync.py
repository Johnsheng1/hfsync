#!/usr/bin/env python3
"""hfsync — Unified CLI for syncing Hugging Face repos and BitTorrent/Magnet
downloads to one or multiple WebDAV nodes with automatic disk protection,
anti-abuse BT egress routing, trackerslist.com integration, and background jobs.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

APP_DIR = Path(__file__).resolve().parent
CONFIG_DIR = Path(
    os.environ.get("HFSYNC_CONFIG_DIR", Path.home() / ".config" / "hfsync")
)
CONFIG_FILE = CONFIG_DIR / "config.json"
JOBS_DIR = CONFIG_DIR / "jobs"
CACHE_DIR = CONFIG_DIR / "cache"

DEFAULT_CONFIG: Dict[str, Any] = {
    "webdavs": {},
    "default_webdavs": [],
    "hf_token": "",
    "hf_endpoint": "https://huggingface.co",
    "aria2_connections": 16,
    "aria2_splits": 16,
    "retries": 5,
    "temp_dir": "",
    "bt": {
        "engine": "bitcomet",
        "bitcomet_url": "",
        "bitcomet_user": "admin",
        "bitcomet_pass": "",
        "bitcomet_token": "",
        "interface": "",
        "proxy": "",
        "ip_mode": "dual",
        "strict_ip": True,
        "disable_ipv6": False,
        "require_crypto": True,
        "disable_dht": False,
        "require_egress": False,
        "tracker_preset": "best",
        "tracker_url": "",
        "max_peers": 80,
    },
}


def _mask_secret(val: str, keep: int = 2) -> str:
    if not val:
        return ""
    if len(val) <= keep * 2:
        return "****"
    return val[:keep] + "****" + val[-keep:]


def load_config() -> Dict[str, Any]:
    cfg: Dict[str, Any] = json.loads(json.dumps(DEFAULT_CONFIG))
    if CONFIG_FILE.exists():
        try:
            raw = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
            # Backward compatibility: migrate legacy single-WebDAV fields
            if raw.get("webdav_url") and not raw.get("webdavs"):
                raw["webdavs"] = {
                    "default": {
                        "url": raw.get("webdav_url", ""),
                        "user": raw.get("webdav_user", ""),
                        "pass": raw.get("webdav_pass", ""),
                        "remote_base": raw.get("remote_base", ""),
                        "verify_ssl": True,
                    }
                }
                raw["default_webdavs"] = ["default"]
            bt_raw = raw.pop("bt", None)
            cfg.update(raw)
            if isinstance(bt_raw, dict):
                cfg["bt"].update(bt_raw)
        except Exception as exc:
            print(f"[warn] Failed to read {CONFIG_FILE}: {exc}", file=sys.stderr)
    return cfg


def save_config(cfg: Dict[str, Any]) -> None:
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    CONFIG_FILE.write_text(
        json.dumps(cfg, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    try:
        os.chmod(CONFIG_FILE, 0o600)
    except OSError:
        pass


def resolve_selected_webdavs(
    cfg: Dict[str, Any],
    dav_args: Optional[List[str]],
    project_name: str,
    remote_dir_override: Optional[str] = None,
    remote_base_override: Optional[str] = None,
    cli_url: Optional[str] = None,
    cli_user: Optional[str] = None,
    cli_pass: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Resolve one or more WebDAV targets from CLI selection or config defaults."""
    # Direct ad-hoc CLI override
    if cli_url:
        base = (remote_base_override or "").strip("/")
        rdir = (
            remote_dir_override
            if remote_dir_override
            else (f"/{base}/{project_name}" if base else f"/{project_name}")
        )
        return [
            {
                "name": "cli",
                "url": cli_url,
                "user": cli_user or "",
                "pass": cli_pass or "",
                "remote_dir": rdir,
                "verify_ssl": True,
            }
        ]

    webdavs: Dict[str, Dict[str, Any]] = cfg.get("webdavs", {})
    if not webdavs:
        raise ValueError(
            "尚未配置任何 WebDAV 节点！请先添加节点，例如:\n"
            "  hfsync dav add main --url https://dav.example.com/dav "
            "--user <USER> --pass <PASS> --remote-base /models --default"
        )

    selected_names: List[str] = []
    if dav_args:
        for item in dav_args:
            for part in item.split(","):
                name = part.strip()
                if not name:
                    continue
                if name.lower() == "all":
                    selected_names = list(webdavs.keys())
                    break
                if name not in webdavs:
                    raise ValueError(
                        f"未找到名为 '{name}' 的 WebDAV 节点。"
                        f"已配置节点: {', '.join(webdavs.keys())}"
                    )
                if name not in selected_names:
                    selected_names.append(name)
    else:
        defaults = [n for n in cfg.get("default_webdavs", []) if n in webdavs]
        selected_names = defaults if defaults else [next(iter(webdavs.keys()))]

    resolved: List[Dict[str, Any]] = []
    for name in selected_names:
        node = webdavs[name]
        base = (
            remote_base_override
            if remote_base_override is not None
            else node.get("remote_base", "")
        ).strip("/")
        if remote_dir_override:
            rdir = remote_dir_override
        elif base:
            rdir = f"/{base}/{project_name}"
        else:
            rdir = f"/{project_name}"
        resolved.append(
            {
                "name": name,
                "url": node["url"],
                "user": node.get("user", ""),
                "pass": node.get("pass", ""),
                "remote_dir": rdir,
                "verify_ssl": bool(node.get("verify_ssl", True)),
            }
        )
    return resolved


def parse_hf_target(
    target: str, explicit_type: Optional[str] = None
) -> Tuple[str, str, str]:
    raw = target.strip().rstrip("/")
    repo_type = explicit_type or "model"

    if raw.startswith("http://") or raw.startswith("https://"):
        parsed = urlparse(raw)
        parts = [p for p in parsed.path.split("/") if p]
        if len(parts) >= 2 and parts[0] in ("datasets", "spaces"):
            if not explicit_type:
                repo_type = "dataset" if parts[0] == "datasets" else "space"
            parts = parts[1:]
        if len(parts) >= 2 and parts[1] not in ("tree", "blob", "resolve"):
            repo_id = f"{parts[0]}/{parts[1]}"
        elif len(parts) == 1:
            repo_id = parts[0]
        else:
            raise ValueError(f"无法从 URL 解析 Hugging Face 仓库 ID: {target}")
    else:
        parts = [p for p in raw.split("/") if p]
        if len(parts) >= 2 and parts[0] in ("datasets", "spaces"):
            if not explicit_type:
                repo_type = "dataset" if parts[0] == "datasets" else "space"
            parts = parts[1:]
        repo_id = "/".join(parts[:2]) if len(parts) >= 2 else parts[0]

    project_name = repo_id.split("/")[-1]
    return repo_id, repo_type, project_name


def infer_bt_project_name(source: str, explicit_name: Optional[str] = None) -> str:
    if explicit_name:
        return explicit_name.strip()
    if source.startswith("magnet:"):
        qs = parse_qs(urlparse(source).query)
        dn = qs.get("dn", [])
        if dn and dn[0].strip():
            return dn[0].strip()
        xt = qs.get("xt", [""])[0]
        if xt:
            return f"bt_{xt.split(':')[-1][:12]}"
        return "bt_" + hashlib.sha1(source.encode()).hexdigest()[:10]
    p = Path(source)
    return p.stem if p.stem else "bt_download"


def compute_auto_disk_policy(temp_dir: Optional[str] = None) -> Dict[str, Any]:
    """Automatically calculate safe disk budget, safety margin, mode, and pipeline."""
    check_path = temp_dir if (temp_dir and os.path.exists(temp_dir)) else "/tmp"
    if not os.path.exists(check_path):
        check_path = str(Path.home())

    usage = shutil.disk_usage(check_path)
    total_mb = usage.total // (1024 * 1024)
    free_mb = usage.free // (1024 * 1024)

    safety_margin_mb = min(2048, max(1024, int(total_mb * 0.10)))
    if free_mb <= safety_margin_mb + 256:
        return {
            "total_mb": total_mb,
            "free_mb": free_mb,
            "mode": "stream",
            "max_disk_mb": 256,
            "safety_margin_mb": max(256, min(safety_margin_mb, free_mb // 2)),
            "pipeline": False,
            "reason": "剩余磁盘极少，自动启用纯零磁盘直传模式 (stream)",
        }

    usable_mb = free_mb - safety_margin_mb
    max_disk_mb = max(512, int(usable_mb * 0.85))
    use_pipeline = usable_mb >= 4096
    reason = (
        "自动磁盘保护已启用 (aria2c 边下边传即删 + 超大文件自动零磁盘回退)"
        if use_pipeline
        else "可用空间较紧，自动关闭流水线并发并启用串行边下边传即删"
    )
    return {
        "total_mb": total_mb,
        "free_mb": free_mb,
        "mode": "auto",
        "max_disk_mb": max_disk_mb,
        "safety_margin_mb": safety_margin_mb,
        "pipeline": use_pipeline,
        "reason": reason,
    }


def _safe_job_name(project_name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", project_name).strip("_") or "job"


def _is_pid_running(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _job_meta_path(job_name: str) -> Path:
    return JOBS_DIR / f"{job_name}.json"


def _job_log_path(job_name: str) -> Path:
    return JOBS_DIR / f"{job_name}.log"


def _parse_bool(val: str) -> bool:
    lower = val.strip().lower()
    if lower in ("1", "true", "yes", "on"):
        return True
    if lower in ("0", "false", "no", "off"):
        return False
    raise argparse.ArgumentTypeError(f"无效布尔值: {val} (请使用 true/false)")


# ---------------------------------------------------------------------------
# WebDAV Multi-Node Commands (`hfsync dav ...`)
# ---------------------------------------------------------------------------

def cmd_dav_add(args: argparse.Namespace) -> int:
    cfg = load_config()
    name = args.name.strip()
    if not name or name.lower() == "all":
        print("错误：节点名称无效（不能为 'all'）。", file=sys.stderr)
        return 1

    cfg.setdefault("webdavs", {})[name] = {
        "url": args.url.rstrip("/"),
        "user": args.user or "",
        "pass": args.password or "",
        "remote_base": args.remote_base or "",
        "verify_ssl": not args.insecure,
    }
    defaults: List[str] = cfg.setdefault("default_webdavs", [])
    if args.default or not defaults:
        if name not in defaults:
            defaults.append(name)
    save_config(cfg)
    print(f"已保存 WebDAV 节点 '{name}' -> {args.url} (remote_base={args.remote_base or '/'})")
    if name in defaults:
        print(f"当前默认上传节点: {', '.join(defaults)}")
    return 0


def cmd_dav_list(_args: argparse.Namespace) -> int:
    cfg = load_config()
    webdavs: Dict[str, Dict[str, Any]] = cfg.get("webdavs", {})
    defaults = set(cfg.get("default_webdavs", []))
    if not webdavs:
        print("尚未配置任何 WebDAV 节点。使用 `hfsync dav add <名称> --url <URL> ...` 添加。")
        return 0
    for name, node in webdavs.items():
        mark = " [默认]" if name in defaults else ""
        print(f"- {name}{mark}")
        print(f"    URL:         {node.get('url', '')}")
        print(f"    User:        {node.get('user', '') or '(none)'}")
        print(f"    Pass:        {_mask_secret(node.get('pass', '')) or '(none)'}")
        print(f"    Remote Base: {node.get('remote_base', '') or '/'}")
        print(f"    Verify SSL:  {node.get('verify_ssl', True)}")
    return 0


def cmd_dav_remove(args: argparse.Namespace) -> int:
    cfg = load_config()
    webdavs: Dict[str, Dict[str, Any]] = cfg.get("webdavs", {})
    if args.name not in webdavs:
        print(f"未找到 WebDAV 节点 '{args.name}'。", file=sys.stderr)
        return 1
    del webdavs[args.name]
    cfg["default_webdavs"] = [n for n in cfg.get("default_webdavs", []) if n != args.name]
    save_config(cfg)
    print(f"已删除 WebDAV 节点 '{args.name}'。")
    return 0


def cmd_dav_set_default(args: argparse.Namespace) -> int:
    cfg = load_config()
    webdavs: Dict[str, Dict[str, Any]] = cfg.get("webdavs", {})
    names: List[str] = []
    for raw in args.names:
        for part in raw.split(","):
            n = part.strip()
            if not n:
                continue
            if n.lower() == "all":
                names = list(webdavs.keys())
                break
            if n not in webdavs:
                print(
                    f"错误：节点 '{n}' 不存在。已配置节点: {', '.join(webdavs.keys())}",
                    file=sys.stderr,
                )
                return 1
            if n not in names:
                names.append(n)
    cfg["default_webdavs"] = names
    save_config(cfg)
    print(f"已将默认上传节点设为: {', '.join(names)}")
    return 0


def cmd_dav_test(args: argparse.Namespace) -> int:
    sys.path.insert(0, str(APP_DIR))
    from webdav_client import WebDAVClient

    cfg = load_config()
    webdavs: Dict[str, Dict[str, Any]] = cfg.get("webdavs", {})
    if not webdavs:
        print("尚未配置任何 WebDAV 节点。", file=sys.stderr)
        return 1

    targets = args.names if args.names else list(webdavs.keys())
    failed = 0
    for name in targets:
        if name not in webdavs:
            print(f"[ERROR] 节点 '{name}' 不存在")
            failed += 1
            continue
        node = webdavs[name]
        client = WebDAVClient(
            base_url=node["url"],
            username=node.get("user") or None,
            password=node.get("pass") or None,
            verify_ssl=bool(node.get("verify_ssl", True)),
            connect_timeout=15,
            read_timeout=15,
        )
        try:
            client.check_connection()
            print(f"[OK]    {name} ({node['url']})")
        except Exception as exc:
            print(f"[FAIL]  {name} ({node['url']}): {exc}")
            failed += 1
    return 1 if failed else 0


# ---------------------------------------------------------------------------
# General Config Command (`hfsync config`)
# ---------------------------------------------------------------------------

def cmd_config(args: argparse.Namespace) -> int:
    cfg = load_config()
    changed = False
    # Support legacy single-WebDAV flags by updating/creating 'default' node
    if any(
        x is not None
        for x in (args.webdav_url, args.webdav_user, args.webdav_pass, args.remote_base)
    ):
        webdavs = cfg.setdefault("webdavs", {})
        node = webdavs.setdefault(
            "default",
            {"url": "", "user": "", "pass": "", "remote_base": "", "verify_ssl": True},
        )
        if args.webdav_url is not None:
            node["url"] = args.webdav_url.rstrip("/")
        if args.webdav_user is not None:
            node["user"] = args.webdav_user
        if args.webdav_pass is not None:
            node["pass"] = args.webdav_pass
        if args.remote_base is not None:
            node["remote_base"] = args.remote_base
        if not cfg.get("default_webdavs"):
            cfg["default_webdavs"] = ["default"]
        changed = True

    mapping = {
        "hf_token": args.hf_token,
        "hf_endpoint": args.hf_endpoint,
        "aria2_connections": args.connections,
        "aria2_splits": args.splits,
        "retries": args.retries,
        "temp_dir": args.temp_dir,
    }
    for k, v in mapping.items():
        if v is not None:
            cfg[k] = v
            changed = True

    if changed:
        save_config(cfg)
        print(f"配置已保存到 {CONFIG_FILE}")

    masked = json.loads(json.dumps(cfg))
    for node in masked.get("webdavs", {}).values():
        if node.get("pass"):
            node["pass"] = _mask_secret(node["pass"])
    if masked.get("hf_token"):
        masked["hf_token"] = _mask_secret(masked["hf_token"], keep=4)
    print(json.dumps(masked, indent=2, ensure_ascii=False))
    return 0


# ---------------------------------------------------------------------------
# Background Job Launcher Helper
# ---------------------------------------------------------------------------

def _launch_job(
    job_name: str,
    kind: str,
    source_desc: str,
    targets: List[Dict[str, Any]],
    cmd: List[str],
    extra_env: Dict[str, str],
    foreground: bool,
    dry_run: bool,
    meta_extra: Dict[str, Any],
) -> int:
    env = dict(os.environ)
    env["PYTHONUNBUFFERED"] = "1"
    env.update(extra_env)

    if foreground or dry_run:
        return subprocess.call(cmd, env=env)

    JOBS_DIR.mkdir(parents=True, exist_ok=True)
    safe_name = _safe_job_name(job_name)
    meta_file = _job_meta_path(safe_name)
    log_file = _job_log_path(safe_name)

    if meta_file.exists():
        try:
            old = json.loads(meta_file.read_text(encoding="utf-8"))
            if _is_pid_running(int(old.get("pid", 0))):
                print(
                    f"[提示] 任务 '{safe_name}' 已在后台运行中 (PID {old['pid']})。\n"
                    f"查看日志: hfsync logs {safe_name}\n"
                    f"停止任务: hfsync stop {safe_name}"
                )
                return 0
        except Exception:
            pass

    log_fp = open(log_file, "a", encoding="utf-8")
    proc = subprocess.Popen(
        cmd,
        stdout=log_fp,
        stderr=subprocess.STDOUT,
        stdin=subprocess.DEVNULL,
        start_new_session=True,
        env=env,
    )
    log_fp.close()

    meta = {
        "job_name": safe_name,
        "kind": kind,
        "repo_id": source_desc,
        "targets": [f"{t['name']}:{t['remote_dir']}" for t in targets],
        "remote_dir": ", ".join(f"{t['name']}:{t['remote_dir']}" for t in targets),
        "pid": proc.pid,
        "log_file": str(log_file),
        "started_at": time.strftime("%Y-%m-%d %H:%M:%S"),
    }
    meta.update(meta_extra)
    meta_file.write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")

    print(f"\n已在后台启动任务 '{safe_name}' (PID: {proc.pid})")
    print(f"  查看状态: hfsync status")
    print(f"  实时日志: hfsync logs {safe_name}")
    print(f"  停止任务: hfsync stop {safe_name}")
    return 0


# ---------------------------------------------------------------------------
# Hugging Face Pull (`hfsync pull`)
# ---------------------------------------------------------------------------

def cmd_pull(args: argparse.Namespace) -> int:
    cfg = load_config()
    repo_id, repo_type, project_name = parse_hf_target(args.target, args.repo_type)

    try:
        targets = resolve_selected_webdavs(
            cfg=cfg,
            dav_args=args.dav,
            project_name=project_name,
            remote_dir_override=args.remote_dir,
            remote_base_override=args.remote_base,
            cli_url=args.webdav_url,
            cli_user=args.webdav_user,
            cli_pass=args.webdav_pass,
        )
    except ValueError as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 1

    temp_dir = args.temp_dir or cfg.get("temp_dir") or None
    policy = compute_auto_disk_policy(temp_dir)

    mode = args.mode or policy["mode"]
    max_disk_mb = (
        args.max_disk_mb if args.max_disk_mb is not None else policy["max_disk_mb"]
    )
    safety_margin_mb = (
        args.safety_margin_mb
        if args.safety_margin_mb is not None
        else policy["safety_margin_mb"]
    )
    use_pipeline = False if args.no_pipeline else policy["pipeline"]

    hf_token = args.hf_token or cfg.get("hf_token") or os.environ.get("HF_TOKEN")
    hf_endpoint = args.hf_endpoint or cfg.get("hf_endpoint") or "https://huggingface.co"
    connections = args.connections or cfg.get("aria2_connections", 16)
    splits = args.splits or cfg.get("aria2_splits", 16)
    retries = args.retries or cfg.get("retries", 5)

    main_py = str(APP_DIR / "main.py")
    cmd: List[str] = [
        sys.executable,
        "-u",
        main_py,
        "--repo-id",
        repo_id,
        "--repo-type",
        repo_type,
        "--revision",
        args.revision,
        "--hf-endpoint",
        hf_endpoint,
        "--mode",
        mode,
        "--max-disk-mb",
        str(max_disk_mb),
        "--safety-margin-mb",
        str(safety_margin_mb),
        "-x",
        str(connections),
        "-s",
        str(splits),
        "--retries",
        str(retries),
    ]
    if hf_token:
        cmd.extend(["--hf-token", hf_token])
    if temp_dir:
        cmd.extend(["--temp-dir", temp_dir])
    if not use_pipeline:
        cmd.append("--no-pipeline")
    if args.overwrite:
        cmd.append("--overwrite")
    if args.dry_run:
        cmd.append("--dry-run")
    for pat in args.include or []:
        cmd.extend(["--include", pat])
    for pat in args.exclude or []:
        cmd.extend(["--exclude", pat])

    dest_summary = ", ".join(
        f"[{t['name']}] {t['url'].rstrip('/')}/{t['remote_dir'].lstrip('/')}"
        for t in targets
    )
    print(f"仓库: {repo_id} ({repo_type}) -> {dest_summary}")
    print(
        f"磁盘保护: 剩余 {policy['free_mb']/1024:.2f} GB / 总计 {policy['total_mb']/1024:.2f} GB "
        f"-> mode={mode}, max-disk={max_disk_mb} MB, safety-margin={safety_margin_mb} MB, "
        f"pipeline={'on' if use_pipeline else 'off'}"
    )
    print(f"策略说明: {policy['reason']}")

    return _launch_job(
        job_name=project_name,
        kind="hf",
        source_desc=repo_id,
        targets=targets,
        cmd=cmd,
        extra_env={"HFSYNC_TARGETS_JSON": json.dumps(targets)},
        foreground=args.foreground,
        dry_run=args.dry_run,
        meta_extra={
            "mode": mode,
            "max_disk_mb": max_disk_mb,
            "safety_margin_mb": safety_margin_mb,
        },
    )


# ---------------------------------------------------------------------------
# Generic HTTP/HTTPS Multi-Threaded Download (`hfsync http` / `hfsync dl`)
# ---------------------------------------------------------------------------

def _infer_http_job_name(urls: List[str], explicit_name: Optional[str], filename: Optional[str]) -> str:
    if explicit_name:
        return explicit_name.strip()
    if filename:
        return Path(filename).stem or filename
    if urls:
        base = os.path.basename(urlparse(urls[0]).path.rstrip("/"))
        if base:
            return Path(base).stem or base
    return f"http_{int(time.time())}"


def cmd_http_pull(args: argparse.Namespace) -> int:
    cfg = load_config()
    urls = list(args.urls or [])
    if args.url_file:
        for line in Path(args.url_file).read_text(encoding="utf-8").splitlines():
            u = line.strip()
            if u and not u.startswith("#"):
                urls.append(u)
    if not urls:
        print("错误：请至少提供一个 HTTP/HTTPS 链接或 --url-file。", file=sys.stderr)
        return 1

    subfolder = (args.name or "").strip("/")
    job_label = _infer_http_job_name(urls, args.name, args.filename)

    try:
        # If no --name subfolder, upload straight under remote_base (e.g. /models/<file>)
        targets = resolve_selected_webdavs(
            cfg=cfg,
            dav_args=args.dav,
            project_name=subfolder,
            remote_dir_override=args.remote_dir,
            remote_base_override=args.remote_base,
        )
        # Clean any trailing slash when subfolder is empty
        for t in targets:
            t["remote_dir"] = "/" + t["remote_dir"].strip("/") if t["remote_dir"].strip("/") else ""
    except ValueError as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 1

    temp_dir = args.temp_dir or cfg.get("temp_dir") or None
    policy = compute_auto_disk_policy(temp_dir)
    mode = args.mode or policy["mode"]
    max_disk_mb = (
        args.max_disk_mb if args.max_disk_mb is not None else policy["max_disk_mb"]
    )
    safety_margin_mb = (
        args.safety_margin_mb
        if args.safety_margin_mb is not None
        else policy["safety_margin_mb"]
    )
    connections = args.connections or cfg.get("aria2_connections", 16)
    splits = args.splits or cfg.get("aria2_splits", 16)
    retries = args.retries or cfg.get("retries", 5)

    http_script = str(APP_DIR / "http_transfer.py")
    cmd: List[str] = [
        sys.executable,
        "-u",
        http_script,
        "--mode",
        mode,
        "--max-disk-mb",
        str(max_disk_mb),
        "--safety-margin-mb",
        str(safety_margin_mb),
        "-x",
        str(connections),
        "-s",
        str(splits),
        "--retries",
        str(retries),
    ]
    if args.filename:
        cmd.extend(["--filename", args.filename])
    if args.referer:
        cmd.extend(["--referer", args.referer])
    if args.user_agent:
        cmd.extend(["--user-agent", args.user_agent])
    if args.proxy:
        cmd.extend(["--proxy", args.proxy])
    if args.interface:
        cmd.extend(["--interface", args.interface])
    if args.max_speed:
        cmd.extend(["--aria2-max-speed", args.max_speed])
    if temp_dir:
        cmd.extend(["--temp-dir", temp_dir])
    if args.overwrite:
        cmd.append("--overwrite")
    if args.dry_run:
        cmd.append("--dry-run")
    for h in args.header or []:
        cmd.extend(["-H", h])
    cmd.extend(urls)

    dest_summary = ", ".join(
        f"[{t['name']}] {t['url'].rstrip('/')}/{t['remote_dir'].lstrip('/')}"
        for t in targets
    )
    print(f"HTTP 源: {len(urls)} 个链接 ({job_label}) -> {dest_summary}")
    print(
        f"磁盘保护: 剩余 {policy['free_mb']/1024:.2f} GB -> mode={mode}, "
        f"max-disk={max_disk_mb} MB, safety-margin={safety_margin_mb} MB, -x {connections} -s {splits}"
    )

    return _launch_job(
        job_name=f"http_{job_label}",
        kind="http",
        source_desc=urls[0] if len(urls) == 1 else f"{len(urls)} URLs ({job_label})",
        targets=targets,
        cmd=cmd,
        extra_env={"HFSYNC_TARGETS_JSON": json.dumps(targets)},
        foreground=args.foreground,
        dry_run=args.dry_run,
        meta_extra={
            "mode": mode,
            "max_disk_mb": max_disk_mb,
            "safety_margin_mb": safety_margin_mb,
        },
    )


# ---------------------------------------------------------------------------
# BitTorrent Commands (`hfsync bt ...`)
# ---------------------------------------------------------------------------

def cmd_bt_config(args: argparse.Namespace) -> int:
    cfg = load_config()
    bt_cfg = cfg.setdefault("bt", dict(DEFAULT_CONFIG["bt"]))
    changed = False
    updates = {
        "engine": args.engine,
        "bitcomet_url": args.bitcomet_url,
        "bitcomet_user": args.bitcomet_user,
        "bitcomet_pass": args.bitcomet_pass,
        "bitcomet_token": args.bitcomet_token,
        "interface": args.interface,
        "proxy": args.proxy,
        "ip_mode": args.ip_mode,
        "strict_ip": args.strict_ip,
        "disable_ipv6": args.disable_ipv6,
        "require_crypto": args.require_crypto,
        "disable_dht": args.disable_dht,
        "require_egress": args.require_egress,
        "tracker_preset": args.tracker_preset,
        "tracker_url": args.tracker_url,
        "max_peers": args.max_peers,
    }
    if args.disable_ipv6 is True and args.ip_mode is None:
        updates["ip_mode"] = "ipv4"
    elif args.disable_ipv6 is False and args.ip_mode is None and bt_cfg.get("ip_mode") == "ipv4":
        updates["ip_mode"] = "dual"
    for k, v in updates.items():
        if v is not None:
            bt_cfg[k] = v
            changed = True
    if changed:
        save_config(cfg)
        print(f"BT 下载器 / 防 Abuse 与 Tracker 配置已保存到 {CONFIG_FILE}")
    masked = dict(bt_cfg)
    if masked.get("bitcomet_pass"):
        masked["bitcomet_pass"] = _mask_secret(str(masked["bitcomet_pass"]))
    if masked.get("bitcomet_token"):
        masked["bitcomet_token"] = _mask_secret(str(masked["bitcomet_token"]), keep=4)
    print(json.dumps(masked, indent=2, ensure_ascii=False))
    return 0


def cmd_bt_restore(_args: argparse.Namespace) -> int:
    sys.path.insert(0, str(APP_DIR))
    from bt_egress_guard import restore_bt_firewall

    cleaned = restore_bt_firewall()
    if cleaned:
        print(f"已自动恢复网络规则，清理了: {', '.join(cleaned)} (HFSYNC_BT_GUARD)")
    else:
        print("当前无残留的 HFSYNC_BT_GUARD 防火墙规则，网络状态已正常。")
    return 0


def cmd_bt_trackers(args: argparse.Namespace) -> int:
    sys.path.insert(0, str(APP_DIR))
    from trackers import fetch_trackers

    cfg = load_config()
    bt_cfg = cfg.get("bt", {})
    preset = args.preset or bt_cfg.get("tracker_preset", "best")
    custom_url = args.url or bt_cfg.get("tracker_url") or None
    trackers = fetch_trackers(
        preset=preset,
        custom_url=custom_url,
        cache_dir=CACHE_DIR,
        force_refresh=args.refresh,
    )
    print(f"已获取 {len(trackers)} 个 Tracker (preset={preset}):")
    for t in trackers[:15]:
        print(f"  - {t}")
    if len(trackers) > 15:
        print(f"  ... 共 {len(trackers)} 个")
    return 0


def cmd_bt_pull(args: argparse.Namespace) -> int:
    cfg = load_config()
    bt_cfg = cfg.get("bt", {})
    project_name = infer_bt_project_name(args.source, args.name)

    try:
        targets = resolve_selected_webdavs(
            cfg=cfg,
            dav_args=args.dav,
            project_name=project_name,
            remote_dir_override=args.remote_dir,
            remote_base_override=args.remote_base,
        )
    except ValueError as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 1

    temp_dir = args.temp_dir or cfg.get("temp_dir") or None
    policy = compute_auto_disk_policy(temp_dir)
    max_disk_mb = (
        args.max_disk_mb if args.max_disk_mb is not None else policy["max_disk_mb"]
    )
    safety_margin_mb = (
        args.safety_margin_mb
        if args.safety_margin_mb is not None
        else policy["safety_margin_mb"]
    )

    bt_engine = args.bt_engine or bt_cfg.get("engine", "bitcomet")
    bitcomet_url = args.bitcomet_url if args.bitcomet_url is not None else bt_cfg.get("bitcomet_url", "")
    bitcomet_user = args.bitcomet_user if args.bitcomet_user is not None else bt_cfg.get("bitcomet_user", "admin")
    bitcomet_pass = args.bitcomet_pass if args.bitcomet_pass is not None else bt_cfg.get("bitcomet_pass", "")
    bitcomet_token = args.bitcomet_token if args.bitcomet_token is not None else bt_cfg.get("bitcomet_token", "")

    bt_interface = args.bt_interface if args.bt_interface is not None else bt_cfg.get("interface", "")
    bt_proxy = args.bt_proxy if args.bt_proxy is not None else bt_cfg.get("proxy", "")
    if args.ip_mode:
        ip_mode = args.ip_mode
    elif args.disable_ipv6:
        ip_mode = "ipv4"
    else:
        ip_mode = bt_cfg.get("ip_mode", "dual")
        if ip_mode == "dual" and bt_cfg.get("disable_ipv6", False):
            ip_mode = "ipv4"
    strict_ip = False if args.no_strict_ip else bool(bt_cfg.get("strict_ip", True))
    require_crypto = bt_cfg.get("require_crypto", True) if not args.no_crypto else False
    disable_dht = True if args.disable_dht else bt_cfg.get("disable_dht", False)
    require_egress = True if args.require_egress else bt_cfg.get("require_egress", False)
    tracker_preset = args.tracker_preset or bt_cfg.get("tracker_preset", "best")
    tracker_url = args.tracker_url or bt_cfg.get("tracker_url", "")
    max_peers = args.max_peers or bt_cfg.get("max_peers", 80)
    retries = args.retries or cfg.get("retries", 5)

    bt_script = str(APP_DIR / "bt_transfer.py")
    cmd: List[str] = [
        sys.executable,
        "-u",
        bt_script,
        args.source,
        "--project-name",
        project_name,
        "--bt-engine",
        bt_engine,
        "--max-disk-mb",
        str(max_disk_mb),
        "--safety-margin-mb",
        str(safety_margin_mb),
        "--ip-mode",
        ip_mode,
        "--tracker-preset",
        tracker_preset,
        "--tracker-cache-dir",
        str(CACHE_DIR),
        "--bt-max-peers",
        str(max_peers),
        "--retries",
        str(retries),
    ]
    if bitcomet_url:
        cmd.extend(["--bitcomet-url", bitcomet_url])
    if bitcomet_user:
        cmd.extend(["--bitcomet-user", bitcomet_user])
    if bitcomet_pass:
        cmd.extend(["--bitcomet-pass", bitcomet_pass])
    if bitcomet_token:
        cmd.extend(["--bitcomet-token", bitcomet_token])
    if bt_interface:
        cmd.extend(["--bt-interface", bt_interface])
    if bt_proxy:
        cmd.extend(["--bt-proxy", bt_proxy])
    if not strict_ip:
        cmd.append("--no-strict-ip")
    if not require_crypto:
        cmd.append("--no-crypto")
    if disable_dht:
        cmd.append("--disable-dht")
    if require_egress:
        cmd.append("--require-egress")
    if tracker_url:
        cmd.extend(["--tracker-url", tracker_url])
    for t in args.tracker or []:
        cmd.extend(["--tracker", t])
    if temp_dir:
        cmd.extend(["--temp-dir", temp_dir])
    if args.max_speed:
        cmd.extend(["--aria2-max-speed", args.max_speed])
    if args.overwrite:
        cmd.append("--overwrite")
    if args.dry_run:
        cmd.append("--dry-run")
    for pat in args.include or []:
        cmd.extend(["--include", pat])
    for pat in args.exclude or []:
        cmd.extend(["--exclude", pat])

    dest_summary = ", ".join(
        f"[{t['name']}] {t['url'].rstrip('/')}/{t['remote_dir'].lstrip('/')}"
        for t in targets
    )
    egress_desc = bt_interface or bt_proxy or "直连(未指定出口)"
    print(f"BT 源 ({bt_engine}): {project_name} -> {dest_summary}")
    print(
        f"出口/防Abuse: {egress_desc} | IP模式={ip_mode} (内核隔离={'开/自动恢复' if strict_ip and ip_mode != 'dual' else '关'}) | "
        f"加密={'强制' if require_crypto else '默认'} | 强校验出口={'是' if require_egress else '否'}"
    )
    print(
        f"磁盘保护: 剩余 {policy['free_mb']/1024:.2f} GB -> 分批上限 max-disk={max_disk_mb} MB, "
        f"safety-margin={safety_margin_mb} MB | Trackers={tracker_preset}"
    )

    return _launch_job(
        job_name=f"bt_{project_name}",
        kind="bt",
        source_desc=project_name,
        targets=targets,
        cmd=cmd,
        extra_env={"HFSYNC_TARGETS_JSON": json.dumps(targets)},
        foreground=args.foreground,
        dry_run=args.dry_run,
        meta_extra={
            "egress": egress_desc,
            "max_disk_mb": max_disk_mb,
            "tracker_preset": tracker_preset,
        },
    )


# ---------------------------------------------------------------------------
# Job Status / Logs / Stop
# ---------------------------------------------------------------------------

def _list_jobs() -> List[Dict[str, Any]]:
    if not JOBS_DIR.exists():
        return []
    jobs = []
    for p in sorted(
        JOBS_DIR.glob("*.json"), key=lambda x: x.stat().st_mtime, reverse=True
    ):
        try:
            jobs.append(json.loads(p.read_text(encoding="utf-8")))
        except Exception:
            continue
    return jobs


def _last_log_line(log_path: str) -> str:
    p = Path(log_path)
    if not p.exists():
        return "(no log)"
    try:
        lines = [
            ln.strip()
            for ln in p.read_text(encoding="utf-8", errors="replace").splitlines()
            if ln.strip()
        ]
        return lines[-1][:120] if lines else "(empty)"
    except Exception:
        return "(unreadable)"


def cmd_status(_args: argparse.Namespace) -> int:
    usage = shutil.disk_usage("/tmp" if os.path.exists("/tmp") else str(Path.home()))
    free_gb = usage.free / (1024**3)
    total_gb = usage.total / (1024**3)
    print(f"磁盘状态: 可用 {free_gb:.2f} GB / 总计 {total_gb:.2f} GB\n")

    jobs = _list_jobs()
    if not jobs:
        print("暂无 hfsync 记录的后台任务。")
        return 0

    for job in jobs:
        pid = int(job.get("pid", 0))
        running = _is_pid_running(pid)
        state = "RUNNING" if running else "STOPPED/DONE"
        kind = job.get("kind", "hf").upper()
        print(
            f"- [{state}][{kind}] {job['job_name']} (PID {pid}) | "
            f"{job['repo_id']} -> {job['remote_dir']} | 启动: {job.get('started_at', '-')}"
        )
        print(f"  最新日志: {_last_log_line(job.get('log_file', ''))}")
    return 0


def cmd_logs(args: argparse.Namespace) -> int:
    jobs = _list_jobs()
    if args.job:
        name = _safe_job_name(args.job)
        matched = [j for j in jobs if j["job_name"] == name]
        log_path = Path(matched[0]["log_file"]) if matched else _job_log_path(name)
    elif jobs:
        log_path = Path(jobs[0]["log_file"])
    else:
        print("暂无日志文件。", file=sys.stderr)
        return 1

    if not log_path.exists():
        print(f"日志文件不存在: {log_path}", file=sys.stderr)
        return 1

    if args.no_follow:
        lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
        for ln in lines[-args.lines :]:
            print(ln)
        return 0

    try:
        return subprocess.call(["tail", "-n", str(args.lines), "-f", str(log_path)])
    except KeyboardInterrupt:
        return 0


def cmd_stop(args: argparse.Namespace) -> int:
    jobs = _list_jobs()
    target_job = None
    if args.job:
        name = _safe_job_name(args.job)
        for j in jobs:
            if j["job_name"] == name:
                target_job = j
                break
    elif jobs:
        for j in jobs:
            if _is_pid_running(int(j.get("pid", 0))):
                target_job = j
                break

    if not target_job:
        print("未找到正在运行的对应任务。")
        return 1

    pid = int(target_job["pid"])
    if not _is_pid_running(pid):
        print(f"任务 '{target_job['job_name']}' (PID {pid}) 已经结束。")
        return 0

    os.kill(pid, signal.SIGINT)
    print(
        f"已发送停止信号 (SIGINT) 给任务 '{target_job['job_name']}' (PID {pid})，正在清理临时文件..."
    )
    return 0


def cmd_wizard(_args: argparse.Namespace) -> int:
    sys.path.insert(0, str(APP_DIR))
    import wizard

    return wizard.run_wizard()


def cmd_web_start(args: argparse.Namespace) -> int:
    sys.path.insert(0, str(APP_DIR))
    import webui

    return webui.serve_webui(
        host=args.host,
        port=args.port,
        username=args.user,
        password=args.password,
        auth_disabled=args.no_auth,
    )


def cmd_web_install_service(args: argparse.Namespace) -> int:
    sys.path.insert(0, str(APP_DIR))
    import webui

    return webui.install_systemd_service(
        host=args.host or "0.0.0.0",
        port=args.port or 8765,
        username=args.user,
        password=args.password,
    )


def cmd_web_password(args: argparse.Namespace) -> int:
    sys.path.insert(0, str(APP_DIR))
    import webui

    web, _ = webui.ensure_web_auth(username=args.user, password=args.password)
    print(f"已更新 WebUI 登录凭据 (用户: {web['user']})。")
    return 0


# ---------------------------------------------------------------------------
# Argument Parser
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hfsync",
        description="一键将 Hugging Face 仓库或 BT/磁力同步至一个/多个 WebDAV（自动磁盘保护 + 出口防Abuse + 后台管理）",
    )
    sub = parser.add_subparsers(dest="command")

    # ---- pull (HF) ----
    p_pull = sub.add_parser("pull", help="同步一个 Hugging Face 仓库到 WebDAV（默认后台运行）")
    p_pull.add_argument("target", help="Hugging Face URL 或 repo_id")
    p_pull.add_argument("-d", "--dav", action="append", default=[], help="选择上传的 WebDAV 节点名，支持逗号分隔或多次指定，或 'all'")
    p_pull.add_argument("--repo-type", choices=["model", "dataset", "space"], default=None)
    p_pull.add_argument("--revision", default="main")
    p_pull.add_argument("--remote-dir", default=None)
    p_pull.add_argument("--remote-base", default=None)
    p_pull.add_argument("-f", "--foreground", action="store_true")
    p_pull.add_argument("--dry-run", action="store_true")
    p_pull.add_argument("--overwrite", action="store_true")
    p_pull.add_argument("--include", action="append", default=[])
    p_pull.add_argument("--exclude", action="append", default=[])
    p_pull.add_argument("--mode", choices=["auto", "aria2", "stream"], default=None)
    p_pull.add_argument("--max-disk-mb", type=int, default=None)
    p_pull.add_argument("--safety-margin-mb", type=int, default=None)
    p_pull.add_argument("--no-pipeline", action="store_true")
    p_pull.add_argument("-x", "--connections", type=int, default=None)
    p_pull.add_argument("-s", "--splits", type=int, default=None)
    p_pull.add_argument("--retries", type=int, default=None)
    p_pull.add_argument("--temp-dir", default=None)
    p_pull.add_argument("--webdav-url", default=None)
    p_pull.add_argument("--webdav-user", default=None)
    p_pull.add_argument("--webdav-pass", default=None)
    p_pull.add_argument("--hf-token", default=None)
    p_pull.add_argument("--hf-endpoint", default=None)
    p_pull.set_defaults(func=cmd_pull)

    # ---- dav (Multi-WebDAV management) ----
    p_dav = sub.add_parser("dav", help="管理多个 WebDAV 节点（添加/列表/删除/默认目标/连通测试）")
    dav_sub = p_dav.add_subparsers(dest="dav_cmd")

    p_dav_add = dav_sub.add_parser("add", help="添加或更新一个 WebDAV 节点")
    p_dav_add.add_argument("name", help="节点别名，如 ihep / alist / nextcloud")
    p_dav_add.add_argument("--url", required=True, help="WebDAV 根地址")
    p_dav_add.add_argument("--user", default="", help="用户名 / AccessKey")
    p_dav_add.add_argument("--pass", dest="password", default="", help="密码 / SecretKey")
    p_dav_add.add_argument("--remote-base", default="", help="该节点的默认远端基础目录，如 /models")
    p_dav_add.add_argument("--insecure", action="store_true", help="跳过 HTTPS 证书校验")
    p_dav_add.add_argument("--default", action="store_true", help="同时加入默认上传节点列表")
    p_dav_add.set_defaults(func=cmd_dav_add)

    p_dav_list = dav_sub.add_parser("list", help="列出所有已配置的 WebDAV 节点")
    p_dav_list.set_defaults(func=cmd_dav_list)

    p_dav_rm = dav_sub.add_parser("remove", help="删除一个 WebDAV 节点")
    p_dav_rm.add_argument("name", help="要删除的节点别名")
    p_dav_rm.set_defaults(func=cmd_dav_remove)

    p_dav_def = dav_sub.add_parser("set-default", help="设置默认上传的一个或多个 WebDAV 节点")
    p_dav_def.add_argument("names", nargs="+", help="节点别名列表（支持逗号分隔或 'all'）")
    p_dav_def.set_defaults(func=cmd_dav_set_default)

    p_dav_test = dav_sub.add_parser("test", help="测试 WebDAV 节点连通性与鉴权")
    p_dav_test.add_argument("names", nargs="*", help="节点别名（留空则测试全部）")
    p_dav_test.set_defaults(func=cmd_dav_test)

    # ---- http / dl (Generic HTTP/HTTPS multi-threaded download) ----
    p_http = sub.add_parser(
        "http",
        aliases=["dl"],
        help="通用 HTTP/HTTPS 多线程下载并上传到 WebDAV（支持 aria2c + 零磁盘回退，默认后台运行）",
    )
    p_http.add_argument("urls", nargs="*", help="一个或多个 HTTP/HTTPS 下载链接")
    p_http.add_argument("--url-file", default=None, help="批量 URL 列表文件（每行一个）")
    p_http.add_argument("-d", "--dav", action="append", default=[], help="选择上传的 WebDAV 节点（逗号分隔或 'all'）")
    p_http.add_argument("--name", default=None, help="可选：在 remote_base 下创建的子目录名")
    p_http.add_argument("--filename", default=None, help="单链接时自定义保存的文件名")
    p_http.add_argument("--remote-dir", default=None)
    p_http.add_argument("--remote-base", default=None)
    p_http.add_argument("-H", "--header", action="append", default=[], help="自定义请求头，如 'Authorization: Bearer ...'")
    p_http.add_argument("--referer", default=None)
    p_http.add_argument("--user-agent", default="hfsync/1.0")
    p_http.add_argument("--proxy", default=None, help="下载代理，如 http://127.0.0.1:7890")
    p_http.add_argument("--interface", default=None, help="指定出口网卡或 IP")
    p_http.add_argument("--mode", choices=["auto", "aria2", "stream"], default=None)
    p_http.add_argument("-x", "--connections", type=int, default=None)
    p_http.add_argument("-s", "--splits", type=int, default=None)
    p_http.add_argument("--max-speed", default=None, help="限速，如 50M")
    p_http.add_argument("--max-disk-mb", type=int, default=None)
    p_http.add_argument("--safety-margin-mb", type=int, default=None)
    p_http.add_argument("--temp-dir", default=None)
    p_http.add_argument("--overwrite", action="store_true")
    p_http.add_argument("--retries", type=int, default=None)
    p_http.add_argument("-f", "--foreground", action="store_true")
    p_http.add_argument("--dry-run", action="store_true")
    p_http.set_defaults(func=cmd_http_pull)

    # ---- bt (BitTorrent / Magnet low-disk sync) ----
    p_bt = sub.add_parser("bt", help="低磁盘 BT/磁力自动下载并上传到 WebDAV（支持出口防Abuse + TrackersList）")
    bt_sub = p_bt.add_subparsers(dest="bt_cmd")

    p_bt_pull = bt_sub.add_parser("pull", help="下载磁力链接或 .torrent 并分批上传到 WebDAV（默认后台运行）")
    p_bt_pull.add_argument("source", help="magnet:?... 磁力链接或本地 .torrent 文件路径")
    p_bt_pull.add_argument("-d", "--dav", action="append", default=[], help="选择上传的 WebDAV 节点（支持逗号分隔或 'all'）")
    p_bt_pull.add_argument("--name", default=None, help="自定义远端项目子目录名称")
    p_bt_pull.add_argument("--remote-dir", default=None)
    p_bt_pull.add_argument("--remote-base", default=None)
    p_bt_pull.add_argument("--bt-engine", choices=["bitcomet", "aria2"], default=None, help="BT 下载引擎: bitcomet (默认，无头 bitcometd) / aria2 (分批切片备用)")
    p_bt_pull.add_argument("--bitcomet-url", default=None, help="已有 bitcometd WebUI 地址，如 http://127.0.0.1:10113（留空则自动托管拉起 bitcometd）")
    p_bt_pull.add_argument("--bitcomet-user", default=None)
    p_bt_pull.add_argument("--bitcomet-pass", default=None)
    p_bt_pull.add_argument("--bitcomet-token", default=None)
    p_bt_pull.add_argument("--bt-interface", default=None, help="指定 BT 出口网卡或 IP，如 wg0 / warp / tun0（防 Abuse）")
    p_bt_pull.add_argument("--bt-proxy", default=None, help="指定 BT 代理，如 http://127.0.0.1:7890")
    p_bt_pull.add_argument("--ip-mode", choices=["dual", "ipv4", "ipv6"], default=None, help="BT IP 协议栈模式: dual(双栈) / ipv4(仅IPv4，禁IPv6) / ipv6(仅IPv6，禁IPv4)")
    p_bt_pull.add_argument("--no-strict-ip", action="store_true", help="关闭内核级 iptables/ip6tables 隔离（仅用 aria2 参数）")
    p_bt_pull.add_argument("--disable-ipv6", action="store_true", help="等同于 --ip-mode ipv4")
    p_bt_pull.add_argument("--no-crypto", action="store_true", help="不强制 BT 协议加密")
    p_bt_pull.add_argument("--disable-dht", action="store_true", help="禁用 DHT（更严格防泄露，仅走 Tracker）")
    p_bt_pull.add_argument("--require-egress", action="store_true", help="未配置出口或出口网卡掉线时拒绝启动")
    p_bt_pull.add_argument("--tracker-preset", choices=["best", "all", "http", "best_ip", "all_ip", "none"], default=None, help="trackerslist.com 预设列表 (默认: best)")
    p_bt_pull.add_argument("--tracker-url", default=None, help="自定义 trackerlist URL")
    p_bt_pull.add_argument("--tracker", action="append", default=[], help="额外手动追加的 tracker URL")
    p_bt_pull.add_argument("--max-peers", type=int, default=None)
    p_bt_pull.add_argument("--max-speed", default=None, help="下载限速，如 50M")
    p_bt_pull.add_argument("--max-disk-mb", type=int, default=None)
    p_bt_pull.add_argument("--safety-margin-mb", type=int, default=None)
    p_bt_pull.add_argument("--temp-dir", default=None)
    p_bt_pull.add_argument("--include", action="append", default=[])
    p_bt_pull.add_argument("--exclude", action="append", default=[])
    p_bt_pull.add_argument("--overwrite", action="store_true")
    p_bt_pull.add_argument("--retries", type=int, default=None)
    p_bt_pull.add_argument("-f", "--foreground", action="store_true")
    p_bt_pull.add_argument("--dry-run", action="store_true")
    p_bt_pull.set_defaults(func=cmd_bt_pull)

    p_bt_cfg = bt_sub.add_parser("config", help="查看或保存默认 BT 引擎 (BitComet/aria2)、出口防 Abuse 与 TrackersList 配置")
    p_bt_cfg.add_argument("--engine", choices=["bitcomet", "aria2"], default=None, help="默认 BT 引擎 (默认: bitcomet)")
    p_bt_cfg.add_argument("--bitcomet-url", default=None, help="外部 bitcometd WebUI 地址（留空表示自动拉起托管实例）")
    p_bt_cfg.add_argument("--bitcomet-user", default=None)
    p_bt_cfg.add_argument("--bitcomet-pass", default=None)
    p_bt_cfg.add_argument("--bitcomet-token", default=None)
    p_bt_cfg.add_argument("--interface", default=None, help="默认 BT 出口网卡/IP（如 wg0 / warp / tun0，设 '' 清空）")
    p_bt_cfg.add_argument("--proxy", default=None, help="默认 BT 代理 URL")
    p_bt_cfg.add_argument("--ip-mode", choices=["dual", "ipv4", "ipv6"], default=None, help="默认 IP 模式: dual / ipv4(禁IPv6) / ipv6(禁IPv4)")
    p_bt_cfg.add_argument("--strict-ip", type=_parse_bool, default=None, help="是否启用内核级隔离与自动恢复 (默认: true)")
    p_bt_cfg.add_argument("--disable-ipv6", type=_parse_bool, default=None)
    p_bt_cfg.add_argument("--require-crypto", type=_parse_bool, default=None)
    p_bt_cfg.add_argument("--disable-dht", type=_parse_bool, default=None)
    p_bt_cfg.add_argument("--require-egress", type=_parse_bool, default=None, help="设为 true 后若无有效出口则拒绝启动 BT")
    p_bt_cfg.add_argument("--tracker-preset", choices=["best", "all", "http", "best_ip", "all_ip", "none"], default=None)
    p_bt_cfg.add_argument("--tracker-url", default=None)
    p_bt_cfg.add_argument("--max-peers", type=int, default=None)
    p_bt_cfg.set_defaults(func=cmd_bt_config)

    p_bt_tr = bt_sub.add_parser("trackers", help="拉取/刷新并查看 trackerslist.com 的 Tracker 列表")
    p_bt_tr.add_argument("--preset", choices=["best", "all", "http", "best_ip", "all_ip"], default=None)
    p_bt_tr.add_argument("--url", default=None)
    p_bt_tr.add_argument("--refresh", action="store_true", help="忽略本地缓存强制刷新")
    p_bt_tr.set_defaults(func=cmd_bt_trackers)

    p_bt_res = bt_sub.add_parser("restore", help="手动恢复/清理残留的 HFSYNC_BT_GUARD 防火墙规则（如进程被 kill -9）")
    p_bt_res.set_defaults(func=cmd_bt_restore)

    # ---- config (general) ----
    p_cfg = sub.add_parser("config", help="查看或保存全局 HF / aria2 配置")
    p_cfg.add_argument("--webdav-url", default=None)
    p_cfg.add_argument("--webdav-user", default=None)
    p_cfg.add_argument("--webdav-pass", default=None)
    p_cfg.add_argument("--remote-base", default=None)
    p_cfg.add_argument("--hf-token", default=None)
    p_cfg.add_argument("--hf-endpoint", default=None)
    p_cfg.add_argument("-x", "--connections", type=int, default=None)
    p_cfg.add_argument("-s", "--splits", type=int, default=None)
    p_cfg.add_argument("--retries", type=int, default=None)
    p_cfg.add_argument("--temp-dir", default=None)
    p_cfg.set_defaults(func=cmd_config)

    # ---- web (Liquid Glass WebUI) ----
    p_web = sub.add_parser("web", help="启动或安装常驻 Liquid Glass WebUI 面板")
    web_sub = p_web.add_subparsers(dest="web_cmd")

    p_web_start = web_sub.add_parser("start", help="前台启动 Liquid Glass WebUI")
    p_web_start.add_argument("--host", default=None, help="监听地址 (默认: 0.0.0.0)")
    p_web_start.add_argument("--port", type=int, default=None, help="监听端口 (默认: 8765)")
    p_web_start.add_argument("--user", default=None, help="设置管理员用户名 (默认: admin)")
    p_web_start.add_argument("--password", default=None, help="设置管理员密码 (首次留空自动随机生成)")
    p_web_start.add_argument("--no-auth", action="store_true", help="仅本地调试：跳过登录验证")
    p_web_start.set_defaults(func=cmd_web_start)

    p_web_svc = web_sub.add_parser("install-service", help="安装并启动 systemd 常驻服务 (hfsync-web.service)")
    p_web_svc.add_argument("--host", default="0.0.0.0")
    p_web_svc.add_argument("--port", type=int, default=8765)
    p_web_svc.add_argument("--user", default=None)
    p_web_svc.add_argument("--password", default=None)
    p_web_svc.set_defaults(func=cmd_web_install_service)

    p_web_pw = web_sub.add_parser("password", help="修改 WebUI 登录用户名或密码")
    p_web_pw.add_argument("password", help="新密码")
    p_web_pw.add_argument("--user", default=None, help="可选：同时修改用户名")
    p_web_pw.set_defaults(func=cmd_web_password)

    # ---- wizard / init ----
    p_wiz = sub.add_parser(
        "wizard",
        aliases=["init"],
        help="启动交互式配置向导（引导配置多 WebDAV、HF Token、BT 出口防 Abuse 与 TrackersList）",
    )
    p_wiz.set_defaults(func=cmd_wizard)

    # ---- status / logs / stop ----
    p_status = sub.add_parser("status", help="查看后台任务状态与磁盘余量")
    p_status.set_defaults(func=cmd_status)

    p_logs = sub.add_parser("logs", help="查看任务日志（默认跟踪最新任务）")
    p_logs.add_argument("job", nargs="?", default=None)
    p_logs.add_argument("-n", "--lines", type=int, default=30)
    p_logs.add_argument("--no-follow", action="store_true")
    p_logs.set_defaults(func=cmd_logs)

    p_stop = sub.add_parser("stop", help="优雅停止后台任务并清理临时文件")
    p_stop.add_argument("job", nargs="?", default=None)
    p_stop.set_defaults(func=cmd_stop)

    return parser


def _is_hf_url(url: str) -> bool:
    host = urlparse(url).netloc.lower()
    if host in ("huggingface.co", "www.huggingface.co", "hf-mirror.com"):
        return True
    cfg_ep = load_config().get("hf_endpoint", "")
    if cfg_ep and urlparse(cfg_ep).netloc.lower() == host:
        return True
    return False


def main(argv: Optional[List[str]] = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    known_cmds = {
        "pull",
        "http",
        "dl",
        "dav",
        "bt",
        "web",
        "config",
        "wizard",
        "init",
        "status",
        "logs",
        "stop",
        "-h",
        "--help",
    }
    if raw_argv and raw_argv[0] not in known_cmds and not raw_argv[0].startswith("-"):
        first = raw_argv[0]
        if first.startswith("magnet:") or first.lower().endswith(".torrent"):
            raw_argv = ["bt", "pull"] + raw_argv
        elif (first.startswith("http://") or first.startswith("https://")) and not _is_hf_url(first):
            raw_argv = ["http"] + raw_argv
        else:
            raw_argv = ["pull"] + raw_argv
    # Shorthand: `hfsync bt magnet:?...` -> `hfsync bt pull magnet:?...`
    elif (
        len(raw_argv) >= 2
        and raw_argv[0] == "bt"
        and raw_argv[1] not in {"pull", "config", "trackers", "restore", "-h", "--help"}
        and not raw_argv[1].startswith("-")
    ):
        raw_argv = ["bt", "pull"] + raw_argv[1:]

    # Shorthand: `hfsync web` or `hfsync web --port 8765` -> `hfsync web start ...`
    elif (
        len(raw_argv) >= 1
        and raw_argv[0] == "web"
        and (len(raw_argv) == 1 or raw_argv[1] not in {"start", "install-service", "password", "-h", "--help"})
    ):
        raw_argv = ["web", "start"] + raw_argv[1:]

    parser = build_parser()
    args = parser.parse_args(raw_argv)
    if not hasattr(args, "func"):
        if args.command == "dav":
            parser.parse_args(["dav", "--help"])
        elif args.command == "bt":
            parser.parse_args(["bt", "--help"])
        else:
            parser.print_help()
        return 0
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
