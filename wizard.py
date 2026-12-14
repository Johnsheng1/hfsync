#!/usr/bin/env python3
"""Interactive setup wizard for hfsync (`hfsync wizard` / `hfsync init`)."""

from __future__ import annotations

import getpass
import os
import sys
from pathlib import Path
from typing import List

APP_DIR = Path(__file__).resolve().parent
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

import hfsync
from trackers import TRACKER_PRESETS, fetch_trackers
from webdav_client import WebDAVClient


def _ask(prompt: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    val = input(f"{prompt}{suffix}: ").strip()
    return val if val else default


def _ask_yes_no(prompt: str, default: bool = True) -> bool:
    hint = "Y/n" if default else "y/N"
    val = input(f"{prompt} [{hint}]: ").strip().lower()
    if not val:
        return default
    return val in ("y", "yes", "1", "true")


def _ask_secret(prompt: str, existing: str = "") -> str:
    hint = " (留空保持现有)" if existing else ""
    try:
        val = getpass.getpass(f"{prompt}{hint}: ").strip()
    except Exception:
        val = input(f"{prompt}{hint}: ").strip()
    return val if val else existing


def _detect_interfaces() -> List[str]:
    net_dir = Path("/sys/class/net")
    if net_dir.exists():
        try:
            return sorted(p.name for p in net_dir.iterdir() if p.name != "lo")
        except OSError:
            return []
    return []


def run_wizard() -> int:
    print("=" * 60)
    print("  hfsync 交互式配置向导")
    print("  支持 Hugging Face / HTTP 多线程 / 低磁盘 BT -> 多 WebDAV")
    print("=" * 60)

    cfg = hfsync.load_config()

    # ------------------------------------------------------------------
    # Step 1: Multi-WebDAV Setup
    # ------------------------------------------------------------------
    print("\n[1/3] 配置 WebDAV 目标节点（可添加多个）")
    webdavs = cfg.setdefault("webdavs", {})
    if webdavs:
        print(f"当前已有节点: {', '.join(webdavs.keys())}")

    while True:
        add_more = _ask_yes_no(
            "是否添加/更新一个 WebDAV 节点？",
            default=not bool(webdavs),
        )
        if not add_more:
            break

        name = _ask("节点别名（例如 ihep / alist / nextcloud）", default="main")
        if name.lower() == "all":
            print("节点名不能为 'all'，请换一个名称。")
            continue
        existing = webdavs.get(name, {})
        url = _ask("WebDAV 地址（如 https://dav.example.com/dav）", default=existing.get("url", ""))
        if not url:
            print("URL 不能为空，跳过此节点。")
            continue
        user = _ask("用户名 / AccessKey（无认证可留空）", default=existing.get("user", ""))
        password = _ask_secret("密码 / SecretKey", existing=existing.get("pass", ""))
        remote_base = _ask(
            "默认远端基础目录（如 /models 或 /bucket-name，可留空）",
            default=existing.get("remote_base", ""),
        )
        verify_ssl = _ask_yes_no("校验证书（自签证书选 n）？", default=bool(existing.get("verify_ssl", True)))

        if _ask_yes_no("是否立即测试该 WebDAV 节点连通性？", default=True):
            client = WebDAVClient(
                base_url=url,
                username=user or None,
                password=password or None,
                verify_ssl=verify_ssl,
                connect_timeout=15,
                read_timeout=15,
            )
            try:
                client.check_connection()
                print(f"  [OK] 节点 '{name}' 连接与鉴权成功！")
            except Exception as exc:
                print(f"  [WARN] 连接测试失败: {exc}")
                if not _ask_yes_no("仍要保存该节点吗？", default=True):
                    continue

        webdavs[name] = {
            "url": url.rstrip("/"),
            "user": user,
            "pass": password,
            "remote_base": remote_base,
            "verify_ssl": verify_ssl,
        }
        print(f"  已暂存节点 '{name}'。")

    if webdavs:
        names_list = list(webdavs.keys())
        cur_def = ",".join(cfg.get("default_webdavs") or [names_list[0]])
        picked = _ask(
            f"设置默认上传节点（可选: {', '.join(names_list)}，多个用逗号分隔，或填 all）",
            default=cur_def,
        )
        if picked.strip().lower() == "all":
            cfg["default_webdavs"] = names_list
        else:
            chosen = [p.strip() for p in picked.split(",") if p.strip() in webdavs]
            cfg["default_webdavs"] = chosen or [names_list[0]]

    # ------------------------------------------------------------------
    # Step 2: Hugging Face & aria2c Settings
    # ------------------------------------------------------------------
    print("\n[2/3] 配置 Hugging Face 与 aria2c 多线程参数")
    if _ask_yes_no("是否配置 Hugging Face Token / 镜像与线程数？", default=True):
        cfg["hf_endpoint"] = _ask(
            "Hugging Face 端点（国内可用 https://hf-mirror.com）",
            default=cfg.get("hf_endpoint", "https://huggingface.co"),
        )
        cfg["hf_token"] = _ask_secret(
            "Hugging Face Access Token（仅下载私有/受限模型需要，公开模型可直接回车）",
            existing=cfg.get("hf_token", ""),
        )
        conn_str = _ask("aria2c 单服务器连接数 (-x)", default=str(cfg.get("aria2_connections", 16)))
        split_str = _ask("aria2c 分片线程数 (-s)", default=str(cfg.get("aria2_splits", 16)))
        if conn_str.isdigit():
            cfg["aria2_connections"] = int(conn_str)
        if split_str.isdigit():
            cfg["aria2_splits"] = int(split_str)

    # ------------------------------------------------------------------
    # Step 3: BitTorrent Anti-Abuse & TrackersList
    # ------------------------------------------------------------------
    print("\n[3/3] 配置 BT 防 Abuse 出口与 TrackersList（可选）")
    if _ask_yes_no("是否配置 BT 下载器 (无头 BitComet)、出口防 Abuse 与自动 TrackersList？", default=True):
        bt_cfg = cfg.setdefault("bt", dict(hfsync.DEFAULT_CONFIG["bt"]))
        eng = _ask(
            "BT 下载引擎: bitcomet(默认，无头 bitcometd，BT性能强) / aria2(超小盘切片备用)",
            default=bt_cfg.get("engine", "bitcomet"),
        ).lower()
        bt_cfg["engine"] = eng if eng in ("bitcomet", "aria2") else "bitcomet"
        if bt_cfg["engine"] == "bitcomet":
            bt_cfg["bitcomet_url"] = _ask(
                "外部 bitcometd WebUI 地址（留空表示每次自动拉起无头 bitcometd）",
                default=bt_cfg.get("bitcomet_url", ""),
            )
            if bt_cfg["bitcomet_url"]:
                bt_cfg["bitcomet_user"] = _ask(
                    "BitComet WebUI 用户名", default=bt_cfg.get("bitcomet_user", "admin")
                )
                bt_cfg["bitcomet_pass"] = _ask_secret(
                    "BitComet WebUI 密码", existing=bt_cfg.get("bitcomet_pass", "")
                )
        ifaces = _detect_interfaces()
        if ifaces:
            print(f"  检测到本机网卡: {', '.join(ifaces)}")
        bt_cfg["interface"] = _ask(
            "BT 出口网卡或 IP（如 warp / wg0 / tun0 / IPv6地址，留空则不绑定）",
            default=bt_cfg.get("interface", ""),
        )
        bt_cfg["proxy"] = _ask(
            "BT HTTP 代理（如 http://127.0.0.1:7890，不用则留空）",
            default=bt_cfg.get("proxy", ""),
        )
        ip_mode = _ask(
            "BT IP 模式: dual(双栈) / ipv4(仅IPv4禁IPv6) / ipv6(仅IPv6禁IPv4)",
            default=bt_cfg.get("ip_mode", "dual"),
        ).lower()
        bt_cfg["ip_mode"] = ip_mode if ip_mode in ("dual", "ipv4", "ipv6") else "dual"
        if bt_cfg["ip_mode"] != "dual":
            bt_cfg["strict_ip"] = _ask_yes_no(
                "是否启用内核级防火墙隔离（仅对 aria2c 生效，退出/中断时自动恢复正常）？",
                default=bool(bt_cfg.get("strict_ip", True)),
            )
        bt_cfg["require_crypto"] = _ask_yes_no(
            "是否强制 BT 协议加密？",
            default=bool(bt_cfg.get("require_crypto", True)),
        )
        bt_cfg["require_egress"] = _ask_yes_no(
            "是否开启强防泄露保护（未配置出口或出口网卡掉线时拒绝启动 BT）？",
            default=bool(bt_cfg.get("require_egress", False)),
        )
        preset = _ask(
            f"trackerslist.com 自动 Tracker 预设 ({'/'.join(TRACKER_PRESETS)}/none)",
            default=bt_cfg.get("tracker_preset", "best"),
        )
        bt_cfg["tracker_preset"] = preset if (preset in TRACKER_PRESETS or preset == "none") else "best"

        if bt_cfg["tracker_preset"] != "none" and _ask_yes_no("是否立即拉取并缓存最新 TrackersList？", default=True):
            trackers = fetch_trackers(
                preset=bt_cfg["tracker_preset"],
                cache_dir=hfsync.CACHE_DIR,
                force_refresh=True,
            )
            print(f"  [OK] 已缓存 {len(trackers)} 个 Tracker！")

    # Save
    hfsync.save_config(cfg)
    policy = hfsync.compute_auto_disk_policy()

    print("\n" + "=" * 60)
    print(f"配置完成！已保存到: {hfsync.CONFIG_FILE} (权限 600)")
    print(
        f"自动磁盘保护预览: 剩余 {policy['free_mb']/1024:.2f} GB -> "
        f"max-disk={policy['max_disk_mb']} MB, safety-margin={policy['safety_margin_mb']} MB"
    )
    print("\n常用命令:")
    print("  hfsync https://huggingface.co/Qwen/Qwen2.5-7B-Instruct   # 后台同步 HF 仓库")
    print("  hfsync https://example.com/file.tar.gz                   # 后台多线程下载直链")
    print("  hfsync bt 'magnet:?xt=urn:btih:...'                      # 低磁盘 BT 分批上传")
    print("  hfsync status                                            # 查看后台进度与磁盘")
    print("  hfsync logs                                              # 查看实时日志")
    print("=" * 60)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(run_wizard())
    except KeyboardInterrupt:
        print("\n已取消向导。")
        sys.exit(130)
