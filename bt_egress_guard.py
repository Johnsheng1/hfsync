"""BT IPv4/IPv6 egress isolation guard with automatic firewall restoration.

Allows strictly forcing IPv6-only (blocking IPv4) or IPv4-only (blocking IPv6)
for aria2c BT traffic on dual-stack Linux interfaces without affecting SSH,
WebDAV uploads, or any other host service. All firewall rules are placed in a
dedicated chain (`HFSYNC_BT_GUARD`) scoped exclusively to the `hfsync-bt`
system user and are automatically removed on exit, error, or signal.
"""

from __future__ import annotations

import atexit
import ipaddress
import logging
import os
import re
import shutil
import subprocess
from typing import Iterable, List, Optional
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

BT_GUARD_CHAIN = "HFSYNC_BT_GUARD"
BT_SYSTEM_USER = "hfsync-bt"
VALID_IP_MODES = ("dual", "ipv4", "ipv6")


def resolve_interface_ip(iface: str, family: str) -> Optional[str]:
    """Return the first global IPv4 or IPv6 address assigned to `iface` on Linux.

    If `iface` is already an IP literal matching `family`, returns it directly.
    """
    if not iface:
        return None
    try:
        addr = ipaddress.ip_address(iface.strip("[]"))
        if family == "ipv4" and addr.version == 4:
            return str(addr)
        if family == "ipv6" and addr.version == 6:
            return str(addr)
        return None
    except ValueError:
        pass

    if os.name == "nt" or not shutil.which("ip"):
        return None

    flag = "-4" if family == "ipv4" else "-6"
    try:
        out = subprocess.check_output(
            ["ip", flag, "-o", "addr", "show", "dev", iface, "scope", "global"],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=5,
        )
    except Exception:
        return None

    # Example line: "2: eth0    inet6 2001:db8::1/64 scope global ..."
    pattern = r"\binet\s+([0-9.]+)/" if family == "ipv4" else r"\binet6\s+([0-9a-fA-F:]+)/"
    for line in out.splitlines():
        m = re.search(pattern, line)
        if m:
            return m.group(1)
    return None


def filter_trackers_by_ip_mode(trackers: Iterable[str], ip_mode: str) -> List[str]:
    """Filter out literal IP trackers that conflict with the requested ip_mode."""
    if ip_mode == "dual":
        return list(trackers)

    result: List[str] = []
    for url in trackers:
        host = urlparse(url).hostname
        if not host:
            result.append(url)
            continue
        try:
            addr = ipaddress.ip_address(host)
            if ip_mode == "ipv6" and addr.version == 4:
                continue
            if ip_mode == "ipv4" and addr.version == 6:
                continue
        except ValueError:
            # Domain name: keep (DNS will resolve A/AAAA according to stack)
            pass
        result.append(url)
    return result


def _run_quiet(cmd: List[str]) -> int:
    try:
        proc = subprocess.run(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
            check=False,
        )
        return proc.returncode
    except Exception:
        return 1


def _cleanup_chain(ipt_bin: str, chain: str = BT_GUARD_CHAIN) -> bool:
    """Remove jump rules from OUTPUT, flush, and delete `chain` if present."""
    if not shutil.which(ipt_bin):
        return False
    cleaned = False
    # Remove any OUTPUT -> chain jumps (loop in case duplicates existed)
    for _ in range(10):
        if _run_quiet([ipt_bin, "-C", "OUTPUT", "-j", chain]) == 0:
            _run_quiet([ipt_bin, "-D", "OUTPUT", "-j", chain])
            cleaned = True
        else:
            break
    if _run_quiet([ipt_bin, "-F", chain]) == 0:
        cleaned = True
    if _run_quiet([ipt_bin, "-X", chain]) == 0:
        cleaned = True
    return cleaned


def restore_bt_firewall() -> List[str]:
    """Idempotently remove all HFSYNC_BT_GUARD rules from iptables & ip6tables.

    Returns list of tools ('iptables', 'ip6tables') that had rules cleaned up.
    """
    cleaned_tools: List[str] = []
    if os.name == "nt":
        return cleaned_tools
    for tool in ("iptables", "ip6tables"):
        if _cleanup_chain(tool, BT_GUARD_CHAIN):
            cleaned_tools.append(tool)
            logger.info("[anti-abuse] Restored %s (removed %s)", tool, BT_GUARD_CHAIN)
    return cleaned_tools


def _ensure_bt_system_user(username: str = BT_SYSTEM_USER) -> bool:
    """Ensure dedicated unprivileged Linux system user exists for scoped BT rules."""
    if os.name == "nt":
        return False
    if _run_quiet(["id", "-u", username]) == 0:
        return True
    useradd = shutil.which("useradd")
    if useradd:
        rc = _run_quiet([useradd, "-r", "-M", "-s", "/usr/sbin/nologin", username])
        if rc == 0:
            return True
    adduser = shutil.which("adduser")
    if adduser:
        rc = _run_quiet([adduser, "-S", "-D", "-H", "-s", "/sbin/nologin", username])
        if rc == 0:
            return True
    return False


class BTEgressGuard:
    """Context manager enforcing strict IPv4-only or IPv6-only egress for aria2c
    via a scoped Linux firewall chain and guaranteed automatic restoration.
    """

    def __init__(
        self,
        ip_mode: str = "dual",
        strict: bool = True,
        work_dir: Optional[str] = None,
        bt_user: str = BT_SYSTEM_USER,
    ) -> None:
        if ip_mode not in VALID_IP_MODES:
            raise ValueError(f"Unsupported ip_mode '{ip_mode}'. Must be one of {VALID_IP_MODES}.")
        self.ip_mode = ip_mode
        self.strict = strict
        self.work_dir = work_dir
        self.bt_user = bt_user
        self.active_tool: Optional[str] = None
        self.run_as_user: Optional[str] = None
        self._atexit_registered = False

    def __enter__(self) -> "BTEgressGuard":
        if self.ip_mode == "dual" or not self.strict:
            return self

        if os.name == "nt" or not hasattr(os, "geteuid") or os.geteuid() != 0:
            logger.warning(
                "[anti-abuse] Kernel-level strict %s isolation requires Linux root; "
                "using application-layer aria2c settings only.",
                self.ip_mode,
            )
            return self

        # ipv6-only blocks IPv4 via iptables; ipv4-only blocks IPv6 via ip6tables
        target_tool = "iptables" if self.ip_mode == "ipv6" else "ip6tables"
        if not shutil.which(target_tool):
            logger.warning(
                "[anti-abuse] '%s' not found; cannot enable kernel-level %s isolation.",
                target_tool,
                self.ip_mode,
            )
            return self

        if not _ensure_bt_system_user(self.bt_user):
            logger.warning(
                "[anti-abuse] Could not create system user '%s'; skipping kernel guard.",
                self.bt_user,
            )
            return self

        if self.work_dir and os.path.exists(self.work_dir):
            # Allow bt_user to read/write in the ephemeral temp directory
            try:
                os.chmod(self.work_dir, 0o777)
                for root_p, dirs, files in os.walk(self.work_dir):
                    for d in dirs:
                        os.chmod(os.path.join(root_p, d), 0o777)
                    for f in files:
                        os.chmod(os.path.join(root_p, f), 0o666)
            except OSError:
                pass

        # Clean any stale leftover rules before installing fresh ones
        _cleanup_chain(target_tool, BT_GUARD_CHAIN)

        reject_type = (
            "icmp-net-prohibited" if target_tool == "iptables" else "icmp6-adm-prohibited"
        )
        setup_cmds = [
            [target_tool, "-N", BT_GUARD_CHAIN],
            [target_tool, "-A", BT_GUARD_CHAIN, "-o", "lo", "-j", "RETURN"],
            [
                target_tool,
                "-A",
                BT_GUARD_CHAIN,
                "-m",
                "owner",
                "--uid-owner",
                self.bt_user,
                "-j",
                "REJECT",
                "--reject-with",
                reject_type,
            ],
            [target_tool, "-I", "OUTPUT", "1", "-j", BT_GUARD_CHAIN],
        ]
        for cmd in setup_cmds:
            if _run_quiet(cmd) != 0:
                _cleanup_chain(target_tool, BT_GUARD_CHAIN)
                logger.warning(
                    "[anti-abuse] Failed to install %s rule (%s); rolled back cleanly.",
                    target_tool,
                    " ".join(cmd),
                )
                return self

        self.active_tool = target_tool
        self.run_as_user = self.bt_user
        if not self._atexit_registered:
            atexit.register(self.restore)
            self._atexit_registered = True

        blocked_stack = "IPv4" if target_tool == "iptables" else "IPv6"
        logger.info(
            "[anti-abuse] Strict %s-only guard ACTIVE (%s blocking %s for user '%s'; "
            "auto-restores on exit).",
            self.ip_mode.upper(),
            target_tool,
            blocked_stack,
            self.bt_user,
        )
        return self

    def wrap_command(self, cmd: List[str]) -> List[str]:
        """Wrap aria2c command to execute under `self.run_as_user` when guard is active."""
        if not self.run_as_user:
            return cmd
        runuser = shutil.which("runuser")
        if runuser:
            return [runuser, "-u", self.run_as_user, "--"] + cmd
        su_bin = shutil.which("su")
        if su_bin:
            import shlex

            return [
                su_bin,
                "-s",
                "/bin/sh",
                self.run_as_user,
                "-c",
                " ".join(shlex.quote(c) for c in cmd),
            ]
        return cmd

    def restore(self) -> None:
        """Immediately remove firewall rules and restore normal network state."""
        if self.active_tool:
            tool = self.active_tool
            self.active_tool = None
            self.run_as_user = None
            _cleanup_chain(tool, BT_GUARD_CHAIN)
            logger.info(
                "[anti-abuse] Auto-restored %s (removed %s).", tool, BT_GUARD_CHAIN
            )

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.restore()
