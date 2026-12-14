"""Tests for multi-WebDAV management, selective fan-out upload, trackerslist,
bencode parser, low-disk BT batching, and anti-abuse egress protection.
"""

from __future__ import annotations

import base64
import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Dict
from urllib.parse import unquote, urlparse

import bitcomet_client
import bt_egress_guard
import bt_transfer
import hfsync
import http_transfer
import webui
from config import TransferConfig, WebDAVTarget
from trackers import format_aria2_trackers, normalize_trackers
from transfer import SyncEngine


class _DualDAVState:
    def __init__(self) -> None:
        self.hf_files: Dict[str, bytes] = {
            "a.txt": b"alpha-content",
            "sub/b.bin": b"beta-binary-payload-12345",
        }
        self.dav_files: Dict[str, bytes] = {}
        self.dav_dirs: set[str] = {"/dav1", "/dav2"}
        self.lock = threading.Lock()


def _make_dual_handler(state: _DualDAVState):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def do_OPTIONS(self):
            self.send_response(200)
            self.end_headers()

        def do_MKCOL(self):
            clean = unquote(urlparse(self.path).path).rstrip("/")
            with state.lock:
                if clean in state.dav_dirs:
                    self.send_response(405)
                else:
                    state.dav_dirs.add(clean)
                    self.send_response(201)
            self.end_headers()

        def do_HEAD(self):
            path = unquote(urlparse(self.path).path)
            if path.startswith("/dav1") or path.startswith("/dav2"):
                with state.lock:
                    data = state.dav_files.get(path)
                if data is None:
                    self.send_response(404)
                else:
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                return
            if path.startswith("/org/demo/resolve/main/"):
                rel = path[len("/org/demo/resolve/main/") :]
                data = state.hf_files.get(rel)
                if data is None:
                    self.send_response(404)
                else:
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                return
            if path == "/direct/archive":
                data = b"DIRECT-HTTP-PAYLOAD-9876543210"
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.send_header(
                    "Content-Disposition", 'attachment; filename="custom_release.tar.gz"'
                )
                self.end_headers()
                return
            self.send_response(404)
            self.end_headers()

        def do_GET(self):
            path = unquote(urlparse(self.path).path)
            if path == "/direct/archive":
                data = b"DIRECT-HTTP-PAYLOAD-9876543210"
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.send_header(
                    "Content-Disposition", 'attachment; filename="custom_release.tar.gz"'
                )
                self.end_headers()
                self.wfile.write(data)
                return
            if path == "/api/models/org/demo/tree/main":
                entries = [
                    {"type": "file", "path": k, "size": len(v)}
                    for k, v in state.hf_files.items()
                ]
                payload = json.dumps(entries).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            if path.startswith("/org/demo/resolve/main/"):
                rel = path[len("/org/demo/resolve/main/") :]
                data = state.hf_files.get(rel)
                if data is None:
                    self.send_response(404)
                    self.end_headers()
                else:
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                return
            self.send_response(404)
            self.end_headers()

        def do_PUT(self):
            cl = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(cl)
            clean = unquote(urlparse(self.path).path)
            with state.lock:
                state.dav_files[clean] = body
            self.send_response(201)
            self.end_headers()

    return Handler


class TestMultiWebDAVAndBT(unittest.TestCase):
    def setUp(self) -> None:
        self.state = _DualDAVState()
        self.server = ThreadingHTTPServer(
            ("127.0.0.1", 0), _make_dual_handler(self.state)
        )
        self.base_url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def test_multi_webdav_fanout_and_partial_skip(self) -> None:
        # Pre-populate a.txt on dav1 only; dav2 still needs both files
        self.state.dav_files["/dav1/proj/a.txt"] = self.state.hf_files["a.txt"]

        cfg = TransferConfig(
            repo_id="org/demo",
            hf_endpoint=self.base_url,
            webdav_targets=[
                WebDAVTarget(name="dav1", url=f"{self.base_url}/dav1", remote_dir="proj"),
                WebDAVTarget(name="dav2", url=f"{self.base_url}/dav2", remote_dir="proj"),
            ],
            mode="stream",
            pipeline=False,
        )
        stats = SyncEngine(cfg).run()
        self.assertEqual(stats.transferred_files, 2)
        self.assertEqual(stats.failed_files, [])

        for dav in ("dav1", "dav2"):
            for rel, content in self.state.hf_files.items():
                self.assertEqual(self.state.dav_files[f"/{dav}/proj/{rel}"], content)

    def test_hfsync_dav_cli_and_selection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            old_dir, old_file = hfsync.CONFIG_DIR, hfsync.CONFIG_FILE
            try:
                hfsync.CONFIG_DIR = Path(td)
                hfsync.CONFIG_FILE = Path(td) / "config.json"

                self.assertEqual(
                    hfsync.main(
                        [
                            "dav",
                            "add",
                            "nodeA",
                            "--url",
                            f"{self.base_url}/dav1",
                            "--remote-base",
                            "/bucketA",
                            "--default",
                        ]
                    ),
                    0,
                )
                self.assertEqual(
                    hfsync.main(
                        [
                            "dav",
                            "add",
                            "nodeB",
                            "--url",
                            f"{self.base_url}/dav2",
                            "--remote-base",
                            "/bucketB",
                        ]
                    ),
                    0,
                )
                cfg = hfsync.load_config()
                # Default selection -> only nodeA
                t_def = hfsync.resolve_selected_webdavs(cfg, [], "myproj")
                self.assertEqual([t["name"] for t in t_def], ["nodeA"])
                self.assertEqual(t_def[0]["remote_dir"], "/bucketA/myproj")

                # Explicit multi selection -> nodeA + nodeB
                t_both = hfsync.resolve_selected_webdavs(cfg, ["nodeA,nodeB"], "myproj")
                self.assertEqual([t["name"] for t in t_both], ["nodeA", "nodeB"])
                self.assertEqual(t_both[1]["remote_dir"], "/bucketB/myproj")

                # 'all' selection
                t_all = hfsync.resolve_selected_webdavs(cfg, ["all"], "myproj")
                self.assertEqual(len(t_all), 2)

                # Test connectivity via `hfsync dav test`
                self.assertEqual(hfsync.main(["dav", "test"]), 0)
            finally:
                hfsync.CONFIG_DIR = old_dir
                hfsync.CONFIG_FILE = old_file

    def test_trackers_normalization(self) -> None:
        raw = """
        # comment
        udp://tracker.opentrackr.org:1337/announce
        https://tracker.tamersunion.org:443/announce, udp://tracker.opentrackr.org:1337/announce
        not_a_url
        """
        lst = normalize_trackers(raw)
        self.assertEqual(
            lst,
            [
                "udp://tracker.opentrackr.org:1337/announce",
                "https://tracker.tamersunion.org:443/announce",
            ],
        )
        self.assertEqual(
            format_aria2_trackers(lst),
            "udp://tracker.opentrackr.org:1337/announce,https://tracker.tamersunion.org:443/announce",
        )

    def test_bt_bencode_batching_egress_and_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # Build a valid multi-file .torrent with 3 files (sizes: 600, 600, 500 bytes)
            torrent_dict = {
                b"announce": b"http://tracker.example/announce",
                b"info": {
                    b"name": b"SamplePack",
                    b"piece length": 16384,
                    b"pieces": b"0" * 20,
                    b"files": [
                        {b"length": 600, b"path": [b"part1.bin"]},
                        {b"length": 600, b"path": [b"dir", b"part2.bin"]},
                        {b"length": 500, b"path": [b"part3.bin"]},
                    ],
                },
            }
            torrent_path = os.path.join(td, "sample.torrent")
            Path(torrent_path).write_bytes(bt_transfer._bencode(torrent_dict))

            meta = bt_transfer.parse_torrent_file(torrent_path)
            self.assertEqual(meta.name, "SamplePack")
            self.assertTrue(meta.is_multi_file)
            self.assertEqual(len(meta.files), 3)
            self.assertEqual(meta.files[1].index, 2)
            self.assertEqual(meta.files[1].rel_path, "dir/part2.bin")

            # Test low-disk batching: max_batch=1000 bytes -> 3 batches (600 | 600 | 500)
            items = [(tf, [("dav1", f"p/{tf.rel_path}")]) for tf in meta.files]
            batches, oversized = bt_transfer.build_batches(items, 1000)
            self.assertEqual(len(batches), 3)
            self.assertEqual(oversized, [])

            # Test anti-abuse require_egress guard
            cfg_guard = bt_transfer.BTTransferConfig(
                source=torrent_path,
                webdav_targets=[WebDAVTarget(name="dav1", url=f"{self.base_url}/dav1")],
                bt_require_egress=True,
                tracker_preset="none",
            )
            with self.assertRaises(RuntimeError):
                bt_transfer.BTSyncEngine(cfg_guard).run()

            # Mock aria2c that honors --dir and --select-file and writes exact byte lengths
            shim_py = os.path.join(td, "mock_bt_aria2.py")
            Path(shim_py).write_text(
                "import os, sys\n"
                "args = sys.argv[1:]\n"
                "work_dir = args[args.index('--dir') + 1]\n"
                "sel = [a.split('=', 1)[1] for a in args if a.startswith('--select-file=')][0]\n"
                "chosen = set(int(x) for x in sel.split(','))\n"
                "files = {1: ('part1.bin', b'A'*600), 2: ('dir/part2.bin', b'B'*600), 3: ('part3.bin', b'C'*500)}\n"
                "for idx in chosen:\n"
                "    rel, data = files[idx]\n"
                "    full = os.path.join(work_dir, 'SamplePack', *rel.split('/'))\n"
                "    os.makedirs(os.path.dirname(full), exist_ok=True)\n"
                "    with open(full, 'wb') as f: f.write(data)\n",
                encoding="utf-8",
            )
            if os.name == "nt":
                shim_bin = os.path.join(td, "mock_bt_aria2.bat")
                Path(shim_bin).write_text(
                    f'@echo off\r\n"{sys.executable}" "{shim_py}" %*\r\n',
                    encoding="utf-8",
                )
            else:
                shim_bin = os.path.join(td, "mock_bt_aria2")
                Path(shim_bin).write_text(
                    f'#!/usr/bin/env bash\n"{sys.executable}" "{shim_py}" "$@"\n',
                    encoding="utf-8",
                )
                os.chmod(shim_bin, 0o755)

            work_tmp = os.path.join(td, "bt_tmp")
            os.makedirs(work_tmp, exist_ok=True)
            cfg_bt = bt_transfer.BTTransferConfig(
                source=torrent_path,
                bt_engine="aria2",
                webdav_targets=[
                    WebDAVTarget(name="dav1", url=f"{self.base_url}/dav1", remote_dir="bt/SamplePack"),
                    WebDAVTarget(name="dav2", url=f"{self.base_url}/dav2", remote_dir="bt/SamplePack"),
                ],
                temp_dir=work_tmp,
                max_disk_mb=1,
                safety_margin_mb=0,
                bt_interface="127.0.0.1",
                bt_require_egress=True,
                tracker_preset="none",
                extra_trackers=["udp://tracker.opentrackr.org:1337/announce"],
                aria2_bin=shim_bin,
            )
            stats = bt_transfer.BTSyncEngine(cfg_bt).run()
            self.assertEqual(stats.transferred_files, 3)
            self.assertEqual(stats.failed_files, [])
            for dav in ("dav1", "dav2"):
                self.assertEqual(self.state.dav_files[f"/{dav}/bt/SamplePack/part1.bin"], b"A" * 600)
                self.assertEqual(self.state.dav_files[f"/{dav}/bt/SamplePack/dir/part2.bin"], b"B" * 600)
                self.assertEqual(self.state.dav_files[f"/{dav}/bt/SamplePack/part3.bin"], b"C" * 500)
            # Verify all batch dirs were cleaned up (only 'meta' remains inside explicit temp_dir)
            self.assertEqual(os.listdir(work_tmp), ["meta"])

    def test_http_multithread_and_stream_to_multi_webdav(self) -> None:
        self.assertEqual(
            http_transfer.parse_content_disposition_filename(
                "attachment; filename*=UTF-8''hello%20world.zip"
            ),
            "hello world.zip",
        )

        with tempfile.TemporaryDirectory() as td:
            shim_py = os.path.join(td, "mock_http_aria2.py")
            Path(shim_py).write_text(
                "import os, sys, urllib.request\n"
                "args = sys.argv[1:]\n"
                "out_dir = args[args.index('--dir') + 1]\n"
                "out_name = args[args.index('--out') + 1]\n"
                "url = args[-1]\n"
                "urllib.request.urlretrieve(url, os.path.join(out_dir, out_name))\n",
                encoding="utf-8",
            )
            if os.name == "nt":
                shim_bin = os.path.join(td, "mock_http_aria2.bat")
                Path(shim_bin).write_text(
                    f'@echo off\r\n"{sys.executable}" "{shim_py}" %*\r\n',
                    encoding="utf-8",
                )
            else:
                shim_bin = os.path.join(td, "mock_http_aria2")
                Path(shim_bin).write_text(
                    f'#!/usr/bin/env bash\n"{sys.executable}" "{shim_py}" "$@"\n',
                    encoding="utf-8",
                )
                os.chmod(shim_bin, 0o755)

            work_tmp = os.path.join(td, "http_tmp")
            os.makedirs(work_tmp, exist_ok=True)
            cfg = http_transfer.HTTPTransferConfig(
                urls=[f"{self.base_url}/direct/archive"],
                webdav_targets=[
                    WebDAVTarget(name="dav1", url=f"{self.base_url}/dav1", remote_dir="dl"),
                    WebDAVTarget(name="dav2", url=f"{self.base_url}/dav2", remote_dir="dl"),
                ],
                mode="aria2",
                temp_dir=work_tmp,
                aria2_bin=shim_bin,
            )
            stats = http_transfer.HTTPSyncEngine(cfg).run()
            self.assertEqual(stats.transferred_files, 1)
            self.assertEqual(stats.failed_files, [])
            for dav in ("dav1", "dav2"):
                self.assertEqual(
                    self.state.dav_files[f"/{dav}/dl/custom_release.tar.gz"],
                    b"DIRECT-HTTP-PAYLOAD-9876543210",
                )
            # Zero leftover temp files
            self.assertEqual(os.listdir(work_tmp), [])

            # Second run skips already-uploaded file on both WebDAVs
            stats2 = http_transfer.HTTPSyncEngine(cfg).run()
            self.assertEqual(stats2.skipped_files, 1)
            self.assertEqual(stats2.transferred_files, 0)

    def test_bt_ip_mode_filtering_and_guard_auto_restore(self) -> None:
        from unittest.mock import patch

        # 1. Tracker IPv4/IPv6 filtering
        sample_trackers = [
            "udp://tracker.opentrackr.org:1337/announce",
            "http://1.2.3.4:8080/announce",
            "http://[2001:db8::1]:8080/announce",
        ]
        v6_only = bt_egress_guard.filter_trackers_by_ip_mode(sample_trackers, "ipv6")
        self.assertEqual(
            v6_only,
            [
                "udp://tracker.opentrackr.org:1337/announce",
                "http://[2001:db8::1]:8080/announce",
            ],
        )
        v4_only = bt_egress_guard.filter_trackers_by_ip_mode(sample_trackers, "ipv4")
        self.assertEqual(
            v4_only,
            [
                "udp://tracker.opentrackr.org:1337/announce",
                "http://1.2.3.4:8080/announce",
            ],
        )

        # 2. Interface IP literal resolution
        self.assertEqual(
            bt_egress_guard.resolve_interface_ip("2001:db8::99", "ipv6"),
            "2001:db8::99",
        )
        self.assertIsNone(bt_egress_guard.resolve_interface_ip("2001:db8::99", "ipv4"))

        # 3. Verify BTEgressGuard installs iptables chain and ALWAYS auto-restores on exception
        executed_cmds = []

        def fake_run_quiet(cmd):
            executed_cmds.append(cmd)
            if cmd[1] == "-C":
                # Simulate jump rule exists during cleanup after install
                return 0 if any(c[:3] == ["iptables", "-I", "OUTPUT"] for c in executed_cmds) else 1
            return 0

        with (
            patch.object(bt_egress_guard.os, "name", "posix"),
            patch.object(bt_egress_guard.os, "geteuid", create=True, return_value=0),
            patch.object(
                bt_egress_guard.shutil,
                "which",
                side_effect=lambda b: f"/usr/sbin/{b}" if b in ("iptables", "runuser") else None,
            ),
            patch.object(bt_egress_guard, "_ensure_bt_system_user", return_value=True),
            patch.object(bt_egress_guard, "_run_quiet", side_effect=fake_run_quiet),
        ):
            try:
                with bt_egress_guard.BTEgressGuard(ip_mode="ipv6", strict=True) as guard:
                    self.assertEqual(guard.active_tool, "iptables")
                    wrapped = guard.wrap_command(["aria2c", "magnet:?xt=test"])
                    self.assertEqual(
                        wrapped,
                        ["/usr/sbin/runuser", "-u", "hfsync-bt", "--", "aria2c", "magnet:?xt=test"],
                    )
                    raise RuntimeError("simulated crash")
            except RuntimeError:
                pass

            # Confirm chain was created, inserted, AND auto-restored (deleted) on exception
            self.assertIn(["iptables", "-N", "HFSYNC_BT_GUARD"], executed_cmds)
            self.assertIn(["iptables", "-I", "OUTPUT", "1", "-j", "HFSYNC_BT_GUARD"], executed_cmds)
            self.assertIn(["iptables", "-D", "OUTPUT", "-j", "HFSYNC_BT_GUARD"], executed_cmds)
            self.assertIn(["iptables", "-F", "HFSYNC_BT_GUARD"], executed_cmds)
            self.assertIn(["iptables", "-X", "HFSYNC_BT_GUARD"], executed_cmds)

    def test_bitcomet_webui_v2_end_to_end(self) -> None:
        # 1. Magnet & torrent tracker injection
        mag = bitcomet_client.inject_trackers_into_magnet(
            "magnet:?xt=urn:btih:0123456789abcdef",
            ["udp://tracker.opentrackr.org:1337/announce"],
        )
        self.assertIn("tr=udp%3A%2F%2Ftracker.opentrackr.org%3A1337%2Fannounce", mag)

        raw_tor = bt_transfer._bencode(
            {b"info": {b"name": b"DemoBC", b"piece length": 16384, b"pieces": b"0" * 20, b"length": 12}}
        )
        patched_tor = bitcomet_client.inject_trackers_into_torrent_bytes(
            raw_tor,
            ["https://tracker.example.com/announce"],
            bt_transfer.bdecode,
            bt_transfer._bencode,
        )
        decoded_tor = bt_transfer.bdecode(patched_tor)
        self.assertIn([b"https://tracker.example.com/announce"], decoded_tor[b"announce-list"])

        # 2. Mock BitComet WebUI v2 server
        bc_state = {
            "logged_in": False,
            "tasks": {},
            "deleted": [],
            "stopped": [],
            "injected_url": "",
        }

        class MockBCHandler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
                path = urlparse(self.path).path

                def _reply(obj, code=200):
                    raw = json.dumps(obj).encode("utf-8")
                    self.send_response(code)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)

                if path == "/api/webui/login":
                    auth_raw = base64.b64decode(body["authentication"])
                    assert auth_raw[:2] == b"\x03\x01"
                    _reply({"error_code": "OK", "invite_token": "inv_123"})
                    return
                if path == "/api/device_token/get":
                    assert self.headers.get("Authorization") == "Bearer inv_123"
                    bc_state["logged_in"] = True
                    _reply({"error_code": "OK", "device_token": "dev_tok_999"})
                    return

                assert self.headers.get("Authorization") == "Bearer dev_tok_999"

                if path == "/api/config/about/get":
                    _reply({"error_code": "OK", "about_info": {"app_version": "2.23.1"}})
                elif path == "/api/config/directories/get":
                    _reply(
                        {
                            "error_code": "OK",
                            "directories_config": {
                                "default_dir": "/tmp",
                                "dir_list": [{"path": d} for d in bc_state.get("dirs", [])],
                            },
                        }
                    )
                elif path == "/api/config/directories/add":
                    bc_state.setdefault("dirs", []).append(body["dir_path"])
                    _reply({"error_code": "OK"})
                elif path == "/api/config/directories/remove":
                    bc_state.setdefault("removed_dirs", []).append(body["dir_path"])
                    _reply({"error_code": "OK"})
                elif path == "/api/config/bt_tracker/set":
                    bc_state["bt_tracker_cfg"] = body.get("bt_tracker_config")
                    _reply({"error_code": "ok"})
                elif path == "/api/config/bt_tracker/update":
                    _reply({"error_code": "ok"})
                elif path == "/api/task/bt/add":
                    assert body["save_folder"] in bc_state.get("dirs", []), "save_folder invalid"
                    bc_state["injected_url"] = body.get("torrent_url", "")
                    save_folder = body["save_folder"]
                    # Simulate BitComet finishing download into save_folder/MyRelease/
                    f1 = os.path.join(save_folder, "MyRelease", "clip1.bin")
                    f2 = os.path.join(save_folder, "MyRelease", "sub", "clip2.bin")
                    os.makedirs(os.path.dirname(f2), exist_ok=True)
                    Path(f1).write_bytes(b"BITCOMET-DATA-1")
                    Path(f2).write_bytes(b"BITCOMET-DATA-22")
                    bc_state["tasks"]["42"] = {
                        "task_id": "42",
                        "task_name": "MyRelease",
                        "status": "seeding",
                        "permillage": 1000,
                        "download_rate": 102400,
                    }
                    _reply({"error_code": "OK", "task_id": "42"})
                elif path == "/api_v2/task_list/get":
                    _reply({"error_code": "OK", "tasks": list(bc_state["tasks"].values())})
                elif path == "/api/task/files/get":
                    _reply(
                        {
                            "error_code": "OK",
                            "files": [
                                {"path": "clip1.bin", "size": 15, "downloaded": 15, "permillage": 1000},
                                {"path": "sub/clip2.bin", "size": 16, "downloaded": 16, "permillage": 1000},
                            ],
                        }
                    )
                elif path == "/api_v2/tasks/action":
                    if body.get("action") == "stop":
                        bc_state["stopped"].extend(body.get("task_ids", []))
                    _reply({"error_code": "OK"})
                elif path == "/api_v2/tasks/delete":
                    bc_state["deleted"].append((body.get("task_ids"), body.get("action")))
                    for tid in body.get("task_ids", []):
                        bc_state["tasks"].pop(str(tid), None)
                    _reply({"error_code": "OK"})
                else:
                    _reply({"error_code": "NOT_FOUND"}, code=404)

        bc_srv = ThreadingHTTPServer(("127.0.0.1", 0), MockBCHandler)
        bc_port = bc_srv.server_address[1]
        bc_thread = threading.Thread(target=bc_srv.serve_forever, daemon=True)
        bc_thread.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                cfg = bt_transfer.BTTransferConfig(
                    source="magnet:?xt=urn:btih:abcdef1234567890",
                    bt_engine="bitcomet",
                    bitcomet_url=f"http://127.0.0.1:{bc_port}",
                    bitcomet_user="admin",
                    bitcomet_pass="secret123",
                    bitcomet_poll_interval=0.1,
                    webdav_targets=[
                        WebDAVTarget(name="dav1", url=f"{self.base_url}/dav1", remote_dir="bc/MyRelease"),
                        WebDAVTarget(name="dav2", url=f"{self.base_url}/dav2", remote_dir="bc/MyRelease"),
                    ],
                    temp_dir=td,
                    safety_margin_mb=0,
                    tracker_preset="none",
                    extra_trackers=["udp://tracker.opentrackr.org:1337/announce"],
                )
                stats = bt_transfer.BTSyncEngine(cfg).run()
                self.assertTrue(bc_state["logged_in"])
                self.assertIn("tracker.opentrackr.org", bc_state["injected_url"])
                self.assertTrue(bc_state["bt_tracker_cfg"]["enable_add_tracker_list"])
                self.assertIn("tracker.opentrackr.org", bc_state["bt_tracker_cfg"]["manual_list"])
                self.assertEqual(stats.transferred_files, 2)
                self.assertEqual(stats.failed_files, [])
                for dav in ("dav1", "dav2"):
                    self.assertEqual(self.state.dav_files[f"/{dav}/bc/MyRelease/clip1.bin"], b"BITCOMET-DATA-1")
                    self.assertEqual(self.state.dav_files[f"/{dav}/bc/MyRelease/sub/clip2.bin"], b"BITCOMET-DATA-22")
                self.assertIn("42", bc_state["stopped"])
                self.assertIn((["42"], "delete_all"), bc_state["deleted"])
                self.assertTrue(bc_state.get("removed_dirs"))
                # Verify downloads folder was deleted cleanly
                self.assertFalse(os.path.exists(os.path.join(td, "downloads")))
        finally:
            bc_srv.shutdown()
            bc_srv.server_close()

    def test_webui_auth_and_rest_api(self) -> None:
        import requests

        with tempfile.TemporaryDirectory() as td:
            old_dir, old_file, old_jobs = hfsync.CONFIG_DIR, hfsync.CONFIG_FILE, hfsync.JOBS_DIR
            try:
                hfsync.CONFIG_DIR = Path(td)
                hfsync.CONFIG_FILE = Path(td) / "config.json"
                hfsync.JOBS_DIR = Path(td) / "jobs"
                webui.ensure_web_auth(username="admin", password="TestPass!123")

                srv = ThreadingHTTPServer(("127.0.0.1", 0), webui.make_handler(auth_disabled=False))
                port = srv.server_address[1]
                th = threading.Thread(target=srv.serve_forever, daemon=True)
                th.start()
                try:
                    base = f"http://127.0.0.1:{port}"
                    s = requests.Session()

                    # HTML page & shared Liquid Glass assets render cleanly
                    r_html = s.get(f"{base}/")
                    self.assertEqual(r_html.status_code, 200)
                    self.assertIn("hfsync", r_html.text)
                    self.assertIn("/assets/liquid-glass.css", r_html.text)
                    self.assertEqual(s.get(f"{base}/assets/liquid-glass.css").status_code, 200)
                    self.assertEqual(s.get(f"{base}/assets/liquid-glass.js").status_code, 200)

                    # Unauthenticated API returns 401
                    self.assertEqual(s.get(f"{base}/api/overview").status_code, 401)

                    # Wrong password fails
                    self.assertEqual(
                        s.post(f"{base}/api/auth/login", json={"username": "admin", "password": "wrong"}).status_code,
                        401,
                    )

                    # Valid login sets HttpOnly cookie
                    r_login = s.post(
                        f"{base}/api/auth/login",
                        json={"username": "admin", "password": "TestPass!123"},
                    )
                    self.assertEqual(r_login.status_code, 200)
                    self.assertIn("hfsync_session", s.cookies)

                    # Overview works
                    r_ov = s.get(f"{base}/api/overview")
                    self.assertEqual(r_ov.status_code, 200)
                    self.assertIn("disk", r_ov.json())

                    # Add + test WebDAV via API
                    r_add = s.post(
                        f"{base}/api/davs",
                        json={
                            "name": "mockdav",
                            "url": f"{self.base_url}/dav1",
                            "remote_base": "/bucket",
                            "is_default": True,
                        },
                    )
                    self.assertEqual(r_add.status_code, 200)
                    r_test = s.post(f"{base}/api/davs/test", json={"names": ["mockdav"]})
                    self.assertEqual(r_test.status_code, 200)
                    self.assertTrue(r_test.json()["results"][0]["ok"])

                    # Update BT settings
                    r_cfg = s.post(
                        f"{base}/api/config",
                        json={"bt": {"engine": "bitcomet", "ip_mode": "ipv6", "strict_ip": True}},
                    )
                    self.assertEqual(r_cfg.status_code, 200)
                    cfg_after = s.get(f"{base}/api/config").json()
                    self.assertEqual(cfg_after["bt"]["ip_mode"], "ipv6")

                    # Temporary BitComet reverse proxy jump page & routing
                    r_jump = s.get(f"{base}/bitcomet")
                    self.assertEqual(r_jump.status_code, 200)
                    self.assertIn("BitComet", r_jump.text)

                    # Inactive /webui/ redirects to /bitcomet
                    r_redir = s.get(f"{base}/webui/", allow_redirects=False)
                    self.assertEqual(r_redir.status_code, 302)
                    self.assertEqual(r_redir.headers["Location"], "/bitcomet")

                    # Spin up a tiny mock BitComet upstream and test external temporary proxy
                    class TinyBC(BaseHTTPRequestHandler):
                        def log_message(self, format, *args):
                            return
                        def do_GET(self):
                            body = b"<html><title>BitComet WebUI</title></html>"
                            self.send_response(200)
                            self.send_header("Content-Type", "text/html")
                            self.send_header("Content-Length", str(len(body)))
                            self.end_headers()
                            self.wfile.write(body)
                        def do_POST(self):
                            p = urlparse(self.path).path
                            if p == "/api/webui/login":
                                out = {"error_code": "OK", "invite_token": "i1"}
                            elif p == "/api/device_token/get":
                                out = {"error_code": "OK", "device_token": "d1"}
                            elif p == "/api/config/about/get":
                                out = {"error_code": "OK", "about_info": {"app_version": "2.23.1"}}
                            else:
                                out = {"error_code": "OK", "tasks": []}
                            raw = json.dumps(out).encode()
                            self.send_response(200)
                            self.send_header("Content-Type", "application/json")
                            self.send_header("Content-Length", str(len(raw)))
                            self.end_headers()
                            self.wfile.write(raw)

                    bc_up = ThreadingHTTPServer(("127.0.0.1", 0), TinyBC)
                    bc_p = bc_up.server_address[1]
                    threading.Thread(target=bc_up.serve_forever, daemon=True).start()
                    try:
                        s.post(
                            f"{base}/api/config",
                            json={"bt": {"bitcomet_url": f"http://127.0.0.1:{bc_p}", "bitcomet_user": "admin", "bitcomet_pass": "pw"}},
                        )
                        r_start = s.post(f"{base}/api/bc-proxy/start", json={"ttl_minutes": 15, "mode": "external"})
                        self.assertEqual(r_start.status_code, 200)
                        self.assertTrue(r_start.json()["active"])

                        # Now /webui/ proxies BitComet HTML and /api_v2/task_list/get proxies JSON
                        r_ui = s.get(f"{base}/webui/")
                        self.assertEqual(r_ui.status_code, 200)
                        self.assertIn("BitComet WebUI", r_ui.text)

                        r_api = s.post(f"{base}/api_v2/task_list/get", json={})
                        self.assertEqual(r_api.status_code, 200)
                        self.assertEqual(r_api.json()["error_code"], "OK")

                        # Stop proxy -> /webui/ redirects back to /bitcomet
                        self.assertEqual(s.post(f"{base}/api/bc-proxy/stop").status_code, 200)
                        self.assertEqual(s.get(f"{base}/webui/", allow_redirects=False).status_code, 302)
                    finally:
                        webui._BC_PROXY.stop()
                        bc_up.shutdown()
                        bc_up.server_close()
                finally:
                    srv.shutdown()
                    srv.server_close()
            finally:
                hfsync.CONFIG_DIR = old_dir
                hfsync.CONFIG_FILE = old_file
                hfsync.JOBS_DIR = old_jobs


if __name__ == "__main__":
    unittest.main()
