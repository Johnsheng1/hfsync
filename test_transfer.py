"""End-to-end tests using local mock Hugging Face and WebDAV HTTP servers."""

from __future__ import annotations

import base64
import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict
from urllib.parse import quote, unquote, urlparse

from config import TransferConfig
from transfer import SyncEngine


class _MockServerState:
    def __init__(self) -> None:
        self.hf_files: Dict[str, bytes] = {
            "README.md": b"# Demo Model\nHello Hugging Face!\n",
            "config.json": b'{"hidden_size": 128}\n',
            "nested/dir/model weights.bin": os.urandom(256 * 1024),
        }
        self.webdav_user = "davuser"
        self.webdav_pass = "davpass"
        self.webdav_dirs: set[str] = {"/dav"}
        self.webdav_files: Dict[str, bytes] = {}
        self.lock = threading.Lock()


def _make_handler(state: _MockServerState):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return  # silence test logs

        def _check_dav_auth(self) -> bool:
            auth = self.headers.get("Authorization", "")
            expected = "Basic " + base64.b64encode(
                f"{state.webdav_user}:{state.webdav_pass}".encode()
            ).decode()
            if auth != expected:
                self.send_response(401)
                self.end_headers()
                return False
            return True

        def do_OPTIONS(self):
            if self.path.startswith("/dav"):
                if not self._check_dav_auth():
                    return
                self.send_response(200)
                self.send_header("DAV", "1, 2")
                self.end_headers()
                return
            self.send_response(404)
            self.end_headers()

        def do_MKCOL(self):
            if not self.path.startswith("/dav"):
                self.send_response(404)
                self.end_headers()
                return
            if not self._check_dav_auth():
                return
            clean = unquote(urlparse(self.path).path).rstrip("/")
            with state.lock:
                if clean in state.webdav_dirs:
                    self.send_response(405)
                else:
                    state.webdav_dirs.add(clean)
                    self.send_response(201)
            self.end_headers()

        def do_HEAD(self):
            parsed = urlparse(self.path)
            path = unquote(parsed.path)
            if path.startswith("/dav"):
                if not self._check_dav_auth():
                    return
                with state.lock:
                    data = state.webdav_files.get(path)
                if data is None:
                    self.send_response(404)
                    self.end_headers()
                else:
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                return

            if path.startswith("/org/demo/resolve/main/"):
                rel = path[len("/org/demo/resolve/main/") :]
                # Simulate 302 redirect to CDN path
                self.send_response(302)
                self.send_header("Location", f"/cdn/{quote(rel, safe='/')}")
                self.end_headers()
                return

            if path.startswith("/cdn/"):
                rel = path[len("/cdn/") :]
                data = state.hf_files.get(rel)
                if data is None:
                    self.send_response(404)
                    self.end_headers()
                else:
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                return

            self.send_response(404)
            self.end_headers()

        def do_GET(self):
            parsed = urlparse(self.path)
            path = unquote(parsed.path)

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

            if path.startswith("/cdn/"):
                rel = path[len("/cdn/") :]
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
            if not self.path.startswith("/dav"):
                self.send_response(404)
                self.end_headers()
                return
            if not self._check_dav_auth():
                return
            cl = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(cl)
            clean = unquote(urlparse(self.path).path)
            with state.lock:
                state.webdav_files[clean] = body
            self.send_response(201)
            self.end_headers()

    return Handler


class TestSyncEngine(unittest.TestCase):
    def setUp(self) -> None:
        self.state = _MockServerState()
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(self.state))
        self.port = self.server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def test_stream_sync_and_resume_skip(self) -> None:
        cfg = TransferConfig(
            repo_id="org/demo",
            hf_endpoint=self.base_url,
            webdav_url=f"{self.base_url}/dav",
            webdav_user="davuser",
            webdav_pass="davpass",
            remote_dir="models/demo",
            mode="stream",
            pipeline=True,
            chunk_size=16 * 1024,
        )
        stats = SyncEngine(cfg).run()
        self.assertEqual(stats.total_files, 3)
        self.assertEqual(stats.transferred_files, 3)
        self.assertEqual(stats.skipped_files, 0)
        self.assertEqual(stats.failed_files, [])

        for rel, content in self.state.hf_files.items():
            dav_key = f"/dav/models/demo/{rel}"
            self.assertIn(dav_key, self.state.webdav_files)
            self.assertEqual(self.state.webdav_files[dav_key], content)

        # Second run should skip all already-transferred files
        stats2 = SyncEngine(cfg).run()
        self.assertEqual(stats2.total_files, 3)
        self.assertEqual(stats2.transferred_files, 0)
        self.assertEqual(stats2.skipped_files, 3)
        self.assertEqual(stats2.failed_files, [])

    def test_aria2_mode_downloads_uploads_and_cleans_temp(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # Create a tiny cross-platform mock aria2c shim
            if os.name == "nt":
                shim_py = os.path.join(td, "mock_aria2.py")
                shim_bin = os.path.join(td, "mock_aria2.bat")
                with open(shim_py, "w", encoding="utf-8") as f:
                    f.write(
                        "import os, sys, urllib.request\n"
                        "args = sys.argv[1:]\n"
                        "out_dir = args[args.index('--dir') + 1]\n"
                        "out_name = args[args.index('--out') + 1]\n"
                        "url = args[-1]\n"
                        "urllib.request.urlretrieve(url, os.path.join(out_dir, out_name))\n"
                    )
                with open(shim_bin, "w", encoding="utf-8") as f:
                    f.write(f'@echo off\r\n"{sys.executable}" "{shim_py}" %*\r\n')
            else:
                shim_bin = os.path.join(td, "mock_aria2")
                with open(shim_bin, "w", encoding="utf-8") as f:
                    f.write(
                        f"#!{sys.executable}\n"
                        "import os, sys, urllib.request\n"
                        "args = sys.argv[1:]\n"
                        "out_dir = args[args.index('--dir') + 1]\n"
                        "out_name = args[args.index('--out') + 1]\n"
                        "url = args[-1]\n"
                        "urllib.request.urlretrieve(url, os.path.join(out_dir, out_name))\n"
                    )
                os.chmod(shim_bin, 0o755)

            work_temp = os.path.join(td, "work_tmp")
            os.makedirs(work_temp, exist_ok=True)

            cfg = TransferConfig(
                repo_id="org/demo",
                hf_endpoint=self.base_url,
                webdav_url=f"{self.base_url}/dav",
                webdav_user="davuser",
                webdav_pass="davpass",
                remote_dir="aria2_test",
                mode="aria2",
                aria2_bin=shim_bin,
                temp_dir=work_temp,
                pipeline=True,
            )
            stats = SyncEngine(cfg).run()
            self.assertEqual(stats.transferred_files, 3)
            self.assertEqual(stats.failed_files, [])

            for rel, content in self.state.hf_files.items():
                dav_key = f"/dav/aria2_test/{rel}"
                self.assertEqual(self.state.webdav_files[dav_key], content)

            # Verify zero leftover temporary files on disk!
            self.assertEqual(os.listdir(work_temp), [])

    def test_include_filter_and_dry_run(self) -> None:
        cfg = TransferConfig(
            repo_id="org/demo",
            hf_endpoint=self.base_url,
            webdav_url=f"{self.base_url}/dav",
            webdav_user="davuser",
            webdav_pass="davpass",
            include_patterns=["*.json"],
            dry_run=True,
        )
        stats = SyncEngine(cfg).run()
        self.assertEqual(stats.total_files, 1)
        self.assertEqual(stats.transferred_files, 0)
        self.assertEqual(self.state.webdav_files, {})


if __name__ == "__main__":
    unittest.main()
