import json
import os
import subprocess
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

import requests

from analyzer import analyze_repository
from code_scanner import locate_error_context, resolve_safe_path, scan_codebase, search_codebase
from github_oauth import (
    cloned_github_repo,
    decode_session_cookie,
    encode_session_cookie,
    list_user_repos,
    poll_device_token,
    request_device_code,
    resolve_github_token,
    validate_repo_parts,
)
from llm import generate_insight, suggest_error_checks, summarize_audit_checks
from server import get_repository
from web_ui import RepoLensHandler


class TestCodeScanner(unittest.TestCase):
    def test_scan_detects_all_four_categories_and_is_read_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env.example").write_text("KNOWN_VAR=1\n", encoding="utf-8")
            (root / ".env").write_text("SECRET=123\n", encoding="utf-8")

            sample = (
                "import os, requests, subprocess\n"
                "API_KEY = 'ghp_12345678901234567890123456'\n"
                "def bad(items=[]):\n"
                "    val = os.environ['MISSING_ENV']\n"
                "    other = os.getenv('UNDOCUMENTED_VAR')\n"
                "    requests.get('https://example.com')\n"
                "    try:\n"
                "        subprocess.run('echo hi', shell=True)\n"
                "    except:\n"
                "        pass\n"
                "    if val == None:\n"
                "        return val\n"
                "    return\n"
                "    x = 1\n"
            )
            sample_path = root / "app_sample.py"
            sample_path.write_text(sample, encoding="utf-8")

            result = scan_codebase(str(root))
            self.assertEqual(result["files_scanned"], 3)
            by_cat = result["summary"]["by_category"]
            self.assertGreater(by_cat["Error"], 0)
            self.assertGreater(by_cat["Missing Value"], 0)
            self.assertGreater(by_cat["Ambiguity"], 0)
            self.assertGreater(by_cat["Security"], 0)
            # Read-only guarantee: file content unchanged
            self.assertEqual(sample_path.read_text(encoding="utf-8"), sample)

    def test_scan_reports_syntax_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "broken.py").write_text("def broken(:\n    pass\n", encoding="utf-8")
            result = scan_codebase(tmp)
            titles = [f["title"] for f in result["findings"]]
            self.assertIn("Python SyntaxError", titles)

    def test_path_traversal_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                resolve_safe_path(tmp, "../../etc/passwd")

    def test_locate_error_context_parses_traceback(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "worker.py").write_text(
                "def run(data):\n    return data['missing']\n",
                encoding="utf-8",
            )
            traceback_text = 'Traceback (most recent call last):\n  File "worker.py", line 2, in run\nKeyError: \'missing\'\n'
            ctx = locate_error_context(tmp, traceback_text, "How do I avoid KeyError?")
            self.assertEqual(ctx["files_inspected"], ["worker.py"])
            self.assertEqual(ctx["snippets"][0]["line"], 2)
            self.assertIn("return data['missing']", ctx["snippets"][0]["code"])

    def test_search_codebase(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "mod.py").write_text("TOKEN_NAME = 'abc'\n", encoding="utf-8")
            matches = search_codebase(tmp, "token_name")
            self.assertEqual(len(matches), 1)
            self.assertEqual(matches[0]["file"], "mod.py")


class TestAnalyzerAndFallbacks(unittest.TestCase):
    def test_analyzer_unretrieved_tools_and_calibrated_thresholds(self):
        issues = [
            {
                "number": i,
                "title": f"Issue {i}",
                "state": "open",
                "created_at": "2026-01-01T00:00:00Z",
                "updated_at": "2026-01-01T00:00:00Z",
                "comments": 0,
            }
            for i in range(26)
        ]
        analysis = analyze_repository({}, issues, [], [], retrieved_tools=["issues"])
        self.assertEqual(analysis["repository"], "Not retrieved")
        self.assertEqual(analysis["signals"]["issue_backlog"], "High")
        self.assertEqual(analysis["signals"]["pull_request_activity"], "Not retrieved")
        self.assertEqual(analysis["signals"]["development_activity"], "Not retrieved")

    def test_llm_fallbacks_when_ollama_unreachable(self):
        with patch("llm.requests.post", side_effect=OSError("connection refused")):
            advice = suggest_error_checks(
                "demo",
                "KeyError: 'x'",
                "How to fix?",
                [{"file": "a.py", "line": 4, "code": "4: x = d['x']"}],
                [],
            )
            self.assertIn("CHECKS TO PERFORM", advice)

            summary = summarize_audit_checks(
                {
                    "files_scanned": 2,
                    "summary": {
                        "total_findings": 1,
                        "by_category": {"Error": 1, "Missing Value": 0, "Ambiguity": 0, "Security": 0},
                    },
                    "findings": [
                        {
                            "category": "Error",
                            "severity": "High",
                            "file": "a.py",
                            "line": 1,
                            "title": "SyntaxError",
                            "suggested_check": "Check syntax",
                        }
                    ],
                }
            )
            self.assertIn("Top Priority Checks", summary)

            insight = generate_insight({"repository": "org/repo", "metrics": {}, "signals": {}}, "Status?")
            self.assertIn("LLM error", insight)


class TestGitHubOAuth(unittest.TestCase):
    def test_validate_repo_parts(self):
        self.assertEqual(validate_repo_parts("octocat ", " hello-world"), ("octocat", "hello-world"))
        with self.assertRaises(ValueError):
            validate_repo_parts("octocat", "../bad")

    def test_device_flow_request_and_poll(self):
        class FakeResp:
            def __init__(self, payload):
                self.status_code = 200
                self._payload = payload

            def json(self):
                return self._payload

        with patch(
            "github_oauth.requests.post",
            return_value=FakeResp({"device_code": "dc123", "user_code": "ABCD-1234", "verification_uri": "https://github.com/login/device"}),
        ):
            flow = request_device_code("client_123")
            self.assertEqual(flow["user_code"], "ABCD-1234")

        with patch(
            "github_oauth.requests.post",
            return_value=FakeResp({"access_token": "gho_token_abc", "token_type": "bearer", "scope": "repo"}),
        ):
            tok = poll_device_token("client_123", "dc123")
            self.assertEqual(tok["status"], "authorized")
            self.assertEqual(tok["access_token"], "gho_token_abc")

    def test_session_cookie_and_internal_repos(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.dict(os.environ, {"REPOLENS_HOME": tmp, "SESSION_SECRET": "test-secret", "GITHUB_TOKEN": ""}, clear=False):
                cookie_val = encode_session_cookie({"access_token": "gho_saved_123", "user": {"login": "octocat"}})
                decoded = decode_session_cookie(cookie_val)
                self.assertIsNotNone(decoded)
                self.assertEqual(decoded["user"]["login"], "octocat")
                self.assertEqual(resolve_github_token("", session_data=decoded), "gho_saved_123")
                self.assertIsNone(decode_session_cookie(cookie_val + "tampered"))

        captured_params = []

        class FakeRepoResp:
            status_code = 200

            def json(self):
                return [
                    {"full_name": "org/internal-api", "private": True, "visibility": "internal", "language": "Python"},
                    {"full_name": "octocat/private-app", "private": True, "language": "TypeScript"},
                ]

        def fake_get(url, headers=None, params=None, timeout=15):
            captured_params.append(params)
            return FakeRepoResp()

        with patch("github_oauth.requests.get", side_effect=fake_get):
            repos = list_user_repos("gho_saved_123")
            self.assertEqual(len(repos), 2)
            self.assertEqual(repos[0]["visibility"], "internal")
            self.assertEqual(repos[1]["visibility"], "private")
            self.assertEqual(captured_params[0]["visibility"], "all")
            self.assertIn("organization_member", captured_params[0]["affiliation"])


class TestWebUI(unittest.TestCase):
    def _start_server(self) -> int:
        server = ThreadingHTTPServer(("127.0.0.1", 0), RepoLensHandler)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        return server.server_address[1]

    def _post_json(self, port: int, path: str, payload: dict) -> tuple[dict, str]:
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}{path}",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            return json.loads(resp.read().decode("utf-8")), resp.headers.get("Set-Cookie", "")

    def test_web_ui_routes(self):
        port = self._start_server()
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as resp:
            self.assertEqual(resp.status, 200)
            self.assertIn("RepoLens", resp.read().decode("utf-8"))

        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/status", timeout=5) as resp:
            status_data = json.loads(resp.read().decode("utf-8"))
            self.assertIn("default_model", status_data)

        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "demo.py").write_text("def f(x=[]):\n    return x\n", encoding="utf-8")
            with patch("llm.requests.post", side_effect=OSError("offline")):
                audit_data, _ = self._post_json(port, "/api/audit", {"source": "local", "folder_path": tmp})
                self.assertEqual(audit_data["audit"]["scan"]["files_scanned"], 1)
                self.assertIn("RepoLens Read-Only Audit", audit_data["markdown"])

    def test_account_and_folder_picker_routes(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        env_patch = patch.dict(os.environ, {"REPOLENS_HOME": tmp.name, "SESSION_SECRET": "test-secret"}, clear=False)
        env_patch.start()
        self.addCleanup(env_patch.stop)

        port = self._start_server()
        with patch("web_ui.pick_local_folder", return_value=tmp.name):
            picked, _ = self._post_json(port, "/api/pick-folder", {"initial_dir": tmp.name})
            self.assertFalse(picked["cancelled"])
            self.assertEqual(picked["folder_path"], tmp.name)

        mock_account = {
            "signed_in": True,
            "user": {"login": "octocat", "name": "Octo"},
            "repos": [{"full_name": "org/internal-app", "private": True, "visibility": "internal"}],
            "session_payload": {
                "access_token": "gho_tok",
                "user": {"login": "octocat", "name": "Octo"},
                "auth_method": "github_oauth",
            },
        }
        with (
            patch("web_ui.poll_device_token", return_value={"status": "authorized", "access_token": "gho_tok"}),
            patch("web_ui.authenticate_and_sync_account", return_value=mock_account),
        ):
            polled, set_cookie = self._post_json(port, "/api/oauth/poll", {"device_code": "dc123"})
            self.assertIn("repolens_session=", set_cookie)
            self.assertEqual(polled["status"], "authorized")
            self.assertTrue(polled["signed_in"])
            self.assertEqual(polled["repos"][0]["full_name"], "org/internal-app")

        cookie_pair = set_cookie.split(";", 1)[0]
        req_status = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/status",
            headers={"Cookie": cookie_pair},
        )
        with (
            patch("web_ui.list_user_repos", return_value=mock_account["repos"]),
            urllib.request.urlopen(req_status, timeout=5) as resp,
        ):
            st = json.loads(resp.read().decode("utf-8"))
            self.assertTrue(st["account"]["signed_in"])
            self.assertEqual(st["account"]["user"]["login"], "octocat")

    def test_error_handling_across_modules(self):
        with patch("github_oauth.requests.post", side_effect=requests.exceptions.Timeout("timed out")):
            with self.assertRaises(RuntimeError):
                request_device_code("client_123")
            tok = poll_device_token("client_123", "dc123")
            self.assertEqual(tok["status"], "error")

        with patch("github_oauth.subprocess.run", side_effect=subprocess.TimeoutExpired("git", 90)):
            with self.assertRaises(RuntimeError):
                with cloned_github_repo("octocat", "repo"):
                    pass

        with patch("server.requests.get", side_effect=requests.exceptions.ConnectionError("offline")):
            err = get_repository("octocat", "repo")
            self.assertIn("error", err)

        port = self._start_server()
        bad_req = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/audit",
            data=b"{not-json",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(bad_req, timeout=5)
        self.assertEqual(ctx.exception.code, 400)
        body = json.loads(ctx.exception.read().decode("utf-8"))
        self.assertIn("Malformed JSON", body["error"])


if __name__ == "__main__":
    unittest.main()
