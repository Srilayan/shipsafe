"""Automated unit and integration tests for SecureShip backend and HTTP API."""

from __future__ import annotations

import io
import json
import unittest

from backend.engine import apply_auto_fixes, build_zip_bytes, load_files_from_zip, run_parallel_scan
from backend.models import findings_to_sarif
from backend.samples import SAMPLE_PROJECTS
from backend.scanners import scan_containers, scan_dependencies, scan_iac, scan_secrets
from backend.server import SecureShipHandler
from backend.storage import init_db


class ScannerUnitTests(unittest.TestCase):
    def setUp(self) -> None:
        init_db()

    def test_secret_scanner_catches_keys_and_ignores_placeholders(self) -> None:
        files = {
            "app.js": (
                "const AWS = 'AKIA9XDEMOKEY7654321';\n"
                "const SAFE = process.env.AWS_KEY;\n"
                "const DUMMY = 'your_example_key_placeholder';\n"
            ),
            ".env": "GITHUB_TOKEN=ghp_DemoFixtureToken1234567890abcdefghijKL\n",
        }
        findings = scan_secrets(files)
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("SEC-AWS-001", rule_ids)
        self.assertIn("SEC-ENV-001", rule_ids)
        self.assertIn("SEC-GH-001", rule_ids)
        # Ensure placeholder was not flagged
        self.assertFalse(any("your_example" in f.snippet for f in findings))

    def test_iac_scanner_detects_s3_sg_iam_debug(self) -> None:
        files = {
            "main.tf": (
                'resource "aws_s3_bucket" "b" {\n  acl = "public-read"\n}\n'
                'resource "aws_security_group" "sg" {\n'
                '  ingress { from_port = 22 to_port = 22 cidr_blocks = ["0.0.0.0/0"] }\n'
                "}\n"
                'resource "aws_iam_policy" "p" { Action = "*" }\n'
            ),
            "app.py": "app.run(debug=True)\n",
        }
        findings = scan_iac(files)
        rules = {f.rule_id for f in findings}
        self.assertTrue({"IAC-S3-001", "IAC-NET-001", "IAC-IAM-001", "IAC-APP-001"}.issubset(rules))

    def test_container_scanner_dockerfile_and_k8s(self) -> None:
        files = {
            "Dockerfile": "FROM node:latest\nUSER root\nCMD [\"node\", \"index.js\"]\n",
            "k8s.yaml": (
                "apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n"
                "      containers:\n        - name: c\n          securityContext:\n"
                "            privileged: true\n            runAsUser: 0\n"
            ),
        }
        findings = scan_containers(files)
        rules = {f.rule_id for f in findings}
        self.assertIn("CNT-DKR-001", rules)
        self.assertIn("CNT-DKR-002", rules)
        self.assertIn("CNT-K8S-001", rules)
        self.assertIn("CNT-K8S-005", rules)
        self.assertIn("CNT-K8S-007", rules)

    def test_dependency_scanner_offline_cves(self) -> None:
        files = {
            "package.json": '{"dependencies": {"lodash": "4.17.15", "jsonwebtoken": "8.5.1"}}',
            "requirements.txt": "PyYAML==5.3.1\nrequests==2.28.1\n",
        }
        findings = scan_dependencies(files, use_live_osv=False)
        cves = {f.cve_id for f in findings}
        self.assertIn("CVE-2021-23337", cves)
        self.assertIn("CVE-2022-23529", cves)
        self.assertIn("CVE-2020-14343", cves)
        self.assertIn("CVE-2023-32681", cves)

    def test_parallel_scan_autofix_and_sarif(self) -> None:
        vuln = SAMPLE_PROJECTS["vulnerable-fintech"]["files"]
        scan = run_parallel_scan(
            files=dict(vuln),
            project_name="FinPay Test",
            source_type="sample",
            source_ref="vulnerable-fintech",
            use_live_osv=False,
        )
        self.assertEqual(scan["summary"]["gate_status"], "BLOCKED")
        self.assertLess(scan["summary"]["score"], 50)
        self.assertGreater(scan["summary"]["auto_fixable_count"], 5)

        sarif = findings_to_sarif(scan)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertGreater(len(sarif["runs"][0]["results"]), 5)

        patched = apply_auto_fixes(scan["scan_id"], rescan=True)
        self.assertGreater(patched["applied_count"], 5)
        new_score = patched["new_scan"]["summary"]["score"]
        self.assertGreater(new_score, scan["summary"]["score"] + 25)

    def test_hardened_baseline_passes_gate(self) -> None:
        safe = SAMPLE_PROJECTS["hardened-production"]["files"]
        scan = run_parallel_scan(
            files=dict(safe),
            project_name="Hardened Test",
            source_type="sample",
            source_ref="hardened-production",
            use_live_osv=False,
        )
        self.assertEqual(scan["summary"]["gate_status"], "READY_TO_SHIP")
        self.assertGreaterEqual(scan["summary"]["score"], 90)

    def test_zip_slip_protection(self) -> None:
        raw = build_zip_bytes({"../../evil.txt": "bad", "src/ok.py": "print(1)"})
        extracted = load_files_from_zip(raw)
        self.assertNotIn("../../evil.txt", extracted)
        self.assertIn("src/ok.py", extracted)


class _FakeSocket:
    """In-memory socket shim for exercising SecureShipHandler without OS port binding."""

    def __init__(self, raw_request: bytes) -> None:
        self._in = io.BytesIO(raw_request)
        self._out = io.BytesIO()

    def makefile(self, mode: str, *_args: object, **_kwargs: object) -> io.BytesIO:
        return self._in if "r" in mode else self._out

    def sendall(self, data: bytes) -> None:
        self._out.write(data)

    def close(self) -> None:
        pass


def _dispatch_http(method: str, path: str, body: bytes = b"", headers: dict[str, str] | None = None) -> tuple[int, bytes]:
    hdrs = dict(headers or {})
    hdrs.setdefault("Host", "127.0.0.1:8000")
    if body and "Content-Length" not in hdrs:
        hdrs["Content-Length"] = str(len(body))
    head = f"{method} {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs.items()) + "\r\n"
    sock = _FakeSocket(head.encode("utf-8") + body)
    SecureShipHandler(sock, ("127.0.0.1", 50000), None)
    raw_resp = sock._out.getvalue()
    header_part, resp_body = raw_resp.split(b"\r\n\r\n", 1)
    status_code = int(header_part.split(b" ", 2)[1])
    return status_code, resp_body


class ServerIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        init_db()

    def test_health_and_sample_scan_and_zip_upload(self) -> None:
        status, body = _dispatch_http("GET", "/api/health")
        self.assertEqual(status, 200)
        health = json.loads(body.decode("utf-8"))
        self.assertEqual(health["status"], "ok")

        # Serve SPA index.html
        status_idx, html_body = _dispatch_http("GET", "/")
        self.assertEqual(status_idx, 200)
        self.assertIn(b"SecureShip", html_body)

        # Scan via raw ZIP upload
        zbytes = build_zip_bytes(SAMPLE_PROJECTS["student-hackathon-api"]["files"])
        status_zip, zip_resp = _dispatch_http(
            "POST",
            "/api/scan/zip",
            body=zbytes,
            headers={"Content-Type": "application/zip"},
        )
        self.assertEqual(status_zip, 200)
        res = json.loads(zip_resp.decode("utf-8"))
        self.assertEqual(res["summary"]["gate_status"], "BLOCKED")
        self.assertGreater(res["summary"]["total_findings"], 4)

        # Download hardened zip
        status_dl, patched_zip = _dispatch_http("GET", f"/api/scan/{res['scan_id']}/download-patched")
        self.assertEqual(status_dl, 200)
        patched_files = load_files_from_zip(patched_zip)
        self.assertIn("SECURESHIP_PATCHES.md", patched_files)

        # Multipart FormData upload (browser simulation)
        boundary = "----SecureShipTestBoundary7788"
        mp_body = (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="gate_threshold"\r\n\r\n80\r\n'
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="file"; filename="bundle.zip"\r\n'
            f"Content-Type: application/zip\r\n\r\n"
        ).encode("utf-8") + zbytes + f"\r\n--{boundary}--\r\n".encode("utf-8")
        status_mp, mp_resp = _dispatch_http(
            "POST",
            "/api/scan/zip",
            body=mp_body,
            headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
        )
        self.assertEqual(status_mp, 200)
        mp_data = json.loads(mp_resp.decode("utf-8"))
        self.assertEqual(mp_data["summary"]["gate_threshold"], 80)

        # SARIF & History endpoints
        status_sarif, sarif_raw = _dispatch_http("GET", f"/api/scan/{mp_data['scan_id']}/export?format=sarif")
        self.assertEqual(status_sarif, 200)
        self.assertEqual(json.loads(sarif_raw.decode("utf-8"))["version"], "2.1.0")

        status_hist, hist_raw = _dispatch_http("GET", "/api/history")
        self.assertEqual(status_hist, 200)
        self.assertGreaterEqual(len(json.loads(hist_raw.decode("utf-8"))["scans"]), 2)


if __name__ == "__main__":
    unittest.main()
