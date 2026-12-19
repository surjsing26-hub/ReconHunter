import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from reconhunter.config import ReconConfig
from reconhunter.runner import CommandResult
from reconhunter.scope import ScopeGuard
from reconhunter.stages.js_recon import run_js_recon_stage
from reconhunter.stages.live_hosts import run_live_hosts_stage
from reconhunter.stages.nuclei import run_nuclei_stage
from reconhunter.stages.report import run_report_stage
from reconhunter.stages.subdomains import run_subdomain_stage
from reconhunter.stages.urls_params import run_urls_params_stage
from reconhunter.workspace import TargetWorkspace, read_jsonl, read_lines


class FakeRunner:
    def __init__(self) -> None:
        self.nuclei_command: list[str] = []
        self.nuclei_stdin = ""

    def which(self, binary: str) -> str | None:
        return f"/usr/bin/{binary}"

    def run(
        self,
        command: list[str],
        *,
        stdin_text: str | None = None,
        timeout: int = 900,
    ) -> CommandResult:
        tool = command[0]
        if tool == "subfinder":
            stdout = "\n".join(
                [
                    "api.example.com",
                    "app.example.com",
                    "outofscope.example.com",
                    "dead.example.com",
                ]
            )
            return CommandResult(command, 0, stdout, "")

        if tool == "dnsx":
            # dead.example.com does not resolve
            stdout = "\n".join(["api.example.com", "app.example.com", "example.com"])
            return CommandResult(command, 0, stdout, "")

        if tool == "httpx-toolkit":
            if "-mc" in command:
                # Stage 4 JS probing
                lines = [
                    json.dumps({"url": "https://app.example.com/static/app.js", "status_code": 200}),
                    json.dumps({"url": "https://api.example.com/static/app.js", "status_code": 200}),
                ]
                return CommandResult(command, 0, "\n".join(lines), "")
            # Stage 2 live host probing (includes one out-of-scope redirect that must be dropped)
            lines = [
                json.dumps(
                    {
                        "url": "https://app.example.com",
                        "input": "app.example.com",
                        "status_code": 200,
                        "content_length": 1200,
                        "title": "App Portal",
                        "tech": ["React"],
                    }
                ),
                json.dumps(
                    {
                        "url": "https://api.example.com",
                        "input": "api.example.com",
                        "status_code": 200,
                        "content_length": 420,
                        "title": "API Gateway",
                    }
                ),
                json.dumps(
                    {
                        "url": "https://thirdparty.example.org/login",
                        "input": "example.com",
                        "status_code": 200,
                        "content_length": 500,
                        "title": "External",
                    }
                ),
            ]
            return CommandResult(command, 0, "\n".join(lines), "")

        if tool == "gau":
            stdout = "\n".join(
                [
                    "https://app.example.com/users/10?next=/home",
                    "https://app.example.com/users/22?next=/dash",
                    "https://app.example.com/logo.png",
                ]
            )
            return CommandResult(command, 0, stdout, "")

        if tool == "katana":
            stdout = "\n".join(
                [
                    "https://app.example.com/static/app.js",
                    "https://api.example.com/static/app.js",
                    "https://api.example.com/api/v1/admin/users?token=abc",
                ]
            )
            return CommandResult(command, 0, stdout, "")

        if tool == "nuclei":
            self.nuclei_command = command
            self.nuclei_stdin = stdin_text
            stdout = "\n".join(
                [
                    json.dumps(
                        {
                            "template-id": "test-exposure",
                            "info": {"name": "Test Exposure", "severity": "medium"},
                            "matched-at": "https://app.example.com/admin",
                        }
                    ),
                    json.dumps(
                        {
                            "template-id": "outside-scope",
                            "info": {"name": "Outside Scope", "severity": "high"},
                            "matched-at": "https://thirdparty.example.org/admin",
                        }
                    ),
                ]
            )
            return CommandResult(command, 0, stdout, "")

        return CommandResult(command, 1, "", f"unexpected tool {tool}")


class FakeFetcher:
    def fetch(self, url: str, headers: dict[str, str], timeout: int, max_bytes: int) -> bytes | None:
        if url.endswith(".map"):
            return json.dumps({"version": 3, "sources": ["src/index.ts", "src/api.ts"], "mappings": "AAAA"}).encode(
                "utf-8"
            )
        # Both subdomains serve the exact same bundle content -> should deduplicate by SHA-256
        return b'fetch("/api/v2/internal/debug?dry=1"); //# sourceMappingURL=app.js.map'


class TestMockedPipeline(unittest.TestCase):
    def test_nuclei_timeout_saves_partial_findings_and_report_continues(self) -> None:
        class TimedOutRunner(FakeRunner):
            def run(
                self,
                command: list[str],
                *,
                stdin_text: str | None = None,
                timeout: int = 900,
            ) -> CommandResult:
                output = json.dumps(
                    {
                        "template-id": "partial-finding",
                        "info": {"name": "Partial Finding", "severity": "medium"},
                        "matched-at": "https://app.example.com/admin",
                    }
                ).encode("utf-8")
                raise subprocess.TimeoutExpired(command, timeout, output=output)

        with tempfile.TemporaryDirectory() as tmp:
            config = ReconConfig(target="example.com", output_root=Path(tmp), in_scope=["*.example.com"])
            scope = ScopeGuard(in_scope=config.resolved_in_scope())
            ws = TargetWorkspace.create(config)
            (ws.subdomains_dir / "live_urls.txt").write_text("https://app.example.com\n", encoding="utf-8")

            metrics = run_nuclei_stage(config, scope, ws, TimedOutRunner())
            self.assertEqual(metrics, {"finding_count": 1, "timed_out": 1})
            self.assertEqual(read_jsonl(ws.nuclei_dir / "nuclei_findings.jsonl")[0]["template_id"], "partial-finding")
            self.assertFalse(ws.is_stage_done("nuclei"))

            report_metrics = run_report_stage(ws)
            self.assertEqual(report_metrics["nuclei_findings"], 1)
            self.assertTrue(ws.summary_file.exists())

    def test_nuclei_failure_does_not_prevent_report(self) -> None:
        class FailedRunner(FakeRunner):
            def run(
                self,
                command: list[str],
                *,
                stdin_text: str | None = None,
                timeout: int = 900,
            ) -> CommandResult:
                return CommandResult(command, 1, "", "scan failed")

        with tempfile.TemporaryDirectory() as tmp:
            config = ReconConfig(target="example.com", output_root=Path(tmp), in_scope=["*.example.com"])
            scope = ScopeGuard(in_scope=config.resolved_in_scope())
            ws = TargetWorkspace.create(config)
            (ws.subdomains_dir / "live_urls.txt").write_text("https://app.example.com\n", encoding="utf-8")

            metrics = run_nuclei_stage(config, scope, ws, FailedRunner())
            self.assertEqual(metrics, {"finding_count": 0, "failed": 1})
            self.assertEqual(run_report_stage(ws)["nuclei_findings"], 0)
            self.assertTrue(ws.summary_file.exists())

    def test_end_to_end_pipeline_and_diffing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config = ReconConfig(
                target="example.com",
                output_root=Path(tmp),
                in_scope=["*.example.com"],
                out_of_scope=["outofscope.example.com"],
            )
            scope = ScopeGuard(in_scope=config.resolved_in_scope(), out_of_scope=config.out_of_scope)
            ws = TargetWorkspace.create(config)
            ws.save_scope(scope, config)
            runner = FakeRunner()
            fetcher = FakeFetcher()

            s1 = run_subdomain_stage(config, scope, ws, runner)
            self.assertEqual(s1["resolved_count"], 3)
            self.assertNotIn("outofscope.example.com", read_lines(ws.subdomains_dir / "resolved.txt"))

            s2 = run_live_hosts_stage(config, scope, ws, runner)
            self.assertEqual(s2["live_count"], 2)  # External redirect dropped by scope guard

            s3 = run_urls_params_stage(config, scope, ws, runner)
            self.assertEqual(s3["canonical_urls"], 4)  # users/10 & users/22 collapsed + 2 app.js hosts + admin
            self.assertTrue((ws.urls_dir / "parameters.txt").exists())

            s4 = run_js_recon_stage(config, scope, ws, runner, fetcher=fetcher)
            self.assertEqual(s4["live_js_urls"], 2)
            self.assertEqual(s4["unique_bundles"], 1)  # SHA-256 deduplicated
            js_eps = read_jsonl(ws.js_dir / "js_endpoints.jsonl")
            self.assertTrue(any(r["endpoint"] == "/api/v2/internal/debug?dry=1" for r in js_eps))
            js_findings = read_jsonl(ws.js_dir / "js_findings.jsonl")
            self.assertTrue(
                any(
                    r["kind"] == "source_map_exposed" and r["validation"] == "live_verified"
                    for r in js_findings
                )
            )

            s5 = run_nuclei_stage(config, scope, ws, runner)
            self.assertEqual(s5["finding_count"], 1)
            self.assertNotIn("-l", runner.nuclei_command)
            self.assertEqual(
                runner.nuclei_stdin,
                "https://api.example.com\nhttps://app.example.com\n",
            )
            nuclei_findings = read_jsonl(ws.nuclei_dir / "nuclei_findings.jsonl")
            self.assertEqual(nuclei_findings[0]["template_id"], "test-exposure")

            # Archive snapshot, add a new subdomain, and verify diff in summary.md
            snap = ws.archive_previous_snapshot()
            self.assertIsNotNone(snap)
            (ws.subdomains_dir / "resolved.txt").write_text(
                "api.example.com\napp.example.com\nexample.com\nnew.example.com\n",
                encoding="utf-8",
            )
            run_report_stage(ws, snapshot_dir=snap)
            summary = ws.summary_file.read_text(encoding="utf-8")
            self.assertIn("New subdomains: 1", summary)
            self.assertIn("/api/v1/admin/users", summary)

            # Verify --resume skips completed stage
            config.resume = True
            resumed = run_subdomain_stage(config, scope, ws, runner)
            self.assertEqual(resumed.get("skipped"), 1)

    def test_soft_404_js_rejected_and_url_findings_detected(self) -> None:
        class Soft404Fetcher:
            def fetch(self, url: str, headers: dict[str, str], timeout: int, max_bytes: int) -> bytes | None:
                if url.startswith("https://app.example.com/"):
                    return b"<!DOCTYPE html><html><body>Not Found</body></html>"
                if url.endswith(".map"):
                    return b"<!DOCTYPE html><html><body>404</body></html>"
                return b'fetch("/api/v1/profile"); //# sourceMappingURL=bad.js.map'

        with tempfile.TemporaryDirectory() as tmp:
            config = ReconConfig(target="example.com", output_root=Path(tmp), in_scope=["*.example.com"])
            scope = ScopeGuard(in_scope=config.resolved_in_scope())
            ws = TargetWorkspace.create(config)
            runner = FakeRunner()

            run_subdomain_stage(config, scope, ws, runner)
            run_live_hosts_stage(config, scope, ws, runner)

            # Seed an archive-style sensitive URL and verify Stage 3 + Stage 4 validation
            s3 = run_urls_params_stage(config, scope, ws, runner)
            self.assertIn("url_findings", s3)

            s4 = run_js_recon_stage(config, scope, ws, runner, fetcher=Soft404Fetcher())
            # app.example.com returned HTML soft-404 -> only api.example.com counted as valid JS bundle
            self.assertEqual(s4["unique_bundles"], 1)
            js_findings = read_jsonl(ws.js_dir / "js_findings.jsonl")
            self.assertFalse(any(f["kind"] == "source_map_exposed" for f in js_findings))


if __name__ == "__main__":
    unittest.main()
