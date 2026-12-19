import io
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

from reconhunter.runner import resolve_binary
from reconhunter.ui import ReconUI


class TestRunnerAndUI(unittest.TestCase):
    def test_resolve_binary_prioritizes_default_go_bin(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp)
            go_bin = fake_home / "go" / "bin"
            go_bin.mkdir(parents=True)
            gau_bin = go_bin / "gau"
            gau_bin.write_text("#!/bin/sh\necho gau\n", encoding="utf-8")
            os.chmod(gau_bin, stat.S_IRWXU)

            with (
                patch("reconhunter.runner.shutil.which", return_value="/usr/bin/gau"),
                patch("reconhunter.runner.Path.home", return_value=fake_home),
                patch.dict(os.environ, {"PATH": "/usr/bin", "GOPATH": "", "GOBIN": ""}, clear=False),
            ):
                found = resolve_binary("gau")
                self.assertEqual(found, str(gau_bin))

    def test_ui_banner_doctor_table_spinner_and_dashboard(self) -> None:
        buf = io.StringIO()
        ui = ReconUI(stream=buf, animate=False)
        ui.show_banner(
            target="example.com",
            scope_summary="*.example.com",
            rate_limit=40,
            tools_summary="6/6 tools ready",
            workspace="targets/example.com",
        )
        ui.print_doctor_table({"gau": "/home/user/go/bin/gau", "httpx-toolkit": None})

        with ui.stage("STAGE 1 // SUBDOMAINS", "subfinder + dnsx") as sp:
            sp.update("dnsx: resolving 10 subdomains")
            sp.set_metrics({"passive_count": 10, "resolved_count": 4})

        ui.print_dashboard(
            {"resolved": 4, "live_hosts": 2, "url_findings": 1},
            "targets/example.com/summary.md",
            top_endpoints=[{"buckets": ["admin_ops"], "url": "https://api.example.com/admin"}],
            top_findings=[
                {
                    "severity": "critical",
                    "validation": "validated",
                    "kind": "github_token",
                    "match": "ghp_A1...Q7r8",
                }
            ],
        )

        output = buf.getvalue()
        self.assertIn("SYS::RECONHUNTER", output)
        self.assertIn("SCOPE_GUARD=ARMED", output)
        self.assertIn("example.com", output)
        self.assertIn("6/6 tools ready", output)
        self.assertIn("/home/user/go/bin/gau", output)
        self.assertIn("MISSING", output)
        self.assertIn("dnsx: resolving 10 subdomains", output)
        self.assertIn("resolved_count=4", output)
        self.assertIn("HIGH-SIGNAL ENDPOINTS", output)
        self.assertIn("https://api.example.com/admin", output)
        self.assertIn("VALIDATED THREAT & EXPOSURE INTEL", output)
        self.assertIn("github_token", output)


if __name__ == "__main__":
    unittest.main()
