"""CLI entrypoint for ReconHunter."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

from reconhunter import __version__
from reconhunter.config import REQUIRED_TOOLS, ReconConfig
from reconhunter.parsers.patterns import finding_sort_key
from reconhunter.runner import SubprocessRunner, check_tools
from reconhunter.scope import ScopeGuard
from reconhunter.stages.js_recon import run_js_recon_stage
from reconhunter.stages.live_hosts import run_live_hosts_stage
from reconhunter.stages.nuclei import run_nuclei_stage
from reconhunter.stages.report import run_report_stage
from reconhunter.stages.subdomains import run_subdomain_stage
from reconhunter.stages.urls_params import run_urls_params_stage
from reconhunter.ui import ReconUI
from reconhunter.workspace import TargetWorkspace, read_jsonl


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="reconhunter",
        description="Scope-safe bug bounty recon orchestrator for WSL/Linux.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--no-anim", action="store_true", help="Disable animated banner and progress spinners")
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("doctor", help="Verify required external CLI binaries (including ~/go/bin).")

    run_p = subparsers.add_parser("run", help="Run the full 6-stage recon pipeline.")
    run_p.add_argument("target", help="Primary target domain (e.g., example.com)")
    run_p.add_argument("--in-scope", action="append", default=[], help="Additional in-scope domain, *.wildcard, or regex:...")
    run_p.add_argument("--out-of-scope", action="append", default=[], help="Excluded domain or regex:...")
    run_p.add_argument("--output", type=Path, default=Path("targets"), help="Root output directory (default: targets)")
    run_p.add_argument("--header", action="append", default=[], help="Extra HTTP header (e.g., 'X-Bug-Bounty: handle')")
    run_p.add_argument("--rate-limit", type=int, default=50, help="Requests per second limit (default: 50)")
    run_p.add_argument("--concurrency", type=int, default=25, help="Worker concurrency (default: 25)")
    run_p.add_argument("--crawl-depth", type=int, default=2, help="Katana crawl depth (default: 2)")
    run_p.add_argument("--timeout", type=int, default=10, help="HTTP request timeout in seconds (default: 10)")
    run_p.add_argument("--no-save-js", action="store_true", help="Do not store downloaded JS bundles on disk")
    run_p.add_argument("--resume", action="store_true", help="Resume from completed stages in state.json")
    run_p.add_argument("--dry-run", action="store_true", help="Initialize workspace and validate scope without calling external tools")

    diff_p = subparsers.add_parser("diff", help="Regenerate summary.md and diff against the latest snapshot.")
    diff_p.add_argument("target", help="Target domain whose workspace exists under --output")
    diff_p.add_argument("--output", type=Path, default=Path("targets"), help="Root output directory (default: targets)")

    return parser


def _cmd_doctor(ui: ReconUI) -> int:
    ui.show_banner(subtitle="TOOLCHAIN DIAGNOSTICS (~/go/bin + SYSTEM PATH)")
    status = check_tools(REQUIRED_TOOLS)
    missing = [name for name, path in status.items() if path is None]
    ui.print_doctor_table(status)
    if missing:
        print("Run `bash scripts/install_tools.sh` inside WSL/Linux to install missing binaries.")
        return 1
    return 0


def _render_dashboard(workspace: TargetWorkspace, metrics: dict[str, object], ui: ReconUI) -> None:
    ranked = read_jsonl(workspace.urls_dir / "endpoints_ranked.jsonl")
    top_endpoints = [r for r in ranked if int(r.get("score") or 0) > 0][:5]
    all_findings = read_jsonl(workspace.js_dir / "js_findings.jsonl") + read_jsonl(
        workspace.urls_dir / "url_findings.jsonl"
    )
    top_findings = sorted(all_findings, key=finding_sort_key)[:5]
    ui.print_dashboard(
        metrics,
        str(workspace.summary_file),
        top_endpoints=top_endpoints,
        top_findings=top_findings,
    )


def _cmd_run(args: argparse.Namespace, ui: ReconUI) -> int:
    config = ReconConfig(
        target=args.target,
        output_root=args.output,
        in_scope=args.in_scope,
        out_of_scope=args.out_of_scope,
        headers=args.header,
        rate_limit=args.rate_limit,
        concurrency=args.concurrency,
        crawl_depth=args.crawl_depth,
        timeout_seconds=args.timeout,
        save_js_bundles=not args.no_save_js,
        resume=args.resume,
        dry_run=args.dry_run,
    )
    scope = ScopeGuard(in_scope=config.resolved_in_scope(), out_of_scope=config.out_of_scope)
    workspace = TargetWorkspace.create(config)
    snapshot_dir = None if config.resume else workspace.archive_previous_snapshot()
    workspace.save_scope(scope, config)

    runner = SubprocessRunner()
    tool_status = check_tools(REQUIRED_TOOLS, runner)
    online_count = sum(1 for v in tool_status.values() if v)

    scope_desc = ", ".join(config.resolved_in_scope())
    if config.out_of_scope:
        scope_desc += f"  (exclude: {', '.join(config.out_of_scope)})"

    ui.show_banner(
        target=config.target,
        scope_summary=scope_desc,
        rate_limit=config.rate_limit,
        tools_summary=f"{online_count}/{len(REQUIRED_TOOLS)} tools ready (subfinder, dnsx, httpx-toolkit, gau, katana, nuclei)",
        workspace=str(workspace.root),
    )

    with ui.stage("STAGE 1 // SUBDOMAINS", "subfinder + dnsx") as sp:
        s1 = run_subdomain_stage(config, scope, workspace, runner, on_status=sp.update)
        sp.set_metrics(s1)

    with ui.stage("STAGE 2 // LIVE HOSTS", "httpx-toolkit") as sp:
        s2 = run_live_hosts_stage(config, scope, workspace, runner, on_status=sp.update)
        sp.set_metrics(s2)

    with ui.stage("STAGE 3 // URLS & PARAMS", "gau + katana") as sp:
        s3 = run_urls_params_stage(config, scope, workspace, runner, on_status=sp.update)
        sp.set_metrics(s3)

    with ui.stage("STAGE 4 // JS RECON", "httpx-toolkit + sha256 parser") as sp:
        s4 = run_js_recon_stage(config, scope, workspace, runner, on_status=sp.update)
        sp.set_metrics(s4)

    with ui.stage("STAGE 5 // NUCLEI SCAN", "templates + scope filtering") as sp:
        s5 = run_nuclei_stage(config, scope, workspace, runner, on_status=sp.update)
        sp.set_metrics(s5)
        if s5.get("timed_out"):
            print("[error] Nuclei scan timed out; partial results were saved. Continuing to report.", file=sys.stderr)
        elif s5.get("failed"):
            print("[error] Nuclei scan failed; continuing to report.", file=sys.stderr)

    with ui.stage("STAGE 6 // DIFF & REPORT", "snapshot + summary.md") as sp:
        s5 = run_report_stage(workspace, snapshot_dir=snapshot_dir)
        sp.set_metrics(s5)

    _render_dashboard(workspace, s5, ui)
    return 0


def _cmd_diff(args: argparse.Namespace, ui: ReconUI) -> int:
    config = ReconConfig(target=args.target, output_root=args.output)
    workspace = TargetWorkspace.create(config)
    ui.show_banner(target=config.target, workspace=str(workspace.root))
    with ui.stage("DIFF & REPORT", "snapshot comparison") as sp:
        metrics = run_report_stage(workspace)
        sp.set_metrics(metrics)
    _render_dashboard(workspace, metrics, ui)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    ui = ReconUI(animate=not args.no_anim)
    try:
        if args.command == "doctor":
            return _cmd_doctor(ui)
        if args.command == "run":
            return _cmd_run(args, ui)
        if args.command == "diff":
            return _cmd_diff(args, ui)
    except RuntimeError as exc:
        print(f"\n[error] {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
