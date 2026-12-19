"""Stage 5: Scope-safe Nuclei template scanning of live URLs."""

from __future__ import annotations

import json
import subprocess
from typing import Any, Callable

from reconhunter.config import ReconConfig
from reconhunter.runner import CommandRunner, CommandResult
from reconhunter.scope import ScopeGuard
from reconhunter.workspace import TargetWorkspace, read_lines, write_jsonl


def parse_nuclei_jsonl(raw_stdout: str, scope: ScopeGuard) -> list[dict[str, Any]]:
    """Parse Nuclei JSONL and retain only findings matched in scope."""
    findings: list[dict[str, Any]] = []
    for line in raw_stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(item, dict):
            continue

        matched = str(item.get("matched-at") or item.get("matched") or item.get("host") or "")
        if matched:
            if "://" in matched:
                if not scope.is_url_in_scope(matched):
                    continue
            elif not scope.is_host_in_scope(matched):
                continue

        info = item.get("info") if isinstance(item.get("info"), dict) else {}
        findings.append(
            {
                "template_id": item.get("template-id") or item.get("template_id") or "",
                "name": info.get("name") or "",
                "severity": info.get("severity") or "unknown",
                "matched_at": matched,
                "host": item.get("host") or "",
                "ip": item.get("ip") or "",
                "type": item.get("type") or "",
                "description": info.get("description") or "",
                "tags": info.get("tags") or [],
                "extracted_results": item.get("extracted-results") or [],
                "curl_command": item.get("curl-command") or "",
                "timestamp": item.get("timestamp") or "",
            }
        )
    return findings


def run_nuclei_stage(
    config: ReconConfig,
    scope: ScopeGuard,
    workspace: TargetWorkspace,
    runner: CommandRunner,
    on_status: Callable[[str], None] | None = None,
) -> dict[str, int]:
    """Run Nuclei against live in-scope URLs and write `nuclei_findings.jsonl`."""
    findings_file = workspace.nuclei_dir / "nuclei_findings.jsonl"
    live_urls_file = workspace.subdomains_dir / "live_urls.txt"

    if config.resume and workspace.is_stage_done("nuclei") and findings_file.exists():
        from reconhunter.workspace import read_jsonl

        return {"finding_count": len(read_jsonl(findings_file)), "skipped": 1}

    live_urls = scope.filter_urls(read_lines(live_urls_file))
    if not live_urls or config.dry_run:
        write_jsonl(findings_file, [])
        metrics = {"finding_count": 0}
        workspace.mark_stage("nuclei", "done", metrics)
        return metrics

    if on_status:
        on_status(f"nuclei: scanning {len(live_urls)} live URLs")

    raw_stdout = ""
    failed = not runner.which("nuclei")
    timed_out = False

    if not failed:
        cmd = [
            "nuclei",
            "-silent",
            "-jsonl",
            "-rl",
            str(config.rate_limit),
            "-c",
            str(config.concurrency),
            "-timeout",
            str(config.timeout_seconds),
        ]
        for hdr in config.effective_headers():
            cmd.extend(["-H", hdr])

        try:
            res: CommandResult = runner.run(
                cmd,
                stdin_text="\n".join(live_urls) + "\n",
                timeout=config.stage_timeout_seconds,
            )
            raw_stdout = res.stdout
            failed = res.returncode != 0
        except subprocess.TimeoutExpired as exc:
            output = exc.stdout if exc.stdout is not None else exc.output
            if isinstance(output, bytes):
                raw_stdout = output.decode("utf-8", errors="replace")
            elif isinstance(output, str):
                raw_stdout = output
            timed_out = True
        except OSError:
            failed = True

    findings = parse_nuclei_jsonl(raw_stdout, scope)
    count = write_jsonl(findings_file, findings)
    metrics = {"finding_count": count}
    if timed_out:
        metrics["timed_out"] = 1
    elif failed:
        metrics["failed"] = 1
    workspace.mark_stage("nuclei", "incomplete" if timed_out or failed else "done", metrics)
    return metrics
