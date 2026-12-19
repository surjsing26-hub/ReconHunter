"""Stage 2: Live HTTP/HTTPS probing, scope check on redirects, and response clustering."""

from __future__ import annotations

import json
from typing import Any, Callable

from reconhunter.config import ReconConfig
from reconhunter.runner import CommandRunner
from reconhunter.scope import ScopeGuard
from reconhunter.workspace import TargetWorkspace, read_jsonl, read_lines, write_jsonl, write_lines


def parse_httpx_jsonl(raw_stdout: str, scope: ScopeGuard) -> list[dict[str, Any]]:
    """Parse `httpx -json` lines into normalized, strictly in-scope host records."""
    records: list[dict[str, Any]] = []
    seen_urls: set[str] = set()

    for raw in raw_stdout.splitlines():
        line = raw.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue

        final_url = str(obj.get("url") or "").strip()
        if not final_url or not scope.is_url_in_scope(final_url):
            continue
        if final_url in seen_urls:
            continue
        seen_urls.add(final_url)

        tech = obj.get("tech") or []
        if not isinstance(tech, list):
            tech = [str(tech)]

        records.append(
            {
                "url": final_url,
                "input": str(obj.get("input") or ""),
                "status_code": int(obj.get("status_code") or 0),
                "content_length": int(obj.get("content_length") or 0),
                "title": str(obj.get("title") or "").strip(),
                "webserver": str(obj.get("webserver") or ""),
                "tech": [str(t) for t in tech],
                "cdn": bool(obj.get("cdn") or False),
                "cdn_name": str(obj.get("cdn_name") or ""),
                "host": str(obj.get("host") or ""),
            }
        )

    return records


def deduplicate_response_clusters(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Tag identical default/parked responses while keeping one representative per cluster."""
    seen_signatures: dict[tuple[int, str, int], str] = {}
    enriched: list[dict[str, Any]] = []

    for rec in records:
        sig = (
            int(rec.get("status_code") or 0),
            str(rec.get("title") or "").lower(),
            int(rec.get("content_length") or 0),
        )
        # Only collapse when a non-empty signature repeats (avoids collapsing empty 0-byte titles blindly)
        has_fingerprint = sig[0] != 0 and (bool(sig[1]) or sig[2] > 0)
        is_duplicate = has_fingerprint and sig in seen_signatures
        if has_fingerprint and sig not in seen_signatures:
            seen_signatures[sig] = rec["url"]

        item = dict(rec)
        item["cluster_duplicate"] = is_duplicate
        if is_duplicate:
            item["cluster_primary_url"] = seen_signatures[sig]
        enriched.append(item)

    return enriched


def run_live_hosts_stage(
    config: ReconConfig,
    scope: ScopeGuard,
    workspace: TargetWorkspace,
    runner: CommandRunner,
    on_status: Callable[[str], None] | None = None,
) -> dict[str, int]:
    """Probe resolved hosts via `httpx` and write `live_hosts.jsonl` + `live_urls.txt`."""
    resolved_file = workspace.subdomains_dir / "resolved.txt"
    live_jsonl = workspace.subdomains_dir / "live_hosts.jsonl"
    live_urls_file = workspace.subdomains_dir / "live_urls.txt"

    if config.resume and workspace.is_stage_done("live_hosts") and live_jsonl.exists():
        existing = read_jsonl(live_jsonl)
        return {
            "live_count": len(existing),
            "unique_cluster_count": sum(1 for r in existing if not r.get("cluster_duplicate")),
            "skipped": 1,
        }

    hosts = read_lines(resolved_file)
    if not hosts or config.dry_run:
        write_jsonl(live_jsonl, [])
        write_lines(live_urls_file, [])
        metrics = {"live_count": 0, "unique_cluster_count": 0}
        workspace.mark_stage("live_hosts", "done", metrics)
        return metrics

    if not runner.which("httpx-toolkit"):
        raise RuntimeError("Missing required binary: httpx-toolkit")

    if on_status:
        on_status(f"httpx-toolkit: probing {len(hosts)} resolved hosts")

    ports = ",".join(str(p) for p in config.extra_ports)
    cmd = [
        "httpx-toolkit",
        "-silent",
        "-json",
        "-title",
        "-tech-detect",
        "-status-code",
        "-content-length",
        "-cdn",
        "-follow-redirects",
        "-p",
        ports,
        "-rl",
        str(config.rate_limit),
        "-threads",
        str(config.concurrency),
        "-timeout",
        str(config.timeout_seconds),
    ]
    for hdr in config.effective_headers():
        cmd.extend(["-H", hdr])

    res = runner.run(
        cmd,
        stdin_text="\n".join(hosts) + "\n",
        timeout=config.stage_timeout_seconds,
    )
    if res.returncode != 0 and not res.stdout.strip():
        raise RuntimeError(f"httpx-toolkit failed: {res.stderr.strip()}")

    parsed = parse_httpx_jsonl(res.stdout, scope)
    clustered = deduplicate_response_clusters(parsed)
    live_count = write_jsonl(live_jsonl, clustered)

    # Prefer unique representatives for downstream crawling, fallback to all live URLs if small
    primary_urls = [r["url"] for r in clustered if not r.get("cluster_duplicate")]
    write_lines(live_urls_file, primary_urls)

    metrics = {
        "live_count": live_count,
        "unique_cluster_count": len(primary_urls),
    }
    workspace.mark_stage("live_hosts", "done", metrics)
    return metrics
