"""Stage 3: URL mining (`gau` + `katana`), canonicalization, parameter/endpoint ranking, and URL finding scan."""

from __future__ import annotations

from typing import Callable
from urllib.parse import urlparse

from reconhunter.config import ReconConfig
from reconhunter.parsers.patterns import scan_urls_for_findings
from reconhunter.parsers.url_normalizer import (
    classify_endpoint,
    deduplicate_urls,
    extract_parameter_inventory,
    is_js_url,
    is_static_noise,
)
from reconhunter.runner import CommandRunner
from reconhunter.scope import ScopeGuard
from reconhunter.workspace import TargetWorkspace, read_jsonl, read_lines, write_jsonl, write_lines


def run_urls_params_stage(
    config: ReconConfig,
    scope: ScopeGuard,
    workspace: TargetWorkspace,
    runner: CommandRunner,
    on_status: Callable[[str], None] | None = None,
) -> dict[str, int]:
    """Aggregate archive + crawled URLs, extract parameters, rank endpoints, and detect URL findings."""
    live_urls_file = workspace.subdomains_dir / "live_urls.txt"
    all_urls_file = workspace.urls_dir / "all_urls.txt"
    canonical_file = workspace.urls_dir / "canonical_urls.txt"
    params_file = workspace.urls_dir / "parameters.txt"
    ranked_file = workspace.urls_dir / "endpoints_ranked.jsonl"
    url_findings_file = workspace.urls_dir / "url_findings.jsonl"
    js_candidates_file = workspace.js_dir / "js_candidates.txt"

    if config.resume and workspace.is_stage_done("urls_params") and canonical_file.exists():
        return {
            "all_urls": len(read_lines(all_urls_file)),
            "canonical_urls": len(read_lines(canonical_file)),
            "unique_params": len(read_lines(params_file)),
            "url_findings": len(read_jsonl(url_findings_file)),
            "skipped": 1,
        }

    live_urls = read_lines(live_urls_file)
    if not live_urls or config.dry_run:
        for path in (all_urls_file, canonical_file, params_file, js_candidates_file):
            write_lines(path, [])
        write_jsonl(ranked_file, [])
        write_jsonl(url_findings_file, [])
        metrics = {"all_urls": 0, "canonical_urls": 0, "unique_params": 0, "js_candidates": 0, "url_findings": 0}
        workspace.mark_stage("urls_params", "done", metrics)
        return metrics

    collected: set[str] = set()

    # 1) Passive historical URLs via gau
    if runner.which("gau"):
        if on_status:
            on_status(f"gau: mining archive URLs for {len(live_urls)} host(s)")
        hosts = sorted({host for u in live_urls if (host := urlparse(u).hostname)})
        hosts_input = "\n".join(hosts) + "\n"
        gau_res = runner.run(
            ["gau", "--threads", str(min(config.concurrency, 10))],
            stdin_text=hosts_input,
            timeout=config.stage_timeout_seconds,
        )
        if gau_res.stdout:
            collected.update(gau_res.stdout.splitlines())
    else:
        raise RuntimeError("Missing required binary: gau")

    # 2) Shallow scope-aware crawl via katana
    if runner.which("katana"):
        if on_status:
            on_status(f"katana: crawling depth={config.crawl_depth} ({len(collected)} archive URLs)")
        katana_cmd = [
            "katana",
            "-silent",
            "-jc",
            "-d",
            str(config.crawl_depth),
            "-c",
            str(config.concurrency),
            "-rl",
            str(config.rate_limit),
            "-timeout",
            str(config.timeout_seconds),
        ]
        for hdr in config.effective_headers():
            katana_cmd.extend(["-H", hdr])

        katana_res = runner.run(
            katana_cmd,
            stdin_text="\n".join(live_urls) + "\n",
            timeout=config.stage_timeout_seconds,
        )
        if katana_res.stdout:
            collected.update(katana_res.stdout.splitlines())
    else:
        raise RuntimeError("Missing required binary: katana")

    if on_status:
        on_status(f"normalizing {len(collected)} raw URLs & ranking endpoints")
    in_scope_urls = scope.filter_urls(collected)
    js_candidates = [u for u in in_scope_urls if is_js_url(u)]
    clean_urls = [u for u in in_scope_urls if not is_static_noise(u)]

    canonical_items = deduplicate_urls(clean_urls)
    ranked_items = sorted(
        (classify_endpoint(item.raw_url) for item in canonical_items),
        key=lambda r: (-int(r["score"]), str(r["url"])),
    )
    param_inventory = extract_parameter_inventory(canonical_items)
    url_findings = scan_urls_for_findings(clean_urls)

    all_count = write_lines(all_urls_file, clean_urls)
    canonical_count = write_lines(canonical_file, [item.canonical_url for item in canonical_items])
    param_lines = [
        f"{p['param']}\t[{','.join(p['tags'])}]\tcount={p['count']}\t{p['sample_url']}"
        for p in param_inventory
    ]
    param_count = write_lines(params_file, param_lines)
    write_jsonl(ranked_file, ranked_items)
    url_finding_count = write_jsonl(url_findings_file, url_findings)
    js_count = write_lines(js_candidates_file, js_candidates)

    metrics = {
        "all_urls": all_count,
        "canonical_urls": canonical_count,
        "unique_params": param_count,
        "js_candidates": js_count,
        "url_findings": url_finding_count,
    }
    workspace.mark_stage("urls_params", "done", metrics)
    return metrics
