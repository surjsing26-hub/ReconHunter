"""Stage 4: Live JavaScript probing, SHA-256 deduplication, validation, and static analysis."""

from __future__ import annotations

import hashlib
import json
from typing import Any, Callable, Protocol
from urllib.error import URLError
from urllib.request import Request, urlopen

from reconhunter.config import ReconConfig
from reconhunter.parsers.js_extractor import analyze_js_content
from reconhunter.parsers.patterns import finding_sort_key
from reconhunter.parsers.url_normalizer import is_js_url
from reconhunter.runner import CommandRunner
from reconhunter.scope import ScopeGuard
from reconhunter.stages.live_hosts import parse_httpx_jsonl
from reconhunter.workspace import TargetWorkspace, read_jsonl, read_lines, write_jsonl, write_lines


_NON_JS_CONTENT_TYPES: tuple[str, ...] = (
    "text/html",
    "image/",
    "audio/",
    "video/",
    "font/",
    "application/pdf",
)

_NON_JS_MAGIC_PREFIXES: tuple[bytes, ...] = (
    b"<!doctype html",
    b"<html",
    b"<head",
    b"<?xml",
    b"\x89png\r\n",
    b"\xff\xd8\xff",
    b"gif8",
    b"woff",
    b"%pdf-",
)


class HttpFetcher(Protocol):
    """Protocol for fetching JS content (allows clean mocking in tests)."""

    def fetch(self, url: str, headers: dict[str, str], timeout: int, max_bytes: int) -> bytes | None:
        """Fetch raw response bytes for *url*, or return None on error/oversize."""


class UrllibFetcher:
    """Standard-library HTTP fetcher for live JavaScript files."""

    def fetch(self, url: str, headers: dict[str, str], timeout: int, max_bytes: int) -> bytes | None:
        req = Request(url, headers=headers, method="GET")
        try:
            with urlopen(req, timeout=timeout) as resp:
                ctype = str(resp.headers.get("Content-Type") or "").lower()
                if any(bad in ctype for bad in _NON_JS_CONTENT_TYPES):
                    return None
                data = resp.read(max_bytes + 1)
                if len(data) > max_bytes:
                    return None
                return data
        except (URLError, TimeoutError, ValueError):
            return None


def _headers_to_dict(header_lines: list[str]) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for line in header_lines:
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        parsed[k.strip()] = v.strip()
    return parsed


def _looks_like_non_js_body(body: bytes) -> bool:
    head = body[:256].lstrip().lower()
    return head.startswith(_NON_JS_MAGIC_PREFIXES)


def _validate_source_map_body(body: bytes) -> int | None:
    """Return number of sources if *body* is a valid JSON SourceMap, else None."""
    try:
        parsed = json.loads(body.decode("utf-8", errors="replace"))
    except (json.JSONDecodeError, ValueError):
        return None
    if not isinstance(parsed, dict):
        return None
    if "version" not in parsed:
        return None
    if "mappings" not in parsed and "sources" not in parsed:
        return None
    sources = parsed.get("sources")
    return len(sources) if isinstance(sources, list) else 0


def _probe_live_js_urls(
    candidates: list[str],
    config: ReconConfig,
    scope: ScopeGuard,
    runner: CommandRunner,
) -> list[str]:
    if not candidates:
        return []
    if not runner.which("httpx-toolkit"):
        raise RuntimeError("Missing required binary: httpx-toolkit")

    cmd = [
        "httpx-toolkit",
        "-silent",
        "-json",
        "-mc",
        "200",
        "-rl",
        str(config.rate_limit),
        "-threads",
        str(config.concurrency),
        "-timeout",
        str(config.timeout_seconds),
    ]
    for hdr in config.effective_headers():
        cmd.extend(["-H", hdr])

    res = runner.run(cmd, stdin_text="\n".join(candidates) + "\n", timeout=config.stage_timeout_seconds)
    records = parse_httpx_jsonl(res.stdout, scope)
    return sorted({r["url"] for r in records if is_js_url(r["url"])})


def run_js_recon_stage(
    config: ReconConfig,
    scope: ScopeGuard,
    workspace: TargetWorkspace,
    runner: CommandRunner,
    fetcher: HttpFetcher | None = None,
    on_status: Callable[[str], None] | None = None,
) -> dict[str, int]:
    """Probe live JS files, deduplicate by SHA-256, validate source maps, and extract findings."""
    candidates_file = workspace.js_dir / "js_candidates.txt"
    all_urls_file = workspace.urls_dir / "all_urls.txt"
    js_urls_file = workspace.js_dir / "js_urls.txt"
    hashes_file = workspace.js_dir / "hashes.json"
    js_endpoints_file = workspace.js_dir / "js_endpoints.jsonl"
    js_findings_file = workspace.js_dir / "js_findings.jsonl"

    if config.resume and workspace.is_stage_done("js_recon") and js_urls_file.exists():
        return {
            "live_js_urls": len(read_lines(js_urls_file)),
            "unique_bundles": len(json.loads(hashes_file.read_text(encoding="utf-8"))) if hashes_file.exists() else 0,
            "extracted_endpoints": len(read_jsonl(js_endpoints_file)),
            "findings": len(read_jsonl(js_findings_file)),
            "skipped": 1,
        }

    raw_candidates = set(read_lines(candidates_file))
    raw_candidates.update(u for u in read_lines(all_urls_file) if is_js_url(u))
    in_scope_candidates = scope.filter_urls(raw_candidates)

    if not in_scope_candidates or config.dry_run:
        write_lines(js_urls_file, [])
        hashes_file.write_text("{}\n", encoding="utf-8")
        write_jsonl(js_endpoints_file, [])
        write_jsonl(js_findings_file, [])
        metrics = {"live_js_urls": 0, "unique_bundles": 0, "extracted_endpoints": 0, "findings": 0}
        workspace.mark_stage("js_recon", "done", metrics)
        return metrics

    if on_status:
        on_status(f"httpx-toolkit: probing {len(in_scope_candidates)} JS URLs")
    live_js = _probe_live_js_urls(in_scope_candidates, config, scope, runner)
    live_count = write_lines(js_urls_file, live_js)

    active_fetcher = fetcher or UrllibFetcher()
    headers = _headers_to_dict(config.effective_headers())

    hashes_map: dict[str, dict[str, object]] = {}
    endpoint_records: list[dict[str, object]] = []
    findings_by_sig: dict[tuple[str, str], dict[str, Any]] = {}
    checked_source_maps: set[str] = set()

    for idx, js_url in enumerate(live_js, start=1):
        if on_status:
            on_status(f"parsing JS {idx}/{len(live_js)} (unique={len(hashes_map)})")
        if not scope.is_url_in_scope(js_url):
            continue
        body = active_fetcher.fetch(js_url, headers, config.timeout_seconds, config.max_js_size_bytes)
        if not body or _looks_like_non_js_body(body):
            continue

        digest = hashlib.sha256(body).hexdigest()
        if digest in hashes_map:
            urls_list = hashes_map[digest]["urls"]
            assert isinstance(urls_list, list)
            urls_list.append(js_url)
            continue

        hashes_map[digest] = {
            "sha256": digest,
            "size_bytes": len(body),
            "canonical_url": js_url,
            "urls": [js_url],
        }

        if config.save_js_bundles:
            bundle_path = workspace.js_downloads_dir / f"{digest[:16]}.js"
            bundle_path.write_bytes(body)

        text = body.decode("utf-8", errors="replace")
        analysis = analyze_js_content(text, js_url)

        for rel in analysis.relative_endpoints:
            endpoint_records.append(
                {
                    "endpoint": rel,
                    "kind": "relative",
                    "in_scope": True,
                    "source_js": js_url,
                    "bundle_sha256": digest,
                }
            )
        for abs_u in analysis.absolute_urls:
            if scope.is_url_in_scope(abs_u):
                endpoint_records.append(
                    {
                        "endpoint": abs_u,
                        "kind": "absolute",
                        "in_scope": True,
                        "source_js": js_url,
                        "bundle_sha256": digest,
                    }
                )

        for sm in analysis.source_maps:
            if not scope.is_url_in_scope(sm) or sm in checked_source_maps:
                continue
            checked_source_maps.add(sm)
            sm_body = active_fetcher.fetch(sm, headers, config.timeout_seconds, config.max_js_size_bytes)
            if not sm_body:
                continue
            sources_count = _validate_source_map_body(sm_body)
            if sources_count is None:
                continue
            sig = ("source_map_exposed", sm)
            findings_by_sig[sig] = {
                "kind": "source_map_exposed",
                "match": sm,
                "source_url": js_url,
                "bundle_sha256": digest,
                "severity": "medium",
                "confidence": "high",
                "validation": "live_verified",
                "description": f"Exposed JavaScript Source Map ({sources_count} source files)",
                "sources_count": sources_count,
                "occurrences": 1,
            }

        for finding in analysis.config_findings:
            sig = (str(finding["kind"]), str(finding["match"]))
            existing = findings_by_sig.get(sig)
            if existing is not None:
                existing["occurrences"] = int(existing.get("occurrences") or 1) + 1
                continue
            findings_by_sig[sig] = {
                **finding,
                "bundle_sha256": digest,
                "occurrences": 1,
            }

    finding_records = sorted(findings_by_sig.values(), key=finding_sort_key)

    hashes_file.write_text(json.dumps(hashes_map, indent=2) + "\n", encoding="utf-8")
    ep_count = write_jsonl(js_endpoints_file, endpoint_records)
    finding_count = write_jsonl(js_findings_file, finding_records)

    metrics = {
        "live_js_urls": live_count,
        "unique_bundles": len(hashes_map),
        "extracted_endpoints": ep_count,
        "findings": finding_count,
    }
    workspace.mark_stage("js_recon", "done", metrics)
    return metrics
