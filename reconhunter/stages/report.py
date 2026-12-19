"""Stage 6: Run-over-run diffing and Markdown summary generation."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from reconhunter.parsers.patterns import finding_sort_key
from reconhunter.workspace import TargetWorkspace, read_jsonl, read_lines


def compute_diff(workspace: TargetWorkspace, snapshot_dir: Path | None) -> dict[str, list[str]]:
    """Return newly discovered items compared to *snapshot_dir*."""
    if not snapshot_dir or not snapshot_dir.exists():
        return {}

    def _diff_lines(rel_path: str) -> list[str]:
        cur = set(read_lines(workspace.root / rel_path))
        prev = set(read_lines(snapshot_dir / rel_path))
        return sorted(cur - prev)

    cur_live = {str(r.get("url")) for r in read_jsonl(workspace.subdomains_dir / "live_hosts.jsonl") if r.get("url")}
    prev_live = {str(r.get("url")) for r in read_jsonl(snapshot_dir / "01_subdomains" / "live_hosts.jsonl") if r.get("url")}

    cur_js_ep = {str(r.get("endpoint")) for r in read_jsonl(workspace.js_dir / "js_endpoints.jsonl") if r.get("endpoint")}
    prev_js_ep = {str(r.get("endpoint")) for r in read_jsonl(snapshot_dir / "03_javascript" / "js_endpoints.jsonl") if r.get("endpoint")}

    return {
        "new_subdomains": _diff_lines("01_subdomains/resolved.txt"),
        "new_live_hosts": sorted(cur_live - prev_live),
        "new_canonical_urls": _diff_lines("02_urls_and_params/canonical_urls.txt"),
        "new_js_urls": _diff_lines("03_javascript/js_urls.txt"),
        "new_js_endpoints": sorted(cur_js_ep - prev_js_ep),
        "new_nuclei_findings": sorted(
            {
                f"{r.get('template_id')}|{r.get('matched_at')}"
                for r in read_jsonl(workspace.nuclei_dir / "nuclei_findings.jsonl")
            }
            - {
                f"{r.get('template_id')}|{r.get('matched_at')}"
                for r in read_jsonl(snapshot_dir / "04_nuclei" / "nuclei_findings.jsonl")
            }
        ),
    }


def _format_finding_line(item: dict[str, Any]) -> str:
    sev = str(item.get("severity") or "info").upper()
    val = str(item.get("validation") or "pattern_only")
    conf = str(item.get("confidence") or "medium")
    occ = int(item.get("occurrences") or 1)
    occ_suffix = f" [x{occ}]" if occ > 1 else ""
    return (
        f"- **[{sev} | {val} | conf:{conf}]** `{item.get('kind')}`: "
        f"`{item.get('match')}`{occ_suffix} (from `{item.get('source_url')}`)"
    )


def run_report_stage(workspace: TargetWorkspace, snapshot_dir: Path | None = None) -> dict[str, Any]:
    """Generate `summary.md` with asset counts, top ranked targets, validated findings, and diffs."""
    resolved = read_lines(workspace.subdomains_dir / "resolved.txt")
    live_hosts = read_jsonl(workspace.subdomains_dir / "live_hosts.jsonl")
    canonical_urls = read_lines(workspace.urls_dir / "canonical_urls.txt")
    params = read_lines(workspace.urls_dir / "parameters.txt")
    ranked = read_jsonl(workspace.urls_dir / "endpoints_ranked.jsonl")
    url_findings = sorted(read_jsonl(workspace.urls_dir / "url_findings.jsonl"), key=finding_sort_key)
    js_urls = read_lines(workspace.js_dir / "js_urls.txt")
    js_endpoints = read_jsonl(workspace.js_dir / "js_endpoints.jsonl")
    js_findings = sorted(read_jsonl(workspace.js_dir / "js_findings.jsonl"), key=finding_sort_key)
    nuclei_findings = read_jsonl(workspace.nuclei_dir / "nuclei_findings.jsonl")

    active_snap = snapshot_dir or workspace.latest_snapshot()
    diff = compute_diff(workspace, active_snap)

    lines: list[str] = [
        f"# Recon Summary: `{workspace.target}`",
        "",
        "## Overview",
        f"- **Resolved Subdomains:** {len(resolved)}",
        f"- **Live HTTP/HTTPS Hosts:** {len(live_hosts)}",
        f"- **Canonical URLs:** {len(canonical_urls)}",
        f"- **Unique Parameters:** {len(params)}",
        f"- **URL Findings:** {len(url_findings)}",
        f"- **Live JS Files:** {len(js_urls)}",
        f"- **JS-Extracted Endpoints:** {len(js_endpoints)}",
        f"- **JS Static Findings:** {len(js_findings)}",
        f"- **Nuclei Findings:** {len(nuclei_findings)}",
        "",
    ]

    if diff:
        lines.extend(
            [
                f"## New Since Previous Snapshot (`{active_snap.name if active_snap else 'unknown'}`)",
                f"- New subdomains: {len(diff['new_subdomains'])}",
                f"- New live hosts: {len(diff['new_live_hosts'])}",
                f"- New canonical URLs: {len(diff['new_canonical_urls'])}",
                f"- New JS files: {len(diff['new_js_urls'])}",
                f"- New JS endpoints: {len(diff['new_js_endpoints'])}",
                f"- New Nuclei findings: {len(diff['new_nuclei_findings'])}",
                "",
            ]
        )
        for key, label in (
            ("new_live_hosts", "New Live Hosts (Top 15)"),
            ("new_js_urls", "New JS URLs (Top 15)"),
            ("new_js_endpoints", "New JS Endpoints (Top 15)"),
        ):
            items = diff[key][:15]
            if items:
                lines.append(f"### {label}")
                lines.extend(f"- `{item}`" for item in items)
                lines.append("")

    top_endpoints = [r for r in ranked if int(r.get("score") or 0) > 0][:20]
    if top_endpoints:
        lines.append("## Top Categorized Endpoints")
        for ep in top_endpoints:
            buckets = ", ".join(str(b) for b in (ep.get("buckets") or []))
            lines.append(f"- `[{buckets}]` `{ep.get('url')}`")
        lines.append("")

    if url_findings:
        lines.append("## URL & Parameter Findings (Top 25)")
        for item in url_findings[:25]:
            lines.append(_format_finding_line(item))
        lines.append("")

    if js_findings:
        lines.append("## JavaScript Static Findings (Top 25)")
        for item in js_findings[:25]:
            lines.append(_format_finding_line(item))
        lines.append("")

    if nuclei_findings:
        lines.append("## Nuclei Findings (Top 25)")
        for item in nuclei_findings[:25]:
            severity = str(item.get("severity") or "unknown").upper()
            name = item.get("name") or item.get("template_id")
            lines.append(
                f"- **[{severity}]** `{item.get('template_id')}`: {name} "
                f"(matched at `{item.get('matched_at')}`)"
            )
        lines.append("")

    workspace.summary_file.write_text("\n".join(lines).rstrip() + "\n", encoding="utf-8")

    metrics = {
        "resolved": len(resolved),
        "live_hosts": len(live_hosts),
        "canonical_urls": len(canonical_urls),
        "unique_params": len(params),
        "url_findings": len(url_findings),
        "js_urls": len(js_urls),
        "js_endpoints": len(js_endpoints),
        "js_findings": len(js_findings),
        "nuclei_findings": len(nuclei_findings),
    }
    workspace.mark_stage("report", "done", metrics)
    return metrics
