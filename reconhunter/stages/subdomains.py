"""Stage 1: Passive subdomain aggregation and DNS resolution."""

from __future__ import annotations

from pathlib import Path
from typing import Callable

from reconhunter.config import ReconConfig
from reconhunter.runner import CommandRunner
from reconhunter.scope import ScopeGuard, normalize_domain
from reconhunter.workspace import TargetWorkspace, read_lines, write_lines


def _seed_domains(config: ReconConfig) -> list[str]:
    """Extract base domains suitable for passive subdomain tools."""
    seeds: set[str] = set()
    for item in config.resolved_in_scope():
        cleaned = item.strip()
        if cleaned.startswith("regex:"):
            continue
        domain = normalize_domain(cleaned.lstrip("*."))
        if domain:
            seeds.add(domain)
    if not seeds:
        seeds.add(normalize_domain(config.target))
    return sorted(seeds)


def run_subdomain_stage(
    config: ReconConfig,
    scope: ScopeGuard,
    workspace: TargetWorkspace,
    runner: CommandRunner,
    on_status: Callable[[str], None] | None = None,
) -> dict[str, int]:
    """Run passive subdomain discovery (`subfinder`) and DNS validation (`dnsx`)."""
    passive_file = workspace.subdomains_dir / "passive_raw.txt"
    resolved_file = workspace.subdomains_dir / "resolved.txt"

    if config.resume and workspace.is_stage_done("subdomains") and resolved_file.exists():
        return {
            "passive_count": len(read_lines(passive_file)),
            "resolved_count": len(read_lines(resolved_file)),
            "skipped": 1,
        }

    seeds = _seed_domains(config)
    raw_hosts: set[str] = set(seeds)

    if not config.dry_run:
        if not runner.which("subfinder"):
            raise RuntimeError("Missing required binary: subfinder")
        if not runner.which("dnsx"):
            raise RuntimeError("Missing required binary: dnsx")

        if on_status:
            on_status(f"subfinder: enumerating {len(seeds)} seed(s)")
        seeds_input = "\n".join(seeds) + "\n"
        subfinder_res = runner.run(
            ["subfinder", "-silent", "-all"],
            stdin_text=seeds_input,
            timeout=config.stage_timeout_seconds,
        )
        if subfinder_res.returncode != 0 and not subfinder_res.stdout.strip():
            raise RuntimeError(f"subfinder failed: {subfinder_res.stderr.strip()}")
        raw_hosts.update(subfinder_res.stdout.splitlines())

    in_scope_passive = scope.filter_hosts(raw_hosts)
    passive_count = write_lines(passive_file, in_scope_passive)

    if config.dry_run or not in_scope_passive:
        resolved_count = write_lines(resolved_file, in_scope_passive)
    else:
        if on_status:
            on_status(f"dnsx: resolving {passive_count} subdomains + wildcard filter")
        dnsx_cmd = ["dnsx", "-silent", "-t", str(config.concurrency)]
        for seed in seeds:
            dnsx_cmd.extend(["-wd", seed])
        dnsx_res = runner.run(
            dnsx_cmd,
            stdin_text="\n".join(in_scope_passive) + "\n",
            timeout=config.stage_timeout_seconds,
        )
        if dnsx_res.returncode != 0 and not dnsx_res.stdout.strip():
            raise RuntimeError(f"dnsx failed: {dnsx_res.stderr.strip()}")
        resolved_hosts = scope.filter_hosts(dnsx_res.stdout.splitlines())
        resolved_count = write_lines(resolved_file, resolved_hosts)

    metrics = {
        "passive_count": passive_count,
        "resolved_count": resolved_count,
    }
    workspace.mark_stage("subdomains", "done", metrics)
    return metrics


def load_resolved_hosts(workspace: TargetWorkspace) -> list[str]:
    """Read resolved subdomains from Stage 1 output."""
    path: Path = workspace.subdomains_dir / "resolved.txt"
    return read_lines(path)
