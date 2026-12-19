"""Runtime configuration and default limits for ReconHunter."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path


REQUIRED_TOOLS: tuple[str, ...] = ("subfinder", "dnsx", "httpx-toolkit", "gau", "katana", "nuclei")


@dataclass(slots=True)
class ReconConfig:
    """Configuration controlling tool execution, rate limits, and output."""

    target: str
    output_root: Path = Path("targets")
    in_scope: list[str] = field(default_factory=list)
    out_of_scope: list[str] = field(default_factory=list)
    headers: list[str] = field(default_factory=list)
    user_agent: str = "ReconHunter/0.1 (Authorized Bug Bounty Recon)"
    rate_limit: int = 50
    concurrency: int = 25
    timeout_seconds: int = 10
    crawl_depth: int = 2
    max_js_size_bytes: int = 5 * 1024 * 1024
    save_js_bundles: bool = True
    resume: bool = False
    dry_run: bool = False
    extra_ports: tuple[int, ...] = (80, 443, 8080, 8443)
    stage_timeout_seconds: int = 900

    def resolved_in_scope(self) -> list[str]:
        """Return explicit in-scope patterns or default to the target domain."""
        return self.in_scope if self.in_scope else [self.target]

    def effective_headers(self) -> list[str]:
        """Return request headers including the configured User-Agent if unset."""
        has_ua = any(h.lower().startswith("user-agent:") for h in self.headers)
        if has_ua:
            return list(self.headers)
        return [f"User-Agent: {self.user_agent}", *self.headers]
