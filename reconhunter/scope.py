"""Strict scope validation for domains, hosts, and URLs."""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from urllib.parse import urlparse


_HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")


def normalize_domain(value: str) -> str:
    """Normalize a hostname or wildcard pattern to lowercase without trailing dot/port."""
    cleaned = value.strip().lower()
    if "://" in cleaned:
        cleaned = urlparse(cleaned).hostname or ""
    cleaned = cleaned.split("/", 1)[0].split(":", 1)[0].rstrip(".")
    return cleaned


def is_valid_hostname(host: str) -> bool:
    """Return True if *host* looks like a valid FQDN."""
    return bool(host and len(host) <= 253 and _HOST_RE.match(host))


@dataclass(slots=True)
class ScopeGuard:
    """Validates whether a hostname or URL belongs to authorized program scope."""

    in_scope: list[str]
    out_of_scope: list[str] = field(default_factory=list)
    _allow_rules: list[tuple[str, str | re.Pattern[str]]] = field(init=False, repr=False)
    _deny_patterns: list[re.Pattern[str]] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self._allow_rules = []
        for raw in self.in_scope:
            item = raw.strip().lower()
            if not item:
                continue
            if item.startswith("*."):
                suffix = normalize_domain(item[2:])
                if suffix:
                    self._allow_rules.append(("wildcard", suffix))
            elif item.startswith("regex:"):
                self._allow_rules.append(("regex", re.compile(raw.strip()[6:], re.IGNORECASE)))
            else:
                domain = normalize_domain(item)
                if domain:
                    # Exact domain also allows subdomains unless explicitly excluded
                    self._allow_rules.append(("domain", domain))

        self._deny_patterns = []
        for raw in self.out_of_scope:
            item = raw.strip()
            if not item:
                continue
            if item.startswith("regex:"):
                self._deny_patterns.append(re.compile(item[6:], re.IGNORECASE))
            else:
                norm = normalize_domain(item.lstrip("*."))
                if norm:
                    escaped = re.escape(norm)
                    self._deny_patterns.append(re.compile(rf"(^|\.)({escaped})$", re.IGNORECASE))

    def is_host_in_scope(self, host: str) -> bool:
        """Return True if *host* matches an allow rule and no deny rule."""
        norm = normalize_domain(host)
        if not is_valid_hostname(norm):
            return False
        if any(pat.search(norm) for pat in self._deny_patterns):
            return False
        for kind, rule in self._allow_rules:
            if kind in ("domain", "wildcard") and isinstance(rule, str) and (norm == rule or norm.endswith(f".{rule}")):
                return True
            if kind == "regex" and isinstance(rule, re.Pattern) and rule.search(norm):
                return True
        return False

    def is_url_in_scope(self, url: str) -> bool:
        """Return True if *url* uses http(s), has an in-scope host, and is not denied."""
        parsed = urlparse(url.strip())
        if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
            return False
        if not self.is_host_in_scope(parsed.hostname):
            return False
        return not any(pat.search(url) for pat in self._deny_patterns)

    def filter_hosts(self, hosts: list[str] | set[str]) -> list[str]:
        """Return sorted, unique, in-scope hostnames."""
        return sorted({normalize_domain(h) for h in hosts if self.is_host_in_scope(h)})

    def filter_urls(self, urls: list[str] | set[str]) -> list[str]:
        """Return sorted, unique, in-scope HTTP/HTTPS URLs."""
        return sorted({u.strip() for u in urls if u.strip() and self.is_url_in_scope(u)})

    def to_dict(self) -> dict[str, list[str]]:
        """Serialize rules for saving in `scope.json`."""
        return {
            "in_scope": list(self.in_scope),
            "out_of_scope": list(self.out_of_scope),
        }
