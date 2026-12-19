"""Target directory management, JSONL helpers, and resumable state tracking."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import shutil
from typing import Any, Iterable

from reconhunter.config import ReconConfig
from reconhunter.scope import ScopeGuard, normalize_domain


STAGE_ORDER: tuple[str, ...] = (
    "subdomains",
    "live_hosts",
    "urls_params",
    "js_recon",
    "nuclei",
    "report",
)


def sanitize_target_name(target: str) -> str:
    """Convert a target domain into a safe directory name."""
    norm = normalize_domain(target) or target.strip().lower()
    return re.sub(r"[^a-z0-9._-]+", "_", norm).strip("._-") or "target"


@dataclass(slots=True)
class TargetWorkspace:
    """Manages `targets/<target>/` directories, artifacts, and checkpoints."""

    root: Path
    target: str

    @classmethod
    def create(cls, config: ReconConfig) -> "TargetWorkspace":
        """Initialize the workspace directory tree for *config.target*."""
        folder = sanitize_target_name(config.target)
        ws = cls(root=config.output_root / folder, target=normalize_domain(config.target))
        for sub in (
            ws.subdomains_dir,
            ws.urls_dir,
            ws.js_dir,
            ws.js_downloads_dir,
            ws.nuclei_dir,
            ws.history_dir,
        ):
            sub.mkdir(parents=True, exist_ok=True)
        return ws

    @property
    def scope_file(self) -> Path:
        return self.root / "scope.json"

    @property
    def state_file(self) -> Path:
        return self.root / "state.json"

    @property
    def subdomains_dir(self) -> Path:
        return self.root / "01_subdomains"

    @property
    def urls_dir(self) -> Path:
        return self.root / "02_urls_and_params"

    @property
    def js_dir(self) -> Path:
        return self.root / "03_javascript"

    @property
    def js_downloads_dir(self) -> Path:
        return self.js_dir / "downloads"

    @property
    def nuclei_dir(self) -> Path:
        return self.root / "04_nuclei"

    @property
    def history_dir(self) -> Path:
        return self.root / "history"

    @property
    def summary_file(self) -> Path:
        return self.root / "summary.md"

    def save_scope(self, scope: ScopeGuard, config: ReconConfig) -> None:
        """Persist scope rules and run parameters to `scope.json`."""
        payload = {
            "target": self.target,
            "updated_at": _utc_now(),
            **scope.to_dict(),
            "rate_limit": config.rate_limit,
            "concurrency": config.concurrency,
            "crawl_depth": config.crawl_depth,
        }
        self.scope_file.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    def load_state(self) -> dict[str, Any]:
        """Load `state.json` or return an empty initial state."""
        if not self.state_file.exists():
            return {"target": self.target, "stages": {}}
        return json.loads(self.state_file.read_text(encoding="utf-8"))

    def is_stage_done(self, stage: str) -> bool:
        """Return True if *stage* completed in the current state."""
        state = self.load_state()
        return state.get("stages", {}).get(stage, {}).get("status") == "done"

    def mark_stage(self, stage: str, status: str, metrics: dict[str, Any] | None = None) -> None:
        """Record status and optional metrics for *stage* in `state.json`."""
        state = self.load_state()
        stages = state.setdefault("stages", {})
        stages[stage] = {
            "status": status,
            "updated_at": _utc_now(),
            "metrics": metrics or {},
        }
        self.state_file.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")

    def archive_previous_snapshot(self) -> Path | None:
        """Copy key outputs from a completed prior run into `history/<timestamp>/` for diffing."""
        candidates = (
            self.subdomains_dir / "resolved.txt",
            self.subdomains_dir / "live_hosts.jsonl",
            self.urls_dir / "canonical_urls.txt",
            self.urls_dir / "parameters.txt",
            self.urls_dir / "url_findings.jsonl",
            self.js_dir / "js_urls.txt",
            self.js_dir / "js_endpoints.jsonl",
            self.js_dir / "js_findings.jsonl",
            self.nuclei_dir / "nuclei_findings.jsonl",
        )
        existing = [p for p in candidates if p.exists()]
        if not existing:
            return None

        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        snap_dir = self.history_dir / stamp
        snap_dir.mkdir(parents=True, exist_ok=True)
        for src in existing:
            rel = src.relative_to(self.root)
            dst = snap_dir / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
        return snap_dir

    def latest_snapshot(self) -> Path | None:
        """Return the most recent archived snapshot directory, if any."""
        if not self.history_dir.exists():
            return None
        snaps = sorted((p for p in self.history_dir.iterdir() if p.is_dir()), reverse=True)
        return snaps[0] if snaps else None


def write_lines(path: Path, items: Iterable[str]) -> int:
    """Write deduplicated non-empty lines sorted to *path* and return count."""
    unique = sorted({line.strip() for line in items if line and line.strip()})
    path.parent.mkdir(parents=True, exist_ok=True)
    content = "\n".join(unique) + ("\n" if unique else "")
    path.write_text(content, encoding="utf-8")
    return len(unique)


def read_lines(path: Path) -> list[str]:
    """Read non-empty stripped lines from *path*, or return empty list if missing."""
    if not path.exists():
        return []
    return [line.strip() for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def write_jsonl(path: Path, records: Iterable[dict[str, Any]]) -> int:
    """Write dictionaries as JSON Lines to *path* and return count."""
    path.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with path.open("w", encoding="utf-8") as fh:
        for rec in records:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
            count += 1
    return count


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    """Load records from a JSON Lines file, skipping blank or invalid lines."""
    if not path.exists():
        return []
    records: list[dict[str, Any]] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            records.append(obj)
    return records


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()
