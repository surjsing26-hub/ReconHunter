"""Subprocess execution and CLI binary discovery (prioritizing default Go bin paths)."""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import shutil
import subprocess
from typing import Protocol


def default_go_bin_dirs() -> list[Path]:
    """Return Go binary directories in priority order ($GOBIN, $GOPATH/bin, ~/go/bin)."""
    dirs: list[Path] = []
    home = Path.home()
    gopath = os.environ.get("GOPATH")
    gobin = os.environ.get("GOBIN")

    for raw in (gobin, f"{gopath}/bin" if gopath else None):
        if raw:
            p = Path(raw)
            if p not in dirs:
                dirs.append(p)

    for fallback in (home / "go" / "bin", Path("/usr/local/go/bin"), home / ".local" / "bin"):
        if fallback not in dirs:
            dirs.append(fallback)
    return dirs


def _candidate_bin_dirs() -> list[Path]:
    """Return Go bin directories followed by standard system bin locations."""
    return [*default_go_bin_dirs(), Path("/usr/local/bin"), Path("/usr/bin")]


def build_tool_env() -> dict[str, str]:
    """Return environment dict with default Go bin paths prepended to PATH."""
    env = dict(os.environ)
    existing = env.get("PATH", "")
    extra = [str(d) for d in _candidate_bin_dirs() if d.is_dir()]
    if extra:
        env["PATH"] = os.pathsep.join([*extra, existing]) if existing else os.pathsep.join(extra)
    return env


def resolve_binary(binary: str) -> str | None:
    """Locate *binary* inside default Go bin paths first, then system PATH."""
    for directory in _candidate_bin_dirs():
        candidate = directory / binary
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return shutil.which(binary)


@dataclass(slots=True)
class CommandResult:
    """Captured output from running an external recon binary."""

    command: list[str]
    returncode: int
    stdout: str
    stderr: str


class CommandRunner(Protocol):
    """Protocol for running external CLI tools (enables clean mocking in tests)."""

    def which(self, binary: str) -> str | None:
        """Return full path to *binary* or None if unavailable."""

    def run(
        self,
        command: list[str],
        *,
        stdin_text: str | None = None,
        timeout: int = 900,
    ) -> CommandResult:
        """Execute *command* and return its captured output."""


class SubprocessRunner:
    """Default runner executing local WSL/Linux CLI binaries with Go PATH support."""

    def which(self, binary: str) -> str | None:
        return resolve_binary(binary)

    def run(
        self,
        command: list[str],
        *,
        stdin_text: str | None = None,
        timeout: int = 900,
    ) -> CommandResult:
        resolved_cmd = list(command)
        resolved_bin = self.which(resolved_cmd[0])
        if resolved_bin:
            resolved_cmd[0] = resolved_bin

        proc = subprocess.run(
            resolved_cmd,
            input=stdin_text,
            text=True,
            capture_output=True,
            timeout=timeout,
            env=build_tool_env(),
            check=False,
        )
        return CommandResult(
            command=resolved_cmd,
            returncode=proc.returncode,
            stdout=proc.stdout,
            stderr=proc.stderr,
        )


def check_tools(binaries: tuple[str, ...], runner: CommandRunner | None = None) -> dict[str, str | None]:
    """Check availability of each external CLI binary."""
    active_runner = runner or SubprocessRunner()
    return {name: active_runner.which(name) for name in binaries}
