"""Cyber-hacker terminal UI: boot sequence, matrix glitch banner, live telemetry spinners, and breach HUD."""

from __future__ import annotations

from dataclasses import dataclass, field
import os
import random
import sys
import threading
import time
from typing import Any, TextIO


_RESET = "\033[0m"
_BOLD = "\033[1m"
_DIM = "\033[2m"

# 256-color neon hacker palette
_GREEN = "\033[38;5;46m"
_LIME = "\033[38;5;118m"
_DARK_GREEN = "\033[38;5;28m"
_CYAN = "\033[38;5;51m"
_BLUE = "\033[38;5;39m"
_PURPLE = "\033[38;5;135m"
_MAGENTA = "\033[38;5;201m"
_YELLOW = "\033[38;5;226m"
_AMBER = "\033[38;5;214m"
_RED = "\033[38;5;196m"
_WHITE = "\033[38;5;255m"
_SLATE = "\033[38;5;244m"
_DARK_SLATE = "\033[38;5;238m"

_BANNER_LINES: tuple[str, ...] = (
    "████▄ █████ ▄████ ▄███▄ █▄ ██ ██ ██ ██ ██ █▄ ██ ██████ █████ ████▄",
    "██ ▀█ ██▄▄  ██    ██ ██ ███▄█ ██ ██ ██ ██ ███▄█   ██   ██▄▄  ██ ▀█",
    "████▀ ██▀▀  ██    ██ ██ ██▀██ █████ ██ ██ ██▀██   ██   ██▀▀  ████▀",
    "██ ██ ██    ██    ██ ██ ██ ▀█ ██ ██ ██ ██ ██ ▀█   ██   ██    ██ ██",
    "██ ██ █████ ▀████ ▀███▀ ██ ██ ██ ██ ▀███▀ ██ ██   ██   █████ ██ ██",
)

_GLITCH_GLYPHS = "01#@$%&*+=?<>/\\|ｱｲｳｴｵｶｷｸｹｺｻｼｽｾｿ"
_MATRIX_GLYPHS = "01ABCDEF98765432ｱｶｻﾀﾅﾊﾏﾔﾗﾜ"
_SPINNER_FRAMES: tuple[str, ...] = ("⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏")
_RADAR_FRAMES: tuple[str, ...] = ("◐", "◓", "◑", "◒")
_HEX_PULSE: tuple[str, ...] = (
    "0x7F0A",
    "0x9C3E",
    "0x4B1D",
    "0xE2F8",
    "0x1A6C",
    "0xD05B",
    "0x88F1",
    "0x3E72",
)
_WAVE_FRAMES: tuple[str, ...] = (
    "[▓█▓▒░░░░░░░░]",
    "[░▓█▓▒░░░░░░░]",
    "[░░▓█▓▒░░░░░░]",
    "[░░░▓█▓▒░░░░░]",
    "[░░░░▓█▓▒░░░░]",
    "[░░░░░▓█▓▒░░░]",
    "[░░░░░░▓█▓▒░░]",
    "[░░░░░░░▓█▓▒░]",
    "[░░░░░░░░▓█▓▒]",
    "[░░░░░░░▓█▓▒░]",
    "[░░░░░░▓█▓▒░░]",
    "[░░░░░▓█▓▒░░░]",
    "[░░░░▓█▓▒░░░░]",
    "[░░░▓█▓▒░░░░░]",
    "[░░▓█▓▒░░░░░░]",
    "[░▓█▓▒░░░░░░░]",
)


def _supports_ansi(stream: TextIO) -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    return hasattr(stream, "isatty") and stream.isatty()


def _format_elapsed(seconds: float) -> str:
    mins = int(seconds // 60)
    secs = seconds % 60
    return f"{mins:02d}:{secs:04.1f}"


def _progress_bar(ratio: float, width: int = 12) -> str:
    clamped = max(0.0, min(1.0, ratio))
    filled = int(round(clamped * width))
    return "█" * filled + "░" * (width - filled)


class ReconUI:
    """Renders matrix boot sequences, glitch-animated banners, live cyber spinners, and breach HUDs."""

    def __init__(self, *, stream: TextIO | None = None, animate: bool = True) -> None:
        self.stream = stream or sys.stdout
        self.ansi = _supports_ansi(self.stream)
        self.animate = animate and self.ansi

    def _c(self, text: str, *codes: str) -> str:
        if not self.ansi or not codes:
            return text
        return f"{''.join(codes)}{text}{_RESET}"

    def _write(self, text: str) -> None:
        self.stream.write(text)
        self.stream.flush()

    def _glitch_frame(self, sweep_col: int, rng: random.Random) -> list[str]:
        row_palette = (_CYAN, _BLUE, _LIME, _GREEN, _MAGENTA)
        rendered: list[str] = []
        for idx, line in enumerate(_BANNER_LINES):
            color = row_palette[idx % len(row_palette)]
            chars: list[str] = []
            for col, ch in enumerate(line):
                if ch == " ":
                    chars.append(" ")
                elif col <= sweep_col - 6:
                    chars.append(self._c(ch, _BOLD, color))
                elif col <= sweep_col:
                    # Bright glowing laser beam edge
                    chars.append(self._c(rng.choice("▓█▒01#$"), _BOLD, _WHITE if col >= sweep_col - 1 else _YELLOW))
                else:
                    chars.append(self._c(rng.choice(_GLITCH_GLYPHS), _DIM, _DARK_GREEN))
            rendered.append("".join(chars))
        return rendered

    def _play_boot_sequence(self) -> None:
        rng = random.Random(4242)
        boot_steps = (
            ("0x00A1", "MOUNTING RECONHUNTER NEURAL ENGINE"),
            ("0x00B4", "ARMING STRICT SCOPE FIREWALL"),
            ("0x00C9", "LOADING VALIDATED REGEX SIGNATURES"),
        )
        for addr, msg in boot_steps:
            noise = "".join(rng.choice(_MATRIX_GLYPHS) for _ in range(14))
            self._write(
                f"  {self._c('[SYS]', _BOLD, _CYAN)} "
                f"{self._c(addr, _DARK_GREEN)} "
                f"{self._c(noise, _DIM, _DARK_GREEN)} "
                f"{self._c('»', _MAGENTA)} {self._c(msg, _LIME)}\n"
            )
            time.sleep(0.055)

        # Brief 3-frame matrix rain cascade
        rain_rows = 3
        for step in range(4):
            if step > 0:
                self._write(f"\033[{rain_rows}A")
            for _ in range(rain_rows):
                cols = []
                for _ in range(70):
                    if rng.random() < 0.28:
                        tone = _GREEN if rng.random() < 0.35 else _DARK_GREEN
                        cols.append(self._c(rng.choice(_MATRIX_GLYPHS), tone))
                    else:
                        cols.append(" ")
                self._write("  " + "".join(cols) + "\n")
            time.sleep(0.05)
        self._write(f"\033[{rain_rows}A\033[J")

    def show_banner(
        self,
        *,
        subtitle: str = "AUTONOMOUS ATTACK SURFACE & JS RECON ENGINE",
        target: str | None = None,
        scope_summary: str | None = None,
        rate_limit: int | None = None,
        workspace: str | None = None,
        tools_summary: str | None = None,
    ) -> None:
        """Display the cyber boot sequence, laser-sweep ASCII banner, and target telemetry HUD."""
        palette = (_CYAN, _BLUE, _LIME, _GREEN, _MAGENTA)
        self._write("\n")
        if self.animate:
            self._play_boot_sequence()

        top_bar = (
            f"  {self._c('╔═[', _CYAN)}"
            f"{self._c('SYS::RECONHUNTER', _BOLD, _MAGENTA)}"
            f"{self._c(']', _CYAN)}"
            f"{self._c('═' * 26, _CYAN)}"
            f"{self._c('[', _CYAN)}"
            f"{self._c('0x7F::WSL', _BOLD, _GREEN)}"
            f"{self._c(']═[', _CYAN)}"
            f"{self._c('OP::sura-1', _BOLD, _YELLOW)}"
            f"{self._c(']═╗', _CYAN)}\n"
        )
        telemetry_strip = (
            f"  {self._c('║', _CYAN)} "
            f"{self._c('[NET]', _BOLD, _GREEN)} "
            f"{self._c('SCOPE_GUARD=ARMED', _CYAN)}  "
            f"{self._c('//', _DARK_SLATE)}  "
            f"{self._c('SHA256_DEDUP=ON', _LIME)}  "
            f"{self._c('//', _DARK_SLATE)}  "
            f"{self._c('VALIDATORS=ONLINE', _MAGENTA)}  "
            f"{self._c('║', _CYAN)}\n"
        )
        divider = f"  {self._c('╠' + '═' * 70 + '╣', _CYAN)}\n"
        sub_line = (
            f"  {self._c('║', _CYAN)} "
            f"{self._c('◈', _BOLD, _MAGENTA)} "
            f"{self._c(f'{subtitle[:46]:<46}', _BOLD, _YELLOW)} "
            f"{self._c('│', _DARK_SLATE)} "
            f"{self._c('v0.1.0 // STEALTH', _SLATE)} "
            f"{self._c('║', _CYAN)}\n"
        )
        bot_border = f"  {self._c('╚' + '═' * 70 + '╝', _CYAN)}\n"

        self._write(top_bar)
        self._write(telemetry_strip)

        if self.animate:
            rng = random.Random(1337)
            art_width = len(_BANNER_LINES[0])
            sweep_positions = (10, 22, 34, 46, 58, 68, art_width + 7)
            for step_idx, sweep_col in enumerate(sweep_positions):
                if step_idx > 0:
                    self._write(f"\033[{len(_BANNER_LINES)}A")
                frame = self._glitch_frame(sweep_col, rng)
                for line in frame:
                    self._write(f"  {self._c('║', _CYAN)}  {line}  {self._c('║', _CYAN)}\n")
                time.sleep(0.05)
        else:
            for idx, line in enumerate(_BANNER_LINES):
                color = palette[idx % len(palette)]
                self._write(f"  {self._c('║', _CYAN)}  {self._c(line, _BOLD, color)}  {self._c('║', _CYAN)}\n")

        self._write(divider)
        self._write(sub_line)
        self._write(bot_border)

        if target:
            top_box = self._c("┌─[ TACTICAL TARGET DOSSIER ]" + "─" * 42 + "┐", _CYAN)
            bot_box = self._c("└" + "─" * 70 + "┘", _CYAN)
            self._write(f"  {top_box}\n")
            self._write(f"  {self._c('│', _CYAN)} {self._c('TARGET    »', _CYAN, _BOLD)} {self._c(target, _BOLD, _GREEN)}\n")
            if scope_summary:
                self._write(f"  {self._c('│', _CYAN)} {self._c('SCOPE     »', _CYAN, _BOLD)} {self._c(scope_summary, _WHITE)}\n")
            if rate_limit is not None:
                self._write(f"  {self._c('│', _CYAN)} {self._c('THROTTLE  »', _CYAN, _BOLD)} {self._c(f'{rate_limit} req/s', _YELLOW)}\n")
            if tools_summary:
                self._write(f"  {self._c('│', _CYAN)} {self._c('TOOLCHAIN »', _CYAN, _BOLD)} {self._c(tools_summary, _LIME)}\n")
            if workspace:
                self._write(f"  {self._c('│', _CYAN)} {self._c('WORKSPACE »', _CYAN, _BOLD)} {self._c(workspace, _SLATE)}\n")
            self._write(f"  {bot_box}\n\n")

    def stage(self, title: str, detail: str) -> "StageSpinner":
        """Create a live animated radar/wave spinner context manager for a stage."""
        return StageSpinner(ui=self, title=title, detail=detail)

    def print_doctor_table(self, status: dict[str, str | None]) -> None:
        """Render a hacker-styled diagnostic matrix of resolved tool paths."""
        total = len(status)
        online = sum(1 for v in status.values() if v)
        ratio = (online / total) if total else 0.0

        self._write(
            f"  {self._c('// TOOLCHAIN INTEGRITY MATRIX //', _BOLD, _MAGENTA)} "
            f"{self._c(f'[{_progress_bar(ratio, 10)}] {online}/{total} ARMED', _BOLD, _GREEN if online == total else _AMBER)}\n"
        )
        sep = self._c("  +" + "─" * 17 + "+" + "─" * 11 + "+" + "─" * 44 + "+", _CYAN)
        h_tool = self._c(f"{'BINARY':<15}", _BOLD, _YELLOW)
        h_state = self._c(f"{'STATE':<9}", _BOLD, _YELLOW)
        h_path = self._c(f"{'RESOLVED PATH':<42}", _BOLD, _YELLOW)
        self._write(f"{sep}\n")
        self._write(
            f"  {self._c('│', _CYAN)} {h_tool} "
            f"{self._c('│', _CYAN)} {h_state} "
            f"{self._c('│', _CYAN)} {h_path} {self._c('│', _CYAN)}\n"
        )
        self._write(f"{sep}\n")
        for name, path in status.items():
            if path:
                state_txt = self._c(f"{'ONLINE':<9}", _BOLD, _GREEN)
                path_txt = self._c(f"{path[:42]:<42}", _LIME)
            else:
                state_txt = self._c(f"{'MISSING':<9}", _BOLD, _RED)
                path_txt = self._c(f"{'not found in ~/go/bin or PATH':<42}", _RED)
            self._write(
                f"  {self._c('│', _CYAN)} {self._c(f'{name:<15}', _BOLD, _CYAN)} "
                f"{self._c('│', _CYAN)} {state_txt} "
                f"{self._c('│', _CYAN)} {path_txt} {self._c('│', _CYAN)}\n"
            )
        self._write(f"{sep}\n\n")

    def print_dashboard(
        self,
        metrics: dict[str, Any],
        summary_path: str,
        top_endpoints: list[dict[str, Any]] | None = None,
        top_findings: list[dict[str, Any]] | None = None,
    ) -> None:
        """Render the final cyber breach HUD box, validated findings, and top endpoint highlights."""
        bar = self._c("═" * 70, _CYAN)
        title_txt = self._c(f"{'◈ MISSION COMPLETE // ATTACK SURFACE MAPPED ◈':<68}", _BOLD, _GREEN)
        self._write(f"\n  {self._c('╔', _CYAN)}{bar}{self._c('╗', _CYAN)}\n")
        self._write(f"  {self._c('║', _CYAN)} {title_txt} {self._c('║', _CYAN)}\n")
        self._write(f"  {self._c('╠', _CYAN)}{bar}{self._c('╣', _CYAN)}\n")

        rows = (
            ("Resolved Subdomains", metrics.get("resolved", 0), _GREEN, 100),
            ("Live HTTP/S Hosts", metrics.get("live_hosts", 0), _CYAN, 50),
            ("Canonical URLs", metrics.get("canonical_urls", 0), _CYAN, 500),
            ("Unique Parameters", metrics.get("unique_params", 0), _YELLOW, 100),
            ("URL Findings", metrics.get("url_findings", 0), _RED if metrics.get("url_findings", 0) else _SLATE, 10),
            ("Live JS Files", metrics.get("js_urls", 0), _MAGENTA, 50),
            ("JS Extracted Routes", metrics.get("js_endpoints", 0), _MAGENTA, 200),
            ("JS Static Findings", metrics.get("js_findings", 0), _RED if metrics.get("js_findings", 0) else _SLATE, 10),
        )
        for label, value, color, scale in rows:
            num = int(value or 0)
            meter = self._c(_progress_bar(min(1.0, num / max(1, scale)), 10), _DARK_GREEN if num else _DARK_SLATE)
            val_str = self._c(f"{num:<8}", _BOLD, color)
            self._write(f"  {self._c('║', _CYAN)}  {self._c('▸', _PURPLE)} {label:<24} {val_str} {meter}\n")

        if top_findings:
            self._write(f"  {self._c('╟' + '─' * 70 + '╢', _CYAN)}\n")
            self._write(
                f"  {self._c('║', _CYAN)}  {self._c('⚡ VALIDATED THREAT & EXPOSURE INTEL', _BOLD, _RED)}\n"
            )
            for item in top_findings[:5]:
                sev = str(item.get("severity") or "info").upper()
                val = str(item.get("validation") or "pattern_only")
                kind = str(item.get("kind") or "finding")
                match_txt = str(item.get("match") or "")[:36]
                sev_color = _RED if sev in ("CRITICAL", "HIGH") else (_AMBER if sev == "MEDIUM" else _SLATE)
                self._write(
                    f"  {self._c('║', _CYAN)}   {self._c(f'[{sev:<8}|{val}]', _BOLD, sev_color)} "
                    f"{self._c(kind, _MAGENTA)}: {self._c(match_txt, _WHITE)}\n"
                )

        if top_endpoints:
            self._write(f"  {self._c('╟' + '─' * 70 + '╢', _CYAN)}\n")
            self._write(f"  {self._c('║', _CYAN)}  {self._c('🎯 HIGH-SIGNAL ENDPOINTS (TOP 5)', _BOLD, _YELLOW)}\n")
            for ep in top_endpoints[:5]:
                buckets = ",".join(str(b) for b in (ep.get("buckets") or []))
                url = str(ep.get("url") or "")
                self._write(f"  {self._c('║', _CYAN)}   {self._c(f'[{buckets}]', _MAGENTA)} {self._c(url, _LIME)}\n")

        self._write(f"  {self._c('╚', _CYAN)}{bar}{self._c('╝', _CYAN)}\n")
        self._write(
            f"  {self._c('REPORT »', _BOLD, _YELLOW)} {self._c(summary_path, _GREEN)}  "
            f"{self._c('// OP: sura-1', _DIM, _SLATE)}\n\n"
        )


@dataclass
class StageSpinner:
    """Background cyber radar + wave + hex telemetry animation with live sub-step updates."""

    ui: ReconUI
    title: str
    detail: str
    _stop: threading.Event | None = None
    _thread: threading.Thread | None = None
    _start_time: float = 0.0
    _metrics: dict[str, Any] | None = None
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def update(self, detail: str) -> None:
        """Update the live sub-step text shown inside the running animation."""
        with self._lock:
            self.detail = detail
        if not self.ui.animate:
            self.ui._write(f"    -> {detail}\n")

    def set_metrics(self, metrics: dict[str, Any]) -> None:
        """Attach completion metrics to display when the stage finishes."""
        self._metrics = metrics

    def __enter__(self) -> "StageSpinner":
        self._start_time = time.monotonic()
        if self.ui.animate:
            self._stop = threading.Event()
            self._thread = threading.Thread(target=self._spin_loop, daemon=True)
            self._thread.start()
        else:
            self.ui._write(f"  [*] {self.title} [{self.detail}]...\n")
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        elapsed = time.monotonic() - self._start_time
        if self._stop is not None:
            self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=0.5)

        if self.ui.animate:
            self.ui._write("\r\033[K")

        if exc_type is not None:
            badge = self.ui._c("[✗]", _BOLD, _RED)
            self.ui._write(
                f"  {badge} {self.ui._c(self.title, _BOLD, _RED)} "
                f"{self.ui._c(f'({_format_elapsed(elapsed)})', _SLATE)}\n"
            )
            return

        badge = self.ui._c("[✓]", _BOLD, _GREEN)
        metric_str = ""
        if self._metrics:
            parts = [f"{k}={v}" for k, v in self._metrics.items() if k != "skipped"]
            if self._metrics.get("skipped"):
                parts.append("resumed")
            metric_str = self.ui._c("  " + "  ".join(parts), _CYAN)
        self.ui._write(
            f"  {badge} {self.ui._c(f'{self.title:<25}', _BOLD, _LIME)} "
            f"{self.ui._c(f'({_format_elapsed(elapsed)})', _SLATE)}{metric_str}\n"
        )

    def _spin_loop(self) -> None:
        idx = 0
        assert self._stop is not None
        while not self._stop.is_set():
            with self._lock:
                cur_detail = self.detail
            if len(cur_detail) > 40:
                cur_detail = cur_detail[:37] + "..."
            spin = self.ui._c(_SPINNER_FRAMES[idx % len(_SPINNER_FRAMES)], _BOLD, _MAGENTA)
            radar = self.ui._c(_RADAR_FRAMES[(idx // 2) % len(_RADAR_FRAMES)], _BOLD, _YELLOW)
            wave = self.ui._c(_WAVE_FRAMES[idx % len(_WAVE_FRAMES)], _CYAN)
            hex_addr = self.ui._c(_HEX_PULSE[(idx // 3) % len(_HEX_PULSE)], _DIM, _DARK_GREEN)
            elapsed = _format_elapsed(time.monotonic() - self._start_time)
            line = (
                f"\r\033[K  {spin} {radar} {wave} {hex_addr} "
                f"{self.ui._c(self.title, _BOLD, _GREEN)} "
                f"{self.ui._c(f'::{cur_detail}', _SLATE)} "
                f"{self.ui._c(elapsed, _YELLOW)}"
            )
            self.ui._write(line)
            idx += 1
            self._stop.wait(0.075)
