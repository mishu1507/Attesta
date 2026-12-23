"""Startup banner for the Attesta CLI (msfconsole style)."""

from __future__ import annotations

import os
import random
import sys

from rich.console import Console
from rich.text import Text

from attesta import __version__
from attesta.config import settings

# Wide block art (needs a UTF-8 terminal, 59 columns).
_ART_WIDE = r"""
 █████╗ ████████╗████████╗███████╗███████╗████████╗ █████╗
██╔══██╗╚══██╔══╝╚══██╔══╝██╔════╝██╔════╝╚══██╔══╝██╔══██╗
███████║   ██║      ██║   █████╗  ███████╗   ██║   ███████║
██╔══██║   ██║      ██║   ██╔══╝  ╚════██║   ██║   ██╔══██║
██║  ██║   ██║      ██║   ███████╗███████║   ██║   ██║  ██║
╚═╝  ╚═╝   ╚═╝      ╚═╝   ╚══════╝╚══════╝   ╚═╝   ╚═╝  ╚═╝
""".strip("\n")

# Plain ASCII fallback for narrow terminals or non-UTF-8 consoles (36 columns).
_ART_SMALL = r"""
         __  __            __
  ____ _/ /_/ /____  _____/ /_____ _
 / __ `/ __/ __/ _ \/ ___/ __/ __ `/
/ /_/ / /_/ /_/  __(__  ) /_/ /_/ /
\__,_/\__/\__/\___/____/\__/\__,_/
""".strip("\n")

_GRADIENT = ["bright_blue", "blue", "dodger_blue2", "deep_sky_blue1", "cyan", "bright_cyan"]

TAGLINES = [
    "Don't assume it's patched. Prove it.",
    "Advisory in, evidence out.",
    "Unknown is never safe.",
    "Patched is a claim. Verified is a fact.",
    "Every fix gets a receipt.",
    "Trust, but attest.",
]


def _count_rules() -> tuple[int, int]:
    """Return (hand-written rules, generated rules) found in the rules dir."""
    base = settings.rules_dir
    try:
        manual = len(list(base.glob("*.yaml")))
        generated = len(list((base / "generated").glob("*.yaml")))
    except OSError:
        return 0, 0
    return manual, generated


def banner_enabled(force: bool = False, quiet: bool = False) -> bool:
    """Banner shows only on an interactive terminal unless forced."""
    if quiet or os.environ.get("ATTESTA_NO_BANNER"):
        return False
    return force or sys.stderr.isatty()


def build_banner(width: int = 80, utf8: bool = True, tagline: str | None = None) -> Text:
    art = _ART_WIDE if (utf8 and width >= 61) else _ART_SMALL
    lines = art.splitlines()
    out = Text()
    for i, line in enumerate(lines):
        style = _GRADIENT[min(i * len(_GRADIENT) // max(len(lines), 1), len(_GRADIENT) - 1)]
        out.append(line + "\n", style=f"bold {style}")

    manual, generated = _count_rules()
    apply_state = "ON" if settings.enable_remote_apply else "OFF"
    nvd_state = "key set" if settings.nvd_api_key else "no key"
    info = [
        ("       =[ ", f"attesta v{__version__}"),
        ("+ -- --=[ ", f"{manual} rules | {generated} generated"),
        ("+ -- --=[ ", f"feeds: OSV | CISA KEV | EPSS | NVD ({nvd_state})"),
        ("+ -- --=[ ", f"remote apply: {apply_state} | collection: read-only SSH"),
    ]
    out.append("\n")
    pad = max(len(body) for _, body in info)
    for prefix, body in info:
        out.append(prefix, style="dim")
        out.append(body.ljust(pad), style="bold white")
        out.append(" ]\n", style="dim")
    out.append("\n")
    out.append("  " + (tagline or random.choice(TAGLINES)) + "\n", style="italic bright_cyan")
    return out


def print_banner(console: Console | None = None, tagline: str | None = None) -> None:
    """Print the banner to stderr so stdout stays clean for piped JSON."""
    con = console or Console(stderr=True)
    enc = (getattr(sys.stderr, "encoding", None) or "").lower()
    con.print(build_banner(width=con.width, utf8="utf" in enc, tagline=tagline))
