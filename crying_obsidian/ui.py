from __future__ import annotations

import ctypes
import os
import sys
from typing import List, Optional, Sequence, Tuple


def _enable_windows_ansi() -> bool:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass
    if os.name != "nt":
        return True
    try:
        kernel32 = ctypes.windll.kernel32
        kernel32.SetConsoleOutputCP(65001)
        handle = kernel32.GetStdHandle(-11)
        if handle in (0, -1):
            return False
        mode = ctypes.c_uint32()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        if not (mode.value & 0x0004):
            kernel32.SetConsoleMode(handle, mode.value | 0x0004)
        return True
    except Exception:
        return False


class Palette:
    OBSIDIAN_DARK = (20, 13, 32)
    OBSIDIAN_MID = (42, 24, 68)
    OBSIDIAN_EDGE = (74, 38, 122)
    CRYING_DEEP = (123, 44, 191)
    CRYING_GLOW = (168, 85, 247)
    CRYING_BRIGHT = (216, 150, 255)
    TEAR_CORE = (245, 215, 255)
    SOUL_CYAN = (94, 234, 212)
    EMERALD = (74, 222, 128)
    AMBER = (251, 191, 36)
    CRIMSON = (251, 113, 133)
    TEXT = (233, 226, 245)
    MUTED = (138, 125, 160)


_VT_READY = _enable_windows_ansi()


def colors_enabled() -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    return _VT_READY and hasattr(sys.stdout, "isatty") and sys.stdout.isatty()


def fg(rgb: Tuple[int, int, int], text: str, bold: bool = False) -> str:
    if not colors_enabled():
        return text
    r, g, b = rgb
    weight = "1;" if bold else ""
    return f"\x1b[{weight}38;2;{r};{g};{b}m{text}\x1b[0m"


def fg_bg(fg_rgb: Tuple[int, int, int], bg_rgb: Tuple[int, int, int], text: str) -> str:
    if not colors_enabled():
        return text
    fr, fg_g, fb = fg_rgb
    br, bg_g, bb = bg_rgb
    return f"\x1b[38;2;{fr};{fg_g};{fb};48;2;{br};{bg_g};{bb}m{text}\x1b[0m"


def gradient_text(text: str, stops: Sequence[Tuple[int, int, int]], bold: bool = True) -> str:
    if not colors_enabled() or not text:
        return text
    n = len(text)
    if n == 1 or len(stops) < 2:
        return fg(stops[0], text, bold=bold)
    out: List[str] = []
    weight = "1;" if bold else ""
    segs = len(stops) - 1
    for i, ch in enumerate(text):
        if ch == " ":
            out.append(" ")
            continue
        pos = (i / max(1, n - 1)) * segs
        idx = min(int(pos), segs - 1)
        t = pos - idx
        c0, c1 = stops[idx], stops[idx + 1]
        r = int(c0[0] + (c1[0] - c0[0]) * t)
        g = int(c0[1] + (c1[1] - c0[1]) * t)
        b = int(c0[2] + (c1[2] - c0[2]) * t)
        out.append(f"\x1b[{weight}38;2;{r};{g};{b}m{ch}")
    out.append("\x1b[0m")
    return "".join(out)


_BLOCK_PIXELS: Tuple[Tuple[Tuple[int, int, int], ...], ...] = (
    (
        Palette.OBSIDIAN_DARK, Palette.OBSIDIAN_MID, Palette.CRYING_DEEP, Palette.OBSIDIAN_DARK,
        Palette.OBSIDIAN_MID, Palette.OBSIDIAN_DARK, Palette.CRYING_GLOW, Palette.OBSIDIAN_DARK,
    ),
    (
        Palette.OBSIDIAN_MID, Palette.CRYING_GLOW, Palette.TEAR_CORE, Palette.CRYING_DEEP,
        Palette.OBSIDIAN_DARK, Palette.CRYING_DEEP, Palette.CRYING_BRIGHT, Palette.OBSIDIAN_MID,
    ),
    (
        Palette.OBSIDIAN_DARK, Palette.OBSIDIAN_MID, Palette.CRYING_GLOW, Palette.OBSIDIAN_MID,
        Palette.CRYING_DEEP, Palette.OBSIDIAN_MID, Palette.OBSIDIAN_DARK, Palette.OBSIDIAN_DARK,
    ),
    (
        Palette.CRYING_DEEP, Palette.OBSIDIAN_DARK, Palette.OBSIDIAN_DARK, Palette.CRYING_GLOW,
        Palette.TEAR_CORE, Palette.CRYING_GLOW, Palette.OBSIDIAN_MID, Palette.CRYING_DEEP,
    ),
    (
        Palette.CRYING_BRIGHT, Palette.CRYING_DEEP, Palette.OBSIDIAN_MID, Palette.OBSIDIAN_DARK,
        Palette.CRYING_DEEP, Palette.OBSIDIAN_DARK, Palette.CRYING_GLOW, Palette.CRYING_BRIGHT,
    ),
    (
        Palette.OBSIDIAN_DARK, Palette.OBSIDIAN_MID, Palette.CRYING_DEEP, Palette.OBSIDIAN_MID,
        Palette.OBSIDIAN_DARK, Palette.OBSIDIAN_MID, Palette.TEAR_CORE, Palette.CRYING_DEEP,
    ),
    (
        Palette.OBSIDIAN_MID, Palette.CRYING_GLOW, Palette.CRYING_BRIGHT, Palette.OBSIDIAN_DARK,
        Palette.CRYING_GLOW, Palette.OBSIDIAN_DARK, Palette.OBSIDIAN_MID, Palette.OBSIDIAN_DARK,
    ),
    (
        Palette.OBSIDIAN_DARK, Palette.OBSIDIAN_DARK, Palette.CRYING_DEEP, Palette.OBSIDIAN_MID,
        Palette.OBSIDIAN_MID, Palette.CRYING_DEEP, Palette.OBSIDIAN_DARK, Palette.OBSIDIAN_MID,
    ),
)


def render_block_icon() -> List[str]:
    if not colors_enabled():
        return [
            "  +--------+  ",
            "  |::.##.::|  ",
            "  |.##..##.|  ",
            "  +--------+  ",
        ]
    rows: List[str] = []
    for y in range(0, 8, 2):
        top_row = _BLOCK_PIXELS[y]
        bot_row = _BLOCK_PIXELS[y + 1]
        line_parts = ["  "]
        for x in range(8):
            line_parts.append(fg_bg(top_row[x], bot_row[x], "▀") + fg_bg(top_row[x], bot_row[x], "▀"))
        rows.append("".join(line_parts))
    return rows


def render_banner(version: str) -> str:
    icon = render_block_icon()
    title_stops = (Palette.CRYING_DEEP, Palette.CRYING_GLOW, Palette.CRYING_BRIGHT, Palette.TEAR_CORE)
    title = gradient_text("CRYING OBSIDIAN", title_stops, bold=True)
    ver_badge = fg(Palette.SOUL_CYAN, f"v{version}", bold=True)
    sub1 = fg(Palette.TEXT, "Minecraft Bedrock Script API & QuickJS Protection Suite")
    sub2 = fg(Palette.MUTED, "Custom AST Bundler  •  Polymorphic Ciphers  •  Rolling-Key Hybrid VM")
    rule = gradient_text("━" * 58, (Palette.OBSIDIAN_EDGE, Palette.CRYING_GLOW, Palette.OBSIDIAN_EDGE), bold=False)

    lines = [
        "",
        f"{icon[0]}   {title}  {ver_badge}",
        f"{icon[1]}   {sub1}",
        f"{icon[2]}   {sub2}",
        f"{icon[3]}   {rule}",
        "",
    ]
    return "\n".join(lines)


def status_info(msg: str) -> str:
    tag = fg(Palette.CRYING_BRIGHT, "◆", bold=True)
    return f"  {tag} {fg(Palette.TEXT, msg)}"


def status_ok(msg: str) -> str:
    tag = fg(Palette.EMERALD, "✔", bold=True)
    return f"  {tag} {fg(Palette.TEXT, msg)}"


def status_warn(msg: str) -> str:
    tag = fg(Palette.AMBER, "▲", bold=True)
    return f"  {tag} {fg(Palette.AMBER, msg)}"


def status_err(msg: str) -> str:
    tag = fg(Palette.CRIMSON, "✖", bold=True)
    return f"  {tag} {fg(Palette.CRIMSON, msg, bold=True)}"


def prompt_label(question: str, hint: Optional[str] = None) -> str:
    arrow = fg(Palette.CRYING_GLOW, "❯", bold=True)
    q = fg(Palette.TEXT, question, bold=True)
    h = f" {fg(Palette.MUTED, f'({hint})')}" if hint else ""
    return f"  {arrow} {q}{h}: "


def clear_screen() -> None:
    if os.environ.get("NO_CLEAR"):
        return
    if not (hasattr(sys.stdout, "isatty") and sys.stdout.isatty()):
        return
    if _VT_READY:
        sys.stdout.write("\x1b[2J\x1b[3J\x1b[H")
        sys.stdout.flush()
    else:
        os.system("cls" if os.name == "nt" else "clear")


def render_menu_box(heading: str, options: Sequence[Tuple[str, str, str]]) -> str:
    border_c = Palette.OBSIDIAN_EDGE
    key_w = max((len(k) for k, _, _ in options), default=1)
    title_w = max((len(t) for _, t, _ in options), default=6)
    lines: List[str] = []
    hdr = gradient_text(heading, (Palette.CRYING_GLOW, Palette.TEAR_CORE), bold=True)
    lines.append(f"  {fg(border_c, '╭─')} {hdr}")
    for key, title, desc in options:
        badge = fg(Palette.CRYING_BRIGHT, f"[{key.rjust(key_w)}]", bold=True)
        t_str = fg(Palette.TEXT, title.ljust(title_w), bold=True)
        d_str = f" {fg(Palette.MUTED, f'— {desc}')}" if desc else ""
        lines.append(f"  {fg(border_c, '│')}  {badge} {t_str}{d_str}")
    lines.append(f"  {fg(border_c, '╰' + '─' * 58)}")
    return "\n".join(lines)


def render_step_box(heading: str, pairs: Sequence[Tuple[str, str]]) -> str:
    border_c = Palette.OBSIDIAN_EDGE
    key_w = max((len(k) for k, _ in pairs), default=4)
    lines: List[str] = []
    hdr = gradient_text(heading, (Palette.CRYING_GLOW, Palette.TEAR_CORE), bold=True)
    lines.append(f"  {fg(border_c, '╭─')} {hdr}")
    for k, v in pairs:
        k_col = fg(Palette.MUTED, k.ljust(key_w))
        v_col = fg(Palette.SOUL_CYAN if k == "Mode" else Palette.TEXT, v, bold=(k == "Mode"))
        lines.append(f"  {fg(border_c, '│')}  {k_col} : {v_col}")
    lines.append(f"  {fg(border_c, '╰' + '─' * 58)}")
    return "\n".join(lines)


def render_kv_panel(title: str, pairs: Sequence[Tuple[str, str]], accent: Tuple[int, int, int] = Palette.CRYING_GLOW) -> str:
    border_c = Palette.OBSIDIAN_EDGE
    key_w = max((len(k) for k, _ in pairs), default=10)
    raw_w = max(62, max((key_w + len(v) + 7 for _, v in pairs), default=62), len(title) + 8)

    top = f"  {fg(border_c, '╭─')} {gradient_text(title, (accent, Palette.TEAR_CORE), bold=True)} {fg(border_c, '─' * max(2, raw_w - len(title) - 3) + '╮')}"
    rows = [top]
    for k, v in pairs:
        pad = " " * max(1, raw_w - key_w - len(v) - 5)
        k_col = fg(Palette.MUTED, k.ljust(key_w))
        v_col = fg(Palette.TEXT, v, bold=True)
        rows.append(f"  {fg(border_c, '│')}  {k_col} : {v_col}{pad}{fg(border_c, '│')}")
    rows.append(f"  {fg(border_c, '╰' + '─' * raw_w + '╯')}")
    return "\n".join(rows)
