from __future__ import annotations

from typing import List, Optional, Set

from .armor import PackArmorStats
from .parser import JSSyntaxError, parse_js
from .pipeline import LEVEL_NAMES, ObfuscationStats
from .scope import analyze_scopes
from . import ui

_FORBIDDEN_INJECTED_GLOBALS: Set[str] = {
    "window",
    "document",
    "Buffer",
    "process",
    "atob",
    "btoa",
    "require",
    "__dirname",
    "__filename",
}


class VerificationError(Exception):
    pass


def verify_obfuscated_output(obfuscated_js: str, stats: ObfuscationStats) -> List[str]:
    errors: List[str] = []

    try:
        reparsed_program = parse_js(obfuscated_js, filename=f"{stats.filename} (obfuscated)")
    except JSSyntaxError as exc:
        errors.append(f"Syntax error on re-parse: {exc}")
        stats.verified = False
        stats.verify_errors = errors
        return errors

    obf_analysis = analyze_scopes(reparsed_program)
    obf_sig = obf_analysis.signature
    orig_sig = stats.original_signature

    if orig_sig is not None:
        if orig_sig.import_sources != obf_sig.import_sources:
            errors.append(
                f"Import module specifiers changed: expected {orig_sig.import_sources}, got {obf_sig.import_sources}"
            )
        if not stats.namespace_imports_hidden and orig_sig.import_bindings != obf_sig.import_bindings:
            errors.append(
                f"Imported bindings changed: expected {orig_sig.import_bindings}, got {obf_sig.import_bindings}"
            )
        if orig_sig.exported_names != obf_sig.exported_names:
            errors.append(
                f"Exported symbol names changed: expected {sorted(orig_sig.exported_names)}, "
                f"got {sorted(obf_sig.exported_names)}"
            )
        if orig_sig.reexport_sources != obf_sig.reexport_sources:
            errors.append(
                f"Re-export module specifiers changed: expected {orig_sig.reexport_sources}, "
                f"got {obf_sig.reexport_sources}"
            )
        if orig_sig.has_default_export != obf_sig.has_default_export:
            errors.append(
                f"Default export presence changed: expected {orig_sig.has_default_export}, "
                f"got {obf_sig.has_default_export}"
            )

    newly_introduced_globals = obf_analysis.globals_used - stats.original_globals
    forbidden_used = newly_introduced_globals & _FORBIDDEN_INJECTED_GLOBALS
    if forbidden_used:
        errors.append(f"Forbidden non-QuickJS globals injected by transform: {sorted(forbidden_used)}")

    stats.verified = len(errors) == 0
    stats.verify_errors = errors
    return errors


def fmt_bytes(num_bytes: int) -> str:
    if num_bytes < 1024:
        return f"{num_bytes} B"
    if num_bytes < 1024 * 1024:
        return f"{num_bytes / 1024:.1f} KB"
    return f"{num_bytes / (1024 * 1024):.2f} MB"


def format_summary_table(
    stats_list: List[ObfuscationStats],
    output_path: str,
    seed: str,
    level: int,
    vault_path: str = "",
    armor_stats: Optional[PackArmorStats] = None,
) -> str:
    p = ui.Palette
    meta_pairs = [
        ("Protection Level", f"L{level} — {LEVEL_NAMES.get(level, '')}"),
        ("Output Artifact", output_path),
        ("Recovery / Seed Key", seed),
        ("Modules Compiled", str(len(stats_list))),
    ]
    if armor_stats is not None and armor_stats.enabled:
        armor_parts = armor_stats.summary_parts()
        if armor_parts:
            meta_pairs.append(("Pack Armor", "  •  ".join(armor_parts)))
    if vault_path:
        meta_pairs.append(("Encrypted Vault", vault_path))

    lines: List[str] = [ui.render_kv_panel("Encryption Complete", meta_pairs, accent=p.CRYING_GLOW)]
    if not stats_list:
        return "\n".join(lines)
    lines.append("")

    headers = ["Script Target", "Lvl", "Size (Orig -> Out)", "Strings", "Fns", "VM Bytecode", "Verify"]
    raw_rows: List[List[str]] = []
    ver_states: List[str] = []

    for st in stats_list:
        label = st.filename
        if st.bundled_modules > 1:
            label = f"{label} ({st.bundled_modules} bundled)"
        fname = label if len(label) <= 38 else ("..." + label[-35:])
        size_col = f"{fmt_bytes(st.original_size)} -> {fmt_bytes(st.obfuscated_size)}"
        if st.level == 5:
            vm_part_tag = f", {st.vm_partitions} VMs" if st.vm_partitions > 1 else ""
            vm_col = f"{st.vm_instructions_emitted} ops ({st.vm_functions_compiled} fn{vm_part_tag})"
        else:
            vm_col = "—"
        ver_col = "SKIP" if st.verified is None else ("PASS" if st.verified else "FAIL")
        ver_states.append(ver_col)
        raw_rows.append([
            fname,
            f"L{st.level}",
            size_col,
            str(st.strings_encrypted),
            str(st.functions_mangled),
            vm_col,
            ver_col,
        ])

    col_w = [
        max(len(headers[i]), max((len(r[i]) for r in raw_rows), default=0))
        for i in range(len(headers))
    ]

    bdr = p.OBSIDIAN_EDGE
    top_border = "  " + ui.fg(bdr, "╭─" + "─┬─".join("─" * w for w in col_w) + "─╮")
    mid_border = "  " + ui.fg(bdr, "├─" + "─┼─".join("─" * w for w in col_w) + "─┤")
    bot_border = "  " + ui.fg(bdr, "╰─" + "─┴─".join("─" * w for w in col_w) + "─╯")
    pipe = ui.fg(bdr, "│")

    hdr_cells = [ui.fg(p.CRYING_BRIGHT, headers[i].ljust(col_w[i]), bold=True) for i in range(len(headers))]
    lines.append(top_border)
    lines.append(f"  {pipe} " + f" {pipe} ".join(hdr_cells) + f" {pipe}")
    lines.append(mid_border)

    for row_idx, r in enumerate(raw_rows):
        v_state = ver_states[row_idx]
        if v_state == "PASS":
            v_color = p.EMERALD
        elif v_state == "FAIL":
            v_color = p.CRIMSON
        else:
            v_color = p.MUTED

        styled_cells = [
            ui.fg(p.TEXT, r[0].ljust(col_w[0])),
            ui.fg(p.CRYING_GLOW, r[1].ljust(col_w[1]), bold=True),
            ui.fg(p.SOUL_CYAN, r[2].ljust(col_w[2])),
            ui.fg(p.TEXT, r[3].ljust(col_w[3])),
            ui.fg(p.TEXT, r[4].ljust(col_w[4])),
            ui.fg(p.TEAR_CORE, r[5].ljust(col_w[5])),
            ui.fg(v_color, r[6].ljust(col_w[6]), bold=True),
        ]
        lines.append(f"  {pipe} " + f" {pipe} ".join(styled_cells) + f" {pipe}")

    lines.append(bot_border)

    for st in stats_list:
        if st.verify_errors:
            lines.append(ui.status_err(f"Verification errors in {st.filename}:"))
            for err in st.verify_errors:
                lines.append(f"      - {err}")

    return "\n".join(lines)
