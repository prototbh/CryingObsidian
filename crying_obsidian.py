from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import List, Optional, Sequence, Set, Tuple

from crying_obsidian import __version__
from crying_obsidian.armor import PackArmorStats
from crying_obsidian.detector import detect_target, format_detection_report
from crying_obsidian.packager import decrypt_target, process_target, strip_drag_and_drop_path
from crying_obsidian.pipeline import LEVEL_NAMES
from crying_obsidian import ui
from crying_obsidian.vault import VaultDecryptionError, find_local_vault
from crying_obsidian.verifier import VerificationError, fmt_bytes, format_summary_table

_MODE_CHOICES: Tuple[Tuple[str, str, str], ...] = (
    ("1", "Encrypt", "Obfuscate & virtualize .mcpack, .mcaddon, or .js"),
    ("2", "Decrypt", "Restore original pack or script with recovery key"),
    ("3", "Detect", "Forensic scan to check if a pack or script uses CryingObsidian"),
    ("Q", "Quit", "Exit CryingObsidian"),
)

_LEVEL_CHOICES: Tuple[Tuple[str, str, str], ...] = tuple(
    (str(k), f"Level {k}", desc) for k, desc in LEVEL_NAMES.items()
)


def _draw_step(card: str = "", notice: str = "") -> None:
    ui.clear_screen()
    print(ui.render_banner(__version__))
    if card:
        print(card)
        print()
    if notice:
        print(notice)
        print()


def _prompt_file(prompt_text: str, heading: str, info_pairs: Sequence[Tuple[str, str]]) -> str:
    notice = ""
    card = ui.render_step_box(heading, info_pairs)
    while True:
        _draw_step(card=card, notice=notice)
        raw = input(ui.prompt_label(prompt_text, "drag & drop"))
        cleaned = strip_drag_and_drop_path(raw)
        if not cleaned:
            notice = ""
            continue
        if not Path(cleaned).is_file():
            notice = ui.status_err(f"File not found: {cleaned}")
            continue
        return cleaned


def _run_interactive_session(
    preset_mode: Optional[str] = None,
    preset_input: Optional[str] = None,
    preset_level: Optional[int] = None,
    preset_seed: Optional[str] = None,
) -> int:
    mode = preset_mode
    notice = ""
    mode_card = ui.render_menu_box("Select Mode", _MODE_CHOICES)
    while mode is None:
        _draw_step(card=mode_card, notice=notice)
        choice = input(ui.prompt_label("Mode", "1 = Encrypt, 2 = Decrypt, 3 = Detect")).strip().lower()
        if choice in ("1", "e", "enc", "encrypt", ""):
            mode = "encrypt"
        elif choice in ("2", "d", "dec", "decrypt"):
            mode = "decrypt"
        elif choice in ("3", "det", "detect", "scan"):
            mode = "detect"
        elif choice in ("q", "quit", "exit"):
            ui.clear_screen()
            return 0
        else:
            notice = ui.status_warn("Enter 1 for Encrypt, 2 for Decrypt, 3 for Detect, or Q to quit.")

    if mode == "detect":
        in_path = preset_input or _prompt_file(
            "Target path",
            "Detect Target",
            (
                ("Mode", "Detect"),
                ("Accepts", ".mcpack, .mcaddon, .zip, .js, or .covault"),
            ),
        )
        scan_card = ui.render_step_box(
            "Forensic Analysis",
            (
                ("Mode", "Detect"),
                ("Target", Path(in_path).name),
            ),
        )
        _draw_step(card=scan_card, notice=ui.status_info("Running multi-layer AST, subspace & archive forensics..."))
        try:
            report = detect_target(in_path)
        except (FileNotFoundError, ValueError) as exc:
            _draw_step(card=scan_card)
            print(ui.status_err(str(exc)), file=sys.stderr)
            return 1

        _draw_step()
        print(format_detection_report(report))
        return 0

    if mode == "decrypt":
        in_path = preset_input or _prompt_file(
            "Encrypted path",
            "Decrypt Target",
            (
                ("Mode", "Decrypt"),
                ("Accepts", ".mcpack, .mcaddon, .js, or .covault"),
            ),
        )
        unlock_card = ui.render_step_box(
            "Unlock Vault",
            (
                ("Mode", "Decrypt"),
                ("Target", Path(in_path).name),
            ),
        )
        key = (preset_seed or "").strip()
        notice = ""
        while not key:
            _draw_step(card=unlock_card, notice=notice)
            key = input(ui.prompt_label("Recovery key")).strip()
            if not key:
                notice = ui.status_warn("Recovery key cannot be empty.")

        _draw_step(card=unlock_card, notice=ui.status_info("Verifying HMAC-SHA256 & decrypting vault..."))
        try:
            out_path, size_b = decrypt_target(in_path, secret_key=key)
        except (VaultDecryptionError, FileNotFoundError, ValueError) as exc:
            _draw_step(card=unlock_card)
            print(ui.status_err(str(exc)), file=sys.stderr)
            return 1

        _draw_step()
        print(ui.render_kv_panel(
            "Decryption Complete",
            (
                ("Source Input", str(Path(in_path).resolve())),
                ("Restored File", str(out_path)),
                ("Restored Size", fmt_bytes(size_b)),
                ("Integrity Check", "HMAC-SHA256 Verified"),
            ),
            accent=ui.Palette.EMERALD,
        ))
        return 0

    in_path = preset_input or _prompt_file(
        "Input path",
        "Encrypt Target",
        (
            ("Mode", "Encrypt"),
            ("Accepts", ".mcpack, .mcaddon, or standalone .js"),
        ),
    )

    level = preset_level
    notice = ""
    lvl_card = ui.render_menu_box(
        f"Select Protection Level  •  {Path(in_path).name}",
        _LEVEL_CHOICES,
    )
    while level is None:
        _draw_step(card=lvl_card, notice=notice)
        raw_lvl = input(ui.prompt_label("Level", "1-5, default 5")).strip()
        if raw_lvl == "":
            level = 5
        elif raw_lvl in ("1", "2", "3", "4", "5"):
            level = int(raw_lvl)
        else:
            notice = ui.status_warn("Choose a level from 1 to 5.")

    key_card = ui.render_step_box(
        "Recovery & Build Key",
        (
            ("Mode", "Encrypt"),
            ("Target", Path(in_path).name),
            ("Level", f"L{level} — {LEVEL_NAMES[level]}"),
        ),
    )
    seed = preset_seed
    if seed is None:
        _draw_step(card=key_card)
        raw_seed = input(ui.prompt_label("Recovery key", "Enter for random 128-bit key")).strip()
        seed = raw_seed if raw_seed else None

    _draw_step(card=key_card, notice=ui.status_info(f"Compiling Level {level} ({LEVEL_NAMES[level]})..."))
    armor_stats = PackArmorStats()

    try:
        out_path, canonical_seed, stats_list = process_target(
            input_path=in_path,
            level=level,
            seed=seed,
            verify=True,
            save_vault=True,
            armor_stats_out=armor_stats,
        )
    except VerificationError as exc:
        _draw_step(card=key_card)
        print(ui.status_err(f"Verification failed: {exc}"), file=sys.stderr)
        return 2
    except Exception as exc:
        _draw_step(card=key_card)
        print(ui.status_err(str(exc)), file=sys.stderr)
        return 1

    _draw_step()
    if not stats_list and not armor_stats.summary_parts():
        print(ui.status_warn(f"No scripts/*.js or protectable pack assets found in '{in_path}'. Repacked to: {out_path}"))
        return 0

    v_file = find_local_vault(out_path.read_bytes())
    print(format_summary_table(
        stats_list,
        str(out_path),
        canonical_seed,
        level,
        str(v_file) if v_file else "",
        armor_stats=armor_stats,
    ))
    return 0


def _add_encrypt_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("input", nargs="?", help="Input .mcpack, .mcaddon, or standalone .js file")
    p.add_argument("-l", "--level", type=int, choices=[1, 2, 3, 4, 5], default=None, help="Protection level (1..5)")
    p.add_argument("-s", "--seed", type=str, default=None, help="Deterministic build & recovery key")
    p.add_argument("-o", "--output", type=str, default=None, help="Custom output file path")
    p.add_argument("--bundle", dest="bundle", action="store_true", default=None, help="Bundle multi-file ES modules")
    p.add_argument("--no-bundle", dest="bundle", action="store_false", help="Keep scripts/*.js separate")
    p.add_argument("--no-armor", action="store_true", help="Disable non-JS pack armor (.tga + troll .png, ui/*.colock, JSON scrambling)")
    p.add_argument("--no-anti-beautify", action="store_true", help="Disable VM anti-beautify key binding")
    p.add_argument("--pack-key", type=str, default=None, help="External runtime world secret key (never stored in pack)")
    p.add_argument("--key-prop", type=str, default="co:pack_key", help="World dynamic property ID for --pack-key")
    p.add_argument("--embed-vault", action="store_true", help="Embed encrypted ChaCha20-HMAC recovery vault in output")
    p.add_argument("--no-vault", action="store_true", help="Do not save local encrypted recovery vault")
    p.add_argument("--verify", action="store_true", help="Verify AST syntax and ES module boundaries")
    p.add_argument("--hot-functions", type=str, default="", help="Comma-separated Fast-Tier function names")
    p.add_argument("-i", "--interactive", action="store_true", help="Launch interactive TUI prompt")


def _run_encrypt_cli(args: argparse.Namespace) -> int:
    if args.interactive or args.input is None:
        return _run_interactive_session("encrypt", args.input, args.level, args.seed)

    if args.level is None:
        if sys.stdin.isatty():
            return _run_interactive_session("encrypt", args.input, None, args.seed)
        level = 5
    else:
        level = args.level

    hot_fns: Set[str] = {fn.strip() for fn in args.hot_functions.split(",") if fn.strip()}
    armor_stats = PackArmorStats()

    try:
        out_path, canonical_seed, stats_list = process_target(
            input_path=args.input,
            level=level,
            seed=args.seed,
            output_path=args.output,
            verify=args.verify,
            hot_function_names=hot_fns,
            bundle=args.bundle,
            pack_armor=not args.no_armor,
            anti_beautify=not args.no_anti_beautify,
            pack_key=args.pack_key,
            key_prop=args.key_prop,
            save_vault=not args.no_vault,
            embed_vault=args.embed_vault,
            armor_stats_out=armor_stats,
        )
    except VerificationError as exc:
        print(ui.status_err(f"Verification failed: {exc}"), file=sys.stderr)
        return 2
    except Exception as exc:
        print(ui.status_err(str(exc)), file=sys.stderr)
        return 1

    if not stats_list and not armor_stats.summary_parts():
        print(ui.status_warn(f"No scripts/*.js or protectable pack assets found in '{args.input}'. Repacked to: {out_path}"))
    else:
        v_file = None if args.no_vault else find_local_vault(out_path.read_bytes())
        print(format_summary_table(
            stats_list,
            str(out_path),
            canonical_seed,
            level,
            str(v_file) if v_file else "",
            armor_stats=armor_stats,
        ))
    return 0


def _run_decrypt_cli(args: argparse.Namespace) -> int:
    if args.input is None or not args.key:
        if sys.stdin.isatty():
            return _run_interactive_session("decrypt", args.input, None, args.key)
        print(ui.status_err("decrypt requires an input path and --key <RECOVERY_KEY>."), file=sys.stderr)
        return 1

    try:
        out_path, size_b = decrypt_target(args.input, secret_key=args.key, output_path=args.output)
    except (VaultDecryptionError, FileNotFoundError, ValueError) as exc:
        print(ui.status_err(str(exc)), file=sys.stderr)
        return 1

    print(ui.render_kv_panel(
        "Decryption Complete",
        (
            ("Source Input", str(Path(strip_drag_and_drop_path(args.input)).resolve())),
            ("Restored File", str(out_path)),
            ("Restored Size", fmt_bytes(size_b)),
            ("Integrity Check", "HMAC-SHA256 Verified"),
        ),
        accent=ui.Palette.EMERALD,
    ))
    return 0


def _run_detect_cli(args: argparse.Namespace) -> int:
    if args.input is None:
        if sys.stdin.isatty():
            return _run_interactive_session("detect", None, None, None)
        print(ui.status_err("detect requires an input path."), file=sys.stderr)
        return 1

    try:
        report = detect_target(args.input)
    except (FileNotFoundError, ValueError) as exc:
        print(ui.status_err(str(exc)), file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(format_detection_report(report))
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    raw_args = list(sys.argv[1:] if argv is None else argv)

    if not raw_args:
        try:
            return _run_interactive_session()
        except (EOFError, KeyboardInterrupt):
            print("\n" + ui.status_warn("Cancelled."))
            return 1

    first = raw_args[0]

    if first in ("-v", "--version"):
        print(f"CryingObsidian {__version__}")
        return 0

    if first in ("-i", "--interactive") and len(raw_args) == 1:
        try:
            return _run_interactive_session()
        except (EOFError, KeyboardInterrupt):
            print("\n" + ui.status_warn("Cancelled."))
            return 1

    if first in ("-h", "--help"):
        print(ui.render_banner(__version__))
        root = argparse.ArgumentParser(
            prog="crying_obsidian.py",
            description="CryingObsidian — Minecraft Bedrock (.mcpack / .mcaddon / .js) QuickJS Protection CLI",
        )
        sub = root.add_subparsers(dest="command", metavar="{encrypt,decrypt,detect}")
        enc_p = sub.add_parser("encrypt", help="Encrypt, bundle, and virtualize a pack or JS module")
        _add_encrypt_args(enc_p)
        dec_p = sub.add_parser("decrypt", help="Decrypt and restore an artifact using its recovery key")
        dec_p.add_argument("input", nargs="?", help="Encrypted .mcpack, .mcaddon, .js, or .covault file")
        dec_p.add_argument("-k", "--key", type=str, default=None, help="Recovery / Build key")
        dec_p.add_argument("-o", "--output", type=str, default=None, help="Custom output path")
        det_p = sub.add_parser("detect", help="Forensically detect if a pack or script uses CryingObsidian")
        det_p.add_argument("input", nargs="?", help="Target .mcpack, .mcaddon, .zip, .js, or .covault file")
        det_p.add_argument("--json", action="store_true", help="Emit machine-readable JSON forensic report")
        root.print_help()
        return 0

    if first == "detect":
        det_parser = argparse.ArgumentParser(prog="crying_obsidian.py detect")
        det_parser.add_argument("input", nargs="?", help="Target .mcpack, .mcaddon, .zip, .js, or .covault file")
        det_parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON forensic report")
        try:
            return _run_detect_cli(det_parser.parse_args(raw_args[1:]))
        except (EOFError, KeyboardInterrupt):
            print("\n" + ui.status_warn("Cancelled."))
            return 1

    if first == "decrypt":
        dec_parser = argparse.ArgumentParser(prog="crying_obsidian.py decrypt")
        dec_parser.add_argument("input", nargs="?", help="Encrypted .mcpack, .mcaddon, .js, or .covault file")
        dec_parser.add_argument("-k", "--key", type=str, default=None, help="Recovery / Build key")
        dec_parser.add_argument("-o", "--output", type=str, default=None, help="Custom output path")
        try:
            return _run_decrypt_cli(dec_parser.parse_args(raw_args[1:]))
        except (EOFError, KeyboardInterrupt):
            print("\n" + ui.status_warn("Cancelled."))
            return 1

    enc_argv = raw_args[1:] if first == "encrypt" else raw_args
    enc_parser = argparse.ArgumentParser(prog="crying_obsidian.py encrypt")
    _add_encrypt_args(enc_parser)
    try:
        return _run_encrypt_cli(enc_parser.parse_args(enc_argv))
    except (EOFError, KeyboardInterrupt):
        print("\n" + ui.status_warn("Cancelled."))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
