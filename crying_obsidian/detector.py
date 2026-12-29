from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import io
from pathlib import Path, PurePosixPath
import re
import struct
from typing import Any, Dict, List, Optional, Set, Tuple
import zipfile

from . import ast_nodes as ast
from .armor import (
    _HOMOGLYPH_JSON_DIRS,
    build_crying_obsidian_troll_png,
    detect_pack_roots,
    parse_jsonc_bytes,
    split_pack_root,
)
from .packager import is_scripts_js_entry, strip_drag_and_drop_path
from .parser import parse_js
from .pipeline import LEVEL_NAMES
from .rng import (
    JS_RESERVED_WORDS,
    is_co_tagged_identifier,
    is_co_tagged_rp_symbol,
    is_co_tagged_u32,
)
from . import ui
from .vault import EMBEDDED_VAULT_ENTRY, VAULT_MAGIC, find_local_vault, is_vault_blob

_ARCHIVE_EXTS = {".mcpack", ".mcaddon", ".zip"}

_COMMON_GLOBALS: Set[str] = {
    "Array", "Boolean", "Date", "Error", "Function", "JSON", "Map", "Math",
    "Number", "Object", "Promise", "Proxy", "Reflect", "RegExp", "Set",
    "String", "Symbol", "TypeError", "RangeError", "SyntaxError",
    "Uint8Array", "Uint16Array", "Uint32Array", "Int32Array", "Float64Array",
    "ArrayBuffer", "DataView", "console", "globalThis", "parseInt", "parseFloat",
    "isNaN", "isFinite", "encodeURIComponent", "decodeURIComponent",
    "setTimeout", "clearTimeout", "setInterval", "clearInterval",
    "world", "system", "Player", "ActionFormData", "ModalFormData", "MessageFormData",
    "length", "name", "prototype", "call", "apply", "bind", "toString", "indexOf",
    "slice", "splice", "push", "pop", "join", "map", "charCodeAt", "fromCharCode",
    "imul", "keys", "assign", "defineProperty", "iterator", "next", "done", "value",
    "BYTES_PER_ELEMENT",
}

_RP_MOLANG_TOKEN_RE = re.compile(
    r"(?:geometry|animation|controller\.animation|controller\.render|v|variable)\.([a-z0-9_]{6,})\b",
    re.IGNORECASE,
)
_RP_PARTICLE_ID_RE = re.compile(r"^([a-z0-9_]{5,}):([a-z0-9_]{6,})$")


@dataclass
class DetectionSignal:
    flag_id: str
    title: str
    matched: bool
    weight: int
    evidence: str


@dataclass
class DetectionReport:
    target_path: str
    target_kind: str
    detected: bool
    confidence: int
    matched_flags: int
    total_flags: int
    estimated_level: Optional[int]
    vm_partitions_detected: int
    pack_armor_detected: bool
    identifiers_appeared_scrubbed: bool
    verdict_label: str
    js_files_scanned: int
    signals: List[DetectionSignal] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target_path": self.target_path,
            "target_kind": self.target_kind,
            "detected": self.detected,
            "confidence": self.confidence,
            "matched_flags": self.matched_flags,
            "total_flags": self.total_flags,
            "estimated_level": self.estimated_level,
            "estimated_level_name": LEVEL_NAMES.get(self.estimated_level, "") if self.estimated_level else None,
            "vm_partitions_detected": self.vm_partitions_detected,
            "pack_armor_detected": self.pack_armor_detected,
            "identifiers_scrubbed": self.identifiers_appeared_scrubbed,
            "verdict": self.verdict_label,
            "js_files_scanned": self.js_files_scanned,
            "signals": [
                {
                    "flag_id": s.flag_id,
                    "title": s.title,
                    "matched": s.matched,
                    "weight": s.weight,
                    "evidence": s.evidence,
                }
                for s in self.signals
            ],
        }


@dataclass
class _JSForensicSummary:
    files_parsed: int = 0
    total_bound_idents: int = 0
    tagged_bound_idents: int = 0
    total_large_u32: int = 0
    tagged_large_u32: int = 0
    keybind_circuits: int = 0
    dual_utf16_decoders: int = 0
    custom64_unpackers: int = 0
    hex_pair_unpackers: int = 0
    key_schedule_loops: int = 0
    vm_dispatch_cores: int = 0
    max_vm_switch_cases: int = 0
    sbox_256_builders: int = 0
    nested_cff_loops: int = 0
    masked_trampolines: int = 0
    cloaked_mc_namespaces: int = 0
    bracket_indirections: int = 0
    anti_beautify_circuits: int = 0
    anti_hook_circuits: int = 0


@dataclass
class _ArchiveForensicSummary:
    is_archive: bool = False
    tga_32_valid: int = 0
    tga_png_shadow_pairs: int = 0
    troll_png_exact_matches: int = 0
    colock_script_decoys: int = 0
    colock_magic_matches: int = 0
    ui_colock_entries: int = 0
    tagged_json_filenames: int = 0
    total_dir_jsons: int = 0
    tagged_rp_molang_symbols: int = 0
    embedded_covault: bool = False
    local_covault_match: bool = False
    direct_covault_file: bool = False


def _collect_bound_identifiers_from_ast(prog: ast.Program) -> Set[str]:
    found: Set[str] = set()

    def _add(name: str) -> None:
        if len(name) >= 3 and name not in JS_RESERVED_WORDS and name not in _COMMON_GLOBALS:
            found.add(name)

    for node in ast.walk_ast(prog):
        if isinstance(node, ast.VariableDeclarator):
            for sub in ast.walk_ast(node.id):
                if isinstance(sub, ast.Identifier):
                    _add(sub.name)
        elif isinstance(node, (ast.FunctionDeclaration, ast.FunctionExpression)):
            if node.id is not None:
                _add(node.id.name)
            for p in node.params:
                for sub in ast.walk_ast(p):
                    if isinstance(sub, ast.Identifier):
                        _add(sub.name)
        elif isinstance(node, ast.ArrowFunctionExpression):
            for p in node.params:
                for sub in ast.walk_ast(p):
                    if isinstance(sub, ast.Identifier):
                        _add(sub.name)
        elif isinstance(node, ast.ImportNamespaceSpecifier):
            _add(node.local.name)
        elif isinstance(node, ast.Property) and not node.computed and isinstance(node.key, ast.Identifier):
            _add(node.key.name)
        elif isinstance(node, ast.CatchClause) and node.param is not None:
            for sub in ast.walk_ast(node.param):
                if isinstance(sub, ast.Identifier):
                    _add(sub.name)
    return found


def _node_has_call_to_prop_or_alias(root: ast.Node, prop_name: str, aliases: Set[str]) -> bool:
    for n in ast.walk_ast(root):
        if isinstance(n, ast.CallExpression):
            if isinstance(n.callee, ast.Identifier) and n.callee.name in aliases:
                return True
            if isinstance(n.callee, ast.MemberExpression):
                if not n.callee.computed and isinstance(n.callee.property, ast.Identifier):
                    if n.callee.property.name == prop_name:
                        return True
    return False


def _is_dual_width_utf16_if(node: ast.Node, fcc_aliases: Optional[Set[str]] = None) -> bool:
    if not isinstance(node, ast.IfStatement) or node.alternate is None:
        return False
    t = node.test
    if not (isinstance(t, ast.BinaryExpression) and t.operator == "==="):
        return False
    zero_check = (
        (isinstance(t.right, ast.NumericLiteral) and t.right.value == 0 and isinstance(t.left, ast.MemberExpression))
        or (isinstance(t.left, ast.NumericLiteral) and t.left.value == 0 and isinstance(t.right, ast.MemberExpression))
    )
    if not zero_check:
        return False
    alias_set = fcc_aliases or set()
    if not (
        _node_has_call_to_prop_or_alias(node.consequent, "fromCharCode", alias_set)
        and _node_has_call_to_prop_or_alias(node.alternate, "fromCharCode", alias_set)
    ):
        return False
    has_shift_8 = any(
        isinstance(sub, ast.BinaryExpression)
        and sub.operator == "<<"
        and isinstance(sub.right, ast.NumericLiteral)
        and sub.right.value == 8
        for sub in ast.walk_ast(node.alternate)
    )
    return has_shift_8


def _is_vm_core_function(fn_node: ast.Node) -> Optional[int]:
    for outer_for in ast.walk_ast(fn_node):
        if isinstance(outer_for, ast.ForStatement) and outer_for.test is None:
            for try_stmt in ast.walk_ast(outer_for.body):
                if isinstance(try_stmt, ast.TryStatement) and try_stmt.handler is not None:
                    for inner_for in ast.walk_ast(try_stmt.block):
                        if isinstance(inner_for, ast.ForStatement) and inner_for.test is None:
                            for sw in ast.walk_ast(inner_for.body):
                                if isinstance(sw, ast.SwitchStatement) and len(sw.cases) >= 100:
                                    return len(sw.cases)
    return None


def _analyze_js_source(source: str, filename: str, acc: _JSForensicSummary) -> None:
    try:
        prog = parse_js(source, filename=filename)
    except Exception:
        return

    acc.files_parsed += 1

    bound_idents = _collect_bound_identifiers_from_ast(prog)
    acc.total_bound_idents += len(bound_idents)
    acc.tagged_bound_idents += sum(1 for nm in bound_idents if is_co_tagged_identifier(nm))

    unique_u32: Set[int] = set()
    saw_dot_name = False
    saw_for_in = False
    saw_char_code_at = False
    saw_imul = False
    saw_tostring_call = False
    saw_ushr_8 = False
    saw_index_of = False
    arity_xor_hits = 0

    fcc_aliases: Set[str] = set()
    for node in ast.walk_ast(prog):
        if (
            isinstance(node, ast.VariableDeclarator)
            and isinstance(node.id, ast.Identifier)
            and isinstance(node.init, ast.MemberExpression)
            and not node.init.computed
            and isinstance(node.init.property, ast.Identifier)
            and node.init.property.name == "fromCharCode"
        ):
            fcc_aliases.add(node.id.name)

    for stmt in prog.body:
        if isinstance(stmt, ast.ImportDeclaration) and stmt.source.value.startswith("@minecraft/"):
            if len(stmt.specifiers) == 1 and isinstance(stmt.specifiers[0], ast.ImportNamespaceSpecifier):
                acc.cloaked_mc_namespaces += 1

    for node in ast.walk_ast(prog):
        if isinstance(node, ast.NumericLiteral) and node.is_int:
            iv = int(node.value)
            if 0x10000 <= iv <= 0xFFFFFFFF:
                unique_u32.add(iv)

        elif isinstance(node, (ast.FunctionDeclaration, ast.FunctionExpression, ast.ArrowFunctionExpression)):
            vm_cases = _is_vm_core_function(node)
            if vm_cases is not None:
                acc.vm_dispatch_cores += 1
                if vm_cases > acc.max_vm_switch_cases:
                    acc.max_vm_switch_cases = vm_cases

            has_dual_u16 = any(_is_dual_width_utf16_if(sub, fcc_aliases) for sub in ast.walk_ast(node))
            if has_dual_u16:
                acc.dual_utf16_decoders += 1
            has_shl_6 = any(
                isinstance(sub, ast.BinaryExpression)
                and sub.operator == "<<"
                and isinstance(sub.right, ast.NumericLiteral)
                and sub.right.value == 6
                for sub in ast.walk_ast(node)
            )
            has_parseint_16 = any(
                isinstance(sub, ast.CallExpression)
                and isinstance(sub.callee, ast.Identifier)
                and sub.callee.name == "parseInt"
                and len(sub.arguments) == 2
                and isinstance(sub.arguments[1], ast.NumericLiteral)
                and sub.arguments[1].value == 16
                for sub in ast.walk_ast(node)
            )
            if has_shl_6 and (has_dual_u16 or vm_cases is None):
                if has_dual_u16:
                    acc.custom64_unpackers += 1
            if has_dual_u16 and has_parseint_16:
                acc.hex_pair_unpackers += 1

            if vm_cases is None and isinstance(node.body, ast.BlockStatement):
                switches_in_fn = [
                    sub for sub in ast.walk_ast(node.body)
                    if isinstance(sub, ast.SwitchStatement) and 3 <= len(sub.cases) < 90
                ]
                if len(switches_in_fn) >= 2:
                    has_xor_disc = any(
                        isinstance(sw.discriminant, ast.BinaryExpression) and sw.discriminant.operator == "^"
                        for sw in switches_in_fn
                    )
                    if has_xor_disc:
                        acc.nested_cff_loops += 1
                elif len(switches_in_fn) == 1 and len(node.params) >= 3:
                    sw0 = switches_in_fn[0]
                    if len(sw0.cases) >= 8 and isinstance(sw0.discriminant, ast.BinaryExpression) and sw0.discriminant.operator == "^":
                        acc.masked_trampolines += 1

        elif isinstance(node, ast.NewExpression):
            if (
                isinstance(node.callee, ast.Identifier)
                and node.callee.name == "Uint8Array"
                and len(node.arguments) == 1
                and isinstance(node.arguments[0], ast.NumericLiteral)
                and node.arguments[0].value == 256
            ):
                acc.sbox_256_builders += 1

        elif isinstance(node, ast.ForStatement):
            body_xorshift = sum(
                1 for sub in ast.walk_ast(node.body)
                if isinstance(sub, ast.AssignmentExpression) and sub.operator == "^="
            )
            if body_xorshift >= 3:
                acc.key_schedule_loops += 1

        elif isinstance(node, ast.ForInOfStatement) and not node.is_of:
            saw_for_in = True

        elif isinstance(node, ast.MemberExpression):
            if node.computed and isinstance(node.property, (ast.CallExpression, ast.BinaryExpression)):
                acc.bracket_indirections += 1
            if not node.computed and isinstance(node.property, ast.Identifier):
                pname = node.property.name
                if pname == "name":
                    saw_dot_name = True
                elif pname == "charCodeAt":
                    saw_char_code_at = True
                elif pname == "imul":
                    saw_imul = True
                elif pname == "indexOf":
                    saw_index_of = True
                elif pname == "toString":
                    saw_tostring_call = True

        elif isinstance(node, ast.BinaryExpression):
            if node.operator == ">>>" and isinstance(node.right, ast.NumericLiteral) and node.right.value == 8:
                saw_ushr_8 = True
            if node.operator == "^" and isinstance(node.right, ast.NumericLiteral) and node.right.value in (1, 2):
                if (
                    isinstance(node.left, ast.MemberExpression)
                    and not node.left.computed
                    and isinstance(node.left.property, ast.Identifier)
                    and node.left.property.name == "length"
                ):
                    arity_xor_hits += 1

    acc.total_large_u32 += len(unique_u32)
    acc.tagged_large_u32 += sum(1 for v in unique_u32 if is_co_tagged_u32(v))

    if saw_dot_name and saw_for_in and saw_char_code_at and saw_imul:
        acc.keybind_circuits += 1
    if saw_tostring_call and saw_ushr_8 and saw_index_of:
        acc.anti_beautify_circuits += 1
    if arity_xor_hits >= 3:
        acc.anti_hook_circuits += 1


def _is_valid_co_tga32(data: bytes) -> bool:
    if len(data) < 22:
        return False
    hdr = struct.unpack("<BBBHHBHHHHBB", data[:18])
    id_len, cmap_type, img_type = hdr[0], hdr[1], hdr[2]
    w, h, bpp, desc = hdr[8], hdr[9], hdr[10], hdr[11]
    if id_len != 0 or cmap_type != 0 or img_type != 2:
        return False
    if w <= 0 or h <= 0 or w > 1024 or h > 1024 or bpp != 32 or desc != 0x28:
        return False
    return len(data) == 18 + (w * h * 4)


def _extract_rp_symbols_from_json(obj: Any, out: Set[str]) -> None:
    if isinstance(obj, str):
        for m in _RP_MOLANG_TOKEN_RE.finditer(obj):
            out.add(m.group(1).lower())
        pm = _RP_PARTICLE_ID_RE.match(obj.strip().lower())
        if pm and pm.group(1) != "minecraft":
            out.add(pm.group(1))
            out.add(pm.group(2))
    elif isinstance(obj, list):
        for el in obj:
            _extract_rp_symbols_from_json(el, out)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str):
                _extract_rp_symbols_from_json(k, out)
            _extract_rp_symbols_from_json(v, out)


def _scan_zip_forensics(
    raw_zip_bytes: bytes,
    label: str,
    js_acc: _JSForensicSummary,
    arc_acc: _ArchiveForensicSummary,
    troll_sha256: str,
) -> None:
    if not zipfile.is_zipfile(io.BytesIO(raw_zip_bytes)):
        return

    with zipfile.ZipFile(io.BytesIO(raw_zip_bytes), "r") as zin:
        infos = [i for i in zin.infolist() if not i.is_dir()]
        names = [i.filename.replace("\\", "/") for i in infos]
        name_set_low = {n.lower() for n in names}
        roots = detect_pack_roots(names)

        for info, norm_name in zip(infos, names):
            data = zin.read(info.filename)
            if norm_name == EMBEDDED_VAULT_ENTRY or is_vault_blob(data):
                arc_acc.embedded_covault = True
                continue

            ext = PurePosixPath(norm_name).suffix.lower()
            if ext in _ARCHIVE_EXTS and zipfile.is_zipfile(io.BytesIO(data)):
                nested_lbl = f"{label}!/{norm_name}" if label else norm_name
                _scan_zip_forensics(data, nested_lbl, js_acc, arc_acc, troll_sha256)
                continue

            _, rel = split_pack_root(norm_name, roots)
            rel_low = rel.lower()
            rel_posix = PurePosixPath(rel)

            if is_scripts_js_entry(norm_name):
                try:
                    _analyze_js_source(data.decode("utf-8-sig"), f"{label}!/{norm_name}", js_acc)
                except Exception:
                    pass
                continue

            if ext == ".colock":
                if "scripts" in [seg.lower() for seg in PurePosixPath(norm_name).parts[:-1]]:
                    arc_acc.colock_script_decoys += 1
                    if data.startswith(b"COLOCK\x03\x01"):
                        arc_acc.colock_magic_matches += 1
                elif len(rel_posix.parts) >= 2 and rel_posix.parts[0].lower() == "ui":
                    arc_acc.ui_colock_entries += 1
                continue

            if ext == ".tga" and rel_low.startswith("textures/"):
                if _is_valid_co_tga32(data):
                    arc_acc.tga_32_valid += 1
                    sib_png = PurePosixPath(norm_name).with_suffix(".png").as_posix().lower()
                    if sib_png in name_set_low:
                        arc_acc.tga_png_shadow_pairs += 1
                continue

            if ext == ".png" and rel_low.startswith("textures/"):
                if hashlib.sha256(data).hexdigest() == troll_sha256:
                    arc_acc.troll_png_exact_matches += 1
                continue

            if ext == ".json":
                if len(rel_posix.parts) >= 2 and rel_posix.parts[0].lower() in _HOMOGLYPH_JSON_DIRS:
                    arc_acc.total_dir_jsons += 1
                    stem = rel_posix.name[:-9] if rel_low.endswith(".geo.json") else rel_posix.stem
                    if is_co_tagged_identifier(stem):
                        arc_acc.tagged_json_filenames += 1

                parsed = parse_jsonc_bytes(data)
                if parsed is not None:
                    rp_toks: Set[str] = set()
                    _extract_rp_symbols_from_json(parsed, rp_toks)
                    arc_acc.tagged_rp_molang_symbols += sum(
                        1 for tok in rp_toks if is_co_tagged_rp_symbol(tok)
                    )


def _estimate_js_level(js_acc: _JSForensicSummary) -> Optional[int]:
    if js_acc.files_parsed == 0:
        return None
    if js_acc.vm_dispatch_cores >= 1:
        return 5
    if js_acc.custom64_unpackers >= 3 or (js_acc.cloaked_mc_namespaces >= 1 and js_acc.masked_trampolines >= 1):
        return 4
    if js_acc.custom64_unpackers >= 1 and (js_acc.nested_cff_loops >= 1 or js_acc.key_schedule_loops >= 1):
        return 3
    if js_acc.custom64_unpackers >= 1:
        return 2
    if js_acc.hex_pair_unpackers >= 1:
        return 1
    return None


def detect_bytes(
    raw_bytes: bytes,
    target_label: str = "memory_artifact",
    check_local_vault: bool = True,
) -> DetectionReport:
    js_acc = _JSForensicSummary()
    arc_acc = _ArchiveForensicSummary()
    troll_sha = hashlib.sha256(build_crying_obsidian_troll_png()).hexdigest()

    ext_low = PurePosixPath(target_label.replace("\\", "/")).suffix.lower()

    if is_vault_blob(raw_bytes) or ext_low == ".covault":
        target_kind = "Vault (.covault)"
        arc_acc.direct_covault_file = is_vault_blob(raw_bytes)
    elif zipfile.is_zipfile(io.BytesIO(raw_bytes)):
        target_kind = f"Bedrock Archive ({ext_low or '.zip'})"
        arc_acc.is_archive = True
        _scan_zip_forensics(raw_bytes, PurePosixPath(target_label).name, js_acc, arc_acc, troll_sha)
    else:
        target_kind = "JavaScript Module (.js)"
        try:
            _analyze_js_source(raw_bytes.decode("utf-8-sig"), target_label, js_acc)
        except Exception:
            pass

    if check_local_vault and find_local_vault(raw_bytes) is not None:
        arc_acc.local_covault_match = True

    signals: List[DetectionSignal] = []

    id_ratio = (js_acc.tagged_bound_idents / js_acc.total_bound_idents) if js_acc.total_bound_idents else 0.0
    id_matched = (
        (js_acc.tagged_bound_idents >= 3 and id_ratio >= 0.18)
        or (js_acc.tagged_bound_idents >= 20 and id_ratio >= 0.08)
    )
    if js_acc.total_bound_idents > 0:
        id_ev = (
            f"{js_acc.tagged_bound_idents}/{js_acc.total_bound_idents} JS identifiers "
            f"({id_ratio * 100:.1f}%) match SHA-256 subspace (random baseline 0.4%)"
        )
    else:
        id_ev = "No bound JS identifiers scanned"
    signals.append(DetectionSignal("ID-SUBSPACE", "Steganographic Identifier Subspace", id_matched, 35, id_ev))

    u32_ratio = (js_acc.tagged_large_u32 / js_acc.total_large_u32) if js_acc.total_large_u32 else 0.0
    u32_matched = (
        (js_acc.tagged_large_u32 >= 3 and u32_ratio >= 0.10)
        or (js_acc.tagged_large_u32 >= 12 and u32_ratio >= 0.05)
    )
    if js_acc.total_large_u32 > 0:
        u32_ev = (
            f"{js_acc.tagged_large_u32}/{js_acc.total_large_u32} 32-bit masks/seeds "
            f"({u32_ratio * 100:.1f}%) match SHA-256 subspace (random baseline 0.5%)"
        )
    else:
        u32_ev = "No 32-bit cipher constants present"
    signals.append(DetectionSignal("CONST-SUBSPACE", "Key-Bound 32-Bit Constant Subspace", u32_matched, 25, u32_ev))

    kb_matched = js_acc.keybind_circuits >= 1
    kb_ev = (
        f"{js_acc.keybind_circuits} runtime fn.name + sentinel-object key-lock circuit(s) found"
        if kb_matched else "No runtime identifier key-lock circuit found"
    )
    signals.append(DetectionSignal("KEYBIND-LOCK", "Execution-Bound Identifier Key Lock", kb_matched, 20, kb_ev))

    cipher_matched = (
        js_acc.dual_utf16_decoders >= 1
        and (js_acc.custom64_unpackers >= 1 or js_acc.hex_pair_unpackers >= 1 or js_acc.vm_dispatch_cores >= 1)
    ) or (js_acc.sbox_256_builders >= 2 and js_acc.key_schedule_loops >= 2)
    cipher_parts: List[str] = []
    if js_acc.dual_utf16_decoders:
        cipher_parts.append(f"{js_acc.dual_utf16_decoders} dual-width UTF-16 vault decoder(s)")
    if js_acc.custom64_unpackers:
        cipher_parts.append(f"{js_acc.custom64_unpackers} custom-64 bitstream unpacker(s)")
    if js_acc.hex_pair_unpackers:
        cipher_parts.append(f"{js_acc.hex_pair_unpackers} rolling hex unpacker(s)")
    if js_acc.sbox_256_builders:
        cipher_parts.append(f"{js_acc.sbox_256_builders // 2} 256-byte S-box cipher stream(s)")
    cipher_ev = ", ".join(cipher_parts) if cipher_parts else "No CryingObsidian string/bytecode cipher AST found"
    signals.append(DetectionSignal("CIPHER-ARCH", "CryingObsidian Cipher & Payload AST", cipher_matched, 25, cipher_ev))

    vm_cff_matched = (
        js_acc.vm_dispatch_cores >= 1
        or js_acc.nested_cff_loops >= 1
        or (js_acc.cloaked_mc_namespaces >= 1 and js_acc.masked_trampolines >= 1)
        or (js_acc.dual_utf16_decoders >= 1 and js_acc.bracket_indirections >= 2)
    )
    topo_parts: List[str] = []
    if js_acc.vm_dispatch_cores:
        topo_parts.append(
            f"{js_acc.vm_dispatch_cores} Hybrid VM core(s) (up to {js_acc.max_vm_switch_cases} switch arms)"
        )
    if js_acc.cloaked_mc_namespaces:
        topo_parts.append(f"{js_acc.cloaked_mc_namespaces} cloaked @minecraft/* namespace(s)")
    if js_acc.nested_cff_loops:
        topo_parts.append(f"{js_acc.nested_cff_loops} nested XOR-CFF dispatcher(s)")
    if js_acc.masked_trampolines:
        topo_parts.append(f"{js_acc.masked_trampolines} masked operator trampoline(s)")
    if js_acc.bracket_indirections and not topo_parts:
        topo_parts.append(f"{js_acc.bracket_indirections} computed property indirection(s)")
    topo_ev = ", ".join(topo_parts) if topo_parts else "No CryingObsidian VM or CFF AST topology found"
    signals.append(DetectionSignal("VM-CFF-ARCH", "Multi-VM & Control-Flow AST Topology", vm_cff_matched, 30, topo_ev))

    at_matched = js_acc.anti_beautify_circuits >= 1 or js_acc.anti_hook_circuits >= 1
    at_parts: List[str] = []
    if js_acc.anti_beautify_circuits:
        at_parts.append("cross-VM byte-exact toString hash key-bind")
    if js_acc.anti_hook_circuits:
        at_parts.append("native arity/prototype + anti-Proxy key poison")
    at_ev = " + ".join(at_parts) if at_parts else "No VM anti-beautify/anti-hook circuit found"
    signals.append(DetectionSignal("ANTI-TAMPER", "Anti-Beautify & Anti-Hook Key Poison", at_matched, 20, at_ev))

    if arc_acc.is_archive or arc_acc.direct_covault_file:
        tga_matched = (
            arc_acc.troll_png_exact_matches >= 1
            or (arc_acc.tga_png_shadow_pairs >= 1 and arc_acc.tga_32_valid >= 1)
        )
        tga_ev = (
            f"{arc_acc.tga_png_shadow_pairs} .tga/.png shadow pair(s), "
            f"{arc_acc.troll_png_exact_matches} exact CryingObsidian troll poster(s)"
        )
        signals.append(DetectionSignal("TGA-SHADOW", "32-Bit TGA + Troll PNG Shadowing", tga_matched, 30, tga_ev))

        rp_matched = arc_acc.tagged_json_filenames >= 1 or arc_acc.tagged_rp_molang_symbols >= 2
        rp_ev = (
            f"{arc_acc.tagged_json_filenames} subspace-tagged JSON filename(s), "
            f"{arc_acc.tagged_rp_molang_symbols} subspace-tagged RP/Molang symbol(s)"
        )
        signals.append(DetectionSignal("RP-MOLANG", "Subspace-Tagged RP Aliases & Molang", rp_matched, 25, rp_ev))

        cv_matched = (
            arc_acc.colock_magic_matches >= 1
            or arc_acc.ui_colock_entries >= 1
            or arc_acc.embedded_covault
            or arc_acc.local_covault_match
            or arc_acc.direct_covault_file
        )
        cv_parts: List[str] = []
        if arc_acc.colock_magic_matches:
            cv_parts.append(f"{arc_acc.colock_magic_matches} COLOCKv3 script decoy(s)")
        if arc_acc.ui_colock_entries:
            cv_parts.append(f"{arc_acc.ui_colock_entries} ui/*.colock screen(s)")
        if arc_acc.embedded_covault or arc_acc.direct_covault_file:
            cv_parts.append("COVAULT3 header verified")
        if arc_acc.local_covault_match:
            cv_parts.append("SHA-256 matched local .co_vaults store")
        cv_ev = ", ".join(cv_parts) if cv_parts else "No COLOCK decoys or COVAULT3 records found"
        signals.append(DetectionSignal("COLOCK-VAULT", "COLOCK Decoys & COVAULT3 Signature", cv_matched, 25, cv_ev))
    elif arc_acc.local_covault_match:
        signals.append(DetectionSignal(
            "COLOCK-VAULT",
            "Local COVAULT3 Fingerprint Match",
            True,
            25,
            "SHA-256 matched local .co_vaults recovery store",
        ))

    matched_count = sum(1 for s in signals if s.matched)
    raw_weight = sum(s.weight for s in signals if s.matched)
    est_level = _estimate_js_level(js_acc)
    armor_hit = any(
        s.matched and s.flag_id in ("TGA-SHADOW", "RP-MOLANG", "COLOCK-VAULT")
        for s in signals
    )

    if arc_acc.direct_covault_file:
        detected = True
        confidence = 100
    else:
        detected = (matched_count >= 2 and raw_weight >= 45)
        if detected:
            confidence = min(100, raw_weight)
        else:
            confidence = min(40, raw_weight // 2) if matched_count == 1 else 0

    scrubbed = (
        detected
        and js_acc.files_parsed > 0
        and not id_matched
        and (cipher_matched or vm_cff_matched)
    )

    if not detected:
        verdict = "NOT DETECTED (No CryingObsidian protection signatures)"
    elif arc_acc.direct_covault_file:
        verdict = "DETECTED (Authenticated COVAULT3 Recovery Vault)"
    elif scrubbed:
        lvl_s = f"Level {est_level}" if est_level else "Modified"
        verdict = f"DETECTED ({lvl_s} Structural Match - Identifiers Modified/Scrubbed)"
    else:
        tags: List[str] = []
        if est_level is not None:
            tags.append(f"Level {est_level} - {LEVEL_NAMES[est_level]}")
        if armor_hit:
            tags.append("Pack Armor")
        detail = " + ".join(tags) if tags else "Multi-Layer Match"
        verdict = f"DETECTED ({detail})"

    return DetectionReport(
        target_path=target_label,
        target_kind=target_kind,
        detected=detected,
        confidence=confidence,
        matched_flags=matched_count,
        total_flags=len(signals),
        estimated_level=est_level,
        vm_partitions_detected=js_acc.vm_dispatch_cores,
        pack_armor_detected=armor_hit,
        identifiers_appeared_scrubbed=scrubbed,
        verdict_label=verdict,
        js_files_scanned=js_acc.files_parsed,
        signals=signals,
    )


def detect_target(input_path: str | Path) -> DetectionReport:
    cleaned = Path(strip_drag_and_drop_path(str(input_path))).resolve()
    if not cleaned.exists() or not cleaned.is_file():
        raise FileNotFoundError(f"Target file not found: {cleaned}")
    return detect_bytes(cleaned.read_bytes(), target_label=str(cleaned), check_local_vault=True)


def format_detection_report(report: DetectionReport) -> str:
    p = ui.Palette
    accent = p.EMERALD if report.detected else p.MUTED

    lvl_str = (
        f"L{report.estimated_level} - {LEVEL_NAMES[report.estimated_level]}"
        if report.estimated_level is not None
        else ("Pack Armor Only (0 JS modules)" if (report.detected and report.js_files_scanned == 0) else "None")
    )
    if report.vm_partitions_detected > 0:
        lvl_str += f" ({report.vm_partitions_detected} synthesized VM{'s' if report.vm_partitions_detected > 1 else ''})"

    meta_pairs = [
        ("Target Scanned", report.target_path),
        ("Artifact Type", report.target_kind),
        ("Verdict", report.verdict_label),
        ("Confidence", f"{report.confidence}% ({report.matched_flags}/{report.total_flags} forensic flags matched)"),
        ("Detected Tier", lvl_str),
    ]
    if report.identifiers_appeared_scrubbed:
        meta_pairs.append(("Tamper Notice", "Identifier tags scrubbed; caught via AST cipher/VM topology"))

    lines: List[str] = [ui.render_kv_panel("CryingObsidian Forensic Scan", meta_pairs, accent=accent), ""]

    headers = ["Flag ID", "Forensic Check", "State", "Evidence"]
    raw_rows: List[List[str]] = []
    states: List[bool] = []

    for sig in report.signals:
        ev = sig.evidence if len(sig.evidence) <= 68 else (sig.evidence[:65] + "...")
        st_txt = "MATCH" if sig.matched else "CLEAR"
        states.append(sig.matched)
        raw_rows.append([sig.flag_id, sig.title, st_txt, ev])

    col_w = [
        max(len(headers[i]), max((len(r[i]) for r in raw_rows), default=0))
        for i in range(len(headers))
    ]

    bdr = p.OBSIDIAN_EDGE
    top_b = "  " + ui.fg(bdr, "╭─" + "─┬─".join("─" * w for w in col_w) + "─╮")
    mid_b = "  " + ui.fg(bdr, "├─" + "─┼─".join("─" * w for w in col_w) + "─┤")
    bot_b = "  " + ui.fg(bdr, "╰─" + "─┴─".join("─" * w for w in col_w) + "─╯")
    pipe = ui.fg(bdr, "│")

    hdr_cells = [ui.fg(p.CRYING_BRIGHT, headers[i].ljust(col_w[i]), bold=True) for i in range(len(headers))]
    lines.append(top_b)
    lines.append(f"  {pipe} " + f" {pipe} ".join(hdr_cells) + f" {pipe}")
    lines.append(mid_b)

    for idx, r in enumerate(raw_rows):
        hit = states[idx]
        st_col = p.EMERALD if hit else p.MUTED
        id_col = p.TEAR_CORE if hit else p.MUTED
        lines.append(
            f"  {pipe} "
            + f" {pipe} ".join([
                ui.fg(id_col, r[0].ljust(col_w[0]), bold=hit),
                ui.fg(p.TEXT if hit else p.MUTED, r[1].ljust(col_w[1])),
                ui.fg(st_col, r[2].ljust(col_w[2]), bold=True),
                ui.fg(p.SOUL_CYAN if hit else p.MUTED, r[3].ljust(col_w[3])),
            ])
            + f" {pipe}"
        )

    lines.append(bot_b)
    return "\n".join(lines)
