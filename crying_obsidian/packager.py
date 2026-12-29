from __future__ import annotations

import copy
import io
from pathlib import Path, PurePosixPath
import re
from typing import Dict, List, Optional, Set, Tuple
import zipfile

from . import ast_nodes as ast
from .armor import (
    PackArmorStats,
    PackAssetPlan,
    apply_pack_armor,
    build_pack_asset_plan,
)
from .bundler import (
    BundleUnsupportedError,
    bundle_es_modules,
    find_manifest_entry_script,
    resolve_relative_posix,
)
from .parser import parse_js
from .pipeline import ObfuscationStats, obfuscate_source
from .rng import normalize_seed
from .vault import (
    EMBEDDED_VAULT_ENTRY,
    VaultDecryptionError,
    find_local_vault,
    is_vault_blob,
    save_local_vault,
    seal_vault_blob,
    unseal_vault_blob,
)
from .verifier import VerificationError, verify_obfuscated_output

_ARCHIVE_EXTENSIONS = {".mcpack", ".mcaddon", ".zip"}


def strip_drag_and_drop_path(raw: str) -> str:
    s = raw.strip()
    if s.startswith("& "):
        s = s[2:].strip()
    if len(s) >= 2 and ((s[0] == '"' and s[-1] == '"') or (s[0] == "'" and s[-1] == "'")):
        s = s[1:-1].strip()
    return s


def default_output_path(input_path: Path, level: int) -> Path:
    return input_path.with_name(f"{input_path.stem}_crying_obsidian_L{level}{input_path.suffix}")


def default_decrypted_path(input_path: Path, restored_ext: str) -> Path:
    stem = re.sub(r"_crying_obsidian_L[1-5]$", "", input_path.stem, flags=re.IGNORECASE)
    if stem.lower().endswith(".covault"):
        stem = stem[:-8]
    ext = restored_ext if restored_ext.startswith(".") else f".{restored_ext}"
    return input_path.with_name(f"{stem}_decrypted{ext}")


def is_scripts_js_entry(arc_path: str) -> bool:
    norm = arc_path.replace("\\", "/")
    if norm.endswith("/"):
        return False
    posix = PurePosixPath(norm)
    if posix.suffix.lower() != ".js":
        return False
    return "scripts" in [seg.lower() for seg in posix.parts[:-1]]


def _infer_entry_scripts(raw_files: Dict[str, bytes], js_map: Dict[str, str]) -> List[str]:
    manifest_entries = [e for e in find_manifest_entry_script(raw_files) if e in js_map]
    if manifest_entries:
        return manifest_entries

    imported_targets: Set[str] = set()
    for mpath, code in js_map.items():
        try:
            prog = parse_js(code, filename=mpath)
        except Exception:
            continue
        for stmt in prog.body:
            if isinstance(stmt, (ast.ImportDeclaration, ast.ExportNamedDeclaration, ast.ExportAllDeclaration)):
                src_lit = getattr(stmt, "source", None)
                if src_lit is not None:
                    dep = resolve_relative_posix(mpath, src_lit.value, js_map)
                    if dep is not None:
                        imported_targets.add(dep)
    return [p for p in js_map if p not in imported_targets]


def _process_zip_bytes(
    raw_zip_bytes: bytes,
    archive_label: str,
    level: int,
    seed: str,
    verify: bool,
    hot_function_names: Optional[Set[str]],
    bundle_enabled: bool,
    armor_enabled: bool,
    asset_plan: PackAssetPlan,
    anti_beautify: bool,
    pack_key: Optional[str],
    key_prop: str,
    stats_out: List[ObfuscationStats],
    armor_stats_out: Optional[PackArmorStats] = None,
    embedded_vault_blob: Optional[bytes] = None,
) -> bytes:
    in_buf = io.BytesIO(raw_zip_bytes)
    out_buf = io.BytesIO()

    with zipfile.ZipFile(in_buf, "r") as zin:
        infos = zin.infolist()
        raw_files: Dict[str, bytes] = {}
        non_archive_files: Dict[str, bytes] = {}
        nested_zip_names: Set[str] = set()
        js_map: Dict[str, str] = {}
        orig_raw_sizes: Dict[str, int] = {}

        for info in infos:
            norm_name = info.filename.replace("\\", "/")
            if norm_name == EMBEDDED_VAULT_ENTRY:
                continue
            data = zin.read(info.filename)
            if not info.is_dir():
                raw_files[norm_name] = data
                ext_low = PurePosixPath(norm_name).suffix.lower()
                if ext_low in _ARCHIVE_EXTENSIONS and zipfile.is_zipfile(io.BytesIO(data)):
                    nested_zip_names.add(norm_name)
                else:
                    non_archive_files[norm_name] = data
                    if is_scripts_js_entry(norm_name):
                        js_map[norm_name] = data.decode("utf-8-sig")
                        orig_raw_sizes[norm_name] = len(data)

        absorbed_paths: Set[str] = set()
        bundled_counts: Dict[str, int] = {}

        if bundle_enabled and len(js_map) > 1:
            for entry_p in _infer_entry_scripts(raw_files, js_map):
                if entry_p in absorbed_paths:
                    continue
                try:
                    bundled_src, members = bundle_es_modules(entry_p, js_map)
                except BundleUnsupportedError:
                    continue
                if members:
                    total_orig = orig_raw_sizes.get(entry_p, 0) + sum(orig_raw_sizes.get(m, 0) for m in members)
                    js_map[entry_p] = bundled_src
                    orig_raw_sizes[entry_p] = total_orig
                    bundled_counts[entry_p] = 1 + len(members)
                    absorbed_paths.update(members)

        arc_renames: Dict[str, str] = {}
        armor_bytes_map: Dict[str, bytes] = {}
        extra_entries: Dict[str, bytes] = {}

        if armor_enabled:
            active_js = set(js_map.keys()) - absorbed_paths
            arc_renames, armor_bytes_map, extra_entries, local_armor = apply_pack_armor(
                non_archive_files=non_archive_files,
                js_paths=active_js,
                absorbed_js_paths=absorbed_paths,
                orig_raw_sizes=orig_raw_sizes,
                seed=f"{seed}::{archive_label}",
                level=level,
                asset_plan=asset_plan,
            )
            if armor_stats_out is not None:
                armor_stats_out.merge_from(local_armor)

        written_paths: Set[str] = set()

        with zipfile.ZipFile(out_buf, "w", compression=zipfile.ZIP_DEFLATED) as zout:
            for info in infos:
                norm_name = info.filename.replace("\\", "/")
                if norm_name == EMBEDDED_VAULT_ENTRY:
                    continue
                if not info.is_dir() and norm_name in absorbed_paths:
                    continue

                new_info = copy.copy(info)
                new_info.filename = norm_name

                if info.is_dir():
                    zout.writestr(new_info, b"")
                    continue

                entry_bytes = raw_files[norm_name]

                if norm_name in nested_zip_names:
                    nested_label = f"{archive_label}!/{norm_name}" if archive_label else norm_name
                    processed_nested = _process_zip_bytes(
                        entry_bytes,
                        archive_label=nested_label,
                        level=level,
                        seed=seed,
                        verify=verify,
                        hot_function_names=hot_function_names,
                        bundle_enabled=bundle_enabled,
                        armor_enabled=armor_enabled,
                        asset_plan=asset_plan,
                        anti_beautify=anti_beautify,
                        pack_key=pack_key,
                        key_prop=key_prop,
                        stats_out=stats_out,
                        armor_stats_out=armor_stats_out,
                    )
                    new_info.compress_type = zipfile.ZIP_DEFLATED
                    zout.writestr(new_info, processed_nested)
                    written_paths.add(norm_name)
                    continue

                if norm_name in js_map:
                    display_name = f"{archive_label}!/{norm_name}" if archive_label else norm_name
                    src_text = js_map[norm_name]
                    b_count = bundled_counts.get(norm_name, 1)
                    obf_js, st = obfuscate_source(
                        src_text,
                        level=level,
                        seed=seed,
                        filename=display_name,
                        hot_function_names=hot_function_names,
                        anti_beautify=anti_beautify,
                        bundled_modules=b_count,
                        pack_key=pack_key,
                        key_prop=key_prop,
                        relocated_png_map=asset_plan.relocated_png_map if armor_enabled else None,
                    )
                    if b_count > 1:
                        st.original_size = orig_raw_sizes[norm_name]
                    if verify:
                        errs = verify_obfuscated_output(obf_js, st)
                        if errs:
                            raise VerificationError(
                                f"Verification failed for {display_name}: {'; '.join(errs)}"
                            )
                    stats_out.append(st)
                    new_info.compress_type = zipfile.ZIP_DEFLATED
                    zout.writestr(new_info, obf_js.encode("utf-8"))
                    written_paths.add(norm_name)
                else:
                    target_name = arc_renames.get(norm_name, norm_name)
                    out_payload = armor_bytes_map.get(norm_name, entry_bytes)
                    new_info.filename = target_name
                    if target_name != norm_name or out_payload is not entry_bytes:
                        new_info.compress_type = zipfile.ZIP_DEFLATED
                    zout.writestr(new_info, out_payload)
                    written_paths.add(target_name)

            for extra_arc, extra_data in sorted(extra_entries.items()):
                if extra_arc not in written_paths:
                    zout.writestr(extra_arc, extra_data)
                    written_paths.add(extra_arc)

            if embedded_vault_blob is not None:
                zout.writestr(EMBEDDED_VAULT_ENTRY, embedded_vault_blob)

    return out_buf.getvalue()


def _bundle_disk_entry_if_possible(entry_file: Path) -> Tuple[str, int, int]:
    root_dir = entry_file.parent
    disk_map: Dict[str, str] = {}
    disk_sizes: Dict[str, int] = {}
    for p in root_dir.rglob("*.js"):
        if "_crying_obsidian_L" in p.name or p.name.endswith("_decrypted.js"):
            continue
        rel = p.relative_to(root_dir).as_posix()
        raw = p.read_bytes()
        disk_map[rel] = raw.decode("utf-8-sig")
        disk_sizes[rel] = len(raw)

    entry_key = entry_file.name
    try:
        bundled_src, members = bundle_es_modules(entry_key, disk_map)
    except BundleUnsupportedError:
        raw = entry_file.read_bytes()
        return raw.decode("utf-8-sig"), 1, len(raw)

    if not members:
        raw = entry_file.read_bytes()
        return raw.decode("utf-8-sig"), 1, len(raw)

    total_bytes = disk_sizes.get(entry_key, 0) + sum(disk_sizes.get(m, 0) for m in members)
    return bundled_src, 1 + len(members), total_bytes


def process_target(
    input_path: str | Path,
    level: int = 3,
    seed: Optional[str] = None,
    output_path: Optional[str | Path] = None,
    verify: bool = True,
    hot_function_names: Optional[Set[str]] = None,
    bundle: Optional[bool] = None,
    pack_armor: Optional[bool] = None,
    anti_beautify: bool = True,
    pack_key: Optional[str] = None,
    key_prop: str = "co:pack_key",
    save_vault: bool = True,
    embed_vault: bool = False,
    armor_stats_out: Optional[PackArmorStats] = None,
) -> Tuple[Path, str, List[ObfuscationStats]]:
    cleaned_in = Path(strip_drag_and_drop_path(str(input_path))).resolve()
    if not cleaned_in.exists():
        raise FileNotFoundError(f"Input file not found: {cleaned_in}")
    if not cleaned_in.is_file():
        raise ValueError(f"Input path must be a file (.js, .mcpack, or .mcaddon): {cleaned_in}")

    canonical_seed = normalize_seed(seed)
    vault_secret = pack_key if (pack_key and pack_key.strip()) else canonical_seed
    out_path = (
        Path(strip_drag_and_drop_path(str(output_path))).resolve()
        if output_path is not None
        else default_output_path(cleaned_in, level)
    )
    out_path.parent.mkdir(parents=True, exist_ok=True)

    ext = cleaned_in.suffix.lower()
    original_raw_bytes = cleaned_in.read_bytes()
    stats_list: List[ObfuscationStats] = []

    if ext == ".js":
        bundle_js_enabled = (level >= 4) if bundle is None else bundle
        if bundle_js_enabled:
            src_text, mod_count, orig_bytes = _bundle_disk_entry_if_possible(cleaned_in)
        else:
            src_text = original_raw_bytes.decode("utf-8-sig")
            mod_count = 1
            orig_bytes = len(original_raw_bytes)

        obf_js, st = obfuscate_source(
            src_text,
            level=level,
            seed=canonical_seed,
            filename=cleaned_in.name,
            hot_function_names=hot_function_names,
            anti_beautify=anti_beautify,
            bundled_modules=mod_count,
            pack_key=pack_key,
            key_prop=key_prop,
        )
        st.original_size = orig_bytes
        if verify:
            errs = verify_obfuscated_output(obf_js, st)
            if errs:
                raise VerificationError(f"Verification failed for {cleaned_in.name}: {'; '.join(errs)}")
        artifact_bytes = obf_js.encode("utf-8")
        out_path.write_bytes(artifact_bytes)
        if save_vault:
            save_local_vault(artifact_bytes, original_raw_bytes, cleaned_in.suffix, vault_secret)
        if embed_vault:
            sidecar = out_path.with_suffix(out_path.suffix + ".covault")
            sidecar.write_bytes(seal_vault_blob(original_raw_bytes, cleaned_in.suffix, vault_secret))
        stats_list.append(st)

    elif ext in _ARCHIVE_EXTENSIONS:
        if not zipfile.is_zipfile(io.BytesIO(original_raw_bytes)):
            raise ValueError(f"File '{cleaned_in.name}' is not a valid ZIP/.mcpack/.mcaddon archive")
        bundle_enabled = (level >= 4) if bundle is None else bundle
        armor_enabled = True if pack_armor is None else pack_armor
        asset_plan = (
            build_pack_asset_plan(original_raw_bytes, canonical_seed)
            if armor_enabled else PackAssetPlan()
        )
        embedded_blob = (
            seal_vault_blob(original_raw_bytes, cleaned_in.suffix, vault_secret)
            if embed_vault else None
        )
        repacked = _process_zip_bytes(
            original_raw_bytes,
            archive_label=cleaned_in.name,
            level=level,
            seed=canonical_seed,
            verify=verify,
            hot_function_names=hot_function_names,
            bundle_enabled=bundle_enabled,
            armor_enabled=armor_enabled,
            asset_plan=asset_plan,
            anti_beautify=anti_beautify,
            pack_key=pack_key,
            key_prop=key_prop,
            stats_out=stats_list,
            armor_stats_out=armor_stats_out,
            embedded_vault_blob=embedded_blob,
        )
        out_path.write_bytes(repacked)
        if save_vault:
            save_local_vault(repacked, original_raw_bytes, cleaned_in.suffix, vault_secret)

    else:
        raise ValueError(
            f"Unsupported input file extension '{cleaned_in.suffix}'. "
            f"Expected .js, .mcpack, .mcaddon, or .zip."
        )

    return out_path, canonical_seed, stats_list


def decrypt_target(
    input_path: str | Path,
    secret_key: str,
    output_path: Optional[str | Path] = None,
) -> Tuple[Path, int]:
    cleaned_in = Path(strip_drag_and_drop_path(str(input_path))).resolve()
    if not cleaned_in.exists() or not cleaned_in.is_file():
        raise FileNotFoundError(f"Encrypted file or vault not found: {cleaned_in}")
    if not secret_key or not secret_key.strip():
        raise VaultDecryptionError("A valid recovery key is required to decrypt.")

    raw_bytes = cleaned_in.read_bytes()
    vault_blob: Optional[bytes] = None

    if cleaned_in.suffix.lower() == ".covault" or is_vault_blob(raw_bytes):
        vault_blob = raw_bytes
    else:
        if zipfile.is_zipfile(io.BytesIO(raw_bytes)):
            with zipfile.ZipFile(io.BytesIO(raw_bytes), "r") as zin:
                if EMBEDDED_VAULT_ENTRY in zin.namelist():
                    vault_blob = zin.read(EMBEDDED_VAULT_ENTRY)

        if vault_blob is None:
            sidecar = cleaned_in.with_suffix(cleaned_in.suffix + ".covault")
            if sidecar.is_file():
                vault_blob = sidecar.read_bytes()

        if vault_blob is None:
            local_match = find_local_vault(raw_bytes)
            if local_match is not None:
                vault_blob = local_match.read_bytes()

    if vault_blob is None:
        raise VaultDecryptionError(
            "No recovery vault found for this file. Only packs encrypted on this machine "
            "or built with --embed-vault / a .covault file can be decrypted with their key."
        )

    restored_bytes, orig_ext = unseal_vault_blob(vault_blob, secret_key.strip())
    out_path = (
        Path(strip_drag_and_drop_path(str(output_path))).resolve()
        if output_path is not None
        else default_decrypted_path(cleaned_in, orig_ext or cleaned_in.suffix)
    )
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(restored_bytes)
    return out_path, len(restored_bytes)
