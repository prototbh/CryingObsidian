from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import PurePosixPath
from typing import Dict, List, Optional, Set, Tuple

from . import ast_nodes as ast
from .codegen import generate_js
from .parser import parse_js
from .scope import analyze_scopes, collect_pattern_identifiers


def resolve_relative_posix(importer_path: str, spec: str, available_files: Dict[str, str]) -> Optional[str]:
    if not (spec.startswith("./") or spec.startswith("../")):
        return None

    base_dir = PurePosixPath(importer_path).parent
    joined = base_dir / PurePosixPath(spec)

    norm_parts: List[str] = []
    for part in joined.parts:
        if part in ("", "."):
            continue
        if part == "..":
            if norm_parts:
                norm_parts.pop()
        else:
            norm_parts.append(part)
    candidate = "/".join(norm_parts)

    candidates_to_try = [candidate]
    if not candidate.lower().endswith(".js"):
        candidates_to_try.append(candidate + ".js")
        candidates_to_try.append(candidate + "/index.js")

    lower_map = {k.lower(): k for k in available_files}
    for cand in candidates_to_try:
        if cand in available_files:
            return cand
        if cand.lower() in lower_map:
            return lower_map[cand.lower()]
    return None


def find_manifest_entry_script(archive_files: Dict[str, bytes]) -> List[str]:
    entries: List[str] = []
    lower_lookup = {k.lower(): k for k in archive_files}

    for path_key, raw in archive_files.items():
        posix = PurePosixPath(path_key)
        if posix.name.lower() != "manifest.json":
            continue
        try:
            data = json.loads(raw.decode("utf-8-sig"))
        except Exception:
            continue
        modules = data.get("modules")
        if not isinstance(modules, list):
            continue
        pack_root = posix.parent
        for mod in modules:
            if not isinstance(mod, dict):
                continue
            entry = mod.get("entry")
            if isinstance(entry, str) and entry.strip():
                rel = entry.strip().replace("\\", "/").lstrip("/")
                full = str(pack_root / PurePosixPath(rel)) if str(pack_root) != "." else rel
                full = full.replace("\\", "/")
                if full in archive_files:
                    entries.append(full)
                elif full.lower() in lower_lookup:
                    entries.append(lower_lookup[full.lower()])
    return entries


@dataclass
class _ModuleRecord:
    path: str
    program: ast.Program
    prefix: str
    direct_exports: Dict[str, str] = field(default_factory=dict)
    reexports: Dict[str, Tuple[str, str]] = field(default_factory=dict)
    star_reexports: List[str] = field(default_factory=list)
    namespace_obj_name: Optional[str] = None
    needs_namespace_obj: bool = False


class BundleUnsupportedError(Exception):
    pass


def bundle_es_modules(
    entry_path: str,
    js_files: Dict[str, str],
) -> Tuple[str, Set[str]]:
    if entry_path not in js_files or len(js_files) <= 1:
        return js_files[entry_path], set()

    parsed_cache: Dict[str, ast.Program] = {}
    visiting: Set[str] = set()
    topo_order: List[str] = []

    def _dfs(mod_path: str) -> None:
        if mod_path in parsed_cache and mod_path in topo_order:
            return
        if mod_path in visiting:
            raise BundleUnsupportedError(f"Circular ES module dependency involving {mod_path}")
        visiting.add(mod_path)

        prog = parse_js(js_files[mod_path], filename=mod_path)
        parsed_cache[mod_path] = prog

        for node in ast.walk_ast(prog):
            if isinstance(node, ast.ImportExpression):
                raise BundleUnsupportedError(f"Dynamic import() in {mod_path}")
            if isinstance(node, ast.MetaProperty) and node.meta == "import":
                raise BundleUnsupportedError(f"import.meta used in {mod_path}")

        for stmt in prog.body:
            if isinstance(stmt, ast.ImportDeclaration):
                dep = resolve_relative_posix(mod_path, stmt.source.value, js_files)
                if dep is not None:
                    _dfs(dep)
                elif stmt.source.value.startswith("./") or stmt.source.value.startswith("../"):
                    raise BundleUnsupportedError(f"Unresolved relative import {stmt.source.value!r} in {mod_path}")
            elif isinstance(stmt, (ast.ExportNamedDeclaration, ast.ExportAllDeclaration)) and stmt.source is not None:
                dep = resolve_relative_posix(mod_path, stmt.source.value, js_files)
                if dep is not None:
                    _dfs(dep)
                elif stmt.source.value.startswith("./") or stmt.source.value.startswith("../"):
                    raise BundleUnsupportedError(f"Unresolved relative re-export {stmt.source.value!r} in {mod_path}")

        visiting.remove(mod_path)
        topo_order.append(mod_path)

    _dfs(entry_path)

    if len(topo_order) <= 1:
        return js_files[entry_path], set()

    records: Dict[str, _ModuleRecord] = {}
    used_global_names: Set[str] = set()

    for idx, mpath in enumerate(topo_order):
        prog = parsed_cache[mpath]
        analysis = analyze_scopes(prog)
        used_global_names.update(analysis.globals_used)
        for b in analysis.module_scope.bindings.values():
            used_global_names.add(b.name)
        rec = _ModuleRecord(path=mpath, program=prog, prefix=f"__co_m{idx}_")
        records[mpath] = rec

    def _fresh_bundle_ident(base: str) -> str:
        cand = base
        k = 0
        while cand in used_global_names:
            k += 1
            cand = f"{base}_{k}"
        used_global_names.add(cand)
        return cand

    renamed_to_orig: Dict[Tuple[str, str], str] = {}
    for mpath in topo_order:
        rec = records[mpath]
        is_entry = (mpath == entry_path)
        analysis = analyze_scopes(rec.program)

        for b_name, binding in list(analysis.module_scope.bindings.items()):
            if binding.is_imported:
                continue
            if is_entry and binding.is_exported:
                renamed_to_orig[(mpath, b_name)] = b_name
                continue
            new_name = _fresh_bundle_ident(f"{rec.prefix}{b_name}")
            renamed_to_orig[(mpath, new_name)] = b_name
            for ident in binding.decl_identifiers:
                ident.name = new_name
            for ident in binding.ref_identifiers:
                ident.name = new_name

    for mpath in topo_order:
        rec = records[mpath]
        new_body: List[ast.Node] = []
        is_entry = (mpath == entry_path)

        for stmt in rec.program.body:
            if isinstance(stmt, ast.ExportDefaultDeclaration):
                decl = stmt.declaration
                if isinstance(decl, (ast.FunctionDeclaration, ast.ClassDeclaration)):
                    if decl.id is None:
                        def_name = _fresh_bundle_ident(f"{rec.prefix}default")
                        decl.id = ast.Identifier(def_name)
                    else:
                        def_name = decl.id.name
                    rec.direct_exports["default"] = def_name
                    new_body.append(stmt if is_entry else decl)
                else:
                    def_name = _fresh_bundle_ident(f"{rec.prefix}default")
                    rec.direct_exports["default"] = def_name
                    var_stmt = ast.VariableDeclaration(
                        kind="const",
                        declarations=[ast.VariableDeclarator(id=ast.Identifier(def_name), init=decl)],
                    )
                    if is_entry:
                        new_body.append(var_stmt)
                        new_body.append(ast.ExportDefaultDeclaration(declaration=ast.Identifier(def_name)))
                    else:
                        new_body.append(var_stmt)

            elif isinstance(stmt, ast.ExportNamedDeclaration):
                if stmt.source is not None:
                    dep = resolve_relative_posix(mpath, stmt.source.value, js_files)
                    if dep is not None:
                        for sp in stmt.specifiers:
                            loc_n = sp.local.name if isinstance(sp.local, ast.Identifier) else sp.local.value
                            exp_n = sp.exported.name if isinstance(sp.exported, ast.Identifier) else sp.exported.value
                            rec.reexports[exp_n] = (dep, loc_n)
                        if is_entry:
                            new_body.append(stmt)
                    else:
                        new_body.append(stmt)
                elif stmt.declaration is not None:
                    decl = stmt.declaration
                    if isinstance(decl, (ast.FunctionDeclaration, ast.ClassDeclaration)) and decl.id is not None:
                        orig_exp = renamed_to_orig.get((mpath, decl.id.name), decl.id.name)
                        rec.direct_exports[orig_exp] = decl.id.name
                    elif isinstance(decl, ast.VariableDeclaration):
                        for vd in decl.declarations:
                            for ident in collect_pattern_identifiers(vd.id):
                                orig_exp = renamed_to_orig.get((mpath, ident.name), ident.name)
                                rec.direct_exports[orig_exp] = ident.name
                    new_body.append(stmt if is_entry else decl)
                else:
                    for sp in stmt.specifiers:
                        assert isinstance(sp.local, ast.Identifier)
                        exp_n = sp.exported.name if isinstance(sp.exported, ast.Identifier) else sp.exported.value
                        rec.direct_exports[exp_n] = sp.local.name
                    if is_entry:
                        new_body.append(stmt)

            elif isinstance(stmt, ast.ExportAllDeclaration):
                dep = resolve_relative_posix(mpath, stmt.source.value, js_files)
                if dep is not None:
                    if stmt.exported is not None:
                        exp_n = stmt.exported.name if isinstance(stmt.exported, ast.Identifier) else stmt.exported.value
                        records[dep].needs_namespace_obj = True
                        rec.reexports[exp_n] = (dep, "*")
                    else:
                        rec.star_reexports.append(dep)
                    if is_entry:
                        new_body.append(stmt)
                else:
                    new_body.append(stmt)
            else:
                new_body.append(stmt)

        rec.program.body = new_body

    def _resolve_export(mod_path: str, exp_name: str, seen: Optional[Set[Tuple[str, str]]] = None) -> str:
        if seen is None:
            seen = set()
        key = (mod_path, exp_name)
        if key in seen:
            raise BundleUnsupportedError(f"Cyclic re-export {key}")
        seen.add(key)
        r = records[mod_path]
        if exp_name == "*":
            r.needs_namespace_obj = True
            if r.namespace_obj_name is None:
                r.namespace_obj_name = _fresh_bundle_ident(f"{r.prefix}ns")
            return r.namespace_obj_name
        if exp_name in r.direct_exports:
            return r.direct_exports[exp_name]
        if exp_name in r.reexports:
            t_mod, t_exp = r.reexports[exp_name]
            return _resolve_export(t_mod, t_exp, seen)
        for star_mod in r.star_reexports:
            try:
                return _resolve_export(star_mod, exp_name, set(seen))
            except BundleUnsupportedError:
                continue
        raise BundleUnsupportedError(f"Cannot resolve export {exp_name!r} from {mod_path}")

    def _collect_all_export_keys(mod_path: str, seen: Optional[Set[str]] = None) -> Dict[str, str]:
        if seen is None:
            seen = set()
        if mod_path in seen:
            return {}
        seen.add(mod_path)
        r = records[mod_path]
        out: Dict[str, str] = {}
        for sm in r.star_reexports:
            for k, v in _collect_all_export_keys(sm, seen).items():
                if k != "default":
                    out[k] = v
        for k in r.reexports:
            out[k] = _resolve_export(mod_path, k)
        for k, v in r.direct_exports.items():
            out[k] = v
        return out

    for mpath in topo_order:
        rec = records[mpath]
        for stmt in rec.program.body:
            if isinstance(stmt, ast.ImportDeclaration):
                dep = resolve_relative_posix(mpath, stmt.source.value, js_files)
                if dep is not None:
                    for sp in stmt.specifiers:
                        if isinstance(sp, ast.ImportNamespaceSpecifier):
                            records[dep].needs_namespace_obj = True
                            if records[dep].namespace_obj_name is None:
                                records[dep].namespace_obj_name = _fresh_bundle_ident(f"{records[dep].prefix}ns")

    external_imports: List[ast.ImportDeclaration] = []
    ext_named_map: Dict[Tuple[str, str], str] = {}

    for mpath in topo_order:
        rec = records[mpath]
        analysis = analyze_scopes(rec.program)
        local_rewrites: Dict[str, str] = {}
        filtered_body: List[ast.Node] = []

        for stmt in rec.program.body:
            if isinstance(stmt, ast.ImportDeclaration):
                dep = resolve_relative_posix(mpath, stmt.source.value, js_files)
                if dep is not None:
                    for sp in stmt.specifiers:
                        if isinstance(sp, ast.ImportDefaultSpecifier):
                            local_rewrites[sp.local.name] = _resolve_export(dep, "default")
                        elif isinstance(sp, ast.ImportNamespaceSpecifier):
                            local_rewrites[sp.local.name] = _resolve_export(dep, "*")
                        elif isinstance(sp, ast.ImportSpecifier):
                            imp_n = sp.imported.name if isinstance(sp.imported, ast.Identifier) else sp.imported.value
                            local_rewrites[sp.local.name] = _resolve_export(dep, imp_n)
                    continue
                else:
                    ext_src = stmt.source.value
                    if not stmt.specifiers:
                        if not any(ei.source.value == ext_src and not ei.specifiers for ei in external_imports):
                            external_imports.append(stmt)
                        continue

                    kept_specs: List[ast.Node] = []
                    for sp in stmt.specifiers:
                        if isinstance(sp, ast.ImportDefaultSpecifier):
                            key = (ext_src, "default")
                            orig_loc = sp.local.name
                            if key in ext_named_map:
                                local_rewrites[orig_loc] = ext_named_map[key]
                            else:
                                fresh = orig_loc if mpath == entry_path else _fresh_bundle_ident(f"{rec.prefix}{orig_loc}")
                                sp.local.name = fresh
                                ext_named_map[key] = fresh
                                local_rewrites[orig_loc] = fresh
                                kept_specs.append(sp)
                        elif isinstance(sp, ast.ImportNamespaceSpecifier):
                            key = (ext_src, "*")
                            if key in ext_named_map:
                                local_rewrites[sp.local.name] = ext_named_map[key]
                            else:
                                orig_loc = sp.local.name
                                fresh = orig_loc if mpath == entry_path else _fresh_bundle_ident(f"{rec.prefix}{orig_loc}")
                                sp.local.name = fresh
                                ext_named_map[key] = fresh
                                local_rewrites[orig_loc] = fresh
                                kept_specs.append(sp)
                        elif isinstance(sp, ast.ImportSpecifier):
                            imp_n = sp.imported.name if isinstance(sp.imported, ast.Identifier) else sp.imported.value
                            key = (ext_src, imp_n)
                            orig_loc = sp.local.name
                            if key in ext_named_map:
                                local_rewrites[orig_loc] = ext_named_map[key]
                            else:
                                fresh = orig_loc if mpath == entry_path else _fresh_bundle_ident(f"{rec.prefix}{orig_loc}")
                                sp.local.name = fresh
                                ext_named_map[key] = fresh
                                local_rewrites[orig_loc] = fresh
                                kept_specs.append(sp)
                    if kept_specs:
                        external_imports.append(ast.ImportDeclaration(
                            specifiers=kept_specs,
                            source=ast.StringLiteral(value=ext_src, encryptable=False),
                        ))
                    continue

            if mpath == entry_path and isinstance(stmt, ast.ExportNamedDeclaration) and stmt.source is not None:
                dep = resolve_relative_posix(mpath, stmt.source.value, js_files)
                if dep is not None:
                    resolved_specs: List[ast.ExportSpecifier] = []
                    for sp in stmt.specifiers:
                        loc_n = sp.local.name if isinstance(sp.local, ast.Identifier) else sp.local.value
                        target_ident = _resolve_export(dep, loc_n)
                        resolved_specs.append(ast.ExportSpecifier(
                            local=ast.Identifier(target_ident),
                            exported=sp.exported,
                        ))
                    filtered_body.append(ast.ExportNamedDeclaration(declaration=None, specifiers=resolved_specs, source=None))
                    continue

            if mpath == entry_path and isinstance(stmt, ast.ExportAllDeclaration):
                dep = resolve_relative_posix(mpath, stmt.source.value, js_files)
                if dep is not None:
                    if stmt.exported is not None:
                        ns_ident = _resolve_export(dep, "*")
                        filtered_body.append(ast.ExportNamedDeclaration(
                            declaration=None,
                            specifiers=[ast.ExportSpecifier(local=ast.Identifier(ns_ident), exported=stmt.exported)],
                            source=None,
                        ))
                    else:
                        all_exps = _collect_all_export_keys(dep)
                        specs = [
                            ast.ExportSpecifier(local=ast.Identifier(loc_id), exported=ast.Identifier(exp_k))
                            for exp_k, loc_id in all_exps.items()
                            if exp_k != "default"
                        ]
                        if specs:
                            filtered_body.append(ast.ExportNamedDeclaration(declaration=None, specifiers=specs, source=None))
                    continue

            filtered_body.append(stmt)

        for orig_local, target_ident in local_rewrites.items():
            if orig_local == target_ident:
                continue
            b = analysis.module_scope.bindings.get(orig_local)
            if b is not None:
                for ref_id in b.ref_identifiers:
                    ref_id.name = target_ident

        if rec.needs_namespace_obj:
            if rec.namespace_obj_name is None:
                rec.namespace_obj_name = _fresh_bundle_ident(f"{rec.prefix}ns")
            all_exps = _collect_all_export_keys(mpath)
            props: List[ast.Node] = [
                ast.Property(
                    key=ast.Identifier(exp_k),
                    value=ast.FunctionExpression(
                        id=None,
                        params=[],
                        body=ast.BlockStatement([ast.ReturnStatement(ast.Identifier(loc_id))]),
                    ),
                    kind="get",
                    computed=False,
                    shorthand=False,
                )
                for exp_k, loc_id in all_exps.items()
            ]
            filtered_body.append(ast.VariableDeclaration(
                kind="const",
                declarations=[ast.VariableDeclarator(
                    id=ast.Identifier(rec.namespace_obj_name),
                    init=ast.CallExpression(
                        callee=ast.MemberExpression(ast.Identifier("Object"), ast.Identifier("freeze")),
                        arguments=[ast.ObjectExpression(properties=props)],
                    ),
                )],
            ))

        rec.program.body = filtered_body

    merged_ext_imports = _merge_external_imports(external_imports)

    combined_body: List[ast.Node] = list(merged_ext_imports)
    for mpath in topo_order:
        combined_body.extend(records[mpath].program.body)

    bundled_program = ast.Program(body=combined_body)
    absorbed = {p for p in topo_order if p != entry_path}
    return generate_js(bundled_program), absorbed


def _merge_external_imports(imports: List[ast.ImportDeclaration]) -> List[ast.ImportDeclaration]:
    by_source: Dict[str, List[ast.Node]] = {}
    order: List[str] = []
    side_effect_only: Set[str] = set()

    for imp in imports:
        src = imp.source.value
        if src not in by_source:
            by_source[src] = []
            order.append(src)
        if not imp.specifiers:
            side_effect_only.add(src)
        else:
            by_source[src].extend(imp.specifiers)

    out: List[ast.ImportDeclaration] = []
    for src in order:
        specs = by_source[src]
        if not specs:
            out.append(ast.ImportDeclaration(specifiers=[], source=ast.StringLiteral(src, encryptable=False)))
            continue
        ns_specs = [s for s in specs if isinstance(s, ast.ImportNamespaceSpecifier)]
        def_specs = [s for s in specs if isinstance(s, ast.ImportDefaultSpecifier)]
        named_specs = [s for s in specs if isinstance(s, ast.ImportSpecifier)]
        if ns_specs:
            for ns in ns_specs:
                out.append(ast.ImportDeclaration(specifiers=[ns], source=ast.StringLiteral(src, encryptable=False)))
        if def_specs or named_specs:
            out.append(ast.ImportDeclaration(
                specifiers=def_specs[:1] + named_specs,
                source=ast.StringLiteral(src, encryptable=False),
            ))
    return out
