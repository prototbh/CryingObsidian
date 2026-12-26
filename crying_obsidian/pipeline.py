from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from . import ast_nodes as ast
from .ciphers import (
    Level1StringVault,
    Level4PolymorphicVault,
    RollingChunkStringVault,
)
from .codegen import generate_js
from .parser import parse_js
from .rng import BuildRNG, NameGenerator, normalize_seed
from .scope import ModuleSignature, analyze_scopes
from .transforms.level1 import (
    Level1NumberObfuscator,
    StringEncryptionTransformer,
    TemplateLiteralLowerer,
    inject_after_imports,
    rename_identifiers_and_labels,
)
from .transforms.level2 import (
    ArithmeticNoiseTransformer,
    PropertyIndirectionTransformer,
)
from .transforms.level3 import (
    ControlFlowFlattener,
    OpaqueBranchInjector,
)
from .transforms.level4 import (
    LayeredStateMachineTransformer,
    TrampolineDispatcherTransformer,
    build_semantic_misdirection_ast,
    hide_named_imports_behind_namespaces,
)
from .transforms.level5_vm import (
    compile_program_multi_vm,
)

LEVEL_NAMES = {
    1: "No Skids (Light)",
    2: "Confuse Casual AI (Medium)",
    3: "Break Static Analysis (Heavy)",
    4: "AI Hallucinates / Partial Only (Extreme)",
    5: "Completely Cooked (Polymorphic Rolling-Key Hybrid VM)",
}


@dataclass
class ObfuscationStats:
    filename: str
    level: int
    seed: str
    original_size: int
    obfuscated_size: int
    bundled_modules: int = 1
    strings_encrypted: int = 0
    functions_mangled: int = 0
    vm_functions_compiled: int = 0
    vm_fallback_functions: int = 0
    vm_instructions_emitted: int = 0
    vm_partitions: int = 0
    cff_functions_flattened: int = 0
    opaque_branches_injected: int = 0
    trampolines_rewritten: int = 0
    verified: Optional[bool] = None
    verify_errors: List[str] = field(default_factory=list)
    original_signature: Optional[ModuleSignature] = None
    original_globals: Set[str] = field(default_factory=set)
    namespace_imports_hidden: bool = False


def obfuscate_source(
    source: str,
    level: int = 3,
    seed: Optional[str] = None,
    filename: str = "script.js",
    hot_function_names: Optional[Set[str]] = None,
    anti_beautify: bool = True,
    bundled_modules: int = 1,
    pack_key: Optional[str] = None,
    key_prop: str = "co:pack_key",
    relocated_png_map: Optional[Dict[str, str]] = None,
) -> Tuple[str, ObfuscationStats]:
    if level not in (1, 2, 3, 4, 5):
        raise ValueError(f"Protection level must be an integer from 1 to 5 (got {level!r})")

    canonical_seed = normalize_seed(seed)
    rng = BuildRNG(canonical_seed, salt=filename)

    program = parse_js(source, filename=filename)
    if relocated_png_map:
        for node in ast.walk_ast(program):
            if isinstance(node, ast.StringLiteral):
                raw_s = node.value.strip()
                norm_s = raw_s.replace("\\", "/").lstrip("./").lstrip("/").lower()
                if norm_s in relocated_png_map:
                    lead = "./" if raw_s.startswith("./") else ""
                    node.value = lead + relocated_png_map[norm_s]
                    node.raw = None

    analysis = analyze_scopes(program, hot_function_names=hot_function_names)
    orig_sig = analysis.signature
    orig_globals = set(analysis.globals_used)

    names = NameGenerator(rng.fork("names"), level=level)

    mangled_fns = rename_identifiers_and_labels(program, analysis, names)

    ns_hidden = False
    if level >= 4:
        ns_analysis = analyze_scopes(program, hot_function_names=hot_function_names)
        hide_named_imports_behind_namespaces(program, ns_analysis, names)
        ns_hidden = True

    vm_runtime_stmts: List[ast.Node] = []
    vm_fns_compiled = 0
    vm_fallbacks = 0
    vm_instrs = 0
    vm_str_bytes = 0
    vm_parts_active = 0
    if level == 5:
        mvm = compile_program_multi_vm(
            program=program,
            rng=rng.fork("l5_vm"),
            names=names,
            analysis_fn=analyze_scopes,
            hot_function_names=hot_function_names,
            anti_beautify=anti_beautify,
            pack_key=pack_key,
            key_prop=key_prop,
        )
        vm_runtime_stmts = mvm.runtime_stmts
        vm_fns_compiled = mvm.vm_functions_compiled
        vm_fallbacks = mvm.vm_fallback_functions
        vm_instrs = mvm.vm_instructions_emitted
        vm_str_bytes = mvm.vm_str_bytes
        vm_parts_active = mvm.vm_partitions_active

    TemplateLiteralLowerer().visit(program)

    if level >= 2:
        PropertyIndirectionTransformer().visit(program)

    misdirection_stmts: List[ast.Node] = []
    trampoline_stmts: List[ast.Node] = []
    cff_count = 0
    opaque_count = 0
    trampoline_count = 0

    if level == 1:
        l1_vault = Level1StringVault(rng.fork("l1_str"), names)
        StringEncryptionTransformer(l1_vault.register).visit(program)
        Level1NumberObfuscator(rng.fork("l1_num")).visit(program)
        vault_stmts = l1_vault.build_runtime_ast()
        strings_encrypted = l1_vault.encrypted_count

    elif level == 2:
        l2_vault = RollingChunkStringVault(rng.fork("l2_str"), names, dynamic_key=False)
        StringEncryptionTransformer(l2_vault.register).visit(program)
        vault_stmts = l2_vault.finalize_and_build_ast()
        ArithmeticNoiseTransformer(rng.fork("l2_num")).visit(program)
        strings_encrypted = l2_vault.encrypted_count

    elif level == 3:
        l3_vault = RollingChunkStringVault(rng.fork("l3_str"), names, dynamic_key=True)
        cff = ControlFlowFlattener(
            rng.fork("l3_cff"),
            names,
            opaque_var=l3_vault.opaque_var_name,
            xor_transitions=False,
            nested_dispatch=True,
        )
        cff.visit(program)
        cff_count = cff.flattened_count

        opq = OpaqueBranchInjector(
            rng.fork("l3_opq"),
            names,
            opaque_var=l3_vault.opaque_var_name,
            opaque_value=l3_vault.opaque_value,
        )
        opq.visit(program)
        opaque_count = opq.injected_count

        StringEncryptionTransformer(l3_vault.register).visit(program)
        vault_stmts = l3_vault.finalize_and_build_ast()
        ArithmeticNoiseTransformer(rng.fork("l3_num")).visit(program)
        strings_encrypted = l3_vault.encrypted_count

    elif level == 4:
        poly_vault = Level4PolymorphicVault(rng.fork("l4_poly"), names)
        misdirection_stmts, decoy_helpers = build_semantic_misdirection_ast(rng.fork("l4_mis"), names)
        for ms in misdirection_stmts:
            PropertyIndirectionTransformer().visit(ms)

        lsm = LayeredStateMachineTransformer(
            rng.fork("l4_lsm"), names, opaque_var=poly_vault.opaque_var_name
        )
        lsm.visit(program)

        cff = ControlFlowFlattener(
            rng.fork("l4_cff"),
            names,
            opaque_var=poly_vault.opaque_var_name,
            xor_transitions=True,
            nested_dispatch=True,
        )
        cff.visit(program)
        cff_count = cff.flattened_count + lsm.transformed_count

        opq = OpaqueBranchInjector(
            rng.fork("l4_opq"),
            names,
            opaque_var=poly_vault.opaque_var_name,
            opaque_value=poly_vault.opaque_value,
            decoy_helpers=decoy_helpers,
        )
        opq.visit(program)
        opaque_count = opq.injected_count

        tramp = TrampolineDispatcherTransformer(
            rng.fork("l4_tramp"),
            names,
            opaque_var=poly_vault.opaque_var_name,
            opaque_value=poly_vault.opaque_value,
        )
        tramp.visit(program)
        trampoline_count = tramp.rewritten_count
        trampoline_stmts = tramp.build_dispatcher_ast()

        str_enc = StringEncryptionTransformer(poly_vault.register)
        str_enc.visit(program)
        for ms in misdirection_stmts:
            str_enc.visit(ms)

        vault_stmts = poly_vault.finalize_and_build_ast()

        noise = ArithmeticNoiseTransformer(rng.fork("l4_num"))
        noise.visit(program)
        for ms in misdirection_stmts:
            noise.visit(ms)

        strings_encrypted = poly_vault.encrypted_count

    else:
        has_outer_strings = any(
            isinstance(n, ast.StringLiteral) and n.encryptable and len(n.value) >= 1
            for n in ast.walk_ast(program)
        )
        has_fallback_fns = vm_fallbacks > 0

        if has_outer_strings or has_fallback_fns:
            l5_outer_vault = RollingChunkStringVault(rng.fork("l5_outer_str"), names, dynamic_key=True)
            if has_fallback_fns:
                lsm = LayeredStateMachineTransformer(
                    rng.fork("l5_lsm"), names, opaque_var=l5_outer_vault.opaque_var_name
                )
                lsm.visit(program)
                cff = ControlFlowFlattener(
                    rng.fork("l5_cff"),
                    names,
                    opaque_var=l5_outer_vault.opaque_var_name,
                    xor_transitions=True,
                    nested_dispatch=True,
                )
                cff.visit(program)
                cff_count = cff.flattened_count + lsm.transformed_count
                opq = OpaqueBranchInjector(
                    rng.fork("l5_opq"),
                    names,
                    opaque_var=l5_outer_vault.opaque_var_name,
                    opaque_value=l5_outer_vault.opaque_value,
                )
                opq.visit(program)
                opaque_count = opq.injected_count

            StringEncryptionTransformer(l5_outer_vault.register).visit(program)
            vault_stmts = l5_outer_vault.finalize_and_build_ast() if (
                l5_outer_vault.encrypted_count > 0 or cff_count > 0 or opaque_count > 0
            ) else []
            outer_str_count = l5_outer_vault.encrypted_count
        else:
            vault_stmts = []
            outer_str_count = 0

        ArithmeticNoiseTransformer(rng.fork("l5_num")).visit(program)
        strings_encrypted = outer_str_count + (max(1, vm_str_bytes // 6) if vm_str_bytes > 0 else 0)

    combined_runtime = vault_stmts + misdirection_stmts + trampoline_stmts + vm_runtime_stmts
    inject_after_imports(program, combined_runtime)

    obfuscated_js = generate_js(program)

    stats = ObfuscationStats(
        filename=filename,
        level=level,
        seed=canonical_seed,
        original_size=len(source.encode("utf-8")),
        obfuscated_size=len(obfuscated_js.encode("utf-8")),
        bundled_modules=bundled_modules,
        strings_encrypted=strings_encrypted,
        functions_mangled=mangled_fns,
        vm_functions_compiled=vm_fns_compiled,
        vm_fallback_functions=vm_fallbacks,
        vm_instructions_emitted=vm_instrs,
        vm_partitions=vm_parts_active,
        cff_functions_flattened=cff_count,
        opaque_branches_injected=opaque_count,
        trampolines_rewritten=trampoline_count,
        original_signature=orig_sig,
        original_globals=orig_globals,
        namespace_imports_hidden=ns_hidden,
    )
    return obfuscated_js, stats
