from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import struct
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple, Union

from .. import ast_nodes as ast
from ..codegen import generate_js
from ..ciphers import (
    PACK_KEY_PBKDF2_ITERS,
    RuntimeCryptoSuite,
    SynthesizedByteCircuit,
    SynthesizedRollingState,
    arx_prf4,
    arx_prf_stream_xor,
    build_ident_keybind_entangled_js,
    derive_pack_key_root256,
    encode_custom64,
    imul32,
    make_shuffled_alphabet,
    random_odd_byte,
    random_odd_u32,
    seal_authenticated_chacha20_container,
    split_const_js,
    string_to_utf16_payload,
    utf16_payload_to_string,
)
from ..parser import parse_js
from ..rng import BuildRNG, NameGenerator, hkdf_expand_sha256
from ..scope import Binding, Scope, ScopeAnalysis, collect_pattern_identifiers


class VMUnsupportedConstruct(Exception):
    pass


def _contains_top_level_await(node: ast.Node) -> bool:
    if isinstance(node, ast.FunctionNode):
        return False
    if isinstance(node, ast.AwaitExpression):
        return True
    return any(_contains_top_level_await(ch) for ch in ast.iter_child_nodes(node))


def _can_wrap_top_level_stmt_in_vm(stmt: ast.Node) -> bool:
    if _contains_top_level_await(stmt):
        return False
    for sub in ast.walk_ast(stmt):
        if isinstance(sub, (
            ast.SuperExpression,
            ast.MetaProperty,
            ast.PrivateIdentifier,
            ast.YieldExpression,
            ast.ImportExpression,
            ast.TaggedTemplateExpression,
            ast.ClassDeclaration,
            ast.ClassExpression,
        )):
            return False
        if isinstance(sub, ast.ForInOfStatement) and sub.is_await:
            return False
        if isinstance(sub, ast.Identifier) and sub.name in ("arguments", "eval"):
            return False
    return True


def virtualize_top_level_module_init(
    program: ast.Program,
    names: NameGenerator,
    boot_names_out: Optional[Set[str]] = None,
) -> int:
    imports_head: List[ast.Node] = []
    hoisted_fns: List[ast.Node] = []
    lifted_vars: List[str] = []
    seen_lifted: Set[str] = set()
    deferred_export_specs: List[ast.ExportSpecifier] = []
    ordered_tail: List[ast.Node] = []
    boot_chunk: List[ast.Node] = []
    boot_fn_count = 0

    def _flush_boot_chunk() -> None:
        nonlocal boot_chunk, boot_fn_count
        if not boot_chunk:
            return
        boot_name = names.next_name("bt")
        if boot_names_out is not None:
            boot_names_out.add(boot_name)
        hoisted_fns.append(ast.FunctionDeclaration(
            id=ast.Identifier(boot_name),
            params=[],
            body=ast.BlockStatement(body=boot_chunk),
            is_async=False,
            is_generator=False,
            is_hot=False,
        ))
        ordered_tail.append(ast.ExpressionStatement(
            expression=ast.CallExpression(callee=ast.Identifier(boot_name), arguments=[])
        ))
        boot_chunk = []
        boot_fn_count += 1

    def _lift_var_decl(vdecl: ast.VariableDeclaration, is_exported: bool) -> None:
        for d in vdecl.declarations:
            for ident in collect_pattern_identifiers(d.id):
                if ident.name not in seen_lifted:
                    seen_lifted.add(ident.name)
                    lifted_vars.append(ident.name)
                if is_exported:
                    deferred_export_specs.append(ast.ExportSpecifier(
                        local=ast.Identifier(ident.name),
                        exported=ast.Identifier(ident.name),
                    ))
            if d.init is not None:
                boot_chunk.append(ast.ExpressionStatement(
                    expression=ast.AssignmentExpression(operator="=", left=d.id.clone(), right=d.init)
                ))

    for stmt in program.body:
        if isinstance(stmt, ast.ImportDeclaration):
            imports_head.append(stmt)
            continue

        if isinstance(stmt, ast.FunctionDeclaration):
            hoisted_fns.append(stmt)
            continue

        if isinstance(stmt, ast.ExportNamedDeclaration):
            if stmt.declaration is not None:
                if isinstance(stmt.declaration, ast.FunctionDeclaration):
                    hoisted_fns.append(stmt)
                    continue
                if isinstance(stmt.declaration, ast.VariableDeclaration) and _can_wrap_top_level_stmt_in_vm(stmt.declaration):
                    _lift_var_decl(stmt.declaration, is_exported=True)
                    continue
            _flush_boot_chunk()
            ordered_tail.append(stmt)
            continue

        if isinstance(stmt, ast.ExportDefaultDeclaration):
            if isinstance(stmt.declaration, ast.FunctionDeclaration):
                hoisted_fns.append(stmt)
                continue
            _flush_boot_chunk()
            ordered_tail.append(stmt)
            continue

        if isinstance(stmt, ast.ExportAllDeclaration):
            _flush_boot_chunk()
            ordered_tail.append(stmt)
            continue

        if isinstance(stmt, ast.VariableDeclaration) and _can_wrap_top_level_stmt_in_vm(stmt):
            _lift_var_decl(stmt, is_exported=False)
            continue

        if _can_wrap_top_level_stmt_in_vm(stmt):
            boot_chunk.append(stmt)
            continue

        _flush_boot_chunk()
        ordered_tail.append(stmt)

    _flush_boot_chunk()

    if boot_fn_count == 0:
        return 0

    rebuilt: List[ast.Node] = list(imports_head)
    if lifted_vars:
        rebuilt.append(ast.VariableDeclaration(
            kind="let",
            declarations=[ast.VariableDeclarator(id=ast.Identifier(nm), init=None) for nm in lifted_vars],
        ))
    rebuilt.extend(hoisted_fns)
    rebuilt.extend(ordered_tail)
    if deferred_export_specs:
        rebuilt.append(ast.ExportNamedDeclaration(declaration=None, specifiers=deferred_export_specs, source=None))
    program.body = rebuilt
    return boot_fn_count


ALL_OPCODES: Tuple[str, ...] = (
    "OP_UNDEF", "OP_NULL", "OP_TRUE", "OP_FALSE", "OP_THIS",
    "OP_POP", "OP_DUP", "OP_DUP2", "OP_SWAP",
    "OP_ARRAY_PUSH", "OP_ARRAY_HOLE", "OP_ARRAY_SPREAD",
    "OP_OBJECT", "OP_DEFINE_PROP", "OP_OBJECT_SPREAD", "OP_GET_PROP", "OP_SET_PROP", "OP_SET_PROP_VOID", "OP_DELETE_PROP",
    "OP_ADD", "OP_SUB", "OP_MUL", "OP_DIV", "OP_MOD", "OP_EXP",
    "OP_BAND", "OP_BOR", "OP_BXOR", "OP_SHL", "OP_SHR", "OP_USHR",
    "OP_EQ", "OP_NEQ", "OP_SEQ", "OP_SNEQ", "OP_LT", "OP_LTE", "OP_GT", "OP_GTE", "OP_IN", "OP_INSTANCEOF",
    "OP_NEG", "OP_POS", "OP_NOT", "OP_BNOT", "OP_TYPEOF", "OP_VOID", "OP_BIGINT",
    "OP_CALL_ARR", "OP_CALL_METHOD_ARR", "OP_NEW_ARR",
    "OP_GET_ITER", "OP_ITER_REST", "OP_FOR_IN_KEYS",
    "OP_TRY_POP", "OP_THROW", "OP_AWAIT", "OP_RET",
    "OP_IMM_I8", "OP_IMM_I16", "OP_IMM_I32", "OP_IMM_F64",
    "OP_STR", "OP_STR_HOT", "OP_STR_JOIN",
    "OP_LOAD_LOCAL", "OP_STORE_LOCAL",
    "OP_CELL_NEW", "OP_CELL_GET_LOCAL", "OP_CELL_SET_LOCAL", "OP_CELL_REBOX",
    "OP_LOAD_UPVAL", "OP_STORE_UPVAL", "OP_CELL_GET_UPVAL", "OP_CELL_SET_UPVAL",
    "OP_LOAD_ROOT", "OP_LOAD_STD",
    "OP_LOAD_HEAP", "OP_STORE_HEAP",
    "OP_LOAD_PRIV_HEAP", "OP_STORE_PRIV_HEAP",
    "OP_LOAD_EXT", "OP_STORE_EXT",
    "OP_GET_ARG", "OP_REST_ARGS",
    "OP_ARRAY", "OP_OBJ_REST", "OP_CALL", "OP_CALL_METHOD", "OP_NEW", "OP_CLOSURE", "OP_PEER_CLOSURE",
    "OP_JMP", "OP_JMP_FALSE", "OP_JMP_TRUE", "OP_JMP_NULLISH", "OP_JMP_UNDEF",
    "OP_LT_JMPF", "OP_SEQ_JMPF",
    "OP_ITER_NEXT", "OP_TRY_PUSH",
    "OP_INC_REG_VOID", "OP_INC_REG_PRE", "OP_INC_REG_POST",
    "OP_FUSED_SET_REG_IMM", "OP_FUSED_MOV_REG", "OP_FUSED_ARG_TO_REG", "OP_FUSED_ADD_REG3",
    "OP_FUSED_GET_REG_IDX", "OP_FUSED_GET_REG_IDX_STORE", "OP_FUSED_SET_REG_IDX_VOID",
    "OP_FUSED_BIN_RR", "OP_FUSED_BIN_RI", "OP_FUSED_BIN_RR_STORE", "OP_FUSED_BIN_RI_STORE",
    "OP_TOS_IMM_BIN", "OP_TOS_REG_BIN",
    "OP_FUSED_REG_LT_REG_JMPF", "OP_FUSED_REG_LT_IMM_JMPF",
    "OP_FUSED_GET_REG_PROP", "OP_FUSED_LOAD_ROOT_PROP",
)

_FUSED_BIN_OPS: Tuple[str, ...] = (
    "OP_ADD", "OP_SUB", "OP_MUL", "OP_DIV", "OP_MOD",
    "OP_BAND", "OP_BOR", "OP_BXOR", "OP_SHL", "OP_SHR", "OP_USHR",
    "OP_SEQ", "OP_SNEQ", "OP_LT", "OP_LTE", "OP_GT", "OP_GTE",
)

_ALIASED_OPCODES: Tuple[str, ...] = (
    "OP_UNDEF", "OP_TRUE", "OP_FALSE", "OP_POP", "OP_DUP",
    "OP_IMM_I8", "OP_IMM_I16", "OP_STR", "OP_STR_JOIN",
    "OP_LOAD_LOCAL", "OP_STORE_LOCAL", "OP_LOAD_ROOT",
    "OP_GET_PROP", "OP_SET_PROP",
    "OP_ADD", "OP_SUB", "OP_MUL", "OP_SEQ", "OP_SNEQ", "OP_LT",
    "OP_CALL", "OP_CALL_METHOD", "OP_JMP", "OP_JMP_FALSE", "OP_RET",
    "OP_FUSED_SET_REG_IMM",
)

_ZERO_ARG_OPS: Set[str] = {
    "OP_UNDEF", "OP_NULL", "OP_TRUE", "OP_FALSE", "OP_THIS",
    "OP_POP", "OP_DUP", "OP_DUP2", "OP_SWAP",
    "OP_ARRAY_PUSH", "OP_ARRAY_HOLE", "OP_ARRAY_SPREAD",
    "OP_OBJECT", "OP_DEFINE_PROP", "OP_OBJECT_SPREAD", "OP_GET_PROP", "OP_SET_PROP", "OP_SET_PROP_VOID", "OP_DELETE_PROP",
    "OP_ADD", "OP_SUB", "OP_MUL", "OP_DIV", "OP_MOD", "OP_EXP",
    "OP_BAND", "OP_BOR", "OP_BXOR", "OP_SHL", "OP_SHR", "OP_USHR",
    "OP_EQ", "OP_NEQ", "OP_SEQ", "OP_SNEQ", "OP_LT", "OP_LTE", "OP_GT", "OP_GTE", "OP_IN", "OP_INSTANCEOF",
    "OP_NEG", "OP_POS", "OP_NOT", "OP_BNOT", "OP_TYPEOF", "OP_VOID", "OP_BIGINT",
    "OP_CALL_ARR", "OP_CALL_METHOD_ARR", "OP_NEW_ARR",
    "OP_GET_ITER", "OP_ITER_REST", "OP_FOR_IN_KEYS",
    "OP_TRY_POP", "OP_THROW", "OP_AWAIT", "OP_RET",
}

_U16_SINGLE_OPS: Set[str] = {
    "OP_LOAD_LOCAL", "OP_STORE_LOCAL",
    "OP_CELL_NEW", "OP_CELL_GET_LOCAL", "OP_CELL_SET_LOCAL", "OP_CELL_REBOX",
    "OP_LOAD_ROOT", "OP_LOAD_HEAP", "OP_STORE_HEAP",
    "OP_LOAD_PRIV_HEAP", "OP_STORE_PRIV_HEAP",
    "OP_LOAD_EXT", "OP_STORE_EXT",
    "OP_GET_ARG", "OP_REST_ARGS",
    "OP_ARRAY", "OP_OBJ_REST", "OP_CALL", "OP_CALL_METHOD", "OP_NEW",
}

_BRANCH_OPS: Set[str] = {
    "OP_JMP", "OP_JMP_FALSE", "OP_JMP_TRUE", "OP_JMP_NULLISH", "OP_JMP_UNDEF", "OP_LT_JMPF", "OP_SEQ_JMPF", "OP_ITER_NEXT",
}

_UNCOND_TERMINATORS: Set[str] = {"OP_JMP", "OP_RET", "OP_THROW"}

_BIN_OP_TO_OPCODE: Dict[str, str] = {
    "+": "OP_ADD", "-": "OP_SUB", "*": "OP_MUL", "/": "OP_DIV", "%": "OP_MOD", "**": "OP_EXP",
    "&": "OP_BAND", "|": "OP_BOR", "^": "OP_BXOR", "<<": "OP_SHL", ">>": "OP_SHR", ">>>": "OP_USHR",
    "==": "OP_EQ", "!=": "OP_NEQ", "===": "OP_SEQ", "!==": "OP_SNEQ",
    "<": "OP_LT", "<=": "OP_LTE", ">": "OP_GT", ">=": "OP_GTE",
    "in": "OP_IN", "instanceof": "OP_INSTANCEOF",
}

_OPCODE_TO_JS_BIN: Dict[str, str] = {v: k for k, v in _BIN_OP_TO_OPCODE.items()}

_UNARY_OP_TO_OPCODE: Dict[str, str] = {
    "-": "OP_NEG", "+": "OP_POS", "!": "OP_NOT", "~": "OP_BNOT", "typeof": "OP_TYPEOF", "void": "OP_VOID",
}

_VM_INTRINSIC_WORDS: Tuple[str, ...] = (
    "Object",
    "defineProperty",
    "assign",
    "keys",
    "Symbol",
    "iterator",
    "Set",
    "String",
    "has",
    "next",
    "done",
    "value",
    "enumerable",
    "configurable",
    "writable",
)

_VM_STD_GLOBALS: Tuple[str, ...] = (
    "Object", "Array", "String", "Number", "Boolean", "Math", "Date",
    "Map", "Set", "WeakMap", "WeakSet", "Promise", "Symbol", "RegExp",
    "Error", "TypeError", "RangeError", "JSON",
    "Uint8Array", "Uint16Array", "Uint32Array", "Int32Array", "Float64Array",
    "ArrayBuffer", "DataView", "parseInt", "parseFloat", "isFinite", "isNaN",
)

_VM_STD_PRIMS: Tuple[str, ...] = ("__UNDEF", "__NULL", "__TRUE", "__FALSE")


@dataclass
class _IRLabel:
    label_id: int


@dataclass
class _IRJunk:
    raw_bytes: List[int]


@dataclass
class _IRInstr:
    op: str
    args: Tuple[Any, ...] = ()


IRItem = Union[_IRLabel, _IRJunk, _IRInstr]


def _ir_item_byte_size(item: IRItem) -> int:
    if isinstance(item, _IRLabel):
        return 0
    if isinstance(item, _IRJunk):
        return len(item.raw_bytes)
    op = item.op
    if op in _ZERO_ARG_OPS:
        return 1
    if op in ("OP_IMM_I8", "OP_STR_JOIN", "OP_LOAD_STD"):
        return 2
    if op in _U16_SINGLE_OPS or op == "OP_IMM_I16":
        return 3
    if op in (
        "OP_LOAD_UPVAL", "OP_STORE_UPVAL", "OP_CELL_GET_UPVAL", "OP_CELL_SET_UPVAL",
        "OP_INC_REG_VOID", "OP_INC_REG_PRE", "OP_INC_REG_POST",
        "OP_TOS_IMM_BIN", "OP_TOS_REG_BIN",
    ):
        return 4
    if op in (
        "OP_IMM_I32", "OP_FUSED_SET_REG_IMM", "OP_FUSED_MOV_REG", "OP_FUSED_ARG_TO_REG",
        "OP_FUSED_GET_REG_IDX", "OP_TRY_PUSH",
    ) or op in _BRANCH_OPS:
        return 5
    if op in ("OP_CLOSURE", "OP_FUSED_BIN_RR", "OP_FUSED_BIN_RI"):
        return 6
    if op in ("OP_FUSED_ADD_REG3", "OP_FUSED_GET_REG_IDX_STORE", "OP_FUSED_SET_REG_IDX_VOID"):
        return 7
    if op in ("OP_STR", "OP_PEER_CLOSURE", "OP_FUSED_BIN_RR_STORE", "OP_FUSED_BIN_RI_STORE"):
        return 8
    if op in ("OP_IMM_F64", "OP_FUSED_REG_LT_REG_JMPF", "OP_FUSED_REG_LT_IMM_JMPF"):
        return 9
    if op in ("OP_STR_HOT", "OP_FUSED_GET_REG_PROP", "OP_FUSED_LOAD_ROOT_PROP"):
        return 10
    raise AssertionError(f"Unknown IR opcode byte width: {op}")


@dataclass
class _LoopTarget:
    label: Optional[str]
    break_lbl: int
    continue_lbl: Optional[int]
    try_depth: int
    finally_depth: int


@dataclass
class _FinallyHook:
    finally_entry_lbl: int
    comp_kind_reg: int
    comp_val_reg: int
    try_depth_outside: int
    jump_routes: List[Tuple[int, int]] = field(default_factory=list)

    def register_jump_route(self, target_lbl: int) -> int:
        for cid, tlbl in self.jump_routes:
            if tlbl == target_lbl:
                return cid
        cid = 3 + len(self.jump_routes)
        self.jump_routes.append((cid, target_lbl))
        return cid


@dataclass
class _CompiledFunction:
    fn_id: int
    entry_offset: int
    num_regs: int
    init_rk: int
    cap_token: int
    is_async: bool
    instruction_count: int


class _VMFunctionContext:
    def __init__(
        self,
        parent: Optional["_VMFunctionContext"],
        is_async: bool,
        is_arrow: bool,
        is_hot: bool,
        captured_bindings: Set[Binding],
    ) -> None:
        self.parent = parent
        self.is_async = is_async
        self.is_arrow = is_arrow
        self.is_hot = is_hot
        self.captured_bindings = captured_bindings
        self.binding_to_reg: Dict[Binding, int] = {}
        self.boxed_regs: List[int] = []
        self.num_regs: int = 0
        self.ir: List[IRItem] = []
        self._next_label: int = 1
        self.loops: List[_LoopTarget] = []
        self.finally_stack: List[_FinallyHook] = []
        self.try_depth: int = 0

    def new_label(self) -> int:
        lbl = self._next_label
        self._next_label += 1
        return lbl

    def mark_label(self, lbl: int) -> None:
        self.ir.append(_IRLabel(lbl))

    def emit(self, op: str, *args: Any) -> None:
        self.ir.append(_IRInstr(op, args))

    def alloc_reg(self, binding: Optional[Binding] = None) -> int:
        if binding is not None and binding in self.binding_to_reg:
            return self.binding_to_reg[binding]
        r = self.num_regs
        self.num_regs += 1
        if binding is not None:
            self.binding_to_reg[binding] = r
            if binding in self.captured_bindings:
                self.boxed_regs.append(r)
        return r

    def resolve_vm_var(self, binding: Binding) -> Optional[Tuple[int, int, bool]]:
        depth = 0
        cur: Optional[_VMFunctionContext] = self
        while cur is not None:
            if binding in cur.binding_to_reg:
                return depth, cur.binding_to_reg[binding], (binding in cur.captured_bindings)
            cur = cur.parent
            depth += 1
        return None


class Level5BytecodeVMCompiler:
    def __init__(
        self,
        rng: BuildRNG,
        names: NameGenerator,
        analysis: ScopeAnalysis,
        anti_beautify: bool = True,
        pack_key: Optional[str] = None,
        key_prop: str = "co:pack_key",
        mc_server_ns_ident: Optional[str] = None,
        mc_namespaces: Optional[Sequence[Tuple[str, str]]] = None,
        suite: Optional[RuntimeCryptoSuite] = None,
        part_idx: int = 0,
        pk_part_key32: Optional[bytes] = None,
        pk_derive_fn_name: str = "",
        pk_flush_fn_name: str = "",
    ) -> None:
        self.rng = rng
        self.names = names
        self.analysis = analysis
        self.anti_beautify = anti_beautify
        self.pack_key = pack_key if (pack_key is not None and pack_key != "") else None
        self.key_prop = key_prop or "co:pack_key"
        self.mc_server_ns_ident = mc_server_ns_ident
        self.mc_namespaces: List[Tuple[str, str]] = list(mc_namespaces) if mc_namespaces else (
            [(mc_server_ns_ident, "@minecraft/server")] if mc_server_ns_ident else []
        )
        self.suite: RuntimeCryptoSuite = suite if suite is not None else RuntimeCryptoSuite(rng.fork("fb_suite"), names)
        self.part_idx: int = part_idx
        self.pk_part_key32: Optional[bytes] = pk_part_key32
        self.pk_derive_fn_name: str = pk_derive_fn_name
        self.pk_flush_fn_name: str = pk_flush_fn_name

        byte_pool = list(range(256))
        rng.shuffle(byte_pool)
        cursor = 0
        self.op_aliases: Dict[str, List[int]] = {}
        for name in ALL_OPCODES:
            count = rng.randint(2, 3) if name in _ALIASED_OPCODES else 1
            self.op_aliases[name] = byte_pool[cursor:cursor + count]
            cursor += count

        num_decoys = rng.randint(18, 24)
        self.decoy_op_bytes: List[int] = byte_pool[cursor:cursor + num_decoys]

        self.disp_odd: int = random_odd_byte(rng)
        self.disp_add: int = rng.randint(1, 254)

        self.little_endian: bool = rng.choice([True, False])
        self.byte_circuit = SynthesizedByteCircuit(rng.fork("vm_bcirc"), num_gates=5)
        self.rk_stepper = SynthesizedRollingState(rng.fork("vm_rkstep"))

        self.swap_str_wire: bool = rng.choice([True, False])
        self.swap_upval_wire: bool = rng.choice([True, False])
        self.swap_closure_wire: bool = rng.choice([True, False])
        self.swap_reg_imm_wire: bool = rng.choice([True, False])
        self.swap_branch_wire: bool = rng.choice([True, False])
        self.add3_perm: List[int] = [0, 1, 2]
        rng.shuffle(self.add3_perm)
        self.bin_subop_perm: List[int] = list(range(len(_FUSED_BIN_OPS)))
        rng.shuffle(self.bin_subop_perm)
        self.bin_subop_mask: int = rng.randint(0x11, 0xEE)
        self._op_to_bin_subop: Dict[str, int] = {
            op_nm: (self.bin_subop_perm[idx] ^ self.bin_subop_mask) & 0xFF
            for idx, op_nm in enumerate(_FUSED_BIN_OPS)
        }

        self.meta_perm: List[int] = [0, 1, 2, 3]
        rng.shuffle(self.meta_perm)
        self.env_perm: List[int] = [0, 1]
        rng.shuffle(self.env_perm)
        self.try_perm: List[int] = [0, 1, 2]
        rng.shuffle(self.try_perm)

        self.dom_tag: str = rng.rand_bytes(5).hex()
        self.vm_master_key: bytes = rng.derive_domain_key(f"vm_master_p{part_idx}", 32)
        self.bc_enc_key: bytes = hkdf_expand_sha256(self.vm_master_key, f"{self.dom_tag}:be".encode("utf-8"), 32)
        self.bc_mac_key: bytes = hkdf_expand_sha256(self.vm_master_key, f"{self.dom_tag}:bm".encode("utf-8"), 32)
        self.str_enc_key: bytes = hkdf_expand_sha256(self.vm_master_key, f"{self.dom_tag}:se".encode("utf-8"), 32)
        self.str_mac_key: bytes = hkdf_expand_sha256(self.vm_master_key, f"{self.dom_tag}:sm".encode("utf-8"), 32)
        self.meta_enc_key: bytes = hkdf_expand_sha256(self.vm_master_key, f"{self.dom_tag}:me".encode("utf-8"), 32)
        self.meta_mac_key: bytes = hkdf_expand_sha256(self.vm_master_key, f"{self.dom_tag}:mm".encode("utf-8"), 32)
        self.cap_prf_key: bytes = hkdf_expand_sha256(self.vm_master_key, f"{self.dom_tag}:cp".encode("utf-8"), 32)
        self.lstr_prf_key: bytes = hkdf_expand_sha256(self.vm_master_key, f"{self.dom_tag}:ls".encode("utf-8"), 32)
        self.disp_prf_key: bytes = hkdf_expand_sha256(self.vm_master_key, f"{self.dom_tag}:dp".encode("utf-8"), 32)

        self.cap_key4: Tuple[int, int, int, int] = struct.unpack("<4I", self.cap_prf_key[:16])
        self.peer_edge_key4: Tuple[int, int, int, int] = struct.unpack("<4I", self.cap_prf_key[16:32])
        self.wire_cap_pad32: int = struct.unpack("<I", self.disp_prf_key[4:8])[0]
        self.lstr_key4: Tuple[int, int, int, int] = struct.unpack("<4I", self.lstr_prf_key[:16])
        self.hot_mask_seed: int = struct.unpack("<I", self.lstr_prf_key[16:20])[0] | 1
        self.hot_mask_mult: int = struct.unpack("<I", self.lstr_prf_key[20:24])[0] | 1

        self.sg_target16: int = rng.randint(0x1101, 0x7EFE)
        self.sg_basis16: int = rng.randint(0x1001, 0xFFFF)
        self.sg_mult16: int = rng.randint(0x1001, 0x7FFF) | 1
        self.cap_tweak_salt: int = rng.randint(0x1001, 0x7EFE)
        self.str_nonce_mask16: int = rng.randint(0x1001, 0xFEFE)
        self.intr_tweak32: int = rng.rand_u32() | 1
        self.part_domain_u32: int = rng.rand_u32() | 1

        self.disp_mask_byte: int = self.disp_prf_key[0]
        self.expected_disp_mask: int = ((self.disp_mask_byte ^ (self.sg_target16 & 0xFF)) & 0xFF)

        self.ab_basis: int = rng.rand_u32() | 1
        self.ab_mult: int = random_odd_u32(rng)
        self.ab_target: int = rng.rand_u32() | 1

        self.intr_perm: List[int] = list(range(10))
        rng.shuffle(self.intr_perm)
        total_std = len(_VM_STD_GLOBALS) + len(_VM_STD_PRIMS)
        self.std_perm: List[int] = list(range(total_std))
        rng.shuffle(self.std_perm)
        self._std_key_to_phys: Dict[str, int] = {}
        for idx, gname in enumerate(_VM_STD_GLOBALS):
            self._std_key_to_phys[gname] = self.std_perm[idx]
        for idx, pname in enumerate(_VM_STD_PRIMS):
            self._std_key_to_phys[pname] = self.std_perm[len(_VM_STD_GLOBALS) + idx]
        self.std_slot_mask: int = rng.randint(0x13, 0xEC)
        self.heap_slot_mask: int = rng.randint(0x0101, 0x7EFE)
        self.priv_heap_slot_mask: int = rng.randint(0x0101, 0x7EFE)
        self.peer_slot_mask: int = rng.randint(0x15, 0xEA)
        self.peer_canon_mask: int = rng.randint(0x0101, 0x7EFE)
        self.str_ring_mult: int = rng.randint(0x1101, 0x7EFE) | 1

        self.bytecode: List[int] = []
        self.str_blob: List[int] = []
        self._intr_logical_to_dec: List[int] = []
        self.intr_blob_len: int = self._encode_intrinsic_table()
        self._str_dedup_map: Dict[str, Tuple[int, int, int]] = {}
        self.hot_str_slot_count: int = 0
        self.compiled_fns: List[_CompiledFunction] = []

        self.root_exprs: List[ast.Node] = [ast.Identifier("globalThis")]
        self._root_name_to_idx: Dict[str, int] = {"globalThis": 0}

        self.ext_mut_names: List[str] = []
        self._ext_mut_to_id: Dict[str, int] = {}
        self.shared_heap_var: str = ""
        self.shared_heap_map: Dict[str, int] = {}
        self.uses_shared_heap: bool = False
        self.priv_heap_var: str = ""
        self.priv_heap_map: Dict[str, int] = {}
        self.uses_priv_heap: bool = False

        self.peer_memo_var: str = ""
        self.peer_fn_directory: Dict[str, Tuple[int, int, int]] = {}
        self.peer_runner_names: List[str] = []
        self.uses_peer_closure: bool = False

        self.vm_exec_sync_name = names.next_name("vms")
        self.vm_exec_async_name = names.next_name("vma")
        self.has_async_vm_fn = False
        self.total_instructions = 0
        self.compiled_fn_count = 0
        self.fallback_fn_count = 0
        self._rt_vars: Dict[str, Any] = {}

    def _encode_intrinsic_table(self) -> int:
        all_words = list(_VM_INTRINSIC_WORDS) + list(_VM_STD_GLOBALS)
        order = list(range(len(all_words)))
        self.rng.shuffle(order)
        logical_to_dec = [0] * len(all_words)
        raw_intr: List[int] = []
        for dec_pos, logical_idx in enumerate(order):
            logical_to_dec[logical_idx] = dec_pos
            w = all_words[logical_idx]
            raw_intr.append(len(w) & 0xFF)
            raw_intr.extend(ord(ch) & 0xFF for ch in w)
        self._intr_logical_to_dec = logical_to_dec
        enc_intr = arx_prf_stream_xor(self.lstr_prf_key[:16], self.intr_tweak32, raw_intr)
        assert arx_prf_stream_xor(self.lstr_prf_key[:16], self.intr_tweak32, enc_intr) == raw_intr
        self.str_blob.extend(enc_intr)
        return len(raw_intr)

    def _compute_self_guard_hash16(self, fn_exact_src: str) -> int:
        raw16 = fn_exact_src.encode("utf-16-le", "surrogatepass")
        ulen = len(raw16) // 2
        h = (self.sg_basis16 ^ ulen) & 0xFFFF
        for idx in range(0, len(raw16), 2):
            cu = raw16[idx] | (raw16[idx + 1] << 8)
            h = imul32(h ^ cu, self.sg_mult16) & 0xFFFF
        return h

    def reserve_function_slot(self, is_async: bool) -> Tuple[int, int]:
        fid = len(self.compiled_fns)
        cap_tok = self.rng.randint(0x0101, 0xFEFE)
        if is_async:
            self.has_async_vm_fn = True
        self.compiled_fns.append(_CompiledFunction(
            fn_id=fid,
            entry_offset=0,
            num_regs=1,
            init_rk=cap_tok,
            cap_token=cap_tok,
            is_async=is_async,
            instruction_count=0,
        ))
        return fid, cap_tok

    def _encode_wire_cap(self, fn_id: int, cap_token: int) -> int:
        raw32 = (((cap_token & 0xFFFF) << 16) | (fn_id & 0xFFFF)) & 0xFFFFFFFF
        return (raw32 ^ self.wire_cap_pad32) & 0xFFFFFFFF

    def _blind_peer_wire_cap(self, canon_id: int, runner_slot: int, target_wire_cap: int) -> int:
        mask32 = arx_prf4(self.peer_edge_key4, canon_id, runner_slot)[0]
        return (target_wire_cap ^ mask32) & 0xFFFFFFFF

    def _disp_label(self, raw_op: int) -> int:
        return (imul32(((raw_op & 0xFF) ^ self.expected_disp_mask) & 0xFF, self.disp_odd) + self.disp_add) & 0xFF

    def _format_case_expr(self, lbl: int) -> str:
        val = int(lbl)
        m = self.rng.randint(0x11, 0xEE)
        mode = self.rng.randint(0, 2)
        if mode == 0:
            return f"({hex(val ^ m)}^{hex(m)})"
        if mode == 1:
            return f"({hex(val + m)}-{hex(m)})"
        lo = self.rng.randint(1, val) if val > 1 else 0
        return f"({hex(val - lo)}+{hex(lo)})"

    def _walk_and_compile_containers(self, node: ast.Node, in_class_derived: bool = False) -> None:
        if isinstance(node, (ast.FunctionDeclaration, ast.FunctionExpression, ast.ArrowFunctionExpression)):
            if self._try_compile_root_function(node) is not None:
                return
            for child in ast.iter_child_nodes(node):
                self._walk_and_compile_containers(child, in_class_derived)
            return

        if isinstance(node, (ast.ClassDeclaration, ast.ClassExpression)):
            is_derived = node.super_class is not None
            if node.super_class is not None:
                self._walk_and_compile_containers(node.super_class, in_class_derived)
            for member in node.body.body:
                if isinstance(member, ast.MethodDefinition):
                    if member.computed:
                        self._walk_and_compile_containers(member.key, is_derived)
                    if member.kind == "constructor" and is_derived:
                        self.fallback_fn_count += 1
                        self._walk_and_compile_containers(member.value.body, is_derived)
                        continue
                    if self._try_compile_root_function(member.value) is None:
                        self._walk_and_compile_containers(member.value.body, is_derived)
                elif isinstance(member, ast.FieldDefinition):
                    if member.computed:
                        self._walk_and_compile_containers(member.key, is_derived)
                    if member.value is not None:
                        self._walk_and_compile_containers(member.value, is_derived)
                elif isinstance(member, ast.StaticBlock):
                    for s in member.body:
                        self._walk_and_compile_containers(s, is_derived)
            return

        for child in ast.iter_child_nodes(node):
            self._walk_and_compile_containers(child, in_class_derived)

    def _try_compile_root_function(
        self,
        fn_node: Union[ast.FunctionDeclaration, ast.FunctionExpression, ast.ArrowFunctionExpression],
        reserved_slot: Optional[Tuple[int, int]] = None,
        rewrite_outer_stub: bool = True,
    ) -> Optional[int]:
        if not self._is_eligible_function(fn_node, is_root=True):
            self.fallback_fn_count += 1
            return None

        snap_bc = len(self.bytecode)
        snap_str = len(self.str_blob)
        snap_sdedup = dict(self._str_dedup_map)
        snap_hot = self.hot_str_slot_count
        snap_fns = list(self.compiled_fns)
        snap_roots = len(self.root_exprs)
        snap_root_map = dict(self._root_name_to_idx)
        snap_ext = len(self.ext_mut_names)
        snap_ext_map = dict(self._ext_mut_to_id)
        snap_heap_used = self.uses_shared_heap
        snap_priv_used = self.uses_priv_heap
        snap_peer_used = self.uses_peer_closure
        snap_async = self.has_async_vm_fn
        snap_instr = self.total_instructions

        try:
            fn_id = self._compile_function_ast(fn_node, parent_ctx=None, reserved_slot=reserved_slot)
        except VMUnsupportedConstruct:
            del self.bytecode[snap_bc:]
            del self.str_blob[snap_str:]
            self._str_dedup_map = snap_sdedup
            self.hot_str_slot_count = snap_hot
            self.compiled_fns = snap_fns
            del self.root_exprs[snap_roots:]
            self._root_name_to_idx = snap_root_map
            del self.ext_mut_names[snap_ext:]
            self._ext_mut_to_id = snap_ext_map
            self.uses_shared_heap = snap_heap_used
            self.uses_priv_heap = snap_priv_used
            self.uses_peer_closure = snap_peer_used
            self.has_async_vm_fn = snap_async
            self.total_instructions = snap_instr
            self.fallback_fn_count += 1
            return None

        if rewrite_outer_stub:
            args_name = self.names.next_name("va")
            runner = self.vm_exec_async_name if fn_node.is_async else self.vm_exec_sync_name
            wire_cap = self._encode_wire_cap(fn_id, self.compiled_fns[fn_id].cap_token)
            call_vm = ast.CallExpression(
                callee=ast.Identifier(runner),
                arguments=[
                    ast.NumericLiteral(wire_cap, hex(wire_cap), True),
                    ast.ThisExpression(),
                    ast.Identifier(args_name),
                    ast.NullLiteral(),
                ],
            )
            fn_node.params = [ast.RestElement(argument=ast.Identifier(args_name))]
            if isinstance(fn_node, ast.ArrowFunctionExpression):
                fn_node.body = call_vm
            else:
                fn_node.body = ast.BlockStatement(body=[ast.ReturnStatement(argument=call_vm)])

        self.compiled_fn_count += 1
        return fn_id

    def _is_eligible_function(
        self,
        fn_node: Union[ast.FunctionDeclaration, ast.FunctionExpression, ast.ArrowFunctionExpression],
        is_root: bool,
    ) -> bool:
        if getattr(fn_node, "is_generator", False):
            return False
        for sub in ast.walk_ast(fn_node):
            if isinstance(sub, (
                ast.SuperExpression, ast.MetaProperty, ast.PrivateIdentifier,
                ast.YieldExpression, ast.ImportExpression, ast.TaggedTemplateExpression,
                ast.ClassDeclaration, ast.ClassExpression,
            )):
                return False
            if isinstance(sub, ast.FunctionNode):
                if getattr(sub, "is_generator", False):
                    return False
                if not getattr(sub, "is_async", False) and _contains_top_level_await(sub.body):
                    return False
                if isinstance(sub, ast.FunctionExpression) and sub.id is not None:
                    b_self = self.analysis.ident_to_binding.get(id(sub.id))
                    if b_self is not None and b_self.ref_identifiers:
                        return False
            if isinstance(sub, ast.ObjectExpression):
                for prop in sub.properties:
                    if isinstance(prop, ast.Property):
                        if prop.kind in ("get", "set"):
                            return False
                        if not prop.computed and isinstance(prop.key, ast.Identifier) and prop.key.name == "__proto__" and not prop.shorthand:
                            return False
            if isinstance(sub, ast.UnaryExpression) and sub.operator == "delete":
                if isinstance(sub.argument, ast.Identifier):
                    return False
                if isinstance(sub.argument, ast.MemberExpression) and self._is_in_optional_chain(sub.argument):
                    return False
            if isinstance(sub, ast.UpdateExpression):
                if not isinstance(sub.argument, (ast.Identifier, ast.MemberExpression)):
                    return False
                if isinstance(sub.argument, ast.Identifier):
                    b_up = self.analysis.ident_to_binding.get(id(sub.argument))
                    if b_up is None or b_up.is_const:
                        return False
            if isinstance(sub, ast.AssignmentExpression):
                if sub.operator == "=":
                    if isinstance(sub.left, ast.Identifier):
                        b_as = self.analysis.ident_to_binding.get(id(sub.left))
                        if b_as is None or b_as.is_const:
                            return False
                    elif not isinstance(sub.left, ast.MemberExpression):
                        for pid in collect_pattern_identifiers(sub.left):
                            b_pat = self.analysis.ident_to_binding.get(id(pid))
                            if b_pat is None or b_pat.is_const:
                                return False
                else:
                    if isinstance(sub.left, ast.Identifier):
                        b_ca = self.analysis.ident_to_binding.get(id(sub.left))
                        if b_ca is None or b_ca.is_const:
                            return False
                    elif not isinstance(sub.left, ast.MemberExpression):
                        return False
            if isinstance(sub, ast.ForInOfStatement) and sub.is_await:
                return False
            if isinstance(sub, ast.SwitchStatement) and len(sub.cases) >= 45:
                return False
            if isinstance(sub, ast.Identifier):
                if sub.name in ("arguments", "eval"):
                    return False
                if is_root:
                    b = self.analysis.ident_to_binding.get(id(sub))
                    if b is not None and b.scope.kind != "module":
                        if not self._scope_is_inside(b.scope, fn_node):
                            return False
        return True

    def _scope_is_inside(self, sc: Scope, root_fn: ast.Node) -> bool:
        cur: Optional[Scope] = sc
        while cur is not None:
            if cur.ast_node is root_fn:
                return True
            cur = cur.parent
        return False

    def _find_captured_bindings(self, root_fn: ast.Node) -> Set[Binding]:
        captured: Set[Binding] = set()
        fn_sc = self.analysis.node_to_scope.get(id(root_fn))
        for sub in ast.walk_ast(root_fn):
            if sub is not root_fn and isinstance(sub, ast.FunctionNode):
                for id_node in ast.walk_ast(sub):
                    if isinstance(id_node, ast.Identifier):
                        b = self.analysis.ident_to_binding.get(id(id_node))
                        if b is not None and fn_sc is not None:
                            if self._scope_is_inside(b.scope, root_fn) and not self._scope_is_inside(b.scope, sub):
                                captured.add(b)
        return captured

    def _is_immutable_root_binding(self, b: Binding) -> bool:
        return b.is_imported or b.kind == "function"

    def _get_root_slot(self, ident_name: str) -> int:
        idx = self._root_name_to_idx.get(ident_name)
        if idx is None:
            idx = len(self.root_exprs)
            self._root_name_to_idx[ident_name] = idx
            self.root_exprs.append(ast.Identifier(ident_name))
        return idx

    def _get_mut_ext_id(self, name: str) -> int:
        eid = self._ext_mut_to_id.get(name)
        if eid is None:
            eid = len(self.ext_mut_names)
            self._ext_mut_to_id[name] = eid
            self.ext_mut_names.append(name)
        return eid

    def _emit_int_immediate(self, ctx: _VMFunctionContext, n: int) -> None:
        if -128 <= n <= 127:
            ctx.emit("OP_IMM_I8", n)
        elif -32768 <= n <= 32767:
            ctx.emit("OP_IMM_I16", n)
        elif -2147483648 <= n <= 2147483647:
            ctx.emit("OP_IMM_I32", n)
        else:
            ctx.emit("OP_IMM_F64", float(n))

    def _emit_vm_string(self, ctx: _VMFunctionContext, text: str, force_split: bool = False) -> None:
        if ctx.is_hot:
            hot_slot = self.hot_str_slot_count
            self.hot_str_slot_count += 1
            ctx.emit("OP_STR_HOT", hot_slot, text)
            return

        in_loop = len(ctx.loops) > 0
        should_split = (not in_loop) and ((len(text) >= 4 and force_split) or (len(text) >= 8 and self.rng.random() < 0.75))
        if not should_split:
            ctx.emit("OP_STR", text)
            return

        n_parts = min(len(text), self.rng.randint(2, 3))
        cuts = sorted(self.rng.sample(range(1, len(text)), n_parts - 1))
        parts: List[str] = []
        prev = 0
        for c in cuts:
            parts.append(text[prev:c])
            prev = c
        parts.append(text[prev:])

        for p in parts:
            ctx.emit("OP_STR", p)
        ctx.emit("OP_STR_JOIN", len(parts))

    def _compile_function_ast(
        self,
        fn_node: Union[ast.FunctionDeclaration, ast.FunctionExpression, ast.ArrowFunctionExpression],
        parent_ctx: Optional[_VMFunctionContext],
        reserved_slot: Optional[Tuple[int, int]] = None,
    ) -> int:
        if not self._is_eligible_function(fn_node, is_root=(parent_ctx is None)):
            raise VMUnsupportedConstruct("Inner function unsupported in VM")

        is_async = getattr(fn_node, "is_async", False)
        is_arrow = isinstance(fn_node, ast.ArrowFunctionExpression)
        is_hot = getattr(fn_node, "is_hot", False) or (parent_ctx.is_hot if parent_ctx else False)
        if is_async:
            self.has_async_vm_fn = True

        captured = self._find_captured_bindings(fn_node)
        if parent_ctx is not None:
            captured |= parent_ctx.captured_bindings

        ctx = _VMFunctionContext(parent_ctx, is_async, is_arrow, is_hot, captured)

        fn_scope = self.analysis.node_to_scope.get(id(fn_node))
        if fn_scope is None:
            raise VMUnsupportedConstruct("Missing scope info for function")
        self._alloc_scope_bindings(ctx, fn_scope, root_fn=fn_node)

        if isinstance(fn_node, ast.FunctionExpression) and fn_node.id is not None:
            b_self = self.analysis.ident_to_binding.get(id(fn_node.id))
            if b_self is not None and b_self.ref_identifiers:
                raise VMUnsupportedConstruct("Recursive named FunctionExpression falls back to L4")

        for boxed_r in ctx.boxed_regs:
            ctx.emit("OP_CELL_NEW", boxed_r)

        for idx, param in enumerate(fn_node.params):
            if isinstance(param, ast.RestElement):
                ctx.emit("OP_REST_ARGS", idx)
                self._compile_pattern_store(ctx, param.argument, is_decl=True)
            else:
                ctx.emit("OP_GET_ARG", idx)
                self._compile_pattern_store(ctx, param, is_decl=True)

        if isinstance(fn_node.body, ast.BlockStatement):
            for stmt in fn_node.body.body:
                if isinstance(stmt, ast.FunctionDeclaration) and stmt.id is not None:
                    b_fn = self.analysis.ident_to_binding.get(id(stmt.id))
                    child_id = self._compile_function_ast(stmt, parent_ctx=ctx)
                    ctx.emit("OP_CLOSURE", child_id, 2 if stmt.is_async else 0)
                    self._emit_store_binding(ctx, b_fn, stmt.id.name)

            for stmt in fn_node.body.body:
                if isinstance(stmt, ast.FunctionDeclaration):
                    continue
                self._compile_stmt(ctx, stmt)
            ctx.emit("OP_UNDEF")
            ctx.emit("OP_RET")
        else:
            self._compile_expr(ctx, fn_node.body)
            ctx.emit("OP_RET")

        fused_ir = self._fuse_superinstructions(ctx.ir)
        final_ir = self._inject_dead_junk_islands(fused_ir)

        if reserved_slot is not None:
            fn_id, cap_token = reserved_slot
        else:
            fn_id = len(self.compiled_fns)
            cap_token = self.rng.randint(0x0101, 0xFEFE)
        entry_offset = len(self.bytecode)
        fn_bytes, init_rk, instr_count = self._assemble_rolling_function(fn_id, entry_offset, cap_token, final_ir)

        self.bytecode.extend(fn_bytes)
        comp_entry = _CompiledFunction(
            fn_id=fn_id,
            entry_offset=entry_offset,
            num_regs=ctx.num_regs,
            init_rk=init_rk,
            cap_token=cap_token,
            is_async=is_async,
            instruction_count=instr_count,
        )
        if reserved_slot is not None:
            self.compiled_fns[fn_id] = comp_entry
        else:
            self.compiled_fns.append(comp_entry)
        self.total_instructions += instr_count
        return fn_id

    def _alloc_scope_bindings(self, ctx: _VMFunctionContext, sc: Scope, root_fn: ast.Node) -> None:
        if sc.ast_node is not None and sc.ast_node is not root_fn and isinstance(sc.ast_node, ast.FunctionNode):
            return
        for b in sc.bindings.values():
            ctx.alloc_reg(b)
        for child_sc in sc.children:
            self._alloc_scope_bindings(ctx, child_sc, root_fn)

    def _fuse_superinstructions(self, raw_ir: List[IRItem]) -> List[IRItem]:
        _simple_stores = {
            "OP_STORE_LOCAL", "OP_CELL_SET_LOCAL",
            "OP_STORE_UPVAL", "OP_CELL_SET_UPVAL",
            "OP_STORE_HEAP", "OP_STORE_PRIV_HEAP", "OP_STORE_EXT",
        }
        ir: List[IRItem] = []
        m = len(raw_ir)
        j = 0
        while j < m:
            c0 = raw_ir[j]
            if isinstance(c0, _IRInstr):
                if (
                    c0.op == "OP_DUP"
                    and j + 2 < m
                    and isinstance(raw_ir[j + 1], _IRInstr)
                    and isinstance(raw_ir[j + 2], _IRInstr)
                    and raw_ir[j + 1].op in _simple_stores
                    and raw_ir[j + 2].op == "OP_POP"
                ):
                    ir.append(raw_ir[j + 1])
                    j += 3
                    continue
                if (
                    c0.op == "OP_SET_PROP"
                    and j + 1 < m
                    and isinstance(raw_ir[j + 1], _IRInstr)
                    and raw_ir[j + 1].op == "OP_POP"
                ):
                    ir.append(_IRInstr("OP_SET_PROP_VOID"))
                    j += 2
                    continue
            ir.append(c0)
            j += 1

        out: List[IRItem] = []
        n = len(ir)
        i = 0
        while i < n:
            cur = ir[i]
            if not isinstance(cur, _IRInstr):
                out.append(cur)
                i += 1
                continue

            if i + 3 < n and all(isinstance(ir[i + k], _IRInstr) for k in range(1, 4)):
                i1, i2, i3 = ir[i + 1], ir[i + 2], ir[i + 3]
                assert isinstance(i1, _IRInstr) and isinstance(i2, _IRInstr) and isinstance(i3, _IRInstr)

                if cur.op == "OP_LOAD_LOCAL" and i1.op == "OP_LOAD_LOCAL" and i2.op == "OP_LOAD_LOCAL" and i3.op == "OP_SET_PROP_VOID":
                    out.append(_IRInstr("OP_FUSED_SET_REG_IDX_VOID", (cur.args[0], i1.args[0], i2.args[0])))
                    i += 4
                    continue
                if cur.op == "OP_LOAD_LOCAL" and i1.op == "OP_LOAD_LOCAL" and i2.op == "OP_GET_PROP" and i3.op == "OP_STORE_LOCAL":
                    out.append(_IRInstr("OP_FUSED_GET_REG_IDX_STORE", (i3.args[0], cur.args[0], i1.args[0])))
                    i += 4
                    continue
                if cur.op == "OP_LOAD_LOCAL" and i1.op == "OP_LOAD_LOCAL" and i2.op == "OP_ADD" and i3.op == "OP_STORE_LOCAL":
                    out.append(_IRInstr("OP_FUSED_ADD_REG3", (i3.args[0], cur.args[0], i1.args[0])))
                    i += 4
                    continue
                if cur.op == "OP_LOAD_LOCAL" and i1.op == "OP_LOAD_LOCAL" and i2.op == "OP_LT" and i3.op == "OP_JMP_FALSE":
                    out.append(_IRInstr("OP_FUSED_REG_LT_REG_JMPF", (cur.args[0], i1.args[0], i3.args[0])))
                    i += 4
                    continue
                if cur.op == "OP_LOAD_LOCAL" and i1.op in ("OP_IMM_I8", "OP_IMM_I16") and i2.op == "OP_LT" and i3.op == "OP_JMP_FALSE":
                    out.append(_IRInstr("OP_FUSED_REG_LT_IMM_JMPF", (cur.args[0], i1.args[0], i3.args[0])))
                    i += 4
                    continue
                if cur.op == "OP_LOAD_LOCAL" and i1.op == "OP_LOAD_LOCAL" and i2.op in self._op_to_bin_subop and i3.op == "OP_STORE_LOCAL":
                    out.append(_IRInstr("OP_FUSED_BIN_RR_STORE", (i3.args[0], cur.args[0], i1.args[0], self._op_to_bin_subop[i2.op])))
                    i += 4
                    continue
                if cur.op == "OP_LOAD_LOCAL" and i1.op in ("OP_IMM_I8", "OP_IMM_I16") and i2.op in self._op_to_bin_subop and i3.op == "OP_STORE_LOCAL":
                    out.append(_IRInstr("OP_FUSED_BIN_RI_STORE", (i3.args[0], cur.args[0], i1.args[0], self._op_to_bin_subop[i2.op])))
                    i += 4
                    continue

            if i + 2 < n and isinstance(ir[i + 1], _IRInstr) and isinstance(ir[i + 2], _IRInstr):
                i1, i2 = ir[i + 1], ir[i + 2]
                assert isinstance(i1, _IRInstr) and isinstance(i2, _IRInstr)

                if cur.op == "OP_LOAD_LOCAL" and i1.op == "OP_LOAD_LOCAL" and i2.op == "OP_GET_PROP":
                    out.append(_IRInstr("OP_FUSED_GET_REG_IDX", (cur.args[0], i1.args[0])))
                    i += 3
                    continue
                if cur.op == "OP_LOAD_LOCAL" and i1.op == "OP_LOAD_LOCAL" and i2.op in self._op_to_bin_subop:
                    out.append(_IRInstr("OP_FUSED_BIN_RR", (cur.args[0], i1.args[0], self._op_to_bin_subop[i2.op])))
                    i += 3
                    continue
                if cur.op == "OP_LOAD_LOCAL" and i1.op in ("OP_IMM_I8", "OP_IMM_I16") and i2.op in self._op_to_bin_subop:
                    out.append(_IRInstr("OP_FUSED_BIN_RI", (cur.args[0], i1.args[0], self._op_to_bin_subop[i2.op])))
                    i += 3
                    continue
                if cur.op == "OP_LOAD_LOCAL" and i1.op == "OP_STR" and i2.op == "OP_GET_PROP":
                    out.append(_IRInstr("OP_FUSED_GET_REG_PROP", (cur.args[0], i1.args[0])))
                    i += 3
                    continue
                if cur.op == "OP_LOAD_ROOT" and i1.op == "OP_STR" and i2.op == "OP_GET_PROP":
                    out.append(_IRInstr("OP_FUSED_LOAD_ROOT_PROP", (cur.args[0], i1.args[0])))
                    i += 3
                    continue

            if i + 1 < n and isinstance(ir[i + 1], _IRInstr):
                i1 = ir[i + 1]
                assert isinstance(i1, _IRInstr)

                if cur.op in ("OP_IMM_I8", "OP_IMM_I16") and i1.op == "OP_STORE_LOCAL":
                    out.append(_IRInstr("OP_FUSED_SET_REG_IMM", (i1.args[0], cur.args[0])))
                    i += 2
                    continue
                if cur.op == "OP_LOAD_LOCAL" and i1.op == "OP_STORE_LOCAL":
                    out.append(_IRInstr("OP_FUSED_MOV_REG", (i1.args[0], cur.args[0])))
                    i += 2
                    continue
                if cur.op == "OP_GET_ARG" and i1.op == "OP_STORE_LOCAL":
                    out.append(_IRInstr("OP_FUSED_ARG_TO_REG", (i1.args[0], cur.args[0])))
                    i += 2
                    continue
                if cur.op in ("OP_INC_REG_PRE", "OP_INC_REG_POST") and i1.op == "OP_POP":
                    out.append(_IRInstr("OP_INC_REG_VOID", cur.args))
                    i += 2
                    continue
                if cur.op == "OP_LT" and i1.op == "OP_JMP_FALSE":
                    out.append(_IRInstr("OP_LT_JMPF", (i1.args[0],)))
                    i += 2
                    continue
                if cur.op == "OP_SEQ" and i1.op == "OP_JMP_FALSE":
                    out.append(_IRInstr("OP_SEQ_JMPF", (i1.args[0],)))
                    i += 2
                    continue
                next_is_cmp_jmpf = (
                    i1.op in ("OP_LT", "OP_SEQ")
                    and i + 2 < n
                    and isinstance(ir[i + 2], _IRInstr)
                    and ir[i + 2].op == "OP_JMP_FALSE"
                )
                if not next_is_cmp_jmpf and i1.op in self._op_to_bin_subop:
                    if cur.op in ("OP_IMM_I8", "OP_IMM_I16"):
                        out.append(_IRInstr("OP_TOS_IMM_BIN", (cur.args[0], self._op_to_bin_subop[i1.op])))
                        i += 2
                        continue
                    if cur.op == "OP_LOAD_LOCAL":
                        out.append(_IRInstr("OP_TOS_REG_BIN", (cur.args[0], self._op_to_bin_subop[i1.op])))
                        i += 2
                        continue

            out.append(cur)
            i += 1
        return out

    def _inject_dead_junk_islands(self, ir: List[IRItem]) -> List[IRItem]:
        out: List[IRItem] = []
        for idx, item in enumerate(ir):
            out.append(item)
            if isinstance(item, _IRInstr) and item.op in _UNCOND_TERMINATORS:
                if idx + 1 < len(ir) and self.rng.random() < 0.65:
                    out.append(_IRJunk(self.rng.randbytes_list(self.rng.randint(1, 4))))
        return out

    def _get_or_add_lazy_string(self, text: str) -> Tuple[int, int, int]:
        existing = self._str_dedup_map.get(text)
        if existing is not None:
            return existing
        payload = string_to_utf16_payload(text)
        off = len(self.str_blob)
        blen = len(payload)
        if off + blen > 0xFFFFFF or blen > 0xFFFF:
            raise VMUnsupportedConstruct("VM string vault exceeded u24/u16 bounds")
        nonce16 = self.rng.randint(0x0101, 0xFEFE)
        eff_nonce16 = (nonce16 ^ self.str_nonce_mask16) & 0xFFFF
        tweak32 = ((eff_nonce16 << 16) | (blen & 0xFFFF)) & 0xFFFFFFFF
        enc = arx_prf_stream_xor(self.lstr_prf_key[:16], tweak32, payload)
        dec = arx_prf_stream_xor(self.lstr_prf_key[:16], tweak32, enc)
        assert utf16_payload_to_string(dec) == text
        self.str_blob.extend(enc)
        entry = (off, blen, nonce16)
        self._str_dedup_map[text] = entry
        return entry

    def _pack_u16_bytes(self, val: int) -> Tuple[int, int]:
        v = val & 0xFFFF
        return ((v & 0xFF), ((v >> 8) & 0xFF)) if self.little_endian else (((v >> 8) & 0xFF), (v & 0xFF))

    def _pack_u24_bytes(self, val: int) -> Tuple[int, int, int]:
        v = val & 0xFFFFFF
        if self.little_endian:
            return (v & 0xFF), ((v >> 8) & 0xFF), ((v >> 16) & 0xFF)
        return ((v >> 16) & 0xFF), ((v >> 8) & 0xFF), (v & 0xFF)

    def _pack_u32_bytes(self, val: int) -> Tuple[int, int, int, int]:
        v = val & 0xFFFFFFFF
        if self.little_endian:
            return (v & 0xFF), ((v >> 8) & 0xFF), ((v >> 16) & 0xFF), ((v >> 24) & 0xFF)
        return ((v >> 24) & 0xFF), ((v >> 16) & 0xFF), ((v >> 8) & 0xFF), (v & 0xFF)

    def _assemble_rolling_function(
        self,
        fn_id: int,
        entry_offset: int,
        cap_token: int,
        ir: List[IRItem],
    ) -> Tuple[List[int], int, int]:
        label_to_rel_pc: Dict[int, int] = {}
        cur_rel = 0
        instr_count = 0
        for item in ir:
            if isinstance(item, _IRLabel):
                label_to_rel_pc[item.label_id] = cur_rel
            else:
                if isinstance(item, _IRInstr):
                    instr_count += 1
                cur_rel += _ir_item_byte_size(item)

        if cur_rel > 0xFFFF:
            raise VMUnsupportedConstruct("Single function bytecode > 64KB")

        init_rk = self.rng.randint(0x0101, 0xFEFE)
        rk = init_rk
        can_fallthrough = True
        label_entry_rk: Dict[int, int] = {}
        code_bytes: List[int] = []
        patches: List[Tuple[int, int, int, bool]] = []

        def _emit_rolling_byte(plain_b: int) -> None:
            nonlocal rk
            abs_pc = entry_offset + len(code_bytes)
            val = plain_b & 0xFF
            raw = self.byte_circuit.encode_byte(val, rk, abs_pc)
            assert self.byte_circuit.decode_byte_verify(raw, rk, abs_pc) == val
            rk = self.rk_stepper.step(rk, val, abs_pc)
            code_bytes.append(raw)

        def _emit_rolling_u16(val: int) -> None:
            for b in self._pack_u16_bytes(val):
                _emit_rolling_byte(b)

        def _emit_rolling_u24(val: int) -> None:
            for b in self._pack_u24_bytes(val):
                _emit_rolling_byte(b)

        def _emit_rolling_u32(val: int) -> None:
            for b in self._pack_u32_bytes(val):
                _emit_rolling_byte(b)

        def _emit_branch_target_and_delta(target_lbl: int, is_try_push: bool) -> None:
            target_pc = label_to_rel_pc[target_lbl]
            if self.swap_branch_wire:
                patch_pos = len(code_bytes)
                code_bytes.append(0)
                code_bytes.append(0)
                _emit_rolling_u16(target_pc)
            else:
                _emit_rolling_u16(target_pc)
                patch_pos = len(code_bytes)
                code_bytes.append(0)
                code_bytes.append(0)
            patches.append((patch_pos, rk, target_lbl, is_try_push))

        for item in ir:
            if isinstance(item, _IRLabel):
                if not can_fallthrough:
                    rk = self.rng.randint(0x0101, 0xFEFE)
                    can_fallthrough = True
                label_entry_rk[item.label_id] = rk
                continue

            if isinstance(item, _IRJunk):
                code_bytes.extend(b & 0xFF for b in item.raw_bytes)
                can_fallthrough = False
                continue

            op = item.op
            args = item.args
            instr_start_rel = len(code_bytes)
            _emit_rolling_byte(self.rng.choice(self.op_aliases[op]))

            if op in _ZERO_ARG_OPS:
                pass
            elif op in ("OP_IMM_I8", "OP_STR_JOIN", "OP_LOAD_STD"):
                _emit_rolling_byte(args[0] & 0xFF)
            elif op in _U16_SINGLE_OPS or op == "OP_IMM_I16":
                _emit_rolling_u16(args[0])
            elif op == "OP_IMM_I32":
                _emit_rolling_u32(args[0])
            elif op == "OP_IMM_F64":
                for fb in struct.pack("<d", float(args[0])):
                    _emit_rolling_byte(fb)
            elif op in ("OP_LOAD_UPVAL", "OP_STORE_UPVAL", "OP_CELL_GET_UPVAL", "OP_CELL_SET_UPVAL"):
                if self.swap_upval_wire:
                    _emit_rolling_u16(args[1])
                    _emit_rolling_byte(args[0] & 0xFF)
                else:
                    _emit_rolling_byte(args[0] & 0xFF)
                    _emit_rolling_u16(args[1])
            elif op == "OP_CLOSURE":
                child_fid = int(args[0])
                child_cap = self.compiled_fns[child_fid].cap_token
                wire_cap = self._encode_wire_cap(child_fid, child_cap)
                if self.swap_closure_wire:
                    _emit_rolling_byte(args[1] & 0xFF)
                    _emit_rolling_u32(wire_cap)
                else:
                    _emit_rolling_u32(wire_cap)
                    _emit_rolling_byte(args[1] & 0xFF)
            elif op == "OP_PEER_CLOSURE":
                masked_canon = (int(args[0]) ^ self.peer_canon_mask) & 0xFFFF
                masked_rslot = (int(args[1]) ^ self.peer_slot_mask) & 0xFF
                blinded_wcap = int(args[2]) & 0xFFFFFFFF
                _emit_rolling_u16(masked_canon)
                if self.swap_closure_wire:
                    _emit_rolling_byte(masked_rslot)
                    _emit_rolling_u32(blinded_wcap)
                else:
                    _emit_rolling_u32(blinded_wcap)
                    _emit_rolling_byte(masked_rslot)
            elif op in ("OP_INC_REG_VOID", "OP_INC_REG_PRE", "OP_INC_REG_POST", "OP_TOS_IMM_BIN", "OP_TOS_REG_BIN"):
                _emit_rolling_u16(args[0])
                _emit_rolling_byte(args[1] & 0xFF)
            elif op in ("OP_FUSED_SET_REG_IMM", "OP_FUSED_MOV_REG", "OP_FUSED_ARG_TO_REG", "OP_FUSED_GET_REG_IDX"):
                if self.swap_reg_imm_wire:
                    _emit_rolling_u16(args[1])
                    _emit_rolling_u16(args[0])
                else:
                    _emit_rolling_u16(args[0])
                    _emit_rolling_u16(args[1])
            elif op in ("OP_FUSED_BIN_RR", "OP_FUSED_BIN_RI"):
                if self.swap_reg_imm_wire:
                    _emit_rolling_u16(args[1])
                    _emit_rolling_u16(args[0])
                else:
                    _emit_rolling_u16(args[0])
                    _emit_rolling_u16(args[1])
                _emit_rolling_byte(args[2] & 0xFF)
            elif op in ("OP_FUSED_BIN_RR_STORE", "OP_FUSED_BIN_RI_STORE"):
                for pidx in self.add3_perm:
                    _emit_rolling_u16(args[pidx])
                _emit_rolling_byte(args[3] & 0xFF)
            elif op in ("OP_FUSED_ADD_REG3", "OP_FUSED_GET_REG_IDX_STORE", "OP_FUSED_SET_REG_IDX_VOID"):
                for pidx in self.add3_perm:
                    _emit_rolling_u16(args[pidx])
            elif op == "OP_STR":
                off, blen, nonce16 = self._get_or_add_lazy_string(args[0])
                if self.swap_str_wire:
                    _emit_rolling_u16(blen)
                    _emit_rolling_u24(off)
                else:
                    _emit_rolling_u24(off)
                    _emit_rolling_u16(blen)
                _emit_rolling_u16(nonce16)
            elif op in ("OP_STR_HOT", "OP_FUSED_GET_REG_PROP", "OP_FUSED_LOAD_ROOT_PROP"):
                off, blen, nonce16 = self._get_or_add_lazy_string(args[1])
                _emit_rolling_u16(args[0])
                if self.swap_str_wire:
                    _emit_rolling_u16(blen)
                    _emit_rolling_u24(off)
                else:
                    _emit_rolling_u24(off)
                    _emit_rolling_u16(blen)
                _emit_rolling_u16(nonce16)
            elif op in _BRANCH_OPS:
                _emit_branch_target_and_delta(args[0], is_try_push=False)
            elif op == "OP_TRY_PUSH":
                _emit_branch_target_and_delta(args[0], is_try_push=True)
            elif op in ("OP_FUSED_REG_LT_REG_JMPF", "OP_FUSED_REG_LT_IMM_JMPF"):
                _emit_rolling_u16(args[0])
                _emit_rolling_u16(args[1])
                _emit_branch_target_and_delta(args[2], is_try_push=False)
            else:
                raise AssertionError(f"Unhandled IR opcode: {op}")

            assert len(code_bytes) - instr_start_rel == _ir_item_byte_size(item)
            can_fallthrough = (op not in _UNCOND_TERMINATORS)

        try_pad_low = self.wire_cap_pad32 & 0xFFFF
        for patch_pos, rk_at_branch, target_lbl, is_try_push in patches:
            target_rk = label_entry_rk[target_lbl]
            val16 = (
                (target_rk ^ try_pad_low ^ cap_token ^ self.sg_target16)
                if is_try_push else (rk_at_branch ^ target_rk)
            ) & 0xFFFF
            b0, b1 = self._pack_u16_bytes(val16)
            code_bytes[patch_pos] = b0
            code_bytes[patch_pos + 1] = b1

        return code_bytes, init_rk, instr_count

    def _emit_load_ident(self, ctx: _VMFunctionContext, ident: ast.Identifier) -> None:
        b = self.analysis.ident_to_binding.get(id(ident))
        if b is not None:
            vm_loc = ctx.resolve_vm_var(b)
            if vm_loc is not None:
                depth, reg, is_boxed = vm_loc
                if depth == 0:
                    ctx.emit("OP_CELL_GET_LOCAL" if is_boxed else "OP_LOAD_LOCAL", reg)
                else:
                    ctx.emit("OP_CELL_GET_UPVAL" if is_boxed else "OP_LOAD_UPVAL", depth, reg)
                return

            if b.scope.kind == "module":
                peer_hit = self.peer_fn_directory.get(ident.name)
                if peer_hit is not None:
                    self.uses_peer_closure = True
                    ctx.emit("OP_PEER_CLOSURE", peer_hit[0], peer_hit[1], peer_hit[2])
                    return
                if ident.name in self.priv_heap_map:
                    self.uses_priv_heap = True
                    ctx.emit("OP_LOAD_PRIV_HEAP", (self.priv_heap_map[ident.name] ^ self.priv_heap_slot_mask) & 0xFFFF)
                    return
                if ident.name in self.shared_heap_map:
                    self.uses_shared_heap = True
                    ctx.emit("OP_LOAD_HEAP", (self.shared_heap_map[ident.name] ^ self.heap_slot_mask) & 0xFFFF)
                    return
                if self._is_immutable_root_binding(b):
                    ctx.emit("OP_LOAD_ROOT", self._get_root_slot(ident.name))
                    return

            ctx.emit("OP_LOAD_EXT", self._get_mut_ext_id(ident.name))
            return

        if ident.name == "globalThis":
            ctx.emit("OP_LOAD_ROOT", 0)
            return
        std_phys = self._std_key_to_phys.get(ident.name)
        if std_phys is not None:
            ctx.emit("OP_LOAD_STD", (std_phys ^ self.std_slot_mask) & 0xFF)
            return
        ctx.emit("OP_LOAD_ROOT", 0)
        self._emit_vm_string(ctx, ident.name, force_split=True)
        ctx.emit("OP_GET_PROP")

    def _emit_store_binding(self, ctx: _VMFunctionContext, b: Optional[Binding], fallback_name: str) -> None:
        if b is not None:
            if b.is_const and b.kind == "import":
                raise VMUnsupportedConstruct("Cannot assign to import binding")
            vm_loc = ctx.resolve_vm_var(b)
            if vm_loc is not None:
                depth, reg, is_boxed = vm_loc
                if depth == 0:
                    ctx.emit("OP_CELL_SET_LOCAL" if is_boxed else "OP_STORE_LOCAL", reg)
                else:
                    ctx.emit("OP_CELL_SET_UPVAL" if is_boxed else "OP_STORE_UPVAL", depth, reg)
                return
            if b.is_const:
                raise VMUnsupportedConstruct("Assignment to module const")
            if fallback_name in self.priv_heap_map:
                self.uses_priv_heap = True
                ctx.emit("OP_STORE_PRIV_HEAP", (self.priv_heap_map[fallback_name] ^ self.priv_heap_slot_mask) & 0xFFFF)
                return
            if fallback_name in self.shared_heap_map:
                self.uses_shared_heap = True
                ctx.emit("OP_STORE_HEAP", (self.shared_heap_map[fallback_name] ^ self.heap_slot_mask) & 0xFFFF)
                return
            ctx.emit("OP_STORE_EXT", self._get_mut_ext_id(fallback_name))
            return

        raise VMUnsupportedConstruct(f"Strict assignment to undeclared global {fallback_name!r}")

    def _compile_pattern_store(self, ctx: _VMFunctionContext, pat: ast.Node, is_decl: bool) -> None:
        if isinstance(pat, ast.Identifier):
            b = self.analysis.ident_to_binding.get(id(pat))
            if not is_decl and b is not None and b.is_const:
                raise VMUnsupportedConstruct("Assignment to const")
            self._emit_store_binding(ctx, b, pat.name)
            return

        if isinstance(pat, ast.AssignmentPattern):
            lbl_undef = ctx.new_label()
            lbl_have = ctx.new_label()
            ctx.emit("OP_DUP")
            ctx.emit("OP_JMP_UNDEF", lbl_undef)
            ctx.emit("OP_JMP", lbl_have)
            ctx.mark_label(lbl_undef)
            ctx.emit("OP_POP")
            self._compile_expr(ctx, pat.right)
            ctx.mark_label(lbl_have)
            self._compile_pattern_store(ctx, pat.left, is_decl=is_decl)
            return

        if isinstance(pat, ast.ObjectPattern):
            used_key_regs: List[int] = []
            for idx, prop in enumerate(pat.properties):
                is_last = (idx == len(pat.properties) - 1)
                if isinstance(prop, ast.RestElement):
                    for kreg in used_key_regs:
                        ctx.emit("OP_LOAD_LOCAL", kreg)
                    ctx.emit("OP_OBJ_REST", len(used_key_regs))
                    self._compile_pattern_store(ctx, prop.argument, is_decl=is_decl)
                    return
                assert isinstance(prop, ast.AssignmentProperty)
                if not is_last:
                    ctx.emit("OP_DUP")
                if prop.computed:
                    self._compile_expr(ctx, prop.key)
                elif isinstance(prop.key, ast.Identifier):
                    self._emit_vm_string(ctx, prop.key.name, force_split=True)
                elif isinstance(prop.key, ast.StringLiteral):
                    self._emit_vm_string(ctx, prop.key.value, force_split=True)
                else:
                    self._compile_expr(ctx, prop.key)

                if any(isinstance(p, ast.RestElement) for p in pat.properties[idx + 1:]):
                    kreg = ctx.alloc_reg()
                    ctx.emit("OP_DUP")
                    ctx.emit("OP_STORE_LOCAL", kreg)
                    used_key_regs.append(kreg)

                ctx.emit("OP_GET_PROP")
                self._compile_pattern_store(ctx, prop.value, is_decl=is_decl)

            if not pat.properties:
                ctx.emit("OP_POP")
            return

        if isinstance(pat, ast.ArrayPattern):
            ctx.emit("OP_GET_ITER")
            for el in pat.elements:
                if isinstance(el, ast.RestElement):
                    ctx.emit("OP_ITER_REST")
                    self._compile_pattern_store(ctx, el.argument, is_decl=is_decl)
                    return
                lbl_done = ctx.new_label()
                lbl_got = ctx.new_label()
                ctx.emit("OP_ITER_NEXT", lbl_done)
                ctx.emit("OP_JMP", lbl_got)
                ctx.mark_label(lbl_done)
                ctx.emit("OP_UNDEF")
                ctx.mark_label(lbl_got)
                if el is None:
                    ctx.emit("OP_POP")
                else:
                    self._compile_pattern_store(ctx, el, is_decl=is_decl)
            ctx.emit("OP_POP")
            return

        if isinstance(pat, ast.MemberExpression) and not is_decl:
            val_reg = ctx.alloc_reg()
            ctx.emit("OP_STORE_LOCAL", val_reg)
            self._compile_expr(ctx, pat.object)
            self._compile_member_key(ctx, pat)
            ctx.emit("OP_LOAD_LOCAL", val_reg)
            ctx.emit("OP_SET_PROP")
            ctx.emit("OP_POP")
            return

        raise VMUnsupportedConstruct(f"Unsupported pattern target {type(pat).__name__}")

    def _collect_captured_decl_regs(self, ctx: _VMFunctionContext, decl_node: ast.VariableDeclaration) -> List[int]:
        regs: List[int] = []
        for vd in decl_node.declarations:
            for sub in ast.walk_ast(vd.id):
                if isinstance(sub, ast.Identifier):
                    b = self.analysis.ident_to_binding.get(id(sub))
                    if b is not None and b in ctx.captured_bindings and b in ctx.binding_to_reg:
                        r = ctx.binding_to_reg[b]
                        if r not in regs:
                            regs.append(r)
        return regs

    def _compile_stmt(self, ctx: _VMFunctionContext, stmt: ast.Node, active_label: Optional[str] = None) -> None:
        t = type(stmt)
        if t is ast.EmptyStatement or t is ast.DebuggerStatement:
            return

        if t is ast.BlockStatement:
            for s in stmt.body:
                if isinstance(s, ast.FunctionDeclaration) and s.id is not None:
                    b_fn = self.analysis.ident_to_binding.get(id(s.id))
                    cid = self._compile_function_ast(s, parent_ctx=ctx)
                    ctx.emit("OP_CLOSURE", cid, 2 if s.is_async else 0)
                    self._emit_store_binding(ctx, b_fn, s.id.name)
            for s in stmt.body:
                if isinstance(s, ast.FunctionDeclaration):
                    continue
                self._compile_stmt(ctx, s)
            return

        if t is ast.VariableDeclaration:
            for decl in stmt.declarations:
                if decl.init is not None:
                    self._compile_expr(ctx, decl.init)
                    self._compile_pattern_store(ctx, decl.id, is_decl=True)
                elif stmt.kind in ("let", "const") and isinstance(decl.id, ast.Identifier):
                    ctx.emit("OP_UNDEF")
                    self._compile_pattern_store(ctx, decl.id, is_decl=True)
            return

        if t is ast.ExpressionStatement:
            self._compile_expr(ctx, stmt.expression)
            ctx.emit("OP_POP")
            return

        if t is ast.ReturnStatement:
            if stmt.argument is not None:
                self._compile_expr(ctx, stmt.argument)
            else:
                ctx.emit("OP_UNDEF")
            self._emit_return_with_finally(ctx)
            return

        if t is ast.ThrowStatement:
            self._compile_expr(ctx, stmt.argument)
            ctx.emit("OP_THROW")
            return

        if t is ast.IfStatement:
            lbl_false = ctx.new_label()
            self._compile_expr(ctx, stmt.test)
            ctx.emit("OP_JMP_FALSE", lbl_false)
            self._compile_stmt(ctx, stmt.consequent)
            if stmt.alternate is not None:
                lbl_end = ctx.new_label()
                ctx.emit("OP_JMP", lbl_end)
                ctx.mark_label(lbl_false)
                self._compile_stmt(ctx, stmt.alternate)
                ctx.mark_label(lbl_end)
            else:
                ctx.mark_label(lbl_false)
            return

        if t is ast.WhileStatement:
            lbl_start = ctx.new_label()
            lbl_exit = ctx.new_label()
            loop = _LoopTarget(active_label, lbl_exit, lbl_start, ctx.try_depth, len(ctx.finally_stack))
            ctx.loops.append(loop)
            ctx.mark_label(lbl_start)
            self._compile_expr(ctx, stmt.test)
            ctx.emit("OP_JMP_FALSE", lbl_exit)
            self._compile_stmt(ctx, stmt.body)
            ctx.emit("OP_JMP", lbl_start)
            ctx.mark_label(lbl_exit)
            ctx.loops.pop()
            return

        if t is ast.DoWhileStatement:
            lbl_body = ctx.new_label()
            lbl_test = ctx.new_label()
            lbl_exit = ctx.new_label()
            loop = _LoopTarget(active_label, lbl_exit, lbl_test, ctx.try_depth, len(ctx.finally_stack))
            ctx.loops.append(loop)
            ctx.mark_label(lbl_body)
            self._compile_stmt(ctx, stmt.body)
            ctx.mark_label(lbl_test)
            self._compile_expr(ctx, stmt.test)
            ctx.emit("OP_JMP_TRUE", lbl_body)
            ctx.mark_label(lbl_exit)
            ctx.loops.pop()
            return

        if t is ast.ForStatement:
            rebox_regs: List[int] = []
            if isinstance(stmt.init, ast.VariableDeclaration) and stmt.init.kind in ("let", "const"):
                rebox_regs = self._collect_captured_decl_regs(ctx, stmt.init)

            if stmt.init is not None:
                if isinstance(stmt.init, ast.VariableDeclaration):
                    self._compile_stmt(ctx, stmt.init)
                else:
                    self._compile_expr(ctx, stmt.init)
                    ctx.emit("OP_POP")

            for rr in rebox_regs:
                ctx.emit("OP_CELL_REBOX", rr)

            lbl_test = ctx.new_label()
            lbl_upd = ctx.new_label()
            lbl_exit = ctx.new_label()
            loop = _LoopTarget(active_label, lbl_exit, lbl_upd, ctx.try_depth, len(ctx.finally_stack))
            ctx.loops.append(loop)

            ctx.mark_label(lbl_test)
            if stmt.test is not None:
                self._compile_expr(ctx, stmt.test)
                ctx.emit("OP_JMP_FALSE", lbl_exit)

            self._compile_stmt(ctx, stmt.body)
            ctx.mark_label(lbl_upd)
            for rr in rebox_regs:
                ctx.emit("OP_CELL_REBOX", rr)
            if stmt.update is not None:
                self._compile_expr(ctx, stmt.update)
                ctx.emit("OP_POP")
            ctx.emit("OP_JMP", lbl_test)
            ctx.mark_label(lbl_exit)
            ctx.loops.pop()
            return

        if t is ast.ForInOfStatement:
            rebox_regs = []
            if isinstance(stmt.left, ast.VariableDeclaration) and stmt.left.kind in ("let", "const"):
                rebox_regs = self._collect_captured_decl_regs(ctx, stmt.left)

            lhs_pat = stmt.left.declarations[0].id if isinstance(stmt.left, ast.VariableDeclaration) else stmt.left
            is_decl = isinstance(stmt.left, ast.VariableDeclaration)

            iter_reg = ctx.alloc_reg()
            self._compile_expr(ctx, stmt.right)
            if not stmt.is_of:
                ctx.emit("OP_FOR_IN_KEYS")
            ctx.emit("OP_GET_ITER")
            ctx.emit("OP_STORE_LOCAL", iter_reg)

            lbl_step = ctx.new_label()
            lbl_done_iter = ctx.new_label()
            lbl_exit = ctx.new_label()
            loop = _LoopTarget(active_label, lbl_exit, lbl_step, ctx.try_depth, len(ctx.finally_stack))
            ctx.loops.append(loop)

            ctx.mark_label(lbl_step)
            ctx.emit("OP_LOAD_LOCAL", iter_reg)
            ctx.emit("OP_ITER_NEXT", lbl_done_iter)
            ctx.emit("OP_SWAP")
            ctx.emit("OP_POP")
            for rr in rebox_regs:
                ctx.emit("OP_CELL_REBOX", rr)
            self._compile_pattern_store(ctx, lhs_pat, is_decl=is_decl)
            self._compile_stmt(ctx, stmt.body)
            ctx.emit("OP_JMP", lbl_step)

            ctx.mark_label(lbl_done_iter)
            ctx.emit("OP_POP")
            ctx.mark_label(lbl_exit)
            ctx.loops.pop()
            return

        if t is ast.SwitchStatement:
            disc_reg = ctx.alloc_reg()
            self._compile_expr(ctx, stmt.discriminant)
            ctx.emit("OP_STORE_LOCAL", disc_reg)

            lbl_exit = ctx.new_label()
            sw_target = _LoopTarget(active_label, lbl_exit, None, ctx.try_depth, len(ctx.finally_stack))
            ctx.loops.append(sw_target)

            case_labels = [ctx.new_label() for _ in stmt.cases]
            default_idx: Optional[int] = None
            for idx, c in enumerate(stmt.cases):
                if c.test is None:
                    default_idx = idx
                else:
                    ctx.emit("OP_LOAD_LOCAL", disc_reg)
                    self._compile_expr(ctx, c.test)
                    ctx.emit("OP_SEQ")
                    ctx.emit("OP_JMP_TRUE", case_labels[idx])

            ctx.emit("OP_JMP", case_labels[default_idx] if default_idx is not None else lbl_exit)

            for idx, c in enumerate(stmt.cases):
                ctx.mark_label(case_labels[idx])
                for s in c.consequent:
                    self._compile_stmt(ctx, s)

            ctx.mark_label(lbl_exit)
            ctx.loops.pop()
            return

        if t is ast.LabeledStatement:
            lbl_name = stmt.label.name
            if isinstance(stmt.body, (ast.WhileStatement, ast.DoWhileStatement, ast.ForStatement, ast.ForInOfStatement, ast.SwitchStatement)):
                self._compile_stmt(ctx, stmt.body, active_label=lbl_name)
            else:
                lbl_exit = ctx.new_label()
                blk_target = _LoopTarget(lbl_name, lbl_exit, None, ctx.try_depth, len(ctx.finally_stack))
                ctx.loops.append(blk_target)
                self._compile_stmt(ctx, stmt.body)
                ctx.mark_label(lbl_exit)
                ctx.loops.pop()
            return

        if t is ast.BreakStatement:
            target_lbl = stmt.label.name if stmt.label is not None else None
            chosen = next((lt for lt in reversed(ctx.loops) if target_lbl is None or lt.label == target_lbl), None)
            if chosen is None:
                raise VMUnsupportedConstruct("Unresolved break target")
            self._emit_jump_with_finally(ctx, chosen.break_lbl, chosen.try_depth, chosen.finally_depth)
            return

        if t is ast.ContinueStatement:
            target_lbl = stmt.label.name if stmt.label is not None else None
            chosen = next(
                (lt for lt in reversed(ctx.loops) if lt.continue_lbl is not None and (target_lbl is None or lt.label == target_lbl)),
                None,
            )
            if chosen is None or chosen.continue_lbl is None:
                raise VMUnsupportedConstruct("Unresolved continue target")
            self._emit_jump_with_finally(ctx, chosen.continue_lbl, chosen.try_depth, chosen.finally_depth)
            return

        if t is ast.TryStatement:
            self._compile_try_stmt(ctx, stmt)
            return

        raise VMUnsupportedConstruct(f"Unsupported statement {t.__name__}")

    def _emit_return_with_finally(self, ctx: _VMFunctionContext) -> None:
        if not ctx.finally_stack:
            ctx.emit("OP_RET")
            return
        top_fin = ctx.finally_stack[-1]
        ctx.emit("OP_STORE_LOCAL", top_fin.comp_val_reg)
        for _ in range(ctx.try_depth - top_fin.try_depth_outside):
            ctx.emit("OP_TRY_POP")
        self._emit_int_immediate(ctx, 1)
        ctx.emit("OP_STORE_LOCAL", top_fin.comp_kind_reg)
        ctx.emit("OP_JMP", top_fin.finally_entry_lbl)

    def _emit_jump_with_finally(
        self,
        ctx: _VMFunctionContext,
        target_lbl: int,
        target_try_depth: int,
        target_finally_depth: int,
    ) -> None:
        if len(ctx.finally_stack) == target_finally_depth:
            for _ in range(ctx.try_depth - target_try_depth):
                ctx.emit("OP_TRY_POP")
            ctx.emit("OP_JMP", target_lbl)
            return
        top_fin = ctx.finally_stack[-1]
        for _ in range(ctx.try_depth - top_fin.try_depth_outside):
            ctx.emit("OP_TRY_POP")
        route_code = top_fin.register_jump_route(target_lbl)
        self._emit_int_immediate(ctx, route_code)
        ctx.emit("OP_STORE_LOCAL", top_fin.comp_kind_reg)
        ctx.emit("OP_JMP", top_fin.finally_entry_lbl)

    def _compile_try_stmt(self, ctx: _VMFunctionContext, stmt: ast.TryStatement) -> None:
        if stmt.finalizer is None:
            assert stmt.handler is not None
            lbl_catch = ctx.new_label()
            lbl_after = ctx.new_label()
            ctx.emit("OP_TRY_PUSH", lbl_catch)
            ctx.try_depth += 1
            self._compile_stmt(ctx, stmt.block)
            ctx.try_depth -= 1
            ctx.emit("OP_TRY_POP")
            ctx.emit("OP_JMP", lbl_after)

            ctx.mark_label(lbl_catch)
            if stmt.handler.param is not None:
                self._compile_pattern_store(ctx, stmt.handler.param, is_decl=True)
            else:
                ctx.emit("OP_POP")
            self._compile_stmt(ctx, stmt.handler.body)
            ctx.mark_label(lbl_after)
            return

        lbl_fin_throw = ctx.new_label()
        lbl_fin_body = ctx.new_label()
        lbl_after_all = ctx.new_label()
        comp_kind_reg = ctx.alloc_reg()
        comp_val_reg = ctx.alloc_reg()

        outer_try_depth = ctx.try_depth
        ctx.emit("OP_TRY_PUSH", lbl_fin_throw)
        ctx.try_depth += 1

        hook = _FinallyHook(lbl_fin_body, comp_kind_reg, comp_val_reg, outer_try_depth)
        ctx.finally_stack.append(hook)

        if stmt.handler is not None:
            lbl_inner_catch = ctx.new_label()
            lbl_normal_done = ctx.new_label()
            ctx.emit("OP_TRY_PUSH", lbl_inner_catch)
            ctx.try_depth += 1
            self._compile_stmt(ctx, stmt.block)
            ctx.try_depth -= 1
            ctx.emit("OP_TRY_POP")
            ctx.emit("OP_JMP", lbl_normal_done)

            ctx.mark_label(lbl_inner_catch)
            if stmt.handler.param is not None:
                self._compile_pattern_store(ctx, stmt.handler.param, is_decl=True)
            else:
                ctx.emit("OP_POP")
            self._compile_stmt(ctx, stmt.handler.body)
            ctx.mark_label(lbl_normal_done)
        else:
            self._compile_stmt(ctx, stmt.block)

        ctx.finally_stack.pop()
        ctx.try_depth -= 1
        ctx.emit("OP_TRY_POP")
        self._emit_int_immediate(ctx, 0)
        ctx.emit("OP_STORE_LOCAL", comp_kind_reg)
        ctx.emit("OP_JMP", lbl_fin_body)

        ctx.mark_label(lbl_fin_throw)
        ctx.emit("OP_STORE_LOCAL", comp_val_reg)
        self._emit_int_immediate(ctx, 2)
        ctx.emit("OP_STORE_LOCAL", comp_kind_reg)

        ctx.mark_label(lbl_fin_body)
        self._compile_stmt(ctx, stmt.finalizer)

        lbl_not_ret = ctx.new_label()
        ctx.emit("OP_LOAD_LOCAL", comp_kind_reg)
        self._emit_int_immediate(ctx, 1)
        ctx.emit("OP_SEQ")
        ctx.emit("OP_JMP_FALSE", lbl_not_ret)
        ctx.emit("OP_LOAD_LOCAL", comp_val_reg)
        self._emit_return_with_finally(ctx)
        ctx.mark_label(lbl_not_ret)

        lbl_not_thr = ctx.new_label()
        ctx.emit("OP_LOAD_LOCAL", comp_kind_reg)
        self._emit_int_immediate(ctx, 2)
        ctx.emit("OP_SEQ")
        ctx.emit("OP_JMP_FALSE", lbl_not_thr)
        ctx.emit("OP_LOAD_LOCAL", comp_val_reg)
        ctx.emit("OP_THROW")
        ctx.mark_label(lbl_not_thr)

        for cid, route_target_lbl in hook.jump_routes:
            lbl_next_r = ctx.new_label()
            ctx.emit("OP_LOAD_LOCAL", comp_kind_reg)
            self._emit_int_immediate(ctx, cid)
            ctx.emit("OP_SEQ")
            ctx.emit("OP_JMP_FALSE", lbl_next_r)
            target_td = outer_try_depth
            target_fd = len(ctx.finally_stack)
            for lt in ctx.loops:
                if lt.break_lbl == route_target_lbl or lt.continue_lbl == route_target_lbl:
                    target_td = lt.try_depth
                    target_fd = lt.finally_depth
                    break
            self._emit_jump_with_finally(ctx, route_target_lbl, target_td, target_fd)
            ctx.mark_label(lbl_next_r)

        ctx.mark_label(lbl_after_all)

    def _compile_expr(self, ctx: _VMFunctionContext, expr: ast.Node) -> None:
        t = type(expr)

        if t is ast.UndefinedLiteral:
            ctx.emit("OP_UNDEF")
            return
        if t is ast.NullLiteral:
            ctx.emit("OP_NULL")
            return
        if t is ast.BooleanLiteral:
            ctx.emit("OP_TRUE" if expr.value else "OP_FALSE")
            return
        if t is ast.ThisExpression:
            ctx.emit("OP_THIS")
            return
        if t is ast.NumericLiteral:
            if expr.is_int:
                self._emit_int_immediate(ctx, int(expr.value))
            else:
                ctx.emit("OP_IMM_F64", float(expr.value))
            return
        if t is ast.BigIntLiteral:
            canon_bi = expr.raw[:-1].replace("_", "") if expr.raw.endswith("n") else expr.raw.replace("_", "")
            self._emit_vm_string(ctx, canon_bi, force_split=False)
            ctx.emit("OP_BIGINT")
            return
        if t is ast.StringLiteral:
            self._emit_vm_string(ctx, expr.value, force_split=False)
            return
        if t is ast.RegExpLiteral:
            ctx.emit("OP_LOAD_STD", (self._std_key_to_phys["RegExp"] ^ self.std_slot_mask) & 0xFF)
            self._emit_vm_string(ctx, expr.pattern, force_split=False)
            self._emit_vm_string(ctx, expr.flags, force_split=False)
            ctx.emit("OP_NEW", 2)
            return

        if t is ast.TemplateLiteral:
            if not expr.expressions:
                self._emit_vm_string(ctx, expr.quasis[0], force_split=False)
                return
            first_emitted = False
            for idx, q in enumerate(expr.quasis):
                if q or not first_emitted:
                    self._emit_vm_string(ctx, q, force_split=False)
                    if first_emitted:
                        ctx.emit("OP_ADD")
                    first_emitted = True
                if idx < len(expr.expressions):
                    ctx.emit("OP_LOAD_STD", (self._std_key_to_phys["String"] ^ self.std_slot_mask) & 0xFF)
                    self._compile_expr(ctx, expr.expressions[idx])
                    ctx.emit("OP_CALL", 1)
                    if first_emitted:
                        ctx.emit("OP_ADD")
                    first_emitted = True
            return

        if t is ast.Identifier:
            self._emit_load_ident(ctx, expr)
            return

        if t is ast.ArrayExpression:
            has_special = any(el is None or isinstance(el, ast.SpreadElement) for el in expr.elements)
            if not has_special:
                for el in expr.elements:
                    assert el is not None
                    self._compile_expr(ctx, el)
                ctx.emit("OP_ARRAY", len(expr.elements))
            else:
                ctx.emit("OP_ARRAY", 0)
                for el in expr.elements:
                    if el is None:
                        ctx.emit("OP_ARRAY_HOLE")
                    elif isinstance(el, ast.SpreadElement):
                        self._compile_expr(ctx, el.argument)
                        ctx.emit("OP_ARRAY_SPREAD")
                    else:
                        self._compile_expr(ctx, el)
                        ctx.emit("OP_ARRAY_PUSH")
            return

        if t is ast.ObjectExpression:
            if any(isinstance(p, ast.Property) and p.kind in ("get", "set") for p in expr.properties):
                raise VMUnsupportedConstruct("Object getter/setter literal falls back to L4")
            ctx.emit("OP_OBJECT")
            for p in expr.properties:
                if isinstance(p, ast.SpreadElement):
                    self._compile_expr(ctx, p.argument)
                    ctx.emit("OP_OBJECT_SPREAD")
                elif isinstance(p, ast.Property):
                    if not p.computed and isinstance(p.key, ast.Identifier) and p.key.name == "__proto__" and not p.shorthand:
                        raise VMUnsupportedConstruct("__proto__ prototype mutation literal falls back to L4")
                    if p.computed:
                        self._compile_expr(ctx, p.key)
                    elif isinstance(p.key, ast.Identifier):
                        self._emit_vm_string(ctx, p.key.name, force_split=True)
                    elif isinstance(p.key, ast.StringLiteral):
                        self._emit_vm_string(ctx, p.key.value, force_split=True)
                    else:
                        self._compile_expr(ctx, p.key)
                    self._compile_expr(ctx, p.value)
                    ctx.emit("OP_DEFINE_PROP")
            return

        if t in (ast.FunctionExpression, ast.ArrowFunctionExpression):
            child_id = self._compile_function_ast(expr, parent_ctx=ctx)
            flags = (1 if isinstance(expr, ast.ArrowFunctionExpression) else 0) | (2 if expr.is_async else 0)
            ctx.emit("OP_CLOSURE", child_id, flags)
            return

        if t is ast.MemberExpression or t is ast.CallExpression:
            if self._is_in_optional_chain(expr):
                lbl_null = ctx.new_label()
                lbl_done = ctx.new_label()
                self._compile_optional_chain_node(ctx, expr, lbl_null)
                ctx.emit("OP_JMP", lbl_done)
                ctx.mark_label(lbl_null)
                ctx.emit("OP_POP")
                ctx.emit("OP_UNDEF")
                ctx.mark_label(lbl_done)
                return

            if t is ast.MemberExpression:
                self._compile_expr(ctx, expr.object)
                self._compile_member_key(ctx, expr)
                ctx.emit("OP_GET_PROP")
                return

            assert isinstance(expr, ast.CallExpression)
            has_spread = any(isinstance(a, ast.SpreadElement) for a in expr.arguments)
            if isinstance(expr.callee, ast.MemberExpression):
                self._compile_expr(ctx, expr.callee.object)
                self._compile_member_key(ctx, expr.callee)
                if has_spread:
                    self._compile_spread_args_array(ctx, expr.arguments)
                    ctx.emit("OP_CALL_METHOD_ARR")
                else:
                    for a in expr.arguments:
                        self._compile_expr(ctx, a)
                    ctx.emit("OP_CALL_METHOD", len(expr.arguments))
            else:
                self._compile_expr(ctx, expr.callee)
                if has_spread:
                    self._compile_spread_args_array(ctx, expr.arguments)
                    ctx.emit("OP_CALL_ARR")
                else:
                    for a in expr.arguments:
                        self._compile_expr(ctx, a)
                    ctx.emit("OP_CALL", len(expr.arguments))
            return

        if t is ast.NewExpression:
            has_spread = any(isinstance(a, ast.SpreadElement) for a in expr.arguments)
            self._compile_expr(ctx, expr.callee)
            if has_spread:
                self._compile_spread_args_array(ctx, expr.arguments)
                ctx.emit("OP_NEW_ARR")
            else:
                for a in expr.arguments:
                    self._compile_expr(ctx, a)
                ctx.emit("OP_NEW", len(expr.arguments))
            return

        if t is ast.UnaryExpression:
            if expr.operator == "delete":
                if isinstance(expr.argument, ast.MemberExpression):
                    if self._is_in_optional_chain(expr.argument):
                        raise VMUnsupportedConstruct("delete on optional chain")
                    self._compile_expr(ctx, expr.argument.object)
                    self._compile_member_key(ctx, expr.argument)
                    ctx.emit("OP_DELETE_PROP")
                    return
                if isinstance(expr.argument, ast.Identifier):
                    raise VMUnsupportedConstruct("Strict delete identifier")
                self._compile_expr(ctx, expr.argument)
                ctx.emit("OP_POP")
                ctx.emit("OP_TRUE")
                return

            self._compile_expr(ctx, expr.argument)
            ctx.emit(_UNARY_OP_TO_OPCODE[expr.operator])
            return

        if t is ast.BinaryExpression:
            self._compile_expr(ctx, expr.left)
            self._compile_expr(ctx, expr.right)
            ctx.emit(_BIN_OP_TO_OPCODE[expr.operator])
            return

        if t is ast.LogicalExpression:
            self._compile_expr(ctx, expr.left)
            ctx.emit("OP_DUP")
            if expr.operator == "&&":
                lbl_short = ctx.new_label()
                ctx.emit("OP_JMP_FALSE", lbl_short)
                ctx.emit("OP_POP")
                self._compile_expr(ctx, expr.right)
                ctx.mark_label(lbl_short)
            elif expr.operator == "||":
                lbl_short = ctx.new_label()
                ctx.emit("OP_JMP_TRUE", lbl_short)
                ctx.emit("OP_POP")
                self._compile_expr(ctx, expr.right)
                ctx.mark_label(lbl_short)
            else:
                lbl_null = ctx.new_label()
                lbl_keep = ctx.new_label()
                ctx.emit("OP_JMP_NULLISH", lbl_null)
                ctx.emit("OP_JMP", lbl_keep)
                ctx.mark_label(lbl_null)
                ctx.emit("OP_POP")
                self._compile_expr(ctx, expr.right)
                ctx.mark_label(lbl_keep)
            return

        if t is ast.ConditionalExpression:
            lbl_alt = ctx.new_label()
            lbl_end = ctx.new_label()
            self._compile_expr(ctx, expr.test)
            ctx.emit("OP_JMP_FALSE", lbl_alt)
            self._compile_expr(ctx, expr.consequent)
            ctx.emit("OP_JMP", lbl_end)
            ctx.mark_label(lbl_alt)
            self._compile_expr(ctx, expr.alternate)
            ctx.mark_label(lbl_end)
            return

        if t is ast.SequenceExpression:
            for idx, sub in enumerate(expr.expressions):
                self._compile_expr(ctx, sub)
                if idx + 1 < len(expr.expressions):
                    ctx.emit("OP_POP")
            return

        if t is ast.AwaitExpression:
            if not ctx.is_async:
                raise VMUnsupportedConstruct("await in non-async context")
            self._compile_expr(ctx, expr.argument)
            ctx.emit("OP_AWAIT")
            return

        if t is ast.UpdateExpression:
            self._compile_update_expr(ctx, expr)
            return

        if t is ast.AssignmentExpression:
            self._compile_assignment_expr(ctx, expr)
            return

        raise VMUnsupportedConstruct(f"Unsupported expression {t.__name__}")

    def _compile_member_key(self, ctx: _VMFunctionContext, mem: ast.MemberExpression) -> None:
        if mem.computed:
            if isinstance(mem.property, ast.StringLiteral):
                self._emit_vm_string(ctx, mem.property.value, force_split=True)
            else:
                self._compile_expr(ctx, mem.property)
        elif isinstance(mem.property, ast.Identifier):
            self._emit_vm_string(ctx, mem.property.name, force_split=True)
        else:
            raise VMUnsupportedConstruct("Unsupported member key")

    def _compile_spread_args_array(self, ctx: _VMFunctionContext, args: List[ast.Node]) -> None:
        ctx.emit("OP_ARRAY", 0)
        for a in args:
            if isinstance(a, ast.SpreadElement):
                self._compile_expr(ctx, a.argument)
                ctx.emit("OP_ARRAY_SPREAD")
            else:
                self._compile_expr(ctx, a)
                ctx.emit("OP_ARRAY_PUSH")

    def _is_in_optional_chain(self, node: ast.Node) -> bool:
        if isinstance(node, ast.MemberExpression):
            return node.optional or self._is_in_optional_chain(node.object)
        if isinstance(node, ast.CallExpression):
            return node.optional or self._is_in_optional_chain(node.callee)
        return False

    def _compile_optional_chain_node(self, ctx: _VMFunctionContext, node: ast.Node, lbl_null: int) -> None:
        if isinstance(node, ast.MemberExpression):
            if self._is_in_optional_chain(node.object):
                self._compile_optional_chain_node(ctx, node.object, lbl_null)
            else:
                self._compile_expr(ctx, node.object)
            if node.optional:
                ctx.emit("OP_DUP")
                ctx.emit("OP_JMP_NULLISH", lbl_null)
            self._compile_member_key(ctx, node)
            ctx.emit("OP_GET_PROP")
            return

        if isinstance(node, ast.CallExpression):
            has_spread = any(isinstance(a, ast.SpreadElement) for a in node.arguments)
            if isinstance(node.callee, ast.MemberExpression):
                mem = node.callee
                if self._is_in_optional_chain(mem.object):
                    self._compile_optional_chain_node(ctx, mem.object, lbl_null)
                else:
                    self._compile_expr(ctx, mem.object)
                if mem.optional:
                    ctx.emit("OP_DUP")
                    ctx.emit("OP_JMP_NULLISH", lbl_null)
                if node.optional:
                    obj_reg = ctx.alloc_reg()
                    key_reg = ctx.alloc_reg()
                    ctx.emit("OP_DUP")
                    ctx.emit("OP_STORE_LOCAL", obj_reg)
                    self._compile_member_key(ctx, mem)
                    ctx.emit("OP_DUP")
                    ctx.emit("OP_STORE_LOCAL", key_reg)
                    ctx.emit("OP_GET_PROP")
                    ctx.emit("OP_DUP")
                    ctx.emit("OP_JMP_NULLISH", lbl_null)
                    ctx.emit("OP_POP")
                    ctx.emit("OP_LOAD_LOCAL", obj_reg)
                    ctx.emit("OP_LOAD_LOCAL", key_reg)
                else:
                    self._compile_member_key(ctx, mem)

                if has_spread:
                    self._compile_spread_args_array(ctx, node.arguments)
                    ctx.emit("OP_CALL_METHOD_ARR")
                else:
                    for a in node.arguments:
                        self._compile_expr(ctx, a)
                    ctx.emit("OP_CALL_METHOD", len(expr.arguments) if False else len(node.arguments))
                return

            if self._is_in_optional_chain(node.callee):
                self._compile_optional_chain_node(ctx, node.callee, lbl_null)
            else:
                self._compile_expr(ctx, node.callee)
            if node.optional:
                ctx.emit("OP_DUP")
                ctx.emit("OP_JMP_NULLISH", lbl_null)
            if has_spread:
                self._compile_spread_args_array(ctx, node.arguments)
                ctx.emit("OP_CALL_ARR")
            else:
                for a in node.arguments:
                    self._compile_expr(ctx, a)
                ctx.emit("OP_CALL", len(node.arguments))
            return

        self._compile_expr(ctx, node)

    def _compile_update_expr(self, ctx: _VMFunctionContext, expr: ast.UpdateExpression) -> None:
        delta = 1 if expr.operator == "++" else -1
        op_code = "OP_ADD" if delta == 1 else "OP_SUB"

        if isinstance(expr.argument, ast.Identifier):
            b = self.analysis.ident_to_binding.get(id(expr.argument))
            if b is not None and b.is_const:
                raise VMUnsupportedConstruct("Update on const")
            if b is not None:
                vm_loc = ctx.resolve_vm_var(b)
                if vm_loc is not None and vm_loc[0] == 0 and not vm_loc[2]:
                    ctx.emit("OP_INC_REG_PRE" if expr.prefix else "OP_INC_REG_POST", vm_loc[1], delta)
                    return

            self._emit_load_ident(ctx, expr.argument)
            ctx.emit("OP_POS")
            if not expr.prefix:
                ctx.emit("OP_DUP")
            self._emit_int_immediate(ctx, 1)
            ctx.emit(op_code)
            if expr.prefix:
                ctx.emit("OP_DUP")
            self._emit_store_binding(ctx, b, expr.argument.name)
            return

        if isinstance(expr.argument, ast.MemberExpression):
            mem = expr.argument
            self._compile_expr(ctx, mem.object)
            self._compile_member_key(ctx, mem)
            ctx.emit("OP_DUP2")
            ctx.emit("OP_GET_PROP")
            ctx.emit("OP_POS")
            if not expr.prefix:
                old_reg = ctx.alloc_reg()
                ctx.emit("OP_DUP")
                ctx.emit("OP_STORE_LOCAL", old_reg)
                self._emit_int_immediate(ctx, 1)
                ctx.emit(op_code)
                ctx.emit("OP_SET_PROP")
                ctx.emit("OP_POP")
                ctx.emit("OP_LOAD_LOCAL", old_reg)
            else:
                self._emit_int_immediate(ctx, 1)
                ctx.emit(op_code)
                ctx.emit("OP_SET_PROP")
            return

        raise VMUnsupportedConstruct("Unsupported update target")

    def _compile_assignment_expr(self, ctx: _VMFunctionContext, expr: ast.AssignmentExpression) -> None:
        op = expr.operator
        if op == "=":
            if isinstance(expr.left, ast.Identifier):
                b = self.analysis.ident_to_binding.get(id(expr.left))
                if b is not None and b.is_const:
                    raise VMUnsupportedConstruct("Assignment to const")
                self._compile_expr(ctx, expr.right)
                ctx.emit("OP_DUP")
                self._emit_store_binding(ctx, b, expr.left.name)
                return
            if isinstance(expr.left, ast.MemberExpression):
                self._compile_expr(ctx, expr.left.object)
                self._compile_member_key(ctx, expr.left)
                self._compile_expr(ctx, expr.right)
                ctx.emit("OP_SET_PROP")
                return
            self._compile_expr(ctx, expr.right)
            ctx.emit("OP_DUP")
            self._compile_pattern_store(ctx, expr.left, is_decl=False)
            return

        if op in ("&&=", "||=", "??="):
            if isinstance(expr.left, ast.Identifier):
                b = self.analysis.ident_to_binding.get(id(expr.left))
                if b is not None and b.is_const:
                    raise VMUnsupportedConstruct("Assignment to const")
                self._emit_load_ident(ctx, expr.left)
                ctx.emit("OP_DUP")
                if op in ("&&=", "||="):
                    lbl_skip = ctx.new_label()
                    ctx.emit("OP_JMP_FALSE" if op == "&&=" else "OP_JMP_TRUE", lbl_skip)
                    ctx.emit("OP_POP")
                    self._compile_expr(ctx, expr.right)
                    ctx.emit("OP_DUP")
                    self._emit_store_binding(ctx, b, expr.left.name)
                    ctx.mark_label(lbl_skip)
                else:
                    lbl_assign = ctx.new_label()
                    lbl_skip = ctx.new_label()
                    ctx.emit("OP_JMP_NULLISH", lbl_assign)
                    ctx.emit("OP_JMP", lbl_skip)
                    ctx.mark_label(lbl_assign)
                    ctx.emit("OP_POP")
                    self._compile_expr(ctx, expr.right)
                    ctx.emit("OP_DUP")
                    self._emit_store_binding(ctx, b, expr.left.name)
                    ctx.mark_label(lbl_skip)
                return

            if isinstance(expr.left, ast.MemberExpression):
                mem = expr.left
                self._compile_expr(ctx, mem.object)
                self._compile_member_key(ctx, mem)
                ctx.emit("OP_DUP2")
                ctx.emit("OP_GET_PROP")
                val_reg = ctx.alloc_reg()
                ctx.emit("OP_DUP")
                ctx.emit("OP_STORE_LOCAL", val_reg)
                if op in ("&&=", "||="):
                    lbl_skip = ctx.new_label()
                    lbl_done = ctx.new_label()
                    ctx.emit("OP_JMP_FALSE" if op == "&&=" else "OP_JMP_TRUE", lbl_skip)
                    self._compile_expr(ctx, expr.right)
                    ctx.emit("OP_SET_PROP")
                    ctx.emit("OP_JMP", lbl_done)
                    ctx.mark_label(lbl_skip)
                    ctx.emit("OP_POP")
                    ctx.emit("OP_POP")
                    ctx.emit("OP_LOAD_LOCAL", val_reg)
                    ctx.mark_label(lbl_done)
                else:
                    lbl_assign = ctx.new_label()
                    lbl_done = ctx.new_label()
                    ctx.emit("OP_JMP_NULLISH", lbl_assign)
                    ctx.emit("OP_POP")
                    ctx.emit("OP_POP")
                    ctx.emit("OP_LOAD_LOCAL", val_reg)
                    ctx.emit("OP_JMP", lbl_done)
                    ctx.mark_label(lbl_assign)
                    self._compile_expr(ctx, expr.right)
                    ctx.emit("OP_SET_PROP")
                    ctx.mark_label(lbl_done)
                return
            raise VMUnsupportedConstruct("Unsupported logical assignment target")

        bin_op = op[:-1]
        if bin_op not in _BIN_OP_TO_OPCODE:
            raise VMUnsupportedConstruct(f"Unsupported assignment op {op}")

        if isinstance(expr.left, ast.Identifier):
            b = self.analysis.ident_to_binding.get(id(expr.left))
            if b is not None and b.is_const:
                raise VMUnsupportedConstruct("Assignment to const")
            self._emit_load_ident(ctx, expr.left)
            self._compile_expr(ctx, expr.right)
            ctx.emit(_BIN_OP_TO_OPCODE[bin_op])
            ctx.emit("OP_DUP")
            self._emit_store_binding(ctx, b, expr.left.name)
            return

        if isinstance(expr.left, ast.MemberExpression):
            mem = expr.left
            self._compile_expr(ctx, mem.object)
            self._compile_member_key(ctx, mem)
            ctx.emit("OP_DUP2")
            ctx.emit("OP_GET_PROP")
            self._compile_expr(ctx, expr.right)
            ctx.emit(_BIN_OP_TO_OPCODE[bin_op])
            ctx.emit("OP_SET_PROP")
            return

        raise VMUnsupportedConstruct("Unsupported compound assignment target")

    def _prepare_vm_functions_ast(self) -> List[Tuple[str, str]]:
        n = self.names
        bc_var = n.next_name("vmbc")
        str_var = n.next_name("vmsb")
        roots_var = n.next_name("vmrt")
        meta_var = n.next_name("vmm")
        cap_k4_var = n.next_name("vmck")
        peer_k4_var = n.next_name("vmpk")
        lstr_k4_var = n.next_name("vmlk")
        wire_pad_var = n.next_name("vmwp")
        disp_byte_var = n.next_name("vmdb")
        hot_seed_var = n.next_name("vmhs")
        hot_mult_var = n.next_name("vmhm")
        hot_cac_var = n.next_name("vmhc")
        hot_tag_var = n.next_name("vmht")
        intr_var = n.next_name("vmi")
        std_var = n.next_name("vmst")
        sg_var = n.next_name("vmsg")
        sg_cnt_var = n.next_name("vmsc")
        peers_var = n.next_name("vmpr")
        f8_var = n.next_name("vmf8")
        fd_var = n.next_name("vmfd")
        m4_var = n.next_name("vmm4")
        d4_var = n.next_name("vmd4")
        cap_ok_var = n.next_name("vmco")
        cap_seen_var = n.next_name("vmcs")
        ubp_var = n.next_name("vmub")
        urg_var = n.next_name("vmur")
        urk_var = n.next_name("vmuk")
        clos_wm_var = n.next_name("vmwm")
        p_ops_var = n.next_name("vmpo")
        p_icon_var = n.next_name("vmpi")
        p_ic_pc_var = n.next_name("vmcp")
        p_ic_rk_var = n.next_name("vmcr")
        p_ic_op_var = n.next_name("vmco1")
        p_ic_np_var = n.next_name("vmcn")
        p_ic_nr_var = n.next_name("vmck1")
        p_ic_a0_var = n.next_name("vmc0")
        p_ic_a1_var = n.next_name("vmc1")
        p_ic_a2_var = n.next_name("vmc2")
        p_ic_a3_var = n.next_name("vmc3")
        p_is_off_var = n.next_name("vmso")
        p_is_val_var = n.next_name("vmsv")
        rpool_var = n.next_name("vmrp")
        rpsp_var = n.next_name("vmrs")
        spool_var = n.next_name("vmsp")
        spsp_var = n.next_name("vmss")
        earg_var = n.next_name("vmea")
        step_b_fn = n.next_name("vmst1")
        dec_str_fn = n.next_name("vmds")
        get_prop_fn = n.next_name("vmgp")
        meta_unlock_fn = n.next_name("vmmu")
        mk_clos_fn = n.next_name("vmmc")
        mk_peer_fn = n.next_name("vmmp")
        ext_get_fn = n.next_name("vmeg")
        ext_set_fn = n.next_name("vmes")
        unlock_fn = n.next_name("vmul")
        unlocked_flag = n.next_name("vmok")

        if self.uses_priv_heap and not self.priv_heap_var:
            self.priv_heap_var = n.next_name("vmph")

        s = self.suite
        mk_ek = self.rng.randint(0x17, 0xE7)
        ek_args = ",".join(f"{hex(ord(c) ^ mk_ek)}^{hex(mk_ek)}" for c in "E_KEY")
        if self.pack_key is not None:
            flush_call = f"{self.pk_flush_fn_name}();" if self.pk_flush_fn_name else ""
            lazy_unlock_call = (
                f"if(!{unlocked_flag}){unlock_fn}();"
                f"if(!{unlocked_flag}){s.fault_fn}({s.fcc_fn}({ek_args}));"
                f"{flush_call}"
            )
        else:
            lazy_unlock_call = f"if(!{unlocked_flag}){s.fault_fn}({s.fcc_fn}({ek_args}));"

        ephem_vars = {
            "p_ops": p_ops_var, "p_icon": p_icon_var,
            "p_ic_pc": p_ic_pc_var, "p_ic_rk": p_ic_rk_var, "p_ic_op": p_ic_op_var,
            "p_ic_np": p_ic_np_var, "p_ic_nr": p_ic_nr_var,
            "p_ic_a0": p_ic_a0_var, "p_ic_a1": p_ic_a1_var, "p_ic_a2": p_ic_a2_var, "p_ic_a3": p_ic_a3_var,
            "p_is_off": p_is_off_var, "p_is_val": p_is_val_var,
            "rpool": rpool_var, "rpsp": rpsp_var,
            "spool": spool_var, "spsp": spsp_var,
            "earg": earg_var,
        }

        common_kwargs = dict(
            bc_var=bc_var,
            str_var=str_var,
            roots_var=roots_var,
            wire_pad_var=wire_pad_var,
            disp_byte_var=disp_byte_var,
            intr_var=intr_var,
            std_var=std_var,
            sg_var=sg_var,
            sg_cnt_var=sg_cnt_var,
            peers_var=peers_var,
            heap_var=self.shared_heap_var,
            priv_heap_var=self.priv_heap_var,
            peer_k4_var=peer_k4_var,
            peer_memo_var=self.peer_memo_var,
            f8_var=f8_var,
            fd_var=fd_var,
            ubp_var=ubp_var,
            urg_var=urg_var,
            urk_var=urk_var,
            clos_wm_var=clos_wm_var,
            ephem_vars=ephem_vars,
            step_b_fn=step_b_fn,
            dec_str_fn=dec_str_fn,
            get_prop_fn=get_prop_fn,
            meta_unlock_fn=meta_unlock_fn,
            mk_clos_fn=mk_clos_fn,
            mk_peer_fn=mk_peer_fn,
            ext_get_fn=ext_get_fn,
            ext_set_fn=ext_set_fn,
            lazy_unlock_call=lazy_unlock_call,
        )

        sync_vm_js = self._emit_vm_interpreter_js(
            fn_name=self.vm_exec_sync_name,
            is_async=False,
            **common_kwargs,
        )
        sync_vm_nodes = parse_js(sync_vm_js, "<l5_v6_sync_vm>").body
        assert len(sync_vm_nodes) == 1
        sync_exact_src = generate_js(sync_vm_nodes[0])

        entries: List[Tuple[str, str]] = [(self.vm_exec_sync_name, sync_exact_src)]
        async_vm_nodes: List[ast.Node] = []
        async_exact_src = ""
        if self.has_async_vm_fn:
            async_vm_js = self._emit_vm_interpreter_js(
                fn_name=self.vm_exec_async_name,
                is_async=True,
                **common_kwargs,
            )
            async_vm_nodes = parse_js(async_vm_js, "<l5_v6_async_vm>").body
            assert len(async_vm_nodes) == 1
            async_exact_src = generate_js(async_vm_nodes[0])
            entries.append((self.vm_exec_async_name, async_exact_src))

        self._rt_vars = {
            "bc_var": bc_var,
            "str_var": str_var,
            "roots_var": roots_var,
            "meta_var": meta_var,
            "cap_k4_var": cap_k4_var,
            "peer_k4_var": peer_k4_var,
            "lstr_k4_var": lstr_k4_var,
            "wire_pad_var": wire_pad_var,
            "disp_byte_var": disp_byte_var,
            "hot_seed_var": hot_seed_var,
            "hot_mult_var": hot_mult_var,
            "hot_cac_var": hot_cac_var,
            "hot_tag_var": hot_tag_var,
            "intr_var": intr_var,
            "std_var": std_var,
            "sg_var": sg_var,
            "sg_cnt_var": sg_cnt_var,
            "peers_var": peers_var,
            "f8_var": f8_var,
            "fd_var": fd_var,
            "m4_var": m4_var,
            "d4_var": d4_var,
            "cap_ok_var": cap_ok_var,
            "cap_seen_var": cap_seen_var,
            "ubp_var": ubp_var,
            "urg_var": urg_var,
            "urk_var": urk_var,
            "clos_wm_var": clos_wm_var,
            "ephem_vars": ephem_vars,
            "step_b_fn": step_b_fn,
            "dec_str_fn": dec_str_fn,
            "get_prop_fn": get_prop_fn,
            "meta_unlock_fn": meta_unlock_fn,
            "mk_clos_fn": mk_clos_fn,
            "mk_peer_fn": mk_peer_fn,
            "ext_get_fn": ext_get_fn,
            "ext_set_fn": ext_set_fn,
            "unlock_fn": unlock_fn,
            "unlocked_flag": unlocked_flag,
            "sync_vm_nodes": sync_vm_nodes,
            "async_vm_nodes": async_vm_nodes,
            "sync_exact_src": sync_exact_src,
            "async_exact_src": async_exact_src,
        }
        return entries

    def _build_intrinsic_init_js(
        self,
        str_var: str,
        lstr_k4_var: str,
        intr_var: str,
        std_var: str,
    ) -> str:
        n = self.names
        s = self.suite
        v_iw = n.next_name("iw")
        v_ip = n.next_name("ip")
        v_ib = n.next_name("ib")
        v_o4 = n.next_name("o4")
        v_bk = n.next_name("bk")
        v_ps = n.next_name("ps")
        v_lm = n.next_name("lm")
        v_ij = n.next_name("ij")
        v_il = n.next_name("il")
        v_ws = n.next_name("ws")
        v_wc = n.next_name("wc")
        v_di = n.next_name("di")
        v_pi = n.next_name("pi")
        v_gr = n.next_name("gr")
        p_o = n.next_name("o")
        p_k = n.next_name("k")
        p_v = n.next_name("v")
        p_e = n.next_name("e")
        v_s = n.next_name("s")
        v_y = n.next_name("y")
        v_r = n.next_name("r")
        v_a = n.next_name("a")
        v_ks = n.next_name("ks")
        v_qi = n.next_name("qi")

        p0, p1, p2, p3, p4, p5, p6, p7, p8, p9 = self.intr_perm
        n_intr_w = len(_VM_INTRINSIC_WORDS)
        n_std_g = len(_VM_STD_GLOBALS)
        total_w = n_intr_w + n_std_g
        L = self._intr_logical_to_dec

        dec_indices_js = ",".join(str(L[n_intr_w + i]) for i in range(n_std_g))
        phys_indices_js = ",".join(str(self.std_perm[i]) for i in range(n_std_g))
        u_slot = self._std_key_to_phys["__UNDEF"]
        nl_slot = self._std_key_to_phys["__NULL"]
        tr_slot = self._std_key_to_phys["__TRUE"]
        fa_slot = self._std_key_to_phys["__FALSE"]

        return (
            f"{{const {v_iw}=[],{v_ib}=new {s.u8_ctor}({self.intr_blob_len}),{v_o4}=new {s.u32_ctor}(4);"
            f"for(let {v_bk}=0,{v_ps}=0;{v_ps}<{self.intr_blob_len};{v_bk}++){{"
            f"{s.prf4_fn}({lstr_k4_var},{split_const_js(self.rng, self.intr_tweak32)},{v_bk},{v_o4});"
            f"const {v_lm}={self.intr_blob_len}-{v_ps}<16?{self.intr_blob_len}-{v_ps}:16;"
            f"for(let {v_ij}=0;{v_ij}<{v_lm};{v_ij}++)"
            f"{v_ib}[{v_ps}+{v_ij}]=({str_var}[{v_ps}+{v_ij}]^(({v_o4}[{v_ij}>>>2]>>>(({v_ij}&3)<<3))&255))&255;"
            f"{v_ps}+={v_lm};}}"
            f"{v_o4}.fill(0);{str_var}.fill(0,0,{self.intr_blob_len});"
            f"let {v_ip}=0,{v_wc}=0;"
            f"while({v_ip}<{self.intr_blob_len}){{const {v_il}={v_ib}[{v_ip}++];"
            f"if({v_ip}+{v_il}>{self.intr_blob_len})break;"
            f"let {v_ws}=\"\";for(let {v_ij}=0;{v_ij}<{v_il};{v_ij}++){v_ws}+={s.fcc_fn}({v_ib}[{v_ip}++]);"
            f"{v_iw}[{v_wc}++]={v_ws};}}"
            f"{v_ib}.fill(0);"
            f"if({v_wc}>={total_w}){{"
            f"const {v_gr}=globalThis[{v_iw}[{L[7]}]],{p_v}={v_iw}[{L[11]}],"
            f"{v_s}={v_iw}[{L[12]}],{v_y}={v_iw}[{L[13]}],{v_r}={v_iw}[{L[14]}],"
            f"{v_ks}={v_iw}[{L[8]}],{v_a}={v_iw}[{L[9]}],{v_qi}={v_iw}[{L[10]}],{v_il}={s.sym_ctor}[{v_iw}[{L[5]}]];"
            f"{intr_var}[{p0}]=({p_o},{p_k},{p_e})=>{s.defp_fn}({p_o},{p_k},{{[{p_v}]:{p_e},[{v_s}]:!0,[{v_y}]:!0,[{v_r}]:!0}});"
            f"{intr_var}[{p1}]=({p_o},{p_e})=>{s.asgn_fn}({p_o},{p_e});"
            f"{intr_var}[{p2}]=({p_o},{p_e})=>{{const {v_bk}=new {s.set_ctor}(),{v_ps}={{}};"
            f"for(let {v_ij}=0;{v_ij}<{p_e}.length;{v_ij}++){v_bk}.add({v_gr}({p_e}[{v_ij}]));"
            f"if({p_o}!=null){{const {v_lm}={s.keys_fn}({p_o});"
            f"for(let {v_ij}=0;{v_ij}<{v_lm}.length;{v_ij}++){{const {p_k}={v_lm}[{v_ij}];if(!{v_bk}[{v_ks}]({p_k})){v_ps}[{p_k}]={p_o}[{p_k}];}}}}"
            f"return {v_ps};}};"
            f"{intr_var}[{p3}]={p_o}=>{p_o}[{v_il}]();"
            f"{intr_var}[{p4}]={p_o}=>{{const {p_k}={p_o}[{v_a}]();return {p_k}[{v_qi}]?0:[{p_k}[{p_v}]];}};"
            f"{intr_var}[{p5}]={p_o}=>{{const {v_bk}=[];let {v_ij}=0;for(;;){{const {p_k}={p_o}[{v_a}]();if({p_k}[{v_qi}])return {v_bk};{v_bk}[{v_ij}++]={p_k}[{p_v}];}}}};"
            f"{intr_var}[{p6}]={p_o}=>typeof {p_o};"
            f"{intr_var}[{p7}]=({p_o},{p_k})=>({p_o} instanceof {p_k});"
            f"{intr_var}[{p8}]=({p_o},{p_k})=>({p_o} in {p_k});"
            f"{intr_var}[{p9}]=({p_o},{p_k})=>delete {p_o}[{p_k}];"
            f"const {v_di}=[{dec_indices_js}],{v_pi}=[{phys_indices_js}];"
            f"for(let {v_ij}=0;{v_ij}<{n_std_g};{v_ij}++){std_var}[{v_pi}[{v_ij}]]=globalThis[{v_iw}[{v_di}[{v_ij}]]];"
            f"{std_var}[{u_slot}]=void 0;{std_var}[{nl_slot}]=null;{std_var}[{tr_slot}]=!0;{std_var}[{fa_slot}]=!1;}}"
            f"{v_iw}.length=0;}}"
        )

    def _build_encrypted_fn_meta_bytes(self) -> bytes:
        out = bytearray()
        t1 = (self.sg_target16 ^ self.cap_tweak_salt) & 0xFFFFFFFF
        for fn in self.compiled_fns:
            t0 = (((fn.cap_token & 0xFFFF) << 16) | (fn.fn_id & 0xFFFF)) & 0xFFFFFFFF
            w0, w1, w2, _ = arx_prf4(self.cap_key4, t0, t1)
            enc_offset = (fn.entry_offset ^ (w0 & 0xFFFF)) & 0xFFFF
            enc_regs = (fn.num_regs ^ ((w0 >> 16) & 0xFFFF)) & 0xFFFF
            enc_rk = (fn.init_rk ^ (w1 & 0xFFFF)) & 0xFFFF
            cap_mac16 = (((w1 >> 16) ^ (w2 & 0xFFFF)) & 0xFFFF)
            logical = (enc_offset, enc_regs, enc_rk, cap_mac16)
            permuted = [0, 0, 0, 0]
            for l_idx, p_idx in enumerate(self.meta_perm):
                permuted[p_idx] = logical[l_idx]
            out.extend(struct.pack("<4H", *permuted))
        return bytes(out)

    def _finalize_vm_runtime_ast(self) -> List[ast.Node]:
        if not self._rt_vars:
            self._prepare_vm_functions_ast()

        n = self.names
        s = self.suite
        rt = self._rt_vars
        bc_var: str = rt["bc_var"]
        str_var: str = rt["str_var"]
        roots_var: str = rt["roots_var"]
        meta_var: str = rt["meta_var"]
        cap_k4_var: str = rt["cap_k4_var"]
        peer_k4_var: str = rt["peer_k4_var"]
        lstr_k4_var: str = rt["lstr_k4_var"]
        wire_pad_var: str = rt["wire_pad_var"]
        disp_byte_var: str = rt["disp_byte_var"]
        hot_seed_var: str = rt["hot_seed_var"]
        hot_mult_var: str = rt["hot_mult_var"]
        hot_cac_var: str = rt["hot_cac_var"]
        hot_tag_var: str = rt["hot_tag_var"]
        intr_var: str = rt["intr_var"]
        std_var: str = rt["std_var"]
        sg_var: str = rt["sg_var"]
        sg_cnt_var: str = rt["sg_cnt_var"]
        peers_var: str = rt["peers_var"]
        f8_var: str = rt["f8_var"]
        fd_var: str = rt["fd_var"]
        m4_var: str = rt["m4_var"]
        d4_var: str = rt["d4_var"]
        cap_ok_var: str = rt["cap_ok_var"]
        cap_seen_var: str = rt["cap_seen_var"]
        ubp_var: str = rt["ubp_var"]
        urg_var: str = rt["urg_var"]
        urk_var: str = rt["urk_var"]
        clos_wm_var: str = rt["clos_wm_var"]
        ephem_vars: Dict[str, str] = rt["ephem_vars"]
        step_b_fn: str = rt["step_b_fn"]
        dec_str_fn: str = rt["dec_str_fn"]
        get_prop_fn: str = rt["get_prop_fn"]
        meta_unlock_fn: str = rt["meta_unlock_fn"]
        mk_clos_fn: str = rt["mk_clos_fn"]
        mk_peer_fn: str = rt["mk_peer_fn"]
        ext_get_fn: str = rt["ext_get_fn"]
        ext_set_fn: str = rt["ext_set_fn"]
        unlock_fn: str = rt["unlock_fn"]
        unlocked_flag: str = rt["unlocked_flag"]
        sync_vm_nodes: List[ast.Node] = rt["sync_vm_nodes"]
        async_vm_nodes: List[ast.Node] = rt["async_vm_nodes"]
        sync_exact_src: str = rt["sync_exact_src"]
        async_exact_src: str = rt["async_exact_src"]

        bc_plain = bytes(self.bytecode if self.bytecode else [0])
        str_plain = bytes(self.str_blob if self.str_blob else [0])
        meta_plain = self._build_encrypted_fn_meta_bytes()

        bc_alpha = make_shuffled_alphabet(self.rng)
        str_alpha = make_shuffled_alphabet(self.rng)
        meta_alpha = make_shuffled_alphabet(self.rng)
        blind_alpha = make_shuffled_alphabet(self.rng)

        dom_bc = f"{self.dom_tag}:b"
        dom_str = f"{self.dom_tag}:s"
        dom_meta = f"{self.dom_tag}:m"

        enc_bc_b64 = seal_authenticated_chacha20_container(
            self.bc_enc_key,
            self.bc_mac_key,
            self.rng.unique_nonce12(f"bc_p{self.part_idx}"),
            dom_bc,
            bc_plain,
            bc_alpha,
        )
        enc_str_b64 = seal_authenticated_chacha20_container(
            self.str_enc_key,
            self.str_mac_key,
            self.rng.unique_nonce12(f"str_p{self.part_idx}"),
            dom_str,
            str_plain,
            str_alpha,
        )
        enc_meta_b64 = seal_authenticated_chacha20_container(
            self.meta_enc_key,
            self.meta_mac_key,
            self.rng.unique_nonce12(f"meta_p{self.part_idx}"),
            dom_meta,
            meta_plain,
            meta_alpha,
        )

        from ..ciphers import decode_custom64
        bc_env_raw = bytes(decode_custom64(enc_bc_b64, bc_alpha))
        bc_env_sha256 = hashlib.sha256(bc_env_raw).digest()

        own_vm_pairs: List[Tuple[str, str]] = [(self.vm_exec_sync_name, sync_exact_src)]
        if self.has_async_vm_fn:
            own_vm_pairs.append((self.vm_exec_async_name, async_exact_src))
        ts_join_expr = "+".join(f"{s.ts_call_fn}({vm_nm})" for vm_nm, _ in own_vm_pairs)
        concat_own_src = "".join(src for _, src in own_vm_pairs)
        raw_u16 = concat_own_src.encode("utf-16-le", "surrogatepass")
        expected_ts_hash = self.ab_basis & 0xFFFFFFFF
        for u_idx in range(0, len(raw_u16), 2):
            cu = raw_u16[u_idx] | (raw_u16[u_idx + 1] << 8)
            expected_ts_hash = imul32(expected_ts_hash ^ cu, self.ab_mult)
        blinded_ts_mask = (expected_ts_hash ^ self.ab_target) & 0xFFFFFFFF

        v_ab = n.next_name("ab")
        v_ts = n.next_name("ts")
        v_th = n.next_name("th")
        v_ti = n.next_name("ti")
        if self.anti_beautify:
            ab_setup_js = (
                f"const {v_ts}={ts_join_expr};"
                f"let {v_th}={split_const_js(self.rng, self.ab_basis)};"
                f"if(!({s.qjs_mode_var}&(({v_ts}.length>>>8)===0))){{for(let {v_ti}=0;{v_ti}<{v_ts}.length;{v_ti}++)"
                f"{v_th}={s.imul_fn}({v_th}^{v_ts}.charCodeAt({v_ti}),{split_const_js(self.rng, self.ab_mult)})>>>0;}}"
                f"const {v_ab}=({s.qjs_mode_var}&(({v_ts}.length>>>8)===0))?{split_const_js(self.rng, self.ab_target)}:(({v_th}^{split_const_js(self.rng, blinded_ts_mask)})>>>0);"
            )
        else:
            ab_setup_js = f"const {v_ab}={split_const_js(self.rng, self.ab_target)};"

        bound_idents = [self.vm_exec_sync_name, mk_clos_fn]
        if self.has_async_vm_fn:
            bound_idents.append(self.vm_exec_async_name)
        if self.uses_peer_closure:
            bound_idents.append(mk_peer_fn)
        if self.ext_mut_names:
            bound_idents.extend([ext_get_fn, ext_set_fn])
        if self.pack_key is not None:
            bound_idents.append(unlock_fn)
        ig_setup_js, v_ig, expected_ig_hash = build_ident_keybind_entangled_js(
            self.rng,
            n,
            bound_idents,
            num_sentinel_props=3,
        )

        expected_pre48 = (
            bc_env_sha256
            + struct.pack(
                "<4I",
                expected_ig_hash & 0xFFFFFFFF,
                s.expected_struct_sig & 0xFFFFFFFF,
                self.ab_target & 0xFFFFFFFF,
                self.part_domain_u32 & 0xFFFFFFFF,
            )
        )
        assert len(expected_pre48) == 48
        expected_rt_share32 = bytearray(hashlib.sha256(expected_pre48).digest())
        if self.pk_part_key32 is not None:
            for idx_b in range(32):
                expected_rt_share32[idx_b] ^= self.pk_part_key32[idx_b]
        blinded_master32 = bytes(
            self.vm_master_key[idx_b] ^ expected_rt_share32[idx_b]
            for idx_b in range(32)
        )
        blinded_master_b64 = encode_custom64(list(blinded_master32), blind_alpha)

        roots_decl = ast.VariableDeclaration(
            kind="const",
            declarations=[ast.VariableDeclarator(
                id=ast.Identifier(roots_var),
                init=ast.ArrayExpression(elements=list(self.root_exprs)),
            )],
        )

        aux_decls: List[ast.Node] = []
        if self.uses_priv_heap:
            aux_decls.append(ast.VariableDeclaration(
                kind="const",
                declarations=[ast.VariableDeclarator(
                    id=ast.Identifier(self.priv_heap_var),
                    init=ast.ArrayExpression(elements=[]),
                )],
            ))
        if self.uses_peer_closure:
            aux_decls.append(ast.VariableDeclaration(
                kind="const",
                declarations=[ast.VariableDeclarator(
                    id=ast.Identifier(peers_var),
                    init=ast.ArrayExpression(elements=[ast.Identifier(rn) for rn in self.peer_runner_names]),
                )],
            ))

        sync_sh16 = self._compute_self_guard_hash16(sync_exact_src)
        sg_nums = [self.sg_target16, (sync_sh16 ^ self.sg_target16) & 0xFFFF]
        if self.has_async_vm_fn:
            async_sh16 = self._compute_self_guard_hash16(async_exact_src)
            sg_nums.extend([self.sg_target16, (async_sh16 ^ self.sg_target16) & 0xFFFF])
        sg_js_elems = ",".join(hex(v) for v in sg_nums)

        ext_bridge_js = ""
        if self.ext_mut_names:
            p_i = n.next_name("i")
            p_v = n.next_name("v")
            g_cases = "".join(f"case {self._format_case_expr(idx)}:return {nm};" for idx, nm in enumerate(self.ext_mut_names))
            s_cases = "".join(f"case {self._format_case_expr(idx)}:return({nm}={p_v});" for idx, nm in enumerate(self.ext_mut_names))
            ext_bridge_js = (
                f"function {ext_get_fn}({p_i}){{switch({p_i}){{{g_cases}}}}}"
                f"function {ext_set_fn}({p_i},{p_v}){{switch({p_i}){{{s_cases}}}}}"
            )

        v_be = n.next_name("be")
        v_se = n.next_name("se")
        v_me = n.next_name("me")
        v_bd = n.next_name("bd")
        v_pr = n.next_name("pr")
        v_dv = n.next_name("dv")
        v_rs = n.next_name("rs")
        v_ps = n.next_name("ps")
        v_mk = n.next_name("mk")
        v_mu = n.next_name("mu")
        v_cp = n.next_name("cp")
        v_ls = n.next_name("ls")
        v_dp = n.next_name("dp")
        v_ki = n.next_name("ki")
        v_kp = n.next_name("kp")

        mk_ei = self.rng.randint(0x15, 0xEA)
        eint_js = f"{s.fcc_fn}({','.join(f'{hex(ord(c) ^ mk_ei)}^{hex(mk_ei)}' for c in 'E_INTEGRITY')})"

        pk_xor_js = ""
        if self.pack_key is not None:
            pk_xor_js = (
                f"const {v_ps}={self.pk_derive_fn_name}({self.part_idx});"
                f"for(let {v_ki}=0;{v_ki}<32;{v_ki}++){v_rs}[{v_ki}]^={v_ps}[{v_ki}];"
                f"{v_ps}.fill(0);"
            )

        hot_init_js = ""
        hot_decl_extra = ""
        if self.hot_str_slot_count > 0:
            hot_decl_extra = (
                f",{hot_cac_var}=new {s.arr_ctor}(32),{hot_tag_var}=new {s.i32_ctor}(32),"
                f"{hot_seed_var}=0,{hot_mult_var}=0"
            )
            hot_init_js = (
                f"{hot_tag_var}.fill(-1);"
                f"{hot_seed_var}=(({v_ls}[16]|({v_ls}[17]<<8)|({v_ls}[18]<<16)|({v_ls}[19]<<24))|1)>>>0;"
                f"{hot_mult_var}=(({v_ls}[20]|({v_ls}[21]<<8)|({v_ls}[22]<<16)|({v_ls}[23]<<24))|1)>>>0;"
            )

        intr_init_js = self._build_intrinsic_init_js(str_var, lstr_k4_var, intr_var, std_var)
        meta_u16_len = len(self.compiled_fns) * 4

        unseal_body_js = (
            f"const {v_be}={s.b64_dec_fn}(\"{enc_bc_b64}\",\"{bc_alpha}\"),"
            f"{v_se}={s.b64_dec_fn}(\"{enc_str_b64}\",\"{str_alpha}\"),"
            f"{v_me}={s.b64_dec_fn}(\"{enc_meta_b64}\",\"{meta_alpha}\");"
            f"{ig_setup_js}{ab_setup_js}"
            f"const {v_bd}={s.sha256_fn}({v_be}),{v_pr}=new {s.u8_ctor}(48),{v_dv}=new {s.dv_ctor}({v_pr}.buffer);"
            f"{v_pr}.set({v_bd},0);{v_bd}.fill(0);"
            f"{v_dv}.setUint32(32,{v_ig}>>>0,!0);"
            f"{v_dv}.setUint32(36,{s.struct_sig_var}>>>0,!0);"
            f"{v_dv}.setUint32(40,{v_ab}>>>0,!0);"
            f"{v_dv}.setUint32(44,{split_const_js(self.rng, self.part_domain_u32)},!0);"
            f"const {v_rs}={s.sha256_fn}({v_pr});{v_pr}.fill(0);"
            f"{pk_xor_js}"
            f"const {v_mk}={s.b64_dec_fn}(\"{blinded_master_b64}\",\"{blind_alpha}\");"
            f"for(let {v_ki}=0;{v_ki}<32;{v_ki}++){v_mk}[{v_ki}]^={v_rs}[{v_ki}];"
            f"{v_rs}.fill(0);"
            f"{bc_var}={s.auth_dec_fn}({s.hkdf_fn}({v_mk},\"{self.dom_tag}:be\"),{s.hkdf_fn}({v_mk},\"{self.dom_tag}:bm\"),\"{dom_bc}\",{v_be},{eint_js});"
            f"{str_var}={s.auth_dec_fn}({s.hkdf_fn}({v_mk},\"{self.dom_tag}:se\"),{s.hkdf_fn}({v_mk},\"{self.dom_tag}:sm\"),\"{dom_str}\",{v_se},{eint_js});"
            f"const {v_mu}={s.auth_dec_fn}({s.hkdf_fn}({v_mk},\"{self.dom_tag}:me\"),{s.hkdf_fn}({v_mk},\"{self.dom_tag}:mm\"),\"{dom_meta}\",{v_me},{eint_js});"
            f"{v_be}.fill(0);{v_se}.fill(0);{v_me}.fill(0);"
            f"for(let {v_ki}=0;{v_ki}<{meta_u16_len};{v_ki}++){{const {v_kp}={v_ki}<<1;{meta_var}[{v_ki}]={v_mu}[{v_kp}]|({v_mu}[{v_kp}+1]<<8);}}"
            f"{v_mu}.fill(0);"
            f"const {v_cp}={s.hkdf_fn}({v_mk},\"{self.dom_tag}:cp\"),"
            f"{v_ls}={s.hkdf_fn}({v_mk},\"{self.dom_tag}:ls\"),"
            f"{v_dp}={s.hkdf_fn}({v_mk},\"{self.dom_tag}:dp\");"
            f"{v_mk}.fill(0);"
            f"for(let {v_ki}=0;{v_ki}<4;{v_ki}++){{const {v_kp}={v_ki}<<2;"
            f"{cap_k4_var}[{v_ki}]=({v_cp}[{v_kp}]|({v_cp}[{v_kp}+1]<<8)|({v_cp}[{v_kp}+2]<<16)|({v_cp}[{v_kp}+3]<<24))>>>0;"
            f"{peer_k4_var}[{v_ki}]=({v_cp}[16+{v_kp}]|({v_cp}[17+{v_kp}]<<8)|({v_cp}[18+{v_kp}]<<16)|({v_cp}[19+{v_kp}]<<24))>>>0;"
            f"{lstr_k4_var}[{v_ki}]=({v_ls}[{v_kp}]|({v_ls}[{v_kp}+1]<<8)|({v_ls}[{v_kp}+2]<<16)|({v_ls}[{v_kp}+3]<<24))>>>0;}}"
            f"{disp_byte_var}={v_dp}[0];"
            f"{wire_pad_var}=({v_dp}[4]|({v_dp}[5]<<8)|({v_dp}[6]<<16)|({v_dp}[7]<<24))>>>0;"
            f"{hot_init_js}"
            f"{v_cp}.fill(0);{v_ls}.fill(0);{v_dp}.fill(0);"
            f"{intr_init_js}"
            f"{unlocked_flag}=!0;"
        )

        fn_count = len(self.compiled_fns)
        m_pc = self.meta_perm[0]
        m_rg = self.meta_perm[1]
        m_rk = self.meta_perm[2]
        m_mac = self.meta_perm[3]

        def _part_mstr(code: str) -> str:
            mk = self.rng.randint(0x17, 0xE7)
            return f"{s.fcc_fn}({','.join(f'{hex(ord(ch) ^ mk)}^{hex(mk)}' for ch in code)})"

        sb_b = n.next_name("sb")
        sb_r = n.next_name("sr")
        sb_p = n.next_name("sp")
        step_b_js = (
            f"const {step_b_fn}=({sb_b},{sb_r},{sb_p})=>{{"
            f"{self.byte_circuit.emit_decode_statements_js(sb_b, sb_r, sb_p)}"
            f"{self.rk_stepper.emit_step_js(sb_r, sb_b, sb_p)}"
            f"return({sb_r}<<8)|{sb_b};}}"
        )

        d_off = n.next_name("do")
        d_len = n.next_name("dl")
        d_non = n.next_name("dn")
        d_hot = n.next_name("dh")
        d_sg = n.next_name("dg")
        d_tw = n.next_name("dt")
        d_arr = n.next_name("da")
        d_bk = n.next_name("db")
        d_ps = n.next_name("dp")
        d_lm = n.next_name("dm")
        d_j = n.next_name("dj")
        d_out = n.next_name("du")
        d_sl = n.next_name("ds")
        d_cac = n.next_name("dc")

        hot_lookup_js = ""
        hot_store_js = ""
        if self.hot_str_slot_count > 0:
            hot_lookup_js = (
                f"if({d_hot}>=0){{const {d_sl}={d_hot}&31;"
                f"if({hot_tag_var}[{d_sl}]==={d_hot}){{const {d_cac}={hot_cac_var}[{d_sl}];let {d_out}=\"\";"
                f"for(let {d_j}=0;{d_j}<{d_cac}.length;{d_j}++)"
                f"{d_out}+={s.fcc_fn}({d_cac}[{d_j}]^((({s.imul_fn}({hot_seed_var}^{d_hot},{hot_mult_var})+{s.imul_fn}({d_j}+1,{hot_mult_var}))>>>16)&65535));"
                f"return {d_out};}}}}"
            )
            hot_store_js = (
                f"if({d_hot}>=0){{const {d_sl}={d_hot}&31;"
                f"if({hot_cac_var}[{d_sl}]){hot_cac_var}[{d_sl}].fill(0);"
                f"const {d_cac}=new {s.u16_ctor}({d_out}.length);"
                f"for(let {d_j}=0;{d_j}<{d_out}.length;{d_j}++)"
                f"{d_cac}[{d_j}]=({d_out}.charCodeAt({d_j})^((({s.imul_fn}({hot_seed_var}^{d_hot},{hot_mult_var})+{s.imul_fn}({d_j}+1,{hot_mult_var}))>>>16)&65535))&65535;"
                f"{hot_cac_var}[{d_sl}]={d_cac};{hot_tag_var}[{d_sl}]={d_hot};}}"
            )

        g_obj = n.next_name("go")
        g_off = n.next_name("gf")
        g_len = n.next_name("gl")
        g_non = n.next_name("gn")
        g_sg = n.next_name("gs")
        nmask = hex(self.str_nonce_mask16 ^ self.sg_target16)

        part_str_js = (
            f"{dec_str_fn}=({d_off},{d_len},{d_non},{d_hot},{d_sg})=>{{"
            f"{hot_lookup_js}"
            f"const {d_tw}=(((({d_non}^{d_sg}^{nmask})&65535)<<16)|({d_len}&65535))>>>0,"
            f"{d_arr}=new {s.u8_ctor}({d_len});"
            f"for(let {d_bk}=0,{d_ps}=0;{d_ps}<{d_len};{d_bk}++){{"
            f"{s.prf4_fn}({lstr_k4_var},{d_tw},{d_bk},{d4_var});"
            f"const {d_lm}={d_len}-{d_ps}<16?{d_len}-{d_ps}:16;"
            f"for(let {d_j}=0;{d_j}<{d_lm};{d_j}++)"
            f"{d_arr}[{d_ps}+{d_j}]=({str_var}[{d_off}+{d_ps}+{d_j}]^(({d4_var}[{d_j}>>>2]>>>(({d_j}&3)<<3))&255))&255;"
            f"{d_ps}+={d_lm};}}"
            f"{d4_var}.fill(0);let {d_out}=\"\";"
            f"if({d_arr}[0]===0){{for(let {d_j}=1;{d_j}<{d_len};{d_j}++){d_out}+={s.fcc_fn}({d_arr}[{d_j}]);}}"
            f"else{{for(let {d_j}=1;{d_j}<{d_len};{d_j}+=2){d_out}+={s.fcc_fn}({d_arr}[{d_j}]|({d_arr}[{d_j}+1]<<8));}}"
            f"{d_arr}.fill(0);"
            f"{hot_store_js}"
            f"return {d_out};}},"
            f"{get_prop_fn}=({g_obj},{g_off},{g_len},{g_non},{g_sg})=>{g_obj}[{dec_str_fn}({g_off},{g_len},{g_non},-1,{g_sg})]"
        )

        mu_cap = n.next_name("mc")
        mu_sg = n.next_name("ms")
        mu_cu = n.next_name("mu")
        mu_uc = n.next_name("mx")
        mu_fid = n.next_name("mf")
        mu_ct = n.next_name("mt")
        mu_mb = n.next_name("mm")
        ecap_part_js = _part_mstr("E_CAP")
        meta_unlock_js = (
            f"{meta_unlock_fn}=({mu_cap},{mu_sg})=>{{"
            f"if(typeof {mu_cap}!==typeof 0){s.fault_fn}({ecap_part_js});"
            f"const {mu_cu}={mu_cap}>>>0;if({mu_cap}!=={mu_cu}){s.fault_fn}({ecap_part_js});"
            f"const {mu_uc}=(({mu_cu}^{wire_pad_var})>>>0),{mu_fid}={mu_uc}&65535;"
            f"if({mu_fid}>={fn_count}){s.fault_fn}({ecap_part_js});"
            f"if({cap_ok_var}[{mu_fid}]&&{cap_seen_var}[{mu_fid}]==={mu_cu})return {mu_fid};"
            f"const {mu_ct}={mu_uc}>>>16,{mu_mb}={mu_fid}<<2;"
            f"{s.prf4_fn}({cap_k4_var},((({mu_ct}<<16)|{mu_fid})>>>0),(({mu_sg}^{hex(self.cap_tweak_salt)})>>>0),{m4_var});"
            f"if({meta_var}[{mu_mb}+{m_mac}]!==((({m4_var}[1]>>>16)^({m4_var}[2]&65535))&65535)){{{m4_var}.fill(0);{s.fault_fn}({ecap_part_js});}}"
            f"{ubp_var}[{mu_fid}]=({meta_var}[{mu_mb}+{m_pc}]^({m4_var}[0]&65535))&65535;"
            f"{urg_var}[{mu_fid}]=({meta_var}[{mu_mb}+{m_rg}]^({m4_var}[0]>>>16))&65535;"
            f"{urk_var}[{mu_fid}]=({meta_var}[{mu_mb}+{m_rk}]^({m4_var}[1]&65535))&65535;"
            f"{m4_var}.fill(0);{cap_seen_var}[{mu_fid}]={mu_cu};{cap_ok_var}[{mu_fid}]=1;return {mu_fid};}};"
        )

        mc_cp = n.next_name("cc")
        mc_ev = n.next_name("ce")
        mc_th = n.next_name("ct")
        mc_fl = n.next_name("cf")
        mc_ag = n.next_name("ca")
        mc_fn = n.next_name("cn")
        mc_async_branch = (
            f"if({mc_fl}&2)return({mc_fl}&1)?((...{mc_ag})=>{self.vm_exec_async_name}({mc_cp},{mc_th},{mc_ag},{mc_ev}))"
            f":(function(...{mc_ag}){{return {self.vm_exec_async_name}({mc_cp},this,{mc_ag},{mc_ev});}});"
            if self.has_async_vm_fn else ""
        )
        mk_clos_js = (
            f"function {mk_clos_fn}({mc_cp},{mc_ev},{mc_th},{mc_fl}){{"
            f"{mc_async_branch}"
            f"const {mc_fn}=({mc_fl}&1)?((...{mc_ag})=>{self.vm_exec_sync_name}({mc_cp},{mc_th},{mc_ag},{mc_ev}))"
            f":(function(...{mc_ag}){{return {self.vm_exec_sync_name}({mc_cp},this,{mc_ag},{mc_ev});}});"
            f"{s.wm_set_fn}({clos_wm_var},{mc_fn},[{mc_cp},{mc_ev},{mc_th},{mc_fl}&1,-1]);return {mc_fn};}}"
        )

        mk_peer_js = ""
        if self.uses_peer_closure:
            mp_sl = n.next_name("ps")
            mp_cp = n.next_name("pc")
            mp_ag = n.next_name("pa")
            mp_fn = n.next_name("pf")
            mk_peer_js = (
                f"function {mk_peer_fn}({mp_sl},{mp_cp}){{"
                f"const {mp_fn}=function(...{mp_ag}){{return {peers_var}[{mp_sl}]({mp_cp},this,{mp_ag},null);}};"
                f"if({peers_var}[{mp_sl}]==={self.vm_exec_sync_name}){s.wm_set_fn}({clos_wm_var},{mp_fn},[{mp_cp},null,void 0,0,-1]);"
                f"return {mp_fn};}}"
            )

        ev_p = ephem_vars
        wk_i = n.next_name("wk")
        ephem_decls_js = (
            f",{ev_p['p_ops']}=0,{ev_p['p_icon']}=!1,{ev_p['rpsp']}=0,{ev_p['spsp']}=0,"
            f"{ev_p['p_ic_pc']}=null,{ev_p['p_ic_rk']}=null,{ev_p['p_ic_op']}=null,"
            f"{ev_p['p_ic_np']}=null,{ev_p['p_ic_nr']}=null,"
            f"{ev_p['p_ic_a0']}=null,{ev_p['p_ic_a1']}=null,{ev_p['p_ic_a2']}=null,{ev_p['p_ic_a3']}=null,"
            f"{ev_p['p_is_off']}=null,{ev_p['p_is_val']}=null"
        )
        wipe_hook_reg_js = (
            f"{s.wipe_hooks_var}[{s.wipe_hooks_var}.length]=()=>{{"
            f"{ev_p['p_ops']}=0;"
            f"if({ev_p['rpsp']}){{{ev_p['rpool']}.length=0;{ev_p['rpsp']}=0;}}"
            f"if({ev_p['spsp']}){{{ev_p['spool']}.length=0;{ev_p['spsp']}=0;}}"
            f"{f8_var}.fill(0);"
            f"if({ev_p['p_icon']}){{"
            f"{ev_p['p_ic_pc']}.fill(0);{ev_p['p_ic_rk']}.fill(0);{ev_p['p_ic_op']}.fill(0);"
            f"{ev_p['p_ic_np']}.fill(0);{ev_p['p_ic_nr']}.fill(0);"
            f"{ev_p['p_ic_a0']}.fill(0);{ev_p['p_ic_a1']}.fill(0);{ev_p['p_ic_a2']}.fill(0);{ev_p['p_ic_a3']}.fill(0);"
            f"for(let {wk_i}=0;{wk_i}<128;{wk_i}++){ev_p['p_is_val']}[{wk_i}]=void 0;"
            f"{ev_p['p_is_off']}.fill(0);"
            f"{ev_p['p_ic_pc']}={ev_p['p_ic_rk']}={ev_p['p_ic_op']}={ev_p['p_ic_np']}={ev_p['p_ic_nr']}="
            f"{ev_p['p_ic_a0']}={ev_p['p_ic_a1']}={ev_p['p_ic_a2']}={ev_p['p_ic_a3']}={ev_p['p_is_off']}={ev_p['p_is_val']}=null;"
            f"{ev_p['p_icon']}=!1;}}}};"
        )

        meta_unlock_no_semi = meta_unlock_js[:-1]
        state_decls_js = (
            f"let {bc_var},{str_var},{wire_pad_var}=0,{disp_byte_var}=0,{unlocked_flag}=!1{hot_decl_extra}{ephem_decls_js};"
            f"const {meta_var}=new {s.u16_ctor}({meta_u16_len}),{cap_k4_var}=new {s.u32_ctor}(4),"
            f"{peer_k4_var}=new {s.u32_ctor}(4),{lstr_k4_var}=new {s.u32_ctor}(4),"
            f"{f8_var}=new {s.u8_ctor}(8),{fd_var}=new {s.dv_ctor}({f8_var}.buffer),"
            f"{m4_var}=new {s.u32_ctor}(4),{d4_var}=new {s.u32_ctor}(4),"
            f"{cap_ok_var}=new {s.u8_ctor}({fn_count}),{cap_seen_var}=new {s.u32_ctor}({fn_count}),"
            f"{ubp_var}=new {s.u16_ctor}({fn_count}),{urg_var}=new {s.u16_ctor}({fn_count}),{urk_var}=new {s.u16_ctor}({fn_count}),"
            f"{sg_cnt_var}=new {s.u32_ctor}(2),{clos_wm_var}=new {s.wmap_ctor}(),"
            f"{ev_p['rpool']}=[],{ev_p['spool']}=[],{ev_p['earg']}=[],"
            f"{intr_var}=[],{std_var}=[],{sg_var}=[{sg_js_elems}];"
            f"{step_b_js},{part_str_js},{meta_unlock_no_semi};"
            f"{mk_clos_js}{mk_peer_js}"
            f"{wipe_hook_reg_js}"
        )

        stmts: List[ast.Node] = [roots_decl]
        stmts.extend(aux_decls)
        stmts.extend(sync_vm_nodes)
        stmts.extend(async_vm_nodes)
        if self.pack_key is None:
            core_js = f"{state_decls_js}{{{unseal_body_js}}}{ext_bridge_js}"
            stmts.extend(parse_js(core_js, "<l5_v6_core>").body)
        else:
            lazy_js = f"{state_decls_js}function {unlock_fn}(){{{unseal_body_js}}}{ext_bridge_js}"
            stmts.extend(parse_js(lazy_js, "<l5_v6_keylock>").body)
        return stmts

    def _emit_vm_interpreter_js(
        self,
        fn_name: str,
        is_async: bool,
        bc_var: str,
        str_var: str,
        roots_var: str,
        wire_pad_var: str,
        disp_byte_var: str,
        intr_var: str,
        std_var: str,
        sg_var: str,
        sg_cnt_var: str,
        peers_var: str,
        heap_var: str,
        priv_heap_var: str,
        peer_k4_var: str,
        peer_memo_var: str,
        f8_var: str,
        fd_var: str,
        ubp_var: str,
        urg_var: str,
        urk_var: str,
        clos_wm_var: str,
        ephem_vars: Dict[str, str],
        step_b_fn: str,
        dec_str_fn: str,
        get_prop_fn: str,
        meta_unlock_fn: str,
        mk_clos_fn: str,
        mk_peer_fn: str,
        ext_get_fn: str,
        ext_set_fn: str,
        lazy_unlock_call: str,
    ) -> str:
        n = self.names
        s = self.suite
        ev_p = ephem_vars
        p_cap = n.next_name("g")
        p_ths = n.next_name("t")
        p_arg = n.next_name("a")
        p_env = n.next_name("e")

        p_fid = n.next_name("f")
        v_ct = n.next_name("ct")
        v_sg = n.next_name("sg")
        v_ss = n.next_name("ss")
        v_sh = n.next_name("sh")
        v_si = n.next_name("si")
        v_dm = n.next_name("dm")
        v_bp = n.next_name("b")
        v_pc = n.next_name("p")
        v_rk = n.next_name("q")
        v_rg = n.next_name("r")
        v_rn = n.next_name("rn")
        v_pev = n.next_name("pv")
        v_lcf = n.next_name("lf")
        v_lcd = n.next_name("ld")
        v_st = n.next_name("s")
        v_sp = n.next_name("sp")
        v_bsp = n.next_name("bs")
        v_tr = n.next_name("y")
        v_tsp = n.next_name("tp")
        v_btsp = n.next_name("bt")
        v_cs = n.next_name("cs")
        v_csp = n.next_name("cp")
        v_hc = n.next_name("hc")
        v_op = n.next_name("o")
        v_er = n.next_name("z")
        v_t0 = n.next_name("i0")
        v_t1 = n.next_name("i1")
        v_t2 = n.next_name("i2")
        v_t3 = n.next_name("i3")
        v_ihit = n.next_name("ih")
        v_isl = n.next_name("is")
        v_ipc = n.next_name("ip")
        v_irk = n.next_name("ir")
        if is_async:
            v_ops = n.next_name("oc")
            v_icon = n.next_name("io")
            v_ic_pc = n.next_name("cp")
            v_ic_rk = n.next_name("cr")
            v_ic_op = n.next_name("co")
            v_ic_np = n.next_name("cn")
            v_ic_nr = n.next_name("ck")
            v_ic_a0 = n.next_name("c0")
            v_ic_a1 = n.next_name("c1")
            v_ic_a2 = n.next_name("c2")
            v_ic_a3 = n.next_name("c3")
            v_is_off = ""
            v_is_val = ""
            ic_size = 2048
            ic_mask = 2047
        else:
            v_ops = ev_p["p_ops"]
            v_icon = ev_p["p_icon"]
            v_ic_pc = ev_p["p_ic_pc"]
            v_ic_rk = ev_p["p_ic_rk"]
            v_ic_op = ev_p["p_ic_op"]
            v_ic_np = ev_p["p_ic_np"]
            v_ic_nr = ev_p["p_ic_nr"]
            v_ic_a0 = ev_p["p_ic_a0"]
            v_ic_a1 = ev_p["p_ic_a1"]
            v_ic_a2 = ev_p["p_ic_a2"]
            v_ic_a3 = ev_p["p_ic_a3"]
            v_is_off = ev_p["p_is_off"]
            v_is_val = ev_p["p_is_val"]
            ic_size = 8192
            ic_mask = 8191
        v_a0 = n.next_name("a0")
        v_a1 = n.next_name("a1")
        v_a2 = n.next_name("a2")
        v_a3 = n.next_name("a3")
        v_x = n.next_name("x")
        v_y = n.next_name("w")
        v_k = n.next_name("k")
        v_c = n.next_name("c")
        v_d = n.next_name("d")
        v_u = n.next_name("u")

        def _err_str_js(code: str) -> str:
            mk = self.rng.randint(0x17, 0xE7)
            return f"{s.fcc_fn}({','.join(f'{hex(ord(ch) ^ mk)}^{hex(mk)}' for ch in code)})"

        e_int_js = _err_str_js("E_INTEGRITY")
        e_bc_js = _err_str_js("E_BC")

        env_rg = self.env_perm[0]
        env_par = self.env_perm[1]
        try_pc = self.try_perm[0]
        try_sp = self.try_perm[1]
        try_rk = self.try_perm[2]

        vnames = {
            "is_async": is_async,
            "bc_var": bc_var, "e_bc_js": e_bc_js,
            "p_fid": p_fid, "p_ths": p_ths, "p_arg": p_arg, "p_env": p_env,
            "ct": v_ct, "sg": v_sg, "op": v_op,
            "bp": v_bp, "pc": v_pc, "rk": v_rk, "rg": v_rg, "rn": v_rn,
            "pev": v_pev, "lcf": v_lcf, "lcd": v_lcd,
            "rpool": ev_p["rpool"], "rpsp": ev_p["rpsp"], "earg": ev_p["earg"],
            "st": v_st, "sp": v_sp, "bsp": v_bsp,
            "tr": v_tr, "tsp": v_tsp, "btsp": v_btsp,
            "cs": v_cs, "csp": v_csp, "hc": v_hc,
            "t0": v_t0, "t1": v_t1, "t2": v_t2, "t3": v_t3,
            "icon": v_icon, "ihit": v_ihit, "isl": v_isl, "ipc": v_ipc, "irk": v_irk,
            "ic_pc": v_ic_pc, "ic_rk": v_ic_rk, "ic_op": v_ic_op, "ic_np": v_ic_np, "ic_nr": v_ic_nr,
            "ic_a0": v_ic_a0, "ic_a1": v_ic_a1, "ic_a2": v_ic_a2, "ic_a3": v_ic_a3,
            "is_off": v_is_off, "is_val": v_is_val,
            "a0": v_a0, "a1": v_a1, "a2": v_a2, "a3": v_a3,
            "f8": f8_var, "fd": fd_var,
            "ubp": ubp_var, "urg": urg_var, "urk": urk_var,
            "wire_pad": wire_pad_var,
            "clos_wm": clos_wm_var, "step_b": step_b_fn,
            "meta_unlock": meta_unlock_fn,
            "mk_clos": mk_clos_fn, "mk_peer": mk_peer_fn,
            "x": v_x, "y": v_y, "k": v_k, "c": v_c, "d": v_d, "u": v_u,
            "roots": roots_var, "intr": intr_var, "std": std_var,
            "peers": peers_var, "peer_k4": peer_k4_var, "peer_memo": peer_memo_var,
            "heap": heap_var, "priv_heap": priv_heap_var,
            "dec_str": dec_str_fn, "get_prop_str": get_prop_fn,
            "ext_get": ext_get_fn, "ext_set": ext_set_fn,
            "env_rg": str(env_rg), "env_par": str(env_par),
            "try_pc": str(try_pc), "try_sp": str(try_sp), "try_rk": str(try_rk),
        }

        case_blocks: List[str] = []
        for op_name in ALL_OPCODES:
            if op_name in ("OP_LOAD_EXT", "OP_STORE_EXT") and not self.ext_mut_names:
                continue
            if op_name in ("OP_LOAD_HEAP", "OP_STORE_HEAP") and not self.uses_shared_heap:
                continue
            if op_name in ("OP_LOAD_PRIV_HEAP", "OP_STORE_PRIV_HEAP") and not self.uses_priv_heap:
                continue
            if op_name == "OP_PEER_CLOSURE" and not self.uses_peer_closure:
                continue
            if op_name == "OP_AWAIT" and not is_async:
                continue
            for variant_idx, raw_byte in enumerate(self.op_aliases[op_name]):
                lbl = self._disp_label(raw_byte)
                body_js = self._render_polymorphic_handler(op_name, variant_idx, vnames)
                case_blocks.append(f"case {self._format_case_expr(lbl)}:{body_js}")

        for idx, dec_byte in enumerate(self.decoy_op_bytes):
            lbl = self._disp_label(dec_byte)
            case_blocks.append(
                self._make_decoy_opcode_case(
                    self._format_case_expr(lbl), idx, vnames
                )
            )

        self.rng.shuffle(case_blocks)
        case_blocks.append(f"default:{s.fault_fn}({e_bc_js});")

        sg_slot_base = 2 if is_async else 0
        sg_cnt_idx = 1 if is_async else 0
        if self.anti_beautify:
            sg_check_js = (
                f"let {v_sg}={sg_var}[{sg_slot_base}];"
                f"if(!{s.qjs_mode_var}&&( ({sg_cnt_var}[{sg_cnt_idx}]++&4095)===0 )){{const {v_ss}={s.ts_call_fn}({fn_name});"
                f"let {v_sh}=({hex(self.sg_basis16)}^{v_ss}.length)&65535;"
                f"for(let {v_si}=0;{v_si}<{v_ss}.length;{v_si}++)"
                f"{v_sh}={s.imul_fn}({v_sh}^{v_ss}.charCodeAt({v_si}),{hex(self.sg_mult16)})&65535;"
                f"{v_sg}=({v_sh}^{sg_var}[{sg_slot_base + 1}])&65535;"
                f"if({v_sg}!=={sg_var}[{sg_slot_base}]){s.fault_fn}({e_int_js});}}"
            )
        else:
            sg_check_js = f"const {v_sg}={sg_var}[{sg_slot_base}];"

        raw_op_decode_js = (
            f"if(!({v_pc}<{bc_var}.length)){s.fault_fn}({e_bc_js});"
            f"{v_t0}={bc_var}[{v_pc}];"
            f"{self.byte_circuit.emit_decode_statements_js(v_t0, v_rk, v_pc)}"
            f"{self.rk_stepper.emit_step_js(v_rk, v_t0, v_pc)}"
            f"{v_pc}++;"
            f"{v_op}=((({v_t0}^{v_dm})*{self.disp_odd})+{self.disp_add})&255;"
        )

        is_alloc_js = (
            f"{v_is_off}=new {s.i32_ctor}(128);{v_is_off}.fill(-1);{v_is_val}=new {s.arr_ctor}(128);"
            if not is_async else ""
        )
        op_fetch_js = (
            f"if({v_icon}){{"
            f"{v_isl}={v_pc}&{ic_mask};"
            f"if({v_ic_pc}[{v_isl}]==={v_pc}&&{v_ic_rk}[{v_isl}]==={v_rk}){{"
            f"{v_ihit}=!0;{v_op}={v_ic_op}[{v_isl}];"
            f"{v_a0}={v_ic_a0}[{v_isl}];{v_a1}={v_ic_a1}[{v_isl}];{v_a2}={v_ic_a2}[{v_isl}];{v_a3}={v_ic_a3}[{v_isl}];"
            f"{v_pc}={v_ic_np}[{v_isl}];{v_rk}={v_ic_nr}[{v_isl}];}}"
            f"else{{{v_ihit}=!1;{v_ipc}={v_pc};{v_irk}={v_rk};{raw_op_decode_js}}}}}"
            f"else{{{v_ihit}=!1;"
            f"if(++{v_ops}===256){{"
            f"{v_ic_pc}=new {s.i32_ctor}({ic_size});{v_ic_pc}.fill(-1);"
            f"{v_ic_rk}=new {s.u16_ctor}({ic_size});{v_ic_op}=new {s.u8_ctor}({ic_size});"
            f"{v_ic_np}=new {s.i32_ctor}({ic_size});{v_ic_nr}=new {s.u16_ctor}({ic_size});"
            f"{v_ic_a0}=new {s.i32_ctor}({ic_size});{v_ic_a1}=new {s.i32_ctor}({ic_size});"
            f"{v_ic_a2}=new {s.i32_ctor}({ic_size});{v_ic_a3}=new {s.i32_ctor}({ic_size});"
            f"{is_alloc_js}"
            f"{v_icon}=!0;{v_isl}={v_pc}&{ic_mask};{v_ipc}={v_pc};{v_irk}={v_rk};}}"
            f"{raw_op_decode_js}}}"
        )

        if not is_async:
            st_init_js = f"{ev_p['spsp']}>0?{ev_p['spool']}[--{ev_p['spsp']}]:[]"
            rg_init_js = f"({v_rn}<=16&&{ev_p['rpsp']}>0)?{ev_p['rpool']}[--{ev_p['rpsp']}]:new {s.arr_ctor}({v_rn})"
            local_ic_decls_js = f",{v_cs}=null,{v_csp}=0,{v_lcf}=null,{v_lcd}=null"
            enter_sync_js = f"++{s.sync_depth_var};"
            unwind_cs_catch_js = (
                f"while({v_tsp}<={v_btsp}){{"
                f"if(!{v_csp})throw {v_er};"
                f"while({v_sp}>{v_bsp}){v_st}[--{v_sp}]=void 0;"
                f"if(!{v_hc}){{for(let {v_k}=0;{v_k}<{v_rn};{v_k}++){v_rg}[{v_k}]=void 0;"
                f"if({v_rn}<=16&&{ev_p['rpsp']}<16){ev_p['rpool']}[{ev_p['rpsp']}++]={v_rg};}}"
                f"const {v_u}={v_csp}-12;"
                f"{v_pc}={v_cs}[{v_u}];{v_bp}={v_cs}[{v_u}+1];{v_rk}={v_cs}[{v_u}+2];{v_ct}={v_cs}[{v_u}+3];"
                f"{v_rg}={v_cs}[{v_u}+4];{v_rn}={v_cs}[{v_u}+5];{v_hc}={v_cs}[{v_u}+6];"
                f"{p_ths}={v_cs}[{v_u}+7];{p_arg}={v_cs}[{v_u}+8];{p_env}={v_cs}[{v_u}+9];"
                f"{v_bsp}={v_cs}[{v_u}+10];{v_btsp}={v_cs}[{v_u}+11];"
                f"for(let {v_k}={v_u};{v_k}<{v_csp};{v_k}++){v_cs}[{v_k}]=void 0;"
                f"{v_csp}={v_u};{v_pev}={p_env}?{p_env}[{env_rg}]:null;}}"
            )
            finally_tail_js = (
                f"while({v_sp}>0){v_st}[--{v_sp}]=void 0;"
                f"if({ev_p['spsp']}<16){ev_p['spool']}[{ev_p['spsp']}++]={v_st};else {v_st}.length=0;"
                f"if({v_tr}){{while({v_tsp}>0){v_tr}[--{v_tsp}]=void 0;{v_tr}.length=0;}}"
                f"if(!{v_hc}){{for(let {v_k}=0;{v_k}<{v_rn};{v_k}++){v_rg}[{v_k}]=void 0;"
                f"if({v_rn}<=16&&{ev_p['rpsp']}<16){ev_p['rpool']}[{ev_p['rpsp']}++]={v_rg};}}"
                f"if({v_cs}){{while({v_csp}>0){{const {v_u}={v_csp}-12,{v_x}={v_cs}[{v_u}+4],{v_y}={v_cs}[{v_u}+5];"
                f"if(!{v_cs}[{v_u}+6])for(let {v_k}=0;{v_k}<{v_y};{v_k}++){v_x}[{v_k}]=void 0;"
                f"for(let {v_k}={v_u};{v_k}<{v_csp};{v_k}++){v_cs}[{v_k}]=void 0;{v_csp}={v_u};}}"
                f"{v_cs}.length=0;}}"
                f"{v_lcf}={v_lcd}={v_pev}=null;"
                f"if(--{s.sync_depth_var}===0){s.wipe_all_fn}();"
            )
        else:
            st_init_js = "[]"
            rg_init_js = f"new {s.arr_ctor}({v_rn})"
            local_ic_decls_js = (
                f",{v_ops}=0,{v_icon}=!1,"
                f"{v_ic_pc}=null,{v_ic_rk}=null,{v_ic_op}=null,{v_ic_np}=null,{v_ic_nr}=null,"
                f"{v_ic_a0}=null,{v_ic_a1}=null,{v_ic_a2}=null,{v_ic_a3}=null"
            )
            enter_sync_js = ""
            unwind_cs_catch_js = f"if(!{v_tsp})throw {v_er};"
            finally_tail_js = (
                f"while({v_sp}>0){v_st}[--{v_sp}]=void 0;{v_st}.length=0;"
                f"if({v_tr}){{while({v_tsp}>0){v_tr}[--{v_tsp}]=void 0;{v_tr}.length=0;}}"
                f"if(!{v_hc})for(let {v_k}=0;{v_k}<{v_rn};{v_k}++){v_rg}[{v_k}]=void 0;"
                f"if({v_icon}){{{v_ic_pc}.fill(0);{v_ic_rk}.fill(0);{v_ic_op}.fill(0);"
                f"{v_ic_np}.fill(0);{v_ic_nr}.fill(0);"
                f"{v_ic_a0}.fill(0);{v_ic_a1}.fill(0);{v_ic_a2}.fill(0);{v_ic_a3}.fill(0);}}"
                f"{v_pev}=null;{f8_var}.fill(0);"
            )

        async_kw = "async " if is_async else ""
        return (
            f"{async_kw}function {fn_name}({p_cap},{p_ths},{p_arg},{p_env}){{"
            f"{lazy_unlock_call}"
            f"{sg_check_js}"
            f"const {p_fid}={meta_unlock_fn}({p_cap},{v_sg}),{v_dm}=({disp_byte_var}^{v_sg})&255,{v_st}={st_init_js};"
            f"let {v_ct}=(({p_cap}^{wire_pad_var})>>>16),{v_bp}={ubp_var}[{p_fid}],{v_pc}={v_bp},{v_rk}={urk_var}[{p_fid}],"
            f"{v_rn}={urg_var}[{p_fid}],{v_rg}={rg_init_js},{v_pev}={p_env}?{p_env}[{env_rg}]:null,"
            f"{v_sp}=0,{v_bsp}=0,{v_tr}=null,{v_tsp}=0,{v_btsp}=0,{v_hc}=!1,"
            f"{v_op}=0,{v_t0}=0,{v_t1}=0,{v_t2}=0,{v_t3}=0,"
            f"{v_ihit}=!1,{v_isl}=0,{v_ipc}=0,{v_irk}=0,"
            f"{v_a0}=0,{v_a1}=0,{v_a2}=0,{v_a3}=0{local_ic_decls_js};"
            f"{enter_sync_js}"
            f"try{{for(;;){{try{{for(;;){{{op_fetch_js}"
            f"switch({v_op}){{{''.join(case_blocks)}}}}}}}"
            f"catch({v_er}){{if({s.is_fatal_fn}({v_er}))throw {v_er};"
            f"{unwind_cs_catch_js}"
            f"const {v_x}={v_tr}[--{v_tsp}];{v_tr}[{v_tsp}]=void 0;"
            f"const {v_y}={v_x}[{try_sp}];while({v_sp}>{v_y}){v_st}[--{v_sp}]=void 0;"
            f"{v_st}[{v_sp}++]={v_er};{v_pc}={v_x}[{try_pc}];"
            f"{v_rk}=({v_x}[{try_rk}]^({wire_pad_var}&65535)^{v_ct}^{v_sg})&65535;}}}}}}"
            f"finally{{{finally_tail_js}}}"
            f"}}"
        )

    def _render_polymorphic_handler(self, op_name: str, variant: int, v: Dict[str, str]) -> str:
        s = self.suite
        is_async: bool = bool(v["is_async"])
        bc_var, e_bc_js = v["bc_var"], v["e_bc_js"]
        st, sp, bsp, rg, rn, rk, pc, bp = v["st"], v["sp"], v["bsp"], v["rg"], v["rn"], v["rk"], v["pc"], v["bp"]
        pev, lcf, lcd = v["pev"], v["lcf"], v["lcd"]
        rpool, rpsp, earg = v["rpool"], v["rpsp"], v["earg"]
        tr, tsp, btsp, cs, csp, hc = v["tr"], v["tsp"], v["btsp"], v["cs"], v["csp"], v["hc"]
        ct, sg, op_var = v["ct"], v["sg"], v["op"]
        t0, t1, t2, t3 = v["t0"], v["t1"], v["t2"], v["t3"]
        icon, ihit, isl, ipc, irk = v["icon"], v["ihit"], v["isl"], v["ipc"], v["irk"]
        ic_pc, ic_rk, ic_op, ic_np, ic_nr = v["ic_pc"], v["ic_rk"], v["ic_op"], v["ic_np"], v["ic_nr"]
        ic_a0, ic_a1, ic_a2, ic_a3 = v["ic_a0"], v["ic_a1"], v["ic_a2"], v["ic_a3"]
        is_off, is_val = v["is_off"], v["is_val"]
        a0, a1, a2, a3 = v["a0"], v["a1"], v["a2"], v["a3"]
        f8, fd = v["f8"], v["fd"]
        ubp, urg, urk = v["ubp"], v["urg"], v["urk"]
        wire_pad, clos_wm, step_b, meta_unlock = v["wire_pad"], v["clos_wm"], v["step_b"], v["meta_unlock"]
        mk_clos, mk_peer = v["mk_clos"], v["mk_peer"]
        x, y, k, c, d, u = v["x"], v["y"], v["k"], v["c"], v["d"], v["u"]
        env_rg, env_par = v["env_rg"], v["env_par"]
        roots, intr, std_arr = v["roots"], v["intr"], v["std"]
        peers_arr, peer_k4, peer_memo = v["peers"], v["peer_k4"], v["peer_memo"]
        heap_arr, priv_heap_arr = v["heap"], v["priv_heap"]
        dec_str, get_prop_str = v["dec_str"], v["get_prop_str"]
        ext_get, ext_set = v["ext_get"], v["ext_set"]
        p_ths, p_arg, p_env = v["p_ths"], v["p_arg"], v["p_env"]
        ip_def, ip_asg, ip_rst, ip_git, ip_nxt, ip_irs, ip_typ, ip_ins, ip_in, ip_del = self.intr_perm

        def _push_js(expr: str, mode: int) -> str:
            if mode % 2 == 0:
                return f"{{const {u}={expr};{st}[{sp}++]={u};}}"
            return f"{{const {u}={expr};{st}[{sp}]={u};{sp}+=1;}}"

        def _pop_to(dst: str, declare_const: bool = True) -> str:
            kw = "const " if declare_const else ""
            return f"if({sp}<={bsp}){s.fault_fn}({e_bc_js});{kw}{dst}={st}[--{sp}];{st}[{sp}]=void 0;"

        def _pop_n_to(dst: str, cnt_expr: str) -> str:
            return (
                f"if({sp}-{bsp}<{cnt_expr}){s.fault_fn}({e_bc_js});"
                f"const {dst}=new {s.arr_ctor}({cnt_expr});"
                f"for(let {t3}={cnt_expr}-1;{t3}>=0;{t3}--){{{dst}[{t3}]={st}[--{sp}];{st}[{sp}]=void 0;}}"
            )

        def _inl_byte(tmp: str) -> str:
            return (
                f"{tmp}={bc_var}[{pc}];"
                f"{self.byte_circuit.emit_decode_statements_js(tmp, rk, pc)}"
                f"{self.rk_stepper.emit_step_js(rk, tmp, pc)}"
                f"{pc}++;"
            )

        def _rd_u8_fast(dst: str, decl: str = "const ") -> str:
            return f"if(!({pc}<{bc_var}.length)){s.fault_fn}({e_bc_js});{_inl_byte(t0)}{decl}{dst}={t0};"

        def _rd_u16_fast(dst: str, decl: str = "const ") -> str:
            comb = f"({t0}|({t1}<<8))" if self.little_endian else f"(({t0}<<8)|{t1})"
            return f"if({pc}+1>={bc_var}.length){s.fault_fn}({e_bc_js});{_inl_byte(t0)}{_inl_byte(t1)}{decl}{dst}={comb};"

        def _rd_u8_cold(dst: str, decl: str = "const ") -> str:
            return (
                f"if(!({pc}<{bc_var}.length)){s.fault_fn}({e_bc_js});"
                f"{t0}={step_b}({bc_var}[{pc}],{rk},{pc});{pc}++;{rk}={t0}>>>8;{decl}{dst}={t0}&255;"
            )

        def _rd_u16_cold(dst: str, decl: str = "const ") -> str:
            comb = f"(({t0}&255)|(({t1}&255)<<8))" if self.little_endian else f"((({t0}&255)<<8)|({t1}&255))"
            return (
                f"if({pc}+1>={bc_var}.length){s.fault_fn}({e_bc_js});"
                f"{t0}={step_b}({bc_var}[{pc}],{rk},{pc});{pc}++;{rk}={t0}>>>8;"
                f"{t1}={step_b}({bc_var}[{pc}],{rk},{pc});{pc}++;{rk}={t1}>>>8;"
                f"{decl}{dst}={comb};"
            )

        def _rd_u24_cold(dst: str, decl: str = "const ") -> str:
            comb = (
                f"(({t0}&255)|(({t1}&255)<<8)|(({t2}&255)<<16))"
                if self.little_endian else
                f"((({t0}&255)<<16)|(({t1}&255)<<8)|({t2}&255))"
            )
            return (
                f"if({pc}+2>={bc_var}.length){s.fault_fn}({e_bc_js});"
                f"{t0}={step_b}({bc_var}[{pc}],{rk},{pc});{pc}++;{rk}={t0}>>>8;"
                f"{t1}={step_b}({bc_var}[{pc}],{rk},{pc});{pc}++;{rk}={t1}>>>8;"
                f"{t2}={step_b}({bc_var}[{pc}],{rk},{pc});{pc}++;{rk}={t2}>>>8;"
                f"{decl}{dst}={comb};"
            )

        def _rd_u32_cold(dst: str, decl: str = "const ", unsigned: bool = False) -> str:
            comb = (
                f"((({t0}&255)|(({t1}&255)<<8)|(({t2}&255)<<16)|(({t3}&255)<<24)){'>>>0' if unsigned else '|0'})"
                if self.little_endian else
                f"(((({t0}&255)<<24)|(({t1}&255)<<16)|(({t2}&255)<<8)|({t3}&255)){'>>>0' if unsigned else '|0'})"
            )
            return (
                f"if({pc}+3>={bc_var}.length){s.fault_fn}({e_bc_js});"
                f"{t0}={step_b}({bc_var}[{pc}],{rk},{pc});{pc}++;{rk}={t0}>>>8;"
                f"{t1}={step_b}({bc_var}[{pc}],{rk},{pc});{pc}++;{rk}={t1}>>>8;"
                f"{t2}={step_b}({bc_var}[{pc}],{rk},{pc});{pc}++;{rk}={t2}>>>8;"
                f"{t3}={step_b}({bc_var}[{pc}],{rk},{pc});{pc}++;{rk}={t3}>>>8;"
                f"{decl}{dst}={comb};"
            )

        def _rd_raw16(dst: str, decl: str = "const ") -> str:
            comb = f"({bc_var}[{pc}]|({bc_var}[{pc}+1]<<8))" if self.little_endian else f"(({bc_var}[{pc}]<<8)|{bc_var}[{pc}+1])"
            return f"if({pc}+1>={bc_var}.length){s.fault_fn}({e_bc_js});{decl}{dst}={comb};{pc}+=2;"

        def _rd_branch_fast(dst_pc: str, dst_delta: str, decl: str = "const ") -> str:
            if self.swap_branch_wire:
                return f"{_rd_raw16(dst_delta, decl)}{_rd_u16_fast(dst_pc, decl)}"
            return f"{_rd_u16_fast(dst_pc, decl)}{_rd_raw16(dst_delta, decl)}"

        def _rd_branch_cold(dst_pc: str, dst_delta: str) -> str:
            if self.swap_branch_wire:
                return f"{_rd_raw16(dst_delta)}{_rd_u16_cold(dst_pc)}"
            return f"{_rd_u16_cold(dst_pc)}{_rd_raw16(dst_delta)}"

        ic_hdr = f"{ic_pc}[{isl}]={ipc};{ic_rk}[{isl}]={irk};{ic_op}[{isl}]={op_var};{ic_np}[{isl}]={pc};{ic_nr}[{isl}]={rk};"
        s0 = f"if(!{ihit}&&{icon}){{{ic_hdr}}}"
        s1 = f"if({icon}){{{ic_hdr}{ic_a0}[{isl}]={a0};}}"
        s2 = f"if({icon}){{{ic_hdr}{ic_a0}[{isl}]={a0};{ic_a1}[{isl}]={a1};}}"
        s3 = f"if({icon}){{{ic_hdr}{ic_a0}[{isl}]={a0};{ic_a1}[{isl}]={a1};{ic_a2}[{isl}]={a2};}}"
        s4 = f"if({icon}){{{ic_hdr}{ic_a0}[{isl}]={a0};{ic_a1}[{isl}]={a1};{ic_a2}[{isl}]={a2};{ic_a3}[{isl}]={a3};}}"

        noise = f"void({rk}^{pc});" if self.rng.random() < 0.28 else ""

        u_ps = self._std_key_to_phys["__UNDEF"]
        n_ps = self._std_key_to_phys["__NULL"]
        t_ps = self._std_key_to_phys["__TRUE"]
        f_ps = self._std_key_to_phys["__FALSE"]

        if op_name == "OP_UNDEF":
            return f"{s0}{noise}{st}[{sp}++]={std_arr}[{u_ps}];break;"
        if op_name == "OP_NULL":
            return f"{s0}{noise}{st}[{sp}++]={std_arr}[{n_ps}];break;"
        if op_name == "OP_TRUE":
            return f"{s0}{noise}{st}[{sp}++]={std_arr}[{t_ps}];break;"
        if op_name == "OP_FALSE":
            return f"{s0}{noise}{st}[{sp}++]={std_arr}[{f_ps}];break;"
        if op_name == "OP_THIS":
            return f"{s0}{st}[{sp}++]={p_ths};break;"
        if op_name == "OP_POP":
            return f"{{{s0}{noise}if({sp}<={bsp}){s.fault_fn}({e_bc_js});{st}[--{sp}]=void 0;break;}}"
        if op_name == "OP_DUP":
            return f"{{{s0}{noise}if({sp}<={bsp}){s.fault_fn}({e_bc_js});{st}[{sp}]={st}[{sp}-1];{sp}++;break;}}"
        if op_name == "OP_DUP2":
            return f"{{{s0}if({sp}-{bsp}<2){s.fault_fn}({e_bc_js});const {x}={st}[{sp}-2],{y}={st}[{sp}-1];{st}[{sp}++]={x};{st}[{sp}++]={y};break;}}"
        if op_name == "OP_SWAP":
            return f"{{{s0}if({sp}-{bsp}<2){s.fault_fn}({e_bc_js});const {x}={sp}-1,{y}={st}[{x}];{st}[{x}]={st}[{x}-1];{st}[{x}-1]={y};break;}}"

        if op_name == "OP_IMM_I8":
            return f"{{{noise}if(!{ihit}){{{_rd_u8_fast(a0, '')}{a0}=({a0}<<24)>>24;{s1}}}{st}[{sp}++]={a0};break;}}"
        if op_name == "OP_IMM_I16":
            return f"{{{noise}if(!{ihit}){{{_rd_u16_fast(a0, '')}{a0}=({a0}<<16)>>16;{s1}}}{st}[{sp}++]={a0};break;}}"
        if op_name == "OP_IMM_I32":
            return f"{{if(!{ihit}){{{_rd_u32_cold(a0, '')}{s1}}}{st}[{sp}++]={a0};break;}}"
        if op_name == "OP_IMM_F64":
            return (
                f"{{if({pc}+7>={bc_var}.length){s.fault_fn}({e_bc_js});"
                f"for(let {k}=0;{k}<8;{k}++){{{t0}={step_b}({bc_var}[{pc}],{rk},{pc});{pc}++;{rk}={t0}>>>8;{f8}[{k}]={t0}&255;}}"
                f"const {x}={fd}.getFloat64(0,!0);{fd}.setFloat64(0,0,!0);{st}[{sp}++]={x};break;}}"
            )

        if op_name == "OP_STR":
            read_str = f"{_rd_u16_cold(a1, '')}{_rd_u24_cold(a0, '')}{_rd_u16_cold(a2, '')}" if self.swap_str_wire else f"{_rd_u24_cold(a0, '')}{_rd_u16_cold(a1, '')}{_rd_u16_cold(a2, '')}"
            if not is_async:
                return (
                    f"{{if(!{ihit}){{{read_str}{s3}}}let {x};"
                    f"if({icon}&&{a1}<=17){{const {u}=(({a0}*{hex(self.str_ring_mult)})>>>5)&127;"
                    f"{x}={is_off}[{u}]==={a0}?{is_val}[{u}]:({is_off}[{u}]={a0},{is_val}[{u}]={dec_str}({a0},{a1},{a2},-1,{sg}));}}"
                    f"else {x}={dec_str}({a0},{a1},{a2},-1,{sg});"
                    f"{st}[{sp}++]={x};break;}}"
                )
            return f"{{if(!{ihit}){{{read_str}{s3}}}{_push_js(f'{dec_str}({a0},{a1},{a2},-1,{sg})', variant)}break;}}"
        if op_name == "OP_STR_HOT":
            read_str = f"{_rd_u16_cold(a0, '')}{_rd_u16_cold(a2, '')}{_rd_u24_cold(a1, '')}{_rd_u16_cold(a3, '')}" if self.swap_str_wire else f"{_rd_u16_cold(a0, '')}{_rd_u24_cold(a1, '')}{_rd_u16_cold(a2, '')}{_rd_u16_cold(a3, '')}"
            return f"{{if(!{ihit}){{{read_str}{s4}}}{_push_js(f'{dec_str}({a1},{a2},{a3},{a0},{sg})', variant)}break;}}"
        if op_name == "OP_STR_JOIN":
            empty_q = '""'
            if variant % 2 == 0:
                return (
                    f"{{{_rd_u8_cold(c)}let {x}={empty_q};"
                    f"if({c}){{{_pop_n_to(y, c)}for(let {k}=0;{k}<{c};{k}++){{{x}+={y}[{k}];{y}[{k}]=void 0;}}}}"
                    f"{st}[{sp}++]={x};break;}}"
                )
            return f"{{{_rd_u8_cold(c, 'let ')}let {y}={empty_q};while({c}-->0){{{_pop_to(x)}{y}={x}+{y};}}{st}[{sp}++]={y};break;}}"

        if op_name == "OP_LOAD_LOCAL":
            if variant % 2 == 0:
                return f"{{{noise}if(!{ihit}){{{_rd_u16_fast(a0, '')}{s1}}}{st}[{sp}++]={rg}[{a0}];break;}}"
            return f"{{{noise}if(!{ihit}){{{_rd_u16_fast(a0, '')}{s1}}}const {x}={rg}[{a0}];{st}[{sp}++]={x};break;}}"
        if op_name == "OP_STORE_LOCAL":
            return f"{{{noise}if(!{ihit}){{{_rd_u16_fast(a0, '')}{s1}}}{_pop_to(x)}{rg}[{a0}]={x};break;}}"

        if op_name == "OP_CELL_NEW":
            return f"{{if(!{ihit}){{{_rd_u16_fast(a0, '')}{s1}}}{rg}[{a0}]=[void 0];break;}}"
        if op_name == "OP_CELL_GET_LOCAL":
            return f"{{if(!{ihit}){{{_rd_u16_fast(a0, '')}{s1}}}{st}[{sp}++]={rg}[{a0}][0];break;}}"
        if op_name == "OP_CELL_SET_LOCAL":
            return f"{{if(!{ihit}){{{_rd_u16_fast(a0, '')}{s1}}}{_pop_to(x)}{rg}[{a0}][0]={x};break;}}"
        if op_name == "OP_CELL_REBOX":
            return f"{{{_rd_u16_cold(c)}{rg}[{c}]=[{rg}[{c}][0]];break;}}"

        if op_name in ("OP_LOAD_UPVAL", "OP_STORE_UPVAL", "OP_CELL_GET_UPVAL", "OP_CELL_SET_UPVAL"):
            read_uv = f"{_rd_u16_fast(a0, '')}{_rd_u8_fast(a1, '')}" if self.swap_upval_wire else f"{_rd_u8_fast(a1, '')}{_rd_u16_fast(a0, '')}"
            walk_uv = f"let {u}={pev};if({a1}!==1){{let {y}={p_env},{d}={a1};while(--{d}>0){y}={y}[{env_par}];{u}={y}[{env_rg}];}}"
            if op_name == "OP_LOAD_UPVAL":
                return f"{{if(!{ihit}){{{read_uv}{s2}}}{walk_uv}{st}[{sp}++]={u}[{a0}];break;}}"
            if op_name == "OP_STORE_UPVAL":
                return f"{{if(!{ihit}){{{read_uv}{s2}}}{walk_uv}{_pop_to(x)}{u}[{a0}]={x};break;}}"
            if op_name == "OP_CELL_GET_UPVAL":
                return f"{{if(!{ihit}){{{read_uv}{s2}}}{walk_uv}{st}[{sp}++]={u}[{a0}][0];break;}}"
            return f"{{if(!{ihit}){{{read_uv}{s2}}}{walk_uv}{_pop_to(x)}{u}[{a0}][0]={x};break;}}"

        if op_name == "OP_LOAD_ROOT":
            return f"{{{noise}if(!{ihit}){{{_rd_u16_fast(a0, '')}{s1}}}{st}[{sp}++]={roots}[{a0}];break;}}"
        if op_name == "OP_LOAD_STD":
            return f"{{{noise}if(!{ihit}){{{_rd_u8_cold(a0, '')}{a0}^={hex(self.std_slot_mask)};{s1}}}{st}[{sp}++]={std_arr}[{a0}];break;}}"
        if op_name == "OP_LOAD_HEAP":
            return f"{{{noise}if(!{ihit}){{{_rd_u16_cold(a0, '')}{a0}^={hex(self.heap_slot_mask)};{s1}}}{st}[{sp}++]={heap_arr}[{a0}];break;}}"
        if op_name == "OP_STORE_HEAP":
            return f"{{if(!{ihit}){{{_rd_u16_cold(a0, '')}{a0}^={hex(self.heap_slot_mask)};{s1}}}{_pop_to(x)}{heap_arr}[{a0}]={x};break;}}"
        if op_name == "OP_LOAD_PRIV_HEAP":
            return f"{{{noise}if(!{ihit}){{{_rd_u16_cold(a0, '')}{a0}^={hex(self.priv_heap_slot_mask)};{s1}}}{st}[{sp}++]={priv_heap_arr}[{a0}];break;}}"
        if op_name == "OP_STORE_PRIV_HEAP":
            return f"{{if(!{ihit}){{{_rd_u16_cold(a0, '')}{a0}^={hex(self.priv_heap_slot_mask)};{s1}}}{_pop_to(x)}{priv_heap_arr}[{a0}]={x};break;}}"
        if op_name == "OP_LOAD_EXT":
            return f"{{{_rd_u16_cold(c)}{_push_js(f'{ext_get}({c})', variant)}break;}}"
        if op_name == "OP_STORE_EXT":
            return f"{{{_rd_u16_cold(c)}{_pop_to(x)}{ext_set}({c},{x});break;}}"
        if op_name == "OP_GET_ARG":
            return f"{{if(!{ihit}){{{_rd_u16_fast(a0, '')}{s1}}}{st}[{sp}++]={p_arg}[{a0}];break;}}"
        if op_name == "OP_REST_ARGS":
            return (
                f"{{{_rd_u16_cold(c)}const {d}={p_arg}.length>{c}?{p_arg}.length-{c}:0,{y}=new {s.arr_ctor}({d});"
                f"for(let {k}=0;{k}<{d};{k}++){y}[{k}]={p_arg}[{c}+{k}];{st}[{sp}++]={y};break;}}"
            )

        if op_name == "OP_ARRAY":
            return f"{{{_rd_u16_cold(c)}if({c}){{{_pop_n_to(y, c)}{st}[{sp}++]={y};}}else {st}[{sp}++]=[];break;}}"
        if op_name == "OP_ARRAY_PUSH":
            return f"{{{s0}{_pop_to(y)}if({sp}<={bsp}){s.fault_fn}({e_bc_js});const {x}={st}[{sp}-1];{x}[{x}.length]={y};break;}}"
        if op_name == "OP_ARRAY_HOLE":
            return f"{{{s0}if({sp}<={bsp}){s.fault_fn}({e_bc_js});{st}[{sp}-1].length++;break;}}"
        if op_name == "OP_ARRAY_SPREAD":
            return f"{{{s0}{_pop_to(y)}if({sp}<={bsp}){s.fault_fn}({e_bc_js});const {x}={st}[{sp}-1];for(const {k} of {y}){x}[{x}.length]={k};break;}}"
        if op_name == "OP_OBJECT":
            return f"{s0}{st}[{sp}++]={{}};break;"
        if op_name == "OP_DEFINE_PROP":
            return f"{{{s0}{_pop_to(y)}{_pop_to(k)}if({sp}<={bsp}){s.fault_fn}({e_bc_js});{intr}[{ip_def}]({st}[{sp}-1],{k},{y});break;}}"
        if op_name == "OP_OBJECT_SPREAD":
            return f"{{{s0}{_pop_to(y)}if({sp}<={bsp}){s.fault_fn}({e_bc_js});{intr}[{ip_asg}]({st}[{sp}-1],{y});break;}}"
        if op_name == "OP_GET_PROP":
            return f"{{{s0}if({sp}-{bsp}<2){s.fault_fn}({e_bc_js});const {k}={st}[--{sp}];{st}[{sp}]=void 0;{st}[{sp}-1]={st}[{sp}-1][{k}];break;}}"
        if op_name == "OP_SET_PROP":
            return (
                f"{{{s0}if({sp}-{bsp}<3){s.fault_fn}({e_bc_js});"
                f"const {y}={st}[--{sp}];{st}[{sp}]=void 0;"
                f"const {k}={st}[--{sp}];{st}[{sp}]=void 0;"
                f"const {x}={st}[{sp}-1];{st}[{sp}-1]=({x}[{k}]={y});break;}}"
            )
        if op_name == "OP_SET_PROP_VOID":
            return (
                f"{{{s0}if({sp}-{bsp}<3){s.fault_fn}({e_bc_js});"
                f"const {y}={st}[--{sp}];{st}[{sp}]=void 0;"
                f"const {k}={st}[--{sp}];{st}[{sp}]=void 0;"
                f"const {x}={st}[--{sp}];{st}[{sp}]=void 0;{x}[{k}]={y};break;}}"
            )
        if op_name == "OP_DELETE_PROP":
            return f"{{{s0}{_pop_to(k)}{_pop_to(x)}{_push_js(f'{intr}[{ip_del}]({x},{k})', variant)}break;}}"
        if op_name == "OP_IN":
            return f"{{{s0}{_pop_to(y)}if({sp}<={bsp}){s.fault_fn}({e_bc_js});{st}[{sp}-1]={intr}[{ip_in}]({st}[{sp}-1],{y});break;}}"
        if op_name == "OP_INSTANCEOF":
            return f"{{{s0}{_pop_to(y)}if({sp}<={bsp}){s.fault_fn}({e_bc_js});{st}[{sp}-1]={intr}[{ip_ins}]({st}[{sp}-1],{y});break;}}"

        if op_name in _OPCODE_TO_JS_BIN:
            js_op = _OPCODE_TO_JS_BIN[op_name]
            if variant % 2 == 0:
                return f"{{{s0}{noise}if({sp}-{bsp}<2){s.fault_fn}({e_bc_js});const {y}={st}[--{sp}];{st}[{sp}]=void 0;{st}[{sp}-1]=({st}[{sp}-1]{js_op}{y});break;}}"
            return (
                f"{{{s0}{noise}if({sp}-{bsp}<2){s.fault_fn}({e_bc_js});"
                f"const {x}={sp}-1,{y}={st}[{x}];{st}[{x}]=void 0;{sp}={x};{st}[{x}-1]=({st}[{x}-1]{js_op}{y});break;}}"
            )

        if op_name == "OP_NEG":
            return f"{s0}if({sp}<={bsp}){s.fault_fn}({e_bc_js});{st}[{sp}-1]=-{st}[{sp}-1];break;"
        if op_name == "OP_POS":
            return f"{s0}if({sp}<={bsp}){s.fault_fn}({e_bc_js});{st}[{sp}-1]=+{st}[{sp}-1];break;"
        if op_name == "OP_NOT":
            return f"{s0}if({sp}<={bsp}){s.fault_fn}({e_bc_js});{st}[{sp}-1]=!{st}[{sp}-1];break;"
        if op_name == "OP_BNOT":
            return f"{s0}if({sp}<={bsp}){s.fault_fn}({e_bc_js});{st}[{sp}-1]=~{st}[{sp}-1];break;"
        if op_name == "OP_TYPEOF":
            return f"{s0}if({sp}<={bsp}){s.fault_fn}({e_bc_js});{st}[{sp}-1]={intr}[{ip_typ}]({st}[{sp}-1]);break;"
        if op_name == "OP_VOID":
            return f"{s0}if({sp}<={bsp}){s.fault_fn}({e_bc_js});{st}[{sp}-1]={std_arr}[{u_ps}];break;"
        if op_name == "OP_BIGINT":
            return f"{s0}if({sp}<={bsp}){s.fault_fn}({e_bc_js});{st}[{sp}-1]={s.bi_ctor}({st}[{sp}-1]);break;"

        if op_name == "OP_CALL":
            intra_call_js = ""
            if not is_async:
                intra_call_js = (
                    f"const {d}={x}==={lcf}?{lcd}:({lcf}={x},{lcd}={s.wm_get_fn}({clos_wm},{x}));"
                    f"if({d}!==void 0){{"
                    f"const {u}={d}[4]>=0?{d}[4]:({d}[4]={meta_unlock}({d}[0],{sg}));"
                    f"let {y};"
                    f"if({a0}===0){y}={earg};"
                    f"else if({a0}===1){{{y}=[{st}[--{sp}]];{st}[{sp}]=void 0;}}"
                    f"else if({a0}===2){{const {k}={st}[--{sp}];{st}[{sp}]=void 0;{y}=[{st}[--{sp}],{k}];{st}[{sp}]=void 0;}}"
                    f"else{{{y}=new {s.arr_ctor}({a0});for(let {k}={a0}-1;{k}>=0;{k}--){{{y}[{k}]={st}[--{sp}];{st}[{sp}]=void 0;}}}}"
                    f"{st}[--{sp}]=void 0;"
                    f"if(!{cs}){cs}=[];"
                    f"{cs}[{csp}++]={pc};{cs}[{csp}++]={bp};{cs}[{csp}++]={rk};{cs}[{csp}++]={ct};"
                    f"{cs}[{csp}++]={rg};{cs}[{csp}++]={rn};{cs}[{csp}++]={hc};{cs}[{csp}++]={p_ths};"
                    f"{cs}[{csp}++]={p_arg};{cs}[{csp}++]={p_env};{cs}[{csp}++]={bsp};{cs}[{csp}++]={btsp};"
                    f"{ct}=(({d}[0]^{wire_pad})>>>16);{bp}={ubp}[{u}];{pc}={bp};{rk}={urk}[{u}];"
                    f"{rn}={urg}[{u}];{rg}=({rn}<=16&&{rpsp}>0)?{rpool}[--{rpsp}]:new {s.arr_ctor}({rn});"
                    f"{p_env}={d}[1];{pev}={p_env}?{p_env}[{env_rg}]:null;{p_ths}={d}[3]?{d}[2]:void 0;{p_arg}={y};"
                    f"{hc}=!1;{bsp}={sp};{btsp}={tsp};break;}}"
                )
            return (
                f"{{if(!{ihit}){{{_rd_u16_fast(a0, '')}{s1}}}"
                f"if({sp}-{bsp}<{a0}+1){s.fault_fn}({e_bc_js});"
                f"const {x}={st}[{sp}-{a0}-1];"
                f"{intra_call_js}"
                f"if({a0}===0){{{st}[--{sp}]=void 0;{_push_js(f'{x}()', variant)}}}"
                f"else if({a0}===1){{const {y}={st}[--{sp}];{st}[{sp}]=void 0;{st}[--{sp}]=void 0;{_push_js(f'{x}({y})', variant)}}}"
                f"else if({a0}===2){{const {k}={st}[--{sp}];{st}[{sp}]=void 0;const {y}={st}[--{sp}];{st}[{sp}]=void 0;{st}[--{sp}]=void 0;{_push_js(f'{x}({y},{k})', variant)}}}"
                f"else{{const {y}=new {s.arr_ctor}({a0});for(let {k}={a0}-1;{k}>=0;{k}--){{{y}[{k}]={st}[--{sp}];{st}[{sp}]=void 0;}}{st}[--{sp}]=void 0;{_push_js(f'{x}(...{y})', variant)}}}"
                f"break;}}"
            )
        if op_name == "OP_CALL_ARR":
            return f"{{{s0}{_pop_to(y)}{_pop_to(x)}{_push_js(f'{x}(...{y})', variant)}break;}}"
        if op_name == "OP_CALL_METHOD":
            return (
                f"{{if(!{ihit}){{{_rd_u16_fast(a0, '')}{s1}}}"
                f"if({sp}-{bsp}<{a0}+2){s.fault_fn}({e_bc_js});"
                f"if({a0}===0){{const {k}={st}[--{sp}];{st}[{sp}]=void 0;const {x}={st}[--{sp}];{st}[{sp}]=void 0;{_push_js(f'{x}[{k}]()', variant)}}}"
                f"else if({a0}===1){{const {y}={st}[--{sp}];{st}[{sp}]=void 0;const {k}={st}[--{sp}];{st}[{sp}]=void 0;const {x}={st}[--{sp}];{st}[{sp}]=void 0;{_push_js(f'{x}[{k}]({y})', variant)}}}"
                f"else if({a0}===2){{const {d}={st}[--{sp}];{st}[{sp}]=void 0;const {y}={st}[--{sp}];{st}[{sp}]=void 0;const {k}={st}[--{sp}];{st}[{sp}]=void 0;const {x}={st}[--{sp}];{st}[{sp}]=void 0;{_push_js(f'{x}[{k}]({y},{d})', variant)}}}"
                f"else{{const {y}=new {s.arr_ctor}({a0});for(let {d}={a0}-1;{d}>=0;{d}--){{{y}[{d}]={st}[--{sp}];{st}[{sp}]=void 0;}}const {k}={st}[--{sp}];{st}[{sp}]=void 0;const {x}={st}[--{sp}];{st}[{sp}]=void 0;{_push_js(f'{x}[{k}](...{y})', variant)}}}"
                f"break;}}"
            )
        if op_name == "OP_CALL_METHOD_ARR":
            return f"{{{s0}{_pop_to(y)}{_pop_to(k)}{_pop_to(x)}{_push_js(f'{x}[{k}](...{y})', variant)}break;}}"
        if op_name == "OP_NEW":
            return (
                f"{{{_rd_u16_cold(c)}let {y}=[];if({c}){{{_pop_n_to(u, c)}{y}={u};}}{_pop_to(x)}{_push_js(f'new {x}(...{y})', variant)}break;}}"
            )
        if op_name == "OP_NEW_ARR":
            return f"{{{s0}{_pop_to(y)}{_pop_to(x)}{_push_js(f'new {x}(...{y})', variant)}break;}}"

        if op_name == "OP_PEER_CLOSURE":
            read_pc = (
                f"{_rd_u16_cold(k)}{_rd_u8_cold(d)}{_rd_u32_cold(c, unsigned=True)}"
                if self.swap_closure_wire else
                f"{_rd_u16_cold(k)}{_rd_u32_cold(c, unsigned=True)}{_rd_u8_cold(d)}"
            )
            return (
                f"{{{read_pc}"
                f"const {y}={k}^{hex(self.peer_canon_mask)};"
                f"let {x}={peer_memo}[{y}];"
                f"if({x}===void 0){{const {u}=new {s.u32_ctor}(4);"
                f"{t2}={d}^{hex(self.peer_slot_mask)};"
                f"{s.prf4_fn}({peer_k4},{y},{t2},{u});"
                f"{t3}=({c}^{u}[0])>>>0;{u}.fill(0);"
                f"{x}={peer_memo}[{y}]={mk_peer}({t2},{t3});}}"
                f"{st}[{sp}++]={x};break;}}"
            )

        if op_name == "OP_CLOSURE":
            read_cl = f"{_rd_u8_cold(d)}{_rd_u32_cold(c, unsigned=True)}" if self.swap_closure_wire else f"{_rd_u32_cold(c, unsigned=True)}{_rd_u8_cold(d)}"
            copy_rg_js = (
                f"{hc}=!0;const {x}=new {s.arr_ctor}({rn});"
                f"for(let {k}=0;{k}<{rn};{k}++){x}[{k}]={rg}[{k}];"
            )
            cap_elems = ["", ""]
            cap_elems[int(env_rg)] = x
            cap_elems[int(env_par)] = p_env
            cap_js = f"const {u}=[{cap_elems[0]},{cap_elems[1]}];"
            return f"{{{read_cl}{copy_rg_js}{cap_js}{st}[{sp}++]={mk_clos}({c},{u},{p_ths},{d});break;}}"

        if op_name == "OP_JMP":
            return f"{{if(!{ihit}){{{_rd_branch_fast(a0, a1, '')}{s2}}}{rk}^={a1};{pc}={bp}+{a0};break;}}"
        if op_name == "OP_JMP_FALSE":
            return f"{{if(!{ihit}){{{_rd_branch_fast(a0, a1, '')}{s2}}}{_pop_to(x)}if(!{x}){{{rk}^={a1};{pc}={bp}+{a0};}}break;}}"
        if op_name == "OP_JMP_TRUE":
            return f"{{if(!{ihit}){{{_rd_branch_fast(a0, a1, '')}{s2}}}{_pop_to(x)}if({x}){{{rk}^={a1};{pc}={bp}+{a0};}}break;}}"
        if op_name == "OP_LT_JMPF":
            return (
                f"{{if(!{ihit}){{{_rd_branch_fast(a0, a1, '')}{s2}}}"
                f"if({sp}-{bsp}<2){s.fault_fn}({e_bc_js});"
                f"const {y}={st}[--{sp}];{st}[{sp}]=void 0;"
                f"const {x}={st}[--{sp}];{st}[{sp}]=void 0;"
                f"if(!({x}<{y})){{{rk}^={a1};{pc}={bp}+{a0};}}break;}}"
            )
        if op_name == "OP_SEQ_JMPF":
            return (
                f"{{if(!{ihit}){{{_rd_branch_fast(a0, a1, '')}{s2}}}"
                f"if({sp}-{bsp}<2){s.fault_fn}({e_bc_js});"
                f"const {y}={st}[--{sp}];{st}[{sp}]=void 0;"
                f"const {x}={st}[--{sp}];{st}[{sp}]=void 0;"
                f"if({x}!=={y}){{{rk}^={a1};{pc}={bp}+{a0};}}break;}}"
            )
        if op_name == "OP_JMP_NULLISH":
            return f"{{{_rd_branch_cold(c, d)}{_pop_to(x)}if({x}===null||{x}===void 0){{{rk}^={d};{pc}={bp}+{c};}}break;}}"
        if op_name == "OP_JMP_UNDEF":
            return f"{{{_rd_branch_cold(c, d)}{_pop_to(x)}if({x}===void 0){{{rk}^={d};{pc}={bp}+{c};}}break;}}"

        if op_name == "OP_GET_ITER":
            return f"{s0}if({sp}<={bsp}){s.fault_fn}({e_bc_js});{st}[{sp}-1]={intr}[{ip_git}]({st}[{sp}-1]);break;"
        if op_name == "OP_ITER_NEXT":
            return (
                f"{{{_rd_branch_cold(c, d)}if({sp}<={bsp}){s.fault_fn}({e_bc_js});const {x}={intr}[{ip_nxt}]({st}[{sp}-1]);"
                f"if(!{x}){{{rk}^={d};{pc}={bp}+{c};}}else {st}[{sp}++]={x}[0];break;}}"
            )
        if op_name == "OP_ITER_REST":
            return f"{{{s0}{_pop_to(x)}{_push_js(f'{intr}[{ip_irs}]({x})', variant)}break;}}"
        if op_name == "OP_OBJ_REST":
            return f"{{{_rd_u16_cold(c)}let {y}=[];if({c}){{{_pop_n_to(u, c)}{y}={u};}}{_pop_to(x)}{_push_js(f'{intr}[{ip_rst}]({x},{y})', variant)}break;}}"
        if op_name == "OP_FOR_IN_KEYS":
            return f"{{{s0}{_pop_to(x)}const {y}=[];let {d}=0;for(const {k} in {x}){y}[{d}++]={k};{st}[{sp}++]={y};break;}}"

        if op_name == "OP_TRY_PUSH":
            tr_elems = ["", "", ""]
            tr_elems[int(v["try_pc"])] = f"{bp}+{c}"
            tr_elems[int(v["try_sp"])] = sp
            tr_elems[int(v["try_rk"])] = d
            return f"{{{_rd_branch_cold(c, d)}if(!{tr}){tr}=[];{tr}[{tsp}++]=[{tr_elems[0]},{tr_elems[1]},{tr_elems[2]}];break;}}"
        if op_name == "OP_TRY_POP":
            return f"if(!{tr}||{tsp}<={btsp}){s.fault_fn}({e_bc_js});{tr}[--{tsp}]=void 0;break;"
        if op_name == "OP_THROW":
            return f"{{{_pop_to(x)}throw {x};}}"
        if op_name == "OP_AWAIT":
            return f"if({sp}<={bsp}){s.fault_fn}({e_bc_js});{st}[{sp}-1]=await {st}[{sp}-1];break;"
        if op_name == "OP_RET":
            if is_async:
                return f"{{{s0}{_pop_to(x)}return {x};}}"
            return (
                f"{{{s0}{_pop_to(x)}"
                f"if({csp}>0){{"
                f"while({sp}>{bsp}){st}[--{sp}]=void 0;"
                f"if({tr})while({tsp}>{btsp}){tr}[--{tsp}]=void 0;"
                f"if(!{hc}){{for(let {k}=0;{k}<{rn};{k}++){rg}[{k}]=void 0;"
                f"if({rn}<=16&&{rpsp}<16){rpool}[{rpsp}++]={rg};}}"
                f"const {u}={csp}-12;"
                f"{pc}={cs}[{u}];{bp}={cs}[{u}+1];{rk}={cs}[{u}+2];{ct}={cs}[{u}+3];"
                f"{rg}={cs}[{u}+4];{rn}={cs}[{u}+5];{hc}={cs}[{u}+6];"
                f"{p_ths}={cs}[{u}+7];{p_arg}={cs}[{u}+8];{p_env}={cs}[{u}+9];"
                f"{bsp}={cs}[{u}+10];{btsp}={cs}[{u}+11];"
                f"{cs}[{u}]={cs}[{u}+1]={cs}[{u}+2]={cs}[{u}+3]={cs}[{u}+4]={cs}[{u}+5]="
                f"{cs}[{u}+6]={cs}[{u}+7]={cs}[{u}+8]={cs}[{u}+9]={cs}[{u}+10]={cs}[{u}+11]=void 0;"
                f"{csp}={u};{pev}={p_env}?{p_env}[{env_rg}]:null;"
                f"{st}[{sp}++]={x};break;}}"
                f"return {x};}}"
            )

        if op_name == "OP_INC_REG_VOID":
            return f"{{if(!{ihit}){{{_rd_u16_fast(a0, '')}{_rd_u8_fast(a1, '')}{a1}=({a1}<<24)>>24;{s2}}}{rg}[{a0}]=+{rg}[{a0}]+{a1};break;}}"
        if op_name == "OP_INC_REG_PRE":
            return f"{{if(!{ihit}){{{_rd_u16_fast(a0, '')}{_rd_u8_fast(a1, '')}{a1}=({a1}<<24)>>24;{s2}}}{st}[{sp}++]=({rg}[{a0}]=+{rg}[{a0}]+{a1});break;}}"
        if op_name == "OP_INC_REG_POST":
            return f"{{if(!{ihit}){{{_rd_u16_fast(a0, '')}{_rd_u8_fast(a1, '')}{a1}=({a1}<<24)>>24;{s2}}}const {x}=+{rg}[{a0}];{rg}[{a0}]={x}+{a1};{st}[{sp}++]={x};break;}}"

        if op_name == "OP_FUSED_SET_REG_IMM":
            rd_pair = f"{_rd_u16_fast(a1, '')}{_rd_u16_fast(a0, '')}" if self.swap_reg_imm_wire else f"{_rd_u16_fast(a0, '')}{_rd_u16_fast(a1, '')}"
            return f"{{if(!{ihit}){{{rd_pair}{a1}=({a1}<<16)>>16;{s2}}}{rg}[{a0}]={a1};break;}}"

        if op_name == "OP_FUSED_MOV_REG":
            rd_pair = f"{_rd_u16_fast(a1, '')}{_rd_u16_fast(a0, '')}" if self.swap_reg_imm_wire else f"{_rd_u16_fast(a0, '')}{_rd_u16_fast(a1, '')}"
            return f"{{if(!{ihit}){{{rd_pair}{s2}}}{rg}[{a0}]={rg}[{a1}];break;}}"

        if op_name == "OP_FUSED_ARG_TO_REG":
            rd_pair = f"{_rd_u16_fast(a1, '')}{_rd_u16_fast(a0, '')}" if self.swap_reg_imm_wire else f"{_rd_u16_fast(a0, '')}{_rd_u16_fast(a1, '')}"
            return f"{{if(!{ihit}){{{rd_pair}{s2}}}{rg}[{a0}]={p_arg}[{a1}];break;}}"

        if op_name == "OP_FUSED_GET_REG_IDX":
            rd_pair = f"{_rd_u16_fast(a1, '')}{_rd_u16_fast(a0, '')}" if self.swap_reg_imm_wire else f"{_rd_u16_fast(a0, '')}{_rd_u16_fast(a1, '')}"
            return f"{{if(!{ihit}){{{rd_pair}{s2}}}{st}[{sp}++]={rg}[{a0}][{rg}[{a1}]];break;}}"

        if op_name in ("OP_FUSED_BIN_RR", "OP_FUSED_BIN_RI"):
            rd_pair = f"{_rd_u16_fast(a1, '')}{_rd_u16_fast(a0, '')}" if self.swap_reg_imm_wire else f"{_rd_u16_fast(a0, '')}{_rd_u16_fast(a1, '')}"
            imm_sx = f"{a1}=({a1}<<16)>>16;" if op_name == "OP_FUSED_BIN_RI" else ""
            rhs_js = a1 if op_name == "OP_FUSED_BIN_RI" else f"{rg}[{a1}]"
            sub_cases = "".join(
                f"case {self._format_case_expr(self.bin_subop_perm[idx])}:{st}[{sp}++]=({rg}[{a0}]{_OPCODE_TO_JS_BIN[bop]}{rhs_js});break;"
                for idx, bop in enumerate(_FUSED_BIN_OPS)
            )
            return f"{{if(!{ihit}){{{rd_pair}{imm_sx}{_rd_u8_fast(a2, '')}{a2}^={hex(self.bin_subop_mask)};{s3}}}switch({a2}){{{sub_cases}}}break;}}"

        if op_name in ("OP_FUSED_BIN_RR_STORE", "OP_FUSED_BIN_RI_STORE"):
            vars3 = [a0, a1, a2]
            reads = "".join(_rd_u16_fast(vars3[pidx], "") for pidx in self.add3_perm)
            imm_sx = f"{a2}=({a2}<<16)>>16;" if op_name == "OP_FUSED_BIN_RI_STORE" else ""
            rhs_js = a2 if op_name == "OP_FUSED_BIN_RI_STORE" else f"{rg}[{a2}]"
            sub_cases = "".join(
                f"case {self._format_case_expr(self.bin_subop_perm[idx])}:{rg}[{a0}]=({rg}[{a1}]{_OPCODE_TO_JS_BIN[bop]}{rhs_js});break;"
                for idx, bop in enumerate(_FUSED_BIN_OPS)
            )
            return f"{{if(!{ihit}){{{reads}{imm_sx}{_rd_u8_fast(a3, '')}{a3}^={hex(self.bin_subop_mask)};{s4}}}switch({a3}){{{sub_cases}}}break;}}"

        if op_name in ("OP_TOS_IMM_BIN", "OP_TOS_REG_BIN"):
            imm_sx = f"{a0}=({a0}<<16)>>16;" if op_name == "OP_TOS_IMM_BIN" else ""
            rhs_js = a0 if op_name == "OP_TOS_IMM_BIN" else f"{rg}[{a0}]"
            sub_cases = "".join(
                f"case {self._format_case_expr(self.bin_subop_perm[idx])}:{st}[{sp}-1]=({st}[{sp}-1]{_OPCODE_TO_JS_BIN[bop]}{rhs_js});break;"
                for idx, bop in enumerate(_FUSED_BIN_OPS)
            )
            return (
                f"{{if(!{ihit}){{{_rd_u16_fast(a0, '')}{imm_sx}{_rd_u8_fast(a1, '')}{a1}^={hex(self.bin_subop_mask)};{s2}}}"
                f"if({sp}<={bsp}){s.fault_fn}({e_bc_js});switch({a1}){{{sub_cases}}}break;}}"
            )

        if op_name == "OP_FUSED_ADD_REG3":
            vars3 = [a0, a1, a2]
            reads = "".join(_rd_u16_fast(vars3[pidx], "") for pidx in self.add3_perm)
            return f"{{if(!{ihit}){{{reads}{s3}}}{rg}[{a0}]={rg}[{a1}]+{rg}[{a2}];break;}}"

        if op_name == "OP_FUSED_GET_REG_IDX_STORE":
            vars3 = [a0, a1, a2]
            reads = "".join(_rd_u16_fast(vars3[pidx], "") for pidx in self.add3_perm)
            return f"{{if(!{ihit}){{{reads}{s3}}}{rg}[{a0}]={rg}[{a1}][{rg}[{a2}]];break;}}"

        if op_name == "OP_FUSED_SET_REG_IDX_VOID":
            vars3 = [a0, a1, a2]
            reads = "".join(_rd_u16_fast(vars3[pidx], "") for pidx in self.add3_perm)
            return f"{{if(!{ihit}){{{reads}{s3}}}{rg}[{a0}][{rg}[{a1}]]={rg}[{a2}];break;}}"

        if op_name == "OP_FUSED_REG_LT_REG_JMPF":
            return f"{{if(!{ihit}){{{_rd_u16_fast(a0, '')}{_rd_u16_fast(a1, '')}{_rd_branch_fast(a2, a3, '')}{s4}}}if(!({rg}[{a0}]<{rg}[{a1}])){{{rk}^={a3};{pc}={bp}+{a2};}}break;}}"
        if op_name == "OP_FUSED_REG_LT_IMM_JMPF":
            return f"{{if(!{ihit}){{{_rd_u16_fast(a0, '')}{_rd_u16_fast(a1, '')}{a1}=({a1}<<16)>>16;{_rd_branch_fast(a2, a3, '')}{s4}}}if(!({rg}[{a0}]<{a1})){{{rk}^={a3};{pc}={bp}+{a2};}}break;}}"

        if op_name == "OP_FUSED_GET_REG_PROP":
            read_s = f"{_rd_u16_cold(a0, '')}{_rd_u16_cold(a2, '')}{_rd_u24_cold(a1, '')}{_rd_u16_cold(a3, '')}" if self.swap_str_wire else f"{_rd_u16_cold(a0, '')}{_rd_u24_cold(a1, '')}{_rd_u16_cold(a2, '')}{_rd_u16_cold(a3, '')}"
            if not is_async:
                return (
                    f"{{if(!{ihit}){{{read_s}{s4}}}let {k};"
                    f"if({icon}&&{a2}<=17){{const {u}=(({a1}*{hex(self.str_ring_mult)})>>>5)&127;"
                    f"{k}={is_off}[{u}]==={a1}?{is_val}[{u}]:({is_off}[{u}]={a1},{is_val}[{u}]={dec_str}({a1},{a2},{a3},-1,{sg}));}}"
                    f"else {k}={dec_str}({a1},{a2},{a3},-1,{sg});"
                    f"{st}[{sp}++]={rg}[{a0}][{k}];break;}}"
                )
            return f"{{if(!{ihit}){{{read_s}{s4}}}{_push_js(f'{get_prop_str}({rg}[{a0}],{a1},{a2},{a3},{sg})', variant)}break;}}"

        if op_name == "OP_FUSED_LOAD_ROOT_PROP":
            read_s = f"{_rd_u16_cold(a0, '')}{_rd_u16_cold(a2, '')}{_rd_u24_cold(a1, '')}{_rd_u16_cold(a3, '')}" if self.swap_str_wire else f"{_rd_u16_cold(a0, '')}{_rd_u24_cold(a1, '')}{_rd_u16_cold(a2, '')}{_rd_u16_cold(a3, '')}"
            if not is_async:
                return (
                    f"{{if(!{ihit}){{{read_s}{s4}}}let {k};"
                    f"if({icon}&&{a2}<=17){{const {u}=(({a1}*{hex(self.str_ring_mult)})>>>5)&127;"
                    f"{k}={is_off}[{u}]==={a1}?{is_val}[{u}]:({is_off}[{u}]={a1},{is_val}[{u}]={dec_str}({a1},{a2},{a3},-1,{sg}));}}"
                    f"else {k}={dec_str}({a1},{a2},{a3},-1,{sg});"
                    f"{st}[{sp}++]={roots}[{a0}][{k}];break;}}"
                )
            return f"{{if(!{ihit}){{{read_s}{s4}}}{_push_js(f'{get_prop_str}({roots}[{a0}],{a1},{a2},{a3},{sg})', variant)}break;}}"

        raise AssertionError(f"Unhandled opcode handler template: {op_name}")

    def _make_decoy_opcode_case(
        self,
        case_expr: str,
        idx: int,
        v: Dict[str, str],
    ) -> str:
        s = self.suite
        bc_var, step_b = v["bc_var"], v["step_b"]
        v_st, v_sp, v_rg, v_rk, v_pc, v_bp = v["st"], v["sp"], v["rg"], v["rk"], v["pc"], v["bp"]
        v_intr, v_x, v_y, t0 = v["intr"], v["x"], v["y"], v["t0"]
        style = idx % 8
        c = self.rng.randint(3, 251)
        islot = self.rng.randint(0, 9)
        rd1_x = f"{t0}={step_b}({bc_var}[{v_pc}],{v_rk},{v_pc});{v_pc}++;{v_rk}={t0}>>>8;const {v_x}={t0}&255;"
        rd1_y = f"{t0}={step_b}({bc_var}[{v_pc}],{v_rk},{v_pc});{v_pc}++;{v_rk}={t0}>>>8;const {v_y}={t0}&255;"
        if style == 0:
            return f"case {case_expr}:{{{rd1_x}{rd1_y}{v_rg}[{v_x}]=({v_rg}[{v_y}]^{hex(c)})>>>0;break;}}"
        if style == 1:
            return f"case {case_expr}:{{const {v_x}={v_st}[--{v_sp}];{v_st}[{v_sp}++]=({s.imul_fn}({v_x}|0,{hex(c)})^({v_rk}&255));break;}}"
        if style == 2:
            return f"case {case_expr}:{{{rd1_x}{v_st}[{v_sp}++]=(({v_rg}[{v_x}]<<3)|({v_rg}[{v_x}]>>>29));break;}}"
        if style == 3:
            return f"case {case_expr}:{{{rd1_x}if({v_st}[--{v_sp}]==={hex(c)}){{{v_pc}={v_bp}+{v_x};{v_rk}^={hex(c)};}}break;}}"
        if style == 4:
            return f"case {case_expr}:{{{rd1_x}{v_rg}[{v_x}]=({v_st}[--{v_sp}]+{v_rg}[{v_x}])|0;break;}}"
        if style == 5:
            return f"case {case_expr}:{{const {v_x}={v_st}[--{v_sp}];{v_st}[{v_sp}++]={v_intr}[{islot}]({v_x});break;}}"
        if style == 6:
            return f"case {case_expr}:{{const {v_x}={v_st}[--{v_sp}],{v_y}={v_st}[--{v_sp}];{v_intr}[{islot}]({v_st}[{v_sp}-1],{v_y},{v_x});break;}}"
        return f"case {case_expr}:{{const {v_x}={v_st}[--{v_sp}],{v_y}={v_st}[--{v_sp}];{v_st}[{v_sp}++]=(({v_y}&{hex(c)})|({v_x}&~{hex(c)}));break;}}"


@dataclass
class MultiVMBuildResult:
    runtime_stmts: List[ast.Node]
    vm_functions_compiled: int
    vm_fallback_functions: int
    vm_instructions_emitted: int
    vm_str_bytes: int
    vm_partitions_active: int


def compile_program_multi_vm(
    program: ast.Program,
    rng: BuildRNG,
    names: NameGenerator,
    analysis_fn: Any,
    hot_function_names: Optional[Set[str]],
    anti_beautify: bool = True,
    pack_key: Optional[str] = None,
    key_prop: str = "co:pack_key",
) -> MultiVMBuildResult:
    import hmac as _hmac_mod

    boot_fn_names: Set[str] = set()
    virtualize_top_level_module_init(program, names, boot_names_out=boot_fn_names)
    vm_analysis: ScopeAnalysis = analysis_fn(program, hot_function_names=hot_function_names)

    mc_srv_ns: Optional[str] = None
    mc_namespaces: List[Tuple[str, str]] = []
    for stmt in program.body:
        if isinstance(stmt, ast.ImportDeclaration) and stmt.source.value.startswith("@minecraft/"):
            for sp in stmt.specifiers:
                if isinstance(sp, ast.ImportNamespaceSpecifier):
                    mc_namespaces.append((sp.local.name, stmt.source.value))
                    if stmt.source.value == "@minecraft/server" and mc_srv_ns is None:
                        mc_srv_ns = sp.local.name

    probe = Level5BytecodeVMCompiler(
        rng=rng.fork("l5_probe"),
        names=NameGenerator(rng.fork("l5_probe_names"), level=5),
        analysis=vm_analysis,
        anti_beautify=anti_beautify,
        pack_key=pack_key,
        key_prop=key_prop,
        mc_server_ns_ident=mc_srv_ns,
        mc_namespaces=mc_namespaces,
    )

    eligible_targets: List[Union[ast.FunctionDeclaration, ast.FunctionExpression, ast.ArrowFunctionExpression]] = []
    pre_fallbacks = 0

    def _collect_targets(node: ast.Node, in_class_derived: bool = False) -> None:
        nonlocal pre_fallbacks
        if isinstance(node, (ast.FunctionDeclaration, ast.FunctionExpression, ast.ArrowFunctionExpression)):
            if probe._is_eligible_function(node, is_root=True):
                eligible_targets.append(node)
                return
            pre_fallbacks += 1
            for ch in ast.iter_child_nodes(node):
                _collect_targets(ch, in_class_derived)
            return

        if isinstance(node, (ast.ClassDeclaration, ast.ClassExpression)):
            is_derived = node.super_class is not None
            if node.super_class is not None:
                _collect_targets(node.super_class, in_class_derived)
            for member in node.body.body:
                if isinstance(member, ast.MethodDefinition):
                    if member.computed:
                        _collect_targets(member.key, is_derived)
                    if member.kind == "constructor" and is_derived:
                        pre_fallbacks += 1
                        _collect_targets(member.value.body, is_derived)
                        continue
                    if probe._is_eligible_function(member.value, is_root=True):
                        eligible_targets.append(member.value)
                    else:
                        pre_fallbacks += 1
                        _collect_targets(member.value.body, is_derived)
                elif isinstance(member, ast.FieldDefinition):
                    if member.computed:
                        _collect_targets(member.key, is_derived)
                    if member.value is not None:
                        _collect_targets(member.value, is_derived)
                elif isinstance(member, ast.StaticBlock):
                    for s in member.body:
                        _collect_targets(s, is_derived)
            return

        for ch in ast.iter_child_nodes(node):
            _collect_targets(ch, in_class_derived)

    _collect_targets(program, False)

    num_eligible = len(eligible_targets)
    if num_eligible == 0:
        return MultiVMBuildResult([], 0, pre_fallbacks, 0, 0, 0)

    if num_eligible == 1:
        num_parts = 1
    elif num_eligible <= 5:
        num_parts = 2
    else:
        num_parts = 3

    suite = RuntimeCryptoSuite(rng.fork("l5_crypto_suite"), names)

    has_pack_key = pack_key is not None and pack_key != ""
    pk_salt16 = b""
    pk_auth_dom = ""
    pk_part_prefix = ""
    pk_expected_tag16 = b""
    pk_part_keys: List[Optional[bytes]] = [None] * num_parts
    pk_derive_fn_name = ""
    pk_flush_fn_name = ""
    pk_boot_fn_name = ""

    if has_pack_key:
        assert pack_key is not None
        pk_rng = rng.fork("l5_pack_key_kdf")
        pk_salt16 = pk_rng.rand_bytes(16)
        pk_auth_dom = pk_rng.rand_bytes(6).hex() + ":pa"
        pk_part_prefix = pk_rng.rand_bytes(6).hex() + ":pp:"
        pk_root32 = derive_pack_key_root256(pack_key, pk_salt16, PACK_KEY_PBKDF2_ITERS)
        pk_auth_key32 = hkdf_expand_sha256(pk_root32, pk_auth_dom.encode("utf-8"), 32)
        pk_expected_tag16 = _hmac_mod.digest(pk_auth_key32, pk_salt16, "sha256")[:16]
        for k_idx in range(num_parts):
            pk_part_keys[k_idx] = hkdf_expand_sha256(
                pk_root32,
                f"{pk_part_prefix}{k_idx}".encode("utf-8"),
                32,
            )
        pk_derive_fn_name = names.next_name("pkd")
        pk_flush_fn_name = names.next_name("pkf")
        pk_boot_fn_name = names.next_name("pkb")

    partitions = [
        Level5BytecodeVMCompiler(
            rng=rng.fork(f"l5_vm_p{k}"),
            names=names,
            analysis=vm_analysis,
            anti_beautify=anti_beautify,
            pack_key=pack_key,
            key_prop=key_prop,
            mc_server_ns_ident=mc_srv_ns,
            mc_namespaces=mc_namespaces,
            suite=suite,
            part_idx=k,
            pk_part_key32=pk_part_keys[k],
            pk_derive_fn_name=pk_derive_fn_name,
            pk_flush_fn_name=pk_flush_fn_name,
        )
        for k in range(num_parts)
    ]

    assignments = [idx % num_parts for idx in range(num_eligible)]
    rng.shuffle(assignments)

    exported_local_names: Set[str] = set()
    for stmt in program.body:
        if isinstance(stmt, ast.ExportNamedDeclaration):
            if isinstance(stmt.declaration, ast.FunctionDeclaration) and stmt.declaration.id is not None:
                exported_local_names.add(stmt.declaration.id.name)
            for sp in stmt.specifiers:
                if isinstance(sp.local, ast.Identifier):
                    exported_local_names.add(sp.local.name)
        elif isinstance(stmt, ast.ExportDefaultDeclaration):
            if isinstance(stmt.declaration, ast.FunctionDeclaration) and stmt.declaration.id is not None:
                exported_local_names.add(stmt.declaration.id.name)

    eligible_target_ids: Set[int] = {id(t) for t in eligible_targets}
    target_to_part_idx: Dict[int, int] = {
        id(t): p_idx for t, p_idx in zip(eligible_targets, assignments)
    }

    pre_erasable_fn_decls: Dict[str, ast.FunctionDeclaration] = {}
    lifted_empty_let_decls: List[ast.VariableDeclaration] = []
    lifted_decl_id_nodes: Set[int] = set()
    for stmt in program.body:
        if (
            isinstance(stmt, ast.FunctionDeclaration)
            and stmt.id is not None
            and stmt.id.name not in exported_local_names
            and id(stmt) in eligible_target_ids
        ):
            pre_erasable_fn_decls[stmt.id.name] = stmt
        elif (
            isinstance(stmt, ast.VariableDeclaration)
            and stmt.kind == "let"
            and all(d.init is None and isinstance(d.id, ast.Identifier) for d in stmt.declarations)
        ):
            lifted_empty_let_decls.append(stmt)
            for d in stmt.declarations:
                lifted_decl_id_nodes.add(id(d.id))

    def _is_boot_call_to(stmt: ast.Node, allowed: Set[str]) -> Optional[str]:
        if (
            isinstance(stmt, ast.ExpressionStatement)
            and isinstance(stmt.expression, ast.CallExpression)
            and isinstance(stmt.expression.callee, ast.Identifier)
            and not stmt.expression.arguments
        ):
            bn = stmt.expression.callee.name
            if bn in boot_fn_names and bn in allowed:
                return bn
        return None

    pre_erasable_stmt_ids: Set[int] = {id(fn_d) for fn_d in pre_erasable_fn_decls.values()}
    outer_referenced_idents: Set[str] = set()

    def _walk_outer_refs(node: ast.Node) -> None:
        if id(node) in eligible_target_ids:
            return
        if isinstance(node, ast.Identifier) and id(node) not in lifted_decl_id_nodes:
            outer_referenced_idents.add(node.name)
            return
        for ch in ast.iter_child_nodes(node):
            _walk_outer_refs(ch)

    for stmt in program.body:
        if id(stmt) in pre_erasable_stmt_ids:
            continue
        if _is_boot_call_to(stmt, set(pre_erasable_fn_decls.keys())) is not None:
            continue
        _walk_outer_refs(stmt)

    pre_erased_fn_names: Set[str] = {
        fn_nm for fn_nm in pre_erasable_fn_decls
        if fn_nm not in outer_referenced_idents
    }

    cand_heap_vars: Set[str] = set()
    for lstmt in lifted_empty_let_decls:
        for d in lstmt.declarations:
            assert isinstance(d.id, ast.Identifier)
            vnm = d.id.name
            if vnm not in exported_local_names and vnm not in outer_referenced_idents:
                cand_heap_vars.add(vnm)

    var_part_usage: Dict[str, Set[int]] = {vnm: set() for vnm in cand_heap_vars}
    part_peer_fn_usage: Dict[int, Set[str]] = {k: set() for k in range(num_parts)}

    for target_fn, p_idx in zip(eligible_targets, assignments):
        for sub in ast.walk_ast(target_fn):
            if isinstance(sub, ast.Identifier):
                b = vm_analysis.ident_to_binding.get(id(sub))
                if b is not None and b.scope.kind == "module":
                    if b.name in var_part_usage:
                        var_part_usage[b.name].add(p_idx)
                    elif b.name in pre_erased_fn_names and b.name not in boot_fn_names:
                        if not (isinstance(target_fn, ast.FunctionDeclaration) and target_fn.id is sub):
                            part_peer_fn_usage[p_idx].add(b.name)

    shared_heap_list: List[str] = []
    priv_heap_lists: Dict[int, List[str]] = {k: [] for k in range(num_parts)}
    all_absorbed_heap_vars: Set[str] = set()

    for vnm in sorted(cand_heap_vars):
        used_parts = var_part_usage[vnm]
        all_absorbed_heap_vars.add(vnm)
        if len(used_parts) == 1:
            only_p = next(iter(used_parts))
            priv_heap_lists[only_p].append(vnm)
        elif len(used_parts) >= 2:
            shared_heap_list.append(vnm)

    rng.shuffle(shared_heap_list)
    shared_heap_map: Dict[str, int] = {vnm: idx for idx, vnm in enumerate(shared_heap_list)}
    shared_heap_var = names.next_name("vmsh") if shared_heap_map else ""

    for k_idx, p in enumerate(partitions):
        plist = priv_heap_lists[k_idx]
        p.rng.shuffle(plist)
        p.priv_heap_map = {vnm: idx for idx, vnm in enumerate(plist)}

    reserved_by_node_id: Dict[int, Tuple[int, int]] = {}
    erased_fn_info: Dict[str, Tuple[ast.FunctionDeclaration, Level5BytecodeVMCompiler, int, int]] = {}

    for target_fn, p_idx in zip(eligible_targets, assignments):
        if (
            isinstance(target_fn, ast.FunctionDeclaration)
            and target_fn.id is not None
            and target_fn.id.name in pre_erased_fn_names
        ):
            part = partitions[p_idx]
            res_fid, res_cap = part.reserve_function_slot(is_async=target_fn.is_async)
            reserved_by_node_id[id(target_fn)] = (res_fid, res_cap)
            erased_fn_info[target_fn.id.name] = (target_fn, part, res_fid, res_cap)

    peer_callable_names = sorted(fn_nm for fn_nm in erased_fn_info if fn_nm not in boot_fn_names)
    rng.shuffle(peer_callable_names)
    canon_peer_slot_map: Dict[str, int] = {fn_nm: idx for idx, fn_nm in enumerate(peer_callable_names)}
    peer_memo_var = names.next_name("vmpc") if canon_peer_slot_map else ""

    for k_idx, p in enumerate(partitions):
        p.shared_heap_var = shared_heap_var
        p.shared_heap_map = shared_heap_map
        p.peer_memo_var = peer_memo_var

        used_callees = sorted(fn_nm for fn_nm in part_peer_fn_usage[k_idx] if fn_nm in erased_fn_info)
        needed_runners_for_p: List[Tuple[int, bool]] = sorted({
            (target_to_part_idx[id(erased_fn_info[fn_nm][0])], bool(erased_fn_info[fn_nm][0].is_async))
            for fn_nm in used_callees
        })
        p.rng.shuffle(needed_runners_for_p)
        p.peer_runner_names = [
            (partitions[q_idx].vm_exec_async_name if is_a else partitions[q_idx].vm_exec_sync_name)
            for q_idx, is_a in needed_runners_for_p
        ]
        runner_to_slot = {pair: s_idx for s_idx, pair in enumerate(needed_runners_for_p)}
        p.peer_fn_directory = {}
        for fn_nm in used_callees:
            fn_d, p_own, r_fid, r_cap = erased_fn_info[fn_nm]
            canon_id = canon_peer_slot_map[fn_nm]
            rslot = runner_to_slot[(target_to_part_idx[id(fn_d)], bool(fn_d.is_async))]
            target_wcap = p_own._encode_wire_cap(r_fid, r_cap)
            blinded_wcap = p._blind_peer_wire_cap(canon_id, rslot, target_wcap)
            p.peer_fn_directory[fn_nm] = (canon_id, rslot, blinded_wcap)

    compiled_map: Dict[int, Tuple[Level5BytecodeVMCompiler, int]] = {}

    for target_fn, p_idx in zip(eligible_targets, assignments):
        part = partitions[p_idx]
        res_slot = reserved_by_node_id.get(id(target_fn))
        fid = part._try_compile_root_function(
            target_fn,
            reserved_slot=res_slot,
            rewrite_outer_stub=(res_slot is None),
        )
        if fid is not None:
            compiled_map[id(target_fn)] = (part, fid)
        else:
            if (
                isinstance(target_fn, ast.FunctionDeclaration)
                and target_fn.id is not None
                and target_fn.id.name in erased_fn_info
            ):
                del erased_fn_info[target_fn.id.name]
            for ch in ast.iter_child_nodes(target_fn):
                part._walk_and_compile_containers(ch, False)

    referenced_part_set: Set[Level5BytecodeVMCompiler] = {
        info[1] for info in erased_fn_info.values()
    }
    active_parts = [p for p in partitions if p.compiled_fn_count > 0 or p in referenced_part_set]
    if not active_parts:
        total_fb = pre_fallbacks + sum(p.fallback_fn_count for p in partitions)
        return MultiVMBuildResult([], 0, total_fb, 0, 0, 0)

    erased_stmt_ids = {id(info[0]) for info in erased_fn_info.values()}
    erased_names_final = set(erased_fn_info.keys())
    new_body: List[ast.Node] = []
    for stmt in program.body:
        if id(stmt) in erased_stmt_ids:
            continue
        if stmt in lifted_empty_let_decls:
            kept_decls = [
                d for d in stmt.declarations
                if not (isinstance(d.id, ast.Identifier) and d.id.name in all_absorbed_heap_vars)
            ]
            if kept_decls:
                stmt.declarations = kept_decls
                new_body.append(stmt)
            continue
        b_hit = _is_boot_call_to(stmt, erased_names_final)
        if b_hit is not None:
            f_decl, p_owner, f_id, f_cap = erased_fn_info[b_hit]
            runner = p_owner.vm_exec_async_name if f_decl.is_async else p_owner.vm_exec_sync_name
            boot_cap = p_owner._encode_wire_cap(f_id, f_cap)
            if has_pack_key:
                new_body.append(ast.ExpressionStatement(
                    expression=ast.CallExpression(
                        callee=ast.Identifier(pk_boot_fn_name),
                        arguments=[
                            ast.Identifier(runner),
                            ast.NumericLiteral(boot_cap, hex(boot_cap), True),
                        ],
                    )
                ))
            else:
                new_body.append(ast.ExpressionStatement(
                    expression=ast.CallExpression(
                        callee=ast.Identifier(runner),
                        arguments=[
                            ast.NumericLiteral(boot_cap, hex(boot_cap), True),
                            ast.UndefinedLiteral(),
                            ast.ArrayExpression(elements=[]),
                            ast.NullLiteral(),
                        ],
                    )
                ))
            continue
        new_body.append(stmt)
    program.body = new_body

    for p in active_parts:
        p._prepare_vm_functions_ast()

    runtime_stmts: List[ast.Node] = []
    runtime_stmts.extend(parse_js(suite.emit_setup_js(mc_namespaces), "<l5_v6_suite>").body)

    if has_pack_key:
        pk_alpha = make_shuffled_alphabet(rng)
        salt_b64 = encode_custom64(list(pk_salt16), pk_alpha)
        tag_b64 = encode_custom64(list(pk_expected_tag16), pk_alpha)

        def _mstr(txt: str) -> str:
            mk = rng.randint(0x17, 0xE7)
            return f"{suite.fcc_fn}({','.join(f'{hex(ord(ch) ^ mk)}^{hex(mk)}' for ch in txt)})"

        p_pi = names.next_name("pi")
        v_rk = names.next_name("rk")
        v_sl = names.next_name("sl")
        v_tg = names.next_name("tg")
        v_rt = names.next_name("rt")
        v_ak = names.next_name("ak")
        v_at = names.next_name("at")
        v_ok = names.next_name("ok")
        v_ps = names.next_name("ps")

        world_lookup_js = ""
        if mc_srv_ns is not None:
            world_lookup_js = (
                f"if(!{v_rk}){{try{{{v_rk}={mc_srv_ns}[{_mstr('world')}]?.[{_mstr('getDynamicProperty')}]?.({_mstr(key_prop or 'co:pack_key')});}}catch{{}}}}"
            )

        v_bq = names.next_name("bq")
        v_bc = names.next_name("bc")
        v_bf = names.next_name("bf")
        v_bw = names.next_name("bw")
        p_rf = names.next_name("rf")
        p_cp = names.next_name("cp")
        v_be = names.next_name("be")
        v_bi = names.next_name("bi")

        wload_hook_js = ""
        if mc_srv_ns is not None:
            wload_hook_js = (
                f"if(!{v_bw}){{{v_bw}=!0;try{{{mc_srv_ns}[{_mstr('world')}]?.[{_mstr('afterEvents')}]?.[{_mstr('worldLoad')}]?.[{_mstr('subscribe')}]?.(()=>{{try{{{pk_flush_fn_name}();}}catch{{}}}});}}catch{{}}}}"
            )

        pk_coord_js = (
            f"const {v_bq}=[];let {v_bc}=0,{v_bf}=!1,{v_bw}=!1;"
            f"const {pk_derive_fn_name}={p_pi}=>{{"
            f"let {v_rk}=globalThis[{_mstr('__CO_KEY')}];"
            f"{world_lookup_js}"
            f"if(typeof {v_rk}!=={_mstr('string')}||!{v_rk}.length){suite.fault_fn}({_mstr('E_KEY')});"
            f"const {v_sl}={suite.b64_dec_fn}(\"{salt_b64}\",\"{pk_alpha}\"),"
            f"{v_tg}={suite.b64_dec_fn}(\"{tag_b64}\",\"{pk_alpha}\"),"
            f"{v_rt}={suite.pbkdf2_fn}({v_rk},{v_sl},{PACK_KEY_PBKDF2_ITERS}),"
            f"{v_ak}={suite.hkdf_fn}({v_rt},\"{pk_auth_dom}\"),"
            f"{v_at}={suite.hmac_fn}({v_ak},{v_sl});"
            f"{v_ak}.fill(0);{v_sl}.fill(0);"
            f"const {v_ok}={suite.ct_eq16_fn}({v_at},{v_tg});"
            f"{v_at}.fill(0);{v_tg}.fill(0);"
            f"if(!{v_ok}){{{v_rt}.fill(0);{suite.fault_fn}({_mstr('E_AUTH')});}}"
            f"const {v_ps}={suite.hkdf_fn}({v_rt},\"{pk_part_prefix}\"+{p_pi});"
            f"{v_rt}.fill(0);return {v_ps};}},"
            f"{pk_flush_fn_name}=()=>{{if({v_bf}||!({v_bc}<{v_bq}.length))return;{v_bf}=!0;"
            f"try{{while({v_bc}<{v_bq}.length){{const {v_bi}={v_bq}[{v_bc}];{v_bi}[0]({v_bi}[1],void 0,[],null);{v_bq}[{v_bc}++]=void 0;}}"
            f"{v_bq}.length=0;{v_bc}=0;}}finally{{{v_bf}=!1;}}}},"
            f"{pk_boot_fn_name}=({p_rf},{p_cp})=>{{try{{{p_rf}({p_cp},void 0,[],null);}}"
            f"catch({v_be}){{if({suite.is_fatal_fn}({v_be})&&{v_be}.message==={_mstr('[CO:E_KEY]')}){{{v_bq}[{v_bq}.length]=[{p_rf},{p_cp}];{wload_hook_js}return;}}throw {v_be};}}}};"
        )
        runtime_stmts.extend(parse_js(pk_coord_js, "<l5_v6_pkcoord>").body)

    if shared_heap_map and any(p.uses_shared_heap for p in active_parts):
        runtime_stmts.append(ast.VariableDeclaration(
            kind="const",
            declarations=[ast.VariableDeclarator(
                id=ast.Identifier(shared_heap_var),
                init=ast.ArrayExpression(elements=[]),
            )],
        ))

    if peer_memo_var and any(p.uses_peer_closure for p in active_parts):
        runtime_stmts.append(ast.VariableDeclaration(
            kind="const",
            declarations=[ast.VariableDeclarator(
                id=ast.Identifier(peer_memo_var),
                init=ast.ArrayExpression(elements=[]),
            )],
        ))

    for p in active_parts:
        runtime_stmts.extend(p._finalize_vm_runtime_ast())

    total_compiled = sum(p.compiled_fn_count for p in active_parts)
    total_fallbacks = pre_fallbacks + sum(p.fallback_fn_count for p in partitions)
    total_instrs = sum(p.total_instructions for p in active_parts)
    total_str_b = sum(max(0, len(p.str_blob) - p.intr_blob_len) for p in active_parts)

    return MultiVMBuildResult(
        runtime_stmts=runtime_stmts,
        vm_functions_compiled=total_compiled,
        vm_fallback_functions=total_fallbacks,
        vm_instructions_emitted=total_instrs,
        vm_str_bytes=total_str_b,
        vm_partitions_active=len(active_parts),
    )
