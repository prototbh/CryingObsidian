from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from .. import ast_nodes as ast
from ..ciphers import (
    BytecodeCipher,
    SynthesizedByteCircuit,
    SynthesizedRollingState,
    build_ident_keybind_js,
    derive_pack_key_words,
    emit_pack_key_kdf_js,
    imul32,
    random_hull_dobell_lcg,
    random_odd_byte,
    random_odd_u32,
    split_const_js,
    string_to_utf16_payload,
    utf16_payload_to_string,
)
from ..parser import parse_js
from ..rng import BuildRNG, NameGenerator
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
    "OP_OBJECT", "OP_DEFINE_PROP", "OP_OBJECT_SPREAD", "OP_GET_PROP", "OP_SET_PROP", "OP_DELETE_PROP",
    "OP_ADD", "OP_SUB", "OP_MUL", "OP_DIV", "OP_MOD", "OP_EXP",
    "OP_BAND", "OP_BOR", "OP_BXOR", "OP_SHL", "OP_SHR", "OP_USHR",
    "OP_EQ", "OP_NEQ", "OP_SEQ", "OP_SNEQ", "OP_LT", "OP_LTE", "OP_GT", "OP_GTE", "OP_IN", "OP_INSTANCEOF",
    "OP_NEG", "OP_POS", "OP_NOT", "OP_BNOT", "OP_TYPEOF", "OP_VOID",
    "OP_CALL_ARR", "OP_CALL_METHOD_ARR", "OP_NEW_ARR",
    "OP_GET_ITER", "OP_ITER_REST", "OP_FOR_IN_KEYS",
    "OP_TRY_POP", "OP_THROW", "OP_AWAIT", "OP_RET",
    "OP_IMM_I8", "OP_IMM_I16", "OP_IMM_I32", "OP_CONST",
    "OP_STR", "OP_STR_HOT", "OP_STR_JOIN",
    "OP_LOAD_LOCAL", "OP_STORE_LOCAL",
    "OP_CELL_NEW", "OP_CELL_GET_LOCAL", "OP_CELL_SET_LOCAL", "OP_CELL_REBOX",
    "OP_LOAD_UPVAL", "OP_STORE_UPVAL", "OP_CELL_GET_UPVAL", "OP_CELL_SET_UPVAL",
    "OP_LOAD_ROOT", "OP_LOAD_EXT", "OP_STORE_EXT",
    "OP_GET_ARG", "OP_REST_ARGS",
    "OP_ARRAY", "OP_OBJ_REST", "OP_CALL", "OP_CALL_METHOD", "OP_NEW", "OP_CLOSURE",
    "OP_JMP", "OP_JMP_FALSE", "OP_JMP_TRUE", "OP_JMP_NULLISH", "OP_JMP_UNDEF",
    "OP_ITER_NEXT", "OP_TRY_PUSH",
    "OP_INC_REG_VOID", "OP_INC_REG_PRE", "OP_INC_REG_POST",
    "OP_FUSED_SET_REG_IMM", "OP_FUSED_MOV_REG", "OP_FUSED_ADD_REG3",
    "OP_FUSED_REG_LT_REG_JMPF", "OP_FUSED_REG_LT_IMM_JMPF",
    "OP_FUSED_GET_REG_PROP", "OP_FUSED_LOAD_ROOT_PROP",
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
    "OP_OBJECT", "OP_DEFINE_PROP", "OP_OBJECT_SPREAD", "OP_GET_PROP", "OP_SET_PROP", "OP_DELETE_PROP",
    "OP_ADD", "OP_SUB", "OP_MUL", "OP_DIV", "OP_MOD", "OP_EXP",
    "OP_BAND", "OP_BOR", "OP_BXOR", "OP_SHL", "OP_SHR", "OP_USHR",
    "OP_EQ", "OP_NEQ", "OP_SEQ", "OP_SNEQ", "OP_LT", "OP_LTE", "OP_GT", "OP_GTE", "OP_IN", "OP_INSTANCEOF",
    "OP_NEG", "OP_POS", "OP_NOT", "OP_BNOT", "OP_TYPEOF", "OP_VOID",
    "OP_CALL_ARR", "OP_CALL_METHOD_ARR", "OP_NEW_ARR",
    "OP_GET_ITER", "OP_ITER_REST", "OP_FOR_IN_KEYS",
    "OP_TRY_POP", "OP_THROW", "OP_AWAIT", "OP_RET",
}

_U16_SINGLE_OPS: Set[str] = {
    "OP_CONST", "OP_LOAD_LOCAL", "OP_STORE_LOCAL",
    "OP_CELL_NEW", "OP_CELL_GET_LOCAL", "OP_CELL_SET_LOCAL", "OP_CELL_REBOX",
    "OP_LOAD_ROOT", "OP_LOAD_EXT", "OP_STORE_EXT",
    "OP_GET_ARG", "OP_REST_ARGS",
    "OP_ARRAY", "OP_OBJ_REST", "OP_CALL", "OP_CALL_METHOD", "OP_NEW",
}

_BRANCH_OPS: Set[str] = {
    "OP_JMP", "OP_JMP_FALSE", "OP_JMP_TRUE", "OP_JMP_NULLISH", "OP_JMP_UNDEF", "OP_ITER_NEXT",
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
    if op in ("OP_IMM_I8", "OP_STR_JOIN"):
        return 2
    if op in _U16_SINGLE_OPS or op == "OP_IMM_I16":
        return 3
    if op in (
        "OP_LOAD_UPVAL", "OP_STORE_UPVAL", "OP_CELL_GET_UPVAL", "OP_CELL_SET_UPVAL",
        "OP_CLOSURE", "OP_INC_REG_VOID", "OP_INC_REG_PRE", "OP_INC_REG_POST",
    ):
        return 4
    if op in ("OP_IMM_I32", "OP_FUSED_SET_REG_IMM", "OP_FUSED_MOV_REG", "OP_TRY_PUSH") or op in _BRANCH_OPS:
        return 5
    if op == "OP_STR":
        return 6
    if op == "OP_FUSED_ADD_REG3":
        return 7
    if op in ("OP_STR_HOT", "OP_FUSED_GET_REG_PROP", "OP_FUSED_LOAD_ROOT_PROP"):
        return 8
    if op in ("OP_FUSED_REG_LT_REG_JMPF", "OP_FUSED_REG_LT_IMM_JMPF"):
        return 9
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
    ) -> None:
        self.rng = rng
        self.names = names
        self.analysis = analysis
        self.anti_beautify = anti_beautify
        self.pack_key = pack_key if (pack_key is not None and pack_key != "") else None
        self.key_prop = key_prop or "co:pack_key"
        self.mc_server_ns_ident = mc_server_ns_ident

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

        self.meta_perm: List[int] = [0, 1, 2, 3]
        rng.shuffle(self.meta_perm)
        self.env_perm: List[int] = [0, 1]
        rng.shuffle(self.env_perm)
        self.try_perm: List[int] = [0, 1, 2]
        rng.shuffle(self.try_perm)

        self.meta_pc_mask: int = rng.randint(0x1000, 0x7FFF)
        self.meta_reg_mask: int = rng.randint(0x0100, 0x3FFF)
        self.base_master_key: int = rng.rand_u32() | 1

        self.chk_basis: int = rng.rand_u32() | 1
        self.chk_mult: int = random_odd_u32(rng)
        self.ab_mult: int = random_odd_u32(rng)
        self.hk_mult: int = random_odd_u32(rng)

        self.str_c1: int = rng.rand_u32() | 1
        self.str_m1: int = random_odd_u32(rng)
        self.str_c2: int = rng.rand_u32() | 1
        self.str_m2: int = random_odd_u32(rng)
        self.str_lcg_a, self.str_lcg_c = random_hull_dobell_lcg(rng)
        self.str_stride: int = random_odd_byte(rng)
        self.str_shift: int = rng.randint(15, 23)

        self.pk_salt: int = rng.rand_u32() | 1
        self.pk_m1: int = random_odd_u32(rng)
        self.pk_m2: int = random_odd_u32(rng)
        if self.pack_key is not None:
            self.pk_words = derive_pack_key_words(self.pack_key, self.pk_salt, self.pk_m1, self.pk_m2)
        else:
            self.pk_words = (0, 0, 0, 0)

        self.bytecode: List[int] = []
        self.str_blob: List[int] = []
        self.hot_str_slot_count: int = 0
        self.const_nodes: List[ast.Node] = []
        self._const_dedup: Dict[Tuple[str, object], int] = {}
        self.compiled_fns: List[_CompiledFunction] = []

        self.root_exprs: List[ast.Node] = [ast.Identifier("globalThis")]
        self._root_name_to_idx: Dict[str, int] = {"globalThis": 0}

        self.ext_mut_names: List[str] = []
        self._ext_mut_to_id: Dict[str, int] = {}

        self.vm_exec_sync_name = names.next_name("vms")
        self.vm_exec_async_name = names.next_name("vma")
        self.has_async_vm_fn = False
        self.total_instructions = 0
        self.compiled_fn_count = 0
        self.fallback_fn_count = 0

    def _disp_label(self, raw_op: int) -> int:
        return (imul32(raw_op & 0xFF, self.disp_odd) + self.disp_add) & 0xFF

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
    ) -> Optional[int]:
        if not self._is_eligible_function(fn_node, is_root=True):
            self.fallback_fn_count += 1
            return None

        snap_bc = len(self.bytecode)
        snap_str = len(self.str_blob)
        snap_hot = self.hot_str_slot_count
        snap_consts = len(self.const_nodes)
        snap_dedup = dict(self._const_dedup)
        snap_fns = len(self.compiled_fns)
        snap_roots = len(self.root_exprs)
        snap_root_map = dict(self._root_name_to_idx)
        snap_ext = len(self.ext_mut_names)
        snap_ext_map = dict(self._ext_mut_to_id)
        snap_async = self.has_async_vm_fn
        snap_instr = self.total_instructions

        try:
            fn_id = self._compile_function_ast(fn_node, parent_ctx=None)
        except VMUnsupportedConstruct:
            del self.bytecode[snap_bc:]
            del self.str_blob[snap_str:]
            self.hot_str_slot_count = snap_hot
            del self.const_nodes[snap_consts:]
            self._const_dedup = snap_dedup
            del self.compiled_fns[snap_fns:]
            del self.root_exprs[snap_roots:]
            self._root_name_to_idx = snap_root_map
            del self.ext_mut_names[snap_ext:]
            self._ext_mut_to_id = snap_ext_map
            self.has_async_vm_fn = snap_async
            self.total_instructions = snap_instr
            self.fallback_fn_count += 1
            return None

        args_name = self.names.next_name("va")
        runner = self.vm_exec_async_name if fn_node.is_async else self.vm_exec_sync_name
        call_vm = ast.CallExpression(
            callee=ast.Identifier(runner),
            arguments=[
                ast.NumericLiteral(fn_id, hex(fn_id), True),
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

    def _add_float_or_bigint_const(self, key_kind: str, key_val: object, node: ast.Node) -> int:
        k = (key_kind, key_val)
        existing = self._const_dedup.get(k)
        if existing is not None:
            return existing
        idx = len(self.const_nodes)
        self._const_dedup[k] = idx
        self.const_nodes.append(node)
        return idx

    def _emit_int_immediate(self, ctx: _VMFunctionContext, n: int) -> None:
        if -128 <= n <= 127:
            ctx.emit("OP_IMM_I8", n)
        elif -32768 <= n <= 32767:
            ctx.emit("OP_IMM_I16", n)
        elif -2147483648 <= n <= 2147483647:
            ctx.emit("OP_IMM_I32", n)
        else:
            cidx = self._add_float_or_bigint_const("flt", float(n), ast.NumericLiteral(n, hex(n) if n >= 0 else str(n), True))
            ctx.emit("OP_CONST", cidx)

    def _emit_vm_string(self, ctx: _VMFunctionContext, text: str, force_split: bool = False) -> None:
        if ctx.is_hot:
            hot_slot = self.hot_str_slot_count
            self.hot_str_slot_count += 1
            ctx.emit("OP_STR_HOT", hot_slot, text)
            return

        should_split = (len(text) >= 4 and force_split) or (len(text) >= 8 and self.rng.random() < 0.75)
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

        fn_id = len(self.compiled_fns)
        entry_offset = len(self.bytecode)
        fn_bytes, init_rk, instr_count = self._assemble_rolling_function(fn_id, entry_offset, final_ir)

        self.bytecode.extend(fn_bytes)
        self.compiled_fns.append(_CompiledFunction(
            fn_id=fn_id,
            entry_offset=entry_offset,
            num_regs=ctx.num_regs,
            init_rk=init_rk,
            is_async=is_async,
            instruction_count=instr_count,
        ))
        self.total_instructions += instr_count
        return fn_id

    def _alloc_scope_bindings(self, ctx: _VMFunctionContext, sc: Scope, root_fn: ast.Node) -> None:
        if sc.ast_node is not None and sc.ast_node is not root_fn and isinstance(sc.ast_node, ast.FunctionNode):
            return
        for b in sc.bindings.values():
            ctx.alloc_reg(b)
        for child_sc in sc.children:
            self._alloc_scope_bindings(ctx, child_sc, root_fn)

    def _fuse_superinstructions(self, ir: List[IRItem]) -> List[IRItem]:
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

            if i + 2 < n and isinstance(ir[i + 1], _IRInstr) and isinstance(ir[i + 2], _IRInstr):
                i1, i2 = ir[i + 1], ir[i + 2]
                assert isinstance(i1, _IRInstr) and isinstance(i2, _IRInstr)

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
                if cur.op in ("OP_INC_REG_PRE", "OP_INC_REG_POST") and i1.op == "OP_POP":
                    out.append(_IRInstr("OP_INC_REG_VOID", cur.args))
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

    def _encrypt_string_at_site(self, fn_id: int, abs_ip_after_op: int, text: str) -> Tuple[int, int]:
        payload = string_to_utf16_payload(text)
        off = len(self.str_blob)
        length = len(payload)
        if off + length > 0xFFFFFF:
            raise VMUnsupportedConstruct("VM string vault exceeded 16MB u24 limit")

        site_key = (
            imul32(fn_id ^ self.str_c1, self.str_m1)
            ^ imul32(abs_ip_after_op ^ self.str_c2, self.str_m2)
            ^ self.base_master_key
        ) & 0xFFFFFFFF

        st = site_key
        enc: List[int] = []
        for j, b in enumerate(payload):
            st = (imul32(st, self.str_lcg_a) + self.str_lcg_c) & 0xFFFFFFFF
            mask = ((st >> self.str_shift) ^ (j * self.str_stride)) & 0xFF
            enc.append((b ^ mask) & 0xFF)

        st_v = site_key
        dec = []
        for j, c in enumerate(enc):
            st_v = (imul32(st_v, self.str_lcg_a) + self.str_lcg_c) & 0xFFFFFFFF
            dec.append((c ^ (((st_v >> self.str_shift) ^ (j * self.str_stride)) & 0xFF)) & 0xFF)
        assert utf16_payload_to_string(dec) == text

        self.str_blob.extend(enc)
        return off, length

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
            elif op in ("OP_IMM_I8", "OP_STR_JOIN"):
                _emit_rolling_byte(args[0] & 0xFF)
            elif op in _U16_SINGLE_OPS or op == "OP_IMM_I16":
                _emit_rolling_u16(args[0])
            elif op == "OP_IMM_I32":
                _emit_rolling_u32(args[0])
            elif op in ("OP_LOAD_UPVAL", "OP_STORE_UPVAL", "OP_CELL_GET_UPVAL", "OP_CELL_SET_UPVAL"):
                if self.swap_upval_wire:
                    _emit_rolling_u16(args[1])
                    _emit_rolling_byte(args[0] & 0xFF)
                else:
                    _emit_rolling_byte(args[0] & 0xFF)
                    _emit_rolling_u16(args[1])
            elif op == "OP_CLOSURE":
                if self.swap_closure_wire:
                    _emit_rolling_byte(args[1] & 0xFF)
                    _emit_rolling_u16(args[0])
                else:
                    _emit_rolling_u16(args[0])
                    _emit_rolling_byte(args[1] & 0xFF)
            elif op in ("OP_INC_REG_VOID", "OP_INC_REG_PRE", "OP_INC_REG_POST"):
                _emit_rolling_u16(args[0])
                _emit_rolling_byte(args[1] & 0xFF)
            elif op in ("OP_FUSED_SET_REG_IMM", "OP_FUSED_MOV_REG"):
                if self.swap_reg_imm_wire:
                    _emit_rolling_u16(args[1])
                    _emit_rolling_u16(args[0])
                else:
                    _emit_rolling_u16(args[0])
                    _emit_rolling_u16(args[1])
            elif op == "OP_FUSED_ADD_REG3":
                for pidx in self.add3_perm:
                    _emit_rolling_u16(args[pidx])
            elif op == "OP_STR":
                abs_ip_after = entry_offset + instr_start_rel + 6
                off, blen = self._encrypt_string_at_site(fn_id, abs_ip_after, args[0])
                if self.swap_str_wire:
                    _emit_rolling_u16(blen)
                    _emit_rolling_u24(off)
                else:
                    _emit_rolling_u24(off)
                    _emit_rolling_u16(blen)
            elif op in ("OP_STR_HOT", "OP_FUSED_GET_REG_PROP", "OP_FUSED_LOAD_ROOT_PROP"):
                abs_ip_after = entry_offset + instr_start_rel + 8
                off, blen = self._encrypt_string_at_site(fn_id, abs_ip_after, args[1])
                _emit_rolling_u16(args[0])
                if self.swap_str_wire:
                    _emit_rolling_u16(blen)
                    _emit_rolling_u24(off)
                else:
                    _emit_rolling_u24(off)
                    _emit_rolling_u16(blen)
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

        master_low = self.base_master_key & 0xFFFF
        for patch_pos, rk_at_branch, target_lbl, is_try_push in patches:
            target_rk = label_entry_rk[target_lbl]
            val16 = ((target_rk ^ master_low) if is_try_push else (rk_at_branch ^ target_rk)) & 0xFFFF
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

            if b.scope.kind == "module" and self._is_immutable_root_binding(b):
                ctx.emit("OP_LOAD_ROOT", self._get_root_slot(ident.name))
                return

            ctx.emit("OP_LOAD_EXT", self._get_mut_ext_id(ident.name))
            return

        if ident.name == "globalThis":
            ctx.emit("OP_LOAD_ROOT", 0)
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
                ctx.emit("OP_CONST", self._add_float_or_bigint_const("flt", expr.value, expr.clone()))
            return
        if t is ast.BigIntLiteral:
            ctx.emit("OP_CONST", self._add_float_or_bigint_const("big", expr.raw, expr.clone()))
            return
        if t is ast.StringLiteral:
            self._emit_vm_string(ctx, expr.value, force_split=False)
            return
        if t is ast.RegExpLiteral:
            ctx.emit("OP_LOAD_ROOT", 0)
            self._emit_vm_string(ctx, "RegExp", force_split=True)
            ctx.emit("OP_GET_PROP")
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
                    ctx.emit("OP_LOAD_ROOT", 0)
                    self._emit_vm_string(ctx, "String", force_split=True)
                    ctx.emit("OP_GET_PROP")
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

    def _compute_custom_checksum(self, data: List[int]) -> int:
        h = self.chk_basis & 0xFFFFFFFF
        for b in data:
            h = imul32(h ^ (b & 0xFF), self.chk_mult)
        return h & 0xFFFFFFFF

    def _build_vm_runtime_ast(
        self,
        peer_sync_vm_names: Optional[Sequence[str]] = None,
    ) -> List[ast.Node]:
        n = self.names
        bc_var = n.next_name("vmbc")
        str_var = n.next_name("vmsb")
        consts_var = n.next_name("vmc")
        roots_var = n.next_name("vmrt")
        meta_var = n.next_name("vmm")
        mkey_var = n.next_name("vmk")
        dec_str_fn = n.next_name("vmds")
        hot_cac_var = n.next_name("vmhc")
        hot_xor_var = n.next_name("vmhx")
        ext_get_fn = n.next_name("vmeg")
        ext_set_fn = n.next_name("vmes")
        unlock_fn = n.next_name("vmul")
        unlocked_flag = n.next_name("vmok")

        kw0, kw1, kw2, _ = self.pk_words
        bc_cipher = BytecodeCipher(self.rng.fork("vm_bc_cipher"), n, ext_key_word=kw0)
        enc_bc = bc_cipher.encrypt_bytecode(self.bytecode)

        str_cipher = BytecodeCipher(self.rng.fork("vm_str_cipher"), n, ext_key_word=kw1)
        enc_str = str_cipher.encrypt_bytecode(self.str_blob if self.str_blob else [0])

        expected_bc_hash = self._compute_custom_checksum(self.bytecode)

        consts_decl = ast.VariableDeclaration(
            kind="const",
            declarations=[ast.VariableDeclarator(
                id=ast.Identifier(consts_var),
                init=ast.ArrayExpression(elements=list(self.const_nodes)),
            )],
        )

        roots_decl = ast.VariableDeclaration(
            kind="const",
            declarations=[ast.VariableDeclarator(
                id=ast.Identifier(roots_var),
                init=ast.ArrayExpression(elements=list(self.root_exprs)),
            )],
        )

        master_low = self.base_master_key & 0xFFFF
        meta_entries: List[str] = []
        for fn in self.compiled_fns:
            logical_tuple = [
                fn.entry_offset ^ self.meta_pc_mask,
                fn.num_regs ^ self.meta_reg_mask,
                fn.init_rk ^ master_low,
                self.rng.randint(0x100, 0x7FFF),
            ]
            permuted = [0, 0, 0, 0]
            for logical_idx, phys_idx in enumerate(self.meta_perm):
                permuted[phys_idx] = logical_tuple[logical_idx]
            meta_entries.append("[" + ",".join(hex(x) for x in permuted) + "]")
        meta_entries_js = ",".join(meta_entries)

        ext_bridge_js = ""
        if self.ext_mut_names:
            p_i = n.next_name("i")
            p_v = n.next_name("v")
            g_cases = "".join(f"case {idx}:return {nm};" for idx, nm in enumerate(self.ext_mut_names))
            s_cases = "".join(f"case {idx}:return({nm}={p_v});" for idx, nm in enumerate(self.ext_mut_names))
            ext_bridge_js = (
                f"function {ext_get_fn}({p_i}){{switch({p_i}){{{g_cases}}}}}"
                f"function {ext_set_fn}({p_i},{p_v}){{switch({p_i}){{{s_cases}}}}}"
            )

        d_fid = n.next_name("f")
        d_ip = n.next_name("p")
        d_off = n.next_name("o")
        d_len = n.next_name("l")
        d_hot = n.next_name("h")
        d_st = n.next_name("s")
        d_arr = n.next_name("a")
        d_j = n.next_name("j")
        d_out = n.next_name("u")
        d_cached = n.next_name("c")

        hot_mask_salt = self.rng.randint(0x1357, 0x7FFF)
        hot_lookup_js = ""
        hot_store_js = ""
        if self.hot_str_slot_count > 0:
            hot_lookup_js = (
                f"if({d_hot}>=0){{const {d_cached}={hot_cac_var}[{d_hot}];"
                f"if({d_cached}!==void 0){{let {d_out}=\"\";"
                f"for(let {d_j}=0;{d_j}<{d_cached}.length;{d_j}++){d_out}+=String.fromCharCode({d_cached}[{d_j}]^{hot_xor_var});"
                f"return {d_out};}}}}"
            )
            hot_store_js = (
                f"if({d_hot}>=0){{const {d_cached}=new Uint16Array({d_out}.length);"
                f"for(let {d_j}=0;{d_j}<{d_out}.length;{d_j}++){d_cached}[{d_j}]={d_out}.charCodeAt({d_j})^{hot_xor_var};"
                f"{hot_cac_var}[{d_hot}]={d_cached};}}"
            )

        str_fn_js = (
            f"function {dec_str_fn}({d_fid},{d_ip},{d_off},{d_len},{d_hot}){{"
            f"{hot_lookup_js}"
            f"let {d_st}=((Math.imul({d_fid}^{split_const_js(self.rng, self.str_c1)},{split_const_js(self.rng, self.str_m1)})>>>0)^"
            f"(Math.imul({d_ip}^{split_const_js(self.rng, self.str_c2)},{split_const_js(self.rng, self.str_m2)})>>>0)^{mkey_var})>>>0;"
            f"const {d_arr}=new Uint8Array({d_len});"
            f"for(let {d_j}=0;{d_j}<{d_len};{d_j}++){{"
            f"{d_st}=(Math.imul({d_st},{split_const_js(self.rng, self.str_lcg_a)})+{split_const_js(self.rng, self.str_lcg_c)})>>>0;"
            f"{d_arr}[{d_j}]=({str_var}[{d_off}+{d_j}]^((({d_st}>>>{self.str_shift})^({d_j}*{self.str_stride}))&255))&255;}}"
            f"let {d_out}=\"\";"
            f"if({d_arr}[0]===0){{for(let {d_j}=1;{d_j}<{d_len};{d_j}++){d_out}+=String.fromCharCode({d_arr}[{d_j}]);}}"
            f"else{{for(let {d_j}=1;{d_j}<{d_len};{d_j}+=2){d_out}+=String.fromCharCode({d_arr}[{d_j}]|({d_arr}[{d_j}+1]<<8));}}"
            f"{hot_store_js}"
            f"return {d_out};}}"
        )

        lazy_unlock_call = f"if(!{unlocked_flag}){unlock_fn}();" if self.pack_key is not None else ""

        sync_vm_js = self._emit_vm_interpreter_js(
            fn_name=self.vm_exec_sync_name,
            is_async=False,
            bc_var=bc_var,
            consts_var=consts_var,
            roots_var=roots_var,
            meta_var=meta_var,
            mkey_var=mkey_var,
            dec_str_fn=dec_str_fn,
            ext_get_fn=ext_get_fn,
            ext_set_fn=ext_set_fn,
            lazy_unlock_call=lazy_unlock_call,
        )
        async_vm_js = ""
        if self.has_async_vm_fn:
            async_vm_js = self._emit_vm_interpreter_js(
                fn_name=self.vm_exec_async_name,
                is_async=True,
                bc_var=bc_var,
                consts_var=consts_var,
                roots_var=roots_var,
                meta_var=meta_var,
                mkey_var=mkey_var,
                dec_str_fn=dec_str_fn,
                ext_get_fn=ext_get_fn,
                ext_set_fn=ext_set_fn,
                lazy_unlock_call=lazy_unlock_call,
            )

        def _masked_str_js(s: str) -> str:
            mk = self.rng.randint(0x13, 0xEF)
            arr = ",".join(hex(ord(ch) ^ mk) for ch in s)
            p_ch = n.next_name("mc")
            return f"[{arr}].map({p_ch}=>String.fromCharCode({p_ch}^{hex(mk)})).join(\"\")"

        v_ch = n.next_name("ch")
        v_ci = n.next_name("ci")
        v_ab = n.next_name("ab")
        v_ts = n.next_name("ts")
        v_hk = n.next_name("hk")
        v_pr = n.next_name("pr")
        v_nt = n.next_name("nt")

        all_sync_vms = list(peer_sync_vm_names) if peer_sync_vm_names else [self.vm_exec_sync_name]
        ts_join_expr = "+".join(f"Function.prototype.toString.call({vm_nm})" for vm_nm in all_sync_vms)

        if self.anti_beautify:
            ab_setup_js = (
                f"const {v_ts}={ts_join_expr},"
                f"{v_ab}=Math.imul((({v_ts}.length>>>8)!==0)&((({v_ts}.indexOf(\"\\n\")+1)|({v_ts}.indexOf(\"\\r\")+1))!==0),"
                f"{split_const_js(self.rng, self.ab_mult)})>>>0;"
            )
        else:
            ab_setup_js = f"const {v_ab}=0;"

        proto_expr = _masked_str_js("prototype")
        native_expr = _masked_str_js("native")
        hk_setup_js = (
            f"const {v_pr}={proto_expr},{v_nt}={native_expr},"
            f"{v_hk}=Math.imul((((String.fromCharCode.length^1)|(Math.imul.length^2)|"
            f"(Function.prototype.call.length^1)|(Array.prototype.push.length^1)|"
            f"({v_pr} in String.fromCharCode)|({v_pr} in Math.imul)|"
            f"({v_pr} in Function.prototype.call)|({v_pr} in Array.prototype.push)|"
            f"(Function.prototype.toString.call(String.fromCharCode).indexOf({v_nt})<0)|"
            f"(Function.prototype.toString.call(Math.imul).indexOf({v_nt})<0))!==0)&1,"
            f"{split_const_js(self.rng, self.hk_mult)})>>>0;"
        )
        ig_setup_js, v_ig = build_ident_keybind_js(
            self.rng,
            n,
            [self.vm_exec_sync_name, dec_str_fn],
            num_sentinel_props=3,
        )

        masked_base_master = (self.base_master_key ^ kw2) & 0xFFFFFFFF

        if self.pack_key is None:
            bc_dec_js = bc_cipher.build_decryptor_js(bc_var, enc_bc, ext_key_word_expr=None, declare_let=True)
            str_dec_js = str_cipher.build_decryptor_js(str_var, enc_str, ext_key_word_expr=None, declare_let=True)
            hot_decl_js = (
                f"const {hot_cac_var}=[],{hot_xor_var}=({mkey_var}&32767)^{hex(hot_mask_salt)};"
                if self.hot_str_slot_count > 0 else ""
            )
            init_js = (
                f"let {mkey_var}=0;"
                f"{{{ig_setup_js}let {v_ch}={split_const_js(self.rng, self.chk_basis)};"
                f"for(let {v_ci}=0;{v_ci}<{bc_var}.length;{v_ci}++)"
                f"{v_ch}=Math.imul({v_ch}^{bc_var}[{v_ci}],{split_const_js(self.rng, self.chk_mult)})>>>0;"
                f"{ab_setup_js}{hk_setup_js}"
                f"{mkey_var}=({split_const_js(self.rng, masked_base_master)}^({v_ch}^{split_const_js(self.rng, expected_bc_hash)})^{v_ab}^{v_hk}^{v_ig})>>>0;}}"
                f"{hot_decl_js}"
                f"const {meta_var}=[{meta_entries_js}];"
            )
            stmts: List[ast.Node] = []
            stmts.extend(parse_js(bc_dec_js + str_dec_js, "<l5_v3_dec>").body)
            stmts.append(consts_decl)
            stmts.append(roots_decl)
            stmts.extend(parse_js(sync_vm_js + async_vm_js + init_js + ext_bridge_js + str_fn_js, "<l5_v3_core>").body)
            return stmts

        kw_arr = n.next_name("kw")
        v_raw_k = n.next_name("rk")
        prop_expr = _masked_str_js(self.key_prop)
        gk_expr = _masked_str_js("__CO_KEY")
        world_lookup_js = ""
        if self.mc_server_ns_ident is not None:
            w_expr = _masked_str_js("world")
            gdp_expr = _masked_str_js("getDynamicProperty")
            world_lookup_js = (
                f"if(!{v_raw_k}){{try{{{v_raw_k}={self.mc_server_ns_ident}[{w_expr}]?.[{gdp_expr}]?.({prop_expr});}}catch{{}}}}"
            )

        kdf_js = emit_pack_key_kdf_js(
            names=n,
            rng=self.rng,
            out_words_var=kw_arr,
            key_expr_js=f"{v_raw_k}??\"\"",
            salt_u32=self.pk_salt,
            mix_m1=self.pk_m1,
            mix_m2=self.pk_m2,
        )
        bc_dec_lazy = bc_cipher.build_decryptor_js(bc_var, enc_bc, ext_key_word_expr=f"{kw_arr}[0]", declare_let=False)
        str_dec_lazy = str_cipher.build_decryptor_js(str_var, enc_str, ext_key_word_expr=f"{kw_arr}[1]", declare_let=False)

        hot_vars_decl = f", {hot_cac_var}=[], {hot_xor_var}=0" if self.hot_str_slot_count > 0 else ""
        hot_vars_init = f"{hot_xor_var}=({mkey_var}&32767)^{hex(hot_mask_salt)};" if self.hot_str_slot_count > 0 else ""

        lazy_init_js = (
            f"let {bc_var},{str_var},{mkey_var}=0,{unlocked_flag}=!1{hot_vars_decl};"
            f"const {meta_var}=[{meta_entries_js}];"
            f"function {unlock_fn}(){{"
            f"let {v_raw_k}=globalThis[{gk_expr}];"
            f"{world_lookup_js}"
            f"if(!{v_raw_k})return;"
            f"{kdf_js}"
            f"{bc_dec_lazy}{str_dec_lazy}"
            f"{ig_setup_js}"
            f"let {v_ch}={split_const_js(self.rng, self.chk_basis)};"
            f"for(let {v_ci}=0;{v_ci}<{bc_var}.length;{v_ci}++)"
            f"{v_ch}=Math.imul({v_ch}^{bc_var}[{v_ci}],{split_const_js(self.rng, self.chk_mult)})>>>0;"
            f"{ab_setup_js}{hk_setup_js}"
            f"{mkey_var}=({split_const_js(self.rng, masked_base_master)}^{kw_arr}[2]^({v_ch}^{split_const_js(self.rng, expected_bc_hash)})^{v_ab}^{v_hk}^{v_ig})>>>0;"
            f"{hot_vars_init}"
            f"{unlocked_flag}=!0;"
            f"}}"
        )
        stmts = [consts_decl, roots_decl]
        stmts.extend(parse_js(sync_vm_js + async_vm_js + lazy_init_js + ext_bridge_js + str_fn_js, "<l5_v3_keylock>").body)
        return stmts

    def _emit_vm_interpreter_js(
        self,
        fn_name: str,
        is_async: bool,
        bc_var: str,
        consts_var: str,
        roots_var: str,
        meta_var: str,
        mkey_var: str,
        dec_str_fn: str,
        ext_get_fn: str,
        ext_set_fn: str,
        lazy_unlock_call: str,
    ) -> str:
        n = self.names
        p_fid = n.next_name("f")
        p_ths = n.next_name("t")
        p_arg = n.next_name("a")
        p_env = n.next_name("e")

        v_mt = n.next_name("m")
        v_bp = n.next_name("b")
        v_pc = n.next_name("p")
        v_rk = n.next_name("q")
        v_rg = n.next_name("r")
        v_ev = n.next_name("v")
        v_st = n.next_name("s")
        v_tr = n.next_name("y")
        v_op = n.next_name("o")
        v_er = n.next_name("z")
        v_nb = n.next_name("nb")
        v_nu = n.next_name("nu")
        v_n3 = n.next_name("nw")
        v_n4 = n.next_name("nl")
        v_rw = n.next_name("nr")
        v_x = n.next_name("x")
        v_y = n.next_name("w")
        v_k = n.next_name("k")
        v_c = n.next_name("c")
        v_d = n.next_name("d")
        v_u = n.next_name("u")

        nb_js = (
            f"const {v_nb}=()=>{{let {v_x}={bc_var}[{v_pc}];"
            f"{self.byte_circuit.emit_decode_statements_js(v_x, v_rk, v_pc)}"
            f"{self.rk_stepper.emit_step_js(v_rk, v_x, v_pc)}"
            f"{v_pc}++;return {v_x};}};"
        )
        if self.little_endian:
            readers_js = (
                f"const {v_nu}=()=>{{const {v_x}={v_nb}();return {v_x}|({v_nb}()<<8);}};"
                f"const {v_n3}=()=>{{const {v_x}={v_nb}(),{v_y}={v_nb}();return {v_x}|({v_y}<<8)|({v_nb}()<<16);}};"
                f"const {v_n4}=()=>{{const {v_x}={v_nb}(),{v_y}={v_nb}(),{v_k}={v_nb}();return({v_x}|({v_y}<<8)|({v_k}<<16)|({v_nb}()<<24))|0;}};"
                f"const {v_rw}=()=>{{const {v_x}={bc_var}[{v_pc}]|({bc_var}[{v_pc}+1]<<8);{v_pc}+=2;return {v_x};}};"
            )
        else:
            readers_js = (
                f"const {v_nu}=()=>{{const {v_x}={v_nb}();return({v_x}<<8)|{v_nb}();}};"
                f"const {v_n3}=()=>{{const {v_x}={v_nb}(),{v_y}={v_nb}();return({v_x}<<16)|({v_y}<<8)|{v_nb}();}};"
                f"const {v_n4}=()=>{{const {v_x}={v_nb}(),{v_y}={v_nb}(),{v_k}={v_nb}();return(({v_x}<<24)|({v_y}<<16)|({v_k}<<8)|{v_nb}())|0;}};"
                f"const {v_rw}=()=>{{const {v_x}=({bc_var}[{v_pc}]<<8)|{bc_var}[{v_pc}+1];{v_pc}+=2;return {v_x};}};"
            )

        env_rg = self.env_perm[0]
        env_par = self.env_perm[1]
        try_pc = self.try_perm[0]
        try_sp = self.try_perm[1]
        try_rk = self.try_perm[2]

        vnames = {
            "p_fid": p_fid, "p_ths": p_ths, "p_arg": p_arg, "p_env": p_env,
            "bp": v_bp, "pc": v_pc, "rk": v_rk, "rg": v_rg, "ev": v_ev,
            "st": v_st, "tr": v_tr, "nb": v_nb, "nu": v_nu, "n3": v_n3, "n4": v_n4, "rw": v_rw,
            "x": v_x, "y": v_y, "k": v_k, "c": v_c, "d": v_d, "u": v_u,
            "consts": consts_var, "roots": roots_var, "dec_str": dec_str_fn,
            "ext_get": ext_get_fn, "ext_set": ext_set_fn,
            "env_rg": str(env_rg), "env_par": str(env_par),
            "try_pc": str(try_pc), "try_sp": str(try_sp), "try_rk": str(try_rk),
        }

        case_blocks: List[str] = []
        for op_name in ALL_OPCODES:
            if op_name in ("OP_LOAD_EXT", "OP_STORE_EXT") and not self.ext_mut_names:
                continue
            if op_name == "OP_AWAIT" and not is_async:
                continue
            for variant_idx, raw_byte in enumerate(self.op_aliases[op_name]):
                lbl = self._disp_label(raw_byte)
                body_js = self._render_polymorphic_handler(op_name, variant_idx, vnames)
                case_blocks.append(f"case {lbl}:{body_js}")

        for idx, dec_byte in enumerate(self.decoy_op_bytes):
            lbl = self._disp_label(dec_byte)
            case_blocks.append(
                self._make_decoy_opcode_case(lbl, idx, v_st, v_rg, v_rk, v_pc, v_bp, v_nb, v_nu, v_x, v_y)
            )

        self.rng.shuffle(case_blocks)
        case_blocks.append("default:throw 0;")

        m_pc = self.meta_perm[0]
        m_rg = self.meta_perm[1]
        m_rk = self.meta_perm[2]

        env_init_elems = ["", ""]
        env_init_elems[env_rg] = v_rg
        env_init_elems[env_par] = p_env
        env_init_js = f"[{env_init_elems[0]},{env_init_elems[1]}]"

        async_kw = "async " if is_async else ""
        return (
            f"{async_kw}function {fn_name}({p_fid},{p_ths},{p_arg},{p_env}){{"
            f"{lazy_unlock_call}"
            f"const {v_mt}={meta_var}[{p_fid}],{v_bp}={v_mt}[{m_pc}]^{hex(self.meta_pc_mask)},{v_st}=[],{v_tr}=[];"
            f"let {v_pc}={v_bp},{v_rk}=({v_mt}[{m_rk}]^({mkey_var}&65535))&65535,{v_rg}=new Array({v_mt}[{m_rg}]^{hex(self.meta_reg_mask)});"
            f"const {v_ev}={env_init_js};"
            f"{nb_js}{readers_js}"
            f"for(;;){{try{{for(;;){{const {v_op}=(Math.imul({v_nb}(),{self.disp_odd})+{self.disp_add})&255;"
            f"switch({v_op}){{{''.join(case_blocks)}}}}}}}"
            f"catch({v_er}){{if(!{v_tr}.length)throw {v_er};"
            f"const {v_x}={v_tr}.pop();{v_st}.length={v_x}[{try_sp}];{v_st}.push({v_er});"
            f"{v_pc}={v_x}[{try_pc}];{v_rk}=({v_x}[{try_rk}]^({mkey_var}&65535))&65535;}}}}"
            f"}}"
        )

    def _render_polymorphic_handler(self, op_name: str, variant: int, v: Dict[str, str]) -> str:
        st, rg, ev, rk, pc, bp = v["st"], v["rg"], v["ev"], v["rk"], v["pc"], v["bp"]
        nb, nu, n3, n4, rw = v["nb"], v["nu"], v["n3"], v["n4"], v["rw"]
        x, y, k, c, d, u = v["x"], v["y"], v["k"], v["c"], v["d"], v["u"]
        env_rg, env_par = v["env_rg"], v["env_par"]
        consts, roots, dec_str = v["consts"], v["roots"], v["dec_str"]
        ext_get, ext_set = v["ext_get"], v["ext_set"]
        p_fid, p_ths, p_arg, p_env = v["p_fid"], v["p_ths"], v["p_arg"], v["p_env"]

        def _push_js(expr: str, mode: int) -> str:
            m = mode % 3
            if m == 0:
                return f"{st}.push({expr});"
            if m == 1:
                return f"{st}[{st}.length]={expr};"
            return f"{{const {u}={st}.length;{st}[{u}]={expr};}}"

        noise = f"void({rk}^{pc});" if self.rng.random() < 0.28 else ""

        if op_name == "OP_UNDEF":
            expr = ("void 0", "[][0]", "void 1")[variant % 3]
            return f"{noise}{_push_js(expr, variant)}break;"
        if op_name == "OP_NULL":
            return f"{noise}{_push_js('null', variant)}break;"
        if op_name == "OP_TRUE":
            expr = ("!0", "!!1", f"(({rk}|1)!==0)")[variant % 3]
            return f"{noise}{_push_js(expr, variant)}break;"
        if op_name == "OP_FALSE":
            expr = ("!1", "!true", f"(({rk}&0)!==0)")[variant % 3]
            return f"{noise}{_push_js(expr, variant)}break;"
        if op_name == "OP_THIS":
            return f"{_push_js(v['p_ths'], variant)}break;"
        if op_name == "OP_POP":
            if variant % 3 == 0:
                return f"{noise}{st}.pop();break;"
            if variant % 3 == 1:
                return f"{noise}{st}.length-=1;break;"
            return f"{noise}{st}.splice({st}.length-1,1);break;"
        if op_name == "OP_DUP":
            return f"{noise}{_push_js(f'{st}[{st}.length-1]', variant)}break;"
        if op_name == "OP_DUP2":
            return f"{{const {x}={st}.length;{st}.push({st}[{x}-2],{st}[{x}-1]);break;}}"
        if op_name == "OP_SWAP":
            return f"{{const {x}={st}.length-1,{y}={st}[{x}];{st}[{x}]={st}[{x}-1];{st}[{x}-1]={y};break;}}"

        if op_name == "OP_IMM_I8":
            return f"{noise}{_push_js(f'({nb}()<<24)>>24', variant)}break;"
        if op_name == "OP_IMM_I16":
            return f"{noise}{_push_js(f'({nu}()<<16)>>16', variant)}break;"
        if op_name == "OP_IMM_I32":
            return f"{_push_js(f'{n4}()', variant)}break;"
        if op_name == "OP_CONST":
            return f"{_push_js(f'{consts}[{nu}()]', variant)}break;"

        if op_name == "OP_STR":
            read_str = f"const {y}={nu}(),{x}={n3}();" if self.swap_str_wire else f"const {x}={n3}(),{y}={nu}();"
            return f"{{{read_str}{_push_js(f'{dec_str}({p_fid},{pc},{x},{y},-1)', variant)}break;}}"
        if op_name == "OP_STR_HOT":
            read_str = f"const {c}={nu}(),{y}={nu}(),{x}={n3}();" if self.swap_str_wire else f"const {c}={nu}(),{x}={n3}(),{y}={nu}();"
            return f"{{{read_str}{_push_js(f'{dec_str}({p_fid},{pc},{x},{y},{c})', variant)}break;}}"
        if op_name == "OP_STR_JOIN":
            empty_q = '""'
            if variant % 2 == 0:
                return f"{{const {c}={nb}(),{y}={st}.splice({st}.length-{c},{c});{_push_js(f'{y}.join({empty_q})', variant)}break;}}"
            return f"{{let {c}={nb}(),{y}={empty_q};while({c}-->0){y}={st}.pop()+{y};{_push_js(y, variant)}break;}}"

        if op_name == "OP_LOAD_LOCAL":
            src_arr = rg if (variant % 2 == 0) else f"{ev}[{env_rg}]"
            return f"{noise}{_push_js(f'{src_arr}[{nu}()]', variant)}break;"
        if op_name == "OP_STORE_LOCAL":
            dst_arr = rg if (variant % 2 == 0) else f"{ev}[{env_rg}]"
            if variant % 3 == 2:
                return f"{{const {c}={nu}(),{x}={st}[{st}.length-1];{st}.length--;{dst_arr}[{c}]={x};break;}}"
            return f"{noise}{dst_arr}[{nu}()]={st}.pop();break;"

        if op_name == "OP_CELL_NEW":
            return f"{rg}[{nu}()]=[void 0];break;"
        if op_name == "OP_CELL_GET_LOCAL":
            return f"{_push_js(f'{rg}[{nu}()][0]', variant)}break;"
        if op_name == "OP_CELL_SET_LOCAL":
            return f"{rg}[{nu}()][0]={st}.pop();break;"
        if op_name == "OP_CELL_REBOX":
            return f"{{const {c}={nu}();{rg}[{c}]=[{rg}[{c}][0]];break;}}"

        if op_name in ("OP_LOAD_UPVAL", "OP_STORE_UPVAL", "OP_CELL_GET_UPVAL", "OP_CELL_SET_UPVAL"):
            read_uv = f"const {c}={nu}();let {d}={nb}()" if self.swap_upval_wire else f"let {d}={nb}();const {c}={nu}()"
            walk_uv = f"let {u}={ev};while({d}-->0){u}={u}[{env_par}];"
            if op_name == "OP_LOAD_UPVAL":
                return f"{{{read_uv};{walk_uv}{_push_js(f'{u}[{env_rg}][{c}]', variant)}break;}}"
            if op_name == "OP_STORE_UPVAL":
                return f"{{{read_uv};{walk_uv}{u}[{env_rg}][{c}]={st}.pop();break;}}"
            if op_name == "OP_CELL_GET_UPVAL":
                return f"{{{read_uv};{walk_uv}{_push_js(f'{u}[{env_rg}][{c}][0]', variant)}break;}}"
            return f"{{{read_uv};{walk_uv}{u}[{env_rg}][{c}][0]={st}.pop();break;}}"

        if op_name == "OP_LOAD_ROOT":
            return f"{noise}{_push_js(f'{roots}[{nu}()]', variant)}break;"
        if op_name == "OP_LOAD_EXT":
            return f"{_push_js(f'{ext_get}({nu}())', variant)}break;"
        if op_name == "OP_STORE_EXT":
            return f"{ext_set}({nu}(),{st}.pop());break;"
        if op_name == "OP_GET_ARG":
            return f"{_push_js(f'{p_arg}[{nu}()]', variant)}break;"
        if op_name == "OP_REST_ARGS":
            return f"{_push_js(f'{p_arg}.slice({nu}())', variant)}break;"

        if op_name == "OP_ARRAY":
            return f"{{const {c}={nu}();{_push_js(f'{c}?{st}.splice({st}.length-{c},{c}):[]', variant)}break;}}"
        if op_name == "OP_ARRAY_PUSH":
            return f"{{const {y}={st}.pop();{st}[{st}.length-1].push({y});break;}}"
        if op_name == "OP_ARRAY_HOLE":
            return f"{st}[{st}.length-1].length++;break;"
        if op_name == "OP_ARRAY_SPREAD":
            return f"{{const {y}={st}.pop(),{x}={st}[{st}.length-1];for(const {k} of {y}){x}.push({k});break;}}"
        if op_name == "OP_OBJECT":
            return f"{_push_js('{}', variant)}break;"
        if op_name == "OP_DEFINE_PROP":
            return (
                f"{{const {y}={st}.pop(),{k}={st}.pop(),{x}={st}[{st}.length-1];"
                f"Object.defineProperty({x},{k},{{value:{y},enumerable:!0,configurable:!0,writable:!0}});break;}}"
            )
        if op_name == "OP_OBJECT_SPREAD":
            return f"{{const {y}={st}.pop();Object.assign({st}[{st}.length-1],{y});break;}}"
        if op_name == "OP_GET_PROP":
            if variant % 2 == 1:
                return f"{{const {d}={st}.length-2;{st}[{d}]={st}[{d}][{st}[{d}+1]];{st}.length={d}+1;break;}}"
            return f"{{const {k}={st}.pop(),{x}={st}.pop();{_push_js(f'{x}[{k}]', variant)}break;}}"
        if op_name == "OP_SET_PROP":
            if variant % 2 == 1:
                return f"{{const {d}={st}.length-3;{st}[{d}]=({st}[{d}][{st}[{d}+1]]={st}[{d}+2]);{st}.length={d}+1;break;}}"
            return f"{{const {y}={st}.pop(),{k}={st}.pop(),{x}={st}.pop();{_push_js(f'{x}[{k}]={y}', variant)}break;}}"
        if op_name == "OP_DELETE_PROP":
            return f"{{const {k}={st}.pop(),{x}={st}.pop();{_push_js(f'delete {x}[{k}]', variant)}break;}}"

        if op_name in _OPCODE_TO_JS_BIN:
            js_op = _OPCODE_TO_JS_BIN[op_name]
            sep = " " if js_op in ("in", "instanceof") else ""
            if variant % 3 == 0:
                return f"{{{noise}const {y}={st}.pop();{st}[{st}.length-1]=({st}[{st}.length-1]{sep}{js_op}{sep}{y});break;}}"
            if variant % 3 == 1:
                return f"{{{noise}const {d}={st}.length-2;{st}[{d}]=({st}[{d}]{sep}{js_op}{sep}{st}[{d}+1]);{st}.length={d}+1;break;}}"
            return f"{{{noise}const {y}={st}.pop(),{x}={st}.pop();{_push_js(f'({x}{sep}{js_op}{sep}{y})', variant)}break;}}"

        if op_name == "OP_NEG":
            return f"{st}[{st}.length-1]=-{st}[{st}.length-1];break;"
        if op_name == "OP_POS":
            return f"{st}[{st}.length-1]=+{st}[{st}.length-1];break;"
        if op_name == "OP_NOT":
            return f"{st}[{st}.length-1]=!{st}[{st}.length-1];break;"
        if op_name == "OP_BNOT":
            return f"{st}[{st}.length-1]=~{st}[{st}.length-1];break;"
        if op_name == "OP_TYPEOF":
            return f"{st}[{st}.length-1]=typeof {st}[{st}.length-1];break;"
        if op_name == "OP_VOID":
            return f"{st}[{st}.length-1]=void 0;break;"

        if op_name == "OP_CALL":
            return (
                f"{{const {c}={nu}(),{y}={c}?{st}.splice({st}.length-{c},{c}):[],{x}={st}.pop();"
                f"{_push_js(f'{x}(...{y})', variant)}break;}}"
            )
        if op_name == "OP_CALL_ARR":
            return f"{{const {y}={st}.pop(),{x}={st}.pop();{_push_js(f'{x}(...{y})', variant)}break;}}"
        if op_name == "OP_CALL_METHOD":
            return (
                f"{{const {c}={nu}(),{y}={c}?{st}.splice({st}.length-{c},{c}):[],{k}={st}.pop(),{x}={st}.pop();"
                f"{_push_js(f'{x}[{k}](...{y})', variant)}break;}}"
            )
        if op_name == "OP_CALL_METHOD_ARR":
            return f"{{const {y}={st}.pop(),{k}={st}.pop(),{x}={st}.pop();{_push_js(f'{x}[{k}](...{y})', variant)}break;}}"
        if op_name == "OP_NEW":
            return (
                f"{{const {c}={nu}(),{y}={c}?{st}.splice({st}.length-{c},{c}):[],{x}={st}.pop();"
                f"{_push_js(f'new {x}(...{y})', variant)}break;}}"
            )
        if op_name == "OP_NEW_ARR":
            return f"{{const {y}={st}.pop(),{x}={st}.pop();{_push_js(f'new {x}(...{y})', variant)}break;}}"

        if op_name == "OP_CLOSURE":
            read_cl = f"const {d}={nb}(),{c}={nu}()" if self.swap_closure_wire else f"const {c}={nu}(),{d}={nb}()"
            cap_elems = ["", ""]
            cap_elems[int(env_rg)] = f"{rg}.slice()"
            cap_elems[int(env_par)] = p_env
            cap_js = f"[{cap_elems[0]},{cap_elems[1]}]"
            async_fn_expr = (
                f"({d}&1)?((...{y})=>{self.vm_exec_async_name}({c},{p_ths},{y},{u})):(function(...{y}){{return {self.vm_exec_async_name}({c},this,{y},{u});}})"
            )
            sync_fn_expr = (
                f"({d}&1)?((...{y})=>{self.vm_exec_sync_name}({c},{p_ths},{y},{u})):(function(...{y}){{return {self.vm_exec_sync_name}({c},this,{y},{u});}})"
            )
            async_branch = f"if({d}&2){_push_js(async_fn_expr, variant)}else " if self.has_async_vm_fn else ""
            sync_branch = _push_js(sync_fn_expr, variant)
            return f"{{{read_cl},{u}={cap_js};{async_branch}{sync_branch}break;}}"

        read_br = f"const {d}={rw}(),{c}={nu}();" if self.swap_branch_wire else f"const {c}={nu}(),{d}={rw}();"
        if op_name == "OP_JMP":
            return f"{{{read_br}{rk}^={d};{pc}={bp}+{c};break;}}"
        if op_name == "OP_JMP_FALSE":
            if variant % 2 == 1:
                return f"{{{read_br}const {x}={st}[{st}.length-1];{st}.length--;if(!{x}){{{rk}^={d};{pc}={bp}+{c};}}break;}}"
            return f"{{{read_br}if(!{st}.pop()){{{rk}^={d};{pc}={bp}+{c};}}break;}}"
        if op_name == "OP_JMP_TRUE":
            return f"{{{read_br}if({st}.pop()){{{rk}^={d};{pc}={bp}+{c};}}break;}}"
        if op_name == "OP_JMP_NULLISH":
            return f"{{{read_br}const {x}={st}.pop();if({x}===null||{x}===void 0){{{rk}^={d};{pc}={bp}+{c};}}break;}}"
        if op_name == "OP_JMP_UNDEF":
            return f"{{{read_br}if({st}.pop()===void 0){{{rk}^={d};{pc}={bp}+{c};}}break;}}"

        if op_name == "OP_GET_ITER":
            return f"{st}[{st}.length-1]={st}[{st}.length-1][Symbol.iterator]();break;"
        if op_name == "OP_ITER_NEXT":
            return (
                f"{{{read_br}const {x}={st}[{st}.length-1].next();"
                f"if({x}.done){{{rk}^={d};{pc}={bp}+{c};}}else {_push_js(f'{x}.value', variant)}break;}}"
            )
        if op_name == "OP_ITER_REST":
            return (
                f"{{const {x}={st}.pop(),{y}=[];"
                f"for(;;){{const {k}={x}.next();if({k}.done)break;{y}.push({k}.value);}}"
                f"{_push_js(y, variant)}break;}}"
            )
        if op_name == "OP_OBJ_REST":
            return (
                f"{{const {c}={nu}(),{k}=new Set({c}?{st}.splice({st}.length-{c},{c}).map(String):[]),{x}={st}.pop(),{y}={{}};"
                f"if({x}!=null){{for(const {d} of Object.keys({x}))if(!{k}.has({d})){y}[{d}]={x}[{d}];}}"
                f"{_push_js(y, variant)}break;}}"
            )
        if op_name == "OP_FOR_IN_KEYS":
            return f"{{const {x}={st}.pop(),{y}=[];for(const {k} in {x}){y}.push({k});{_push_js(y, variant)}break;}}"

        if op_name == "OP_TRY_PUSH":
            tr_elems = ["", "", ""]
            tr_elems[int(v["try_pc"])] = f"{bp}+{c}"
            tr_elems[int(v["try_sp"])] = f"{st}.length"
            tr_elems[int(v["try_rk"])] = d
            return f"{{{read_br}{v['tr']}.push([{tr_elems[0]},{tr_elems[1]},{tr_elems[2]}]);break;}}"
        if op_name == "OP_TRY_POP":
            return f"{v['tr']}.pop();break;"
        if op_name == "OP_THROW":
            return f"throw {st}.pop();"
        if op_name == "OP_AWAIT":
            return f"{st}[{st}.length-1]=await {st}[{st}.length-1];break;"
        if op_name == "OP_RET":
            if variant % 2 == 1:
                return f"{{const {x}={st}[{st}.length-1];{st}.length=0;return {x};}}"
            return f"return {st}.pop();"

        if op_name == "OP_INC_REG_VOID":
            return f"{{const {c}={nu}(),{d}=({nb}()<<24)>>24;{rg}[{c}]=+{rg}[{c}]+{d};break;}}"
        if op_name == "OP_INC_REG_PRE":
            return f"{{const {c}={nu}(),{d}=({nb}()<<24)>>24;{_push_js(f'{rg}[{c}]=+{rg}[{c}]+{d}', variant)}break;}}"
        if op_name == "OP_INC_REG_POST":
            return f"{{const {c}={nu}(),{d}=({nb}()<<24)>>24,{x}=+{rg}[{c}];{rg}[{c}]={x}+{d};{_push_js(x, variant)}break;}}"

        if op_name == "OP_FUSED_SET_REG_IMM":
            if self.swap_reg_imm_wire:
                return f"{{const {x}=({nu}()<<16)>>16,{c}={nu}();{rg}[{c}]={x};break;}}"
            return f"{{const {c}={nu}();{rg}[{c}]=({nu}()<<16)>>16;break;}}"

        if op_name == "OP_FUSED_MOV_REG":
            if self.swap_reg_imm_wire:
                return f"{{const {x}={nu}(),{c}={nu}();{rg}[{c}]={rg}[{x}];break;}}"
            return f"{{const {c}={nu}();{rg}[{c}]={rg}[{nu}()];break;}}"

        if op_name == "OP_FUSED_ADD_REG3":
            vars3 = [c, x, y]
            reads = [f"{vars3[pidx]}={nu}()" for pidx in self.add3_perm]
            return f"{{const {','.join(reads)};{rg}[{c}]={rg}[{x}]+{rg}[{y}];break;}}"

        if op_name == "OP_FUSED_REG_LT_REG_JMPF":
            return f"{{const {x}={nu}(),{y}={nu}();{read_br}if(!({rg}[{x}]<{rg}[{y}])){{{rk}^={d};{pc}={bp}+{c};}}break;}}"
        if op_name == "OP_FUSED_REG_LT_IMM_JMPF":
            return f"{{const {x}={nu}(),{y}=({nu}()<<16)>>16;{read_br}if(!({rg}[{x}]<{y})){{{rk}^={d};{pc}={bp}+{c};}}break;}}"

        if op_name == "OP_FUSED_GET_REG_PROP":
            read_s = f"const {c}={nu}(),{y}={nu}(),{x}={n3}();" if self.swap_str_wire else f"const {c}={nu}(),{x}={n3}(),{y}={nu}();"
            return f"{{{read_s}{_push_js(f'{rg}[{c}][{dec_str}({p_fid},{pc},{x},{y},-1)]', variant)}break;}}"

        if op_name == "OP_FUSED_LOAD_ROOT_PROP":
            read_s = f"const {c}={nu}(),{y}={nu}(),{x}={n3}();" if self.swap_str_wire else f"const {c}={nu}(),{x}={n3}(),{y}={nu}();"
            return f"{{{read_s}{_push_js(f'{roots}[{c}][{dec_str}({p_fid},{pc},{x},{y},-1)]', variant)}break;}}"

        raise AssertionError(f"Unhandled opcode handler template: {op_name}")

    def _make_decoy_opcode_case(
        self,
        disp_lbl: int,
        idx: int,
        v_st: str,
        v_rg: str,
        v_rk: str,
        v_pc: str,
        v_bp: str,
        v_nb: str,
        v_nu: str,
        v_x: str,
        v_y: str,
    ) -> str:
        style = idx % 6
        c = self.rng.randint(3, 251)
        if style == 0:
            return f"case {disp_lbl}:{{const {v_x}={v_nu}(),{v_y}={v_nb}();{v_rg}[{v_x}]=({v_rg}[{v_y}]^{hex(c)})>>>0;break;}}"
        if style == 1:
            return f"case {disp_lbl}:{{const {v_x}={v_st}.pop();{v_st}.push(Math.imul({v_x}|0,{hex(c)})^({v_rk}&255));break;}}"
        if style == 2:
            return f"case {disp_lbl}:{{const {v_x}={v_nu}();{v_st}.push(({v_rg}[{v_x}]<<3)|({v_rg}[{v_x}]>>>29));break;}}"
        if style == 3:
            return f"case {disp_lbl}:{{if({v_st}.pop()==={hex(c)}){{{v_pc}={v_bp}+{v_nu}();{v_rk}^={hex(c)};}}else {v_nu}();break;}}"
        if style == 4:
            return f"case {disp_lbl}:{{const {v_x}={v_nb}();{v_rg}[{v_x}]=({v_st}.pop()+{v_rg}[{v_x}])|0;break;}}"
        return f"case {disp_lbl}:{{const {v_x}={v_st}.pop(),{v_y}={v_st}.pop();{v_st}.push(({v_y}&{hex(c)})|({v_x}&~{hex(c)}));break;}}"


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
    boot_fn_names: Set[str] = set()
    virtualize_top_level_module_init(program, names, boot_names_out=boot_fn_names)
    vm_analysis: ScopeAnalysis = analysis_fn(program, hot_function_names=hot_function_names)

    mc_srv_ns: Optional[str] = None
    for stmt in program.body:
        if isinstance(stmt, ast.ImportDeclaration) and stmt.source.value == "@minecraft/server":
            for sp in stmt.specifiers:
                if isinstance(sp, ast.ImportNamespaceSpecifier):
                    mc_srv_ns = sp.local.name
                    break

    probe = Level5BytecodeVMCompiler(
        rng=rng.fork("l5_probe"),
        names=NameGenerator(rng.fork("l5_probe_names"), level=5),
        analysis=vm_analysis,
        anti_beautify=anti_beautify,
        pack_key=pack_key,
        key_prop=key_prop,
        mc_server_ns_ident=mc_srv_ns,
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

    partitions = [
        Level5BytecodeVMCompiler(
            rng=rng.fork(f"l5_vm_p{k}"),
            names=names,
            analysis=vm_analysis,
            anti_beautify=anti_beautify,
            pack_key=pack_key,
            key_prop=key_prop,
            mc_server_ns_ident=mc_srv_ns,
        )
        for k in range(num_parts)
    ]

    assignments = [idx % num_parts for idx in range(num_eligible)]
    rng.shuffle(assignments)

    compiled_map: Dict[int, Tuple[Level5BytecodeVMCompiler, int]] = {}
    late_fallbacks = 0

    for target_fn, p_idx in zip(eligible_targets, assignments):
        part = partitions[p_idx]
        fid = part._try_compile_root_function(target_fn)
        if fid is not None:
            compiled_map[id(target_fn)] = (part, fid)
        else:
            late_fallbacks += 1
            for ch in ast.iter_child_nodes(target_fn):
                part._walk_and_compile_containers(ch, False)

    active_parts = [p for p in partitions if p.compiled_fn_count > 0]
    if not active_parts:
        total_fb = pre_fallbacks + sum(p.fallback_fn_count for p in partitions)
        return MultiVMBuildResult([], 0, total_fb, 0, 0, 0)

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

    erasable_candidates: Dict[str, Tuple[ast.FunctionDeclaration, Level5BytecodeVMCompiler, int]] = {}
    for stmt in program.body:
        if (
            isinstance(stmt, ast.FunctionDeclaration)
            and stmt.id is not None
            and stmt.id.name not in exported_local_names
            and id(stmt) in compiled_map
        ):
            p_owner, f_id = compiled_map[id(stmt)]
            erasable_candidates[stmt.id.name] = (stmt, p_owner, f_id)

    def _is_erasable_boot_call(stmt: ast.Node) -> Optional[str]:
        if (
            isinstance(stmt, ast.ExpressionStatement)
            and isinstance(stmt.expression, ast.CallExpression)
            and isinstance(stmt.expression.callee, ast.Identifier)
            and not stmt.expression.arguments
        ):
            bn = stmt.expression.callee.name
            if bn in boot_fn_names and bn in erasable_candidates:
                return bn
        return None

    outer_referenced: Set[str] = set()
    candidate_stmt_ids = {id(t[0]) for t in erasable_candidates.values()}
    for stmt in program.body:
        if id(stmt) in candidate_stmt_ids:
            continue
        if _is_erasable_boot_call(stmt) is not None:
            continue
        for sub in ast.walk_ast(stmt):
            if isinstance(sub, ast.Identifier) and sub.name in erasable_candidates:
                outer_referenced.add(sub.name)

    erased_fns = {
        fn_nm: info
        for fn_nm, info in erasable_candidates.items()
        if fn_nm not in outer_referenced
    }

    def _make_vm_closure_expr(part: Level5BytecodeVMCompiler, fid: int, is_async: bool) -> ast.FunctionExpression:
        va = names.next_name("va")
        runner = part.vm_exec_async_name if is_async else part.vm_exec_sync_name
        call_node = ast.CallExpression(
            callee=ast.Identifier(runner),
            arguments=[
                ast.NumericLiteral(fid, hex(fid), True),
                ast.ThisExpression(),
                ast.Identifier(va),
                ast.NullLiteral(),
            ],
        )
        return ast.FunctionExpression(
            id=None,
            params=[ast.RestElement(argument=ast.Identifier(va))],
            body=ast.BlockStatement(body=[ast.ReturnStatement(argument=call_node)]),
            is_async=False,
            is_generator=False,
        )

    shared_closure_declarators: List[ast.VariableDeclarator] = []
    for fn_nm, (fn_decl, p_owner, f_id) in sorted(erased_fns.items()):
        hitting_parts = [
            p for p in active_parts
            if any(isinstance(rx, ast.Identifier) and rx.name == fn_nm for rx in p.root_exprs)
        ]
        if not hitting_parts:
            continue
        if len(hitting_parts) == 1:
            p_single = hitting_parts[0]
            clos_expr = _make_vm_closure_expr(p_owner, f_id, fn_decl.is_async)
            p_single.root_exprs = [
                clos_expr if (isinstance(rx, ast.Identifier) and rx.name == fn_nm) else rx
                for rx in p_single.root_exprs
            ]
        else:
            sh_var = names.next_name("shf")
            shared_closure_declarators.append(ast.VariableDeclarator(
                id=ast.Identifier(sh_var),
                init=_make_vm_closure_expr(p_owner, f_id, fn_decl.is_async),
            ))
            for p_hit in hitting_parts:
                p_hit.root_exprs = [
                    ast.Identifier(sh_var) if (isinstance(rx, ast.Identifier) and rx.name == fn_nm) else rx
                    for rx in p_hit.root_exprs
                ]

    erased_stmt_ids = {id(info[0]) for info in erased_fns.values()}
    new_body: List[ast.Node] = []
    for stmt in program.body:
        if id(stmt) in erased_stmt_ids:
            continue
        b_hit = _is_erasable_boot_call(stmt)
        if b_hit is not None and b_hit in erased_fns:
            f_decl, p_owner, f_id = erased_fns[b_hit]
            runner = p_owner.vm_exec_async_name if f_decl.is_async else p_owner.vm_exec_sync_name
            new_body.append(ast.ExpressionStatement(
                expression=ast.CallExpression(
                    callee=ast.Identifier(runner),
                    arguments=[
                        ast.NumericLiteral(f_id, hex(f_id), True),
                        ast.UndefinedLiteral(),
                        ast.ArrayExpression(elements=[]),
                        ast.NullLiteral(),
                    ],
                )
            ))
            continue
        new_body.append(stmt)
    program.body = new_body

    peer_sync_names = [p.vm_exec_sync_name for p in active_parts]
    runtime_stmts: List[ast.Node] = []
    if shared_closure_declarators:
        runtime_stmts.append(ast.VariableDeclaration(kind="const", declarations=shared_closure_declarators))

    for p in active_parts:
        runtime_stmts.extend(p._build_vm_runtime_ast(peer_sync_vm_names=peer_sync_names))

    total_compiled = sum(p.compiled_fn_count for p in active_parts)
    total_fallbacks = pre_fallbacks + sum(p.fallback_fn_count for p in partitions)
    total_instrs = sum(p.total_instructions for p in active_parts)
    total_str_b = sum(len(p.str_blob) for p in active_parts)

    return MultiVMBuildResult(
        runtime_stmts=runtime_stmts,
        vm_functions_compiled=total_compiled,
        vm_fallback_functions=total_fallbacks,
        vm_instructions_emitted=total_instrs,
        vm_str_bytes=total_str_b,
        vm_partitions_active=len(active_parts),
    )
