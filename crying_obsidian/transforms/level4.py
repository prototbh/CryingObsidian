from __future__ import annotations

from typing import Dict, List, Set, Tuple

from .. import ast_nodes as ast
from ..parser import parse_js
from ..rng import BuildRNG, NameGenerator
from ..scope import Binding, ScopeAnalysis
from .level3 import contains_super, has_unbound_break_or_continue, make_decoy_block


def hide_named_imports_behind_namespaces(
    program: ast.Program,
    analysis: ScopeAnalysis,
    names: NameGenerator,
) -> None:
    binding_to_ns_prop: Dict[Binding, Tuple[str, str]] = {}
    export_bridge_decls: List[ast.Node] = []

    for stmt in program.body:
        if not isinstance(stmt, ast.ImportDeclaration) or not stmt.specifiers:
            continue

        named_specs = [sp for sp in stmt.specifiers if isinstance(sp, ast.ImportSpecifier)]
        if not named_specs:
            continue

        existing_ns = next(
            (sp for sp in stmt.specifiers if isinstance(sp, ast.ImportNamespaceSpecifier)),
            None,
        )
        if existing_ns is not None:
            ns_name = existing_ns.local.name
        else:
            ns_name = names.next_name("ns")

        new_specs: List[ast.Node] = [
            sp for sp in stmt.specifiers if isinstance(sp, ast.ImportDefaultSpecifier)
        ]
        new_specs.append(ast.ImportNamespaceSpecifier(local=ast.Identifier(ns_name)))
        stmt.specifiers = new_specs

        for sp in named_specs:
            imp_prop = sp.imported.name if isinstance(sp.imported, ast.Identifier) else sp.imported.value
            b = analysis.ident_to_binding.get(id(sp.local))
            if b is None:
                b = analysis.module_scope.bindings.get(sp.local.name)
            if b is not None:
                binding_to_ns_prop[b] = (ns_name, imp_prop)

    if not binding_to_ns_prop:
        return

    exported_bridge_ident: Dict[Binding, str] = {}
    for stmt in program.body:
        if isinstance(stmt, ast.ExportNamedDeclaration) and stmt.source is None:
            for sp in stmt.specifiers:
                if isinstance(sp.local, ast.Identifier):
                    b = analysis.ident_to_binding.get(id(sp.local)) or analysis.module_scope.bindings.get(sp.local.name)
                    if b in binding_to_ns_prop:
                        bridge = exported_bridge_ident.get(b)
                        if bridge is None:
                            ns_name, imp_prop = binding_to_ns_prop[b]
                            bridge = names.next_name("eb")
                            exported_bridge_ident[b] = bridge
                            export_bridge_decls.append(ast.VariableDeclaration(
                                kind="const",
                                declarations=[ast.VariableDeclarator(
                                    id=ast.Identifier(bridge),
                                    init=ast.MemberExpression(
                                        object=ast.Identifier(ns_name),
                                        property=ast.StringLiteral(value=imp_prop, encryptable=True),
                                        computed=True,
                                        optional=False,
                                    ),
                                )],
                            ))
                        sp.local = ast.Identifier(bridge)

    target_ref_ids: Dict[int, Tuple[str, str]] = {}
    for b, ns_pair in binding_to_ns_prop.items():
        for ref_ident in b.ref_identifiers:
            target_ref_ids[id(ref_ident)] = ns_pair

    class _ImportRefReplacer(ast.ASTTransformer):
        def visit_ExportNamedDeclaration(self, node: ast.ExportNamedDeclaration) -> ast.Node:
            if node.declaration is not None:
                node.declaration = self.visit(node.declaration)
            return node

        def visit_Property(self, node: ast.Property) -> ast.Node:
            if node.shorthand and isinstance(node.value, ast.Identifier) and id(node.value) in target_ref_ids:
                node.shorthand = False
            if node.computed:
                node.key = self.visit(node.key)
            node.value = self.visit(node.value)
            return node

        def visit_Identifier(self, node: ast.Identifier) -> ast.Node:
            hit = target_ref_ids.get(id(node))
            if hit is not None:
                ns_name, imp_prop = hit
                return ast.MemberExpression(
                    object=ast.Identifier(ns_name),
                    property=ast.StringLiteral(value=imp_prop, encryptable=True),
                    computed=True,
                    optional=False,
                )
            return node

    _ImportRefReplacer().visit(program)

    if export_bridge_decls:
        ins = 0
        while ins < len(program.body) and isinstance(program.body[ins], ast.ImportDeclaration):
            ins += 1
        program.body[ins:ins] = export_bridge_decls


def build_semantic_misdirection_ast(
    rng: BuildRNG,
    names: NameGenerator,
) -> Tuple[List[ast.Node], List[str]]:
    h1 = names.next_name("mis1")
    h2 = names.next_name("mis2")
    tbl = names.next_name("mtbl")
    p_a = names.next_name("a")
    p_b = names.next_name("b")
    p_i = names.next_name("i")
    p_r = names.next_name("r")

    c_a = rng.randint(0x100, 0x7FFF)
    c_b = rng.randint(0x100, 0x7FFF)

    js = (
        f"const {tbl}={{"
        f"dim:\"minecraft:the_end\","
        f"fallback:\"minecraft:overworld\","
        f"objective:\"co_sync_tick\","
        f"perm:{hex(c_a)},"
        f"flags:[0x10,0x40,0x100,{hex(c_b)}]"
        f"}};"
        f"function {h1}({p_a},{p_b}){{"
        f"let {p_r}=({p_a}^{tbl}.perm)&65535;"
        f"for(let {p_i}=0;{p_i}<{tbl}.flags.length;{p_i}++){{"
        f"{p_r}=(Math.imul({p_r}+{tbl}.flags[{p_i}],31)^{p_b})>>>0;}}"
        f"return {p_r}&1?{tbl}.dim:{tbl}.fallback;}}"
        f"function {h2}({p_a},{p_b}){{"
        f"const {p_r}=[{tbl}.objective,String({p_a}&255),String({p_b}&255)];"
        f"return {p_r}.join(\":\").length^{hex(c_b)};}}"
    )
    stmts = parse_js(js, "<l4_misdirection>").body
    return stmts, [h1, h2]


class LayeredStateMachineTransformer(ast.ASTTransformer):
    def __init__(self, rng: BuildRNG, names: NameGenerator, opaque_var: str) -> None:
        self.rng = rng
        self.names = names
        self.opaque_var = opaque_var
        self._skip_depth = 0
        self.transformed_count = 0

    def _visit_fn(self, node: ast.Node) -> ast.Node:
        skip = getattr(node, "is_hot", False) or contains_super(node)
        if skip:
            self._skip_depth += 1
        self.generic_visit(node)
        if skip:
            self._skip_depth -= 1
        return node

    visit_FunctionDeclaration = _visit_fn
    visit_FunctionExpression = _visit_fn
    visit_ArrowFunctionExpression = _visit_fn

    def visit_IfStatement(self, node: ast.IfStatement) -> ast.Node:
        self.generic_visit(node)
        if self._skip_depth > 0 or node.alternate is None:
            return node
        if has_unbound_break_or_continue(node):
            return node
        if self.rng.random() > 0.55:
            return node

        used: Set[int] = set()
        s_eval = self.rng.rand_state_id(used, bits=16)
        s_cons = self.rng.rand_state_id(used, bits=16)
        s_alt = self.rng.rand_state_id(used, bits=16)
        s_exit = self.rng.rand_state_id(used, bits=16)
        s_decoy = self.rng.rand_state_id(used, bits=16)

        st_var = self.names.next_name("ist")
        cons_blk = node.consequent if isinstance(node.consequent, ast.BlockStatement) else ast.BlockStatement([node.consequent])
        alt_blk = node.alternate if isinstance(node.alternate, ast.BlockStatement) else ast.BlockStatement([node.alternate])

        d_true = s_eval ^ s_cons
        d_false = s_eval ^ s_alt
        cond_xor = ast.ExpressionStatement(
            expression=ast.AssignmentExpression(
                operator="^=",
                left=ast.Identifier(st_var),
                right=ast.ConditionalExpression(
                    test=node.test,
                    consequent=ast.NumericLiteral(d_true, hex(d_true), True),
                    alternate=ast.NumericLiteral(d_false, hex(d_false), True),
                ),
            )
        )

        cases = [
            ast.SwitchCase(
                test=ast.NumericLiteral(s_eval, hex(s_eval), True),
                consequent=[cond_xor, ast.BreakStatement()],
            ),
            ast.SwitchCase(
                test=ast.NumericLiteral(s_cons, hex(s_cons), True),
                consequent=[
                    cons_blk,
                    ast.ExpressionStatement(ast.AssignmentExpression(
                        "^=", ast.Identifier(st_var), ast.NumericLiteral(s_cons ^ s_exit, hex(s_cons ^ s_exit), True)
                    )),
                    ast.BreakStatement(),
                ],
            ),
            ast.SwitchCase(
                test=ast.NumericLiteral(s_alt, hex(s_alt), True),
                consequent=[
                    alt_blk,
                    ast.ExpressionStatement(ast.AssignmentExpression(
                        "^=", ast.Identifier(st_var), ast.NumericLiteral(s_alt ^ s_exit, hex(s_alt ^ s_exit), True)
                    )),
                    ast.BreakStatement(),
                ],
            ),
            ast.SwitchCase(
                test=ast.NumericLiteral(s_decoy, hex(s_decoy), True),
                consequent=[
                    make_decoy_block(self.rng, self.names, self.opaque_var),
                    ast.ExpressionStatement(ast.AssignmentExpression(
                        "^=", ast.Identifier(st_var), ast.NumericLiteral(s_decoy ^ s_exit, hex(s_decoy ^ s_exit), True)
                    )),
                    ast.BreakStatement(),
                ],
            ),
        ]
        self.rng.shuffle(cases)
        self.transformed_count += 1

        return ast.BlockStatement(body=[
            ast.VariableDeclaration(
                kind="let",
                declarations=[ast.VariableDeclarator(
                    id=ast.Identifier(st_var),
                    init=ast.NumericLiteral(s_eval, hex(s_eval), True),
                )],
            ),
            ast.WhileStatement(
                test=ast.BinaryExpression("!==", ast.Identifier(st_var), ast.NumericLiteral(s_exit, hex(s_exit), True)),
                body=ast.BlockStatement([ast.SwitchStatement(discriminant=ast.Identifier(st_var), cases=cases)]),
            ),
        ])

    def visit_ForStatement(self, node: ast.ForStatement) -> ast.Node:
        self.generic_visit(node)
        if self._skip_depth > 0:
            return node
        if (
            isinstance(node.init, ast.VariableDeclaration)
            and node.init.kind in ("let", "const")
            and any(isinstance(sub, ast.FunctionNode) for sub in ast.walk_ast(node.body))
        ):
            return node
        if has_unbound_break_or_continue(node.body):
            return node
        if self.rng.random() > 0.45:
            return node

        used: Set[int] = set()
        s_test = self.rng.rand_state_id(used, bits=16)
        s_body = self.rng.rand_state_id(used, bits=16)
        s_upd = self.rng.rand_state_id(used, bits=16)
        s_exit = self.rng.rand_state_id(used, bits=16)

        st_var = self.names.next_name("fst")
        test_expr = node.test if node.test is not None else ast.BooleanLiteral(True)
        body_blk = node.body if isinstance(node.body, ast.BlockStatement) else ast.BlockStatement([node.body])

        upd_stmts: List[ast.Node] = []
        if node.update is not None:
            upd_stmts.append(ast.ExpressionStatement(node.update))
        upd_stmts.append(ast.ExpressionStatement(ast.AssignmentExpression(
            "^=", ast.Identifier(st_var), ast.NumericLiteral(s_upd ^ s_test, hex(s_upd ^ s_test), True)
        )))
        upd_stmts.append(ast.BreakStatement())

        cases = [
            ast.SwitchCase(
                test=ast.NumericLiteral(s_test, hex(s_test), True),
                consequent=[
                    ast.ExpressionStatement(ast.AssignmentExpression(
                        "^=",
                        ast.Identifier(st_var),
                        ast.ConditionalExpression(
                            test=test_expr,
                            consequent=ast.NumericLiteral(s_test ^ s_body, hex(s_test ^ s_body), True),
                            alternate=ast.NumericLiteral(s_test ^ s_exit, hex(s_test ^ s_exit), True),
                        ),
                    )),
                    ast.BreakStatement(),
                ],
            ),
            ast.SwitchCase(
                test=ast.NumericLiteral(s_body, hex(s_body), True),
                consequent=[
                    body_blk,
                    ast.ExpressionStatement(ast.AssignmentExpression(
                        "^=", ast.Identifier(st_var), ast.NumericLiteral(s_body ^ s_upd, hex(s_body ^ s_upd), True)
                    )),
                    ast.BreakStatement(),
                ],
            ),
            ast.SwitchCase(
                test=ast.NumericLiteral(s_upd, hex(s_upd), True),
                consequent=upd_stmts,
            ),
        ]
        self.rng.shuffle(cases)
        self.transformed_count += 1

        outer_stmts: List[ast.Node] = []
        if node.init is not None:
            if isinstance(node.init, ast.VariableDeclaration):
                init_decl = ast.VariableDeclaration(
                    kind="let" if node.init.kind == "const" else node.init.kind,
                    declarations=node.init.declarations,
                )
                outer_stmts.append(init_decl)
            else:
                outer_stmts.append(ast.ExpressionStatement(node.init))

        outer_stmts.append(ast.VariableDeclaration(
            kind="let",
            declarations=[ast.VariableDeclarator(
                id=ast.Identifier(st_var),
                init=ast.NumericLiteral(s_test, hex(s_test), True),
            )],
        ))
        outer_stmts.append(ast.WhileStatement(
            test=ast.BinaryExpression("!==", ast.Identifier(st_var), ast.NumericLiteral(s_exit, hex(s_exit), True)),
            body=ast.BlockStatement([ast.SwitchStatement(discriminant=ast.Identifier(st_var), cases=cases)]),
        ))
        return ast.BlockStatement(body=outer_stmts)


class TrampolineDispatcherTransformer(ast.ASTTransformer):
    _SUPPORTED_BIN_OPS = ("+", "-", "*", "===", "!==", "<", ">", "<=", ">=", "^", "|", "&")

    def __init__(self, rng: BuildRNG, names: NameGenerator, opaque_var: str, opaque_value: int) -> None:
        self.rng = rng
        self.names = names
        self.opaque_var = opaque_var
        self.opaque_low = opaque_value & 0xFF
        self.fn_name = names.next_name("dsp")
        self._hot_depth = 0
        self._op_to_codes: Dict[str, List[int]] = {}
        self._cases: List[Tuple[int, str]] = []
        self.rewritten_count = 0
        self._init_cases()

    def _init_cases(self) -> None:
        pool = list(range(1, 255))
        self.rng.shuffle(pool)
        cursor = 0

        p_tag = self.names.next_name("g")
        p_a = self.names.next_name("x")
        p_b = self.names.next_name("y")
        p_r = self.names.next_name("r")
        self._params = (p_tag, p_a, p_b, p_r)

        for op in self._SUPPORTED_BIN_OPS:
            c1 = pool[cursor]
            cursor += 1
            self._op_to_codes[op] = [c1]
            self._cases.append((c1, f"return {p_a}{op}{p_b};"))

        c_call = pool[cursor]
        cursor += 1
        self._op_to_codes["CALL"] = [c_call]
        self._cases.append((c_call, f"return {p_a}({p_b},...{p_r});"))

        c_call0 = pool[cursor]
        cursor += 1
        self._op_to_codes["CALL0"] = [c_call0]
        self._cases.append((c_call0, f"return {p_a}();"))

        c_mcall = pool[cursor]
        cursor += 1
        self._op_to_codes["MCALL"] = [c_mcall]
        self._cases.append((c_mcall, f"return {p_a}[{p_b}](...{p_r});"))

        for dec_op in ("/", "%", ">>>", "<<"):
            cd = pool[cursor]
            cursor += 1
            self._cases.append((cd, f"return({p_a}{dec_op}{p_b})^0;"))

        self.rng.shuffle(self._cases)

    def _masked_tag_lit(self, op_code: int) -> ast.NumericLiteral:
        high_noise = self.rng.randint(0x01, 0x3FFF) << 8
        raw_tag = high_noise | ((op_code ^ self.opaque_low) & 0xFF)
        assert ((raw_tag ^ self.opaque_low) & 0xFF) == op_code
        return ast.NumericLiteral(raw_tag, hex(raw_tag), True)

    def _visit_fn(self, node: ast.Node) -> ast.Node:
        is_hot = getattr(node, "is_hot", False)
        if is_hot:
            self._hot_depth += 1
        self.generic_visit(node)
        if is_hot:
            self._hot_depth -= 1
        return node

    visit_FunctionDeclaration = _visit_fn
    visit_FunctionExpression = _visit_fn
    visit_ArrowFunctionExpression = _visit_fn

    def visit_BinaryExpression(self, node: ast.BinaryExpression) -> ast.Node:
        self.generic_visit(node)
        if self._hot_depth > 0 or node.operator not in self._op_to_codes:
            return node
        if self.rng.random() > 0.6:
            return node
        code = self.rng.choice(self._op_to_codes[node.operator])
        self.rewritten_count += 1
        return ast.CallExpression(
            callee=ast.Identifier(self.fn_name),
            arguments=[self._masked_tag_lit(code), node.left, node.right],
            optional=False,
        )

    def visit_CallExpression(self, node: ast.CallExpression) -> ast.Node:
        self.generic_visit(node)
        if self._hot_depth > 0 or node.optional:
            return node
        if any(isinstance(a, ast.SpreadElement) for a in node.arguments):
            return node
        if isinstance(node.callee, ast.SuperExpression):
            return node
        if isinstance(node.callee, ast.Identifier) and node.callee.name in ("eval", self.fn_name):
            return node
        if self.rng.random() > 0.5:
            return node

        if isinstance(node.callee, ast.MemberExpression) and not node.callee.optional:
            if isinstance(node.callee.object, ast.SuperExpression):
                return node
            if isinstance(node.callee.property, ast.PrivateIdentifier):
                return node
            if self._has_optional_chain(node.callee.object):
                return node
            if node.callee.computed:
                prop_expr = node.callee.property
            elif isinstance(node.callee.property, ast.Identifier):
                prop_expr = ast.StringLiteral(value=node.callee.property.name, encryptable=True)
            else:
                return node
            code = self._op_to_codes["MCALL"][0]
            self.rewritten_count += 1
            return ast.CallExpression(
                callee=ast.Identifier(self.fn_name),
                arguments=[self._masked_tag_lit(code), node.callee.object, prop_expr] + node.arguments,
                optional=False,
            )

        if isinstance(node.callee, ast.Identifier):
            if not node.arguments:
                code = self._op_to_codes["CALL0"][0]
            else:
                code = self._op_to_codes["CALL"][0]
            self.rewritten_count += 1
            return ast.CallExpression(
                callee=ast.Identifier(self.fn_name),
                arguments=[self._masked_tag_lit(code), node.callee] + node.arguments,
                optional=False,
            )
        return node

    def _has_optional_chain(self, node: ast.Node) -> bool:
        if isinstance(node, (ast.MemberExpression, ast.CallExpression)):
            if node.optional:
                return True
            if isinstance(node, ast.MemberExpression):
                return self._has_optional_chain(node.object)
            return self._has_optional_chain(node.callee)
        return False

    def build_dispatcher_ast(self) -> List[ast.Node]:
        if self.rewritten_count == 0:
            return []
        p_tag, p_a, p_b, p_r = self._params
        cases_js = "".join(f"case {c}:{body}" for c, body in self._cases)
        js = (
            f"function {self.fn_name}({p_tag},{p_a},{p_b},...{p_r}){{"
            f"switch(({p_tag}^{self.opaque_var})&255){{{cases_js}}}}}"
        )
        return parse_js(js, "<l4_masked_disp>").body
