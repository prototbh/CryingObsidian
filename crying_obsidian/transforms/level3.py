from __future__ import annotations

from typing import List, Optional, Set

from .. import ast_nodes as ast
from ..ciphers import imul32
from ..parser import parse_js
from ..rng import BuildRNG, NameGenerator
from ..scope import collect_pattern_identifiers


def make_opaque_predicate(
    rng: BuildRNG,
    opaque_var: str,
    opaque_value: int,
    want_true: bool,
) -> ast.Node:
    variant = rng.randint(0, 2)
    salt = rng.randint(0x105, 0x7EFF)
    mult = (rng.randint(0x01000193, 0x5BD1E995) | 1) & 0xFFFFFFFF

    if variant == 0:
        expected = (imul32(opaque_value ^ salt, mult) >> 17) & 0xFF
        target = expected if want_true else ((expected ^ rng.randint(1, 255)) & 0xFF)
        js = f"(((Math.imul({opaque_var}^{hex(salt)},{hex(mult)})>>>17)&255)==={hex(target)})"
    elif variant == 1:
        expected = ((imul32(opaque_value + 1, mult) >> 13) ^ salt) & 0x7F
        target = expected if want_true else ((expected + rng.randint(1, 126)) & 0x7F)
        js = f"((((Math.imul({opaque_var}+Uint8Array.BYTES_PER_ELEMENT,{hex(mult)})>>>13)^{hex(salt)})&127)==={hex(target)})"
    else:
        odd16 = (rng.randint(0x2005, 0xFED5) | 1) & 0xFFFF
        rot_val = (((opaque_value ^ salt) * odd16) & 0xFFFF) >> 9
        if want_true:
            lo = max(0, rot_val - rng.randint(0, 2))
            hi = min(127, rot_val + rng.randint(0, 2))
            js = f"(((((({opaque_var}^{hex(salt)})*{hex(odd16)})&65535)>>>9)>={hex(lo)})&&((((({opaque_var}^{hex(salt)})*{hex(odd16)})&65535)>>>9)<={hex(hi)}))"
        else:
            wrong = (rot_val + 37) & 0x7F
            if wrong == rot_val:
                wrong = (rot_val + 1) & 0x7F
            js = f"(((((({opaque_var}^{hex(salt)})*{hex(odd16)})&65535)>>>9)==={hex(wrong)}))"

    stmt = parse_js(js + ";", "<opaque_rt>").body[0]
    assert isinstance(stmt, ast.ExpressionStatement)
    return stmt.expression


def make_decoy_block(
    rng: BuildRNG,
    names: NameGenerator,
    opaque_var: str,
    decoy_helpers: Optional[List[str]] = None,
) -> ast.BlockStatement:
    v1 = names.next_name("dc")
    v2 = names.next_name("dd")
    c1 = rng.randint(0x11, 0x7FF)
    c2 = rng.randint(0x13, 0x7FF)
    helper_call = ""
    if decoy_helpers:
        h = rng.choice(decoy_helpers)
        helper_call = f"{v2}={h}({v1},{v2});"
    js = (
        f"{{let {v1}=({opaque_var}^{hex(c1)})&255,{v2}={hex(c2)};"
        f"{v1}=Math.imul({v1}|1,{v2})>>>0;"
        f"{helper_call}"
        f"if(({v1}&3)===-1){v2}^={v1};}}"
    )
    blk = parse_js(js, "<decoy_blk>").body[0]
    assert isinstance(blk, ast.BlockStatement)
    return blk


def contains_super(node: ast.Node) -> bool:
    for sub in ast.walk_ast(node):
        if isinstance(sub, ast.SuperExpression):
            return True
    return False


def has_unbound_break_or_continue(node: ast.Node) -> bool:
    defined_labels: Set[str] = set()

    def _check(n: ast.Node, in_loop: bool, in_switch: bool) -> bool:
        if isinstance(n, ast.FunctionNode):
            return False
        if isinstance(n, ast.LabeledStatement):
            defined_labels.add(n.label.name)
            res = _check(n.body, in_loop, in_switch)
            defined_labels.discard(n.label.name)
            return res
        if isinstance(n, ast.BreakStatement):
            if n.label is not None:
                return n.label.name not in defined_labels
            return not (in_loop or in_switch)
        if isinstance(n, ast.ContinueStatement):
            if n.label is not None:
                return n.label.name not in defined_labels
            return not in_loop
        next_loop = in_loop or isinstance(n, (ast.ForStatement, ast.ForInOfStatement, ast.WhileStatement, ast.DoWhileStatement))
        next_switch = in_switch or isinstance(n, ast.SwitchStatement)
        for ch in ast.iter_child_nodes(n):
            if _check(ch, next_loop, next_switch):
                return True
        return False

    return _check(node, False, False)


class OpaqueBranchInjector(ast.ASTTransformer):
    def __init__(
        self,
        rng: BuildRNG,
        names: NameGenerator,
        opaque_var: str,
        opaque_value: int,
        decoy_helpers: Optional[List[str]] = None,
    ) -> None:
        self.rng = rng
        self.names = names
        self.opaque_var = opaque_var
        self.opaque_value = opaque_value
        self.decoy_helpers = decoy_helpers or []
        self._skip_depth = 0
        self.injected_count = 0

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

    def visit_BlockStatement(self, node: ast.BlockStatement) -> ast.Node:
        self.generic_visit(node)
        if self._skip_depth > 0 or len(node.body) < 1:
            return node
        if self.rng.random() > 0.55:
            return node

        new_body: List[ast.Node] = []
        injected_here = False
        for stmt in node.body:
            if not injected_here and not isinstance(
                stmt, (ast.ImportDeclaration, ast.ExportNamedDeclaration, ast.ExportDefaultDeclaration, ast.ExportAllDeclaration)
            ) and self.rng.random() < 0.45:
                if self.rng.random() < 0.5:
                    pred = make_opaque_predicate(self.rng, self.opaque_var, self.opaque_value, want_true=False)
                    decoy = make_decoy_block(self.rng, self.names, self.opaque_var, self.decoy_helpers)
                    new_body.append(ast.IfStatement(test=pred, consequent=decoy, alternate=None))
                    new_body.append(stmt)
                else:
                    if not isinstance(stmt, (ast.VariableDeclaration, ast.FunctionDeclaration, ast.ClassDeclaration)):
                        pred = make_opaque_predicate(self.rng, self.opaque_var, self.opaque_value, want_true=True)
                        decoy = make_decoy_block(self.rng, self.names, self.opaque_var, self.decoy_helpers)
                        new_body.append(ast.IfStatement(
                            test=pred,
                            consequent=ast.BlockStatement(body=[stmt]),
                            alternate=decoy,
                        ))
                    else:
                        new_body.append(stmt)
                        continue
                injected_here = True
                self.injected_count += 1
            else:
                new_body.append(stmt)
        node.body = new_body
        return node


class ControlFlowFlattener(ast.ASTTransformer):
    def __init__(
        self,
        rng: BuildRNG,
        names: NameGenerator,
        opaque_var: str,
        xor_transitions: bool = False,
        nested_dispatch: bool = False,
    ) -> None:
        self.rng = rng
        self.names = names
        self.opaque_var = opaque_var
        self.xor_transitions = xor_transitions
        self.nested_dispatch = nested_dispatch
        self.flattened_count = 0

    def _visit_fn(self, node: ast.Node) -> ast.Node:
        self.generic_visit(node)

        if getattr(node, "is_hot", False):
            return node
        body = node.body
        if not isinstance(body, ast.BlockStatement):
            return node
        if len(body.body) < 3 or contains_super(body):
            return node
        if any(isinstance(sub, ast.SwitchStatement) and len(sub.cases) >= 45 for sub in ast.walk_ast(body)):
            return node

        flattened = self._flatten_block(body)
        if flattened is not None:
            node.body = flattened
            self.flattened_count += 1
        return node

    visit_FunctionDeclaration = _visit_fn
    visit_FunctionExpression = _visit_fn
    visit_ArrowFunctionExpression = _visit_fn

    def _lift_declarations(self, block: ast.BlockStatement):
        hoisted_fns: List[ast.Node] = []
        lifted_var_names: List[str] = []
        seen_lifted: Set[str] = set()
        steps: List[ast.Node] = []

        for stmt in block.body:
            if has_unbound_break_or_continue(stmt):
                return None
            if isinstance(stmt, ast.FunctionDeclaration):
                hoisted_fns.append(stmt)
            elif isinstance(stmt, ast.VariableDeclaration):
                for decl in stmt.declarations:
                    for ident in collect_pattern_identifiers(decl.id):
                        if ident.name not in seen_lifted:
                            seen_lifted.add(ident.name)
                            lifted_var_names.append(ident.name)
                    if decl.init is not None:
                        steps.append(ast.ExpressionStatement(
                            expression=ast.AssignmentExpression("=", decl.id.clone(), decl.init)
                        ))
                    elif stmt.kind in ("let", "const") and isinstance(decl.id, ast.Identifier):
                        steps.append(ast.ExpressionStatement(
                            expression=ast.AssignmentExpression("=", ast.Identifier(decl.id.name), ast.UndefinedLiteral())
                        ))
            elif isinstance(stmt, ast.ClassDeclaration) and stmt.id is not None:
                cname = stmt.id.name
                if cname not in seen_lifted:
                    seen_lifted.add(cname)
                    lifted_var_names.append(cname)
                cls_expr = ast.ClassExpression(id=ast.Identifier(cname), super_class=stmt.super_class, body=stmt.body)
                steps.append(ast.ExpressionStatement(
                    expression=ast.AssignmentExpression("=", ast.Identifier(cname), cls_expr)
                ))
            else:
                steps.append(stmt)

        if len(steps) < 3:
            return None
        return hoisted_fns, lifted_var_names, steps

    def _flatten_block(self, block: ast.BlockStatement) -> Optional[ast.BlockStatement]:
        lifted = self._lift_declarations(block)
        if lifted is None:
            return None
        hoisted_fns, lifted_var_names, steps = lifted

        if self.nested_dispatch and len(steps) >= 4:
            return self._build_nested_two_tier_dispatcher(hoisted_fns, lifted_var_names, steps)
        return self._build_single_tier_dispatcher(hoisted_fns, lifted_var_names, steps)

    def _build_single_tier_dispatcher(
        self,
        hoisted_fns: List[ast.Node],
        lifted_var_names: List[str],
        steps: List[ast.Node],
    ) -> ast.BlockStatement:
        used_states: Set[int] = set()
        step_states = [self.rng.rand_state_id(used_states, bits=18) for _ in range(len(steps))]
        end_state = self.rng.rand_state_id(used_states, bits=18)
        decoy_state = self.rng.rand_state_id(used_states, bits=18)

        state_var = self.names.next_name("st")

        cases: List[ast.SwitchCase] = []
        for idx, step_stmt in enumerate(steps):
            curr_s = step_states[idx]
            next_s = step_states[idx + 1] if (idx + 1 < len(steps)) else end_state
            case_body: List[ast.Node] = [step_stmt]
            if not isinstance(step_stmt, (ast.ReturnStatement, ast.ThrowStatement)):
                case_body.append(self._make_transition(state_var, curr_s, next_s))
                case_body.append(ast.BreakStatement())
            cases.append(ast.SwitchCase(
                test=ast.NumericLiteral(curr_s, hex(curr_s), True),
                consequent=case_body,
            ))

        decoy_blk = make_decoy_block(self.rng, self.names, self.opaque_var)
        cases.append(ast.SwitchCase(
            test=ast.NumericLiteral(decoy_state, hex(decoy_state), True),
            consequent=[decoy_blk, self._make_transition(state_var, decoy_state, end_state), ast.BreakStatement()],
        ))
        self.rng.shuffle(cases)

        new_stmts: List[ast.Node] = list(hoisted_fns)
        if lifted_var_names:
            new_stmts.append(ast.VariableDeclaration(
                kind="let",
                declarations=[ast.VariableDeclarator(ast.Identifier(nm), None) for nm in lifted_var_names],
            ))
        init_s = step_states[0]
        new_stmts.append(ast.VariableDeclaration(
            kind="let",
            declarations=[ast.VariableDeclarator(ast.Identifier(state_var), ast.NumericLiteral(init_s, hex(init_s), True))],
        ))
        new_stmts.append(ast.WhileStatement(
            test=ast.BinaryExpression("!==", ast.Identifier(state_var), ast.NumericLiteral(end_state, hex(end_state), True)),
            body=ast.BlockStatement([ast.SwitchStatement(ast.Identifier(state_var), cases)]),
        ))
        return ast.BlockStatement(body=new_stmts)

    def _build_nested_two_tier_dispatcher(
        self,
        hoisted_fns: List[ast.Node],
        lifted_var_names: List[str],
        steps: List[ast.Node],
    ) -> ast.BlockStatement:
        used: Set[int] = set()
        num_clusters = min(3, max(2, len(steps) // 2))
        cluster_ids = [self.rng.rand_state_id(used, bits=16) for _ in range(num_clusters)]
        outer_exit = self.rng.rand_state_id(used, bits=16)

        step_clusters = [self.rng.choice(cluster_ids) for _ in range(len(steps))]
        step_inners = [self.rng.rand_state_id(used, bits=16) for _ in range(len(steps))]

        outer_var = self.names.next_name("ost")
        inner_var = self.names.next_name("ist")

        cluster_cases_map: dict[int, List[ast.SwitchCase]] = {cid: [] for cid in cluster_ids}

        for idx, step_stmt in enumerate(steps):
            c_curr = step_clusters[idx]
            i_curr = step_inners[idx]
            coupled_label = i_curr ^ c_curr

            case_body: List[ast.Node] = [step_stmt]
            if not isinstance(step_stmt, (ast.ReturnStatement, ast.ThrowStatement)):
                if idx + 1 < len(steps):
                    c_next = step_clusters[idx + 1]
                    i_next = step_inners[idx + 1]
                    case_body.append(self._make_transition(inner_var, i_curr, i_next))
                    if c_next != c_curr:
                        case_body.append(self._make_transition(outer_var, c_curr, c_next))
                else:
                    case_body.append(self._make_transition(outer_var, c_curr, outer_exit))
                case_body.append(ast.BreakStatement())

            cluster_cases_map[c_curr].append(ast.SwitchCase(
                test=ast.NumericLiteral(coupled_label, hex(coupled_label), True),
                consequent=case_body,
            ))

        dec_cid = self.rng.choice(cluster_ids)
        dec_lbl = self.rng.rand_state_id(used, bits=16)
        cluster_cases_map[dec_cid].append(ast.SwitchCase(
            test=ast.NumericLiteral(dec_lbl, hex(dec_lbl), True),
            consequent=[
                make_decoy_block(self.rng, self.names, self.opaque_var),
                self._make_transition(outer_var, dec_cid, outer_exit),
                ast.BreakStatement(),
            ],
        ))

        outer_cases: List[ast.SwitchCase] = []
        for cid in cluster_ids:
            inner_list = cluster_cases_map[cid]
            if not inner_list:
                outer_cases.append(ast.SwitchCase(
                    test=ast.NumericLiteral(cid, hex(cid), True),
                    consequent=[self._make_transition(outer_var, cid, outer_exit), ast.BreakStatement()],
                ))
                continue
            self.rng.shuffle(inner_list)
            inner_sw = ast.SwitchStatement(
                discriminant=ast.BinaryExpression("^", ast.Identifier(inner_var), ast.Identifier(outer_var)),
                cases=inner_list,
            )
            outer_cases.append(ast.SwitchCase(
                test=ast.NumericLiteral(cid, hex(cid), True),
                consequent=[inner_sw, ast.BreakStatement()],
            ))

        self.rng.shuffle(outer_cases)

        new_stmts: List[ast.Node] = list(hoisted_fns)
        if lifted_var_names:
            new_stmts.append(ast.VariableDeclaration(
                kind="let",
                declarations=[ast.VariableDeclarator(ast.Identifier(nm), None) for nm in lifted_var_names],
            ))
        new_stmts.append(ast.VariableDeclaration(
            kind="let",
            declarations=[
                ast.VariableDeclarator(ast.Identifier(outer_var), ast.NumericLiteral(step_clusters[0], hex(step_clusters[0]), True)),
                ast.VariableDeclarator(ast.Identifier(inner_var), ast.NumericLiteral(step_inners[0], hex(step_inners[0]), True)),
            ],
        ))
        new_stmts.append(ast.WhileStatement(
            test=ast.BinaryExpression("!==", ast.Identifier(outer_var), ast.NumericLiteral(outer_exit, hex(outer_exit), True)),
            body=ast.BlockStatement([ast.SwitchStatement(ast.Identifier(outer_var), outer_cases)]),
        ))
        return ast.BlockStatement(body=new_stmts)

    def _make_transition(self, state_var: str, curr_s: int, next_s: int) -> ast.ExpressionStatement:
        if self.xor_transitions:
            delta = curr_s ^ next_s
            return ast.ExpressionStatement(
                expression=ast.AssignmentExpression(
                    operator="^=",
                    left=ast.Identifier(state_var),
                    right=ast.NumericLiteral(delta, hex(delta), True),
                )
            )
        return ast.ExpressionStatement(
            expression=ast.AssignmentExpression(
                operator="=",
                left=ast.Identifier(state_var),
                right=ast.NumericLiteral(next_s, hex(next_s), True),
            )
        )
