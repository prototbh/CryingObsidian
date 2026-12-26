from __future__ import annotations

from typing import Dict, List

from .. import ast_nodes as ast
from ..rng import BuildRNG, NameGenerator
from ..scope import ScopeAnalysis


def rename_identifiers_and_labels(
    program: ast.Program,
    analysis: ScopeAnalysis,
    names: NameGenerator,
) -> int:
    for g in analysis.globals_used:
        names.reserve(g)
    for exp in analysis.signature.exported_names:
        names.reserve(exp)
    for sc in analysis.all_scopes:
        for b in sc.bindings.values():
            if not b.can_rename:
                names.reserve(b.name)

    mangled_functions = 0
    for sc in analysis.all_scopes:
        for b in sc.bindings.values():
            if not b.can_rename:
                continue
            new_name = names.next_name(b.name)
            if b.kind in ("function", "expr_name"):
                mangled_functions += 1
            for ident in b.decl_identifiers:
                ident.name = new_name
            for ident in b.ref_identifiers:
                ident.name = new_name

    class _LabelRenamer(ast.ASTTransformer):
        def __init__(self) -> None:
            self.label_stack: List[Dict[str, str]] = [{}]

        def visit_LabeledStatement(self, node: ast.LabeledStatement) -> ast.Node:
            old = node.label.name
            fresh = names.next_name("lbl")
            self.label_stack[-1][old] = fresh
            node.label.name = fresh
            node.body = self.visit(node.body)
            self.label_stack[-1].pop(old, None)
            return node

        def visit_BreakStatement(self, node: ast.BreakStatement) -> ast.Node:
            if node.label is not None:
                mapped = self.label_stack[-1].get(node.label.name)
                if mapped:
                    node.label.name = mapped
            return node

        def visit_ContinueStatement(self, node: ast.ContinueStatement) -> ast.Node:
            if node.label is not None:
                mapped = self.label_stack[-1].get(node.label.name)
                if mapped:
                    node.label.name = mapped
            return node

        def _visit_fn(self, node: ast.Node) -> ast.Node:
            self.label_stack.append({})
            self.generic_visit(node)
            self.label_stack.pop()
            return node

        visit_FunctionDeclaration = _visit_fn
        visit_FunctionExpression = _visit_fn
        visit_ArrowFunctionExpression = _visit_fn

    _LabelRenamer().visit(program)
    return mangled_functions


class TemplateLiteralLowerer(ast.ASTTransformer):
    def visit_TaggedTemplateExpression(self, node: ast.TaggedTemplateExpression) -> ast.Node:
        node.tag = self.visit(node.tag)
        node.quasi.expressions = [self.visit(e) for e in node.quasi.expressions]
        return node

    def visit_TemplateLiteral(self, node: ast.TemplateLiteral) -> ast.Node:
        exprs = [self.visit(e) for e in node.expressions]
        if not exprs:
            return ast.StringLiteral(value=node.quasis[0], encryptable=True)

        parts: List[ast.Node] = []
        for idx, q in enumerate(node.quasis):
            if q or idx == 0:
                if q or not parts:
                    parts.append(ast.StringLiteral(value=q, encryptable=bool(q)))
            if idx < len(exprs):
                e = exprs[idx]
                parts.append(ast.CallExpression(callee=ast.Identifier("String"), arguments=[e]))

        acc = parts[0]
        for nxt in parts[1:]:
            acc = ast.BinaryExpression(operator="+", left=acc, right=nxt)
        return acc


class Level1NumberObfuscator(ast.ASTTransformer):
    def __init__(self, rng: BuildRNG) -> None:
        self.rng = rng

    def visit_ImportDeclaration(self, node: ast.ImportDeclaration) -> ast.Node:
        return node

    def visit_Property(self, node: ast.Property) -> ast.Node:
        if node.computed:
            node.key = self.visit(node.key)
        node.value = self.visit(node.value)
        return node

    def visit_AssignmentProperty(self, node: ast.AssignmentProperty) -> ast.Node:
        if node.computed:
            node.key = self.visit(node.key)
        node.value = self.visit(node.value)
        return node

    def visit_MethodDefinition(self, node: ast.MethodDefinition) -> ast.Node:
        if node.computed:
            node.key = self.visit(node.key)
        node.value = self.visit(node.value)
        return node

    def visit_FieldDefinition(self, node: ast.FieldDefinition) -> ast.Node:
        if node.computed:
            node.key = self.visit(node.key)
        if node.value is not None:
            node.value = self.visit(node.value)
        return node

    def visit_NumericLiteral(self, node: ast.NumericLiteral) -> ast.Node:
        if not node.is_int:
            return node
        n = int(node.value)
        if n < 0 or n > 0x7FFFFFFF:
            if 0x80000000 <= n <= 0xFFFFFFFF:
                return ast.NumericLiteral(value=n, raw=hex(n), is_int=True)
            return node

        mode = self.rng.randint(0, 2)
        if mode == 0:
            return ast.NumericLiteral(value=n, raw=hex(n), is_int=True)
        elif mode == 1:
            mask = self.rng.randint(1, 0xFFFF)
            a = n ^ mask
            assert (a ^ mask) == n
            return ast.BinaryExpression(
                operator="^",
                left=ast.NumericLiteral(value=a, raw=hex(a), is_int=True),
                right=ast.NumericLiteral(value=mask, raw=hex(mask), is_int=True),
            )
        else:
            sub_mask = self.rng.randint(0, 0xFFFF)
            a = n & sub_mask
            b = n & (~sub_mask & 0x7FFFFFFF)
            assert (a | b) == n
            return ast.BinaryExpression(
                operator="|",
                left=ast.NumericLiteral(value=a, raw=hex(a), is_int=True),
                right=ast.NumericLiteral(value=b, raw=hex(b), is_int=True),
            )


class StringEncryptionTransformer(ast.ASTTransformer):
    def __init__(self, register_fn, min_len: int = 1) -> None:
        self.register_fn = register_fn
        self.min_len = min_len

    def visit_ImportDeclaration(self, node: ast.ImportDeclaration) -> ast.Node:
        return node

    def visit_ExportNamedDeclaration(self, node: ast.ExportNamedDeclaration) -> ast.Node:
        if node.declaration is not None:
            node.declaration = self.visit(node.declaration)
        return node

    def visit_ExportAllDeclaration(self, node: ast.ExportAllDeclaration) -> ast.Node:
        return node

    def visit_Property(self, node: ast.Property) -> ast.Node:
        if node.computed:
            node.key = self.visit(node.key)
        node.value = self.visit(node.value)
        return node

    def visit_AssignmentProperty(self, node: ast.AssignmentProperty) -> ast.Node:
        if node.computed:
            node.key = self.visit(node.key)
        node.value = self.visit(node.value)
        return node

    def visit_MethodDefinition(self, node: ast.MethodDefinition) -> ast.Node:
        if node.computed:
            node.key = self.visit(node.key)
        node.value = self.visit(node.value)
        return node

    def visit_FieldDefinition(self, node: ast.FieldDefinition) -> ast.Node:
        if node.computed:
            node.key = self.visit(node.key)
        if node.value is not None:
            node.value = self.visit(node.value)
        return node

    def visit_TaggedTemplateExpression(self, node: ast.TaggedTemplateExpression) -> ast.Node:
        node.tag = self.visit(node.tag)
        node.quasi.expressions = [self.visit(e) for e in node.quasi.expressions]
        return node

    def visit_StringLiteral(self, node: ast.StringLiteral) -> ast.Node:
        if not node.encryptable or len(node.value) < self.min_len:
            return node
        return self.register_fn(node.value)


def inject_after_imports(program: ast.Program, runtime_stmts: List[ast.Node]) -> None:
    if not runtime_stmts:
        return
    insert_idx = 0
    while insert_idx < len(program.body) and isinstance(program.body[insert_idx], ast.ImportDeclaration):
        insert_idx += 1
    program.body[insert_idx:insert_idx] = runtime_stmts
