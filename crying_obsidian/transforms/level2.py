from __future__ import annotations

from .. import ast_nodes as ast
from ..rng import BuildRNG


class PropertyIndirectionTransformer(ast.ASTTransformer):
    def visit_MemberExpression(self, node: ast.MemberExpression) -> ast.Node:
        node.object = self.visit(node.object)
        if node.computed:
            node.property = self.visit(node.property)
            return node

        if isinstance(node.object, ast.SuperExpression):
            return node
        if isinstance(node.property, ast.PrivateIdentifier):
            return node

        if isinstance(node.property, ast.Identifier):
            prop_name = node.property.name
            node.computed = True
            node.property = ast.StringLiteral(value=prop_name, encryptable=True)
        return node

    def visit_ObjectExpression(self, node: ast.ObjectExpression) -> ast.Node:
        for p in node.properties:
            if isinstance(p, ast.SpreadElement):
                p.argument = self.visit(p.argument)
            elif isinstance(p, ast.Property):
                p.value = self.visit(p.value)
                if p.computed:
                    p.key = self.visit(p.key)
                    continue

                key_name = None
                if isinstance(p.key, ast.Identifier):
                    key_name = p.key.name
                elif isinstance(p.key, ast.StringLiteral):
                    key_name = p.key.value

                if key_name is not None and key_name != "__proto__":
                    p.shorthand = False
                    p.computed = True
                    p.key = ast.StringLiteral(value=key_name, encryptable=True)
        return node

    def visit_ClassBody(self, node: ast.ClassBody) -> ast.Node:
        for m in node.body:
            if isinstance(m, ast.MethodDefinition):
                m.value = self.visit(m.value)
                if m.computed:
                    m.key = self.visit(m.key)
                    continue
                if m.kind == "constructor" or isinstance(m.key, ast.PrivateIdentifier):
                    continue
                key_name = m.key.name if isinstance(m.key, ast.Identifier) else (
                    m.key.value if isinstance(m.key, ast.StringLiteral) else None
                )
                if key_name and key_name not in ("constructor", "prototype"):
                    m.computed = True
                    m.key = ast.StringLiteral(value=key_name, encryptable=True)
            elif isinstance(m, ast.FieldDefinition):
                if m.value is not None:
                    m.value = self.visit(m.value)
                if m.computed:
                    m.key = self.visit(m.key)
                    continue
                if isinstance(m.key, ast.PrivateIdentifier):
                    continue
                key_name = m.key.name if isinstance(m.key, ast.Identifier) else (
                    m.key.value if isinstance(m.key, ast.StringLiteral) else None
                )
                if key_name and key_name not in ("constructor", "prototype"):
                    m.computed = True
                    m.key = ast.StringLiteral(value=key_name, encryptable=True)
            elif isinstance(m, ast.StaticBlock):
                m.body = [self.visit(s) for s in m.body]
        return node


class ArithmeticNoiseTransformer(ast.ASTTransformer):
    def __init__(self, rng: BuildRNG) -> None:
        self.rng = rng
        self._hot_depth = 0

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

    @staticmethod
    def _hex_lit(v: int) -> ast.Node:
        if v < 0:
            return ast.UnaryExpression(
                operator="-",
                argument=ast.NumericLiteral(value=-v, raw=hex(-v), is_int=True),
            )
        return ast.NumericLiteral(value=v, raw=hex(v), is_int=True)

    def make_noisy_int(self, n: int) -> ast.Node:
        if self._hot_depth > 0 or n < -0x20000000 or n > 0x20000000:
            if 0 <= n <= 0xFFFFFFFF:
                return ast.NumericLiteral(value=n, raw=hex(n), is_int=True)
            return self._hex_lit(n)

        pattern = self.rng.randint(0, 2)
        if pattern == 0:
            a = self.rng.randint(0x10, 0xFFFF)
            b = self.rng.randint(0x10, 0xFFFF)
            xor_val = a ^ b
            d = self.rng.randint(0x05, 0x7FFF)
            c = n - xor_val + d
            assert (a ^ b) + c - d == n
            xor_expr = ast.BinaryExpression("^", self._hex_lit(a), self._hex_lit(b))
            add_expr = ast.BinaryExpression("+", xor_expr, self._hex_lit(c))
            return ast.BinaryExpression("-", add_expr, self._hex_lit(d))

        if pattern == 1:
            p = self.rng.randint(3, 97)
            q = self.rng.randint(3, 97)
            r = self.rng.randint(0x10, 0xFFF)
            s = self.rng.randint(0x10, 0xFFF)
            base = (p * q) + (r ^ s)
            delta = base - n
            assert ((p * q) + (r ^ s)) - delta == n
            mul_e = ast.BinaryExpression("*", self._hex_lit(p), self._hex_lit(q))
            xor_e = ast.BinaryExpression("^", self._hex_lit(r), self._hex_lit(s))
            sum_e = ast.BinaryExpression("+", mul_e, xor_e)
            return ast.BinaryExpression("-", sum_e, self._hex_lit(delta))

        x = self.rng.randint(0x100, 0xFFFF)
        m = self.rng.randint(0x10, 0xFF00)
        y = self.rng.randint(0x100, 0xFFFF)
        m2 = (~m) & 0xFFFF
        comb = (x & m) | (y & m2)
        offset = n - comb
        assert ((x & m) | (y & m2)) + offset == n
        lhs = ast.BinaryExpression(
            "|",
            ast.BinaryExpression("&", self._hex_lit(x), self._hex_lit(m)),
            ast.BinaryExpression("&", self._hex_lit(y), self._hex_lit(m2)),
        )
        return ast.BinaryExpression("+", lhs, self._hex_lit(offset))

    def visit_NumericLiteral(self, node: ast.NumericLiteral) -> ast.Node:
        if not node.is_int:
            return node
        return self.make_noisy_int(int(node.value))
