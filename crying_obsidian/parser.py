from __future__ import annotations

from typing import List, Optional, Tuple, Union
import tree_sitter
import tree_sitter_javascript

from . import ast_nodes as ast

_JS_LANGUAGE = tree_sitter.Language(tree_sitter_javascript.language())


class JSSyntaxError(Exception):
    pass


def parse_cst(source: str) -> Tuple[tree_sitter.Tree, bytes]:
    parser = tree_sitter.Parser(_JS_LANGUAGE)
    src_bytes = source.encode("utf-8")
    tree = parser.parse(src_bytes)
    return tree, src_bytes


def find_cst_errors(node: tree_sitter.Node, src_bytes: bytes) -> List[str]:
    errors: List[str] = []

    def _scan(n: tree_sitter.Node) -> None:
        if n.type == "ERROR" or n.is_missing:
            row, col = n.start_point
            snippet = src_bytes[n.start_byte:min(n.end_byte, n.start_byte + 48)].decode("utf-8", "replace")
            kind = "MISSING" if n.is_missing else "ERROR"
            errors.append(f"{kind} at line {row + 1}, col {col + 1}: {snippet!r}")
            return
        for ch in n.children:
            if ch.has_error or ch.type == "ERROR" or ch.is_missing:
                _scan(ch)

    if node.has_error:
        _scan(node)
    return errors


def decode_js_escapes(raw_inner: str, is_template: bool = False) -> str:
    if is_template:
        raw_inner = raw_inner.replace("\r\n", "\n").replace("\r", "\n")

    out: List[str] = []
    i = 0
    n = len(raw_inner)
    while i < n:
        ch = raw_inner[i]
        if ch != "\\":
            out.append(ch)
            i += 1
            continue
        i += 1
        if i >= n:
            break
        esc = raw_inner[i]
        i += 1
        if esc == "n":
            out.append("\n")
        elif esc == "r":
            out.append("\r")
        elif esc == "t":
            out.append("\t")
        elif esc == "b":
            out.append("\b")
        elif esc == "f":
            out.append("\f")
        elif esc == "v":
            out.append("\v")
        elif esc == "\\":
            out.append("\\")
        elif esc == "'":
            out.append("'")
        elif esc == '"':
            out.append('"')
        elif esc == "`":
            out.append("`")
        elif esc == "$":
            out.append("$")
        elif esc in ("\n", "\u2028", "\u2029"):
            continue
        elif esc == "\r":
            if i < n and raw_inner[i] == "\n":
                i += 1
            continue
        elif esc == "x":
            hex_part = raw_inner[i:i + 2]
            if len(hex_part) == 2:
                out.append(chr(int(hex_part, 16)))
                i += 2
            else:
                out.append("x")
        elif esc == "u":
            if i < n and raw_inner[i] == "{":
                end = raw_inner.find("}", i + 1)
                if end != -1:
                    cp = int(raw_inner[i + 1:end], 16)
                    if cp > 0xFFFF:
                        out.append(chr(cp))
                    else:
                        out.append(chr(cp))
                    i = end + 1
                else:
                    out.append("u")
            else:
                hex_part = raw_inner[i:i + 4]
                if len(hex_part) == 4:
                    out.append(chr(int(hex_part, 16)))
                    i += 4
                else:
                    out.append("u")
        elif esc in "01234567":
            oct_digits = esc
            while i < n and len(oct_digits) < 3 and raw_inner[i] in "01234567":
                if len(oct_digits) == 2 and int(oct_digits + raw_inner[i], 8) > 255:
                    break
                oct_digits += raw_inner[i]
                i += 1
            out.append(chr(int(oct_digits, 8)))
        else:
            out.append(esc)
    return "".join(out)


def parse_numeric_literal(raw: str) -> Tuple[Union[int, float], bool]:
    clean = raw.replace("_", "")
    low = clean.lower()
    if low.startswith("0x"):
        return int(low[2:], 16), True
    if low.startswith("0b"):
        return int(low[2:], 2), True
    if low.startswith("0o"):
        return int(low[2:], 8), True
    if "." in low or "e" in low:
        fval = float(low)
        return fval, False
    if len(low) > 1 and low.startswith("0") and all(c in "01234567" for c in low[1:]):
        return int(low[1:], 8), True
    return int(low, 10), True


class _CSTLowerer:
    def __init__(self, src_bytes: bytes) -> None:
        self.src = src_bytes
        self._hot_comment_lines: set[int] = set()
        self._scan_hot_pragmas()

    def _text(self, node: tree_sitter.Node) -> str:
        return self.src[node.start_byte:node.end_byte].decode("utf-8")

    def _scan_hot_pragmas(self) -> None:
        src_str = self.src.decode("utf-8", "replace")
        for idx, line in enumerate(src_str.splitlines()):
            if "@co-hot" in line or "@hot" in line:
                self._hot_comment_lines.add(idx)
                self._hot_comment_lines.add(idx + 1)

    def _is_pragma_hot(self, node: tree_sitter.Node) -> bool:
        return node.start_point[0] in self._hot_comment_lines

    def _named_children(self, node: tree_sitter.Node) -> List[tree_sitter.Node]:
        return [c for c in node.children if c.is_named and c.type not in ("comment", "html_comment")]

    def _all_non_comment_children(self, node: tree_sitter.Node) -> List[tree_sitter.Node]:
        return [c for c in node.children if c.type not in ("comment", "html_comment")]

    def lower_program(self, root: tree_sitter.Node) -> ast.Program:
        stmts: List[ast.Node] = []
        for ch in self._named_children(root):
            if ch.type == "hash_bang_line":
                continue
            lowered = self.lower_node(ch)
            if lowered is not None:
                stmts.append(lowered)
        return ast.Program(body=stmts)

    def lower_node(self, node: tree_sitter.Node) -> ast.Node:
        t = node.type
        method = getattr(self, f"_lower_{t}", None)
        if method is not None:
            return method(node)
        raise JSSyntaxError(
            f"Unsupported JS syntax construct '{t}' at line {node.start_point[0] + 1}: {self._text(node)[:80]!r}"
        )

    def _lower_import_statement(self, node: tree_sitter.Node) -> ast.ImportDeclaration:
        source_node = node.child_by_field_name("source")
        assert source_node is not None
        src_lit = self._lower_string(source_node)
        src_lit.encryptable = False

        specifiers: List[ast.Node] = []
        for ch in self._named_children(node):
            if ch.type == "import_clause":
                for sub in self._named_children(ch):
                    if sub.type == "identifier":
                        specifiers.append(ast.ImportDefaultSpecifier(local=ast.Identifier(self._text(sub))))
                    elif sub.type == "namespace_import":
                        ids = self._named_children(sub)
                        specifiers.append(ast.ImportNamespaceSpecifier(local=ast.Identifier(self._text(ids[0]))))
                    elif sub.type == "named_imports":
                        for sp in self._named_children(sub):
                            if sp.type == "import_specifier":
                                name_n = sp.child_by_field_name("name")
                                alias_n = sp.child_by_field_name("alias")
                                assert name_n is not None
                                imported = self._lower_module_export_name(name_n)
                                if alias_n is not None:
                                    local = ast.Identifier(self._text(alias_n))
                                else:
                                    assert isinstance(imported, ast.Identifier)
                                    local = ast.Identifier(imported.name)
                                specifiers.append(ast.ImportSpecifier(imported=imported, local=local))
        return ast.ImportDeclaration(specifiers=specifiers, source=src_lit)

    def _lower_module_export_name(self, node: tree_sitter.Node) -> ast.Node:
        if node.type == "string":
            s = self._lower_string(node)
            s.encryptable = False
            return s
        return ast.Identifier(self._text(node))

    def _lower_export_statement(self, node: tree_sitter.Node) -> ast.Node:
        non_comment = self._all_non_comment_children(node)
        tokens = [c.type for c in non_comment if not c.is_named]

        if "default" in tokens:
            decl_n = node.child_by_field_name("declaration") or node.child_by_field_name("value")
            if decl_n is None:
                named = self._named_children(node)
                decl_n = named[0]
            return ast.ExportDefaultDeclaration(declaration=self.lower_node(decl_n))

        source_n = node.child_by_field_name("source")
        src_lit: Optional[ast.StringLiteral] = None
        if source_n is not None:
            src_lit = self._lower_string(source_n)
            src_lit.encryptable = False

        for ch in self._named_children(node):
            if ch.type == "namespace_export":
                exp_name = self._lower_module_export_name(self._named_children(ch)[0])
                assert src_lit is not None
                return ast.ExportAllDeclaration(source=src_lit, exported=exp_name)

        if "*" in tokens and src_lit is not None:
            return ast.ExportAllDeclaration(source=src_lit, exported=None)

        decl_n = node.child_by_field_name("declaration")
        if decl_n is not None:
            return ast.ExportNamedDeclaration(declaration=self.lower_node(decl_n), specifiers=[], source=src_lit)

        specifiers: List[ast.ExportSpecifier] = []
        for ch in self._named_children(node):
            if ch.type == "export_clause":
                for sp in self._named_children(ch):
                    if sp.type == "export_specifier":
                        name_n = sp.child_by_field_name("name")
                        alias_n = sp.child_by_field_name("alias")
                        assert name_n is not None
                        local = self._lower_module_export_name(name_n)
                        exported = self._lower_module_export_name(alias_n) if alias_n is not None else (
                            ast.Identifier(local.name) if isinstance(local, ast.Identifier)
                            else ast.StringLiteral(local.value, encryptable=False)
                        )
                        specifiers.append(ast.ExportSpecifier(local=local, exported=exported))
        return ast.ExportNamedDeclaration(declaration=None, specifiers=specifiers, source=src_lit)

    def _lower_statement_block(self, node: tree_sitter.Node) -> ast.BlockStatement:
        body = [self.lower_node(ch) for ch in self._named_children(node)]
        return ast.BlockStatement(body=body)

    def _lower_empty_statement(self, node: tree_sitter.Node) -> ast.EmptyStatement:
        return ast.EmptyStatement()

    def _lower_debugger_statement(self, node: tree_sitter.Node) -> ast.DebuggerStatement:
        return ast.DebuggerStatement()

    def _lower_expression_statement(self, node: tree_sitter.Node) -> ast.ExpressionStatement:
        expr_n = self._named_children(node)[0]
        return ast.ExpressionStatement(expression=self.lower_node(expr_n))

    def _lower_if_statement(self, node: tree_sitter.Node) -> ast.IfStatement:
        cond_n = node.child_by_field_name("condition")
        cons_n = node.child_by_field_name("consequence")
        alt_n = node.child_by_field_name("alternative")
        assert cond_n is not None and cons_n is not None
        test = self._unwrap_paren_condition(cond_n)
        consequent = self.lower_node(cons_n)
        alternate = None
        if alt_n is not None:
            if alt_n.type == "else_clause":
                alternate = self.lower_node(self._named_children(alt_n)[0])
            else:
                alternate = self.lower_node(alt_n)
        return ast.IfStatement(test=test, consequent=consequent, alternate=alternate)

    def _unwrap_paren_condition(self, node: tree_sitter.Node) -> ast.Node:
        if node.type == "parenthesized_expression":
            inner = self._named_children(node)
            return self.lower_node(inner[0])
        return self.lower_node(node)

    def _lower_while_statement(self, node: tree_sitter.Node) -> ast.WhileStatement:
        cond_n = node.child_by_field_name("condition")
        body_n = node.child_by_field_name("body")
        assert cond_n is not None and body_n is not None
        return ast.WhileStatement(test=self._unwrap_paren_condition(cond_n), body=self.lower_node(body_n))

    def _lower_do_statement(self, node: tree_sitter.Node) -> ast.DoWhileStatement:
        body_n = node.child_by_field_name("body")
        cond_n = node.child_by_field_name("condition")
        assert body_n is not None and cond_n is not None
        return ast.DoWhileStatement(body=self.lower_node(body_n), test=self._unwrap_paren_condition(cond_n))

    def _lower_for_statement(self, node: tree_sitter.Node) -> ast.ForStatement:
        init_n = node.child_by_field_name("initializer")
        cond_n = node.child_by_field_name("condition")
        inc_n = node.child_by_field_name("increment")
        body_n = node.child_by_field_name("body")
        assert body_n is not None

        init = None if (init_n is None or init_n.type == "empty_statement") else self.lower_node(init_n)
        test = None
        if cond_n is not None and cond_n.is_named and cond_n.type != "empty_statement":
            test = self.lower_node(cond_n)
        update = None if inc_n is None else self.lower_node(inc_n)
        return ast.ForStatement(init=init, test=test, update=update, body=self.lower_node(body_n))

    def _lower_for_in_statement(self, node: tree_sitter.Node) -> ast.ForInOfStatement:
        non_comment = self._all_non_comment_children(node)
        tokens = [c.type for c in non_comment if not c.is_named]
        is_await = "await" in tokens
        op_n = node.child_by_field_name("operator")
        is_of = (self._text(op_n) == "of") if op_n is not None else ("of" in tokens)

        kind_n = node.child_by_field_name("kind")
        left_n = node.child_by_field_name("left")
        right_n = node.child_by_field_name("right")
        body_n = node.child_by_field_name("body")
        assert left_n is not None and right_n is not None and body_n is not None

        left_ast = self.lower_pattern_or_expr(left_n)
        if kind_n is not None:
            kind_str = self._text(kind_n)
            left_ast = ast.VariableDeclaration(
                kind=kind_str,
                declarations=[ast.VariableDeclarator(id=left_ast, init=None)],
            )
        return ast.ForInOfStatement(
            left=left_ast,
            right=self.lower_node(right_n),
            body=self.lower_node(body_n),
            is_of=is_of,
            is_await=is_await,
        )

    def _lower_switch_statement(self, node: tree_sitter.Node) -> ast.SwitchStatement:
        val_n = node.child_by_field_name("value")
        body_n = node.child_by_field_name("body")
        assert val_n is not None and body_n is not None
        cases: List[ast.SwitchCase] = []
        for ch in self._named_children(body_n):
            if ch.type == "switch_case":
                test_n = ch.child_by_field_name("value")
                assert test_n is not None
                stmts = [
                    self.lower_node(s)
                    for i, s in enumerate(ch.children)
                    if s.is_named and s.type not in ("comment", "html_comment") and ch.field_name_for_child(i) == "body"
                ]
                cases.append(ast.SwitchCase(test=self.lower_node(test_n), consequent=stmts))
            elif ch.type == "switch_default":
                stmts = [
                    self.lower_node(s)
                    for i, s in enumerate(ch.children)
                    if s.is_named and s.type not in ("comment", "html_comment") and ch.field_name_for_child(i) == "body"
                ]
                cases.append(ast.SwitchCase(test=None, consequent=stmts))
        return ast.SwitchStatement(discriminant=self._unwrap_paren_condition(val_n), cases=cases)

    def _lower_return_statement(self, node: tree_sitter.Node) -> ast.ReturnStatement:
        named = self._named_children(node)
        return ast.ReturnStatement(argument=self.lower_node(named[0]) if named else None)

    def _lower_throw_statement(self, node: tree_sitter.Node) -> ast.ThrowStatement:
        named = self._named_children(node)
        return ast.ThrowStatement(argument=self.lower_node(named[0]))

    def _lower_break_statement(self, node: tree_sitter.Node) -> ast.BreakStatement:
        lbl = node.child_by_field_name("label")
        return ast.BreakStatement(label=ast.Identifier(self._text(lbl)) if lbl is not None else None)

    def _lower_continue_statement(self, node: tree_sitter.Node) -> ast.ContinueStatement:
        lbl = node.child_by_field_name("label")
        return ast.ContinueStatement(label=ast.Identifier(self._text(lbl)) if lbl is not None else None)

    def _lower_labeled_statement(self, node: tree_sitter.Node) -> ast.LabeledStatement:
        lbl = node.child_by_field_name("label")
        body = node.child_by_field_name("body")
        assert lbl is not None and body is not None
        return ast.LabeledStatement(label=ast.Identifier(self._text(lbl)), body=self.lower_node(body))

    def _lower_try_statement(self, node: tree_sitter.Node) -> ast.TryStatement:
        body_n = node.child_by_field_name("body")
        handler_n = node.child_by_field_name("handler")
        fin_n = node.child_by_field_name("finalizer")
        assert body_n is not None
        handler = None
        if handler_n is not None:
            param_n = handler_n.child_by_field_name("parameter")
            cbody_n = handler_n.child_by_field_name("body")
            assert cbody_n is not None
            handler = ast.CatchClause(
                param=self.lower_pattern_or_expr(param_n) if param_n is not None else None,
                body=self._lower_statement_block(cbody_n),
            )
        finalizer = None
        if fin_n is not None:
            fbody_n = fin_n.child_by_field_name("body")
            assert fbody_n is not None
            finalizer = self._lower_statement_block(fbody_n)
        return ast.TryStatement(
            block=self._lower_statement_block(body_n),
            handler=handler,
            finalizer=finalizer,
        )

    def _lower_lexical_declaration(self, node: tree_sitter.Node) -> ast.VariableDeclaration:
        kind_n = node.child_by_field_name("kind")
        kind = self._text(kind_n) if kind_n is not None else "let"
        decls = [self._lower_variable_declarator(ch) for ch in self._named_children(node) if ch.type == "variable_declarator"]
        return ast.VariableDeclaration(kind=kind, declarations=decls)

    def _lower_variable_declaration(self, node: tree_sitter.Node) -> ast.VariableDeclaration:
        decls = [self._lower_variable_declarator(ch) for ch in self._named_children(node) if ch.type == "variable_declarator"]
        return ast.VariableDeclaration(kind="var", declarations=decls)

    def _lower_variable_declarator(self, node: tree_sitter.Node) -> ast.VariableDeclarator:
        name_n = node.child_by_field_name("name")
        val_n = node.child_by_field_name("value")
        assert name_n is not None
        return ast.VariableDeclarator(
            id=self.lower_pattern_or_expr(name_n),
            init=self.lower_node(val_n) if val_n is not None else None,
        )

    def _lower_formal_parameters(self, node: tree_sitter.Node) -> List[ast.Node]:
        return [self.lower_pattern_or_expr(ch) for ch in self._named_children(node)]

    def _extract_fn_parts(self, node: tree_sitter.Node) -> Tuple[Optional[ast.Identifier], List[ast.Node], ast.BlockStatement, bool, bool]:
        tokens = [c.type for c in self._all_non_comment_children(node) if not c.is_named]
        is_async = "async" in tokens
        is_gen = "*" in tokens or "generator" in node.type
        name_n = node.child_by_field_name("name")
        params_n = node.child_by_field_name("parameters")
        body_n = node.child_by_field_name("body")
        assert params_n is not None and body_n is not None
        fn_id = ast.Identifier(self._text(name_n)) if name_n is not None else None
        params = self._lower_formal_parameters(params_n)
        body = self._lower_statement_block(body_n)
        return fn_id, params, body, is_async, is_gen

    def _lower_function_declaration(self, node: tree_sitter.Node) -> ast.FunctionDeclaration:
        fn_id, params, body, is_async, is_gen = self._extract_fn_parts(node)
        return ast.FunctionDeclaration(
            id=fn_id, params=params, body=body, is_async=is_async, is_generator=is_gen,
            is_hot=self._is_pragma_hot(node),
        )

    def _lower_generator_function_declaration(self, node: tree_sitter.Node) -> ast.FunctionDeclaration:
        fn_id, params, body, is_async, _ = self._extract_fn_parts(node)
        return ast.FunctionDeclaration(
            id=fn_id, params=params, body=body, is_async=is_async, is_generator=True,
            is_hot=self._is_pragma_hot(node),
        )

    def _lower_function_expression(self, node: tree_sitter.Node) -> ast.FunctionExpression:
        fn_id, params, body, is_async, is_gen = self._extract_fn_parts(node)
        return ast.FunctionExpression(
            id=fn_id, params=params, body=body, is_async=is_async, is_generator=is_gen,
            is_hot=self._is_pragma_hot(node),
        )

    def _lower_function(self, node: tree_sitter.Node) -> ast.FunctionExpression:
        return self._lower_function_expression(node)

    def _lower_generator_function(self, node: tree_sitter.Node) -> ast.FunctionExpression:
        fn_id, params, body, is_async, _ = self._extract_fn_parts(node)
        return ast.FunctionExpression(
            id=fn_id, params=params, body=body, is_async=is_async, is_generator=True,
            is_hot=self._is_pragma_hot(node),
        )

    def _lower_arrow_function(self, node: tree_sitter.Node) -> ast.ArrowFunctionExpression:
        tokens = [c.type for c in self._all_non_comment_children(node) if not c.is_named]
        is_async = "async" in tokens
        param_n = node.child_by_field_name("parameter")
        params_n = node.child_by_field_name("parameters")
        body_n = node.child_by_field_name("body")
        assert body_n is not None
        if param_n is not None:
            params = [self.lower_pattern_or_expr(param_n)]
        elif params_n is not None:
            params = self._lower_formal_parameters(params_n)
        else:
            params = []
        body = self.lower_node(body_n)
        return ast.ArrowFunctionExpression(
            params=params, body=body, is_async=is_async, is_hot=self._is_pragma_hot(node)
        )

    def _lower_class_parts(self, node: tree_sitter.Node) -> Tuple[Optional[ast.Identifier], Optional[ast.Node], ast.ClassBody]:
        name_n = node.child_by_field_name("name")
        body_n = node.child_by_field_name("body")
        assert body_n is not None
        cls_id = ast.Identifier(self._text(name_n)) if name_n is not None else None
        super_cls: Optional[ast.Node] = None
        for ch in self._named_children(node):
            if ch.type == "class_heritage":
                super_cls = self.lower_node(self._named_children(ch)[0])
        members: List[ast.Node] = []
        for m in self._named_children(body_n):
            if m.type == "method_definition":
                members.append(self._lower_method_definition(m))
            elif m.type == "field_definition":
                members.append(self._lower_field_definition(m))
            elif m.type == "class_static_block":
                b_n = m.child_by_field_name("body")
                assert b_n is not None
                members.append(ast.StaticBlock(body=self._lower_statement_block(b_n).body))
        return cls_id, super_cls, ast.ClassBody(body=members)

    def _lower_class_declaration(self, node: tree_sitter.Node) -> ast.ClassDeclaration:
        cls_id, super_cls, body = self._lower_class_parts(node)
        return ast.ClassDeclaration(id=cls_id, super_class=super_cls, body=body)

    def _lower_class(self, node: tree_sitter.Node) -> ast.ClassExpression:
        cls_id, super_cls, body = self._lower_class_parts(node)
        return ast.ClassExpression(id=cls_id, super_class=super_cls, body=body)

    def _lower_property_key(self, key_n: tree_sitter.Node) -> Tuple[ast.Node, bool]:
        if key_n.type == "computed_property_name":
            inner = self._named_children(key_n)[0]
            return self.lower_node(inner), True
        if key_n.type in ("property_identifier", "identifier"):
            return ast.Identifier(self._text(key_n)), False
        if key_n.type == "private_property_identifier":
            return ast.PrivateIdentifier(self._text(key_n).lstrip("#")), False
        return self.lower_node(key_n), False

    def _lower_method_definition(self, node: tree_sitter.Node) -> ast.MethodDefinition:
        name_n = node.child_by_field_name("name")
        params_n = node.child_by_field_name("parameters")
        body_n = node.child_by_field_name("body")
        assert name_n is not None and params_n is not None and body_n is not None

        prefix_tokens = [
            c.type for c in self._all_non_comment_children(node)
            if not c.is_named and c.start_byte < name_n.start_byte
        ]
        is_static = "static" in prefix_tokens
        is_async = "async" in prefix_tokens
        is_gen = "*" in prefix_tokens
        if "get" in prefix_tokens:
            kind = "get"
        elif "set" in prefix_tokens:
            kind = "set"
        else:
            kind = "method"

        key_ast, computed = self._lower_property_key(name_n)
        if not computed and not is_static and kind == "method":
            if isinstance(key_ast, ast.Identifier) and key_ast.name == "constructor":
                kind = "constructor"
            elif isinstance(key_ast, ast.StringLiteral) and key_ast.value == "constructor":
                kind = "constructor"

        fn_expr = ast.FunctionExpression(
            id=None,
            params=self._lower_formal_parameters(params_n),
            body=self._lower_statement_block(body_n),
            is_async=is_async,
            is_generator=is_gen,
            is_hot=self._is_pragma_hot(node),
        )
        return ast.MethodDefinition(
            key=key_ast, value=fn_expr, kind=kind, computed=computed, is_static=is_static
        )

    def _lower_field_definition(self, node: tree_sitter.Node) -> ast.FieldDefinition:
        prop_n = node.child_by_field_name("property")
        val_n = node.child_by_field_name("value")
        assert prop_n is not None
        prefix_tokens = [
            c.type for c in self._all_non_comment_children(node)
            if not c.is_named and c.start_byte < prop_n.start_byte
        ]
        is_static = "static" in prefix_tokens
        key_ast, computed = self._lower_property_key(prop_n)
        if isinstance(key_ast, ast.StringLiteral) and not computed:
            key_ast.encryptable = False
        val_ast = self.lower_node(val_n) if val_n is not None else None
        return ast.FieldDefinition(key=key_ast, value=val_ast, computed=computed, is_static=is_static)

    def lower_pattern_or_expr(self, node: tree_sitter.Node) -> ast.Node:
        t = node.type
        if t == "object_pattern":
            return self._lower_object_pattern(node)
        if t == "array_pattern":
            return self._lower_array_pattern(node)
        if t == "rest_pattern":
            return ast.RestElement(argument=self.lower_pattern_or_expr(self._named_children(node)[0]))
        if t == "assignment_pattern":
            left_n = node.child_by_field_name("left")
            right_n = node.child_by_field_name("right")
            assert left_n is not None and right_n is not None
            return ast.AssignmentPattern(
                left=self.lower_pattern_or_expr(left_n),
                right=self.lower_node(right_n),
            )
        if t == "shorthand_property_identifier_pattern":
            name = self._text(node)
            return ast.Identifier(name)
        return self.lower_node(node)

    def _lower_object_pattern(self, node: tree_sitter.Node) -> ast.ObjectPattern:
        props: List[ast.Node] = []
        for ch in self._named_children(node):
            if ch.type == "shorthand_property_identifier_pattern":
                name = self._text(ch)
                props.append(ast.AssignmentProperty(
                    key=ast.Identifier(name),
                    value=ast.Identifier(name),
                    computed=False,
                    shorthand=True,
                ))
            elif ch.type == "object_assignment_pattern":
                left_n = ch.child_by_field_name("left")
                right_n = ch.child_by_field_name("right")
                assert left_n is not None and right_n is not None
                lhs_ident = self.lower_pattern_or_expr(left_n)
                assert isinstance(lhs_ident, ast.Identifier)
                props.append(ast.AssignmentProperty(
                    key=ast.Identifier(lhs_ident.name),
                    value=ast.AssignmentPattern(left=ast.Identifier(lhs_ident.name), right=self.lower_node(right_n)),
                    computed=False,
                    shorthand=True,
                ))
            elif ch.type == "pair_pattern":
                key_n = ch.child_by_field_name("key")
                val_n = ch.child_by_field_name("value")
                assert key_n is not None and val_n is not None
                key_ast, computed = self._lower_property_key(key_n)
                if isinstance(key_ast, ast.StringLiteral) and not computed:
                    key_ast.encryptable = False
                props.append(ast.AssignmentProperty(
                    key=key_ast,
                    value=self.lower_pattern_or_expr(val_n),
                    computed=computed,
                    shorthand=False,
                ))
            elif ch.type == "rest_pattern":
                props.append(ast.RestElement(argument=self.lower_pattern_or_expr(self._named_children(ch)[0])))
        return ast.ObjectPattern(properties=props)

    def _lower_array_pattern(self, node: tree_sitter.Node) -> ast.ArrayPattern:
        elements: List[Optional[ast.Node]] = []
        expect_elem = True
        for ch in self._all_non_comment_children(node):
            if ch.type in ("[", "]"):
                continue
            if ch.type == ",":
                if expect_elem:
                    elements.append(None)
                expect_elem = True
            elif ch.is_named:
                elements.append(self.lower_pattern_or_expr(ch))
                expect_elem = False
        return ast.ArrayPattern(elements=elements)

    def _expr_to_assign_target(self, node: tree_sitter.Node) -> ast.Node:
        t = node.type
        if t in ("object_pattern", "array_pattern", "rest_pattern", "assignment_pattern"):
            return self.lower_pattern_or_expr(node)
        if t == "parenthesized_expression":
            return self._expr_to_assign_target(self._named_children(node)[0])
        if t == "object":
            props: List[ast.Node] = []
            for ch in self._named_children(node):
                if ch.type == "shorthand_property_identifier":
                    name = self._text(ch)
                    props.append(ast.AssignmentProperty(
                        key=ast.Identifier(name), value=ast.Identifier(name), computed=False, shorthand=True
                    ))
                elif ch.type == "object_assignment_pattern":
                    left_n = ch.child_by_field_name("left")
                    right_n = ch.child_by_field_name("right")
                    assert left_n is not None and right_n is not None
                    name = self._text(left_n)
                    props.append(ast.AssignmentProperty(
                        key=ast.Identifier(name),
                        value=ast.AssignmentPattern(left=ast.Identifier(name), right=self.lower_node(right_n)),
                        computed=False,
                        shorthand=True,
                    ))
                elif ch.type == "pair":
                    key_n = ch.child_by_field_name("key")
                    val_n = ch.child_by_field_name("value")
                    assert key_n is not None and val_n is not None
                    key_ast, computed = self._lower_property_key(key_n)
                    if isinstance(key_ast, ast.StringLiteral) and not computed:
                        key_ast.encryptable = False
                    props.append(ast.AssignmentProperty(
                        key=key_ast,
                        value=self._expr_to_assign_target(val_n),
                        computed=computed,
                        shorthand=False,
                    ))
                elif ch.type == "spread_element":
                    props.append(ast.RestElement(argument=self._expr_to_assign_target(self._named_children(ch)[0])))
            return ast.ObjectPattern(properties=props)
        if t == "array":
            elements: List[Optional[ast.Node]] = []
            expect_elem = True
            for ch in self._all_non_comment_children(node):
                if ch.type in ("[", "]"):
                    continue
                if ch.type == ",":
                    if expect_elem:
                        elements.append(None)
                    expect_elem = True
                elif ch.is_named:
                    if ch.type == "spread_element":
                        elements.append(ast.RestElement(argument=self._expr_to_assign_target(self._named_children(ch)[0])))
                    else:
                        elements.append(self._expr_to_assign_target(ch))
                    expect_elem = False
            return ast.ArrayPattern(elements=elements)
        if t == "assignment_expression":
            left_n = node.child_by_field_name("left")
            right_n = node.child_by_field_name("right")
            assert left_n is not None and right_n is not None
            return ast.AssignmentPattern(
                left=self._expr_to_assign_target(left_n),
                right=self.lower_node(right_n),
            )
        return self.lower_node(node)

    def _lower_identifier(self, node: tree_sitter.Node) -> ast.Identifier:
        return ast.Identifier(self._text(node))

    def _lower_private_property_identifier(self, node: tree_sitter.Node) -> ast.PrivateIdentifier:
        return ast.PrivateIdentifier(self._text(node).lstrip("#"))

    def _lower_this(self, node: tree_sitter.Node) -> ast.ThisExpression:
        return ast.ThisExpression()

    def _lower_super(self, node: tree_sitter.Node) -> ast.SuperExpression:
        return ast.SuperExpression()

    def _lower_true(self, node: tree_sitter.Node) -> ast.BooleanLiteral:
        return ast.BooleanLiteral(True)

    def _lower_false(self, node: tree_sitter.Node) -> ast.BooleanLiteral:
        return ast.BooleanLiteral(False)

    def _lower_null(self, node: tree_sitter.Node) -> ast.NullLiteral:
        return ast.NullLiteral()

    def _lower_undefined(self, node: tree_sitter.Node) -> ast.UndefinedLiteral:
        return ast.UndefinedLiteral()

    def _lower_number(self, node: tree_sitter.Node) -> Union[ast.NumericLiteral, ast.BigIntLiteral]:
        raw = self._text(node)
        if raw.endswith("n"):
            return ast.BigIntLiteral(raw=raw.replace("_", ""))
        val, is_int = parse_numeric_literal(raw)
        return ast.NumericLiteral(value=val, raw=raw, is_int=is_int)

    def _lower_string(self, node: tree_sitter.Node) -> ast.StringLiteral:
        raw = self._text(node)
        inner = raw[1:-1] if len(raw) >= 2 and raw[0] in ("'", '"') else raw
        decoded = decode_js_escapes(inner, is_template=False)
        return ast.StringLiteral(value=decoded, raw=raw, encryptable=True)

    def _lower_regex(self, node: tree_sitter.Node) -> ast.RegExpLiteral:
        pat_n = node.child_by_field_name("pattern")
        flg_n = node.child_by_field_name("flags")
        pattern = self._text(pat_n) if pat_n is not None else ""
        flags = self._text(flg_n) if flg_n is not None else ""
        return ast.RegExpLiteral(pattern=pattern, flags=flags)

    def _lower_template_string(self, node: tree_sitter.Node, is_tagged: bool = False) -> ast.TemplateLiteral:
        quasis: List[str] = []
        raw_quasis: List[str] = []
        expressions: List[ast.Node] = []
        cur_raw: List[str] = []

        for ch in node.children:
            if ch.type == "`":
                continue
            if ch.type == "template_substitution":
                raw_str = "".join(cur_raw)
                raw_quasis.append(raw_str.replace("\r\n", "\n").replace("\r", "\n"))
                quasis.append(decode_js_escapes(raw_str, is_template=True) if not is_tagged else raw_str)
                cur_raw = []
                expr_n = self._named_children(ch)[0]
                expressions.append(self.lower_node(expr_n))
            else:
                cur_raw.append(self._text(ch))

        raw_str = "".join(cur_raw)
        raw_quasis.append(raw_str.replace("\r\n", "\n").replace("\r", "\n"))
        quasis.append(decode_js_escapes(raw_str, is_template=True) if not is_tagged else raw_str)
        return ast.TemplateLiteral(quasis=quasis, raw_quasis=raw_quasis, expressions=expressions)

    def _lower_call_expression(self, node: tree_sitter.Node) -> ast.Node:
        fn_n = node.child_by_field_name("function")
        args_n = node.child_by_field_name("arguments")
        opt_n = node.child_by_field_name("optional_chain")
        assert fn_n is not None and args_n is not None

        if args_n.type == "template_string":
            return ast.TaggedTemplateExpression(
                tag=self.lower_node(fn_n),
                quasi=self._lower_template_string(args_n, is_tagged=True),
            )

        if fn_n.type == "import":
            arg_nodes = self._lower_arguments(args_n)
            return ast.ImportExpression(source=arg_nodes[0])

        return ast.CallExpression(
            callee=self.lower_node(fn_n),
            arguments=self._lower_arguments(args_n),
            optional=(opt_n is not None),
        )

    def _lower_arguments(self, node: tree_sitter.Node) -> List[ast.Node]:
        return [self.lower_node(ch) for ch in self._named_children(node)]

    def _lower_new_expression(self, node: tree_sitter.Node) -> ast.NewExpression:
        ctor_n = node.child_by_field_name("constructor")
        args_n = node.child_by_field_name("arguments")
        assert ctor_n is not None
        args = self._lower_arguments(args_n) if args_n is not None else []
        return ast.NewExpression(callee=self.lower_node(ctor_n), arguments=args)

    def _lower_member_expression(self, node: tree_sitter.Node) -> ast.MemberExpression:
        obj_n = node.child_by_field_name("object")
        prop_n = node.child_by_field_name("property")
        opt_n = node.child_by_field_name("optional_chain")
        assert obj_n is not None and prop_n is not None
        if prop_n.type == "private_property_identifier":
            prop_ast: ast.Node = ast.PrivateIdentifier(self._text(prop_n).lstrip("#"))
        else:
            prop_ast = ast.Identifier(self._text(prop_n))
        return ast.MemberExpression(
            object=self.lower_node(obj_n),
            property=prop_ast,
            computed=False,
            optional=(opt_n is not None),
        )

    def _lower_subscript_expression(self, node: tree_sitter.Node) -> ast.MemberExpression:
        obj_n = node.child_by_field_name("object")
        idx_n = node.child_by_field_name("index")
        opt_n = node.child_by_field_name("optional_chain")
        assert obj_n is not None and idx_n is not None
        return ast.MemberExpression(
            object=self.lower_node(obj_n),
            property=self.lower_node(idx_n),
            computed=True,
            optional=(opt_n is not None),
        )

    def _lower_meta_property(self, node: tree_sitter.Node) -> ast.MetaProperty:
        parts = [self._text(c) for c in self._all_non_comment_children(node) if c.type != "."]
        return ast.MetaProperty(meta=parts[0], property=parts[1])

    def _lower_parenthesized_expression(self, node: tree_sitter.Node) -> ast.Node:
        return self.lower_node(self._named_children(node)[0])

    def _lower_sequence_expression(self, node: tree_sitter.Node) -> ast.SequenceExpression:
        exprs: List[ast.Node] = []
        for ch in self._named_children(node):
            lowered = self.lower_node(ch)
            if isinstance(lowered, ast.SequenceExpression):
                exprs.extend(lowered.expressions)
            else:
                exprs.append(lowered)
        return ast.SequenceExpression(expressions=exprs)

    def _lower_spread_element(self, node: tree_sitter.Node) -> ast.SpreadElement:
        return ast.SpreadElement(argument=self.lower_node(self._named_children(node)[0]))

    def _lower_array(self, node: tree_sitter.Node) -> ast.ArrayExpression:
        elements: List[Optional[ast.Node]] = []
        expect_elem = True
        for ch in self._all_non_comment_children(node):
            if ch.type in ("[", "]"):
                continue
            if ch.type == ",":
                if expect_elem:
                    elements.append(None)
                expect_elem = True
            elif ch.is_named:
                elements.append(self.lower_node(ch))
                expect_elem = False
        return ast.ArrayExpression(elements=elements)

    def _lower_object(self, node: tree_sitter.Node) -> ast.ObjectExpression:
        props: List[ast.Node] = []
        for ch in self._named_children(node):
            if ch.type == "shorthand_property_identifier":
                name = self._text(ch)
                props.append(ast.Property(
                    key=ast.Identifier(name),
                    value=ast.Identifier(name),
                    kind="init",
                    computed=False,
                    shorthand=True,
                ))
            elif ch.type == "pair":
                key_n = ch.child_by_field_name("key")
                val_n = ch.child_by_field_name("value")
                assert key_n is not None and val_n is not None
                key_ast, computed = self._lower_property_key(key_n)
                if isinstance(key_ast, ast.StringLiteral) and not computed:
                    key_ast.encryptable = False
                props.append(ast.Property(
                    key=key_ast,
                    value=self.lower_node(val_n),
                    kind="init",
                    computed=computed,
                    shorthand=False,
                ))
            elif ch.type == "method_definition":
                md = self._lower_method_definition(ch)
                if isinstance(md.key, ast.StringLiteral) and not md.computed:
                    md.key.encryptable = False
                prop_kind = md.kind if md.kind in ("get", "set") else "method"
                props.append(ast.Property(
                    key=md.key,
                    value=md.value,
                    kind=prop_kind,
                    computed=md.computed,
                    shorthand=False,
                ))
            elif ch.type == "spread_element":
                props.append(self._lower_spread_element(ch))
        return ast.ObjectExpression(properties=props)

    def _lower_binary_expression(self, node: tree_sitter.Node) -> Union[ast.BinaryExpression, ast.LogicalExpression]:
        left_n = node.child_by_field_name("left")
        right_n = node.child_by_field_name("right")
        op_n = node.child_by_field_name("operator")
        assert left_n is not None and right_n is not None and op_n is not None
        op = self._text(op_n)
        left_ast = self.lower_node(left_n)
        right_ast = self.lower_node(right_n)
        if op in ("&&", "||", "??"):
            return ast.LogicalExpression(operator=op, left=left_ast, right=right_ast)
        return ast.BinaryExpression(operator=op, left=left_ast, right=right_ast)

    def _lower_unary_expression(self, node: tree_sitter.Node) -> ast.UnaryExpression:
        op_n = node.child_by_field_name("operator")
        arg_n = node.child_by_field_name("argument")
        assert op_n is not None and arg_n is not None
        return ast.UnaryExpression(operator=self._text(op_n), argument=self.lower_node(arg_n), prefix=True)

    def _lower_update_expression(self, node: tree_sitter.Node) -> ast.UpdateExpression:
        op_n = node.child_by_field_name("operator")
        arg_n = node.child_by_field_name("argument")
        assert op_n is not None and arg_n is not None
        prefix = op_n.start_byte < arg_n.start_byte
        return ast.UpdateExpression(operator=self._text(op_n), argument=self.lower_node(arg_n), prefix=prefix)

    def _lower_assignment_expression(self, node: tree_sitter.Node) -> ast.AssignmentExpression:
        left_n = node.child_by_field_name("left")
        right_n = node.child_by_field_name("right")
        assert left_n is not None and right_n is not None
        return ast.AssignmentExpression(
            operator="=",
            left=self._expr_to_assign_target(left_n),
            right=self.lower_node(right_n),
        )

    def _lower_augmented_assignment_expression(self, node: tree_sitter.Node) -> ast.AssignmentExpression:
        left_n = node.child_by_field_name("left")
        right_n = node.child_by_field_name("right")
        op_n = node.child_by_field_name("operator")
        assert left_n is not None and right_n is not None and op_n is not None
        return ast.AssignmentExpression(
            operator=self._text(op_n),
            left=self.lower_node(left_n),
            right=self.lower_node(right_n),
        )

    def _lower_ternary_expression(self, node: tree_sitter.Node) -> ast.ConditionalExpression:
        cond_n = node.child_by_field_name("condition")
        cons_n = node.child_by_field_name("consequence")
        alt_n = node.child_by_field_name("alternative")
        assert cond_n is not None and cons_n is not None and alt_n is not None
        return ast.ConditionalExpression(
            test=self.lower_node(cond_n),
            consequent=self.lower_node(cons_n),
            alternate=self.lower_node(alt_n),
        )

    def _lower_await_expression(self, node: tree_sitter.Node) -> ast.AwaitExpression:
        return ast.AwaitExpression(argument=self.lower_node(self._named_children(node)[0]))

    def _lower_yield_expression(self, node: tree_sitter.Node) -> ast.YieldExpression:
        tokens = [c.type for c in self._all_non_comment_children(node) if not c.is_named]
        delegate = "*" in tokens
        named = self._named_children(node)
        return ast.YieldExpression(
            argument=self.lower_node(named[0]) if named else None,
            delegate=delegate,
        )


def parse_js(source: str, filename: str = "<input>") -> ast.Program:
    tree, src_bytes = parse_cst(source)
    errors = find_cst_errors(tree.root_node, src_bytes)
    if errors:
        preview = "; ".join(errors[:5])
        raise JSSyntaxError(f"JavaScript syntax error in {filename}: {preview}")
    lowerer = _CSTLowerer(src_bytes)
    return lowerer.lower_program(tree.root_node)
