from __future__ import annotations

import math
from typing import List, Optional

from . import ast_nodes as ast

PREC_SEQUENCE = 1
PREC_YIELD = 2
PREC_ASSIGN = 3
PREC_CONDITIONAL = 4
PREC_NULLISH = 5
PREC_OR = 6
PREC_AND = 7
PREC_BIT_OR = 8
PREC_BIT_XOR = 9
PREC_BIT_AND = 10
PREC_EQUALITY = 11
PREC_RELATIONAL = 12
PREC_SHIFT = 13
PREC_ADD = 14
PREC_MUL = 15
PREC_EXP = 16
PREC_UNARY = 17
PREC_UPDATE = 18
PREC_CALL = 19
PREC_MEMBER = 20
PREC_PRIMARY = 21

_BIN_PREC = {
    "||": PREC_OR,
    "&&": PREC_AND,
    "??": PREC_NULLISH,
    "|": PREC_BIT_OR,
    "^": PREC_BIT_XOR,
    "&": PREC_BIT_AND,
    "==": PREC_EQUALITY,
    "!=": PREC_EQUALITY,
    "===": PREC_EQUALITY,
    "!==": PREC_EQUALITY,
    "<": PREC_RELATIONAL,
    "<=": PREC_RELATIONAL,
    ">": PREC_RELATIONAL,
    ">=": PREC_RELATIONAL,
    "in": PREC_RELATIONAL,
    "instanceof": PREC_RELATIONAL,
    "<<": PREC_SHIFT,
    ">>": PREC_SHIFT,
    ">>>": PREC_SHIFT,
    "+": PREC_ADD,
    "-": PREC_ADD,
    "*": PREC_MUL,
    "/": PREC_MUL,
    "%": PREC_MUL,
    "**": PREC_EXP,
}


def encode_js_string(val: str) -> str:
    parts: List[str] = ['"']
    for ch in val:
        cp = ord(ch)
        if ch == '"':
            parts.append('\\"')
        elif ch == "\\":
            parts.append("\\\\")
        elif ch == "\n":
            parts.append("\\n")
        elif ch == "\r":
            parts.append("\\r")
        elif ch == "\t":
            parts.append("\\t")
        elif ch == "\b":
            parts.append("\\b")
        elif ch == "\f":
            parts.append("\\f")
        elif ch == "\v":
            parts.append("\\v")
        elif cp == 0:
            parts.append("\\x00")
        elif cp < 0x20 or cp == 0x7F:
            parts.append(f"\\x{cp:02x}")
        elif cp in (0x2028, 0x2029) or (0xD800 <= cp <= 0xDFFF):
            parts.append(f"\\u{cp:04x}")
        else:
            parts.append(ch)
    parts.append('"')
    return "".join(parts)


class JSCodeGenerator:
    def generate(self, node: ast.Node) -> str:
        if isinstance(node, ast.Program):
            return self._emit_stmt_list(node.body)
        return self._emit_stmt(node)

    def _emit_stmt_list(self, stmts: List[ast.Node]) -> str:
        out: List[str] = []
        for s in stmts:
            rendered = self._emit_stmt(s)
            if rendered:
                out.append(rendered)
        return "".join(out)

    def _emit_stmt(self, node: ast.Node) -> str:
        t = type(node)
        if t is ast.BlockStatement:
            return "{" + self._emit_stmt_list(node.body) + "}"
        if t is ast.EmptyStatement:
            return ";"
        if t is ast.DebuggerStatement:
            return "debugger;"
        if t is ast.ExpressionStatement:
            s = self._emit_expr(node.expression, PREC_SEQUENCE)
            if self._needs_expr_stmt_parens(s):
                s = f"({s})"
            return s + ";"
        if t is ast.VariableDeclaration:
            return self._emit_var_decl(node) + ";"
        if t is ast.FunctionDeclaration:
            return self._emit_fn_decl(node)
        if t is ast.ClassDeclaration:
            return self._emit_class(node, is_expr=False)
        if t is ast.ReturnStatement:
            if node.argument is None:
                return "return;"
            arg = self._emit_expr(node.argument, PREC_SEQUENCE)
            return ("return" + arg + ";") if arg[0] in "([\"'`{" else f"return {arg};"
        if t is ast.ThrowStatement:
            arg = self._emit_expr(node.argument, PREC_SEQUENCE)
            return ("throw" + arg + ";") if arg[0] in "([\"'`{" else f"throw {arg};"
        if t is ast.BreakStatement:
            return f"break {node.label.name};" if node.label else "break;"
        if t is ast.ContinueStatement:
            return f"continue {node.label.name};" if node.label else "continue;"
        if t is ast.LabeledStatement:
            return f"{node.label.name}:{self._emit_stmt(node.body)}"
        if t is ast.IfStatement:
            return self._emit_if(node)
        if t is ast.WhileStatement:
            test = self._emit_expr(node.test, PREC_SEQUENCE)
            return f"while({test}){self._emit_sub_stmt(node.body)}"
        if t is ast.DoWhileStatement:
            test = self._emit_expr(node.test, PREC_SEQUENCE)
            body = self._emit_sub_stmt(node.body)
            sep = "" if body.endswith("}") or body.endswith(";") else ";"
            return f"do{self._space_before_stmt(body)}while({test});" if not body.startswith("{") else f"do{body}while({test});"
        if t is ast.ForStatement:
            init = ""
            if node.init is not None:
                if isinstance(node.init, ast.VariableDeclaration):
                    init = self._emit_var_decl(node.init, forbid_in=True)
                else:
                    init = self._emit_expr(node.init, PREC_SEQUENCE, forbid_in=True)
            test = self._emit_expr(node.test, PREC_SEQUENCE) if node.test is not None else ""
            upd = self._emit_expr(node.update, PREC_SEQUENCE) if node.update is not None else ""
            return f"for({init};{test};{upd}){self._emit_sub_stmt(node.body)}"
        if t is ast.ForInOfStatement:
            aw = " await" if node.is_await else ""
            op = "of" if node.is_of else "in"
            if isinstance(node.left, ast.VariableDeclaration):
                lhs = self._emit_var_decl(node.left)
            else:
                lhs = self._emit_pattern_or_expr(node.left, PREC_CALL)
                if lhs.startswith("let"):
                    lhs = f"({lhs})"
            rhs = self._emit_expr(node.right, PREC_ASSIGN if node.is_of else PREC_SEQUENCE)
            lsep = "" if lhs.endswith("]") or lhs.endswith("}") or lhs.endswith(")") else " "
            rsep = "" if rhs[0] in "([\"'`{" else " "
            return f"for{aw}({lhs}{lsep}{op}{rsep}{rhs}){self._emit_sub_stmt(node.body)}"
        if t is ast.SwitchStatement:
            disc = self._emit_expr(node.discriminant, PREC_SEQUENCE)
            cases_str: List[str] = []
            for c in node.cases:
                if c.test is None:
                    hdr = "default:"
                else:
                    tc = self._emit_expr(c.test, PREC_SEQUENCE)
                    hdr = f"case{tc}:" if tc[0] in "([\"'`{" else f"case {tc}:"
                cases_str.append(hdr + self._emit_stmt_list(c.consequent))
            return f"switch({disc}){{{''.join(cases_str)}}}"
        if t is ast.TryStatement:
            s = f"try{self._emit_stmt(node.block)}"
            if node.handler is not None:
                if node.handler.param is not None:
                    p = self._emit_pattern_or_expr(node.handler.param, PREC_ASSIGN)
                    s += f"catch({p}){self._emit_stmt(node.handler.body)}"
                else:
                    s += f"catch{self._emit_stmt(node.handler.body)}"
            if node.finalizer is not None:
                s += f"finally{self._emit_stmt(node.finalizer)}"
            return s
        if t is ast.ImportDeclaration:
            return self._emit_import(node)
        if t is ast.ExportNamedDeclaration:
            return self._emit_export_named(node)
        if t is ast.ExportDefaultDeclaration:
            return self._emit_export_default(node)
        if t is ast.ExportAllDeclaration:
            src = encode_js_string(node.source.value)
            if node.exported is not None:
                exp = self._emit_module_export_name(node.exported)
                return f"export*as {exp} from{src};"
            return f"export*from{src};"
        s = self._emit_expr(node, PREC_SEQUENCE)
        if self._needs_expr_stmt_parens(s):
            s = f"({s})"
        return s + ";"

    def _space_before_stmt(self, s: str) -> str:
        return s if s[0] in "{([\"'`" else " " + s

    def _emit_sub_stmt(self, node: ast.Node) -> str:
        if isinstance(node, ast.BlockStatement):
            return self._emit_stmt(node)
        return self._emit_stmt(node)

    def _emit_if(self, node: ast.IfStatement) -> str:
        test = self._emit_expr(node.test, PREC_SEQUENCE)
        cons_node = node.consequent
        if node.alternate is not None and self._has_dangling_if(cons_node):
            cons_node = ast.BlockStatement(body=[cons_node])
        cons = self._emit_sub_stmt(cons_node)
        if node.alternate is None:
            return f"if({test}){cons}"
        alt = self._emit_sub_stmt(node.alternate)
        sep_before_else = "" if cons.endswith("}") or cons.endswith(";") else ";"
        sep_after_else = "" if alt[0] in "{(" else " "
        return f"if({test}){cons}{sep_before_else}else{sep_after_else}{alt}"

    def _has_dangling_if(self, node: ast.Node) -> bool:
        if isinstance(node, ast.IfStatement):
            if node.alternate is None:
                return True
            return self._has_dangling_if(node.alternate)
        if isinstance(node, (ast.WhileStatement, ast.ForStatement, ast.ForInOfStatement, ast.LabeledStatement)):
            return self._has_dangling_if(node.body)
        return False

    def _needs_expr_stmt_parens(self, s: str) -> bool:
        if s.startswith("{") or s.startswith("class ") or s.startswith("class{") or s.startswith("let["):
            return True
        if s.startswith("function") and (len(s) == 8 or not (s[8].isalnum() or s[8] in "_$")):
            return True
        if s.startswith("async function"):
            return True
        return False

    def _emit_var_decl(self, node: ast.VariableDeclaration, forbid_in: bool = False) -> str:
        parts: List[str] = []
        for d in node.declarations:
            lhs = self._emit_pattern_or_expr(d.id, PREC_ASSIGN)
            if d.init is not None:
                rhs = self._emit_expr(d.init, PREC_ASSIGN, forbid_in=forbid_in)
                parts.append(f"{lhs}={rhs}")
            else:
                parts.append(lhs)
        joined = ",".join(parts)
        sep = "" if joined[0] in "{[" else " "
        return f"{node.kind}{sep}{joined}"

    def _emit_fn_decl(self, node: ast.FunctionDeclaration) -> str:
        prefix = "async " if node.is_async else ""
        star = "*" if node.is_generator else ""
        name = node.id.name if node.id is not None else ""
        sep = " " if (not star and name) else ""
        params = ",".join(self._emit_pattern_or_expr(p, PREC_ASSIGN) for p in node.params)
        return f"{prefix}function{star}{sep}{name}({params}){self._emit_stmt(node.body)}"

    def _emit_class(self, node: ast.ClassDeclaration | ast.ClassExpression, is_expr: bool) -> str:
        head = "class"
        if node.id is not None:
            head += f" {node.id.name}"
        if node.super_class is not None:
            sc = self._emit_expr(node.super_class, PREC_MEMBER)
            head += f" extends {sc}" if not sc.startswith("(") else f" extends{sc}"
        members: List[str] = []
        for m in node.body.body:
            if isinstance(m, ast.MethodDefinition):
                members.append(self._emit_method_def(m))
            elif isinstance(m, ast.FieldDefinition):
                st = "static " if m.is_static else ""
                k = self._emit_prop_key(m.key, m.computed)
                if m.is_static and not k.startswith("[") and not k.startswith("#"):
                    hdr = f"static {k}"
                else:
                    hdr = f"{st.rstrip()}{k}" if (st and k.startswith("[")) else f"{st}{k}"
                if m.value is not None:
                    members.append(f"{hdr}={self._emit_expr(m.value, PREC_ASSIGN)};")
                else:
                    members.append(f"{hdr};")
            elif isinstance(m, ast.StaticBlock):
                members.append(f"static{{{self._emit_stmt_list(m.body)}}}")
        return f"{head}{{{''.join(members)}}}"

    def _emit_method_def(self, m: ast.MethodDefinition) -> str:
        mods: List[str] = []
        if m.is_static:
            mods.append("static")
        if m.kind in ("get", "set"):
            mods.append(m.kind)
        if m.value.is_async:
            mods.append("async")
        mod_str = " ".join(mods)
        star = "*" if m.value.is_generator else ""
        key_str = self._emit_prop_key(m.key, m.computed)
        if star:
            prefix = f"{mod_str}*" if mod_str else "*"
            full_key = f"{prefix}{key_str}"
        else:
            if mod_str:
                sep = "" if key_str.startswith("[") else " "
                full_key = f"{mod_str}{sep}{key_str}"
            else:
                full_key = key_str
        params = ",".join(self._emit_pattern_or_expr(p, PREC_ASSIGN) for p in m.value.params)
        return f"{full_key}({params}){self._emit_stmt(m.value.body)}"

    def _emit_prop_key(self, key: ast.Node, computed: bool) -> str:
        if computed:
            return f"[{self._emit_expr(key, PREC_ASSIGN)}]"
        if isinstance(key, ast.Identifier):
            return key.name
        if isinstance(key, ast.PrivateIdentifier):
            return f"#{key.name}"
        if isinstance(key, ast.StringLiteral):
            return encode_js_string(key.value)
        return self._emit_expr(key, PREC_PRIMARY)

    def _emit_module_export_name(self, node: ast.Node) -> str:
        if isinstance(node, ast.Identifier):
            return node.name
        if isinstance(node, ast.StringLiteral):
            return encode_js_string(node.value)
        return self._emit_expr(node, PREC_PRIMARY)

    def _emit_import(self, node: ast.ImportDeclaration) -> str:
        src = encode_js_string(node.source.value)
        if not node.specifiers:
            return f"import{src};"
        default_part: Optional[str] = None
        ns_part: Optional[str] = None
        named_parts: List[str] = []
        for sp in node.specifiers:
            if isinstance(sp, ast.ImportDefaultSpecifier):
                default_part = sp.local.name
            elif isinstance(sp, ast.ImportNamespaceSpecifier):
                ns_part = f"*as {sp.local.name}"
            elif isinstance(sp, ast.ImportSpecifier):
                imp = self._emit_module_export_name(sp.imported)
                loc = sp.local.name
                if isinstance(sp.imported, ast.Identifier) and imp == loc:
                    named_parts.append(imp)
                else:
                    named_parts.append(f"{imp} as {loc}")
        clauses: List[str] = []
        if default_part is not None:
            clauses.append(default_part)
        if ns_part is not None:
            clauses.append(ns_part)
        if named_parts:
            clauses.append("{" + ",".join(named_parts) + "}")
        clause_str = ",".join(clauses)
        sep_before = "" if clause_str.startswith("{") or clause_str.startswith("*") else " "
        sep_after = "" if clause_str.endswith("}") else " "
        return f"import{sep_before}{clause_str}{sep_after}from{src};"

    def _emit_export_named(self, node: ast.ExportNamedDeclaration) -> str:
        if node.declaration is not None:
            d = self._emit_stmt(node.declaration)
            return f"export {d}"
        specs: List[str] = []
        for sp in node.specifiers:
            loc = self._emit_module_export_name(sp.local)
            exp = self._emit_module_export_name(sp.exported)
            if isinstance(sp.local, ast.Identifier) and isinstance(sp.exported, ast.Identifier) and loc == exp:
                specs.append(loc)
            else:
                specs.append(f"{loc} as {exp}")
        clause = "{" + ",".join(specs) + "}"
        if node.source is not None:
            return f"export{clause}from{encode_js_string(node.source.value)};"
        return f"export{clause};"

    def _emit_export_default(self, node: ast.ExportDefaultDeclaration) -> str:
        d = node.declaration
        if isinstance(d, ast.FunctionDeclaration):
            return f"export default {self._emit_fn_decl(d)}"
        if isinstance(d, ast.ClassDeclaration):
            return f"export default {self._emit_class(d, is_expr=False)}"
        expr = self._emit_expr(d, PREC_ASSIGN)
        if self._needs_expr_stmt_parens(expr):
            expr = f"({expr})"
        return f"export default {expr};"

    def _emit_pattern_or_expr(self, node: ast.Node, parent_prec: int) -> str:
        if isinstance(node, ast.ObjectPattern):
            props: List[str] = []
            for p in node.properties:
                if isinstance(p, ast.RestElement):
                    props.append(f"...{self._emit_pattern_or_expr(p.argument, PREC_ASSIGN)}")
                elif isinstance(p, ast.AssignmentProperty):
                    if not p.computed and isinstance(p.key, ast.Identifier):
                        if isinstance(p.value, ast.Identifier) and p.value.name == p.key.name:
                            props.append(p.key.name)
                            continue
                        if (
                            isinstance(p.value, ast.AssignmentPattern)
                            and isinstance(p.value.left, ast.Identifier)
                            and p.value.left.name == p.key.name
                        ):
                            rhs = self._emit_expr(p.value.right, PREC_ASSIGN)
                            props.append(f"{p.key.name}={rhs}")
                            continue
                    k = self._emit_prop_key(p.key, p.computed)
                    v = self._emit_pattern_or_expr(p.value, PREC_ASSIGN)
                    props.append(f"{k}:{v}")
            return "{" + ",".join(props) + "}"
        if isinstance(node, ast.ArrayPattern):
            elems = [
                "" if el is None else self._emit_pattern_or_expr(el, PREC_ASSIGN)
                for el in node.elements
            ]
            trail = "," if (node.elements and node.elements[-1] is None) else ""
            return "[" + ",".join(elems) + trail + "]"
        if isinstance(node, ast.RestElement):
            return f"...{self._emit_pattern_or_expr(node.argument, PREC_ASSIGN)}"
        if isinstance(node, ast.AssignmentPattern):
            lhs = self._emit_pattern_or_expr(node.left, PREC_ASSIGN)
            rhs = self._emit_expr(node.right, PREC_ASSIGN)
            return f"{lhs}={rhs}"
        return self._emit_expr(node, parent_prec)

    def _wrap(self, s: str, my_prec: int, parent_prec: int) -> str:
        return f"({s})" if my_prec < parent_prec else s

    def _emit_expr(self, node: ast.Node, parent_prec: int, forbid_in: bool = False) -> str:
        t = type(node)

        if t is ast.Identifier:
            return node.name
        if t is ast.PrivateIdentifier:
            return f"#{node.name}"
        if t is ast.ThisExpression:
            return "this"
        if t is ast.SuperExpression:
            return "super"
        if t is ast.MetaProperty:
            return f"{node.meta}.{node.property}"
        if t is ast.NullLiteral:
            return "null"
        if t is ast.UndefinedLiteral:
            return self._wrap("void 0", PREC_UNARY, parent_prec)
        if t is ast.BooleanLiteral:
            return "!0" if (node.value and parent_prec <= PREC_UNARY) else ("true" if node.value else "false")
        if t is ast.NumericLiteral:
            if node.raw and not node.is_int:
                s = node.raw.replace("_", "")
            elif node.is_int:
                if node.raw and node.raw.lower().startswith("0x"):
                    s = node.raw.replace("_", "")
                else:
                    s = str(int(node.value))
            else:
                if math.isnan(node.value):
                    return "NaN"
                if math.isinf(node.value):
                    return "Infinity" if node.value > 0 else self._wrap("-Infinity", PREC_UNARY, parent_prec)
                s = repr(node.value)
            if s.startswith("-"):
                return self._wrap(s, PREC_UNARY, parent_prec)
            return s
        if t is ast.BigIntLiteral:
            return node.raw
        if t is ast.StringLiteral:
            return encode_js_string(node.value)
        if t is ast.RegExpLiteral:
            pat = node.pattern if node.pattern else "(?:)"
            return f"/{pat}/{node.flags}"
        if t is ast.TemplateLiteral:
            return self._emit_template(node, is_tagged=False)
        if t is ast.TaggedTemplateExpression:
            tag = self._emit_expr(node.tag, PREC_CALL)
            return f"{tag}{self._emit_template(node.quasi, is_tagged=True)}"
        if t is ast.ArrayExpression:
            elems: List[str] = []
            for el in node.elements:
                if el is None:
                    elems.append("")
                elif isinstance(el, ast.SpreadElement):
                    elems.append(f"...{self._emit_expr(el.argument, PREC_ASSIGN)}")
                else:
                    elems.append(self._emit_expr(el, PREC_ASSIGN))
            trail = "," if (node.elements and node.elements[-1] is None) else ""
            return "[" + ",".join(elems) + trail + "]"
        if t is ast.ObjectExpression:
            return self._emit_object(node)
        if t is ast.SpreadElement:
            return f"...{self._emit_expr(node.argument, PREC_ASSIGN)}"
        if t is ast.FunctionExpression:
            prefix = "async " if node.is_async else ""
            star = "*" if node.is_generator else ""
            name = node.id.name if node.id is not None else ""
            sep = " " if (not star and name) else ""
            params = ",".join(self._emit_pattern_or_expr(p, PREC_ASSIGN) for p in node.params)
            s = f"{prefix}function{star}{sep}({params}){self._emit_stmt(node.body)}" if not name else (
                f"{prefix}function{star}{sep}{name}({params}){self._emit_stmt(node.body)}"
            )
            return self._wrap(s, PREC_PRIMARY, parent_prec)
        if t is ast.ClassExpression:
            return self._wrap(self._emit_class(node, is_expr=True), PREC_PRIMARY, parent_prec)
        if t is ast.ArrowFunctionExpression:
            prefix = "async" if node.is_async else ""
            if len(node.params) == 1 and isinstance(node.params[0], ast.Identifier):
                p_str = node.params[0].name
                hdr = f"async {p_str}" if node.is_async else p_str
            else:
                params = ",".join(self._emit_pattern_or_expr(p, PREC_ASSIGN) for p in node.params)
                hdr = f"{prefix}({params})"
            if isinstance(node.body, ast.BlockStatement):
                b_str = self._emit_stmt(node.body)
            else:
                b_str = self._emit_expr(node.body, PREC_ASSIGN, forbid_in=forbid_in)
                if b_str.startswith("{"):
                    b_str = f"({b_str})"
            return self._wrap(f"{hdr}=>{b_str}", PREC_ASSIGN, parent_prec)
        if t is ast.MemberExpression:
            obj_s = self._emit_expr(node.object, PREC_CALL)
            if not node.computed and not node.optional and isinstance(node.object, ast.NumericLiteral):
                if "." not in obj_s and not obj_s.lower().startswith("0x") and not obj_s.startswith("("):
                    obj_s = f"({obj_s})"
            if isinstance(node.object, ast.NewExpression):
                obj_s = f"({obj_s})"
            if node.computed:
                prop_s = self._emit_expr(node.property, PREC_SEQUENCE)
                chain = "?.[" if node.optional else "["
                return self._wrap(f"{obj_s}{chain}{prop_s}]", PREC_CALL, parent_prec)
            else:
                prop_s = self._emit_prop_key(node.property, False)
                chain = "?." if node.optional else "."
                return self._wrap(f"{obj_s}{chain}{prop_s}", PREC_CALL, parent_prec)
        if t is ast.CallExpression:
            callee_s = self._emit_expr(node.callee, PREC_CALL)
            if isinstance(node.callee, (ast.FunctionExpression, ast.ClassExpression)):
                callee_s = f"({callee_s})"
            elif isinstance(node.callee, ast.NewExpression):
                callee_s = f"({callee_s})"
            args_s = ",".join(self._emit_expr(a, PREC_ASSIGN) for a in node.arguments)
            chain = "?.(" if node.optional else "("
            return self._wrap(f"{callee_s}{chain}{args_s})", PREC_CALL, parent_prec)
        if t is ast.NewExpression:
            callee_prec = PREC_MEMBER
            callee_s = self._emit_expr(node.callee, callee_prec)
            if isinstance(node.callee, ast.CallExpression) or (
                isinstance(node.callee, ast.MemberExpression) and self._contains_call_or_opt(node.callee)
            ):
                if not (callee_s.startswith("(") and callee_s.endswith(")")):
                    callee_s = f"({callee_s})"
            args_s = ",".join(self._emit_expr(a, PREC_ASSIGN) for a in node.arguments)
            sep = "" if callee_s.startswith("(") else " "
            return self._wrap(f"new{sep}{callee_s}({args_s})", PREC_MEMBER, parent_prec)
        if t is ast.ImportExpression:
            return self._wrap(f"import({self._emit_expr(node.source, PREC_ASSIGN)})", PREC_CALL, parent_prec)
        if t is ast.UpdateExpression:
            arg_s = self._emit_expr(node.argument, PREC_UPDATE)
            if node.prefix:
                sep = " " if arg_s.startswith(node.operator[0]) else ""
                s = f"{node.operator}{sep}{arg_s}"
            else:
                s = f"{arg_s}{node.operator}"
            return self._wrap(s, PREC_UPDATE, parent_prec)
        if t is ast.UnaryExpression:
            arg_s = self._emit_expr(node.argument, PREC_UNARY)
            op = node.operator
            if op in ("typeof", "void", "delete"):
                sep = "" if arg_s[0] in "([\"'`" else " "
                s = f"{op}{sep}{arg_s}"
            else:
                sep = " " if (op in ("+", "-") and arg_s.startswith(op)) else ""
                s = f"{op}{sep}{arg_s}"
            return self._wrap(s, PREC_UNARY, parent_prec)
        if t is ast.AwaitExpression:
            arg_s = self._emit_expr(node.argument, PREC_UNARY)
            sep = "" if arg_s[0] in "([\"'`" else " "
            return self._wrap(f"await{sep}{arg_s}", PREC_UNARY, parent_prec)
        if t is ast.YieldExpression:
            star = "*" if node.delegate else ""
            if node.argument is None:
                s = f"yield{star}"
            else:
                arg_s = self._emit_expr(node.argument, PREC_ASSIGN)
                sep = "" if (star or arg_s[0] in "([\"'`") else " "
                s = f"yield{star}{sep}{arg_s}"
            return self._wrap(s, PREC_YIELD, parent_prec)
        if t is ast.BinaryExpression or t is ast.LogicalExpression:
            return self._emit_binary_or_logical(node, parent_prec, forbid_in=forbid_in)
        if t is ast.ConditionalExpression:
            test_s = self._emit_expr(node.test, PREC_NULLISH, forbid_in=forbid_in)
            if isinstance(node.test, (ast.ConditionalExpression, ast.AssignmentExpression, ast.YieldExpression, ast.SequenceExpression)):
                test_s = f"({test_s})"
            cons_s = self._emit_expr(node.consequent, PREC_ASSIGN)
            alt_s = self._emit_expr(node.alternate, PREC_ASSIGN, forbid_in=forbid_in)
            return self._wrap(f"{test_s}?{cons_s}:{alt_s}", PREC_CONDITIONAL, parent_prec)
        if t is ast.AssignmentExpression:
            lhs = self._emit_pattern_or_expr(node.left, PREC_CALL)
            rhs = self._emit_expr(node.right, PREC_ASSIGN, forbid_in=forbid_in)
            s = f"{lhs}{node.operator}{rhs}"
            if isinstance(node.left, ast.ObjectPattern) and parent_prec <= PREC_ASSIGN:
                return f"({s})"
            return self._wrap(s, PREC_ASSIGN, parent_prec)
        if t is ast.SequenceExpression:
            s = ",".join(self._emit_expr(e, PREC_ASSIGN, forbid_in=forbid_in) for e in node.expressions)
            return self._wrap(s, PREC_SEQUENCE, parent_prec)
        return self._emit_pattern_or_expr(node, parent_prec)

    def _contains_call_or_opt(self, node: ast.Node) -> bool:
        if isinstance(node, ast.CallExpression):
            return True
        if isinstance(node, ast.MemberExpression):
            return node.optional or self._contains_call_or_opt(node.object)
        return False

    def _emit_binary_or_logical(
        self,
        node: ast.BinaryExpression | ast.LogicalExpression,
        parent_prec: int,
        forbid_in: bool = False,
    ) -> str:
        op = node.operator
        prec = _BIN_PREC[op]

        if op == "**":
            left_s = self._emit_expr(node.left, PREC_UPDATE, forbid_in=forbid_in)
            if isinstance(node.left, (ast.UnaryExpression, ast.AwaitExpression)):
                if not (left_s.startswith("(") and left_s.endswith(")")):
                    left_s = f"({left_s})"
            right_s = self._emit_expr(node.right, PREC_EXP, forbid_in=forbid_in)
        else:
            left_s = self._emit_expr(node.left, prec, forbid_in=forbid_in)
            right_s = self._emit_expr(node.right, prec + 1, forbid_in=forbid_in)

        if op == "??":
            if isinstance(node.left, ast.LogicalExpression) and node.left.operator in ("&&", "||"):
                left_s = f"({left_s})"
            if isinstance(node.right, ast.LogicalExpression) and node.right.operator in ("&&", "||"):
                right_s = f"({right_s})"
        elif op in ("&&", "||"):
            if isinstance(node.left, ast.LogicalExpression) and node.left.operator == "??":
                left_s = f"({left_s})"
            if isinstance(node.right, ast.LogicalExpression) and node.right.operator == "??":
                right_s = f"({right_s})"

        if op in ("in", "instanceof"):
            lsep = "" if left_s.endswith(")") or left_s.endswith("]") or left_s.endswith('"') else " "
            rsep = "" if right_s[0] in "([\"'`{" else " "
            s = f"{left_s}{lsep}{op}{rsep}{right_s}"
            if forbid_in and op == "in":
                return f"({s})"
            return self._wrap(s, prec, parent_prec)

        sep = ""
        if (op == "+" and right_s.startswith("+")) or (op == "-" and right_s.startswith("-")):
            sep = " "
        elif op == "/" and right_s.startswith("/"):
            sep = " "
        elif op == "<" and right_s.startswith("!--"):
            sep = " "
        s = f"{left_s}{op}{sep}{right_s}"
        return self._wrap(s, prec, parent_prec)

    def _emit_object(self, node: ast.ObjectExpression) -> str:
        props: List[str] = []
        for p in node.properties:
            if isinstance(p, ast.SpreadElement):
                props.append(f"...{self._emit_expr(p.argument, PREC_ASSIGN)}")
            elif isinstance(p, ast.Property):
                if p.kind == "init":
                    if (
                        p.shorthand
                        and not p.computed
                        and isinstance(p.key, ast.Identifier)
                        and isinstance(p.value, ast.Identifier)
                        and p.key.name == p.value.name
                    ):
                        props.append(p.key.name)
                    else:
                        k = self._emit_prop_key(p.key, p.computed)
                        v = self._emit_expr(p.value, PREC_ASSIGN)
                        props.append(f"{k}:{v}")
                elif p.kind in ("get", "set"):
                    assert isinstance(p.value, ast.FunctionExpression)
                    k = self._emit_prop_key(p.key, p.computed)
                    sep = "" if k.startswith("[") else " "
                    params = ",".join(self._emit_pattern_or_expr(pr, PREC_ASSIGN) for pr in p.value.params)
                    props.append(f"{p.kind}{sep}{k}({params}){self._emit_stmt(p.value.body)}")
                elif p.kind == "method":
                    assert isinstance(p.value, ast.FunctionExpression)
                    async_p = "async" if p.value.is_async else ""
                    star = "*" if p.value.is_generator else ""
                    k = self._emit_prop_key(p.key, p.computed)
                    if star:
                        hdr = f"{async_p}*{k}"
                    elif async_p:
                        sep = "" if k.startswith("[") else " "
                        hdr = f"async{sep}{k}"
                    else:
                        hdr = k
                    params = ",".join(self._emit_pattern_or_expr(pr, PREC_ASSIGN) for pr in p.value.params)
                    props.append(f"{hdr}({params}){self._emit_stmt(p.value.body)}")
        return "{" + ",".join(props) + "}"

    def _emit_template(self, node: ast.TemplateLiteral, is_tagged: bool) -> str:
        parts: List[str] = ["`"]
        for i, q in enumerate(node.raw_quasis if is_tagged else node.quasis):
            if is_tagged:
                parts.append(q)
            else:
                parts.append(self._escape_template_chunk(q))
            if i < len(node.expressions):
                parts.append("${" + self._emit_expr(node.expressions[i], PREC_SEQUENCE) + "}")
        parts.append("`")
        return "".join(parts)

    def _escape_template_chunk(self, s: str) -> str:
        out: List[str] = []
        i = 0
        n = len(s)
        while i < n:
            ch = s[i]
            if ch == "\\":
                out.append("\\\\")
            elif ch == "`":
                out.append("\\`")
            elif ch == "$" and i + 1 < n and s[i + 1] == "{":
                out.append("\\$")
            elif ch == "\n":
                out.append("\\n")
            elif ch == "\r":
                out.append("\\r")
            elif ord(ch) in (0x2028, 0x2029):
                out.append(f"\\u{ord(ch):04x}")
            else:
                out.append(ch)
            i += 1
        return "".join(out)


def generate_js(node: ast.Node) -> str:
    return JSCodeGenerator().generate(node)
