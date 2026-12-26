from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from . import ast_nodes as ast


@dataclass(eq=False)
class Binding:
    name: str
    kind: str
    scope: "Scope"
    is_exported: bool = False
    is_imported: bool = False
    is_const: bool = False
    decl_identifiers: List[ast.Identifier] = field(default_factory=list)
    ref_identifiers: List[ast.Identifier] = field(default_factory=list)

    @property
    def can_rename(self) -> bool:
        if self.is_exported or self.is_imported:
            return False
        return True


@dataclass(eq=False)
class Scope:
    kind: str
    parent: Optional["Scope"] = None
    ast_node: Optional[ast.Node] = None
    bindings: Dict[str, Binding] = field(default_factory=dict)
    children: List["Scope"] = field(default_factory=list)

    def nearest_var_scope(self) -> "Scope":
        cur: Scope = self
        while cur.parent is not None and cur.kind not in ("module", "function"):
            cur = cur.parent
        return cur

    def resolve(self, name: str) -> Optional[Binding]:
        cur: Optional[Scope] = self
        while cur is not None:
            if name in cur.bindings:
                return cur.bindings[name]
            cur = cur.parent
        return None


@dataclass
class ModuleSignature:
    import_sources: List[str] = field(default_factory=list)
    import_bindings: List[Tuple[str, str]] = field(default_factory=list)
    exported_names: Set[str] = field(default_factory=set)
    reexport_sources: List[str] = field(default_factory=list)
    has_default_export: bool = False


@dataclass
class ScopeAnalysis:
    module_scope: Scope
    all_scopes: List[Scope]
    node_to_scope: Dict[int, Scope]
    ident_to_binding: Dict[int, Binding]
    globals_used: Set[str]
    all_property_names: Set[str]
    signature: ModuleSignature


def collect_pattern_identifiers(pattern: ast.Node) -> List[ast.Identifier]:
    out: List[ast.Identifier] = []

    def _walk_pat(p: Optional[ast.Node]) -> None:
        if p is None:
            return
        if isinstance(p, ast.Identifier):
            out.append(p)
        elif isinstance(p, ast.AssignmentPattern):
            _walk_pat(p.left)
        elif isinstance(p, ast.RestElement):
            _walk_pat(p.argument)
        elif isinstance(p, ast.ArrayPattern):
            for el in p.elements:
                _walk_pat(el)
        elif isinstance(p, ast.ObjectPattern):
            for prop in p.properties:
                if isinstance(prop, ast.RestElement):
                    _walk_pat(prop.argument)
                elif isinstance(prop, ast.AssignmentProperty):
                    _walk_pat(prop.value)

    _walk_pat(pattern)
    return out


class _ScopeBuilder:
    def __init__(self, hot_function_names: Optional[Set[str]] = None) -> None:
        self.module_scope = Scope(kind="module")
        self.all_scopes: List[Scope] = [self.module_scope]
        self.node_to_scope: Dict[int, Scope] = {}
        self.ident_to_binding: Dict[int, Binding] = {}
        self.globals_used: Set[str] = set()
        self.all_property_names: Set[str] = set()
        self.signature = ModuleSignature()
        self.hot_function_names: Set[str] = set(hot_function_names or ())
        self._unresolved: List[Tuple[ast.Identifier, Scope]] = []
        self._export_spec_locals: List[ast.Identifier] = []
        self._hot_ref_idents: List[Tuple[ast.Identifier, Scope]] = []
        self._fn_decl_map: Dict[Binding, ast.Node] = {}

    def _push_scope(self, kind: str, parent: Scope, node: Optional[ast.Node] = None) -> Scope:
        sc = Scope(kind=kind, parent=parent, ast_node=node)
        parent.children.append(sc)
        self.all_scopes.append(sc)
        if node is not None:
            self.node_to_scope[id(node)] = sc
        return sc

    def _declare(
        self,
        scope: Scope,
        ident: ast.Identifier,
        kind: str,
        is_exported: bool = False,
        is_imported: bool = False,
        is_const: bool = False,
        fn_node: Optional[ast.Node] = None,
    ) -> Binding:
        target_scope = scope.nearest_var_scope() if kind == "var" else scope
        existing = target_scope.bindings.get(ident.name)
        if existing is not None:
            existing.decl_identifiers.append(ident)
            existing.is_exported = existing.is_exported or is_exported
            existing.is_imported = existing.is_imported or is_imported
            existing.is_const = existing.is_const or is_const
            self.ident_to_binding[id(ident)] = existing
            if fn_node is not None:
                self._fn_decl_map[existing] = fn_node
            return existing
        b = Binding(
            name=ident.name,
            kind=kind,
            scope=target_scope,
            is_exported=is_exported,
            is_imported=is_imported,
            is_const=is_const,
            decl_identifiers=[ident],
        )
        target_scope.bindings[ident.name] = b
        self.ident_to_binding[id(ident)] = b
        if fn_node is not None:
            self._fn_decl_map[b] = fn_node
        return b

    def _record_ref(self, ident: ast.Identifier, scope: Scope) -> None:
        self._unresolved.append((ident, scope))

    def analyze(self, program: ast.Program) -> ScopeAnalysis:
        self.node_to_scope[id(program)] = self.module_scope
        for stmt in program.body:
            self._scan_stmt(stmt, self.module_scope, exported=False)

        for ident, sc in self._unresolved:
            binding = sc.resolve(ident.name)
            if binding is not None:
                binding.ref_identifiers.append(ident)
                self.ident_to_binding[id(ident)] = binding
            else:
                self.globals_used.add(ident.name)

        for loc_id in self._export_spec_locals:
            binding = self.module_scope.resolve(loc_id.name)
            if binding is not None:
                binding.is_exported = True

        self._propagate_hot_paths(program)

        return ScopeAnalysis(
            module_scope=self.module_scope,
            all_scopes=self.all_scopes,
            node_to_scope=self.node_to_scope,
            ident_to_binding=self.ident_to_binding,
            globals_used=self.globals_used,
            all_property_names=self.all_property_names,
            signature=self.signature,
        )

    def _scan_stmt(self, node: Optional[ast.Node], scope: Scope, exported: bool = False) -> None:
        if node is None:
            return
        t = type(node)

        if t is ast.ImportDeclaration:
            self.signature.import_sources.append(node.source.value)
            for sp in node.specifiers:
                if isinstance(sp, ast.ImportDefaultSpecifier):
                    self.signature.import_bindings.append((node.source.value, "default"))
                    self._declare(scope, sp.local, "import", is_imported=True, is_const=True)
                elif isinstance(sp, ast.ImportNamespaceSpecifier):
                    self.signature.import_bindings.append((node.source.value, "*"))
                    self._declare(scope, sp.local, "import", is_imported=True, is_const=True)
                elif isinstance(sp, ast.ImportSpecifier):
                    imp_name = sp.imported.name if isinstance(sp.imported, ast.Identifier) else sp.imported.value
                    self.signature.import_bindings.append((node.source.value, imp_name))
                    self._declare(scope, sp.local, "import", is_imported=True, is_const=True)
            return

        if t is ast.ExportNamedDeclaration:
            if node.source is not None:
                self.signature.reexport_sources.append(node.source.value)
            if node.declaration is not None:
                self._scan_stmt(node.declaration, scope, exported=True)
                self._record_exported_decl_names(node.declaration)
            for sp in node.specifiers:
                exp_name = sp.exported.name if isinstance(sp.exported, ast.Identifier) else sp.exported.value
                self.signature.exported_names.add(exp_name)
                if node.source is None and isinstance(sp.local, ast.Identifier):
                    self._record_ref(sp.local, scope)
                    self._export_spec_locals.append(sp.local)
            return

        if t is ast.ExportDefaultDeclaration:
            self.signature.has_default_export = True
            self.signature.exported_names.add("default")
            d = node.declaration
            if isinstance(d, (ast.FunctionDeclaration, ast.ClassDeclaration)):
                self._scan_stmt(d, scope, exported=True)
            else:
                self._scan_expr(d, scope)
            return

        if t is ast.ExportAllDeclaration:
            self.signature.reexport_sources.append(node.source.value)
            if node.exported is not None:
                exp_name = node.exported.name if isinstance(node.exported, ast.Identifier) else node.exported.value
                self.signature.exported_names.add(exp_name)
            return

        if t is ast.BlockStatement:
            blk_scope = self._push_scope("block", scope, node)
            for s in node.body:
                self._scan_stmt(s, blk_scope)
            return

        if t is ast.VariableDeclaration:
            is_const = (node.kind == "const")
            for decl in node.declarations:
                self._scan_pattern_decl(decl.id, scope, node.kind, exported=exported, is_const=is_const, init_node=decl.init)
                if decl.init is not None:
                    self._scan_expr(decl.init, scope)
            return

        if t is ast.FunctionDeclaration:
            if node.id is not None:
                if node.id.name in self.hot_function_names:
                    node.is_hot = True
                self._declare(scope, node.id, "function", is_exported=exported, fn_node=node)
            fn_scope = self._push_scope("function", scope, node)
            for p in node.params:
                self._scan_param(p, fn_scope)
            for s in node.body.body:
                self._scan_stmt(s, fn_scope)
            return

        if t is ast.ClassDeclaration:
            if node.id is not None:
                self._declare(scope, node.id, "class", is_exported=exported)
            self._scan_class_parts(node, scope)
            return

        if t is ast.ExpressionStatement:
            self._scan_expr(node.expression, scope)
            return

        if t is ast.IfStatement:
            self._scan_expr(node.test, scope)
            self._scan_stmt(node.consequent, scope)
            self._scan_stmt(node.alternate, scope)
            return

        if t is ast.WhileStatement or t is ast.DoWhileStatement:
            self._scan_expr(node.test, scope)
            self._scan_stmt(node.body, scope)
            return

        if t is ast.ForStatement:
            for_scope = self._push_scope("for", scope, node)
            if node.init is not None:
                if isinstance(node.init, ast.VariableDeclaration):
                    self._scan_stmt(node.init, for_scope)
                else:
                    self._scan_expr(node.init, for_scope)
            if node.test is not None:
                self._scan_expr(node.test, for_scope)
            if node.update is not None:
                self._scan_expr(node.update, for_scope)
            self._scan_stmt(node.body, for_scope)
            return

        if t is ast.ForInOfStatement:
            for_scope = self._push_scope("for", scope, node)
            if isinstance(node.left, ast.VariableDeclaration):
                self._scan_stmt(node.left, for_scope)
            else:
                self._scan_assign_target(node.left, for_scope)
            self._scan_expr(node.right, for_scope)
            self._scan_stmt(node.body, for_scope)
            return

        if t is ast.SwitchStatement:
            self._scan_expr(node.discriminant, scope)
            sw_scope = self._push_scope("block", scope, node)
            for c in node.cases:
                if c.test is not None:
                    self._scan_expr(c.test, sw_scope)
                for s in c.consequent:
                    self._scan_stmt(s, sw_scope)
            return

        if t is ast.ReturnStatement:
            if node.argument is not None:
                self._scan_expr(node.argument, scope)
            return

        if t is ast.ThrowStatement:
            self._scan_expr(node.argument, scope)
            return

        if t is ast.LabeledStatement:
            self._scan_stmt(node.body, scope)
            return

        if t is ast.TryStatement:
            self._scan_stmt(node.block, scope)
            if node.handler is not None:
                catch_scope = self._push_scope("catch", scope, node.handler)
                if node.handler.param is not None:
                    self._scan_pattern_decl(node.handler.param, catch_scope, "catch", exported=False, is_const=False)
                for s in node.handler.body.body:
                    self._scan_stmt(s, catch_scope)
            if node.finalizer is not None:
                self._scan_stmt(node.finalizer, scope)
            return

        if t in (ast.EmptyStatement, ast.DebuggerStatement, ast.BreakStatement, ast.ContinueStatement):
            return

        self._scan_expr(node, scope)

    def _record_exported_decl_names(self, decl: ast.Node) -> None:
        if isinstance(decl, (ast.FunctionDeclaration, ast.ClassDeclaration)) and decl.id is not None:
            self.signature.exported_names.add(decl.id.name)
        elif isinstance(decl, ast.VariableDeclaration):
            for d in decl.declarations:
                for ident in collect_pattern_identifiers(d.id):
                    self.signature.exported_names.add(ident.name)

    def _scan_param(self, param: ast.Node, fn_scope: Scope) -> None:
        self._scan_pattern_decl(param, fn_scope, "param", exported=False, is_const=False)

    def _scan_pattern_decl(
        self,
        pat: Optional[ast.Node],
        scope: Scope,
        kind: str,
        exported: bool,
        is_const: bool,
        init_node: Optional[ast.Node] = None,
    ) -> None:
        if pat is None:
            return
        if isinstance(pat, ast.Identifier):
            fn_target = init_node if isinstance(init_node, ast.FunctionNode) else None
            if fn_target is not None and pat.name in self.hot_function_names:
                fn_target.is_hot = True
            self._declare(scope, pat, kind, is_exported=exported, is_const=is_const, fn_node=fn_target)
        elif isinstance(pat, ast.AssignmentPattern):
            self._scan_pattern_decl(pat.left, scope, kind, exported, is_const)
            self._scan_expr(pat.right, scope)
        elif isinstance(pat, ast.RestElement):
            self._scan_pattern_decl(pat.argument, scope, kind, exported, is_const)
        elif isinstance(pat, ast.ArrayPattern):
            for el in pat.elements:
                self._scan_pattern_decl(el, scope, kind, exported, is_const)
        elif isinstance(pat, ast.ObjectPattern):
            for p in pat.properties:
                if isinstance(p, ast.RestElement):
                    self._scan_pattern_decl(p.argument, scope, kind, exported, is_const)
                elif isinstance(p, ast.AssignmentProperty):
                    if p.computed:
                        self._scan_expr(p.key, scope)
                    elif isinstance(p.key, ast.Identifier):
                        self.all_property_names.add(p.key.name)
                    self._scan_pattern_decl(p.value, scope, kind, exported, is_const)

    def _scan_assign_target(self, target: Optional[ast.Node], scope: Scope) -> None:
        if target is None:
            return
        if isinstance(target, ast.Identifier):
            self._record_ref(target, scope)
        elif isinstance(target, ast.AssignmentPattern):
            self._scan_assign_target(target.left, scope)
            self._scan_expr(target.right, scope)
        elif isinstance(target, ast.RestElement):
            self._scan_assign_target(target.argument, scope)
        elif isinstance(target, ast.ArrayPattern):
            for el in target.elements:
                self._scan_assign_target(el, scope)
        elif isinstance(target, ast.ObjectPattern):
            for p in target.properties:
                if isinstance(p, ast.RestElement):
                    self._scan_assign_target(p.argument, scope)
                elif isinstance(p, ast.AssignmentProperty):
                    if p.computed:
                        self._scan_expr(p.key, scope)
                    elif isinstance(p.key, ast.Identifier):
                        self.all_property_names.add(p.key.name)
                    self._scan_assign_target(p.value, scope)
        else:
            self._scan_expr(target, scope)

    def _scan_expr(self, node: Optional[ast.Node], scope: Scope) -> None:
        if node is None:
            return
        t = type(node)

        if t is ast.Identifier:
            self._record_ref(node, scope)
            return

        if t is ast.FunctionExpression:
            outer = scope
            if node.id is not None:
                outer = self._push_scope("expr_name", scope, None)
                self._declare(outer, node.id, "expr_name", is_const=True, fn_node=node)
            fn_scope = self._push_scope("function", outer, node)
            for p in node.params:
                self._scan_param(p, fn_scope)
            for s in node.body.body:
                self._scan_stmt(s, fn_scope)
            return

        if t is ast.ArrowFunctionExpression:
            fn_scope = self._push_scope("function", scope, node)
            for p in node.params:
                self._scan_param(p, fn_scope)
            if isinstance(node.body, ast.BlockStatement):
                for s in node.body.body:
                    self._scan_stmt(s, fn_scope)
            else:
                self._scan_expr(node.body, fn_scope)
            return

        if t is ast.ClassExpression:
            outer = scope
            if node.id is not None:
                outer = self._push_scope("expr_name", scope, None)
                self._declare(outer, node.id, "expr_name", is_const=True)
            self._scan_class_parts(node, outer)
            return

        if t is ast.MemberExpression:
            self._scan_expr(node.object, scope)
            if node.computed:
                self._scan_expr(node.property, scope)
            elif isinstance(node.property, ast.Identifier):
                self.all_property_names.add(node.property.name)
            return

        if t is ast.CallExpression:
            self._check_hot_call(node, scope)
            self._scan_expr(node.callee, scope)
            for a in node.arguments:
                self._scan_expr(a, scope)
            return

        if t is ast.NewExpression:
            self._scan_expr(node.callee, scope)
            for a in node.arguments:
                self._scan_expr(a, scope)
            return

        if t is ast.ObjectExpression:
            for p in node.properties:
                if isinstance(p, ast.SpreadElement):
                    self._scan_expr(p.argument, scope)
                elif isinstance(p, ast.Property):
                    if p.computed:
                        self._scan_expr(p.key, scope)
                    elif isinstance(p.key, ast.Identifier):
                        self.all_property_names.add(p.key.name)
                    self._scan_expr(p.value, scope)
            return

        if t is ast.ArrayExpression:
            for el in node.elements:
                if el is not None:
                    self._scan_expr(el, scope)
            return

        if t is ast.SpreadElement:
            self._scan_expr(node.argument, scope)
            return

        if t is ast.AssignmentExpression:
            self._scan_assign_target(node.left, scope)
            self._scan_expr(node.right, scope)
            return

        if t in (ast.BinaryExpression, ast.LogicalExpression):
            self._scan_expr(node.left, scope)
            self._scan_expr(node.right, scope)
            return

        if t is ast.UnaryExpression or t is ast.UpdateExpression:
            self._scan_expr(node.argument, scope)
            return

        if t is ast.ConditionalExpression:
            self._scan_expr(node.test, scope)
            self._scan_expr(node.consequent, scope)
            self._scan_expr(node.alternate, scope)
            return

        if t is ast.SequenceExpression:
            for e in node.expressions:
                self._scan_expr(e, scope)
            return

        if t is ast.TemplateLiteral:
            for e in node.expressions:
                self._scan_expr(e, scope)
            return

        if t is ast.TaggedTemplateExpression:
            self._scan_expr(node.tag, scope)
            self._scan_expr(node.quasi, scope)
            return

        if t is ast.AwaitExpression:
            self._scan_expr(node.argument, scope)
            return

        if t is ast.YieldExpression:
            if node.argument is not None:
                self._scan_expr(node.argument, scope)
            return

        if t is ast.ImportExpression:
            self._scan_expr(node.source, scope)
            return

    def _scan_class_parts(self, cls_node: ast.ClassDeclaration | ast.ClassExpression, outer_scope: Scope) -> None:
        if cls_node.super_class is not None:
            self._scan_expr(cls_node.super_class, outer_scope)
        cls_scope = self._push_scope("class", outer_scope, cls_node)
        for m in cls_node.body.body:
            if isinstance(m, ast.MethodDefinition):
                if m.computed:
                    self._scan_expr(m.key, cls_scope)
                elif isinstance(m.key, ast.Identifier):
                    self.all_property_names.add(m.key.name)
                self._scan_expr(m.value, cls_scope)
            elif isinstance(m, ast.FieldDefinition):
                if m.computed:
                    self._scan_expr(m.key, cls_scope)
                elif isinstance(m.key, ast.Identifier):
                    self.all_property_names.add(m.key.name)
                if m.value is not None:
                    field_scope = self._push_scope("function", cls_scope, m)
                    self._scan_expr(m.value, field_scope)
            elif isinstance(m, ast.StaticBlock):
                sb_scope = self._push_scope("function", cls_scope, m)
                for s in m.body:
                    self._scan_stmt(s, sb_scope)

    _HOT_METHOD_NAMES = {"runInterval", "runJob"}

    def _check_hot_call(self, call: ast.CallExpression, scope: Scope) -> None:
        if not call.arguments:
            return
        is_hot_call = False
        callee = call.callee
        if isinstance(callee, ast.MemberExpression):
            prop_name: Optional[str] = None
            if not callee.computed and isinstance(callee.property, ast.Identifier):
                prop_name = callee.property.name
            elif callee.computed and isinstance(callee.property, ast.StringLiteral):
                prop_name = callee.property.value

            if prop_name in self._HOT_METHOD_NAMES:
                is_hot_call = True

        if not is_hot_call:
            return

        cb = call.arguments[0]
        if isinstance(cb, ast.FunctionNode):
            cb.is_hot = True
        elif isinstance(cb, ast.Identifier):
            self._hot_ref_idents.append((cb, scope))

    def _propagate_hot_paths(self, program: ast.Program) -> None:
        for ident, sc in self._hot_ref_idents:
            binding = sc.resolve(ident.name)
            if binding is not None and binding in self._fn_decl_map:
                fn_node = self._fn_decl_map[binding]
                if isinstance(fn_node, ast.FunctionNode):
                    fn_node.is_hot = True

        def _walk_hot(node: ast.Node, parent_hot: bool) -> None:
            cur_hot = parent_hot
            if isinstance(node, ast.FunctionNode):
                if cur_hot:
                    node.is_hot = True
                cur_hot = node.is_hot
            for ch in ast.iter_child_nodes(node):
                _walk_hot(ch, cur_hot)

        _walk_hot(program, False)


def analyze_scopes(program: ast.Program, hot_function_names: Optional[Set[str]] = None) -> ScopeAnalysis:
    return _ScopeBuilder(hot_function_names=hot_function_names).analyze(program)
