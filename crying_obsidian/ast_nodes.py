from __future__ import annotations

import copy
from dataclasses import dataclass, field, fields
from typing import Any, Callable, Iterator, List, Optional, Union


@dataclass
class Node:
    def clone(self) -> "Node":
        return copy.deepcopy(self)


@dataclass
class Program(Node):
    body: List[Node] = field(default_factory=list)


@dataclass
class ImportSpecifier(Node):
    imported: Node
    local: "Identifier"


@dataclass
class ImportDefaultSpecifier(Node):
    local: "Identifier"


@dataclass
class ImportNamespaceSpecifier(Node):
    local: "Identifier"


@dataclass
class ImportDeclaration(Node):
    specifiers: List[Node]
    source: "StringLiteral"


@dataclass
class ExportSpecifier(Node):
    local: Node
    exported: Node


@dataclass
class ExportNamedDeclaration(Node):
    declaration: Optional[Node] = None
    specifiers: List[ExportSpecifier] = field(default_factory=list)
    source: Optional["StringLiteral"] = None


@dataclass
class ExportDefaultDeclaration(Node):
    declaration: Node


@dataclass
class ExportAllDeclaration(Node):
    source: "StringLiteral"
    exported: Optional[Node] = None


@dataclass
class BlockStatement(Node):
    body: List[Node] = field(default_factory=list)


@dataclass
class EmptyStatement(Node):
    pass


@dataclass
class ExpressionStatement(Node):
    expression: Node


@dataclass
class IfStatement(Node):
    test: Node
    consequent: Node
    alternate: Optional[Node] = None


@dataclass
class LabeledStatement(Node):
    label: "Identifier"
    body: Node


@dataclass
class BreakStatement(Node):
    label: Optional["Identifier"] = None


@dataclass
class ContinueStatement(Node):
    label: Optional["Identifier"] = None


@dataclass
class SwitchCase(Node):
    test: Optional[Node]
    consequent: List[Node] = field(default_factory=list)


@dataclass
class SwitchStatement(Node):
    discriminant: Node
    cases: List[SwitchCase] = field(default_factory=list)


@dataclass
class ReturnStatement(Node):
    argument: Optional[Node] = None


@dataclass
class ThrowStatement(Node):
    argument: Node


@dataclass
class CatchClause(Node):
    param: Optional[Node]
    body: BlockStatement


@dataclass
class TryStatement(Node):
    block: BlockStatement
    handler: Optional[CatchClause] = None
    finalizer: Optional[BlockStatement] = None


@dataclass
class WhileStatement(Node):
    test: Node
    body: Node


@dataclass
class DoWhileStatement(Node):
    body: Node
    test: Node


@dataclass
class ForStatement(Node):
    init: Optional[Node]
    test: Optional[Node]
    update: Optional[Node]
    body: Node


@dataclass
class ForInOfStatement(Node):
    left: Node
    right: Node
    body: Node
    is_of: bool = True
    is_await: bool = False


@dataclass
class DebuggerStatement(Node):
    pass


@dataclass
class VariableDeclarator(Node):
    id: Node
    init: Optional[Node] = None


@dataclass
class VariableDeclaration(Node):
    kind: str
    declarations: List[VariableDeclarator] = field(default_factory=list)


@dataclass
class FunctionDeclaration(Node):
    id: Optional["Identifier"]
    params: List[Node]
    body: BlockStatement
    is_async: bool = False
    is_generator: bool = False
    is_hot: bool = False


@dataclass
class ClassBody(Node):
    body: List[Node] = field(default_factory=list)


@dataclass
class MethodDefinition(Node):
    key: Node
    value: "FunctionExpression"
    kind: str = "method"
    computed: bool = False
    is_static: bool = False


@dataclass
class FieldDefinition(Node):
    key: Node
    value: Optional[Node] = None
    computed: bool = False
    is_static: bool = False


@dataclass
class StaticBlock(Node):
    body: List[Node] = field(default_factory=list)


@dataclass
class ClassDeclaration(Node):
    id: Optional["Identifier"]
    super_class: Optional[Node]
    body: ClassBody


@dataclass
class AssignmentProperty(Node):
    key: Node
    value: Node
    computed: bool = False
    shorthand: bool = False


@dataclass
class ObjectPattern(Node):
    properties: List[Node] = field(default_factory=list)


@dataclass
class ArrayPattern(Node):
    elements: List[Optional[Node]] = field(default_factory=list)


@dataclass
class RestElement(Node):
    argument: Node


@dataclass
class AssignmentPattern(Node):
    left: Node
    right: Node


@dataclass
class Identifier(Node):
    name: str


@dataclass
class PrivateIdentifier(Node):
    name: str


@dataclass
class ThisExpression(Node):
    pass


@dataclass
class SuperExpression(Node):
    pass


@dataclass
class MetaProperty(Node):
    meta: str
    property: str


@dataclass
class NullLiteral(Node):
    pass


@dataclass
class UndefinedLiteral(Node):
    pass


@dataclass
class BooleanLiteral(Node):
    value: bool


@dataclass
class NumericLiteral(Node):
    value: Union[int, float]
    raw: str = ""
    is_int: bool = True


@dataclass
class BigIntLiteral(Node):
    raw: str


@dataclass
class StringLiteral(Node):
    value: str
    raw: Optional[str] = None
    encryptable: bool = True


@dataclass
class RegExpLiteral(Node):
    pattern: str
    flags: str = ""


@dataclass
class TemplateLiteral(Node):
    quasis: List[str]
    raw_quasis: List[str]
    expressions: List[Node]


@dataclass
class TaggedTemplateExpression(Node):
    tag: Node
    quasi: TemplateLiteral


@dataclass
class SpreadElement(Node):
    argument: Node


@dataclass
class ArrayExpression(Node):
    elements: List[Optional[Node]] = field(default_factory=list)


@dataclass
class Property(Node):
    key: Node
    value: Node
    kind: str = "init"
    computed: bool = False
    shorthand: bool = False


@dataclass
class ObjectExpression(Node):
    properties: List[Node] = field(default_factory=list)


@dataclass
class FunctionExpression(Node):
    id: Optional[Identifier]
    params: List[Node]
    body: BlockStatement
    is_async: bool = False
    is_generator: bool = False
    is_hot: bool = False


@dataclass
class ArrowFunctionExpression(Node):
    params: List[Node]
    body: Node
    is_async: bool = False
    is_hot: bool = False


@dataclass
class ClassExpression(Node):
    id: Optional[Identifier]
    super_class: Optional[Node]
    body: ClassBody


@dataclass
class UnaryExpression(Node):
    operator: str
    argument: Node
    prefix: bool = True


@dataclass
class UpdateExpression(Node):
    operator: str
    argument: Node
    prefix: bool = True


@dataclass
class BinaryExpression(Node):
    operator: str
    left: Node
    right: Node


@dataclass
class LogicalExpression(Node):
    operator: str
    left: Node
    right: Node


@dataclass
class AssignmentExpression(Node):
    operator: str
    left: Node
    right: Node


@dataclass
class ConditionalExpression(Node):
    test: Node
    consequent: Node
    alternate: Node


@dataclass
class SequenceExpression(Node):
    expressions: List[Node] = field(default_factory=list)


@dataclass
class MemberExpression(Node):
    object: Node
    property: Node
    computed: bool = False
    optional: bool = False


@dataclass
class CallExpression(Node):
    callee: Node
    arguments: List[Node] = field(default_factory=list)
    optional: bool = False


@dataclass
class NewExpression(Node):
    callee: Node
    arguments: List[Node] = field(default_factory=list)


@dataclass
class ImportExpression(Node):
    source: Node


@dataclass
class AwaitExpression(Node):
    argument: Node


@dataclass
class YieldExpression(Node):
    argument: Optional[Node] = None
    delegate: bool = False


FunctionNode = (FunctionDeclaration, FunctionExpression, ArrowFunctionExpression)


def iter_child_nodes(node: Node) -> Iterator[Node]:
    for f in fields(node):
        val = getattr(node, f.name)
        if isinstance(val, Node):
            yield val
        elif isinstance(val, list):
            for item in val:
                if isinstance(item, Node):
                    yield item


def walk_ast(node: Node) -> Iterator[Node]:
    yield node
    for child in iter_child_nodes(node):
        yield from walk_ast(child)


class ASTTransformer:
    def visit(self, node: Optional[Node]) -> Any:
        if node is None:
            return None
        method_name = f"visit_{type(node).__name__}"
        visitor: Optional[Callable[[Node], Any]] = getattr(self, method_name, None)
        if visitor is not None:
            return visitor(node)
        return self.generic_visit(node)

    def generic_visit(self, node: Node) -> Node:
        for f in fields(node):
            val = getattr(node, f.name)
            if isinstance(val, Node):
                setattr(node, f.name, self.visit(val))
            elif isinstance(val, list):
                new_list = []
                for item in val:
                    if isinstance(item, Node):
                        res = self.visit(item)
                        if isinstance(res, list):
                            new_list.extend(res)
                        else:
                            new_list.append(res)
                    else:
                        new_list.append(item)
                setattr(node, f.name, new_list)
        return node
