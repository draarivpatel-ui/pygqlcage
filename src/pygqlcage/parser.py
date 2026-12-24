"""Iterative parser for GraphQL executable documents.

The parser never uses Python recursion for nested selections, input values, or
list type references. Nested grammar production state is held in explicit
lists so very deep inputs cannot raise RecursionError.
"""
from __future__ import annotations

from typing import Dict, List, Optional, Tuple

from ._source import coerce_graphql_source
from .errors import PYGQLCAGE_ERROR_CODES as ERROR
from .errors import GqlCageError, error_details
from .lexer import Token, tokenize_graphql
from .model import (
    Argument,
    Directive,
    Document,
    Field,
    FragmentDefinition,
    FragmentSpread,
    InlineFragment,
    ObjectValueField,
    OperationDefinition,
    SelectionSet,
    TypeRef,
    Value,
    VariableDefinition,
)

_OPERATION_TYPES = ("query", "mutation", "subscription")
_SDL_STARTERS = ("schema", "scalar", "type", "interface", "union", "enum", "input", "directive", "extend")


class _FieldBuilder:
    def __init__(self, name: str, alias: Optional[str], arguments: Tuple[Argument, ...], directives: Tuple[Directive, ...], position: int) -> None:
        self.name = name
        self.alias = alias
        self.arguments = arguments
        self.directives = directives
        self.position = position
        self.selection_set: Optional[SelectionSet] = None


class _InlineFragmentBuilder:
    def __init__(self, type_condition: Optional[str], directives: Tuple[Directive, ...], position: int) -> None:
        self.type_condition = type_condition
        self.directives = directives
        self.position = position
        self.selection_set: Optional[SelectionSet] = None


class _SelectionFrame:
    def __init__(self, owner: Optional[object], position: int) -> None:
        self.owner = owner
        self.position = position
        self.selections: List[object] = []


class Parser:
    """Bounded iterative token parser."""

    def __init__(self, tokens: Tuple[Token, ...]) -> None:
        self.tokens = tokens
        self.index = 0

    def parse_document(self) -> Document:
        definitions = []
        while not self._at_eof():
            token = self._peek()
            if self._is_punct(token, "{"):
                selection_set = self._parse_selection_set()
                definitions.append(OperationDefinition("query", None, (), (), selection_set, token.position))
                continue
            if token.kind == "STRING":
                # September 2025 spec: an operation or fragment may be described.
                self._advance()
                token = self._peek()
            if token.kind == "NAME":
                if token.value in _OPERATION_TYPES:
                    definitions.append(self._parse_operation_definition())
                    continue
                if token.value == "fragment":
                    definitions.append(self._parse_fragment_definition())
                    continue
                if token.value in _SDL_STARTERS:
                    raise self._error_at(
                        token,
                        ERROR["SDL_NOT_ALLOWED"],
                        "type-system definitions and extensions are not executable GraphQL operations",
                        name=token.value,
                    )
            raise self._error_at(token, ERROR["UNEXPECTED_TOKEN"], "expected an operation or fragment definition")
        if not definitions:
            token = self._peek()
            raise self._error_at(token, ERROR["MALFORMED_GRAPHQL"], "GraphQL document is empty")
        return Document(tuple(definitions), 0, max(0, len(self.tokens) - 1))

    def _peek(self) -> Token:
        return self.tokens[self.index]

    def _advance(self) -> Token:
        token = self.tokens[self.index]
        if token.kind != "EOF":
            self.index += 1
        return token

    def _at_eof(self) -> bool:
        return self._peek().kind == "EOF"

    @staticmethod
    def _is_punct(token: Token, value: str) -> bool:
        return token.kind == "PUNCT" and token.value == value

    def _error_at(self, token: Token, code: str, message: str, **extra: object) -> GqlCageError:
        return GqlCageError(code, message, error_details(token.position, token.line, token.column, **extra))

    def _unexpected(self, expected: str) -> GqlCageError:
        token = self._peek()
        return self._error_at(token, ERROR["UNEXPECTED_TOKEN"], "expected " + expected)

    def _expect_punct(self, value: str) -> Token:
        token = self._peek()
        if not self._is_punct(token, value):
            raise self._unexpected(repr(value))
        return self._advance()

    def _expect_name(self) -> Token:
        token = self._peek()
        if token.kind != "NAME":
            raise self._unexpected("a name")
        return self._advance()

    def _parse_operation_definition(self) -> OperationDefinition:
        operation_token = self._advance()
        operation_type = operation_token.value
        name = None
        if self._peek().kind == "NAME":
            name = self._advance().value
        variable_definitions: Tuple[VariableDefinition, ...] = ()
        if self._is_punct(self._peek(), "("):
            variable_definitions = self._parse_variable_definitions()
        directives = self._parse_directives()
        selection_set = self._parse_selection_set()
        return OperationDefinition(operation_type, name, variable_definitions, directives, selection_set, operation_token.position)

    def _parse_fragment_definition(self) -> FragmentDefinition:
        fragment_token = self._advance()
        name_token = self._expect_name()
        if name_token.value == "on":
            raise self._error_at(name_token, ERROR["MALFORMED_GRAPHQL"], "fragment name must not be on")
        on_token = self._expect_name()
        if on_token.value != "on":
            raise self._error_at(on_token, ERROR["UNEXPECTED_TOKEN"], "expected on in fragment definition")
        type_token = self._expect_name()
        directives = self._parse_directives()
        selection_set = self._parse_selection_set()
        return FragmentDefinition(name_token.value, type_token.value, directives, selection_set, fragment_token.position)

    def _parse_variable_definitions(self) -> Tuple[VariableDefinition, ...]:
        self._expect_punct("(")
        if self._is_punct(self._peek(), ")"):
            raise self._unexpected("at least one variable definition")
        definitions = []
        while not self._is_punct(self._peek(), ")"):
            if self._peek().kind == "STRING":
                self._advance()
            dollar = self._expect_punct("$")
            name_token = self._expect_name()
            self._expect_punct(":")
            type_ref = self._parse_type_ref()
            default_value = None
            if self._is_punct(self._peek(), "="):
                self._advance()
                default_value = self._parse_value(allow_variable=False)
            directives = self._parse_directives()
            definitions.append(VariableDefinition(name_token.value, type_ref, default_value, directives, dollar.position))
            if self._at_eof():
                raise self._unexpected("closing variable definitions")
        self._expect_punct(")")
        return tuple(definitions)

    def _parse_type_ref(self) -> TypeRef:
        list_opens = 0
        while self._is_punct(self._peek(), "["):
            self._advance()
            list_opens += 1
        name_token = self._expect_name()
        node = TypeRef("named", name=name_token.value, position=name_token.position)
        if self._is_punct(self._peek(), "!"):
            bang = self._advance()
            node = TypeRef("non_null", of_type=node, position=bang.position)
        for _ in range(list_opens):
            close = self._expect_punct("]")
            node = TypeRef("list", of_type=node, position=close.position)
            if self._is_punct(self._peek(), "!"):
                bang = self._advance()
                node = TypeRef("non_null", of_type=node, position=bang.position)
        return node

    def _parse_arguments(self) -> Tuple[Argument, ...]:
        self._expect_punct("(")
        if self._is_punct(self._peek(), ")"):
            raise self._unexpected("at least one argument")
        arguments = []
        while not self._is_punct(self._peek(), ")"):
            name_token = self._expect_name()
            self._expect_punct(":")
            value = self._parse_value()
            arguments.append(Argument(name_token.value, value, name_token.position))
            if self._at_eof():
                raise self._unexpected("closing arguments")
        self._expect_punct(")")
        return tuple(arguments)

    def _parse_directives(self) -> Tuple[Directive, ...]:
        directives = []
        while self._is_punct(self._peek(), "@"):
            at_token = self._advance()
            name_token = self._expect_name()
            arguments: Tuple[Argument, ...] = ()
            if self._is_punct(self._peek(), "("):
                arguments = self._parse_arguments()
            directives.append(Directive(name_token.value, arguments, at_token.position))
        return tuple(directives)

    def _parse_selection_set(self) -> SelectionSet:
        open_token = self._expect_punct("{")
        root_frame = _SelectionFrame(None, open_token.position)
        stack: List[_SelectionFrame] = [root_frame]

        while stack:
            if self._at_eof():
                raise self._error_at(open_token, ERROR["MALFORMED_GRAPHQL"], "selection set is not closed")
            frame = stack[-1]
            if self._is_punct(self._peek(), "}"):
                close_token = self._advance()
                if not frame.selections:
                    raise self._error_at(close_token, ERROR["MALFORMED_GRAPHQL"], "selection set must not be empty")
                selection_set = SelectionSet(tuple(frame.selections), frame.position)
                stack.pop()
                owner = frame.owner
                if owner is None:
                    return selection_set
                if isinstance(owner, _FieldBuilder):
                    owner.selection_set = selection_set
                    completed = Field(owner.name, owner.alias, owner.arguments, owner.directives, owner.selection_set, owner.position)
                else:
                    owner_inline = owner
                    completed = InlineFragment(
                        owner_inline.type_condition,
                        owner_inline.directives,
                        selection_set,
                        owner_inline.position,
                    )
                stack[-1].selections.append(completed)
                continue

            token = self._peek()
            if token.kind == "ELLIPSIS":
                self._parse_fragment_selection(frame, stack)
                continue
            if token.kind == "NAME":
                self._parse_field_selection(frame, stack)
                continue
            raise self._error_at(token, ERROR["UNEXPECTED_TOKEN"], "expected a field, fragment spread, inline fragment, or closing brace")
        raise self._error_at(open_token, ERROR["MALFORMED_GRAPHQL"], "selection set is not closed")

    def _parse_fragment_selection(self, frame: _SelectionFrame, stack: List[_SelectionFrame]) -> None:
        ellipsis = self._advance()
        token = self._peek()
        if token.kind == "NAME" and token.value != "on":
            name_token = self._advance()
            directives = self._parse_directives()
            frame.selections.append(FragmentSpread(name_token.value, directives, ellipsis.position))
            return

        type_condition = None
        if token.kind == "NAME" and token.value == "on":
            self._advance()
            type_token = self._expect_name()
            type_condition = type_token.value
        directives = self._parse_directives()
        if not self._is_punct(self._peek(), "{"):
            raise self._unexpected("an inline fragment selection set")
        builder = _InlineFragmentBuilder(type_condition, directives, ellipsis.position)
        open_token = self._advance()
        stack.append(_SelectionFrame(builder, open_token.position))

    def _parse_field_selection(self, frame: _SelectionFrame, stack: List[_SelectionFrame]) -> None:
        first_token = self._advance()
        alias = None
        name_token = first_token
        if self._is_punct(self._peek(), ":"):
            self._advance()
            alias = first_token.value
            name_token = self._expect_name()
        arguments: Tuple[Argument, ...] = ()
        if self._is_punct(self._peek(), "("):
            arguments = self._parse_arguments()
        directives = self._parse_directives()
        builder = _FieldBuilder(name_token.value, alias, arguments, directives, first_token.position)
        if self._is_punct(self._peek(), "{"):
            open_token = self._advance()
            stack.append(_SelectionFrame(builder, open_token.position))
            return
        frame.selections.append(Field(builder.name, builder.alias, builder.arguments, builder.directives, None, builder.position))

    def _parse_value(self, allow_variable: bool = True) -> Value:
        scalar = self._try_parse_scalar_value(allow_variable)
        if scalar is not None:
            return scalar
        if not (self._is_punct(self._peek(), "[") or self._is_punct(self._peek(), "{")):
            raise self._unexpected("a value")

        stack: List[Dict[str, object]] = []
        while True:
            if stack:
                frame = stack[-1]
                if frame["kind"] == "list":
                    if self._is_punct(self._peek(), "]"):
                        self._advance()
                        node = Value("list", tuple(frame["items"]), int(frame["position"]))
                        stack.pop()
                        completed = self._integrate_value(node, stack)
                        if completed is not None:
                            return completed
                        continue
                else:
                    if frame["pending"] is None:
                        if self._is_punct(self._peek(), "}"):
                            self._advance()
                            node = Value("object", tuple(frame["items"]), int(frame["position"]))
                            stack.pop()
                            completed = self._integrate_value(node, stack)
                            if completed is not None:
                                return completed
                            continue
                        name_token = self._expect_name()
                        self._expect_punct(":")
                        frame["pending"] = (name_token.value, name_token.position)

            scalar = self._try_parse_scalar_value(allow_variable)
            if scalar is not None:
                completed = self._integrate_value(scalar, stack)
                if completed is not None:
                    return completed
                continue
            token = self._peek()
            if self._is_punct(token, "["):
                open_token = self._advance()
                stack.append({"kind": "list", "items": [], "pending": None, "position": open_token.position})
                continue
            if self._is_punct(token, "{"):
                open_token = self._advance()
                stack.append({"kind": "object", "items": [], "pending": None, "position": open_token.position})
                continue
            raise self._unexpected("a value")

    def _try_parse_scalar_value(self, allow_variable: bool = True) -> Optional[Value]:
        token = self._peek()
        if self._is_punct(token, "$"):
            if not allow_variable:
                raise self._error_at(token, ERROR["UNEXPECTED_TOKEN"], "variables are not allowed in constant values")
            dollar = self._advance()
            name_token = self._expect_name()
            return Value("variable", name_token.value, dollar.position)
        if token.kind in ("INT", "FLOAT"):
            self._advance()
            return Value(token.kind.lower(), token.value, token.position)
        if token.kind == "STRING":
            self._advance()
            return Value("string", token.value, token.position)
        if token.kind == "NAME":
            self._advance()
            if token.value == "true":
                return Value("boolean", True, token.position)
            if token.value == "false":
                return Value("boolean", False, token.position)
            if token.value == "null":
                return Value("null", None, token.position)
            return Value("enum", token.value, token.position)
        return None

    @staticmethod
    def _integrate_value(node: Value, stack: List[Dict[str, object]]) -> Optional[Value]:
        if not stack:
            return node
        frame = stack[-1]
        if frame["kind"] == "list":
            frame["items"].append(node)
            return None
        pending = frame["pending"]
        if pending is None:
            raise GqlCageError(ERROR["MALFORMED_GRAPHQL"], "object value is missing a field name")
        name, position = pending
        frame["items"].append(ObjectValueField(str(name), node, int(position)))
        frame["pending"] = None
        return None


def parse_graphql_document(source: object, policy: object) -> Document:
    """Coerce, tokenize, and parse a GraphQL executable document."""

    text, byte_count = coerce_graphql_source(source, int(getattr(policy, "max_bytes")))
    tokens = tokenize_graphql(text, int(getattr(policy, "max_tokens")), int(getattr(policy, "max_string_length")))
    parser = Parser(tokens)
    document = parser.parse_document()
    return Document(document.definitions, byte_count, document.token_count)
