"""Static iterative security analyzer for parsed GraphQL documents."""
from __future__ import annotations

from typing import Any, Dict, Iterable, Iterator, List, Mapping, Optional, Sequence, Set, Tuple

from ._source import scan_utf8_size
from .errors import PYGQLCAGE_ERROR_CODES as ERROR
from .errors import GqlCageError
from .model import (
    Argument,
    Directive,
    Document,
    Field,
    FragmentDefinition,
    FragmentSpread,
    GraphQLAuditReport,
    GraphQLFinding,
    GraphQLStats,
    InlineFragment,
    OperationDefinition,
    SelectionSet,
    TypeRef,
    Value,
)
from .parser import parse_graphql_document
from .policy import GraphQLPolicy, normalize_policy

_DANGEROUS_NAMES = frozenset(("__proto__", "constructor", "prototype"))
_INTROSPECTION_FIELDS = frozenset(("__schema", "__type"))


class _FindingCollector:
    def __init__(self, limit: int) -> None:
        self.limit = limit
        self.findings: List[GraphQLFinding] = []
        self.truncated = False
        self.total_attempted = 0

    def add(
        self,
        code: str,
        message: str,
        *,
        severity: str = "high",
        position: Optional[int] = None,
        line: Optional[int] = None,
        column: Optional[int] = None,
        details: Optional[Mapping[str, Any]] = None,
    ) -> None:
        self.total_attempted += 1
        finding = GraphQLFinding(code, message, position, line, column, severity, details or {})
        if not self.truncated and len(self.findings) < self.limit:
            self.findings.append(finding)
            return
        if not self.truncated:
            sentinel = GraphQLFinding(
                ERROR["MAX_FINDINGS"],
                "finding output was truncated; failing closed",
                severity="critical",
                details={"limit": self.limit},
            )
            if self.findings:
                self.findings[-1] = sentinel
            else:
                self.findings.append(sentinel)
            self.truncated = True


class _ExpansionMetrics:
    def __init__(self) -> None:
        self.depth = 0
        self.fields = 0
        self.aliases = 0
        self.directives = 0
        self.arguments = 0
        self.input_items = 0
        self.root_fields = 0
        self.field_counts: Dict[str, int] = {}
        self.alias_counts: Dict[str, int] = {}

    def copy(self) -> "_ExpansionMetrics":
        copied = _ExpansionMetrics()
        copied.depth = self.depth
        copied.fields = self.fields
        copied.aliases = self.aliases
        copied.directives = self.directives
        copied.arguments = self.arguments
        copied.input_items = self.input_items
        copied.root_fields = self.root_fields
        copied.field_counts = dict(self.field_counts)
        copied.alias_counts = dict(self.alias_counts)
        return copied


def _sat_cap(policy: GraphQLPolicy) -> int:
    return max(
        policy.max_depth,
        policy.max_expanded_fields,
        policy.max_aliases,
        policy.max_aliases_per_field,
        policy.max_duplicate_fields,
        policy.max_root_fields,
        policy.max_directives,
        policy.max_arguments,
        policy.max_input_depth,
        policy.max_input_items,
        policy.max_cost,
        1024,
    ) + 1


def _sat_add(left: int, right: int, cap: int) -> int:
    if left >= cap or right >= cap or left + right >= cap:
        return cap
    return left + right


def _sat_mul(left: int, right: int, cap: int) -> int:
    if left and right and (left >= cap or right >= cap or left > (cap - 1) // right):
        return cap
    return left * right


def _count_add(mapping: Dict[str, int], key: str, amount: int, cap: int) -> None:
    mapping[key] = _sat_add(mapping.get(key, 0), amount, cap)



def _iter_selection_nodes(selection_set: SelectionSet) -> Iterator[object]:
    stack = list(reversed(selection_set.selections))
    while stack:
        node = stack.pop()
        yield node
        child = None
        if isinstance(node, Field):
            child = node.selection_set
        elif isinstance(node, InlineFragment):
            child = node.selection_set
        if child is not None:
            for nested in reversed(child.selections):
                stack.append(nested)


def _iter_value_nodes(value: Value) -> Iterator[Value]:
    stack = [value]
    while stack:
        node = stack.pop()
        yield node
        if node.kind == "list":
            for child in reversed(node.value):
                stack.append(child)
        elif node.kind == "object":
            for field in reversed(node.value):
                stack.append(field.value)


def _input_item_count(value: Value) -> int:
    count = 0
    for _node in _iter_value_nodes(value):
        count += 1
    return count


def _input_depth(value: Value) -> int:
    depths: Dict[int, int] = {}
    stack: List[Tuple[Value, bool]] = [(value, False)]
    while stack:
        node, expanded = stack.pop()
        node_id = id(node)
        children: Sequence[Value]
        if node.kind == "list":
            children = node.value
        elif node.kind == "object":
            children = tuple(field.value for field in node.value)
        else:
            children = ()
        if not expanded:
            stack.append((node, True))
            for child in reversed(children):
                stack.append((child, False))
            continue
        if not children:
            depths[node_id] = 0
        else:
            depths[node_id] = 1 + max(depths.pop(id(child), 0) for child in children)
    return depths.get(id(value), 0)


def _type_list_depth(type_ref: TypeRef) -> int:
    depth = 0
    current = type_ref
    while current.kind in ("list", "non_null") and current.of_type is not None:
        if current.kind == "list":
            depth += 1
        current = current.of_type
    return depth


def _directive_input_stats(directives: Iterable[Directive]) -> Tuple[int, int]:
    arguments = 0
    input_items = 0
    for directive in directives:
        arguments += len(directive.arguments)
        for argument in directive.arguments:
            input_items += _input_item_count(argument.value)
    return arguments, input_items


def _scan_expansion(selection_set: SelectionSet, resolver: Any, cap: int) -> _ExpansionMetrics:
    metrics = _ExpansionMetrics()
    stack: List[Tuple[object, int]] = []
    for selection in reversed(selection_set.selections):
        stack.append((selection, 0))

    while stack:
        node, enclosing_depth = stack.pop()
        if isinstance(node, Field):
            field_depth = enclosing_depth + 1
            if field_depth > metrics.depth:
                metrics.depth = field_depth
            metrics.fields = _sat_add(metrics.fields, 1, cap)
            if enclosing_depth == 0:
                metrics.root_fields = _sat_add(metrics.root_fields, 1, cap)
            if node.alias is not None:
                metrics.aliases = _sat_add(metrics.aliases, 1, cap)
            directive_arguments, directive_input_items = _directive_input_stats(node.directives)
            metrics.directives = _sat_add(metrics.directives, len(node.directives), cap)
            metrics.arguments = _sat_add(metrics.arguments, len(node.arguments) + directive_arguments, cap)
            input_items = directive_input_items
            for argument in node.arguments:
                input_items += _input_item_count(argument.value)
            metrics.input_items = _sat_add(metrics.input_items, input_items, cap)
            if node.selection_set is not None:
                for child in reversed(node.selection_set.selections):
                    stack.append((child, field_depth))
            continue

        if isinstance(node, FragmentSpread):
            directive_arguments, directive_input_items = _directive_input_stats(node.directives)
            metrics.directives = _sat_add(metrics.directives, len(node.directives), cap)
            metrics.arguments = _sat_add(metrics.arguments, directive_arguments, cap)
            metrics.input_items = _sat_add(metrics.input_items, directive_input_items, cap)
            expanded = resolver(node.name)
            if expanded is not None:
                metrics.fields = _sat_add(metrics.fields, expanded.fields, cap)
                metrics.aliases = _sat_add(metrics.aliases, expanded.aliases, cap)
                metrics.directives = _sat_add(metrics.directives, expanded.directives, cap)
                metrics.arguments = _sat_add(metrics.arguments, expanded.arguments, cap)
                metrics.input_items = _sat_add(metrics.input_items, expanded.input_items, cap)
                if enclosing_depth == 0:
                    metrics.root_fields = _sat_add(metrics.root_fields, expanded.root_fields, cap)
                depth = _sat_add(enclosing_depth, expanded.depth, cap)
                if depth > metrics.depth:
                    metrics.depth = depth
            continue

        if isinstance(node, InlineFragment):
            directive_arguments, directive_input_items = _directive_input_stats(node.directives)
            metrics.directives = _sat_add(metrics.directives, len(node.directives), cap)
            metrics.arguments = _sat_add(metrics.arguments, directive_arguments, cap)
            metrics.input_items = _sat_add(metrics.input_items, directive_input_items, cap)
            for child in reversed(node.selection_set.selections):
                stack.append((child, enclosing_depth))
    return metrics


def _duplicate_count(counts: Mapping[str, int], cap: int) -> int:
    duplicates = 0
    for count in counts.values():
        if count > 1:
            duplicates = _sat_add(duplicates, count - 1, cap)
    return duplicates


def _metrics_cost(metrics: _ExpansionMetrics, cap: int) -> int:
    field_cost = _sat_mul(metrics.fields, max(1, metrics.depth), cap)
    cost = _sat_add(field_cost, metrics.directives, cap)
    cost = _sat_add(cost, metrics.arguments, cap)
    cost = _sat_add(cost, metrics.input_items, cap)
    return cost


def _find_fragment_cycle(fragments: Mapping[str, FragmentDefinition], dependencies: Mapping[str, Tuple[str, ...]]) -> Optional[Tuple[str, str]]:
    state: Dict[str, int] = {}
    for start in fragments:
        if state.get(start, 0) != 0:
            continue
        stack: List[Tuple[str, bool]] = [(start, False)]
        while stack:
            node, expanded = stack.pop()
            if not expanded:
                if state.get(node, 0) == 2:
                    continue
                state[node] = 1
                stack.append((node, True))
                for dependency in reversed(dependencies.get(node, ())):
                    if dependency not in fragments:
                        continue
                    dependency_state = state.get(dependency, 0)
                    if dependency_state == 1:
                        return dependency, node
                    if dependency_state == 0:
                        stack.append((dependency, False))
            else:
                state[node] = 2
    return None


def _count_selection_field_names(selection_set: SelectionSet, cap: int) -> Tuple[Dict[str, int], Dict[str, int]]:
    field_counts: Dict[str, int] = {}
    alias_counts: Dict[str, int] = {}
    for node in _iter_selection_nodes(selection_set):
        if isinstance(node, Field):
            _count_add(field_counts, node.name, 1, cap)
            if node.alias is not None:
                _count_add(alias_counts, node.name, 1, cap)
    return field_counts, alias_counts


def _dependency_count_maps(dependencies: Mapping[str, Tuple[str, ...]]) -> Dict[str, Dict[str, int]]:
    counts: Dict[str, Dict[str, int]] = {}
    for name, edges in dependencies.items():
        local: Dict[str, int] = {}
        for dependency in edges:
            local[dependency] = local.get(dependency, 0) + 1
        counts[name] = local
    return counts


def _operation_count_maps(
    operation: OperationDefinition,
    fragments: Mapping[str, FragmentDefinition],
    dependency_counts: Mapping[str, Mapping[str, int]],
    fragment_order: Sequence[str],
    fragment_field_counts: Mapping[str, Mapping[str, int]],
    fragment_alias_counts: Mapping[str, Mapping[str, int]],
    cap: int,
) -> Tuple[Dict[str, int], Dict[str, int]]:
    field_counts, alias_counts = _count_selection_field_names(operation.selection_set, cap)
    multiplicities: Dict[str, int] = {}
    for node in _iter_selection_nodes(operation.selection_set):
        if isinstance(node, FragmentSpread) and node.name in fragments:
            multiplicities[node.name] = _sat_add(multiplicities.get(node.name, 0), 1, cap)

    if multiplicities:
        for name in reversed(fragment_order):
            amount = multiplicities.get(name, 0)
            if not amount:
                continue
            for dependency, edge_count in dependency_counts.get(name, {}).items():
                if dependency not in fragments:
                    continue
                added = _sat_mul(amount, edge_count, cap)
                multiplicities[dependency] = _sat_add(multiplicities.get(dependency, 0), added, cap)

        for name, amount in multiplicities.items():
            if not amount:
                continue
            for field_name, count in fragment_field_counts.get(name, {}).items():
                _count_add(field_counts, field_name, _sat_mul(amount, count, cap), cap)
            for field_name, count in fragment_alias_counts.get(name, {}).items():
                _count_add(alias_counts, field_name, _sat_mul(amount, count, cap), cap)
    return field_counts, alias_counts


def _compute_fragment_metrics(
    fragments: Mapping[str, FragmentDefinition],
    dependencies: Mapping[str, Tuple[str, ...]],
    cap: int,
) -> Tuple[Dict[str, _ExpansionMetrics], List[str]]:
    memo: Dict[str, _ExpansionMetrics] = {}
    postorder: List[str] = []
    for start in fragments:
        if start in memo:
            continue
        stack: List[Tuple[str, bool]] = [(start, False)]
        while stack:
            name, expanded = stack.pop()
            if name in memo:
                continue
            if not expanded:
                stack.append((name, True))
                for dependency in reversed(dependencies.get(name, ())):
                    if dependency in fragments and dependency not in memo:
                        stack.append((dependency, False))
                continue
            fragment = fragments[name]
            metrics = _scan_expansion(fragment.selection_set, memo.get, cap)
            directive_arguments, directive_input_items = _directive_input_stats(fragment.directives)
            metrics.directives = _sat_add(metrics.directives, len(fragment.directives), cap)
            metrics.arguments = _sat_add(metrics.arguments, directive_arguments, cap)
            metrics.input_items = _sat_add(metrics.input_items, directive_input_items, cap)
            memo[name] = metrics
            postorder.append(name)
    return memo, postorder


def _is_dangerous_name(name: str) -> bool:
    return name.lower() in _DANGEROUS_NAMES or name.startswith("__")


def _add_dangerous_name_if_needed(
    collector: _FindingCollector,
    policy: GraphQLPolicy,
    name: str,
    context: str,
    position: int,
) -> None:
    if policy.block_dangerous_names and _is_dangerous_name(name):
        collector.add(
            ERROR["DANGEROUS_NAME"],
            "dangerous or reserved name in " + context,
            position=position,
            details={"name": name, "context": context},
        )


def _scan_value_security(
    value: Value,
    collector: _FindingCollector,
    policy: GraphQLPolicy,
    input_state: Dict[str, Any],
) -> None:
    depth = _input_depth(value)
    if depth > input_state["max_input_depth"]:
        input_state["max_input_depth"] = depth
    input_state["items"] += _input_item_count(value)
    for value_node in _iter_value_nodes(value):
        if value_node.kind == "variable":
            input_state["variable_names"].add(value_node.value)
            _add_dangerous_name_if_needed(collector, policy, value_node.value, "variable reference", value_node.position)
    if depth > policy.max_input_depth:
        collector.add(
            ERROR["MAX_INPUT_DEPTH"],
            "input value nesting exceeds max_input_depth",
            position=value.position,
            details={"limit": policy.max_input_depth, "actual": depth},
        )
    for node in _iter_value_nodes(value):
        if node.kind == "object":
            seen = set()
            for field in node.value:
                _add_dangerous_name_if_needed(collector, policy, field.name, "input object field", field.position)
                if field.name in seen:
                    collector.add(
                        ERROR["MAX_DUPLICATE_FIELDS"],
                        "duplicate input object field",
                        position=field.position,
                        details={"name": field.name},
                    )
                seen.add(field.name)


def _scan_directive_security(
    directives: Iterable[Directive],
    collector: _FindingCollector,
    policy: GraphQLPolicy,
    raw_counts: Dict[str, int],
    input_state: Dict[str, Any],
) -> None:
    for directive in directives:
        raw_counts["directives"] += 1
        _add_dangerous_name_if_needed(collector, policy, directive.name, "directive", directive.position)
        if len(directive.arguments) > policy.max_arguments:
            collector.add(
                ERROR["MAX_ARGUMENTS"],
                "directive argument count exceeds max_arguments",
                position=directive.position,
                details={"limit": policy.max_arguments, "actual": len(directive.arguments)},
            )
        seen_argument_names = set()
        for argument in directive.arguments:
            raw_counts["arguments"] += 1
            if argument.name in seen_argument_names:
                collector.add(
                    ERROR["INVALID_INPUT"],
                    "duplicate argument name",
                    position=argument.position,
                    details={"name": argument.name},
                )
            seen_argument_names.add(argument.name)
            _add_dangerous_name_if_needed(collector, policy, argument.name, "argument", argument.position)
            _scan_value_security(argument.value, collector, policy, input_state)


def _analyze_document(document: Document, policy: GraphQLPolicy) -> GraphQLAuditReport:
    collector = _FindingCollector(policy.max_findings)
    cap = _sat_cap(policy)

    operations: List[OperationDefinition] = []
    all_fragment_definitions: List[FragmentDefinition] = []
    fragments: Dict[str, FragmentDefinition] = {}
    duplicate_fragment_names = set()
    spread_positions: List[Tuple[str, int]] = []
    raw_counts: Dict[str, int] = {
        "fields": 0,
        "aliases": 0,
        "fragment_spreads": 0,
        "directives": 0,
        "arguments": 0,
        "variables": 0,
        "root_fields": 0,
    }
    input_state = {"max_input_depth": 0, "items": 0, "variable_names": set()}

    for definition in document.definitions:
        if isinstance(definition, OperationDefinition):
            operations.append(definition)
        else:
            all_fragment_definitions.append(definition)
            if definition.name in fragments:
                duplicate_fragment_names.add(definition.name)
                collector.add(
                    ERROR["DUPLICATE_FRAGMENT"],
                    "duplicate fragment definition",
                    position=definition.position,
                    details={"name": definition.name},
                )
            else:
                fragments[definition.name] = definition

    if len(operations) > policy.max_operations:
        collector.add(
            ERROR["MAX_OPERATIONS"],
            "operation count exceeds max_operations",
            details={"limit": policy.max_operations, "actual": len(operations)},
        )
    seen_operation_names = set()
    for operation in operations:
        if operation.name is None and len(operations) > 1:
            collector.add(
                ERROR["INVALID_INPUT"],
                "anonymous operation must be the only operation in a document",
                position=operation.position,
            )
        if operation.name is not None:
            if operation.name in seen_operation_names:
                collector.add(
                    ERROR["INVALID_INPUT"],
                    "duplicate operation name",
                    position=operation.position,
                    details={"name": operation.name},
                )
            seen_operation_names.add(operation.name)

    dependencies: Dict[str, List[str]] = {name: [] for name in fragments}

    def scan_selection_syntax(selection_set: SelectionSet, owner_fragment: Optional[str]) -> None:
        for node in _iter_selection_nodes(selection_set):
            if isinstance(node, Field):
                raw_counts["fields"] += 1
                if node.alias is not None:
                    raw_counts["aliases"] += 1
                    _add_dangerous_name_if_needed(collector, policy, node.alias, "alias", node.position)
                if len(node.directives) > policy.max_directives_per_location:
                    collector.add(
                        ERROR["MAX_DIRECTIVES_PER_LOCATION"],
                        "too many directives on one field",
                        position=node.position,
                        details={"limit": policy.max_directives_per_location, "actual": len(node.directives)},
                    )
                if len(node.arguments) > policy.max_arguments:
                    collector.add(
                        ERROR["MAX_ARGUMENTS"],
                        "field argument count exceeds max_arguments",
                        position=node.position,
                        details={"limit": policy.max_arguments, "actual": len(node.arguments)},
                    )
                if policy.block_dangerous_names and node.name.lower() in _DANGEROUS_NAMES:
                    collector.add(
                        ERROR["DANGEROUS_NAME"],
                        "dangerous field name",
                        position=node.position,
                        details={"name": node.name, "context": "field"},
                    )
                elif node.name in _INTROSPECTION_FIELDS:
                    if not policy.allow_introspection:
                        collector.add(
                            ERROR["INTROSPECTION_BLOCKED"],
                            "introspection field is blocked by policy",
                            position=node.position,
                            details={"name": node.name},
                        )
                elif node.name == "__typename":
                    if not policy.allow_typename:
                        collector.add(
                            ERROR["INTROSPECTION_BLOCKED"],
                            "__typename is blocked by policy",
                            position=node.position,
                            details={"name": node.name},
                        )
                elif node.name.startswith("__"):
                    collector.add(
                        ERROR["INTROSPECTION_BLOCKED"],
                        "reserved introspection-like field is blocked",
                        position=node.position,
                        details={"name": node.name},
                    )
                _scan_directive_security(node.directives, collector, policy, raw_counts, input_state)
                seen_field_arguments = set()
                for argument in node.arguments:
                    raw_counts["arguments"] += 1
                    if argument.name in seen_field_arguments:
                        collector.add(
                            ERROR["INVALID_INPUT"],
                            "duplicate argument name",
                            position=argument.position,
                            details={"name": argument.name},
                        )
                    seen_field_arguments.add(argument.name)
                    _add_dangerous_name_if_needed(collector, policy, argument.name, "argument", argument.position)
                    _scan_value_security(argument.value, collector, policy, input_state)
                continue

            if isinstance(node, FragmentSpread):
                raw_counts["fragment_spreads"] += 1
                spread_positions.append((node.name, node.position))
                if owner_fragment is not None:
                    dependencies[owner_fragment].append(node.name)
                if len(node.directives) > policy.max_directives_per_location:
                    collector.add(
                        ERROR["MAX_DIRECTIVES_PER_LOCATION"],
                        "too many directives on one fragment spread",
                        position=node.position,
                        details={"limit": policy.max_directives_per_location, "actual": len(node.directives)},
                    )
                _scan_directive_security(node.directives, collector, policy, raw_counts, input_state)
                continue

            if isinstance(node, InlineFragment):
                if len(node.directives) > policy.max_directives_per_location:
                    collector.add(
                        ERROR["MAX_DIRECTIVES_PER_LOCATION"],
                        "too many directives on one inline fragment",
                        position=node.position,
                        details={"limit": policy.max_directives_per_location, "actual": len(node.directives)},
                    )
                _scan_directive_security(node.directives, collector, policy, raw_counts, input_state)

    for operation in operations:
        if operation.operation_type not in policy.allowed_operations:
            collector.add(
                ERROR["OPERATION_NOT_ALLOWED"],
                "operation type is not allowed by policy",
                position=operation.position,
                details={"operation": operation.operation_type},
            )
        if operation.name is not None:
            _add_dangerous_name_if_needed(collector, policy, operation.name, "operation name", operation.position)
        if len(operation.directives) > policy.max_directives_per_location:
            collector.add(
                ERROR["MAX_DIRECTIVES_PER_LOCATION"],
                "too many directives on one operation",
                position=operation.position,
                details={"limit": policy.max_directives_per_location, "actual": len(operation.directives)},
            )
        _scan_directive_security(operation.directives, collector, policy, raw_counts, input_state)
        root_fields = sum(1 for selection in operation.selection_set.selections if isinstance(selection, Field))
        raw_counts["root_fields"] = max(raw_counts["root_fields"], root_fields)
        if root_fields > policy.max_root_fields:
            collector.add(
                ERROR["MAX_ROOT_FIELDS"],
                "root field count exceeds max_root_fields",
                position=operation.position,
                details={"limit": policy.max_root_fields, "actual": root_fields},
            )
        raw_counts["variables"] += len(operation.variable_definitions)
        if len(operation.variable_definitions) > policy.max_variables:
            collector.add(
                ERROR["MAX_VARIABLES"],
                "variable definition count exceeds max_variables",
                position=operation.position,
                details={"limit": policy.max_variables, "actual": len(operation.variable_definitions)},
            )
        seen_variables = set()
        for variable in operation.variable_definitions:
            _add_dangerous_name_if_needed(collector, policy, variable.name, "variable", variable.position)
            if variable.name in seen_variables:
                collector.add(
                    ERROR["INVALID_INPUT"],
                    "duplicate variable definition",
                    position=variable.position,
                    details={"name": variable.name},
                )
            seen_variables.add(variable.name)
            input_state["variable_names"].add(variable.name)
            if len(variable.directives) > policy.max_directives_per_location:
                collector.add(
                    ERROR["MAX_DIRECTIVES_PER_LOCATION"],
                    "too many directives on one variable definition",
                    position=variable.position,
                    details={"limit": policy.max_directives_per_location, "actual": len(variable.directives)},
                )
            type_depth = _type_list_depth(variable.type_ref)
            if type_depth > input_state["max_input_depth"]:
                input_state["max_input_depth"] = type_depth
            if type_depth > policy.max_input_depth:
                collector.add(
                    ERROR["MAX_INPUT_DEPTH"],
                    "variable type nesting exceeds max_input_depth",
                    position=variable.position,
                    details={"limit": policy.max_input_depth, "actual": type_depth},
                )
            if variable.default_value is not None:
                _scan_value_security(variable.default_value, collector, policy, input_state)
            _scan_directive_security(variable.directives, collector, policy, raw_counts, input_state)
        scan_selection_syntax(operation.selection_set, None)

    for fragment in all_fragment_definitions:
        if len(fragment.directives) > policy.max_directives_per_location:
            collector.add(
                ERROR["MAX_DIRECTIVES_PER_LOCATION"],
                "too many directives on one fragment definition",
                position=fragment.position,
                details={"limit": policy.max_directives_per_location, "actual": len(fragment.directives)},
            )
        _add_dangerous_name_if_needed(collector, policy, fragment.name, "fragment name", fragment.position)
        _scan_directive_security(fragment.directives, collector, policy, raw_counts, input_state)
        scan_selection_syntax(fragment.selection_set, fragment.name)

    if raw_counts["fragment_spreads"] > policy.max_fragment_spreads:
        collector.add(
            ERROR["MAX_FRAGMENT_SPREADS"],
            "fragment spread count exceeds max_fragment_spreads",
            details={"limit": policy.max_fragment_spreads, "actual": raw_counts["fragment_spreads"]},
        )

    known_spreads = set()
    for spread_name, position in spread_positions:
        if spread_name not in fragments:
            collector.add(
                ERROR["UNKNOWN_FRAGMENT"],
                "fragment spread references an unknown fragment",
                position=position,
                details={"name": spread_name},
            )
        else:
            known_spreads.add(spread_name)

    frozen_dependencies = {name: tuple(values) for name, values in dependencies.items()}
    dependency_counts = _dependency_count_maps(frozen_dependencies)
    fragment_field_counts: Dict[str, Dict[str, int]] = {}
    fragment_alias_counts: Dict[str, Dict[str, int]] = {}
    for fragment_name, fragment in fragments.items():
        fragment_field_counts[fragment_name], fragment_alias_counts[fragment_name] = _count_selection_field_names(fragment.selection_set, cap)
    cycle = _find_fragment_cycle(fragments, frozen_dependencies)
    fragment_order: List[str] = []
    if cycle is not None:
        collector.add(
            ERROR["FRAGMENT_CYCLE"],
            "circular fragment reference detected",
            details={"from": cycle[1], "to": cycle[0]},
        )
        fragment_metrics: Dict[str, _ExpansionMetrics] = {}
    else:
        fragment_metrics, fragment_order = _compute_fragment_metrics(fragments, frozen_dependencies, cap)

    operation_metrics: List[Tuple[OperationDefinition, _ExpansionMetrics]] = []
    total_expanded_fields = 0
    total_aliases = 0
    total_directives = 0
    total_arguments = 0
    total_input_items = 0
    max_depth = 0
    max_cost = 0
    max_duplicate_fields = 0

    # Each operation can reach every fragment, so expanding all of them is
    # quadratic. Beyond max_operations the document is already rejected.
    for operation in operations[:policy.max_operations]:
        metrics = _scan_expansion(operation.selection_set, fragment_metrics.get, cap)
        metrics.field_counts, metrics.alias_counts = _operation_count_maps(
            operation,
            fragments,
            dependency_counts,
            fragment_order,
            fragment_field_counts,
            fragment_alias_counts,
            cap,
        )
        operation_directives = list(operation.directives)
        for variable_definition in operation.variable_definitions:
            operation_directives.extend(variable_definition.directives)
        directive_arguments, directive_input_items = _directive_input_stats(operation_directives)
        metrics.directives = _sat_add(metrics.directives, len(operation_directives), cap)
        metrics.arguments = _sat_add(metrics.arguments, directive_arguments, cap)
        variable_input_items = directive_input_items
        for variable_definition in operation.variable_definitions:
            if variable_definition.default_value is not None:
                variable_input_items += _input_item_count(variable_definition.default_value)
        metrics.input_items = _sat_add(metrics.input_items, variable_input_items, cap)
        operation_metrics.append((operation, metrics))
        total_expanded_fields = _sat_add(total_expanded_fields, metrics.fields, cap)
        total_aliases = _sat_add(total_aliases, metrics.aliases, cap)
        total_directives = _sat_add(total_directives, metrics.directives, cap)
        total_arguments = _sat_add(total_arguments, metrics.arguments, cap)
        total_input_items = _sat_add(total_input_items, metrics.input_items, cap)
        if metrics.depth > max_depth:
            max_depth = metrics.depth
        cost = _metrics_cost(metrics, cap)
        if cost > max_cost:
            max_cost = cost
        duplicates = _duplicate_count(metrics.field_counts, cap)
        if duplicates > max_duplicate_fields:
            max_duplicate_fields = duplicates

        if metrics.depth > policy.max_depth:
            collector.add(
                ERROR["MAX_DEPTH"],
                "effective selection depth exceeds max_depth",
                position=operation.position,
                details={"limit": policy.max_depth, "actual": metrics.depth},
            )
        if metrics.fields > policy.max_expanded_fields:
            collector.add(
                ERROR["MAX_EXPANDED_FIELDS"],
                "expanded field count exceeds max_expanded_fields",
                position=operation.position,
                details={"limit": policy.max_expanded_fields, "actual": metrics.fields},
            )
        if metrics.aliases > policy.max_aliases:
            collector.add(
                ERROR["MAX_ALIASES"],
                "expanded alias count exceeds max_aliases",
                position=operation.position,
                details={"limit": policy.max_aliases, "actual": metrics.aliases},
            )
        if duplicates > policy.max_duplicate_fields:
            collector.add(
                ERROR["MAX_DUPLICATE_FIELDS"],
                "duplicate expanded field selections exceed max_duplicate_fields",
                position=operation.position,
                details={"limit": policy.max_duplicate_fields, "actual": duplicates},
            )
        if metrics.alias_counts:
            alias_peak = max(metrics.alias_counts.values())
            if alias_peak > policy.max_aliases_per_field:
                collector.add(
                    ERROR["MAX_ALIASES_PER_FIELD"],
                    "alias amplification for one field exceeds max_aliases_per_field",
                    position=operation.position,
                    details={"limit": policy.max_aliases_per_field, "actual": alias_peak},
                )
        if metrics.directives > policy.max_directives:
            collector.add(
                ERROR["MAX_DIRECTIVES"],
                "expanded directive count exceeds max_directives",
                position=operation.position,
                details={"limit": policy.max_directives, "actual": metrics.directives},
            )
        if metrics.arguments > policy.max_arguments:
            collector.add(
                ERROR["MAX_ARGUMENTS"],
                "expanded argument count exceeds max_arguments",
                position=operation.position,
                details={"limit": policy.max_arguments, "actual": metrics.arguments},
            )
        if metrics.input_items > policy.max_input_items:
            collector.add(
                ERROR["MAX_INPUT_ITEMS"],
                "expanded input item count exceeds max_input_items",
                position=operation.position,
                details={"limit": policy.max_input_items, "actual": metrics.input_items},
            )
        if metrics.root_fields > policy.max_root_fields:
            collector.add(
                ERROR["MAX_ROOT_FIELDS"],
                "effective root field count exceeds max_root_fields",
                position=operation.position,
                details={"limit": policy.max_root_fields, "actual": metrics.root_fields},
            )
        if metrics.root_fields > raw_counts["root_fields"]:
            raw_counts["root_fields"] = metrics.root_fields
        if cost > policy.max_cost:
            collector.add(
                ERROR["MAX_COST"],
                "estimated query cost exceeds max_cost",
                position=operation.position,
                details={"limit": policy.max_cost, "actual": cost},
            )

    for fragment_name, metrics in fragment_metrics.items():
        if metrics.depth > max_depth:
            max_depth = metrics.depth
        fragment = fragments[fragment_name]
        if metrics.depth > policy.max_depth:
            collector.add(
                ERROR["MAX_DEPTH"],
                "fragment selection depth exceeds max_depth",
                position=fragment.position,
                details={"limit": policy.max_depth, "actual": metrics.depth, "fragment": fragment_name},
            )

    if total_expanded_fields > policy.max_expanded_fields:
        collector.add(
            ERROR["MAX_EXPANDED_FIELDS"],
            "total expanded field count exceeds max_expanded_fields",
            details={"limit": policy.max_expanded_fields, "actual": total_expanded_fields},
        )
    if total_aliases > policy.max_aliases:
        collector.add(
            ERROR["MAX_ALIASES"],
            "total expanded alias count exceeds max_aliases",
            details={"limit": policy.max_aliases, "actual": total_aliases},
        )
    if total_directives > policy.max_directives:
        collector.add(
            ERROR["MAX_DIRECTIVES"],
            "total expanded directive count exceeds max_directives",
            details={"limit": policy.max_directives, "actual": total_directives},
        )
    if total_arguments > policy.max_arguments:
        collector.add(
            ERROR["MAX_ARGUMENTS"],
            "total expanded argument count exceeds max_arguments",
            details={"limit": policy.max_arguments, "actual": total_arguments},
        )
    if total_input_items > policy.max_input_items:
        collector.add(
            ERROR["MAX_INPUT_ITEMS"],
            "total expanded input item count exceeds max_input_items",
            details={"limit": policy.max_input_items, "actual": total_input_items},
        )

    total_variables = len(input_state["variable_names"])
    if total_variables > policy.max_variables:
        collector.add(
            ERROR["MAX_VARIABLES"],
            "total variable count exceeds max_variables",
            details={"limit": policy.max_variables, "actual": total_variables},
        )
    if input_state["items"] > policy.max_input_items:
        collector.add(
            ERROR["MAX_INPUT_ITEMS"],
            "input item count exceeds max_input_items",
            details={"limit": policy.max_input_items, "actual": input_state["items"]},
        )

    findings = tuple(collector.findings)
    stats = GraphQLStats(
        bytes=document.bytes_length,
        tokens=document.token_count,
        operations=len(operations),
        fragments=len(fragments),
        fields=raw_counts["fields"],
        expanded_fields=total_expanded_fields,
        aliases=total_aliases,
        fragment_spreads=raw_counts["fragment_spreads"],
        directives=total_directives,
        arguments=total_arguments,
        variables=total_variables,
        root_fields=raw_counts["root_fields"],
        duplicate_fields=max_duplicate_fields,
        max_depth_observed=max_depth,
        max_input_depth_observed=input_state["max_input_depth"],
        input_items=total_input_items,
        cost=max_cost,
        findings=collector.total_attempted,
    )
    unsafe = any(finding.severity in ("high", "critical") for finding in findings) or collector.truncated
    return GraphQLAuditReport(not unsafe, findings, stats)


def _input_size(source: object) -> int:
    if type(source) is str:
        try:
            return scan_utf8_size(source)
        except GqlCageError:
            return len(source)
    if type(source) in (bytes, bytearray):
        return len(source)
    if isinstance(source, memoryview):
        try:
            return int(source.nbytes)
        except (ValueError, TypeError):
            return 0
    return 0


def _byte_count_for_error(error: GqlCageError, source: object) -> int:
    """Reuse a size already computed during coercion when present.

    Valid string documents are scanned once inside ``coerce_graphql_source``.
    This helper only falls back to ``_input_size`` for error reports that did
    not already publish an ``actual`` byte count.
    """

    actual = error.details.get("actual")
    if isinstance(actual, int):
        return actual
    return _input_size(source)


def _finding_from_error(error: GqlCageError) -> GraphQLFinding:
    details = dict(error.details)
    position = details.pop("position", None)
    line = details.pop("line", None)
    column = details.pop("column", None)
    return GraphQLFinding(
        code=error.code,
        message=error.reason,
        position=position if isinstance(position, int) else None,
        line=line if isinstance(line, int) else None,
        column=column if isinstance(column, int) else None,
        severity="critical",
        details=details,
    )


def _report_for_error(error: GqlCageError, byte_count: int) -> GraphQLAuditReport:
    stats = GraphQLStats(bytes=byte_count, findings=1)
    return GraphQLAuditReport(False, (_finding_from_error(error),), stats)


def audit_graphql(query: object, *, policy: Optional[object] = None, preset: Optional[str] = None, **options: Any) -> GraphQLAuditReport:
    """Inspect a GraphQL executable document without mutating it."""

    resolved = normalize_policy(policy, preset=preset, **options)
    try:
        document = parse_graphql_document(query, resolved)
    except GqlCageError as error:
        return _report_for_error(error, _byte_count_for_error(error, query))
    return _analyze_document(document, resolved)


def validate_graphql(query: object, *, policy: Optional[object] = None, preset: Optional[str] = None, **options: Any) -> GraphQLAuditReport:
    """Return a safe audit report or raise the first security failure."""

    report = audit_graphql(query, policy=policy, preset=preset, **options)
    if report.safe:
        return report
    first = report.findings[0] if report.findings else GraphQLFinding(ERROR["INVALID_INPUT"], "GraphQL query is unsafe", severity="critical")
    details: Dict[str, Any] = dict(first.details)
    if first.position is not None:
        details["position"] = first.position
    if first.line is not None:
        details["line"] = first.line
    if first.column is not None:
        details["column"] = first.column
    raise GqlCageError(first.code, first.message, details)


def is_safe_graphql(query: object, *, policy: Optional[object] = None, preset: Optional[str] = None, **options: Any) -> bool:
    """Return True when audit finds no high or critical severity issue."""

    return audit_graphql(query, policy=policy, preset=preset, **options).safe
