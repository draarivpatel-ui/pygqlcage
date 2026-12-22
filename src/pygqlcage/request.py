"""Framework-neutral JSON GraphQL HTTP request guard."""
from __future__ import annotations

import json
import math
import re
from collections.abc import Mapping as RuntimeMapping
from typing import Any, Dict, List, Optional, Tuple

from ._source import scan_utf8_size
from .analyzer import (
    _analyze_document,
    _finding_from_error,
    _input_size,
    _is_dangerous_name,
    _report_for_error,
)
from .errors import PYGQLCAGE_ERROR_CODES as ERROR
from .errors import GqlCageError
from .model import (
    Document,
    GraphQLAuditReport,
    GraphQLFinding,
    GraphQLRequestAuditReport,
    GraphQLStats,
    OperationDefinition,
)
from .parser import parse_graphql_document
from .policy import GraphQLPolicy, normalize_policy

_NAME_PATTERN = re.compile(r"^[_A-Za-z][_0-9A-Za-z]*\Z")
_ALLOWED_PAYLOAD_KEYS = frozenset(("query", "operationName", "variables", "extensions"))


def _coerce_json_text(payload: Any, max_bytes: int) -> Tuple[Optional[str], int]:
    if type(payload) is str:
        byte_count = scan_utf8_size(payload)
        if byte_count > max_bytes:
            raise GqlCageError(ERROR["MAX_BYTES"], "GraphQL request exceeds max_bytes", {"limit": max_bytes, "actual": byte_count})
        return payload, byte_count
    if type(payload) is bytes:
        byte_count = len(payload)
        if byte_count > max_bytes:
            raise GqlCageError(ERROR["MAX_BYTES"], "GraphQL request exceeds max_bytes", {"limit": max_bytes, "actual": byte_count})
        data = payload
    elif type(payload) is bytearray:
        byte_count = len(payload)
        if byte_count > max_bytes:
            raise GqlCageError(ERROR["MAX_BYTES"], "GraphQL request exceeds max_bytes", {"limit": max_bytes, "actual": byte_count})
        data = bytes(payload)
    elif isinstance(payload, memoryview):
        try:
            byte_count = int(payload.nbytes)
        except (ValueError, TypeError, NotImplementedError):
            raise GqlCageError(ERROR["INVALID_INPUT"], "memoryview request body is no longer readable")
        if byte_count > max_bytes:
            raise GqlCageError(ERROR["MAX_BYTES"], "GraphQL request exceeds max_bytes", {"limit": max_bytes, "actual": byte_count})
        try:
            data = payload.tobytes()
        except (ValueError, TypeError, NotImplementedError):
            raise GqlCageError(ERROR["INVALID_INPUT"], "memoryview request body is no longer readable")
    elif isinstance(payload, (RuntimeMapping, list, tuple)):
        return None, 0
    else:
        raise GqlCageError(ERROR["INVALID_REQUEST"], "GraphQL request must be JSON text or a decoded object")
    try:
        return data.decode("utf-8", "strict"), byte_count
    except UnicodeDecodeError as error:
        raise GqlCageError(ERROR["INVALID_UTF8"], "GraphQL request is not valid UTF-8", {"position": error.start})


def _json_text_depth(text: str) -> int:
    depth = 0
    maximum = 0
    in_string = False
    escaped = False
    for character in text:
        if in_string:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == '"':
                in_string = False
            continue
        if character == '"':
            in_string = True
        elif character in "[{":
            depth += 1
            if depth > maximum:
                maximum = depth
        elif character in "]}":
            depth -= 1
    return maximum


def _validate_json_string(value: str, context: str) -> int:
    try:
        size = scan_utf8_size(value)
    except GqlCageError as error:
        raise GqlCageError(ERROR["INVALID_UNICODE"], context + " contains an unpaired Unicode surrogate", dict(error.details))
    return size


def _scan_json_value(value: Any, context: str, max_depth: int, max_bytes: int, max_items: int, max_string_length: int, block_dangerous_names: bool) -> Tuple[int, int, int]:
    """Scan a decoded JSON value iteratively and return size, depth, and items."""

    size = 0
    items = 0
    maximum_depth = 0
    active = set()
    completed = set()
    stack: List[Tuple[Any, int, bool]] = [(value, 0, False)]

    while stack:
        node, parent_depth, exiting = stack.pop()
        if exiting:
            active.remove(id(node))
            completed.add(id(node))
            continue

        is_container = isinstance(node, (RuntimeMapping, list, tuple))
        if is_container:
            node_id = id(node)
            if node_id in active or node_id in completed:
                raise GqlCageError(ERROR["INVALID_REQUEST"], context + " contains a cyclic or shared container")
            active.add(node_id)
            depth = parent_depth + 1
            if depth > maximum_depth:
                maximum_depth = depth
            if depth > max_depth:
                raise GqlCageError(
                    ERROR["MAX_VARIABLES_DEPTH"],
                    context + " nesting exceeds max_variables_depth",
                    {"limit": max_depth, "actual": depth},
                )
            items += 1
            if items > max_items:
                raise GqlCageError(
                    ERROR["MAX_INPUT_ITEMS"],
                    context + " item count exceeds max_input_items",
                    {"limit": max_items, "actual": items},
                )
            size += 2
            stack.append((node, parent_depth, True))
            if isinstance(node, RuntimeMapping):
                for key, child in node.items():
                    if type(key) is not str:
                        raise GqlCageError(ERROR["INVALID_REQUEST"], context + " contains a non-string object key")
                    key_size = _validate_json_string(key, context + " key")
                    if key_size > max_string_length:
                        raise GqlCageError(ERROR["MAX_STRING_LENGTH"], context + " key exceeds max_string_length", {"limit": max_string_length})
                    if block_dangerous_names and _is_dangerous_name(key):
                        raise GqlCageError(ERROR["DANGEROUS_NAME"], context + " contains a dangerous object key", {"name": key})
                    size += key_size + 4
                    stack.append((child, depth, False))
            else:
                for child in node:
                    stack.append((child, depth, False))
            if size > max_bytes:
                raise GqlCageError(ERROR["MAX_VARIABLES_BYTES"], context + " exceeds max_variables_bytes", {"limit": max_bytes})
            continue

        items += 1
        if items > max_items:
            raise GqlCageError(
                ERROR["MAX_INPUT_ITEMS"],
                context + " item count exceeds max_input_items",
                {"limit": max_items, "actual": items},
            )
        if type(node) is str:
            string_size = _validate_json_string(node, context + " string")
            if string_size > max_string_length:
                raise GqlCageError(
                    ERROR["MAX_STRING_LENGTH"],
                    context + " string exceeds max_string_length",
                    {"limit": max_string_length, "actual": string_size},
                )
            size += string_size + 2
        elif type(node) is bool or node is None:
            size += 5
        elif type(node) is int:
            bit_length = node.bit_length()
            if bit_length <= 128:
                size += len(str(node)) + 1
            else:
                size += bit_length // 3 + 4
        elif type(node) is float:
            if not math.isfinite(node):
                raise GqlCageError(ERROR["INVALID_REQUEST"], context + " contains a non-finite number")
            size += len(repr(node)) + 1
        else:
            raise GqlCageError(ERROR["INVALID_REQUEST"], context + " contains a value that is not JSON-compatible")
        if size > max_bytes:
            raise GqlCageError(ERROR["MAX_VARIABLES_BYTES"], context + " exceeds max_variables_bytes", {"limit": max_bytes})
    return size, maximum_depth, items


def _reject_json_constant(value: str) -> None:
    raise ValueError("non-standard JSON constant " + value)


def _bounded_json_int(value: str) -> int:
    digits = len(value) - (1 if value.startswith("-") else 0)
    if digits > 4300:
        raise ValueError("JSON integer exceeds the 4300 digit limit")
    return int(value)


def _object_without_duplicate_keys(pairs: Any) -> Dict[str, Any]:
    output: Dict[str, Any] = {}
    for key, value in pairs:
        if key in output:
            raise ValueError("duplicate JSON object key")
        output[key] = value
    return output


def _operation_names(document: Document) -> Tuple[Optional[str], ...]:
    names = []
    for definition in document.definitions:
        if isinstance(definition, OperationDefinition):
            names.append(definition.name)
    return tuple(names)


def _audit_query_once(query: str, policy: GraphQLPolicy) -> Tuple[GraphQLAuditReport, Tuple[Optional[str], ...]]:
    """Parse a query once, then derive both the audit report and operation names."""

    byte_count = _input_size(query)
    try:
        document = parse_graphql_document(query, policy)
    except GqlCageError as error:
        return _report_for_error(error, byte_count), ()
    return _analyze_document(document, policy), _operation_names(document)


def _invalid_item_report(code: str, message: str, details: Optional[Dict[str, Any]] = None) -> GraphQLAuditReport:
    finding = GraphQLFinding(code, message, severity="critical", details=details or {})
    return GraphQLAuditReport(False, (finding,), GraphQLStats(findings=1))


def audit_graphql_request(request: Any, *, policy: Optional[object] = None, preset: Optional[str] = None, **options: Any) -> GraphQLRequestAuditReport:
    """Audit a JSON GraphQL HTTP request payload.

    The input may be raw JSON text, bytes, a decoded mapping, or a decoded
    batch list. No web-framework objects are required, so the guard is suitable
    for WSGI, ASGI, workers, and tests.
    """

    resolved = normalize_policy(policy, preset=preset, **options)
    request_findings: List[GraphQLFinding] = []
    item_reports: List[GraphQLAuditReport] = []
    batch_size = 1
    total_bytes = 0
    truncated = False

    try:
        text, byte_count = _coerce_json_text(request, resolved.max_bytes)
        total_bytes = byte_count
        if text is None:
            payload = list(request) if isinstance(request, tuple) else request
        else:
            if _json_text_depth(text) > resolved.max_variables_depth + 3:
                raise GqlCageError(
                    ERROR["MAX_VARIABLES_DEPTH"],
                    "JSON request nesting exceeds max_variables_depth",
                    {"limit": resolved.max_variables_depth},
                )
            try:
                payload = json.loads(
                    text,
                    object_pairs_hook=_object_without_duplicate_keys,
                    parse_constant=_reject_json_constant,
                    parse_int=_bounded_json_int,
                )
            except (json.JSONDecodeError, ValueError) as error:
                raise GqlCageError(ERROR["INVALID_REQUEST"], "GraphQL request body is not valid JSON", {"reason": str(error)})
            except RecursionError:
                raise GqlCageError(ERROR["MAX_VARIABLES_DEPTH"], "JSON request nesting exceeds parser limits")
    except GqlCageError as error:
        request_findings.append(_finding_from_error(error))
        stats = GraphQLStats(bytes=total_bytes, findings=1, batch_size=1)
        return GraphQLRequestAuditReport(False, tuple(request_findings), stats, (), 1)

    if isinstance(payload, list):
        batch_size = len(payload)
        items = payload
        if batch_size == 0:
            request_findings.append(GraphQLFinding(ERROR["INVALID_REQUEST"], "GraphQL request batch must not be empty", severity="critical"))
        if batch_size > resolved.max_batch_size:
            request_findings.append(
                GraphQLFinding(
                    ERROR["MAX_BATCH_SIZE"],
                    "GraphQL request batch exceeds max_batch_size",
                    severity="critical",
                    details={"limit": resolved.max_batch_size, "actual": batch_size},
                )
            )
    elif isinstance(payload, RuntimeMapping):
        items = [payload]
    else:
        request_findings.append(GraphQLFinding(ERROR["INVALID_REQUEST"], "GraphQL request payload must be an object or batch array", severity="critical"))
        items = []

    examined = 0
    for item in items:
        if examined >= resolved.max_batch_size:
            break
        examined += 1
        if not isinstance(item, RuntimeMapping):
            item_reports.append(_invalid_item_report(ERROR["INVALID_REQUEST"], "batched GraphQL request entry must be an object"))
            continue

        unknown_keys = sorted(str(key) for key in item.keys() if key not in _ALLOWED_PAYLOAD_KEYS)
        if unknown_keys:
            item_reports.append(_invalid_item_report(ERROR["INVALID_REQUEST"], "GraphQL request contains unknown keys", {"keys": ",".join(unknown_keys)}))
            continue

        query = item.get("query")
        if type(query) is not str or not query.strip():
            item_reports.append(_invalid_item_report(ERROR["INVALID_REQUEST"], "GraphQL request query must be a non-empty string"))
            continue

        operation_name = item.get("operationName")
        if operation_name is not None and type(operation_name) is not str:
            item_reports.append(_invalid_item_report(ERROR["INVALID_REQUEST"], "operationName must be a string or null"))
            continue
        if type(operation_name) is str:
            try:
                operation_name_size = scan_utf8_size(operation_name)
            except GqlCageError:
                item_reports.append(_invalid_item_report(ERROR["INVALID_UNICODE"], "operationName contains an unpaired Unicode surrogate"))
                continue
            if operation_name_size > resolved.max_string_length or not _NAME_PATTERN.match(operation_name):
                item_reports.append(_invalid_item_report(ERROR["INVALID_REQUEST"], "operationName is not a valid GraphQL name"))
                continue

        variables = item.get("variables")
        if variables is not None and not isinstance(variables, RuntimeMapping):
            item_reports.append(_invalid_item_report(ERROR["INVALID_REQUEST"], "variables must be an object or null"))
            continue
        try:
            if variables is not None:
                if len(variables) > resolved.max_variables:
                    raise GqlCageError(
                        ERROR["MAX_VARIABLES"],
                        "variables object exceeds max_variables",
                        {"limit": resolved.max_variables, "actual": len(variables)},
                    )
                for variable_name in variables.keys():
                    if type(variable_name) is not str:
                        raise GqlCageError(ERROR["INVALID_REQUEST"], "variables object contains an invalid GraphQL variable name")
                    _validate_json_string(variable_name, "variables key")
                    if not _NAME_PATTERN.match(variable_name):
                        raise GqlCageError(ERROR["INVALID_REQUEST"], "variables object contains an invalid GraphQL variable name")
                    if resolved.block_dangerous_names and _is_dangerous_name(variable_name):
                        raise GqlCageError(ERROR["DANGEROUS_NAME"], "variables object contains a dangerous variable name", {"name": variable_name})
                _scan_json_value(
                    variables,
                    "variables",
                    resolved.max_variables_depth,
                    resolved.max_variables_bytes,
                    resolved.max_input_items,
                    resolved.max_string_length,
                    resolved.block_dangerous_names,
                )
            extensions = item.get("extensions")
            if extensions is not None:
                if not isinstance(extensions, RuntimeMapping):
                    raise GqlCageError(ERROR["INVALID_REQUEST"], "extensions must be an object or null")
                _scan_json_value(
                    extensions,
                    "extensions",
                    resolved.max_variables_depth,
                    resolved.max_variables_bytes,
                    resolved.max_input_items,
                    resolved.max_string_length,
                    resolved.block_dangerous_names,
                )
        except GqlCageError as error:
            item_reports.append(GraphQLAuditReport(False, (_finding_from_error(error),), GraphQLStats(findings=1)))
            continue

        item_report, operation_names = _audit_query_once(query, resolved)
        extra_findings = []
        if len(operation_names) > 1 and operation_name is None:
            extra_findings.append(
                GraphQLFinding(ERROR["OPERATION_NAME_REQUIRED"], "operationName is required when a document has multiple operations", severity="high")
            )
        if operation_name is not None and operation_name not in operation_names:
            extra_findings.append(
                GraphQLFinding(ERROR["UNKNOWN_OPERATION"], "operationName does not match an operation in the document", severity="high")
            )
        if extra_findings:
            merged = tuple(item_report.findings) + tuple(extra_findings)
            stats_values = item_report.stats.to_dict()
            stats_values["findings"] = stats_values.get("findings", 0) + len(extra_findings)
            item_report = GraphQLAuditReport(False, merged, GraphQLStats(**stats_values))
        item_reports.append(item_report)

    total_findings = len(request_findings) + sum(report.stats.findings for report in item_reports)
    aggregate_stats = GraphQLStats(
        bytes=total_bytes,
        tokens=sum(report.stats.tokens for report in item_reports),
        operations=sum(report.stats.operations for report in item_reports),
        fragments=sum(report.stats.fragments for report in item_reports),
        fields=sum(report.stats.fields for report in item_reports),
        expanded_fields=sum(report.stats.expanded_fields for report in item_reports),
        aliases=sum(report.stats.aliases for report in item_reports),
        fragment_spreads=sum(report.stats.fragment_spreads for report in item_reports),
        directives=sum(report.stats.directives for report in item_reports),
        arguments=sum(report.stats.arguments for report in item_reports),
        variables=sum(report.stats.variables for report in item_reports),
        root_fields=max((report.stats.root_fields for report in item_reports), default=0),
        duplicate_fields=max((report.stats.duplicate_fields for report in item_reports), default=0),
        max_depth_observed=max((report.stats.max_depth_observed for report in item_reports), default=0),
        max_input_depth_observed=max((report.stats.max_input_depth_observed for report in item_reports), default=0),
        input_items=sum(report.stats.input_items for report in item_reports),
        cost=max((report.stats.cost for report in item_reports), default=0),
        findings=total_findings,
        batch_size=batch_size,
    )
    truncated = len(item_reports) < len(items)
    unsafe = bool(request_findings) or any(not report.safe for report in item_reports) or truncated
    return GraphQLRequestAuditReport(not unsafe, tuple(request_findings), aggregate_stats, tuple(item_reports), batch_size)


def guard_graphql_request(request: Any, *, policy: Optional[object] = None, preset: Optional[str] = None, **options: Any) -> GraphQLRequestAuditReport:
    """Return a safe request audit or raise GqlCageError.

    This framework-neutral helper fits WSGI and ASGI middleware equally well:
    pass the raw request body before JSON decoding, or pass the decoded object.
    """

    report = audit_graphql_request(request, policy=policy, preset=preset, **options)
    if report.safe:
        return report
    if report.findings:
        first = report.findings[0]
    else:
        unsafe_items = [item for item in report.item_reports if not item.safe]
        if unsafe_items and unsafe_items[0].findings:
            first = unsafe_items[0].findings[0]
        else:
            first = GraphQLFinding(ERROR["INVALID_REQUEST"], "GraphQL request is unsafe", severity="critical")
    details: Dict[str, Any] = dict(first.details)
    if first.position is not None:
        details["position"] = first.position
    if first.line is not None:
        details["line"] = first.line
    if first.column is not None:
        details["column"] = first.column
    raise GqlCageError(first.code, first.message, details)
