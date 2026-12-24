"""pygqlcage public API."""

from __future__ import annotations

from .analyzer import audit_graphql, is_safe_graphql, validate_graphql
from .errors import CODE, PYGQLCAGE_ERROR_CODES, GqlCageError
from .model import GraphQLAuditReport, GraphQLFinding, GraphQLRequestAuditReport, GraphQLStats
from .policy import PRESET_NAMES, GraphQLPolicy, get_preset
from .request import audit_graphql_request, guard_graphql_request

__version__ = "1.0.2"
PYGQLCAGE_VERSION = __version__

__all__ = [
    "CODE",
    "PYGQLCAGE_ERROR_CODES",
    "PRESET_NAMES",
    "GraphQLAuditReport",
    "GraphQLFinding",
    "GraphQLPolicy",
    "GraphQLRequestAuditReport",
    "GraphQLStats",
    "GqlCageError",
    "PYGQLCAGE_VERSION",
    "audit_graphql",
    "audit_graphql_request",
    "get_preset",
    "guard_graphql_request",
    "is_safe_graphql",
    "validate_graphql",
]

# Compatibility aliases for users porting code from JavaScript security tools.
auditGraphql = audit_graphql
auditGraphQL = audit_graphql
validateGraphql = validate_graphql
validateGraphQL = validate_graphql
isSafeGraphql = is_safe_graphql
isSafeGraphQL = is_safe_graphql
auditGraphqlRequest = audit_graphql_request
auditGraphQLRequest = audit_graphql_request
guardGraphqlRequest = guard_graphql_request
guardGraphQLRequest = guard_graphql_request
