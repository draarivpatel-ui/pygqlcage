# pygqlcage

`pygqlcage` is a zero-dependency GraphQL query security firewall for Python
services. It combines a bounded iterative lexer and parser for executable
GraphQL documents with static denial-of-service, fragment-expansion, alias
amplification, introspection, input nesting, cost, and HTTP batch controls.

The package uses only the Python standard library and supports Python 3.9
through 3.13.

## Why

GraphQL rejection and execution cost are not proportional to request size. A
small document can use shared fragments to expand exponentially, repeat one
field under hundreds of aliases, overload directives, hide introspection in an
inline fragment, or submit a batch of brute-force operations in one HTTP body.

`pygqlcage` inspects the executable document before it reaches a schema
validator or resolver layer. It fails closed with stable machine-readable
`PYGQLCAGE_*` findings and never needs to execute resolver code.

## Install

`pygqlcage` is not on PyPI yet. Install it from GitHub:

```bash
python -m pip install git+https://github.com/draarivpatel-ui/pygqlcage.git
```

For local development from a source checkout:

```bash
PYTHONPATH=src python3 -m unittest discover -s tests
```

## Quick start

```python
from pygqlcage import audit_graphql, is_safe_graphql, validate_graphql

report = audit_graphql("{ viewer { id } }")
assert report.safe

bad = audit_graphql("{ __schema { types { name } } }")
assert not bad.safe
print(bad.findings[0].code)  # PYGQLCAGE_INTROSPECTION_BLOCKED

validate_graphql("{ viewer { id } }")  # returns a report or raises GqlCageError
assert is_safe_graphql("{ viewer { id } }")
```

## HTTP request guard

`audit_graphql_request` accepts a raw JSON body, bytes, or an already decoded
mapping or list. The default `max_batch_size` is 1, so brute-force array
batching is rejected before every entry is examined.

```python
from pygqlcage import audit_graphql_request, guard_graphql_request

body = b'{"query":"{ viewer { id } }","variables":{"id":"1"}}'
report = audit_graphql_request(body)
assert report.safe

# Framework-neutral form for WSGI or ASGI middleware. Raises GqlCageError if
# the payload is unsafe.
guard_graphql_request(body)
```

## Policies and presets

`GraphQLPolicy` is immutable. Use `with_overrides`, keyword options, or one of
the built-in presets.

```python
from pygqlcage import GraphQLPolicy, audit_graphql

policy = GraphQLPolicy().with_overrides(max_depth=6, max_aliases=2)
report = audit_graphql("{ a1: viewer { id } }", policy=policy)

public_report = audit_graphql("{ viewer { id } }", preset="public")
strict_report = audit_graphql("{ viewer { id } }", preset="strict")
internal_report = audit_graphql("{ __typename }", preset="internal")
```

Preset intent:

- `strict`: small public form or mutation endpoints with very tight limits.
- `public`: the default public API posture.
- `internal`: broader limits for trusted internal tooling, including optional
  introspection and subscriptions.

Important default controls include:

- `max_bytes`, `max_tokens`, and `max_string_length`
- `max_depth` after fragment expansion
- `max_fragment_spreads` and `max_expanded_fields`
- `max_aliases` and `max_aliases_per_field`
- `max_duplicate_fields` and `max_root_fields`
- `max_operations` and `max_batch_size`
- `max_directives` and `max_directives_per_location`
- `max_arguments`, `max_variables`, `max_input_depth`, and `max_input_items`
- `max_cost`, a conservative static query cost estimate
- `allow_introspection=False` and `allow_typename=True`
- `allowed_operations=("query", "mutation")`

`max_duplicate_fields` counts every repeat of a field name in the whole
operation after fragment expansion, not only repeats inside one selection set.
A query that selects `id` or `__typename` in many objects, or spreads one
fragment in many places, adds a duplicate each time, and the `strict` preset
(limit 0) allows each field name only once per operation. Raise the limit for
clients that add `__typename` to every selection set.

## Security behavior

The analyzer detects and bounds:

- selection depth bombs, including depth hidden behind named and inline
  fragments
- circular fragments with `PYGQLCAGE_FRAGMENT_CYCLE`
- unknown and duplicate fragments
- exponential shared-fragment expansion using memoized iterative DAG analysis
- alias amplification and repeated field selection
- operation count, root field count, directive count, argument count, variable
  count, input nesting, input item count, and estimated query cost
- introspection through fields, aliases, fragments, and inline fragments
- prototype and dunder-style names in executable contexts
- type-system definitions and extensions such as `type`, `schema`, and
  `extend` inside executable documents
- oversized HTTP JSON bodies, batched operations, deep variables, large
  variables, invalid operation names, and non-finite numbers

The lexer and parser are iterative. Nested selection sets, nested input
objects and lists, and nested type references do not consume Python call
stack frames proportional to attacker-controlled depth.

## CLI

```bash
pygqlcage audit query.graphql
pygqlcage validate query.graphql --json
pygqlcage metrics query.graphql --preset strict
cat query.graphql | pygqlcage audit - --max-depth 5 --max-aliases 2
```

Exit codes:

- `0`: safe
- `1`: unsafe or policy violation
- `2`: command-line or file-reading error

Terminal output neutralizes C0, C1, and bidirectional control characters that
could otherwise be smuggled into error text.

## Error handling

`validate_graphql` and `guard_graphql_request` raise `GqlCageError`. The
exception has stable `code`, human-readable `reason`, and immutable `details`
attributes. Non-throwing audit APIs return immutable report objects containing
tuple-backed findings.

## Scope

`pygqlcage` is a pre-validation security firewall. It does not replace GraphQL
schema validation, authorization, rate limiting, resolver complexity analysis,
or server-side access control. Pair it with schema validation and least-
privilege resolver authorization.

## Development

```bash
PYTHONPATH=src python3 -m unittest discover -s tests
python3 scripts/check_dist.py dist
```

The project has no third-party runtime dependencies.
