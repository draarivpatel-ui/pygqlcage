# Changelog

## 1.0.3 - 2026-12-29

- A control character is reported on the right line in a document with CR-only line breaks, as old Mac files have. Contributed by @KaranDev316 (#14).
- The command line exits with code 2 and a clear message when standard input is closed or cannot be read. Before, it stopped with a traceback.

## 1.0.2 - 2026-12-24

- Corrected the README installation instructions for the published package.

## 1.0.1 - 2026-12-23

- Requests can be audited from several threads at once without a raw `FrozenInstanceError`.
- Descriptions before operations, fragments and variables are accepted, as in the September 2025 GraphQL specification.
- Operations beyond `max_operations` are no longer expanded, so rejecting such a document is fast. Its statistics cover the first `max_operations` operations.

## 1.0.0 - 2026-11-27

Initial release.

- Zero-dependency iterative GraphQL executable-document lexer and parser.
- Immutable policy, finding, statistics, and audit report models.
- Static depth, fragment expansion, alias, directive, argument, variable,
  input nesting, duplication, operation, cost, introspection, and SDL policy
  analysis.
- JSON HTTP request and batch guard for WSGI and ASGI applications.
- `pygqlcage audit`, `pygqlcage validate`, and `pygqlcage metrics` commands.
- Strict, public, and internal presets.
