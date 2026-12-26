"""Core lexer and iterative parser conformance tests."""
from __future__ import annotations

import time
import unittest

from pygqlcage import audit_graphql
from helpers import GqlCageTestCase, loose_options


class ValidDocumentTests(GqlCageTestCase):
    pass


def _make_valid_test(query):
    def test(self):
        self.assertSafe(query)
    return test


_VALID_QUERIES = []

for _index in range(30):
    _name = "f_" + str(_index) + "x"
    _VALID_QUERIES.append("{ " + _name + " { child_" + str(_index) + " } }")

for _depth in range(1, 11):
    _VALID_QUERIES.append("{a" * _depth + "}" * _depth)

_VALID_QUERIES.extend([
    '{ f(a: 0) }',
    '{ f(a: -0) }',
    '{ f(a: 123456789) }',
    '{ f(a: 1.0) }',
    '{ f(a: -2.5e+10) }',
    '{ f(a: 3E-2) }',
    '{ f(a: true) }',
    '{ f(a: false) }',
    '{ f(a: null) }',
    '{ f(a: ENUM_VALUE) }',
    '{ f(a: []) }',
    '{ f(a: [1]) }',
    '{ f(a: [1, 2, 3]) }',
    '{ f(a: [[1], [2]]) }',
    '{ f(a: {}) }',
    '{ f(a: {x: 1}) }',
    '{ f(a: {x: {y: [true, null]}}) }',
    '{ f(a: "plain") }',
    '{ f(a: "\\n\\t\\r\\b\\f\\/\\\\\\\"") }',
    '{ f(a: "\\u0041") }',
    'query Q($x: Int) { f(a: $x) }',
    'query Q($x: Int!) { f(a: $x) }',
    'query Q($x: [Int]) { f(a: $x) }',
    'query Q($x: [Int!]) { f(a: $x) }',
    'query Q($x: [Int]!) { f(a: $x) }',
    'query Q($x: [[Int!]!]!) { f(a: $x) }',
    'query Q($x: Int = 1) { f(a: $x) }',
    'query Q($x: [Int] = [1, 2]) { f(a: $x) }',
    'query Q($x: Int @dir) { f(a: $x) }',
    'mutation M { update }',
    'subscription S { changed }',
    'query Named @skip(if: false) { a }',
    '{ a @include(if: true) }',
    '{ a @one @two(x: 1) }',
    '{ ...F } fragment F on Query { a }',
    'fragment F on Query @dir { a } query { ...F }',
    '{ ... on Query { a } }',
    '{ ... @include(if: true) { a } }',
    '{ alias: field }',
    '{ alias: field { child } }',
    '# leading comment\n{ a }',
    '{ a, b, c }',
    '\ufeff{ a }',
    '{ a # trailing comment\n b }',
    'query { a } fragment Z on Query { z }',
])

for _index, _query in enumerate(_VALID_QUERIES):
    setattr(ValidDocumentTests, "test_valid_document_%03d" % _index, _make_valid_test(_query))


class InvalidDocumentTests(GqlCageTestCase):
    pass


def _make_invalid_test(query):
    def test(self):
        report = audit_graphql(query, **loose_options())
        self.assertFalse(report.safe, repr(query))
        self.assertTrue(report.findings, repr(query))
    return test


_INVALID_QUERIES = [
    '',
    '   \n\t  ',
    '{}',
    '{ }',
    '{ a ',
    '{ a }}',
    '{ : a }',
    '{ a: }',
    '{ a: 1x }',
    '{ a() }',
    '{ a(: 1) }',
    '{ a(x:) }',
    '{ a(x: ) }',
    '{ a(x: 1 ',
    '{ a(x: [1) }',
    '{ a(x: {y: 1) }',
    '{ a(x: {y 1}) }',
    '{ a(x: {y:}) }',
    '{ a(x: {y: 1 z}) }',
    '{ a(x: [1 2) }',
    '{ a(x: $) }',
    '{ a(x: $1) }',
    '{ a(x: "")x',
    '{ . }',
    '{ .. }',
    '{ .... }',
    '{ ... }',
    '{ ... on }',
    '{ ... on Type }',
    '{ ...F ',
    '{ @ }',
    '{ a @ }',
    '{ a @(x: 1) }',
    'query { a } fragment on Query { x }',
    'fragment F Query { x }',
    'fragment F on { x }',
    'fragment F on Type',
    'query Q($x) { a }',
    'query Q($x:) { a }',
    'query Q($x: ) { a }',
    'query Q($x: Int =) { a }',
    'query Q($x: [Int) { a }',
    'query Q($x: Int!!) { a }',
    'query Q() { a }',
    'query Q($x: Int',
    'mutation',
    'subscription',
    'query 123 { a }',
    'query Q 123 { a }',
    'query Q @ { a }',
    'type Foo { x: Int }',
    'schema { query: Query }',
    'extend type Foo { x: Int }',
    'scalar Date',
    'interface Node { id: ID }',
    'union Result = A | B',
    'enum Color { RED }',
    'input Filter { x: Int }',
    'directive @x on FIELD',
    '{ a(x: 01) }',
    '{ a(x: 1.) }',
    '{ a(x: 1e) }',
    '{ a(x: 1e+) }',
    '{ a(x: -) }',
    '{ a(x: "unterminated) }',
    '{ a(x: "bad\\qescape") }',
    '{ a(x: "bad\\u12zz") }',
]

for _index, _query in enumerate(_INVALID_QUERIES):
    setattr(InvalidDocumentTests, "test_invalid_document_%03d" % _index, _make_invalid_test(_query))


class IterativeParserTests(GqlCageTestCase):
    def test_one_thousand_deep_selection_iterative(self):
        depth = 1000
        query = "{a" * depth + "}" * depth
        report = self.assertSafe(query)
        self.assertEqual(report.stats.max_depth_observed, depth)

    def test_input_value_nesting_iterative(self):
        depth = 800
        query = "{ f(x: " + "[" * depth + "1" + "]" * depth + ") }"
        report = self.assertSafe(query)
        self.assertEqual(report.stats.max_input_depth_observed, depth)

    def test_object_value_nesting_iterative(self):
        depth = 500
        query = "{ f(x: " + "{a:" * depth + "1" + "}" * depth + ") }"
        report = self.assertSafe(query)
        self.assertEqual(report.stats.max_input_depth_observed, depth)

    def test_fifty_thousand_deep_selection_no_recursion(self):
        depth = 50000
        query = "{a" * depth + "}" * depth
        started = time.monotonic()
        report = audit_graphql(
            query,
            max_bytes=500000,
            max_tokens=250000,
            max_depth=depth + 1,
            max_expanded_fields=depth + 1,
            max_cost=4294967295,
            max_directives=100,
            max_arguments=100,
            max_input_items=100,
            max_duplicate_fields=depth + 10,
        )
        elapsed = time.monotonic() - started
        self.assertTrue(report.safe, [finding.to_dict() for finding in report.findings[:3]])
        self.assertEqual(report.stats.max_depth_observed, depth)
        self.assertLess(elapsed, 20.0)

    def test_fifty_thousand_deep_input_no_recursion(self):
        depth = 50000
        query = "{ f(x: " + "[" * depth + "1" + "]" * depth + ") }"
        started = time.monotonic()
        report = audit_graphql(
            query,
            max_bytes=500000,
            max_tokens=250000,
            max_depth=10,
            max_input_depth=depth + 1,
            max_input_items=depth + 10,
            max_expanded_fields=10,
            max_cost=100000,
        )
        elapsed = time.monotonic() - started
        self.assertTrue(report.safe, [finding.to_dict() for finding in report.findings[:3]])
        self.assertEqual(report.stats.max_input_depth_observed, depth)
        self.assertLess(elapsed, 20.0)


if __name__ == "__main__":
    unittest.main()
