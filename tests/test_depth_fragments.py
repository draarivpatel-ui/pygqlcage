"""Depth, circular-fragment, and expansion-DAG security tests."""
from __future__ import annotations

import time
import unittest

from pygqlcage import audit_graphql
from pygqlcage.errors import PYGQLCAGE_ERROR_CODES as ERROR
from helpers import GqlCageTestCase


def nested_query(depth):
    return "{a" * depth + "}" * depth


def fragment_chain(length):
    parts = ["query { ...F0 }"]
    for index in range(length):
        if index + 1 < length:
            body = "a%d { ...F%d }" % (index, index + 1)
        else:
            body = "leaf"
        parts.append("fragment F%d on Query { %s }" % (index, body))
    return " ".join(parts)


def fragment_dag(levels):
    parts = ["query { ...F0 }"]
    for index in range(levels):
        if index + 1 < levels:
            body = "...F%d ...F%d" % (index + 1, index + 1)
        else:
            body = "leaf"
        parts.append("fragment F%d on Query { %s }" % (index, body))
    return " ".join(parts)


class DepthLimitTests(GqlCageTestCase):
    pass


def _make_depth_safe_test(depth):
    def test(self):
        report = self.assertSafe(nested_query(depth), max_depth=depth)
        self.assertEqual(report.stats.max_depth_observed, depth)
    return test


def _make_depth_reject_test(depth):
    def test(self):
        self.assertUnsafeCode(nested_query(depth), ERROR["MAX_DEPTH"], max_depth=depth - 1)
    return test


for _depth in range(1, 26):
    setattr(DepthLimitTests, "test_depth_safe_%02d" % _depth, _make_depth_safe_test(_depth))
    if _depth > 1:
        setattr(DepthLimitTests, "test_depth_reject_%02d" % _depth, _make_depth_reject_test(_depth))


class FragmentDepthTests(GqlCageTestCase):
    pass


def _make_fragment_depth_test(length):
    def test(self):
        query = fragment_chain(length)
        report = self.assertSafe(query, max_depth=length)
        self.assertEqual(report.stats.max_depth_observed, length)
        if length > 1:
            self.assertUnsafeCode(query, ERROR["MAX_DEPTH"], max_depth=length - 1)
    return test


for _length in range(1, 21):
    setattr(FragmentDepthTests, "test_fragment_chain_depth_%02d" % _length, _make_fragment_depth_test(_length))


class FragmentShapeTests(GqlCageTestCase):
    def test_inline_fragment_is_transparent_for_depth(self):
        report = self.assertSafe("{ ... on Query { a { b } } }", max_depth=2)
        self.assertEqual(report.stats.max_depth_observed, 2)

    def test_inline_fragment_without_type_is_transparent(self):
        report = self.assertSafe("{ ... @include(if: true) { a { b } } }", max_depth=2)
        self.assertEqual(report.stats.max_depth_observed, 2)

    def test_fragment_spread_is_transparent_at_root(self):
        report = self.assertSafe("{ ...F } fragment F on Query { a }", max_depth=1)
        self.assertEqual(report.stats.max_depth_observed, 1)

    def test_nested_spread_uses_insertion_depth(self):
        query = "{ outer { ...F } } fragment F on Query { inner { leaf } }"
        report = self.assertSafe(query, max_depth=3)
        self.assertEqual(report.stats.max_depth_observed, 3)

    def test_unused_fragment_depth_is_still_bounded(self):
        query = "query { a } fragment F on Query { x { y { z } } }"
        self.assertUnsafeCode(query, ERROR["MAX_DEPTH"], max_depth=2)

    def test_fragment_field_count_expands_once_per_spread(self):
        query = "{ ...F ...F } fragment F on Query { a b }"
        report = self.assertSafe(query, max_duplicate_fields=10)
        self.assertEqual(report.stats.expanded_fields, 4)

    def test_diamond_expansion_is_memoized_but_counted(self):
        query = fragment_dag(4)
        report = self.assertSafe(query)
        self.assertEqual(report.stats.expanded_fields, 8)

    def test_unknown_fragment(self):
        self.assertUnsafeCode("{ ...Missing }", ERROR["UNKNOWN_FRAGMENT"])

    def test_unknown_nested_fragment(self):
        self.assertUnsafeCode("{ a { ...Missing } }", ERROR["UNKNOWN_FRAGMENT"])

    def test_unknown_fragment_inside_inline_fragment(self):
        self.assertUnsafeCode("{ ... on Query { ...Missing } }", ERROR["UNKNOWN_FRAGMENT"])

    def test_unknown_fragment_inside_fragment(self):
        query = "fragment F on Query { ...Missing } query { ...F }"
        self.assertUnsafeCode(query, ERROR["UNKNOWN_FRAGMENT"])

    def test_duplicate_fragment(self):
        query = "fragment F on Query { a } fragment F on Query { b } query { ...F }"
        self.assertUnsafeCode(query, ERROR["DUPLICATE_FRAGMENT"])

    def test_duplicate_fragment_malicious_second_body_is_scanned(self):
        query = "fragment F on Query { a } fragment F on Query { __schema { types { name } } } query { ...F }"
        report = self.assertUnsafeCode(query, ERROR["DUPLICATE_FRAGMENT"])
        self.assertIn(ERROR["INTROSPECTION_BLOCKED"], [finding.code for finding in report.findings])

    def test_fragment_spread_limit(self):
        self.assertUnsafeCode("{ ...F ...F } fragment F on Query { a }", ERROR["MAX_FRAGMENT_SPREADS"], max_fragment_spreads=1)

    def test_unknown_spread_still_counts_toward_spread_limit(self):
        report = self.assertUnsafeCode("{ ...A ...B }", ERROR["MAX_FRAGMENT_SPREADS"], max_fragment_spreads=1)
        self.assertIn(ERROR["UNKNOWN_FRAGMENT"], [finding.code for finding in report.findings])


class FragmentCycleTests(GqlCageTestCase):
    pass


_CYCLE_CASES = [
    "fragment F on Query { ...F } query { ...F }",
    "fragment F on Query { a { ...F } } query { ...F }",
    "fragment A on Query { ...B } fragment B on Query { ...A } query { ...A }",
    "fragment A on Query { ...B } fragment B on Query { ...C } fragment C on Query { ...A } query { ...A }",
    "fragment A on Query { ...B } fragment B on Query { ...A } query { x }",
    "fragment A on Query { ...A } fragment B on Query { x } query { ...B }",
    "fragment A on Query { ... on Query { ...A } } query { ...A }",
    "fragment A on Query { ...B } fragment B on Query { ...C } fragment C on Query { ...B } query { ...A }",
    "fragment A on Query { a { ...B } } fragment B on Query { b { ...A } } query { ...A }",
    "fragment A on Query { ...B ...C } fragment B on Query { x } fragment C on Query { ...B } query { ...A }",
]


def _make_cycle_test(query, expect_cycle=True):
    def test(self):
        if expect_cycle:
            self.assertUnsafeCode(query, ERROR["FRAGMENT_CYCLE"])
        else:
            self.assertSafe(query)
    return test


for _index, _query in enumerate(_CYCLE_CASES):
    setattr(FragmentCycleTests, "test_fragment_cycle_%02d" % _index, _make_cycle_test(_query, _index != 9))
setattr(FragmentCycleTests, "test_fragment_diamond_is_not_a_cycle", _make_cycle_test(_CYCLE_CASES[-1], False))


class FragmentDagTests(GqlCageTestCase):
    pass


def _make_dag_test(levels):
    def test(self):
        query = fragment_dag(levels)
        report = audit_graphql(
            query,
            max_tokens=20000,
            max_expanded_fields=8,
            max_cost=100000,
            max_duplicate_fields=1000000,
            max_depth=100,
            max_fragment_spreads=10000,
        )
        self.assertFalse(report.safe)
        self.assertIn(ERROR["MAX_EXPANDED_FIELDS"], [finding.code for finding in report.findings])
    return test


for _levels in range(5, 21):
    setattr(FragmentDagTests, "test_exponential_fragment_dag_%02d" % _levels, _make_dag_test(_levels))


class FragmentDagTimingTests(GqlCageTestCase):
    def test_large_shared_fragment_dag_is_linear_in_syntax(self):
        query = fragment_dag(38)
        started = time.monotonic()
        report = audit_graphql(
            query,
            max_tokens=20000,
            max_expanded_fields=1000,
            max_cost=100000,
            max_duplicate_fields=1000000,
            max_depth=100,
            max_fragment_spreads=10000,
        )
        elapsed = time.monotonic() - started
        self.assertFalse(report.safe)
        self.assertLess(elapsed, 3.0)
        self.assertLess(report.stats.expanded_fields, 10000000)

    def test_shared_fragment_dag_does_not_materialize_tree(self):
        query = fragment_dag(30)
        report = audit_graphql(
            query,
            max_tokens=20000,
            max_expanded_fields=1000000,
            max_cost=100000000,
            max_duplicate_fields=100000000,
            max_depth=100,
            max_fragment_spreads=10000,
        )
        self.assertEqual(report.stats.fragments, 30)
        self.assertGreaterEqual(report.stats.expanded_fields, 1000000)


class FragmentSpreadLimitTests(GqlCageTestCase):
    pass


def _make_spread_limit_test(count):
    def test(self):
        query = "{ " + " ".join(["...F"] * count) + " } fragment F on Query { a }"
        self.assertUnsafeCode(query, ERROR["MAX_FRAGMENT_SPREADS"], max_fragment_spreads=count - 1, max_duplicate_fields=10000)
    return test


for _count in range(2, 12):
    setattr(FragmentSpreadLimitTests, "test_spread_limit_%02d" % _count, _make_spread_limit_test(_count))


if __name__ == "__main__":
    unittest.main()
