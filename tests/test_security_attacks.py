"""Denial-of-service and policy-bypass attack tests."""
from __future__ import annotations

import unittest

from pygqlcage import audit_graphql
from pygqlcage.errors import PYGQLCAGE_ERROR_CODES as ERROR
from helpers import GqlCageTestCase, codes


def aliased_login(count):
    return "{ " + " ".join("a%d: login" % index for index in range(count)) + " }"


class AliasAmplificationTests(GqlCageTestCase):
    pass


def _make_alias_limit_test(count):
    def test(self):
        query = aliased_login(count)
        self.assertUnsafeCode(
            query,
            ERROR["MAX_ALIASES"],
            max_aliases=count - 1,
            max_aliases_per_field=count + 1,
            max_duplicate_fields=count + 1,
        )
    return test


def _make_alias_per_field_test(count):
    def test(self):
        query = aliased_login(count)
        self.assertUnsafeCode(
            query,
            ERROR["MAX_ALIASES_PER_FIELD"],
            max_aliases=count + 1,
            max_aliases_per_field=1,
            max_duplicate_fields=count + 1,
        )
    return test


for _count in range(2, 26):
    setattr(AliasAmplificationTests, "test_alias_total_limit_%02d" % _count, _make_alias_limit_test(_count))
    setattr(AliasAmplificationTests, "test_alias_per_field_limit_%02d" % _count, _make_alias_per_field_test(_count))


class DuplicateAndBreadthTests(GqlCageTestCase):
    pass


def _make_duplicate_test(count):
    def test(self):
        query = "{ " + " ".join(["login"] * count) + " }"
        self.assertUnsafeCode(query, ERROR["MAX_DUPLICATE_FIELDS"], max_duplicate_fields=0, max_aliases=count + 1)
    return test


def _make_root_field_test(count):
    def test(self):
        query = "{ " + " ".join("f%d" % index for index in range(count)) + " }"
        self.assertUnsafeCode(query, ERROR["MAX_ROOT_FIELDS"], max_root_fields=count - 1, max_duplicate_fields=1000)
    return test


for _count in range(2, 18):
    setattr(DuplicateAndBreadthTests, "test_duplicate_field_%02d" % _count, _make_duplicate_test(_count))
    setattr(DuplicateAndBreadthTests, "test_root_field_limit_%02d" % _count, _make_root_field_test(_count))


class OperationPolicyTests(GqlCageTestCase):
    def test_multiple_operations_limited(self):
        self.assertUnsafeCode("query A { a } query B { b }", ERROR["MAX_OPERATIONS"], max_operations=1)

    def test_multiple_operations_allowed_when_raised(self):
        report = self.assertSafe("query A { a } query B { b }", max_operations=2)
        self.assertEqual(report.stats.operations, 2)

    def test_anonymous_plus_named_operations_limited(self):
        self.assertUnsafeCode("{ a } query B { b }", ERROR["MAX_OPERATIONS"], max_operations=1)

    def test_subscription_blocked_by_default(self):
        self.assertDefaultUnsafeCode("subscription S { changed }", ERROR["OPERATION_NOT_ALLOWED"])

    def test_subscription_allowed_by_policy(self):
        self.assertSafe("subscription S { changed }", allowed_operations=("subscription",))

    def test_mutation_allowed_by_default(self):
        self.assertTrue(audit_graphql("mutation M { update }").safe)

    def test_query_only_policy_blocks_mutation(self):
        self.assertUnsafeCode("mutation M { update }", ERROR["OPERATION_NOT_ALLOWED"], allowed_operations=("query",))

    def test_empty_allowed_operations_invalid(self):
        with self.assertRaises(Exception):
            audit_graphql("{ a }", allowed_operations=())

    def test_operation_count_generated_10(self):
        query = " ".join("query Q%d { f%d }" % (index, index) for index in range(10))
        self.assertUnsafeCode(query, ERROR["MAX_OPERATIONS"], max_operations=3, max_root_fields=100)

    def test_operation_count_generated_25(self):
        query = " ".join("query Q%d { f%d }" % (index, index) for index in range(25))
        self.assertUnsafeCode(query, ERROR["MAX_OPERATIONS"], max_operations=5, max_root_fields=100)


class DirectiveAttackTests(GqlCageTestCase):
    pass


def _make_directive_per_location_test(count):
    def test(self):
        query = "{ f " + " ".join("@d%d" % index for index in range(count)) + " }"
        self.assertUnsafeCode(query, ERROR["MAX_DIRECTIVES_PER_LOCATION"], max_directives_per_location=count - 1, max_directives=count + 1)
    return test


def _make_directive_total_test(count):
    def test(self):
        fields = []
        for index in range(count):
            fields.append("f%d @d" % index)
        query = "{ " + " ".join(fields) + " }"
        self.assertUnsafeCode(query, ERROR["MAX_DIRECTIVES"], max_directives=count - 1, max_directives_per_location=2, max_root_fields=count + 1, max_duplicate_fields=1000)
    return test


for _count in range(2, 18):
    setattr(DirectiveAttackTests, "test_directive_per_location_%02d" % _count, _make_directive_per_location_test(_count))
    setattr(DirectiveAttackTests, "test_directive_total_%02d" % _count, _make_directive_total_test(_count))


class DirectiveExpansionTests(GqlCageTestCase):
    def test_directives_inside_repeated_fragment_expand(self):
        query = "{ ...F ...F ...F } fragment F on Query { a @d }"
        self.assertUnsafeCode(query, ERROR["MAX_DIRECTIVES"], max_directives=2, max_directives_per_location=2, max_duplicate_fields=100)

    def test_directives_on_fragment_spread_count(self):
        query = "{ ...F @a @b @c } fragment F on Query { x }"
        self.assertUnsafeCode(query, ERROR["MAX_DIRECTIVES_PER_LOCATION"], max_directives_per_location=2)

    def test_directives_on_operation_count_per_location(self):
        query = "query Q @a @b @c { x }"
        self.assertUnsafeCode(query, ERROR["MAX_DIRECTIVES_PER_LOCATION"], max_directives_per_location=2)

    def test_directives_on_variable_count_per_location(self):
        query = "query Q($x: Int @a @b @c) { f(x: $x) }"
        self.assertUnsafeCode(query, ERROR["MAX_DIRECTIVES_PER_LOCATION"], max_directives_per_location=2)

    def test_directives_on_fragment_definition_count_per_location(self):
        query = "fragment F on Query @a @b @c { x } query { ...F }"
        self.assertUnsafeCode(query, ERROR["MAX_DIRECTIVES_PER_LOCATION"], max_directives_per_location=2)

    def test_directives_on_inline_fragment_count_per_location(self):
        query = "{ ... on Query @a @b @c { x } }"
        self.assertUnsafeCode(query, ERROR["MAX_DIRECTIVES_PER_LOCATION"], max_directives_per_location=2)

    def test_directive_skip_skip_skip_style_bomb(self):
        query = "{ f" + "@skip(if: false)" * 8 + " }"
        self.assertUnsafeCode(query, ERROR["MAX_DIRECTIVES_PER_LOCATION"], max_directives_per_location=3)


class ArgumentAndVariableAttackTests(GqlCageTestCase):
    pass


def _make_argument_test(count):
    def test(self):
        arguments = " ".join("x%d: 1" % index for index in range(count))
        query = "{ f(" + arguments + ") }"
        self.assertUnsafeCode(query, ERROR["MAX_ARGUMENTS"], max_arguments=count - 1)
    return test


def _make_variable_definition_test(count):
    def test(self):
        definitions = " ".join("$v%d: Int" % index for index in range(count))
        query = "query Q(" + definitions + ") { f }"
        self.assertUnsafeCode(query, ERROR["MAX_VARIABLES"], max_variables=count - 1)
    return test


for _count in range(2, 18):
    setattr(ArgumentAndVariableAttackTests, "test_argument_limit_%02d" % _count, _make_argument_test(_count))
    setattr(ArgumentAndVariableAttackTests, "test_variable_definition_limit_%02d" % _count, _make_variable_definition_test(_count))


class InputSecurityTests(GqlCageTestCase):
    pass


def _make_list_depth_test(depth):
    def test(self):
        query = "{ f(x: " + "[" * depth + "1" + "]" * depth + ") }"
        self.assertUnsafeCode(query, ERROR["MAX_INPUT_DEPTH"], max_input_depth=depth - 1)
    return test


def _make_object_depth_test(depth):
    def test(self):
        query = "{ f(x: " + "{a:" * depth + "1" + "}" * depth + ") }"
        self.assertUnsafeCode(query, ERROR["MAX_INPUT_DEPTH"], max_input_depth=depth - 1)
    return test


for _depth in range(2, 16):
    setattr(InputSecurityTests, "test_list_input_depth_%02d" % _depth, _make_list_depth_test(_depth))
    setattr(InputSecurityTests, "test_object_input_depth_%02d" % _depth, _make_object_depth_test(_depth))


class IntrospectionBypassTests(GqlCageTestCase):
    pass


_INTROSPECTION_CASES = [
    "{ __schema { types { name } } }",
    "{ __type(name: \"Query\") { name } }",
    "{ x: __schema { types { name } } }",
    "{ x: __type(name: \"Query\") { name } }",
    "{ a { __schema { types { name } } } }",
    "{ a { __type(name: \"Query\") { name } } }",
    "{ ...F } fragment F on Query { __schema { types { name } } }",
    "{ ...F } fragment F on Query { __type(name: \"Query\") { name } }",
    "{ ... on Query { __schema { types { name } } } }",
    "{ ... on Query { __type(name: \"Query\") { name } } }",
    "{ ... @include(if: true) { __schema { types { name } } } }",
    "{ __schema @include(if: false) { types { name } } }",
    "{ __type(name: \"Query\") @skip(if: true) { name } }",
    "query Q { ...F } fragment F on Query { x: __schema { types { name } } }",
    "mutation M { __schema { types { name } } }",
    "subscription S { __schema { types { name } } }",
    "{ __schema { types { ...F } } } fragment F on Type { name }",
    "{ unknownReserved: __future }",
    "{ __future }",
    "{ a { b { c { __type(name: \"X\") { name } } } } }",
]


def _make_introspection_test(query):
    def test(self):
        options = {}
        if query.startswith("subscription"):
            options["allowed_operations"] = ("subscription",)
        self.assertUnsafeCode(query, ERROR["INTROSPECTION_BLOCKED"], **options)
    return test


for _index, _query in enumerate(_INTROSPECTION_CASES):
    setattr(IntrospectionBypassTests, "test_introspection_bypass_%02d" % _index, _make_introspection_test(_query))


class IntrospectionPolicyTests(GqlCageTestCase):
    def test_introspection_allowed_when_enabled(self):
        self.assertSafe("{ __schema { types { name } } }", allow_introspection=True)

    def test_type_allowed_when_enabled(self):
        self.assertSafe("{ __type(name: \"Query\") { name } }", allow_introspection=True)

    def test_typename_allowed_by_default(self):
        self.assertTrue(audit_graphql("{ __typename }").safe)

    def test_typename_can_be_blocked(self):
        self.assertUnsafeCode("{ __typename }", ERROR["INTROSPECTION_BLOCKED"], allow_typename=False)

    def test_unknown_reserved_name_stays_blocked_with_introspection(self):
        self.assertUnsafeCode("{ __future }", ERROR["INTROSPECTION_BLOCKED"], allow_introspection=True)


class DangerousNameTests(GqlCageTestCase):
    pass


_DANGEROUS_CASES = [
    "{ constructor }",
    "{ prototype }",
    "{ __proto__ }",
    "{ x: constructor }",
    "{ constructor: safeField }",
    "{ prototype: safeField }",
    "{ __proto__: safeField }",
    "{ f(constructor: 1) }",
    "{ f(prototype: 1) }",
    "{ f(__proto__: 1) }",
    "{ f(x: {constructor: 1}) }",
    "{ f(x: {prototype: 1}) }",
    "{ f(x: {__proto__: 1}) }",
    "query Q($constructor: Int) { f(x: $constructor) }",
    "query Q($prototype: Int) { f(x: $prototype) }",
    "query Q($__proto__: Int) { f(x: $__proto__) }",
    "{ f @constructor }",
    "{ f @prototype }",
    "{ f @__proto__ }",
    "query constructor { a }",
    "fragment constructor on Query { a } query { ...constructor }",
]


def _make_dangerous_test(query):
    def test(self):
        self.assertUnsafeCode(query, ERROR["DANGEROUS_NAME"])
    return test


for _index, _query in enumerate(_DANGEROUS_CASES):
    setattr(DangerousNameTests, "test_dangerous_name_%02d" % _index, _make_dangerous_test(_query))


class DangerousNamePolicyTests(GqlCageTestCase):
    def test_constructor_allowed_when_name_blocking_disabled(self):
        self.assertSafe("{ constructor }", block_dangerous_names=False)

    def test_dunder_field_still_introspection_blocked_when_name_blocking_disabled(self):
        self.assertUnsafeCode("{ __proto__ }", ERROR["INTROSPECTION_BLOCKED"], block_dangerous_names=False)


class SdlInjectionTests(GqlCageTestCase):
    pass


_SDL_CASES = [
    "type Foo { x: Int }",
    "schema { query: Query }",
    "extend type Foo { x: Int }",
    "extend schema @tag",
    "scalar Date",
    "interface Node { id: ID }",
    "union Result = A | B",
    "enum Color { RED }",
    "input Filter { x: Int }",
    "directive @tag on FIELD_DEFINITION",
    "{ a } type Foo { x: Int }",
    "fragment F on Query { a } type Foo { x: Int }",
]


def _make_sdl_test(query):
    def test(self):
        self.assertUnsafeCode(query, ERROR["SDL_NOT_ALLOWED"])
    return test


for _index, _query in enumerate(_SDL_CASES):
    setattr(SdlInjectionTests, "test_sdl_injection_%02d" % _index, _make_sdl_test(_query))


class CostEstimatorTests(GqlCageTestCase):
    def test_cost_grows_with_breadth(self):
        small = audit_graphql("{ a }", max_duplicate_fields=1000).stats.cost
        large = audit_graphql("{ a b c d e }", max_duplicate_fields=1000).stats.cost
        self.assertGreater(large, small)

    def test_cost_grows_with_depth(self):
        shallow = audit_graphql("{ a }").stats.cost
        deep = audit_graphql("{ a { b { c } } }").stats.cost
        self.assertGreater(deep, shallow)

    def test_cost_limit(self):
        self.assertUnsafeCode("{ a { b { c } } }", ERROR["MAX_COST"], max_cost=3)

    def test_cost_includes_arguments(self):
        plain = audit_graphql("{ f }").stats.cost
        with_args = audit_graphql("{ f(a: 1, b: 2) }").stats.cost
        self.assertGreater(with_args, plain)

    def test_cost_includes_directives(self):
        plain = audit_graphql("{ f }").stats.cost
        with_directives = audit_graphql("{ f @a @b }").stats.cost
        self.assertGreater(with_directives, plain)

    def test_cost_saturates_fail_closed(self):
        query = "{a" * 10 + "}" * 10
        report = audit_graphql(query, max_cost=10, max_depth=100, max_expanded_fields=100)
        self.assertFalse(report.safe)
        self.assertIn(ERROR["MAX_COST"], codes(report))


if __name__ == "__main__":
    unittest.main()
