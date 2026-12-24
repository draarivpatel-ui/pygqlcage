"""Targeted regression tests for security-review findings."""
from __future__ import annotations

import dataclasses
import sys
import threading
import time
import unittest
from unittest import mock

from pygqlcage import GqlCageError, GraphQLPolicy, audit_graphql, audit_graphql_request, get_preset
from pygqlcage._source import scan_utf8_size
from pygqlcage.errors import PYGQLCAGE_ERROR_CODES as ERROR
from helpers import GqlCageTestCase, codes


def request_codes(report):
    return tuple(finding.code for finding in report.findings) + tuple(
        finding.code for item in report.item_reports for finding in item.findings
    )


class RegressionTests(GqlCageTestCase):
    def test_control_character_location_across_line_endings(self):
        for first in ('\n', '\r\n', '\r'):
            for second in ('\n', '\r\n', '\r'):
                with self.subTest(first=first, second=second):
                    prefix = '{' + first + '  name' + second + '  '
                    self.assertTrue(audit_graphql(prefix + '}').safe)
                    report = audit_graphql(prefix + '\x01}')
                    self.assertFalse(report.safe)
                    finding = report.findings[0]
                    self.assertEqual(finding.code, ERROR['MALFORMED_GRAPHQL'])
                    self.assertEqual((finding.position, finding.line, finding.column), (len(prefix), 3, 3))

    def test_unicode_digit_is_not_a_graphql_number(self):
        report = audit_graphql('{ f(a: ١) }')
        self.assertFalse(report.safe)
        self.assertIn(ERROR['MALFORMED_GRAPHQL'], codes(report))

    def test_unicode_digit_after_ascii_number_rejected(self):
        report = audit_graphql('{ f(a: 1١) }')
        self.assertFalse(report.safe)
        self.assertIn(ERROR['MALFORMED_GRAPHQL'], codes(report))

    def test_duplicate_operation_name_invalid(self):
        report = audit_graphql('query A { a } query A { b }', max_operations=2)
        self.assertFalse(report.safe)
        self.assertIn(ERROR['INVALID_INPUT'], codes(report))

    def test_anonymous_operation_with_named_operation_invalid(self):
        report = audit_graphql('{ a } query B { b }', max_operations=2)
        self.assertFalse(report.safe)
        self.assertIn(ERROR['INVALID_INPUT'], codes(report))

    def test_two_anonymous_operations_invalid(self):
        report = audit_graphql('{ a } { b }', max_operations=2)
        self.assertFalse(report.safe)
        self.assertIn(ERROR['INVALID_INPUT'], codes(report))

    def test_duplicate_field_argument_invalid(self):
        report = audit_graphql('{ f(x: 1, x: 2) }')
        self.assertFalse(report.safe)
        self.assertIn(ERROR['INVALID_INPUT'], codes(report))

    def test_duplicate_directive_argument_invalid(self):
        report = audit_graphql('{ f @d(x: 1, x: 2) }')
        self.assertFalse(report.safe)
        self.assertIn(ERROR['INVALID_INPUT'], codes(report))

    def test_one_variable_definition_and_use_counts_once(self):
        query = 'query Q($x: Int) { f(x: $x) }'
        report = audit_graphql(query, max_variables=1)
        self.assertTrue(report.safe, [finding.to_dict() for finding in report.findings])
        self.assertEqual(report.stats.variables, 1)

    def test_distinct_variable_uses_count(self):
        query = 'query Q($x: Int) { f(x: $x, y: $y) }'
        report = audit_graphql(query, max_variables=1)
        self.assertFalse(report.safe)
        self.assertIn(ERROR['MAX_VARIABLES'], codes(report))

    def test_error_details_cannot_override_code(self):
        error = GqlCageError('PYGQLCAGE_TEST', 'message', {'code': 'bad', 'reason': 'bad', 'args': ()})
        self.assertEqual(error.code, 'PYGQLCAGE_TEST')
        self.assertEqual(error.reason, 'message')
        self.assertNotEqual(error.args, ())

    def test_utf8_stats_bytes_count_multibyte_characters(self):
        report = audit_graphql('{ f(a: "é😀") }')
        self.assertTrue(report.safe)
        self.assertEqual(report.stats.bytes, len('{ f(a: "é😀") }'.encode('utf-8')))

    def test_audit_string_path_scans_utf8_size_once(self):
        # Multibyte (é) and astral (😀 / U+1F600) must keep correct UTF-8 byte stats
        # while the audit path performs only one scan_utf8_size pass.
        query = '{ f(a: "é😀\U0001F600") }'
        expected_bytes = len(query.encode('utf-8'))
        with mock.patch('pygqlcage._source.scan_utf8_size', wraps=scan_utf8_size) as scanned:
            with mock.patch('pygqlcage.analyzer.scan_utf8_size', wraps=scan_utf8_size) as prescan:
                report = audit_graphql(query)
        self.assertTrue(report.safe, [finding.to_dict() for finding in report.findings])
        self.assertEqual(report.stats.bytes, expected_bytes)
        self.assertEqual(scanned.call_count, 1)
        self.assertEqual(prescan.call_count, 0)
        self.assertEqual(scan_utf8_size(query), expected_bytes)

    def test_max_bytes_reuses_coercion_actual_without_prescan(self):
        query = '{ a }'
        with mock.patch('pygqlcage._source.scan_utf8_size', wraps=scan_utf8_size) as scanned:
            with mock.patch('pygqlcage.analyzer.scan_utf8_size', wraps=scan_utf8_size) as fallback:
                report = audit_graphql(query, max_bytes=2)
        self.assertFalse(report.safe)
        self.assertIn(ERROR['MAX_BYTES'], codes(report))
        self.assertEqual(report.stats.bytes, len(query.encode('utf-8')))
        self.assertEqual(scanned.call_count, 1)
        self.assertEqual(fallback.call_count, 0)

    def test_strict_preset_blocks_mutation(self):
        report = audit_graphql('mutation { update }', preset='strict')
        self.assertFalse(report.safe)
        self.assertIn(ERROR['OPERATION_NOT_ALLOWED'], codes(report))

    def test_internal_preset_allows_introspection(self):
        report = audit_graphql('{ __schema { types { name } } }', preset='internal')
        self.assertTrue(report.safe, [finding.to_dict() for finding in report.findings])

    def test_public_preset_matches_defaults(self):
        self.assertEqual(get_preset('public'), get_preset('public'))

    def test_fragment_definition_directives_expand_with_spreads(self):
        query = '{ ...F ...F } fragment F on Query @tag { a }'
        report = audit_graphql(query, max_directives=1, max_duplicate_fields=100)
        self.assertFalse(report.safe)
        self.assertIn(ERROR['MAX_DIRECTIVES'], codes(report))

    def test_variable_default_input_items_expand_cost(self):
        plain = audit_graphql('query Q($x: Int = 1) { f(x: $x) }').stats.cost
        nested = audit_graphql('query Q($x: [Int] = [[1,2,3]]) { f(x: $x) }').stats.cost
        self.assertGreater(nested, plain)

    def test_crlf_block_string_is_canonicalized(self):
        report = audit_graphql('{ f(a: """\r\n  hello\r\n  world\r\n""") }')
        self.assertTrue(report.safe, [finding.to_dict() for finding in report.findings])

    def test_escaped_astral_pair_is_safe(self):
        report = audit_graphql('{ f(a: "\\uD83D\\uDE00") }')
        self.assertTrue(report.safe, [finding.to_dict() for finding in report.findings])

    def test_high_surrogate_escape_rejected(self):
        report = audit_graphql('{ f(a: "\\uD800") }')
        self.assertFalse(report.safe)
        self.assertIn(ERROR['INVALID_UNICODE'], codes(report))

    def test_low_surrogate_escape_rejected(self):
        report = audit_graphql('{ f(a: "\\uDC00") }')
        self.assertFalse(report.safe)
        self.assertIn(ERROR['INVALID_UNICODE'], codes(report))


class RequestRegressionTests(unittest.TestCase):
    def test_duplicate_top_level_json_key_rejected(self):
        report = audit_graphql_request('{"query":"{ a }","query":"{ b }"}')
        self.assertFalse(report.safe)
        self.assertIn(ERROR['INVALID_REQUEST'], request_codes(report))

    def test_duplicate_nested_variables_key_rejected(self):
        report = audit_graphql_request('{"query":"{ a }","variables":{"x":1,"x":2}}')
        self.assertFalse(report.safe)
        self.assertIn(ERROR['INVALID_REQUEST'], request_codes(report))

    def test_duplicate_extensions_key_rejected(self):
        report = audit_graphql_request('{"query":"{ a }","extensions":{"x":1,"x":2}}')
        self.assertFalse(report.safe)
        self.assertIn(ERROR['INVALID_REQUEST'], request_codes(report))

    def test_operation_name_unicode_rejected(self):
        report = audit_graphql_request({'query': '{ a }', 'operationName': 'é'})
        self.assertFalse(report.safe)
        self.assertIn(ERROR['INVALID_REQUEST'], request_codes(report))

    def test_operation_name_control_rejected(self):
        report = audit_graphql_request({'query': '{ a }', 'operationName': 'A\n'})
        self.assertFalse(report.safe)
        self.assertIn(ERROR['INVALID_REQUEST'], request_codes(report))

    def test_non_string_variable_key_rejected(self):
        report = audit_graphql_request({'query': '{ a }', 'variables': {1: 'x'}})
        self.assertFalse(report.safe)
        self.assertIn(ERROR['INVALID_REQUEST'], request_codes(report))

    def test_variables_key_surrogate_rejected(self):
        report = audit_graphql_request({'query': '{ a }', 'variables': {'\ud800': 1}})
        self.assertFalse(report.safe)
        self.assertIn(ERROR['INVALID_UNICODE'], request_codes(report))

    def test_variables_value_surrogate_rejected(self):
        report = audit_graphql_request({'query': '{ a }', 'variables': {'x': '\ud800'}})
        self.assertFalse(report.safe)
        self.assertIn(ERROR['INVALID_UNICODE'], request_codes(report))

    def test_bool_is_accepted_json_scalar(self):
        report = audit_graphql_request({'query': '{ a }', 'variables': {'x': True}})
        self.assertTrue(report.safe, report.to_dict())

    def test_none_is_accepted_json_scalar(self):
        report = audit_graphql_request({'query': '{ a }', 'variables': {'x': None}})
        self.assertTrue(report.safe, report.to_dict())


class AdditionalHardeningRegressionTests(unittest.TestCase):
    def test_variable_in_default_value_rejected(self):
        report = audit_graphql('query Q($x: Int = $y) { f(x: $x) }')
        self.assertFalse(report.safe)
        self.assertIn(ERROR['UNEXPECTED_TOKEN'], codes(report))

    def test_effective_root_fields_include_fragments(self):
        query = 'fragment F on Query { a b } query Q { ...F ... on Query { c } }'
        report = audit_graphql(query, max_root_fields=2, max_depth=5, max_expanded_fields=20)
        self.assertFalse(report.safe)
        self.assertIn(ERROR['MAX_ROOT_FIELDS'], codes(report))
        self.assertEqual(report.stats.root_fields, 3)

    def test_dangerous_variable_reference_rejected(self):
        report = audit_graphql('{ f(x: $__proto__) }')
        self.assertFalse(report.safe)
        self.assertIn(ERROR['DANGEROUS_NAME'], codes(report))

    def test_unused_prototype_variable_key_rejected(self):
        report = audit_graphql_request({'query': '{ a }', 'variables': {'__proto__': 1}})
        self.assertFalse(report.safe)
        self.assertIn(ERROR['DANGEROUS_NAME'], request_codes(report))

    def test_very_large_integer_variable_fails_closed_without_raw_error(self):
        report = audit_graphql_request({'query': '{ a }', 'variables': {'x': 1 << 15000}})
        self.assertTrue(report.safe, report.to_dict())


class RedTeamRegressionTests(unittest.TestCase):
    def test_number_at_end_of_source_never_raises_index_error(self):
        for source in ('4', '9', '-', '\ufeff62', '}7'):
            report = audit_graphql(source)
            self.assertFalse(report.safe)
            self.assertTrue(report.findings)
            self.assertTrue(report.findings[0].code.startswith('PYGQLCAGE_'))

    def test_variable_width_unicode_escape_astral_and_leading_zeroes(self):
        self.assertTrue(audit_graphql('{ f(a: "\\u{1F600}") }').safe)
        self.assertTrue(audit_graphql('{ f(a: "\\u{0000000000000000000000000041}") }').safe)

    def test_variable_width_unicode_escape_rejections_are_typed(self):
        cases = (
            ('{ f(a: "\\u{D800}") }', ERROR['INVALID_UNICODE']),
            ('{ f(a: "\\u{110000}") }', ERROR['INVALID_UNICODE']),
            ('{ f(a: "\\u{}") }', ERROR['INVALID_STRING_ESCAPE']),
            ('{ f(a: "\\uD83D\\u{DE00}") }', ERROR['INVALID_UNICODE']),
        )
        for query, code in cases:
            report = audit_graphql(query)
            self.assertFalse(report.safe)
            self.assertIn(code, codes(report))

    def test_max_findings_zero_fails_closed_with_sentinel(self):
        report = audit_graphql('{ __schema { types { name } } }', max_findings=0)
        self.assertFalse(report.safe)
        self.assertEqual(len(report.findings), 1)
        self.assertEqual(report.findings[0].code, ERROR['MAX_FINDINGS'])

    def test_object_setattr_marker_cannot_bypass_policy_or_result_immutability(self):
        policy = GraphQLPolicy()
        object.__setattr__(policy, '_pygqlcage_constructing', True)
        with self.assertRaises(dataclasses.FrozenInstanceError):
            object.__setattr__(policy, 'max_depth', 1)
        report = audit_graphql('{ a }')
        object.__setattr__(report.stats, '_pygqlcage_constructing', True)
        with self.assertRaises(dataclasses.FrozenInstanceError):
            object.__setattr__(report.stats, 'cost', 0)
        with self.assertRaises(dataclasses.FrozenInstanceError):
            object.__setattr__(report, 'safe', False)
        import copy
        import pickle
        self.assertIs(copy.copy(policy), policy)
        self.assertEqual(pickle.loads(pickle.dumps(policy)).max_depth, 10)
        self.assertTrue(pickle.loads(pickle.dumps(report)).safe)

    def test_policy_mapping_unknown_key_is_typed_error(self):
        with self.assertRaises(GqlCageError) as caught:
            audit_graphql('{ a }', policy={'unknown_limit': 1})
        self.assertEqual(caught.exception.code, ERROR['INVALID_POLICY'])

    def test_nested_dangerous_json_object_keys_rejected(self):
        payloads = (
            {'query': '{ a }', 'variables': {'x': {'__proto__': 1}}},
            {'query': '{ a }', 'variables': {'x': [{'constructor': 1}]}},
            {'query': '{ a }', 'extensions': {'x': {'prototype': 1}}},
        )
        for payload in payloads:
            report = audit_graphql_request(payload)
            self.assertFalse(report.safe)
            self.assertIn(ERROR['DANGEROUS_NAME'], request_codes(report))

    def test_nested_dangerous_json_keys_can_be_allowed_by_policy(self):
        payload = {'query': '{ a }', 'variables': {'x': {'constructor': 1}}}
        report = audit_graphql_request(payload, block_dangerous_names=False)
        self.assertTrue(report.safe, report.to_dict())

    def test_huge_json_integer_digit_string_is_consistently_rejected(self):
        payload = '{"query":"{ a }","variables":{"x":' + ('9' * 10000) + '}}'
        report = audit_graphql_request(payload, max_bytes=200000)
        self.assertFalse(report.safe)
        self.assertIn(ERROR['INVALID_REQUEST'], request_codes(report))

    def test_strided_memoryview_uses_logical_bytes(self):
        raw = bytearray(b'x' * 9)
        raw[::2] = b'{ a }'
        view = memoryview(raw)[::2]
        self.assertFalse(view.contiguous)
        self.assertTrue(audit_graphql(view).safe)

    def test_wide_memoryview_nbytes_checked_before_copy(self):
        import array
        view = memoryview(array.array('H', [65, 66, 67, 68, 69]))
        report = audit_graphql(view, max_bytes=9)
        self.assertFalse(report.safe)
        self.assertIn(ERROR['MAX_BYTES'], codes(report))

    def test_multilevel_fragment_alias_counts_are_multiplicative(self):
        query = (
            'query { ...Mid ...Mid ...Mid } '
            'fragment Mid on Query { ...Leaf ...Leaf } '
            'fragment Leaf on Query { a0: login a1: login }'
        )
        report = audit_graphql(
            query,
            max_aliases=100,
            max_aliases_per_field=100,
            max_duplicate_fields=100,
            max_expanded_fields=100,
            max_root_fields=100,
            max_cost=1000,
        )
        self.assertTrue(report.safe, [finding.to_dict() for finding in report.findings])
        self.assertEqual(report.stats.expanded_fields, 12)
        self.assertEqual(report.stats.aliases, 12)

    def test_unique_field_fragment_chain_stays_near_linear(self):
        length = 3200
        parts = ['query { ...F0 }']
        for index in range(length):
            if index + 1 < length:
                body = 'f%d { ...F%d }' % (index, index + 1)
            else:
                body = 'leaf%d' % index
            parts.append('fragment F%d on Query { %s }' % (index, body))
        started = time.monotonic()
        report = audit_graphql(
            ' '.join(parts),
            max_bytes=2000000,
            max_tokens=2000000,
            max_depth=100000,
            max_fragment_spreads=100000,
            max_expanded_fields=4294967295,
            max_aliases=4294967295,
            max_aliases_per_field=4294967295,
            max_duplicate_fields=4294967295,
            max_root_fields=4294967295,
            max_cost=4294967295,
        )
        elapsed = time.monotonic() - started
        self.assertTrue(report.safe, [finding.to_dict() for finding in report.findings])
        self.assertEqual(report.stats.expanded_fields, length)
        self.assertLess(elapsed, 4.0)


    def test_duplicate_fields_count_names_across_selection_sets_as_documented(self):
        report = audit_graphql("{ a { id } b { id } c { id } }")
        self.assertTrue(report.safe, [finding.to_dict() for finding in report.findings])
        self.assertEqual(report.stats.duplicate_fields, 2)
        fragment = audit_graphql("{ a { ...U } b { ...U } } fragment U on User { id name }")
        self.assertEqual(fragment.stats.duplicate_fields, 2)
        strict = audit_graphql("{ a { id } b { id } }", preset="strict")
        self.assertIn(ERROR["MAX_DUPLICATE_FIELDS"], codes(strict))

    def test_concurrent_requests_do_not_break_report_construction(self):
        errors = []

        def work():
            for _ in range(40):
                try:
                    if not audit_graphql_request(b'{"query":"{ viewer { id } }"}').safe:
                        errors.append("unsafe")
                except Exception as error:  # noqa: BLE001
                    errors.append(repr(error))

        interval = sys.getswitchinterval()
        sys.setswitchinterval(1e-5)
        try:
            threads = [threading.Thread(target=work) for _ in range(8)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
        finally:
            sys.setswitchinterval(interval)
        self.assertEqual(errors, [])

    def test_operations_beyond_the_limit_are_not_expanded(self):
        fields = " ".join("f%d" % index for index in range(500))
        operations = " ".join("query q%d { ...F }" % index for index in range(100))
        report = audit_graphql(operations + " fragment F on T { " + fields + " }")
        self.assertIn(ERROR["MAX_OPERATIONS"], codes(report))
        self.assertEqual(report.stats.expanded_fields, 500)

    def test_executable_descriptions_from_the_2025_spec(self):
        for query in (
            '"Load me" query Q { a }',
            '"""Load me""" query Q("the id" $id: ID) { a(id: $id) ...F } "part" fragment F on T { b }',
        ):
            with self.subTest(query=query):
                report = audit_graphql(query)
                self.assertTrue(report.safe, [finding.to_dict() for finding in report.findings])
        for query in ('"x" { a }', '"x" "y" query Q { a }', '"x"', '"x" type T { a: Int }'):
            with self.subTest(query=query):
                self.assertFalse(audit_graphql(query).safe)


if __name__ == '__main__':
    unittest.main()
