"""JSON HTTP request and batch guard tests."""
from __future__ import annotations

import json
import unittest
from unittest import mock

from pygqlcage import GqlCageError, audit_graphql_request, guard_graphql_request
from pygqlcage.errors import PYGQLCAGE_ERROR_CODES as ERROR
from pygqlcage.parser import parse_graphql_document


def item_codes(report):
    return tuple(finding.code for item in report.item_reports for finding in item.findings)


def all_codes(report):
    return tuple(finding.code for finding in report.findings) + item_codes(report)


class RequestValidTests(unittest.TestCase):
    pass


def _make_valid_request_test(payload):
    def test(self):
        report = audit_graphql_request(payload, max_operations=20, max_cost=100000)
        self.assertTrue(report.safe, report.to_dict())
    return test


_VALID_PAYLOADS = [
    '{"query":"{ a }"}',
    '{"query":"{ a }","operationName":null}',
    '{"query":"query A { a }","operationName":"A"}',
    '{"query":"query A($x: Int) { f(x: $x) }","variables":{"x":1}}',
    '{"query":"{ a }","variables":null}',
    '{"query":"{ a }","extensions":{"trace":true}}',
    '{"query":"{ a }","variables":{"nested":{"x":[1,2,3]}}}',
    '[{"query":"{ a }"}]',
    {'query': '{ a }'},
    {'query': 'query A { a }', 'operationName': 'A'},
    {'query': '{ a }', 'variables': {'x': [1, {'y': True}]}},
    [{'query': '{ a }'}],
    ({'query': '{ a }'},),
    b'{"query":"{ a }"}',
    bytearray(b'{"query":"{ a }"}'),
    memoryview(b'{"query":"{ a }"}'),
    '{"query":"mutation M { update }"}',
    '{"query":"{ a b c }","variables":{}}',
    '{"query":"query A { a } query B { b }","operationName":"A"}',
    '{"query":"{ f(x: [1,2]) }","variables":{"z":{"deep":[null,false,2.5]}}}',
]

for _index, _payload in enumerate(_VALID_PAYLOADS):
    setattr(RequestValidTests, 'test_valid_request_%02d' % _index, _make_valid_request_test(_payload))


class RequestBatchTests(unittest.TestCase):
    def test_batch_two_rejected_by_default(self):
        payload = '[{"query":"{ a }"},{"query":"{ b }"}]'
        report = audit_graphql_request(payload)
        self.assertFalse(report.safe)
        self.assertIn(ERROR['MAX_BATCH_SIZE'], all_codes(report))
        self.assertEqual(report.batch_size, 2)

    def test_batch_three_rejected_by_default(self):
        payload = json.dumps([{'query': '{ a }'}] * 3)
        report = audit_graphql_request(payload)
        self.assertFalse(report.safe)
        self.assertIn(ERROR['MAX_BATCH_SIZE'], all_codes(report))

    def test_batch_two_allowed_when_limit_raised(self):
        payload = json.dumps([{'query': '{ a }'}, {'query': '{ b }'}])
        report = audit_graphql_request(payload, max_batch_size=2, max_duplicate_fields=100)
        self.assertTrue(report.safe, report.to_dict())
        self.assertEqual(len(report.item_reports), 2)

    def test_empty_batch_rejected(self):
        report = audit_graphql_request('[]')
        self.assertFalse(report.safe)
        self.assertIn(ERROR['INVALID_REQUEST'], all_codes(report))

    def test_batch_non_object_rejected(self):
        report = audit_graphql_request('[1]', max_batch_size=1)
        self.assertFalse(report.safe)
        self.assertIn(ERROR['INVALID_REQUEST'], all_codes(report))

    def test_batch_string_entry_rejected(self):
        report = audit_graphql_request('["x"]', max_batch_size=1)
        self.assertFalse(report.safe)
        self.assertIn(ERROR['INVALID_REQUEST'], all_codes(report))

    def test_top_level_scalar_rejected(self):
        report = audit_graphql_request('1')
        self.assertFalse(report.safe)
        self.assertIn(ERROR['INVALID_REQUEST'], all_codes(report))

    def test_large_batch_rejected_before_full_item_examination(self):
        payload = json.dumps([{'query': '{ a }'}] * 20)
        report = audit_graphql_request(payload)
        self.assertFalse(report.safe)
        self.assertLess(len(report.item_reports), 20)


class RequestInvalidTests(unittest.TestCase):
    pass


def _make_invalid_request_test(payload, code):
    def test(self):
        report = audit_graphql_request(payload, max_operations=20)
        self.assertFalse(report.safe, report.to_dict())
        self.assertIn(code, all_codes(report), report.to_dict())
    return test


_INVALID_REQUEST_CASES = [
    ('{', ERROR['INVALID_REQUEST']),
    ('not json', ERROR['INVALID_REQUEST']),
    ('{"query":1}', ERROR['INVALID_REQUEST']),
    ('{"query":null}', ERROR['INVALID_REQUEST']),
    ('{"query":""}', ERROR['INVALID_REQUEST']),
    ('{"query":"   "}', ERROR['INVALID_REQUEST']),
    ('{}', ERROR['INVALID_REQUEST']),
    ('{"query":"{ a }","operationName":1}', ERROR['INVALID_REQUEST']),
    ('{"query":"{ a }","operationName":""}', ERROR['INVALID_REQUEST']),
    ('{"query":"{ a }","operationName":"bad-name"}', ERROR['INVALID_REQUEST']),
    ('{"query":"{ a }","variables":[]}', ERROR['INVALID_REQUEST']),
    ('{"query":"{ a }","variables":1}', ERROR['INVALID_REQUEST']),
    ('{"query":"{ a }","extensions":[]}', ERROR['INVALID_REQUEST']),
    ('{"query":"{ a }","extra":true}', ERROR['INVALID_REQUEST']),
    ('{"query":"{ a }","variables":{"bad-name":1}}', ERROR['INVALID_REQUEST']),
    ('{"query":"{ a }","variables":{"x":NaN}}', ERROR['INVALID_REQUEST']),
    ('{"query":"{ a }","variables":{"x":Infinity}}', ERROR['INVALID_REQUEST']),
    ('{"query":"{ a }","variables":{"x":"\\ud800"}}', ERROR['INVALID_UNICODE']),
    ('{"query":"{ a }","variables":{"\\ud800":1}}', ERROR['INVALID_UNICODE']),
    ('{"query":"query A { a } query B { b }"}', ERROR['OPERATION_NAME_REQUIRED']),
    ('{"query":"query A { a }","operationName":"Missing"}', ERROR['UNKNOWN_OPERATION']),
    ('{"query":"{ __schema { types { name } } }"}', ERROR['INTROSPECTION_BLOCKED']),
]

for _index, (_payload, _code) in enumerate(_INVALID_REQUEST_CASES):
    setattr(RequestInvalidTests, 'test_invalid_request_%02d' % _index, _make_invalid_request_test(_payload, _code))


class RequestBoundsTests(unittest.TestCase):
    def test_request_max_bytes(self):
        report = audit_graphql_request('{"query":"{ a }"}', max_bytes=5)
        self.assertFalse(report.safe)
        self.assertIn(ERROR['MAX_BYTES'], all_codes(report))

    def test_variables_bytes(self):
        payload = {'query': '{ a }', 'variables': {'x': 'y' * 100}}
        report = audit_graphql_request(payload, max_variables_bytes=20)
        self.assertFalse(report.safe)
        self.assertIn(ERROR['MAX_VARIABLES_BYTES'], all_codes(report))

    def test_variables_depth_raw_json(self):
        nested = {'x': {'y': {'z': {'deep': 1}}}}
        payload = json.dumps({'query': '{ a }', 'variables': nested})
        report = audit_graphql_request(payload, max_variables_depth=2)
        self.assertFalse(report.safe)
        self.assertIn(ERROR['MAX_VARIABLES_DEPTH'], all_codes(report))

    def test_variables_depth_decoded_object(self):
        nested = {'x': {'y': {'z': {'deep': 1}}}}
        payload = {'query': '{ a }', 'variables': nested}
        report = audit_graphql_request(payload, max_variables_depth=2)
        self.assertFalse(report.safe)
        self.assertIn(ERROR['MAX_VARIABLES_DEPTH'], all_codes(report))

    def test_variables_depth_allowed(self):
        nested = {'x': {'y': 1}}
        payload = {'query': '{ a }', 'variables': nested}
        report = audit_graphql_request(payload, max_variables_depth=3)
        self.assertTrue(report.safe, report.to_dict())

    def test_variables_count(self):
        variables = dict(('v%d' % index, index) for index in range(5))
        report = audit_graphql_request({'query': '{ a }', 'variables': variables}, max_variables=3)
        self.assertFalse(report.safe)
        self.assertIn(ERROR['MAX_VARIABLES'], all_codes(report))

    def test_variables_string_length(self):
        payload = {'query': '{ a }', 'variables': {'x': 'y' * 30}}
        report = audit_graphql_request(payload, max_string_length=10)
        self.assertFalse(report.safe)
        self.assertIn(ERROR['MAX_STRING_LENGTH'], all_codes(report))

    def test_variables_item_count(self):
        payload = {'query': '{ a }', 'variables': {'x': [1, 2, 3, 4]}}
        report = audit_graphql_request(payload, max_input_items=3)
        self.assertFalse(report.safe)
        self.assertIn(ERROR['MAX_INPUT_ITEMS'], all_codes(report))

    def test_extensions_bytes(self):
        payload = {'query': '{ a }', 'extensions': {'x': 'y' * 100}}
        report = audit_graphql_request(payload, max_variables_bytes=20)
        self.assertFalse(report.safe)
        self.assertIn(ERROR['MAX_VARIABLES_BYTES'], all_codes(report))

    def test_nonfinite_decoded_float(self):
        payload = {'query': '{ a }', 'variables': {'x': float('nan')}}
        report = audit_graphql_request(payload)
        self.assertFalse(report.safe)
        self.assertIn(ERROR['INVALID_REQUEST'], all_codes(report))

    def test_non_json_type_in_variables(self):
        payload = {'query': '{ a }', 'variables': {'x': object()}}
        report = audit_graphql_request(payload)
        self.assertFalse(report.safe)
        self.assertIn(ERROR['INVALID_REQUEST'], all_codes(report))

    def test_cyclic_variables_container(self):
        nested = {'x': []}
        nested['x'].append(nested)
        payload = {'query': '{ a }', 'variables': nested}
        report = audit_graphql_request(payload)
        self.assertFalse(report.safe)
        self.assertIn(ERROR['INVALID_REQUEST'], all_codes(report))

    def test_shared_variables_container_rejected(self):
        shared = {'x': 1}
        payload = {'query': '{ a }', 'variables': {'a': shared, 'b': shared}}
        report = audit_graphql_request(payload)
        self.assertFalse(report.safe)
        self.assertIn(ERROR['INVALID_REQUEST'], all_codes(report))

    def test_released_memoryview_request(self):
        view = memoryview(b'{"query":"{ a }"}')
        view.release()
        report = audit_graphql_request(view)
        self.assertFalse(report.safe)
        self.assertIn(ERROR['INVALID_INPUT'], all_codes(report))

    def test_invalid_utf8_request(self):
        report = audit_graphql_request(b'{"query":"{ a }"\xff}')
        self.assertFalse(report.safe)
        self.assertIn(ERROR['INVALID_UTF8'], all_codes(report))


class GuardHelperTests(unittest.TestCase):
    def test_guard_returns_report_when_safe(self):
        report = guard_graphql_request('{"query":"{ a }"}')
        self.assertTrue(report.safe)

    def test_guard_raises_for_introspection(self):
        with self.assertRaises(GqlCageError) as caught:
            guard_graphql_request('{"query":"{ __schema { types { name } } }"}')
        self.assertEqual(caught.exception.code, ERROR['INTROSPECTION_BLOCKED'])

    def test_guard_raises_for_batch(self):
        with self.assertRaises(GqlCageError) as caught:
            guard_graphql_request('[{"query":"{ a }"},{"query":"{ b }"}]')
        self.assertEqual(caught.exception.code, ERROR['MAX_BATCH_SIZE'])

    def test_guard_raises_for_invalid_json(self):
        with self.assertRaises(GqlCageError):
            guard_graphql_request('{')

    def test_guard_preset_strict(self):
        report = guard_graphql_request('{"query":"{ a }"}', preset='strict')
        self.assertTrue(report.safe)


class MultiOperationRequestTests(unittest.TestCase):
    def test_multi_operation_requires_operation_name(self):
        payload = {'query': 'query A { a } query B { b }'}
        report = audit_graphql_request(payload, max_operations=20)
        self.assertFalse(report.safe)
        self.assertIn(ERROR['OPERATION_NAME_REQUIRED'], all_codes(report))

    def test_multi_operation_with_matching_name_is_safe(self):
        payload = {'query': 'query A { a } query B { b }', 'operationName': 'B'}
        report = audit_graphql_request(payload, max_operations=20, max_cost=100000)
        self.assertTrue(report.safe, report.to_dict())

    def test_multi_operation_with_unknown_name_is_rejected(self):
        payload = {'query': 'query A { a } query B { b }', 'operationName': 'C'}
        report = audit_graphql_request(payload, max_operations=20)
        self.assertFalse(report.safe)
        self.assertIn(ERROR['UNKNOWN_OPERATION'], all_codes(report))

    def test_single_operation_unknown_name_is_rejected(self):
        payload = {'query': 'query A { a }', 'operationName': 'Missing'}
        report = audit_graphql_request(payload, max_operations=20)
        self.assertFalse(report.safe)
        self.assertIn(ERROR['UNKNOWN_OPERATION'], all_codes(report))

    def test_batch_multi_operation_items_share_parse_once_behavior(self):
        payload = [
            {'query': 'query A { a } query B { b }', 'operationName': 'A'},
            {'query': 'query A { a } query B { b }'},
        ]
        report = audit_graphql_request(payload, max_batch_size=2, max_operations=20, max_cost=100000)
        self.assertFalse(report.safe)
        self.assertTrue(report.item_reports[0].safe, report.item_reports[0].to_dict())
        self.assertIn(ERROR['OPERATION_NAME_REQUIRED'], item_codes(report))


class ParseOnceRequestTests(unittest.TestCase):
    def test_valid_request_parses_query_once(self):
        payload = {'query': 'query A { a } query B { b }', 'operationName': 'A'}
        with mock.patch('pygqlcage.request.parse_graphql_document', wraps=parse_graphql_document) as parse_mock:
            with mock.patch('pygqlcage.analyzer.parse_graphql_document', wraps=parse_graphql_document) as audit_parse:
                report = audit_graphql_request(payload, max_operations=20, max_cost=100000)
        self.assertTrue(report.safe, report.to_dict())
        self.assertEqual(parse_mock.call_count + audit_parse.call_count, 1)

    def test_operation_name_required_still_parses_once(self):
        payload = {'query': 'query A { a } query B { b }'}
        with mock.patch('pygqlcage.request.parse_graphql_document', wraps=parse_graphql_document) as parse_mock:
            with mock.patch('pygqlcage.analyzer.parse_graphql_document', wraps=parse_graphql_document) as audit_parse:
                report = audit_graphql_request(payload, max_operations=20)
        self.assertFalse(report.safe)
        self.assertIn(ERROR['OPERATION_NAME_REQUIRED'], all_codes(report))
        self.assertEqual(parse_mock.call_count + audit_parse.call_count, 1)

    def test_parse_error_does_not_reparse_for_operation_names(self):
        payload = {'query': 'query {', 'operationName': 'Missing'}
        with mock.patch('pygqlcage.request.parse_graphql_document', wraps=parse_graphql_document) as parse_mock:
            with mock.patch('pygqlcage.analyzer.parse_graphql_document', wraps=parse_graphql_document) as audit_parse:
                report = audit_graphql_request(payload, max_operations=20)
        self.assertFalse(report.safe)
        self.assertEqual(parse_mock.call_count + audit_parse.call_count, 1)
        self.assertIn(ERROR['UNKNOWN_OPERATION'], all_codes(report))


if __name__ == '__main__':
    unittest.main()
