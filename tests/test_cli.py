"""Command-line interface tests."""
from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from pygqlcage.cli import main, neutralize_text

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / 'src'


def run_cli(*args, input_bytes=None):
    env = os.environ.copy()
    env['PYTHONPATH'] = str(SRC)
    return subprocess.run(
        [sys.executable, '-m', 'pygqlcage'] + list(args),
        input=input_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        cwd=str(ROOT),
    )


class CliSubprocessTests(unittest.TestCase):
    def test_audit_safe_file_exit_zero(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'safe.graphql'
            path.write_text('{ viewer { id } }\n', encoding='utf-8')
            result = run_cli('audit', str(path))
        self.assertEqual(result.returncode, 0, result.stderr.decode('utf-8', 'replace'))
        self.assertIn(b'safe: true', result.stdout)

    def test_audit_unsafe_file_exit_one(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'unsafe.graphql'
            path.write_text('{ __schema { types { name } } }\n', encoding='utf-8')
            result = run_cli('audit', str(path))
        self.assertEqual(result.returncode, 1)
        self.assertIn(b'PYGQLCAGE_INTROSPECTION_BLOCKED', result.stdout)

    def test_validate_safe_file_exit_zero(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'safe.graphql'
            path.write_text('{ a }', encoding='utf-8')
            result = run_cli('validate', str(path))
        self.assertEqual(result.returncode, 0)

    def test_validate_unsafe_file_exit_one(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'unsafe.graphql'
            path.write_text('{ __type(name: "Query") { name } }', encoding='utf-8')
            result = run_cli('validate', str(path))
        self.assertEqual(result.returncode, 1)

    def test_metrics_outputs_stats(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'safe.graphql'
            path.write_text('{ a { b } }', encoding='utf-8')
            result = run_cli('metrics', str(path))
        self.assertEqual(result.returncode, 0)
        self.assertIn(b'max_depth_observed: 2', result.stdout)

    def test_json_output_parseable(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'safe.graphql'
            path.write_text('{ a }', encoding='utf-8')
            result = run_cli('audit', str(path), '--json')
        self.assertEqual(result.returncode, 0)
        payload = json.loads(result.stdout.decode('utf-8'))
        self.assertTrue(payload['safe'])
        self.assertEqual(payload['findings'], [])

    def test_stdin_source(self):
        result = run_cli('audit', '-', input_bytes=b'{ a }')
        self.assertEqual(result.returncode, 0)

    def test_stdin_unsafe(self):
        result = run_cli('audit', '-', input_bytes=b'{ __schema { types { name } } }')
        self.assertEqual(result.returncode, 1)

    def test_missing_file_exit_two(self):
        result = run_cli('audit', 'definitely-missing-file.graphql')
        self.assertEqual(result.returncode, 2)
        self.assertTrue(result.stderr)

    def test_invalid_policy_exit_two(self):
        result = run_cli('audit', '-', '--max-depth', '0', input_bytes=b'{ a }')
        self.assertEqual(result.returncode, 2)
        self.assertTrue(result.stderr)

    def test_unknown_argument_exit_two(self):
        result = run_cli('audit', '-', '--not-an-option', input_bytes=b'{ a }')
        self.assertEqual(result.returncode, 2)

    def test_version(self):
        result = run_cli('--version')
        self.assertEqual(result.returncode, 0)
        self.assertIn(b'pygqlcage 1.0.2', result.stdout)

    def test_preset_strict(self):
        result = run_cli('audit', '-', '--preset', 'strict', input_bytes=b'{ a { b { c { d { e { f } } } } } }')
        self.assertEqual(result.returncode, 1)

    def test_allow_introspection(self):
        result = run_cli('audit', '-', '--allow-introspection', input_bytes=b'{ __schema { types { name } } }')
        self.assertEqual(result.returncode, 0)

    def test_max_depth_cli_option(self):
        result = run_cli('audit', '-', '--max-depth', '1', input_bytes=b'{ a { b } }')
        self.assertEqual(result.returncode, 1)

    def test_max_aliases_cli_option(self):
        result = run_cli('audit', '-', '--max-aliases', '1', input_bytes=b'{ a: x b: x }')
        self.assertEqual(result.returncode, 1)


class NeutralizeTests(unittest.TestCase):
    pass


_CONTROL_CASES = [
    ('\x00', '\\u0000'),
    ('\x01', '\\u0001'),
    ('\x07', '\\u0007'),
    ('\x08', '\\u0008'),
    ('\x0b', '\\u000B'),
    ('\x0c', '\\u000C'),
    ('\x0d', '\\u000D'),
    ('\x1b', '\\u001B'),
    ('\x7f', '\\u007F'),
    ('\x80', '\\u0080'),
    ('\x85', '\\u0085'),
    ('\x9f', '\\u009F'),
    ('\u061c', '\\u061C'),
    ('\u200e', '\\u200E'),
    ('\u200f', '\\u200F'),
    ('\u202a', '\\u202A'),
    ('\u202b', '\\u202B'),
    ('\u202c', '\\u202C'),
    ('\u202d', '\\u202D'),
    ('\u202e', '\\u202E'),
    ('\u2066', '\\u2066'),
    ('\u2067', '\\u2067'),
    ('\u2068', '\\u2068'),
    ('\u2069', '\\u2069'),
]


def _make_neutralize_test(raw, expected):
    def test(self):
        output = neutralize_text('prefix' + raw + 'suffix')
        self.assertIn(expected, output)
        self.assertNotIn(raw, output)
    return test


for _index, (_raw, _expected) in enumerate(_CONTROL_CASES):
    setattr(NeutralizeTests, 'test_neutralize_control_%02d' % _index, _make_neutralize_test(_raw, _expected))


class CliDirectTests(unittest.TestCase):
    def test_stdin_read_error_exit_two(self):
        stderr = io.StringIO()
        with patch("sys.stdin") as stdin, contextlib.redirect_stderr(stderr):
            stdin.buffer.read.side_effect = OSError("input/output error")
            self.assertEqual(main(["audit", "-"]), 2)
        self.assertIn("cannot read standard input", stderr.getvalue())

    def test_closed_stdin_exit_two(self):
        for stdin in (None, io.TextIOWrapper(io.BytesIO())):
            if stdin is not None:
                stdin.close()
            stderr = io.StringIO()
            with patch("sys.stdin", stdin), contextlib.redirect_stderr(stderr):
                self.assertEqual(main(["audit", "-"]), 2)
            self.assertIn("cannot read standard input", stderr.getvalue())

    def test_neutralize_preserves_ascii_words(self):
        self.assertEqual(neutralize_text('plain ASCII text'), 'plain ASCII text')

    def test_neutralize_tab_as_spaces(self):
        self.assertEqual(neutralize_text('a\tb'), 'a  b')

    def test_neutralize_nonobject_stringifies(self):
        self.assertEqual(neutralize_text(123), '123')

    def test_main_returns_one_for_unsafe_stdin_like_file(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'unsafe.graphql'
            path.write_text('{ __schema { types { name } } }', encoding='utf-8')
            with contextlib.redirect_stdout(io.StringIO()):
                code = main(['audit', str(path)])
        self.assertEqual(code, 1)


if __name__ == '__main__':
    unittest.main()
