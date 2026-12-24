"""Repository hygiene, packaging, and governance tests."""
from __future__ import annotations

import ast
import os
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def tracked_files():
    try:
        output = subprocess.check_output(
            ['git', 'ls-files', '-z'],
            cwd=str(ROOT),
            stderr=subprocess.DEVNULL,
        )
        names = [name for name in output.decode('utf-8').split('\0') if name]
        if names:
            return [ROOT / name for name in names]
    except Exception:
        pass
    files = []
    skipped = {'.git', '__pycache__', 'build', 'dist'}
    for folder, dirnames, filenames in os.walk(str(ROOT)):
        dirnames[:] = [name for name in dirnames if name not in skipped and not name.endswith('.egg-info')]
        for filename in filenames:
            if filename.endswith(('.pyc', '.pyo')):
                continue
            files.append(Path(folder) / filename)
    return sorted(files)


def read_bytes(path):
    return Path(path).read_bytes()


def read_text(path):
    return Path(path).read_text(encoding='utf-8')


class RepositoryHygieneTests(unittest.TestCase):
    def test_file_inventory_not_empty(self):
        self.assertGreater(len(tracked_files()), 20)

    def test_no_em_or_en_dash_bytes(self):
        offenders = []
        for path in tracked_files():
            data = read_bytes(path)
            if b'\xe2\x80\x94' in data or b'\xe2\x80\x93' in data:
                offenders.append(str(path))
        self.assertEqual(offenders, [])

    def test_no_local_user_paths(self):
        offenders = []
        for path in tracked_files():
            text = read_bytes(path).decode('utf-8', 'ignore')
            posix_home = '/' + 'Users' + '/'
            windows_home = '\\' + 'Users' + '\\'
            if posix_home in text or windows_home in text:
                offenders.append(str(path))
        self.assertEqual(offenders, [])

    def test_no_private_email_addresses(self):
        offenders = []
        forbidden = ['someone' + '@' + 'gmail.com', 'handle-redacted286' + '@' + 'gmail.com']
        for path in tracked_files():
            text = read_bytes(path).decode('utf-8', 'ignore')
            if any(value in text for value in forbidden):
                offenders.append(str(path))
        self.assertEqual(offenders, [])

    def test_no_coauthored_by_trailers_in_files(self):
        offenders = []
        for path in tracked_files():
            marker = 'Co-' + 'Authored-' + 'By'
            if marker in read_bytes(path).decode('utf-8', 'ignore'):
                offenders.append(str(path))
        self.assertEqual(offenders, [])

    def test_no_vendor_secret_prefixes(self):
        forbidden = ['tskey' + '-', 's' + 'k-', 'gh' + 'p_', 'github' + '_pat_', 'AK' + 'IA', 'xo' + 'x', 'gs' + 'k_', 'nvapi' + '-', 'tvly' + '-', 'AI' + 'za']
        offenders = []
        for path in tracked_files():
            text = read_bytes(path).decode('utf-8', 'ignore')
            if any(value in text for value in forbidden):
                offenders.append(str(path))
        self.assertEqual(offenders, [])

    def test_no_crlf_line_endings(self):
        offenders = []
        for path in tracked_files():
            if b'\r\n' in read_bytes(path):
                offenders.append(str(path))
        self.assertEqual(offenders, [])

    def test_no_bytecode_in_repository_inventory(self):
        offenders = [str(path) for path in tracked_files() if str(path).endswith(('.pyc', '.pyo')) or '__pycache__' in str(path)]
        self.assertEqual(offenders, [])


class PackagingHygieneTests(unittest.TestCase):
    def test_pyproject_version(self):
        self.assertIn('version = "1.0.1"', read_text(ROOT / 'pyproject.toml'))

    def test_pyproject_requires_python(self):
        self.assertIn('requires-python = ">=3.9"', read_text(ROOT / 'pyproject.toml'))

    def test_pyproject_zero_dependencies(self):
        self.assertIn('dependencies = []', read_text(ROOT / 'pyproject.toml'))

    def test_pyproject_console_script(self):
        self.assertIn('pygqlcage = "pygqlcage.cli:main"', read_text(ROOT / 'pyproject.toml'))

    def test_pyproject_license(self):
        self.assertIn('license = "MIT"', read_text(ROOT / 'pyproject.toml'))

    def test_license_copyright(self):
        self.assertIn('Copyright (c) 2026 draarivpatel-ui', read_text(ROOT / 'LICENSE'))

    def test_py_typed_exists(self):
        self.assertTrue((ROOT / 'src' / 'pygqlcage' / 'py.typed').is_file())

    def test_manifest_includes_tests(self):
        self.assertIn('recursive-include tests *.py', read_text(ROOT / 'MANIFEST.in'))

    def test_manifest_excludes_bytecode(self):
        self.assertIn('global-exclude *.py[cod]', read_text(ROOT / 'MANIFEST.in'))

    def test_check_dist_exists(self):
        self.assertTrue((ROOT / 'scripts' / 'check_dist.py').is_file())

    def test_examples_exist(self):
        self.assertTrue((ROOT / 'examples' / 'basic_usage.py').is_file())
        self.assertTrue((ROOT / 'examples' / 'request_guard.py').is_file())

    def test_ci_uses_ubuntu_and_python_matrix(self):
        text = read_text(ROOT / '.github' / 'workflows' / 'ci.yml')
        self.assertIn('ubuntu-24.04', text)
        for version in ('3.9', '3.10', '3.11', '3.12', '3.13'):
            self.assertIn(version, text)

    def test_publish_uses_oidc_and_environment(self):
        text = read_text(ROOT / '.github' / 'workflows' / 'publish.yml')
        self.assertIn('id-token: write', text)
        self.assertIn('environment:', text)
        self.assertIn('name: pypi', text)
        self.assertRegex(text, r"pypa/gh-action-pypi-publish@[0-9a-f]{40}\b")

    def test_security_contributing_conduct_changelog_exist(self):
        for name in ('SECURITY.md', 'CONTRIBUTING.md', 'CODE_OF_CONDUCT.md', 'CHANGELOG.md', 'README.md'):
            self.assertTrue((ROOT / name).is_file(), name)


class SourceHygieneTests(unittest.TestCase):
    def test_all_source_files_parse_as_python(self):
        for path in sorted((ROOT / 'src' / 'pygqlcage').glob('*.py')):
            ast.parse(read_text(path), filename=str(path))

    def test_all_test_files_parse_as_python(self):
        for path in sorted((ROOT / 'tests').glob('test_*.py')):
            ast.parse(read_text(path), filename=str(path))

    def test_runtime_imports_are_stdlib_or_local(self):
        allowed = {
            '__future__', 'argparse', 'collections', 'dataclasses', 'functools', 'json', 'math',
            'os', 're', 'sys', 'threading', 'types', 'typing', 'weakref',
        }
        offenders = []
        for path in sorted((ROOT / 'src' / 'pygqlcage').glob('*.py')):
            tree = ast.parse(read_text(path), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    names = [alias.name.split('.')[0] for alias in node.names]
                elif isinstance(node, ast.ImportFrom):
                    if node.level:
                        continue
                    names = [str(node.module).split('.')[0]]
                else:
                    continue
                for name in names:
                    if name not in allowed and name != 'pygqlcage':
                        offenders.append((str(path), name))
        self.assertEqual(offenders, [])

    def test_public_version_consistent(self):
        text = read_text(ROOT / 'src' / 'pygqlcage' / '__init__.py')
        self.assertIn('__version__ = "1.0.1"', text)
        cli = read_text(ROOT / 'src' / 'pygqlcage' / 'cli.py')
        self.assertIn('pygqlcage 1.0.1', cli)

    def test_error_codes_use_project_prefix(self):
        text = read_text(ROOT / 'src' / 'pygqlcage' / 'errors.py')
        for line in text.splitlines():
            if line.strip().startswith('"PYGQLCAGE_'):
                continue
        self.assertIn('PYGQLCAGE_FRAGMENT_CYCLE', text)
        self.assertNotIn('PYSVGCAGE_', text)
        self.assertNotIn('PYAMLCAGE_', text)

    def test_no_recursive_eval_or_exec_in_runtime(self):
        offenders = []
        for path in sorted((ROOT / 'src' / 'pygqlcage').glob('*.py')):
            tree = ast.parse(read_text(path), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in ('eval', 'exec'):
                    offenders.append((str(path), node.func.id))
        self.assertEqual(offenders, [])


if __name__ == '__main__':
    unittest.main()
