import unittest
from pathlib import Path
from unittest.mock import patch

from app.project_analysis import analyze_project
from test_web_boundaries import multipart, request


class ProjectAnalysisTests(unittest.TestCase):
    def test_import_aliases_arguments_returns_and_sql_sink(self):
        result = analyze_project({
            'demo/routes.py': 'from services import lookup as find\ndef route():\n    name = request.args.get("name")\n    return find(name)\n',
            'demo/services.py': 'import queries as q\nfrom db import execute\ndef lookup(value):\n    sql = q.make(value)\n    return execute(sql)\n',
            'demo/queries.py': 'def make(value):\n    return "SELECT * FROM users WHERE name = " + value\n',
            'demo/db.py': 'def execute(query):\n    return connection.execute(query)\n',
        })
        self.assertEqual(len(result['flows']), 1)
        flow = result['flows'][0]
        self.assertEqual((flow['file'], flow['line'], flow['cwe']), ('demo/db.py', 2, 'CWE-89'))
        self.assertEqual({step['file'] for step in flow['trace']},
                         {'demo/routes.py', 'demo/services.py', 'demo/queries.py', 'demo/db.py'})
        self.assertTrue(any(step['kind'] == 'return' for step in flow['trace']))
        self.assertEqual(result['status'], 'complete_for_supported_patterns')

    def test_safe_bound_parameters_and_overwritten_input_do_not_report(self):
        for body in ('return connection.execute("SELECT * FROM users WHERE name = ?", (value,))',
                     'value = "constant"\n    return eval(value)'):
            result = analyze_project({
                'route.py': 'from service import check\ndef route():\n    return check(request.args.get("name"))',
                'service.py': 'def check(value):\n    ' + body,
            })
            self.assertEqual(result['flows'], [])

    def test_relative_imports_keyword_arguments_and_nested_same_named_modules(self):
        result = analyze_project({
            'project/a/route.py': 'from .sink import run as go\ndef route():\n    go(value=request.args.get("code"))',
            'project/a/sink.py': 'def run(value):\n    eval(value)',
            'project/b/sink.py': 'def run(value):\n    print(value)',
        })
        self.assertEqual(len(result['flows']), 1)
        self.assertEqual(result['flows'][0]['file'], 'project/a/sink.py')

    def test_cycle_budget_and_syntax_failure_report_partial(self):
        result = analyze_project({'cycle.py': 'def loop(x):\n    return loop(x)', 'bad.py': 'def broken('})
        self.assertEqual(result['status'], 'partial')
        self.assertTrue(any('parse' in warning for warning in result['warnings']))
        self.assertTrue(any('recursion' in warning for warning in result['warnings']))
        with patch('app.project_analysis.MAX_STEPS', 1):
            result = analyze_project({'a.py': 'def run():\n    print(1)\n    print(2)'})
        self.assertEqual(result['status'], 'partial')

    def test_branch_merging_does_not_lose_unsafe_alternative(self):
        result = analyze_project({
            'route.py': 'from sink import run\ndef route():\n    value = "safe"\n    if condition:\n        value = request.args.get("code")\n    else:\n        value = "constant"\n    run(value)',
            'sink.py': 'def run(value):\n    eval(value)',
        })
        self.assertEqual(len(result['flows']), 1)

    def test_uploaded_code_is_never_executed(self):
        with patch('os.system') as system:
            analyze_project({'a.py': 'import os\nos.system("do not run")\nraise RuntimeError()'})
        system.assert_not_called()

    def test_ten_file_lab_has_expected_cross_file_weaknesses(self):
        root = Path(__file__).resolve().parents[1] / 'examples/evidence_guard_lab'
        paths = [path for path in root.rglob('*') if path.is_file() and '__pycache__' not in path.parts]
        self.assertEqual(len(paths), 10)
        result = analyze_project({str(path.relative_to(root)): path.read_text() for path in paths})
        self.assertEqual(result['status'], 'complete_for_supported_patterns')
        self.assertEqual({flow['cwe'] for flow in result['flows']}, {'CWE-89', 'CWE-95', 'CWE-78'})
        self.assertEqual(len(result['flows']), 3)


class ProjectApiTests(unittest.IsolatedAsyncioTestCase):
    async def test_scan_returns_project_evidence_with_relative_paths(self):
        status, data, _, _ = await request(multipart([
            ('demo/route.py', b'from sink import run\ndef route():\n    run(request.args.get("code"))'),
            ('demo/sink.py', b'def run(value):\n    eval(value)'),
        ]))
        self.assertEqual(status, 200)
        self.assertEqual(data['summary']['files_scanned'], 2)
        self.assertEqual(data['project_analysis']['flows'][0]['file'], 'demo/sink.py')
        self.assertFalse(data['online_lookup'])

    async def test_duplicate_source_paths_are_rejected(self):
        status, data, _, _ = await request(multipart([('a.py', b'x = 1'), ('a.py', b'x = 2')]))
        self.assertEqual(status, 400)
        self.assertIn('Duplicate', data['detail'])
