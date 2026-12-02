#!/usr/bin/env python3
"""Check path transitions and required-job failures at the CI boundary."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).with_name('ci.py')


class SelectionTests(unittest.TestCase):
    def test_cross_module_move_selects_both_modules(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'scripts').mkdir()
            shutil.copy(SCRIPT, root / 'scripts/ci.py')

            def git(*args):
                return subprocess.check_output(['git', *args], cwd=root, text=True).strip()

            git('init', '-q')
            git('config', 'user.name', 'CI fixture')
            git('config', 'user.email', 'fixture@example.invalid')
            git('config', 'diff.renames', 'true')
            for module in ('.', 'chaintest', 'chain/bitcoin', 'chain/evm', 'chain/tron'):
                (root / module).mkdir(parents=True, exist_ok=True)
                (root / module / 'go.mod').write_text('module example.invalid/' + module + '\n')
            (root / 'chain/evm/source.go').write_text('package chain\n')
            git('add', '.')
            git('commit', '-qm', 'Initial source')
            base = git('rev-parse', 'HEAD')
            git('mv', 'chain/evm/source.go', 'chain/tron/source.go')
            git('commit', '-qm', 'Move source')
            result = subprocess.run(['python3', 'scripts/ci.py', 'select', base, 'HEAD'], cwd=root,
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            outputs = dict(line.split('=', 1) for line in result.stdout.splitlines())
            self.assertEqual(json.loads(outputs['modules']), ['chain/evm', 'chain/tron'])
            self.assertEqual(outputs['sdk'], 'false')

    def test_docs_pr_ignores_changes_only_on_advanced_base(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'scripts').mkdir()
            shutil.copy(SCRIPT, root / 'scripts/ci.py')

            def git(*args):
                return subprocess.check_output(['git', *args], cwd=root, text=True).strip()

            git('init', '-q')
            git('config', 'user.name', 'CI fixture')
            git('config', 'user.email', 'fixture@example.invalid')
            (root / 'go.mod').write_text('module example.invalid/core\n')
            (root / 'README.md').write_text('Original documentation\n')
            git('add', '.')
            git('commit', '-qm', 'Common ancestor')
            ancestor = git('rev-parse', 'HEAD')
            (root / 'source.go').write_text('package core\n')
            git('add', '.')
            git('commit', '-qm', 'Base-only implementation')
            base = git('rev-parse', 'HEAD')
            git('checkout', '-q', '--detach', ancestor)
            (root / 'README.md').write_text('Updated documentation\n')
            git('add', '.')
            git('commit', '-qm', 'Documentation-only pull request')
            result = subprocess.run(['python3', 'scripts/ci.py', 'select', base, 'HEAD'],
                                    cwd=root, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            outputs = dict(line.split('=', 1) for line in result.stdout.splitlines())
            self.assertEqual(json.loads(outputs['modules']), [])
            self.assertEqual(outputs['sdk'], 'false')


class GateTests(unittest.TestCase):
    def test_required_jobs_cannot_fail_cancel_or_skip(self):
        success = dict(os.environ, SELECT='success', DOCS='success', MODULES='["."]',
                       GO='success', GENERATED='success', SDK_SELECTED='true', SDK='success')
        for job in ('SELECT', 'DOCS', 'GO', 'GENERATED', 'SDK'):
            for result in ('failure', 'cancelled', 'skipped', ''):
                with self.subTest(job=job, result=result):
                    completed = subprocess.run(['python3', str(SCRIPT), 'gate'],
                                               env=dict(success, **{job: result}), capture_output=True)
                    self.assertNotEqual(completed.returncode, 0)
        completed = subprocess.run(['python3', str(SCRIPT), 'gate'], env=success, capture_output=True)
        self.assertEqual(completed.returncode, 0, completed.stderr.decode())


if __name__ == '__main__':
    unittest.main()
