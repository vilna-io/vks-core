#!/usr/bin/env python3
"""Select independently checked modules and enforce the aggregate CI result."""
import json
import os
from pathlib import Path, PurePosixPath
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def select(paths, modules):
    selected = set()
    sdk = False
    for path in paths:
        if (PurePosixPath(path).name == 'README.md' or path in
                {'LICENSE', 'SECURITY.md', 'CONTRIBUTING.md', 'ts/CHANGELOG.md'} or
                (path.startswith('docs/') and path.endswith('.md'))):
            continue
        if path.startswith('ts/'):
            sdk = True
        elif path.startswith('chaintest/'):
            selected.update(module for module in modules if module == 'chaintest' or module.startswith('chain/'))
        elif any(path.startswith(module + '/') for module in ('chain/bitcoin', 'chain/evm', 'chain/tron')):
            selected.add('/'.join(path.split('/')[:2]))
        else:
            return modules, True
    return sorted(selected), sdk


def gate():
    env = os.environ
    modules = json.loads(env['MODULES'])
    if not isinstance(modules, list) or not all(isinstance(module, str) and module for module in modules):
        raise SystemExit('Invalid module selection')
    if env['SDK_SELECTED'] not in ('true', 'false'):
        raise SystemExit('Invalid SDK selection')
    expected = {'SELECT': 'success', 'DOCS': 'success',
                'GO': 'success' if modules else 'skipped',
                'GENERATED': 'success' if modules else 'skipped',
                'SDK': 'success' if env['SDK_SELECTED'] == 'true' else 'skipped'}
    for job, result in expected.items():
        if env.get(job) != result:
            raise SystemExit(f'{job}: expected {result}, received {env.get(job)!r}')


def main():
    if sys.argv[1:] == ['gate']:
        gate()
        return
    if len(sys.argv) not in (2, 4) or sys.argv[1] != 'select':
        raise SystemExit('Usage: ci.py select [BASE HEAD] | gate')
    tracked = subprocess.check_output(['git', 'ls-files', '-z'], cwd=ROOT).decode().split('\0')
    modules = sorted({str(PurePosixPath(path).parent) for path in tracked
                      if PurePosixPath(path).name == 'go.mod' and (ROOT / path).is_file()})
    if '.' not in modules:
        raise SystemExit('Root Go module is missing')
    if len(sys.argv) == 4:
        changed = subprocess.check_output(['git', 'diff', '--no-renames', '--name-only', '-z',
                                           sys.argv[2] + '...' + sys.argv[3]], cwd=ROOT).decode().split('\0')
        modules, sdk = select([path for path in changed if path], modules)
    else:
        sdk = True
    print('modules=' + json.dumps(modules, separators=(',', ':')))
    print('sdk=' + str(sdk).lower())


if __name__ == '__main__':
    main()
