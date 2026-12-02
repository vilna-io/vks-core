#!/usr/bin/env python3
"""Qualify one independently versioned Go module; never writes remote state."""
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
UNITS = ['.', 'chaintest', 'chain/bitcoin', 'chain/evm', 'chain/tron']


def candidate(unit, version, root=ROOT):
    if unit not in UNITS:
        raise ValueError('Unknown module')
    if not re.fullmatch(r'v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?', version):
        raise ValueError('Expected canonical vMAJOR.MINOR.PATCH[-PRERELEASE]')
    if any(part.isdigit() and len(part) > 1 and part[0] == '0'
           for part in version.partition('-')[2].split('.')):
        raise ValueError('Numeric prerelease identifiers cannot have leading zeros')
    module = re.search(r'^module\s+(\S+)', (root / unit / 'go.mod').read_text(), re.M).group(1)
    major = int(version[1:].split('.')[0])
    suffix = re.search(r'/v([2-9]|[1-9][0-9]+)$', module)
    if (major >= 2 and (not suffix or int(suffix.group(1)) != major)) or (suffix and major < 2):
        raise ValueError('Version major must match the module path')
    return {'module': module, 'version': version,
            'tag': ('' if unit == '.' else unit + '/') + version}


def main():
    if len(sys.argv) != 3:
        raise SystemExit('Usage: release-go.py MODULE VERSION')
    unit, version = sys.argv[1:]
    result = candidate(unit, version)
    def run(*args, cwd=ROOT, env=None):
        subprocess.run(args, cwd=cwd, env=env, check=True)
    source = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    # A clean source identity is essential: uncommitted inputs cannot be tagged.
    if subprocess.check_output(['git', 'status', '--porcelain', '--untracked-files=normal'], cwd=ROOT):
        raise SystemExit('Qualification requires a clean checkout')
    if subprocess.run(['git', 'show-ref', '--verify', '--quiet', 'refs/tags/' + result['tag']], cwd=ROOT).returncode == 0:
        raise SystemExit('Release tag already exists')
    env = dict(os.environ, GOWORK='off', GOFLAGS='-mod=readonly')
    run('mise', 'run', 'lint:pins')
    run('mise', 'run', 'verify')
    run('mise', 'exec', '--', 'golangci-lint', 'run', cwd=ROOT / unit, env=env)
    run('mise', 'exec', '--', 'go', 'test', './...', cwd=ROOT / unit,
        env=dict(os.environ, GOWORK=str(ROOT / 'go.work'), GOFLAGS='-mod=readonly'))
    run('mise', 'exec', '--', 'go', 'test', './...', cwd=ROOT / unit, env=env)
    if subprocess.check_output(['git', 'status', '--porcelain', '--untracked-files=normal'], cwd=ROOT):
        raise SystemExit('Qualification changed the source checkout')
    result['source'] = source
    output = '\n'.join(f'{key}={value}' for key, value in result.items()) + '\n'
    print(output, end='')
    if os.environ.get('GITHUB_OUTPUT'):
        with open(os.environ['GITHUB_OUTPUT'], 'a') as stream:
            stream.write(output)


if __name__ == '__main__':
    main()
