#!/usr/bin/env python3
"""Check tracked README structure and local links without installing Go."""
from pathlib import Path
import re
import subprocess
from urllib.parse import unquote, urlsplit

root = Path(__file__).resolve().parents[1]
tracked = subprocess.check_output(['git', 'ls-files', '-z'], cwd=root).decode().split('\0')
errors = []
for name in tracked:
    if Path(name).name != 'README.md':
        continue
    path = root / name
    fence, prose = None, []
    for line in path.read_text(encoding='utf-8').splitlines():
        marker = re.match(r'^\s{0,3}(`{3,}|~{3,})', line)
        if marker:
            token = marker[1]
            if fence is None:
                fence = token
            elif token[0] == fence[0] and len(token) >= len(fence) and not line[marker.end():].strip():
                fence = None
        elif fence is None:
            prose.append(line)
    text = '\n'.join(prose)
    if fence or not re.search(r'^#{1,6} +\S', text, re.M):
        errors.append(name + ': missing heading or unclosed code fence')
    for target in re.findall(r'!?\[[^\]]*\]\(<?([^\s)>]+)>?(?:\s+"[^"]*")?\)', text):
        link = urlsplit(target)
        if link.scheme or link.netloc or not link.path:
            continue
        destination = (path.parent / unquote(link.path)).resolve()
        if not destination.is_relative_to(root) or not destination.exists():
            errors.append(name + ': invalid local link ' + target)
if errors:
    raise SystemExit('\n'.join(errors))
print('README structure and local links passed')
