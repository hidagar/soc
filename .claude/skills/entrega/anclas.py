"""Comprueba enlaces locales con ancla (#…) en docs/, AGENTS.md, CLAUDE.md y CONTRIBUTING.md (skill /entrega).

check_docs.py comprueba que los archivos existen, pero no las anclas. Regla de GitHub: minúsculas, quitar lo que no
sea letra, número, guion o espacio, y cambiar los espacios por guiones; los títulos repetidos llevan -1, -2…
"""
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(subprocess.check_output(['git', 'rev-parse', '--show-toplevel'], text=True).strip())


def slug(title):
    return re.sub(r'[^\w\- ]', '', title.strip().lower()).replace(' ', '-')


def main():
    files = sorted(ROOT.glob('docs/**/*.md')) + [ROOT / n for n in ('AGENTS.md', 'CLAUDE.md', 'CONTRIBUTING.md') if (ROOT / n).exists()]
    anchors = {}
    for f in files:
        seen, found, fence = {}, set(), False
        for line in f.read_text(encoding='utf-8').split('\n'):
            if line.startswith('```'):
                fence = not fence
            m = None if fence else re.match(r'^(#+)\s+(.*)$', line)
            if m:
                s = slug(m.group(2))
                n = seen.get(s, 0)
                seen[s] = n + 1
                found.add(s if n == 0 else f'{s}-{n}')
        anchors[f.resolve()] = found
    broken = []
    for f in files:
        for m in re.finditer(r'\]\(([^)\s#]*)#([^)\s]+)\)', f.read_text(encoding='utf-8')):
            target, fragment = m.group(1), m.group(2)
            if target.startswith(('http:', 'https:', 'mailto:')):
                continue
            path = (f.parent / target).resolve() if target else f.resolve()
            if path in anchors and fragment not in anchors[path]:
                broken.append(f'{f.relative_to(ROOT)}: {target or "(mismo archivo)"}#{fragment}')
    for line in broken:
        print('Ancla rota:', line)
    print(f'{len(files)} archivos, {len(broken)} anclas rotas')
    return 1 if broken else 0


if __name__ == '__main__':
    sys.exit(main())
