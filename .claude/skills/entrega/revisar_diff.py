"""Revisión automática del diff de una entrega (skill /entrega).

Señala patrones que en este proyecto suelen ser un fallo de seguridad o de invariantes. Son avisos para revisar a
mano, no un veredicto: cada uno se corrige o se justifica en el pull request. Solo es error (sale con 1) editar una
migración que ya existe en `main`, porque puede estar aplicada en producción.

Compara la rama (con lo no confirmado) contra su punto de partida en `origin/main`.
"""
import ast
import re
import subprocess
import sys

BRAND_HINT = re.compile(r'\bib-?red\b', re.IGNORECASE)

# (ruta que aplica, patrón en una línea añadida, aviso)
RULES = [
    (r'core/.*views?\.py$', r'_base_manager', 'Vista con _base_manager: ¿filtra por la empresa del usuario? (invariante 1)'),
    (r'core/.*\.py$', r'int\(\s*request\.(POST|GET)', 'int() sobre datos del formulario: usar request_values.posted_id (error 500 si está mal formado)'),
    (r'core/.*\.py$', r'verify\s*=\s*False|CERT_NONE|check_hostname\s*=\s*False', 'TLS sin verificar (invariante 9)'),
    (r'core/.*\.py$', r'csrf_exempt', 'Vista sin CSRF: solo para rutas públicas autorizadas por token (invariante 9)'),
    (r'core/.*views?\.py$', r'subprocess|os\.system|Popen', 'Ejecución de comandos en una vista (invariante 8)'),
    (r'core/.*\.py$', r'\.raw\(|\.extra\(|cursor\(\)', 'SQL a mano: revisar parámetros y ámbito de cliente'),
    (r'core/(?!test_).*\.py$', r'^\s*print\(', 'print() fuera de las pruebas: ¿vuelca datos o respuestas crudas?'),
    (r'core/(?!test_).*\.py$', r'mark_safe\(', 'mark_safe: el contenido debe estar escapado antes'),
    (r'templates/.*\.html$', r'\|\s*safe\b', 'Filtro |safe en una plantilla: ¿el contenido es de confianza?'),
    (r'core/(?!test_).*\.py$', r'urlopen\(', 'urlopen directo: usar build_opener(mail_delivery._NoRedirect()), timeout y tamaño máximo'),
    (r'core/(?!test_).*\.py$', r'requests\.(get|post|put|delete|request)\(', 'requests: comprobar timeout, redirecciones y verificación TLS'),
]


def git(*args):
    return subprocess.run(['git', *args], capture_output=True, text=True, check=True).stdout


def added_lines(base):
    """{ruta: [(número de línea, texto)]} de las líneas añadidas respecto a `base`, incluido lo no confirmado."""
    result, path, line_no = {}, None, 0
    for line in git('diff', '--unified=0', '--no-color', base).splitlines():
        if line.startswith('+++ '):
            path = line[6:] if line.startswith('+++ b/') else None
        elif line.startswith('@@'):
            line_no = int(re.search(r'\+(\d+)', line).group(1))
        elif line.startswith('+') and path:
            result.setdefault(path, []).append((line_no, line[1:]))
            line_no += 1
    return result


def view_decorators(path):
    """Vistas (funciones de primer nivel con `request`) sin @login_required en un archivo de vistas."""
    try:
        tree = ast.parse(open(path, encoding='utf-8').read())
    except (OSError, SyntaxError):
        return []
    missing = []
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.args.args and node.args.args[0].arg == 'request':
            names = {getattr(d, 'id', None) or getattr(getattr(d, 'func', None), 'id', None) for d in node.decorator_list}
            if 'login_required' not in names:
                missing.append((node.lineno, node.name))
    return missing


def main():
    base = git('merge-base', 'origin/main', 'HEAD').strip()
    changed = set(git('diff', '--name-only', base).split())
    added = added_lines(base)
    warnings, errors = [], []

    for path, lines in added.items():
        for pattern_path, pattern, message in RULES:
            if re.search(pattern_path, path):
                for number, text in lines:
                    if re.search(pattern, text) and '_NoRedirect' not in text:
                        warnings.append(f'{path}:{number}: {message}')
        if path.startswith('templates/'):
            for number, text in lines:
                if BRAND_HINT.search(text) and '{%' not in text:
                    warnings.append(f'{path}:{number}: nombre de la marca escrito a mano: usar {{% brand %}}')

    for path in sorted(changed):
        if re.match(r'core/.*views?\.py$', path) and path in added:
            new_lines = {n for n, _ in added[path]}
            for number, name in view_decorators(path):
                if number in new_lines:
                    warnings.append(f'{path}:{number}: la vista {name} no lleva @login_required: ¿es pública y se autoriza de otra forma?')

    existing = set(git('ls-tree', '-r', '--name-only', 'origin/main', 'core/migrations/').split())
    for path in sorted(changed & existing):
        if path.endswith('.py') and not path.endswith('__init__.py'):
            errors.append(f'{path}: migración que ya existe en main modificada; crear una nueva')

    if any(p.startswith(('core/', 'templates/', 'deploy/', 'socportal/')) for p in changed):
        for doc in ('docs/changelog.md', 'docs/pending.md'):
            if doc not in changed:
                warnings.append(f'{doc}: sin cambios; cada entrega añade su fila o actualiza los pendientes')
    if any(re.match(r'core/(?!test_)[^/]+\.py$', p) for p in changed) and not any(re.match(r'core/test_', p) for p in changed):
        warnings.append('Hay código en core/ sin cambios en las pruebas (core/test_*.py)')
    if any(p.startswith('docs/reference/') for p in changed):
        warnings.append('docs/reference/ cambiado: debe venir de generate_reference.py, no editado a mano')
    if any(re.search(r'(^|/)(\.env|portal\.env)$|\.(sqlite3|pem|key|p12|log)$|^data/', p) for p in changed):
        errors.append('Archivo que no debe subirse (entorno, base, clave, registro o data/): ' +
                      ', '.join(p for p in changed if re.search(r'(^|/)(\.env|portal\.env)$|\.(sqlite3|pem|key|p12|log)$|^data/', p)))

    for line in errors:
        print('ERROR', line)
    for line in warnings:
        print('Revisar', line)
    print(f'{len(changed)} archivos cambiados: {len(errors)} errores, {len(warnings)} avisos para revisar a mano')
    return 1 if errors else 0


if __name__ == '__main__':
    sys.exit(main())
