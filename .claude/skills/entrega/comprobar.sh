#!/usr/bin/env bash
# Comprobaciones de una entrega (skill /entrega). Uso: comprobar.sh [core.test_tema ...]
set -uo pipefail
raiz=$(git rev-parse --show-toplevel)
skill=$(cd "$(dirname "$0")" && pwd)
cd "$raiz" || exit 1
export SOC_PORTAL_DEBUG=1
registros=$(mktemp -d)
fallos=()

paso() {
  local nombre=$1; shift
  local log="$registros/${nombre// /_}.log"
  printf '== %s… ' "$nombre"
  if "$@" >"$log" 2>&1; then
    echo "bien"
  else
    echo "FALLA"
    tail -n 30 "$log"
    fallos+=("$nombre")
  fi
}

if [ $# -gt 0 ]; then
  paso "Pruebas dirigidas" env SOC_PORTAL_MFA_REQUIRED=0 python manage.py test "$@"
fi
paso "Batería completa" env SOC_PORTAL_MFA_REQUIRED=0 python manage.py test --parallel 4
grep -hE "^Ran |^OK|^FAILED" "$registros/Batería_completa.log" 2>/dev/null | sed 's/^/   /'
paso "Migraciones sin generar" python manage.py makemigrations --check --dry-run
paso "Referencias generadas" python docs/tools/generate_reference.py --check
paso "Enlaces de la documentación" python docs/tools/check_docs.py
paso "Anclas de la documentación" python "$skill/anclas.py"
if command -v ruff >/dev/null 2>&1; then
  modulos=()
  for f in core/*.py; do
    case "$f" in core/models.py|core/test_*) ;; *) modulos+=("$f") ;; esac
  done
  paso "Ruff" ruff check --select F,E9,B --ignore B904,B905,B007 "${modulos[@]}"
else
  echo "== Ruff… no instalado (pip install ruff)"; fallos+=("Ruff no instalado")
fi
base=$(git merge-base origin/main HEAD)
paso "Espacios al final de línea" git diff --check "$base"
echo "== Revisión del diff"
python "$skill/revisar_diff.py" || fallos+=("Revisión del diff")

echo
if [ ${#fallos[@]} -eq 0 ]; then
  echo "Todo correcto. Registros en $registros"
else
  echo "Falla: ${fallos[*]}. Registros en $registros"
  exit 1
fi
