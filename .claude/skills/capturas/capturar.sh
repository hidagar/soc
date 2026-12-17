#!/usr/bin/env bash
# Capturas a 1366 y 390 px (skill /capturas). Uso: capturar.sh SALIDA "soc:ruta,cliente:ruta" [datos.py]
set -euo pipefail
if [ $# -lt 2 ]; then
  echo "Uso: $0 SALIDA \"soc:ruta,cliente:ruta\" [datos.py]" >&2
  exit 2
fi
raiz=$(git rev-parse --show-toplevel)
skill=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$1"
salida=$(cd "$1" && pwd)
case "$salida/" in "$raiz"/*) echo "La salida debe estar fuera del repositorio" >&2; exit 2;; esac
datos=""
if [ $# -ge 3 ]; then datos=$(cd "$(dirname "$3")" && pwd)/$(basename "$3"); fi
destino="$raiz/core/test_zz_capturas_tmp.py"
cp "$skill/capturas.py" "$destino"
trap 'rm -f "$destino"' EXIT
cd "$raiz"
CAPTURAS_SALIDA="$salida" CAPTURAS_RUTAS="$2" CAPTURAS_DATOS="$datos" DJANGO_ALLOW_ASYNC_UNSAFE=true \
  SOC_PORTAL_DEBUG=1 SOC_PORTAL_MFA_REQUIRED=0 python manage.py test core.test_zz_capturas_tmp
