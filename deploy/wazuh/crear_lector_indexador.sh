#!/usr/bin/env bash
# Usuario de solo lectura del portal en el indexador de Wazuh (instalación nueva).
#
#   sudo deploy/wazuh/crear_lector_indexador.sh --aplicar   crea el usuario, su rol de lectura y el archivo del portal
#   sudo deploy/wazuh/crear_lector_indexador.sh --ver       muestra qué está aplicado (sin la contraseña)
#   (añade --yes para no pedir confirmación)
#
# Crea en el indexador (API de seguridad, con el certificado de administración de esta VM, como los scripts de Wazuh):
# - el usuario interno `soc_portal_reader` con una contraseña aleatoria que no se muestra;
# - el rol `soc_portal_reader`: solo lectura de wazuh-alerts-* y wazuh-states-vulnerabilities-* y, para Wazuh 5
#   (M22), de wazuh-events-v5-*, wazuh-findings-v5-* y wazuh-states-sca-* (en un indexador 4.x no existen y no
#   cambian nada); nada del catálogo de contenido ni del inventario;
# y guarda usuario y contraseña en /etc/soc-portal/indexer-reader.json (root:socportal, 0640), que lee el portal
# (SOC_INDEXER_READER_FILE). La contraseña va al indexador desde un archivo temporal privado, nunca en la línea de
# órdenes. Si el archivo ya existe, no cambia nada: para rotar la contraseña, borrarlo antes a propósito.
set -euo pipefail

CERTS=${SOC_INDEXER_CERTS:-/etc/wazuh-indexer/certs}
READER=${SOC_INDEXER_READER_FILE:-/etc/soc-portal/indexer-reader.json}
URL=${SOC_INDEXER_ADMIN_URL:-https://127.0.0.1:9200}
NAME=soc_portal_reader

die() { echo "ERROR: $*" >&2; exit 1; }
confirm() {
  [[ "${ASSUME_YES:-0}" == 1 ]] && return 0
  read -r -p "$1 [escribe 'si' para continuar]: " answer
  [[ "$answer" == si ]] || die "Cancelado."
}
api() { curl -sS --fail-with-body --cert "$CERTS/admin.pem" --key "$CERTS/admin-key.pem" --cacert "$CERTS/root-ca.pem" "$@"; }

show() {
  [[ -r "$CERTS/admin.pem" ]] || die "No se encuentra el certificado de administración en $CERTS."
  local user=$NAME
  if [[ -r "$READER" ]]; then
    echo "Archivo del portal: $READER (presente)."
    # El portal usa el usuario del archivo; en instalaciones anteriores al instalador no se llama soc_portal_reader.
    user=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["username"])' "$READER")
  else
    echo "Archivo del portal: $READER (NO existe)."
  fi
  if api "$URL/_plugins/_security/api/internalusers/$user" >/dev/null 2>&1; then
    echo "Usuario del portal $user en el indexador: existe."
  else
    echo "Usuario del portal $user en el indexador: NO existe."
  fi
  local roles
  roles=$(api "$URL/_plugins/_security/api/rolesmapping" 2>/dev/null | python3 -I -c '
import json, sys
user = sys.argv[1]
print(" ".join(sorted(role for role, item in json.load(sys.stdin).items() if user in item.get("users", []))))' "$user" || true)
  if [[ -n $roles ]]; then echo "Roles asignados a $user: $roles."; else echo "Roles asignados a $user: ninguno."; fi
}

apply() {
  [[ -r "$CERTS/admin.pem" ]] || die "No se encuentra el certificado de administración en $CERTS (¿está instalado el indexador?)."
  if [[ -e "$READER" ]]; then
    echo "Ya existe $READER: no se cambia nada (para rotar la contraseña, bórralo antes a propósito)."
    show
    return 0
  fi
  getent group socportal >/dev/null || die "Falta el grupo socportal: instala antes el portal (deploy/install.sh)."
  confirm "Se creará el usuario $NAME (solo lectura de alertas y vulnerabilidades) y $READER. ¿Continuar?"
  local tmp password
  tmp=$(mktemp -d)
  chmod 0700 "$tmp"
  trap 'rm -rf "$tmp"' EXIT
  password=$(openssl rand -base64 36 | tr -d '\n/+=' | cut -c1-40)
  umask 077
  printf '{"password":"%s","backend_roles":[],"description":"Lectura del portal SOC"}' "$password" > "$tmp/user.json"
  api -X PUT "$URL/_plugins/_security/api/internalusers/$NAME" -H 'Content-Type: application/json' \
    --data-binary "@$tmp/user.json" >/dev/null
  api -X PUT "$URL/_plugins/_security/api/roles/$NAME" -H 'Content-Type: application/json' \
    -d '{"index_permissions":[{"index_patterns":["wazuh-alerts-*","wazuh-states-vulnerabilities-*","wazuh-events-v5-*","wazuh-findings-v5-*","wazuh-states-sca-*"],"allowed_actions":["read"]}]}' >/dev/null
  api -X PUT "$URL/_plugins/_security/api/rolesmapping/$NAME" -H 'Content-Type: application/json' \
    -d "{\"users\":[\"$NAME\"]}" >/dev/null
  printf '{"username":"%s","password":"%s"}\n' "$NAME" "$password" > "$tmp/reader.json"
  install -m 0640 -o root -g socportal "$tmp/reader.json" "$READER"
  echo "Hecho. El portal lee el indexador con $NAME; los informes y la recuperación de alertas lo usan desde ahora."
  show
}

ASSUME_YES=0
for arg in "$@"; do [[ "$arg" == --yes ]] && ASSUME_YES=1; done
case "${1:-}" in
  --ver) [[ $EUID -eq 0 || -n "${SOC_INDEXER_CERTS:-}" ]] || die "Ejecutar con sudo."; show ;;
  --aplicar) [[ $EUID -eq 0 || -n "${SOC_INDEXER_CERTS:-}" ]] || die "Ejecutar con sudo."; apply ;;
  *) die "Uso: $0 --aplicar | --ver [--yes]" ;;
esac
