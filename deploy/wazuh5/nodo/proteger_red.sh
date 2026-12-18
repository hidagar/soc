#!/usr/bin/env bash
# Red de la VM de Wazuh frente al portal (Centro SOC, M23, entrega S.3).
#
#   sudo deploy/wazuh5/nodo/proteger_red.sh --comprobar IP_PRIVADA_PORTAL IP_PRIVADA_WAZUH
#   sudo deploy/wazuh5/nodo/proteger_red.sh --aplicar   IP_PRIVADA_PORTAL IP_PRIVADA_WAZUH
#
# Qué hace (pide confirmación):
# - tabla nft propia `soc_portal` (soc-puertos.service, también al arrancar): el indexador (9200), la instancia SSO del
#   panel (5602) y la API del servidor (55000) solo desde el portal y esta VM. Con la autenticación por proxy, quien
#   llegue al 5602 con cabeceras de identidad entra como quiera (hasta el JWT de S.6). Syslog, VPN y agentes no cambian;
#   las reglas existentes, tampoco. Se comprueba con `nft --check` antes de cargarla;
# - la instancia SSO escucha solo en la IP privada (server.host de opensearch_dashboards_sso.yml) y se reinicia si cambia;
# - el servicio del SOC verifica el aislamiento por esa dirección (SOC_WAZUH_SSO_URL en /etc/soc-nodo/nodo.env).
# Los certificados del panel y del indexador deben valer para la IP privada (lo comprueba --comprobar).
set -euo pipefail

DIR=$(cd "$(dirname "$0")" && pwd)
PUERTOS=/etc/soc-nodo/puertos.nft
SSO=/etc/wazuh-dashboard/opensearch_dashboards_sso.yml
NODO=/etc/soc-nodo/nodo.env
MODO=${1:-}
IP_PORTAL=${2:-}
IP_WAZUH=${3:-}

fallo() { echo "ERROR: $*" >&2; exit 1; }
ipv4() { [[ "$1" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; }
[ "$MODO" = --comprobar ] || [ "$MODO" = --aplicar ] || fallo "uso: $0 --comprobar | --aplicar IP_PRIVADA_PORTAL IP_PRIVADA_WAZUH"
if ! { ipv4 "$IP_PORTAL" && ipv4 "$IP_WAZUH"; }; then fallo "indicar las IP privadas del portal y de esta VM"; fi
[ "$(id -u)" -eq 0 ] || fallo "ejecutar como root"
red() { /usr/bin/python3 -I "$DIR/red.py" "$@"; }
san() { openssl x509 -in "$1" -noout -ext subjectAltName 2>/dev/null | grep -q "IP Address:$IP_WAZUH\$"; }

pendiente=0
aviso() { echo "  - $*"; pendiente=1; }

echo "Comprobando la red de la VM de Wazuh frente al portal:"
red puertos "$IP_PORTAL" | cmp -s - "$PUERTOS" 2>/dev/null || aviso "falta o difiere $PUERTOS"
cmp -s "$DIR/soc-puertos.service" /etc/systemd/system/soc-puertos.service 2>/dev/null || aviso "falta o difiere soc-puertos.service"
systemctl is-enabled --quiet soc-puertos.service 2>/dev/null || aviso "soc-puertos.service no está activado"
nft list table inet soc_portal >/dev/null 2>&1 || aviso "la tabla nft soc_portal no está cargada"
if [ -f "$SSO" ]; then
  grep -qx "server.host: $IP_WAZUH" "$SSO" || aviso "la instancia SSO no escucha solo en $IP_WAZUH ($SSO)"
else
  aviso "falta $SSO (deploy/wazuh5/sso, «SSO del panel con Wazuh 5» en docs/deployment.md)"
fi
grep -qx "SOC_WAZUH_SSO_URL=https://$IP_WAZUH:5602/wazuh" "$NODO" 2>/dev/null || aviso "SOC_WAZUH_SSO_URL no apunta a https://$IP_WAZUH:5602/wazuh en $NODO"
san /etc/wazuh-dashboard/certs/dashboard.pem || echo "  (revisar) el certificado del panel no incluye la IP $IP_WAZUH: el portal no podrá verificarlo"
san /etc/wazuh-indexer/certs/indexer.pem || echo "  (revisar) el certificado del indexador no incluye la IP $IP_WAZUH: el portal no podrá verificarlo"

if [ "$MODO" = --comprobar ]; then
  [ "$pendiente" -eq 0 ] && echo "Todo preparado." || echo "Hay pasos pendientes (ver arriba)."
  exit "$pendiente"
fi

[ "$pendiente" -eq 0 ] && { echo "Nada que hacer."; exit 0; }
[ -f "$SSO" ] || fallo "instalar antes la instancia SSO del panel"
[ -f "$NODO" ] || fallo "instalar antes el servicio del SOC (instalar_servicio_soc.sh)"
read -r -p "¿Limitar 9200, 5602 y 55000 a $IP_PORTAL y a esta VM, y la instancia SSO a $IP_WAZUH (se reinicia)? [s/N] " respuesta
[ "$respuesta" = s ] || [ "$respuesta" = S ] || fallo "cancelado"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
red puertos "$IP_PORTAL" > "$tmp/puertos.nft"
nft --check -f "$tmp/puertos.nft" || fallo "nft rechazó las reglas; no se cambia nada"
install -o root -g root -m 0600 "$tmp/puertos.nft" "$PUERTOS"
install -o root -g root -m 0644 "$DIR/soc-puertos.service" /etc/systemd/system/soc-puertos.service
systemctl daemon-reload
systemctl enable soc-puertos.service
nft -f "$PUERTOS"

red sso-host "$IP_WAZUH" "$SSO" > "$tmp/sso.yml"
if ! cmp -s "$tmp/sso.yml" "$SSO"; then
  cp -p "$SSO" "$SSO.soc-backup-$(date +%Y%m%d%H%M%S)"
  install -o "$(stat -c %U "$SSO")" -g "$(stat -c %G "$SSO")" -m "$(stat -c %a "$SSO")" "$tmp/sso.yml" "$SSO"
  systemctl restart wazuh-dashboard-sso
fi
if grep -q '^SOC_WAZUH_SSO_URL=' "$NODO"; then
  sed -i "s#^SOC_WAZUH_SSO_URL=.*#SOC_WAZUH_SSO_URL=https://$IP_WAZUH:5602/wazuh#" "$NODO"
else
  printf 'SOC_WAZUH_SSO_URL=https://%s:5602/wazuh\n' "$IP_WAZUH" >> "$NODO"
fi
echo "Hecho. Comprobar desde el portal: /wazuh/ con una sesión del SOC; desde otra máquina, el 5602 no debe responder."
