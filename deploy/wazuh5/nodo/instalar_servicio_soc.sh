#!/usr/bin/env bash
# Instala el servicio del SOC en la VM de Wazuh (Centro SOC, M23, entrega S.1).
#
#   sudo deploy/wazuh5/nodo/instalar_servicio_soc.sh --comprobar                         # solo dice qué falta
#   sudo deploy/wazuh5/nodo/instalar_servicio_soc.sh --aplicar https://IP_PRIVADA_PORTAL:8443   # lo instala (pide confirmación)
#
# Qué hace: copia a /srv/soc-nodo solo los módulos del servicio (sin Django ni la base del portal: emisores, VPN, DNS,
# contenido propio, SSO, lo de cada cliente en el indexador y el panel, y sus grupos de agentes), crea en
# /etc/soc-nodo (0700) el certificado de cliente de esta VM y el token del servicio si no existen, escribe nodo.env e
# instala soc-nodo.service y su temporizador. El temporizador solo se activa cuando están los dos archivos que vienen
# del portal: portal-ca.pem (su /etc/soc-portal/nodo-ca.crt) y portal-firma.pub (su /etc/soc-portal/nodo-firma.pub).
# Nunca sustituye claves ni el token existentes. No toca Wazuh, rsyslog ni el firewall de la VM: rsyslog lo cambia el
# propio servicio con el estado deseado. Al terminar muestra lo que hay que llevar al portal: el certificado de cliente
# (público) y el SHA-256 del token; el token no sale de esta VM.
set -euo pipefail

DIR=$(cd "$(dirname "$0")" && pwd)
RAIZ=$(cd "$DIR/../../.." && pwd)
CODIGO=/srv/soc-nodo
CONF=/etc/soc-nodo
# Solo lo que usa el servicio, sin Django (core/test_servicio_soc_operacion.py comprueba que la lista basta).
MODULOS="core/__init__.py core/servicio_soc.py core/wazuh5_syslog.py core/vpn_sistema.py core/dns_sistema.py
  core/wazuh5_content.py core/event_contract.py core/wazuh5_loader.py core/wazuh5_sso.py core/indexer_admin.py
  core/indexer_tls.py core/wazuh_clientes.py core/wazuh_isolation.py core/snapshot_indexador.py core/recovery_components.py
  core/usuarios_indexador.py core/copia_cifrada.py core/jwt_soc.py core/wazuh_api.py core/wazuh5_agentes.py
  deploy/sync_wazuh_dashboards.py deploy/soc_dashboard_design.py deploy/envfile.py
  deploy/wazuh/agente_defender.conf.example deploy/wazuh/agente_integridad.conf.example"
MODO=${1:-}
URL=${2:-}

fallo() { echo "ERROR: $*" >&2; exit 1; }
[ "$MODO" = --comprobar ] || [ "$MODO" = --aplicar ] || fallo "uso: $0 --comprobar | --aplicar https://IP_PRIVADA_PORTAL:8443"
[ "$(id -u)" -eq 0 ] || fallo "ejecutar como root"
if [ "$MODO" = --aplicar ] && [ ! -f "$CONF/nodo.env" ]; then
  [[ "$URL" =~ ^https://[0-9A-Za-z.:-]+(:[0-9]+)?$ ]] || fallo "indicar la dirección https privada del portal, p. ej. https://10.20.0.10:8443"
fi

pendiente=0
aviso() { echo "  - $*"; pendiente=1; }

echo "Comprobando el servicio del SOC en la VM de Wazuh:"
/usr/bin/python3 -c 'import cryptography.hazmat.primitives.asymmetric.ed25519' 2>/dev/null || aviso "falta python3-cryptography (apt install python3-cryptography)"
[ -d /etc/wazuh-manager ] || aviso "no hay gestor de Wazuh 5 (/etc/wazuh-manager)"
command -v rsyslogd >/dev/null || aviso "rsyslog no está instalado"
for modulo in $MODULOS; do cmp -s "$RAIZ/$modulo" "$CODIGO/$modulo" 2>/dev/null || aviso "falta o difiere $CODIGO/$modulo"; done
for archivo in nodo.key nodo.crt token nodo.env copia.key jwt-verificacion.key; do [ -f "$CONF/$archivo" ] || aviso "falta $CONF/$archivo"; done
for archivo in portal-ca.pem portal-firma.pub; do [ -f "$CONF/$archivo" ] || aviso "falta $CONF/$archivo (copiarlo del portal)"; done
UNIDADES="soc-nodo.service soc-nodo.timer soc-nodo-snapshot.service soc-nodo-snapshot.timer"
for unidad in $UNIDADES; do cmp -s "$DIR/$unidad" "/etc/systemd/system/$unidad" 2>/dev/null || aviso "falta o difiere $unidad"; done
for temporizador in soc-nodo.timer soc-nodo-snapshot.timer; do
  systemctl is-enabled --quiet "$temporizador" 2>/dev/null || aviso "$temporizador no está activado"
done
# Cuenta de administración de la API del servidor (S.2): con ella el servicio crea el usuario de solo lectura del portal
# y los grupos de los clientes. La pone el usuario, con la contraseña de la instalación de Wazuh; no se crea aquí.
[ -f "$CONF/api-admin.json" ] || aviso "falta $CONF/api-admin.json (JSON con username y password de la cuenta de administración de la API de Wazuh, 0600)"
# Con dos máquinas, los paneles internos los actualiza soc-nodo con los datos del portal: no el trabajo antiguo.
systemctl is-enabled --quiet soc-wazuh-dashboards.timer 2>/dev/null && aviso "soc-wazuh-dashboards.timer está activado: en la VM de Wazuh lo sustituye soc-nodo (desactivarlo)"
# La VPN de sedes y su DNS se traen de la máquina actual en el cambio (S.5): solo información.
command -v wg >/dev/null || echo "  (información) falta wireguard-tools: la acción vpn fallará hasta instalarlo."
[ -f /etc/wireguard/wg-soc.key ] || echo "  (información) falta /etc/wireguard/wg-soc.key: se copia de la máquina actual en el cambio (las sedes no cambian)."
[ -f /etc/unbound/unbound.conf.d/soc-base.conf ] || echo "  (información) DNS del SOC sin instalar (deploy/configurar_dns_soc.sh --instalar en esta VM)."

if [ "$MODO" = --comprobar ]; then
  [ "$pendiente" -eq 0 ] && echo "Todo preparado." || echo "Hay pasos pendientes (ver arriba)."
  exit "$pendiente"
fi

[ "$pendiente" -eq 0 ] && { echo "Nada que hacer."; exit 0; }
/usr/bin/python3 -c 'import cryptography.hazmat.primitives.asymmetric.ed25519' 2>/dev/null || fallo "instalar python3-cryptography antes"
[ -d /etc/wazuh-manager ] || fallo "no es una VM con Wazuh 5"
read -r -p "¿Instalar el servicio del SOC (código, certificado de cliente, token y temporizador)? [s/N] " respuesta
[ "$respuesta" = s ] || [ "$respuesta" = S ] || fallo "cancelado"

install -d -o root -g root -m 0755 "$CODIGO" "$CODIGO/core" "$CODIGO/deploy" "$CODIGO/deploy/wazuh"
for modulo in $MODULOS; do install -o root -g root -m 0644 "$RAIZ/$modulo" "$CODIGO/$modulo"; done
install -d -o root -g root -m 0700 "$CONF"
umask 077
if [ ! -f "$CONF/nodo.key" ]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1825 -subj "/CN=soc-nodo" \
    -addext "extendedKeyUsage=clientAuth" -keyout "$CONF/nodo.key" -out "$CONF/nodo.crt" 2>/dev/null
fi
[ -f "$CONF/token" ] || openssl rand -hex 32 > "$CONF/token"
# Clave de la copia de la configuración de esta VM (S.4). Queda fuera de la copia: guardar una copia aparte (vzdump la
# incluye, pero restaurar por partes sin la VM exige tenerla). No se muestra; solo su huella.
[ -f "$CONF/copia.key" ] || /usr/bin/python3 -I -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())' > "$CONF/copia.key"
# Clave del JWT con el que esta VM verifica el aislamiento de cada cliente (S.6). Es suya: nunca la del portal.
[ -f "$CONF/jwt-verificacion.key" ] || /usr/bin/python3 -I -c 'from cryptography.hazmat.primitives.asymmetric import ec; from cryptography.hazmat.primitives import serialization as s; print(ec.generate_private_key(ec.SECP256R1()).private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption()).decode(), end="")' > "$CONF/jwt-verificacion.key"
for linea in "SOC_WAZUH_JWT_KEY=$CONF/jwt-verificacion.key" "SOC_WAZUH_JWT_ISSUER=centro-soc-verificacion" \
             "SOC_WAZUH_API_ADMIN_FILE=$CONF/api-admin.json" "SOC_WAZUH_API_CA=/etc/wazuh-manager/certs/root-ca.pem"; do
  grep -qx "$linea" "$CONF/nodo.env" 2>/dev/null || { [ -f "$CONF/nodo.env" ] && printf '%s\n' "$linea" >> "$CONF/nodo.env"; }
done
if [ ! -f "$CONF/nodo.env" ]; then
  sed "s#https://__IP_PORTAL__:8443#$URL#" "$DIR/nodo.env.example" > "$CONF/nodo.env"
fi
# El indexador instalado por pasos (instalar_wazuh5.sh) escucha en la IP de la VM, no en 127.0.0.1: el servicio lo
# usa por esa IP, que figura en su certificado.
IP_INDEXADOR=$(sed -n 's/^network\.host:[[:space:]]*"\{0,1\}\([0-9.]*\)"\{0,1\}[[:space:]]*$/\1/p' /etc/wazuh-indexer/opensearch.yml 2>/dev/null | head -n1)
if [ -n "$IP_INDEXADOR" ] && [ "$IP_INDEXADOR" != 127.0.0.1 ] && ! grep -q '^SOC_INDEXER_ADMIN_URL=' "$CONF/nodo.env"; then
  printf 'SOC_INDEXER_ADMIN_URL=https://%s:9200\n' "$IP_INDEXADOR" >> "$CONF/nodo.env"
fi
chmod 0600 "$CONF"/*
for unidad in $UNIDADES; do install -o root -g root -m 0644 "$DIR/$unidad" "/etc/systemd/system/$unidad"; done
systemctl daemon-reload

if [ -f "$CONF/portal-ca.pem" ] && [ -f "$CONF/portal-firma.pub" ]; then
  systemctl enable --now soc-nodo.timer soc-nodo-snapshot.timer
  echo "Temporizadores activados. Primera vuelta: systemctl start soc-nodo.service; journalctl -u soc-nodo.service"
  echo "Primer snapshot, tras esa vuelta: systemctl start soc-nodo-snapshot.service"
else
  echo "Falta copiar del portal portal-ca.pem y portal-firma.pub en $CONF; después, repetir --aplicar."
fi
echo
echo "Llevar al portal (deploy/wazuh5/nodo/preparar_portal.sh):"
echo "  - el certificado de cliente $CONF/nodo.crt, como /etc/soc-portal/nodo-cliente.crt;"
echo "  - SOC_NODO_TOKEN_SHA256=$(tr -d '\n' < "$CONF/token" | sha256sum | cut -d' ' -f1)"
echo
echo "Guardar fuera de esta VM una copia de $CONF/copia.key (huella $(sha256sum "$CONF/copia.key" | cut -c1-16)…): sin ella"
echo "no se puede restaurar por partes la copia de la configuración de esta VM."
