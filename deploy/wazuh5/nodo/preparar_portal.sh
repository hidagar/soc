#!/usr/bin/env bash
# Prepara en la VM del portal el canal privado con el servicio del SOC de la VM de Wazuh (Centro SOC, M23, S.1).
#
#   sudo deploy/wazuh5/nodo/preparar_portal.sh --comprobar IP_PRIVADA_PORTAL IP_PRIVADA_WAZUH
#   sudo deploy/wazuh5/nodo/preparar_portal.sh --aplicar   IP_PRIVADA_PORTAL IP_PRIVADA_WAZUH [SHA256_DEL_TOKEN]
#
# Qué hace (pide confirmación): crea si no existen la clave Ed25519 con la que el portal firma el estado deseado
# (/etc/soc-portal/nodo-firma.key, legible por socportal) y la CA privada del canal con el certificado TLS del
# servidor privado para la IP privada del portal; instala el servidor privado de Nginx (8443, certificado de cliente
# obligatorio) cuando ya está /etc/soc-portal/nodo-cliente.crt, el certificado que muestra instalar_servicio_soc.sh;
# añade la IP privada a SOC_PORTAL_ALLOWED_HOSTS y guarda SOC_NODO_TOKEN_SHA256 si se indica; instala los trabajos que
# leen el informe del servicio (emisores, VPN y DNS) y solo activa sus temporizadores con SOC_WAZUH_REMOTO=1 (antes
# intentarían aplicar en esta máquina); apunta el lector y la proyección al indexador de la VM de Wazuh
# (SOC_INDEXER_URL y SOC_INDEXER_CA, con la CA del indexador copiada como /etc/soc-portal/indexer-ca.pem) y crea las
# credenciales del portal con su hash (manage.py nodo_credenciales); y publica /wazuh/ hacia la instancia SSO de la VM de
# Wazuh con TLS verificado contra la CA del panel copiada como /etc/soc-portal/dashboard-ca.pem (S.3; el nombre TLS es la
# IP privada de la VM salvo que se indique NOMBRE_TLS_PANEL). Nunca sustituye claves, certificados ni contraseñas.
# NO activa el modo de dos máquinas (SOC_WAZUH_REMOTO=1): eso es parte del cambio (S.5), con su ventana.
set -euo pipefail

DIR=$(cd "$(dirname "$0")" && pwd)
RAIZ=$(cd "$DIR/../../.." && pwd)
CONF=/etc/soc-portal
ENTORNO=$CONF/portal.env
SITIO=/etc/nginx/sites-available/soc-nodo
RUTAS=/etc/nginx/snippets/soc-wazuh-rutas.conf
# Trabajos del portal que leen el informe del servicio del SOC: receptor listo, estado de la VPN y DNS del SOC.
UNIDADES="deploy/soc-wazuh-sources.service deploy/soc-wazuh-sources.timer deploy/systemd/soc-vpn.service deploy/systemd/soc-vpn.timer deploy/systemd/soc-dns.service deploy/systemd/soc-dns.timer"
MODO=${1:-}
IP_PORTAL=${2:-}
IP_WAZUH=${3:-}
HUELLA=${4:-}

fallo() { echo "ERROR: $*" >&2; exit 1; }
ipv4() { [[ "$1" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; }
[ "$MODO" = --comprobar ] || [ "$MODO" = --aplicar ] || fallo "uso: $0 --comprobar | --aplicar IP_PORTAL IP_WAZUH [SHA256_TOKEN]"
if ! { ipv4 "$IP_PORTAL" && ipv4 "$IP_WAZUH"; }; then fallo "indicar las IP privadas del portal y de la VM de Wazuh"; fi
[ -z "$HUELLA" ] || [[ "$HUELLA" =~ ^[0-9a-f]{64}$ ]] || fallo "el SHA-256 del token son 64 caracteres hexadecimales"
[ "$(id -u)" -eq 0 ] || fallo "ejecutar como root"
[ -f "$ENTORNO" ] || fallo "no hay portal instalado ($ENTORNO)"

rutas() { /opt/soc-portal-venv/bin/python -I "$RAIZ/deploy/wazuh5/nodo/red.py" rutas "$IP_WAZUH" "${NOMBRE_TLS_PANEL:-$IP_WAZUH}" "$ENTORNO"; }
portal_manage() {
  # Como update.sh: portal.env con las reglas de systemd (deploy/envfile.py), nunca con `source`.
  ( eval "$(/opt/soc-portal-venv/bin/python -I "$RAIZ/deploy/envfile.py" --shell "$ENTORNO")"
    cd /srv/soc-portal && /opt/soc-portal-venv/bin/python manage.py "$@" )
}
sitio() {
  sed "s/__IP_PORTAL__/$IP_PORTAL/g; s/__IP_WAZUH__/$IP_WAZUH/g" "$RAIZ/deploy/nginx/soc-nodo.conf.example"
}
hosts() { grep '^SOC_PORTAL_ALLOWED_HOSTS=' "$ENTORNO" | cut -d= -f2-; }

pendiente=0
aviso() { echo "  - $*"; pendiente=1; }

echo "Comprobando el canal privado del portal:"
[ -f "$CONF/nodo-firma.key" ] || aviso "falta la clave de firma $CONF/nodo-firma.key"
[ -f "$CONF/nodo-ca.crt" ] || aviso "falta la CA privada del canal $CONF/nodo-ca.crt"
if [ -f "$CONF/nodo-tls.crt" ]; then
  openssl x509 -in "$CONF/nodo-tls.crt" -noout -ext subjectAltName 2>/dev/null | grep -q "IP Address:$IP_PORTAL\$" \
    || aviso "el certificado $CONF/nodo-tls.crt no es para $IP_PORTAL"
else
  aviso "falta el certificado TLS del servidor privado $CONF/nodo-tls.crt"
fi
[ -f "$CONF/nodo-cliente.crt" ] || aviso "falta $CONF/nodo-cliente.crt (el certificado que muestra instalar_servicio_soc.sh)"
sitio | cmp -s - "$SITIO" 2>/dev/null || aviso "falta o difiere el servidor privado de Nginx ($SITIO)"
[ -L /etc/nginx/sites-enabled/soc-nodo ] || aviso "el servidor privado de Nginx no está activado"
hosts | tr ',' '\n' | grep -qx "$IP_PORTAL" || aviso "SOC_PORTAL_ALLOWED_HOSTS no incluye $IP_PORTAL"
grep -q '^SOC_NODO_TOKEN_SHA256=[0-9a-f]\{64\}$' "$ENTORNO" || aviso "falta SOC_NODO_TOKEN_SHA256 en $ENTORNO"
[ -f "$CONF/indexer-ca.pem" ] || aviso "falta $CONF/indexer-ca.pem (la CA del indexador: /etc/wazuh-indexer/certs/root-ca.pem de la VM de Wazuh)"
grep -qx "SOC_INDEXER_URL=https://$IP_WAZUH:9200" "$ENTORNO" || aviso "SOC_INDEXER_URL no apunta al indexador de la VM de Wazuh (https://$IP_WAZUH:9200)"
grep -qx "SOC_INDEXER_CA=$CONF/indexer-ca.pem" "$ENTORNO" || aviso "SOC_INDEXER_CA no es $CONF/indexer-ca.pem"
portal_manage nodo_credenciales --comprobar >/dev/null 2>&1 || aviso "faltan las credenciales del portal en el indexador (manage.py nodo_credenciales)"
[ -f "$CONF/dashboard-ca.pem" ] || aviso "falta $CONF/dashboard-ca.pem (la CA del panel: /etc/wazuh-dashboard/certs/root-ca.pem de la VM de Wazuh)"
rutas 2>/dev/null | cmp -s - "$RUTAS" 2>/dev/null || aviso "las rutas /wazuh/ de Nginx no apuntan a la instancia SSO de la VM de Wazuh ($RUTAS)"
for unidad in $UNIDADES; do
  cmp -s "$RAIZ/$unidad" "/etc/systemd/system/$(basename "$unidad")" 2>/dev/null || aviso "falta o difiere $(basename "$unidad")"
done
remoto=0
grep -q '^SOC_WAZUH_REMOTO=1$' "$ENTORNO" && remoto=1
if [ "$remoto" -eq 1 ]; then
  for temporizador in soc-wazuh-sources.timer soc-vpn.timer soc-dns.timer; do
    systemctl is-enabled --quiet "$temporizador" 2>/dev/null || aviso "$temporizador no está activado"
  done
else
  echo "  (información) SOC_WAZUH_REMOTO=1 aún no está activado: se activa en el cambio (S.5), y con él los temporizadores."
fi

if [ "$MODO" = --comprobar ]; then
  [ "$pendiente" -eq 0 ] && echo "Todo preparado." || echo "Hay pasos pendientes (ver arriba)."
  exit "$pendiente"
fi

[ "$pendiente" -eq 0 ] && { echo "Nada que hacer."; exit 0; }
read -r -p "¿Preparar el canal privado (clave de firma, CA y certificado, Nginx privado y portal.env)? [s/N] " respuesta
[ "$respuesta" = s ] || [ "$respuesta" = S ] || fallo "cancelado"

umask 077
cambio_entorno=0
if [ ! -f "$CONF/nodo-firma.key" ]; then
  openssl genpkey -algorithm ed25519 -out "$CONF/nodo-firma.key"
  openssl pkey -in "$CONF/nodo-firma.key" -pubout -out "$CONF/nodo-firma.pub"
fi
chown root:socportal "$CONF/nodo-firma.key"; chmod 0640 "$CONF/nodo-firma.key"; chmod 0644 "$CONF/nodo-firma.pub"
if [ ! -f "$CONF/nodo-ca.crt" ]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 -subj "/CN=Centro SOC canal privado" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -keyout "$CONF/nodo-ca.key" -out "$CONF/nodo-ca.crt" 2>/dev/null
fi
if [ ! -f "$CONF/nodo-tls.crt" ]; then
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$IP_PORTAL" \
    -keyout "$CONF/nodo-tls.key" -out "$CONF/nodo-tls.csr" 2>/dev/null
  printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:%s\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' "$IP_PORTAL" > "$CONF/nodo-tls.ext"
  openssl x509 -req -in "$CONF/nodo-tls.csr" -CA "$CONF/nodo-ca.crt" -CAkey "$CONF/nodo-ca.key" -CAcreateserial \
    -days 1825 -extfile "$CONF/nodo-tls.ext" -out "$CONF/nodo-tls.crt" 2>/dev/null
  rm -f "$CONF/nodo-tls.csr" "$CONF/nodo-tls.ext"
fi
chmod 0644 "$CONF/nodo-ca.crt" "$CONF/nodo-tls.crt"; chmod 0600 "$CONF/nodo-ca.key" "$CONF/nodo-tls.key"
if ! hosts | tr ',' '\n' | grep -qx "$IP_PORTAL"; then
  sed -i "s/^SOC_PORTAL_ALLOWED_HOSTS=.*/&,$IP_PORTAL/" "$ENTORNO"; cambio_entorno=1
fi
if [ -n "$HUELLA" ]; then
  if grep -q '^SOC_NODO_TOKEN_SHA256=' "$ENTORNO"; then
    sed -i "s/^SOC_NODO_TOKEN_SHA256=.*/SOC_NODO_TOKEN_SHA256=$HUELLA/" "$ENTORNO"
  else
    printf 'SOC_NODO_TOKEN_SHA256=%s\n' "$HUELLA" >> "$ENTORNO"
  fi
  cambio_entorno=1
fi
for variable in "SOC_INDEXER_URL=https://$IP_WAZUH:9200" "SOC_INDEXER_CA=$CONF/indexer-ca.pem"; do
  if ! grep -qx "$variable" "$ENTORNO"; then
    nombre=${variable%%=*}
    if grep -q "^$nombre=" "$ENTORNO"; then sed -i "s#^$nombre=.*#$variable#" "$ENTORNO"; else printf '%s\n' "$variable" >> "$ENTORNO"; fi
    cambio_entorno=1
  fi
done
portal_manage nodo_credenciales --aplicar
[ "$cambio_entorno" -eq 0 ] || systemctl restart soc-portal
umask 022
for unidad in $UNIDADES; do install -o root -g root -m 0644 "$RAIZ/$unidad" "/etc/systemd/system/$(basename "$unidad")"; done
systemctl daemon-reload
if [ "$remoto" -eq 1 ]; then
  systemctl enable --now soc-wazuh-sources.timer soc-vpn.timer soc-dns.timer
else
  echo "Trabajos instalados; sus temporizadores se activan al repetir --aplicar con SOC_WAZUH_REMOTO=1."
fi
if [ -f "$CONF/dashboard-ca.pem" ]; then
  # /wazuh/ hacia la instancia SSO de la VM de Wazuh (S.3). Si Nginx no lo acepta, se vuelve a las rutas anteriores.
  chmod 0644 "$CONF/dashboard-ca.pem"
  [ -f "$RUTAS" ] && cp -p "$RUTAS" "$RUTAS.soc-backup-$(date +%Y%m%d%H%M%S)"
  rutas > "$RUTAS.tmp"
  chmod 0600 "$RUTAS.tmp"
  mv "$RUTAS.tmp" "$RUTAS"
  if ! nginx -t; then
    ultima=$(find "$(dirname "$RUTAS")" -maxdepth 1 -name "$(basename "$RUTAS").soc-backup-*" | sort | tail -1)
    if [ -n "$ultima" ]; then cp -p "$ultima" "$RUTAS"; else rm -f "$RUTAS"; fi
    fallo "Nginx rechazó las rutas /wazuh/ hacia la VM de Wazuh (ver arriba); se dejaron las anteriores"
  fi
  systemctl reload nginx
else
  echo "Falta $CONF/dashboard-ca.pem: las rutas /wazuh/ se cambian al repetir --aplicar con ella."
fi
if [ -f "$CONF/nodo-cliente.crt" ]; then
  chmod 0644 "$CONF/nodo-cliente.crt"
  umask 022
  sitio > "$SITIO"
  ln -sfn "$SITIO" /etc/nginx/sites-enabled/soc-nodo
  if ! nginx -t; then
    rm -f /etc/nginx/sites-enabled/soc-nodo  # no dejar activado un servidor que Nginx rechaza
    fallo "Nginx rechazó la configuración (ver arriba); se retiró el servidor privado"
  fi
  systemctl reload nginx
else
  echo "Falta $CONF/nodo-cliente.crt: el servidor privado de Nginx se instala al repetir --aplicar con él."
fi
echo
echo "Llevar a la VM de Wazuh, en /etc/soc-nodo/:"
echo "  - $CONF/nodo-ca.crt como portal-ca.pem;"
echo "  - $CONF/nodo-firma.pub como portal-firma.pub."
echo "La clave de firma y la de la CA no salen de esta VM."
