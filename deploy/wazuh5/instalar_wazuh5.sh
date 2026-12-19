#!/usr/bin/env bash
# Instala Wazuh 5 en la VM nueva de Wazuh (Centro SOC, M23, entrega S.5b): un solo nodo y la IP final.
#
#   sudo deploy/wazuh5/instalar_wazuh5.sh --comprobar --ip 172.20.10.20 [--nombre NOMBRE]
#   sudo deploy/wazuh5/instalar_wazuh5.sh --aplicar  --ip 172.20.10.20 [--nombre NOMBRE] [--sha256 HUELLA] [--si]
#
# Antes: Ubuntu 24.04 o 26.04 con la IP final ya configurada (la .20, en la red aislada de Proxmox hasta la ventana
# del cambio) y salida a Internet para descargar los paquetes. Pasos, cada uno solo si falta:
#  1. comprueba sistema, memoria, procesadores, disco, que la IP es de esta VM y que no hay otro Wazuh;
#  2. descarga el asistente oficial de la versión fijada y muestra su SHA-256: si no coincide con --sha256, o sin
#     --sha256 no se confirma, no lo ejecuta (Wazuh no publica la huella);
#  3. config.yml de un nodo: indexador, gestor y panel con la IP (y 127.0.0.1, para que los certificados valgan en
#     local) y el nombre opcional;
#  4. ejecuta el asistente por pasos (-g, -wi, -s, -wm, -wd). El modo «todo en uno» deja el indexador solo en
#     127.0.0.1 y los certificados sin la IP: el portal, en otra VM, no podría usarlo;
#  5. deja wazuh-install-files.tar en /home/deploy/soc-setup (root, 0600), donde lo buscan la copia de la VM y los
#     paneles, y la CA con su clave (wazuh-ca) en /etc/soc-nodo/wazuh-ca (0700), para emitir certificados después;
#  6. la cuenta de administración de la API para el servicio del SOC (/etc/soc-nodo/api-admin.json, 0600), sacada de
#     credentials.env;
#  7. el agente 5.0 del servidor desde el repositorio firmado de Wazuh (con la huella de su clave comprobada), dado de
#     alta con un token de un solo uso y una hora creado en el propio gestor; rsyslog;
#  8. la configuración de la instancia SSO del panel (deploy/wazuh5/sso), con el indexador por la IP;
#  9. retiene los paquetes y desactiva el repositorio, como en producción con 4.14.
# Nunca muestra contraseñas ni el token: quedan en el tar y en credentials.env (solo root). La salida del asistente va
# a /var/log/soc-wazuh5-instalacion.log (0600). Después, por este orden: ingesta/preparar_ingesta.sh,
# nodo/instalar_servicio_soc.sh y nodo/proteger_red.sh (docs/deployment.md, «VM de Wazuh 5 desde cero»).
set -euo pipefail

DIR=$(cd "$(dirname "$0")" && pwd)
RAIZ=${SOC_WAZUH5_RAIZ:-}                           # prefijo de rutas, solo para las pruebas
VERSION=${SOC_WAZUH5_VERSION:-5.0.0}
TRABAJO=${SOC_WAZUH5_TRABAJO:-$RAIZ/root/wazuh5-instalacion}
REGISTRO=${SOC_WAZUH5_REGISTRO:-$RAIZ/var/log/soc-wazuh5-instalacion.log}
OS_RELEASE=${SOC_OS_RELEASE:-/etc/os-release}
MEMINFO=${SOC_MEMINFO:-/proc/meminfo}
AUTHD=${SOC_WAZUH5_AUTHD:-/var/wazuh-manager/bin/wazuh-manager-authd}
SETUP=$RAIZ/home/deploy/soc-setup
CONF=$RAIZ/etc/soc-nodo
REPO=$RAIZ/etc/apt/sources.list.d/wazuh.list
LLAVERO=$RAIZ/usr/share/keyrings/wazuh.gpg
SSO=$RAIZ/etc/wazuh-dashboard/opensearch_dashboards_sso.yml
BASE=https://packages.wazuh.com/production/5.x
ASISTENTE=wazuh-install-$VERSION.sh
CLAVE_URL=https://packages.wazuh.com/key/GPG-KEY-WAZUH
CLAVE_HUELLA=0DCFCA5547B19D2A6099506096B3EE5F29111145   # la que comprueba el propio asistente 5.0
PAQUETES=(wazuh-indexer wazuh-manager wazuh-dashboard wazuh-agent)
MIN_MEM_GB=8 MIN_CPU=4 MIN_DISCO_GB=120               # mínimos de la guía rápida de Wazuh 5 (hasta 25 agentes)
DUENO=(-o root -g root)
[[ -n $RAIZ ]] && DUENO=()                             # las pruebas no son root

MODO='' IP='' NOMBRE='' HUELLA='' SI=0
fallo() { echo "ERROR: $*" >&2; exit 1; }
paso() { printf '\n== %s\n' "$*"; }

while (($#)); do
  case "$1" in
    --comprobar) MODO=comprobar ;;
    --aplicar) MODO=aplicar ;;
    --ip) IP=${2:-}; shift ;;
    --nombre) NOMBRE=${2:-}; shift ;;
    --sha256) HUELLA=${2:-}; shift ;;
    --si) SI=1 ;;
    *) fallo "opción desconocida: $1 (ver la cabecera de $0)" ;;
  esac
  shift
done
[[ -n $MODO ]] || fallo "uso: $0 --comprobar | --aplicar --ip IP [--nombre NOMBRE] [--sha256 HUELLA] [--si]"
[[ $(id -u) -eq 0 || -n $RAIZ ]] || fallo "ejecutar como root"
python3 -I -c 'import ipaddress, sys; a = ipaddress.ip_address(sys.argv[1]); sys.exit(a.version != 4 or a.is_loopback)' "$IP" 2>/dev/null \
  || fallo "--ip debe ser la IPv4 de esta VM (la que usarán el portal y las sedes), no 127.0.0.1"
[[ -z $NOMBRE || $NOMBRE =~ ^[a-z0-9]([a-z0-9.-]{0,61}[a-z0-9])?$ ]] || fallo "--nombre debe ser un nombre DNS en minúsculas"
[[ -z $HUELLA || $HUELLA =~ ^[0-9a-f]{64}$ ]] || fallo "--sha256 debe ser una huella SHA-256 en hexadecimal"
[[ $VERSION =~ ^5\.[0-9]+\.[0-9]+$ ]] || fallo "SOC_WAZUH5_VERSION debe ser una versión 5.x.y"

pendiente=0
aviso() { echo "  - $*"; pendiente=1; }
instalado() { [[ -d $RAIZ/etc/wazuh-manager || -d $RAIZ/etc/wazuh-indexer || -d $RAIZ/etc/wazuh-dashboard ]]; }

paso "Comprobaciones (Wazuh $VERSION en $IP${NOMBRE:+, $NOMBRE})"
sistema=$(sed -n 's/^ID=//p; s/^VERSION_ID=//p' "$OS_RELEASE" 2>/dev/null | tr -d '"' | paste -sd: -)
case "$sistema" in ubuntu:24.04|ubuntu:26.04) ;; *) aviso "sistema ${sistema:-desconocido}: Wazuh 5 admite Ubuntu 24.04 y 26.04" ;; esac
memoria=$(awk '/^MemTotal:/ {print int($2 / 1000000)}' "$MEMINFO" 2>/dev/null || echo 0)
(( memoria >= MIN_MEM_GB - 1 )) || aviso "memoria: ${memoria} GB; Wazuh 5 pide al menos $MIN_MEM_GB GB"
(( $(nproc) >= MIN_CPU )) || aviso "procesadores: $(nproc); Wazuh 5 pide al menos $MIN_CPU"
disco=$(df -Pk "$RAIZ/" 2>/dev/null | awk 'NR==2 {print int($4 / 1000000)}')
(( ${disco:-0} >= MIN_DISCO_GB )) || aviso "disco libre: ${disco:-0} GB; Wazuh 5 pide al menos $MIN_DISCO_GB GB (90 días de datos)"
ip -o -4 addr show 2>/dev/null | grep -q " inet $IP/" || aviso "$IP no es una dirección de esta VM: configurarla antes (red aislada hasta la ventana)"
[[ -f $RAIZ/var/ossec/etc/ossec.conf && ! -d $RAIZ/etc/wazuh-manager ]] && aviso "hay un Wazuh 4 o un agente en esta VM: la VM de Wazuh 5 debe ser nueva"
for orden in curl tar python3 gpg; do command -v "$orden" >/dev/null || aviso "falta $orden"; done
case "$VERSION" in 5.0.0|5.0.1) echo "  (información) Decidido en M22: el cambio de producción con 5.0.2 o posterior (SOC_WAZUH5_VERSION)." ;; esac
if instalado; then
  echo "  (información) Wazuh 5 ya está instalado: solo se completa lo que falte (archivos del SOC, agente, SSO, retención)."
fi

if [[ $MODO == comprobar ]]; then
  # Agentes 4.14 de los clientes (M23, S.5c): solo entran por el canal heredado (1514 y 1515) mientras esté activo.
  if [[ -f $RAIZ/etc/wazuh-manager/wazuh-manager.conf ]]; then
    heredado=$(sed -n '/<legacy>/,/<\/legacy>/s/.*<enabled>\([a-z]*\)<\/enabled>.*/\1/p' "$RAIZ/etc/wazuh-manager/wazuh-manager.conf" | head -n1)
    echo "  (información) canal heredado para agentes 4.14 (<remote><legacy><enabled>): ${heredado:-sin indicar en la configuración}"
  fi
  for f in "$SETUP/wazuh-install-files.tar" "$CONF/wazuh-ca" "$CONF/api-admin.json" "$RAIZ/var/ossec/etc/ossec.conf" "$SSO"; do
    [[ -e $f ]] || aviso "falta $f"
  done
  [[ $pendiente -eq 0 ]] && echo "Todo preparado." || echo "Hay pasos pendientes (ver arriba)."
  exit "$pendiente"
fi
[[ $pendiente -eq 0 ]] || fallo "resolver antes lo de arriba"

confirmar() {
  [[ $SI -eq 1 ]] && return 0
  read -r -p "$1 [s/N] " respuesta
  [[ $respuesta == s || $respuesta == S ]] || fallo "cancelado"
}

install -d -m 0700 "$TRABAJO" "$CONF"
install -d -m 0700 "${DUENO[@]}" "$SETUP"
install -d -m 0755 "$(dirname "$REGISTRO")"
touch "$REGISTRO"
chmod 0600 "$REGISTRO"

if ! instalado; then
  paso "Asistente oficial de Wazuh $VERSION"
  curl -fsSL --proto '=https' --tlsv1.2 "$BASE/installation-assistant/$ASISTENTE" -o "$TRABAJO/$ASISTENTE" \
    || fallo "no se pudo descargar el asistente ($BASE/installation-assistant/$ASISTENTE)"
  descargada=$(sha256sum "$TRABAJO/$ASISTENTE" | cut -d' ' -f1)
  echo "SHA-256 del asistente: $descargada"
  if [[ -n $HUELLA ]]; then
    [[ $descargada == "$HUELLA" ]] || fallo "la huella no coincide con --sha256: no se ejecuta"
  else
    confirmar "Wazuh no publica la huella: compárala con la de otra descarga (otro equipo o red). ¿Ejecutar el asistente?"
  fi
  {
    echo "nodes:"
    for grupo in indexer manager dashboard; do
      echo "  $grupo:"
      echo "    - name: $grupo"
      echo "      ip:"
      echo "        - \"$IP\""
      echo "        - \"127.0.0.1\""
      [[ -n $NOMBRE ]] && { echo "      dns:"; echo "        - \"$NOMBRE\""; }
    done
  } > "$TRABAJO/config.yml"
  confirmar "Se instalarán indexador, gestor y panel de Wazuh $VERSION en $IP (unos 15 minutos). ¿Continuar?"
  (
    cd "$TRABAJO"
    for argumentos in "-g" "-wi indexer" "-s" "-wm manager" "-wd dashboard"; do
      echo "$(date -Is) asistente $argumentos" >> "$REGISTRO"
      # shellcheck disable=SC2086  # los argumentos son fijos de esta lista
      bash "./$ASISTENTE" $argumentos -id >> "$REGISTRO" 2>&1 || fallo "el asistente falló en «$argumentos»: ver $REGISTRO"
    done
  )
  echo "Indexador, gestor y panel instalados."
fi

paso "Archivos del SOC"
if [[ ! -f $SETUP/wazuh-install-files.tar ]]; then
  [[ -f $TRABAJO/wazuh-install-files.tar ]] || fallo "no está $TRABAJO/wazuh-install-files.tar: ¿lo movió alguien?"
  install -m 0600 "${DUENO[@]}" "$TRABAJO/wazuh-install-files.tar" "$SETUP/wazuh-install-files.tar"
fi
tar -tf "$SETUP/wazuh-install-files.tar" | grep -qx 'wazuh-install-files/credentials.env' \
  || fallo "$SETUP/wazuh-install-files.tar no trae credentials.env: no es de Wazuh 5"
if [[ ! -d $CONF/wazuh-ca && -d $TRABAJO/wazuh-ca ]]; then
  cp -a "$TRABAJO/wazuh-ca" "$CONF/wazuh-ca" && chmod -R go-rwx "$CONF/wazuh-ca"
fi
echo "wazuh-install-files.tar en $SETUP; CA en $CONF/wazuh-ca (guardar una copia fuera de la VM)."
if [[ ! -f $CONF/api-admin.json ]]; then
  # La contraseña se lee del tar y se escribe en el archivo sin pasar por la línea de órdenes ni por la pantalla.
  tar -xOf "$SETUP/wazuh-install-files.tar" wazuh-install-files/credentials.env | (umask 077; python3 -I -c '
import json, sys
values = dict(line.split("=", 1) for line in sys.stdin.read().splitlines() if "=" in line and not line.startswith("#"))
password = values.get("WAZUH_MANAGER_API_PASSWORD", "").strip().strip("\x27\"")
if not password:
    sys.exit("credentials.env no trae WAZUH_MANAGER_API_PASSWORD")
json.dump({"username": "wazuh", "password": password}, open(sys.argv[1], "w"))
' "$CONF/api-admin.json") || fallo "no se pudo crear $CONF/api-admin.json"
  chmod 0600 "$CONF/api-admin.json"
  echo "Cuenta de administración de la API para el servicio del SOC: $CONF/api-admin.json (0600)."
fi

paso "Agente 5.0 del servidor y rsyslog"
if [[ ! -f $RAIZ/var/ossec/etc/ossec.conf ]]; then
  install -d -m 0755 "$(dirname "$LLAVERO")" "$(dirname "$REPO")"
  curl -fsSL --proto '=https' --tlsv1.2 "$CLAVE_URL" -o "$TRABAJO/GPG-KEY-WAZUH" || fallo "no se pudo descargar la clave de Wazuh"
  huella=$(gpg --show-keys --with-colons "$TRABAJO/GPG-KEY-WAZUH" 2>/dev/null | awk -F: '$1 == "fpr" {print $10; exit}')
  [[ $huella == "$CLAVE_HUELLA" ]] || fallo "la clave del repositorio de Wazuh no es la esperada: no se instala nada"
  gpg --dearmor < "$TRABAJO/GPG-KEY-WAZUH" > "$LLAVERO.tmp" && mv "$LLAVERO.tmp" "$LLAVERO" && chmod 0644 "$LLAVERO"
  echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] $BASE/apt/ stable main" > "$REPO"
  apt-get update -qq >> "$REGISTRO" 2>&1 || fallo "apt-get update falló: ver $REGISTRO"
  # Token de un solo uso y una hora para la IP de la VM, que está en el certificado del gestor. No se muestra.
  token=$("$AUTHD" --create-enrollment-token --address "$IP" --ttl 1h --max-uses 1 \
          --description "agente del servidor del SOC" 2>/dev/null) || true
  [[ -n $token ]] || fallo "el gestor no creó el token de alta ($AUTHD --create-enrollment-token)"
  WAZUH_ENROLLMENT_TOKEN=$token DEBIAN_FRONTEND=noninteractive \
    apt-get install -y "wazuh-agent=$VERSION-1" rsyslog >> "$REGISTRO" 2>&1 || fallo "no se pudo instalar el agente: ver $REGISTRO"
  unset token
  systemctl enable --now wazuh-agent >> "$REGISTRO" 2>&1 || fallo "el agente no arrancó: ver /var/ossec/logs/ossec.log"
  echo "Agente $VERSION del servidor dado de alta (grupo default)."
elif ! command -v rsyslogd >/dev/null; then
  DEBIAN_FRONTEND=noninteractive apt-get install -y rsyslog >> "$REGISTRO" 2>&1 || fallo "no se pudo instalar rsyslog"
fi

paso "Instancia SSO del panel"
if [[ ! -f $SSO ]]; then
  sed "s#^opensearch.hosts:.*#opensearch.hosts: https://$IP:9200#" "$DIR/sso/opensearch_dashboards_sso.yml.example" > "$SSO.tmp"
  chown root:wazuh-dashboard "$SSO.tmp" 2>/dev/null || true
  chmod 0640 "$SSO.tmp" && mv "$SSO.tmp" "$SSO"
  install -m 0644 "${DUENO[@]}" "$DIR/sso/wazuh-dashboard-sso.service" "$RAIZ/etc/systemd/system/wazuh-dashboard-sso.service"
  systemctl daemon-reload
  systemctl enable --now wazuh-dashboard-sso >> "$REGISTRO" 2>&1 || echo "  (aviso) la instancia SSO no arrancó todavía: journalctl -u wazuh-dashboard-sso"
  echo "Instancia SSO configurada (el JWT y el resto los aplica el servicio del SOC)."
fi

paso "Retención de paquetes"
apt-mark hold "${PAQUETES[@]}" >> "$REGISTRO" 2>&1 || fallo "apt-mark hold falló"
if [[ -f $REPO ]] && grep -q '^deb ' "$REPO"; then
  sed -i 's/^deb /#deb /' "$REPO"
  apt-get update -qq >> "$REGISTRO" 2>&1 || true
fi
echo "Paquetes retenidos y repositorio de Wazuh desactivado."

cat <<EOF

Wazuh $VERSION instalado en $IP. Siguiente (docs/deployment.md, «VM de Wazuh 5 desde cero»):
  1. sudo $DIR/ingesta/preparar_ingesta.sh --aplicar
  2. sudo $DIR/nodo/instalar_servicio_soc.sh --aplicar https://IP_DEL_PORTAL:8443
  3. sudo $DIR/nodo/proteger_red.sh --aplicar IP_DEL_PORTAL $IP
Guardar fuera de la VM una copia de $CONF/wazuh-ca (CA y su clave) y de $SETUP/wazuh-install-files.tar.
EOF
