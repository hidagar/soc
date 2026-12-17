#!/usr/bin/env bash
# Instalador completo del Centro SOC en una VM nueva (Ubuntu 22.04 o 24.04, Debian 12).
#
#   sudo deploy/instalar_soc.sh --plan    --direccion IP [opciones]   muestra qué haría, sin cambiar nada
#   sudo deploy/instalar_soc.sh --instalar --direccion IP [opciones]  instala
#
# Opciones:
#   --direccion IP     IP de la VM en la que escucha el portal (obligatoria)
#   --dominio NOMBRE   nombre público del portal (certificado, enlaces y ALLOWED_HOSTS); sin él, la IP
#   --puerto N         puerto HTTPS del portal (por defecto 8443; el 443 lo usa el panel de Wazuh)
#   --zona ZONA        zona horaria de la instalación (IANA, por defecto Europe/Madrid; cada empresa puede cambiarla)
#   --wazuh            instala Wazuh (gestor, indexador y panel) con su asistente oficial, las reglas del SOC
#                      y el usuario de lectura del portal
#   --crowdsec         instala CrowdSec desde su repositorio oficial, sin compartir señales
#   --dns              instala Unbound para el DNS del SOC por la VPN de sedes
#   --antivirus        instala ClamAV para analizar los adjuntos de los clientes
#   --demo             instalación de demostración: datos ficticios (manage.py demo_datos --crear), nada sale hacia
#                      fuera (correo ni avisos) y sin exigir licencia. No usar para dar servicio.
#   --yes              no pide confirmación (los scripts descargados se comprueban igual)
#
# Orden: comprobaciones, Wazuh, portal (deploy/install.sh), lector del indexador, CrowdSec, DNS y antivirus. Cada
# paso usa el script del repositorio que ya existe y se puede repetir. No restaura datos ni configura firewalls de
# clientes. Las contraseñas que genera Wazuh quedan en /root/wazuh-install-files.tar (solo root) y no se muestran.
# Al terminar, el portal se prepara en /primer-arranque/ con el código de /etc/soc-portal/setup-token, y
# «Administración › Primeros pasos» dice lo que falta. Ver docs/deployment.md («Instalación completa»).
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$HERE/.." && pwd)
OS_RELEASE=${SOC_OS_RELEASE:-/etc/os-release}
MEMINFO=${SOC_MEMINFO:-/proc/meminfo}
WAZUH_VERSION=${SOC_WAZUH_VERSION:-4.14}  # la de producción; Wazuh 5 no es compatible (docs/wazuh-5.md)
LOG=${SOC_INSTALL_LOG:-/var/log/soc-instalador.log}

MODE='' ADDRESS='' DOMAIN='' PORT=8443 ZONE=Europe/Madrid WAZUH=0 CROWDSEC=0 DNS=0 ANTIVIRUS=0 DEMO=0 ASSUME_YES=0
PROBLEMS=() STEPS=()

die() { echo "ERROR: $*" >&2; exit 1; }
say() { echo "$*"; [[ "$MODE" == instalar ]] && echo "$(date -Is) $*" >> "$LOG" 2>/dev/null || true; }
confirm() {
  [[ "$ASSUME_YES" == 1 ]] && return 0
  read -r -p "$1 [escribe 'si' para continuar]: " answer
  [[ "$answer" == si ]] || die "Cancelado."
}

parse_args() {
  while (($#)); do
    case "$1" in
      --plan) MODE=plan ;;
      --instalar) MODE=instalar ;;
      --direccion) ADDRESS=${2:-}; shift ;;
      --dominio) DOMAIN=${2:-}; shift ;;
      --puerto) PORT=${2:-}; shift ;;
      --zona) ZONE=${2:-}; shift ;;
      --wazuh) WAZUH=1 ;;
      --crowdsec) CROWDSEC=1 ;;
      --dns) DNS=1 ;;
      --antivirus) ANTIVIRUS=1 ;;
      --demo) DEMO=1 ;;
      --yes) ASSUME_YES=1 ;;
      *) die "Opción desconocida: $1 (ver la cabecera de $0)" ;;
    esac
    shift
  done
  [[ -n "$MODE" ]] || die "Uso: $0 --plan | --instalar --direccion IP [--dominio NOMBRE] [--puerto N] [--wazuh] [--crowdsec] [--dns] [--antivirus] [--yes]"
  python3 -I -c 'import ipaddress,sys; ipaddress.ip_address(sys.argv[1])' "$ADDRESS" 2>/dev/null \
    || die "--direccion debe ser una IP (la de la VM)."
  [[ -z "$DOMAIN" || "$DOMAIN" =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$ ]] \
    || die "--dominio debe ser un nombre DNS en minúsculas (p. ej. soc.empresa.es)."
  [[ "$PORT" =~ ^[0-9]+$ ]] && (( PORT >= 1 && PORT <= 65535 )) || die "--puerto debe ser un puerto TCP."
  python3 -I -c 'import sys, zoneinfo; sys.exit(sys.argv[1] not in zoneinfo.available_timezones())' "$ZONE" 2>/dev/null \
    || die "--zona debe ser una zona horaria IANA (p. ej. Europe/Madrid, Atlantic/Canary, America/Bogota)."
  (( WAZUH == 0 || PORT != 443 )) || die "Con --wazuh, el 443 es del panel de Wazuh: usa otro --puerto (8443)."
}

check() {
  local id='' version='' mem_kb free_kb need_mem need_disk
  if [[ -r "$OS_RELEASE" ]]; then
    id=$(sed -n 's/^ID=//p' "$OS_RELEASE" | tr -d '"' | head -n1)  # se lee, no se ejecuta
    version=$(sed -n 's/^VERSION_ID=//p' "$OS_RELEASE" | tr -d '"' | head -n1)
  fi
  case "$id:$version" in
    ubuntu:22.04|ubuntu:24.04|debian:12) ;;
    *) PROBLEMS+=("Sistema no probado: ${id:-desconocido} ${version:-} (se esperan Ubuntu 22.04 o 24.04, o Debian 12).") ;;
  esac
  mem_kb=$(awk '/^MemTotal:/ {print $2}' "$MEMINFO" 2>/dev/null || echo 0)
  need_mem=$(( WAZUH ? 8 : 2 ))
  (( ${mem_kb:-0} >= need_mem * 1000000 )) \
    || PROBLEMS+=("Memoria: $(( ${mem_kb:-0} / 1000000 )) GB; se necesitan al menos $need_mem GB$( ((WAZUH)) && echo ' con Wazuh').")
  free_kb=$(df -Pk / 2>/dev/null | awk 'NR==2 {print $4}')
  need_disk=$(( WAZUH ? 50 : 10 ))
  (( ${free_kb:-0} >= need_disk * 1000000 )) \
    || PROBLEMS+=("Disco libre en /: $(( ${free_kb:-0} / 1000000 )) GB; se necesitan al menos $need_disk GB$( ((WAZUH)) && echo ' con Wazuh').")
  if git -c safe.directory="$ROOT" -C "$ROOT" rev-parse --git-dir >/dev/null 2>&1; then
    [[ -z "$(git -c safe.directory="$ROOT" -C "$ROOT" status --porcelain --untracked-files=no)" ]] \
      || PROBLEMS+=("El checkout $ROOT tiene cambios sin confirmar: se instala exactamente un commit.")
  fi
  if [[ -f /etc/soc-portal/portal.env ]]; then
    PROBLEMS+=("Ya hay un portal instalado (/etc/soc-portal/portal.env): para actualizarlo, deploy/update.sh.")
  fi
}

plan() {
  STEPS=("Comprobar sistema, memoria, disco y checkout")
  ((WAZUH)) && STEPS+=("Wazuh $WAZUH_VERSION: descargar su asistente oficial (packages.wazuh.com), mostrar su huella SHA-256 y ejecutarlo (-a: gestor, indexador y panel)"
                       "Reglas del SOC en el gestor: deploy/wazuh/configurar_defender.sh --reglas")
  STEPS+=("Portal: deploy/install.sh (Nginx en $ADDRESS:$PORT${DOMAIN:+, nombre $DOMAIN}, zona $ZONE, venv, entorno con claves nuevas, base de datos, servicios y código de primer arranque)")
  ((WAZUH)) && STEPS+=("Lector del indexador para el portal: deploy/wazuh/crear_lector_indexador.sh --aplicar")
  ((CROWDSEC)) && STEPS+=("CrowdSec: repositorio oficial (install.crowdsec.net, con su huella), paquete crowdsec y deploy/configurar_crowdsec_privado.sh --aplicar")
  ((DNS)) && STEPS+=("DNS del SOC: deploy/configurar_dns_soc.sh --instalar (Unbound solo en la VPN de sedes)")
  ((ANTIVIRUS)) && STEPS+=("Antivirus de adjuntos: deploy/configurar_antivirus.sh (ClamAV)")
  ((DEMO)) && STEPS+=("Demostración: SOC_PORTAL_DEMO=1 (nada sale hacia fuera) y datos ficticios con manage.py demo_datos --crear tras el primer arranque")
  STEPS+=("Resumen: dirección del portal, dónde está el código de primer arranque y qué queda en «Primeros pasos»")
}

download() {  # url destino descripción
  curl -fsSL --proto '=https' --tlsv1.2 "$1" -o "$2" || die "No se pudo descargar $3 ($1)."
  say "$3 descargado: SHA-256 $(sha256sum "$2" | cut -d' ' -f1)"
  confirm "Revisa la huella de $3 con la publicada por el fabricante. ¿Ejecutarlo?"
}

install_wazuh() {
  if [[ -f /var/ossec/etc/ossec.conf ]]; then
    say "Wazuh ya está instalado en esta VM: no se reinstala."
  else
    local work
    work=$(mktemp -d)
    download "https://packages.wazuh.com/$WAZUH_VERSION/wazuh-install.sh" "$work/wazuh-install.sh" "el asistente de Wazuh"
    (cd "$work" && bash ./wazuh-install.sh -a) >> "$LOG" 2>&1 || die "El asistente de Wazuh falló: ver $LOG."
    install -m 0600 -o root -g root "$work/wazuh-install-files.tar" /root/wazuh-install-files.tar
    rm -rf "$work"
    say "Wazuh instalado. Contraseñas generadas en /root/wazuh-install-files.tar (solo root; no se muestran)."
  fi
  "$HERE/wazuh/configurar_defender.sh" --reglas --yes
}

install_crowdsec() {
  if command -v cscli >/dev/null 2>&1; then
    say "CrowdSec ya está instalado."
  else
    local work
    work=$(mktemp -d)
    download "https://install.crowdsec.net" "$work/crowdsec-repo.sh" "el script del repositorio de CrowdSec"
    sh "$work/crowdsec-repo.sh" >> "$LOG" 2>&1 || die "No se pudo añadir el repositorio de CrowdSec: ver $LOG."
    DEBIAN_FRONTEND=noninteractive apt-get install -y crowdsec >> "$LOG" 2>&1 || die "No se pudo instalar CrowdSec: ver $LOG."
    rm -rf "$work"
  fi
  "$HERE/configurar_crowdsec_privado.sh" --aplicar --yes
}

run() {
  [[ $EUID -eq 0 ]] || die "Ejecutar con sudo."
  if ((${#PROBLEMS[@]})); then
    printf 'No se puede instalar:\n'; printf '  - %s\n' "${PROBLEMS[@]}"; exit 1
  fi
  install -m 0600 /dev/null "$LOG" 2>/dev/null || true
  confirm "Se instalará el Centro SOC en esta VM (${#STEPS[@]} pasos). ¿Continuar?"
  ((WAZUH)) && install_wazuh
  SOC_INSTALL_ADDRESS="$ADDRESS" SOC_INSTALL_PORT="$PORT" SOC_INSTALL_DOMAIN="$DOMAIN" SOC_INSTALL_DEMO="$DEMO" SOC_INSTALL_TIME_ZONE="$ZONE" \
    SOC_INSTALL_PYTHON_PACKAGE="${SOC_INSTALL_PYTHON_PACKAGE:-python3-venv}" "$HERE/install.sh" "$ROOT"
  ((WAZUH)) && "$HERE/wazuh/crear_lector_indexador.sh" --aplicar --yes
  ((CROWDSEC)) && install_crowdsec
  ((DNS)) && "$HERE/configurar_dns_soc.sh" --instalar --yes
  ((ANTIVIRUS)) && "$HERE/configurar_antivirus.sh" --yes
  summary
}

summary() {
  local origin="https://${DOMAIN:-$ADDRESS}"
  (( PORT == 443 )) || origin="$origin:$PORT"
  cat <<RESUMEN

Instalación terminada.
  1. Abre $origin/primer-arranque/ y escribe el código de primer arranque: sudo cat /etc/soc-portal/setup-token
     Crea el administrador y la marca; al entrar se configura el MFA.
  2. Sigue «Administración › Primeros pasos»: correo (SendGrid), URL de informes, copias, ancla de auditoría y
     monitor exterior.
  3. El certificado del portal es autofirmado: sustitúyelo por uno válido para ${DOMAIN:-la IP} antes de dar servicio.
RESUMEN
  ((WAZUH)) && echo "  4. Panel de Wazuh en https://$ADDRESS/ (usuario admin; contraseña en /root/wazuh-install-files.tar)."
  ((DEMO)) && cat <<DEMO
  Demostración: después del primer arranque, carga los datos ficticios (muestra las cuentas de demostración):
     sudo runuser -u socportal -- sh -c 'set -a; . /etc/soc-portal/portal.env; set +a; /opt/soc-portal-venv/bin/python /srv/soc-portal/manage.py demo_datos --crear'
DEMO
  return 0
}

parse_args "$@"
check
plan
if [[ "$MODE" == plan ]]; then
  echo "Plan de instalación:"
  for i in "${!STEPS[@]}"; do printf '  %d. %s\n' "$((i + 1))" "${STEPS[$i]}"; done
  if ((${#PROBLEMS[@]})); then
    echo "Antes de instalar hay que resolver:"; printf '  - %s\n' "${PROBLEMS[@]}"
  else
    echo "Comprobaciones: correctas."
  fi
  exit 0
fi
run
