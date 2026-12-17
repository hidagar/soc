#!/usr/bin/env bash
# Prepara la entrada Syslog de los firewalls en un servidor con Wazuh 5 (M22, entrega 22.3).
#
#   sudo deploy/wazuh5/ingesta/preparar_ingesta.sh --comprobar   # solo dice qué falta
#   sudo deploy/wazuh5/ingesta/preparar_ingesta.sh --aplicar     # lo prepara (pide confirmación)
#
# Qué hace: crea /var/log/remote (syslog:adm, 0750), instala la rotación diaria, añade al agente 5.x del servidor
# la lectura de /var/log/remote/*.log y lo reinicia. La lista de emisores de rsyslog NO la escribe este script: la
# escribe el trabajo root sync_wazuh_sources con SOC_WAZUH_VERSION=5, desde la base del portal.
# No toca el gestor, el indexador, el firewall de la VM ni el envío de las sedes. No se usa con Wazuh 4.
set -euo pipefail

DIR=$(cd "$(dirname "$0")" && pwd)
REMOTO=/var/log/remote
ROTACION=/etc/logrotate.d/soc-remoto
AGENTE=/var/ossec/etc/ossec.conf
MODO=${1:-}

fallo() { echo "ERROR: $*" >&2; exit 1; }
[ "$MODO" = --comprobar ] || [ "$MODO" = --aplicar ] || fallo "uso: $0 --comprobar | --aplicar"
[ "$(id -u)" -eq 0 ] || fallo "ejecutar como root"

pendiente=0
aviso() { echo "  - $*"; pendiente=1; }

echo "Comprobando la entrada Syslog para Wazuh 5:"
command -v rsyslogd >/dev/null || aviso "rsyslog no está instalado (apt install rsyslog)"
[ -d /etc/wazuh-manager ] || aviso "no hay gestor de Wazuh 5 (/etc/wazuh-manager): este script es solo para Wazuh 5"
[ -f "$AGENTE" ] || aviso "no hay agente 5.x en el servidor ($AGENTE); alta con 127.0.0.1 como gestor"
if [ -d "$REMOTO" ]; then
  [ "$(stat -c '%U:%G %a' "$REMOTO")" = "syslog:adm 750" ] || aviso "$REMOTO no es syslog:adm 0750"
else
  aviso "falta $REMOTO"
fi
cmp -s "$DIR/logrotate-soc-remoto" "$ROTACION" 2>/dev/null || aviso "falta o difiere la rotación $ROTACION"
grep -q "<location>$REMOTO/\*.log</location>" "$AGENTE" 2>/dev/null || aviso "el agente no lee $REMOTO/*.log"

if [ "$MODO" = --comprobar ]; then
  [ "$pendiente" -eq 0 ] && echo "Todo preparado." || echo "Hay pasos pendientes (ver arriba)."
  exit "$pendiente"
fi

[ "$pendiente" -eq 0 ] && { echo "Nada que hacer."; exit 0; }
command -v rsyslogd >/dev/null || fallo "instalar rsyslog antes"
[ -d /etc/wazuh-manager ] || fallo "no es un servidor con Wazuh 5"
[ -f "$AGENTE" ] || fallo "dar de alta antes el agente 5.x del servidor"
read -r -p "¿Preparar la entrada Syslog (directorio, rotación y lectura del agente, que se reinicia)? [s/N] " respuesta
[ "$respuesta" = s ] || [ "$respuesta" = S ] || fallo "cancelado"

install -d -o syslog -g adm -m 0750 "$REMOTO"
install -o root -g root -m 0644 "$DIR/logrotate-soc-remoto" "$ROTACION"
logrotate -d "$ROTACION" >/dev/null 2>&1 || fallo "logrotate rechaza $ROTACION"
if ! grep -q "<location>$REMOTO/\*.log</location>" "$AGENTE"; then
  cp -p "$AGENTE" "$AGENTE.soc-backup-$(date -u +%Y%m%d%H%M%S)"
  # Un bloque <ossec_config> más al final: el agente une todos los bloques del archivo.
  { echo "<ossec_config>"; sed 's/^/  /' "$DIR/agente-localfile.xml"; echo "</ossec_config>"; } >> "$AGENTE"
fi
systemctl restart wazuh-agent
sleep 3
systemctl is-active --quiet wazuh-agent || fallo "el agente no arrancó; revisar /var/ossec/logs/ossec.log (copia en $AGENTE.soc-backup-*)"
echo "Preparado. Siguiente: SOC_WAZUH_VERSION=5 en el portal; el trabajo sync_wazuh_sources escribe los emisores en rsyslog."
