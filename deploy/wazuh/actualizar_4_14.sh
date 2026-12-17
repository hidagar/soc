#!/usr/bin/env bash
# Actualiza Wazuh dentro de la rama 4.14 (indexador, gestor, panel y Filebeat) en un servidor de un solo nodo.
#
#   sudo bash deploy/wazuh/actualizar_4_14.sh --comprobar   solo comprueba y muestra el estado; no cambia nada
#   sudo bash deploy/wazuh/actualizar_4_14.sh --aplicar     actualiza, pidiendo confirmación antes de parar Wazuh
#
# Sigue la guía oficial de 4.14 con tres diferencias:
# - el indexador se consulta con el certificado de administración y su CA, sin contraseña y sin -k;
# - para el motor HTTPS privado del SOC, que usa el wazuh-analysisd que se sustituye, y al final sincroniza su perfil
#   (reglas, internal_options y binarios copiados) con install_https_engine.sh y comprueba que arranca;
# - no toca la seguridad del indexador sin comprobar antes que la copia contiene todos los usuarios, roles y
#   asignaciones actuales (el lector del SOC se crea por la API y solo vive en el índice de seguridad).
# Los archivos de configuración se conservan (no se sustituyen por los del paquete). Nunca actualiza a Wazuh 5,
# que no es compatible con el Centro SOC (docs/wazuh-5.md). Ante un fallo con Wazuh parado, intenta arrancarlo.
set -euo pipefail

VERSION=${SOC_WAZUH_OBJETIVO:-4.14.11-1}
RAIZ=${SOC_WAZUH_RAIZ:-}                      # prefijo de rutas, solo para las pruebas
ESPERA=${SOC_WAZUH_ESPERA:-5}                 # segundos entre comprobaciones del indexador
CERTS=$RAIZ/etc/wazuh-indexer/certs
URL=${SOC_INDEXER_ADMIN_URL:-https://127.0.0.1:9200}
SEGURIDAD=$RAIZ/etc/wazuh-indexer/opensearch-security
INIT=${SOC_WAZUH_SECURITY_INIT:-/usr/share/wazuh-indexer/bin/indexer-security-init.sh}
CONTROL=${SOC_WAZUH_CONTROL:-/var/ossec/bin/wazuh-control}
REPO=$RAIZ/etc/apt/sources.list.d/wazuh.list
TRABAJO=${SOC_WAZUH_TRABAJO:-/root/wazuh-${VERSION%-*}}
BLOQUEO=${SOC_WAZUH_BLOQUEO:-/run/soc-actualizar-wazuh.lock}
MINIMO_GB=${SOC_WAZUH_MINIMO_GB:-5}
PAQUETES=(wazuh-indexer wazuh-manager wazuh-dashboard)
SERVICIOS=(wazuh-indexer wazuh-manager filebeat wazuh-dashboard)
MOTOR=(soc-wazuh-https-db.service soc-wazuh-https.service soc-https-delivery.timer)
FILEBEAT_MODULO=https://packages.wazuh.com/4.x/filebeat/wazuh-filebeat-0.5.tar.gz
PLANTILLA=https://raw.githubusercontent.com/wazuh/wazuh/v${VERSION%-*}/extensions/elasticsearch/7.x/wazuh-template.json

FASE=inicio
AVISOS=()
REPO_ACTIVADO=0
MOTOR_ACTIVO=()

die() { echo "ERROR: $*" >&2; exit 1; }
paso() { printf '\n== %s\n' "$*"; }
idx() { curl -sS --fail-with-body --cert "$CERTS/admin.pem" --key "$CERTS/admin-key.pem" --cacert "$CERTS/root-ca.pem" "$URL$1" "${@:2}"; }
instalada() { dpkg-query -W -f='${Version}' "$1" 2>/dev/null || echo "no instalado"; }

# «green 0»: estado del clúster y fragmentos sin asignar.
estado_cluster() {
  idx /_cluster/health | python3 -c 'import json, sys; d = json.load(sys.stdin); print(d["status"], d["unassigned_shards"])'
}

esperar_indexador() {
  local minimo=$1 estado intento
  for intento in $(seq 1 60); do
    if estado=$(estado_cluster 2>/dev/null); then
      case "$minimo:${estado%% *}" in
        green:green|yellow:green|yellow:yellow) echo "Indexador: $estado"; return 0 ;;
      esac
    fi
    if [[ $intento -eq 1 ]]; then echo "Esperando al indexador (hasta $((60 * ESPERA)) s)…"; fi
    sleep "$ESPERA"
  done
  echo "El indexador no llega a «$minimo». Último estado: ${estado:-sin respuesta}." >&2
  return 1
}

# Usuarios, roles y asignaciones que hay ahora en el índice de seguridad, como «archivo:nombre». Los estáticos vienen
# del propio plugin y no van en la copia en archivos.
objetos_seguridad() {
  local tipo archivo
  for tipo in internalusers:internal_users.yml roles:roles.yml rolesmapping:roles_mapping.yml; do
    archivo=${tipo#*:}
    idx "/_plugins/_security/api/${tipo%%:*}" | python3 -c '
import json, sys
for name, item in sorted(json.load(sys.stdin).items()):
    if not (isinstance(item, dict) and item.get("static")):
        print(sys.argv[1] + ":" + name)' "$archivo"
  done
}

# Cada objeto del índice debe estar en la copia en archivos que aplicará indexer-security-init.sh.
copia_completa() {
  local faltan=0 objeto archivo nombre
  while IFS= read -r objeto; do
    archivo=${objeto%%:*}; nombre=${objeto#*:}
    if ! python3 -c '
import sys
name, path = sys.argv[1], sys.argv[2]
keys = {line.split(":", 1)[0].strip().strip(chr(34)).strip(chr(39)) for line in open(path, encoding="utf-8")
        if line[:1] not in " \t#-\n" and ":" in line}
sys.exit(0 if name in keys else 1)' "$nombre" "$SEGURIDAD/$archivo" 2>/dev/null; then
      echo "Falta en la copia: $archivo → $nombre" >&2
      faltan=1
    fi
  done < "$1"
  return $faltan
}

repo_desactivar() {
  if [[ $REPO_ACTIVADO -eq 1 && -f $REPO ]]; then
    sed -i 's/^deb /#deb /' "$REPO"
    apt-get update -qq || true
    REPO_ACTIVADO=0
    echo "Repositorio de Wazuh desactivado otra vez."
  fi
}

arrancar_todo() {
  systemctl start wazuh-indexer || true
  esperar_indexador yellow || true
  systemctl start wazuh-manager filebeat wazuh-dashboard || true
  local unidad
  for unidad in "${MOTOR_ACTIVO[@]}"; do systemctl start "$unidad" || true; done
}

# El motor privado copia del gestor reglas, internal_options.conf y wazuh-db (prepare_https_engine.py): tras actualizar
# el gestor hay que volver a prepararlo, o wazuh-analysisd no arranca y la entrega se detiene sin perder mensajes.
sincronizar_motor() {
  if [[ -n ${SOC_WAZUH_MOTOR_SINCRONIZAR:-} ]]; then "$SOC_WAZUH_MOTOR_SINCRONIZAR"; return; fi
  (
    cd /srv/soc-portal
    eval "$(/opt/soc-portal-venv/bin/python -I deploy/envfile.py --shell /etc/soc-portal/portal.env)"
    bash deploy/wazuh/install_https_engine.sh
  )
}

al_salir() {
  local codigo=$?
  trap - EXIT
  set +e
  if [[ $codigo -ne 0 ]]; then
    case $FASE in
      motor-parado)
        echo "Se detiene antes de parar Wazuh. Se vuelve a arrancar el motor HTTPS del SOC." >&2
        for unidad in "${MOTOR_ACTIVO[@]}"; do systemctl start "$unidad"; done ;;
      wazuh-parado|actualizando)
        echo "Se detiene con Wazuh parado o a medias. Se intenta arrancar todo para no perder registros." >&2
        arrancar_todo
        systemctl is-active "${SERVICIOS[@]}" "${MOTOR[@]}" >&2
        echo "Versiones: $(for p in "${PAQUETES[@]}"; do printf '%s %s  ' "$p" "$(instalada "$p")"; done)" >&2
        echo "Si algo no arranca, restaurar el snapshot de la VM. Copias en $TRABAJO." >&2 ;;
    esac
  fi
  repo_desactivar
  exit $codigo
}

comprobar() {
  local bien=1 servicio paquete estado libre
  paso "Versiones (objetivo $VERSION)"
  for paquete in "${PAQUETES[@]}"; do echo "$paquete: $(instalada "$paquete")"; done
  if [[ -x $CONTROL ]]; then "$CONTROL" info | sed -n 1,2p; fi
  paso "Servicios"
  for servicio in "${SERVICIOS[@]}" "${MOTOR[@]}"; do
    estado=$(systemctl is-active "$servicio" 2>/dev/null || true)
    echo "$servicio: $estado"
    if [[ " ${SERVICIOS[*]} " == *" $servicio "* && $estado != active ]]; then bien=0; fi
  done
  paso "Indexador"
  if estado=$(estado_cluster 2>&1); then echo "Clúster: $estado"; else echo "Sin respuesta: $estado"; bien=0; fi
  if objetos_seguridad > "$1" 2>/dev/null; then
    echo "Seguridad: $(grep -c . "$1") usuarios, roles y asignaciones. Del SOC: $(grep -o ':soc_[a-z_]*' "$1" | tr -d : | sort -u | tr '\n' ' ')"
  else
    echo "No se pudo leer la seguridad del indexador con el certificado de administración."; bien=0
  fi
  paso "Repositorio"
  if [[ -f $REPO ]]; then cat "$REPO"; else echo "No existe $REPO"; bien=0; fi
  libre=$(df -Pk "${RAIZ:-/}" | awk 'NR == 2 {print int($4 / 1048576)}')
  echo "Espacio libre: ${libre} GB"
  [[ $libre -ge $MINIMO_GB ]] || { echo "Hacen falta al menos $MINIMO_GB GB libres."; bien=0; }
  return $((1 - bien))
}

main() {
  local modo=${1:-}
  [[ $modo == --comprobar || $modo == --aplicar ]] || die "Uso: $0 --comprobar | --aplicar"
  [[ $VERSION =~ ^4\.14\.[0-9]+-[0-9]+$ ]] || die "Solo actualiza dentro de 4.14 (objetivo: $VERSION). Wazuh 5 no es compatible: docs/wazuh-5.md."
  [[ $EUID -eq 0 || -n ${SOC_WAZUH_PRUEBA:-} ]] || die "Ejecutar como root (sudo)."
  local antes
  antes=$(mktemp)

  if [[ $modo == --comprobar ]]; then
    if comprobar "$antes"; then rm -f "$antes"; echo; echo "Listo para --aplicar."; return 0; fi
    rm -f "$antes"; echo; die "Hay que resolver lo anterior antes de actualizar."
  fi

  exec 9>"$BLOQUEO"
  flock -n 9 || die "Ya hay una actualización en marcha."
  mkdir -p "$TRABAJO"
  exec > >(tee -a "$TRABAJO/registro-$(date +%Y%m%d-%H%M%S).log") 2>&1
  trap al_salir EXIT

  comprobar "$antes" || die "Hay que resolver lo anterior antes de actualizar."
  local pendientes=0 paquete
  for paquete in "${PAQUETES[@]}"; do [[ $(instalada "$paquete") == "$VERSION" ]] || pendientes=1; done
  if [[ $pendientes -eq 0 ]]; then echo; echo "Ya está todo en $VERSION. No hay nada que hacer."; return 0; fi
  local inicial
  inicial=$(estado_cluster); inicial=${inicial%% *}
  [[ $inicial == green || $inicial == yellow ]] || die "El clúster está en «$inicial». Resolverlo antes de actualizar."

  cat <<EOF

Se va a actualizar Wazuh a $VERSION. Wazuh estará parado entre 15 y 30 minutos: no entran registros.
Antes de seguir, comprobar:
  - snapshot de la VM hecho (es la única vuelta atrás del indexador);
  - copia del SOC verificada hoy en «Copias y recuperación».
EOF
  local respuesta
  read -r -p "Escribe ACTUALIZAR para continuar: " respuesta
  [[ $respuesta == ACTUALIZAR ]] || die "Cancelado. No se ha cambiado nada."

  paso "Copias de la configuración en $TRABAJO"
  cp -a "$RAIZ/etc/wazuh-indexer/jvm.options" "$TRABAJO/jvm.options.old"
  cp -a "$RAIZ/etc/wazuh-dashboard/opensearch_dashboards.yml" "$TRABAJO/opensearch_dashboards.yml.old"
  cp -a "$RAIZ/etc/filebeat/filebeat.yml" "$TRABAJO/filebeat.yml.old"
  rm -rf "$TRABAJO/filebeat-module-wazuh.old"
  cp -a "$RAIZ/usr/share/filebeat/module/wazuh" "$TRABAJO/filebeat-module-wazuh.old"
  tar czf "$TRABAJO/ossec-etc.tgz" -C "${RAIZ:-/}" var/ossec/etc
  tar czf "$TRABAJO/opensearch-security-archivos.tgz" -C "$(dirname "$SEGURIDAD")" "$(basename "$SEGURIDAD")"

  paso "Repositorio de Wazuh y versión $VERSION"
  if grep -q '^#deb ' "$REPO"; then sed -i 's/^#deb /deb /' "$REPO"; REPO_ACTIVADO=1; fi
  grep -q '^deb ' "$REPO" || die "El repositorio de Wazuh no tiene ninguna línea deb."
  grep -q 'packages.wazuh.com/4.x/' "$REPO" || die "El repositorio no es el de 4.x de Wazuh: no se sigue."
  REPO_ACTIVADO=1
  apt-get update -qq
  for paquete in "${PAQUETES[@]}"; do
    apt-cache madison "$paquete" | awk '{print $3}' | grep -x "$VERSION" >/dev/null || die "$paquete $VERSION no está en el repositorio."
  done
  echo "Disponible."

  paso "Copia de la seguridad del indexador"
  "$INIT" --options "-backup $SEGURIDAD -icl -nhnv"
  copia_completa "$antes" || die "La copia de la seguridad no contiene todo lo que hay en el indexador. No se ha parado nada."
  echo "La copia contiene los $(grep -c . "$antes") usuarios, roles y asignaciones."

  paso "Parar el motor HTTPS del SOC"
  local unidad
  for unidad in "${MOTOR[@]}"; do
    if systemctl is-active --quiet "$unidad"; then MOTOR_ACTIVO+=("$unidad"); fi
  done
  FASE=motor-parado
  if [[ ${#MOTOR_ACTIVO[@]} -gt 0 ]]; then systemctl stop "${MOTOR_ACTIVO[@]}"; echo "Parado: ${MOTOR_ACTIVO[*]}"; else echo "No estaba activo."; fi

  paso "Parar Wazuh"
  idx /_cluster/settings -X PUT -H 'Content-Type: application/json' -d '{"persistent":{"cluster.routing.allocation.enable":"primaries"}}' >/dev/null
  idx /_flush -X POST >/dev/null
  FASE=wazuh-parado
  systemctl stop filebeat wazuh-dashboard wazuh-manager
  systemctl stop wazuh-indexer
  echo "Parado."

  FASE=actualizando
  local instalar=(apt-get install -y --allow-change-held-packages -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold)

  paso "Indexador"
  DEBIAN_FRONTEND=noninteractive "${instalar[@]}" "wazuh-indexer=$VERSION"
  systemctl daemon-reload
  systemctl enable wazuh-indexer
  systemctl start wazuh-indexer
  esperar_indexador yellow || die "El indexador nuevo no responde."
  "$INIT"
  local despues
  despues=$(mktemp)
  objetos_seguridad > "$despues"
  if ! diff -q "$antes" "$despues" >/dev/null; then
    diff "$antes" "$despues" >&2 || true
    rm -f "$despues"
    die "La seguridad del indexador no coincide con la de antes."
  fi
  rm -f "$despues" "$antes"
  echo "Seguridad igual que antes."
  idx /_cluster/settings -X PUT -H 'Content-Type: application/json' -d '{"persistent":{"cluster.routing.allocation.enable":"all"}}' >/dev/null
  esperar_indexador "$inicial" || die "El clúster no vuelve a «$inicial»."

  paso "Gestor"
  DEBIAN_FRONTEND=noninteractive "${instalar[@]}" "wazuh-manager=$VERSION"
  systemctl daemon-reload
  systemctl enable wazuh-manager
  systemctl start wazuh-manager
  "$CONTROL" info | grep -x "WAZUH_VERSION=\"v${VERSION%-*}\"" || die "El gestor no indica la versión ${VERSION%-*}."

  paso "Filebeat: módulo y plantilla"
  curl -sSf -o "$TRABAJO/wazuh-filebeat.tar.gz" "$FILEBEAT_MODULO"
  tar -xzf "$TRABAJO/wazuh-filebeat.tar.gz" -C "$RAIZ/usr/share/filebeat/module"
  curl -sSf -o "$RAIZ/etc/filebeat/wazuh-template.json" "$PLANTILLA"
  chmod go+r "$RAIZ/etc/filebeat/wazuh-template.json"
  systemctl start filebeat
  filebeat setup --pipelines
  filebeat setup --index-management -E output.logstash.enabled=false
  filebeat test output

  paso "Panel"
  DEBIAN_FRONTEND=noninteractive "${instalar[@]}" "wazuh-dashboard=$VERSION"
  systemctl daemon-reload
  systemctl enable wazuh-dashboard
  systemctl start wazuh-dashboard

  paso "Motor HTTPS del SOC"
  FASE=fin
  if [[ ${#MOTOR_ACTIVO[@]} -gt 0 ]]; then
    if sincronizar_motor; then echo "Perfil del motor sincronizado con el gestor $VERSION."; else AVISOS+=("No se pudo sincronizar el perfil del motor HTTPS (install_https_engine.sh)."); fi
    for unidad in "${MOTOR_ACTIVO[@]}"; do systemctl start "$unidad" || true; done
    sleep "$((ESPERA * 2))"
    for unidad in "${MOTOR_ACTIVO[@]}"; do
      estado=$(systemctl is-active "$unidad" 2>/dev/null || true)
      [[ $estado == active ]] || AVISOS+=("$unidad está «$estado»: ver journalctl -u $unidad -n 30 --no-pager.")
    done
    echo "Arrancado: ${MOTOR_ACTIVO[*]}"
  else
    echo "No estaba activo antes; se deja igual. Antes de usarlo, sincronizar su perfil: deploy/wazuh/install_https_engine.sh."
  fi

  paso "Bloquear actualizaciones de Wazuh"
  repo_desactivar
  apt-mark hold "${PAQUETES[@]}" filebeat

  paso "Resultado"
  for paquete in "${PAQUETES[@]}"; do echo "$paquete: $(instalada "$paquete")"; done
  systemctl is-active "${SERVICIOS[@]}" "${MOTOR_ACTIVO[@]}" || true
  echo "Clúster: $(estado_cluster)"
  local nuevos estado
  nuevos=$(find "$RAIZ/etc/wazuh-indexer" "$RAIZ/etc/wazuh-dashboard" "$RAIZ/etc/filebeat" "$RAIZ/var/ossec/etc" -name '*.dpkg-dist' 2>/dev/null || true)
  if [[ -n $nuevos ]]; then
    echo "Configuración nueva de los paquetes, sin aplicar (se conserva la vuestra); revisar con diff:"
    echo "$nuevos"
  fi
  cat <<EOF

Hecho. Comprobar ahora:
  - en el portal, «Salud del SOC» sin avisos nuevos en unos 15 minutos y detecciones nuevas de los firewalls;
  - los paneles de Wazuh con el inicio de sesión del SOC;
  - sudo deploy/wazuh/crear_lector_indexador.sh --ver y sudo deploy/wazuh/permitir_vulnerabilidades.sh --ver.
Registro y copias en $TRABAJO.
EOF
  if [[ ${#AVISOS[@]} -gt 0 ]]; then
    echo
    echo "ATENCIÓN: Wazuh está actualizado, pero falta esto:"
    printf '  - %s\n' "${AVISOS[@]}"
    exit 1
  fi
}

main "$@"
