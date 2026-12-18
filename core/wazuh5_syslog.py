"""Entrada Syslog de los firewalls con Wazuh 5 (M22, entrega 22.3).

El gestor de Wazuh 5 ya no recibe Syslog. Lo recibe rsyslog en el mismo puerto UDP de siempre (`SOC_RECEIVER_PORT`,
5514), así que las sedes, el DNAT y la regla de la VPN no cambian, y escribe un archivo por IP de origen
(`/var/log/remote/<IP>.log`) que lee un agente 5.x del propio servidor. Wazuh guarda la ruta en
`wazuh.protocol.location` y `wazuh5.sender` saca de ella la IP: la IP de red del emisor sigue siendo la identidad
(invariante 2), nunca el nombre que dice el mensaje.

Este módulo genera la configuración de rsyslog y la aplica (`apply`). Con Wazuh en la misma máquina lo llama el trabajo
root `sync_wazuh_sources`, igual que hoy aplica `<allowed-ips>` en Wazuh 4; con Wazuh en su propia VM (M23), el servicio
del SOC de esa VM (`core.servicio_soc`). Por eso no importa Django:
- **Lista de emisores:** solo se escribe lo que llega de una IP registrada; el resto se descarta sin crear archivos.
  Como `<allowed-ips>`, la lista solo crece: una IP no se quita al cambiar el estado de un equipo, para no perder
  registros por un error de aprovisionamiento.
- **La línea, como la recibía Wazuh 4:** fecha, equipo, programa y mensaje, con los caracteres de control escapados
  por rsyslog (un salto de línea dentro del mensaje no puede crear un segundo evento). Lo que llega en RFC 5424 se
  escribe con la cabecera clásica (`programa[pid]: mensaje`), que es la que leen los decodificadores.
- **Dos adaptaciones** que piden los decodificadores estándar de Wazuh 5 (comprobado en el laboratorio): el EVE de
  Suricata se escribe como JSON puro, sin cabecera, y el registro del filtro (filterlog) con la cabecera RFC 5424
  completa, prioridad incluida (`<134>1 fecha equipo filterlog pid - -`); sin ella el decodificador de pfSense no lo reconoce.
"""
import ipaddress
import os
import re
import shutil
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path

DIRECTORY = '/var/log/remote'
CONFIG = '/etc/rsyslog.d/60-soc-remoto.conf'
AGENT_CONFIG = Path('/var/ossec/etc/ossec.conf')  # el agente 5.x del servidor (el gestor de Wazuh 5 va en /var/wazuh-manager)
MARKER = '# soc-emisores:'
MAX_MESSAGE = 65536  # lo que admitía Wazuh 4 (OS_MAXSTR); un EVE de Suricata con HTTP o TLS pasa de los 8 KB por defecto


def sources_in(text):
    """IP ya admitidas en una configuración generada por este módulo (la línea `# soc-emisores:`)."""
    for line in (text or '').splitlines():
        if line.startswith(MARKER):
            return {str(ipaddress.ip_address(value)) for value in line[len(MARKER):].split()}
    return set()


def render(sources, port, directory=DIRECTORY, owner='syslog', group='adm'):
    """Configuración completa de rsyslog para los emisores dados (IP), en orden estable."""
    ips = sorted({str(ipaddress.ip_address(s)) for s in sources}, key=lambda ip: (ipaddress.ip_address(ip).version, ipaddress.ip_address(ip)))
    port = int(port)
    if not 0 < port < 65536:
        raise ValueError('Puerto Syslog no válido.')
    if not re.fullmatch(r'/[A-Za-z0-9_./-]+', directory) or '..' in directory:
        raise ValueError('Directorio de destino no válido.')
    for name in (owner, group):
        if not re.fullmatch(r'[a-z_][a-z0-9_-]*', name):
            raise ValueError('Usuario o grupo no válido.')
    allowed = ('if not ($fromhost-ip == [' + ', '.join(f'"{ip}"' for ip in ips) + ']) then stop') if ips else 'stop  # sin emisores registrados'
    file_options = (f'dynaFile="soc_archivo" dynaFileCacheSize="1000" fileOwner="{owner}" fileGroup="{group}" '
                    f'fileCreateMode="0640" dirCreateMode="0750" createDirs="on"')
    return f'''# Generado por el Centro SOC (core/wazuh5_syslog.py, trabajo sync_wazuh_sources). No editar a mano.
# Entrada Syslog de los firewalls para Wazuh 5: un archivo por IP de origen, que lee el agente del servidor.
{MARKER} {' '.join(ips)}
global(maxMessageSize="{MAX_MESSAGE}")
module(load="imudp")
template(name="soc_archivo" type="string" string="{directory}/%fromhost-ip%.log")
template(name="soc_linea" type="string" string="%timereported:::date-rfc3164% %hostname% %syslogtag%%msg%\\n")
template(name="soc_suricata" type="string" string="%$.soc_cuerpo%\\n")
template(name="soc_filterlog" type="string" string="<%pri%>1 %timereported:::date-rfc3339% %hostname% filterlog %procid% - - %$.soc_cuerpo%\\n")
template(name="soc_linea5424" type="string" string="%timereported:::date-rfc3164% %hostname% %$.soc_etiqueta% %$.soc_cuerpo%\\n")
ruleset(name="soc_remoto") {{
  {allowed}
  set $.soc_cuerpo = ltrim($msg);
  if $programname == "suricata" and re_match($.soc_cuerpo, "^[{{]") then {{
    action(type="omfile" template="soc_suricata" {file_options})
    stop
  }}
  if $programname == "filterlog" then {{
    action(type="omfile" template="soc_filterlog" {file_options})
    stop
  }}
  if $protocol-version == "1" then {{
    # RFC 5424: se escribe con la cabecera clásica (programa[pid]: mensaje), la que leen los decodificadores.
    if $procid == "-" then {{
      set $.soc_etiqueta = $app-name & ":";
    }} else {{
      set $.soc_etiqueta = $app-name & "[" & $procid & "]:";
    }}
    action(type="omfile" template="soc_linea5424" {file_options})
    stop
  }}
  action(type="omfile" template="soc_linea" {file_options})
  stop
}}
input(type="imudp" port="{port}" ruleset="soc_remoto")
'''


# Agente 5.x del servidor (`/var/ossec/etc/ossec.conf`). `only-future-events` en `no`: al arrancar, sigue cada archivo
# desde donde lo dejó; con el valor por defecto lo escrito mientras estaba parado se pierde (laboratorio, 17/12/2026).
AGENT_LOCALFILE = f'''<localfile>
  <location>{DIRECTORY}/*.log</location>
  <only-future-events>no</only-future-events>
  <log_format>syslog</log_format>
</localfile>
'''

# Rotación diaria. Tras renombrar, rsyslog sigue escribiendo en el archivo viejo hasta recibir HUP (el script de
# Ubuntu `rsyslog-rotate`). El agente lee lo que queda del archivo viejo y empieza el nuevo sin repetir líneas, y los
# rotados (`.log.1`, `.gz`) no coinciden con `*.log`, así que no se leen dos veces (laboratorio: 300 de 300).
LOGROTATE = f'''{DIRECTORY}/*.log {{
    su syslog adm
    daily
    rotate 14
    maxsize 1G
    missingok
    notifempty
    compress
    delaycompress
    sharedscripts
    postrotate
        /usr/lib/rsyslog/rsyslog-rotate
    endscript
}}
'''


class ApplyError(RuntimeError):
    """La configuración no se aplicó o el receptor no está listo. El mensaje es apto para mostrar (sin salida cruda)."""


def _systemctl(*args, timeout=90):
    return subprocess.run(['/usr/bin/systemctl', *args], capture_output=True, text=True, timeout=timeout)


def _write(path, data, previous_stat):
    """Sustituye el archivo de forma atómica, con el dueño y permisos anteriores (root y 0644 si no existía)."""
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=f'.{path.name}.soc-', delete=False) as handle:
        temp_path = Path(handle.name)
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    try:
        os.chown(temp_path, previous_stat.st_uid if previous_stat else 0, previous_stat.st_gid if previous_stat else 0)
        os.chmod(temp_path, (previous_stat.st_mode & 0o777) if previous_stat else 0o644)
        os.replace(temp_path, path)
    finally:
        temp_path.unlink(missing_ok=True)


def apply(sources, port):
    """Aplica los emisores en rsyslog y devuelve las IP que admite la configuración resultante.

    Como en Wazuh 4, la lista solo crece. Se valida con `rsyslogd -N1` (toda la configuración del sistema) y solo se
    reinicia rsyslog si el archivo cambia; ante cualquier fallo se restaura el anterior. El receptor queda listo solo
    si rsyslog y el agente están activos y el agente lee los archivos de los emisores; si no, `ApplyError`.
    Aplicarlo dos veces con la misma lista no cambia nada.
    """
    path = Path(CONFIG)
    old_data = path.read_bytes() if path.exists() else None
    old_stat = path.stat() if path.exists() else None
    allowed = sources_in(old_data.decode('utf-8') if old_data else '') | {str(ipaddress.ip_address(s)) for s in sources}
    desired = render(allowed, port).encode('utf-8')
    if desired != old_data:
        if old_data is not None:
            shutil.copy2(path, path.with_name(f'.{path.name}.soc-backup-{datetime.now(timezone.utc):%Y%m%d%H%M%S}'))
        try:
            _write(path, desired, old_stat)
            check = subprocess.run(['/usr/sbin/rsyslogd', '-N1'], capture_output=True, text=True, timeout=45)
            if check.returncode != 0:
                raise ApplyError('rsyslog rechazó la configuración de los emisores.')
            if _systemctl('restart', 'rsyslog').returncode != 0:
                raise ApplyError('rsyslog no inició con la configuración nueva.')
        except (OSError, subprocess.TimeoutExpired, ApplyError) as exc:
            if old_data is None:
                path.unlink(missing_ok=True)
            else:
                _write(path, old_data, old_stat)
            _systemctl('restart', 'rsyslog')
            raise ApplyError('No se pudo aplicar la configuración de rsyslog; se restauró la anterior.') from exc
    for unit, name in (('rsyslog', 'rsyslog'), ('wazuh-agent', 'El agente de Wazuh del servidor')):
        if _systemctl('is-active', unit, timeout=10).stdout.strip() != 'active':
            raise ApplyError(f'{name} no está activo; no se marca el receptor como listo.')
    agent = AGENT_CONFIG.read_text(encoding='utf-8') if AGENT_CONFIG.exists() else ''
    if f'<location>{DIRECTORY}/*.log</location>' not in agent:
        raise ApplyError('El agente del servidor no lee los archivos de los emisores (deploy/wazuh5/ingesta).')
    return sorted(sources_in(path.read_text(encoding='utf-8')))
