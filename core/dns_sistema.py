"""Unbound del DNS del SOC, sin Django (M23, S.1): lo que se escribe y se lee en la máquina que tiene la VPN de sedes.

Lo usan `core.dns_resolver` con todo en una máquina y el servicio del SOC de la VM de Wazuh (`core.servicio_soc`)
con dos. La decisión de qué zonas y qué sedes (listas de Q-Feeds, freno, sedes activas) sigue en el portal; aquí
solo se genera el texto, se aplica con comandos fijos (`unbound-checkconf`, `unbound-control`, `journalctl`) y se
cuenta lo bloqueado. Ver `core/dns_resolver.py`.
"""
import os
import re
import subprocess
from pathlib import Path

ADDRESS = '10.255.251.1'
CONF_DIR = Path(os.environ.get('SOC_DNS_CONF_DIR', '/etc/unbound/unbound.conf.d'))
ZONE_DIR = Path(os.environ.get('SOC_DNS_ZONE_DIR', '/var/lib/unbound/soc'))
BASE = 'soc-base.conf'  # la escribe deploy/configurar_dns_soc.sh: interfaz, controles de acceso y registro
OWN = 'soc-qfeeds.conf'
TTL = 300
ZONE_NAME = re.compile(r'soc-c[1-9][0-9]{0,9}')
# Dominio de una lista: etiquetas LDH (y «_», que aparece en listas reales) en minúsculas, sin comodines ni punto final.
DOMAIN = re.compile(r'(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?')


def configured(conf_dir=None):
    """Unbound del SOC instalado (`deploy/configurar_dns_soc.sh`). Sin él no se escribe nada."""
    return ((conf_dir or CONF_DIR) / BASE).exists()


def zone_text(name, domains):
    """Zona RPZ: cada dominio de la lista responde NXDOMAIN (`CNAME .`). Nombres relativos al origen de la zona."""
    lines = [f'$ORIGIN {name}.', f'$TTL {TTL}', f'@ IN SOA localhost. soc.localhost. 1 3600 600 86400 {TTL}', '@ IN NS localhost.']
    lines += [f'{domain} CNAME .' for domain in domains]
    return '\n'.join(lines) + '\n'


def conf_text(entries):
    """Configuración propia del SOC para Unbound: etiqueta por cliente, acceso de sus sedes y su zona RPZ."""
    if not entries:
        return '# DNS del SOC: ningún cliente activado. Lo genera operate_soc dns; no editar a mano.\n'
    tags = ' '.join(name for name, _, _ in entries)
    lines = ['# DNS del SOC. Lo genera operate_soc dns; no editar a mano.', 'server:', f'    define-tag: "{tags}"']
    for name, peers, _ in entries:
        for address in peers:
            lines += [f'    access-control: {address}/32 allow', f'    access-control-tag: {address}/32 "{name}"']
    for name, _, path in entries:
        lines += ['', 'rpz:', f'    name: {name}', f'    zonefile: {path}', f'    tags: "{name}"', '    rpz-log: yes',
                  f'    rpz-log-name: "{name}"']
    return '\n'.join(lines) + '\n'


def _run(args, timeout=60, **kwargs):
    return subprocess.run(args, check=True, capture_output=True, text=True, timeout=timeout, **kwargs)


def _write(path, text):
    tmp = path.with_name(path.name + '.tmp')
    tmp.write_text(text)
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


def apply(conf, zones, conf_dir=None, zone_dir=None):
    """Escribe zonas y configuración, las comprueba y recarga Unbound. Si la comprobación falla, restaura."""
    conf_dir, zone_dir = conf_dir or CONF_DIR, zone_dir or ZONE_DIR
    zone_dir.mkdir(parents=True, exist_ok=True)
    own = conf_dir / OWN
    previous = {path: path.read_text() for path in [own, *zone_dir.glob('soc-c*.rpz')] if path.exists()}
    try:
        for path, text in zones.items():
            _write(path, text)
        _write(own, conf)
        _run(['unbound-checkconf'])
    except (OSError, subprocess.SubprocessError):
        for path in [own, *zones]:
            if path in previous:
                _write(path, previous[path])
            else:
                path.unlink(missing_ok=True)
        raise
    for path in zone_dir.glob('soc-c*.rpz'):
        if path not in zones:
            path.unlink(missing_ok=True)  # cliente desactivado: su zona ya no está en la configuración
    _run(['unbound-control', 'reload'])


def count_blocked(lines, names):
    """Consultas bloqueadas por zona en líneas del diario de Unbound (`rpz: applied [soc-cN] …`).

    `_rpz_other` cuenta líneas de RPZ que no encajan con ese formato: si hay bloqueos que no se reconocen,
    el formato del diario no es el esperado y la página del cliente lo avisa (no se inventa un cero).
    """
    counts = {name: 0 for name in names}
    other = 0
    for line in lines:
        if 'rpz:' not in line:
            continue
        if 'rpz: applied' in line and any(f'[{name}]' in line for name in names):
            counts[next(name for name in names if f'[{name}]' in line)] += 1
        elif 'soc-c' in line:
            other += 1
    counts['_rpz_other'] = other
    return counts


def unbound_health(zones):
    """(Unbound responde, zonas RPZ cargadas o None si no se pueden listar) con comandos fijos de unbound-control."""
    try:
        _run(['unbound-control', 'status'], timeout=15)
    except (OSError, subprocess.SubprocessError):
        return False, None
    try:
        output = _run(['unbound-control', 'list_auth_zones'], timeout=15).stdout
    except (OSError, subprocess.SubprocessError):
        return True, None
    loaded = sorted({line.split()[0].rstrip('.') for line in output.splitlines() if line.strip().startswith('soc-c')})
    return True, loaded


def read_journal(cursor):
    """(líneas, cursor nuevo) del diario de Unbound desde el cursor. Excepción si la lectura no termina."""
    args = ['journalctl', '-u', 'unbound', '-o', 'cat', '--no-pager', '-q', '--show-cursor']
    args += ['--after-cursor', cursor] if cursor else ['--since', '-15min']
    output = _run(args, timeout=120).stdout.splitlines()
    new = cursor
    if output and output[-1].startswith('-- cursor: '):
        new = output.pop()[len('-- cursor: '):].strip()
    return output, new
