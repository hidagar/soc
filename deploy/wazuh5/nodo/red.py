#!/usr/bin/env python3
"""Red entre el portal y la VM de Wazuh (Centro SOC, M23, entrega S.3). Sin Django: lo llaman los scripts de despliegue.

    red.py rutas IP_WAZUH NOMBRE_TLS ENTORNO     rutas /wazuh/ del Nginx del portal hacia la instancia SSO de la VM de
                                                 Wazuh, desde deploy/nginx/soc-wazuh-rutas.conf.example (salida estándar)
    red.py puertos IP_PORTAL                     tabla nft de la VM de Wazuh: indexador, SSO y API solo desde el portal
    red.py sso-host IP_PRIVADA ARCHIVO           configuración de la instancia SSO escuchando en la IP privada

- **Rutas:** las mismas de una sola máquina (comprobación con el portal, cabeceras de identidad siempre sustituidas), con
  el destino en la VM de Wazuh y TLS verificado contra la CA del panel copiada al portal (`dashboard-ca.pem`). La clave
  interna `SOC_WAZUH_PROXY_KEY` se lee de `portal.env` (reglas de systemd, `deploy/envfile.py`) y solo se escribe en
  el archivo de salida, nunca en la línea de órdenes ni en pantalla.
- **Puertos:** con la autenticación por proxy, quien llegue al 5602 con cabeceras de identidad entra como quiera (hasta
  el JWT de S.6). Por eso el 9200, el 5602 y el 55000 solo admiten el portal y la propia VM; el resto (Syslog, VPN,
  agentes) no cambia. Tabla propia `soc_portal`: nunca toca las reglas existentes.
"""
import importlib.util
import ipaddress
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
EXAMPLE = ROOT / 'deploy/nginx/soc-wazuh-rutas.conf.example'
PORTS = (9200, 5602, 55000)  # indexador, instancia SSO del panel y API del servidor
NAME = re.compile(r'[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?')


def _ipv4(value):
    ip = ipaddress.ip_address(value)
    if ip.version != 4 or ip.is_loopback or ip.is_unspecified or ip.is_multicast:
        raise ValueError('IP no válida.')
    return str(ip)


def _replace_once(text, pattern, replacement):
    """Sustituye exactamente una línea. Con un dato externo (la clave), `replacement` es una función: nunca un patrón."""
    new, count = re.subn(pattern, replacement, text, flags=re.M)
    if count != 1:
        raise ValueError(f'La plantilla de rutas no tiene exactamente una línea «{pattern}».')
    return new


def rutas(template, ip_wazuh, tls_name, key):
    """Rutas /wazuh/ hacia la instancia SSO de la VM de Wazuh. Solo cambian el destino y la verificación TLS."""
    ip_wazuh = _ipv4(ip_wazuh)
    if not NAME.fullmatch(tls_name):
        raise ValueError('Nombre TLS no válido.')
    if not re.fullmatch(r'[A-Za-z0-9_\-+/=.]{20,200}', key or ''):
        raise ValueError('SOC_WAZUH_PROXY_KEY no válida o ausente en portal.env.')
    text = _replace_once(template, r'^(\s*)proxy_pass https://127\.0\.0\.1:5602;$', rf'\1proxy_pass https://{ip_wazuh}:5602;')
    text = _replace_once(text, r'^(\s*)proxy_ssl_trusted_certificate .*;$', r'\1proxy_ssl_trusted_certificate /etc/soc-portal/dashboard-ca.pem;')
    text = _replace_once(text, r'^(\s*)proxy_ssl_name .*;$', rf'\1proxy_ssl_name {tls_name};')
    text = _replace_once(text, r'^(\s*)proxy_set_header X-SOC-Wazuh-Key "__SOC_WAZUH_PROXY_KEY__";$',
                         lambda match: f'{match.group(1)}proxy_set_header X-SOC-Wazuh-Key "{key}";')
    header = (f'# Generado por deploy/wazuh5/nodo/red.py (M23, S.3): /wazuh/ hacia la instancia SSO de la VM de Wazuh '
              f'({ip_wazuh}:5602), TLS verificado como {tls_name}.\n')
    return header + text


def puertos(ip_portal):
    """Tabla nft de la VM de Wazuh. Se aplica de una vez: crearla vacía, borrarla y definirla (sin reglas a medias)."""
    ip_portal = _ipv4(ip_portal)
    ports = ', '.join(str(p) for p in PORTS)
    return f'''# Centro SOC (M23, S.3): indexador, instancia SSO y API del servidor solo desde el portal ({ip_portal}) y esta VM.
# Lo genera deploy/wazuh5/nodo/red.py y lo carga soc-puertos.service. No editar a mano.
table inet soc_portal {{}}
delete table inet soc_portal
table inet soc_portal {{
  chain input {{
    type filter hook input priority -5; policy accept;
    iifname "lo" accept
    tcp dport {{ {ports} }} ip saddr {ip_portal} accept
    tcp dport {{ {ports} }} drop
  }}
}}
'''


def sso_host(text, ip_private):
    """La instancia SSO escucha solo en la IP privada (no en todas las interfaces): aunque se pierda la tabla nft, no
    queda expuesta en la red de las sedes."""
    ip_private = _ipv4(ip_private)
    return _replace_once(text, r'^server\.host:.*$', f'server.host: {ip_private}')


def _portal_key(env_file):
    spec = importlib.util.spec_from_file_location('soc_envfile', ROOT / 'deploy/envfile.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.parse(Path(env_file).read_text(encoding='utf-8')).get('SOC_WAZUH_PROXY_KEY', '')


def main(argv):
    try:
        if argv[:1] == ['rutas'] and len(argv) == 4:
            sys.stdout.write(rutas(EXAMPLE.read_text(), argv[1], argv[2], _portal_key(argv[3])))
        elif argv[:1] == ['puertos'] and len(argv) == 2:
            sys.stdout.write(puertos(argv[1]))
        elif argv[:1] == ['sso-host'] and len(argv) == 3:
            sys.stdout.write(sso_host(Path(argv[2]).read_text(), argv[1]))
        else:
            raise SystemExit(__doc__)
    except (ValueError, OSError) as exc:
        raise SystemExit(f'ERROR: {exc}') from None


if __name__ == '__main__':
    main(sys.argv[1:])
