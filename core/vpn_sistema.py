"""WireGuard y nftables de la VPN de sedes, sin Django (M23, S.1): lo que se aplica en la máquina que la termina.

Lo usan `core.vpn` con todo en una máquina y el servicio del SOC de la VM de Wazuh (`core.servicio_soc`) con dos.
Qué pares hay (sedes activas, claves cifradas en la base del portal) lo decide el portal; aquí solo se valida y se
aplica con comandos fijos (`wg syncconf`, `ip route`, `nft` en su propia tabla) y se leen los handshakes y el tráfico.
Las claves precompartidas solo se escriben en un archivo temporal 0600 que se borra al terminar: nunca en registros.
"""
import base64
import binascii
import ipaddress
import os
import subprocess
from pathlib import Path

SERVER = '10.255.251.1'
NETWORK = ipaddress.ip_network('10.255.251.0/24')
INTERFACE = 'wg-soc'
LISTEN_PORT = 51820
SERVER_KEY = Path('/etc/wireguard/wg-soc.key')
RUNTIME = Path('/etc/wireguard/.soc-runtime.conf')


def valid_key(value):
    """Clave WireGuard en base64 (32 bytes), sin espacios ni saltos que pudieran añadir líneas al archivo."""
    try:
        return isinstance(value, str) and len(value) == 44 and len(base64.b64decode(value, validate=True)) == 32
    except (ValueError, binascii.Error):
        return False


def valid_address(value):
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return ip.version == 4 and ip in NETWORK and str(ip) not in (SERVER, str(NETWORK.network_address), str(NETWORK.broadcast_address))


def server_key(path=None):
    key = (path or SERVER_KEY).read_text().strip()
    if not valid_key(key):
        raise ValueError('Clave de servidor no válida.')
    return key


def public_key(private_key):
    """Clave pública del servidor: la que llevan las configuraciones de las sedes."""
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    key = X25519PrivateKey.from_private_bytes(base64.b64decode(private_key))
    return base64.b64encode(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()


def dns_rules(dns_peers):
    """DNS del SOC: solo las sedes de clientes que lo tienen activado (core.dns_resolver). Sin ninguna, nada cambia."""
    peers = [p for p in dns_peers if valid_address(p)]
    if not peers:
        return ''
    addresses = ', '.join(peers)
    return ''.join('\n        iifname "wg-soc" ip saddr { ' + addresses + ' } ip daddr 10.255.251.1 ' + proto + ' dport 53 accept'
                   for proto in ('udp', 'tcp'))


def nft_rules(port, dns_peers):
    """Tabla propia `soc_wg`: por la VPN solo Syslog, ping y, para las sedes con DNS del SOC, el 53. Nada se reenvía."""
    return '''table inet soc_wg {
      chain input { type filter hook input priority -10; policy accept;
        iifname "wg-soc" ip daddr 10.255.251.1 udp dport {PORT} accept
        iifname "wg-soc" ip daddr 10.255.251.1 icmp type echo-request accept{DNS}
        iifname "wg-soc" drop
      }
      chain forward { type filter hook forward priority -10; policy accept;
        iifname "wg-soc" drop
        oifname "wg-soc" drop
      }
    }'''.replace('{PORT}', str(int(port))).replace('{DNS}', dns_rules(dns_peers))


def apply(peers, port, dns_peers, removed=(), key_path=None):
    """Aplica los pares [(clave pública, precompartida, dirección)] y las reglas. Aplicarlo dos veces no cambia nada.

    Valida todo antes de tocar nada. Solo cambia la interfaz `wg-soc`, sus rutas /32 y la tabla nft `soc_wg`
    (comprobada con `nft --check` antes de sustituirla); nunca las reglas perimetrales existentes.
    """
    for public, shared, address in peers:
        if not valid_key(public) or not valid_key(shared):
            raise ValueError('Clave de par no válida.')
        if not valid_address(address):
            raise ValueError('Dirección no válida.')
    lines = ['[Interface]', 'PrivateKey = ' + server_key(key_path), f'ListenPort = {LISTEN_PORT}']
    for public, shared, address in peers:
        lines += ['', '[Peer]', 'PublicKey = ' + public, 'PresharedKey = ' + shared, 'AllowedIPs = ' + address + '/32']
    runtime = RUNTIME
    fd = os.open(runtime, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as stream:
        stream.write('\n'.join(lines) + '\n')
    try:
        subprocess.run(['wg', 'syncconf', INTERFACE, str(runtime)], check=True, capture_output=True, timeout=15)
    finally:
        runtime.unlink(missing_ok=True)
    for _, _, address in peers:
        subprocess.run(['ip', 'route', 'replace', address + '/32', 'dev', INTERFACE], check=True, capture_output=True, timeout=5)
    active = {address for _, _, address in peers}
    for address in removed:
        if valid_address(address) and address not in active:
            subprocess.run(['ip', 'route', 'del', address + '/32', 'dev', INTERFACE], capture_output=True, timeout=5)
    rules = nft_rules(port, dns_peers)
    exists = subprocess.run(['nft', 'list', 'table', 'inet', 'soc_wg'], capture_output=True, timeout=5).returncode == 0
    script = ('delete table inet soc_wg\n' if exists else '') + rules
    subprocess.run(['nft', '--check', '-f', '-'], input=script, text=True, check=True, capture_output=True, timeout=5)
    subprocess.run(['nft', '-f', '-'], input=script, text=True, check=True, capture_output=True, timeout=5)


def read_status():
    """({clave pública: último handshake en segundos epoch}, {clave pública: (recibidos, enviados)}) de `wg show`."""
    result = subprocess.run(['wg', 'show', INTERFACE, 'latest-handshakes'], check=True, capture_output=True, text=True, timeout=5)
    times = {line.split()[0]: int(line.split()[1]) for line in result.stdout.splitlines()}
    transfers = subprocess.run(['wg', 'show', INTERFACE, 'transfer'], check=True, capture_output=True, text=True, timeout=5)
    totals = {line.split()[0]: (int(line.split()[1]), int(line.split()[2])) for line in transfers.stdout.splitlines()}
    return times, totals
