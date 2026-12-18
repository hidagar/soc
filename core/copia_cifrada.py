"""Formato cifrado de las copias del Centro SOC (`SOCBAK2`), sin Django.

Tramas autenticadas con Fernet, con número de secuencia y una trama final con el SHA-256 del contenido: una copia
truncada, reordenada o alterada no se descifra. Memoria acotada (tramas de 1 MiB). Lo usan la copia del portal
(`core/recovery.py`, clave `/etc/soc-portal/recovery.key`) y la de la VM de Wazuh (`core/servicio_soc.py`, clave
`/etc/soc-nodo/copia.key`, M23 S.4). Cada clave queda fuera del archivo que cifra.

Restaurar por partes (desde el código: en la VM de Wazuh, /srv/soc-nodo; en el portal, /srv/soc-portal):

    cd /srv/soc-nodo && python3 -m core.copia_cifrada --descifrar COPIA.socbak SALIDA.tar.gz CLAVE
"""
import hashlib
import io
import os
import struct
import sys
from pathlib import Path

MAGIC = b'SOCBAK2\n'


def file_hash(path):
    value = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            value.update(chunk)
    return value.hexdigest()


def encrypt_file(source, destination, box):
    """Bounded-memory authenticated frames; sequence and final digest prevent truncation/reordering."""
    digest = hashlib.sha256()
    sequence = 0
    fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with Path(source).open('rb') as stream, os.fdopen(fd, 'wb') as output:
        output.write(MAGIC)
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
            token = box.encrypt(b'D' + struct.pack('>Q', sequence) + chunk)
            output.write(struct.pack('>I', len(token)) + token)
            sequence += 1
        token = box.encrypt(b'E' + struct.pack('>Q', sequence) + digest.digest())
        output.write(struct.pack('>I', len(token)) + token)


def decrypt_file(source, destination, box):
    digest = hashlib.sha256()
    sequence = 0
    stream = io.BytesIO(source) if isinstance(source, bytes) else Path(source).open('rb')
    with stream, Path(destination).open('wb') as output:
        if stream.read(8) != MAGIC:
            raise ValueError('Formato de copia incorrecto.')
        while True:
            size = stream.read(4)
            if len(size) != 4:
                raise ValueError('Copia truncada.')
            length = struct.unpack('>I', size)[0]
            if not 1 <= length <= 2 * 1024 * 1024:
                raise ValueError('Trama incorrecta.')
            token = stream.read(length)
            if len(token) != length:
                raise ValueError('Trama truncada.')
            plain = box.decrypt(token)
            if len(plain) < 9 or struct.unpack('>Q', plain[1:9])[0] != sequence:
                raise ValueError('Orden de copia incorrecto.')
            if plain[0:1] == b'E':
                if plain[9:] != digest.digest() or stream.read(1):
                    raise ValueError('Integridad de copia incorrecta.')
                break
            if plain[0:1] != b'D':
                raise ValueError('Trama incorrecta.')
            output.write(plain[9:])
            digest.update(plain[9:])
            sequence += 1


def main(argv):
    if len(argv) != 4 or argv[0] != '--descifrar':
        raise SystemExit(__doc__)
    from cryptography.fernet import Fernet
    from cryptography.fernet import InvalidToken
    try:
        decrypt_file(argv[1], argv[2], Fernet(Path(argv[3]).read_bytes().strip()))
    except (ValueError, InvalidToken, OSError) as exc:
        Path(argv[2]).unlink(missing_ok=True)
        raise SystemExit(f'No se pudo descifrar: {exc or "clave incorrecta o copia alterada"}') from None
    print(f'Descifrada en {argv[2]}.')


if __name__ == '__main__':
    main(sys.argv[1:])
