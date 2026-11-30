"""Claves públicas Ed25519 con las que se firman las licencias (base64 de los 32 bytes de la clave pública).

Se generan una vez, fuera del servidor y del repositorio, con
`python manage.py licencia_claves --salida /ruta/privada/licencias.pem` (ver docs/licensing.md). Aquí solo va la
clave pública: no es un secreto. La privada no se sube nunca. Para cambiar de clave, añadir la nueva sin quitar la
anterior mientras haya licencias firmadas con ella.
"""
VENDOR_PUBLIC_KEYS = []
