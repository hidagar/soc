"""Valores de formulario seguros para las vistas.

Un identificador mal formado (texto, negativo, demasiado largo) se trata como «no encontrado» (0, y la vista responde
404 o lo ignora), nunca como un error 500 por convertir un texto en número.
"""


def posted_id(request, name, method='POST'):
    """Identificador numérico de `request.POST` (o `GET`); 0 si no es un número entero positivo razonable."""
    value = getattr(request, method).get(name, '')
    return int(value) if isinstance(value, str) and value.isascii() and value.isdigit() and len(value) <= 18 else 0
