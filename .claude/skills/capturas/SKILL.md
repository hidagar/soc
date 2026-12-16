---
name: capturas
description: Captura pantallas del SOC y del portal del cliente a 1366 y 390 px con datos ficticios, y avisa de desbordamiento horizontal, errores de JavaScript o respuestas con error. Usar al crear o cambiar una página, una plantilla o el CSS, antes de entregar.
argument-hint: "[rutas, p. ej. soc:vulnerabilities,cliente:customer_vulnerabilities]"
---

# Capturas

Comprueba visualmente las páginas **$ARGUMENTS** (si no se dieron, deducirlas de las plantillas y vistas cambiadas en `git diff origin/main...`: el `name=` de su ruta en `core/urls.py`).

## Cómo se indican las rutas

Lista separada por comas; cada elemento es `<quién>:<ruta>`:
- `<quién>`: `soc` (analista con acceso a todos los clientes) o `cliente` (cuenta del cliente «Talleres Ejemplo»).
- `<ruta>`: el nombre de la ruta (`vulnerabilities`) o una ruta literal que empiece por `/`. En la literal, `{cliente}` se sustituye por el id del cliente de prueba y cualquier `{clave}` que devuelva el archivo de datos (ver abajo). Una ruta con nombre que necesite un id recibe el del cliente de prueba.

## Datos de la página

El arnés crea siempre un cliente («Talleres Ejemplo», sede «Palma», firewall OPNsense «FW-Palma»), un analista y una cuenta de cliente. Si la página necesita más datos para no salir vacía, escribir un archivo **en el directorio temporal**, fuera del repositorio, con una función:

```python
def datos(empresa, sede, soc, cliente):
    # crear aquí los objetos con los modelos de core.models (datos ficticios, dominios example.test)
    return {'incidencia': incidencia.pk}   # opcional: valores para {incidencia} en rutas literales
```

Mirar las pruebas del tema (`core/test_<tema>.py`) para copiar cómo se crean sus objetos. Capturar siempre también el estado vacío o «sin dato» si la página lo tiene.

## Ejecutar

```sh
bash .claude/skills/capturas/capturar.sh <carpeta de salida> "<rutas>" [archivo de datos]
```

- La carpeta de salida va en un directorio temporal, nunca dentro del repositorio.
- Necesita Playwright con Chromium (`pip install -r requirements-browser.txt && python -m playwright install chromium`). `SOC_BROWSER_CHROMIUM=/ruta/a/chromium` usa uno ya instalado.
- El script copia el arnés a `core/test_zz_capturas_tmp.py`, lo ejecuta y lo borra al terminar, también si falla. Ese nombre está en `.gitignore`.
- Por cada ruta y ancho guarda `<quién>-<ruta>-<ancho>.png` y escribe una línea con el ancho real de la página y los errores. La prueba falla si alguna página desborda en horizontal, tiene errores de JavaScript o responde con error.

## Revisar

Abrir las capturas (de las dos anchuras) y comprobar, además de lo que mide el script:
- textos en español llano, sin datos internos en el portal y con «sin dato» donde falte un valor;
- tablas convertidas en tarjetas en el móvil, sin columnas descolocadas en escritorio;
- marca, contraste y botones legibles;
- el orden y los resaltados que pide la spec o la tarea.

Informar de qué páginas se capturaron, en qué anchuras, el resultado de las comprobaciones y lo que se corrigió. Las capturas no se suben al repositorio; se pueden adjuntar al PR si ayudan a revisarlo.
