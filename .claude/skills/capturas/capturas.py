"""Arnés de la skill /capturas. capturar.sh lo copia a core/test_zz_capturas_tmp.py y lo borra al terminar.

Variables: CAPTURAS_SALIDA (carpeta), CAPTURAS_RUTAS («soc:ruta,cliente:ruta») y CAPTURAS_DATOS (archivo opcional con
`datos(empresa, sede, soc, cliente)`). Datos ficticios; nada sale a Internet.
"""
import importlib.util
import json
import os
import re
import time

from django.conf import settings
from django.contrib.auth import get_user_model
from django.contrib.staticfiles.testing import StaticLiveServerTestCase
from django.test import override_settings
from django.urls import NoReverseMatch, reverse

from .models import Client, Device, Site, StaffAccess

ANCHOS = (1366, 390)


@override_settings(SECURE_SSL_REDIRECT=False, SOC_MFA_REQUIRED=False, SESSION_COOKIE_SECURE=False, CSRF_COOKIE_SECURE=False)
class Capturas(StaticLiveServerTestCase):
    def test_capturas(self):
        salida = os.environ['CAPTURAS_SALIDA']
        rutas = [r.strip() for r in os.environ['CAPTURAS_RUTAS'].split(',') if r.strip()]
        empresa = Client.objects.create(name='Talleres Ejemplo', code='talleres', customer_endpoints_enabled=True,
                                        customer_portal_detail_enabled=True)
        sede = Site.objects.create(client=empresa, name='Palma', code='palma')
        Device.objects.create(site=sede, name='FW-Palma', vendor='opnsense', software_version='26.1.7')
        usuarios = get_user_model()
        soc = usuarios.objects.create_superuser('analista', 'analista@example.test', 'x')
        StaffAccess.objects.create(user=soc, role='manager', all_clients=True)
        cliente = usuarios.objects.create_user('cliente', 'cliente@example.test', 'x')
        StaffAccess.objects.create(user=cliente, role='customer').clients.add(empresa)
        valores = {'cliente': empresa.pk}
        if os.environ.get('CAPTURAS_DATOS'):
            spec = importlib.util.spec_from_file_location('capturas_datos', os.environ['CAPTURAS_DATOS'])
            modulo = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(modulo)
            valores.update(modulo.datos(empresa=empresa, sede=sede, soc=soc, cliente=cliente) or {})

        from playwright.sync_api import sync_playwright
        problemas, resumen = [], []
        with sync_playwright() as pw:
            navegador = pw.chromium.launch(executable_path=os.environ.get('SOC_BROWSER_CHROMIUM') or None)
            try:
                for elemento in rutas:
                    quien, _, ruta = elemento.partition(':')
                    usuario = {'soc': soc, 'cliente': cliente}.get(quien)
                    self.assertIsNotNone(usuario, f'«{elemento}»: usar soc:<ruta> o cliente:<ruta>')
                    url = self.url(ruta, valores)
                    sesion = self.sesion(usuario)
                    for ancho in ANCHOS:
                        fila = self.capturar(navegador, sesion, url, ancho, salida, f'{quien}-{self.nombre(ruta)}-{ancho}.png')
                        resumen.append(dict(fila, ruta=elemento))
                        estado = 'bien' if not (fila['desborde'] or fila['errores']) else 'REVISAR'
                        print(f'{estado} {elemento} {ancho}px: ancho de la página {fila["ancho"]}'
                              + (f'; errores: {fila["errores"]}' if fila['errores'] else ''))
                        if estado != 'bien':
                            problemas.append(f'{elemento} a {ancho}px')
            finally:
                navegador.close()
        with open(os.path.join(salida, 'resumen.json'), 'w', encoding='utf-8') as archivo:
            json.dump(resumen, archivo, ensure_ascii=False, indent=1)
        self.assertFalse(problemas, 'Desborde o errores en: ' + ', '.join(problemas))

    def url(self, ruta, valores):
        if ruta.startswith('/'):
            return re.sub(r'\{(\w+)\}', lambda m: str(valores[m.group(1)]), ruta)
        try:
            return reverse(ruta)
        except NoReverseMatch:
            return reverse(ruta, args=[valores['cliente']])

    def nombre(self, ruta):
        return re.sub(r'[^\w-]+', '_', ruta).strip('_') or 'inicio'

    def sesion(self, usuario):
        self.client.force_login(usuario)
        sesion = self.client.session
        sesion.update({'soc_mfa_user': usuario.pk, 'soc_mfa_at': time.time()})
        sesion.save()
        return sesion.session_key

    def capturar(self, navegador, sesion, url, ancho, salida, archivo):
        contexto = navegador.new_context(viewport={'width': ancho, 'height': 900}, locale='es-ES', device_scale_factor=2)
        try:
            host = self.live_server_url.split('//', 1)[1].split(':')[0]
            contexto.add_cookies([{'name': settings.SESSION_COOKIE_NAME, 'value': sesion, 'domain': host, 'path': '/'}])
            pagina = contexto.new_page()
            errores = []
            pagina.on('pageerror', lambda exc: errores.append(f'JavaScript: {exc}'))
            # Los recursos que no cargan se registran por su respuesta (con la dirección); la consola solo los repite.
            pagina.on('console', lambda msg: msg.type == 'error' and not msg.text.startswith('Failed to load resource')
                      and errores.append(f'consola: {msg.text}'))
            pagina.on('response', lambda r: r.status >= 400 and not r.url.endswith('/favicon.ico')
                      and errores.append(f'HTTP {r.status} {r.url}'))
            respuesta = pagina.goto(self.live_server_url + url)
            pagina.wait_for_load_state('networkidle')
            if respuesta and respuesta.url.rstrip('/').endswith(('/login', '/cliente/login')):
                errores.append('redirige al inicio de sesión')
            ancho_real = pagina.evaluate('document.documentElement.scrollWidth')
            pagina.screenshot(path=os.path.join(salida, archivo), full_page=True)
            return {'archivo': archivo, 'ancho_ventana': ancho, 'ancho': ancho_real, 'desborde': ancho_real > ancho,
                    'errores': sorted(set(errores))}
        finally:
            contexto.close()
