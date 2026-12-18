"""M23, S.3: /wazuh/ del portal hacia la instancia SSO de la VM de Wazuh y puertos de esa VM solo desde el portal.
Genera lo que escriben los scripts de despliegue (deploy/wazuh5/nodo/red.py); sin red."""
import importlib.util
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest import skipUnless

from django.conf import settings
from django.test import SimpleTestCase

ROOT = Path(settings.BASE_DIR)
KEY = 'clave-interna-del-proxy-' + 'k' * 24


def red():
    spec = importlib.util.spec_from_file_location('soc_red', ROOT / 'deploy/wazuh5/nodo/red.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class RoutesTests(SimpleTestCase):
    def setUp(self):
        self.red = red()
        self.template = (ROOT / 'deploy/nginx/soc-wazuh-rutas.conf.example').read_text()

    def test_only_the_destination_and_tls_change_and_identity_headers_are_still_replaced(self):
        text = self.red.rutas(self.template, '10.20.0.20', '10.20.0.20', KEY)
        self.assertIn('proxy_pass https://10.20.0.20:5602;', text)
        self.assertIn('proxy_ssl_trusted_certificate /etc/soc-portal/dashboard-ca.pem;', text)
        self.assertIn('proxy_ssl_name 10.20.0.20;', text)
        self.assertIn(f'proxy_set_header X-SOC-Wazuh-Key "{KEY}";', text)
        self.assertNotIn('127.0.0.1:5602', text)
        self.assertNotIn('X-SOC-Wazuh-Key "__SOC_WAZUH_PROXY_KEY__"', text)
        self.assertIn(f'"{KEY}";', self.red.rutas(self.template, '10.20.0.20', '10.20.0.20', KEY))
        tricky = 'clave-con-barra/' + 'k' * 20 + '+='  # caracteres que un patrón de reemplazo interpretaría
        self.assertIn(f'"{tricky}";', self.red.rutas(self.template, '10.20.0.20', '10.20.0.20', tricky))
        for line in ('proxy_ssl_verify on;', 'proxy_set_header Authorization $soc_wazuh_authorization;', 'proxy_set_header X-Proxy-User "";',
                     'proxy_set_header X-Proxy-Roles "";', 'proxy_set_header X-SOC-Wazuh-User $soc_wazuh_user;',
                     'proxy_set_header X-Forwarded-For 127.0.0.1;', 'auth_request /_soc_wazuh_auth;'):
            self.assertIn(line, text, 'las mismas garantías que con una sola máquina')
        body = text.split('\n', 1)[1]
        changed = [(a, b) for a, b in zip(self.template.splitlines(), body.splitlines()) if a != b]
        self.assertEqual(len(changed), 4, 'solo destino, CA, nombre TLS y clave')

    def test_bad_addresses_names_or_a_missing_key_are_refused(self):
        for args in (('127.0.0.1', 'x', KEY), ('10.20.0.20; return 200', 'x', KEY), ('10.20.0.20', 'a b', KEY),
                     ('10.20.0.20', '10.20.0.20', ''), ('10.20.0.20', '10.20.0.20', 'corta')):
            with self.subTest(args=args), self.assertRaises(ValueError):
                self.red.rutas(self.template, *args)

    def test_the_command_reads_the_key_from_portal_env_without_putting_it_in_arguments(self):
        env = Path(tempfile.mkdtemp()) / 'portal.env'
        env.write_text(f'# entorno de prueba\nSOC_PORTAL_SECRET_KEY="con $dólar y espacios"\nSOC_WAZUH_PROXY_KEY=\'{KEY}\'\n')
        result = subprocess.run([sys.executable, '-I', str(ROOT / 'deploy/wazuh5/nodo/red.py'), 'rutas', '10.20.0.20',
                                 'wazuh-dashboard', str(env)], capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f'"{KEY}"', result.stdout)
        self.assertIn('proxy_ssl_name wazuh-dashboard;', result.stdout)
        env.write_text('SOC_PORTAL_SECRET_KEY=x\n')
        result = subprocess.run([sys.executable, '-I', str(ROOT / 'deploy/wazuh5/nodo/red.py'), 'rutas', '10.20.0.20',
                                 '10.20.0.20', str(env)], capture_output=True, text=True, timeout=30)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, '', 'sin clave no se escribe nada')


class PortsAndSsoTests(SimpleTestCase):
    def setUp(self):
        self.red = red()

    def test_index_sso_and_api_only_from_the_portal_and_the_vm_itself(self):
        rules = self.red.puertos('10.20.0.10')
        self.assertIn('iifname "lo" accept', rules)
        self.assertIn('tcp dport { 9200, 5602, 55000 } ip saddr 10.20.0.10 accept', rules)
        self.assertIn('tcp dport { 9200, 5602, 55000 } drop', rules)
        self.assertLess(rules.index('ip saddr 10.20.0.10 accept'), rules.index('55000 } drop'))
        self.assertNotRegex(rules, r'5514|51820|1514|1515|1517', 'Syslog, VPN y agentes no cambian')
        self.assertIn('table inet soc_portal {}\ndelete table inet soc_portal\n', rules)
        with self.assertRaises(ValueError):
            self.red.puertos('10.20.0.10 } accept')

    @skipUnless(shutil.which('nft') and os.geteuid() == 0, 'nft --check necesita nft y root')
    def test_nft_accepts_the_rules(self):
        path = Path(tempfile.mkdtemp()) / 'puertos.nft'
        path.write_text(self.red.puertos('10.20.0.10'))
        result = subprocess.run(['nft', '--check', '-f', str(path)], capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_the_sso_instance_listens_only_on_the_private_address(self):
        example = (ROOT / 'deploy/wazuh5/sso/opensearch_dashboards_sso.yml.example').read_text()
        self.assertIn('server.host: 127.0.0.1', example, 'con una sola máquina, solo local')
        text = self.red.sso_host(example, '10.20.0.20')
        self.assertEqual(re.findall(r'^server\.host:.*$', text, re.M), ['server.host: 10.20.0.20'])
        self.assertEqual(text.replace('server.host: 10.20.0.20', 'server.host: 127.0.0.1'), example)
        with self.assertRaises(ValueError):
            self.red.sso_host(example, '0.0.0.0')
