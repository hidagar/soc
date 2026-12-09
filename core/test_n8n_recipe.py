"""Receta de n8n (M10): el código del flujo verifica las firmas que produce el SOC y rechaza un cuerpo alterado.

Ejecuta el nodo «Comprobar firma» del flujo exportado (docs/n8n/aviso-urgente-soc.json) en Node.js, con lo que n8n le
da (`$input`, `$env`, `this.helpers`, `$getWorkflowStaticData`) simulado. Sin Node.js, la prueba se omite.
"""
import base64
import json
import shutil
import subprocess
import time
import unittest
from pathlib import Path

from django.conf import settings
from django.test import TestCase
from django.utils import timezone

from . import chat_webhook
from .models import Client, UrgentAlert

RECIPE = Path(settings.BASE_DIR) / 'docs' / 'n8n'
SECRET = 'whsec_' + 'prueba-de-la-receta-n8n-0123456789'
RUNNER = r"""
const fs = require('fs');
const [code, rawB64, headersJson, secret, runs] = process.argv.slice(1);
const AsyncFunction = Object.getPrototypeOf(async function () {}).constructor;
const node = new AsyncFunction('require', '$env', '$input', '$getWorkflowStaticData', fs.readFileSync(code, 'utf8'));
const raw = Buffer.from(rawB64, 'base64');
const memory = {};
(async () => {
  const results = [];
  for (let i = 0; i < Number(runs); i++) {
    const out = await node.call({ helpers: { getBinaryDataBuffer: async () => raw } }, require, { SOC_WEBHOOK_SECRET: secret },
      { first: () => ({ json: { headers: JSON.parse(headersJson) } }) }, () => memory);
    results.push(out[0].json);
  }
  process.stdout.write(JSON.stringify(results));
})();
"""


@unittest.skipUnless(shutil.which('node'), 'Node.js no disponible')
class N8nRecipeTests(TestCase):
    def setUp(self):
        self.flow = json.loads((RECIPE / 'aviso-urgente-soc.json').read_text(encoding='utf-8'))
        code = next(n for n in self.flow['nodes'] if n['type'] == 'n8n-nodes-base.code')['parameters']['jsCode']
        self.code = Path(self.tmp()) / 'nodo.js'
        self.code.write_text(code, encoding='utf-8')
        client = Client.objects.create(name='Talleres Ejemplo', code='talleres')
        alert = UrgentAlert.objects.create(client=client, event_uid='prueba-n8n', fingerprint='f', kind='security_critical',
                                           observed_at=timezone.now(), recipient='it@talleres.test', asset_name='SRV-CONTA',
                                           signature='ET Ransomware', site_name='Sede central')
        self.payload = chat_webhook.alert_payload(alert)

    def tmp(self):
        import tempfile
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder, True)
        return folder

    def run_node(self, body, stamp=None, secret=SECRET, signed_body=None, runs=1, delivery='alert-prueba-n8n'):
        """Firma `signed_body` (o el cuerpo) como lo hace el SOC y le entrega `body` al nodo, como lo recibiría n8n."""
        stamp = stamp or str(int(time.time()))
        headers = {'Content-Type': 'application/json', 'X-SOC-Event': 'urgent_alert', 'X-SOC-Delivery': delivery,
                   'X-SOC-Timestamp': stamp, 'X-SOC-Signature': chat_webhook.sign(SECRET, stamp, signed_body or body)}
        output = subprocess.run(['node', '-e', RUNNER, str(self.code), base64.b64encode(body).decode(),
                                 json.dumps({k.lower(): v for k, v in headers.items()}), secret, str(runs)],
                                capture_output=True, text=True, timeout=30, check=True)
        return json.loads(output.stdout)

    def body(self, payload):
        return json.dumps(payload, ensure_ascii=False, separators=(',', ':')).encode('utf-8')  # como chat_webhook.post

    def test_a_real_alert_is_accepted_once_and_summarized(self):
        first, repeated = self.run_node(self.body(self.payload), runs=2)
        self.assertEqual((first['valid'], first['action'], first['delivery']), (True, 'alert', 'alert-prueba-n8n'))
        self.assertIn('Talleres Ejemplo', first['title'])
        self.assertIn('SRV-CONTA', first['summary'])
        self.assertEqual((repeated['valid'], repeated['action'], repeated['duplicate']), (True, 'ignore', True))  # reintento

    def test_altered_body_wrong_secret_and_old_timestamp_are_rejected(self):
        body = self.body(self.payload)
        altered = body.replace(b'Talleres Ejemplo', b'Talleres Ejemplx')
        self.assertEqual(self.run_node(altered, signed_body=body)[0], {'valid': False, 'reason': 'Firma no válida.'})
        self.assertFalse(self.run_node(body, secret='whsec_otro')[0]['valid'])
        self.assertIn('fuera de margen', self.run_node(body, stamp=str(int(time.time()) - 3600))[0]['reason'])
        self.assertIn('secreto', self.run_node(body, secret='PEGA_AQUI_EL_SECRETO')[0]['reason'])

    def test_the_test_message_is_answered_without_a_ticket(self):
        payload = chat_webhook.test_payload(Client.objects.get())
        result = self.run_node(self.body(payload), delivery='test-' + payload['id'])[0]
        self.assertEqual((result['valid'], result['action']), (True, 'ignore'))

    def test_the_exported_flow_is_consistent(self):
        names = [n['name'] for n in self.flow['nodes']]
        self.assertEqual(len(names), len(set(names)))
        for source, outputs in self.flow['connections'].items():
            self.assertIn(source, names)
            for branch in outputs['main']:
                for target in branch:
                    self.assertIn(target['node'], names)
        webhook = next(n for n in self.flow['nodes'] if n['type'] == 'n8n-nodes-base.webhook')['parameters']
        self.assertEqual((webhook['responseMode'], webhook['options']['rawBody']), ('responseNode', True))
        code = self.code.read_text(encoding='utf-8')
        self.assertTrue(code.startswith((RECIPE / 'verificar_firma.js').read_text(encoding='utf-8')))
        self.assertNotRegex(json.dumps(self.flow), r'whsec_[A-Za-z0-9_-]{8,}')  # ningún secreto real en el ejemplo
