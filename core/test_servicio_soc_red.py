"""M23, S.1 segunda parte: la VPN de sedes y el DNS del SOC por el servicio del SOC de la VM de Wazuh (sin red ni root)."""
import base64
import hashlib
import json
import os
import subprocess
import tempfile
import time
from datetime import timedelta
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from django.test import SimpleTestCase, TestCase, override_settings
from django.utils import timezone

from core import dns_resolver, dns_sistema, qfeeds_distribution, servicio_soc, vpn, vpn_sistema, wazuh_node
from core.models import BlocklistFeed, Client, OperationalIssue, Site, VpnPeer, WazuhNodeReport, WorkerState

TOKEN = 'token-del-servicio-' + 'x' * 24
TOKEN_SHA = hashlib.sha256(TOKEN.encode()).hexdigest()


def wg_key():
    return base64.b64encode(os.urandom(32)).decode()


def now_ms():
    return int(time.time() * 1000)


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


class Commands:
    """Sustituye a subprocess.run: anota cada orden y responde como wg, nft, unbound-control o journalctl."""

    def __init__(self, journal='-- cursor: c1\n', handshakes='', transfer=''):
        self.calls, self.journal, self.handshakes, self.transfer, self.fail = [], journal, handshakes, transfer, set()

    def __call__(self, args, **kwargs):
        self.calls.append(list(args))
        name = ' '.join(args[:2])
        if name in self.fail or args[0] in self.fail:
            raise subprocess.CalledProcessError(1, args)
        out = ''
        if args[0] == 'journalctl':
            out = self.journal
        elif args[:4] == ['wg', 'show', 'wg-soc', 'latest-handshakes']:
            out = self.handshakes
        elif args[:4] == ['wg', 'show', 'wg-soc', 'transfer']:
            out = self.transfer
        elif args[:2] == ['nft', 'list']:
            return subprocess.CompletedProcess(args, 1, '', '')
        return subprocess.CompletedProcess(args, 0, out, '')


class VpnSchemaTests(SimpleTestCase):
    def spec(self, **changes):
        peer = {'clave': wg_key(), 'psk': wg_key(), 'direccion': '10.255.251.5'}
        spec = {'pares': [peer], 'retiradas': ['10.255.251.9'], 'dns': ['10.255.251.5'], 'puerto': 5514}
        spec.update(changes)
        return spec

    def test_a_valid_vpn_state_is_accepted(self):
        spec = self.spec()
        self.assertEqual(servicio_soc._check_vpn(spec)['pares'], spec['pares'])

    def test_keys_addresses_and_dns_are_checked_before_anything_is_applied(self):
        good = self.spec()['pares'][0]
        bad = [
            self.spec(pares=[{**good, 'clave': good['clave'][:43] + '\n'}]),
            self.spec(pares=[{**good, 'psk': 'PostUp = id'}]),
            self.spec(pares=[{**good, 'direccion': '10.255.251.1'}]),  # el servidor
            self.spec(pares=[{**good, 'direccion': '192.168.1.5'}]),  # fuera de la VPN de sedes
            self.spec(pares=[good, {**good, 'psk': wg_key()}]),  # clave repetida
            self.spec(pares=[{**good, 'ruta': '0.0.0.0/0'}]),
            self.spec(dns=['10.255.251.6']),  # DNS para una dirección sin par
            self.spec(retiradas=['8.8.8.8']),
            self.spec(puerto='5514'),
        ]
        for spec in bad:
            with self.subTest(spec=spec), self.assertRaises(servicio_soc.Rejected):
                servicio_soc._check_vpn(spec)

    def test_the_system_layer_also_refuses_bad_keys_without_running_anything(self):
        commands = Commands()
        with mock.patch('core.vpn_sistema.subprocess.run', side_effect=commands), self.assertRaises(ValueError):
            vpn_sistema.apply([('no-es-una-clave', wg_key(), '10.255.251.5')], 5514, [])
        self.assertEqual(commands.calls, [])


class DnsSchemaTests(SimpleTestCase):
    def spec(self, **zone):
        base = {'zona': 'soc-c12', 'sedes': ['10.255.251.5'], 'sha256': servicio_soc.EMPTY_SHA256, 'dominios': 0}
        base.update(zone)
        return {'zonas': [base], 'zona_horaria': 'Europe/Madrid'}

    def test_zone_names_digests_and_sites_are_closed(self):
        servicio_soc._check_dns(self.spec())
        for zone in ({'zona': 'soc-c12\ninclude: /etc/passwd'}, {'zona': '../soc-c12'}, {'sha256': 'x' * 64},
                     {'sedes': []}, {'sedes': ['10.0.0.1']}, {'dominios': servicio_soc.MAX_DOMAINS + 1}):
            with self.subTest(zone=zone), self.assertRaises(servicio_soc.Rejected):
                servicio_soc._check_dns(self.spec(**zone))
        with self.assertRaises(servicio_soc.Rejected):
            servicio_soc._check_dns({**self.spec(), 'zona_horaria': 'Europe/Madrid; rm'})


class ZoneChannel:
    def __init__(self, zones):
        self.zones, self.calls = zones, []

    def zone(self, name):
        self.calls.append(name)
        return self.zones[name].encode()


class ServiceDnsTests(SimpleTestCase):
    def setUp(self):
        root = Path(tempfile.mkdtemp())
        self.conf, self.zones, self.state = root / 'conf', root / 'zones', root / 'estado'
        self.conf.mkdir()
        for name, value in (('CONF_DIR', self.conf), ('ZONE_DIR', self.zones)):
            patcher = mock.patch.object(dns_sistema, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.commands = Commands()
        patcher = mock.patch('core.dns_sistema.subprocess.run', side_effect=self.commands)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.text = 'malo.example.com\nc2.example.net'
        self.channel = ZoneChannel({'soc-c12': self.text})

    def spec(self, text=None):
        text = self.text if text is None else text
        return servicio_soc._check_dns({'zonas': [{'zona': 'soc-c12', 'sedes': ['10.255.251.5'], 'sha256': sha(text),
                                                   'dominios': len(text.split('\n')) if text else 0}],
                                        'zona_horaria': 'Europe/Madrid'})

    def run_dns(self, spec=None, now=None):
        context = servicio_soc.Context(self.channel, self.state, now or now_ms())
        return servicio_soc._dns(spec or self.spec(), context)

    def test_without_the_soc_unbound_nothing_is_written(self):
        result = self.run_dns()
        self.assertEqual(result, {'ok': True, 'configurado': False, 'mensaje': mock.ANY})
        self.assertEqual(self.commands.calls, [])

    def test_zones_are_applied_once_and_downloaded_only_when_their_digest_changes(self):
        (self.conf / 'soc-base.conf').write_text('server:\n')
        result = self.run_dns()
        self.assertTrue(result['ok'])
        self.assertIn('malo.example.com CNAME .', (self.zones / 'soc-c12.rpz').read_text())
        self.assertIn('access-control: 10.255.251.5/32 allow', (self.conf / 'soc-qfeeds.conf').read_text())
        self.assertEqual(self.commands.calls.count(['unbound-control', 'reload']), 1)
        self.run_dns()
        self.assertEqual(self.commands.calls.count(['unbound-control', 'reload']), 1, 'el mismo estado no recarga')
        self.assertEqual(self.channel.calls, ['soc-c12'], 'la lista se descarga una vez')

    def test_a_list_that_does_not_match_the_signed_digest_is_not_applied(self):
        (self.conf / 'soc-base.conf').write_text('server:\n')
        spec = self.spec()
        self.channel.zones['soc-c12'] = self.text + '\nlocal-zone: "." static'
        with self.assertRaisesMessage(servicio_soc.ServiceError, 'no coincide con el estado firmado'):
            self.run_dns(spec)
        tampered = 'malo.example.com\nlocal-zone: x'
        self.channel.zones['soc-c12'] = tampered
        with self.assertRaisesMessage(servicio_soc.ServiceError, 'no es válida'):
            self.run_dns(self.spec(tampered))  # firmado, pero no es un dominio
        self.assertFalse((self.conf / 'soc-qfeeds.conf').exists())

    def test_counts_are_daily_totals_and_the_cursor_only_moves_when_the_read_ends(self):
        (self.conf / 'soc-base.conf').write_text('server:\n')
        self.commands.journal = ('info: rpz: applied [soc-c12] malo.example.com. nxdomain 10.255.251.5@5353 x. A IN\n' * 2
                                 + '-- cursor: c2\n')
        first = self.run_dns()
        self.assertEqual(list(first['recuentos']['soc-c12'].values()), [2])
        self.commands.journal = '-- cursor: c3\n'
        again = self.run_dns()
        self.assertEqual(again['recuentos'], first['recuentos'], 'un informe repetido lleva el mismo total, no un incremento')
        self.commands.fail.add('journalctl')
        broken = self.run_dns()
        self.assertTrue(broken['error_diario'])
        self.assertEqual(json.loads((self.state / 'dns.json').read_text())['cursor'], 'c3')
        self.assertEqual(broken['recuentos'], first['recuentos'])


class ServiceVpnTests(SimpleTestCase):
    def setUp(self):
        root = Path(tempfile.mkdtemp())
        self.server = wg_key()
        (root / 'wg-soc.key').write_text(self.server + '\n')
        for name, value in (('SERVER_KEY', root / 'wg-soc.key'), ('RUNTIME', root / '.soc-runtime.conf')):
            patcher = mock.patch.object(vpn_sistema, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.root = root
        self.peer = {'clave': wg_key(), 'psk': wg_key(), 'direccion': '10.255.251.5'}
        self.commands = Commands(handshakes=f"{self.peer['clave']}\t1797600000\n", transfer=f"{self.peer['clave']}\t100\t200\n")
        patcher = mock.patch('core.vpn_sistema.subprocess.run', side_effect=self.commands)
        patcher.start()
        self.addCleanup(patcher.stop)

    def spec(self):
        return servicio_soc._check_vpn({'pares': [self.peer], 'retiradas': ['10.255.251.9'], 'dns': ['10.255.251.5'],
                                        'puerto': 5514})

    def test_peers_and_rules_are_applied_and_measured_without_leaking_the_shared_key(self):
        result = servicio_soc._vpn(self.spec(), servicio_soc.Context())
        self.assertTrue(result['ok'])
        self.assertEqual(result['clave_servidor'], vpn_sistema.public_key(self.server))
        self.assertEqual(result['pares'], {self.peer['clave']: [1797600000, 100, 200]})
        self.assertNotIn(self.peer['psk'], json.dumps(result))
        self.assertFalse((self.root / '.soc-runtime.conf').exists(), 'el archivo con las claves se borra')
        kinds = [' '.join(c[:3]) for c in self.commands.calls]
        self.assertIn('wg syncconf wg-soc', kinds)
        self.assertIn(['ip', 'route', 'replace', '10.255.251.5/32', 'dev', 'wg-soc'], self.commands.calls)
        self.assertIn(['ip', 'route', 'del', '10.255.251.9/32', 'dev', 'wg-soc'], self.commands.calls)
        script = next(c for c in self.commands.calls if c[:2] == ['nft', '--check'])
        self.assertEqual(script, ['nft', '--check', '-f', '-'])

    def test_known_failures_have_a_fixed_message(self):
        (self.root / 'wg-soc.key').unlink()
        with self.assertRaisesMessage(servicio_soc.ServiceError, 'clave del servidor WireGuard'):
            servicio_soc._vpn(self.spec(), servicio_soc.Context())
        (self.root / 'wg-soc.key').write_text(self.server)
        self.commands.fail.add('wg syncconf')
        with self.assertRaisesMessage(servicio_soc.ServiceError, 'no aceptaron la configuración'):
            servicio_soc._vpn(self.spec(), servicio_soc.Context())


@override_settings(SOC_WAZUH_VERSION=5, SOC_WAZUH_REMOTE=True, SOC_NODE_TOKEN_SHA256=TOKEN_SHA)
class PortalVpnDnsTests(TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        path = Path(tempfile.mkdtemp()) / 'nodo-firma.key'
        path.write_bytes(self.key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
        patcher = override_settings(SOC_NODE_SIGNING_KEY=str(path))
        patcher.enable()
        self.addCleanup(patcher.disable)
        self.company = Client.objects.create(name='Oficinas', code='o')
        self.site = Site.objects.create(client=self.company, name='Inca', code='i')
        other = Site.objects.create(client=Client.objects.create(name='Otra', code='x'), name='Palma', code='p')
        self.peer = vpn.create_peer(self.site)
        VpnPeer.objects.filter(pk=self.peer.pk).update(enabled=True)
        self.paused = vpn.create_peer(other)  # sin habilitar: su dirección se retira
        self.feed = BlocklistFeed.objects.create(client=self.company, enabled=True, qfeeds_dns=True, dns_resolver=True)
        self.domains = ['malo.example.com', 'c2.example.net', 'NO VÁLIDO']
        patcher = mock.patch.object(qfeeds_distribution, 'servable_dns', side_effect=lambda feed: list(self.domains))
        patcher.start()
        self.addCleanup(patcher.stop)
        self.zone = f'soc-c{self.company.pk}'

    def get(self, path, token=TOKEN):
        return self.client.get(path, HTTP_AUTHORIZATION='Bearer ' + token, secure=True)

    def state(self):
        response = self.get('/nodo/estado/')
        self.assertEqual(response.status_code, 200)
        return servicio_soc.validate(servicio_soc.verify(response.content, self.key.public_key()))['acciones']

    def test_the_state_carries_the_active_peers_and_the_dns_zones(self):
        dns_resolver.publish_zones(timezone.now())
        actions = self.state()
        from core.security import decrypt
        self.assertEqual(actions['vpn']['pares'], [{'clave': self.peer.public_key, 'psk': decrypt(self.peer.encrypted_preshared_key),
                                                    'direccion': self.peer.address}])
        self.assertEqual(actions['vpn']['retiradas'], [self.paused.address])
        self.assertEqual(actions['vpn']['dns'], [self.peer.address])
        zone = actions['dns']['zonas'][0]
        self.assertEqual((zone['zona'], zone['sedes'], zone['dominios']), (self.zone, [self.peer.address], 2))
        published = self.get(f'/nodo/dns/{self.zone}/')
        self.assertEqual(published.content.decode(), 'malo.example.com\nc2.example.net', 'lo que no es un dominio no se publica')
        self.assertEqual(sha(published.content.decode()), zone['sha256'])

    def test_the_brake_empties_the_zone_in_the_next_state_without_waiting_for_the_job(self):
        dns_resolver.publish_zones(timezone.now())
        BlocklistFeed.objects.filter(pk=self.feed.pk).update(stopped=True)
        zone = self.state()['dns']['zonas'][0]
        self.assertEqual((zone['sha256'], zone['dominios']), (servicio_soc.EMPTY_SHA256, 0))
        self.assertEqual(zone['sedes'], [self.peer.address], 'la sede sigue resolviendo')

    def test_zone_route_needs_the_token_and_a_known_zone(self):
        dns_resolver.publish_zones(timezone.now())
        self.assertEqual(self.get(f'/nodo/dns/{self.zone}/', 'otro-token-' + 'y' * 20).status_code, 401)
        self.assertEqual(self.get('/nodo/dns/soc-c999999/').status_code, 404)
        self.assertEqual(self.get('/nodo/dns/..%2Fportal/').status_code, 404)
        with override_settings(SOC_WAZUH_REMOTE=False):
            self.assertEqual(self.get(f'/nodo/dns/{self.zone}/').status_code, 404)

    def report(self, vpn_item=None, dns_item=None, received=None):
        actions = {}
        if vpn_item is not None:
            actions['vpn'] = vpn_item
        if dns_item is not None:
            actions['dns'] = dns_item
        values = wazuh_node.parse_report({'formato': 1, 'emitido_ms': now_ms(), 'rechazo': '', 'acciones': actions})
        return WazuhNodeReport.objects.create(received_at=received or timezone.now(), **values)

    def test_invalid_vpn_or_dns_results_are_refused(self):
        for item in ({'vpn': {'ok': True, 'mensaje': '', 'pares': {'no-es-clave': [1, 2, 3]}}},
                     {'vpn': {'ok': True, 'mensaje': '', 'psk': wg_key()}},
                     {'dns': {'ok': True, 'mensaje': '', 'recuentos': {'soc-c1': {'ayer': 3}}}},
                     {'dns': {'ok': True, 'mensaje': '', 'zonas_cargadas': ['soc-c1; drop']}}):
            with self.subTest(item=item), self.assertRaises(servicio_soc.Rejected):
                wazuh_node.parse_report({'formato': 1, 'emitido_ms': 1, 'rechazo': '', 'acciones': item})

    def vpn_item(self, measured, handshake, rx, tx):
        return {'ok': True, 'mensaje': '1 par', 'clave_servidor': wg_key(), 'medido_ms': measured,
                'pares': {self.peer.public_key: [handshake, rx, tx]}}

    def test_the_vpn_status_comes_from_the_report_and_a_repeated_one_changes_nothing(self):
        with mock.patch('core.vpn_sistema.subprocess.run') as local:
            with self.assertRaisesMessage(ValueError, 'no ha informado de la VPN'):
                vpn.synchronize()
            first = now_ms() - 60_000
            self.report(self.vpn_item(first, first // 1000 - 10, 1000, 500))
            vpn.synchronize()
            self.peer.refresh_from_db()
            self.assertEqual(self.peer.status, 'connected')
            self.report(self.vpn_item(now_ms(), first // 1000 - 10, 1600, 900))
            vpn.synchronize()
            vpn.synchronize()  # el mismo informe otra vez
            local.assert_not_called()  # el portal no toca WireGuard
        self.peer.refresh_from_db()
        self.assertEqual((self.peer.transport['received_delta'], self.peer.transport['sent_delta']), (600, 400))

    def dns_item(self, counts, **extra):
        item = {'ok': True, 'mensaje': '1 zona', 'configurado': True, 'unbound': True, 'zonas_cargadas': [self.zone],
                'dominios': {self.zone: 2}, 'recuentos': {self.zone: counts}, 'ultimo_bloqueo_ms': {self.zone: now_ms()},
                'formato_desconocido': 0, 'error_diario': False, 'aplicado_ms': now_ms()}
        item.update(extra)
        return item

    def test_dns_counts_are_recorded_once_and_without_a_report_there_is_no_data(self):
        details = dns_resolver.synchronize()
        self.assertIsNone(details['unbound_ok'])
        self.assertIn('sin dato', details['error'])
        checks = {label: ok for label, ok, _ in dns_resolver.client_status(self.feed)['checks']}
        self.assertIsNone(checks['Unbound responde'], 'sin informe no se dice que responde')
        today = timezone.localdate().isoformat()
        self.report(dns_item=self.dns_item({today: 3}))
        for _ in range(2):  # el mismo informe dos veces
            details = dns_resolver.synchronize()
        state = WorkerState.objects.get(name=f'dns-resolver:{self.company.pk}')
        self.assertEqual((state.details['history'][today], state.details['total_queries']), (3, 3))
        self.assertTrue(details['unbound_ok'])
        self.report(dns_item=self.dns_item({today: 5}))
        dns_resolver.synchronize()
        state.refresh_from_db()
        self.assertEqual((state.details['history'][today], state.details['total_queries']), (5, 5))
        self.report(dns_item=self.dns_item({today: 1}))  # la VM perdió su recuento: no se resta lo medido
        dns_resolver.synchronize()
        state.refresh_from_db()
        self.assertEqual(state.details['history'][today], 5)
        self.assertEqual(dns_resolver.blocked_between(self.company.pk, timezone.localdate(), timezone.localdate()), 5)

    def test_a_different_server_key_on_the_wazuh_vm_raises_a_warning(self):
        local = Path(tempfile.mkdtemp()) / 'wg-soc.pub'
        local.write_text(wg_key() + '\n')
        with mock.patch.object(vpn, 'PUBLIC_KEY', local):
            self.report(self.vpn_item(now_ms(), 0, 0, 0))
            wazuh_node.health()
            self.assertTrue(OperationalIssue.objects.filter(key=wazuh_node.VPN_KEY_HEALTH, active=True).exists())
            item = self.vpn_item(now_ms(), 0, 0, 0)
            item['clave_servidor'] = local.read_text().strip()
            self.report(item, received=timezone.now() + timedelta(seconds=1))
            wazuh_node.health()
        self.assertFalse(OperationalIssue.objects.filter(key=wazuh_node.VPN_KEY_HEALTH, active=True).exists())


class SingleMachineVpnTests(TestCase):
    """Con todo en una máquina, `operate_soc vpn` sigue aplicando y midiendo aquí, con los mismos comandos."""

    def test_the_local_vpn_still_applies_and_measures(self):
        root = Path(tempfile.mkdtemp())
        (root / 'wg-soc.key').write_text(wg_key())
        site = Site.objects.create(client=Client.objects.create(name='Oficinas', code='o'), name='Inca', code='i')
        peer = vpn.create_peer(site)
        VpnPeer.objects.filter(pk=peer.pk).update(enabled=True)
        commands = Commands(handshakes=f'{peer.public_key}\t{int(time.time())}\n', transfer=f'{peer.public_key}\t10\t20\n')
        with mock.patch.object(vpn_sistema, 'SERVER_KEY', root / 'wg-soc.key'), \
                mock.patch.object(vpn_sistema, 'RUNTIME', root / '.soc-runtime.conf'), \
                mock.patch('core.vpn_sistema.subprocess.run', side_effect=commands):
            vpn.synchronize()
        peer.refresh_from_db()
        self.assertEqual(peer.status, 'connected')
        self.assertIn(['wg', 'syncconf', 'wg-soc', str(root / '.soc-runtime.conf')], commands.calls)
        self.assertFalse((root / '.soc-runtime.conf').exists())
