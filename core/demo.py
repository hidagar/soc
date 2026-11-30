"""Modo demostración: una instalación con datos ficticios para enseñar el producto.

- `SOC_PORTAL_DEMO=1` marca la instalación como de demostración: aviso permanente en el panel y en el portal del
  cliente, y no sale nada (correo, Teams, Telegram, WhatsApp ni webhook; `outgoing_blocked`).
- `python manage.py demo_datos --crear` crea clientes, una segunda empresa, firewalls, detecciones, incidencias,
  solicitudes, avisos urgentes y equipos con antivirus; `--borrar` quita solo lo que creó (lista en
  `WorkerState('demo-data')` y códigos `demo-…`); `--ver` lo resume. Sin `SOC_PORTAL_DEMO=1` se niega: nunca mezcla
  datos ficticios con los de una instalación real.

Todo es inventado: nombres de empresas ficticios, dominios `.test`, IPs de documentación (RFC 5737) y huellas
aleatorias. Las cuentas de demostración entran con contraseña y MFA como cualquier otra.
"""
import hashlib
import random
import secrets
from datetime import timedelta

from django.conf import settings
from django.db import transaction
from django.utils import timezone

STATE = 'demo-data'
PREFIX = 'demo-'
CLIENTS = (
    # (nombre, código, sedes, fabricantes)
    ('Talleres Ejemplo', 'demo-talleres', ('Polígono Norte', 'Taller Centro'), ('opnsense', 'unifi')),
    ('Clínica Dental Mar Azul', 'demo-clinica', ('Consulta',), ('unifi',)),
    ('Gestoría Ficticia Asesores', 'demo-gestoria', ('Oficina',), ('opnsense',)),
    ('Hotel Demo Playa', 'demo-hotel', ('Recepción', 'Spa'), ('hillstone', 'opnsense')),
)
MSSP = ('Seguridad Demo MSSP', 'demo-mssp', ('Bodegas Inventadas', 'demo-bodegas', ('Bodega',), ('opnsense',)))
SIGNATURES = (
    ('ET SCAN Suspicious inbound to MSSQL port 1433', 'scan', 1433, 5),
    ('ET EXPLOIT Possible RDP brute force', 'brute_force', 3389, 8),
    ('ET SCAN Nmap Scripting Engine User-Agent Detected', 'scan', 443, 5),
    ('ET MALWARE Win32/AgentTesla CnC Checkin', 'malware', 587, 12),
    ('ET POLICY Outgoing Basic Auth Base64 HTTP Password detected unencrypted', 'policy', 80, 5),
    ('ET EXPLOIT Apache Log4j RCE Attempt (CVE-2021-44228)', 'exploit', 8080, 12),
)
COUNTRIES = ('NL', 'US', 'CN', 'RU', 'BR', 'DE', 'VN')


class DemoError(Exception):
    pass


def enabled():
    return bool(getattr(settings, 'SOC_DEMO', False))


def outgoing_blocked():
    """En demostración no sale nada hacia clientes ni terceros."""
    return enabled()


def _state():
    from .models import WorkerState
    row, _ = WorkerState.objects.get_or_create(name=STATE)
    return row


def summary():
    from .models import Client
    details = _state().details or {}
    return {'clients': Client._base_manager.filter(pk__in=details.get('clients', [])).count(),
            'users': len(details.get('users', [])), 'tenants': len(details.get('tenants', [])),
            'created_at': details.get('created_at')}


def _public_ip(rng):
    return f'{rng.choice(("198.51.100", "203.0.113", "192.0.2"))}.{rng.randint(1, 254)}'


def _client(tenant, name, code, sites, vendors, rng, now, days, created):
    from .models import (Client, CustomerRequest, CustomerRequestEntry, Device, DeviceHealth, Incident, IncidentUpdate,
                         SecurityEvidence, Site, UrgentAlert)
    client = Client._base_manager.create(
        name=name, code=code, tenant=tenant, contact_email=f'it@{code}.test', report_email=f'informes@{code}.test',
        urgent_email=f'urgente@{code}.test', urgent_alerts_enabled=True, customer_portal_detail_enabled=True,
        customer_live_map_enabled=True, customer_endpoints_enabled=True, notes='Cliente ficticio de demostración.')
    created['clients'].append(client.pk)
    devices = []
    for index, (site_name, vendor) in enumerate(zip(sites, vendors)):
        site = Site.objects.create(client=client, name=site_name, code=f'{code}-{index + 1}')
        device = Device._base_manager.create(
            site=site, name=f'FW-{site_name.split()[0]}', vendor=vendor, model={'opnsense': 'DEC750', 'unifi': 'UDM-Pro',
                                                                               'hillstone': 'SG-6000-E1606'}[vendor],
            software_version={'opnsense': '25.1', 'unifi': '4.1.13', 'hillstone': '5.5R10'}[vendor],
            log_method='syslog', integration='connected', zenarmor_enabled=vendor == 'opnsense')
        DeviceHealth.objects.update_or_create(device=device, defaults={
            'status': 'ok', 'api_ok': True, 'checked_at': now - timedelta(minutes=rng.randint(1, 20)),
            'last_log_at': now - timedelta(minutes=rng.randint(1, 30))})
        devices.append((site, device))
    evidence = []
    for site, device in devices:
        for i in range(rng.randint(40, 90)):
            signature, family, port, level = rng.choice(SIGNATURES)
            allowed = family in ('policy', 'malware') and rng.random() < 0.3
            uid = hashlib.sha256(f'demo|{code}|{device.pk}|{i}'.encode()).hexdigest()
            evidence.append(SecurityEvidence(
                uid=uid, device=device, client_scope_id=client.pk, observed_at=now - timedelta(minutes=rng.randint(5, days * 1440)),
                engine='suricata', signature=signature, category='Attempted Information Leak', level=level,
                action='allowed' if allowed else 'blocked', source_ip=_public_ip(rng), destination_ip=f'10.{rng.randint(1, 30)}.0.{rng.randint(2, 250)}',
                destination_port=str(port),
                interpretation={'event_family': family, 'soc_priority': 'high' if level >= 8 else 'normal',
                                'priority_label': 'Alta' if level >= 8 else 'Normal'},
                geography={'direction': 'inbound', 'status': 'located', 'country': rng.choice(COUNTRIES)}))
    SecurityEvidence._base_manager.bulk_create(evidence, batch_size=500)
    site, device = devices[0]
    open_case = Incident.objects.create(client=client, site=site, device=device, severity='high',
                                        title='Intentos de acceso por RDP desde el exterior',
                                        description='Varias IP intentan entrar por escritorio remoto. Bloqueadas por el firewall.')
    IncidentUpdate.objects.create(incident=open_case, text='Revisado: el puerto 3389 no debería estar publicado. Propuesta de cierre enviada.')
    Incident.objects.create(client=client, site=site, severity='low', status='resolved', resolved_at=now - timedelta(days=2),
                            title='Escaneo de puertos bloqueado', description='Escaneo automatizado sin impacto.')
    request = CustomerRequest.objects.create(client=client, kind='unblock', subject='No abre la web del proveedor de nóminas',
                                             contact_email=f'it@{code}.test', urgent=rng.random() < 0.5)
    CustomerRequestEntry.objects.create(request=request, kind='customer', text='Desde contabilidad, desde las 9:00.')
    signature = 'ET MALWARE Win32/AgentTesla CnC Checkin'
    UrgentAlert.objects.create(client=client, event_uid=secrets.token_hex(32), fingerprint=secrets.token_hex(32),
                               kind='security_allowed', observed_at=now - timedelta(hours=rng.randint(1, 30)),
                               source_ip=f'10.{rng.randint(1, 30)}.0.{rng.randint(2, 250)}', asset_name='PC-Contabilidad',
                               signature=signature, action='allowed', recipient=f'urgente@{code}.test', status='accepted')
    return client


def _endpoints(client, rng, now):
    from .models import EndpointAgent, EndpointDetection
    site = client.sites.first()
    for i, (name, platform) in enumerate((('PC-Recepcion', 'windows'), ('PC-Contabilidad', 'windows'),
                                          ('SRV-Ficheros', 'linux'), ('PC-Direccion', 'windows'))):
        agent = EndpointAgent._base_manager.create(
            agent_id=str(900 + client.pk * 10 + i), name=name, ip=f'10.0.{client.pk % 250}.{20 + i}', status='assigned',
            client=client, site=site, assigned_at=now - timedelta(days=20), first_seen_at=now - timedelta(days=21),
            last_seen_at=now - timedelta(minutes=rng.randint(1, 90)), platform=platform,
            defender_seen_at=now - timedelta(hours=1) if platform == 'windows' else None,
            health_at=now - timedelta(hours=2) if platform == 'windows' else None,
            realtime_enabled=(i != 3) if platform == 'windows' else None, signature_age_days=0 if i != 1 else 5)
        if name == 'PC-Contabilidad':
            EndpointDetection.objects.create(agent=agent, client_scope_id=client.pk, detection_key=secrets.token_hex(8),
                                             observed_at=now - timedelta(hours=6), threat='Trojan:Win32/Wacatac.B!ml',
                                             severity='Grave', category='Troyano', action='contained', action_name='Quarantine',
                                             path='C:\\Users\\demo\\Downloads\\factura.exe')


def create(days=14, seed=7):
    """Crea los datos de demostración. Devuelve {usuario: contraseña} de las cuentas creadas (solo se muestran una vez)."""
    from django.contrib.auth import get_user_model
    from django.contrib.auth.models import Group
    from .models import Client, StaffAccess, Tenant, WorkerState
    if not enabled():
        raise DemoError('Solo en una instalación de demostración (SOC_PORTAL_DEMO=1).')
    if Client._base_manager.filter(code__startswith=PREFIX).exists():
        raise DemoError('Ya hay datos de demostración: bórralos antes con --borrar.')
    rng, now = random.Random(seed), timezone.now()
    created = {'clients': [], 'users': [], 'tenants': []}
    passwords = {}
    User = get_user_model()

    def user(username, tenant, role, clients=(), all_clients=False):
        password = secrets.token_urlsafe(12)
        account = User.objects.create_user(username, email=f'{username}@demo.test', password=password)
        access = StaffAccess.objects.create(user=account, role=role, all_clients=all_clients, tenant=tenant)
        access.clients.set(clients)
        group = {'manager': 'SOC Administrador', 'operator': 'SOC Operador', 'reader': 'SOC Consulta'}.get(role)
        if group and Group.objects.filter(name=group).exists():
            account.groups.add(Group.objects.get(name=group))
        created['users'].append(account.pk)
        passwords[username] = password
        return account

    with transaction.atomic():
        WorkerState.reserve(STATE)
        platform = Tenant.objects.get(is_platform=True)
        clients = [_client(platform, *row, rng, now, days, created) for row in CLIENTS]
        _endpoints(clients[0], rng, now)
        mssp_name, mssp_slug, client_row = MSSP
        mssp = Tenant.objects.create(name=mssp_name, slug=mssp_slug, operational_email='noc@demo-mssp.test')
        created['tenants'].append(mssp.pk)
        mssp_client = _client(mssp, *client_row, rng, now, days, created)
        user('demo-analista', platform, 'operator', clients)
        user('demo-cliente', platform, 'customer', [clients[0]])
        user('demo-mssp', mssp, 'manager', all_clients=True)
        user('demo-mssp-cliente', mssp, 'customer', [mssp_client])
        WorkerState.objects.filter(name=STATE).update(details={**created, 'created_at': now.isoformat()})
    return passwords


def delete():
    """Borra solo lo que creó `create` (y cualquier cliente `demo-…`). Devuelve cuántos clientes quitó."""
    from django.contrib.auth import get_user_model
    from .models import (Client, CustomerRequest, Device, EndpointAgent, Incident, OperationalIssue, SecurityEvidence, Tenant,
                         Site, UrgentAlert, WorkerState)
    if not enabled():
        raise DemoError('Solo en una instalación de demostración (SOC_PORTAL_DEMO=1).')
    details = _state().details or {}
    with transaction.atomic():
        WorkerState.reserve(STATE)
        ids = set(details.get('clients', [])) | set(Client._base_manager.filter(code__startswith=PREFIX).values_list('pk', flat=True))
        SecurityEvidence._base_manager.filter(client_scope_id__in=ids).delete()
        SecurityEvidence._base_manager.filter(device__site__client__in=ids).delete()
        EndpointAgent._base_manager.filter(client__in=ids).delete()
        UrgentAlert._base_manager.filter(client__in=ids).delete()
        OperationalIssue._base_manager.filter(client__in=ids).delete()
        CustomerRequest._base_manager.filter(client__in=ids).delete()
        Incident._base_manager.filter(client__in=ids).delete()  # protegen su equipo: antes que los firewalls
        Device._base_manager.filter(site__client__in=ids).delete()
        Site._base_manager.filter(client__in=ids).delete()
        count = Client._base_manager.filter(pk__in=ids).delete()[1].get('core.Client', 0)
        get_user_model().objects.filter(pk__in=details.get('users', []), username__startswith=PREFIX).delete()
        Tenant.objects.filter(pk__in=details.get('tenants', []), slug__startswith=PREFIX, is_platform=False).delete()
        WorkerState.objects.filter(name=STATE).update(details={})
    return count
