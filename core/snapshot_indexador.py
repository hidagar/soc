"""Snapshot del indexador y su prueba de restauración, sin Django (M23, S.1).

Lo usan la copia de una sola máquina (`core.recovery`) y el servicio del SOC de la VM de Wazuh (`core.servicio_soc`),
que con dos máquinas hace el snapshot diario. Siempre por la API del repositorio `soc_recovery` con el certificado de
administración; la prueba restaura con un prefijo propio, sin alias ni estado global, y lo borra al terminar.
"""
import hashlib
import json
import re

REPOSITORY = '/_snapshot/soc_recovery/'
NAME = re.compile(r'soc-\d{14}')
RESTORE_PREFIX = 'soc-restore-check-'
# Margen de disco del indexador para la prueba: por debajo de la marca baja (85 % por defecto).
RESTORE_DISK_LIMIT = 0.80
RESTORE_WAIT_ROUNDS = 10  # hasta 10 minutos esperando a que se recuperen las réplicas de prueba


def _api():
    from .indexer_admin import admin_request  # se busca al llamar: las pruebas lo sustituyen en indexer_admin
    return admin_request


def create(name):
    """Snapshot `name` (soc-AAAAMMDDhhmmss) de los índices que cubre la copia. Devuelve sus índices."""
    from .recovery_components import selected_indices
    if not NAME.fullmatch(name):
        raise ValueError('Invalid snapshot name')
    admin_request = _api()
    indices = selected_indices(admin_request('/_cat/indices?format=json&expand_wildcards=all'))
    response = admin_request(REPOSITORY + name + '?wait_for_completion=true', {'indices': ','.join(indices), 'ignore_unavailable': False,
                             'include_global_state': False}, method='PUT', timeout=180)
    snapshot = response.get('snapshot', {})
    if snapshot.get('state') != 'SUCCESS' or sorted(snapshot.get('indices', [])) != indices:
        raise ValueError('El indexador no confirmó su snapshot completo.')
    return indices


def index_family(name):
    """Familia de un índice sin la fecha final: los diarios de alertas son una sola familia."""
    # Wazuh 5: los índices de respaldo de un data stream llevan la generación (-000001), no la fecha.
    return re.sub(r'-\d{6}\Z', '-*', re.sub(r'\d{4}[.-]\d{2}(?:[.-]\d{2})?\Z', '*', name))


def restore_sample(indices):
    """El índice más reciente de cada familia: prueba que el snapshot se restaura sin duplicar
    todo el histórico en el clúster vivo (cada copia diaria restauraba todos los índices)."""
    latest = {}
    for name in sorted(indices):
        latest[index_family(name)] = name
    return sorted(latest.values())


def restore_inventory(indices):
    """Lo que cambia la prueba: familias, no nombres diarios (antes se repetía cada día)."""
    return hashlib.sha256(json.dumps(sorted({index_family(n) for n in indices})).encode()).hexdigest()


def remove_restore_leftovers():
    """Índices de prueba de una ejecución cortada antes de su limpieza. Solo el prefijo propio."""
    _api()('/' + RESTORE_PREFIX + '*?expand_wildcards=all', method='DELETE')


def restore_space_problem(indices):
    """Motivo para no restaurar ahora si la prueba acercaría el disco a las marcas de agua."""
    admin_request = _api()
    rows = admin_request('/_cat/indices/' + ','.join(indices) + '?format=json&bytes=b&expand_wildcards=all')
    needed = sum(int(r.get('pri.store.size') or r.get('store.size') or 0) for r in rows) if isinstance(rows, list) else 0
    for node in admin_request('/_cat/allocation?format=json&bytes=b') or []:
        total, used = int(node.get('disk.total') or 0), int(node.get('disk.used') or 0)
        if total and (used + needed) / total > RESTORE_DISK_LIMIT:
            return f'el disco del indexador quedaría por encima del {int(RESTORE_DISK_LIMIT * 100)} %'
    return ''


def test_restore(name):
    """Restaura con un prefijo propio el índice más reciente de cada familia y comprueba que vuelve completo."""
    import secrets
    from .recovery_components import selected_indices
    admin_request = _api()
    if not NAME.fullmatch(name):
        raise ValueError('Invalid snapshot name')
    snapshots = admin_request(REPOSITORY + name).get('snapshots', [])
    if len(snapshots) != 1 or snapshots[0].get('state') != 'SUCCESS':
        raise ValueError('Snapshot not verified')
    expected = selected_indices([{'index': n} for n in snapshots[0].get('indices', [])])
    if sorted(snapshots[0]['indices']) != expected:
        raise ValueError('Snapshot includes unsupported indices')
    sample = restore_sample(expected)
    problem = restore_space_problem(sample)
    if problem:
        return {'native_restore': 'pospuesta', 'native_restore_reason': problem}
    prefix = RESTORE_PREFIX + secrets.token_hex(8) + '-'
    try:
        answer = admin_request(REPOSITORY + name + '/_restore', {
            'indices': ','.join(sample), 'include_global_state': False, 'include_aliases': False,
            'rename_pattern': '(.+)', 'rename_replacement': prefix + '$1',
            'index_settings': {'index.number_of_replicas': 0}}, timeout=90)
        if not answer.get('accepted'):
            raise ValueError('Restauración de prueba rechazada.')
        for _ in range(RESTORE_WAIT_ROUNDS):
            health = admin_request('/_cluster/health/' + prefix + '*?expand_wildcards=all&wait_for_status=yellow&wait_for_no_initializing_shards=true&timeout=60s', timeout=70)
            if not health.get('timed_out'):
                break
        if health.get('timed_out') or health.get('status') == 'red':
            raise ValueError('Las réplicas de prueba no pudieron recuperarse.')
        admin_request('/' + prefix + '*/_refresh?expand_wildcards=all', method='POST')
        rows = admin_request('/_cat/indices/' + prefix + '*?format=json&expand_wildcards=all')
        if not isinstance(rows, list) or not rows:
            raise ValueError('No se restauraron índices de prueba.')
        if sorted(r['index'] for r in rows) != sorted(prefix + n for n in sample):
            raise ValueError('Ámbito de restauración incorrecto o incompleto.')
        saved = sum(n.startswith(('.kibana', '.opensearch_dashboards')) for n in sample)
        return {'native_restore': 'ok', 'native_restore_profile': 2, 'restored_indices': len(rows), 'snapshot_indices': len(expected),
                'restored_saved_object_indices': saved, 'restored_docs': sum(int(r.get('docs.count') or 0) for r in rows)}
    finally:
        # Unique, controlled prefix; never delete the live Wazuh indices.
        admin_request('/' + prefix + '*?expand_wildcards=all', method='DELETE')


def expire(cutoff_ms):
    """Retira por la API los snapshots propios anteriores a `cutoff_ms`, sin dejar nunca el repositorio vacío."""
    admin_request = _api()
    snapshots = admin_request(REPOSITORY + '_all').get('snapshots', [])
    removed = 0
    for snap in snapshots:
        if NAME.fullmatch(snap.get('snapshot', '')) and snap.get('end_time_in_millis', 0) < cutoff_ms and len(snapshots) - removed > 1:
            admin_request(REPOSITORY + snap['snapshot'], method='DELETE')
            removed += 1
    return removed
