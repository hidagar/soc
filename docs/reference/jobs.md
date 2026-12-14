# Comandos, trabajos y unidades

Generado desde el código por `python docs/tools/generate_reference.py`. No es telemetría ni una declaración de permisos efectivos.

Estos comandos pueden escribir, configurar equipos, enviar correo o cambiar el sistema. Revisar [operación](../operations.md) y permisos root; el inventario no autoriza su ejecución.

| Comando manage.py | Argumentos declarados |
|---|---|
| [core/management/commands/asistente_probar.py](../../core/management/commands/asistente_probar.py) | Sin argumentos propios |
| [core/management/commands/cambio_wazuh5.py](../../core/management/commands/cambio_wazuh5.py) | mode.add_argument('--comprobar', action='store_true'); mode.add_argument('--empezar', action='store_true'); mode.add_argument('--parar', action='store_true') |
| [core/management/commands/comprobar_restauracion.py](../../core/management/commands/comprobar_restauracion.py) | Sin argumentos propios |
| [core/management/commands/dashboard_sources.py](../../core/management/commands/dashboard_sources.py) | Sin argumentos propios |
| [core/management/commands/demo_datos.py](../../core/management/commands/demo_datos.py) | group.add_argument('--crear', action='store_true'); group.add_argument('--borrar', action='store_true'); group.add_argument('--ver', action='store_true'); parser.add_argument('--dias', type=int, default=14) |
| [core/management/commands/licencia_claves.py](../../core/management/commands/licencia_claves.py) | parser.add_argument('--salida', required=True) |
| [core/management/commands/licencia_firmar.py](../../core/management/commands/licencia_firmar.py) | parser.add_argument('--clave', required=True); parser.add_argument('--titular', required=True); parser.add_argument('--hasta', required=True); parser.add_argument('--modulos', default=''); parser.add_argument('--clientes', type=int, default=0); parser.add_argument('--empresas', type=int, default=0); parser.add_argument('--gracia', type=int, default=30); parser.add_argument('--instalacion', default=''); parser.add_argument('--salida', default='') |
| [core/management/commands/monitor_soc.py](../../core/management/commands/monitor_soc.py) | parser.add_argument('--no-notify', action='store_true') |
| [core/management/commands/nodo_credenciales.py](../../core/management/commands/nodo_credenciales.py) | mode.add_argument('--comprobar', action='store_true'); mode.add_argument('--aplicar', action='store_true') |
| [core/management/commands/operate_soc.py](../../core/management/commands/operate_soc.py) | parser.add_argument('job', choices=['vpn', 'changes', 'backup', 'dns']); parser.add_argument('--daily', action='store_true') |
| [core/management/commands/poll_urgent_alerts.py](../../core/management/commands/poll_urgent_alerts.py) | Sin argumentos propios |
| [core/management/commands/rebuild_customer_projection.py](../../core/management/commands/rebuild_customer_projection.py) | parser.add_argument('--client', type=int) |
| [core/management/commands/rotate_encryption_keys.py](../../core/management/commands/rotate_encryption_keys.py) | parser.add_argument('--apply', action='store_true', help='Escribir los valores recifrados') |
| [core/management/commands/run_soc_job.py](../../core/management/commands/run_soc_job.py) | parser.add_argument('job', choices=sorted(JOBS)) |
| [core/management/commands/sync_wazuh_sources.py](../../core/management/commands/sync_wazuh_sources.py) | Sin argumentos propios |
| [core/management/commands/transfer_database.py](../../core/management/commands/transfer_database.py) | parser.add_argument('--source', required=True, help='Copia SQLite de origen (se abre en solo lectura)'); parser.add_argument('--check', action='store_true', help='Solo comprobación previa; no escribe nada'); parser.add_argument('--replace-target', action='store_true', help='Confirma que se vacían las tablas del destino PostgreSQL antes de copiar') |
| [core/management/commands/trasladar_portal.py](../../core/management/commands/trasladar_portal.py) | mode.add_argument('--exportar', action='store_true'); mode.add_argument('--comprobar', metavar='ARCHIVO'); mode.add_argument('--importar', metavar='ARCHIVO'); parser.add_argument('--final', action='store_true', help='con --exportar: para y desactiva antes el portal'); parser.add_argument('--sustituir', action='store_true', help='con --importar: reemplaza una base con datos') |
| [core/management/commands/unifi_bloqueo_comprobar.py](../../core/management/commands/unifi_bloqueo_comprobar.py) | parser.add_argument('--equipo', help='Nombre o número del equipo UniFi (por defecto, todos los vinculados).') |
| [core/management/commands/version_publicar.py](../../core/management/commands/version_publicar.py) | parser.add_argument('--clave', required=True); parser.add_argument('--numero', required=True, help='Número de versión (AAAA.MM.N), igual que VERSION.'); parser.add_argument('--notas', default=''); parser.add_argument('--seguridad', action='store_true'); parser.add_argument('--url-base', default=''); parser.add_argument('--salida', required=True) |
| [core/management/commands/version_verificar.py](../../core/management/commands/version_verificar.py) | parser.add_argument('--paquete', required=True); parser.add_argument('--manifiesto', required=True) |
| [core/management/commands/wazuh5_agentes.py](../../core/management/commands/wazuh5_agentes.py) | mode.add_argument('--comprobar', action='store_true'); mode.add_argument('--aplicar', action='store_true') |
| [core/management/commands/wazuh5_contenido.py](../../core/management/commands/wazuh5_contenido.py) | mode.add_argument('--comprobar', action='store_true'); mode.add_argument('--aplicar', action='store_true') |
| [core/management/commands/wazuh5_sso.py](../../core/management/commands/wazuh5_sso.py) | mode.add_argument('--comprobar', action='store_true'); mode.add_argument('--aplicar', action='store_true') |
| [core/management/commands/weekly_soc_reports.py](../../core/management/commands/weekly_soc_reports.py) | parser.add_argument('--week', help='Lunes de la semana (AAAA-MM-DD); por defecto, la última semana completa'); parser.add_argument('--send', action='store_true', help='Enviar por SendGrid los informes activados') |

## Dispatcher

| Trabajo | Intervalo objetivo (s) | Etiqueta |
|---|---:|---|
| `receipts` | 60 | Lectura local de Wazuh |
| `reconciliation` | 60 | Recuperación por fuente |
| `transport` | 30 | Entrega de lotes HTTPS |
| `geography` | 120 | Mapa y geografía |
| `databases` | 3600 | Bases GeoIP y ASN |
| `invitations` | 60 | Invitaciones de usuarios |
| `reports` | 300 | Informes |
| `inventory` | 60 | Inventario y conectividad |
| `exposure` | 300 | Exposición de equipos |
| `archives` | 300 | Copias de configuración |
| `attribution` | 300 | Identidad de activos |
| `zenarmor` | 120 | Exportación Zenarmor |
| `dashboards` | 300 | Ámbitos de Wazuh |
| `health` | 60 | Salud de la plataforma |
| `notifications` | 60 | Avisos operativos |
| `housekeeping` | 3600 | Conservación y limpieza |
| `reputation` | 900 | Reputación CrowdSec |
| `blocklists` | 900 | Listas de bloqueo del SOC |
| `propagation` | 300 | Propagación a los firewalls |
| `crowdsec_lists` | 300 | Listas de CrowdSec |
| `blocklist_efficacy` | 3600 | Eficacia de las reglas de bloqueo |
| `threat_intel` | 900 | Inteligencia Q-Feeds |
| `attachment_scan` | 60 | Antivirus de adjuntos |
| `endpoint_reconciliation` | 300 | Recuperación de los eventos de los equipos |
| `endpoint_vulnerabilities` | 3600 | Vulnerabilidades de los equipos |
| `qfeeds_lookup` | 60 | Consultas de contexto Q-Feeds |
| `soc_reputation` | 3600 | Reputación propia del SOC |
| `security_score` | 3600 | Índice de seguridad |
| `connectivity` | 900 | Conexión a Internet |
| `vulnerabilities` | 3600 | Avisos de vulnerabilidad |
| `epss` | 3600 | Probabilidad de explotación (EPSS) |
| `policy_proposals` | 21600 | Políticas propuestas |
| `update_check` | 3600 | Comprobación de versiones |
| `central_report` | 3600 | Informe al panel central |
| `m365` | 300 | Microsoft 365 |
| `ioc_sweep` | 3600 | Barrido de indicadores |
| `surface` | 900 | Superficie externa |
| `assistant` | 60 | Asistente de IA |

## Unidades incluidas

La unidad instalada puede tener overrides no presentes en Git. Consultar su configuración real antes de programar otra tarea.

- [deploy/relay/soc-log-relay.service](../../deploy/relay/soc-log-relay.service)
- [deploy/soc-urgent-alerts.service](../../deploy/soc-urgent-alerts.service)
- [deploy/soc-urgent-alerts.timer](../../deploy/soc-urgent-alerts.timer)
- [deploy/soc-wazuh-dashboards.service](../../deploy/soc-wazuh-dashboards.service)
- [deploy/soc-wazuh-dashboards.timer](../../deploy/soc-wazuh-dashboards.timer)
- [deploy/soc-wazuh-sources.service](../../deploy/soc-wazuh-sources.service)
- [deploy/soc-wazuh-sources.timer](../../deploy/soc-wazuh-sources.timer)
- [deploy/soc-weekly-reports.service](../../deploy/soc-weekly-reports.service)
- [deploy/soc-weekly-reports.timer](../../deploy/soc-weekly-reports.timer)
- [deploy/systemd/soc-backup-daily.service](../../deploy/systemd/soc-backup-daily.service)
- [deploy/systemd/soc-backup-daily.timer](../../deploy/systemd/soc-backup-daily.timer)
- [deploy/systemd/soc-backup.service](../../deploy/systemd/soc-backup.service)
- [deploy/systemd/soc-backup.timer](../../deploy/systemd/soc-backup.timer)
- [deploy/systemd/soc-changes.service](../../deploy/systemd/soc-changes.service)
- [deploy/systemd/soc-changes.timer](../../deploy/systemd/soc-changes.timer)
- [deploy/systemd/soc-dns.service](../../deploy/systemd/soc-dns.service)
- [deploy/systemd/soc-dns.timer](../../deploy/systemd/soc-dns.timer)
- [deploy/systemd/soc-https-delivery.timer](../../deploy/systemd/soc-https-delivery.timer)
- [deploy/systemd/soc-job@.service](../../deploy/systemd/soc-job@.service)
- [deploy/systemd/soc-monitor.service](../../deploy/systemd/soc-monitor.service)
- [deploy/systemd/soc-monitor.timer](../../deploy/systemd/soc-monitor.timer)
- [deploy/systemd/soc-vpn.service](../../deploy/systemd/soc-vpn.service)
- [deploy/systemd/soc-vpn.timer](../../deploy/systemd/soc-vpn.timer)
- [deploy/systemd/soc-wazuh-https-db.service](../../deploy/systemd/soc-wazuh-https-db.service)
- [deploy/systemd/soc-wazuh-https.service](../../deploy/systemd/soc-wazuh-https.service)
- [deploy/wazuh5/nodo/soc-nodo-snapshot.service](../../deploy/wazuh5/nodo/soc-nodo-snapshot.service)
- [deploy/wazuh5/nodo/soc-nodo-snapshot.timer](../../deploy/wazuh5/nodo/soc-nodo-snapshot.timer)
- [deploy/wazuh5/nodo/soc-nodo.service](../../deploy/wazuh5/nodo/soc-nodo.service)
- [deploy/wazuh5/nodo/soc-nodo.timer](../../deploy/wazuh5/nodo/soc-nodo.timer)
- [deploy/wazuh5/nodo/soc-puertos.service](../../deploy/wazuh5/nodo/soc-puertos.service)
- [deploy/wazuh5/sso/wazuh-dashboard-sso.service](../../deploy/wazuh5/sso/wazuh-dashboard-sso.service)
