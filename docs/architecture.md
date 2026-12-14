# Arquitectura

Estado: **10/12/2026** (`main` en `87f0350`, migración 0116).

## Componentes

```mermaid
flowchart LR
  Browser[Personal del SOC o cliente] --> Proxy[Reverse proxy HTTPS]
  Proxy --> Web[Nginx y Gunicorn / Django]
  Web --> DB[(SQLite del portal; PostgreSQL opcional)]
  Web --> Reader[Lectura del indexador con credencial limitada]
  Reader --> Index[(Wazuh indexer / OpenSearch)]
  Devices[Firewalls y agentes de equipos] -->|Syslog y agente| Main[Wazuh manager principal]
  Main --> Filebeat[Filebeat] --> Index
  Devices -->|Syslog LAN opcional| Relay[Reenviador con cola SQLite]
  Relay -->|HTTPS autenticado| Web
  Jobs[Trabajos systemd protegidos] --> DB
  Jobs --> Native[analysisd y DB privados]
  Native --> Archive[Archivo nativo privado]
  Archive --> Jobs
  Jobs -->|mTLS create y verificación| Index
  Jobs --> Vendor[APIs y SSH autorizados de equipos]
  Jobs --> Intel[Q-Feeds, CrowdSec, NVD, EPSS de FIRST, MISP de cada empresa]
  Jobs --> M365[Office 365 Management Activity API]
  Jobs --> Notify[SendGrid, Telegram, WhatsApp, Teams, webhooks]
  Jobs -->|solo lo autorizado| Surface[IP y dominios del cliente]
  Jobs --> Model[Ollama en una máquina propia]
  Web --> VT[VirusTotal bajo demanda]
  Jobs --> Central[Panel central y manifiestos de versión]
```

Es un monolito Django organizado por dominios, con HTML de servidor y JavaScript acotado. No hay Celery, Redis, bus externo ni SPA. Los trabajos de fondo son procesos systemd independientes con nombre cerrado (`core/background_jobs.py`). La base operativa del portal es SQLite; PostgreSQL está soportado y probado en CI, pero ninguna instalación lo usa todavía ([base de datos](database.md)). El índice de alertas y la base interna de Wazuh son almacenes distintos.

## Fronteras de confianza

| Componente | Responsabilidad | Límite |
|---|---|---|
| Web como `socportal` | Sesión, permisos, UI, validación, datos de aplicación | No debe leer la clave mTLS administrativa ni ejecutar tareas root genéricas. Algunas conexiones expresamente permitidas desde el panel configuran equipos; no todo es solo lectura. |
| Trabajos root | Recepción local, sincronización, índices y roles, recuperación y operaciones protegidas | Nombres de trabajo cerrados, bloqueos, presupuestos de tiempo (systemd corta a los 180 s) y auditoría; nunca una orden arbitraria del navegador. |
| Servicio del SOC en la VM de Wazuh (M23) | Con Wazuh en otra VM (`SOC_WAZUH_REMOTO=1`): pide al portal el estado deseado firmado y lo aplica allí (emisores de rsyslog, VPN de sedes, DNS del SOC, contenido propio, seguridad del SSO, lo de cada cliente, paneles internos y snapshot diario del indexador) | Solo las acciones de su lista cerrada (`core/servicio_soc.py`), estado firmado con Ed25519 por el portal y canal privado con certificado de cliente y token. El portal no entra en la VM de Wazuh. Ver [despliegue](deployment.md#servicio-del-soc-en-la-vm-de-wazuh). |
| Lector del indexador | Consultas de informes y recuperación | Credenciales separadas del administrador; respuesta completa validada antes de actualizar estado. Con dos máquinas (M23), por la red privada (`SOC_INDEXER_URL`), y la proyección de los clientes con un usuario limitado a `soc-customer-*-events`: el portal no tiene el certificado de administración. |
| Ámbito de cliente | Filtro por petición y proyección explícita | `None` en ContextVar es ámbito sin filtro. Trabajos y rutas públicas no heredan una restricción de cliente: autorizan y delimitan por su cuenta. |
| Empresa activa (multiempresa) | Qué empresa ve y configura cada usuario | «Todos los clientes» son los de su empresa. Lo de toda la instalación exige `tenancy.platform_access`. Ver [seguridad](security.md#multiempresa). |
| Licencia y módulos | Qué páginas existen para cada empresa | Un módulo fuera de licencia oculta y bloquea sus páginas. Nunca detiene la vigilancia, las listas servidas ni los avisos configurados. Ver [licencias](licensing.md). |
| Servicios externos | Inteligencia, avisos, Microsoft 365, reputación, modelo de IA | Cada uno recibe solo lo necesario, por HTTPS verificado y sin seguir redirecciones (urllib reenviaría la clave). Ver la tabla de abajo. |
| Fuentes | Hechos del fabricante y logs | Una conexión de gestión no certifica detección ni eficacia de bloqueo. |

## Qué sale hacia fuera

| Destino | Qué se envía | Cuándo | Detalle |
|---|---|---|---|
| Q-Feeds, CrowdSec, NVD | Consultas de listas y de indicadores concretos; nunca datos de clientes salvo la IP consultada | Trabajos y consultas bajo demanda | [Integraciones](integrations.md) |
| EPSS de FIRST | Solo identificadores de CVE públicos | Cada hora (las nuevas) y una ronda al día | [EPSS](operations.md#probabilidad-de-explotación-epss) |
| MISP de cada empresa | Solo la consulta de atributos (`restSearch`); nada de los clientes | Cada hora, si la empresa la configura | [Barrido](integrations.md#barrido-retrospectivo-de-indicadores-y-misp-09122026) |
| Microsoft 365 | Lectura de la auditoría con `ActivityFeed.Read` de la aplicación de cada empresa | Cada 5 minutos | [Microsoft 365](integrations.md#microsoft-365-y-entra-id-30112026) |
| SendGrid, Telegram, WhatsApp, Teams, webhook | Contenido del aviso o informe al destinatario configurado; a la guardia, sin datos del cliente | Al avisar | [Informes y correo](reports-and-mail.md) |
| IP y dominios del cliente | Conexiones TCP a 21 puertos, TLS y DNS públicos | Solo con autorización vigente del cliente | [Superficie externa](operations.md#superficie-de-ataque-externa) |
| VirusTotal | Un indicador cada vez, por `GET`, sin archivos | A petición de un analista, con licencia comercial | [VirusTotal](integrations.md#reputación-en-virustotal-10122026) |
| Modelo de IA (Ollama) | Contexto de una incidencia, con secretos tachados | Al pedir un borrador; en pausa (10/12) | [Asistente](operations.md#asistente-de-ia-local) |
| Panel central y manifiestos | Versión, estado de la licencia y recuentos, sin datos de clientes | A diario, si se configura | [Licencias](licensing.md#panel-central-de-instalaciones) |

## Recorrido de una petición

`socportal/urls.py` y `core/urls.py` → middleware de seguridad → vista o formulario → servicio de dominio → ORM o conector → plantilla, JSON o PDF.

El middleware de seguridad, en cada petición:
- establece y limpia `customer_scope`, `platform_scope`, `actor_scope` y `active_tenant` con ContextVar;
- activa la zona horaria de la empresa;
- valida el acceso, el MFA y el MFA reciente de las páginas sensibles;
- comprueba el módulo de licencia de la página;
- limita el perfil de consulta y el del cliente a una lista cerrada de envíos.

Las vistas sensibles añaden su permiso. Los identificadores de formulario se leen con `request_values.posted_id`, para que uno mal formado sea «no encontrado» y no un error 500. Las rutas públicas (webhooks firmados, listas con token, enlaces de informe, salud, consentimiento de Microsoft, primer arranque) usan su propio token o firma y delimitan sus datos.

## Recorrido de eventos

La ruta existente lee `alerts.json` y recupera el índice con cursores. `operations.normalize` y `event_contract` generan la interpretación común. `SourceOwnership` congela la pertenencia temporal. La ingestión registra evidencia, feeds y episodios o incidentes sin inflar duplicados. El canal HTTPS añade una bandeja cifrada y una instancia nativa aislada antes de indexar. Véase [ingesta](ingestion.md).

Sobre esas evidencias trabajan:
- la priorización, el índice de seguridad y las listas de bloqueo;
- el barrido retrospectivo de indicadores;
- las métricas de servicio y los informes;
- los avisos urgentes, con la guardia del SOC si nadie los acusa.

## Consistencia

Las transacciones reúnen cambios que deben confirmarse juntos: reserva de escritor, evidencia y checkpoint, deduplicación y contador. SQLite requiere reservar el escritor (`WorkerState.reserve`) antes de lecturas que luego se convertirán en escrituras. Hay que conservar esos patrones durante la migración a PostgreSQL y volver a probarlos. No sustituir una transacción por varias llamadas HTTP o SQL independientes con la misma apariencia visual.

Los envíos hacia fuera (avisos, guardia, webhooks) se reservan antes de hacerlos y no se repiten si el resultado es dudoso (invariante 6). Las lecturas incompletas no avanzan cursores (invariante 5).

## Estructura

- `core/models.py` importa los modelos repartidos en `*_models.py`: acceso, operación, mejora, red, VPN, empresa, licencia, panel central, chat, cumplimiento, conectividad, equipos, informes mensuales, avisos, políticas, solicitudes, índice, plazos, inteligencia, vulnerabilidades, Microsoft 365, barrido, planes de seguridad y de respuesta, superficie externa, guardia, asistente y VirusTotal. El [modelo de datos](domain-model.md) los agrupa por dominio.
- `core/tenancy.py`, `core/scope.py` y `core/security.py`: empresa activa, ámbito de cliente, middleware y permisos.
- `core/licensing.py`: módulos y páginas por licencia.
- `core/operations.py`, `event_contract.py`, `source_ownership.py`: significado y propiedad del evento.
- `core/background_jobs.py` y órdenes de `manage.py`: operación programada. Lista en [trabajos](reference/jobs.md).
- `templates/`, `static/`, `public/`: interfaz, marca y acceso público.
- `deploy/`: instalador, unidades, relay, reglas y decodificadores. Contiene también utilidades históricas con rutas o identificadores de una instalación; revisarlas antes de ejecutar.
- `docs/n8n/`: receta de n8n para el webhook firmado.
- `docs/reference/`: inventarios estáticos regenerables, no telemetría.

El [mapa de módulos](reference/modules.md) localiza los servicios de cada dominio; [decisiones](decisions.md) explica restricciones y deuda deliberada.
