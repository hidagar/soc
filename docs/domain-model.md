# Modelo de datos e identidades

## Relaciones principales

Estado: **10/12/2026** (migración 0116).

```mermaid
erDiagram
  Tenant ||--o{ Client : tiene
  Tenant ||--o{ StaffAccess : emplea
  Client ||--o{ Site : contiene
  Site ||--o{ Device : contiene
  Device ||--o| ExportConfiguration : exporta
  Device ||--o| SecureLogChannel : identifica
  SecureLogChannel ||--o{ SecureLogReceipt : guarda
  SecureLogReceipt ||--o{ SecureLogMessage : confirma
  Device ||--o{ SecurityEvidence : origina
  Client ||--o{ WeeklyReport : recibe
  WeeklyReport ||--o| ReportShare : comparte
  Client ||--o{ Incident : investiga
  Incident ||--o{ CustomerTask : solicita
  CustomerTask ||--o{ CustomerTaskEntry : historial
  Client ||--o{ CustomerPublication : publica
  Client ||--o| SecurityPlan : planifica
  Client ||--o| ResponsePlan : prepara
  Incident ||--o| IncidentNotification : notifica
  Client ||--o{ SurfaceTarget : expone
  UrgentAlert ||--o| AlertOnCall : escala
```

Diagrama de lectura, no sustituto de los `on_delete`/constraints reales. El [catálogo de modelos](reference/models.md) detalla campos y referencias.

## Dominios

| Dominio | Entidades principales | Fuente |
|---|---|---|
| Empresas y producto | Tenant, CompanySettings, IntegrationSetting, LicenseState, Installation, IssuedLicense | `tenant_models`, `company_models`, `license_models`, `central_models` |
| Organización | Client, Site, Device, FirewallOnboarding, ExportConfiguration | `core/models.py` |
| Gestión del equipo | UnifiCloudConnection, OpnsenseConnection, HillstoneConnection, GdmsConnection, SshConnection | `core/models.py` |
| Autenticación | User de Django, StaffAccess, MfaProfile, AuthAttempt, UserInvitation | modelos operativos y de acceso |
| Observación | Asset, DeviceHealth, DeviceFeed, FeedBucket, SecurityEvidence, SourceOwnership, AttributionCatalog, DeviceObservation, ConnectivityEvent | modelos operativos, principales y de conectividad |
| Equipos de los clientes | EndpointAgent, EndpointDetection, EndpointVulnerability, EndpointAccessAlert, EndpointAccessEvent, EndpointPolicy, EndpointPolicyCheck, EndpointPolicyException, EndpointFileChange | `endpoint_models` |
| Investigación | Incident, IncidentUpdate, IncidentAction, RunbookStep, CustomerTask, CustomerTaskEntry, ChangePlan, AssistantDraft | modelos principales, operativos, de mejora y del asistente |
| Inteligencia y bloqueo | ThreatIndicator, ThreatIntelMatch, ThreatIntelReview, ThreatIntelLookup, SocReputation, IpReputation, BlocklistFeed, ManualBlock, CrowdsecBlocklist, UnifiBlocklistBinding, MispSource, SweepIndicator, SweepHit, VirusTotalSettings, VirusTotalLookup, VirusTotalQuery | `threat_intel_models`, `improvement_models`, `sweep_models`, `virustotal_models` |
| Microsoft 365 | M365App, M365Connection, M365Detection | `m365_models` |
| Cobertura y exposición | ProtectionPolicy, ProtectionValidation, NetworkCoverage, NetworkCheck, ExposureCheck, ExposureFinding, AdvancedReview, ZenarmorExportRequest, PolicyProposal, VulnerabilityRecord, VulnerabilityAdvisory, DeviceExposure, SurfaceSettings, SurfaceTarget, SurfaceAuthorization, SurfaceRun, SurfaceFinding | modelos operativos, de red, de mejora, de políticas, de vulnerabilidades y de superficie |
| Servicio al cliente | CustomerRequest (y sus entradas y adjuntos), CustomerNotice, SecurityScore, ComplianceSnapshot, SecurityPlan, PlanItem, PlanItemChange, PlanReview, ResponsePlan, CrisisContact, CriticalAsset, ResponsePlanVersion, ResponseExercise, IncidentNotification | `request_models`, `notice_models`, `score_models`, `compliance_models`, `plan_models`, `response_models` |
| Comunicaciones | WeeklyReport, ReportShare, ReportVersion, MonthlyReport (con versiones y enlaces), CustomerPublication, MailSettings, MailDispatch, MailEvent, DeliverySettings, UrgentAlert, ChatChannel, ChatNotice, WhatsAppSettings | modelos principales, de mejora, mensuales y de chat |
| Guardia y plazos | SlaSettings, SlaPolicy, OnCallSettings, OnCallShift, OnCallContact, AlertOnCall, OnCallPage | `sla_models`, `oncall_models` |
| Operación | WorkerState, WazuhNodeReport (M23), OperationalIssue, AuditEvent, AuditAnchor, ConfigurationArchive, RecoverySettings, BackupRun, VpnPeer, VpnAccessEvent, AssistantSettings | varios módulos |

Cada modelo con datos de un cliente usa `ScopedManager` y declara cómo llega a su cliente (`customer_lookup`): así el ámbito de la petición lo filtra solo. Los de una empresa sin cliente (ajustes, clave de MISP o VirusTotal, turnos de guardia, indicadores propios) no tienen ese filtro: sus vistas filtran a mano por la empresa del usuario.

## Identidades que no son intercambiables

- `Tenant`: la empresa que da el servicio. Hay exactamente una plataforma (`is_platform`), que opera la instalación. `Client.tenant` decide de qué empresa es cada cliente, y `StaffAccess.tenant` la de cada persona. «Todos los clientes» de un usuario son los de su empresa.

- `Device.pk`: identidad local de la ficha; no es IP, MAC ni ID cloud.
- MAC normalizada: vincula inventario y equipo físico cuando el proveedor la acredita. No prueba por sí sola la propiedad histórica de todos los logs.
- IDs cloud/host/site: seleccionan el equipo remoto dentro de una cuenta; deben quedar ligados al cliente correcto.
- IP de transporte: puede cambiar o ser la de un NAT. En HTTPS no identifica al cliente: lo hace el canal autenticado.
- `source_identity` HTTPS: alias local reservado de `127.80.0.0/16`; no representa una dirección WAN. Su asignación y guardas son internas.
- `SourceOwnership`: intervalos temporales por fuente; dueño nulo representa ambigüedad. No reasignar todo el histórico al cambiar una ficha.
- `SecurityEvidence.client_scope_id`: propiedad congelada; la interpretación histórica se conserva en su snapshot.
- UUID de lote + digest + posición → UID estable por mensaje. No cambiar estos componentes al reintentar.

## Estados de transporte

Lotes nuevos v2: `queued` → `awaiting` → `confirmed`, o `failed` retenido para revisión. Cada mensaje tiene `processed_at`, y las alertas además `indexed_at`; `projected_at` impide repetir su contribución al portal. Los mensajes sin alerta pueden confirmar su procesamiento sin crear evidencia de seguridad.

Lotes v1 previos: `legacy`, `queued`, `delivering`, `retry`, `forwarded`, `uncertain`, `failed`. `forwarded` acredita un intento UDP, no confirmación Wazuh. No convertir automáticamente un envío ambiguo antiguo en v2 confirmado.

## Estados de acceso y correo

Una invitación usa token de un solo uso y expira; `accepted` en su estado de envío significa aceptación del proveedor, mientras `accepted_at` acredita que el usuario estableció contraseña. GET de un escáner de correo no consume el enlace. La invitación anterior se invalida al rotar/reinvitar.

Un correo tiene aceptación del proveedor y, si se activa el webhook firmado, eventos posteriores de entrega/rechazo. No agrupar esos hechos bajo una única etiqueta de éxito. Las tareas de cliente tienen estados y visibilidad propios; lo interno no se publica por la simple existencia de una incidencia.

## Tareas del cliente

`CustomerTask.response` y `review_note` guardan solo la última respuesta y revisión; `CustomerTaskEntry` conserva cada una (autor, fecha y estado) y no se edita. La migración `0048` sembró el historial con los valores existentes. Validar una tarea completa su acción vinculada; devolverla a pendiente, pedir más información o recibir una nueva respuesta reabre esa acción (`awaiting_client`) salvo que esté cancelada. El portal muestra todas las tareas abiertas (pendiente, en revisión, más información) sin límite y, aparte, las 20 cerradas más recientes.

## Vocabulario

| Término | Significado |
|---|---|
| Empresa (`Tenant`) | Quien opera un SOC sobre la instalación. La **plataforma** es la empresa que administra la instalación entera. |
| Cliente (`Client`) | Empresa atendida por el SOC. Tiene sedes, firewalls, equipos y portal. |
| Ámbito | Clientes que puede ver un usuario (`scope.py`). `None` significa sin filtro, no sin acceso. |
| Proyección del cliente | Lo que se publica explícitamente para el cliente (invariante 3). |
| Trabajo | Tarea periódica de `background_jobs.py`, lanzada por systemd. |
| Aviso de plataforma | `OperationalIssue` sin cliente, visible en «Salud del SOC» para la plataforma. |
| M1, M2… | Mejoras numeradas de la [hoja de ruta](roadmap.md). Cada una nueva tiene su [spec](specs/README.md). |
