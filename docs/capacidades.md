# Qué hace hoy el Centro SOC

Inventario de lo construido, por áreas, a **19/12/2026**. Para cada capacidad: qué hace, dónde está el detalle y su estado. El historial entrega a entrega, con su pull request y migración, está en el [registro de cambios](changelog.md); lo que falta, en [trabajo pendiente](pending.md).

**Estados:**
- **En producción:** desplegado y en uso.
- **Desplegado, sin validar en real:** el código está en producción y probado en el repositorio, pero aún no se ha comprobado con un equipo o cliente real. La prueba concreta está en [pendientes](pending.md).
- **Falta configurar:** desplegado, pero no funciona hasta que se ejecute un script o se ponga una clave.
- **En rama:** pull request sin unir ni desplegar.
- **En `main`, sin desplegar:** unido a `main` pero aún no instalado en producción.

Una capacidad probada en el repositorio no acredita que funcione en una sede: el código, la prueba aislada, el despliegue y la validación en campo son pasos distintos (AGENTS.md).

## 1. Plataforma, accesos y seguridad

| Capacidad | Estado | Detalle |
|---|---|---|
| Clientes, sedes y firewalls; alta guiada en 7 pasos (cliente, sede, firewall, conexión, registros, comprobación y servicios) | En producción | [Integraciones](integrations.md#flujo-de-alta) |
| Usuarios del SOC por rol y ámbito de clientes; cuentas de cliente limitadas a su portal | En producción | [Seguridad](security.md#autorización) |
| Invitaciones, MFA obligatorio y MFA reciente (10 minutos) para guardar credenciales, borrar o decidir riesgos | En producción | [Seguridad](security.md#autenticación) |
| Credenciales de conectores cifradas con rotación preparada (sin rotar ninguna clave real) | En producción | [Seguridad](security.md#criptografía-y-transporte) |
| Auditoría encadenada con ancla externa diaria por correo y comprobación automática | En producción | [Seguridad](security.md) |
| Límite de intentos de login por usuario e IP | Falta configurar la IP real en el Nginx público | [Despliegue](deployment.md#ip-real-detrás-de-otro-proxy) |
| Registros de Nginx y gunicorn sin URL secretas | Falta ejecutar `configurar_registros.sh` | [Despliegue](deployment.md#registros-sin-secretos-de-url) |
| Menú con contadores, buscador global, línea de tiempo por cliente, revisión de usabilidad de todas las páginas | En producción | [Registro de cambios](changelog.md) |
| Acceso a los paneles de Wazuh por SSO mediado, también entrando por IP | En producción | [Seguridad](security.md#proxy-y-sso-wazuh) |
| Multiempresa (fase 1): cada empresa ve solo sus clientes, usuarios y datos; lo de toda la instalación, solo la plataforma; página «Empresas» | Desplegado | [Seguridad](security.md#multiempresa) |
| Multiempresa (fase 2): cada empresa independiente, con su marca (o una neutra), su bot de Telegram, su SendGrid (o el de la plataforma sin copia), su WhatsApp, su dominio, su correo de operaciones y su auditoría | Desplegado | [Seguridad](security.md#empresas-independientes-fase-2) |
| Multiempresa (fase 3): avisos de «Salud del SOC» por cliente, plazos y horario, webhook de SendGrid y umbral de avisos por empresa, agentes sin asignar por etiqueta del cliente y cuotas de clientes y usuarios | Desplegado | [Seguridad](security.md#empresas-independientes-fase-2) |
| Instalador completo (`deploy/instalar_soc.sh`: Wazuh, portal, lector del indexador, CrowdSec, Unbound y ClamAV, con plan previo), asistente de primer arranque y «Primeros pasos» | Desplegado | [Despliegue](deployment.md#instalación-completa) |
| Licencia de la instalación firmada (Ed25519) con módulos, límites, caducidad y gracia; módulos por empresa; evaluación sin licencia; órdenes para generar la clave y firmar licencias | Desplegado | [Licencias](licensing.md) |
| Modo demostración: instalación con datos ficticios (clientes, segunda empresa, firewalls, detecciones, casos, equipos y cuentas), aviso permanente y ningún envío hacia fuera | Desplegado | [Despliegue](deployment.md#instalación-de-demostración) |
| Versiones firmadas (paquete y manifiesto Ed25519), aviso diario de versión nueva para la plataforma y actualización con `update.sh --paquete` | Desplegado | [Despliegue](deployment.md#versiones-firmadas) |
| Panel central de instalaciones (quien vende): registro, emisión y renovación de licencias, e informe diario opcional de cada instalación con renovación automática | Desplegado | [Licencias](licensing.md#panel-central-de-instalaciones) |
| Datos regionales por empresa: zona horaria (panel, portal, avisos, informes) y países habituales de las políticas propuestas | Desplegado | [Configuración](configuration.md#datos-regionales) |
| Microsoft 365 y Entra ID por cliente: alta por consentimiento, recogida de la auditoría y ocho detecciones (países, viaje imposible, fallos, MFA, administradores, aplicaciones, reenvío de correo, buzones) | Desplegado (sin probar aún con un inquilino real) | [Integraciones](integrations.md#microsoft-365-y-entra-id-30112026) |
| Microsoft 365: avisos urgentes de las detecciones graves, página en el portal del cliente y apartado en el informe mensual | Desplegado | [Integraciones](integrations.md#microsoft-365-y-entra-id-30112026) |
| Ajustes de la empresa: marca (nombre, soporte, color, logos, pie legal) en todas las superficies y claves de servicios en el panel, cifradas, con respaldo del entorno | Desplegado | [Configuración](configuration.md#ajustes-de-la-empresa-marca-y-claves-de-servicios) |

## 2. Recepción de registros

| Capacidad | Estado | Detalle |
|---|---|---|
| Syslog de los firewalls a Wazuh y lectura continua de `alerts.json` con cursor | En producción | [Ingesta](ingestion.md) |
| Propiedad histórica de cada fuente y evidencia (`SourceOwnership`, `client_scope_id`) | En producción | [Modelo de datos](domain-model.md) |
| Contrato de interpretación de eventos (acción, motor, familia, prioridad) | En producción | [Ingesta](ingestion.md) |
| Recuperación desde el indexador de lo que no llegó por `alerts.json`, sin avanzar el cursor con respuestas incompletas | En producción | [Ingesta](ingestion.md) |
| Canal HTTPS con bandeja cifrada y confirmación nativa (3B) | Desplegado; **piloto real descartado por ahora** | [Entrega 3B](entrega-wazuh-https.md) |
| VPN de sedes (WireGuard) con reglas nft por sede | Desplegado | [Integraciones](integrations.md) |

## 3. Fabricantes

El principio es que cada función sea la misma para todos los clientes; lo que cambia es cómo se aplica en cada fabricante: automático por API, guiado o no disponible. La tabla completa está en «Ayuda › Capacidades por fabricante» y en [integraciones](integrations.md#capacidades-por-fabricante-27112026).

| Fabricante | Qué hace el SOC | Estado |
|---|---|---|
| OPNsense | API y SSH; inventario; control de cambios con confirmación y reversión; listas por URL (plantilla 1.1), DNS de Unbound (25.7+), restricción de servicios; medición de paquetes y consultas bloqueadas | En producción. La lista DNS y la restricción de servicios están **sin validar en un equipo real**. |
| UniFi | API de la consola (Network 10.1 y 11); políticas del SOC de entrada, salida, preventivas y por dominios; orden de políticas; caídas de Internet | En producción; dominios **sin validar en una consola real** |
| Hillstone | Modo guiado (filtrado perimetral por URL y lista dinámica externa) con comprobación de descargas | **Sin validar**; automático pendiente de su guía REST |
| Grandstream GCC | Registros por Syslog; dominios bloqueados mediante el DNS del SOC por la VPN | **Piloto pendiente**; listas por URL no disponibles en el equipo |
| Zenarmor | Decodificador y reglas preparados | Pendiente de la licencia de exportación |

## 4. Detección e investigación

| Capacidad | Estado | Detalle |
|---|---|---|
| Detecciones prioritarias, investigar IP y eventos, ataques a varios clientes, mapa de detecciones | En producción | [Integraciones](integrations.md#ataques-a-varios-clientes-corecampaignspy) |
| Reputación CrowdSec (listas del motor local y CTI de pago con cupo) | En producción | [Integraciones](integrations.md#reputación-crowdsec-solo-lectura) |
| Listas de CrowdSec recomendadas según los ataques reales (Service API) | En producción | [Integraciones](integrations.md#listas-de-crowdsec-guiadas-por-los-ataques-reales-service-api) |
| Motor CrowdSec sin compartir señales con la comunidad | Falta ejecutar `configurar_crowdsec_privado.sh` | [Despliegue](deployment.md#crowdsec-sin-compartir-señales) |
| Inteligencia Q-Feeds: listas, coincidencias entrantes y salientes, consulta de contexto, API 1.2 y vigilancia del uso de la clave | En producción; plan de pago por contratar | [Integraciones](integrations.md#inteligencia-q-feeds-fase-1) |
| Barrido retrospectivo de indicadores (Q-Feeds, MISP de cada empresa y boletines) en 90 días de evidencias y de Microsoft 365, con revisión e incidencia | Desplegado (MISP sin probar aún con una instancia real) | [Integraciones](integrations.md#barrido-retrospectivo-de-indicadores-y-misp-09122026) |
| Superficie de ataque externa: IP y dominios autorizados por el cliente (portal con MFA o por escrito, 12 meses, revocable), puertos de riesgo, certificado, SPF y DMARC, sin falsos «sin riesgo» y con comprobación de lo corregido | Desplegado (sin probar aún con direcciones reales) | [Operación](operations.md#superficie-de-ataque-externa) |
| Reputación en VirusTotal bajo demanda (IP, dominios, URL y hashes) con la clave de licencia comercial de cada empresa, caché, límite diario y lectura sin falsos diagnósticos | Desplegado; sin licencia contratada aún (desactivado) | [Integraciones](integrations.md#reputación-en-virustotal-10122026) |
| Reputación propia del SOC: IPs que atacan a varios clientes | En producción, activada en las listas | [Integraciones](integrations.md#reputación-propia-del-soc) |

## 5. Bloqueo y prevención

| Capacidad | Estado | Detalle |
|---|---|---|
| Lista de bloqueo por cliente (CrowdSec, Q-Feeds, reputación propia, bloqueos manuales), freno de emergencia, excepciones e IPs protegidas | En producción | [Integraciones](integrations.md#listas-de-bloqueo-del-soc-7ac2-fase-1) |
| Lista de salida (C2), lista preventiva de Q-Feeds y dominios de Q-Feeds para el DNS, con activación masiva y vista previa | Desplegado; **pilotos pendientes** | [Integraciones](integrations.md#q-feeds-para-los-clientes-lista-preventiva-dominios-medición-y-activación-masiva-23112026) |
| Propagación automática a los firewalls cada 5 minutos y comprobación de que cada uno ha recibido su lista | En producción | [Integraciones](integrations.md#propagación-a-los-firewalls-30112026) |
| DNS del SOC por la VPN de sedes (zonas RPZ por cliente) para equipos sin listas DNS propias | Falta ejecutar `configurar_dns_soc.sh`; piloto con un GCC | [Despliegue](deployment.md#dns-del-soc-por-la-vpn-de-sedes) |
| Medición de lo bloqueado (paquetes y consultas DNS) en el SOC, el portal y los informes | Desplegado; la de DNS necesita las estadísticas de Unbound | [Integraciones](integrations.md) |
| Políticas de firewall propuestas al cliente (aprueba con MFA) y fase 2: restringir un servicio en OPNsense con el control de cambios | Desplegado; fase 2 **sin validar en un equipo real** | [Operación](operations.md#políticas-de-firewall-propuestas) |
| Control de exposición de servicios publicados | En producción | [Integraciones](integrations.md) |

## 6. Equipos de los clientes (agente Wazuh)

Todo llega por el agente de Wazuh, sin depender del fabricante del firewall. Cada equipo se asigna a un cliente y solo cuenta lo que llega desde su asignación.

| Capacidad | Estado | Detalle |
|---|---|---|
| Antivirus (Microsoft Defender): estado por equipo, detecciones con revisión, aviso urgente si se permite o no se puede contener, recuperación desde el indexador | Falta preparar Wazuh y los primeros agentes | [Integraciones](integrations.md#antivirus-de-equipos-vía-agente-wazuh-23112026) |
| Vulnerabilidades del software de cada equipo (CVE), con «Qué actualizar primero» | Falta ejecutar `permitir_vulnerabilidades.sh` | [Integraciones](integrations.md#vulnerabilidades-de-los-equipos-28112026) |
| Accesos fallidos (Windows, escritorio remoto, SSH, sudo, PAM) en ráfagas, con aviso urgente por acceso correcto tras fallos desde Internet | Desplegado, sin validar en real | [Integraciones](integrations.md#accesos-fallidos-a-los-equipos-28112026) |
| Configuración segura (SCA, guías CIS): puntuación por equipo, qué corregir primero, lo que dejó de cumplir | Desplegado, sin validar en real | [Integraciones](integrations.md#configuración-segura-de-los-equipos-sca-28112026) |
| Excepciones de configuración propuestas por el SOC y aceptadas por el cliente con MFA, con revisión periódica | Desplegado, sin validar en real | [Integraciones](integrations.md#configuración-segura-de-los-equipos-sca-28112026) |
| Integridad de archivos: cambios sensibles (arranque automático, usuarios y permisos, resolución de nombres) revisados uno a uno; vigilancia en tiempo real por grupo | Desplegado; falta añadir la vigilancia en tiempo real a los grupos | [Integraciones](integrations.md#integridad-de-archivos-de-los-equipos-28112026) |
| Agentes Linux: sistema de cada equipo, datos que llegan y aviso de «Sin registros de acceso»; instalación en Debian/Ubuntu y RHEL | Desplegado, sin validar en real | [Integraciones](integrations.md#agentes-linux-y-datos-que-llegan-de-cada-equipo-28112026) |

## 7. Respuesta y gestión del trabajo

| Capacidad | Estado | Detalle |
|---|---|---|
| Incidencias internas y publicación al cliente; bandeja de trabajo con todo lo pendiente | En producción | [Operación](operations.md) |
| Plazos de atención (acuse, diagnóstico, resolución) con escalado, horario laboral, pausa por espera del cliente y mantenimiento con motivo | Desplegado, **desactivado hasta activarlo** | [Operación](operations.md#plazos-de-atención-sla) |
| Actuaciones del cliente con historial de respuestas y revisiones, y aviso por correo | En producción | [Informes y correo](reports-and-mail.md#avisos-de-actuaciones) |
| Solicitudes del cliente desde el portal (consultas, cambios, desbloqueos, sospechas) con adjuntos, plazos y notas internas | En producción; adjuntos sin analizar hasta instalar ClamAV | [Operación](operations.md#solicitudes-de-clientes) |
| Avisos de vulnerabilidad de los firewalls (NVD y KEV de CISA) dirigidos a cada cliente | Desplegado; se activa por cliente | [Operación](operations.md#avisos-de-vulnerabilidad-dirigidos) |
| Probabilidad de explotación (EPSS de FIRST) para ordenar qué actualizar primero en firewalls y equipos, también en el portal | En `main`, sin desplegar (#165) | [Operación](operations.md#probabilidad-de-explotación-epss) |

## 8. Comunicación con el cliente

| Capacidad | Estado | Detalle |
|---|---|---|
| Portal del cliente: resumen con lo que necesita su atención, índice de seguridad, firewalls, detecciones con reputación de los orígenes, equipos, mapa, informes, actuaciones, solicitudes, políticas, vulnerabilidades, superficie externa, plan de seguridad, plan de respuesta, cumplimiento y ayuda | En producción | [Guía de uso](user-guide.md) |
| «Ver como cliente» en solo lectura para el SOC, auditado | En producción | [Guía de uso](user-guide.md) |
| Informe semanal con versiones publicadas inmutables, PDF y rectificación | En producción | [Informes y correo](reports-and-mail.md#versiones-publicadas-inmutables) |
| Informe mensual para dirección (valoración, vulnerabilidades, solicitudes, cambios, bloqueo, conexión) | En producción | [Informes y correo](reports-and-mail.md#informe-mensual-para-dirección) |
| Avisos urgentes por correo, Teams, Telegram, WhatsApp y webhook firmado (firewall permitido, caída de Internet, malware, acceso tras fallos) | Correo en producción; Teams y Telegram por configurar; WhatsApp y webhook desplegados, sin probar con Meta ni con un receptor real | [Informes y correo](reports-and-mail.md#avisos-urgentes-por-teams-telegram-whatsapp-y-webhook) |
| Índice de seguridad de 0 a 100 con 8 factores y plan de mejora | En producción; valores por revisar con clientes | [Operación](operations.md#índice-de-seguridad-del-cliente) |
| Conexión a Internet por sede (caídas notificadas por UniFi) | En producción | [Operación](operations.md#conexión-a-internet-por-sede) |
| Evidencias de cumplimiento NIS2 y ENS: once medidas con referencias, congeladas con huella SHA-256 y publicables en el portal | Desplegado, por revisar con un cliente piloto | [Operación](operations.md#evidencias-de-cumplimiento-nis2-y-ens) |
| Plan de seguridad por cliente: analista asignado, mejoras con responsable, fecha y medida NIS2/ENS, historial, revisiones periódicas, portal, informe mensual y bandeja de trabajo | Desplegado | [Operación](operations.md#plan-de-seguridad-del-cliente) |
| Plan de respuesta a incidentes: contactos de crisis, activos críticos, escalado y autoridad, versiones congeladas con huella e imprimibles, ejercicios con mejoras al plan de seguridad y notificación NIS2 de cada incidencia con sus plazos (24 h, 72 h, un mes) en la bandeja y el portal | Desplegado | [Operación](operations.md#plan-de-respuesta-a-incidentes-y-notificación-nis2) |
| Métricas de servicio: medianas y medias de acuse, diagnóstico y resolución, cumplimiento de plazos, primera respuesta a solicitudes y tiempo hasta el aviso urgente, en el informe mensual y por cliente y mes en el SOC | Desplegado | [Informes](reports-and-mail.md#tiempos-de-atención-métricas-de-servicio) |
| Guardia del SOC: turnos de titular y suplente por empresa, escalado de avisos urgentes sin acusar por Telegram y correo (siempre o fuera de horario), sin datos del cliente en el mensaje, acuse desde el enlace y registro de quién estaba de guardia | Desplegado | [Informes](reports-and-mail.md#guardia-del-soc-escalado-de-avisos-urgentes-sin-acusar) |
| Receta de n8n: flujo de ejemplo que recibe el webhook firmado, comprueba la firma, descarta reintentos y abre un ticket en Jira y un mensaje en Slack (o Teams) | Publicada; probada la firma en Node.js, sin probar aún en n8n | [Receta](n8n.md) |
| Asistente de IA local (Ollama en una máquina propia: la VM, otra de la red o la VPN, o una externa con HTTPS y clave): resumen, siguientes pasos y borrador para el cliente de una incidencia, siempre revisados y aceptados por una persona, con medición de velocidad | Desplegado y **en pausa** (decisión del 10/12): desactivado, sin Ollama instalado (la VM no tiene GPU) | [Operación](operations.md#asistente-de-ia-local) |

## 9. Operación y continuidad

| Capacidad | Estado | Detalle |
|---|---|---|
| Salud del SOC: trabajos, incidencias operativas, versión instalada | En producción | [Operación](operations.md) |
| Trabajos programados independientes con bloqueo por nombre (dispatcher y `soc-job@`) | En producción | [Comandos y trabajos](reference/jobs.md) |
| Conservación de datos por bloques cada hora | En producción; plazos por confirmar | [Operación](operations.md#conservación-de-datos) |
| `update.sh` con copia, comprobación del commit, migración y reversión; `install.sh` parametrizable | En producción | [Despliegue](deployment.md#actualización-existente) |
| Copias cifradas y recuperación; monitor exterior | Implementado; **ensayo completo de recuperación y URL del monitor pendientes** | [Recuperación](recovery.md) |
| PostgreSQL soportado y traslado verificado desde SQLite | Probado en CI; producción sigue en SQLite | [Base de datos](database.md) |
| Integración continua: SQLite, PostgreSQL y navegador (Playwright) | En producción (GitHub Actions) | [Pruebas](testing.md) |
| Antivirus de los adjuntos (ClamAV) | Falta instalarlo en la VM | [Despliegue](deployment.md#antivirus-de-los-adjuntos-clamav) |

## Cifras de la entrega

A 29/11/2026: 1321 pruebas automáticas (16 omitidas por depender de PostgreSQL o del navegador en local), 99 migraciones y 108 pull requests. No son métricas de capacidad del servicio.
