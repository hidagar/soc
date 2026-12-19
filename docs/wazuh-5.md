# Wazuh 5: evaluación para el Centro SOC

Evaluación del 17/12/2026, dos días después de la publicación de Wazuh 5.0.0 (15/12/2026). Resume qué cambia, qué partes del Centro SOC dependen de lo que cambia y qué conviene hacer. No se ha instalado Wazuh 5 ni se ha probado nada contra él: es una lectura de la documentación oficial frente a nuestro código.

## Situación actual

- **Producción:** gestor, indexador y panel en **4.14.11**, actualizados el 17/12/2026 desde 4.14.8 con [`deploy/wazuh/actualizar_4_14.sh`](deployment.md#actualizar-wazuh-dentro-de-414). Antes, el gestor indicaba la revisión `rc2`. Los paquetes quedan retenidos (`apt-mark hold`) y el repositorio de Wazuh, desactivado.
- **Última 4.x publicada:** 4.14.11, la de producción (según las notas de la 5.0.0, consultadas el 17/12/2026).
- **Instalador** (`deploy/instalar_soc.sh`): instala la 4.14 por defecto desde esta entrega. Antes instalaba la 4.12, más antigua que producción.
- **Mínimo del código:** 4.8, por el índice de vulnerabilidades de los equipos.

## Qué cambia en Wazuh 5

Según las notas de la versión y la guía de migración oficiales (fuentes al final):

- **No hay actualización en el mismo servidor.** Gestor, indexador y panel 5.0 se instalan como un despliegue nuevo: los paquetes y el instalador rechazan actualizar desde 4.x. Una herramienta traslada agentes, grupos, su configuración y usuarios de la API. **Los datos indexados de 4.x no se migran** a los índices nuevos.
- **Rutas:** el gestor pasa de `/var/ossec` a `/var/wazuh-manager`, y su configuración a `/etc/wazuh-manager`, sin enlaces. El gestor ya no se vigila a sí mismo como agente 000.
- **Sin Filebeat:** el gestor envía al indexador con su propio conector.
- **Índices y campos nuevos:** el esquema común de Wazuh, alineado con ECS 9.1. Los eventos van a `wazuh-events-v5*`, las detecciones a `wazuh-findings-v5-<categoría>`, SCA a `wazuh-states-sca*` y la integridad de archivos a `wazuh-states-fim*`. Desaparece el patrón `wazuh-alerts*`. Los campos del agente pasan bajo `wazuh`, y el filtro por `rule.groups` del panel pasa a `wazuh.integration.decoders`.
- **Decodificadores y reglas:** los decodificadores y reglas XML de 4.x **no se cargan** y hay que reescribirlos. Los decodificadores pasan a YAML con el esquema común y las reglas, a una sintaxis tipo Sigma que se evalúa en el indexador y produce «findings» en lugar de alertas. No se indica una herramienta de conversión.
- **Agentes:**
  - se conectan por HTTPS al puerto 1517 y se dan de alta con tokens;
  - los 4.x siguen en 1514/1515 solo si se activa el modo heredado;
  - un agente 5.0 solo se instala sobre un 4.14.0 o posterior;
  - los agentes 4.14 funcionan con un gestor 5 «con capacidades limitadas»: una guía de terceros indica que el inventario, la integridad, SCA y las vulnerabilidades solo llegan de agentes 5.0;
  - en la configuración, `<client>/<server>` pasa a `<agent>/<manager>`;
  - **sin etiquetas de agente** (comprobado en el laboratorio el 19/12: el agente avisa de que se eliminaron en 5.0.0 y las ignora). El SOC toma el cliente declarado del grupo `soc-CODIGO`.
- **Configuración más estricta:** el gestor valida el XML con un esquema, y opciones retiradas o desconocidas impiden arrancar.
- **Indexador y panel:** pasan a OpenSearch 3, con el plugin de seguridad propio `wazuh-indexer-security`. Usuarios y roles por defecto cambian (el gestor usa `wazuh-server`; la API, `wazuh-internal-client`).

**Aclarado el 17/12** con la guía oficial de migración (detalle y fuentes en la [spec de M22](specs/m22-migracion-wazuh-5.md)):
- **Syslog:** el gestor 5.0 ya no lo recibe. La alternativa oficial es rsyslog en el servidor y un agente 5.x que lee sus archivos; la IP de origen solo se conserva si rsyslog la escribe.
- **Reglas:** pasan a tipo Sigma, con un UUID como identificador. No hay `if_sid`, ni correlación, ni herramienta oficial de conversión.
- **Vulnerabilidades:** índice `wazuh-states-vulnerabilities*`.
- **Migración:** hay herramienta oficial (`wazuh-migrate.sh`) para un servidor nuevo, con vuelta atrás mientras los agentes sigan en 4.14.

**Sigue sin aclarar:**
- la autenticación por proxy del panel (nuestro SSO);
- los cambios de la API (puerto 55000): agentes, grupos, su configuración y RBAC, probados en el laboratorio el 19/12 (22.5, tercera parte); el resto, sin revisar;
- si las reglas de Defender tienen equivalente;
- hasta cuándo recibirá correcciones la 4.14.

La guía oficial de migración del gestor y el plan de transición no se pudieron leer (la página del plan devolvió 404).

## Qué nos afecta

Prácticamente todo lo que habla con Wazuh está escrito contra los detalles internos de 4.x:

| Parte del Centro SOC | Dónde | Con Wazuh 5 |
|---|---|---|
| Firewalls por Syslog (UDP 5514) al gestor | [ingesta](ingestion.md), `deploy/` | **Confirmado:** el gestor ya no recibe Syslog. Resuelto en la migración (22.3) con rsyslog en el mismo puerto y un agente 5.x en el servidor ([entrada Syslog con Wazuh 5](ingestion.md#entrada-syslog-con-wazuh-5)). |
| Decodificadores y reglas propios (Hillstone, UniFi, Zenarmor, Suricata por Syslog, JSON del motor HTTPS, Defender) | `deploy/wazuh/*.xml` | **Reescribir** en el formato nuevo y volver a validar cada familia con muestras anonimizadas. |
| Lectura de alertas e interpretación del evento | `operations.normalize`, `event_contract`, `wazuh-alerts-4.x-*` con `rule.*`, `data.*`, `decoder.name` | **Reescribir** contra los índices y campos nuevos, sin romper las invariantes 4 y 5. Es el núcleo de detecciones, informes y mapa. |
| Motor HTTPS privado (segunda instancia de `analysisd` y `wazuh-db`, archivo nativo, `create` con identificador estable) | `core/wazuh_delivery.py`, `deploy/wazuh/install_https_engine.sh` | **Retirado con Wazuh 5** (decisión del 17/12/2026, 22.4): sin canales en producción; el diseño para retomarlo está en la [spec](specs/m22-migracion-wazuh-5.md). |
| Equipos de clientes: grupos con `agent.conf`, reglas de Defender, vulnerabilidades, SCA, integridad y accesos fallidos | `deploy/wazuh/configurar_defender.sh`, `core/endpoint*.py` | **En curso (22.5):** accesos de Linux, configuración segura (desde el estado) y vulnerabilidades ya leen Wazuh 5. Grupos de los clientes con su configuración, usuario de solo lectura del portal en la API y cliente declarado por el grupo (Wazuh 5.0 eliminó las etiquetas), en rama ([M23](specs/m23-separacion-portal-wazuh.md), S.2). Pendientes: Windows (Defender y accesos), integridad de archivos, y la actualización de los agentes a 5.0, que además abre el puerto 1517 en las VPN o publicaciones. |
| Usuario de solo lectura del indexador y su rol | `deploy/wazuh/permitir_vulnerabilidades.sh`, `core/indexer_tls.py` | **Rehacer** con el plugin de seguridad nuevo y comprobar el perfil X.509 limitado (invariante 9). |
| Proyección por cliente y paneles con SSO | `core/wazuh_scoped.py`, `soc-wazuh-dashboards` | **Proyección comprobada** en el indexador de Wazuh 5 (22.6): rol, DLS, tenant y denegaciones, con el rol reservado `wazuh_ai_assistant` tolerado solo si no cambia. SSO (`wazuh5_sso`, instancia SSO) y paneles internos adaptados en 22.6 y probados en el laboratorio. El SSO usa ya un JWT firmado por el portal en lugar de las cabeceras del proxy ([M23](specs/m23-separacion-portal-wazuh.md), S.6, en rama). |
| Rutas `/var/ossec` en servicios, copias y recuperación | `deploy/systemd/`, `core/recovery*.py`, `core/onboarding_verification.py` | **Cambiar** a las rutas nuevas y volver a ensayar la recuperación. |
| Histórico en el indexador | índices 4.x | **No se migra:** decidir cuánto se conserva en 4.x en solo lectura para los informes. |

## Recomendación

1. **No pasar a Wazuh 5 por ahora.** No es una actualización sino una migración a un servidor nuevo, y rompe la ingesta, las detecciones y los equipos. La 5.0.0 tiene dos días: conviene esperar a sus primeras correcciones y a que Wazuh publique hasta cuándo mantiene la 4.14.
2. **Quedarse en 4.14 y tenerla al día:** hecho el 17/12/2026 (4.14.8 → 4.14.11). Es también el requisito para que los agentes puedan pasar algún día a 5.0. Para futuras correcciones de 4.14, el mismo script con `SOC_WAZUH_OBJETIVO=<versión>`.
3. **Agentes de los clientes en 4.14** a medida que se instalen.
4. **Preparar la migración como un proyecto propio** (mejora M22 de la [hoja de ruta](roadmap.md)), empezando por una VM de laboratorio con Wazuh 5 para aclarar lo que la documentación no dice: Syslog remoto, autenticación del panel por proxy, nombres de índices y campos reales. Con eso se escribe su spec y se estima. Es una entrega grande: varias semanas, con reescritura de decodificadores, lectura de eventos, motor HTTPS y equipos.

## Fuentes

- [Notas de la versión 5.0.0](https://documentation.wazuh.com/current/release-notes/release-5-0-0.html), Wazuh, 15/12/2026.
- [Guía de migración de agentes de 4.x a 5.x](https://github.com/wazuh/wazuh/blob/main/docs/guide/migration/upgrade-4x-to-5x.md), repositorio de Wazuh.
- Resúmenes de terceros, menos fiables que las fuentes oficiales: [Netways](https://netways.de/en/know-how/wazuh-5-0-whats-new-whats-been-removed-and-how-do-you-upgrade-from-4-x/), [wazuh.blog: migración desde 4.x](https://wazuh.blog/en/blog/wazuh-5-migration-from-4x/) y [wazuh.blog: lo que desaparece](https://wazuh.blog/en/blog/wazuh-5-for-4x-operators/).
